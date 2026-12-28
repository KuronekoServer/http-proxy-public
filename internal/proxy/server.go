// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package proxy owns the data plane and its shutdown lifecycle.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"go.yaml.in/yaml/v4"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/KuronekoServer/http-proxy-public/internal/stats"
)

// Dashboard is independent of the public listeners. Never attach admin routes to them.
type Dashboard struct {
	Stats    *stats.Stats
	Guard    *guard.Guard
	LogDir   string
	Location *time.Location
	Config   map[string]any
}

type Server struct {
	cfg               *config.Config
	guard             *guard.Guard
	consentKey        [32]byte
	stats             *stats.Stats
	loc               *time.Location
	dialer            *Dialer
	transportTemplate *http.Transport
	cert              *certReloader
	logs              *accesslog.Logger
	refusals          refusals
	blocked           blockedPages
	ready             chan struct{}
	endpoints         map[string][]string
	live              sync.Map // connection id -> close function
	quicPeers         sync.Map // QUIC connections must retain their admitted tuple
	workers           sync.WaitGroup
	active            atomic.Int64
	stopping          atomic.Bool
	grace             time.Duration

	// Initialized from bound addresses before any handlers run.
	pageListeners []pageListener
}

func (s *Server) Dashboard() Dashboard {
	c := *s.cfg
	c.Dashboard.PasswordHash = ""
	c.TLS = config.TLS{}
	b, _ := yaml.Marshal(c)
	var view map[string]any
	_ = yaml.Unmarshal(b, &view)
	delete(view, "tls")
	if dashboard, ok := view["dashboard"].(map[string]any); ok {
		delete(dashboard, "password_hash")
	}
	return Dashboard{s.stats, s.guard, c.Log.Dir, s.loc, view}
}

// New takes an immutable config. Local interface addresses are never valid targets.
func New(c *config.Config) (*Server, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var self []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			self = append(self, p.Addr().Unmap())
		}
	}
	return newServer(c, self)
}

func newServer(c *config.Config, self []netip.Addr) (*Server, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	g, err := guard.New(c, self)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: c, guard: g, stats: stats.New(), loc: c.Location(), ready: make(chan struct{}), endpoints: make(map[string][]string), grace: 10 * time.Second}
	if c.Consent.Enabled {
		rand.Read(s.consentKey[:])
	}
	if c.TLS.CertFile != "" && c.TLS.KeyFile != "" {
		s.cert, err = newCertReloader(c.TLS.CertFile, c.TLS.KeyFile)
		// Without a TLS listener the certificate only serves this proxy's own
		// page through tunnels. The packaged config names files that may not
		// exist yet, so start without them unless something depends on them.
		li := c.Listen
		needed := len(li.HTTPS)+len(li.HTTP3)+len(li.SOCKS5TLS) > 0 || (c.Dashboard.Enabled && c.Dashboard.TLS) || (c.Consent.Enabled && len(li.HTTP) == 0)
		if err != nil && needed {
			return nil, err
		}
		if err != nil {
			slog.Warn("TLS certificate not loaded; no listener needs it", "error", err)
		}
	}
	l := c.Limits
	s.dialer = newDialer(g, l.ConnectTimeout.Duration)
	// HTTP/1 upstream keeps multiplexed clients off the same outbound socket.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	s.transportTemplate = &http.Transport{Proxy: nil, Protocols: protocols, DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := splitTarget(addr, 0)
			if err != nil {
				return nil, err
			}
			if r := g.CheckPort(port, guard.KindHTTP); r != guard.OK {
				return nil, &DialError{Reason: r}
			}
			return s.dialer.Dial(ctx, host, port)
		},
		MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: min(30*time.Second, l.IdleTimeout.Duration),
		MaxResponseHeaderBytes: int64(l.MaxHeaderBytes), TLSHandshakeTimeout: l.ConnectTimeout.Duration,
		ResponseHeaderTimeout: l.IdleTimeout.Duration, ExpectContinueTimeout: time.Second}
	return s, nil
}

// DashboardTLS returns a fresh TLS config with certificate reload support.
func (s *Server) DashboardTLS() *tls.Config {
	if s.cert == nil || !s.cfg.Dashboard.TLS {
		return nil
	}
	return s.cert.config("h2", "http/1.1")
}

type connKey struct{}
type connection struct {
	id, name      string
	client, local netip.AddrPort
	close         func()
	release       func() // idempotent TCP admission release
	peer          func() net.Addr
	closing       atomic.Bool
	mu            sync.Mutex
	transport     *http.Transport
}

func (ci *connection) upstream(template *http.Transport) *http.Transport {
	ci.mu.Lock()
	defer ci.mu.Unlock()
	if ci.closing.Load() {
		return nil
	}
	if ci.transport == nil {
		ci.transport = template.Clone()
	}
	return ci.transport
}

func (ci *connection) retire() {
	ci.closing.Store(true)
	ci.mu.Lock()
	tr := ci.transport
	ci.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func addr(a net.Addr) netip.AddrPort {
	var p netip.AddrPort
	switch a := a.(type) {
	case *net.TCPAddr:
		p = a.AddrPort()
	case *net.UDPAddr:
		p = a.AddrPort()
	default:
		p, _ = netip.ParseAddrPort(a.String())
	}
	return netip.AddrPortFrom(p.Addr().Unmap().WithZone(""), p.Port())
}

func (s *Server) admit(name string, remote, local net.Addr, closeConn func()) (*connection, func(), guard.Reason) {
	a := addr(remote)
	release, r := s.guard.AdmitConn(a.Addr())
	if r != guard.OK {
		s.stats.Deny(string(r))
		s.refuse(name, r, a, addr(local), time.Now())
		return nil, nil, r
	}
	ci := &connection{id: s.stats.NewID(), name: name, client: a, local: addr(local)}
	ci.close = func() { ci.retire(); closeConn() }
	s.stats.ConnOpened(name)
	s.live.Store(ci.id, ci.close)
	return ci, func() {
		ci.retire()
		s.live.Delete(ci.id)
		release()
		s.stats.ConnClosed(name)
	}, guard.OK
}

type trackedConn struct {
	net.Conn
	info    *connection
	release func()
}

func (c *trackedConn) Close() error {
	// The peer can observe EOF and reconnect before the socket close returns.
	// Retire the slot first, but keep it across a tunnel half-close.
	c.release()
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }

type guardedListener struct {
	net.Listener
	s    *Server
	name string
}

func (l *guardedListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ci, done, reason := l.s.admit(l.name, raw.RemoteAddr(), raw.LocalAddr(), func() { _ = raw.Close() })
		if ci == nil {
			if !l.s.showBlocked(raw, l.name, reason) {
				raw.Close()
			}
			continue
		}
		ci.release = sync.OnceFunc(done)
		c := &trackedConn{raw, ci, ci.release}
		return c, nil
	}
}

type endpoint struct {
	serve    func() error
	shutdown func(context.Context) error
	close    func()
}

// Limit unread uploads across multiplexed streams and QUIC window growth.
const (
	streamWindow            = 256 << 10
	connectionWindow        = 512 << 10
	http2FrameSize          = 16 << 10
	quicMaxStreamWindow     = 512 << 10
	quicMaxConnectionWindow = 1 << 20
)

func http2Config(lim config.Limits) *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams: lim.MaxConcurrentStreams, WriteByteTimeout: lim.IdleTimeout.Duration,
		MaxReceiveBufferPerConnection: connectionWindow, MaxReceiveBufferPerStream: streamWindow,
		MaxReadFrameSize: http2FrameSize,
	}
}

func quicConfig(lim config.Limits) *quic.Config {
	return &quic.Config{
		MaxIncomingStreams: int64(lim.MaxConcurrentStreams), MaxIncomingUniStreams: 3,
		InitialStreamReceiveWindow: streamWindow, InitialConnectionReceiveWindow: connectionWindow,
		MaxStreamReceiveWindow: quicMaxStreamWindow, MaxConnectionReceiveWindow: quicMaxConnectionWindow,
		MaxIdleTimeout: lim.IdleTimeout.Duration, HandshakeIdleTimeout: lim.HeaderTimeout.Duration,
	}
}

func (s *Server) tcp(l *guardedListener) endpoint {
	lim := s.cfg.Limits
	if l.name == "socks5" || l.name == "socks5_tls" {
		return endpoint{serve: func() error {
			for {
				c, err := l.Accept()
				if err != nil {
					return err
				}
				s.workers.Go(func() { s.socks(c.(*trackedConn)) })
			}
		}, shutdown: func(context.Context) error { return l.Close() }, close: func() { l.Close() }}
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: lim.HeaderTimeout.Duration, IdleTimeout: lim.IdleTimeout.Duration, MaxHeaderBytes: lim.MaxHeaderBytes,
		HTTP2: http2Config(lim),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*tls.Conn); ok {
				c = tc.NetConn()
			}
			return context.WithValue(ctx, connKey{}, c.(*trackedConn).info)
		}}
	var ln net.Listener = l
	if l.name == "https" {
		srv.TLSConfig = s.cert.config("h2", "http/1.1")
		ln = tls.NewListener(l, srv.TLSConfig)
	}
	return endpoint{serve: func() error { return srv.Serve(ln) }, shutdown: srv.Shutdown, close: func() { l.Close(); srv.Close() }}
}

func (s *Server) udp(pc net.PacketConn) (endpoint, error) {
	lim := s.cfg.Limits
	tr := &quic.Transport{Conn: pc}
	if lim.QUICRetry {
		tr.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	ln, err := tr.Listen(http3.ConfigureTLSConfig(s.cert.config(http3.NextProtoH3)), quicConfig(lim))
	if err != nil {
		tr.Close()
		pc.Close()
		return endpoint{}, err
	}
	h := &http3.Server{Handler: s, MaxHeaderBytes: lim.MaxHeaderBytes, ReadHeaderTimeout: lim.HeaderTimeout.Duration, IdleTimeout: lim.IdleTimeout.Duration,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			v, _ := s.quicPeers.Load(c)
			return context.WithValue(ctx, connKey{}, v)
		}}
	return endpoint{serve: func() error {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return err
			}
			closeConn := func() { _ = c.CloseWithError(0, "") }
			ci, done, _ := s.admit("http3", c.RemoteAddr(), c.LocalAddr(), closeConn)
			if ci == nil {
				closeConn()
				continue
			}
			ci.peer = c.RemoteAddr
			s.quicPeers.Store(c, ci)
			s.workers.Go(func() {
				defer done()
				defer s.quicPeers.Delete(c)
				defer closeConn()
				_ = h.ServeQUICConn(c)
			})
		}
	}, shutdown: func(ctx context.Context) error { ln.Close(); return h.Shutdown(ctx) }, close: func() { ln.Close(); tr.Close(); pc.Close(); h.Close() }}, nil
}

func (s *Server) bind(name, address string) (endpoint, error) {
	if name == "http3" {
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			return endpoint{}, err
		}
		s.endpoints[name] = append(s.endpoints[name], pc.LocalAddr().String())
		return s.udp(pc)
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return endpoint{}, err
	}
	s.endpoints[name] = append(s.endpoints[name], ln.Addr().String())
	return s.tcp(&guardedListener{ln, s, name}), nil
}

func (s *Server) maintain(ctx context.Context) {
	l := s.cfg.Limits
	s.stats.Sample(time.Now())
	tick := time.NewTicker(max(50*time.Millisecond, min(2*time.Second, l.IdleTimeout.Duration/2, l.TunnelIdleTimeout.Duration/2, l.MaxTunnelDuration.Duration/2)))
	sample := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	defer sample.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.flushRefusals(now)
			s.blocked.sweep(now)
			s.quicPeers.Range(func(_, v any) bool {
				ci := v.(*connection)
				if addr(ci.peer()) != ci.client {
					ci.close()
				}
				return true
			})
			s.stats.SweepAll(now, l.IdleTimeout.Duration, l.TunnelIdleTimeout.Duration, l.MaxTunnelDuration.Duration, string(guard.TunnelIdle), string(guard.TunnelMaxTime))
		case now := <-sample.C:
			s.stats.Sample(now)
		}
	}
}

// Serve may be called once. Bind everything before accepting any clients.
func (s *Server) Serve(ctx context.Context) (err error) {
	l := s.cfg.Log
	s.logs, err = accesslog.Open(accesslog.Options{
		Dir: l.Dir, Location: s.loc, BufferSize: l.BufferSize, HashChain: l.HashChain,
		RetentionDays: l.RetentionDays, Compress: l.Compress,
	})
	if err != nil {
		return err
	}
	defer func() {
		s.flushRefusals(time.Time{})
		err = errors.Join(err, s.logs.Close())
	}()
	var eps []endpoint
	li := s.cfg.Listen
	for name, addrs := range map[string][]string{"http": li.HTTP, "https": li.HTTPS, "http3": li.HTTP3, "socks5": li.SOCKS5, "socks5_tls": li.SOCKS5TLS} {
		for _, a := range addrs {
			ep, e := s.bind(name, a)
			if e != nil {
				for _, old := range eps {
					old.close()
				}
				return fmt.Errorf("%s %s: %w", name, a, e)
			}
			eps = append(eps, ep)
		}
	}
	s.pageListeners = listPageListeners(s.endpoints)
	run, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.workers.Go(func() { s.guard.Run(run) })
	s.workers.Go(func() { s.maintain(run) })
	failures := make(chan error, len(eps))
	for _, ep := range eps {
		s.workers.Go(func() { failures <- ep.serve() })
	}
	close(s.ready)
	select {
	case <-ctx.Done():
	case <-s.logs.Failed():
		s.grace = 0
	case err = <-failures:
	}
	s.blocked.sweep(time.Time{})
	drain, stop := context.WithTimeout(context.Background(), s.grace)
	defer stop()
	var shutting sync.WaitGroup
	for _, ep := range eps {
		shutting.Go(func() { _ = ep.shutdown(drain) })
	}
	done := make(chan struct{})
	go func() { shutting.Wait(); close(done) }()
	select {
	case <-done:
	case <-drain.Done():
	}
	// HTTP Shutdown doesn't own hijacked sockets or SOCKS clients.
	// A handler can close its socket just before it finalizes the log.
	// Let it unregister during the grace period before forcing SHUTDOWN.
	for (s.guard.GlobalConns() > 0 || s.active.Load() > 0) && drain.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	s.stopping.Store(true)
	s.stats.StopAll("SHUTDOWN")
	s.live.Range(func(_, v any) bool { v.(func())(); return true })
	for _, ep := range eps {
		ep.close()
	}
	cancel()
	shutting.Wait()
	s.workers.Wait()
	// A multiplexed handler may outlive the connection itself.
	for s.active.Load() > 0 {
		time.Sleep(time.Millisecond)
	}
	return errors.Join(err, s.guard.FlushBans(), s.guard.FlushConsents())
}
