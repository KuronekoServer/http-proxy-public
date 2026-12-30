// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"golang.org/x/net/http/httpguts"
)

func (s *Server) self(ci *connection, host string, port int) bool {
	if strings.EqualFold(host, normalizeHost(s.cfg.Server.VisibleHostname)) {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && (s.guard.IsSelf(a) || (a.Unmap() == ci.local.Addr() && port == int(ci.local.Port())))
}

func (s *Server) ownSite(ci *connection, host string, port int, absolute bool) bool {
	if !s.self(ci, host, port) {
		return false
	}
	if !absolute || port == int(ci.local.Port()) || strings.EqualFold(host, normalizeHost(s.cfg.Server.VisibleHostname)) {
		return true
	}
	return s.cfg.Consent.Enabled && (port == 80 || port == 443 || s.listenerPort("http", port) || s.listenerPort("https", port))
}

func (s *Server) loop(h http.Header) bool {
	for _, line := range h.Values("Via") {
		for item := range strings.SplitSeq(line, ",") {
			fields := strings.Fields(item)
			if len(fields) < 2 {
				continue
			}
			host, _, _ := splitTarget(fields[1], 80)
			if strings.EqualFold(host, normalizeHost(s.cfg.Server.VisibleHostname)) {
				return true
			}
		}
	}
	return false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	count := s.active.Add(1)
	defer s.active.Add(-1)
	if s.stopping.Load() {
		panic(http.ErrAbortHandler)
	}
	ci := r.Context().Value(connKey{}).(*connection)
	if ci.peer != nil && addr(ci.peer()) != ci.client {
		ci.close()
		panic(http.ErrAbortHandler)
	}
	connect := r.Method == http.MethodConnect
	upgrade := r.Header.Get("Upgrade") != ""
	u := *r.URL
	if !connect && r.ProtoMajor >= 2 {
		u.Host = r.Host
		u.Scheme = "http"
	}
	hostport := u.Host
	if hostport == "" || connect {
		hostport = r.Host
	}
	logURL := u
	logURL.User = nil
	logURL.Fragment = ""
	if s.cfg.Log.StripQuery {
		logURL.RawQuery = ""
		logURL.ForceQuery = false
	}
	target := logURL.String()
	if connect {
		target = hostport
	}
	defPort := 80
	if u.Scheme == "https" {
		defPort = 443
	}
	if connect {
		defPort = 0
	}
	host, port, err := splitTarget(hostport, defPort)
	own := !connect && s.ownSite(ci, host, port, u.IsAbs())
	consentPost := own && s.cfg.Consent.Enabled && r.Method == http.MethodPost && u.Path == "/consent"
	parent := r.Context()
	if consentPost && r.ProtoMajor == 1 {
		// A body read timeout cancels net/http's context. Keep the write
		// side available for the error page, still subject to session stop.
		parent = context.WithoutCancel(parent)
	}
	x := s.begin(parent, ci, r.Proto, r.Method, target, connect || upgrade)
	defer x.finish()
	if s.cfg.Log.LogUserAgent {
		x.record.UserAgent = r.UserAgent()
	}
	rc := http.NewResponseController(w)
	// Bound net/http's post-handler drain of incomplete request bodies.
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		defer func() {
			if r.Close && (x.record.Result == string(guard.ConsentDenied) || consentPost) {
				// net/http can hold an unread upload for another 500 ms
				// after FIN. A browser may already be reconnecting.
				_ = rc.SetReadDeadline(time.Now())
				if ci.release != nil {
					ci.release()
				}
				return
			}
			_ = rc.SetReadDeadline(time.Now().Add(s.cfg.Limits.HeaderTimeout.Duration))
		}()
	}
	defer onCancel(x.ctx, func() {
		if r.ProtoMajor == 1 {
			ci.close()
			return
		}
		now := time.Now()
		_ = rc.SetWriteDeadline(now)
		_ = rc.SetReadDeadline(now)
		_ = r.Body.Close()
	})()
	x.target(host, port)
	// Bound fan-out across multiplexed connections independently of socket count.
	if count > int64(s.cfg.Limits.MaxConnections) {
		x.reject(w, r, guard.ServerFull, nil)
		return
	}
	if reason := s.guard.AllowRequest(ci.client.Addr()); reason != guard.OK || ci.closing.Load() {
		if reason == guard.OK {
			reason = guard.ReqRateLimited
		}
		x.reject(w, r, reason, nil)
		return
	}
	if err != nil || host == "" || u.User != nil || u.Opaque != "" || strings.ContainsAny(host, "%/?#@ \t") {
		x.reject(w, r, guard.BadRequest, err)
		return
	}
	if s.loop(r.Header) {
		x.reject(w, r, guard.SelfDenied, nil)
		return
	}
	if own {
		if s.cfg.Consent.Enabled && u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
			x.reject(w, r, guard.BadRequest, nil)
			return
		}
		x.info(w, r)
		return
	}
	if connect {
		if (r.ProtoMajor == 1 && (r.ContentLength != 0 || len(r.TransferEncoding) != 0)) || r.Header.Get(":protocol") != "" || u.Path != "" {
			x.reject(w, r, guard.BadRequest, nil)
			return
		}
		x.connect(w, r)
		return
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		x.reject(w, r, guard.BadRequest, nil)
		return
	}
	if upgrade && (!httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") || r.ProtoMajor != 1 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Method != "GET" || r.ContentLength != 0) {
		x.reject(w, r, guard.MethodDenied, nil)
		return
	}
	if !x.consented(host, port) {
		x.reject(w, r, guard.ConsentDenied, nil)
		return
	}
	if reason := s.guard.CheckTarget(ci.client.Addr(), host, port, guard.KindHTTP, u.Path); reason != guard.OK {
		x.reject(w, r, reason, nil)
		return
	}
	// A browser may keep sending cached proxy credentials after consent.
	r.Header.Del("Proxy-Authorization")
	x.forward(w, r, &u, upgrade)
}

type streamWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (w streamWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = w.rc.Flush()
	}
	return n, err
}

// Consume any early tunnel bytes, then read the hijacked socket directly.
// Reading a FIN through net/http's request reader cancels the request context
// while the handler is still running, discarding the backend's final reply.
func tunnelInput(buffered *bufio.Reader, socket io.Reader) io.Reader {
	if n := buffered.Buffered(); n > 0 {
		return io.MultiReader(io.LimitReader(buffered, int64(n)), socket)
	}
	return socket
}

func (x *session) connect(w http.ResponseWriter, r *http.Request) {
	dst, err := x.tunnelTarget(guard.KindConnect)
	if err != nil {
		if x.ctx.Err() != nil {
			x.failure(guard.ClientClosed, x.ctx.Err())
			return
		}
		x.reject(w, r, reasonOf(err, guard.ConnectFailed), err)
		return
	}
	defer dst.Close()
	rc := http.NewResponseController(w)
	if r.ProtoMajor == 1 {
		c, rw, err := rc.Hijack()
		if err != nil {
			x.failure(guard.ClientClosed, err)
			return
		}
		defer c.Close()
		x.ci.retire()
		if _, err = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			x.failure(guard.ClientClosed, err)
			return
		}
		x.record.Status = 200
		x.relay(tunnelInput(rw.Reader, c), c, x.ci.close, dst)
		return
	}
	x.record.Status = 200
	w.WriteHeader(200)
	if err := rc.Flush(); err != nil {
		x.failure(guard.ClientClosed, err)
		return
	}
	x.relay(r.Body, streamWriter{w, rc}, func() { _ = r.Body.Close() }, dst)
}

type uploadBody struct {
	io.ReadCloser
	x *session
}

type clientReadError struct{ error }

func (b uploadBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = clientReadError{err}
	}
	if n > 0 {
		if l := b.x.limiter; l != nil {
			if e := l.WaitN(b.x.ctx, n); e != nil {
				return 0, e
			}
		}
		b.x.active.Up.Add(int64(n))
		b.x.server.stats.BytesUp.Add(int64(n))
	}
	return n, err
}

// ReverseProxy collapses body copy errors into http.ErrAbortHandler (or
// returns without panicking outside net/http). Record the failing endpoint
// while the original error and request context are still available.
type forwardBody struct {
	io.ReadCloser
	x *session
}

func (b forwardBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		if b.x.ctx.Err() != nil || errors.Is(err, context.Canceled) {
			b.x.failure(guard.ClientClosed, err)
		} else {
			b.x.failure(guard.UpstreamError, err)
		}
	}
	return n, err
}

type forwardWriter struct {
	http.ResponseWriter
	x *session
}

func (w forwardWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w forwardWriter) WriteHeader(code int) {
	if w.x.server.cfg.Server.SuppressVersion {
		w.Header().Del("Server")
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w forwardWriter) Write(b []byte) (int, error) {
	n, err := (meteredWriter{w.x, w.ResponseWriter, &w.x.active.Down, &w.x.server.stats.BytesDown}).Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.x.failure(guard.ClientClosed, err)
	}
	return n, err
}

func (x *session) forward(w http.ResponseWriter, r *http.Request, u *url.URL, upgrade bool) {
	s := x.server
	tr := x.ci.upstream(s.transportTemplate)
	if tr == nil {
		x.failure(guard.ClientClosed, nil)
		panic(http.ErrAbortHandler)
	}
	// A multiplexed handler can race connection teardown before RoundTrip.
	defer func() {
		if x.ci.closing.Load() {
			tr.CloseIdleConnections()
		}
	}()
	cfg := s.cfg.Server
	upstream, cancel := context.WithCancel(x.ctx)
	defer cancel()
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		x.connected(i.Conn)
		if i.Reused && !s.guard.AllowReuse(addr(i.Conn.RemoteAddr()).Addr()) {
			// No other stream can own this HTTP/1 upstream socket.
			x.record.Result = string(guard.DestRateLimited)
			cancel()
			_ = i.Conn.Close()
		}
	}}
	r = r.WithContext(httptrace.WithClientTrace(upstream, trace))
	r.URL = u
	if r.ContentLength != 0 {
		r.Body = uploadBody{r.Body, x}
	}
	via := strings.TrimPrefix(r.Proto, "HTTP/") + " " + cfg.VisibleHostname
	var switched bool
	rp := httputil.ReverseProxy{Transport: tr, BufferPool: buffers{},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Host = pr.Out.URL.Host
			pr.Out.Trailer = nil
			h := pr.Out.Header
			h.Del("X-Real-IP")
			if cfg.Via {
				h.Add("Via", via)
			}
			switch cfg.ForwardedFor {
			case "on", "off":
				client := x.record.ClientIP
				if cfg.ForwardedFor == "off" {
					client = "unknown"
				}
				if prev := pr.In.Header.Values("X-Forwarded-For"); len(prev) > 0 {
					client = strings.Join(prev, ", ") + ", " + client
				}
				h.Set("X-Forwarded-For", client)
			case "transparent":
				for _, v := range pr.In.Header.Values("X-Forwarded-For") {
					h.Add("X-Forwarded-For", v)
				}
			}
		},
		ModifyResponse: func(res *http.Response) error {
			if cfg.SuppressVersion {
				res.Header.Del("Server")
				delete(res.Trailer, "Server")
			}
			if cfg.Via {
				res.Header.Add("Via", strings.TrimPrefix(res.Proto, "HTTP/")+" "+cfg.VisibleHostname)
			}
			if res.StatusCode == http.StatusSwitchingProtocols {
				back, ok := res.Body.(io.ReadWriteCloser)
				if !upgrade || !ok || !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") {
					return errors.New("invalid upgrade")
				}
				c, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return err
				}
				defer c.Close()
				x.ci.retire()
				switched = true
				x.record.Status = 101
				headers := *res
				headers.Body = nil
				err = headers.Write(rw)
				if err == nil {
					err = rw.Flush()
				}
				if err != nil {
					x.failure(guard.ClientClosed, err)
				} else {
					x.relay(tunnelInput(rw.Reader, c), c, x.ci.close, back)
				}
				return errSwitched
			}
			x.record.Status = res.StatusCode
			res.Body = forwardBody{res.Body, x}
			return nil
		},
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			if switched {
				return
			}
			reason := reasonOf(err, guard.UpstreamError)
			if x.record.Result == string(guard.DestRateLimited) {
				reason = guard.DestRateLimited
			}
			var readErr clientReadError
			if reason != guard.DestRateLimited && (x.ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.As(err, &readErr)) {
				x.failure(guard.ClientClosed, err)
				return
			}
			x.reject(w, r, reason, err)
		},
	}
	rp.ServeHTTP(forwardWriter{w, x}, r)
	if cfg.SuppressVersion && !switched {
		w.Header().Del("Server")
		w.Header().Del(http.TrailerPrefix + "Server")
	}
}

// Returning an error after relaying the upgrade transfers body cleanup to ReverseProxy.
var errSwitched = errors.New("upgrade handled")
