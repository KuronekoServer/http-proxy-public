// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/quic-go/quic-go/http3"
)

func TestHTTPSAbsoluteAndHeaderPolicy(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s", r.Header.Get("Via"), r.Header.Get("X-Forwarded-For"))
	}))
	defer up.Close()
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	for policy, want := range map[string]string{"on": "prior, 127.0.0.1", "off": "prior, unknown", "delete": "", "transparent": "prior"} {
		t.Run(policy, func(t *testing.T) {
			cfg := testConfig(t, int(addr(up.Listener.Addr()).Port()))
			cfg.Server.Via = false
			cfg.Server.ForwardedFor = policy
			s, err := newServer(cfg, nil)
			check(t, err)
			s.transportTemplate.TLSClientConfig = &tls.Config{RootCAs: roots}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()
			select {
			case <-s.ready:
			case err := <-done:
				t.Fatal(err)
			}
			c := dial(t, s, "http")
			fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\nX-Forwarded-For: prior\r\n\r\n", up.URL, up.Listener.Addr())
			if got := body(t, readResponse(t, bufio.NewReader(c), 200)); got != "|"+want {
				t.Error(got)
			}
			c.Close()
			cancel()
			check(t, <-done)
		})
	}
}

type reconnectOnClose struct {
	net.Conn
	reconnect func()
}

func (c reconnectOnClose) Close() error {
	err := c.Conn.Close()
	// The peer can see EOF and reconnect before Close returns.
	c.reconnect()
	return err
}

func TestTrackedConnImmediateReconnect(t *testing.T) {
	cfg := testConfig(t, 80)
	cfg.Limits.PerIPMaxConnections = 1
	g, err := guard.New(cfg, nil)
	check(t, err)
	ip := netip.MustParseAddr("127.0.0.1")
	release, reason := g.AdmitConn(ip)
	if reason != guard.OK {
		t.Fatal(reason)
	}
	server, peer := net.Pipe()
	defer peer.Close()
	c := trackedConn{release: release, Conn: reconnectOnClose{server, func() {
		next, reason := g.AdmitConn(ip)
		if reason != guard.OK {
			t.Fatalf("reconnect after close: %s", reason)
		}
		next()
	}}}
	check(t, c.Close())
}

func TestAcceptRejectionLog(t *testing.T) {
	cfg := testConfig(t, 80)
	s, stop := start(t, cfg)
	s.guard.Ban(netip.MustParsePrefix("127.0.0.1/32"), time.Minute, "test", "manual")
	c := dial(t, s, "http")
	_, err := fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n")
	check(t, err)
	br := bufio.NewReader(c)
	body(t, readResponse(t, br, 403))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("expected EOF after refusal, got %v", err)
	}
	stop()
	n := 0
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		n++
		if r.Method != "ACCEPT" || r.Result != string(guard.Banned) || r.Listener != "http" || r.ConnID == "" ||
			fmt.Sprintf("%s:%d", r.ClientIP, r.ClientPort) != c.LocalAddr().String() ||
			fmt.Sprintf("%s:%d", r.LocalIP, r.LocalPort) != c.RemoteAddr().String() ||
			r.OutIP != "" || r.OutPort != 0 || r.Status != 0 || r.Proto != "" {
			t.Errorf("unexpected rejection: %+v", r)
		}
		return true
	}))
	if n != 1 || s.Dashboard().Stats.Snapshot().Requests != 0 {
		t.Fatalf("expected one rejection and zero requests, got %d records", n)
	}
}

func TestKeepAliveLimit(t *testing.T) {
	for _, which := range []string{"client", "dest"} {
		t.Run(which, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
			defer up.Close()
			cfg := testConfig(t, int(addr(up.Listener.Addr()).Port()))
			status := 429
			if which == "client" {
				cfg.Limits.PerIPRequestRate = 0.01
				cfg.Limits.PerIPRequestBurst = 1
			} else {
				cfg.Limits.PerDestConnRate = 0.01
				cfg.Limits.PerDestConnBurst = 1
				status = 503
			}
			s, _ := start(t, cfg)
			c := dial(t, s, "http")
			b := bufio.NewReader(c)
			for _, want := range []int{200, status} {
				fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\n\r\n", up.URL, up.Listener.Addr())
				r := readResponse(t, b, want)
				body(t, r)
				if want == 429 && !r.Close {
					t.Fatal("rate limit should close connection")
				}
			}
		})
	}
}

func TestConnectFinalReplyAfterClientFIN(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	defer ln.Close()
	go func() {
		up, err := ln.Accept()
		if err != nil {
			return
		}
		defer up.Close()
		up.SetDeadline(time.Now().Add(3 * time.Second))
		data, err := io.ReadAll(up)
		if err == nil && string(data) == "early and late" {
			io.WriteString(up, "final reply")
		}
	}()
	dst := ln.Addr()
	cfg := testConfig(t, int(addr(dst).Port()))
	s, stop := start(t, cfg)
	c := dial(t, s, "http").(*net.TCPConn)
	br := bufio.NewReader(c)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nearly", dst, dst)
	readResponse(t, br, 200)
	_, err = io.WriteString(c, " and late")
	check(t, err)
	check(t, c.CloseWrite())
	expect(t, br, "final reply")
	stop()
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		if r.Result != "OK" || r.BytesDown != 11 {
			t.Errorf("unexpected CONNECT log: %+v", r)
		}
		return true
	}))
}

func TestShutdownAndIdle(t *testing.T) {
	dst := echo(t)
	for _, reason := range []string{"SHUTDOWN", string(guard.TunnelIdle), string(guard.TunnelMaxTime)} {
		t.Run(reason, func(t *testing.T) {
			cfg := testConfig(t, int(dst.Port()))
			if reason == string(guard.TunnelIdle) {
				cfg.Limits.TunnelIdleTimeout.Duration = 100 * time.Millisecond
			}
			if reason == string(guard.TunnelMaxTime) {
				cfg.Limits.MaxTunnelDuration.Duration = 100 * time.Millisecond
			}
			s, stop := start(t, cfg)
			c := dial(t, s, "http")
			b := bufio.NewReader(c)
			fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dst, dst)
			readResponse(t, b, 200)
			if reason == "SHUTDOWN" {
				stop()
			}
			if _, err := b.ReadByte(); err == nil || isTimeout(err) {
				t.Fatal("not stopped", err)
			}
			stop()
			var logs bytes.Buffer
			check(t, accesslog.Export(cfg.Log.Dir, accesslog.Query{Result: reason}, &logs, "jsonl"))
			if !strings.Contains(logs.String(), reason) || s.guard.GlobalConns() != 0 {
				t.Error(logs.String(), s.guard.GlobalConns())
			}
		})
	}
}

func TestStreamStop(t *testing.T) {
	dst := echo(t)
	cfg := testConfig(t, int(dst.Port()))
	setCert(t, cfg)
	cfg.Listen.HTTPS = cfg.Listen.HTTP
	cfg.Listen.HTTP3 = cfg.Listen.HTTP
	s, _ := start(t, cfg)
	for _, name := range []string{"https", "http3"} {
		t.Run(name, func(t *testing.T) {
			tc := &tls.Config{InsecureSkipVerify: true}
			var tr http.RoundTripper
			if name == "https" {
				h := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}
				defer h.CloseIdleConnections()
				tr = h
			} else {
				h := &http3.Transport{TLSClientConfig: tc}
				defer h.Close()
				tr = h
			}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			pr, pw := io.Pipe()
			defer pw.Close()
			req, err := http.NewRequestWithContext(ctx, "CONNECT", "https://"+s.endpoints[name][0], pr)
			check(t, err)
			req.Host = dst.String()
			res, err := tr.RoundTrip(req)
			check(t, err)
			defer res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatal(res.Status)
			}
			var id string
			for _, a := range s.stats.Sessions(0) {
				if a.Listener == name {
					id = a.ID
				}
			}
			if id == "" {
				t.Fatal("missing session")
			}
			s.stats.Session(id).Stop(string(guard.Killed))
			_, _ = io.ReadAll(res.Body)
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			for range 100 {
				if s.stats.Session(id) == nil {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Fatal("session still registered")
		})
	}
}

func TestMixedDNSDenied(t *testing.T) {
	target := echo(t)
	cfg := testConfig(t, int(target.Port()))
	cfg.ACL.DenyDestCIDRs = []string{"10.0.0.0/8"}
	s, err := newServer(cfg, nil)
	check(t, err)
	// Seed all shards to avoid external DNS and detect partial acceptance.
	for _, cache := range s.dialer.dns {
		cache.m["mixed.example."] = &dnsEntry{expires: time.Now().Add(time.Minute), addrs: []netip.Addr{target.Addr(), netip.MustParseAddr("10.0.0.1")}}
	}
	c, err := s.dialer.Dial(t.Context(), "mixed.example", int(target.Port()))
	if c != nil {
		c.Close()
		t.Fatal("dialed before checking all DNS answers")
	}
	if reasonOf(err, guard.OK) != guard.DestIPDenied {
		t.Fatal(err)
	}
}
