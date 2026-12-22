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
			s.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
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
