// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

func checkAutoBan(t *testing.T, s *Server, reason string) {
	t.Helper()
	bans := s.guard.Bans()
	if len(bans) != 1 || bans[0].Reason != "auto: "+reason || bans[0].Prefix.String() != "127.0.0.1/32" {
		t.Fatal(bans)
	}
}

func TestAutoBanLogin(t *testing.T) {
	var seen atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		w.WriteHeader(204)
	})
	first, second := httptest.NewServer(handler), httptest.NewServer(handler)
	defer first.Close()
	defer second.Close()
	cfg := testConfig(t, int(addr(first.Listener.Addr()).Port()), int(addr(second.Listener.Addr()).Port()))
	cfg.AutoBan.LoginPaths = []string{"wp-login.php", "xmlrpc.php"}
	cfg.AutoBan.LoginAttempts = 3
	s, _ := start(t, cfg)
	c := dial(t, s, "http")
	br := bufio.NewReader(c)
	for _, tc := range []struct {
		method, url string
		status      int
	}{
		{"GET", first.URL + "/not-wp-login.php", 204},
		{"GET", first.URL + "/wp-login.php/", 204},
		{"GET", first.URL + "/?next=/wp-login.php", 204},
		{"GET", first.URL + "/blog/WP-LOGIN.PHP?x", 204},
		{"POST", first.URL + "/xmlrpc.php", 204},
		{"PUT", second.URL + "/wp-login.php", 403},
	} {
		_, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n", tc.method, tc.url)
		check(t, err)
		body(t, readResponse(t, br, tc.status))
	}
	if seen.Load() != 5 {
		t.Fatal("forwarded threshold request", seen.Load())
	}
	checkAutoBan(t, s, "LOGIN_ATTEMPTS")
}

func TestAutoBanLoginAbsoluteHTTPS(t *testing.T) {
	var seen atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		w.WriteHeader(204)
	}))
	defer up.Close()
	cfg := testConfig(t, int(addr(up.Listener.Addr()).Port()))
	cfg.AutoBan.LoginPaths = []string{"login"}
	cfg.AutoBan.LoginAttempts = 2
	s, err := newServer(cfg, nil)
	check(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	s.transportTemplate.TLSClientConfig = &tls.Config{RootCAs: roots}
	startServer(t, s)
	requestPage(t, s, up.URL+"/admin/LOGIN", "en", 204)
	h, html := requestPage(t, s, up.URL+"/login?x", "en", 403)
	assertPageText(t, html, []string{"Repeated login attempts", "DENIED_BANNED"}, []string{"LOGIN_ATTEMPTS", "/login"})
	if h.Get("Retry-After") == "" || seen.Load() != 1 {
		t.Fatal(h, seen.Load())
	}
	checkAutoBan(t, s, "LOGIN_ATTEMPTS")
}

func TestAutoBanTunnels(t *testing.T) {
	for _, last := range []string{"CONNECT", "SOCKS5"} {
		t.Run(last, func(t *testing.T) {
			dst := echo(t)
			cfg := testConfig(t, int(dst.Port()))
			cfg.Listen.SOCKS5 = cfg.Listen.HTTP
			cfg.AutoBan.DestAttempts = 3
			s, _ := start(t, cfg)
			connect := func(code int) {
				t.Helper()
				c := dial(t, s, "http")
				defer c.Close()
				_, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dst, dst)
				check(t, err)
				r := readResponse(t, bufio.NewReader(c), code)
				if code == 403 {
					assertPageText(t, body(t, r), []string{"DENIED_BANNED", "同じ宛先へのアクセスの集中"}, []string{"DEST_ATTEMPTS"})
				}
			}
			socks := func(code byte) {
				t.Helper()
				c := dial(t, s, "socks5")
				defer c.Close()
				_, err := c.Write([]byte{5, 1, 0})
				check(t, err)
				expect(t, c, "\x05\x00")
				_, err = c.Write(binary.BigEndian.AppendUint16([]byte{5, 1, 0, 1, 127, 0, 0, 1}, dst.Port()))
				check(t, err)
				expect(t, c, string([]byte{5, code}))
			}
			connect(200)
			socks(0)
			if last == "CONNECT" {
				connect(403)
			} else {
				socks(2)
			}
			checkAutoBan(t, s, "DEST_ATTEMPTS")
		})
	}
}

func TestAutoBanDenials(t *testing.T) {
	for _, trap := range []bool{true, false} {
		cfg := testConfig(t, 80)
		cfg.AutoBan.ScanFailures = 2
		cfg.ACL.DenyPrivateDestinations = true
		cfg.AutoBan.TrapDomains = []string{"*.trap.example"}
		cfg.ACL.DenyDomains = []string{"trap.example"}
		if trap {
			cfg.AutoBan.Violations = 1
		}
		s, _ := start(t, cfg)
		deny := func(url string, reason guard.Reason) {
			t.Helper()
			h, html := requestPage(t, s, url, "en", 403)
			if !strings.Contains(h.Get("Proxy-Status"), string(reason)) {
				t.Fatal(h)
			}
			if trap {
				assertPageText(t, html, []string{"Connection to a prohibited site"}, []string{"trap.example", "TRAP_DOMAIN"})
			} else if reason == guard.DestIPDenied {
				assertPageText(t, html, []string{"Failed connections to many destinations"}, []string{"SCAN"})
			}
		}
		if trap {
			deny("http://x.trap.example/", guard.DomainDenied)
			checkAutoBan(t, s, "TRAP_DOMAIN")
		} else {
			deny("http://a.example:25/", guard.PortDenied)
			deny("http://A.example.:25/", guard.PortDenied)
			deny("http://192.0.2.1/", guard.DestIPDenied)
			checkAutoBan(t, s, "SCAN")
		}
	}
}

func TestAutoBanScanReasons(t *testing.T) {
	cfg := testConfig(t, 80)
	cfg.AutoBan.ScanFailures = 5
	s, err := newServer(cfg, nil)
	check(t, err)
	ci := &connection{client: netip.MustParseAddrPort("127.0.0.1:1234")}
	x := s.begin(t.Context(), ci, "HTTP/1.1", "GET", "", false)
	defer s.stats.Unregister(x.active)
	defer x.cancel()
	for i, r := range []guard.Reason{guard.ClientClosed, guard.DestBusy, guard.DestRateLimited, guard.UpstreamError,
		guard.SelfDenied, guard.DomainDenied, guard.DNSFailure, guard.ConnectFailed, guard.ConnectTimeout, guard.PortDenied} {
		x.target("a.example", i+1)
		x.failure(r, nil)
	}
	x.target("b.example", 80)
	x.failure(guard.ConnectFailed, context.Canceled)
	if len(s.guard.Bans()) != 0 {
		t.Fatal("unexpected failure counted")
	}
	x.failure(guard.DestIPDenied, nil)
	checkAutoBan(t, s, "SCAN")
}

func TestAutoBanCanceledDial(t *testing.T) {
	cfg := testConfig(t, 443)
	cfg.AutoBan.ScanFailures = 1
	s, err := newServer(cfg, nil)
	check(t, err)
	ci := &connection{client: netip.MustParseAddrPort("127.0.0.1:1234")}
	x := s.begin(t.Context(), ci, "SOCKS5", "CONNECT", "", true)
	defer s.stats.Unregister(x.active)
	x.target("a.example", 443)
	x.cancel()
	x.failure(guard.ConnectFailed, context.DeadlineExceeded)
	if len(s.guard.Bans()) != 0 {
		t.Fatal("canceled dial counted")
	}
}
