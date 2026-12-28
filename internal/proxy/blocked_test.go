// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

func clientTLS(t *testing.T, c net.Conn) net.Conn {
	t.Helper()
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	check(t, tc.Handshake())
	if got := tc.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN = %q", got)
	}
	return tc
}

func TestBlockedPage(t *testing.T) {
	for _, listener := range []string{"http", "https"} {
		for _, method := range []string{"GET", "CONNECT"} {
			t.Run(listener+"/"+method, func(t *testing.T) {
				cfg := testConfig(t)
				cfg.Server.ServiceName = "Proxy <East> & West"
				cfg.Server.Timezone = "Asia/Tokyo"
				setCert(t, cfg)
				cfg.Listen.HTTPS = cfg.Listen.HTTP
				lang, target := "ja", "/?lang=en"
				reason := guard.ClientDenied
				if method == "GET" {
					cfg.ACL.DenyClientCIDRs = []string{"127.0.0.0/8"}
				} else {
					lang, target, reason = "en", "other.example:443", guard.Banned
				}
				s, stop := start(t, cfg)
				var expires time.Time
				if reason == guard.Banned {
					s.guard.Ban(netip.MustParsePrefix("127.0.0.1/32"), time.Minute, "auto: SCAN", "auto")
					expires = s.guard.Ban(netip.MustParsePrefix("127.0.0.0/8"), time.Hour, "private <script> note", "manual").Expires
				}
				c := dial(t, s, listener)
				if listener == "https" {
					c = clientTLS(t, c)
				}
				_, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: proxy.example.com\r\nAccept-Language: %s\r\n\r\nGET / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n", method, target, lang)
				check(t, err)
				br := bufio.NewReader(c)
				res := readResponse(t, br, 403)
				html := body(t, res)
				assertPageHeaders(t, res.Header, lang)
				if !strings.Contains(res.Header.Get("Proxy-Status"), string(reason)) {
					t.Fatal(res.Header)
				}
				assertPageCSP(t, res.Header, html)
				assertPageText(t, html, []string{"Proxy &lt;East&gt; &amp; West", "127.0.0.1", "mailto:abuse@example.com", string(reason)},
					[]string{"127.0.0.0/8", "/32", "private", "<script>", "other.example", "SCAN", "<footer>"})
				retry := res.Header.Get("Retry-After")
				if expires.IsZero() {
					assertPageText(t, html, []string{"この IP アドレス", "運営者", "期限なし", "共有", "誤って"}, nil)
					if retry != "" {
						t.Fatal(retry)
					}
				} else {
					assertPageText(t, html, []string{"blocked from using this proxy", "Blocked by the operator", "share this IP", "mistake",
						expires.In(s.loc).Format("2006-01-02 15:04:05 MST")}, nil)
					if retry != expires.UTC().Format(http.TimeFormat) {
						t.Fatal(retry)
					}
				}
				if _, err := br.ReadByte(); !res.Close || err != io.EOF {
					t.Fatal("expected only one response", err)
				}
				stop()
				snap := s.stats.Snapshot()
				if s.guard.GlobalConns() != 0 || snap.Requests != 0 || snap.Denied[string(reason)] != 1 {
					t.Fatal("incorrect refusal accounting", snap)
				}
			})
		}
	}
}

func TestBlockedPageBounds(t *testing.T) {
	var p blockedPages
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	key := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)}) }
	now := time.Now()
	for i := range maxBlockedPages {
		if !p.acquire(key(i), c, now) {
			t.Fatal(i)
		}
	}
	if p.acquire(key(maxBlockedPages), c, now) {
		t.Fatal("global cap")
	}
	p.release(key(0))
	if p.acquire(key(0), c, now.Add(blockedInterval-1)) || p.acquire(key(1), c, now.Add(blockedInterval)) {
		t.Fatal("interval or concurrent request for one key")
	}
	for i := maxBlockedPages; i < maxRefusalKeys; i++ {
		if !p.acquire(key(i), c, now) {
			t.Fatal(i)
		}
		p.release(key(i))
	}
	if p.acquire(key(maxRefusalKeys), c, now) {
		t.Fatal("unbounded table")
	}
	p.sweep(now.Add(blockedInterval))
	if len(p.clients) != maxBlockedPages-1 || !p.acquire(key(0), c, now.Add(blockedInterval)) {
		t.Fatal("incorrect expiry")
	}
}

func TestBlockedSlowClient(t *testing.T) {
	cfg := testConfig(t)
	cfg.Limits.MaxConnections = 1
	s, stop := start(t, cfg)
	prefix := netip.MustParsePrefix("127.0.0.1/32")
	s.guard.Ban(prefix, 0, "note", "manual")
	slow := dial(t, s, "http")
	_, err := io.WriteString(slow, "GET / HT")
	check(t, err)
	next := dial(t, s, "http")
	check(t, next.SetDeadline(time.Now().Add(time.Second)))
	if _, err := next.Read(make([]byte, 1)); err != io.EOF || s.guard.GlobalConns() != 0 {
		t.Fatal("accept stalled or used a slot", err)
	}
	s.guard.Unban(prefix)
	_, html := requestPage(t, s, "/", "en", 200)
	assertPageText(t, html, []string{"Public proxy"}, nil)
	stop()
	if _, err := slow.Read(make([]byte, 1)); err == nil || isTimeout(err) || s.blocked.active != 0 || s.guard.GlobalConns() != 0 {
		t.Fatal("shutdown left a reader or slot", err)
	}
}

func TestBlockedInput(t *testing.T) {
	for _, name := range []string{"body", "oversize", "handshake"} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.ACL.DenyClientCIDRs = []string{"127.0.0.1"}
			listener := "http"
			if name == "handshake" {
				setCert(t, cfg)
				cfg.Listen.HTTPS = cfg.Listen.HTTP
				cfg.Limits.HeaderTimeout.Duration = 100 * time.Millisecond
				listener = "https"
			}
			s, _ := start(t, cfg)
			c := dial(t, s, listener)
			check(t, c.SetDeadline(time.Now().Add(time.Second)))
			switch name {
			case "body":
				_, err := io.WriteString(c, "POST / HTTP/1.1\r\nHost: example.org\r\nExpect: 100-continue\r\nContent-Length: 500\r\n\r\n")
				check(t, err)
				body(t, readResponse(t, bufio.NewReader(c), 403))
			case "oversize":
				_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: example.org\r\nX-Test: %s\r\n\r\n", strings.Repeat("x", 8192))
			}
			if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
				t.Fatal("expected prompt close", err)
			}
		})
	}
}
