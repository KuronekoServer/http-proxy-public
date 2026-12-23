// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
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
)

func TestUpstreamIsolation(t *testing.T) {
	closed := make(chan string, 4)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.RemoteAddr)
	}))
	up.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- c.RemoteAddr().String()
		}
	}
	up.Start()
	defer up.Close()
	s, stop := start(t, testConfig(t, int(addr(up.Listener.Addr()).Port())))
	get := func(c net.Conn) string {
		t.Helper()
		_, err := fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\n\r\n", up.URL, up.Listener.Addr())
		check(t, err)
		r := readResponse(t, bufio.NewReader(c), 200)
		if r.Header.Get("X-Robots-Tag") != "" {
			t.Fatal("proxy added robots header to forwarded response")
		}
		return body(t, r)
	}
	a, b := dial(t, s, "http"), dial(t, s, "http")
	first := get(a)
	if get(a) != first {
		t.Fatal("idle connection not reused")
	}
	second := get(b)
	if second == first {
		t.Fatal("origin connection shared across clients")
	}
	expectClosed := func(want string) {
		t.Helper()
		select {
		case got := <-closed:
			if got != want {
				t.Fatalf("closed %s, want %s", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("origin %s still open", want)
		}
	}
	check(t, a.Close())
	expectClosed(first)
	stop()
	expectClosed(second)
}

func TestIgnoredGETBodyIsolated(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				for {
					r, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					// This origin deliberately reads only headers.
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(r.Method), r.Method)
				}
			}()
		}
	}()
	s, _ := start(t, testConfig(t, int(addr(ln.Addr()).Port())))
	for _, payload := range []string{"unread", ""} {
		c := dial(t, s, "http")
		_, err := fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", ln.Addr(), ln.Addr(), len(payload), payload)
		check(t, err)
		if method := body(t, readResponse(t, bufio.NewReader(c), 200)); method != "GET" {
			t.Fatalf("origin read %q for a fresh client", method)
		}
	}
}

func TestReceiveAndIdleLimits(t *testing.T) {
	cfg := testConfig(t)
	for _, idle := range []time.Duration{time.Second, time.Minute} {
		cfg.Limits.IdleTimeout.Duration = idle
		s, err := newServer(cfg, nil)
		check(t, err)
		ci := new(connection)
		tr := ci.upstream(s.transportTemplate)
		if tr.MaxIdleConns != 4 || tr.MaxIdleConnsPerHost != 2 || tr.IdleConnTimeout != min(idle, 30*time.Second) {
			t.Fatal("idle limits")
		}
		ci.retire()
		if ci.upstream(s.transportTemplate) != nil {
			t.Fatal("reopened retired connection")
		}
	}
	h, q := http2Config(cfg.Limits), quicConfig(cfg.Limits)
	if h.MaxReceiveBufferPerConnection != 512<<10 || h.MaxReceiveBufferPerStream != 256<<10 || h.MaxReadFrameSize != 16<<10 ||
		q.InitialStreamReceiveWindow != 256<<10 || q.InitialConnectionReceiveWindow != 512<<10 ||
		q.MaxStreamReceiveWindow != 512<<10 || q.MaxConnectionReceiveWindow != 1<<20 {
		t.Fatal("unexpected receive windows")
	}
}

func TestRelayBufferGrowth(t *testing.T) {
	dst := echo(t)
	s, _ := start(t, testConfig(t, int(dst.Port())))
	c := dial(t, s, "http")
	br := bufio.NewReader(c)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dst, dst)
	readResponse(t, br, 200)
	data := strings.Repeat("0123456789", 8192)
	_, err := io.WriteString(c, data)
	check(t, err)
	expect(t, br, data)
}

func TestLogQuotaDenials(t *testing.T) {
	for lang, want := range map[string]string{"ja": "本日分のアクセスログ", "en": "daily access log limit"} {
		t.Run(lang, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.AutoBan.Violations = 1
			cfg.Limits.PerIPLogPerDay = 1
			cfg.Listen.SOCKS5 = cfg.Listen.HTTP
			s, stop := start(t, cfg)
			socks := dial(t, s, "socks5")
			socks.Write([]byte{5, 1, 0})
			expect(t, socks, "\x05\x00")
			c := dial(t, s, "http")
			br := bufio.NewReader(c)
			for _, code := range []int{200, 429} {
				fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: proxy.example.com\r\nAccept-Language: %s\r\n\r\n", lang)
				r := readResponse(t, br, code)
				html := body(t, r)
				if code == 429 && (!r.Close || !strings.Contains(html, want) || !strings.Contains(r.Header.Get("Proxy-Status"), string(guard.LogQuota))) {
					t.Fatal(r.Header, html)
				}
			}
			socks.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
			expect(t, socks, "\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
			var last int
			for range 4 {
				c := dial(t, s, "http")
				last = int(addr(c.LocalAddr()).Port())
				if _, err := c.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("new connection not refused", err)
				}
			}
			stop()
			if len(s.guard.Bans()) != 0 || s.stats.Snapshot().Denied[string(guard.LogQuota)] != 6 {
				t.Fatal("denial accounting")
			}
			var rows []accesslog.Record
			check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{Result: string(guard.LogQuota)}, func(r *accesslog.Record, _ []byte) bool {
				rows = append(rows, *r)
				return true
			}))
			if len(rows) != 4 || rows[3].Repeat != 3 || rows[3].ClientPort != last || rows[3].Method != "ACCEPT" {
				t.Fatalf("quota records: %+v", rows)
			}
		})
	}
}

func TestRefusalWindows(t *testing.T) {
	cfg := testConfig(t)
	s, err := newServer(cfg, nil)
	check(t, err)
	s.logs, err = accesslog.Open(accesslog.Options{Dir: cfg.Log.Dir, Location: s.loc, BufferSize: 4, HashChain: true})
	check(t, err)
	now := time.Now().Truncate(time.Millisecond)
	local := netip.MustParseAddrPort("[::1]:8080")
	remote := netip.MustParseAddrPort("[::1]:1234")
	for i, offset := range []int{0, 10, 59} {
		s.refuse("http", guard.Banned, netip.AddrPortFrom(remote.Addr(), uint16(1234+i)), local, now.Add(time.Duration(offset)*time.Second))
	}
	s.refuse("http", guard.ClientDenied, remote, local, now)
	s.refuse("https", guard.Banned, remote, local, now)
	s.flushRefusals(now.Add(59 * time.Second))
	if len(s.refusals.windows) != 3 {
		t.Fatal("keys merged or flushed early")
	}
	s.flushRefusals(now.Add(time.Minute))
	if len(s.refusals.windows) != 0 {
		t.Fatal("window did not expire")
	}
	s.refuse("http", guard.Banned, remote, local, now.Add(time.Minute))
	for i := range maxRefusalKeys - 1 {
		k := refusalKey{netip.AddrFrom4([4]byte{127, 0, byte(i >> 8), byte(i)}), "http", guard.Banned}
		s.refusals.windows[k] = &refusal{until: now.Add(time.Minute)}
	}
	for i := range 5 {
		a := netip.AddrFrom4([4]byte{127, 1, 0, byte(i)})
		s.refuse("http", guard.Banned, netip.AddrPortFrom(a, 1234), local, now.Add(time.Minute))
	}
	if len(s.refusals.windows) != maxRefusalKeys+1 {
		t.Fatal("unbounded overflow")
	}
	s.flushRefusals(time.Time{})
	check(t, s.logs.Close())
	var rows []accesslog.Record
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool { rows = append(rows, *r); return true }))
	if len(rows) != 6 || rows[0].Repeat != 0 || rows[3].Repeat != 2 || rows[3].ClientPort != 1236 ||
		rows[3].Start != now.Add(10*time.Second).In(s.loc).Format(accesslog.TimeLayout) || rows[3].DurationMs != 49000 ||
		rows[4].Repeat != 0 || rows[5].Repeat != 5 || rows[5].ClientIP != "" {
		t.Fatalf("%+v", rows)
	}
}

func TestSessionTargetBound(t *testing.T) {
	s, err := newServer(testConfig(t), nil)
	check(t, err)
	ci := &connection{client: netip.MustParseAddrPort("127.0.0.1:1234")}
	x := s.begin(t.Context(), ci, "HTTP/1.1", "GET", strings.Repeat("a", 32768), false)
	defer x.cancel()
	defer s.stats.Unregister(x.active)
	target := s.Dashboard().Stats.Sessions(1)[0].Target
	if len(target) > 1024 || !strings.HasSuffix(target, "...[truncated 32768 bytes]") {
		t.Fatal(target)
	}
}
