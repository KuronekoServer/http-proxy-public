// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/quic-go/quic-go/http3"
)

func TestConnectDialFailure(t *testing.T) {
	s, err := newServer(testConfig(t, 443), nil)
	check(t, err)
	for _, tc := range []struct {
		err    error
		status int
		reason guard.Reason
	}{
		{syscall.ECONNREFUSED, 502, guard.ConnectFailed},
		{context.DeadlineExceeded, 504, guard.ConnectTimeout},
	} {
		t.Run(string(tc.reason), func(t *testing.T) {
			// Fail locally before opening a connection.
			s.dialer.nd.Control = func(string, string, syscall.RawConn) error { return tc.err }
			ci := &connection{client: netip.MustParseAddrPort("127.0.0.1:1234")}
			x := s.begin(t.Context(), ci, "HTTP/1.1", "CONNECT", "127.0.0.1:443", true)
			defer s.stats.Unregister(x.active)
			x.target("127.0.0.1", 443)
			w := httptest.NewRecorder()
			x.connect(w, httptest.NewRequest("CONNECT", "127.0.0.1:443", nil))
			if w.Code != tc.status || !strings.Contains(w.Header().Get("Proxy-Status"), string(tc.reason)) ||
				x.record.Result != "ERR_UPSTREAM" || !strings.Contains(x.record.Error, string(tc.reason)) {
				t.Fatalf("HTTP %d %v, result=%s error=%q", w.Code, w.Header(), x.record.Result, x.record.Error)
			}
		})
	}
}

// Cancel after the upstream read but before the relay starts its next
// write. Previously the bandwidth limiter returned context.Canceled here
// and the download copy reported an upstream error.
type cancelOnSecondRead struct {
	net.Conn
	cancel context.CancelFunc
	reads  int
}

func (c *cancelOnSecondRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p[:min(4, len(p))])
	c.reads++
	if c.reads == 2 {
		c.cancel()
	}
	return n, err
}

func TestRelayCanceledAfterExchange(t *testing.T) {
	t.Run("last-read", func(t *testing.T) { testRelayCancel(t, "late", "OK") })
	t.Run("queued-data", func(t *testing.T) { testRelayCancel(t, "late!", "CLIENT_CLOSED") })
}

func testRelayCancel(t *testing.T, data, result string) {
	s, err := newServer(testConfig(t, 443), nil)
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	ci := &connection{client: netip.MustParseAddrPort("127.0.0.1:1234")}
	x := s.begin(ctx, ci, "HTTP/2.0", "CONNECT", "example.org:443", true)
	defer s.stats.Unregister(x.active)
	client, in := net.Pipe()
	defer client.Close()
	upstream, out := net.Pipe()
	defer upstream.Close()
	check(t, client.SetDeadline(time.Now().Add(4*time.Second)))
	check(t, upstream.SetDeadline(time.Now().Add(4*time.Second)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		x.relay(in, in, func() { in.Close() }, &cancelOnSecondRead{Conn: out, cancel: cancel})
	}()
	_, err = io.WriteString(client, "ping")
	check(t, err)
	expect(t, upstream, "ping")
	_, err = io.WriteString(upstream, "pong")
	check(t, err)
	expect(t, client, "pong")
	_, err = io.WriteString(upstream, data)
	check(t, err)
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("relay did not exit")
	}
	if x.record.Result != result || (result == "OK" && x.record.Error != "") || x.active.Up.Load() != 4 || x.active.Down.Load() != 4 {
		t.Fatalf("result=%s error=%q up=%d down=%d", x.record.Result, x.record.Error, x.active.Up.Load(), x.active.Down.Load())
	}
}

func checkResult(t *testing.T, s *Server, stop func(), proto, method, result string, status int) {
	t.Helper()
	// Don't let shutdown terminate the session under test.
	for deadline := time.Now().Add(4 * time.Second); s.active.Load() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("handler did not return")
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	n := 0
	check(t, accesslog.Scan(s.cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		n++
		if r.Proto != proto || r.Method != method || r.Result != result || r.Status != status ||
			(result == "OK" && r.Error != "") {
			t.Errorf("want %s %s %d %s, got %+v", proto, method, status, result, r)
		}
		return true
	}))
	if n != 1 {
		t.Fatalf("got %d log records, want 1", n)
	}
}

// Keep the request side open until the test explicitly sends FIN or resets it.
func openTunnel(t *testing.T, s *Server, proto, target string) (io.Reader, func(), func()) {
	t.Helper()
	if proto == "HTTP/1.1" {
		c := dial(t, s, "http").(*net.TCPConn)
		br := bufio.NewReader(c)
		_, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nping", target, target)
		check(t, err)
		readResponse(t, br, 200)
		return br, func() { check(t, c.CloseWrite()) }, func() {
			check(t, c.SetLinger(0))
			check(t, c.Close())
		}
	}
	tc := &tls.Config{InsecureSkipVerify: true}
	var tr http.RoundTripper
	name := "https"
	if proto == "HTTP/2.0" {
		h := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}
		t.Cleanup(h.CloseIdleConnections)
		tr = h
	} else {
		name = "http3"
		h := &http3.Transport{TLSClientConfig: tc}
		t.Cleanup(func() { h.Close() })
		tr = h
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	t.Cleanup(cancel)
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	req, err := http.NewRequestWithContext(ctx, "CONNECT", "https://"+s.endpoints[name][0], pr)
	check(t, err)
	req.Host = target
	res, err := tr.RoundTrip(req)
	check(t, err)
	t.Cleanup(func() { res.Body.Close() })
	if res.Proto != proto || res.StatusCode != 200 {
		t.Fatal(res.Proto, res.Status)
	}
	_, err = io.WriteString(pw, "ping")
	check(t, err)
	return res.Body, func() { check(t, pw.Close()) }, func() {
		cancel()
		check(t, pw.CloseWithError(context.Canceled))
	}
}

func TestConnectTermination(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"} {
		for _, tc := range []struct{ name, result string }{
			{"client-fin", "OK"},
			{"upstream-fin", "OK"},
			{"reset-after-reply", "OK"},
			{"abort-before-reply", "CLIENT_CLOSED"},
			{"upstream-reset", "ERR_UPSTREAM"},
			{"abort-during-reply", "CLIENT_CLOSED"},
		} {
			t.Run(proto+"/"+tc.name, func(t *testing.T) {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				check(t, err)
				defer ln.Close()
				cfg := testConfig(t, int(addr(ln.Addr()).Port()))
				if tc.name == "abort-during-reply" {
					cfg.Limits.PerIPBandwidth = 128 << 10
				}
				if proto != "HTTP/1.1" {
					setCert(t, cfg)
					cfg.Listen.HTTPS = cfg.Listen.HTTP
					cfg.Listen.HTTP3 = cfg.Listen.HTTP
				}
				s, stop := start(t, cfg)
				in, fin, reset := openTunnel(t, s, proto, ln.Addr().String())
				check(t, ln.SetDeadline(time.Now().Add(4*time.Second)))
				up, err := ln.AcceptTCP()
				check(t, err)
				defer up.Close()
				check(t, up.SetDeadline(time.Now().Add(4*time.Second)))
				expect(t, up, "ping")
				switch tc.name {
				case "abort-before-reply":
					reset()
				case "upstream-reset":
					check(t, up.SetLinger(0))
					check(t, up.Close())
				case "abort-during-reply":
					// Exceed the relay's bandwidth burst so it still has
					// response bytes pending after the first chunk.
					_, err = up.Write(make([]byte, 512<<10))
					check(t, err)
					_, err = io.CopyN(io.Discard, in, 128<<10)
					check(t, err)
					reset()
				default:
					if tc.name == "client-fin" {
						fin()
						_, err = io.Copy(io.Discard, up)
						check(t, err)
					}
					_, err = io.WriteString(up, "pong")
					check(t, err)
					expect(t, in, "pong")
					if tc.name == "reset-after-reply" {
						// The client got the complete reply, but doesn't wait for FIN.
						reset()
					} else {
						check(t, up.CloseWrite())
						_, err = io.Copy(io.Discard, in)
						check(t, err)
						if tc.name == "upstream-fin" && proto == "HTTP/1.1" {
							fin()
						}
					}
				}
				checkResult(t, s, stop, proto, "CONNECT", tc.result, 200)
			})
		}
	}
}

func TestForwardTermination(t *testing.T) {
	for _, result := range []string{"CLIENT_CLOSED", "ERR_UPSTREAM"} {
		t.Run(result, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "16384")
				_, _ = io.WriteString(w, strings.Repeat("x", 8192))
				_ = http.NewResponseController(w).Flush()
				if result == "CLIENT_CLOSED" {
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
						t.Error("upstream request not canceled")
					}
				}
				// Otherwise truncate the response while the client is reading.
			}))
			defer up.Close()
			s, stop := start(t, testConfig(t, int(addr(up.Listener.Addr()).Port())))
			c := dial(t, s, "http")
			_, err := fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\n\r\n", up.URL, up.Listener.Addr())
			check(t, err)
			res := readResponse(t, bufio.NewReader(c), 200)
			expect(t, res.Body, "x")
			if result == "CLIENT_CLOSED" {
				check(t, c.Close())
			} else if _, err := io.Copy(io.Discard, res.Body); err == nil || isTimeout(err) {
				t.Fatalf("expected truncated response, got %v", err)
			}
			checkResult(t, s, stop, "HTTP/1.1", "GET", result, 200)
		})
	}
}
