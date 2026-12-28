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
	"testing/iotest"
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

func relaySession(t *testing.T) *session {
	t.Helper()
	s, err := newServer(testConfig(t, 443), nil)
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	t.Cleanup(cancel)
	ci := &connection{client: netip.MustParseAddrPort("127.0.0.1:1234")}
	x := s.begin(ctx, ci, "HTTP/2.0", "CONNECT", "example.org:443", true)
	t.Cleanup(func() { s.stats.Unregister(x.active) })
	return x
}

func checkRelay(t *testing.T, x *session, result string, up, down int64) {
	t.Helper()
	if x.record.Result != result || (result == "OK" && x.record.Error != "") ||
		x.active.Up.Load() != up || x.active.Down.Load() != down ||
		x.server.stats.BytesUp.Load() != up || x.server.stats.BytesDown.Load() != down {
		t.Fatalf("want %s up=%d down=%d, got %s error=%q up=%d down=%d totals=%d/%d",
			result, up, down, x.record.Result, x.record.Error, x.active.Up.Load(), x.active.Down.Load(),
			x.server.stats.BytesUp.Load(), x.server.stats.BytesDown.Load())
	}
}

type halfClosePipe struct {
	net.Conn
	fin chan struct{}
}

func (p halfClosePipe) CloseWrite() error {
	close(p.fin)
	return nil
}

// Model a stream writer accepting bytes but failing to flush to a departed
// client. The trailing record must not change the result of the exchange.
type trailingWriter struct {
	io.Writer
	trailing int
}

func (w *trailingWriter) Write(p []byte) (int, error) {
	if len(p) == 24 {
		return w.trailing, io.ErrClosedPipe
	}
	return w.Writer.Write(p)
}

func TestRelayTrailingRecord(t *testing.T) {
	for _, n := range []int{0, 24} {
		t.Run(fmt.Sprintf("accepted-%d", n), func(t *testing.T) {
			x := relaySession(t)
			client, in := net.Pipe()
			defer client.Close()
			upstream, out := net.Pipe()
			defer upstream.Close()
			backend := halfClosePipe{out, make(chan struct{})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				x.relay(in, &trailingWriter{in, n}, func() { in.Close() }, backend)
			}()
			_, err := io.WriteString(client, "ping")
			check(t, err)
			expect(t, upstream, "ping")
			_, err = io.WriteString(upstream, "pong")
			check(t, err)
			expect(t, client, "pong")
			check(t, client.Close())
			select {
			case <-backend.fin: // END_STREAM was relayed before the trailing write.
			case <-x.ctx.Done():
				t.Fatal("missing half-close")
			}
			_, err = upstream.Write(make([]byte, 24))
			check(t, err)
			select {
			case <-done:
			case <-x.ctx.Done():
				t.Fatal("relay did not exit")
			}
			checkRelay(t, x, "OK", 4, 4+int64(n))
		})
	}
}

func TestRelayFirstEnd(t *testing.T) {
	for _, tc := range []struct {
		name, request, reply, result string
	}{
		{"empty", "", "", "CLIENT_CLOSED"},
		{"upload-only", "ping", "", "CLIENT_CLOSED"},
		{"download-only", "", "pong", "CLIENT_CLOSED"},
		{"final-reply", "ping", "pong", "OK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := relaySession(t)
			upstream, out := net.Pipe()
			defer upstream.Close()
			backend := halfClosePipe{out, make(chan struct{})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				x.relay(strings.NewReader(tc.request), io.Discard, func() {}, backend)
			}()
			expect(t, upstream, tc.request)
			select {
			case <-backend.fin:
			case <-x.ctx.Done():
				t.Fatal("missing half-close")
			}
			if tc.reply != "" {
				_, err := io.WriteString(upstream, tc.reply)
				check(t, err)
			}
			check(t, upstream.Close()) // A later clean origin EOF cannot win.
			<-done
			checkRelay(t, x, tc.result, int64(len(tc.request)), int64(len(tc.reply)))
		})
	}
	for _, tc := range []struct{ name, result string }{
		{"origin-eof-first", "OK"},
		{"canceled-before-origin-eof", "CLIENT_CLOSED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := relaySession(t)
			client, in := net.Pipe()
			defer client.Close()
			upstream, out := net.Pipe()
			if tc.name == "canceled-before-origin-eof" {
				x.cancel() // The callback need not run before Read returns EOF.
			}
			check(t, upstream.Close())
			x.relay(in, in, func() { in.Close() }, out)
			checkRelay(t, x, tc.result, 0, 0)
		})
	}
}

type failedWriteConn struct{ net.Conn }

func (failedWriteConn) Write([]byte) (int, error) { return 0, syscall.ECONNRESET }

func TestRelayWriteFailure(t *testing.T) {
	t.Run("client-eof-with-final-bytes", func(t *testing.T) {
		x := relaySession(t)
		upstream, out := net.Pipe()
		defer upstream.Close()
		// Read returns data and EOF together. The subsequent failed write
		// must neither replace the client EOF nor count the unwritten data.
		in := iotest.DataErrReader(strings.NewReader("ping"))
		x.relay(in, io.Discard, func() {}, failedWriteConn{out})
		checkRelay(t, x, "CLIENT_CLOSED", 0, 0)
	})
	for _, tc := range []struct{ name, result string }{
		{"origin", "ERR_UPSTREAM"},
		{"client", "CLIENT_CLOSED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := relaySession(t)
			client, in := net.Pipe()
			defer client.Close()
			upstream, out := net.Pipe()
			defer upstream.Close()
			if tc.name == "origin" {
				out = failedWriteConn{out}
			} else {
				in = failedWriteConn{in}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				x.relay(in, in, func() { in.Close() }, out)
			}()
			src := client
			if tc.name == "client" {
				src = upstream
			}
			_, err := io.WriteString(src, "data")
			check(t, err)
			<-done
			checkRelay(t, x, tc.result, 0, 0)
			if x.record.Error != syscall.ECONNRESET.Error() {
				t.Fatalf("lost first error: %q", x.record.Error)
			}
		})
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
	in, pw, cancel := openStream(t, s, proto, target)
	_, err := io.WriteString(pw, "ping")
	check(t, err)
	return in, func() { check(t, pw.Close()) }, func() {
		cancel()
		check(t, pw.CloseWithError(context.Canceled))
	}
}

func openStream(t *testing.T, s *Server, proto, target string) (io.ReadCloser, *io.PipeWriter, context.CancelFunc) {
	t.Helper()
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
	return res.Body, pw, cancel
}

func TestConnectTermination(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"} {
		for _, tc := range []struct{ name, result string }{
			{"client-fin", "OK"},
			{"upstream-fin", "OK"},
			{"reset-after-reply", "OK"},
			{"abort-before-reply", "CLIENT_CLOSED"},
			{"upstream-reset", "ERR_UPSTREAM"},
			{"upstream-reset-after-reply", "ERR_UPSTREAM"},
			// Deliberate change: even a mid-transfer client abort is OK
			// after two-way traffic. Tunnels cannot prove completion.
			{"abort-during-reply", "OK"},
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
				case "upstream-reset", "upstream-reset-after-reply":
					if tc.name == "upstream-reset-after-reply" {
						_, err = io.WriteString(up, "pong")
						check(t, err)
						expect(t, in, "pong")
					}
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
