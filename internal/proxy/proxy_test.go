// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/quic-go/quic-go/http3"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func testConfig(t *testing.T, ports ...int) *config.Config {
	c := config.Default()
	c.Log.Dir = t.TempDir()
	c.Log.BufferSize = 16
	c.AutoBan.StateFile = ""
	c.Listen.HTTP = []string{"127.0.0.1:0"}
	c.ACL.DenyPrivateDestinations = false
	c.ACL.AllowedPorts = config.Ports(ports...)
	c.ACL.ConnectPorts = c.ACL.AllowedPorts
	c.SOCKS5.AllowedPorts = c.ACL.AllowedPorts
	return c
}
func setCert(t *testing.T, c *config.Config) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	pair := fixture.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	check(t, err)
	c.TLS.CertFile = filepath.Join(c.Log.Dir, "cert.pem")
	c.TLS.KeyFile = filepath.Join(c.Log.Dir, "key.pem")
	check(t, os.WriteFile(c.TLS.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600))
	check(t, os.WriteFile(c.TLS.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
}
func start(t *testing.T, c *config.Config) (*Server, func()) {
	// Only tests omit host interface addresses. Production always calls New.
	s, err := newServer(c, nil)
	check(t, err)
	return startServer(t, s)
}
func startServer(t *testing.T, s *Server) (*Server, func()) {
	t.Helper()
	s.grace = 250 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	select {
	case <-s.ready:
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("bind timeout")
	}
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			check(t, err)
		case <-time.After(5 * time.Second):
			t.Error("shutdown timeout")
		}
	})
	t.Cleanup(stop)
	return s, stop
}
func echo(t *testing.T) netip.AddrPort {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(8 * time.Second)); _, _ = io.Copy(c, c) }()
		}
	}()
	return addr(l.Addr())
}
func dial(t *testing.T, s *Server, name string) net.Conn {
	c, err := net.DialTimeout("tcp", s.endpoints[name][0], 3*time.Second)
	check(t, err)
	check(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	t.Cleanup(func() { c.Close() })
	return c
}
func expect(t *testing.T, r io.Reader, want string) {
	t.Helper()
	b := make([]byte, len(want))
	_, err := io.ReadFull(r, b)
	check(t, err)
	if string(b) != want {
		t.Fatalf("got %q, want %q", b, want)
	}
}
func readResponse(t *testing.T, b *bufio.Reader, status int) *http.Response {
	t.Helper()
	r, err := http.ReadResponse(b, nil)
	check(t, err)
	if r.StatusCode != status {
		t.Fatalf("status %s, headers %v", r.Status, r.Header)
	}
	return r
}
func body(t *testing.T, r *http.Response) string {
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	check(t, err)
	return string(data)
}
func TestForward(t *testing.T) {
	seen := make(chan netip.AddrPort, 3)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- netip.MustParseAddrPort(r.RemoteAddr)
		w.Header().Set("Server", "secret")
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s %s", r.RequestURI, r.Header.Get("Via"), r.Header.Get("X-Forwarded-For"), b)
	}))
	defer up.Close()
	c := testConfig(t, int(addr(up.Listener.Addr()).Port()))
	c.Dashboard.PasswordHash = "$2test-secret"
	s, stop := start(t, c)
	d := s.Dashboard()
	b, err := json.Marshal(d.Config)
	check(t, err)
	if bytes.Contains(b, []byte("secret")) || bytes.Contains(b, []byte("password_hash")) {
		t.Fatal("unsanitized config")
	}
	u, _ := url.Parse("http://" + s.endpoints["http"][0])
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 5 * time.Second}
	for range 2 {
		r, err := client.Post(up.URL+"/x?secret=yes", "text/plain", strings.NewReader("post"))
		check(t, err)
		if got := body(t, r); got != "/x?secret=yes 1.1 proxy.example.com 127.0.0.1 post" || r.Header.Get("Server") != "" {
			t.Fatal(got, r.Header)
		}
	}
	stop()
	n := 0
	check(t, accesslog.Scan(c.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		n++
		a := <-seen
		if r.OutIP != a.Addr().String() || r.OutPort != int(a.Port()) || r.URL != up.URL+"/x" || r.BytesUp != 4 || r.BytesDown == 0 || r.Status != 200 || r.ClientPort == 0 || r.LocalPort == 0 || r.Result != "OK" {
			t.Errorf("%+v", r)
		}
		return true
	}))
	if n != 2 {
		t.Fatal(n)
	}
}
func TestPolicy(t *testing.T) {
	cfg := testConfig(t, 80, 443)
	cfg.ACL.DenyPrivateDestinations = true
	s, _ := start(t, cfg)
	c := dial(t, s, "http")
	b := bufio.NewReader(c)
	for _, req := range []string{"CONNECT example.org:25 HTTP/1.1\r\nHost: example.org:25", "GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1", "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nVia: 1.1 PROXY.example.com:80"} {
		fmt.Fprint(c, req+"\r\n\r\n")
		r := readResponse(t, b, 403)
		page := body(t, r)
		if r.Header.Get("Proxy-Status") == "" || r.Header.Get("Server") != "" || !strings.Contains(page, "mailto:abuse@example.com") || !strings.Contains(page, "クライアント IP") || strings.Contains(page, "kproxy/") {
			t.Error(page, r.Header)
		}
		if r.Close {
			// Current net/http versions close an HTTP/1.1 connection after rejecting CONNECT.
			check(t, c.Close())
			c = dial(t, s, "http")
			b = bufio.NewReader(c)
		}
	}
	for p, want := range map[string]string{"/": "公開プロキシ", "/robots.txt": "Disallow: /", "/.well-known/security.txt": "Expires:"} {
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n", p)
		if got := body(t, readResponse(t, b, 200)); !strings.Contains(got, want) {
			t.Fatal(got)
		}
	}
	s.guard.Ban(netip.MustParsePrefix("127.0.0.1/32"), time.Minute, "test", "manual")
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n")
	r := readResponse(t, b, 403)
	if !r.Close || !strings.Contains(body(t, r), "DENIED_BANNED") {
		t.Fatal("expected close")
	}
	if _, err := b.ReadByte(); err != io.EOF {
		t.Errorf("not closed: %v", err)
	}
}
func TestConnectBufferedAndStop(t *testing.T) {
	target := echo(t)
	cfg := testConfig(t, int(target.Port()))
	s, stop := start(t, cfg)
	c := dial(t, s, "http")
	b := bufio.NewReader(c)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nearly", target, target)
	readResponse(t, b, 200)
	expect(t, b, "early")
	a := s.stats.Sessions(1)
	if len(a) != 1 {
		t.Fatal(a)
	}
	s.stats.Session(a[0].ID).Stop(string(guard.Killed))
	if _, err := b.ReadByte(); err == nil || isTimeout(err) {
		t.Fatal("not stopped", err)
	}
	stop()
	v, err := accesslog.Verify(cfg.Log.Dir)
	check(t, err)
	if !v.OK || v.Records != 1 {
		t.Fatal(v)
	}
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		if r.BytesUp != 5 || r.BytesDown != 5 || r.Result != string(guard.Killed) || r.OutPort == 0 {
			t.Errorf("%+v", r)
		}
		return true
	}))
}
func TestMultiplexed(t *testing.T) {
	target := echo(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.RemoteAddr) }))
	defer up.Close()
	cfg := testConfig(t, int(target.Port()), int(addr(up.Listener.Addr()).Port()))
	setCert(t, cfg)
	cfg.Listen.HTTPS = cfg.Listen.HTTP
	cfg.Listen.HTTP3 = cfg.Listen.HTTP
	s, _ := start(t, cfg)
	for major, name := range map[int]string{2: "https", 3: "http3"} {
		t.Run(name, func(t *testing.T) {
			tc := &tls.Config{InsecureSkipVerify: true}
			client := func() http.RoundTripper {
				if major == 2 {
					h := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}
					t.Cleanup(h.CloseIdleConnections)
					return h
				}
				h := &http3.Transport{TLSClientConfig: tc}
				t.Cleanup(func() { h.Close() })
				return h
			}
			tr := client()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			base := "https://" + s.endpoints[name][0]
			get := func(tr http.RoundTripper) string {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, "GET", base+"/test", nil)
				check(t, err)
				req.Host = up.Listener.Addr().String()
				res, err := tr.RoundTrip(req)
				check(t, err)
				if res.ProtoMajor != major || res.StatusCode != 200 {
					t.Fatal(res.Proto, res.Status)
				}
				return body(t, res)
			}
			first := get(tr)
			if first != get(tr) || first == get(client()) {
				t.Fatal("incorrect upstream reuse")
			}
			pr, pw := io.Pipe()
			defer pw.Close()
			req, err := http.NewRequestWithContext(ctx, "CONNECT", base, pr)
			check(t, err)
			req.Host = target.String()
			resp, err := tr.RoundTrip(req)
			check(t, err)
			defer resp.Body.Close()
			if resp.ProtoMajor != major || resp.StatusCode != 200 {
				t.Fatal(resp.Proto, resp.Status, body(t, resp))
			}
			for _, v := range []string{"hello", "world"} {
				_, err := io.WriteString(pw, v)
				check(t, err)
				expect(t, resp.Body, v)
			}
			pw.Close()
			_, err = io.ReadAll(resp.Body)
			check(t, err)
		})
	}
}
func TestSOCKS(t *testing.T) {
	target := echo(t)
	cfg := testConfig(t, int(target.Port()))
	setCert(t, cfg)
	cfg.Listen.SOCKS5 = cfg.Listen.HTTP
	cfg.Listen.SOCKS5TLS = cfg.Listen.HTTP
	s, _ := start(t, cfg)
	for _, name := range []string{"socks5", "socks5_tls"} {
		for _, cmd := range []byte{1, 2, 3} {
			c := dial(t, s, name)
			if name == "socks5_tls" {
				c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
			}
			c.Write([]byte{5, 1, 0})
			expect(t, c, "\x05\x00")
			msg := []byte{5, cmd, 0, 1, 127, 0, 0, 1}
			if name == "socks5_tls" {
				msg = append([]byte{5, cmd, 0, 3, 9}, "127.0.0.1"...)
			}
			c.Write(binary.BigEndian.AppendUint16(msg, target.Port()))
			reply := make([]byte, 10)
			_, err := io.ReadFull(c, reply)
			if err != nil {
				t.Fatalf("%s command %d: %v", name, cmd, err)
			}
			if cmd == 1 {
				if reply[1] != 0 {
					t.Fatal(reply)
				}
				c.Write([]byte("hello"))
				expect(t, c, "hello")
			} else if reply[1] != 7 {
				t.Fatal(reply)
			}
			c.Close()
		}
	}
}
func TestWebsocket(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nServer: hidden\r\n\r\n")
		_, _ = io.Copy(c, rw.Reader)
	}))
	defer up.Close()
	p, _ := strconv.Atoi(strings.Split(up.URL, ":")[2])
	s, _ := start(t, testConfig(t, p))
	c := dial(t, s, "http")
	b := bufio.NewReader(c)
	fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nping", up.URL, up.Listener.Addr())
	if r := readResponse(t, b, 101); r.Header.Get("Server") != "" {
		t.Fatal("server leak")
	}
	expect(t, b, "ping")
}
