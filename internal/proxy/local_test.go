// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"golang.org/x/net/proxy"
)

func localConnect(t *testing.T, s *Server, listener, target string) net.Conn {
	t.Helper()
	c := dial(t, s, listener)
	if listener == "https" {
		c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	}
	_, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	check(t, err)
	readResponse(t, bufio.NewReader(c), 200)
	return c
}

func localSOCKS(t *testing.T, s *Server, target string) net.Conn {
	t.Helper()
	d, err := proxy.SOCKS5("tcp", s.endpoints["socks5"][0], nil, &net.Dialer{Timeout: 3 * time.Second})
	check(t, err)
	c, err := d.Dial("tcp", target)
	check(t, err)
	t.Cleanup(func() { c.Close() })
	check(t, c.SetDeadline(time.Now().Add(4*time.Second)))
	return c
}

// TLS only needs Read and Write here. The outer stream owns the deadline.
type streamClient struct {
	net.Conn
	in  io.Reader
	out io.Writer
}

func (c streamClient) Read(b []byte) (int, error)  { return c.in.Read(b) }
func (c streamClient) Write(b []byte) (int, error) { return c.out.Write(b) }

func TestLocalInfo(t *testing.T) {
	cfg := testConfig(t) // No outbound ports allowed.
	setCert(t, cfg)
	cfg.Listen.HTTPS, cfg.Listen.HTTP3, cfg.Listen.SOCKS5 = cfg.Listen.HTTP, cfg.Listen.HTTP, cfg.Listen.HTTP
	cfg.Server.SelfAddresses = []string{"192.0.2.1"}
	s, stop := start(t, cfg)
	port := func(name string) uint16 { return netip.MustParseAddrPort(s.endpoints[name][0]).Port() }
	const target = "proxy.example.com:443"
	for _, name := range []string{"http", "https", "HTTP/2.0", "HTTP/3.0", "socks80", "socks443", "socksHTTP"} {
		t.Run(name, func(t *testing.T) {
			var c net.Conn
			switch name {
			case "http":
				c = localConnect(t, s, name, target)
			case "https":
				c = localConnect(t, s, name, fmt.Sprintf("192.0.2.1:%d", port(name)))
			case "socks80":
				c = localSOCKS(t, s, "PROXY.EXAMPLE.COM.:80")
			case "socks443":
				c = localSOCKS(t, s, target)
			case "socksHTTP":
				c = localSOCKS(t, s, fmt.Sprintf("192.0.2.1:%d", port("http")))
			default:
				in, out, _ := openStream(t, s, name, target)
				c = streamClient{in: in, out: out}
			}
			if name != "socks80" && name != "socksHTTP" {
				c = clientTLS(t, c)
			}
			br := bufio.NewReader(c)
			_, err := fmt.Fprint(c, "HEAD / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n")
			check(t, err)
			head := readResponse(t, br, 200)
			assertPageHeaders(t, head.Header, "ja")
			check(t, head.Body.Close())
			for _, tc := range []struct{ path, want string }{
				{"/?lang=en", "Public proxy"}, {"/robots.txt", "Disallow: /"}, {"/.well-known/security.txt", "Contact: mailto:abuse@example.com"},
			} {
				_, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n", tc.path)
				check(t, err)
				assertPageText(t, body(t, readResponse(t, br, 200)), []string{tc.want}, nil)
			}
		})
	}
	stop()
	n := 0
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		n++
		if r.Method != "CONNECT" || r.OutIP != "" || r.OutPort != 0 || r.BytesUp == 0 || r.BytesDown == 0 || r.ClientIP != "127.0.0.1" {
			t.Errorf("unexpected tunnel log: %+v", r)
		}
		return true
	}))
	if n != 7 || s.stats.Requests.Load() != 7 || s.guard.GlobalConns() != 0 || len(s.stats.Sessions(0)) != 0 {
		t.Fatal("incorrect tunnel accounting", n, s.stats.Snapshot())
	}
}

func TestLocalInfoOnly(t *testing.T) {
	cfg := testConfig(t, 80, 443)
	cfg.Listen.SOCKS5 = cfg.Listen.HTTP
	s, _ := start(t, cfg)
	for _, req := range []string{
		"GET http://other.example/ HTTP/1.1\r\nHost: proxy.example.com",
		"GET / HTTP/1.1\r\nHost: other.example",
		"CONNECT proxy.example.com:443 HTTP/1.1\r\nHost: proxy.example.com",
		"POST / HTTP/1.1\r\nHost: proxy.example.com",
		"GET / HTTP/1.1\r\nHost: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket",
	} {
		c := localSOCKS(t, s, "proxy.example.com:80")
		_, err := fmt.Fprint(c, req+"\r\n\r\n")
		check(t, err)
		body(t, readResponse(t, bufio.NewReader(c), 403))
		c.Close()
	}
	c := localSOCKS(t, s, "proxy.example.com:80")
	s.guard.Ban(netip.MustParsePrefix("127.0.0.1/32"), 0, "auto: DENIED_PORT", "auto")
	_, err := fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: proxy.example.com\r\nAccept-Language: en\r\n\r\n")
	check(t, err)
	assertPageText(t, body(t, readResponse(t, bufio.NewReader(c), 403)),
		[]string{"127.0.0.1", "Too many violations", "No end date"}, []string{"DENIED_PORT"})
}

func TestLocalDenied(t *testing.T) {
	cfg := testConfig(t, 443)
	cfg.Listen.SOCKS5 = cfg.Listen.HTTP
	s, stop := start(t, cfg)
	for _, target := range []string{"proxy.example.com:443", "proxy.example.com:80", "proxy.example.com:9090"} {
		c := dial(t, s, "http")
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if !strings.Contains(body(t, readResponse(t, bufio.NewReader(c), 403)), string(guard.SelfDenied)) {
			t.Fatal(target)
		}
		c.Close()
	}
	d, err := proxy.SOCKS5("tcp", s.endpoints["socks5"][0], nil, nil)
	check(t, err)
	if c, err := d.Dial("tcp", "proxy.example.com:9090"); err == nil {
		c.Close()
		t.Fatal("self port accepted")
	}
	stop()
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		if r.Result != string(guard.SelfDenied) {
			t.Errorf("%+v", r)
		}
		return true
	}))
}

func TestLocalTunnelTimeout(t *testing.T) {
	for _, reason := range []guard.Reason{guard.TunnelIdle, guard.TunnelMaxTime} {
		t.Run(string(reason), func(t *testing.T) {
			cfg := testConfig(t)
			setCert(t, cfg)
			if reason == guard.TunnelIdle {
				cfg.Limits.TunnelIdleTimeout.Duration = 100 * time.Millisecond
			} else {
				cfg.Limits.MaxTunnelDuration.Duration = 100 * time.Millisecond
			}
			s, stop := start(t, cfg)
			c := localConnect(t, s, "http", "proxy.example.com:443")
			if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
				t.Fatal("local tunnel still open", err)
			}
			checkResult(t, s, stop, "HTTP/1.1", "CONNECT", string(reason), 200)
		})
	}
}

func TestLocalShutdown(t *testing.T) {
	cfg := testConfig(t)
	setCert(t, cfg) // No public HTTPS listener.
	cfg.Limits.PerDestMaxConnections = 1
	s, stop := start(t, cfg)
	const target = "proxy.example.com:443"
	c := localConnect(t, s, "http", target)
	other := dial(t, s, "http")
	fmt.Fprintf(other, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	assertPageText(t, body(t, readResponse(t, bufio.NewReader(other), 503)), []string{string(guard.DestBusy)}, nil)
	other.Close()
	s.stats.StopAll(string(guard.Killed))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatal("kill failed", err)
	}
	for deadline := time.Now().Add(time.Second); s.active.Load() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("killed tunnel did not exit")
		}
		time.Sleep(time.Millisecond)
	}
	c = localConnect(t, s, "http", target)
	stop() // interrupt an incomplete inner TLS handshake
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) || s.guard.GlobalConns() != 0 || len(s.stats.Sessions(0)) != 0 {
		t.Fatal("tunnel still running", err)
	}
	release, reason := s.guard.AcquireDest(netip.MustParseAddr("127.0.0.1"))
	if reason != guard.OK {
		t.Fatal("destination slot leaked", reason)
	}
	release()
}
