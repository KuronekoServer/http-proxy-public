// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/proxy"
	"golang.org/x/time/rate"
)

type event struct {
	listener, proto, method, client, outbound, dest, result string
	status                                                  int
}

func (f *fixture) curl(t *testing.T, listener, proto string, tunnel bool, options ...string) event {
	t.Helper()
	target, method, url := f.up, "GET", "http://"+f.up+"/peer"
	if listener == "socks5" {
		method = "CONNECT"
	}
	if tunnel {
		target, method, url = f.tlsUp, "CONNECT", "https://"+f.tlsUp+"/peer"
	}
	args := []string{"-q", "--silent", "--show-error", "--fail", "--max-time", "6", "--noproxy", "", "--insecure", "--write-out", "\n%{local_ip}:%{local_port}"}
	args = append(args, options...)
	cmd := exec.Command("curl", append(args, url)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("curl %v: %v: %s", options, err, stderr.String())
	}
	peer, client, ok := strings.Cut(string(out), "\n")
	if !ok {
		t.Fatalf("curl: %q", out)
	}
	status := 200
	if listener == "socks5" {
		status = 0
	}
	return event{listener, proto, method, client, peer, target, "OK", status}
}

func readPeer(t *testing.T, r io.Reader) string {
	t.Helper()
	res, err := http.ReadResponse(bufio.NewReader(r), nil)
	check(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	check(t, err)
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	return string(data)
}

// Use the same streaming CONNECT pattern as internal/proxy.TestMultiplexed.
func (f *fixture) h3(t *testing.T) event {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	check(t, err)
	defer pc.Close()
	addr, err := net.ResolveUDPAddr("udp4", secure)
	check(t, err)
	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Dial: func(ctx context.Context, _ string, tc *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.Dial(ctx, pc, addr, tc, cfg)
		}}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequestWithContext(ctx, "CONNECT", "https://"+secure, pr)
	check(t, err)
	req.Host = f.up
	res, err := tr.RoundTrip(req)
	check(t, err)
	defer res.Body.Close()
	if res.ProtoMajor != 3 || res.StatusCode != 200 {
		t.Fatal(res.Proto, res.Status)
	}
	_, err = fmt.Fprintf(pw, "GET /peer HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", f.up)
	check(t, err)
	check(t, pw.Close())
	peer := readPeer(t, res.Body)
	_, err = io.Copy(io.Discard, res.Body)
	check(t, err)
	return event{"http3", "HTTP/3.0", "CONNECT", pc.LocalAddr().String(), peer, f.up, "OK", 200}
}

func (f *fixture) tlsSOCKS(t *testing.T) event {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	d, err := proxy.SOCKS5("tcp", socksTLS, nil, &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}})
	check(t, err)
	c, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", f.up)
	check(t, err)
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = fmt.Fprintf(c, "GET /peer HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", f.up)
	check(t, err)
	return event{"socks5_tls", "SOCKS5", "CONNECT", c.LocalAddr().String(), readPeer(t, c), f.up, "OK", 0}
}

func dial(t *testing.T, ip string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
	c, err := d.Dial("tcp4", plain)
	check(t, err)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

func rejected(t *testing.T, ip, result string) event {
	t.Helper()
	c := dial(t, ip)
	defer c.Close()
	br := bufio.NewReader(c)
	if result == "DENIED_BANNED" {
		_, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", plain)
		check(t, err)
		response(t, br, 403, result)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("%s: expected EOF, got %v", result, err)
	}
	return event{"http", "", "ACCEPT", c.LocalAddr().String(), "", "", result, 0}
}

func abuse(t *testing.T, up string) []event {
	var events []event
	const abuser = "127.0.0.5"
	for _, target := range []string{originIP + ":25", strings.Replace(up, originIP, "10.0.0.1", 1)} {
		reason := "DENIED_PORT"
		if strings.HasPrefix(target, "10.") {
			reason = "DENIED_DEST_IP"
		}
		c := dial(t, abuser)
		_, err := fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, target)
		check(t, err)
		response(t, bufio.NewReader(c), 403, reason)
		c.Close()
		events = append(events, event{"http", "HTTP/1.1", "GET", c.LocalAddr().String(), "", target, reason, 403})
	}
	var bans []struct{ Prefix, Source, Reason string }
	api(t, "bans", &bans)
	if len(bans) != 1 || bans[0].Prefix != abuser+"/32" || bans[0].Source != "auto" || bans[0].Reason != "auto: DENIED_DEST_IP" {
		t.Fatalf("bans: %+v", bans)
	}
	events = append(events, rejected(t, abuser, "DENIED_BANNED"))

	const limited = "127.0.0.6"
	a, b := dial(t, limited), dial(t, limited)
	events = append(events, rejected(t, limited, "DENIED_CLIENT_CONN_LIMIT"))
	a.Close()
	b.Close()

	c := dial(t, "127.0.0.7")
	defer c.Close()
	br := bufio.NewReader(c)
	for i := 0; i <= 10; i++ {
		_, err := fmt.Fprintf(c, "GET /robots.txt HTTP/1.1\r\nHost: %s\r\n\r\n", plain)
		check(t, err)
		code, result := 200, "OK"
		if i == 10 {
			code, result = 429, "DENIED_CLIENT_REQUEST_RATE"
		}
		response(t, br, code, result)
		events = append(events, event{"http", "HTTP/1.1", "GET", c.LocalAddr().String(), "", plain, result, code})
	}
	return events
}

func response(t *testing.T, br *bufio.Reader, code int, result string) {
	t.Helper()
	r, err := http.ReadResponse(br, nil)
	check(t, err)
	defer r.Body.Close()
	_, err = io.Copy(io.Discard, r.Body)
	check(t, err)
	if r.StatusCode != code || (code != 200 && !strings.Contains(r.Header.Get("Proxy-Status"), result)) {
		t.Fatalf("want %d %s, got %s %v", code, result, r.Status, r.Header)
	}
}

func TestIntegration(t *testing.T) {
	f := start(t, false)
	https := []string{"--proxy", "https://" + secure, "--proxy-insecure"}
	type variant struct {
		listener, proto string
		options         []string
	}
	tunnels := []variant{
		{"http", "HTTP/1.1", []string{"--proxy", "http://" + plain}},
		{"https", "HTTP/1.1", https},
	}
	help, err := exec.Command("curl", "-q", "--help", "all").Output()
	check(t, err)
	version, err := exec.Command("curl", "-q", "-V").Output()
	check(t, err)
	for _, item := range []struct{ option, feature, listener, proto string }{
		{"--proxy-http2", "HTTP2", "https", "HTTP/2.0"},
		{"--proxy-http3", "HTTP3", "http3", "HTTP/3.0"},
	} {
		if bytes.Contains(help, []byte(item.option)) && bytes.Contains(version, []byte(item.feature)) {
			tunnels = append(tunnels, variant{item.listener, item.proto, append(https, item.option)})
		} else {
			t.Logf("curl lacks %s, skipped curl variant", item.option)
		}
	}
	want := []event{
		f.curl(t, "http", "HTTP/1.1", false, "--proxy", "http://"+plain),
		f.curl(t, "https", "HTTP/1.1", false, https...),
	}
	// Exercise both orders of TLS shutdown with fresh connections. At
	// most seven dials per round keeps us below the 50/s destination limit.
	const rounds = 30
	pace := rate.NewLimiter(6, 1)
	for range rounds {
		check(t, pace.Wait(t.Context()))
		for _, v := range tunnels {
			want = append(want, f.curl(t, v.listener, v.proto, true, v.options...))
		}
		want = append(want,
			f.curl(t, "socks5", "SOCKS5", false, "--socks5-hostname", socks),
			f.tlsSOCKS(t), f.h3(t))
	}
	t.Logf("%d rounds, %d curl TLS CONNECT variants, %d successful requests expected", rounds, len(tunnels), len(want))
	for _, e := range want {
		c, err := netip.ParseAddrPort(e.client)
		check(t, err)
		o, err := netip.ParseAddrPort(e.outbound)
		check(t, err)
		if !c.Addr().IsLoopback() || c.Port() == 0 || o.Port() == 0 {
			t.Fatalf("invalid socket observations: %+v", e)
		}
	}
	want = append(want, abuse(t, f.up)...)
	f.stop(t)
	f.verify(t, want)
}
