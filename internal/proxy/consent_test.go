// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/quic-go/quic-go/http3"
)

func consentConfig(t *testing.T, ports ...int) *config.Config {
	c := testConfig(t, ports...)
	c.Consent.Enabled = true
	c.Consent.StateFile = ""
	c.Consent.TermsVersion = "v1.2_A-b"
	c.Consent.Difficulty = 0
	c.AutoBan.Violations = 1
	return c
}

func consentOrigin(s *Server, scheme string) string {
	_, port, _ := net.SplitHostPort(s.endpoints[scheme][0])
	return scheme + "://" + net.JoinHostPort(s.cfg.Server.VisibleHostname, port)
}

func pageChallenge(t *testing.T, html string) string {
	t.Helper()
	_, tail, ok := strings.Cut(html, `name="challenge" value="`)
	challenge, _, end := strings.Cut(tail, `"`)
	if !ok || !end || challenge == "" {
		t.Fatal("missing challenge")
	}
	return challenge
}

func TestConsentChallenge(t *testing.T) {
	cfg := consentConfig(t)
	s, err := newServer(cfg, nil)
	check(t, err)
	a, b, foreign := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8:1::1")
	now := time.Unix(100, 0)
	token := s.challenge(a, now)
	if token == s.challenge(a, now) || !s.validProof(b, token, "0", now) || !s.validProof(a, token, "0", now.Add(599*time.Second)) ||
		s.validProof(a, token, "0", now.Add(10*time.Minute)) || s.validProof(foreign, token, "0", now) {
		t.Fatal("binding or expiry")
	}
	for _, bad := range []string{"", "-1", "abc", "1.0", "0\n"} {
		if s.validProof(a, token, bad, now) {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{token[1:], "!", token + "\n", token[:40] + "AA" + token[42:]} {
		if bad != token && s.validProof(a, bad, "0", now) {
			t.Fatal("accepted tampering")
		}
	}
	other, err := newServer(cfg, nil)
	check(t, err)
	if other.validProof(a, token, "0", now) {
		t.Fatal("key reused")
	}
	cfg.Consent.Difficulty = 1
	if s.validProof(a, token, "0", now) {
		t.Fatal("changed difficulty")
	}
	cfg.Consent.Difficulty = 0
	cfg.Consent.TermsVersion = "v2"
	if s.validProof(a, token, "0", now) {
		t.Fatal("changed version")
	}
}

func TestConsentReturnToken(t *testing.T) {
	s, err := newServer(consentConfig(t), nil)
	check(t, err)
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	now := time.Unix(100, 0)
	const target = "http://site.test" // Same length as the challenge nonce.
	token := s.returnToken(a, target, now)
	if got := s.returnTarget(b, []string{token}, now.Add(time.Hour-time.Second)); got == nil || got.String() != target {
		t.Fatal("return token must work for the client prefix until expiry")
	}
	if s.returnTarget(a, []string{token}, now.Add(time.Hour)) != nil || s.validProof(a, token, "0", now) {
		t.Fatal("accepted an expired token or a return token as a challenge")
	}
	for _, raw := range []string{target + strings.Repeat("a", maxReturnURL), "javascript:alert(1)", "https://user@site.test/", "https:site.test", "//site.test/", "http://:80/"} {
		if s.returnToken(a, raw, now) != "" {
			t.Errorf("signed invalid destination %q", raw)
		}
	}
}

func TestConsentScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable: cannot execute the shipped consent script")
	}
	cfg := consentConfig(t)
	cfg.Server.ServiceName = `<script>"evil"</script>`
	cfg.Server.TermsURL = "https://example.org/terms?x=1&y=2"
	cfg.Server.PrivacyURL = "https://example.org/privacy"
	cfg.Consent.Difficulty = 18
	s, _ := start(t, cfg)
	h, html := requestPage(t, s, "/", "en", 200)
	assertPageText(t, html, []string{"&lt;script&gt;", "Agree and start", "I have read and agree to the Terms of Service and the Privacy Policy.", `name="agree" value="yes" required`, "IPv4", "IPv6", "180 days", "127.0.0.1", "24 hours", "terms?x=1&amp;y=2", "https://example.org/privacy", `aria-live="polite"`, "<noscript>", `data-difficulty="18"`}, []string{"onclick=", "<script>\"evil", "crypto.subtle"})
	token := pageChallenge(t, html)
	_, tail, _ := strings.Cut(html, "<script>")
	script, _, _ := strings.Cut(tail, "</script>")
	hash := sha256.Sum256([]byte(script))
	csp := h.Get("Content-Security-Policy")
	if script == "" || !strings.Contains(csp, "script-src 'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") || !strings.Contains(csp, "form-action 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatal(csp)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	js := `const button={},statusNode={};
const form={dataset:{difficulty:"18"},elements:{challenge:{value:process.argv[1]},counter:{}},
querySelector:s=>s==="button"?button:statusNode,
addEventListener:(type,fn)=>{if(type==="submit")form.run=fn},
submit:()=>{if(button.disabled && statusNode.textContent)process.stdout.write(form.elements.counter.value)}};
const document={querySelector:()=>form,documentElement:{lang:"en"}};
` + script + "\nform.run({preventDefault(){}});"
	out, err := exec.CommandContext(ctx, node, "-e", js, token).CombinedOutput()
	client := netip.MustParseAddr("127.0.0.1")
	if err != nil || !s.validProof(client, token, string(out), time.Now()) {
		t.Fatalf("JS proof %q: %v", out, err)
	}
	if string(out) != "0" && s.validProof(client, token, "0", time.Now()) {
		t.Fatal("invalid counter accepted")
	}
}

func consentTransport(t *testing.T, major int) http.RoundTripper {
	tc := &tls.Config{InsecureSkipVerify: true}
	if major == 3 {
		h := &http3.Transport{TLSClientConfig: tc}
		t.Cleanup(func() { h.Close() })
		return h
	}
	h := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: major == 2}
	t.Cleanup(h.CloseIdleConnections)
	return h
}

func TestConsentFlow(t *testing.T) {
	for _, path := range []string{"http", "absolute", "self", "https", "h2", "h3", "connect", "connectTLS", "connectH2", "connectH3", "socks80", "socks443", "socksTLS"} {
		t.Run(path, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "forwarded") }))
			defer up.Close()
			cfg := consentConfig(t, int(addr(up.Listener.Addr()).Port()))
			cfg.Server.SelfAddresses = []string{"192.0.2.1"}
			cfg.AutoBan.DestAttempts = 2
			cfg.AutoBan.TrapDomains = []string{cfg.Server.VisibleHostname}
			setCert(t, cfg)
			cfg.Listen.HTTPS, cfg.Listen.HTTP3, cfg.Listen.SOCKS5 = cfg.Listen.HTTP, cfg.Listen.HTTP, cfg.Listen.HTTP
			cfg.Listen.SOCKS5TLS = cfg.Listen.HTTP
			s, stop := start(t, cfg)
			host := cfg.Server.VisibleHostname
			scheme, listener, major := "https", "http", 1
			var tunnel net.Conn
			switch path {
			case "http", "absolute", "self":
				scheme = "http"
				if path == "self" {
					host = cfg.Server.SelfAddresses[0]
				}
			case "https":
				listener = "https"
			case "h2":
				listener, major = "https", 2
			case "h3":
				listener, major = "http3", 3
			case "connect", "connectTLS":
				if path == "connectTLS" {
					listener = "https"
				}
				tunnel = localConnect(t, s, listener, host+":443")
			case "connectH2", "connectH3":
				proto := "HTTP/2.0"
				listener = "https"
				if path == "connectH3" {
					proto, listener = "HTTP/3.0", "http3"
				}
				in, out, _ := openStream(t, s, proto, host+":443")
				tunnel = streamClient{in: in, out: out}
			case "socks80", "socks443":
				listener = "socks5"
				if path == "socks80" {
					scheme = "http"
				}
				tunnel = localSOCKS(t, s, host+":"+strings.TrimPrefix(path, "socks"))
			case "socksTLS":
				listener = "socks5_tls"
				tunnel = tls.Client(dial(t, s, listener), &tls.Config{InsecureSkipVerify: true})
				req := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, host...)
				_, err := tunnel.Write(append(req, 1, 187)) // port 443
				check(t, err)
				expect(t, tunnel, "\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
			}
			if tunnel != nil && scheme == "https" {
				tunnel = clientTLS(t, tunnel)
			}
			var br *bufio.Reader
			if tunnel != nil {
				br = bufio.NewReader(tunnel)
			}
			tr := consentTransport(t, major)
			origin := scheme + "://" + host
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			do := func(method, target, data string, code int) *http.Response {
				t.Helper()
				base := scheme + "://" + s.endpoints[listener][0]
				if path == "absolute" || path == "self" {
					base = origin
				}
				req, err := http.NewRequestWithContext(ctx, method, base+target, strings.NewReader(data))
				check(t, err)
				req.Host = host
				req.Header.Set("Accept-Language", "en")
				if method == "POST" {
					req.Header.Set("Origin", origin)
					req.Header.Set("Sec-Fetch-Site", "same-origin")
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if tunnel != nil {
					check(t, req.Write(tunnel))
					return readResponse(t, br, code)
				}
				if path == "absolute" || path == "self" {
					c := dial(t, s, "http")
					req.Close = true
					check(t, req.WriteProxy(c))
					return readResponse(t, bufio.NewReader(c), code)
				}
				res, err := tr.RoundTrip(req)
				check(t, err)
				if res.ProtoMajor != major || res.StatusCode != code {
					t.Fatal(res.Proto, res.Status, body(t, res))
				}
				return res
			}
			html := body(t, do("GET", "/", "", 200))
			token := pageChallenge(t, html)
			res := do("POST", "/consent", "challenge="+token+"&counter=0&agree=yes", 303)
			body(t, res)
			if res.Header.Get("Location") != "/" {
				t.Fatal(res.Header)
			}
			_, html = requestPage(t, s, "/", "en", 200)
			assertPageText(t, html, []string{"Consented until", "Report abuse"}, []string{"<form", "<script>"})
			_, html = requestPage(t, s, up.URL+"/", "en", 200)
			if html != "forwarded" {
				t.Fatal(html)
			}
			stop()
			if s.guard.GlobalConns() != 0 || len(s.stats.Sessions(0)) != 0 {
				t.Fatal("slot leaked")
			}
			port := 80
			if scheme == "https" {
				port = 443
			}
			var accepted, outer string
			count, posts := 0, 0
			check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
				if r.Method == "CONNECT" {
					outer = r.ConnID
				}
				if r.Method == "POST" {
					posts++
				}
				if r.Result == string(guard.ConsentAccepted) {
					count++
					accepted = r.ConnID
					start, err := r.ParsedStart()
					end, e := r.ParsedTime()
					if err != nil || e != nil || end.Before(start) || r.ConnID == "" || r.Listener != listener || r.ClientIP != "127.0.0.1" || r.ClientPort <= 0 || r.LocalPort <= 0 ||
						r.Method != "POST" || r.Status != 303 || r.DestHost != cfg.Server.VisibleHostname || r.DestPort != port || r.OutIP != "" ||
						r.URL != scheme+"://"+cfg.Server.VisibleHostname+"/consent/"+cfg.Consent.TermsVersion {
						t.Errorf("evidence: %+v", r)
					}
				}
				return true
			}))
			if count != 1 || posts != 1 || tunnel != nil && accepted != outer {
				t.Fatal(count, posts, accepted, outer)
			}
		})
	}
}

func TestConsentDenials(t *testing.T) {
	cfg := consentConfig(t, 80, 443)
	setCert(t, cfg)
	cfg.Listen.HTTPS, cfg.Listen.HTTP3, cfg.Listen.SOCKS5, cfg.Listen.SOCKS5TLS = cfg.Listen.HTTP, cfg.Listen.HTTP, cfg.Listen.HTTP, cfg.Listen.HTTP
	cfg.AutoBan.LoginPaths = []string{"login"}
	cfg.AutoBan.LoginAttempts, cfg.AutoBan.ScanFailures, cfg.AutoBan.DestAttempts = 1, 1, 1
	cfg.AutoBan.TrapDomains = []string{"trap.example"}
	s, err := newServer(cfg, nil)
	check(t, err)
	var attempts atomic.Int32
	s.dialer.nd.Control = func(string, string, syscall.RawConn) error { attempts.Add(1); return syscall.ECONNREFUSED }
	for _, cache := range s.dialer.dns {
		cache.r = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			attempts.Add(1)
			return nil, syscall.ECONNREFUSED
		}}
	}
	startServer(t, s)
	denied := func(r *http.Response, major, status int) {
		t.Helper()
		if r.StatusCode != status || r.ProtoMajor != major || major == 1 && !r.Close || !strings.Contains(r.Header.Get("Proxy-Status"), "DENIED_CONSENT") {
			t.Fatal(r.Status, r.Proto, r.Header)
		}
		html := body(t, r)
		assertPageText(t, html, []string{"DENIED_CONSENT", `href="` + consentOrigin(s, "https") + `/"`}, []string{"<form", "<script"})
		assertPageCSP(t, r.Header, html)
	}
	for _, listener := range []string{"http", "https"} {
		for _, target := range []string{"http://trap.example:25/login", "https://example.org/login", "http://192.0.2.2/", "other.example:443"} {
			c := dial(t, s, listener)
			if listener == "https" {
				c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
			}
			method := "GET"
			if !strings.Contains(target, "//") {
				method = "CONNECT"
			}
			_, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: other.example:443\r\n\r\n", method, target)
			check(t, err)
			br := bufio.NewReader(c)
			status := 403
			if listener == "https" && method == "CONNECT" {
				status = 407
			}
			denied(readResponse(t, br, status), 1, status)
			if _, err := br.ReadByte(); err != io.EOF {
				t.Fatal("still open", err)
			}
			c.Close()
		}
	}
	for major, listener := range map[int]string{2: "https", 3: "http3"} {
		tr := consentTransport(t, major)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for _, method := range []string{"GET", "CONNECT"} {
			req, err := http.NewRequestWithContext(ctx, method, "https://"+s.endpoints[listener][0], nil)
			check(t, err)
			req.Host = "example.org:443"
			r, err := tr.RoundTrip(req)
			check(t, err)
			status := 403
			if method == "CONNECT" {
				status = 407
			}
			denied(r, major, status)
		}
	}
	for _, name := range []string{"socks5", "socks5_tls"} {
		c := dial(t, s, name)
		if name == "socks5_tls" {
			c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		}
		_, err := c.Write([]byte{5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 2, 0, 80})
		check(t, err)
		expect(t, c, "\x05\x00\x05\x02")
		c.Close()
	}
	if len(s.guard.Bans()) != 0 || attempts.Load() != 0 || s.stats.Snapshot().Denied["DENIED_CONSENT"] != 14 {
		t.Fatal(s.guard.Bans(), attempts.Load(), s.stats.Snapshot())
	}
}

func TestConsentTunnelExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := consentConfig(t)
		cfg.Limits.PerIPBandwidth = 0
		s, err := newServer(cfg, nil)
		check(t, err)
		ci := &connection{client: netip.MustParseAddrPort("192.0.2.1:1234")}
		if !s.guard.AcceptConsent(ci.client.Addr()) {
			t.Fatal("grant")
		}
		x := s.begin(t.Context(), ci, "HTTP/1.1", "CONNECT", "example.org:443", true)
		defer s.stats.Unregister(x.active)
		defer x.cancel()
		x.target("example.org", 443)
		client, in := net.Pipe()
		defer client.Close()
		up, out := net.Pipe()
		defer up.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			x.relay(in, in, func() { in.Close() }, out)
		}()
		synctest.Wait()
		time.Sleep(cfg.Consent.Duration.Duration)
		if _, err := x.tunnelTarget(guard.KindConnect); reasonOf(err, guard.OK) != guard.ConsentDenied {
			t.Fatal("new tunnel allowed", err)
		}
		_, err = io.WriteString(client, "ping")
		check(t, err)
		expect(t, up, "ping")
		_, err = io.WriteString(up, "pong")
		check(t, err)
		expect(t, client, "pong")
		check(t, up.Close())
		<-done
		checkRelay(t, x, "OK", 4, 4)
	})
}

func TestConsentIncompleteUpload(t *testing.T) {
	cfg := consentConfig(t)
	cfg.Limits.PerIPMaxConnections = 1
	cfg.Limits.PerIPRequestRate, cfg.Limits.PerIPRequestBurst = .001, 1
	s, stop := start(t, cfg)
	c := dial(t, s, "http")
	check(t, c.SetDeadline(time.Now().Add(2*time.Second)))
	_, err := fmt.Fprint(c, "POST http://other.example/ HTTP/1.1\r\nHost: other.example\r\nContent-Length: 100\r\n\r\n")
	check(t, err)
	br := bufio.NewReader(c)
	body(t, readResponse(t, br, 403))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatal("upload held slot", err)
	}
	h, _ := requestPage(t, s, "http://other.example/", "en", 429)
	if !strings.Contains(h.Get("Proxy-Status"), string(guard.ReqRateLimited)) || len(s.guard.Bans()) != 0 {
		t.Fatal(h, s.guard.Bans())
	}
	stop()
	if s.guard.GlobalConns() != 0 {
		t.Fatal("leaked connection")
	}
}

func TestConsentRefusals(t *testing.T) {
	cfg := consentConfig(t)
	s, stop := start(t, cfg)
	for range 10 {
		_, html := requestPage(t, s, "http://other.example/", "en", 403)
		assertPageText(t, html, []string{consentOrigin(s, "http") + "/", "agree"}, []string{"<form", "<script"})
	}
	stop()
	var repeats []int
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, _ []byte) bool {
		if r.Result != "DENIED_CONSENT" {
			t.Error(r)
		}
		repeats = append(repeats, r.Repeat)
		return true
	}))
	if len(repeats) != 2 || repeats[0] != 0 || repeats[1] != 9 || s.stats.Snapshot().Denied["DENIED_CONSENT"] != 10 {
		t.Fatal(repeats)
	}
}

func TestMissingCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*config.Config)
		ok     bool
	}{
		"packaged config":   {func(*config.Config) {}, true},
		"consent over HTTP": {func(c *config.Config) { c.Consent.Enabled = true }, true},
		"https":             {func(c *config.Config) { c.Listen.HTTPS = c.Listen.HTTP }, false},
		"http3":             {func(c *config.Config) { c.Listen.HTTP3 = c.Listen.HTTP }, false},
		"socks5_tls":        {func(c *config.Config) { c.Listen.SOCKS5TLS = c.Listen.HTTP }, false},
		"dashboard":         {func(c *config.Config) { c.Dashboard.Enabled, c.Dashboard.TLS = true, true }, false},
		"consent page": {func(c *config.Config) {
			c.Consent.Enabled = true
			c.Listen.SOCKS5, c.Listen.HTTP = c.Listen.HTTP, nil
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Consent.StateFile = ""
			cfg.TLS.CertFile, cfg.TLS.KeyFile = t.TempDir()+"/cert.pem", t.TempDir()+"/key.pem"
			cfg.Dashboard.PasswordHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
			tc.change(cfg)
			s, err := newServer(cfg, nil)
			if tc.ok && (err != nil || s.cert != nil) || !tc.ok && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
		})
	}
}

func TestConsentProxyAuthRedirect(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials reached origin")
		}
		fmt.Fprint(w, "forwarded")
	}))
	defer up.Close()
	cfg := consentConfig(t, int(addr(up.Listener.Addr()).Port()))
	cfg.ACL.AllowClientCIDRs = []string{"127.0.0.1/32"}
	setCert(t, cfg)
	cfg.Listen.HTTPS, cfg.Listen.HTTP3 = cfg.Listen.HTTP, cfg.Listen.HTTP
	s, stop := start(t, cfg)
	client := netip.MustParseAddr("127.0.0.1")
	origin := consentOrigin(s, "https") + "/"
	const auth = "Basic ZHVtbXk6ZHVtbXk="
	for major, listener := range map[int]string{1: "https", 2: "https", 3: "http3"} {
		tr := consentTransport(t, major)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for _, method := range []string{"GET", "CONNECT"} {
			for _, retry := range []bool{false, true} {
				req, err := http.NewRequestWithContext(ctx, method, "https://"+s.endpoints[listener][0], nil)
				check(t, err)
				req.Host = "other.example:443"
				req.Header.Set("Accept", "text/html")
				if retry {
					req.Header.Set("Proxy-Authorization", auth)
				}
				var res *http.Response
				if major == 1 {
					c := tls.Client(dial(t, s, listener), &tls.Config{InsecureSkipVerify: true})
					defer c.Close()
					req.URL.Host, req.URL.Scheme = req.Host, "http"
					if method == "CONNECT" {
						req.URL.Scheme = ""
					}
					check(t, req.WriteProxy(c))
					res, err = http.ReadResponse(bufio.NewReader(c), req)
				} else {
					res, err = tr.RoundTrip(req)
				}
				check(t, err)
				html := body(t, res)
				if res.ProtoMajor != major || res.Header.Get("Cache-Control") != "no-store" ||
					!strings.Contains(res.Header.Get("Proxy-Status"), "DENIED_CONSENT") || strings.Contains(html, auth) {
					t.Fatal(res.Status, res.Proto, res.Header)
				}
				challenge, dest := res.Header.Get("Proxy-Authenticate"), res.Header.Get("Location")
				if !retry {
					assertPageText(t, html, []string{"パスワードは入力しないでください"}, nil)
					if res.StatusCode != 407 || !strings.Contains(challenge, origin) || dest != "" || !strings.Contains(challenge, "do not enter real credentials") {
						t.Fatal(res.Status, res.Header)
					}
				} else if res.StatusCode != 302 || challenge != "" || (method == "CONNECT" && dest != origin) ||
					(method == "GET" && !strings.HasPrefix(dest, origin+"?return=")) {
					t.Fatal(res.Status, res.Header)
				}
			}
		}
	}
	if _, ok := s.guard.Consent(client); ok || len(s.guard.Bans()) != 0 {
		t.Fatal("credentials granted consent or caused a ban")
	}
	h, _ := requestPage(t, s, up.URL+"/", "en", 403)
	if h.Get("Proxy-Authenticate") != "" {
		t.Fatal("plaintext proxy requested credentials")
	}
	for _, tc := range []struct {
		request string
		code    int
	}{
		{"GET http://other.example/", 302},
		{"CONNECT other.example:443", 403},
	} {
		c := dial(t, s, "http")
		_, err := fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: other.example\r\nAccept: text/html\r\n\r\n", tc.request)
		check(t, err)
		res := readResponse(t, bufio.NewReader(c), tc.code)
		body(t, res)
		c.Close()
		if res.Header.Get("Proxy-Authenticate") != "" {
			t.Fatal("plaintext proxy requested credentials")
		}
	}
	_, html := requestPage(t, s, "/", "en", 200)
	pageChallenge(t, html)
	if !s.guard.AcceptConsent(client) {
		t.Fatal("grant")
	}
	c := tls.Client(dial(t, s, "https"), &tls.Config{InsecureSkipVerify: true})
	defer c.Close()
	_, err := fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: %s\r\nAccept: text/html\r\nConnection: close\r\n\r\n", up.URL, auth)
	check(t, err)
	if got := body(t, readResponse(t, bufio.NewReader(c), 200)); got != "forwarded" {
		t.Fatal(got)
	}
	stop()
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, raw []byte) bool {
		if strings.Contains(string(raw), auth) || r.Result == string(guard.ConsentAccepted) {
			t.Error("unexpected credentials or consent in log")
		}
		return true
	}))
}

func TestConsentPromptExemptions(t *testing.T) {
	for _, mode := range []string{"disabled", "consent", "autoban"} {
		t.Run(mode, func(t *testing.T) {
			c := consentConfig(t)
			setCert(t, c)
			c.Listen.HTTPS = c.Listen.HTTP
			switch mode {
			case "disabled":
				c.Consent.Enabled = false
			case "consent":
				c.Consent.ExemptCIDRs = []string{"127.0.0.1/32"}
			case "autoban":
				c.AutoBan.ExemptCIDRs = []string{"127.0.0.0/8"}
			}
			c.AutoBan.Violations = 100
			s, _ := start(t, c)
			for _, target := range []string{"GET http://example.test/", "CONNECT example.test:443"} {
				conn := tls.Client(dial(t, s, "https"), &tls.Config{InsecureSkipVerify: true})
				defer conn.Close()
				_, err := fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: example.test:443\r\nAccept: text/html\r\n\r\n", target)
				check(t, err)
				// Empty port ACLs still apply, proving that the prompt alone was skipped.
				r := readResponse(t, bufio.NewReader(conn), 403)
				body(t, r)
				if r.Header.Get("Proxy-Authenticate") != "" || !strings.Contains(r.Header.Get("Proxy-Status"), "DENIED_PORT") {
					t.Fatal(r.Header)
				}
			}
		})
	}
}

func TestConsentRedirect(t *testing.T) {
	s, _ := start(t, consentConfig(t, 80))
	const html = "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
	for _, tc := range []struct {
		name, method, target, headers string
		want                          int
		returnToken                   bool
	}{
		{"browser", "GET", "http://other.example/a?b=c", html, 302, true},
		{"navigation", "GET", "http://other.example/", "Sec-Fetch-Mode: navigate\r\nAccept: */*\r\n", 302, true},
		{"document", "GET", "http://other.example/", "Sec-Fetch-Dest: document\r\n", 302, true},
		{"xhtml", "GET", "http://other.example/", "Accept: application/xhtml+xml\r\n", 302, true},
		{"fetch", "GET", "http://other.example/", html + "Sec-Fetch-Dest: empty\r\n", 403, false},
		{"iframe", "GET", "http://other.example/", html + "Sec-Fetch-Dest: iframe\r\nSec-Fetch-Mode: navigate\r\n", 403, false},
		{"excluded", "GET", "http://other.example/", "Accept: text/html;q=0, */*\r\n", 403, false},
		{"absolute https", "GET", "https://other.example/", html, 302, true},
		{"too long", "GET", "http://other.example/" + strings.Repeat("a", maxReturnURL), html, 302, false},
		{"program", "GET", "http://other.example/", "Accept: */*\r\n", 403, false},
		{"no accept", "GET", "http://other.example/", "", 403, false},
		{"form", "POST", "http://other.example/", html + "Content-Length: 0\r\n", 403, false},
		{"tunnel", "CONNECT", "other.example:443", html, 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dial(t, s, "http")
			defer c.Close()
			_, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: other.example\r\n%s\r\n", tc.method, tc.target, tc.headers)
			check(t, err)
			r := readResponse(t, bufio.NewReader(c), tc.want)
			location := ""
			if tc.want == 302 {
				location = consentOrigin(s, "http") + "/"
			}
			if tc.returnToken {
				u, err := r.Location()
				check(t, err)
				tokens := u.Query()["return"]
				target := s.returnTarget(netip.MustParseAddr("127.0.0.1"), tokens, time.Now())
				if target == nil || target.String() != tc.target {
					t.Fatal("redirect did not carry the original URL")
				}
				location += "?return=" + tokens[0]
			}
			if r.Header.Get("Location") != location || r.Header.Get("Cache-Control") != "no-store" || !strings.Contains(r.Header.Get("Proxy-Status"), "DENIED_CONSENT") {
				t.Fatal(r.Header)
			}
			body(t, r)
		})
	}
	if s.stats.Snapshot().Denied["DENIED_CONSENT"] != 13 {
		t.Fatal(s.stats.Snapshot())
	}
}

func TestConsentURL(t *testing.T) {
	cfg := consentConfig(t)
	setCert(t, cfg)
	s, err := newServer(cfg, nil)
	check(t, err)
	s.endpoints["https"] = []string{"127.0.0.1:8443", "[::]:26024", "[::]:443"}
	for _, tc := range []struct{ listener, local, want string }{
		{"http", "192.0.2.1:26021", "https://proxy.example.com:26024/"},
		{"https", "192.0.2.1:26024", "https://proxy.example.com:26024/"},
		{"https", "192.0.2.1:443", "https://proxy.example.com/"},
		{"http3", "[2001:db8::1]:9443", "https://proxy.example.com:26024/"},
	} {
		x := &session{server: s, ci: &connection{name: tc.listener, local: netip.MustParseAddrPort(tc.local)}}
		if got := x.consentURL(); got != tc.want {
			t.Errorf("%s %s: got %s, want %s", tc.listener, tc.local, got, tc.want)
		}
	}
}

func TestConsentSecureListenerRedirect(t *testing.T) {
	cfg := consentConfig(t)
	setCert(t, cfg)
	cfg.Listen.HTTPS, cfg.Listen.HTTP3 = cfg.Listen.HTTP, cfg.Listen.HTTP
	s, _ := start(t, cfg)
	for major, listener := range map[int]string{2: "https", 3: "http3"} {
		tr := consentTransport(t, major)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+s.endpoints[listener][0]+"/a%2Fb?c=d", nil)
		check(t, err)
		req.Host = "other.example:8080"
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Proxy-Authorization", "Basic ZHVtbXk6ZHVtbXk=")
		r, err := tr.RoundTrip(req)
		check(t, err)
		body(t, r)
		if r.StatusCode != 302 {
			t.Fatal(r.Status, r.Proto, r.Header)
		}
		location, err := r.Location()
		check(t, err)
		if r.ProtoMajor != major || location.Scheme+"://"+location.Host != consentOrigin(s, "https") {
			t.Fatal(r.Status, r.Proto, location)
		}
		target := s.returnTarget(netip.MustParseAddr("127.0.0.1"), location.Query()["return"], time.Now())
		if target == nil || target.String() != "http://other.example:8080/a%2Fb?c=d" {
			t.Fatal("lost original site", target)
		}
	}
}

func TestConsentReturnFlow(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.RequestURI)
	}))
	defer up.Close()
	cfg := consentConfig(t, int(addr(up.Listener.Addr()).Port()))
	cfg.Log.StripQuery = true
	s, stop := start(t, cfg)
	proxyURL := &url.URL{Scheme: "http", Host: s.endpoints["http"][0]}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	origin := consentOrigin(s, "http")
	do := func(method, target, data string, status int) (*http.Response, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(data))
		check(t, err)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Language", "en")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", origin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		res, err := client.Do(r)
		check(t, err)
		html := body(t, res)
		if res.StatusCode != status {
			t.Fatalf("%s returned %s, want %d", method, res.Status, status)
		}
		return res, html
	}
	prefix := up.URL + "/a%2Fb?from=private%2Bquery&value="
	target := prefix + strings.Repeat("a", maxReturnURL-len(prefix))
	escaped := strings.ReplaceAll(target, "&", "&amp;")
	res, _ := do(http.MethodGet, target, "", 302)
	location, err := res.Location()
	check(t, err)
	token := location.Query().Get("return")
	if location.Scheme+"://"+location.Host != origin || location.Path != "/" || len(token) != maxReturnToken {
		t.Fatal("missing consent redirect with maximum-size token")
	}
	res, html := do(http.MethodGet, location.String(), "", 200)
	hidden := `name="return" value="` + token + `"`
	assertPageText(t, html, []string{hidden, `href="?lang=ja&amp;return=` + token + `"`}, []string{`http-equiv="refresh"`, escaped})
	if res.Header.Get("Content-Security-Policy") != consentCSP {
		t.Fatal(res.Header)
	}
	_, html = do(http.MethodGet, origin+"/?lang=ja&return="+token, "", 200)
	assertPageText(t, html, []string{hidden, `href="?lang=en&amp;return=` + token + `"`}, nil)
	form := url.Values{"agree": {"yes"}, "challenge": {pageChallenge(t, html)}, "counter": {"0"}, "return": {token}}
	res, _ = do(http.MethodPost, origin+"/consent", form.Encode(), 303)
	if res.Header.Get("Location") != "/?return="+token {
		t.Fatal("expected a same-origin redirect retaining the return token")
	}
	location, err = res.Location()
	check(t, err)
	res, html = do(http.MethodGet, location.String(), "", 200)
	if res.Header.Get("Location") != "" {
		t.Fatal(res.Header)
	}
	assertPageCSP(t, res.Header, html)
	refresh := `<meta http-equiv="refresh" content="1; url=` + escaped + `">`
	link := `<a href="` + escaped + `">` + strings.TrimPrefix(up.URL, "http://") + `</a>`
	assertPageText(t, html, []string{refresh, link, "Consented until", "You can use the proxy now. Returning to the site you were opening.", `href="?lang=ja&amp;return=` + token + `"`}, []string{"<form", "<script"})
	res, html = do(http.MethodGet, origin+"/?lang=ja&return="+token, "", 200)
	assertPageHeaders(t, res.Header, "ja")
	assertPageText(t, html, []string{refresh, link, "同意の有効期限", "プロキシを利用できます。元のサイトへ戻ります。", `href="?lang=en&amp;return=` + token + `"`}, nil)
	res, html = do(http.MethodHead, location.String(), "", 200)
	if html != "" || res.Header.Get("Location") != "" || res.Header.Get("Content-Security-Policy") != pageCSP {
		t.Fatal("unexpected HEAD response")
	}
	_, html = do(http.MethodGet, target, "", 200)
	if html != strings.TrimPrefix(target, up.URL) {
		t.Fatal("the original request target did not reach the upstream")
	}

	stop()
	var accepted int
	port := int(netip.MustParseAddrPort(s.endpoints["http"][0]).Port())
	check(t, accesslog.Scan(cfg.Log.Dir, accesslog.Query{}, func(r *accesslog.Record, raw []byte) bool {
		if strings.Contains(string(raw), token) || strings.Contains(string(raw), "private%2Bquery") || strings.Contains(r.URL, "?") {
			t.Error("access log retained a query or return token")
		}
		if r.Result == string(guard.ConsentAccepted) {
			accepted++
			if r.URL != "http://"+cfg.Server.VisibleHostname+"/consent/"+cfg.Consent.TermsVersion || r.Method != http.MethodPost ||
				r.Status != 303 || r.DestHost != cfg.Server.VisibleHostname || r.DestPort != port || r.DestIP != "" {
				t.Errorf("consent record: %+v", r)
			}
		}
		return true
	}))
	if accepted != 1 {
		t.Fatalf("got %d consent records, want 1", accepted)
	}
}

func TestConsentRejectsInvalidReturns(t *testing.T) {
	cfg := consentConfig(t)
	s, err := newServer(cfg, nil)
	check(t, err)
	client := netip.MustParseAddr("127.0.0.1")
	x := &session{server: s, ci: &connection{client: netip.AddrPortFrom(client, 12345)}, record: new(accesslog.Record)}
	now := time.Now()
	const target = "http://site.test"
	valid := s.returnToken(client, target, now)
	tampered, err := base64.RawURLEncoding.DecodeString(valid)
	check(t, err)
	tampered[len(tampered)-1] ^= 1
	// A valid MAC still requires an allowed URL scheme.
	unsafe := binary.BigEndian.AppendUint64(nil, uint64(now.Add(time.Hour).Unix()))
	unsafe = append(unsafe, "javascript:alert(1)"...)
	unsafe = append(unsafe, s.returnMAC(client, unsafe)...)
	cases := []struct {
		name  string
		value []string
	}{
		{"missing", nil},
		{"expired", []string{s.returnToken(client, target, now.Add(-time.Hour))}},
		{"tampered", []string{base64.RawURLEncoding.EncodeToString(tampered)}},
		{"other client", []string{s.returnToken(netip.MustParseAddr("127.0.0.2"), target, now)}},
		{"challenge", []string{s.challenge(client, now)}},
		{"too long", []string{strings.Repeat("a", maxReturnToken+1)}},
		{"unsigned URL", []string{target}},
		{"javascript URL", []string{"javascript:alert(1)"}},
		{"signed javascript URL", []string{base64.RawURLEncoding.EncodeToString(unsafe)}},
		{"duplicate", []string{valid, valid}},
	}
	request := func(method, target string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+cfg.Server.VisibleHostname+target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		x.info(w, r)
		return w
	}
	noReturn := []string{`name="return"`, `&amp;return=`, `http-equiv="refresh"`, target, "javascript:"}
	for _, tc := range cases {
		t.Run("before consent/"+tc.name, func(t *testing.T) {
			query := url.Values{"return": tc.value, "lang": {"en"}}
			w := request(http.MethodGet, "/?"+query.Encode(), nil)
			assertPageText(t, w.Body.String(), []string{"Agree and start"}, noReturn)
		})
	}
	for _, tc := range cases {
		t.Run("after consent/"+tc.name, func(t *testing.T) {
			form := url.Values{"return": tc.value, "challenge": {s.challenge(client, now)}, "counter": {"0"}, "agree": {"yes"}}
			w := request(http.MethodPost, "/consent", form)
			if w.Code != 303 || w.Header().Get("Location") != "/" {
				t.Fatalf("invalid return changed the consent result: %d %v", w.Code, w.Header())
			}
			query := url.Values{"return": tc.value, "lang": {"en"}}
			w = request(http.MethodGet, "/?"+query.Encode(), nil)
			if w.Code != 200 || w.Header().Get("Location") != "" {
				t.Fatalf("invalid return changed the information response: %d %v", w.Code, w.Header())
			}
			assertPageText(t, w.Body.String(), []string{"Consented until", "You can use the proxy now. Open the site you want again.", `href="?lang=ja"`}, noReturn)
		})
	}
	html := request(http.MethodGet, "/?lang=ja", nil).Body.String()
	assertPageText(t, html, []string{"同意の有効期限", "プロキシを利用できます。開きたいサイトをもう一度開いてください。"}, noReturn)
}

func TestConsentLoggedItems(t *testing.T) {
	for _, agent := range []bool{false, true} {
		cfg := consentConfig(t)
		cfg.Log.LogUserAgent = agent
		s, _ := start(t, cfg)
		for lang, want := range map[string]string{"ja": "接続先など。", "en": "your IP address and the destination."} {
			_, html := requestPage(t, s, "/", lang, 200)
			if strings.Contains(html, want) == agent || strings.Contains(html, "User-Agent") != agent {
				t.Error(lang, agent)
			}
		}
	}
}

func TestConsentPost(t *testing.T) {
	cfg := consentConfig(t)
	cfg.Limits.HeaderTimeout.Duration = 200 * time.Millisecond
	cfg.Listen.SOCKS5 = cfg.Listen.HTTP
	s, _ := start(t, cfg)
	for path, want := range map[string]string{"/robots.txt": "Disallow: /", "/.well-known/security.txt": "Contact:", "/": "同意して利用を開始"} {
		_, html := requestPage(t, s, path, "ja", 200)
		assertPageText(t, html, []string{want}, nil)
	}
	_, html := requestPage(t, s, "/", "en", 200)
	token := pageChallenge(t, html)
	data := url.Values{"challenge": {token}, "counter": {"0"}, "agree": {"yes"}}.Encode()
	for _, tunnel := range []bool{false, true} {
		for _, bad := range []string{"host", "origin", "scheme", "port", "fetch", "duplicate", "type", "oversize", "slow", "bad token", "no agreement"} {
			t.Run(strconv.FormatBool(tunnel)+"/"+bad, func(t *testing.T) {
				host, typ, headers, payload := cfg.Server.VisibleHostname, "application/x-www-form-urlencoded", "", data
				want := 400
				switch bad {
				case "host":
					host = "other.example"
					if tunnel {
						want = 403
					}
				case "origin":
					headers = "Origin: http://other.example\r\n"
				case "scheme":
					headers = "Origin: https://proxy.example.com\r\n"
				case "port":
					headers = "Origin: http://proxy.example.com:81\r\n"
				case "fetch":
					headers = "Sec-Fetch-Site: same-site\r\n"
				case "duplicate":
					payload += "&counter=0"
				case "type":
					typ = "text/plain"
				case "oversize":
					payload += "&extra="
					payload += strings.Repeat("a", maxConsentBody+1-len(payload))
				case "bad token":
					payload = "challenge=invalid&counter=0&agree=yes"
				case "no agreement":
					payload = strings.Replace(data, "agree=yes", "agree=no", 1)
				}
				size := len(payload)
				if bad == "slow" {
					payload = ""
				}
				var c net.Conn
				if tunnel {
					c = localSOCKS(t, s, "proxy.example.com:80")
				} else {
					c = dial(t, s, "http")
				}
				defer c.Close()
				_, err := fmt.Fprintf(c, "POST /consent HTTP/1.1\r\nHost: %s\r\nContent-Type: %s\r\n%sContent-Length: %d\r\nAccept-Language: en\r\n\r\n%s", host, typ, headers, size, payload)
				check(t, err)
				page := body(t, readResponse(t, bufio.NewReader(c), want))
				if bad == "host" {
					assertPageText(t, page, nil, []string{"<script", "<form"})
				} else {
					if pageChallenge(t, page) == token || !strings.Contains(page, "could not verify") {
						t.Fatal("missing error or reused challenge")
					}
				}
				if _, ok := s.guard.Consent(netip.MustParseAddr("127.0.0.1")); ok || len(s.guard.Bans()) > 0 {
					t.Fatal("invalid POST granted or banned")
				}
			})
		}
	}
}

func TestConsentTermsReadable(t *testing.T) {
	cfg := testConfig(t, 80, 443)
	cfg.Consent.Enabled = true
	cfg.Consent.StateFile = ""
	cfg.Server.TermsURL = "https://Terms.example/proxy"
	cfg.Server.PrivacyURL = "https://privacy.example:8443/"
	s, err := newServer(cfg, nil)
	check(t, err)
	x := &session{server: s, ci: &connection{client: netip.MustParseAddrPort("192.0.2.1:1234")}}
	for _, tc := range []struct {
		host string
		port int
		want bool
	}{
		{"terms.example", 443, true},
		{"TERMS.example.", 80, true},
		{"privacy.example", 443, true},
		{"terms.example", 22, false},
		{"cdn.Terms.example", 443, true},
		{"cdn.terms.example", 22, false},
		{"example", 443, false},
		{"evilterms.example", 443, false},
		{"other.example", 443, false},
		{"", 443, false},
	} {
		if got := x.consented(tc.host, tc.port); got != tc.want {
			t.Error(tc.host, tc.port, got)
		}
	}
}
