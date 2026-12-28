// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/version"
)

func requestPage(t *testing.T, s *Server, target, language string, status int) (http.Header, string) {
	t.Helper()
	c := dial(t, s, "http")
	defer c.Close()
	_, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nAccept-Language: %s\r\n\r\n", target, s.cfg.Server.VisibleHostname, language)
	check(t, err)
	r := readResponse(t, bufio.NewReader(c), status)
	return r.Header, body(t, r)
}

func assertPageText(t *testing.T, html string, present, absent []string) {
	t.Helper()
	for _, want := range present {
		if !strings.Contains(html, want) {
			t.Errorf("page missing %q", want)
		}
	}
	for _, unwanted := range absent {
		if strings.Contains(html, unwanted) {
			t.Errorf("page unexpectedly contains %q", unwanted)
		}
	}
}

func assertPageHeaders(t *testing.T, h http.Header, lang string) {
	t.Helper()
	for name, want := range map[string]string{
		"Content-Language": lang,
		"Content-Type":     "text/html; charset=utf-8",
		"Vary":             "Accept-Language",
		"Cache-Control":    "no-store",
		"X-Robots-Tag":     "noindex, nofollow",
	} {
		if got := h.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func assertPageCSP(t *testing.T, h http.Header, html string) {
	t.Helper()
	_, tail, found := strings.Cut(html, "<style>")
	style, _, closed := strings.Cut(tail, "</style>")
	if !found || !closed || len(style) == 0 || len(style) > 2500 {
		t.Fatalf("missing style or unexpected size: %d bytes", len(style))
	}
	hash := sha256.Sum256([]byte(style))
	want := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) + "'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	if got := h.Get("Content-Security-Policy"); got != want {
		t.Errorf("CSP = %q, want %q", got, want)
	}
}

// Exercise public listener descriptions without binding public sockets.
func informationPage(t *testing.T, c *config.Config, endpoints map[string][]string, target, language string) (http.Header, string) {
	t.Helper()
	s, err := newServer(c, nil)
	check(t, err)
	s.pageListeners = listPageListeners(endpoints)
	x := &session{server: s, record: new(accesslog.Record)}
	w := httptest.NewRecorder()
	raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nAccept-Language: %s\r\n\r\n", target, c.Server.VisibleHostname, language)
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	check(t, err)
	x.info(w, r)
	return w.Header(), w.Body.String()
}

func TestInformationPageDefaultsAndLanguage(t *testing.T) {
	c := testConfig(t)
	const port = "8080"
	endpoints := map[string][]string{"http": {"127.0.0.1:8081", "0.0.0.0:" + port}}
	for _, tt := range []struct{ name, target, header, lang string }{
		{"default", "/", "", "ja"},
		{"weighted regional preference", "/", "ja-JP;q=0.4, fr, EN-GB;q=0.9", "en"},
		{"fallback order on tie", "/", "en, ja", "en"},
		{"excluded English", "/", "en;q=0, *;q=1", "ja"},
		{"excluded Japanese", "/", "ja;q=0, *;q=1", "en"},
		{"multiple fields", "/", "ja;q=0.3\r\nAccept-Language: en", "en"},
		{"unsupported", "/", "fr-FR, de;q=0.7", "ja"},
		{"malformed quality", "/", "en;q=bogus", "ja"},
		{"out of range quality", "/", "en;q=1.2", "ja"},
		{"malformed range", "/", "en-", "ja"},
		{"explicit English", "/?lang=en", "ja", "en"},
		{"explicit Japanese", "/?lang=ja", "en", "ja"},
		{"unsupported query", "/?lang=fr", "en", "en"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, html := informationPage(t, c, endpoints, tt.target, tt.header)
			assertPageHeaders(t, h, tt.lang)
			assertPageCSP(t, h, html)
			assertPageText(t, html, []string{`<html lang="` + tt.lang + `">`, `mailto:abuse@example.com`, `<dd><code>proxy.example.com</code></dd>`, `<td class="port">` + port + `</td>`, `<time datetime="`},
				[]string{"kproxy/", "Terms of service", "Privacy policy", "利用規約", "プライバシーポリシー", "your client supports it", "方式を推奨します"})
			if tt.lang == "en" {
				assertPageText(t, html, []string{"<title>Public proxy</title>", "<h1>Public proxy</h1>", "This server is a public proxy. Abuse is prohibited.", "How to connect", "HTTP proxy", "<td>No</td>", "180 days", `href="?lang=ja"`, "source IP address and port"}, []string{"公開プロキシ"})
			} else {
				assertPageText(t, html, []string{"<title>公開プロキシ</title>", "<h1>公開プロキシ</h1>", "このサーバーは公開プロキシです。不正利用を禁止しています。", "接続方法", "HTTP プロキシ", "<td>なし</td>", "180 日間", `href="?lang=en"`, "送信元 IP アドレスとポート"}, []string{"Public proxy"})
			}
		})
	}
}

func TestInformationPageCustom(t *testing.T) {
	c := testConfig(t)
	c.Server.ServiceName = `Proxy <East> & "West"`
	c.Server.ServiceDescription = `<script>alert("test")</script> & info`
	c.Server.OperatorName = "Example & Co."
	c.Server.TermsURL = "https://example.com/terms?a=1&b=2"
	c.Server.PrivacyURL = "https://example.com/privacy"
	c.Server.SuppressVersion = false
	c.Log.RetentionDays = 365
	endpoints := map[string][]string{"http": {"127.0.0.1:8081", "0.0.0.0:8080"}, "https": {"0.0.0.0:8443"}}
	for _, lang := range []string{"en", "ja"} {
		t.Run(lang, func(t *testing.T) {
			_, html := informationPage(t, c, endpoints, "/?lang="+lang, "")
			assertPageText(t, html, []string{
				`<title>Proxy &lt;East&gt; &amp; &#34;West&#34;</title>`, `<h1>Proxy &lt;East&gt; &amp; &#34;West&#34;</h1>`,
				`<p>&lt;script&gt;alert(&#34;test&#34;)&lt;/script&gt; &amp; info</p>`, "Example &amp; Co.",
				`href="https://example.com/terms?a=1&amp;b=2"`, `href="https://example.com/privacy"`, "kproxy/" + version.Version,
			}, []string{"<script>", "Proxy <East>"})
			if lang == "en" {
				assertPageText(t, html, []string{"HTTPS proxy", "HTTP proxy", "<td>Yes</td>", "<td>No</td>", "Use an encrypted connection", "365 days"}, nil)
				if strings.Index(html, "HTTPS proxy") > strings.Index(html, "HTTP proxy") {
					t.Error("encrypted listener must be listed first")
				}
			} else {
				assertPageText(t, html, []string{"HTTPS プロキシ", "HTTP プロキシ", "<td>あり</td>", "<td>なし</td>", "方式を推奨します", "365 日間"}, nil)
			}
			if strings.Count(html, `<td class="port">`) != 2 {
				t.Error("only the two non-loopback listeners should be listed")
			}
		})
	}
}

func TestInformationPageLoopbackOnly(t *testing.T) {
	c := testConfig(t)
	c.Log.RetentionDays = 0
	c.Server.PrivacyURL = "https://example.com/privacy"
	s, _ := start(t, c)
	_, html := requestPage(t, s, "/", "en", 200)
	assertPageText(t, html, []string{"Connections are logged", `href="https://example.com/privacy"`},
		[]string{"How to connect", "<table>", "normally kept", "0 days", "Terms of service"})
}

func TestPageLegalLinks(t *testing.T) {
	const termsURL, privacyURL, policyURL = "https://example.com/terms", "https://example.com/privacy", "https://example.com/policy"
	for _, tt := range []struct {
		name, terms, privacy, policy, wantTerms string
	}{
		{"neither", "", "", "", ""},
		{"terms only", termsURL, "", "", termsURL},
		{"privacy only", "", privacyURL, "", ""},
		{"both", termsURL, privacyURL, "", termsURL},
		{"legacy fallback", "", "", policyURL, policyURL},
		{"terms take precedence", termsURL, privacyURL, policyURL, termsURL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := testConfig(t, 443)
			c.Server.TermsURL, c.Server.PrivacyURL, c.Server.PolicyURL = tt.terms, tt.privacy, tt.policy
			s, _ := start(t, c)
			for _, lang := range []struct{ name, terms, privacy, logNotice string }{
				{"en", "Terms of service", "Privacy policy", "Connections are logged"},
				{"ja", "利用規約", "プライバシーポリシー", "アクセスログに記録しています"},
			} {
				var links []string
				if tt.wantTerms != "" {
					links = append(links, fmt.Sprintf(`<a href="%s">%s</a>`, tt.wantTerms, lang.terms))
				}
				if tt.privacy != "" {
					links = append(links, fmt.Sprintf(`<a href="%s">%s</a>`, tt.privacy, lang.privacy))
				}
				for _, page := range []struct {
					name, target, marker, after, separator string
					status                                 int
				}{
					{"info", "/", lang.logNotice, "</section>", "<br>", 200},
					{"error", "http://example.net:25/", "</dl>", "</main>", " · ", 403},
				} {
					t.Run(lang.name+"/"+page.name, func(t *testing.T) {
						_, html := requestPage(t, s, page.target, lang.name, page.status)
						_, content, found := strings.Cut(html, page.marker)
						if !found {
							t.Fatalf("page missing %q", page.marker)
						}
						if page.status == 200 {
							_, content, _ = strings.Cut(content, "</p>")
						}
						got, _, found := strings.Cut(content, page.after)
						want := ""
						if len(links) > 0 {
							want = "<p>" + strings.Join(links, page.separator) + "</p>"
						}
						if !found || strings.TrimSpace(got) != want {
							t.Errorf("links = %q, want %q", strings.TrimSpace(got), want)
						}
					})
				}
			}
		})
	}
}

func TestPageListenerSelection(t *testing.T) {
	for _, tt := range []struct {
		name      string
		endpoints map[string][]string
		want      []string
	}{
		{"all kinds", map[string][]string{
			"http":  {"127.0.0.2:9000", "[::]:8080", "0.0.0.0:8080", "192.0.2.1:8081"},
			"https": {"[::1]:443", "0.0.0.0:443"}, "http3": {"[2001:db8::1]:443"},
			"socks5_tls": {"[::ffff:127.2.3.4]:9999", "0.0.0.0:1081"}, "socks5": {"[::]:1080"},
		}, []string{"HTTPS proxy 443 true", "HTTP/3 proxy 443 true", "SOCKS5 over TLS 1081 true", "HTTP proxy 8080 false", "HTTP proxy 8081 false", "SOCKS5 1080 false"}},
		{"encrypted only", map[string][]string{"https": {"[::]:443"}, "http": {}, "socks5": {"[::1]:1080"}}, []string{"HTTPS proxy 443 true"}},
		{"loopback or disabled", map[string][]string{"http": {"127.0.0.1:8080"}, "socks5": {}, "http3": {"[::1]:443"}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, listener := range listPageListeners(tt.endpoints) {
				got = append(got, fmt.Sprintf("%s %s %t", listener.Kind.In(true), listener.Port, listener.Encrypted))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("listeners = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestErrorPage(t *testing.T) {
	c := testConfig(t, 443)
	c.Server.ServiceName = "Proxy <East>"
	c.Server.ServiceDescription = "Information page description"
	c.Server.SuppressVersion = false
	s, _ := start(t, c)
	for _, tt := range []struct{ header, query, lang, status, message string }{
		{"en", "ja", "en", "403 Forbidden", "Access was denied."},
		{"en;q=invalid", "en", "ja", "403 アクセス拒否", "アクセスが拒否されました。"},
	} {
		t.Run(tt.lang, func(t *testing.T) {
			h, html := requestPage(t, s, "http://example.net:25/?lang="+tt.query, tt.header, 403)
			assertPageHeaders(t, h, tt.lang)
			assertPageCSP(t, h, html)
			assertPageText(t, html, []string{`<html lang="` + tt.lang + `">`, "<h1>" + tt.status + "</h1>", "<title>" + tt.status + " | Proxy &lt;East&gt;</title>",
				tt.message, "<code>DENIED_PORT</code>", "<code>127.0.0.1</code>", `href="mailto:abuse@example.com"`},
				[]string{"?lang=", "<table>", "<footer>", c.Server.ServiceDescription})
			if got := h.Get("Proxy-Status"); got != `"proxy.example.com"; error=http_request_denied; details="DENIED_PORT"` {
				t.Errorf("Proxy-Status = %q", got)
			}
		})
	}
}

func TestInformationPageHead(t *testing.T) {
	s, _ := start(t, consentConfig(t))
	client := netip.MustParseAddr("127.0.0.1")
	if !s.guard.AcceptConsent(client) {
		t.Fatal("failed to grant consent")
	}
	const target = "http://other.example/"
	query := "?return=" + s.returnToken(client, target, time.Now())
	c := dial(t, s, "http")
	b := bufio.NewReader(c)
	host := s.cfg.Server.VisibleHostname
	_, err := fmt.Fprintf(c, "HEAD /%s&lang=en HTTP/1.1\r\nHost: %s\r\n\r\nGET /%s HTTP/1.1\r\nHost: %s\r\n\r\n", query, host, query, host)
	check(t, err)
	r, err := http.ReadResponse(b, &http.Request{Method: http.MethodHead})
	check(t, err)
	if r.StatusCode != http.StatusOK || body(t, r) != "" {
		t.Fatalf("unexpected HEAD response: %s", r.Status)
	}
	assertPageHeaders(t, r.Header, "en")
	// A payload on the HEAD response would break parsing the following GET response.
	get := readResponse(t, b, 200)
	html := body(t, get)
	assertPageCSP(t, r.Header, html)
	assertPageText(t, html, []string{`<meta http-equiv="refresh" content="1; url=` + target + `">`}, nil)
}
