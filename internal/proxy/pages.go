// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/KuronekoServer/http-proxy-public/internal/version"
)

//go:embed page.html
var pageHTML string

//go:embed page.css
var pageCSS string

//go:embed consent.css
var consentCSS string

//go:embed consent.js
var consentJS string

var (
	page = template.Must(template.New("page").Parse(pageHTML))
	// HTML normalizes line endings before the browser hashes inline CSS.
	newlines      = strings.NewReplacer("\r\n", "\n", "\r", "\n")
	pageStyle     = newlines.Replace(pageCSS)
	consentStyle  = pageStyle + newlines.Replace(consentCSS)
	consentScript = newlines.Replace(consentJS)
	pageCSP       = "default-src 'none'; style-src " + cspHash(pageStyle) +
		"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	consentCSP = "default-src 'none'; style-src " + cspHash(consentStyle) + "; script-src " + cspHash(consentScript) +
		"; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

func cspHash(source string) string {
	hash := sha256.Sum256([]byte(source))
	return "'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) + "'"
}

type pageText struct{ ja, en string }

func (t pageText) In(english bool) string {
	if english {
		return t.en
	}
	return t.ja
}

type pageListener struct {
	Kind      pageText
	Port      string
	Encrypted bool
}

func listPageListeners(endpoints map[string][]string) []pageListener {
	var listeners []pageListener
	for _, kind := range []struct {
		key       string
		label     pageText
		encrypted bool
	}{
		{"https", pageText{"HTTPS プロキシ", "HTTPS proxy"}, true},
		{"http3", pageText{"HTTP/3 プロキシ", "HTTP/3 proxy"}, true},
		{"socks5_tls", pageText{"SOCKS5（TLS）", "SOCKS5 over TLS"}, true},
		{"http", pageText{"HTTP プロキシ", "HTTP proxy"}, false},
		{"socks5", pageText{"SOCKS5", "SOCKS5"}, false},
	} {
		seen := make(map[string]bool)
		for _, address := range endpoints[kind.key] {
			host, port, err := net.SplitHostPort(address)
			if err != nil || seen[port] {
				continue
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || ip.Unmap().IsLoopback() {
				continue
			}
			listeners = append(listeners, pageListener{kind.label, port, kind.encrypted})
			seen[port] = true
		}
	}
	return listeners
}

var languageRange = regexp.MustCompile(`(?i)^([a-z]{1,8}(?:-[a-z0-9]{1,8})*|\*)(?:[ \t]*;[ \t]*q=(0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?))?$`)

func preferredPageLanguage(headers []string) string {
	type preference struct {
		weight float64
		order  int
	}
	prefs := make(map[string]preference, 3)
	for i, entry := range strings.Split(strings.Join(headers, ","), ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		match := languageRange.FindStringSubmatch(entry)
		if match == nil {
			return "ja"
		}
		lang, _, _ := strings.Cut(strings.ToLower(match[1]), "-")
		if lang != "ja" && lang != "en" && lang != "*" {
			continue
		}
		weight := 1.0
		if match[2] != "" {
			weight, _ = strconv.ParseFloat(match[2], 64) // validated by languageRange
		}
		if prev, ok := prefs[lang]; !ok || weight > prev.weight {
			prefs[lang] = preference{weight, i}
		}
	}
	ja, ok := prefs["ja"]
	if !ok {
		ja = prefs["*"]
	}
	en, ok := prefs["en"]
	if !ok {
		en = prefs["*"]
	}
	if en.weight > ja.weight || (en.weight == ja.weight && en.weight > 0 && en.order < ja.order) {
		return "en"
	}
	return "ja"
}

var statusJapanese = map[int]string{
	400: "リクエストが不正です",
	403: "アクセス拒否",
	429: "リクエスト数の上限超過",
	502: "中継エラー",
	503: "サービス利用不可",
	504: "中継のタイムアウト",
}

type pageData struct {
	config.Server
	Blocked, ProxyAuthPrompt         bool
	Style                            template.CSS
	Lang, Name, Description          string
	Status, Message, Client, Contact string
	Code                             guard.Reason
	English, RecommendEncryption     bool
	Listeners                        []pageListener
	RetentionDays                    int
	LogUserAgent                     bool
	When                             time.Time
	Version                          string
	ConsentURL, Challenge, Duration  string
	ReturnToken                      string
	ReturnURL, ReturnHost            string
	Difficulty                       int
	Until                            time.Time
	Script                           template.JS
}

func durationText(d time.Duration) pageText {
	n, unit := int64(d/time.Second), pageText{"秒", "second"}
	if d%time.Hour == 0 {
		n, unit = int64(d/time.Hour), pageText{"時間", "hour"}
	} else if d%time.Minute == 0 {
		n, unit = int64(d/time.Minute), pageText{"分", "minute"}
	}
	if n != 1 {
		unit.en += "s"
	}
	return pageText{fmt.Sprintf("%d %s", n, unit.ja), fmt.Sprintf("%d %s", n, unit.en)}
}

// Only fixed categories may reach the public page, never an operator's note.
func blockReason(b guard.Ban) pageText {
	if b.Source != "auto" {
		return pageText{"運営者による利用制限", "Blocked by the operator"}
	}
	switch b.Reason {
	case "auto: TRAP_DOMAIN":
		return pageText{"接続が禁止されているサイトへのアクセス", "Connection to a prohibited site"}
	case "auto: LOGIN_ATTEMPTS":
		return pageText{"ログインの繰り返し", "Repeated login attempts"}
	case "auto: DEST_ATTEMPTS":
		return pageText{"同じ宛先へのアクセスの集中", "Concentrated access to one destination"}
	case "auto: SCAN":
		return pageText{"多数の宛先への接続失敗", "Failed connections to many destinations"}
	default:
		return pageText{"違反の繰り返し", "Too many violations"}
	}
}

func (x *session) render(w http.ResponseWriter, r *http.Request, code int, reason guard.Reason, msg pageText) {
	s := x.server
	cfg := s.cfg.Server
	var query url.Values
	lang := ""
	if reason == guard.OK {
		query = r.URL.Query()
		lang = query.Get("lang")
	}
	if lang != "en" && lang != "ja" {
		lang = preferredPageLanguage(r.Header.Values("Accept-Language"))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", pageCSP)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Set("Content-Language", lang)
	var ban guard.Ban
	if reason == guard.Banned {
		ban = s.guard.ActiveBan(x.ci.client.Addr())
		if !ban.Expires.IsZero() {
			w.Header().Set("Retry-After", ban.Expires.UTC().Format(http.TimeFormat))
		}
	}
	data := pageData{Server: cfg, Style: template.CSS(pageStyle), Lang: lang, English: lang == "en",
		Name: cfg.ServiceName, Contact: "mailto:" + url.PathEscape(cfg.AbuseContact)}
	if data.Name == "" {
		data.Name = (pageText{"公開プロキシ", "Public proxy"}).In(data.English)
	}
	if reason == guard.OK {
		if s.cfg.Consent.Enabled {
			client := x.ci.client.Addr()
			now := time.Now()
			tokens := query["return"]
			if r.Method == http.MethodPost {
				tokens = r.PostForm["return"]
			}
			target := s.returnTarget(client, tokens, now)
			if target != nil {
				data.ReturnToken = tokens[0]
			}
			until, ok := s.guard.Consent(client)
			if !ok || code == http.StatusBadRequest {
				data.Client = client.String()
				data.Challenge = s.challenge(client, now)
				data.Difficulty = s.cfg.Consent.Difficulty
				data.Duration = durationText(s.cfg.Consent.Duration.Duration).In(data.English)
				data.Message = msg.In(data.English)
				data.Script = template.JS(consentScript)
				data.Style = template.CSS(consentStyle)
				w.Header().Set("Content-Security-Policy", consentCSP)
			} else {
				data.Until = until.In(s.loc)
				if !until.IsZero() && r.URL.Path == "/" && target != nil {
					// Chrome applies form-action to the POST's redirect chain.
					data.ReturnURL, data.ReturnHost = target.String(), target.Host
				}
			}
		}
		data.Description = cfg.ServiceDescription
		if data.Description == "" {
			data.Description = (pageText{"このサーバーは公開プロキシです。不正利用を禁止しています。", "This server is a public proxy. Abuse is prohibited."}).In(data.English)
		}
		data.Listeners = s.pageListeners
		if n := len(data.Listeners); n > 0 {
			data.RecommendEncryption = data.Listeners[0].Encrypted && !data.Listeners[n-1].Encrypted
		}
		data.RetentionDays = s.cfg.Log.RetentionDays
		data.LogUserAgent = s.cfg.Log.LogUserAgent
		data.When = time.Now().In(s.loc)
		if !cfg.SuppressVersion {
			data.Version = version.Version
		}
	} else {
		title := pageText{statusJapanese[code], http.StatusText(code)}
		if reason == guard.Banned || reason == guard.ClientDenied {
			data.Blocked = true
			title = pageText{"この IP アドレスからはプロキシを利用できません", "This IP address is blocked from using this proxy"}
			msg = blockReason(ban)
			data.When = ban.Expires.In(s.loc)
		}
		if reason == guard.LogQuota {
			title = pageText{"アクセスログの上限超過", "Daily access log limit reached"}
		}
		if reason == guard.ConsentDenied {
			data.ConsentURL = x.consentURL()
			title = pageText{"利用には同意が必要です", "Agreement required"}
			if code == http.StatusProxyAuthRequired {
				data.ProxyAuthPrompt = true
				w.Header().Set("Proxy-Authenticate", `Basic realm="Consent required at `+data.ConsentURL+` - do not enter real credentials"`)
			}
			if code == http.StatusFound && r.Method == http.MethodConnect {
				// CONNECT carries no page path. Never fabricate a return URL.
				w.Header().Set("Location", data.ConsentURL)
			} else if code == http.StatusFound {
				location := data.ConsentURL
				target := *r.URL
				if r.ProtoMajor >= 2 {
					// As in ServeHTTP, plain HTTP requests over a secure
					// proxy have :authority in Host and a relative URL.
					target.Scheme, target.Host = "http", r.Host
				}
				data.ReturnToken = s.returnToken(x.ci.client.Addr(), target.String(), time.Now())
				if data.ReturnToken != "" {
					location += "?return=" + data.ReturnToken
				}
				w.Header().Set("Location", location)
			}
		}
		data.Status = fmt.Sprintf("%d %s", code, title.In(data.English))
		data.Message, data.Code, data.Client = msg.In(data.English), reason, x.record.ClientIP
	}
	x.record.Status = code
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_ = page.Execute(w, data)
	}
}

func (x *session) info(w http.ResponseWriter, r *http.Request) {
	if x.server.cfg.Consent.Enabled && r.Method == http.MethodPost && r.URL.Path == "/consent" {
		x.consent(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		x.reject(w, r, guard.MethodDenied, nil)
		return
	}
	x.record.Status = 200
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	switch r.URL.Path {
	case "/robots.txt":
		fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
	case "/.well-known/security.txt":
		fmt.Fprintf(w, "Contact: mailto:%s\r\nExpires: %s\r\n", x.server.cfg.Server.AbuseContact, time.Now().UTC().AddDate(0, 6, 0).Format(time.RFC3339))
	default:
		x.render(w, r, http.StatusOK, guard.OK, pageText{})
	}
}

func (s *Server) proxyStatus(w http.ResponseWriter, kind string, reason guard.Reason) {
	w.Header().Set("Proxy-Status", fmt.Sprintf("%q; error=%s; details=%q", s.cfg.Server.VisibleHostname, kind, reason))
}

// Take people to the consent page. Programs that fetch data over plain HTTP
// must get an error, not a page in place of their file. CONNECT has no such
// option: browsers ignore its reply.
func wantsConsentPage(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ContentLength > 0 || r.Header.Get("Upgrade") != "" {
		return false
	}
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document"
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	for _, line := range r.Header.Values("Accept") {
		for item := range strings.SplitSeq(line, ",") {
			kind, params, err := mime.ParseMediaType(item)
			if err == nil && (kind == "text/html" || kind == "application/xhtml+xml") {
				if q, ok := params["q"]; ok {
					if weight, err := strconv.ParseFloat(q, 64); err != nil || !(weight > 0 && weight <= 1) {
						continue
					}
				}
				return true
			}
		}
	}
	return false
}

func (x *session) reject(w http.ResponseWriter, r *http.Request, reason guard.Reason, err error) {
	x.failure(reason, err)
	status, kind := 403, "http_request_denied"
	msg := pageText{"アクセスが拒否されました。", "Access was denied."}
	switch reason {
	case guard.BadRequest:
		status, kind, msg = 400, "http_request_error", pageText{"リクエストの形式が正しくありません。", "The request format is invalid."}
	case guard.ConsentDenied:
		navigation := wantsConsentPage(r)
		// Only offer Basic on an encrypted proxy connection. Ignore the
		// credentials entirely. The consent form is still mandatory.
		prompt := r.TLS != nil && (navigation || r.Method == http.MethodConnect)
		if prompt && r.Header.Get("Proxy-Authorization") == "" {
			status = http.StatusProxyAuthRequired
		} else if navigation || prompt {
			status = http.StatusFound
		}
	case guard.DestIPDenied:
		kind = "destination_ip_prohibited"
	case guard.SelfDenied:
		kind, msg = "proxy_loop_detected", pageText{"プロキシへの再接続を拒否しました。", "A connection back to this proxy was refused."}
	case guard.ReqRateLimited:
		status, msg = 429, pageText{"リクエスト数が上限に達しました。", "The request limit was reached."}
	case guard.LogQuota:
		status, msg = 429, pageText{"この接続元の本日分のアクセスログが上限に達しました。日付が変わってから再度お試しください。", "The daily access log limit for this client has been reached. Please try again after midnight in the proxy's time zone."}
	case guard.ServerFull, guard.DestBusy, guard.DestRateLimited:
		status, kind, msg = 503, "connection_limit_reached", pageText{"接続先への通信を制限しています。", "Connections to the destination are being limited."}
	case guard.DNSFailure:
		status, kind, msg = 502, "dns_error", pageText{"接続先の名前を解決できません。", "The destination name could not be resolved."}
	case guard.ConnectFailed:
		status, kind, msg = 502, "destination_unavailable", pageText{"接続先に接続できません。", "The proxy could not connect to the destination."}
	case guard.ConnectTimeout:
		status, kind, msg = 504, "connection_timeout", pageText{"接続がタイムアウトしました。", "The connection timed out."}
	case guard.UpstreamError:
		status, kind, msg = 502, "http_protocol_error", pageText{"接続先との通信に失敗しました。", "Communication with the destination failed."}
	}
	banned := reason == guard.Banned || x.server.guard.IsBanned(x.ci.client.Addr())
	drop := banned || reason == guard.ReqRateLimited || reason == guard.LogQuota
	if r.ProtoMajor == 1 && (drop || reason == guard.ConsentDenied || r.ContentLength != 0) {
		w.Header().Set("Connection", "close")
		r.Close = true
	}
	x.server.proxyStatus(w, kind, reason)
	// A failure can itself trip a ban. Preserve its original log and Proxy-Status.
	if banned {
		status, reason = http.StatusForbidden, guard.Banned
	}
	x.render(w, r, status, reason, msg)
	if drop && r.ProtoMajor >= 2 && x.ci.closing.CompareAndSwap(false, true) {
		// Allow the final stream response to leave before closing the transport.
		time.AfterFunc(150*time.Millisecond, x.ci.close)
		_ = http.NewResponseController(w).Flush()
	}
}
