// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/KuronekoServer/http-proxy-public/internal/version"
)

var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{{.Title}} | {{.Host}}</title>
<main><h1>{{.Title}}</h1>
{{if .Code}}<p>{{.Message}} / <span lang="en">{{.English}}</span></p>
<p>エラーコード / Error code <code>{{.Code}}</code></p>
<p>クライアント IP / Client IP <code>{{.Client}}</code></p>
{{else}}<p>このサーバーは公開プロキシです。不正利用を禁止しています。</p>{{end}}
{{if .Operator}}<p>運営者 / Operator {{.Operator}}</p>{{end}}
<p>不正利用の連絡先 / Report abuse <a href="mailto:{{.Contact}}">{{.Contact}}</a></p>
{{if .Policy}}<p><a href="{{.Policy}}">利用方針 / Policy</a></p>{{end}}
<footer>Generated {{.When}} by {{.Host}}{{if .Version}} (kproxy/{{.Version}}){{end}}</footer></main></html>`))

func (x *session) render(w http.ResponseWriter, code int, reason guard.Reason, msg string) {
	s := x.server
	cfg := s.cfg.Server
	v := ""
	if !cfg.SuppressVersion {
		v = version.Version
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	x.record.Status = code
	w.WriteHeader(code)
	title := "公開プロキシ"
	if code >= 400 {
		title = fmt.Sprintf("%d %s", code, http.StatusText(code))
	}
	_ = page.Execute(w, map[string]any{"Title": title, "Code": reason, "Message": msg, "English": http.StatusText(code),
		"Host": cfg.VisibleHostname, "Client": x.record.ClientIP, "Contact": cfg.AbuseContact, "Policy": cfg.PolicyURL,
		"Operator": cfg.OperatorName, "Version": v, "When": time.Now().In(s.loc).Format("2006-01-02 15:04:05 MST (-0700)")})
}

func (x *session) info(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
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
		x.render(w, 200, guard.OK, "")
	}
}

func (x *session) reject(w http.ResponseWriter, r *http.Request, reason guard.Reason, err error) {
	x.failure(reason, err)
	status, kind, msg := 403, "http_request_denied", "アクセスが拒否されました。"
	switch reason {
	case guard.BadRequest:
		status, kind, msg = 400, "http_request_error", "リクエストの形式が正しくありません。"
	case guard.DestIPDenied:
		kind = "destination_ip_prohibited"
	case guard.SelfDenied:
		kind, msg = "proxy_loop_detected", "プロキシへの再接続を拒否しました。"
	case guard.ReqRateLimited:
		status, msg = 429, "リクエスト数が上限に達しました。"
	case guard.ServerFull, guard.DestBusy, guard.DestRateLimited:
		status, kind, msg = 503, "connection_limit_reached", "接続先への通信を制限しています。"
	case guard.DNSFailure:
		status, kind, msg = 502, "dns_error", "接続先の名前を解決できません。"
	case guard.ConnectFailed:
		status, kind, msg = 502, "destination_unavailable", "接続先に接続できません。"
	case guard.ConnectTimeout:
		status, kind, msg = 504, "connection_timeout", "接続がタイムアウトしました。"
	case guard.UpstreamError:
		status, kind, msg = 502, "http_protocol_error", "接続先との通信に失敗しました。"
	}
	drop := reason == guard.Banned || reason == guard.ReqRateLimited || x.server.guard.IsBanned(x.ci.client.Addr())
	if r.ProtoMajor == 1 && (drop || r.ContentLength != 0) {
		w.Header().Set("Connection", "close")
		r.Close = true
	}
	w.Header().Set("Proxy-Status", fmt.Sprintf("%q; error=%s; details=%q", x.server.cfg.Server.VisibleHostname, kind, reason))
	x.render(w, status, reason, msg)
	if drop && r.ProtoMajor >= 2 && x.ci.closing.CompareAndSwap(false, true) {
		// Allow the final stream response to leave before closing the transport.
		time.AfterFunc(150*time.Millisecond, x.ci.close)
		_ = http.NewResponseController(w).Flush()
	}
}
