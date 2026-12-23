// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package dashboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"github.com/KuronekoServer/http-proxy-public/internal/proxy"
	"github.com/KuronekoServer/http-proxy-public/internal/stats"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Log.Dir = t.TempDir()
	cfg.AutoBan.StateFile = ""
	cfg.Dashboard.Enabled = true
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Dashboard.PasswordHash = string(hash)
	p, err := proxy.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg.Dashboard, p.Dashboard(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, "http://localhost:9090"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:34567"
	r.SetBasicAuth("admin", "test-password")
	r.Header.Set("Origin", "http://localhost:9090")
	r.Header.Set("X-KProxy-CSRF", "1")
	return r
}

func dispatch(t *testing.T, s *Server, r *http.Request, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: %d, want %d: %s", r.Method, r.URL.Path, w.Code, want, w.Body)
	}
	return w
}

func TestAuthenticationAndHeaders(t *testing.T) {
	s := newTestServer(t)
	r := request("GET", "/api/overview", "")
	r.Header.Del("Authorization")
	w := dispatch(t, s, r, http.StatusUnauthorized)
	want := map[string]string{
		"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
		"WWW-Authenticate": `Basic realm="kproxy admin", charset="UTF-8"`,
	}
	for name, value := range want {
		if got := w.Header().Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("unexpected CSP %q", csp)
	}
	dispatch(t, s, request("GET", "/", ""), http.StatusOK)
	dispatch(t, s, request("GET", "/dashboard.js", ""), http.StatusOK)
	w = dispatch(t, s, request("GET", "/api/settings", ""), http.StatusOK)
	if strings.Contains(w.Body.String(), "password_hash") || strings.Contains(w.Body.String(), "cert_file") {
		t.Fatal("settings exposed credential fields")
	}
}

func TestCIDRBeforeAuthentication(t *testing.T) {
	s := newTestServer(t)
	r := request("GET", "/api/overview", "")
	r.RemoteAddr = "192.0.2.11:34567"
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	w := dispatch(t, s, r, http.StatusForbidden)
	if w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("credential challenge for blocked peer")
	}
}

func TestFailedLoginsLimitedPerPeer(t *testing.T) {
	s := newTestServer(t)
	for i := 0; i < 6; i++ {
		r := request("GET", "/api/overview", "")
		r.SetBasicAuth("admin", "wrong")
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		dispatch(t, s, r, want)
	}
	r := request("GET", "/api/overview", "")
	r.RemoteAddr = "127.0.0.2:10000"
	dispatch(t, s, r, http.StatusOK)
}

func TestCSRF(t *testing.T) {
	s := newTestServer(t)
	for _, headers := range []struct{ marker, origin string }{
		{"", "http://localhost:9090"}, {"1", ""}, {"1", "https://localhost:9090"}, {"1", "http://other.example"},
	} {
		r := request("POST", "/api/bans", `{"prefix":"192.0.2.0/24","reason":"test","duration_seconds":60}`)
		r.Header.Set("X-KProxy-CSRF", headers.marker)
		r.Header.Set("Origin", headers.origin)
		dispatch(t, s, r, http.StatusForbidden)
	}
	if len(s.deps.Guard.Bans()) != 0 {
		t.Fatal("rejected POST changed ban list")
	}
}

func TestBanRoundTripAndKillAudit(t *testing.T) {
	s := newTestServer(t)
	dispatch(t, s, request("POST", "/api/bans", `{"prefix":"192.0.2.1/24","reason":"test","duration_seconds":60}`), http.StatusCreated)
	w := dispatch(t, s, request("GET", "/api/bans", ""), http.StatusOK)
	var bans []guard.Ban
	if err := json.Unmarshal(w.Body.Bytes(), &bans); err != nil || len(bans) != 1 || bans[0].Prefix.String() != "192.0.2.0/24" ||
		bans[0].Source != "manual" || bans[0].Expires.Sub(bans[0].Created) != time.Minute {
		t.Fatalf("unexpected bans: %s (%v)", w.Body, err)
	}
	dispatch(t, s, request("DELETE", "/api/bans", `{"prefix":"192.0.2.0/24"}`), http.StatusNoContent)
	if len(s.deps.Guard.Bans()) != 0 {
		t.Fatal("ban was not removed")
	}
	session := &stats.Session{ID: "test-session", ConnID: "test-conn"}
	s.deps.Stats.Register(session, nil)
	dispatch(t, s, request("POST", "/api/sessions/kill", `{"id":"test-session"}`), http.StatusNoContent)
	if session.StopReason() != string(guard.Killed) {
		t.Fatalf("stop reason: %q", session.StopReason())
	}
	checkAudit(t, s, "ban", "unban", "kill")
}

func TestAuditFailurePreventsBan(t *testing.T) {
	s := newTestServer(t)
	if err := os.Mkdir(filepath.Join(s.deps.LogDir, auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	dispatch(t, s, request("POST", "/api/bans", `{"prefix":"192.0.2.1","reason":"test","duration_seconds":0}`), http.StatusInternalServerError)
	if len(s.deps.Guard.Bans()) != 0 {
		t.Fatal("ban accepted without a durable audit record")
	}
}

func TestMixedLogSearch(t *testing.T) {
	s := newTestServer(t)
	const url = "/?a=1&b=<value>"
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, s.deps.Location)
	old := accesslog.Record{Seq: 1, Start: at.Format(accesslog.TimeLayout), Time: at.Format(accesslog.TimeLayout), URL: url, Prev: strings.Repeat("0", 64)}
	body, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Hash = fmt.Sprintf("%x", sha256.Sum256(append([]byte(old.Prev), body...)))
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.deps.LogDir, "access-20261222.jsonl")
	if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := accesslog.Open(accesslog.Options{Dir: s.deps.LogDir, Location: s.deps.Location, HashChain: true, BufferSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	l.Log(&accesslog.Record{EndTime: at, URL: url, Repeat: 3})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	w := dispatch(t, s, request("POST", "/api/logs/search", `{"dest_host":"&b=<value>"}`), http.StatusOK)
	var result struct{ Records []accesslog.Record }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Records) != 2 ||
		result.Records[0].URL != url || result.Records[1].URL != url || result.Records[1].Repeat != 3 {
		t.Fatal(err, w.Body)
	}
	w = dispatch(t, s, request("POST", "/api/logs/verify", ""), http.StatusOK)
	if !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatal(w.Body)
	}
}

func TestLogSearchExportAndVerify(t *testing.T) {
	s := newTestServer(t)
	at := time.Date(2026, 12, 22, 9, 0, 0, 125000000, s.deps.Location)
	log, err := accesslog.Open(accesslog.Options{Dir: s.deps.LogDir, Location: s.deps.Location, HashChain: true, BufferSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	log.Log(&accesslog.Record{ConnID: "hit", ClientIP: "203.0.113.5", OutIP: "192.0.2.4", OutPort: 45001, Result: "OK", StartTime: at, EndTime: at.Add(time.Second)})
	log.Log(&accesslog.Record{ConnID: "miss", OutIP: "192.0.2.4", OutPort: 45002, Result: "OK", StartTime: at, EndTime: at.Add(time.Second)})
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.deps.LogDir, "access-20261222.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		log, err := accesslog.Open(accesslog.Options{Dir: s.deps.LogDir, Location: s.deps.Location, HashChain: true, Compress: true})
		if err != nil {
			t.Fatal(err)
		}
		log.Log(&accesslog.Record{EndTime: at.AddDate(0, 0, 1)})
		synctest.Wait()
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
	})
	filter := `{"from":"2026-12-22T09:00:00.125","to":"2026-12-22T09:00:01","out_ip":"192.0.2.4","out_port":45001}`
	w := dispatch(t, s, request("POST", "/api/logs/search", filter), http.StatusOK)
	if !strings.Contains(w.Body.String(), `"conn_id":"hit"`) || strings.Contains(w.Body.String(), `"conn_id":"miss"`) {
		t.Fatalf("search used unexpected records: %s", w.Body)
	}
	for _, test := range []struct{ format, contentType, content string }{
		{"csv", "text/csv; charset=utf-8", "当サーバ発信元ポート"},
		{"text", "text/plain; charset=utf-8", "当サーバ発信元"},
		{"jsonl", "application/x-ndjson", `"hash":`},
	} {
		w := dispatch(t, s, request("POST", "/api/logs/export", `{"filter":`+filter+`,"format":"`+test.format+`"}`), http.StatusOK)
		if w.Header().Get("Content-Type") != test.contentType || !strings.Contains(w.Body.String(), test.content) ||
			!strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
			t.Errorf("unexpected %s export: %v %s", test.format, w.Header(), w.Body)
		}
		if test.format == "jsonl" && !bytes.Equal(bytes.SplitAfterN(raw, []byte{10}, 2)[0], w.Body.Bytes()) {
			t.Error("JSONL download changed original bytes")
		}
	}
	w = dispatch(t, s, request("POST", "/api/logs/verify", ""), http.StatusOK)
	if !strings.Contains(w.Body.String(), `"ok":true`) || !strings.Contains(w.Body.String(), `"records":3`) {
		t.Fatalf("unexpected verify response: %s", w.Body)
	}
	if err := os.Truncate(path+".gz", 2); err != nil {
		t.Fatal(err)
	}
	w = dispatch(t, s, request("POST", "/api/logs/verify", ""), http.StatusOK)
	if !strings.Contains(w.Body.String(), `"ok":false`) || !strings.Contains(w.Body.String(), `"last_seq":3`) {
		t.Fatalf("verification stopped at broken gzip: %s", w.Body)
	}
	checkAudit(t, s, "export", "export", "export")
}

func checkAudit(t *testing.T, s *Server, actions ...string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.deps.LogDir, auditFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte{10})
	if len(lines) != len(actions) {
		t.Fatalf("expected %d audit records, got %d", len(actions), len(lines))
	}
	for i, line := range lines {
		var entry auditEntry
		if err := json.Unmarshal(line, &entry); err != nil ||
			entry.Action != actions[i] || entry.Admin != "admin" || entry.SourceIP != "127.0.0.1" ||
			entry.Time == "" || len(entry.Parameters) == 0 {
			t.Fatalf("invalid audit record: %s (%v)", line, err)
		}
	}
}
