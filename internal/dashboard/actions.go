// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

const auditFile = "admin-audit.jsonl"

type auditEntry struct {
	Time       string         `json:"time"`
	Admin      string         `json:"admin"`
	SourceIP   string         `json:"source_ip"`
	Action     string         `json:"action"`
	Parameters map[string]any `json:"parameters"`
}

// audit durably records a validated request before its effect or disclosure.
func (s *Server) audit(w http.ResponseWriter, r *http.Request, action string, params map[string]any) bool {
	admin, _, _ := r.BasicAuth()
	err := s.appendAudit(auditEntry{
		Time: time.Now().In(s.deps.Location).Format(time.RFC3339Nano), Admin: admin,
		SourceIP: peerIP(r).String(), Action: action, Parameters: params,
	})
	if err != nil {
		internalError(w, "audit "+action, err)
		return false
	}
	return true
}

func (s *Server) appendAudit(entry auditEntry) error {
	f, err := os.OpenFile(filepath.Join(s.deps.LogDir, auditFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(entry)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func (s *Server) kill(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	session := s.deps.Stats.Session(req.ID)
	if session == nil {
		reject(w, http.StatusNotFound, "対象のセッションは終了しました。")
		return
	}
	if !s.audit(w, r, "kill", map[string]any{"id": req.ID, "conn_id": session.ConnID}) {
		return
	}
	session.Stop(string(guard.Killed))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ban(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prefix          string `json:"prefix"`
		DurationSeconds *int64 `json:"duration_seconds"`
		Reason          string `json:"reason"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p, err := config.ParsePrefix(strings.TrimSpace(req.Prefix))
	if err != nil {
		reject(w, http.StatusBadRequest, "有効な IP アドレスまたは CIDR を入力してください。")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	const maxSeconds = int64((1<<63 - 1) / time.Second)
	if req.DurationSeconds == nil || *req.DurationSeconds < 0 || *req.DurationSeconds > maxSeconds || reason == "" || len(reason) > 512 {
		reject(w, http.StatusBadRequest, "期間を秒単位で指定し、理由を512バイト以内で入力してください。0は無期限です。")
		return
	}
	duration := time.Duration(*req.DurationSeconds) * time.Second
	if !s.audit(w, r, "ban", map[string]any{"prefix": p.String(), "duration_seconds": *req.DurationSeconds, "reason": reason}) {
		return
	}
	reply(w, http.StatusCreated, s.deps.Guard.Ban(p, duration, reason, "manual"))
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prefix string `json:"prefix"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p, err := config.ParsePrefix(strings.TrimSpace(req.Prefix))
	if err != nil {
		reject(w, http.StatusBadRequest, "有効な IP アドレスまたは CIDR を入力してください。")
		return
	}
	if !s.audit(w, r, "unban", map[string]any{"prefix": p.String()}) {
		return
	}
	if !s.deps.Guard.Unban(p) {
		reject(w, http.StatusNotFound, "対象の BAN はすでに解除されています。")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
