// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package dashboard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
)

type logFilter struct {
	From       string `json:"from,omitempty"`
	To         string `json:"to,omitempty"`
	ClientIP   string `json:"client_ip,omitempty"`
	ClientPort int    `json:"client_port,omitempty"`
	DestHost   string `json:"dest_host,omitempty"`
	DestIP     string `json:"dest_ip,omitempty"`
	DestPort   int    `json:"dest_port,omitempty"`
	OutIP      string `json:"out_ip,omitempty"`
	OutPort    int    `json:"out_port,omitempty"`
	ConnID     string `json:"conn_id,omitempty"`
	Result     string `json:"result,omitempty"`
}

func (s *Server) query(w http.ResponseWriter, filter logFilter) (accesslog.Query, bool) {
	q := accesslog.Query{
		ClientIP: strings.TrimSpace(filter.ClientIP), ClientPort: filter.ClientPort,
		DestHost: strings.TrimSpace(filter.DestHost), DestIP: strings.TrimSpace(filter.DestIP), DestPort: filter.DestPort,
		OutIP: strings.TrimSpace(filter.OutIP), OutPort: filter.OutPort,
		ConnID: strings.TrimSpace(filter.ConnID), Result: strings.TrimSpace(filter.Result),
	}
	var err error
	q.From, err = parseLogTime(filter.From, s.deps.Location)
	if err == nil {
		q.To, err = parseLogTime(filter.To, s.deps.Location)
	}
	if err != nil {
		reject(w, http.StatusBadRequest, "開始・終了日時の形式を確認してください。")
		return q, false
	}
	if err := q.Validate(); err != nil {
		reject(w, http.StatusBadRequest, err.Error())
		return q, false
	}
	return q, true
}

func parseLogTime(value string, loc *time.Location) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04", value, loc); err == nil {
		return t, nil
	}
	return time.ParseInLocation("2006-01-02T15:04:05", value, loc)
}

func (s *Server) logOperation(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.logWork <- struct{}{}:
		default:
			reject(w, http.StatusServiceUnavailable, "別のログ処理が実行中です。終了後に再試行してください。")
			return
		}
		defer func() { <-s.logWork }()
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	var filter logFilter
	if !readJSON(w, r, &filter) {
		return
	}
	q, ok := s.query(w, filter)
	if !ok {
		return
	}
	const limit = 200
	q.Limit = limit + 1
	records := make([]accesslog.Record, 0)
	err := accesslog.ScanContext(r.Context(), s.deps.LogDir, q, func(record *accesslog.Record, _ []byte) bool {
		records = append(records, *record)
		return true
	})
	if err != nil {
		logError(w, "search", err)
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"records": records[:min(limit, len(records))], "truncated": len(records) > limit,
	})
}

var errExportSize = errors.New("dashboard export exceeds 64 MiB")

type exportWriter struct {
	file      *os.File
	remaining int64
}

func (e *exportWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > e.remaining {
		return 0, errExportSize
	}
	n, err := e.file.Write(data)
	e.remaining -= int64(n)
	return n, err
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Filter logFilter `json:"filter"`
		Format string    `json:"format"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	var contentType, filename string
	switch req.Format {
	case "csv":
		contentType, filename = "text/csv; charset=utf-8", "kproxy-logs.csv"
	case "text":
		contentType, filename = "text/plain; charset=utf-8", "kproxy-logs.txt"
	case "jsonl":
		contentType, filename = "application/x-ndjson", "kproxy-logs.jsonl"
	default:
		reject(w, http.StatusBadRequest, "CSV、テキスト、JSONL のいずれかを選択してください。")
		return
	}
	q, ok := s.query(w, req.Filter)
	if !ok {
		return
	}
	f, err := os.CreateTemp(s.deps.LogDir, ".admin-export-*")
	if err != nil {
		internalError(w, "export", err)
		return
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	const maxSize = 64 << 20
	out := exportWriter{file: f, remaining: maxSize}
	if err := accesslog.ExportContext(r.Context(), s.deps.LogDir, q, &out, req.Format); err != nil {
		logError(w, "export", err)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		internalError(w, "export", err)
		return
	}
	if !s.audit(w, r, "export", map[string]any{"format": req.Format, "filter": req.Filter}) {
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	h.Set("Content-Length", strconv.FormatInt(maxSize-out.remaining, 10))
	if _, err := io.Copy(w, f); err != nil {
		// Closing the response makes a partial download detectable by its size.
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	res, err := accesslog.VerifyContext(r.Context(), s.deps.LogDir)
	if err != nil {
		logError(w, "verify", err)
		return
	}
	problemCount := len(res.Problems)
	res.Problems = res.Problems[:min(100, problemCount)]
	for i := range res.Problems {
		res.Problems[i].File = filepath.Base(res.Problems[i].File)
	}
	reply(w, http.StatusOK, struct {
		*accesslog.VerifyResult
		ProblemCount int `json:"problem_count"`
	}{res, problemCount})
}

func logError(w http.ResponseWriter, action string, err error) {
	switch {
	case errors.Is(err, errExportSize):
		reject(w, http.StatusRequestEntityTooLarge, "出力が64 MiBを超えました。検索条件を絞るか、CLIで出力してください。")
	case errors.Is(err, context.DeadlineExceeded):
		reject(w, http.StatusGatewayTimeout, "処理が1分を超えました。検索条件を絞るか、CLIで実行してください。")
	case errors.Is(err, context.Canceled):
	default:
		internalError(w, action, err)
	}
}
