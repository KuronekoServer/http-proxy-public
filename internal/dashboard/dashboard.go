// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package dashboard serves the private kproxy administration interface.
package dashboard

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/proxy"
	"github.com/KuronekoServer/http-proxy-public/internal/stats"
	"github.com/KuronekoServer/http-proxy-public/internal/version"
)

//go:embed static/index.html static/dashboard.css static/dashboard.js
var assets embed.FS

type Server struct {
	address string
	http    *http.Server
	deps    proxy.Dashboard
	logWork chan struct{}
}

func New(cfg config.Dashboard, deps proxy.Dashboard, tlsConfig *tls.Config) (*Server, error) {
	auth, err := newAuthenticator(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.TLS != (tlsConfig != nil) {
		return nil, errors.New("dashboard: TLS configuration does not match dashboard.tls")
	}
	if err := os.MkdirAll(deps.LogDir, 0o750); err != nil {
		return nil, err
	}
	s := &Server{address: cfg.Listen, deps: deps, logWork: make(chan struct{}, 1)}
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", asset("index.html", "text/html; charset=utf-8"))
	mux.Handle("GET /dashboard.css", asset("dashboard.css", "text/css; charset=utf-8"))
	mux.Handle("GET /dashboard.js", asset("dashboard.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, struct {
			stats.Snapshot
			Now        int64 `json:"now"`
			Goroutines int   `json:"goroutines"`
		}{deps.Stats.Snapshot(), time.Now().Unix(), runtime.NumGoroutine()})
	})
	mux.HandleFunc("GET /api/sessions", s.sessions)
	mux.HandleFunc("POST /api/sessions/kill", s.kill)
	mux.HandleFunc("GET /api/clients", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, deps.Guard.TopClients(100))
	})
	mux.HandleFunc("GET /api/bans", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, deps.Guard.Bans())
	})
	mux.HandleFunc("POST /api/bans", s.ban)
	mux.HandleFunc("DELETE /api/bans", s.unban)
	mux.HandleFunc("GET /api/logs/timezone", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]string{"timezone": deps.Location.String()})
	})
	mux.Handle("POST /api/logs/search", s.logOperation(s.search))
	mux.Handle("POST /api/logs/export", s.logOperation(s.export))
	mux.Handle("POST /api/logs/verify", s.logOperation(s.verify))
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]any{"config": deps.Config, "version": version.Version})
	})
	s.http = &http.Server{
		Handler: auth.protect(mux), TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	return s, nil
}

func (s *Server) Listen() (net.Listener, error) { return net.Listen("tcp", s.address) }

// Serve runs the dashboard until ctx is canceled or the listener fails.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	s.http.BaseContext = func(net.Listener) context.Context { return ctx }
	done := make(chan error, 1)
	go func() {
		slog.Info("dashboard listening", "address", listener.Addr(), "tls", s.http.TLSConfig != nil)
		if s.http.TLSConfig != nil {
			done <- s.http.ServeTLS(listener, "", "")
			return
		}
		done <- s.http.Serve(listener)
	}()
	select {
	case err := <-done:
		_ = s.http.Close()
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := s.http.Shutdown(drain)
		if shutdownErr != nil {
			_ = s.http.Close()
		}
		serveErr := <-done
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		return errors.Join(shutdownErr, serveErr)
	}
}

func asset(name, contentType string) http.Handler {
	body, err := assets.ReadFile("static/" + name)
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	})
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func reject(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}

func readJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil || dec.Decode(new(any)) != io.EOF {
		reject(w, http.StatusBadRequest, "入力を確認してください。")
		return false
	}
	return true
}

func internalError(w http.ResponseWriter, action string, err error) {
	slog.Error("dashboard operation failed", "action", action, "err", err)
	reject(w, http.StatusInternalServerError, "処理に失敗しました。サーバーの運用ログを確認してください。")
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
	const limit = 200
	if filter == "" {
		reply(w, http.StatusOK, s.deps.Stats.Sessions(limit))
		return
	}
	all := s.deps.Stats.Sessions(0)
	var count int
	for _, session := range all {
		fields := strings.Join([]string{session.ID, session.ConnID, session.Client, session.Target, session.Listener, session.Proto}, " ")
		if strings.Contains(strings.ToLower(fields), filter) {
			all[count] = session
			count++
			if count == limit {
				break
			}
		}
	}
	reply(w, http.StatusOK, all[:count])
}
