// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

var bcryptHash = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

type attempts struct {
	until time.Time
	count int
}

type authenticator struct {
	allowed *guard.PrefixSet
	user    [32]byte
	hash    []byte
	key     [32]byte

	mu       sync.Mutex
	cached   [32]byte
	validTo  time.Time
	failed   map[netip.Addr]attempts
	password chan struct{}
}

func newAuthenticator(cfg config.Dashboard) (*authenticator, error) {
	if cfg.Username == "" || strings.Contains(cfg.Username, ":") {
		return nil, errors.New("dashboard.username: expected a Basic authentication username")
	}
	hash := []byte(cfg.PasswordHash)
	if _, err := bcrypt.Cost(hash); err != nil || !bcryptHash.Match(hash) {
		return nil, errors.New("dashboard.password_hash: expected a bcrypt hash from kproxy hash-password")
	}
	var prefixes []netip.Prefix
	for _, raw := range cfg.AllowedCIDRs {
		p, err := config.ParsePrefix(raw)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, p)
	}
	a := &authenticator{
		allowed: guard.NewPrefixSet(prefixes), user: sha256.Sum256([]byte(cfg.Username)), hash: hash,
		failed: make(map[netip.Addr]attempts), password: make(chan struct{}, 2),
	}
	rand.Read(a.key[:])
	return a, nil
}

func peerIP(r *http.Request) netip.Addr {
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	return peer.Addr().Unmap().WithZone("")
}

func (a *authenticator) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		ip := peerIP(r)
		if !ip.IsValid() || !a.allowed.Contains(ip) {
			reject(w, http.StatusForbidden, "この接続元からはアクセスできません。")
			return
		}
		user, password, supplied := r.BasicAuth()
		if !supplied {
			challenge(w)
			return
		}
		switch a.verify(ip, user, password) {
		case http.StatusTooManyRequests:
			h.Set("Retry-After", "60")
			reject(w, http.StatusTooManyRequests, "認証の試行が多すぎます。1分経ってから再試行してください。")
			return
		case http.StatusUnauthorized:
			challenge(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			reject(w, http.StatusForbidden, "管理画面と同じオリジンから再試行してください。")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="kproxy admin", charset="UTF-8"`)
	reject(w, http.StatusUnauthorized, "管理者の認証が必要です。")
}

func sameOrigin(r *http.Request) bool {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	origins := r.Header.Values("Origin")
	markers := r.Header.Values("X-KProxy-CSRF")
	return len(markers) == 1 && markers[0] == "1" &&
		len(origins) == 1 && strings.EqualFold(origins[0], scheme+"://"+r.Host)
}

func (a *authenticator) verify(ip netip.Addr, username, password string) int {
	user := sha256.Sum256([]byte(username))
	mac := hmac.New(sha256.New, a.key[:])
	mac.Write(user[:])
	mac.Write([]byte(password))
	token := mac.Sum(nil)
	now := time.Now()
	a.mu.Lock()
	if now.Before(a.validTo) && subtle.ConstantTimeCompare(token, a.cached[:]) == 1 {
		a.mu.Unlock()
		return http.StatusOK
	}
	entry := a.failed[ip]
	if !now.Before(entry.until) {
		entry = attempts{until: now.Add(time.Minute)}
	}
	if len(a.failed) >= 4096 {
		for addr, old := range a.failed {
			if !now.Before(old.until) {
				delete(a.failed, addr)
			}
		}
	}
	if entry.count >= 5 || (entry.count == 0 && len(a.failed) >= 4096) {
		a.mu.Unlock()
		return http.StatusTooManyRequests
	}
	select {
	case a.password <- struct{}{}:
	default:
		a.mu.Unlock()
		return http.StatusTooManyRequests
	}
	// Reserve an attempt before bcrypt so parallel guesses share the same quota.
	entry.count++
	a.failed[ip] = entry
	a.mu.Unlock()

	defer func() { <-a.password }()
	if len(password) > 72 || bcrypt.CompareHashAndPassword(a.hash, []byte(password)) != nil ||
		subtle.ConstantTimeCompare(user[:], a.user[:]) != 1 {
		return http.StatusUnauthorized
	}
	a.mu.Lock()
	copy(a.cached[:], token)
	a.validTo = time.Now().Add(30 * time.Second)
	delete(a.failed, ip)
	a.mu.Unlock()
	return http.StatusOK
}
