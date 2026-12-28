// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/bits"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

const (
	maxConsentBody = 1024
	challengeSize  = 8 + 16 // Unix expiry and random nonce
)

func (s *Server) challengeMAC(client netip.Addr, data []byte) []byte {
	m := hmac.New(sha256.New, s.consentKey[:])
	m.Write([]byte(s.guard.ClientKey(client).String()))
	m.Write([]byte{0, byte(s.cfg.Consent.Difficulty)})
	m.Write([]byte(s.cfg.Consent.TermsVersion))
	m.Write(data)
	return m.Sum(nil)
}

func (s *Server) challenge(client netip.Addr, now time.Time) string {
	b := make([]byte, challengeSize, challengeSize+sha256.Size)
	binary.BigEndian.PutUint64(b, uint64(now.Add(10*time.Minute).Unix()))
	rand.Read(b[8:])
	return base64.RawURLEncoding.EncodeToString(append(b, s.challengeMAC(client, b)...))
}

func (s *Server) validProof(client netip.Addr, challenge, counter string, now time.Time) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(b) != challengeSize+sha256.Size || len(challenge) != base64.RawURLEncoding.EncodedLen(len(b)) ||
		!hmac.Equal(b[challengeSize:], s.challengeMAC(client, b[:challengeSize])) ||
		int64(binary.BigEndian.Uint64(b)) <= now.Unix() {
		return false
	}
	if _, err := strconv.ParseUint(counter, 10, 64); err != nil {
		return false
	}
	hash := sha256.Sum256([]byte(challenge + ":" + counter))
	return bits.LeadingZeros32(binary.BigEndian.Uint32(hash[:])) >= s.cfg.Consent.Difficulty
}

// An absolute proxy request carries the site's scheme independently of
// the transport to the proxy. Inner tunnel requests use the inner TLS state.
func siteScheme(r *http.Request) string {
	if r.URL.Scheme != "" {
		return r.URL.Scheme
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func sameOrigin(r *http.Request) bool {
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 0 && (len(site) != 1 || site[0] != "same-origin") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	scheme := siteScheme(r)
	suffix := ":80"
	if scheme == "https" {
		suffix = ":443"
	}
	return strings.EqualFold(strings.TrimSuffix(origins[0], suffix), scheme+"://"+strings.TrimSuffix(r.Host, suffix))
}

// The linked terms must be readable before anyone can agree to them, with
// the images they load from subdomains. All other checks still apply. A shared CDN address could reach
// more than the named site, but only for a client written to try that.
func (x *session) consented(host string, port int) bool {
	s := x.server
	if _, ok := s.guard.Consent(x.ci.client.Addr()); ok {
		return true
	}
	if port != 80 && port != 443 {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, link := range []string{s.cfg.Server.TermsURL, s.cfg.Server.PolicyURL, s.cfg.Server.PrivacyURL} {
		u, err := url.Parse(link)
		if err != nil || u.Hostname() == "" {
			continue
		}
		site := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == site || strings.HasSuffix(host, "."+site) {
			return true
		}
	}
	return false
}

func (x *session) consent(w http.ResponseWriter, r *http.Request) {
	s := x.server
	client := x.ci.client.Addr()
	scheme := siteScheme(r)
	port := 80
	if scheme == "https" {
		port = 443
	}
	host, port, err := splitTarget(r.Host, port)
	if err != nil || !s.self(x.ci, host, port) || (r.URL.Host != "" && !strings.EqualFold(r.Host, r.URL.Host)) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if sameOrigin(r) && x.validConsentForm(w, r) && s.guard.AcceptConsent(client) {
		x.record.Result = string(guard.ConsentAccepted)
		x.record.Status = http.StatusSeeOther
		x.record.DestHost, x.record.DestPort = s.cfg.Server.VisibleHostname, port
		x.record.DestIP = ""
		x.record.URL = scheme + "://" + s.cfg.Server.VisibleHostname + "/consent/" + s.cfg.Consent.TermsVersion
		w.Header().Set("Location", "/")
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
		r.Close = true
	}
	if s.guard.IsBanned(client) {
		x.render(w, r, http.StatusForbidden, guard.Banned, pageText{})
		return
	}
	x.record.Result = string(guard.BadRequest)
	x.render(w, r, http.StatusBadRequest, guard.OK, pageText{
		"同意を確認できませんでした。ページの有効期限は10分です。チェックを入れて、もう一度ボタンを押してください。",
		"We could not verify your agreement. The page is valid for 10 minutes. Please tick the box and press the button again.",
	})
}

func (x *session) validConsentForm(w http.ResponseWriter, r *http.Request) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" || r.ContentLength > maxConsentBody {
		return false
	}
	// Local tunnels already have a deadline on the pipe.
	if x.active != nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(x.server.cfg.Limits.HeaderTimeout.Duration))
		defer rc.SetReadDeadline(time.Time{})
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxConsentBody+1))
	if err != nil || len(data) > maxConsentBody {
		return false
	}
	form, err := url.ParseQuery(string(data))
	return err == nil && len(form["challenge"]) == 1 && len(form["counter"]) == 1 && form.Get("agree") == "yes" &&
		x.server.validProof(x.ci.client.Addr(), form.Get("challenge"), form.Get("counter"), time.Now())
}
