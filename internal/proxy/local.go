// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

func (s *Server) listenerPort(name string, port int) bool {
	for _, endpoint := range s.endpoints[name] {
		if int(netip.MustParseAddrPort(endpoint).Port()) == port {
			return true
		}
	}
	return false
}

// tunnelTarget applies the usual destination checks, except that a local
// info endpoint has no outbound port. Never resolve or dial a self address.
func (x *session) tunnelTarget(kind guard.Kind) (net.Conn, error) {
	s := x.server
	host, port := x.record.DestHost, x.record.DestPort
	secure := false
	if s.self(x.ci, normalizeHost(host), port) {
		secure = s.cert != nil && (port == 443 || s.listenerPort("https", port))
		if !secure && !(kind == guard.KindSOCKS && (port == 80 || s.listenerPort("http", port))) {
			return nil, &DialError{Reason: guard.SelfDenied}
		}
		kind = guard.KindLocal
	} else if !x.consented(host, port) {
		return nil, &DialError{Reason: guard.ConsentDenied}
	}
	if kind != guard.KindLocal || !s.cfg.Consent.Enabled {
		if r := s.guard.CheckTarget(x.ci.client.Addr(), host, port, kind, ""); r != guard.OK {
			return nil, &DialError{Reason: r}
		}
	}
	if kind != guard.KindLocal {
		dst, err := s.dialer.Dial(x.ctx, host, port)
		if err == nil {
			x.connected(dst)
		}
		return dst, err
	}

	// Charge the destination budget to the local address for a named site.
	ip := x.ci.local.Addr()
	if a, err := netip.ParseAddr(host); err == nil {
		ip = a
	}
	release, bw, reason := s.guard.AcquireDial(ip)
	if reason != guard.OK {
		return nil, &DialError{Reason: reason}
	}
	dst, site := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer site.Close()
		s.servePage(site, x.ci, secure, guard.OK)
	}()
	return &destConn{Conn: dst, ctx: x.ctx, bw: bw, release: func() {
		dst.Close()
		<-done
		release()
	}}, nil
}

// Buffer the small page to frame it with Content-Length. ReadRequest lets us
// stop at the headers without draining an upload or sending 100 Continue.
type pageResponse struct {
	bytes.Buffer
	header http.Header
	status int
}

func (w *pageResponse) Header() http.Header  { return w.header }
func (w *pageResponse) WriteHeader(code int) { w.status = code }

// servePage is deliberately isolated from ServeHTTP and the upstream transport.
// A refusal at accept can only produce one response. A local tunnel can reuse
// its connection for info requests, all counted by the outer session.
func (s *Server) servePage(c net.Conn, ci *connection, secure bool, refusal guard.Reason) {
	lim := s.cfg.Limits
	size := lim.MaxHeaderBytes
	if refusal != guard.OK {
		size = min(size, 8<<10)
	} else {
		c.SetDeadline(time.Now().Add(lim.HeaderTimeout.Duration))
	}
	if secure {
		c = tls.Server(c, s.cert.config("http/1.1"))
	}
	input := &io.LimitedReader{R: c}
	br := bufio.NewReader(input)
	bw := bufio.NewWriter(c)
	x := &session{server: s, ci: ci, record: &accesslog.Record{ClientIP: ci.client.Addr().String()}}
	for {
		input.N = int64(size - br.Buffered())
		r, err := http.ReadRequest(br)
		if err != nil || r.ProtoMajor != 1 {
			return
		}
		w := &pageResponse{header: make(http.Header), status: http.StatusOK}
		if refusal != guard.OK {
			s.proxyStatus(w, "http_request_denied", refusal)
			x.render(w, r, http.StatusForbidden, refusal, pageText{})
		} else {
			if secure {
				state := c.(*tls.Conn).ConnectionState()
				r.TLS = &state
			}
			if r.Method == http.MethodPost && s.cfg.Consent.Enabled {
				input.N = maxConsentBody + 1
			}
			x.localInfo(w, r)
			if r.Method == http.MethodPost && s.cfg.Consent.Enabled {
				c.SetWriteDeadline(time.Now().Add(lim.HeaderTimeout.Duration))
			}
		}
		res := http.Response{StatusCode: w.status, ProtoMajor: 1, ProtoMinor: 1, Header: w.header,
			Close: r.Close || w.status != http.StatusOK, Request: r, Body: io.NopCloser(w), ContentLength: int64(w.Len())}
		if res.Write(bw) != nil || bw.Flush() != nil || res.Close {
			return
		}
		c.SetDeadline(time.Now().Add(lim.IdleTimeout.Duration))
		if _, err := br.Peek(1); err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(lim.HeaderTimeout.Duration))
	}
}

func (x *session) localInfo(w http.ResponseWriter, r *http.Request) {
	s := x.server
	if s.guard.IsBanned(x.ci.client.Addr()) {
		x.render(w, r, http.StatusForbidden, guard.Banned, pageText{})
		return
	}
	host, port, err := splitTarget(r.Host, 80)
	if err != nil || !s.self(x.ci, host, port) || !strings.HasPrefix(r.RequestURI, "/") || r.Header.Get("Upgrade") != "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if s.cfg.Consent.Enabled && r.Method == http.MethodPost && r.URL.Path == "/consent" {
		x.record = x.ci.record(r.Proto, r.Method, "")
		x.consent(w, r)
		if x.record.Result == string(guard.ConsentAccepted) {
			x.record.EndTime = time.Now()
			s.logRecord(x.ci.client.Addr(), x.record)
		}
		return
	}
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.ContentLength != 0 {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	x.info(w, r)
}
