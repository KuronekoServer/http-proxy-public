// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"golang.org/x/net/idna"
)

type destination struct {
	host string
	port int
}

func target(host string, port int) destination {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = strings.TrimSuffix(ascii, ".")
	}
	return destination{host, port}
}

type attempts struct {
	until time.Time
	n     int
}

func (c *attempts) hit(now time.Time, window time.Duration, limit int) bool {
	if !now.Before(c.until) {
		*c = attempts{until: now.Add(window)}
	}
	c.n++
	return c.n >= limit
}

type destAttempts struct {
	destination
	attempts
}

const trackedDestinations = 16

// Allocated only on a matching event. Windows start at the first event,
// like violations. Keep idle clients until their last window ends.
type abuseState struct {
	until     time.Time
	login     attempts
	dests     []destAttempts
	scanUntil time.Time
	failures  []uint64
}

func (s *abuseState) retain(until time.Time) {
	if until.After(s.until) {
		s.until = until
	}
}

// Evict expired or least frequent targets first so occasional unrelated
// requests cannot displace a hot target. Eviction can undercount, but a
// replacement starts at zero and only exact host:port matches add to it.
func (s *abuseState) counter(dst destination, now time.Time) *attempts {
	var victim *destAttempts
	for i := range s.dests {
		c := &s.dests[i]
		if c.destination == dst {
			return &c.attempts
		}
		if victim == nil || !now.Before(c.until) || now.Before(victim.until) &&
			(c.n < victim.n || c.n == victim.n && c.until.Before(victim.until)) {
			victim = c
		}
	}
	if len(s.dests) < trackedDestinations && (victim == nil || now.Before(victim.until)) {
		s.dests = append(s.dests, destAttempts{})
		victim = &s.dests[len(s.dests)-1]
	}
	dst.host = strings.Clone(dst.host) // Don't retain the request line.
	*victim = destAttempts{destination: dst}
	return &victim.attempts
}

// CheckTarget runs once per request, including pooled HTTP requests. Only
// HTTP forwarding supplies a path. Trap denials take priority over ACLs.
func (g *Guard) CheckTarget(a netip.Addr, host string, port int, kind Kind, path string) Reason {
	ab := &g.cfg.AutoBan
	result := g.CheckPort(port, kind)
	if !ab.Enabled {
		return result
	}
	login := false
	if kind == KindHTTP && result == OK && ab.LoginAttempts > 0 && path != "" {
		last := path[strings.LastIndexByte(path, '/')+1:]
		login = slices.ContainsFunc(ab.LoginPaths, func(p string) bool { return strings.EqualFold(last, p) })
	}
	if !login && ab.DestAttempts == 0 && len(g.traps) == 0 {
		return result
	}
	dst := target(host, port)
	trap := matchesDomain(g.traps, dst.host)
	if trap {
		result = DomainDenied
	}
	if g.isExempt(a) {
		return result
	}
	if !trap && (len(dst.host) > 253 || dst.host == "") {
		return result // Never retain invalid, arbitrarily long names.
	}
	if login {
		if ip, err := netip.ParseAddr(dst.host); err == nil {
			login = g.CheckDestIP(ip) == OK
		} else {
			login = g.CheckDomain(dst.host) == OK
		}
	}
	if !trap && !login && ab.DestAttempts == 0 {
		return result
	}
	banned := g.observe(a, func(st *clientState, now time.Time) string {
		if trap {
			return "TRAP_DOMAIN"
		}
		if st.abuse == nil {
			st.abuse = new(abuseState)
		}
		s := st.abuse
		if login {
			if s.login.hit(now, ab.LoginWindow.Duration, ab.LoginAttempts) {
				return "LOGIN_ATTEMPTS"
			}
			s.retain(s.login.until)
		}
		if ab.DestAttempts > 0 {
			c := s.counter(dst, now)
			if c.hit(now, ab.DestWindow.Duration, ab.DestAttempts) {
				return "DEST_ATTEMPTS"
			}
			s.retain(c.until)
		}
		return ""
	})
	if banned && !trap {
		return Banned
	}
	return result
}

// Failure counts only the final pre-connection result, never individual
// address retries. A hash collision can only merge two failed destinations.
func (g *Guard) Failure(a netip.Addr, host string, port int, r Reason) {
	ab := &g.cfg.AutoBan
	if !ab.Enabled || ab.ScanFailures <= 0 || g.isExempt(a) {
		return
	}
	switch r {
	case DNSFailure, ConnectFailed, ConnectTimeout, PortDenied, DestIPDenied:
	default:
		return
	}
	h := maphash.Comparable(g.scanSeed, target(host, port))
	g.observe(a, func(st *clientState, now time.Time) string {
		if st.abuse == nil {
			st.abuse = new(abuseState)
		}
		s := st.abuse
		if !now.Before(s.scanUntil) {
			s.scanUntil = now.Add(ab.ScanWindow.Duration)
			s.retain(s.scanUntil)
			s.failures = s.failures[:0]
		}
		if slices.Contains(s.failures, h) {
			return ""
		}
		if len(s.failures)+1 >= ab.ScanFailures {
			return "SCAN"
		}
		if len(s.failures) < config.MaxScanFailures {
			s.failures = append(s.failures, h)
		}
		return ""
	})
}

// Publish a ban before releasing the client shard. The ban list never takes
// a shard lock, and hooks run with neither lock held.
func (g *Guard) observe(a netip.Addr, count func(*clientState, time.Time) string) bool {
	sh, st := g.client(g.ClientKey(a), time.Now())
	if st == nil || g.IsBanned(a) {
		sh.mu.Unlock()
		return true
	}
	reason := count(st, time.Now())
	if reason == "" {
		sh.mu.Unlock()
		return false
	}
	st.abuse = nil
	b, added := g.bans.trip(g.KeyPrefix(a), g.cfg.AutoBan.BanDuration.Duration, reason)
	sh.mu.Unlock()
	if added && g.OnBan != nil {
		g.OnBan(b)
	}
	return true
}
