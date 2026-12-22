// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"context"
	"errors"
	"hash/maphash"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
	"golang.org/x/net/idna"
)

// Dialer opens upstream connections. Every address is checked after DNS
// resolution and the checked address is the one dialled, so DNS rebinding
// cannot smuggle a request to an internal address.
type Dialer struct {
	g       *guard.Guard
	nd      net.Dialer
	timeout time.Duration
	dns     [64]*dnsCache
	seed    maphash.Seed
}

func newDialer(g *guard.Guard, timeout time.Duration) *Dialer {
	d := &Dialer{
		g:       g,
		nd:      net.Dialer{KeepAlive: 30 * time.Second},
		timeout: timeout,
		seed:    maphash.MakeSeed(),
	}
	for i := range d.dns {
		d.dns[i] = newDNSCache(30*time.Second, 5*time.Second, 768)
	}
	return d
}

// destConn releases the per-destination slot when closed.
type destConn struct {
	net.Conn
	bw      *guard.Bandwidth
	ctx     context.Context
	release func()
	once    sync.Once
}

func (c *destConn) Write(p []byte) (int, error) {
	if c.bw != nil {
		if err := c.bw.WaitN(c.ctx, len(p)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

func (c *destConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (c *destConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// DialError carries the guard reason for an upstream failure.
type DialError struct {
	Reason guard.Reason
	Err    error
}

func (e *DialError) Error() string {
	if e.Err != nil {
		return string(e.Reason) + ": " + e.Err.Error()
	}
	return string(e.Reason)
}

func (e *DialError) Unwrap() error { return e.Err }

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

// Dial connects to host:port after all destination checks. Port policy is
// checked by the caller (it depends on the request kind).
func (d *Dialer) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	host = normalizeHost(host)
	if host == "" || port <= 0 || port > 65535 {
		return nil, &DialError{Reason: guard.BadRequest}
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		host, err = idna.Lookup.ToASCII(host)
		host = normalizeHost(host)
		if err != nil || host == "" || len(host) > 253 || strings.Contains(host, "..") || strings.HasSuffix(host, ".") {
			return nil, &DialError{Reason: guard.BadRequest}
		}
		if r := d.g.CheckDomain(host); r != guard.OK {
			return nil, &DialError{Reason: r}
		}
		if strings.HasSuffix(host, ".localhost") || host == "localhost" {
			return nil, &DialError{Reason: guard.SelfDenied}
		}
		addrs, err = d.dns[maphash.String(d.seed, host)%64].lookup(ctx, host+".")
		if err != nil {
			return nil, &DialError{Reason: guard.DNSFailure, Err: err}
		}
	}

	var lastErr error = &DialError{Reason: guard.DNSFailure, Err: errors.New("no address")}
	tried := 0
	for _, ip := range addrs {
		if r := d.g.CheckDestIP(ip); r != guard.OK {
			return nil, &DialError{Reason: r}
		}
	}
	for _, ip := range addrs {
		if tried >= 3 {
			break
		}
		tried++
		release, bw, r := d.g.AcquireDial(ip)
		if r != guard.OK {
			lastErr = &DialError{Reason: r}
			continue
		}
		c, err := d.nd.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		if err != nil {
			release()
			reason := guard.ConnectFailed
			if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
				reason = guard.ConnectTimeout
			}
			lastErr = &DialError{Reason: reason, Err: err}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		life, stop := context.WithCancel(context.Background())
		return &destConn{Conn: c, bw: bw, ctx: life, release: func() { stop(); release() }}, nil
	}
	return nil, lastErr
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// reasonOf extracts the guard reason from an error chain.
func reasonOf(err error, fallback guard.Reason) guard.Reason {
	var de *DialError
	if errors.As(err, &de) {
		return de.Reason
	}
	return fallback
}

// ---- small DNS cache ----

type dnsEntry struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

type dnsCache struct {
	mu       sync.Mutex
	m        map[string]*dnsEntry
	inflight map[string]chan struct{}
	ttl      time.Duration
	negTTL   time.Duration
	max      int
	r        *net.Resolver
}

func newDNSCache(ttl, negTTL time.Duration, maxEntries int) *dnsCache {
	return &dnsCache{m: map[string]*dnsEntry{}, inflight: map[string]chan struct{}{}, ttl: ttl, negTTL: negTTL, max: maxEntries, r: net.DefaultResolver}
}

func (c *dnsCache) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	for {
		now := time.Now()
		c.mu.Lock()
		if e := c.m[host]; e != nil && now.Before(e.expires) {
			c.mu.Unlock()
			return e.addrs, e.err
		}
		if ch, ok := c.inflight[host]; ok {
			// Another goroutine is resolving the same name; wait for it.
			c.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		ch := make(chan struct{})
		c.inflight[host] = ch
		c.mu.Unlock()

		addrs, err := c.r.LookupNetIP(ctx, "ip", host)
		for i := range addrs {
			addrs[i] = addrs[i].Unmap()
		}
		ttl := c.ttl
		if err != nil || len(addrs) == 0 {
			ttl = c.negTTL
			if err == nil {
				err = errors.New("no address")
			}
		}
		c.mu.Lock()
		delete(c.inflight, host)
		close(ch)
		if ctx.Err() == nil { // don't cache our own timeouts
			if len(c.m) >= c.max {
				c.m = make(map[string]*dnsEntry, c.max/2)
			}
			c.m[host] = &dnsEntry{addrs: addrs, err: err, expires: time.Now().Add(ttl)}
		}
		c.mu.Unlock()
		return addrs, err
	}
}

// splitTarget parses "host:port" with an optional default port.
func splitTarget(hostport string, defPort int) (string, int, error) {
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		if defPort > 0 && (!strings.ContainsAny(hostport, "[]:") || (strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]"))) {
			return normalizeHost(hostport), defPort, nil
		}
		return "", 0, err
	}
	if host == "" || strings.HasPrefix(ps, "+") {
		return "", 0, errors.New("invalid authority")
	}
	p, err := strconv.Atoi(ps)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, errors.New("invalid port")
	}
	return normalizeHost(host), p, nil
}
