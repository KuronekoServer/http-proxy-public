// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package guard implements the abuse protections of the proxy: client ACLs,
// bans, per-client connection/request/bandwidth limits, per-destination limits
// (so the proxy cannot be used to flood a single target) and destination ACLs.
package guard

import (
	"bufio"
	"cmp"
	"context"
	"hash/maphash"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/time/rate"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
)

// Reason is a machine-readable result code. It is written to the access log
// and shown on error pages. The empty Reason means "allowed".
type Reason string

const (
	OK              Reason = ""
	Banned          Reason = "DENIED_BANNED"
	ClientDenied    Reason = "DENIED_CLIENT_ACL"
	ConsentDenied   Reason = "DENIED_CONSENT"
	ConsentAccepted Reason = "CONSENT_ACCEPTED"
	ServerFull      Reason = "DENIED_SERVER_FULL"
	TooManyConns    Reason = "DENIED_CLIENT_CONN_LIMIT"
	ConnRateLimited Reason = "DENIED_CLIENT_CONN_RATE"
	ReqRateLimited  Reason = "DENIED_CLIENT_REQUEST_RATE"
	LogQuota        Reason = "DENIED_LOG_QUOTA"
	PortDenied      Reason = "DENIED_PORT"
	DestIPDenied    Reason = "DENIED_DEST_IP"
	DomainDenied    Reason = "DENIED_DOMAIN"
	SelfDenied      Reason = "DENIED_LOOP"
	DestBusy        Reason = "DENIED_DEST_CONN_LIMIT"
	DestRateLimited Reason = "DENIED_DEST_RATE"
	MethodDenied    Reason = "DENIED_METHOD"
	BadRequest      Reason = "ERR_BAD_REQUEST"
	DNSFailure      Reason = "ERR_DNS"
	ConnectFailed   Reason = "ERR_CONNECT"
	ConnectTimeout  Reason = "ERR_CONNECT_TIMEOUT"
	UpstreamError   Reason = "ERR_UPSTREAM"
	ClientClosed    Reason = "CLIENT_CLOSED"
	Killed          Reason = "KILLED_BY_ADMIN"
	TunnelIdle      Reason = "TUNNEL_IDLE_TIMEOUT"
	TunnelMaxTime   Reason = "TUNNEL_MAX_DURATION"
	Success         Reason = "OK"
)

// Kind distinguishes the port policies.
type Kind int

const (
	KindHTTP Kind = iota
	KindConnect
	KindSOCKS
	KindLocal // in-process info tunnel, no outbound port
)

const nShards = 64

type clientState struct {
	conns    int
	connLim  *rate.Limiter
	reqLim   *rate.Limiter
	bwLim    *Bandwidth
	vCount   int
	vStart   time.Time
	abuse    *abuseState
	lastSeen time.Time
	total    uint64
	denied   uint64
}

type destState struct {
	bwLim    *Bandwidth
	conns    int
	lim      *rate.Limiter
	lastSeen time.Time
}

type clientShard struct {
	mu   sync.Mutex
	m    map[netip.Addr]*clientState
	logs dailyLogs
}

type destShard struct {
	mu sync.Mutex
	m  map[netip.Addr]*destState
}

// ViolationHook is called when a client is auto-banned.
type ViolationHook func(b Ban)

type Guard struct {
	clock  atomic.Pointer[tick]
	cfg    *config.Config
	loc    *time.Location
	global atomic.Int64

	clients [nShards]clientShard
	dests   [nShards]destShard

	allowClients *PrefixSet
	denyClients  *PrefixSet
	denyDests    *PrefixSet
	exempt       *PrefixSet
	self         map[netip.Addr]struct{}
	domains      map[string]struct{}
	traps        map[string]struct{}
	scanSeed     maphash.Seed
	httpPorts    portList
	connectPorts portList
	socksPorts   portList

	bans  *banList
	OnBan ViolationHook
}

// New builds a Guard. selfAddrs are this host's own addresses (loop prevention).
func New(cfg *config.Config, selfAddrs []netip.Addr) (*Guard, error) {
	g := &Guard{cfg: cfg, self: map[netip.Addr]struct{}{}, domains: map[string]struct{}{}}
	g.clock.Store(&tick{time.Now(), make(chan struct{})})
	g.loc = cfg.Location()
	for i := range g.clients {
		g.clients[i].m = make(map[netip.Addr]*clientState)
		g.dests[i].m = make(map[netip.Addr]*destState)
	}
	var err error
	if g.allowClients, err = prefixSetOf(cfg.ACL.AllowClientCIDRs); err != nil {
		return nil, err
	}
	if g.denyClients, err = prefixSetOf(cfg.ACL.DenyClientCIDRs); err != nil {
		return nil, err
	}
	if g.denyDests, err = prefixSetOf(cfg.ACL.DenyDestCIDRs); err != nil {
		return nil, err
	}
	if g.exempt, err = prefixSetOf(cfg.AutoBan.ExemptCIDRs); err != nil {
		return nil, err
	}
	for _, a := range selfAddrs {
		g.self[a.Unmap()] = struct{}{}
	}
	for _, s := range cfg.Server.SelfAddresses {
		if a, err := netip.ParseAddr(s); err == nil {
			g.self[a.Unmap()] = struct{}{}
		}
	}
	for _, d := range cfg.ACL.DenyDomains {
		addDomain(g.domains, d)
	}
	if cfg.ACL.DenyDomainsFile != "" {
		if err := g.loadDomainFile(cfg.ACL.DenyDomainsFile); err != nil {
			return nil, err
		}
	}
	g.httpPorts = portSet(cfg.ACL.AllowedPorts)
	g.connectPorts = portSet(cfg.ACL.ConnectPorts)
	g.socksPorts = portSet(cfg.SOCKS5.AllowedPorts)
	ab := &cfg.AutoBan
	var history time.Duration
	if ab.Enabled {
		if len(ab.TrapDomains) > 0 {
			g.traps = make(map[string]struct{})
			for _, d := range ab.TrapDomains {
				addDomain(g.traps, d)
			}
		}
		if ab.ScanFailures > 0 {
			g.scanSeed = maphash.MakeSeed()
		}
		if ab.BanDuration.Duration > 0 && ab.MaxBanDuration.Duration > ab.BanDuration.Duration {
			history = ab.MaxBanDuration.Duration
		}
	}
	g.bans, err = loadBanHistory(ab.StateFile, history)
	if err != nil {
		return nil, err
	}
	if cfg.Consent.Enabled {
		if err := g.loadConsents(); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func prefixSetOf(ss []string) (*PrefixSet, error) {
	ps := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := config.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	return NewPrefixSet(ps), nil
}

// portList holds sorted, disjoint intervals. Never expand ranges into individual ports.
type portList []config.PortRange

func portSet(ports []config.PortRange) portList {
	ranges := slices.Clone(ports)
	slices.SortFunc(ranges, func(a, b config.PortRange) int { return cmp.Compare(a.First, b.First) })
	merged := ranges[:0]
	for _, r := range ranges {
		n := len(merged)
		if n > 0 && r.First <= merged[n-1].Last+1 {
			merged[n-1].Last = max(merged[n-1].Last, r.Last)
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func (ports portList) contains(port int) bool {
	// Stop at the first matching interval. With the default ACL, ports
	// 26..65535 match on the first probe.
	for lo, hi := 0, len(ports); lo < hi; {
		mid := lo + (hi-lo)/2
		r := ports[mid]
		switch {
		case port < r.First:
			hi = mid
		case port > r.Last:
			lo = mid + 1
		default:
			return true
		}
	}
	return false
}

func addDomain(domains map[string]struct{}, d string) {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if ascii, err := idna.Lookup.ToASCII(d); err == nil {
		d = ascii
	}
	if d != "" && !strings.HasPrefix(d, "#") {
		domains[d] = struct{}{}
	}
}

func (g *Guard) loadDomainFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		// Accept hosts-file style lines ("0.0.0.0 bad.example") as well as plain domains.
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		addDomain(g.domains, fields[len(fields)-1])
	}
	return sc.Err()
}

func shardOf(a netip.Addr) int {
	b := a.As16()
	var h uint32 = 2166136261
	for _, c := range b {
		h ^= uint32(c)
		h *= 16777619
	}
	return int(h % nShards)
}

// ClientKey groups IPv6 clients by prefix (default /64) so that one subscriber
// cannot evade per-client limits by rotating addresses inside their prefix.
func (g *Guard) ClientKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(g.cfg.Limits.IPv6PrefixLen); err == nil {
			return p.Addr()
		}
	}
	return a
}

// KeyPrefix returns the prefix that ClientKey(a) stands for.
func (g *Guard) KeyPrefix(a netip.Addr) netip.Prefix {
	k := g.ClientKey(a)
	if k.Is6() {
		return netip.PrefixFrom(k, g.cfg.Limits.IPv6PrefixLen)
	}
	return netip.PrefixFrom(k, 32)
}

func (g *Guard) isExempt(a netip.Addr) bool { return g.exempt.Contains(a) }

func (g *Guard) client(key netip.Addr, now time.Time) (*clientShard, *clientState) {
	sh := &g.clients[shardOf(key)]
	sh.mu.Lock()
	st := sh.m[key]
	if st == nil {
		if len(sh.m) >= 8192 {
			return sh, nil
		}
		l := g.cfg.Limits
		st = &clientState{}
		if l.PerIPConnRate > 0 {
			st.connLim = rate.NewLimiter(rate.Limit(l.PerIPConnRate), max(l.PerIPConnBurst, 1))
		}
		if l.PerIPRequestRate > 0 {
			st.reqLim = rate.NewLimiter(rate.Limit(l.PerIPRequestRate), max(l.PerIPRequestBurst, 1))
		}
		st.bwLim = g.bandwidth(int64(l.PerIPBandwidth))
		sh.m[key] = st
	}
	st.lastSeen = now
	return sh, st
}

// AdmitConn is called for every accepted TCP connection / QUIC connection.
// On success the returned release func must be called exactly once when the
// connection closes.
func (g *Guard) AdmitConn(a netip.Addr) (release func(), r Reason) {
	a = a.Unmap()
	if g.allowClients.Len() > 0 && !g.allowClients.Contains(a) {
		return nil, ClientDenied
	}
	if g.denyClients.Contains(a) {
		return nil, ClientDenied
	}
	if g.IsBanned(a) {
		return nil, Banned
	}
	if g.LogBytes(a, time.Now(), 0) {
		return nil, LogQuota
	}
	if n := g.global.Add(1); g.cfg.Limits.MaxConnections > 0 && n > int64(g.cfg.Limits.MaxConnections) {
		g.global.Add(-1)
		return nil, ServerFull
	}
	exempt := g.isExempt(a)
	key := g.ClientKey(a)
	now := time.Now()
	sh, st := g.client(key, now)
	if st == nil {
		g.global.Add(-1)
		sh.mu.Unlock()
		return nil, ServerFull
	}
	if !exempt {
		if max := g.cfg.Limits.PerIPMaxConnections; max > 0 && st.conns >= max {
			r = TooManyConns
		} else if st.connLim != nil && !st.connLim.AllowN(now, 1) {
			r = ConnRateLimited
		}
	}
	if r != OK {
		g.global.Add(-1)
		st.denied++
		sh.mu.Unlock()
		g.Violation(a, r)
		return nil, r
	}
	st.conns++
	st.total++
	sh.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.global.Add(-1)
			sh.mu.Lock()
			if s := sh.m[key]; s != nil && s.conns > 0 {
				s.conns--
				s.lastSeen = time.Now()
			}
			sh.mu.Unlock()
		})
	}, OK
}

// AllowRequest applies the per-client limits (HTTP requests, CONNECT,
// SOCKS commands).
func (g *Guard) AllowRequest(a netip.Addr) Reason {
	if g.IsBanned(a) {
		return Banned
	}
	if g.isExempt(a) {
		return OK
	}
	now := time.Now()
	if g.LogBytes(a, now, 0) {
		return LogQuota
	}
	sh, st := g.client(g.ClientKey(a), now)
	if st == nil {
		sh.mu.Unlock()
		return ServerFull
	}
	ok := st.reqLim == nil || st.reqLim.AllowN(now, 1)
	if !ok {
		st.denied++
	}
	sh.mu.Unlock()
	if !ok {
		g.Violation(a, ReqRateLimited)
		return ReqRateLimited
	}
	return OK
}

// Bandwidth returns the shared per-client bandwidth limiter, or nil.
func (g *Guard) Bandwidth(a netip.Addr) *Bandwidth {
	if g.cfg.Limits.PerIPBandwidth <= 0 || g.isExempt(a) {
		return nil
	}
	sh, st := g.client(g.ClientKey(a), time.Now())
	if st == nil {
		sh.mu.Unlock()
		return nil
	}
	l := st.bwLim
	sh.mu.Unlock()
	return l
}

// CheckPort applies the port allow-lists (Squid: Safe_ports / SSL_ports).
func (g *Guard) CheckPort(port int, k Kind) Reason {
	var ports portList
	switch k {
	case KindLocal:
		return OK
	case KindHTTP:
		ports = g.httpPorts
	case KindConnect:
		ports = g.connectPorts
	default:
		ports = g.socksPorts
	}
	if ports.contains(port) {
		return OK
	}
	return PortDenied
}

// CheckDomain matches host and all of its parent domains against the deny list.
func (g *Guard) CheckDomain(host string) Reason {
	if strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(g.cfg.Server.VisibleHostname, ".")) {
		return SelfDenied
	}
	if matchesDomain(g.domains, host) {
		return DomainDenied
	}
	return OK
}

func matchesDomain(domains map[string]struct{}, host string) bool {
	if len(domains) == 0 {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for {
		if _, ok := domains[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
}

func (g *Guard) IsSelf(ip netip.Addr) bool { _, ok := g.self[ip.Unmap()]; return ok }

func destKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.Addr()
	}
	return ip
}

// Charge pooled HTTP requests against the same budget as fresh connections.
func (g *Guard) AllowReuse(ip netip.Addr) bool {
	ip = destKey(ip)
	sh := &g.dests[shardOf(ip)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st := sh.m[ip]
	return st == nil || st.lim == nil || st.lim.Allow()
}

// CheckDestIP rejects destinations that are this host, internal or configured as denied.
func (g *Guard) CheckDestIP(ip netip.Addr) Reason {
	ip = ip.Unmap()
	if _, ok := g.self[ip]; ok || !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() {
		return SelfDenied
	}
	if g.cfg.ACL.DenyPrivateDestinations && IsSpecialPurpose(ip) {
		return DestIPDenied
	}
	if g.denyDests.Contains(ip) {
		return DestIPDenied
	}
	return OK
}

// AcquireDest limits concurrent connections and the connection rate towards a
// single destination (IPv6 /64), across all clients.
func (g *Guard) AcquireDest(ip netip.Addr) (release func(), r Reason) {
	release, _, r = g.AcquireDial(ip)
	return release, r
}

func (g *Guard) AcquireDial(ip netip.Addr) (func(), *Bandwidth, Reason) {
	l := g.cfg.Limits
	ip = destKey(ip)
	now := time.Now()
	sh := &g.dests[shardOf(ip)]
	sh.mu.Lock()
	st := sh.m[ip]
	if st == nil {
		// Limit state even when a client cycles through fresh target IPs.
		if len(sh.m) >= 8192 {
			sh.mu.Unlock()
			return nil, nil, DestBusy
		}
		st = &destState{bwLim: g.bandwidth(int64(l.PerDestBandwidth))}
		if l.PerDestConnRate > 0 {
			st.lim = rate.NewLimiter(rate.Limit(l.PerDestConnRate), max(l.PerDestConnBurst, 1))
		}
		sh.m[ip] = st
	}
	st.lastSeen = now
	if l.PerDestMaxConnections > 0 && st.conns >= l.PerDestMaxConnections {
		sh.mu.Unlock()
		return nil, nil, DestBusy
	}
	if st.lim != nil && !st.lim.AllowN(now, 1) {
		sh.mu.Unlock()
		return nil, nil, DestRateLimited
	}
	st.conns++
	sh.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			sh.mu.Lock()
			if s := sh.m[ip]; s != nil && s.conns > 0 {
				s.conns--
				s.lastSeen = time.Now()
			}
			sh.mu.Unlock()
		})
	}, st.bwLim, OK
}

// Violation records an abusive event and bans the client prefix once it
// reaches autoban.violations within autoban.window.
func (g *Guard) Violation(a netip.Addr, r Reason) {
	ab := &g.cfg.AutoBan
	if !ab.Enabled || ab.Violations <= 0 || g.isExempt(a) {
		return
	}
	if _, ok := g.Consent(a); !ok {
		return
	}
	g.observe(a, func(st *clientState, now time.Time) string {
		if now.Sub(st.vStart) > ab.Window.Duration {
			st.vStart = now
			st.vCount = 0
		}
		st.vCount++
		if st.vCount == ab.Violations {
			st.vCount = 0
			st.vStart = now
			return string(r)
		}
		return ""
	})
}

// Ban adds or replaces a ban. d <= 0 means permanent.
func (g *Guard) Ban(p netip.Prefix, d time.Duration, reason, source string) Ban {
	return g.bans.add(p, d, reason, source)
}

func (g *Guard) Unban(p netip.Prefix) bool  { return g.bans.remove(p) }
func (g *Guard) Bans() []Ban                { return g.bans.list() }
func (g *Guard) IsBanned(a netip.Addr) bool { return g.bans.matches(a, g.isExempt(a)) }
func (g *Guard) GlobalConns() int64         { return g.global.Load() }
func (g *Guard) FlushBans() error           { return g.bans.flush() }

// ClientInfo is a snapshot for the dashboard.
type ClientInfo struct {
	Key        string    `json:"key"`
	Conns      int       `json:"conns"`
	Total      uint64    `json:"total"`
	Denied     uint64    `json:"denied"`
	Violations int       `json:"violations"`
	LastSeen   time.Time `json:"last_seen"`
}

// TopClients returns the n clients with the most active connections.
func (g *Guard) TopClients(n int) []ClientInfo {
	var out []ClientInfo
	for i := range g.clients {
		sh := &g.clients[i]
		sh.mu.Lock()
		for k, st := range sh.m {
			if st.conns == 0 && st.denied == 0 {
				continue
			}
			key := k.String()
			if k.Is6() {
				key += "/" + itoa(g.cfg.Limits.IPv6PrefixLen)
			}
			out = append(out, ClientInfo{Key: key, Conns: st.conns, Total: st.total, Denied: st.denied, Violations: st.vCount, LastSeen: st.lastSeen})
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Conns != out[j].Conns {
			return out[i].Conns > out[j].Conns
		}
		return out[i].Denied > out[j].Denied
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

// Run removes idle state and expired bans until ctx is done.
func (g *Guard) Run(ctx context.Context) {
	if g.bans.path != "" || g.bans.consents != nil && g.cfg.Consent.StateFile != "" {
		var saves sync.WaitGroup
		saves.Go(func() { g.bans.run(ctx) })
		defer saves.Wait()
	}
	var ticks <-chan time.Time
	if g.cfg.Limits.PerIPBandwidth > 0 || g.cfg.Limits.PerDestBandwidth > 0 {
		clock := time.NewTicker(25 * time.Millisecond)
		defer clock.Stop()
		ticks = clock.C
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
			prev := g.clock.Swap(&tick{now, make(chan struct{})})
			close(prev.next)
		case now := <-t.C:
			idle := 10 * time.Minute
			for i := range g.clients {
				sh := &g.clients[i]
				sh.mu.Lock()
				for k, st := range sh.m {
					if st.conns == 0 && now.Sub(st.lastSeen) > idle && (st.abuse == nil || !now.Before(st.abuse.until)) {
						delete(sh.m, k)
					}
				}
				sh.mu.Unlock()
				dh := &g.dests[i]
				dh.mu.Lock()
				for k, st := range dh.m {
					if st.conns == 0 && now.Sub(st.lastSeen) > idle {
						delete(dh.m, k)
					}
				}
				dh.mu.Unlock()
			}
			g.bans.expire(now)
		}
	}
}
