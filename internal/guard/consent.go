// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"container/heap"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"time"
)

const maxConsents = 100000

type consentEntry struct {
	Prefix  netip.Prefix `json:"prefix"`
	Expires time.Time    `json:"expires"`
	index   int
}

type consentHeap []*consentEntry

func (h consentHeap) Len() int           { return len(h) }
func (h consentHeap) Less(i, j int) bool { return h[i].Expires.Before(h[j].Expires) }
func (h consentHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *consentHeap) Push(v any) {
	e := v.(*consentEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *consentHeap) Pop() any {
	n := len(*h) - 1
	e := (*h)[n]
	(*h)[n] = nil
	*h = (*h)[:n]
	return e
}

type consentStore struct {
	path, version string
	exempt        *PrefixSet
	ipv6Bits      int
	entries       map[netip.Addr]*consentEntry
	queue         consentHeap
	dirty         bool
}

type consentSnapshot struct {
	Format  int            `json:"format"`
	Version string         `json:"terms_version"`
	Entries []consentEntry `json:"entries"`
}

func (g *Guard) loadConsents() error {
	cfg := g.cfg.Consent
	exempt, err := prefixSetOf(cfg.ExemptCIDRs)
	if err != nil {
		return err
	}
	c := &consentStore{path: cfg.StateFile, version: cfg.TermsVersion, exempt: exempt,
		ipv6Bits: g.cfg.Limits.IPv6PrefixLen, entries: make(map[netip.Addr]*consentEntry)}
	g.bans.consents = c
	if c.path == "" {
		return nil
	}
	data, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved consentSnapshot
	if err := json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("consent.state_file: %w", err)
	}
	if saved.Format != 1 || saved.Version != c.version {
		c.dirty = true
		return nil
	}
	now := time.Now()
	for _, e := range saved.Entries {
		if e.Prefix.IsValid() && g.KeyPrefix(e.Prefix.Addr()) == e.Prefix && e.Expires.After(now) {
			c.put(e.Prefix, e.Expires)
		}
	}
	c.dirty = len(c.entries) != len(saved.Entries)
	// A crash can leave a newer ban snapshot than the consent snapshot.
	for _, ban := range g.bans.list() {
		c.revoke(ban.Prefix)
	}
	return nil
}

func (c *consentStore) put(p netip.Prefix, until time.Time) {
	if old := c.entries[p.Addr()]; old != nil {
		c.drop(old)
	}
	e := &consentEntry{Prefix: p, Expires: until}
	c.entries[p.Addr()] = e
	heap.Push(&c.queue, e)
	if len(c.queue) > maxConsents {
		c.drop(c.queue[0])
	}
	c.dirty = true
}

func (c *consentStore) drop(e *consentEntry) {
	delete(c.entries, e.Prefix.Addr())
	heap.Remove(&c.queue, e.index)
	c.dirty = true
}

func (c *consentStore) expire(now time.Time) {
	for len(c.queue) > 0 && !c.queue[0].Expires.After(now) {
		c.drop(c.queue[0])
	}
}

func (c *consentStore) revoke(p netip.Prefix) {
	// Most bans cover exactly one client key. A narrower IPv6 ban
	// also invalidates the consent shared by that prefix.
	bits := 32
	if p.Addr().Is6() {
		bits = c.ipv6Bits
	}
	if p.Bits() >= bits {
		key, _ := p.Addr().Prefix(bits)
		if e := c.entries[key.Addr()]; e != nil {
			c.drop(e)
		}
		return
	}
	for key, e := range c.entries {
		if p.Contains(key) {
			c.drop(e)
		}
	}
}

// Consent is checked after admission. Disabled and exempt clients pass
// without an expiry or a stored grant.
func (g *Guard) Consent(a netip.Addr) (time.Time, bool) {
	c := g.bans.consents
	if c == nil || c.exempt.Contains(a) || g.isExempt(a) {
		return time.Time{}, true
	}
	g.bans.mu.RLock()
	defer g.bans.mu.RUnlock()
	e := c.entries[g.ClientKey(a)]
	if e == nil || !e.Expires.After(time.Now()) {
		return time.Time{}, false
	}
	return e.Expires, true
}

// AcceptConsent rechecks the ban under the same lock used for revocation.
func (g *Guard) AcceptConsent(a netip.Addr) bool {
	b := g.bans
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.consents == nil || b.lookupLocked(a.Unmap(), g.isExempt(a), nil, now) {
		return false
	}
	p := g.KeyPrefix(a)
	if old := b.consents.entries[p.Addr()]; old == nil || !old.Expires.After(now) {
		b.consents.put(p, now.Add(g.cfg.Consent.Duration.Duration))
	}
	return true
}

func (g *Guard) FlushConsents() error { return g.bans.flushConsents() }

func (b *banList) flushConsents() error {
	c := b.consents
	if c == nil || c.path == "" {
		return nil
	}
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	c.expire(time.Now())
	if !c.dirty {
		b.mu.Unlock()
		return nil
	}
	snapshot := consentSnapshot{1, c.version, make([]consentEntry, 0, len(c.entries))}
	for _, e := range c.entries {
		snapshot.Entries = append(snapshot.Entries, *e)
	}
	c.dirty = false
	b.mu.Unlock()
	err := writeSnapshot(c.path, snapshot)
	if err != nil {
		b.mu.Lock()
		c.dirty = true
		b.mu.Unlock()
		slog.Error("cannot persist consents", "err", err)
	}
	return err
}
