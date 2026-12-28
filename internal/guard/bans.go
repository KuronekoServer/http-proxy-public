// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const maxAutoBans = 10000

// Ban is one banned client prefix.
type Ban struct {
	Prefix  netip.Prefix `json:"prefix"`
	Reason  string       `json:"reason"`
	Source  string       `json:"source"` // auto | manual
	Created time.Time    `json:"created"`
	Expires time.Time    `json:"expires,omitempty"` // zero = permanent
}

type banEntry struct {
	Ban
	index int
}

type autoHeap []*banEntry

func (h autoHeap) Len() int { return len(h) }
func (h autoHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if a.Expires.Equal(b.Expires) {
		return a.Created.Before(b.Created)
	}
	return b.Expires.IsZero() || !a.Expires.IsZero() && a.Expires.Before(b.Expires)
}
func (h autoHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *autoHeap) Push(v any) {
	x := v.(*banEntry)
	x.index = len(*h)
	*h = append(*h, x)
}
func (h *autoHeap) Pop() any {
	n := len(*h) - 1
	x := (*h)[n]
	(*h)[n] = nil
	*h = (*h)[:n]
	return x
}

type banList struct {
	mu       sync.RWMutex
	m        map[netip.Prefix]*banEntry
	lengths  map[int]int
	auto     autoHeap
	history  time.Duration
	dirty    bool
	saveMu   sync.Mutex
	path     string
	consents *consentStore // protected by mu, so bans and grants are atomic
}

func loadBans(path string) (*banList, error) {
	return loadBanHistory(path, 0)
}

func loadBanHistory(path string, history time.Duration) (*banList, error) {
	b := &banList{m: make(map[netip.Prefix]*banEntry), lengths: make(map[int]int), path: path, history: history}
	if path == "" {
		return b, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Ban
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	now := time.Now()
	for _, x := range list {
		if b.keep(x, now) {
			x.Prefix = x.Prefix.Masked()
			b.insert(x, false)
		}
	}
	for len(b.auto) > maxAutoBans {
		b.drop(b.auto[0])
	}
	b.dirty = len(b.m) != len(list)
	return b, nil
}

func (b *banList) contains(a netip.Addr) bool {
	return b.matches(a, false)
}

func (b *banList) matches(a netip.Addr, exempt bool) bool {
	return b.lookup(a, exempt, nil)
}

// Admission stops at the first match. Only the block page needs to know
// which of several overlapping bans keeps the client blocked longest.
func (b *banList) lookup(a netip.Addr, exempt bool, ban *Ban) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.lookupLocked(a.Unmap(), exempt, ban, time.Now())
}

func (b *banList) lookupLocked(a netip.Addr, exempt bool, ban *Ban, now time.Time) bool {
	found := false
	for bits := range b.lengths {
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		x := b.m[p]
		if x == nil || (exempt && x.Source == "auto") || (!x.Expires.IsZero() && !x.Expires.After(now)) {
			continue
		}
		if ban == nil {
			return true
		}
		if !found || x.Expires.IsZero() || x.Expires.After(ban.Expires) {
			*ban = x.Ban
			found = true
			if x.Expires.IsZero() {
				break
			}
		}
	}
	return found
}

func (g *Guard) ActiveBan(a netip.Addr) Ban {
	var ban Ban
	g.bans.lookup(a, g.isExempt(a), &ban)
	return ban
}

func (b *banList) drop(x *banEntry) {
	if x.Source == "auto" {
		heap.Remove(&b.auto, x.index)
	}
	delete(b.m, x.Prefix)
	n := x.Prefix.Bits()
	b.lengths[n]--
	if b.lengths[n] == 0 {
		delete(b.lengths, n)
	}
	b.dirty = true
}

func (b *banList) insert(x Ban, enforceCap bool) {
	if old := b.m[x.Prefix]; old != nil {
		if old.Source != "auto" && x.Source == "auto" && (old.Expires.IsZero() || old.Expires.After(time.Now())) {
			return
		}
		b.drop(old)
	}
	e := &banEntry{Ban: x}
	b.m[x.Prefix] = e
	b.lengths[x.Prefix.Bits()]++
	if x.Source == "auto" {
		if enforceCap && len(b.auto) >= maxAutoBans {
			b.drop(b.auto[0])
		}
		heap.Push(&b.auto, e)
	}
	b.dirty = true
}

func (b *banList) add(p netip.Prefix, d time.Duration, reason, source string) Ban {
	b.mu.Lock()
	x := b.addLocked(p.Masked(), d, reason, source)
	b.mu.Unlock()
	if source != "auto" {
		b.flush()
	}
	return x
}

// Concurrent requests may trip several rules for a single ban.
func (b *banList) trip(p netip.Prefix, d time.Duration, reason string) (Ban, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if old := b.m[p]; old != nil && (old.Expires.IsZero() || old.Expires.After(time.Now())) {
		return old.Ban, false
	}
	return b.addLocked(p, d, "auto: "+reason, "auto"), true
}

// Expired automatic entries stay in the same heap, ahead of every live ban.
func (b *banList) keep(x Ban, now time.Time) bool {
	return x.Expires.IsZero() || x.Expires.After(now) ||
		x.Source == "auto" && now.Sub(x.Expires) < b.history
}

func (b *banList) addLocked(p netip.Prefix, d time.Duration, reason, source string) Ban {
	now := time.Now()
	x := Ban{Prefix: p, Reason: reason, Source: source, Created: now}
	// Created and Expires already persist the last step, including in old files.
	if old := b.m[p]; source == "auto" && d > 0 && b.history > d && old != nil &&
		old.Source == "auto" && !old.Expires.IsZero() && b.keep(old.Ban, now) {
		prev := d
		if !old.Created.IsZero() {
			prev = max(d, old.Expires.Sub(old.Created))
		}
		d = b.history
		if prev <= b.history/4 {
			d = prev * 4
		}
	}
	if d > 0 {
		x.Expires = now.Add(d)
	}
	b.insert(x, true)
	if b.consents != nil {
		b.consents.revoke(p)
	}
	return b.m[p].Ban
}

func (b *banList) remove(p netip.Prefix) bool {
	b.mu.Lock()
	x := b.m[p.Masked()]
	if x != nil {
		b.drop(x)
	}
	b.mu.Unlock()
	if x != nil {
		b.flush()
	}
	return x != nil
}

func (b *banList) expire(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.consents != nil {
		b.consents.expire(now)
	}
	for _, x := range b.m {
		if !b.keep(x.Ban, now) {
			b.drop(x)
		}
	}
}

func (b *banList) list() []Ban {
	b.mu.RLock()
	out := make([]Ban, 0, len(b.m))
	now := time.Now()
	for _, x := range b.m {
		if x.Expires.IsZero() || x.Expires.After(now) {
			out = append(out, x.Ban)
		}
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

func (b *banList) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			b.flush()
			b.flushConsents()
			return
		case <-t.C:
			b.flush()
			b.flushConsents()
		}
	}
}

func (b *banList) flush() error {
	if b.path == "" {
		return nil
	}
	// Serialize snapshots with publication, but never hold mu during encoding or I/O.
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	if !b.dirty {
		b.mu.Unlock()
		return nil
	}
	list := make([]Ban, 0, len(b.m))
	for _, x := range b.m {
		list = append(list, x.Ban)
	}
	b.dirty = false
	b.mu.Unlock()

	err := writeSnapshot(b.path, list)
	if err != nil {
		b.mu.Lock()
		b.dirty = true
		b.mu.Unlock()
		slog.Error("cannot persist bans", "err", err)
	}
	return err
}

func writeSnapshot(path string, list any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// OpenFile's mode only applies when creating a new file.
	if err := f.Chmod(0o600); err != nil {
		return errors.Join(err, f.Close())
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err = enc.Encode(list); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
