// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Ban is one banned client prefix.
type Ban struct {
	Prefix  netip.Prefix `json:"prefix"`
	Reason  string       `json:"reason"`
	Source  string       `json:"source"` // auto | manual
	Created time.Time    `json:"created"`
	Expires time.Time    `json:"expires,omitempty"` // zero = permanent
}

type banList struct {
	mu   sync.RWMutex
	m    map[netip.Prefix]Ban
	set  atomic.Pointer[PrefixSet] // rebuilt on change; lock-free lookups on the accept path
	path string
}

func loadBans(path string) (*banList, error) {
	b := &banList{m: map[netip.Prefix]Ban{}, path: path}
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			var list []Ban
			if err := json.Unmarshal(data, &list); err != nil {
				return nil, err
			}
			now := time.Now()
			for _, x := range list {
				if x.Expires.IsZero() || x.Expires.After(now) {
					b.m[x.Prefix.Masked()] = x
				}
			}
		}
	}
	b.rebuildLocked()
	return b, nil
}

func (b *banList) rebuildLocked() {
	ps := make([]netip.Prefix, 0, len(b.m))
	for p := range b.m {
		ps = append(ps, p)
	}
	b.set.Store(NewPrefixSet(ps))
}

func (b *banList) contains(a netip.Addr) bool {
	s := b.set.Load()
	if s.Len() == 0 || !s.Contains(a) {
		return false
	}
	// Check expiry lazily; the janitor removes the entry later.
	now := time.Now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	a = a.Unmap()
	lens := s.lens4
	if a.Is6() {
		lens = s.lens6
	}
	for _, bits := range lens {
		p, _ := a.Prefix(bits)
		if x, ok := b.m[p]; ok && (x.Expires.IsZero() || x.Expires.After(now)) {
			return true
		}
	}
	return false
}

func (b *banList) add(p netip.Prefix, d time.Duration, reason, source string) Ban {
	p = p.Masked()
	now := time.Now()
	x := Ban{Prefix: p, Reason: reason, Source: source, Created: now}
	if d > 0 {
		x.Expires = now.Add(d)
	}
	b.mu.Lock()
	b.m[p] = x
	b.rebuildLocked()
	b.saveLocked()
	b.mu.Unlock()
	return x
}

func (b *banList) remove(p netip.Prefix) bool {
	p = p.Masked()
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[p]; !ok {
		return false
	}
	delete(b.m, p)
	b.rebuildLocked()
	b.saveLocked()
	return true
}

func (b *banList) expire(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := false
	for p, x := range b.m {
		if !x.Expires.IsZero() && !x.Expires.After(now) {
			delete(b.m, p)
			changed = true
		}
	}
	if changed {
		b.rebuildLocked()
		b.saveLocked()
	}
}

func (b *banList) list() []Ban {
	b.mu.RLock()
	out := make([]Ban, 0, len(b.m))
	now := time.Now()
	for _, x := range b.m {
		if x.Expires.IsZero() || x.Expires.After(now) {
			out = append(out, x)
		}
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

func (b *banList) saveLocked() {
	if b.path == "" {
		return
	}
	list := make([]Ban, 0, len(b.m))
	for _, x := range b.m {
		list = append(list, x)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	tmp := b.path + ".tmp"
	if dir := filepath.Dir(b.path); dir != "" {
		_ = os.MkdirAll(dir, 0o750)
	}
	if err = os.WriteFile(tmp, data, 0o600); err == nil {
		err = os.Rename(tmp, b.path)
	}
	if err != nil {
		slog.Error("cannot persist bans", "err", err)
	}
}
