// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"net/netip"
	"sync"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

const maxRefusalKeys = 4096

type refusalKey struct {
	client   netip.Addr
	listener string
	reason   guard.Reason
}

type refusal struct {
	until, first, last time.Time
	remote, local      netip.AddrPort
	count              int
}

type refusals struct {
	sync.Mutex
	windows map[refusalKey]*refusal
}

func (s *Server) refuse(name string, reason guard.Reason, remote, local netip.AddrPort, now time.Time) {
	key := refusalKey{s.guard.ClientKey(remote.Addr()), name, reason}
	f := &s.refusals
	f.Lock()
	if f.windows == nil {
		f.windows = make(map[refusalKey]*refusal)
	}
	if f.windows[key] == nil && len(f.windows) >= maxRefusalKeys {
		key.client = netip.Addr{}
	}
	w := f.windows[key]
	var expired, first *refusal
	if w == nil || !now.Before(w.until) {
		expired = w
		w = &refusal{until: now.Add(time.Minute)}
		f.windows[key] = w
		if key.client.IsValid() {
			first = &refusal{first: now, last: now, remote: remote, local: local}
		}
	}
	if first == nil {
		if w.count == 0 || now.Before(w.first) {
			w.first = now
		}
		if !now.Before(w.last) {
			w.last, w.remote, w.local = now, remote, local
		}
		w.count++
	}
	f.Unlock()
	if expired != nil && expired.count > 0 {
		s.writeRefusal(key, expired)
	}
	if first != nil {
		s.writeRefusal(key, first)
	}
}

func (s *Server) flushRefusals(now time.Time) {
	f := &s.refusals
	type pending struct {
		key    refusalKey
		window *refusal
	}
	var ready []pending
	f.Lock()
	for key, w := range f.windows {
		if now.IsZero() || !now.Before(w.until) {
			delete(f.windows, key)
			if w.count > 0 {
				ready = append(ready, pending{key, w})
			}
		}
	}
	f.Unlock()
	for _, item := range ready {
		s.writeRefusal(item.key, item.window)
	}
}

func (s *Server) writeRefusal(key refusalKey, w *refusal) {
	r := &accesslog.Record{
		ConnID: s.stats.NewID(), Listener: key.listener, Method: "ACCEPT", Result: string(key.reason),
		StartTime: w.first, EndTime: w.last, Repeat: w.count,
		LocalIP: w.local.Addr().String(), LocalPort: int(w.local.Port()),
	}
	var client netip.Addr
	if key.client.IsValid() {
		client = w.remote.Addr()
		r.ClientIP, r.ClientPort = client.String(), int(w.remote.Port())
	}
	s.logRecord(client, r)
}
