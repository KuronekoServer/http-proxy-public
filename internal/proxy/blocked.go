// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package proxy

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/guard"
)

const (
	maxBlockedPages = 64
	blockedInterval = 2 * time.Second
)

type blockedClient struct {
	conn net.Conn
	next time.Time
}

// Shared by both TCP web listeners, separate from admitted connections.
type blockedPages struct {
	sync.Mutex
	clients map[netip.Addr]*blockedClient
	active  int
	closed  bool
}

func (p *blockedPages) acquire(key netip.Addr, c net.Conn, now time.Time) bool {
	p.Lock()
	defer p.Unlock()
	if p.closed || p.active >= maxBlockedPages {
		return false
	}
	if p.clients == nil {
		p.clients = make(map[netip.Addr]*blockedClient)
	}
	entry := p.clients[key]
	if entry == nil {
		if len(p.clients) >= maxRefusalKeys {
			return false
		}
		entry = new(blockedClient)
		p.clients[key] = entry
	}
	if entry.conn != nil || now.Before(entry.next) {
		return false
	}
	entry.conn, entry.next = c, now.Add(blockedInterval)
	p.active++
	return true
}

func (p *blockedPages) release(key netip.Addr) {
	p.Lock()
	defer p.Unlock()
	p.clients[key].conn = nil
	p.active--
}

// A zero time stops admission and interrupts even incomplete TLS handshakes.
func (p *blockedPages) sweep(now time.Time) {
	p.Lock()
	defer p.Unlock()
	if now.IsZero() {
		p.closed = true
	}
	for key, entry := range p.clients {
		if entry.conn == nil && (p.closed || !now.Before(entry.next)) {
			delete(p.clients, key)
		} else if p.closed {
			entry.conn.Close()
		}
	}
}

func (s *Server) showBlocked(c net.Conn, name string, reason guard.Reason) bool {
	if (name != "http" && name != "https") || (reason != guard.Banned && reason != guard.ClientDenied) {
		return false
	}
	client := addr(c.RemoteAddr())
	key := s.guard.ClientKey(client.Addr())
	now := time.Now()
	if !s.blocked.acquire(key, c, now) {
		return false
	}
	s.workers.Go(func() {
		defer s.blocked.release(key)
		defer c.Close()
		lim := s.cfg.Limits
		if c.SetDeadline(now.Add(min(5*time.Second, lim.HeaderTimeout.Duration))) != nil {
			return
		}
		s.servePage(c, &connection{client: client}, name == "https", reason)
	})
	return true
}
