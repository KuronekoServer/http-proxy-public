// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

// Package stats keeps counters, a short time series and the registry of
// active sessions shown on the dashboard.
package stats

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Session is an in-flight request, CONNECT tunnel or SOCKS session.
type Session struct {
	ID       string       `json:"id"`
	ConnID   string       `json:"conn_id"`
	Listener string       `json:"listener"`
	Proto    string       `json:"proto"`
	Client   string       `json:"client"`
	Target   string       `json:"target"`
	Start    time.Time    `json:"start"`
	Up       atomic.Int64 `json:"-"`
	Down     atomic.Int64 `json:"-"`
	Tunnel   bool         `json:"tunnel"`

	resolvedTarget atomic.Pointer[string]
	stop           func(reason string)
	stopOnce       sync.Once
	reason         atomic.Pointer[string]
	lastTotal      int64     // sweeper only
	idleSince      time.Time // sweeper only
}

// SetTarget publishes the destination once the SOCKS handshake has completed.
func (s *Session) SetTarget(target string) { s.resolvedTarget.Store(&target) }

func (s *Session) target() string {
	if t := s.resolvedTarget.Load(); t != nil {
		return *t
	}
	return s.Target
}

// Stop terminates the session (e.g. from the dashboard or the sweeper).
func (s *Session) Stop(reason string) {
	s.stopOnce.Do(func() {
		s.reason.Store(&reason)
		if s.stop != nil {
			s.stop(reason)
		}
	})
}

// StopReason returns why the session was stopped, or "".
func (s *Session) StopReason() string {
	if p := s.reason.Load(); p != nil {
		return *p
	}
	return ""
}

type Point struct {
	T         int64 `json:"t"`
	Active    int64 `json:"active"`
	Conns     int64 `json:"conns"`
	Requests  int64 `json:"requests"`
	BytesUp   int64 `json:"bytes_up"`
	BytesDown int64 `json:"bytes_down"`
	Denied    int64 `json:"denied"`
}

type Stats struct {
	Started time.Time

	ConnsTotal  atomic.Int64
	ConnsActive atomic.Int64
	Requests    atomic.Int64
	BytesUp     atomic.Int64
	BytesDown   atomic.Int64
	DeniedTotal atomic.Int64

	denied, listeners sync.Map // string -> *atomic.Int64

	sessions sync.Map // id -> *Session
	nSess    atomic.Int64

	idPrefix string
	idSeq    atomic.Uint64

	seriesMu sync.Mutex
	series   []Point
	last     Point
}

const seriesLen = 360 // 1 hour at 10s

func New() *Stats {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return &Stats{
		Started: time.Now(),
		// IDs stay unique across restarts: <start time base36><random>-<seq base36>
		idPrefix: strconv.FormatInt(time.Now().Unix(), 36) + hex.EncodeToString(b),
	}
}

// NewID returns a process-unique identifier for connections and sessions.
func (s *Stats) NewID() string {
	return s.idPrefix + "-" + strconv.FormatUint(s.idSeq.Add(1), 36)
}

func counter(m *sync.Map, name string) *atomic.Int64 {
	v, ok := m.Load(name)
	if !ok {
		v, _ = m.LoadOrStore(name, new(atomic.Int64))
	}
	return v.(*atomic.Int64)
}

// ConnOpened/ConnClosed track transport connections per listener.
func (s *Stats) ConnOpened(listener string) {
	s.ConnsTotal.Add(1)
	s.ConnsActive.Add(1)
	counter(&s.listeners, listener).Add(1)
}

func (s *Stats) ConnClosed(listener string) {
	s.ConnsActive.Add(-1)
	counter(&s.listeners, listener).Add(-1)
}

func (s *Stats) Deny(reason string) {
	s.DeniedTotal.Add(1)
	counter(&s.denied, reason).Add(1)
}

// Register adds an active session; stop is called by Session.Stop.
func (s *Stats) Register(sess *Session, stop func(reason string)) {
	if sess.ID == "" {
		sess.ID = s.NewID()
	}
	sess.stop = stop
	s.sessions.Store(sess.ID, sess)
	s.nSess.Add(1)
}

func (s *Stats) Unregister(sess *Session) {
	if _, ok := s.sessions.LoadAndDelete(sess.ID); ok {
		s.nSess.Add(-1)
	}
}

func (s *Stats) Session(id string) *Session {
	if v, ok := s.sessions.Load(id); ok {
		return v.(*Session)
	}
	return nil
}

// SessionView is the JSON form of a session.
type SessionView struct {
	ID       string    `json:"id"`
	ConnID   string    `json:"conn_id"`
	Listener string    `json:"listener"`
	Proto    string    `json:"proto"`
	Client   string    `json:"client"`
	Target   string    `json:"target"`
	Start    time.Time `json:"start"`
	Up       int64     `json:"up"`
	Down     int64     `json:"down"`
	Tunnel   bool      `json:"tunnel"`
}

// Sessions returns up to n sessions, largest transfer first.
func (s *Stats) Sessions(n int) []SessionView {
	var out []SessionView
	s.sessions.Range(func(_, v any) bool {
		x := v.(*Session)
		out = append(out, SessionView{x.ID, x.ConnID, x.Listener, x.Proto, x.Client, x.target(), x.Start, x.Up.Load(), x.Down.Load(), x.Tunnel})
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Up+out[i].Down > out[j].Up+out[j].Down })
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// Sweep stops tunnels idle for longer than idle or older than maxAge.
// It runs every few seconds instead of resetting a deadline on every read,
// which keeps the data path free of timer work.
func (s *Stats) Sweep(now time.Time, idle, maxAge time.Duration, idleReason, maxReason string) {
	s.SweepAll(now, 0, idle, maxAge, idleReason, maxReason)
}

func (s *Stats) StopAll(reason string) {
	s.sessions.Range(func(_, v any) bool { v.(*Session).Stop(reason); return true })
}

// SweepAll also covers stalled regular HTTP uploads and downloads. Single caller.
func (s *Stats) SweepAll(now time.Time, httpIdle, tunnelIdle, maxAge time.Duration, idleReason, maxReason string) {
	s.sessions.Range(func(_, v any) bool {
		x := v.(*Session)
		idle := tunnelIdle
		if !x.Tunnel {
			if httpIdle <= 0 {
				return true
			}
			idle = httpIdle
		}
		if maxAge > 0 && now.Sub(x.Start) > maxAge {
			x.Stop(maxReason)
			return true
		}
		total := x.Up.Load() + x.Down.Load()
		if x.idleSince.IsZero() {
			x.idleSince = x.Start
		}
		if total != x.lastTotal {
			x.lastTotal = total
			x.idleSince = now
		} else if idle > 0 && now.Sub(x.idleSince) > idle {
			x.Stop(idleReason)
		}
		return true
	})
}

// Sample appends one point to the time series. Call every 10 seconds.
func (s *Stats) Sample(now time.Time) {
	cur := Point{
		T:         now.Unix(),
		Active:    s.nSess.Load(),
		Conns:     s.ConnsActive.Load(),
		Requests:  s.Requests.Load(),
		BytesUp:   s.BytesUp.Load(),
		BytesDown: s.BytesDown.Load(),
		Denied:    s.DeniedTotal.Load(),
	}
	s.seriesMu.Lock()
	defer s.seriesMu.Unlock()
	if s.last.T != 0 {
		d := Point{
			T: cur.T, Active: cur.Active, Conns: cur.Conns,
			Requests: cur.Requests - s.last.Requests, BytesUp: cur.BytesUp - s.last.BytesUp,
			BytesDown: cur.BytesDown - s.last.BytesDown, Denied: cur.Denied - s.last.Denied,
		}
		s.series = append(s.series, d)
		if len(s.series) > seriesLen {
			s.series = s.series[len(s.series)-seriesLen:]
		}
	}
	s.last = cur
}

// Snapshot is the summary served to the dashboard.
type Snapshot struct {
	Started     time.Time        `json:"started"`
	Uptime      int64            `json:"uptime_sec"`
	ConnsTotal  int64            `json:"conns_total"`
	ConnsActive int64            `json:"conns_active"`
	Sessions    int64            `json:"sessions_active"`
	Requests    int64            `json:"requests_total"`
	BytesUp     int64            `json:"bytes_up"`
	BytesDown   int64            `json:"bytes_down"`
	DeniedTotal int64            `json:"denied_total"`
	Denied      map[string]int64 `json:"denied"`
	Listeners   map[string]int64 `json:"listeners"`
	Series      []Point          `json:"series"`
}

func (s *Stats) Snapshot() Snapshot {
	snap := Snapshot{
		Started: s.Started, Uptime: int64(time.Since(s.Started).Seconds()),
		ConnsTotal: s.ConnsTotal.Load(), ConnsActive: s.ConnsActive.Load(), Sessions: s.nSess.Load(),
		Requests: s.Requests.Load(), BytesUp: s.BytesUp.Load(), BytesDown: s.BytesDown.Load(),
		DeniedTotal: s.DeniedTotal.Load(), Denied: map[string]int64{}, Listeners: map[string]int64{},
	}
	s.denied.Range(func(k, v any) bool { snap.Denied[k.(string)] = v.(*atomic.Int64).Load(); return true })
	s.listeners.Range(func(k, v any) bool { snap.Listeners[k.(string)] = v.(*atomic.Int64).Load(); return true })
	s.seriesMu.Lock()
	snap.Series = append([]Point(nil), s.series...)
	s.seriesMu.Unlock()
	return snap
}
