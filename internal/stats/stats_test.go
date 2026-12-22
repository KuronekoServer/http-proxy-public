// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package stats

import (
	"testing"
	"time"
)

func TestSnapshotAndSweep(t *testing.T) {
	s := New()
	now := time.Now()
	s.Sample(now)
	s.ConnOpened("http")
	s.Deny("test")
	s.Requests.Add(1)
	a := &Session{Tunnel: true, Start: now}
	calls := 0
	s.Register(a, func(string) { calls++ })
	a.SetTarget("example.org:443")
	a.Up.Add(10)
	s.Sweep(now.Add(10*time.Second), 5*time.Second, time.Hour, "idle", "max")
	s.Sample(now.Add(10 * time.Second))
	snap := s.Snapshot()
	if snap.Sessions != 1 || snap.Listeners["http"] != 1 || len(snap.Series) != 1 || snap.Series[0].Denied != 1 || snap.Series[0].Requests != 1 || s.Sessions(1)[0].Target != "example.org:443" || calls != 0 {
		t.Fatal(snap)
	}
	s.Sweep(now.Add(16*time.Second), 5*time.Second, time.Hour, "idle", "max")
	s.StopAll("other")
	s.Unregister(a)
	s.ConnClosed("http")
	if s.Snapshot().Sessions != 0 || a.StopReason() != "idle" || calls != 1 {
		t.Fatal(calls)
	}
}
