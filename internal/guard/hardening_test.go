// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KuronekoServer/http-proxy-public/internal/config"
)

func TestDailyLogQuota(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := config.Default()
		c.AutoBan.StateFile = ""
		c.AutoBan.Violations = 1
		c.AutoBan.ExemptCIDRs = []string{"::3/128"}
		c.Limits.PerIPLogPerDay = 100
		c.Limits.PerIPBandwidth, c.Limits.PerDestBandwidth = 0, 0
		g, err := New(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go g.Run(ctx)
		synctest.Wait()
		a, b, exempt := ip("::1"), ip("::2"), ip("::3")
		if g.AllowRequest(a) != OK || g.LogBytes(exempt, time.Now(), 1000) || g.LogBytes(a, time.Now(), 99) ||
			!g.LogBytes(b, time.Now(), 1) {
			t.Fatal("quota grouping")
		}
		time.Sleep(12 * time.Minute)
		synctest.Wait()
		key := g.ClientKey(a)
		if g.clients[shardOf(key)].m[key] != nil {
			t.Fatal("idle state was not evicted")
		}
		if _, r := g.AdmitConn(b); r != LogQuota || g.AllowRequest(a) != LogQuota || g.AllowRequest(exempt) != OK || g.IsBanned(a) {
			t.Fatal("quota did not survive eviction or caused an autoban", r)
		}
		release, r := g.AdmitConn(exempt)
		if r != OK {
			t.Fatal(r)
		}
		release()
		cancel()
		synctest.Wait()
		yesterday := time.Now()
		local := yesterday.In(g.loc)
		midnight := time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, g.loc)
		time.Sleep(time.Until(midnight) - time.Nanosecond)
		if g.AllowRequest(a) != LogQuota {
			t.Fatal("early reset")
		}
		time.Sleep(time.Nanosecond)
		if g.AllowRequest(a) != OK || g.LogBytes(a, yesterday, 100) || g.AllowRequest(b) != OK {
			t.Fatal("midnight reset")
		}
		c.Limits.PerIPLogPerDay = 0
		if g.LogBytes(a, time.Now(), 1000) || g.AllowRequest(a) != OK {
			t.Fatal("disabled quota")
		}
	})
}

func TestLogQuotaOverflow(t *testing.T) {
	c := config.Default()
	c.AutoBan.StateFile = ""
	c.Limits.PerIPLogPerDay = 10
	g, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := ip("127.0.0.1")
	now := time.Now()
	g.LogBytes(a, now, 0)
	q := &g.clients[shardOf(a)].logs
	for i := range logKeysPerShard {
		q.used[netip.AddrFrom4([4]byte{127, 1, byte(i >> 8), byte(i)})] = 1
	}
	if !g.LogBytes(a, now, 10) || g.AllowRequest(a) != LogQuota || len(q.used) != logKeysPerShard {
		t.Fatal("overflow quota lost or unbounded")
	}
}

func loopPrefix(i int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, byte(i >> 8), byte(i)}), 32)
}

func TestBanCap(t *testing.T) {
	b, err := loadBans("")
	if err != nil {
		t.Fatal(err)
	}
	b.add(loopPrefix(0), 0, "keep", "manual")
	for i := 1; i <= maxAutoBans; i++ {
		b.add(loopPrefix(i), time.Hour, "", "auto")
	}
	b.add(loopPrefix(0), time.Minute, "", "auto")
	b.add(loopPrefix(55), time.Minute, "", "auto")
	b.add(loopPrefix(2), 0, "", "auto")
	b.add(loopPrefix(maxAutoBans+1), time.Hour, "", "auto")
	if len(b.auto) != maxAutoBans || len(b.m) != maxAutoBans+1 || b.m[loopPrefix(0)].Source != "manual" ||
		b.contains(loopPrefix(55).Addr()) || !b.contains(loopPrefix(2).Addr()) || !b.contains(loopPrefix(maxAutoBans+1).Addr()) {
		t.Fatal("wrong eviction")
	}
	b.add(loopPrefix(2), 0, "keep", "manual")
	b.expire(time.Now().Add(2 * time.Hour))
	if len(b.m) != 2 || len(b.auto) != 0 || !b.contains(loopPrefix(2).Addr()) {
		t.Fatal("manual ban lost")
	}
}

func TestBanPersistence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bans.json")
		b, err := loadBans(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go b.run(ctx)
		synctest.Wait()
		checkDisk := func(n int) {
			t.Helper()
			saved, err := loadBans(path)
			if err != nil || len(saved.m) != n {
				t.Fatal("unexpected disk state", n, err)
			}
		}
		for i := range 10 {
			b.add(loopPrefix(i), time.Hour, "", "auto")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("auto save was not coalesced", err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		checkDisk(10)
		b.add(loopPrefix(10), 0, "", "manual")
		checkDisk(11)
		b.remove(loopPrefix(0))
		checkDisk(10)
		b.add(loopPrefix(11), time.Hour, "", "auto")
		checkDisk(10)
		cancel()
		synctest.Wait()
		checkDisk(11)
	})
}

func TestBanConcurrentSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bans.json")
	b, err := loadBans(path)
	if err != nil {
		t.Fatal(err)
	}
	b.saveMu.Lock()
	var wg sync.WaitGroup
	wg.Go(func() { b.flush() })
	done := make(chan bool, 1)
	go func() {
		b.add(loopPrefix(1), time.Hour, "", "auto")
		done <- b.contains(loopPrefix(1).Addr())
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Error("ban missing")
		}
	case <-time.After(2 * time.Second):
		t.Error("auto ban or lookup blocked on disk")
	}
	wg.Go(func() { b.remove(loopPrefix(1)) })
	wg.Go(func() { b.add(loopPrefix(2), 0, "", "manual") })
	b.saveMu.Unlock()
	wg.Wait()
	saved, err := loadBans(path)
	if err != nil || len(saved.m) != 1 || !saved.contains(loopPrefix(2).Addr()) {
		t.Fatal("stale snapshot", err)
	}
}

func TestBanRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "bans.json")
	b, err := loadBans(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	b.add(loopPrefix(1), time.Hour, "", "auto")
	if b.flush() == nil {
		t.Fatal("unexpected save success")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	saved, err := loadBans(path)
	if err != nil || !saved.contains(loopPrefix(1).Addr()) {
		t.Fatal("lost failed snapshot", err)
	}
}
