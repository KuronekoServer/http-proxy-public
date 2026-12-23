// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"hash/maphash"
	"net/netip"
	"time"
)

const logKeysPerShard = 8192

type dailyLogs struct {
	day      int
	used     map[netip.Addr]int64
	overflow []int64
	seed     maphash.Seed
}

// LogBytes charges a completed line (zero for a check) and reports an exhausted quota.
func (g *Guard) LogBytes(a netip.Addr, at time.Time, size int) bool {
	limit := int64(g.cfg.Limits.PerIPLogPerDay)
	if limit == 0 || g.isExempt(a) {
		return false
	}
	key := g.ClientKey(a)
	sh := &g.clients[shardOf(key)]
	local := at.In(g.loc)
	day := local.Year()*1000 + local.YearDay()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	q := &sh.logs
	if day > q.day {
		*q = dailyLogs{day: day, used: make(map[netip.Addr]int64)}
	} else if day < q.day {
		return false // delayed summary for yesterday
	}
	n, ok := q.used[key]
	if !ok && len(q.used) >= logKeysPerShard {
		// Keep existing counters intact. Only excess keys share hashed counters.
		if q.overflow == nil {
			q.overflow = make([]int64, logKeysPerShard)
			q.seed = maphash.MakeSeed()
		}
		i := maphash.Comparable(q.seed, key) % logKeysPerShard
		q.overflow[i] += int64(size)
		return q.overflow[i] >= limit
	}
	n += int64(size)
	if size > 0 {
		q.used[key] = n
	}
	return n >= limit
}
