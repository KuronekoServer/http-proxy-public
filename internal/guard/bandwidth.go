// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package guard

import (
	"context"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// A single clock for all byte budgets. No per-packet time.Now, timer, or
// per-client goroutine. Reservations keep simultaneous streams in FIFO order.
type tick struct {
	now  time.Time
	next chan struct{}
}

type Bandwidth struct {
	budget *rate.Limiter
	clock  *atomic.Pointer[tick]
	burst  int
}

func (g *Guard) bandwidth(bytesPerSec int64) *Bandwidth {
	if bytesPerSec <= 0 {
		return nil
	}
	burst := int(max(32<<10, min(bytesPerSec, 16<<20)))
	return &Bandwidth{rate.NewLimiter(rate.Limit(bytesPerSec), burst), &g.clock, burst}
}

func (b *Bandwidth) WaitN(ctx context.Context, n int) error {
	for n > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := min(n, b.burst)
		t := b.clock.Load()
		r := b.budget.ReserveN(t.now, size)
		for r.DelayFrom(t.now) > 0 {
			select {
			case <-ctx.Done():
				r.CancelAt(b.clock.Load().now)
				return ctx.Err()
			case <-t.next:
				t = b.clock.Load()
			}
		}
		n -= size
	}
	return nil
}
