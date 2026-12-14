// Package ratelimit implements the central request rate limiter (design §10.4, §14.9): a global
// token bucket plus one bucket per host. A request needs a token from both.
//
// The limiter lives in the control plane so that all workers of a scan share one budget; the egress
// proxy cannot count requests inside a TLS tunnel, so this is the only place where the request rate
// is enforced.
package ratelimit

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrPaused is returned by Wait while the limiter is paused (scan paused: no request may start).
var ErrPaused = errors.New("ratelimit: paused")

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a two-level token bucket. It is safe for concurrent use.
type Limiter struct {
	mu        sync.Mutex
	globalRPS float64
	hostRPS   float64
	global    bucket
	hosts     map[string]*bucket
	paused    bool
	now       func() time.Time
	sleep     func(context.Context, time.Duration) error
}

// New returns a limiter allowing globalRPS requests per second in total and hostRPS per host.
// Buckets hold at most one second of tokens (minimum 1), so there is no large initial burst.
func New(globalRPS, hostRPS float64) *Limiter {
	return NewWithClock(globalRPS, hostRPS, time.Now, func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	})
}

// NewWithClock is New with an explicit clock and sleep function (for tests).
func NewWithClock(globalRPS, hostRPS float64, now func() time.Time, sleep func(context.Context, time.Duration) error) *Limiter {
	l := &Limiter{globalRPS: globalRPS, hostRPS: hostRPS, hosts: map[string]*bucket{}, now: now, sleep: sleep}
	l.global = bucket{tokens: burst(globalRPS), last: now()}
	return l
}

func burst(rps float64) float64 { return max(1, rps) }

func (b *bucket) refill(rps float64, now time.Time) {
	if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens = min(burst(rps), b.tokens+d*rps)
		b.last = now
	}
}

// SetPaused pauses or resumes the limiter. While paused, Wait fails immediately.
func (l *Limiter) SetPaused(p bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.paused = p
}

// Wait blocks until one request to host may be sent, or until ctx is done.
func (l *Limiter) Wait(ctx context.Context, host string) error {
	for {
		l.mu.Lock()
		if l.paused {
			l.mu.Unlock()
			return ErrPaused
		}
		now := l.now()
		hb, ok := l.hosts[host]
		if !ok {
			hb = &bucket{tokens: burst(l.hostRPS), last: now}
			l.hosts[host] = hb
		}
		l.global.refill(l.globalRPS, now)
		hb.refill(l.hostRPS, now)
		if l.global.tokens >= 1 && hb.tokens >= 1 {
			l.global.tokens--
			hb.tokens--
			l.mu.Unlock()
			return nil
		}
		wait := max((1-l.global.tokens)/l.globalRPS, (1-hb.tokens)/l.hostRPS)
		l.mu.Unlock()
		if err := l.sleep(ctx, time.Duration(wait*float64(time.Second))+time.Millisecond); err != nil {
			return err
		}
	}
}
