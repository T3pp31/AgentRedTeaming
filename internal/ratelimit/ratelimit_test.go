package ratelimit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/ratelimit"
)

// fakeClock advances only when the limiter sleeps, so the test is deterministic.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }
func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.t = c.t.Add(d)
	return nil
}

func elapsed(t *testing.T, global, host float64, hosts []string) time.Duration {
	t.Helper()
	c := &fakeClock{t: time.Unix(0, 0)}
	l := ratelimit.NewWithClock(global, host, c.now, c.sleep)
	for _, h := range hosts {
		if err := l.Wait(context.Background(), h); err != nil {
			t.Fatal(err)
		}
	}
	return c.t.Sub(time.Unix(0, 0))
}

func repeat(h string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = h
	}
	return out
}

func TestPerHostRate(t *testing.T) {
	// 11 requests to one host at 1 rps: the first is free, then one per second.
	got := elapsed(t, 100, 1, repeat("a", 11))
	if got < 10*time.Second || got > 11*time.Second {
		t.Fatalf("want about 10s, got %v", got)
	}
}

func TestGlobalRateAcrossHosts(t *testing.T) {
	// 2 rps globally: 21 requests spread over many hosts still take about 10 seconds.
	hosts := make([]string, 21)
	for i := range hosts {
		hosts[i] = string(rune('a' + i))
	}
	got := elapsed(t, 2, 2, hosts)
	if got < 9*time.Second || got > 11*time.Second {
		t.Fatalf("want about 9.5s, got %v", got)
	}
}

func TestNoLargeInitialBurst(t *testing.T) {
	// After a long idle period the bucket holds at most one second of tokens.
	c := &fakeClock{t: time.Unix(0, 0)}
	l := ratelimit.NewWithClock(2, 2, c.now, c.sleep)
	c.t = c.t.Add(time.Hour)
	start := c.t
	for range 6 {
		_ = l.Wait(context.Background(), "a")
	}
	if got := c.t.Sub(start); got < 2*time.Second {
		t.Fatalf("6 requests at 2 rps after idling must take at least 2s, got %v", got)
	}
}

func TestPauseAndCancel(t *testing.T) {
	l := ratelimit.New(1, 1)
	l.SetPaused(true)
	if err := l.Wait(context.Background(), "a"); !errors.Is(err, ratelimit.ErrPaused) {
		t.Fatalf("want ErrPaused, got %v", err)
	}
	l.SetPaused(false)
	if err := l.Wait(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Wait(ctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}
