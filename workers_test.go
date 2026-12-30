package dilion

import (
	"testing"
	"time"
)

func TestCleanupSchedule(t *testing.T) {
	const base, idle = 5 * time.Minute, time.Hour
	c := newCleanupSchedule(base, idle)
	now := time.Now().Add(base)
	if !c.due(now) {
		t.Fatal("the first cleanup is not due within the interval")
	}
	for _, want := range []time.Duration{10, 20, 40, 60, 60} {
		c.ran(now, false)
		if got := c.next.Sub(now); got != want*time.Minute {
			t.Fatalf("next cleanup in %v, want %vm", got, int(want))
		}
	}
	if c.due(now.Add(40*time.Minute)) || !c.due(now.Add(46*time.Minute)) {
		t.Error("a cleanup joins a visit in the last quarter of its interval, not before")
	}
	c.ran(now, true)
	if got := c.next.Sub(now); got != base {
		t.Errorf("after finding rows: next in %v, want %v", got, base)
	}
	// A configured interval longer than the idle one is respected.
	c = newCleanupSchedule(2*idle, idle)
	c.ran(now, false)
	if got := c.next.Sub(now); got != 2*idle {
		t.Errorf("next in %v, want the configured %v", got, 2*idle)
	}
}

func TestRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		poll time.Duration
		n    int
		min  time.Duration
	}{
		{30 * time.Second, 1, 30 * time.Second},
		{30 * time.Second, 3, 2 * time.Minute},
		{30 * time.Second, 50, maxRetryInterval},
		{10 * time.Minute, 5, 10 * time.Minute},
	} {
		if got := retryAfter(tc.poll, tc.n); got < tc.min || got > tc.min*3/2 {
			t.Errorf("retryAfter(%v, %d) = %v, want within 1.5x of %v", tc.poll, tc.n, got, tc.min)
		}
	}
}
