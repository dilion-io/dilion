package scheduler

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// start runs s in the bubble until the test ends.
func start(t *testing.T, s *Scheduler) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func TestRunsAgainAfterReturnedDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, began := New(4), time.Now()
		var at []time.Duration
		s.Add(t.Context(), "a", time.Second, func(context.Context) time.Duration {
			at = append(at, time.Since(began))
			return time.Minute
		})
		start(t, s)
		time.Sleep(2*time.Minute + 30*time.Second)
		synctest.Wait()
		if got, want := fmt.Sprint(at), fmt.Sprint([]time.Duration{time.Second, 61 * time.Second, 121 * time.Second}); got != want {
			t.Fatalf("runs at %v, want %v", got, want)
		}
	})
}

// A wake moves a run forward, never back, and revives a sleeping unit.
func TestWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(1)
		var runs atomic.Int32
		s.Add(t.Context(), "a", time.Hour, func(context.Context) time.Duration { runs.Add(1); return -1 })
		start(t, s)
		step := func(want int32, what string) {
			t.Helper()
			synctest.Wait()
			if runs.Load() != want {
				t.Fatalf("%s: runs = %d, want %d", what, runs.Load(), want)
			}
		}
		s.Wake("a", 2*time.Hour)
		s.Wake("a", time.Minute)
		s.Wake("unknown", 0)
		time.Sleep(59 * time.Second)
		step(0, "before the wake")
		time.Sleep(2 * time.Second)
		step(1, "after the wake")
		time.Sleep(5 * time.Hour)
		step(1, "asleep")
		s.Wake("a", 0)
		step(2, "woken from sleep")
	})
}

// Work written during a run may have been missed by it, so the wake that
// announces it must cause another run.
func TestWakeDuringRunIsNotLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(1)
		runs := 0
		s.Add(t.Context(), "a", 0, func(context.Context) time.Duration {
			runs++
			time.Sleep(time.Second)
			return -1
		})
		start(t, s)
		time.Sleep(500 * time.Millisecond)
		s.Wake("a", 0)
		time.Sleep(time.Hour)
		synctest.Wait()
		if runs != 2 {
			t.Fatalf("runs = %d, want 2", runs)
		}
	})
}

func TestLimitAndNoOverlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(3)
		var running, peak, total atomic.Int32
		for i := range 20 {
			var own atomic.Int32
			id := fmt.Sprint(i)
			s.Add(t.Context(), id, 0, func(context.Context) time.Duration {
				if own.Add(1) > 1 {
					t.Error("runs of one unit overlap")
				}
				n := running.Add(1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				s.Wake(id, 0)
				time.Sleep(time.Second)
				total.Add(1)
				running.Add(-1)
				own.Add(-1)
				return -1
			})
		}
		start(t, s)
		time.Sleep(time.Minute)
		synctest.Wait()
		if peak.Load() != 3 {
			t.Errorf("peak concurrency = %d, want 3", peak.Load())
		}
		if total.Load() < 60 {
			t.Errorf("runs = %d; freed slots are not reused", total.Load())
		}
	})
}

// Removing a unit cancels its run, reports when it is over, and frees the id.
func TestRemove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(1)
		stopped := false
		s.Add(t.Context(), "a", 0, func(ctx context.Context) time.Duration {
			<-ctx.Done()
			time.Sleep(time.Second)
			stopped = true
			return 0
		})
		start(t, s)
		synctest.Wait()
		if s.Add(t.Context(), "a", 0, nil) {
			t.Fatal("a registered id was added twice")
		}
		<-s.Remove("a")
		if !stopped {
			t.Fatal("Remove reported done while the unit was running")
		}
		<-s.Remove("a") // unknown: done at once
		if n := len(s.IDs()); n != 0 {
			t.Fatalf("%d units left", n)
		}
		ran := false
		s.Add(t.Context(), "a", 0, func(context.Context) time.Duration { ran = true; return -1 })
		synctest.Wait()
		if !ran {
			t.Fatal("the freed id did not run")
		}
	})
}

func TestRunWaitsForUnitsOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(1)
		finished := false
		s.Add(t.Context(), "a", 0, func(ctx context.Context) time.Duration {
			<-ctx.Done()
			time.Sleep(time.Second)
			finished = true
			return 0
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		s.Run(ctx)
		if !finished {
			t.Fatal("Run returned before its unit")
		}
	})
}
