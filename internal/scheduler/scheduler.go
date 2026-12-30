// Package scheduler runs the recurring work of many instances on a bounded
// number of goroutines.
//
// Every unit of work says, each time it has run, when it wants to run again,
// and can be woken earlier. A unit that has nothing to do costs one heap entry
// — no goroutine, no timer, no database connection — so the cost of a
// deployment follows its busy instances rather than all of them, and Limit
// caps how many instances' databases background work touches at once.
package scheduler

import (
	"container/heap"
	"context"
	"sync"
	"time"
)

// Func does a unit's work and returns the delay until its next run. A negative
// delay means the unit runs again only when woken.
type Func func(ctx context.Context) time.Duration

// Scheduler runs units. Runs of one unit never overlap.
type Scheduler struct {
	limit int

	mu      sync.Mutex
	units   map[string]*unit
	queue   queue // units waiting for their time; a running or sleeping one is not in it
	running int
	poke    chan struct{} // tells Run that the head of the queue or a slot changed
}

type unit struct {
	id    string
	fn    Func
	at    time.Time
	index int // position in the queue, -1 when not queued

	running bool
	wakeAt  time.Time // earliest wake that arrived during the run; zero for none
	ctx     context.Context
	cancel  context.CancelFunc
	removed bool
	idle    chan struct{} // closed when a removed unit has stopped running
}

// Asleep, as a delay, is no run until a wake-up.
const Asleep time.Duration = -1

// New returns a scheduler that runs at most limit units at a time.
func New(limit int) *Scheduler {
	return &Scheduler{limit: max(limit, 1), units: map[string]*unit{}, poke: make(chan struct{}, 1)}
}

// Add registers a unit and schedules its first run, unless after is negative
// (Asleep). ctx is what fn receives,
// cancelled when the unit is removed or Run ends. It reports false, changing
// nothing, when the id is already registered.
func (s *Scheduler) Add(ctx context.Context, id string, after time.Duration, fn Func) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.units[id]; ok {
		return false
	}
	u := &unit{id: id, fn: fn, index: -1, idle: make(chan struct{})}
	u.ctx, u.cancel = context.WithCancel(ctx)
	s.units[id] = u
	if after >= 0 {
		s.schedule(u, time.Now().Add(after))
	}
	return true
}

// Wake makes a unit run no later than after the given delay. A wake that
// arrives while the unit is running counts for the run after it, since the
// current one may already have looked. Unknown units are ignored.
func (s *Scheduler) Wake(id string, after time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.units[id]
	if !ok {
		return
	}
	at := time.Now().Add(max(after, 0))
	switch {
	case u.running:
		if u.wakeAt.IsZero() || at.Before(u.wakeAt) {
			u.wakeAt = at
		}
	case u.index < 0 || at.Before(u.at):
		s.schedule(u, at)
	}
}

// Remove unregisters a unit and cancels its run, if one is in progress. The
// returned channel is closed once the unit is no longer running.
func (s *Scheduler) Remove(id string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.units[id]
	if !ok {
		done := make(chan struct{})
		close(done)
		return done
	}
	delete(s.units, id)
	u.removed = true
	u.cancel()
	if u.index >= 0 {
		heap.Remove(&s.queue, u.index)
	}
	if !u.running {
		close(u.idle)
	}
	return u.idle
}

// IDs lists the registered units.
func (s *Scheduler) IDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.units))
	for id := range s.units {
		ids = append(ids, id)
	}
	return ids
}

// Run executes units until ctx ends, then cancels the ones in progress and
// waits for them.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		timer.Reset(s.dispatch(ctx, &wg))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.poke:
		}
	}
}

// dispatch starts every due unit there is a slot for, and returns how long
// nothing will be due.
func (s *Scheduler) dispatch(ctx context.Context, wg *sync.WaitGroup) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) > 0 && s.running < s.limit {
		u := s.queue[0]
		if wait := time.Until(u.at); wait > 0 {
			return wait
		}
		heap.Pop(&s.queue)
		u.running = true
		s.running++
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.run(ctx, u)
		}()
	}
	return time.Hour // a new head or a freed slot pokes Run
}

func (s *Scheduler) run(ctx context.Context, u *unit) {
	stop := context.AfterFunc(ctx, u.cancel)
	next := u.fn(u.ctx)
	stop()

	s.mu.Lock()
	defer s.mu.Unlock()
	u.running = false
	s.running--
	if u.removed {
		close(u.idle)
	} else {
		now := time.Now()
		at := now.Add(next)
		if !u.wakeAt.IsZero() && (next < 0 || u.wakeAt.Before(at)) {
			at, next = u.wakeAt, 0
		}
		u.wakeAt = time.Time{}
		if next >= 0 {
			s.schedule(u, at)
		}
	}
	s.signal()
}

// schedule puts u in the queue at the given time, moving it if it is there.
func (s *Scheduler) schedule(u *unit, at time.Time) {
	u.at = at
	if u.index < 0 {
		heap.Push(&s.queue, u)
	} else {
		heap.Fix(&s.queue, u.index)
	}
	s.signal()
}

func (s *Scheduler) signal() {
	select {
	case s.poke <- struct{}{}:
	default:
	}
}

// queue is a heap of units by due time.
type queue []*unit

func (q queue) Len() int           { return len(q) }
func (q queue) Less(i, j int) bool { return q[i].at.Before(q[j].at) }
func (q queue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}
func (q *queue) Push(x any) {
	u := x.(*unit)
	u.index = len(*q)
	*q = append(*q, u)
}
func (q *queue) Pop() any {
	old := *q
	u := old[len(old)-1]
	old[len(old)-1] = nil
	u.index = -1
	*q = old[:len(old)-1]
	return u
}
