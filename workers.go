package dilion

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/dilion-io/dilion/internal/privacy"
	"github.com/dilion-io/dilion/internal/scheduler"
	"github.com/dilion-io/dilion/ports"
)

const (
	// instanceRescanInterval is how often Start looks for instances that
	// appeared or disappeared after boot.
	instanceRescanInterval = 60 * time.Second

	// defaultWorkerConcurrency is WithWorkerConcurrency's default.
	defaultWorkerConcurrency = 16

	// maxRetryInterval caps the backoff of an instance whose visits fail.
	maxRetryInterval = 5 * time.Minute
)

// workers runs the background work of every instance on two shared schedulers,
// both keyed by instance id. Maintenance is quick work on the instance's own
// database; deliveries wait on third-party endpoints, and have slots of their
// own so that slow ones cannot hold up anybody's erasures.
type workers struct {
	s           *Server
	poll, idle  time.Duration
	maintenance *scheduler.Scheduler
	deliveries  *scheduler.Scheduler

	// scanMu makes listing the instances and acting on the list one step, so
	// that a scan which listed an instance before it was removed cannot add it
	// back afterwards.
	scanMu sync.Mutex
}

func newWorkers(s *Server) *workers {
	w := &workers{s: s, poll: s.cfg.privacyPoll, idle: s.cfg.privacyIdle}
	if w.poll <= 0 {
		w.poll = privacy.DefaultPollInterval
	}
	if w.idle <= 0 {
		w.idle = privacy.DefaultIdleInterval
	}
	n := s.cfg.workerConcurrency
	if n <= 0 {
		n = defaultWorkerConcurrency
	}
	w.maintenance, w.deliveries = scheduler.New(n), scheduler.New(n)
	return w
}

// run works until ctx is cancelled, then waits for what is in progress. The
// instance list is re-scanned periodically, so that a dynamic resolver's new
// instances get their work done and the ones it dropped stop.
func (w *workers) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { w.maintenance.Run(ctx) })
	wg.Go(func() { w.deliveries.Run(ctx) })

	ticker := time.NewTicker(instanceRescanInterval)
	defer ticker.Stop()
	for {
		w.scan(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *workers) scan(ctx context.Context) {
	w.scanMu.Lock()
	defer w.scanMu.Unlock()
	ids, err := w.s.instances.List(ctx)
	if err != nil {
		if ctx.Err() == nil {
			w.s.log.Error("dilion: listing instances for workers failed", "error", err)
		}
		return
	}
	listed := make(map[string]bool, len(ids))
	for _, id := range ids {
		listed[id] = true
		ictx := ports.ContextWithInstance(ctx, id)
		// The first visit finds whatever a previous process left behind;
		// spread over the poll interval, so a restart does not visit every
		// database at once.
		if w.maintenance.Add(ictx, id, spread(w.poll), w.maintain(id)) {
			w.deliveries.Add(ictx, id, scheduler.Asleep, w.deliver(id))
			w.s.log.Info("dilion: background work started", "instance", id)
		}
	}
	for _, id := range w.maintenance.IDs() {
		if !listed[id] {
			w.s.log.Info("dilion: instance is no longer listed; its background work stops", "instance", id)
			w.remove(id)
		}
	}
}

// remove stops an instance's work and drops what is cached for it. The
// returned function waits until nothing of it is running.
func (w *workers) remove(id string) (wait func(context.Context) error) {
	stopped := []<-chan struct{}{w.maintenance.Remove(id), w.deliveries.Remove(id)}
	w.s.instances.Forget(id)
	return func(ctx context.Context) error {
		for _, ch := range stopped {
			select {
			case <-ch:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
}

// maintain is an instance's maintenance: its privacy engine's, and the cleanup
// of expired auth rows, which shares the visit and so the connection.
func (w *workers) maintain(id string) scheduler.Func {
	failures := 0
	cleanup := newCleanupSchedule(w.s.cfg.authConfig.CleanupInterval, w.idle)
	return func(ctx context.Context) time.Duration {
		engine, err := w.s.instances.EngineFor(ctx, id)
		if err != nil {
			if ctx.Err() == nil {
				w.s.log.Error("dilion: resolving instance for background work failed", "instance", id, "error", err)
			}
			failures++
			return retryAfter(w.poll, failures)
		}
		next, err := engine.Maintain(ctx) // logs its own errors
		if err != nil {
			failures++
			return retryAfter(w.poll, failures)
		}
		failures = 0
		if !w.s.cfg.authConfig.CleanupEnabled {
			return next
		}
		if cleanup.due(time.Now()) {
			n, err := w.s.authMount.Cleanup(ctx)
			cleanup.ran(time.Now(), n > 0 || err != nil)
		}
		return min(next, max(time.Until(cleanup.next), 0))
	}
}

func (w *workers) deliver(id string) scheduler.Func {
	failures := 0
	return func(ctx context.Context) time.Duration {
		engine, err := w.s.instances.EngineFor(ctx, id)
		if err == nil {
			var next time.Duration
			if next, err = engine.Deliver(ctx); err == nil {
				failures = 0
				return next
			}
		}
		failures++
		return retryAfter(w.poll, failures)
	}
}

// cleanupSchedule spaces an instance's auth cleanups: at the configured
// interval while they find something, and up to the idle interval apart once
// they do not. Expired rows are unusable either way; this only decides how
// long they linger in a database nobody has used.
type cleanupSchedule struct {
	base, limit, every time.Duration
	next               time.Time
}

func newCleanupSchedule(interval, idle time.Duration) *cleanupSchedule {
	return &cleanupSchedule{base: interval, limit: max(interval, idle), every: interval,
		next: time.Now().Add(spread(interval))}
}

// due also accepts a cleanup that is almost due: the visit is happening
// anyway, and a second one shortly after would open the database again.
func (c *cleanupSchedule) due(now time.Time) bool { return !now.Before(c.next.Add(-c.every / 4)) }

func (c *cleanupSchedule) ran(now time.Time, busy bool) {
	c.every = min(c.every*2, c.limit)
	if busy {
		c.every = c.base
	}
	c.next = now.Add(c.every)
}

// retryAfter is how long to leave an instance alone after its n-th failure in
// a row: the poll interval, doubling up to maxRetryInterval, so unreachable
// databases do not take the worker slots of healthy ones.
func retryAfter(poll time.Duration, n int) time.Duration {
	d := poll
	for ; n > 1 && d < maxRetryInterval; n-- {
		d *= 2
	}
	d = max(min(d, maxRetryInterval), poll)
	return d + spread(d/2)
}

// spread is a random duration in [0, d].
func spread(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d) + 1))
}
