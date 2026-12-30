package privacy

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"
)

// The background work of an instance is not a set of pollers but two entry
// points a scheduler calls when they are due (internal/scheduler, wired up in
// the root package):
//
//	Maintain — reconfirm notices (§2.8), the outbox (§2.5), erasures (§2.9)
//	           and retention (§2.8), one after another on one connection
//	Deliver  — webhook/connector delivery with retry + DLQ (§3.2), apart from
//	           the rest because it waits on other people's servers
//
// Each returns how long the instance can be left alone. While work is open
// that is the poll interval; once the database says nothing is due it is the
// time the next thing falls due, or the idle interval. So the load of a
// deployment follows the work it has, not the number of its instances, and an
// idle instance's connection gets to close.
//
// Work written by this process wakes the scheduler directly. The idle interval
// is only the longest that work left by another replica, which died before
// acting on it, can go unnoticed.
const (
	// DefaultPollInterval is how often an instance with open work is
	// revisited (EngineDeps.PollInterval).
	DefaultPollInterval = 30 * time.Second
	// DefaultIdleInterval is how often one without is
	// (EngineDeps.IdleInterval).
	DefaultIdleInterval = time.Hour
	// DefaultRetentionInterval is how often the retention scanner runs
	// (EngineDeps.RetentionInterval).
	DefaultRetentionInterval = time.Hour

	// probeTimeout bounds the first query of a visit, which has to establish
	// a connection: an unreachable database must not hold a worker slot that
	// other instances are waiting for.
	probeTimeout = 10 * time.Second
)

// Sleep is what Deliver returns when only a wake-up should run it again.
const Sleep time.Duration = -1

// wakers are the scheduler callbacks of EngineDeps; either may be nil.
type wakers struct{ maintain, deliver func(time.Duration) }

func (w wakers) maintenance(after time.Duration) {
	if w.maintain != nil {
		w.maintain(max(after, 0))
	}
}

func (w wakers) deliveries(after time.Duration) {
	if w.deliver != nil {
		w.deliver(max(after, 0))
	}
}

// openWork is what the database holds for the workers. A nil time means there
// is nothing of that kind.
type openWork struct {
	outbox    bool
	request   *time.Time // earliest runnable erasure
	task      *time.Time // earliest delivery attempt
	reconfirm *time.Time // earliest reconfirm notice still in the future
}

// probe asks for all of it in one round trip; every part is answered from a
// partial index.
func (e *Engine) probe(ctx context.Context) (openWork, error) {
	const q = `select
		exists (select 1 from dilion_privacy.outbox where published_at is null),
		(select min(scheduled_at) from dilion_privacy.personal_data_requests
		  where type = 'DELETION' and status in ('REQUESTED','PROCESSING')),
		least(
		 (select min(next_attempt_at) from dilion_privacy.tasks where status in ('pending','failed')),
		 (select min(started_at) from dilion_privacy.tasks where status = 'running') + $2::interval),
		(select min(next_reconfirm_at) from dilion_privacy.consent_state
		  where granted and schedule_computed and next_reconfirm_at is not null
		    and next_reconfirm_at > $1)`
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var w openWork
	if err := e.pool.QueryRow(ctx, q, e.now(), stuckRunningAfter).
		Scan(&w.outbox, &w.request, &w.task, &w.reconfirm); err != nil {
		return w, fmt.Errorf("privacy: probe for work: %w", err)
	}
	return w, nil
}

// Maintain does the instance's due maintenance and returns when to come back.
// On error the caller decides when to retry; whatever could run has run.
// Calls must not overlap.
func (e *Engine) Maintain(ctx context.Context) (time.Duration, error) {
	var w openWork
	probe := func(ctx context.Context) (err error) { w, err = e.probe(ctx); return err }
	if err := e.tick(ctx, "probe", probe); err != nil {
		return 0, err
	}
	if e.nextRetention.IsZero() {
		e.nextRetention = time.Now().Add(e.retentionInterval)
	}

	var errs []error
	ran := false
	run := func(name string, fn func(context.Context) error) {
		if ctx.Err() == nil {
			ran = true
			errs = append(errs, e.tick(ctx, name, fn))
		}
	}
	// In the order work flows: a notice writes an outbox event, an event
	// creates a request or a delivery.
	var moreConsent bool
	errs = append(errs, e.tick(ctx, "reconfirm", func(ctx context.Context) (err error) {
		moreConsent, err = e.scanReconfirm(ctx)
		return err
	}))
	if w.outbox || moreConsent {
		run("outbox", e.dispatchOutboxOnce)
	}
	// An event may have created a request that is due at once.
	if ran || e.due(w.request) {
		run("pipeline", e.runPipelineOnce)
	}
	// Also when it is almost due: one visit costs less than two.
	if !time.Now().Before(e.nextRetention.Add(-e.retentionInterval / 4)) {
		run("retention", e.runRetentionOnce)
		e.nextRetention = time.Now().Add(e.retentionInterval + spread(e.retentionInterval/10))
	}
	if ran && ctx.Err() == nil {
		errs = append(errs, e.tick(ctx, "probe", probe))
	}
	if err := errors.Join(errs...); err != nil || ctx.Err() != nil {
		return 0, errors.Join(err, ctx.Err())
	}

	if w.task != nil {
		e.wake.deliveries(w.task.Sub(e.now()))
	}
	if w.outbox || moreConsent || e.due(w.request) {
		return jitter(e.pollInterval), nil
	}
	next := min(e.idleInterval+spread(e.idleInterval/10), max(time.Until(e.nextRetention), 0))
	for _, at := range []*time.Time{w.request, w.reconfirm} {
		if at != nil {
			// Every replica knows this time; spread them out a little.
			next = min(next, at.Sub(e.now())+spread(e.pollInterval/2))
		}
	}
	return next, nil
}

// Deliver works through due deliveries and returns when the next one is due,
// or Sleep.
func (e *Engine) Deliver(ctx context.Context) (time.Duration, error) {
	n := 0
	if err := e.tick(ctx, "tasks", func(ctx context.Context) (err error) {
		n, err = e.runTasks(ctx)
		return err
	}); err != nil {
		return 0, err
	}
	if n == maxTasksPerTick {
		return 0, nil // more is waiting; let other instances have a turn first
	}
	w, err := e.probe(ctx)
	if err != nil {
		return 0, err
	}
	if w.task == nil {
		return Sleep, nil
	}
	return max(w.task.Sub(e.now()), 0) + spread(time.Second), nil
}

func (e *Engine) due(at *time.Time) bool { return at != nil && !at.After(e.now()) }

// tick runs one worker once, and logs and counts the result.
func (e *Engine) tick(ctx context.Context, name string, fn func(context.Context) error) error {
	start := time.Now()
	err := fn(ctx)
	// A cancelled tick is shutdown, not a failure worth counting.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	e.metrics.WorkerTick(name, time.Since(start), err)
	if err != nil {
		e.log.Error("privacy worker tick failed", "worker", name, "err", err)
	}
	return err
}

// jitter is interval plus up to half of it again, so the engines of many
// instances started together drift apart instead of polling in step.
func jitter(interval time.Duration) time.Duration { return interval + spread(interval/2) }

// spread is a random duration in [0, d].
func spread(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d) + 1))
}
