package privacy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	// leaseDuration is how long a claim on a request or an outbox event lasts
	// without renewal: how long the work of a crashed worker waits before
	// another replica takes it over.
	leaseDuration = 2 * time.Minute
	// leaseCallTimeout bounds one renewal or release.
	leaseCallTimeout = 10 * time.Second
)

// errLeaseLost cancels an erasure run whose lease could not be kept: another
// replica may own the request by now.
var errLeaseLost = errors.New("privacy: request lease lost")

// withRequestLease runs fn while this worker holds the request's lease, and
// does nothing when another worker holds it. The lease is renewed in the
// background for as long as fn runs; if it cannot be, fn's context is
// cancelled before the lease can pass to someone else.
func (e *Engine) withRequestLease(ctx context.Context, requestID string, fn func(context.Context) error) error {
	return e.withRequestLeaseFor(ctx, requestID, leaseDuration, fn)
}

func (e *Engine) withRequestLeaseFor(ctx context.Context, requestID string, d time.Duration, fn func(context.Context) error) error {
	token := uuid.NewString()
	claimedAt := time.Now()
	var got bool
	err := e.pool.QueryRow(ctx, `update dilion_privacy.personal_data_requests
		set lease_token = $2::uuid, lease_until = now() + $3::interval
		where id = $1 and (lease_until is null or lease_until <= now())
		returning true`, requestID, token, d).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // another worker owns this request
	}
	if err != nil {
		return fmt.Errorf("privacy: claim request: %w", err)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	renewerDone := make(chan struct{})
	go func() {
		defer close(renewerDone)
		e.renewRequestLease(runCtx, cancel, requestID, token, d, claimedAt)
	}()
	defer func() {
		cancel(nil)
		<-renewerDone
		relCtx, relCancel := context.WithTimeout(context.WithoutCancel(ctx), leaseCallTimeout)
		defer relCancel()
		if _, err := e.pool.Exec(relCtx, `update dilion_privacy.personal_data_requests
			set lease_token = null, lease_until = null
			where id = $1 and lease_token = $2::uuid`, requestID, token); err != nil {
			// It expires on its own; the request only waits a little longer.
			e.log.Warn("releasing request lease failed", "request_id", requestID, "err", err)
		}
	}()

	err = fn(runCtx)
	if cause := context.Cause(runCtx); errors.Is(cause, errLeaseLost) {
		return cause
	}
	return err
}

// renewRequestLease extends the lease until ctx ends. It gives up — cancelling
// the run — when the row carries another token, or when no renewal has got
// through for most of the lease's life.
func (e *Engine) renewRequestLease(ctx context.Context, cancel context.CancelCauseFunc, requestID, token string, d time.Duration, last time.Time) {
	every := d / 4
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		started := time.Now()
		callCtx, done := context.WithTimeout(ctx, min(every, leaseCallTimeout))
		tag, err := e.pool.Exec(callCtx, `update dilion_privacy.personal_data_requests
			set lease_until = now() + $3::interval
			where id = $1 and lease_token = $2::uuid`, requestID, token, d)
		done()
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && tag.RowsAffected() == 0:
			cancel(errLeaseLost)
			return
		case err == nil:
			last = started
		case time.Since(last) >= d/2:
			e.log.Error("request lease could not be renewed; stopping this run",
				"request_id", requestID, "err", err)
			cancel(errLeaseLost)
			return
		}
	}
}
