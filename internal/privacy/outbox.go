package privacy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/dilion-io/dilion/httpapi"
)

const maxOutboxPerTick = 50

// Outbox event types (§2.5, §3.2).
const (
	EventUserDeleted  = "user.deleted"
	EventReconfirmDue = "consent.reconfirm_due"
)

// errEventWithdrawn reports that an event was withdrawn between being claimed
// and being acted on: the deleted account was created again.
var errEventWithdrawn = errors.New("privacy: outbox event withdrawn")

type outboxRow struct {
	ID          string
	EventType   string
	AggregateID string
	Payload     []byte
}

// dispatchOutboxOnce turns committed domain events into privacy work. The
// outbox is written by auth (agent B) inside the account-delete transaction.
//
// Each event is claimed before it is handled. Handling is idempotent, so two
// replicas working on one event would not create two requests — but both would
// run the embedder's before_user_delete hook.
func (e *Engine) dispatchOutboxOnce(ctx context.Context) error {
	// Events that failed in this pass; they wait for the next one.
	failed := []string{}
	for range maxOutboxPerTick {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r, err := e.claimOutboxEvent(ctx, failed)
		if err != nil {
			return err
		}
		if r == nil {
			return nil
		}
		var handled bool
		var herr error
		switch r.EventType {
		case EventUserDeleted:
			handled, herr = e.handleUserDeleted(ctx, *r)
		case EventReconfirmDue:
			handled, herr = e.handleReconfirmDue(ctx, *r)
		default:
			e.log.Warn("unhandled outbox event type", "event_type", r.EventType, "outbox_id", r.ID)
			handled = true
		}
		if herr != nil {
			e.log.Error("outbox dispatch failed", "outbox_id", r.ID, "event_type", r.EventType, "err", herr)
		}
		if herr != nil || !handled {
			failed = append(failed, r.ID)
			e.releaseOutboxEvent(ctx, r.ID) // stays unpublished; retried next tick
			continue
		}
		if _, err := e.pool.Exec(ctx, `update dilion_privacy.outbox
			set published_at = $2, lease_until = null
			where id = $1::uuid and published_at is null`, r.ID, e.now()); err != nil {
			return fmt.Errorf("privacy: outbox publish: %w", err)
		}
	}
	return nil
}

// claimOutboxEvent leases the oldest unpublished event not in skip, or returns
// nil when there is none.
func (e *Engine) claimOutboxEvent(ctx context.Context, skip []string) (*outboxRow, error) {
	const q = `update dilion_privacy.outbox o set lease_until = now() + $1::interval
		where o.id = (
			select id from dilion_privacy.outbox
			where published_at is null and (lease_until is null or lease_until <= now())
			  and id <> all($2::uuid[])
			order by created_at limit 1 for update skip locked)
		returning o.id::text, o.event_type, o.aggregate_id, o.payload`
	var r outboxRow
	err := e.pool.QueryRow(ctx, q, leaseDuration, skip).
		Scan(&r.ID, &r.EventType, &r.AggregateID, &r.Payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("privacy: claim outbox event: %w", err)
	}
	return &r, nil
}

func (e *Engine) releaseOutboxEvent(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseCallTimeout)
	defer cancel()
	if _, err := e.pool.Exec(ctx, `update dilion_privacy.outbox set lease_until = null
		where id = $1::uuid and published_at is null`, id); err != nil {
		e.log.Warn("releasing outbox event failed", "outbox_id", id, "err", err)
	}
}

type userDeletedPayload struct {
	UserID      string `json:"user_id"`
	RequestedBy string `json:"requested_by"`
}

func (e *Engine) handleUserDeleted(ctx context.Context, r outboxRow) (bool, error) {
	var p userDeletedPayload
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		e.log.Error("malformed user.deleted payload; dropping", "outbox_id", r.ID, "err", err)
		return true, nil
	}
	if p.UserID == "" {
		p.UserID = r.AggregateID
	}
	userID, err := validUUID(p.UserID)
	if err != nil {
		e.log.Error("user.deleted with non-uuid subject; dropping", "outbox_id", r.ID)
		return true, nil
	}

	// Dedup: an account may already have a request (API-initiated, or a replay).
	var exists bool
	if err := e.pool.QueryRow(ctx, `select exists (
		select 1 from dilion_privacy.personal_data_requests
		where user_id = $1::uuid and type = 'DELETION'
		  and status in ('REQUESTED','PROCESSING','MANUAL_REVIEW','DONE'))`, userID).Scan(&exists); err != nil {
		return false, fmt.Errorf("privacy: outbox dedup: %w", err)
	}
	if exists {
		e.log.Info("user.deleted already has a privacy request; marking published",
			"outbox_id", r.ID, "user_id", userID)
		return true, nil
	}

	req, err := e.CreateRequest(ctx, CreateRequestInput{
		UserID:         userID,
		Type:           RequestDeletion,
		Immediate:      false,
		IdempotencyKey: "outbox:" + r.ID,
		RequestedBy:    p.RequestedBy,
		outboxID:       r.ID,
	})
	switch {
	case errors.Is(err, errEventWithdrawn):
		e.log.Info("user.deleted withdrawn: the account was created again", "outbox_id", r.ID, "user_id", userID)
		return true, nil
	case errors.Is(err, ErrConflict), errors.Is(err, ErrIdempotencyReplay):
		return true, nil // lost a race; the request exists
	case err != nil:
		return false, err
	}
	e.log.Info("erasure request created from outbox", "outbox_id", r.ID, "request_id", req.ID)
	return true, nil
}

// handleReconfirmDue fans a reconfirm notice out to webhook destinations,
// reusing the task machinery (signing, retry, DLQ).
func (e *Engine) handleReconfirmDue(ctx context.Context, r outboxRow) (bool, error) {
	var p struct {
		UserID string `json:"user_id"`
	}
	_ = json.Unmarshal(r.Payload, &p)
	if p.UserID == "" {
		p.UserID = r.AggregateID
	}
	userID, err := validUUID(p.UserID)
	if err != nil {
		e.log.Error("consent.reconfirm_due with non-uuid subject; dropping", "outbox_id", r.ID)
		return true, nil
	}

	rows, err := e.pool.Query(ctx, `select id from dilion_privacy.destinations
		where enabled and type = $1 order by id`,
		string(DestinationWebhook))
	if err != nil {
		return false, fmt.Errorf("privacy: reconfirm destinations: %w", err)
	}
	var dests []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return false, err
		}
		dests = append(dests, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}

	for _, dst := range dests {
		if _, err := e.pool.Exec(ctx, `insert into dilion_privacy.tasks
			(id, request_id, user_id, destination_id, action, status, created_at, next_attempt_at, payload)
			values ($1,$2,$3::uuid,$4,$5,'pending',$6,$6,$7::jsonb)
			on conflict (request_id, destination_id) do nothing`,
			httpapi.NewID("tsk"), r.ID, userID, dst, TaskActionReconfirm, e.now(), string(r.Payload)); err != nil {
			return false, fmt.Errorf("privacy: reconfirm task: %w", err)
		}
	}
	if len(dests) > 0 {
		e.wake.deliveries(0)
	}
	if len(dests) == 0 {
		e.log.Info("consent.reconfirm_due has no enabled webhook destination",
			"outbox_id", r.ID, "user_id", userID)
	}
	return true, nil
}
