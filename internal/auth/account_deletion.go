package auth

// Creating an account under the id of a deleted one.
//
// Deleting an account (DELETE /admin/users/{user_id}) records a user.deleted
// event, which the privacy engine turns into an erasure request that runs when
// the policy's grace period ends. The request names the user by id. Two flows
// can create an account under that same id before then: a sign-in through a
// provider that links by subject, and POST /admin/users with an explicit id.
// Left alone, the request would block the new account's profile writes for the
// whole grace period and then erase the account.

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/dilion-io/dilion/internal/audit"
	"github.com/dilion-io/dilion/ports"
)

// withdrawAccountDeletion withdraws the erasure that an earlier deletion of
// the account userID set in motion, if there was one. It must run in the
// transaction that creates the account, before the insert.
//
// Only what the account's deletion itself created is withdrawn. A request the
// user or a privacy officer filed stands: it was asked for in its own right,
// and is cancelled through /privacy/v1. The key has to match an event, because
// a client may give its own request a key that starts with "outbox:" too. An erasure that has begun cannot be
// taken back, so the account is refused until it is done.
//
// The update of the outbox row comes first because the privacy worker locks
// that row while it creates the request (privacy.Engine.CreateRequest). Either
// the worker finds the event withdrawn, or its request is committed by the
// time the second statement looks for it.
func (a *api) withdrawAccountDeletion(r *http.Request, tx pgx.Tx, userID string) error {
	ctx := r.Context()
	events, err := tx.Exec(ctx, `
		update dilion_privacy.outbox set published_at = $2
		where published_at is null and event_type = 'user.deleted' and aggregate_id = ($1::uuid)::text`, userID, a.now())
	if err != nil {
		return internalServerError("Error withdrawing user.deleted event").withInternal(err)
	}
	// At most one: a user has one active deletion request.
	var request string
	err = tx.QueryRow(ctx, `
		update dilion_privacy.personal_data_requests r set status = 'CANCELED'
		where r.user_id = $1::uuid and r.type = 'DELETION'
		  and r.status in ('REQUESTED', 'MANUAL_REVIEW')
		  and exists (select 1 from dilion_privacy.outbox o
		    where o.id = (case when r.idempotency_key ~ '^outbox:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
		                       then substr(r.idempotency_key, 8)::uuid end)
		      and o.event_type = 'user.deleted' and o.aggregate_id = r.user_id::text)
		  and not exists (select 1 from dilion_privacy.destruction_logs d where d.request_id = r.id)
		returning r.id`, userID).Scan(&request)
	if err != nil && !isNoRows(err) {
		return internalServerError("Error withdrawing erasure request").withInternal(err)
	}

	var erasing bool
	if err := tx.QueryRow(ctx, `select exists (
		select 1 from dilion_privacy.personal_data_requests r
		where r.user_id = $1::uuid and r.type = 'DELETION'
		  and (r.status = 'PROCESSING' or (r.status in ('REQUESTED', 'MANUAL_REVIEW')
		    and exists (select 1 from dilion_privacy.destruction_logs d where d.request_id = r.id))))`,
		userID).Scan(&erasing); err != nil {
		return internalServerError("Error checking erasure requests").withInternal(err)
	}
	if erasing {
		return conflictError("The personal data of this account is being erased; it can be created again once that is done")
	}
	if events.RowsAffected() == 0 && request == "" {
		return nil
	}
	resource := auditResourceUser(userID) // the event had not become a request yet
	if request != "" {
		resource = "privacy_request:" + request
	}

	// Recorded once the withdrawal has committed, which it also does where the
	// account is created but its sign-in refused (commitAndFail).
	return a.queueDelivery(ctx, tx, delivery{send: func(ctx context.Context, _ querier) error {
		a.log.InfoContext(ctx, "auth: account created again; pending erasure withdrawn", slog.String("user_id", userID), slog.String("request_id", request))
		if actorFrom(ctx).ID == "" {
			// No admin is acting: the user's own sign-in created the account.
			ctx = withActor(ctx, ports.Actor{ID: userID, Type: ActorTypeUser})
		}
		a.emitAudit(r.WithContext(ctx), auditOpts{
			Action:      audit.ActionPrivacyRequestCanceled,
			Resource:    resource,
			AccessLevel: audit.AccessNA,
			ResultCount: 1,
			SubjectIDs:  []string{userID},
		})
		return nil
	}})
}
