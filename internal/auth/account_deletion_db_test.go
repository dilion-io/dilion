package auth

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/dilion-io/dilion/internal/audit"
)

// deletionRow is one erasure request as the privacy engine would have left it.
type deletionRow struct {
	status         string
	idempotencyKey string // "outbox:..." for one created by an account's deletion
	started        bool   // an erasure step has run
}

func (e *testEnv) insertDeletion(t *testing.T, userID string, d deletionRow) string {
	t.Helper()
	ctx, id := context.Background(), "pr_"+uuid.NewString()
	if _, err := e.pool.Exec(ctx, `insert into dilion_privacy.personal_data_requests
		(id, user_id, type, status, policy_id, policy_snapshot, scheduled_at, idempotency_key)
		values ($1, $2::uuid, 'DELETION', $3, 'kr', '{}', now() + interval '30 days', nullif($4, ''))`,
		id, userID, d.status, d.idempotencyKey); err != nil {
		t.Fatalf("insert deletion request: %v", err)
	}
	if d.started {
		if _, err := e.pool.Exec(ctx, `insert into dilion_privacy.destruction_logs (request_id, domain, action)
			values ($1, 'credential', 'DELETE')`, id); err != nil {
			t.Fatalf("insert destruction log: %v", err)
		}
	}
	return id
}

func (e *testEnv) deletionStatus(t *testing.T, id string) string {
	t.Helper()
	var s string
	if err := e.pool.QueryRow(context.Background(),
		`select status from dilion_privacy.personal_data_requests where id = $1`, id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// Creating an account under a deleted one's id withdraws what that deletion
// set in motion, and nothing else.
func TestCreateUserUnderDeletedID(t *testing.T) {
	env := newTestEnv(t)
	sink := &stubAuditSink{}
	env.useRouter(t, env.routerWithAudit(sink, nil))
	admin := env.serviceRoleToken(t)

	for name, tc := range map[string]struct {
		row        deletionRow
		wantCode   int
		wantStatus string
	}{
		"waiting for its grace period": {deletionRow{status: "REQUESTED", idempotencyKey: "outbox:x"}, http.StatusOK, "CANCELED"},
		"parked before its first step": {deletionRow{status: "MANUAL_REVIEW", idempotencyKey: "outbox:x"}, http.StatusOK, "CANCELED"},
		"already done":                 {deletionRow{status: "DONE", idempotencyKey: "outbox:x", started: true}, http.StatusOK, "DONE"},
		"filed by the user":            {deletionRow{status: "REQUESTED"}, http.StatusOK, "REQUESTED"},
		"under way":                    {deletionRow{status: "PROCESSING", idempotencyKey: "outbox:x"}, http.StatusConflict, "PROCESSING"},
		"parked half way":              {deletionRow{status: "MANUAL_REVIEW", idempotencyKey: "outbox:x", started: true}, http.StatusConflict, "MANUAL_REVIEW"},
		"resumed half way":             {deletionRow{status: "REQUESTED", idempotencyKey: "outbox:x", started: true}, http.StatusConflict, "REQUESTED"},
		"under way, filed by the user": {deletionRow{status: "PROCESSING"}, http.StatusConflict, "PROCESSING"},
	} {
		t.Run(name, func(t *testing.T) {
			id := uuid.NewString()
			if tc.row.idempotencyKey != "" {
				tc.row.idempotencyKey = "outbox:" + uuid.NewString()
			}
			request := env.insertDeletion(t, id, tc.row)
			before := len(sink.all())

			rec := env.do(t, http.MethodPost, "/admin/users",
				map[string]any{"id": id, "email": id + "@example.com", "password": "correct-horse-battery"}, admin)
			if rec.Code != tc.wantCode {
				t.Fatalf("create = %d, want %d; body %s", rec.Code, tc.wantCode, rec.Body)
			}
			if got := env.deletionStatus(t, request); got != tc.wantStatus {
				t.Errorf("request is %s, want %s", got, tc.wantStatus)
			}
			withdrawn := 0
			for _, ev := range sink.all()[before:] {
				if ev.Action == audit.ActionPrivacyRequestCanceled {
					withdrawn++
				}
			}
			if want := map[bool]int{true: 1}[tc.wantStatus == "CANCELED"]; withdrawn != want {
				t.Errorf("%d withdrawal events audited, want %d", withdrawn, want)
			}
		})
	}
}

// The deletion may not have become a request yet: its event is still in the
// outbox when the user comes back through the provider that owns their id.
func TestLinkBySubjectWithdrawsPendingDeletion(t *testing.T) {
	env := linkBySubjectEnv(t)
	subject := uuid.NewString()
	env.oidc.sub = subject
	env.signIn(t, "platform")

	if code := env.do(t, http.MethodDelete, "/admin/users/"+subject, nil, env.serviceRoleToken(t)).Code; code != http.StatusOK {
		t.Fatalf("delete = %d, want 200", code)
	}
	if got := env.signIn(t, "platform"); got != subject {
		t.Fatalf("signed in as %s, want %s", got, subject)
	}
	var open int
	if err := env.pool.QueryRow(context.Background(), `select count(*) from dilion_privacy.outbox
		where aggregate_id = $1 and published_at is null`, subject).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 0 {
		t.Errorf("%d deletion events still pending for a live account, want 0", open)
	}
}
