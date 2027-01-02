package auth

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/dilion-io/dilion/internal/audit"
	"github.com/dilion-io/dilion/internal/iam"
)

// Every session of the user ends at once; the account, and everyone else's
// sessions, are left alone.
func TestAdminDeleteUserSessions(t *testing.T) {
	env := newTestEnv(t)
	const email, password = "kicked@example.com", "correct-horse-battery"
	env.signup(t, email, password)
	bystander := env.signup(t, "bystander@example.com", password)

	sink := &stubAuditSink{}
	env.useRouter(t, env.routerWithAudit(sink, nil))
	admin := env.serviceRoleToken(t)
	signIn := func() AccessTokenResponse {
		t.Helper()
		return decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/token?grant_type=password",
			map[string]any{"email": email, "password": password}, ""), http.StatusOK)
	}
	first, second := signIn(), signIn()

	path := "/admin/users/" + first.User.ID + "/sessions"
	if code := env.do(t, http.MethodDelete, path, nil, admin).Code; code != http.StatusNoContent {
		t.Fatalf("DELETE sessions = %d, want 204", code)
	}

	for name, s := range map[string]AccessTokenResponse{"first": first, "second": second} {
		if code := env.do(t, http.MethodGet, "/user", nil, s.Token).Code; code != http.StatusForbidden {
			t.Errorf("%s session's access token = %d, want 403", name, code)
		}
		if code := env.do(t, http.MethodPost, "/token?grant_type=refresh_token",
			map[string]any{"refresh_token": s.RefreshToken}, "").Code; code != http.StatusBadRequest {
			t.Errorf("%s session's refresh token = %d, want 400", name, code)
		}
	}
	if code := env.do(t, http.MethodGet, "/user", nil, bystander.Token).Code; code != http.StatusOK {
		t.Errorf("another user's session = %d, want 200", code)
	}
	if back := signIn(); back.User.ID != first.User.ID {
		t.Errorf("signing in again gave user %s, want %s", back.User.ID, first.User.ID)
	}

	ev := sink.last(t, audit.ActionUserUpdated)
	if want := auditResourceUser(first.User.ID) + "/sessions"; ev.Resource != want || ev.ActorType != ActorTypeServiceRole {
		t.Errorf("audit event = %s by %s, want %s by service_role", ev.Resource, ev.ActorType, want)
	}

	// A user without sessions is not an error; one that does not exist is.
	if code := env.do(t, http.MethodDelete, "/admin/users/"+uuid.NewString()+"/sessions", nil, admin).Code; code != http.StatusNotFound {
		t.Errorf("unknown user = %d, want 404", code)
	}
}

// The endpoint stands behind the same gate as the rest of /admin/users.
func TestAdminDeleteUserSessionsIsGated(t *testing.T) {
	env := newTestEnv(t)
	applyAuthzSchema(t, env.pool)
	env.router = env.routerWith(iam.NewAuthorizer(env.pool))

	owner := env.signup(t, "sessions-owner@example.com", "correct-horse-battery")
	grantRole(t, env, owner.User.ID, iam.RoleOwner)
	plain := env.signup(t, "sessions-plain@example.com", "correct-horse-battery")
	helpdesk := uuid.NewString()
	grantRole(t, env, helpdesk, adminOnly(t, env))
	token := env.userToken(t, helpdesk)

	for name, tc := range map[string]struct {
		target, token string
		want          int
	}{
		"no role":                       {owner.User.ID, plain.Token, http.StatusForbidden},
		"users.admin against the owner": {owner.User.ID, token, http.StatusForbidden},
		"users.admin against a user":    {plain.User.ID, token, http.StatusNoContent},
	} {
		if code := env.do(t, http.MethodDelete, "/admin/users/"+tc.target+"/sessions", nil, tc.token).Code; code != tc.want {
			t.Errorf("%s = %d, want %d", name, code, tc.want)
		}
	}
}
