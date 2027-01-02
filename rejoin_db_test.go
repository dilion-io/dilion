package dilion

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/dilion-io/dilion/internal/privacy"
	"github.com/dilion-io/dilion/ports"
)

// A user removed with DELETE /admin/users and added again within the grace
// period keeps the new account: the erasure the removal scheduled does not run
// against it, and their profile can be written meanwhile.
func TestRejoinedUserSurvivesEarlierDeletion(t *testing.T) {
	srv, h1, _ := twoInstanceServer(t)
	ctx := instanceCtx(t, "h1")
	tokens, err := srv.instances.Tokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := tokens.Sign(ctx, ports.Claims{Subject: "backend", Role: "service_role"})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/auth/v1"+path, bytes.NewReader(b)).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	engine, err := srv.instances.Engine(ctx)
	if err != nil {
		t.Fatal(err)
	}
	maintain := func() {
		t.Helper()
		if _, err := engine.Maintain(ctx); err != nil {
			t.Fatal(err)
		}
	}

	id := uuid.NewString()
	t.Cleanup(func() {
		for _, q := range []string{
			`delete from auth.users where id = $1::uuid`,
			`delete from dilion_pii.user_profiles where user_id = $1::uuid`,
			`delete from dilion_pii.subject_keys where user_id = $1::uuid`,
			`delete from dilion_privacy.personal_data_requests where user_id = $1::uuid`,
		} {
			_, _ = h1.Exec(context.Background(), q, id)
		}
	})
	user := map[string]any{"id": id, "email": id + "@example.com", "email_confirm": true}
	if code := do(http.MethodPost, "/admin/users", user); code != http.StatusOK {
		t.Fatalf("create = %d", code)
	}
	if code := do(http.MethodDelete, "/admin/users/"+id, nil); code != http.StatusOK {
		t.Fatalf("delete = %d", code)
	}
	maintain() // the event becomes a request with a grace period
	if code := do(http.MethodPost, "/admin/users", user); code != http.StatusOK {
		t.Fatalf("create again = %d", code)
	}

	if _, err := engine.UpdateProfile(ctx, id,
		map[string]privacy.ProfileField{"full_name": {Value: "Hong"}}, nil); err != nil {
		t.Errorf("profile write after rejoining: %v", err)
	}
	// The grace period ends.
	if _, err := h1.Exec(ctx, `update dilion_privacy.personal_data_requests
		set scheduled_at = now() - interval '1 minute' where user_id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	maintain()
	if code := do(http.MethodGet, "/admin/users/"+id, nil); code != http.StatusOK {
		t.Fatalf("account after the grace period = %d, want 200", code)
	}
	var erased bool
	if err := h1.QueryRow(ctx, `select deleted_at is not null from auth.users where id = $1::uuid`, id).Scan(&erased); err != nil || erased {
		t.Errorf("account erased = %v, %v; want it untouched", erased, err)
	}
}
