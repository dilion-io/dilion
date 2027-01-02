package dilion

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dilion-io/dilion/internal/auth"
	"github.com/dilion-io/dilion/internal/privacy"
	"github.com/dilion-io/dilion/ports"
)

// workspaceEnv is a single-instance server with workspaces on. It shares the
// h1 database with the multi-instance tests and only touches rows of its own.
type workspaceEnv struct {
	t     *testing.T
	srv   *Server
	pool  *pgxpool.Pool
	admin string // service_role
	users []string
}

type wsTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	WS      string `json:"workspace_id"`
	Role    string `json:"workspace_role"`
	User    struct {
		ID string `json:"id"`
	} `json:"user"`
}

func newWorkspaceEnv(t *testing.T, mutate func(*auth.Config), opts ...Option) *workspaceEnv {
	t.Helper()
	if os.Getenv("DILION_TEST_DB") == "" {
		t.Skip("DILION_TEST_DB not set")
	}
	e := &workspaceEnv{t: t, pool: testPool(t, "DILION_TEST_DB_DSN_H1", defaultH1DSN)}
	cfg := auth.DefaultConfig()
	cfg.AnonymousUsersEnabled = true
	cfg.Workspaces.Enabled = true
	// Every request of a test comes from one address.
	cfg.RateLimits.TokenRefresh, cfg.RateLimits.AnonymousUsers = 1e6, 1e6
	if mutate != nil {
		mutate(cfg)
	}
	srv, err := NewServer(append([]Option{
		WithPool(e.pool), WithMasterKey(make([]byte, LocalKMSKeySize)), WithAuthConfig(cfg),
		WithJWTSecret([]byte("workspace-secret-workspace-secret")),
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	if err := srv.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	ts, err := srv.instances.Tokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e.admin, err = ts.Sign(context.Background(), ports.Claims{Subject: "backend", Role: "service_role"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, id := range e.users {
			_, _ = e.pool.Exec(ctx, `delete from auth.sessions where user_id = $1::uuid`, id)
			_, _ = e.pool.Exec(ctx, `delete from auth.users where id = $1::uuid`, id)
			_, _ = e.pool.Exec(ctx, `delete from dilion_privacy.outbox where aggregate_id = $1`, id)
		}
	})
	return e
}

func (e *workspaceEnv) do(method, path, token string, body, out any) int {
	e.t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			e.t.Fatalf("%s %s: %v: %s", method, path, err, w.Body)
		}
	}
	return w.Code
}

func (e *workspaceEnv) want(code int, method, path, token string, body, out any) {
	e.t.Helper()
	if got := e.do(method, path, token, body, out); got != code {
		e.t.Fatalf("%s %s = %d, want %d", method, path, got, code)
	}
}

// signup signs in anonymously: an account and a session like any other, without
// the bcrypt hash that would take most of these tests' time.
func (e *workspaceEnv) signup() wsTokens {
	e.t.Helper()
	var s wsTokens
	e.want(200, "POST", "/auth/v1/signup", "", map[string]any{}, &s)
	e.users = append(e.users, s.User.ID)
	return s
}

// workspace creates one owned by owner; members join with their role.
func (e *workspaceEnv) workspace(owner string, members map[string]string) string {
	e.t.Helper()
	var w struct {
		ID string `json:"id"`
	}
	e.want(201, "POST", "/workspace/v1/workspaces", e.admin, map[string]any{"name": "Acme", "owner_user_id": owner}, &w)
	e.t.Cleanup(func() { e.do("DELETE", "/workspace/v1/workspaces/"+w.ID, e.admin, nil, nil) })
	for id, role := range members {
		e.want(201, "POST", "/workspace/v1/workspaces/"+w.ID+"/members", e.admin, map[string]any{"user_id": id, "role": role}, nil)
	}
	return w.ID
}

func (e *workspaceEnv) enter(ws, token string) wsTokens {
	e.t.Helper()
	var s wsTokens
	e.want(201, "POST", "/workspace/v1/workspaces/"+ws+"/sessions", token, nil, &s)
	return s
}

func (e *workspaceEnv) refresh(s wsTokens) (wsTokens, int) {
	e.t.Helper()
	var out wsTokens
	return out, e.do("POST", "/auth/v1/token?grant_type=refresh_token", "", map[string]any{"refresh_token": s.Refresh}, &out)
}

func (e *workspaceEnv) claims(token string) map[string]any {
	e.t.Helper()
	c, err := e.srv.instances.Verify(context.Background(), token)
	if err != nil {
		e.t.Fatal(err)
	}
	return c.Extra
}

func (e *workspaceEnv) alive(s wsTokens) bool {
	e.t.Helper()
	return e.do("GET", "/auth/v1/user", s.Access, nil, nil) == 200
}

func memberPath(ws, user string) string {
	return "/workspace/v1/workspaces/" + ws + "/members/" + user
}

// One account, two workspaces: each has a session of its own, and ending the
// one leaves the other and the sign-in itself alone.
func TestWorkspaceSessionsAreIndependent(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	owner, user := e.signup(), e.signup()
	a := e.workspace(owner.User.ID, map[string]string{user.User.ID: "MEMBER"})
	b := e.workspace(owner.User.ID, map[string]string{user.User.ID: "ADMIN"})

	if c := e.claims(user.Access); c["workspace_id"] != nil || c["workspace_role"] != nil {
		t.Errorf("an ordinary sign-in names workspace %v as %v", c["workspace_id"], c["workspace_role"])
	}
	inA, inB := e.enter(a, user.Access), e.enter(b, user.Access)
	for _, s := range []struct {
		tok      wsTokens
		ws, role string
	}{{inA, a, "MEMBER"}, {inB, b, "ADMIN"}} {
		if c := e.claims(s.tok.Access); c["workspace_id"] != s.ws || c["workspace_role"] != s.role || s.tok.WS != s.ws || s.tok.Role != s.role {
			t.Errorf("claims = %v as %v, want %s as %s", c["workspace_id"], c["workspace_role"], s.ws, s.role)
		}
	}
	next, code := e.refresh(inA)
	if code != 200 || e.claims(next.Access)["workspace_id"] != a {
		t.Fatalf("refresh = %d, claims %v; want the workspace kept", code, e.claims(next.Access))
	}
	inA = next

	var mine struct {
		Items []struct{ ID, Role string } `json:"items"`
	}
	e.want(200, "GET", "/workspace/v1/me/workspaces", user.Access, nil, &mine)
	if len(mine.Items) != 2 {
		t.Errorf("my workspaces = %v, want both", mine.Items)
	}

	// Sign-out: only A's session ends, and the member may come back.
	ownerInA := e.enter(a, owner.Access)
	var out struct {
		N int `json:"revoked_sessions"`
	}
	e.want(200, "POST", memberPath(a, user.User.ID)+"/logout", ownerInA.Access, nil, &out)
	if out.N != 1 || e.alive(inA) || !e.alive(inB) || !e.alive(user) {
		t.Errorf("after logout from A: revoked %d, A %v, B %v, sign-in %v; want 1, false, true, true",
			out.N, e.alive(inA), e.alive(inB), e.alive(user))
	}
	if _, code := e.refresh(inA); code != 400 {
		t.Errorf("refreshing the ended session = %d, want 400", code)
	}
	inA = e.enter(a, user.Access)

	// Removal: the same, for good.
	e.want(204, "DELETE", memberPath(a, user.User.ID), ownerInA.Access, nil, nil)
	if e.alive(inA) || !e.alive(inB) || !e.alive(user) {
		t.Errorf("after removal from A: A %v, B %v, sign-in %v; want false, true, true", e.alive(inA), e.alive(inB), e.alive(user))
	}
	e.want(404, "POST", "/workspace/v1/workspaces/"+a+"/sessions", user.Access, nil, nil)

	// The account-wide sign-out reaches workspace sessions as well.
	e.want(204, "POST", "/auth/v1/logout", user.Access, nil, nil)
	if e.alive(inB) {
		t.Error("B's session outlived a global logout")
	}
}

// What each role may do to whom, and that a workspace's role is worth nothing
// outside that workspace.
func TestWorkspaceAuthority(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	owner, admin, admin2, member, stranger := e.signup(), e.signup(), e.signup(), e.signup(), e.signup()
	ws := e.workspace(owner.User.ID, map[string]string{
		admin.User.ID: "ADMIN", admin2.User.ID: "ADMIN", member.User.ID: "MEMBER"})
	other := e.workspace(stranger.User.ID, map[string]string{admin.User.ID: "OWNER"})
	in := map[string]wsTokens{
		"owner": e.enter(ws, owner.Access), "admin": e.enter(ws, admin.Access), "member": e.enter(ws, member.Access),
		"owner elsewhere": e.enter(other, stranger.Access), "admin's other workspace": e.enter(other, admin.Access),
		"admin's sign-in": admin,
	}
	list := "/workspace/v1/workspaces/" + ws + "/members"
	role := map[string]any{"role": "MEMBER"}
	for _, tc := range []struct {
		who, method, path string
		body              any
		want              int
	}{
		{"owner", "GET", list, nil, 200},
		{"admin", "GET", list, nil, 200},
		{"member", "GET", list, nil, 403},
		{"owner elsewhere", "GET", list, nil, 403},
		{"admin's other workspace", "GET", list, nil, 403},
		{"admin's sign-in", "GET", list, nil, 403},
		{"admin", "POST", memberPath(ws, member.User.ID) + "/logout", nil, 200},
		{"admin", "POST", memberPath(ws, admin2.User.ID) + "/logout", nil, 403},
		{"admin", "POST", memberPath(ws, owner.User.ID) + "/logout", nil, 403},
		{"admin", "DELETE", memberPath(ws, owner.User.ID), nil, 403},
		{"admin", "PATCH", memberPath(ws, admin.User.ID), map[string]any{"role": "OWNER"}, 403},
		{"owner elsewhere", "DELETE", memberPath(ws, member.User.ID), nil, 403},
		// Adding members and the workspace itself are the operator's.
		{"owner", "POST", list, map[string]any{"user_id": stranger.User.ID, "role": "MEMBER"}, 403},
		{"owner", "DELETE", "/workspace/v1/workspaces/" + ws, nil, 403},
		{"owner", "GET", "/workspace/v1/workspaces", nil, 403},
		// Nor does a workspace's owner administer accounts.
		{"owner", "GET", "/auth/v1/admin/users", nil, 403},
		{"owner", "DELETE", "/auth/v1/admin/users/" + member.User.ID + "/sessions", nil, 403},
		// The last owner stays; a second one frees the first.
		{"owner", "DELETE", memberPath(ws, owner.User.ID), nil, 409},
		{"owner", "PATCH", memberPath(ws, owner.User.ID), role, 409},
		{"owner", "PATCH", memberPath(ws, admin2.User.ID), map[string]any{"role": "OWNER"}, 200},
		{"owner", "PATCH", memberPath(ws, owner.User.ID), role, 200},
		// The demoted owner's token still says OWNER; the database decides.
		{"owner", "PATCH", memberPath(ws, admin.User.ID), role, 403},
		{"owner", "DELETE", memberPath(ws, owner.User.ID), nil, 204}, // leaving
		{"owner", "GET", list, nil, 401},
	} {
		if got := e.do(tc.method, tc.path, in[tc.who].Access, tc.body, nil); got != tc.want {
			t.Errorf("%s: %s %s = %d, want %d", tc.who, tc.method, strings.TrimPrefix(tc.path, "/workspace/v1"), got, tc.want)
		}
	}
	e.want(409, "POST", list, e.admin, map[string]any{"user_id": member.User.ID, "role": "MEMBER"}, nil)
	e.want(404, "POST", list, e.admin, map[string]any{"user_id": uuid.NewString(), "role": "MEMBER"}, nil)
	e.want(422, "POST", list, e.admin, map[string]any{"user_id": stranger.User.ID, "role": "ROOT"}, nil)
}

// A workspace session continues the sign-in it came from: same age, same
// verified factors. Entering must not extend a session or lose aal2.
func TestWorkspaceSessionContinuesSignIn(t *testing.T) {
	e := newWorkspaceEnv(t, func(c *auth.Config) { c.Sessions.Timebox = time.Hour })
	ctx := context.Background()
	user := e.signup()
	ws := e.workspace(user.User.ID, nil)
	sid := e.claims(user.Access)["session_id"]
	if _, err := e.pool.Exec(ctx, `insert into auth.mfa_amr_claims (id, session_id, created_at, updated_at, authentication_method)
		values (gen_random_uuid(), $1::uuid, now(), now(), 'totp')`, sid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `update auth.sessions set created_at = now() - interval '50 minutes' where id = $1::uuid`, sid); err != nil {
		t.Fatal(err)
	}
	in := e.enter(ws, user.Access)
	c := e.claims(in.Access)
	if c["aal"] != "aal2" || c["session_id"] == sid {
		t.Errorf("aal = %v, session %v; want aal2 in a new session", c["aal"], c["session_id"])
	}
	var age float64
	if err := e.pool.QueryRow(ctx, `select extract(epoch from now() - created_at)::float8 from auth.sessions where id = $1::uuid`,
		c["session_id"]).Scan(&age); err != nil || age < 49*60 {
		t.Errorf("the new session is %.0fs old (%v), want the sign-in's age", age, err)
	}
	// Past the timebox the sign-in can no longer be continued.
	if _, err := e.pool.Exec(ctx, `update auth.sessions set created_at = now() - interval '2 hours' where id = $1::uuid`, sid); err != nil {
		t.Fatal(err)
	}
	e.want(401, "POST", "/workspace/v1/workspaces/"+ws+"/sessions", user.Access, nil, nil)
}

// An owner with a second factor must have used it to manage others.
func TestWorkspaceAdministrationNeedsEnrolledFactor(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	owner := e.signup()
	ws := e.workspace(owner.User.ID, nil)
	in := e.enter(ws, owner.Access)
	path := "/workspace/v1/workspaces/" + ws + "/members"
	e.want(200, "GET", path, in.Access, nil, nil)
	if _, err := e.pool.Exec(context.Background(), `insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at, secret)
		values (gen_random_uuid(), $1::uuid, 'totp', 'verified', now(), now(), 'x')`, owner.User.ID); err != nil {
		t.Fatal(err)
	}
	e.want(403, "GET", path, in.Access, nil, nil)
}

// Row-level security decides by workspace_id, so a token hook cannot set it.
func TestWorkspaceClaimsCannotBeForged(t *testing.T) {
	e := newWorkspaceEnv(t, nil, WithHook(TokenClaims, func(_ context.Context, p map[string]any) (map[string]any, error) {
		c := p["claims"].(map[string]any)
		c["seen"] = c["workspace_id"]
		c["workspace_id"], c["workspace_role"] = "ws_forged", "OWNER"
		return p, nil
	}))
	user, owner := e.signup(), e.signup()
	if c := e.claims(user.Access); c["workspace_id"] != nil || c["workspace_role"] != nil {
		t.Errorf("a hook put workspace %v into an ordinary token", c["workspace_id"])
	}
	ws := e.workspace(owner.User.ID, map[string]string{user.User.ID: "MEMBER"})
	c := e.claims(e.enter(ws, user.Access).Access)
	if c["workspace_id"] != ws || c["workspace_role"] != "MEMBER" || c["seen"] != ws {
		t.Errorf("claims = %v as %v (hook saw %v), want %s as MEMBER", c["workspace_id"], c["workspace_role"], c["seen"], ws)
	}
}

// SESSIONS_SINGLE_PER_USER counts per workspace.
func TestWorkspaceSinglePerUser(t *testing.T) {
	e := newWorkspaceEnv(t, func(c *auth.Config) { c.Sessions.SinglePerUser = true })
	user := e.signup()
	ws := e.workspace(user.User.ID, nil)
	first := e.enter(ws, user.Access)
	second, code := e.refresh(e.enter(ws, user.Access))
	if code != 200 {
		t.Fatalf("refresh of the newer session = %d", code)
	}
	if _, code := e.refresh(first); code != 400 {
		t.Errorf("refresh of the older session in the same workspace = %d, want 400", code)
	}
	if _, code := e.refresh(user); code != 200 {
		t.Errorf("refresh of the sign-in = %d, want 200: a workspace session is not a newer login", code)
	}
	if _, code := e.refresh(second); code != 200 {
		t.Errorf("refresh in the workspace after the sign-in's = %d, want 200", code)
	}
}

// Deleting an account or a workspace while sessions are bound to it.
func TestWorkspaceDeletion(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	owner, hard, soft := e.signup(), e.signup(), e.signup()
	ws := e.workspace(owner.User.ID, map[string]string{hard.User.ID: "MEMBER", soft.User.ID: "MEMBER"})
	e.enter(ws, hard.Access)
	e.enter(ws, soft.Access)
	in := e.enter(ws, owner.Access)

	e.want(200, "DELETE", "/auth/v1/admin/users/"+hard.User.ID, e.admin, nil, nil)
	e.want(200, "DELETE", "/auth/v1/admin/users/"+soft.User.ID, e.admin, map[string]any{"should_soft_delete": true}, nil)
	var members struct {
		Items []struct {
			UserID string `json:"user_id"`
		} `json:"items"`
	}
	e.want(200, "GET", "/workspace/v1/workspaces/"+ws+"/members", in.Access, nil, &members)
	if len(members.Items) != 1 || members.Items[0].UserID != owner.User.ID {
		t.Errorf("members after the deletions = %v, want the owner alone", members.Items)
	}
	e.want(409, "DELETE", memberPath(ws, owner.User.ID), e.admin, nil, nil)
	e.want(204, "DELETE", "/workspace/v1/workspaces/"+ws, e.admin, nil, nil)
	if e.alive(in) || !e.alive(owner) {
		t.Errorf("after deleting the workspace: its session %v, the sign-in %v; want false, true", e.alive(in), e.alive(owner))
	}

	// Erasure takes the membership too, whatever session is left by then.
	ctx := context.Background()
	erased := e.signup()
	ws = e.workspace(owner.User.ID, map[string]string{erased.User.ID: "MEMBER"})
	e.enter(ws, erased.Access)
	engine, err := e.srv.instances.Engine(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.CreateRequest(ctx, privacy.CreateRequestInput{
		UserID: erased.User.ID, Type: privacy.RequestDeletion, Immediate: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := e.pool.QueryRow(ctx, `select count(*) from dilion_workspace.members where user_id = $1::uuid`,
		erased.User.ID).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d memberships left after erasure (%v), want 0", left, err)
	}

	// A bare delete of the account row (SQL, or upstream tooling) works too.
	ws = e.workspace(owner.User.ID, nil)
	e.enter(ws, owner.Access)
	if _, err := e.pool.Exec(ctx, `delete from auth.users where id = $1::uuid`, owner.User.ID); err != nil {
		t.Errorf("delete from auth.users with a bound session: %v", err)
	}
}

// Entering races with being removed and with signing out. Whoever
// wins, no session may be left once the other side has returned.
func TestWorkspaceEntryRaces(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	owner := e.signup()
	for name, end := range map[string]func(ws string, u wsTokens) int{
		"removal": func(ws string, u wsTokens) int { return e.do("DELETE", memberPath(ws, u.User.ID), e.admin, nil, nil) },
		"local sign-out": func(_ string, u wsTokens) int {
			return e.do("POST", "/auth/v1/logout?scope=local", u.Access, nil, nil)
		},
		"admin logout": func(_ string, u wsTokens) int {
			return e.do("DELETE", "/auth/v1/admin/users/"+u.User.ID+"/sessions", e.admin, nil, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			entered := 0
			for i := range 30 {
				user := e.signup()
				ws := e.workspace(owner.User.ID, map[string]string{user.User.ID: "MEMBER"})
				var wg sync.WaitGroup
				var mu sync.Mutex
				var bad error
				for range 6 {
					wg.Go(func() {
						switch code := e.do("POST", "/workspace/v1/workspaces/"+ws+"/sessions", user.Access, nil, nil); code {
						case 201:
							mu.Lock()
							entered++
							mu.Unlock()
						case 404, 401:
						default:
							mu.Lock()
							bad = errors.Join(bad, fmt.Errorf("enter = %d", code))
							mu.Unlock()
						}
					})
				}
				time.Sleep(time.Duration(i) * 300 * time.Microsecond)
				if code := end(ws, user); code != 204 {
					t.Errorf("ending = %d, want 204", code)
				}
				wg.Wait()
				if bad != nil {
					t.Error(bad)
				}
				var left int
				if err := e.pool.QueryRow(context.Background(), `select count(*) from dilion_workspace.sessions
					where user_id = $1::uuid`, user.User.ID).Scan(&left); err != nil || left != 0 {
					t.Fatalf("round %d: %d workspace sessions left (%v), want 0", i, left, err)
				}
			}
			t.Logf("%d of 180 entries won", entered)
		})
	}
}

// A member is signed out while their client refreshes. Each has locks the other
// needs; neither may fail for it.
func TestWorkspaceLogoutDuringRefresh(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	user := e.signup()
	ws := e.workspace(user.User.ID, nil)
	for i := range 40 {
		s := e.enter(ws, user.Access)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if code := e.do("POST", "/auth/v1/token?grant_type=refresh_token", "",
					map[string]any{"refresh_token": s.Refresh}, nil); code >= 500 {
					t.Errorf("refresh = %d", code)
				}
			})
		}
		time.Sleep(time.Duration(i%10) * 200 * time.Microsecond)
		if code := e.do("POST", memberPath(ws, user.User.ID)+"/logout", e.admin, nil, nil); code != 200 {
			t.Errorf("logout = %d, want 200", code)
		}
		wg.Wait()
		if e.alive(s) {
			t.Fatalf("round %d: still signed in", i)
		}
	}
}

// Off by default: no routes, no claims, no reserved names.
func TestWorkspacesOff(t *testing.T) {
	e := newWorkspaceEnv(t, func(c *auth.Config) { c.Workspaces.Enabled = false },
		WithHook(TokenClaims, func(_ context.Context, p map[string]any) (map[string]any, error) {
			p["claims"].(map[string]any)["workspace_id"] = "the embedder's own"
			return p, nil
		}))
	user := e.signup()
	e.want(404, "GET", "/workspace/v1/me/workspaces", user.Access, nil, nil)
	if got := e.claims(user.Access)["workspace_id"]; got != "the embedder's own" {
		t.Errorf("workspace_id = %v, want the hook's value while workspaces are off", got)
	}
}
