package dilion

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/dilion-io/dilion/internal/auth"
)

// How a workspace session depends on the sign-in it continues.

// A replayed refresh token ends the sign-in it belongs to together with every
// workspace session that goes back to it, and no other sign-in.
func TestWorkspaceSessionsEndWithStolenSignIn(t *testing.T) {
	e := newWorkspaceEnv(t, func(c *auth.Config) { c.Security.RefreshTokenReuseInterval = 0; c.Mailer.Autoconfirm = true })
	email, user := e.passwordUser()
	elsewhere := e.passwordSignIn(email)
	a, b := e.workspace(user.User.ID, nil), e.workspace(user.User.ID, nil)
	safe := e.enter(a, elsewhere.Access)

	for name, replay := range map[string]func(signIn, inA wsTokens) wsTokens{
		"of the sign-in":             func(signIn, _ wsTokens) wsTokens { return signIn },
		"of a workspace's own token": func(_, inA wsTokens) wsTokens { return inA },
	} {
		t.Run(name, func(t *testing.T) {
			signIn := e.passwordSignIn(email)
			inA := e.enter(a, signIn.Access)
			inB := e.enter(b, inA.Access) // from one workspace into the next
			stale := replay(signIn, inA)
			thief, code := e.refresh(stale)
			if code != 200 {
				t.Fatalf("first use = %d", code)
			}
			if _, code := e.refresh(stale); code != 400 {
				t.Fatalf("replay = %d, want 400", code)
			}
			for who, s := range map[string]wsTokens{"sign-in": signIn, "A": inA, "B": inB, "rotated": thief} {
				if e.alive(s) {
					t.Errorf("%s is still signed in", who)
				}
			}
			if !e.alive(safe) || !e.alive(elsewhere) {
				t.Error("another sign-in of the user ended too")
			}
		})
	}
}

// Signing out locally ends what was entered from that sign-in. Leaving a
// workspace locally ends that session alone.
func TestWorkspaceLocalLogout(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	user := e.signup()
	a, b := e.workspace(user.User.ID, nil), e.workspace(user.User.ID, nil)
	inA, inB := e.enter(a, user.Access), e.enter(b, user.Access)
	e.want(204, "POST", "/auth/v1/logout?scope=local", inA.Access, nil, nil)
	if e.alive(inA) || !e.alive(inB) || !e.alive(user) {
		t.Errorf("after leaving A: A %v, B %v, sign-in %v; want false, true, true", e.alive(inA), e.alive(inB), e.alive(user))
	}
	e.want(204, "POST", "/auth/v1/logout?scope=local", user.Access, nil, nil)
	if e.alive(inB) {
		t.Error("B outlived the local sign-out of the sign-in it continues")
	}
}

// A sign-in that a newer one has retired may not live on in a workspace.
func TestWorkspaceSinglePerUserOnEntry(t *testing.T) {
	e := newWorkspaceEnv(t, func(c *auth.Config) { c.Sessions.SinglePerUser = true; c.Mailer.Autoconfirm = true })
	email, old := e.passwordUser()
	ws := e.workspace(old.User.ID, nil)
	oldIn := e.enter(ws, old.Access)
	newer, code := e.refresh(e.passwordSignIn(email))
	if code != 200 {
		t.Fatalf("refresh of the newer sign-in = %d", code)
	}
	path := "/workspace/v1/workspaces/" + ws + "/sessions"
	e.want(401, "POST", path, old.Access, nil, nil)
	if _, code := e.refresh(e.enter(ws, newer.Access)); code != 200 {
		t.Fatalf("refresh of the newer workspace session = %d", code)
	}
	e.want(401, "POST", path, oldIn.Access, nil, nil)
}

// The answer to a MEMBER does not say who else is a member.
func TestWorkspaceMemberCannotProbe(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	owner, member := e.signup(), e.signup()
	ws := e.workspace(owner.User.ID, map[string]string{member.User.ID: "MEMBER"})
	in := e.enter(ws, member.Access)
	for _, target := range []string{owner.User.ID, uuid.NewString()} {
		e.want(403, "POST", memberPath(ws, target)+"/logout", in.Access, nil, nil)
		e.want(403, "DELETE", memberPath(ws, target), in.Access, nil, nil)
		e.want(403, "PATCH", memberPath(ws, target), in.Access, map[string]any{"role": "ADMIN"}, nil)
	}
}

// Entering B from a session of A while A signs the user out: the new session
// must still go back to the sign-in, not to the session that is ending.
func TestWorkspaceOriginSurvivesLogoutOfSource(t *testing.T) {
	e := newWorkspaceEnv(t, nil)
	user := e.signup()
	a, b := e.workspace(user.User.ID, nil), e.workspace(user.User.ID, nil)
	signIn := e.claims(user.Access)["session_id"]
	entered := 0
	for i := range 40 {
		inA := e.enter(a, user.Access)
		var wg sync.WaitGroup
		var n atomic.Int32
		for range 5 {
			wg.Go(func() {
				switch code := e.do("POST", "/workspace/v1/workspaces/"+b+"/sessions", inA.Access, nil, nil); code {
				case 201:
					n.Add(1)
				case 401:
				default:
					t.Errorf("enter = %d", code)
				}
			})
		}
		time.Sleep(time.Duration(i%10) * 200 * time.Microsecond)
		e.want(200, "POST", memberPath(a, user.User.ID)+"/logout", e.admin, nil, nil)
		wg.Wait()
		entered += int(n.Load())
	}
	var lost int
	if err := e.pool.QueryRow(context.Background(), `select count(*) from dilion_workspace.sessions
		where user_id = $1::uuid and origin_session_id <> $2::uuid`, user.User.ID, signIn).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d of 200 entries won", entered)
	if lost != 0 {
		t.Errorf("%d of %d sessions lost their sign-in", lost, entered)
	}
}

// Changes of assurance reach a session that is being started at that moment.
// The entry is held inside its transaction by a token hook; the change must
// wait for it instead of missing the session.
func TestWorkspaceEntryDuringFactorChange(t *testing.T) {
	g := &entryGate{entered: make(chan struct{}), release: make(chan struct{})}
	e := newWorkspaceEnv(t, func(c *auth.Config) { c.Mailer.Autoconfirm = true }, WithHook(TokenClaims, g.hook))
	email, user := e.passwordUser()
	ws := e.workspace(user.User.ID, nil)
	// during runs change while an entry from token is under way.
	during := func(token string, change func()) wsTokens {
		in, changed := make(chan wsTokens, 1), make(chan struct{})
		g.armed.Store(true)
		go func() {
			var s wsTokens
			e.do("POST", "/workspace/v1/workspaces/"+ws+"/sessions", token, nil, &s)
			in <- s
		}()
		<-g.entered
		go func() { defer close(changed); change() }()
		select {
		case <-changed:
			t.Error("the change did not wait for the entry")
		case <-time.After(300 * time.Millisecond):
		}
		g.release <- struct{}{}
		<-changed
		return <-in
	}

	// Verifying a factor ends every session below aal2.
	other := e.passwordSignIn(email)
	id, verify := e.totp(user.Access)
	var up wsTokens
	in := during(other.Access, func() { up = verify() })
	if e.alive(other) || e.alive(in) {
		t.Errorf("after verifying a factor: aal1 sign-in %v, its workspace session %v; want both ended", e.alive(other), e.alive(in))
	}
	// Removing it lowers the sessions it had raised.
	in = during(up.Access, func() { e.do("DELETE", "/auth/v1/factors/"+id, up.Access, nil, nil) })
	next, code := e.refresh(in)
	if code != 200 || e.claims(next.Access)["aal"] != "aal1" {
		t.Errorf("workspace session after removing the factor: refresh %d; want 200 at aal1", code)
	}
}

// ---- helpers ----

func (e *workspaceEnv) passwordUser() (email string, s wsTokens) {
	e.t.Helper()
	email = uuid.NewString() + "@example.com"
	e.want(200, "POST", "/auth/v1/signup", "", map[string]any{"email": email, "password": "correct-horse-battery"}, &s)
	e.users = append(e.users, s.User.ID)
	return email, s
}

func (e *workspaceEnv) passwordSignIn(email string) (s wsTokens) {
	e.t.Helper()
	e.want(200, "POST", "/auth/v1/token?grant_type=password", "", map[string]any{"email": email, "password": "correct-horse-battery"}, &s)
	return s
}

// totp enrols a factor and returns its id and the call that verifies it.
func (e *workspaceEnv) totp(token string) (string, func() wsTokens) {
	e.t.Helper()
	var f struct {
		ID   string `json:"id"`
		TOTP struct {
			Secret string `json:"secret"`
		} `json:"totp"`
	}
	e.want(200, "POST", "/auth/v1/factors", token, map[string]any{"factor_type": "totp"}, &f)
	var challenge struct {
		ID string `json:"id"`
	}
	e.want(200, "POST", "/auth/v1/factors/"+f.ID+"/challenge", token, map[string]any{}, &challenge)
	return f.ID, func() (out wsTokens) {
		code, err := totp.GenerateCode(f.TOTP.Secret, time.Now())
		if err != nil {
			e.t.Error(err)
		}
		if got := e.do("POST", "/auth/v1/factors/"+f.ID+"/verify", token,
			map[string]any{"challenge_id": challenge.ID, "code": code}, &out); got != 200 {
			e.t.Errorf("verify factor = %d", got)
		}
		return out
	}
}

// entryGate holds one signing of a workspace token, which happens inside the
// transaction that starts the session.
type entryGate struct {
	armed            atomic.Bool
	entered, release chan struct{}
}

func (g *entryGate) hook(_ context.Context, p map[string]any) (map[string]any, error) {
	if c, _ := p["claims"].(map[string]any); c["workspace_id"] != nil && g.armed.CompareAndSwap(true, false) {
		g.entered <- struct{}{}
		<-g.release
	}
	return p, nil
}
