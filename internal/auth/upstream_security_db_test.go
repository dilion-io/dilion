package auth

// Regression tests for the security fixes supabase/auth shipped between
// v2.196.0 and v2.201.0 that Dilion shared the flaw of. Each one plays the
// ATTACK end to end over HTTP, so it stays meaningful however the fix moves.

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// passwordGrantCode is the status of a password sign-in.
func passwordGrantCode(t *testing.T, e *testEnv, email, password string) int {
	t.Helper()
	return e.do(t, http.MethodPost, "/token?grant_type=password",
		map[string]any{"email": email, "password": password}, "").Code
}

// assertRecoveryDead fails if a recovery mail still signs anyone in, by the
// link (auth.one_time_tokens) or by the typed code (auth.users.recovery_token).
func assertRecoveryDead(t *testing.T, e *emailEnv, mail recordedMail, addresses ...string) {
	t.Helper()
	if rec := e.do(t, http.MethodPost, "/verify",
		map[string]any{"type": mailRecovery, "token_hash": mail.token(t)}, ""); rec.Code != http.StatusForbidden {
		t.Errorf("old recovery link = %d %s, want 403", rec.Code, rec.Body.String())
	}
	for _, address := range addresses {
		if rec := e.do(t, http.MethodPost, "/verify",
			map[string]any{"type": mailRecovery, "email": address, "token": mail.otp(t)}, ""); rec.Code != http.StatusForbidden {
			t.Errorf("old recovery code for %s = %d %s, want 403", address, rec.Code, rec.Body.String())
		}
	}
	var live int
	if err := e.pool.QueryRow(context.Background(), `
		select (select count(*) from auth.one_time_tokens)
		     + (select count(*) from auth.users where recovery_token <> '')`).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 0 {
		t.Errorf("%d recovery tokens still stored", live)
	}
}

func (e *emailEnv) requestRecovery(t *testing.T, email string) recordedMail {
	t.Helper()
	e.mails.reset()
	e.clock.advance(2 * e.maxMailFrequency())
	if rec := e.do(t, http.MethodPost, "/recover", map[string]any{"email": email}, ""); rec.Code != http.StatusOK {
		t.Fatalf("recover = %d %s", rec.Code, rec.Body.String())
	}
	mails := e.mails.to(email)
	if len(mails) != 1 {
		t.Fatalf("recovery mails = %d, want 1", len(mails))
	}
	return mails[0]
}

// A recovery mail requested before the password (or the address) was replaced
// must not outlive the change, whoever made it.
func TestCredentialChangeRetiresPendingRecovery(t *testing.T) {
	const email, moved = "victim@example.com", "moved@example.com"

	t.Run("user changes the password", func(t *testing.T) {
		env := newEmailEnv(t, nil)
		session := env.confirmedUser(t, email, "old-password-1")
		mail := env.requestRecovery(t, email)
		if rec := env.do(t, http.MethodPut, "/user", map[string]any{"password": "new-password-1"}, session.Token); rec.Code != http.StatusOK {
			t.Fatalf("PUT /user = %d %s", rec.Code, rec.Body.String())
		}
		assertRecoveryDead(t, env, mail, email)
	})

	t.Run("user changes the address without confirmation", func(t *testing.T) {
		cfg := emailTestConfig()
		cfg.Mailer.Autoconfirm = true
		env := newEmailEnv(t, cfg)
		session := env.signup(t, email, "old-password-1")
		mail := env.requestRecovery(t, email)
		if rec := env.do(t, http.MethodPut, "/user", map[string]any{"email": moved}, session.Token); rec.Code != http.StatusOK {
			t.Fatalf("PUT /user = %d %s", rec.Code, rec.Body.String())
		}
		assertRecoveryDead(t, env, mail, email, moved)
	})

	for name, body := range map[string]map[string]any{
		"admin changes the password": {"password": "new-password-1"},
		"admin removes the password": {"password": ""},
		"admin changes the address":  {"email": moved, "email_confirm": true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newEmailEnv(t, nil)
			session := env.confirmedUser(t, email, "old-password-1")
			mail := env.requestRecovery(t, email)
			if rec := env.do(t, http.MethodPut, "/admin/users/"+session.User.ID, body, env.serviceRoleToken(t)); rec.Code != http.StatusOK {
				t.Fatalf("PUT /admin/users = %d %s", rec.Code, rec.Body.String())
			}
			assertRecoveryDead(t, env, mail, email, moved)
		})
	}

	// An admin edit that touches neither leaves the user's mail working.
	t.Run("unrelated admin change keeps it", func(t *testing.T) {
		env := newEmailEnv(t, nil)
		session := env.confirmedUser(t, email, "old-password-1")
		mail := env.requestRecovery(t, email)
		if rec := env.do(t, http.MethodPut, "/admin/users/"+session.User.ID,
			map[string]any{"email": email, "user_metadata": map[string]any{"a": 1}}, env.serviceRoleToken(t)); rec.Code != http.StatusOK {
			t.Fatalf("PUT /admin/users = %d %s", rec.Code, rec.Body.String())
		}
		decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/verify",
			map[string]any{"type": mailRecovery, "token_hash": mail.token(t)}, ""), http.StatusOK)
	})
}

// One PUT /user may change the password AND ask for a new address: the tokens
// that request itself mints must survive the clean-up of the older ones.
func TestPasswordChangeKeepsTheEmailChangeItRequests(t *testing.T) {
	env := newEmailEnv(t, nil)
	session := env.confirmedUser(t, "both@example.com", "old-password-1")
	old := env.requestRecovery(t, "both@example.com")
	env.mails.reset()
	if rec := env.do(t, http.MethodPut, "/user",
		map[string]any{"password": "new-password-1", "email": "both-new@example.com"}, session.Token); rec.Code != http.StatusOK {
		t.Fatalf("PUT /user = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodPost, "/verify",
		map[string]any{"type": mailRecovery, "token_hash": old.token(t)}, ""); rec.Code != http.StatusForbidden {
		t.Errorf("old recovery link = %d, want 403", rec.Code)
	}
	for _, address := range []string{"both-new@example.com", "both@example.com"} {
		for _, mail := range env.mails.to(address) {
			if !strings.Contains(mail.Text, "type="+mailEmailChange) {
				continue
			}
			if rec := env.do(t, http.MethodPost, "/verify",
				map[string]any{"type": mailEmailChange, "token_hash": mail.token(t)}, ""); rec.Code != http.StatusOK {
				t.Errorf("email change link to %s = %d %s, want 200", address, rec.Code, rec.Body.String())
			}
		}
	}
	if code := passwordGrantCode(t, env.testEnv, "both-new@example.com", "new-password-1"); code != http.StatusOK {
		t.Errorf("sign-in with the new address and password = %d, want 200", code)
	}
}

// Pre-account takeover: the attacker signs up with the victim's address, the
// victim later proves the address by mail, and the attacker's password must not
// open the account the victim now owns.
func TestUnconfirmedPasswordDoesNotSurviveMailLogin(t *testing.T) {
	const email, planted = "owner@example.com", "attacker-password"

	redeem := func(t *testing.T, env *emailEnv, kind string) {
		t.Helper()
		mails := env.mails.to(email)
		if len(mails) != 1 {
			t.Fatalf("mails = %d, want 1", len(mails))
		}
		decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/verify",
			map[string]any{"type": kind, "token_hash": mails[0].token(t)}, ""), http.StatusOK)
	}

	for _, tc := range []struct {
		path, kind string
	}{{"/magiclink", mailSignup}, {"/otp", mailSignup}, {"/recover", mailRecovery}} {
		t.Run(tc.path, func(t *testing.T) {
			env := newEmailEnv(t, nil)
			env.unconfirmedSignup(t, email, planted)
			env.mails.reset()
			env.clock.advance(2 * env.maxMailFrequency())
			if rec := env.do(t, http.MethodPost, tc.path, map[string]any{"email": email}, ""); rec.Code != http.StatusOK {
				t.Fatalf("%s = %d %s", tc.path, rec.Code, rec.Body.String())
			}
			redeem(t, env, tc.kind)
			if code := passwordGrantCode(t, env.testEnv, email, planted); code != http.StatusBadRequest {
				t.Errorf("planted password = %d, want 400", code)
			}
		})
	}

	// The mail is refused for frequency, so the owner confirms through the
	// signup mail the attacker triggered. The password is gone all the same.
	t.Run("magic link refused for frequency", func(t *testing.T) {
		env := newEmailEnv(t, nil)
		env.unconfirmedSignup(t, email, planted)
		if rec := env.do(t, http.MethodPost, "/magiclink", map[string]any{"email": email}, ""); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("magiclink = %d %s, want 429", rec.Code, rec.Body.String())
		}
		redeem(t, env, mailSignup)
		if code := passwordGrantCode(t, env.testEnv, email, planted); code != http.StatusBadRequest {
			t.Errorf("planted password = %d, want 400", code)
		}
	})

	// The OPAQUE record is a password too, and the only one such a signup sets.
	t.Run("OPAQUE", func(t *testing.T) {
		cfg := opaqueTestConfig()
		cfg.Mailer.Autoconfirm = false
		cfg.SiteURL = "https://app.test"
		env := newEmailEnv(t, cfg)
		finish, _ := opaquePrepareSignup(t, env.testEnv, email, planted)
		decodeInto[opaqueSignupResponse](t, env.do(t, http.MethodPost, "/opaque/signup/finish", finish, ""), http.StatusOK)
		mail := env.requestRecovery(t, email)
		decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/verify",
			map[string]any{"type": mailRecovery, "token_hash": mail.token(t)}, ""), http.StatusOK)
		var records int
		if err := env.pool.QueryRow(context.Background(),
			`select count(*) from dilion_auth.opaque_credentials`).Scan(&records); err != nil {
			t.Fatal(err)
		}
		if records != 0 {
			t.Errorf("%d OPAQUE records survived, want 0", records)
		}
	})

	// The person who DID confirm keeps their password.
	t.Run("confirmed account is untouched", func(t *testing.T) {
		env := newEmailEnv(t, nil)
		env.confirmedUser(t, email, "own-password-1")
		mail := env.requestRecovery(t, email)
		decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/verify",
			map[string]any{"type": mailRecovery, "token_hash": mail.token(t)}, ""), http.StatusOK)
		if code := passwordGrantCode(t, env.testEnv, email, "own-password-1"); code != http.StatusOK {
			t.Errorf("own password = %d, want 200", code)
		}
	})
}

// An account confirmed through one channel holds the other's identifier
// unconfirmed. Signing up with that identifier proves nothing, so it must not
// return the account's session, nor describe the account.
func TestSignupNeverOpensAnAccountConfirmedElsewhere(t *testing.T) {
	const email, phone = "live@example.com", "+15551239999"
	ctx := context.Background()

	for _, tc := range []struct {
		name, body string
		auto       bool
	}{
		{"email autoconfirm", "email", true},
		{"email confirmation", "email", false},
		{"phone autoconfirm", "phone", true},
		{"phone confirmation", "phone", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPhoneEnv(t, func(c *Config) {
				c.Mailer.Autoconfirm, c.SMS.Autoconfirm = tc.auto, tc.auto
			})
			hashed, err := HashPassword("owner-password-1")
			if err != nil {
				t.Fatal(err)
			}
			now := env.clock.Now()
			params := newUserParams{ID: "5b1e1a52-0f0c-4f4c-9b67-6f6f5e2f3c11", Aud: AudienceAuthenticated,
				Role: RoleAuthenticated, Email: email, Phone: strings.TrimPrefix(phone, "+"),
				EncryptedPassword: &hashed, UserMetaData: JSONMap{"secret": "owner"}, Now: now}
			identifier := email
			if tc.body == "email" {
				params.PhoneConfirmedAt = &now
			} else {
				params.EmailConfirmedAt, identifier = &now, phone
			}
			if _, err := insertUser(ctx, env.pool, params); err != nil {
				t.Fatal(err)
			}

			rec := env.do(t, http.MethodPost, "/signup",
				map[string]any{tc.body: identifier, "password": "attacker-password", "data": map[string]any{"x": "y"}}, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("signup = %d %s, want 200", rec.Code, rec.Body.String())
			}
			for _, leak := range []string{"access_token", "refresh_token", params.ID, "owner"} {
				if strings.Contains(rec.Body.String(), leak) {
					t.Errorf("signup answer contains %q: %s", leak, rec.Body.String())
				}
			}
			var sessions, identities int
			if err := env.pool.QueryRow(ctx, `select (select count(*) from auth.sessions), (select count(*) from auth.identities)`).
				Scan(&sessions, &identities); err != nil {
				t.Fatal(err)
			}
			if sessions != 0 || identities != 0 {
				t.Errorf("sessions = %d, identities = %d, want none", sessions, identities)
			}
		})
	}
}

// Signing out is account-wide by default: an application holding a few scopes
// must not be able to end the user's own sessions.
func TestOAuthAppTokenCannotSignTheUserOut(t *testing.T) {
	env := newOAuthEnv(t, nil)
	app, user := oauthAppTokens(t, env, "app-logout@example.com")
	for _, scope := range []string{"", "?scope=global", "?scope=others", "?scope=local"} {
		rec := env.do(t, http.MethodPost, "/logout"+scope, nil, app.AccessToken)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrorCodeOAuthClientToken) {
			t.Errorf("logout%s with the app's token = %d %s, want 403 %s", scope, rec.Code, rec.Body.String(), ErrorCodeOAuthClientToken)
		}
	}
	if rec := env.do(t, http.MethodGet, "/user", nil, user.Token); rec.Code != http.StatusOK {
		t.Errorf("the user's own session = %d, want 200", rec.Code)
	}
}
