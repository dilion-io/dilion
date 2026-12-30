//go:build parity

// The flows that need a second party: an application driving the OAuth server,
// a passkey device, a mailbox, an OAuth provider or a SAML identity provider
// (counterparts_test.go).
package parity

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	password    = "Sup3rSecret!pw"
	newPassword = "An0ther!secret"
	appURL      = "http://localhost:3000/done"
)

var (
	verifier  = strings.Repeat("parity-verifier-", 4)
	challenge = func() string {
		sum := sha256.Sum256([]byte(verifier))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}()
)

func formHdr() map[string]string {
	return map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
}

// signedIn seeds a confirmed user with {{flow_email}} and signs them in:
// {{uid}}, {{user}} (their access token). Both calls are compared elsewhere.
func signedIn(rest ...step) []step {
	return append([]step{
		{
			name: "seed-user", method: "POST", path: "/admin/users", token: "service_role", headers: jsonHdr(),
			body: `{"email":"{{flow_email}}","password":"` + password + `","email_confirm":true}`, wantStatus: 200,
			capture: map[string]string{"uid": "id"}, skipCompare: true,
		},
		{
			name: "seed-session", method: "POST", path: "/token?grant_type=password", token: "none", headers: jsonHdr(),
			body: `{"email":"{{flow_email}}","password":"` + password + `"}`, wantStatus: 200,
			capture: map[string]string{"user": "access_token"}, skipCompare: true,
		},
	}, rest...)
}

func post(name, path, body string, wantStatus int) step {
	return step{name: name, method: "POST", path: path, headers: jsonHdr(), body: body, compare: compareFull, wantStatus: wantStatus}
}

func passwordLogin(name, address, pw string, wantStatus int) step {
	return post(name, "/token?grant_type=password", fmt.Sprintf(`{"email":%q,"password":%q}`, address, pw), wantStatus)
}

func getUser(name, token string, wantStatus int) step {
	return step{name: name, method: "GET", path: "/user", token: token, compare: compareFull, wantStatus: wantStatus}
}

func (s step) as(token string) step                        { s.token = token; return s }
func (s step) capturing(vars map[string]string) step       { s.capture = vars; return s }
func (s step) capturingURL(vars map[string]string) step    { s.captureURL = vars; return s }
func (s step) prepared(f func(*testing.T, *flowSide)) step { s.prepare = f; return s }

// ---- OAuth 2.1 server ------------------------------------------------------

// oauthServerFlows drives an application through consent. The consent screen is
// the integrator's own page calling these endpoints with the user's access
// token, so no browser is involved.
func oauthServerFlows() []flow {
	const callback = "http://localhost:3000/cb"
	register := step{
		name: "register-client", method: "POST", path: "/admin/oauth/clients", token: "service_role", headers: jsonHdr(),
		body:       `{"client_name":"parity-app","redirect_uris":["` + callback + `"],"token_endpoint_auth_method":"client_secret_post"}`,
		wantStatus: 201, capture: map[string]string{"cid": "client_id", "csecret": "client_secret"}, skipCompare: true,
	}
	authorize := func(name string) step {
		return step{
			name: name, method: "GET", token: "none", compare: compareRedirect, wantStatus: 302,
			path: "/oauth/authorize?client_id={{cid}}&response_type=code&scope=email+profile&state=xyz&redirect_uri=" + url.QueryEscape(callback) +
				"&code_challenge_method=S256&code_challenge=" + challenge,
			captureURL: map[string]string{"aid": "authorization_id"},
		}
	}
	read := func(name string, wantStatus int) step {
		return step{name: name, method: "GET", path: "/oauth/authorizations/{{aid}}", token: "cap:user", compare: compareFull, wantStatus: wantStatus}
	}
	consent := func(name, action string) step {
		return post(name, "/oauth/authorizations/{{aid}}/consent", `{"action":"`+action+`"}`, 200).as("cap:user")
	}
	token := func(name, body string, wantStatus int) step {
		return step{
			name: name, method: "POST", path: "/oauth/token", token: "none", headers: formHdr(), compare: compareFull, wantStatus: wantStatus,
			body: body + "&client_id={{cid}}&client_secret={{url:csecret}}",
		}
	}
	redeem := "grant_type=authorization_code&code={{url:code}}&redirect_uri=" + url.QueryEscape(callback) + "&code_verifier=" + verifier
	grants := func(name string) step {
		return step{name: name, method: "GET", path: "/user/oauth/grants", token: "cap:user", compare: compareFull, wantStatus: 200}
	}

	return []flow{
		{
			name: "oauth-consent", cred: "none", freshEmail: true, profile: "on",
			steps: signedIn(
				register,
				authorize("authorize"),
				read("consent-screen", 200),
				consent("approve", "approve").capturingURL(map[string]string{"code": "code"}),
				consent("approve-twice", "approve").expecting(0),
				token("redeem-code", redeem, 200).capturing(map[string]string{"app": "access_token", "apprefresh": "refresh_token"}),
				token("redeem-code-twice", redeem, 0),
				step{name: "userinfo", method: "GET", path: "/oauth/userinfo", token: "cap:app", compare: compareFull, wantStatus: 200},
				getUser("app-reads-user", "cap:app", 200),
				// Signing out is account-wide: an application must not be able to.
				post("app-cannot-sign-out", "/logout", "", 403).as("cap:app"),
				getUser("user-still-signed-in", "cap:user", 200),
				token("refresh", "grant_type=refresh_token&refresh_token={{url:apprefresh}}", 200).
					capturing(map[string]string{"app": "access_token"}),
				grants("list-grants"),
				// Consent already covers these scopes, so there is nothing to ask.
				authorize("authorize-again"),
				read("already-consented", 200).capturingURL(map[string]string{"code": "code"}),
				step{name: "revoke-grant", method: "DELETE", path: "/user/oauth/grants?client_id={{cid}}", token: "cap:user", compare: compareNone, wantStatus: 204},
				getUser("revoked-app-reads-user", "cap:app", 403),
				grants("no-grants-left"),
			),
		},
		{
			name: "oauth-deny", cred: "none", freshEmail: true, profile: "on",
			steps: signedIn(
				register,
				authorize("authorize"),
				read("consent-screen", 200),
				consent("deny", "deny").capturingURL(map[string]string{"error": "error"}),
				read("denied-authorization", 0),
				grants("no-grants"),
			),
		},
	}
}

func (s step) expecting(status int) step { s.wantStatus = status; return s }

// ---- passkeys --------------------------------------------------------------

func passkeyFlows() []flow {
	options := func(name, ceremony, token string) step {
		return post(name, "/passkeys/"+ceremony+"/options", `{}`, 200).as(token).
			capturing(map[string]string{"challenge": "challenge_id", "options": "options"})
	}
	verify := func(name, ceremony, token string, wantStatus int) step {
		return post(name, "/passkeys/"+ceremony+"/verify", `{"challenge_id":"{{challenge}}","credential":{{credential}}}`, wantStatus).as(token)
	}
	list := func(name string) step {
		return step{name: name, method: "GET", path: "/passkeys", token: "cap:user", compare: compareFull, wantStatus: 200}
	}
	return []flow{{
		name: "passkey", cred: "none", freshEmail: true, profile: "on",
		steps: signedIn(
			options("foreign-origin-options", "registration", "cap:user"),
			verify("foreign-origin", "registration", "cap:user", 0).prepared(createPasskey("https://evil.example.test")),
			options("registration-options", "registration", "cap:user"),
			verify("register", "registration", "cap:user", 200).prepared(createPasskey(passkeyOrigin)).
				capturing(map[string]string{"pid": "id"}),
			verify("register-replayed", "registration", "cap:user", 0),
			list("list"),
			step{
				name: "rename", method: "PATCH", path: "/passkeys/{{pid}}", token: "cap:user", headers: jsonHdr(),
				body: `{"friendly_name":"parity key"}`, compare: compareFull, wantStatus: 200,
			},
			options("sign-in-options", "authentication", "none"),
			verify("sign-in", "authentication", "none", 200).prepared(usePasskey(1, 1)).
				capturing(map[string]string{"passkeysession": "access_token"}),
			verify("sign-in-replayed", "authentication", "none", 0),
			list("list-after-use"),
			step{name: "admin-list", method: "GET", path: "/admin/users/{{uid}}/passkeys", token: "service_role", compare: compareFull, wantStatus: 200},
			step{name: "delete", method: "DELETE", path: "/passkeys/{{pid}}", token: "cap:user", compare: compareNone, wantStatus: 204},
			options("deleted-key-options", "authentication", "none"),
			verify("deleted-key", "authentication", "none", 0).prepared(usePasskey(1, 2)),
			options("second-registration-options", "registration", "cap:user"),
			verify("register-second", "registration", "cap:user", 200).prepared(createPasskey(passkeyOrigin)).
				capturing(map[string]string{"pid": "id"}),
			step{name: "admin-delete", method: "DELETE", path: "/admin/users/{{uid}}/passkeys/{{pid}}", token: "service_role", compare: compareNone, wantStatus: 204},
			list("none-left"),
		),
	}}
}

// ---- mail ------------------------------------------------------------------

func mailFlows() []flow {
	const address = "{{flow_email}}"
	// inbox reads the one mail a server sent to address.
	inbox := func(name, address string, vars map[string]string) step {
		return step{name: name, mail: address, compare: compareFull, capture: vars}
	}
	mail := inbox("mail", address, map[string]string{"code": "email_data.token", "hash": "email_data.token_hash"})
	named := func(s step, name string) step { s.name = name; return s }
	signup := post("signup", "/signup", `{"email":"{{flow_email}}","password":"`+password+`"}`, 200)
	request := func(path string) step { return post("request", path, `{"email":"{{flow_email}}"}`, 200) }
	redeem := func(name, kind string, wantStatus int) step {
		return post(name, "/verify", `{"type":"`+kind+`","token_hash":"{{hash}}"}`, wantStatus)
	}
	typed := func(name, kind, code string, wantStatus int) step {
		return post(name, "/verify", `{"type":"`+kind+`","email":"{{flow_email}}","token":"`+code+`"}`, wantStatus)
	}
	followLink := func(kind string) step {
		return step{
			name: "follow-link", method: "GET", compare: compareRedirect, wantStatus: 303,
			path: "/verify?type=" + kind + "&token={{url:hash}}&redirect_to=" + url.QueryEscape(appURL),
		}
	}
	adminChanges := func(body string) step {
		return step{name: "admin-change", method: "PUT", path: "/admin/users/{{uid}}", token: "service_role", headers: jsonHdr(), body: body, compare: compareFull, wantStatus: 200}
	}

	flows := []flow{
		{name: "mail-signup", steps: []step{
			signup, mail,
			passwordLogin("sign-in-unconfirmed", address, password, 400),
			typed("wrong-code", "signup", "000000", 403),
			typed("confirm", "signup", "{{code}}", 200).capturing(map[string]string{"user": "access_token"}),
			typed("code-is-single-use", "signup", "{{code}}", 403),
			getUser("confirmed-user", "cap:user", 200),
			passwordLogin("sign-in", address, password, 200),
			// An address that is taken: no session, no mail, no hint.
			named(signup, "signup-again"),
		}},
		{name: "mail-resend", steps: []step{
			signup, mail,
			post("resend", "/resend", `{"type":"signup","email":"{{flow_email}}"}`, 200),
			inbox("second-mail", address, map[string]string{"hash": "email_data.token_hash"}),
			typed("first-code-is-dead", "signup", "{{code}}", 403),
			redeem("confirm", "signup", 200),
		}},
		{name: "mail-signup-link", steps: []step{
			signup, mail, followLink("signup").capturingURL(map[string]string{"user": "access_token"}),
			getUser("confirmed-user", "cap:user", 200),
			followLink("signup").renamed("link-is-single-use"),
		}},
		{name: "mail-signup-pkce", steps: []step{
			post("signup", "/signup", `{"email":"{{flow_email}}","password":"`+password+`","code_challenge_method":"s256","code_challenge":"`+challenge+`"}`, 200),
			mail, followLink("signup").capturingURL(map[string]string{"authcode": "code"}),
			post("exchange", "/token?grant_type=pkce", `{"auth_code":"{{authcode}}","code_verifier":"`+verifier+`"}`, 200),
			post("exchange-twice", "/token?grant_type=pkce", `{"auth_code":"{{authcode}}","code_verifier":"`+verifier+`"}`, 404),
		}},
		{name: "mail-otp-new-user", steps: []step{
			request("/otp"), mail, typed("sign-in", "email", "{{code}}", 200),
		}},
		{name: "mail-recover", steps: signedIn(
			request("/recover"), mail,
			followLink("recovery").capturingURL(map[string]string{"user": "access_token"}),
			step{
				name: "set-password", method: "PUT", path: "/user", token: "cap:user", headers: jsonHdr(),
				body: `{"password":"` + newPassword + `"}`, compare: compareFull, wantStatus: 200,
			},
			passwordLogin("old-password", address, password, 400),
			passwordLogin("new-password", address, newPassword, 200),
		)},
		{name: "mail-magiclink", steps: signedIn(
			request("/magiclink"), mail, redeem("sign-in", "magiclink", 200), redeem("link-is-single-use", "magiclink", 403),
		)},
		{name: "mail-invite", steps: []step{
			post("invite", "/invite", `{"email":"{{flow_email}}","data":{"team":"parity"}}`, 200).as("service_role"),
			mail, redeem("accept", "invite", 200),
		}},
		{name: "mail-change-address", steps: signedIn(
			step{
				name: "request", method: "PUT", path: "/user", token: "cap:user", headers: jsonHdr(),
				body: `{"email":"new-{{flow_email}}"}`, compare: compareFull, wantStatus: 200,
			},
			redeem("first-confirmation", "email_change", 200).prepared(readAddressChangeMail),
			getUser("address-unchanged", "cap:user", 200),
			post("second-confirmation", "/verify", `{"type":"email_change","token_hash":"{{otherhash}}"}`, 200),
			getUser("address-changed", "cap:user", 200),
			passwordLogin("sign-in", "new-"+address, password, 200),
		)},
		{name: "mail-reauthenticate", steps: signedIn(
			step{name: "request", method: "GET", path: "/reauthenticate", token: "cap:user", compare: compareFull, wantStatus: 200},
			inbox("mail", address, map[string]string{"nonce": "email_data.token"}),
		)},

		// Account takeover through mail that outlives what it was sent for.
		{name: "takeover-recovery-after-password-change", steps: signedIn(
			request("/recover"), mail,
			adminChanges(`{"password":"`+newPassword+`"}`),
			redeem("old-link", "recovery", 403),
		)},
		{name: "takeover-recovery-after-address-change", steps: signedIn(
			request("/recover"), mail,
			adminChanges(`{"email":"new-{{flow_email}}","email_confirm":true}`),
			redeem("old-link", "recovery", 403),
		)},
	}
	// The attacker signs up with the victim's address first; the victim then
	// proves the address by mail. The attacker's password must be gone.
	for path, kind := range map[string]string{"/otp": "signup", "/magiclink": "signup", "/recover": "recovery"} {
		flows = append(flows, flow{name: "takeover-planted-password-" + path[1:], steps: []step{
			named(signup, "attacker-signs-up"), named(mail, "attacker-mail"),
			request(path), mail,
			redeem("owner-signs-in", kind, 200),
			passwordLogin("attacker-signs-in", address, password, 400),
		}})
	}
	for i := range flows {
		flows[i].cred, flows[i].freshEmail, flows[i].profile = "none", true, "counterparts"
	}

	// Signing up with the unconfirmed address of an account confirmed by phone.
	// Only an autoconfirming stack could hand out a session here.
	return append(flows, flow{
		name: "takeover-confirmed-by-phone", cred: "none", freshEmail: true, profile: "on-autoconfirm",
		steps: []step{
			post("phone-signup", "/signup", fmt.Sprintf(`{"phone":"1555%07d","password":"%s"}`, time.Now().UnixNano()/1000%1e7, password), 200).
				capturing(map[string]string{"uid": "user.id"}),
			{
				name: "add-unconfirmed-address", method: "PUT", path: "/admin/users/{{uid}}", token: "service_role", headers: jsonHdr(),
				body: `{"email":"{{flow_email}}"}`, compare: compareFull, wantStatus: 200,
			},
			post("attacker-signs-up", "/signup", `{"email":"{{flow_email}}","password":"`+password+`"}`, 200),
		},
	})
}

// readAddressChangeMail takes the two links of an address change out of the
// mailbox: {{hash}} sent to the new address and {{otherhash}} to the current one.
// Upstream describes both mails in one hook call, Dilion makes one call per mail
// (deviation hook-email-change-split), so there is no payload to compare.
func readAddressChangeMail(t *testing.T, s *flowSide) {
	mails := s.fakes.takeMail(s.name, s.vars["flow_email"])
	for _, mail := range mails {
		switch getPath(mail, "email_data.email_action_type") {
		case "email_change":
			s.vars["hash"], s.vars["otherhash"] = getPath(mail, "email_data.token_hash"), getPath(mail, "email_data.token_hash_new")
		case "email_change_new":
			s.vars["hash"] = getPath(mail, "email_data.token_hash")
		case "email_change_current":
			s.vars["otherhash"] = getPath(mail, "email_data.token_hash")
		}
	}
	if s.vars["hash"] == "" || s.vars["otherhash"] == "" {
		t.Fatalf("%s: no pair of links in %d hook calls: %.2000s", s.name, len(mails), mails)
	}
}

func (s step) renamed(name string) step { s.name = name; s.captureURL = nil; return s }

// ---- external OAuth provider -----------------------------------------------

func externalFlows() []flow {
	const address = "{{flow_email}}"
	accountID := time.Now().UnixMilli() * 100
	flowEmail := func(name string) string { return fmt.Sprintf("parity-%s-%s@example.test", name, runID) }

	authorize := func(name, query string) step {
		return step{
			name: name, method: "GET", path: "/authorize?provider=github&redirect_to=" + url.QueryEscape(appURL) + query,
			compare: compareRedirect, wantStatus: 302, captureURL: map[string]string{"state": "state"},
		}
	}
	callback := func(name, query string) step {
		return step{
			name: name, method: "GET", path: "/callback?state={{url:state}}&" + query,
			compare: compareRedirect,
		}
	}
	tokens := map[string]string{"user": "access_token"}
	account := func(name string, verified bool) githubAccount {
		accountID++
		return githubAccount{ID: accountID, Email: flowEmail(name), Verified: verified}
	}
	code := func(a githubAccount) string { return "code=" + a.code() }

	first, linked, planted := account("oauth-signup", true), account("oauth-links-account", true), account("takeover-planted-password-oauth", true)
	manual := account("oauth-link-identity", true)
	manual.Email = "other-" + manual.Email

	flows := []flow{
		{name: "oauth-signup", steps: []step{
			authorize("authorize", ""), callback("callback", code(first)).capturingURL(tokens),
			getUser("user", "cap:user", 200),
			callback("state-is-single-use", code(first)),
			authorize("authorize-again", ""), callback("returning-user", code(first)).capturingURL(tokens),
			getUser("same-user", "cap:user", 200),
		}},
		{name: "oauth-form-post", steps: []step{
			authorize("authorize", ""),
			{
				name: "callback", method: "POST", path: "/callback", headers: formHdr(),
				body: "state={{url:state}}&" + code(account("oauth-form-post", true)), compare: compareRedirect, captureURL: tokens,
			},
			getUser("user", "cap:user", 200),
		}},
		{name: "oauth-pkce", steps: []step{
			authorize("authorize", "&code_challenge_method=s256&code_challenge="+challenge),
			callback("callback", code(account("oauth-pkce", true))).capturingURL(map[string]string{"authcode": "code"}),
			post("wrong-verifier", "/token?grant_type=pkce", `{"auth_code":"{{authcode}}","code_verifier":"x`+verifier+`"}`, 400),
			post("exchange", "/token?grant_type=pkce", `{"auth_code":"{{authcode}}","code_verifier":"`+verifier+`"}`, 200),
		}},
		{name: "oauth-links-account", steps: signedIn(
			authorize("authorize", ""), callback("callback", code(linked)).capturingURL(tokens),
			getUser("both-identities", "cap:user", 200),
		)},
		{name: "oauth-unverified-email", steps: []step{
			authorize("authorize", ""), callback("callback", code(account("oauth-unverified-email", false))),
			{name: "mail", mail: address, compare: compareFull, capture: map[string]string{"hash": "email_data.token_hash"}},
			post("confirm", "/verify", `{"type":"signup","token_hash":"{{hash}}"}`, 200),
		}},
		{name: "oauth-unverified-email-of-another", steps: signedIn(
			authorize("authorize", ""), callback("callback", code(account("oauth-unverified-email-of-another", false))),
		)},
		{name: "oauth-no-email", steps: []step{
			authorize("authorize", ""), callback("callback", code(githubAccount{ID: accountID + 50})),
		}},
		{name: "oauth-refusals", steps: []step{
			authorize("authorize", ""), callback("denied", "error=access_denied&error_description=The+user+said+no"),
			authorize("authorize-bad-code", ""), callback("bad-code", "code=nonsense"),
			authorize("authorize-no-code", ""), callback("no-code", ""),
			{name: "forged-state", method: "GET", path: "/callback?state=forged&" + code(first), compare: compareRedirect},
			{name: "no-state", method: "GET", path: "/callback?" + code(first), compare: compareRedirect},
		}},
		{name: "oauth-link-identity", steps: signedIn(
			step{
				name: "start", method: "GET", token: "cap:user", compare: compareFull, wantStatus: 200,
				path:       "/user/identities/authorize?provider=github&skip_http_redirect=true&redirect_to=" + url.QueryEscape(appURL),
				captureURL: map[string]string{"state": "state"},
			},
			callback("callback", code(manual)).capturingURL(tokens),
			getUser("both-identities", "cap:user", 200).capturing(map[string]string{"identity": "identities.1.identity_id"}),
			step{name: "unlink", method: "DELETE", path: "/user/identities/{{identity}}", token: "cap:user", compare: compareFull, wantStatus: 200},
			getUser("one-identity", "cap:user", 200),
		)},
		{name: "takeover-planted-password-oauth", steps: []step{
			post("attacker-signs-up", "/signup", `{"email":"{{flow_email}}","password":"`+password+`","data":{"planted":true}}`, 200),
			authorize("authorize", ""), callback("owner-signs-in", code(planted)).capturingURL(tokens),
			getUser("nothing-planted-left", "cap:user", 200),
			passwordLogin("attacker-signs-in", address, password, 400),
		}},
	}
	for i := range flows {
		flows[i].cred, flows[i].freshEmail, flows[i].profile = "none", true, "counterparts"
	}
	return flows
}

// ---- SAML ------------------------------------------------------------------

func samlFlows(t *testing.T) []flow {
	shared, dedicated := newSAMLIdP(t, "idp-shared"), newSAMLIdP(t, "idp-dedicated")

	// The IdP's side of a login: sign a response for the SP whose metadata an
	// earlier step captured as sp, answering the request at the captured sso URL
	// (or, unsolicited, none).
	respond := func(idp *samlIdP, sp, sso string) func(*testing.T, *flowSide) {
		return func(t *testing.T, s *flowSide) {
			s.vars["response"], s.vars["relay"] = idp.respond(t, s.vars[sp], s.vars[sso], "ann-"+runID+"@corp.example.test")
		}
	}
	tamper := func(t *testing.T, s *flowSide) {
		raw, err := base64.StdEncoding.DecodeString(s.vars["response"])
		if err != nil {
			t.Fatal(err)
		}
		s.vars["response"] = base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(string(raw), "ann-", "eve-")))
	}
	create := func(name string, idp *samlIdP, domain, extra string) step {
		s := post(name, "/admin/sso/providers", `{"type":"saml","metadata_xml":{{json:metadata}},"domains":["`+domain+`"]`+extra+`}`, 201)
		return s.as("service_role").prepared(func(_ *testing.T, s *flowSide) { s.vars["metadata"] = idp.metadata })
	}
	metadata := func(name, scope, into string) step {
		return step{
			name: name, method: "GET", path: "/sso/" + scope + "saml/metadata", token: "none", compare: compareFull, wantStatus: 200,
			capture: map[string]string{into: "$"},
		}
	}
	start := func(name, domain, extra string) step {
		return post(name, "/sso", `{"domain":"`+domain+`","skip_http_redirect":true,"redirect_to":"`+appURL+`"`+extra+`}`, 200).
			as("none").capturing(map[string]string{"sso": "url"})
	}
	acs := func(name, scope string) step {
		return step{
			name: name, method: "POST", path: "/sso/" + scope + "saml/acs", token: "none", headers: formHdr(),
			body: "SAMLResponse={{url:response}}&RelayState={{url:relay}}", compare: compareRedirect,
		}
	}
	tokens := map[string]string{"user": "access_token"}
	provider := func(name, method, id, body string, wantStatus int) step {
		return step{name: name, method: method, path: "/admin/sso/providers/{{" + id + "}}", headers: jsonHdr(), body: body, compare: compareFull, wantStatus: wantStatus}
	}
	domain, dedicatedDomain := "shared-"+runID+".example.test", "dedicated-"+runID+".example.test"
	const scope = "{{did}}/"

	return []flow{{
		name: "saml", cred: "service_role", profile: "counterparts",
		steps: []step{
			create("create", shared, domain, `,"attribute_mapping":{"keys":{"name":{"name":"cn"},"team":{"default":"parity"}}}`).
				capturing(map[string]string{"id": "id"}),
			create("create-twice", shared, "other-"+domain, "").expecting(0),
			provider("get", "GET", "id", "", 200),
			metadata("metadata", "", "sp"),

			start("start", domain, ""),
			acs("sign-in", "").prepared(respond(shared, "sp", "sso")).capturingURL(tokens),
			getUser("user", "cap:user", 200),
			acs("response-replayed", ""),
			acs("idp-initiated", "").prepared(respond(shared, "sp", "")).capturingURL(tokens),
			getUser("same-user", "cap:user", 200),
			start("start-tampered", domain, ""),
			acs("sign-tampered", "").prepared(func(t *testing.T, s *flowSide) { respond(shared, "sp", "sso")(t, s); tamper(t, s) }),
			start("start-pkce", domain, `,"code_challenge_method":"s256","code_challenge":"`+challenge+`"`),
			acs("sign-in-pkce", "").prepared(respond(shared, "sp", "sso")).capturingURL(map[string]string{"authcode": "code"}),
			post("exchange", "/token?grant_type=pkce", `{"auth_code":"{{authcode}}","code_verifier":"`+verifier+`"}`, 200).as("none"),

			// A provider with its own SP identity must be good there and nowhere
			// else, and no other provider may use it.
			create("create-dedicated", dedicated, dedicatedDomain, `,"dedicated_scope":true`).capturing(map[string]string{"did": "id"}),
			metadata("dedicated-metadata", scope, "dsp"),
			start("start-dedicated", dedicatedDomain, ""),
			acs("sign-in-dedicated", scope).prepared(respond(dedicated, "dsp", "sso")).capturingURL(tokens),
			acs("dedicated-response-at-shared-acs", ""),
			acs("dedicated-idp-at-shared-acs", "").prepared(respond(dedicated, "sp", "")),
			acs("shared-idp-at-dedicated-acs", scope).prepared(respond(shared, "dsp", "")),
			{name: "metadata-of-shared-provider", method: "GET", path: "/sso/{{id}}/saml/metadata", token: "none", compare: compareFull},

			// Before any update: upstream lists rows in no particular order, which
			// is creation order only until one is rewritten.
			{name: "list", method: "GET", path: "/admin/sso/providers", compare: compareFull, wantStatus: 200},
			provider("scope-is-immutable", "PUT", "id", `{"dedicated_scope":true}`, 400),
			provider("update", "PUT", "id", `{"domains":["renamed-`+domain+`"]}`, 200),
			post("old-domain", "/sso", `{"domain":"`+domain+`"}`, 404).as("none"),
			provider("delete", "DELETE", "id", "", 200),
			provider("get-deleted", "GET", "id", "", 404),
			acs("deleted-provider", "").prepared(respond(shared, "sp", "")),
			provider("delete-dedicated", "DELETE", "did", "", 200),
		},
	}}
}
