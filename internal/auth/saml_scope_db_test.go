package auth

// dedicated_scope: a provider whose EntityID and ACS URL carry its own id. The
// point of the feature is separation, so most of this file is about assertions
// that must NOT be accepted at an endpoint they were not issued for.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
)

// idpInitiated signs an unsolicited Response addressed to sp's ACS, the way an
// IdP's app launcher does, and returns the form it posts.
func (ti *samlTestIdP) idpInitiated(t *testing.T, sp *saml.EntityDescriptor, session *saml.Session) url.Values {
	t.Helper()
	spd := &sp.SPSSODescriptors[0]
	req := &saml.IdpAuthnRequest{
		IDP: ti.idp, HTTPRequest: httptest.NewRequest(http.MethodGet, "/", nil), Now: saml.TimeNow(),
		ServiceProviderMetadata: sp, SPSSODescriptor: spd,
	}
	for i, acs := range spd.AssertionConsumerServices {
		if acs.Binding == saml.HTTPPostBinding {
			req.ACSEndpoint = &spd.AssertionConsumerServices[i]
		}
	}
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		t.Fatalf("IdP could not make the assertion: %v", err)
	}
	form, err := req.PostBinding()
	if err != nil {
		t.Fatalf("IdP could not build the POST binding: %v", err)
	}
	return url.Values{"SAMLResponse": {form.SAMLResponse}}
}

func (e *ssoEnv) users(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), `select count(*) from auth.users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSAMLDedicatedScope(t *testing.T) {
	env := newSSOEnv(t)
	provider := env.createProvider(t, map[string]any{"domains": []string{"example.com"}, "dedicated_scope": true})
	if !provider.HasDedicatedScope() {
		t.Fatalf("saml = %+v, want dedicated_scope", provider.SAMLProvider)
	}
	shared := env.spMetadata(t)
	env.scope = provider.ID
	scoped := env.spMetadata(t)

	base := ssoTestSiteURL + "/auth/v1/sso/" + provider.ID + "/saml/"
	if scoped.EntityID != base+"metadata" {
		t.Errorf("EntityID = %q, want %q", scoped.EntityID, base+"metadata")
	}
	for _, acs := range scoped.SPSSODescriptors[0].AssertionConsumerServices {
		if acs.Location != base+"acs" {
			t.Errorf("ACS = %q, want %q", acs.Location, base+"acs")
		}
	}
	cert := func(md *saml.EntityDescriptor) string {
		return md.SPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data
	}
	if cert(scoped) != cert(shared) {
		t.Error("a dedicated scope must keep the shared signing certificate")
	}

	session := testSession("subject-1", "alice@example.com", "Alice")
	user := userIDFromRedirect(t, env, env.signIn(t, map[string]any{"domain": "example.com"}, session))
	again := userIDFromRedirect(t, env, env.form(t, env.samlPath("acs"), env.idp.idpInitiated(t, scoped, session)))
	if user != again {
		t.Errorf("IdP-initiated login = user %s, SP-initiated = %s", again, user)
	}
}

func TestSAMLScopesDoNotMix(t *testing.T) {
	env := newSSOEnv(t)
	session := testSession("subject-1", "alice@example.com", "Alice")

	dedicated := env.createProvider(t, map[string]any{"domains": []string{"example.com"}, "dedicated_scope": true})
	dedicatedIdP := env.idp
	env.idp = newSAMLTestIdP(t)
	other := env.createProvider(t, map[string]any{"domains": []string{"other.test"}, "dedicated_scope": true})
	env.idp = newSAMLTestIdP(t)
	env.createProvider(t, map[string]any{"domains": []string{"shared.test"}, "dedicated_scope": false})
	sharedIdP := env.idp

	sharedSP := env.spMetadata(t)
	env.scope = dedicated.ID
	scopedSP := env.spMetadata(t)
	scopedACS := env.samlPath("acs")
	env.scope = other.ID
	otherSP := env.spMetadata(t)
	otherACS := env.samlPath("acs")

	for _, tc := range []struct {
		name string
		idp  *samlTestIdP
		sp   *saml.EntityDescriptor // whom the assertion is addressed to
		acs  string                 // where it is posted
		want string
	}{
		// Correctly addressed and signed, but by a provider that has no business
		// at that endpoint: only the check after the signature can tell.
		{"dedicated provider at the shared ACS", dedicatedIdP, sharedSP, "/sso/saml/acs", ErrorCodeSAMLIdPNotFound},
		{"shared provider at a dedicated ACS", sharedIdP, scopedSP, scopedACS, ErrorCodeSAMLIdPNotFound},
		{"dedicated provider at another's ACS", dedicatedIdP, otherSP, otherACS, ErrorCodeSAMLIdPNotFound},
		// Replayed at an endpoint it was not addressed to.
		{"scoped response at the shared ACS", dedicatedIdP, scopedSP, "/sso/saml/acs", ErrorCodeValidationFailed},
		{"shared response at a dedicated ACS", sharedIdP, sharedSP, scopedACS, ErrorCodeValidationFailed},
		{"ACS of no provider", sharedIdP, sharedSP, "/sso/not-a-uuid/saml/acs", ErrorCodeSAMLIdPNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertACSRedirectError(t, env.form(t, tc.acs, tc.idp.idpInitiated(t, tc.sp, session)), tc.want)
		})
	}
	if n := env.users(t); n != 0 {
		t.Errorf("%d users created by refused assertions", n)
	}
	// The control: the same shared assertion is good where it belongs.
	userIDFromRedirect(t, env, env.form(t, "/sso/saml/acs", sharedIdP.idpInitiated(t, sharedSP, session)))
}

func TestSAMLDedicatedMetadataOnlyForDedicatedProviders(t *testing.T) {
	env := newSSOEnv(t)
	shared := env.createProvider(t, map[string]any{})
	for _, id := range []string{shared.ID, "7a1f0c1e-6d0e-4c55-9c1f-1f2f3f4f5f6f", "not-a-uuid"} {
		rec := env.do(t, http.MethodGet, "/sso/"+id+"/saml/metadata", nil, "")
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), ErrorCodeSSOProviderNotFound) {
			t.Errorf("metadata of %s = %d %s, want 404 %s", id, rec.Code, rec.Body.String(), ErrorCodeSSOProviderNotFound)
		}
	}
}

// dedicated_scope decides the EntityID the IdP was configured with, so it is
// fixed at creation — even sending the current value back is refused, as
// upstream.
func TestSAMLDedicatedScopeIsImmutable(t *testing.T) {
	env := newSSOEnv(t)
	provider := env.createProvider(t, map[string]any{"dedicated_scope": true})
	path, token := "/admin/sso/providers/"+provider.ID, env.serviceRoleToken(t)
	for _, v := range []bool{true, false} {
		rec := env.do(t, http.MethodPut, path, map[string]any{"dedicated_scope": v}, token)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), ErrorCodeValidationFailed) {
			t.Errorf("PUT dedicated_scope=%v = %d %s, want 400", v, rec.Code, rec.Body.String())
		}
	}
	// Any other update leaves it alone.
	updated := decodeInto[SSOProvider](t, env.do(t, http.MethodPut, path, map[string]any{"domains": []string{"a.test"}}, token), http.StatusOK)
	if !updated.HasDedicatedScope() {
		t.Error("an unrelated update dropped dedicated_scope")
	}
}

func TestSAMLCertificateHost(t *testing.T) {
	ctx := context.Background()
	cfg := ssoTestConfig(t)
	a := newAPI(Deps{Config: cfg})
	before, err := a.samlKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SAML.CertificateHost = "auth.example.com"
	after, err := a.samlKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := before.cert.Subject.CommonName; got != "SAML 2.0 Certificate for localhost" {
		t.Errorf("default CN = %q", got)
	}
	if got := after.cert.Subject.CommonName; got != "SAML 2.0 Certificate for auth.example.com" ||
		after.cert.DNSNames[0] != "_samlsp.auth.example.com" {
		t.Errorf("CN = %q, DNS = %v, want auth.example.com", got, after.cert.DNSNames)
	}
	// Only the certificate moves; the SP's URLs stay on SITE_URL.
	sp, err := a.newSAMLServiceProvider(ctx, nil, true, sharedSAMLScope)
	if err != nil {
		t.Fatal(err)
	}
	if got := sp.AcsURL.String(); got != ssoTestSiteURL+"/auth/v1/sso/saml/acs" {
		t.Errorf("ACS = %q", got)
	}

	for _, bad := range []string{"https://auth.example.com", "auth.example.com:443", "auth.example.com/path", "auth example.com"} {
		cfg.SAML.CertificateHost = bad
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "SAML_CERTIFICATE_HOST") {
			t.Errorf("Validate(%q) = %v, want an error", bad, err)
		}
	}
}
