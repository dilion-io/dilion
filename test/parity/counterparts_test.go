//go:build parity

// The parties the auth servers talk to in production — an OAuth provider, a
// mailbox, a SAML identity provider, a passkey device — faked in the test
// process. BOTH servers are pointed at the same fakes, so what a scenario
// compares is how each server treats the same answer.
//
// The OAuth provider and the mailbox are HTTP servers the containers call back
// into (host.docker.internal, see compose.parity.counterparts.yml). The other
// two only ever answer through the client, so they need no listener.
package parity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/go-webauthn/webauthn/protocol"

	"github.com/dilion-io/dilion/internal/webauthntest"
)

const (
	counterpartsAddr = ":9777" // the port both overlays' URLs carry
	// hookSecret is the send_email hook's signing key, the base64 part of the
	// v1,whsec_... secret in compose.parity.counterparts.yml.
	hookSecret = "cGFyaXR5LXNlbmQtZW1haWwtaG9vay1zZWNyZXQtMDE="
)

// counterparts is the HTTP half: a GitHub-compatible provider and a send_email
// hook receiver.
type counterparts struct {
	mu   sync.Mutex
	mail map[string][][]byte // "<side>:<address>" -> undelivered hook payloads
}

func startCounterparts(t *testing.T) *counterparts {
	t.Helper()
	c := &counterparts{mail: map[string][][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login/oauth/access_token", c.githubToken)
	mux.HandleFunc("GET /api/v3/user", c.githubUser)
	mux.HandleFunc("GET /api/v3/user/emails", c.githubEmails)
	mux.HandleFunc("POST /hook/{side}", func(w http.ResponseWriter, r *http.Request) {
		if err := c.receiveMail(r); err != nil {
			t.Errorf("send_email hook from %s: %v", r.PathValue("side"), err)
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	})
	l, err := net.Listen("tcp", counterpartsAddr)
	if err != nil {
		t.Fatalf("counterparts: %v", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return c
}

// ---- GitHub-compatible OAuth provider --------------------------------------

// githubAccount is who signs in at the provider. It IS the authorization code
// (and then the access token), encoded, so the fake keeps no state and each
// flow brings its own account.
type githubAccount struct {
	ID       int64  `json:"id"`
	Email    string `json:"email,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

func (a githubAccount) code() string {
	b, _ := json.Marshal(a)
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseGithubCode(code string) (a githubAccount, ok bool) {
	b, err := base64.RawURLEncoding.DecodeString(code)
	return a, err == nil && json.Unmarshal(b, &a) == nil && a.ID != 0
}

func (c *counterparts) githubToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	code := r.FormValue("code")
	if _, ok := parseGithubCode(code); !ok {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"bad_verification_code"}`)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"access_token": code, "token_type": "bearer", "scope": "user:email"})
}

func githubBearer(w http.ResponseWriter, r *http.Request) (githubAccount, bool) {
	_, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	a, ok := parseGithubCode(token)
	if !ok {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
	}
	w.Header().Set("Content-Type", "application/json")
	return a, ok
}

func (c *counterparts) githubUser(w http.ResponseWriter, r *http.Request) {
	if a, ok := githubBearer(w, r); ok {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": a.ID, "login": "octocat", "name": "Octo Cat", "email": a.Email,
			"avatar_url": "https://avatars.example.test/octocat.png",
		})
	}
}

func (c *counterparts) githubEmails(w http.ResponseWriter, r *http.Request) {
	if a, ok := githubBearer(w, r); ok {
		emails := []map[string]any{}
		if a.Email != "" {
			emails = append(emails, map[string]any{"email": a.Email, "primary": true, "verified": a.Verified})
		}
		_ = json.NewEncoder(w).Encode(emails)
	}
}

// ---- mailbox ---------------------------------------------------------------

// receiveMail files a send_email hook delivery, after checking its Standard
// Webhooks signature the way a real receiver would.
func (c *counterparts) receiveMail(r *http.Request) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(hookSecret)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s.%s.%s", r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), body)
	if want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)); r.Header.Get("webhook-signature") != want {
		return fmt.Errorf("signature = %q, want %q", r.Header.Get("webhook-signature"), want)
	}
	to := getPath(body, "user.email")
	if to == "" {
		return fmt.Errorf("no user.email in %s", truncate(body))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	box := r.PathValue("side") + ":" + to
	c.mail[box] = append(c.mail[box], body)
	return nil
}

// takeMail empties the address's mailbox. A server calls the hook before it
// answers the request that caused the mail, so there is nothing to wait for.
func (c *counterparts) takeMail(side, address string) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	box := side + ":" + address
	mails := c.mail[box]
	delete(c.mail, box)
	return mails
}

// ---- SAML identity provider ------------------------------------------------

// samlIdP is one identity provider. Its entity id is unique per run: a server
// refuses to register the same one twice.
type samlIdP struct {
	idp      *saml.IdentityProvider
	metadata string
}

func newSAMLIdP(t *testing.T, name string) *samlIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("idp key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("idp certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("idp certificate: %v", err)
	}
	host := fmt.Sprintf("%s-%s.example.test", name, runID)
	idp := &saml.IdentityProvider{
		Key: key, Certificate: cert,
		MetadataURL: url.URL{Scheme: "https", Host: host, Path: "/metadata"},
		SSOURL:      url.URL{Scheme: "https", Host: host, Path: "/sso"},
	}
	md, err := xml.Marshal(idp.Metadata())
	if err != nil {
		t.Fatalf("idp metadata: %v", err)
	}
	return &samlIdP{idp: idp, metadata: string(md)}
}

type serviceProvider struct{ md *saml.EntityDescriptor }

func (s serviceProvider) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return s.md, nil
}

// respond signs a Response for the SP described by spMetadata: an answer to the
// AuthnRequest in ssoURL, or an unsolicited (IdP-initiated) one when that is
// empty. It returns the two fields the IdP's form posts.
func (i *samlIdP) respond(t *testing.T, spMetadata, ssoURL, email string) (response, relayState string) {
	t.Helper()
	sp, err := samlsp.ParseMetadata([]byte(spMetadata))
	if err != nil {
		t.Fatalf("SP metadata: %v (%.200s)", err, spMetadata)
	}
	idp := *i.idp
	idp.ServiceProviderProvider = serviceProvider{sp}

	var req *saml.IdpAuthnRequest
	if ssoURL != "" {
		if req, err = saml.NewIdpAuthnRequest(&idp, httptest.NewRequest(http.MethodGet, ssoURL, nil)); err != nil {
			t.Fatalf("AuthnRequest: %v", err)
		}
		if err := req.Validate(); err != nil {
			t.Fatalf("the IdP refuses the AuthnRequest: %v", err)
		}
	} else {
		descriptor := &sp.SPSSODescriptors[0]
		req = &saml.IdpAuthnRequest{
			IDP: &idp, HTTPRequest: httptest.NewRequest(http.MethodGet, "/", nil), Now: saml.TimeNow(),
			ServiceProviderMetadata: sp, SPSSODescriptor: descriptor,
		}
		for n, acs := range descriptor.AssertionConsumerServices {
			if acs.Binding == saml.HTTPPostBinding {
				req.ACSEndpoint = &descriptor.AssertionConsumerServices[n]
			}
		}
	}
	now := saml.TimeNow()
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, &saml.Session{
		ID: "session", Index: "0", CreateTime: now, ExpireTime: now.Add(time.Hour),
		NameID: "subject-" + email, NameIDFormat: string(saml.PersistentNameIDFormat),
		UserEmail: email, UserCommonName: "Ann Example",
	}); err != nil {
		t.Fatalf("assertion: %v", err)
	}
	form, err := req.PostBinding()
	if err != nil {
		t.Fatalf("POST binding: %v", err)
	}
	return form.SAMLResponse, form.RelayState
}

// ---- passkey device --------------------------------------------------------

// The relying party of compose.parity.flags.yml.
const (
	passkeyRPID   = "localhost"
	passkeyOrigin = "http://localhost:3000"
)

// createPasskey answers the registration options in vars[opts] with a new
// credential, left in vars["credential"].
func createPasskey(origin string) func(*testing.T, *flowSide) {
	return func(t *testing.T, s *flowSide) {
		var options protocol.PublicKeyCredentialCreationOptions
		if err := json.Unmarshal([]byte(s.vars["options"]), &options); err != nil {
			t.Fatalf("%s registration options: %v", s.name, err)
		}
		if s.device == nil {
			s.device = webauthntest.New(passkeyRPID, passkeyOrigin)
		}
		s.device.Origin = origin
		s.vars["credential"] = string(s.device.Create(t, &options))
	}
}

// usePasskey answers the authentication options in vars["options"] with the
// device's credential number i.
func usePasskey(i int, signCount uint32) func(*testing.T, *flowSide) {
	return func(t *testing.T, s *flowSide) {
		var options protocol.PublicKeyCredentialRequestOptions
		if err := json.Unmarshal([]byte(s.vars["options"]), &options); err != nil {
			t.Fatalf("%s authentication options: %v", s.name, err)
		}
		device := *s.device
		device.Origin = passkeyOrigin
		device.Credentials = device.Credentials[i:]
		s.vars["credential"] = string(device.Assert(t, &options, signCount))
	}
}
