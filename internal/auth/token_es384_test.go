package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/dilion-io/dilion/ports"
)

// newTestJWK384 mints an ES384 key and returns its JWK JSON plus the private
// key. overrides replaces members of the JWK ("" drops one).
func newTestJWK384(t *testing.T, kid, op string, overrides map[string]string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(v *big.Int) string { return base64.RawURLEncoding.EncodeToString(v.FillBytes(make([]byte, 48))) }
	m := map[string]any{"kty": "EC", "kid": kid, "crv": "P-384", "alg": "ES384", "key_ops": []string{op},
		"x": b64(key.X), "y": b64(key.Y), "d": b64(key.D)}
	for k, v := range overrides {
		if m[k] = v; v == "" {
			delete(m, k)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), key
}

func signRaw(t *testing.T, method jwt.SigningMethod, kid string, key any) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, jwt.MapClaims{"sub": "u1", "exp": time.Now().Add(time.Hour).Unix()})
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTokenES384RoundTrip(t *testing.T) {
	// The algorithm follows from the curve when the JWK names only one of them.
	for name, overrides := range map[string]map[string]string{
		"crv and alg": nil, "crv only": {"alg": ""}, "alg only": {"crv": ""},
	} {
		t.Run(name, func(t *testing.T) {
			raw, key := newTestJWK384(t, "k384", "sign", overrides)
			cfg := configWithKeys(t, "", raw)
			ts := mustTokenService(t, cfg)
			if ts.Algorithm() != AlgES384 {
				t.Fatalf("Algorithm() = %q, want ES384", ts.Algorithm())
			}
			token, err := ts.Sign(context.Background(), ports.Claims{Subject: "u1"})
			if err != nil {
				t.Fatal(err)
			}
			if alg, kid := peekHeader(token); alg != "ES384" || kid != "k384" {
				t.Errorf("header = %s/%s, want ES384/k384", alg, kid)
			}
			// An independent verifier accepts it, so it is ES384 and not merely
			// something this package can read back.
			if _, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
				jwt.WithValidMethods([]string{"ES384"})); err != nil {
				t.Errorf("independent verification: %v", err)
			}
			if _, err := ts.Verify(context.Background(), token); err != nil {
				t.Errorf("Verify: %v", err)
			}

			pub := ts.PublicJWKS()[0]
			if pub.Curve != "P-384" || pub.Algorithm != "ES384" || len(pub.X) != 64 || len(pub.Y) != 64 {
				t.Errorf("published key = %+v, want P-384 with 48 byte coordinates", pub)
			}
			_, body := jsonRequest(t, ts, cfg, "/.well-known/openid-configuration")
			if !strings.Contains(string(body), `"id_token_signing_alg_values_supported":["ES384"]`) {
				t.Errorf("discovery does not advertise ES384: %s", body)
			}
		})
	}
}

// Moving from ES256 to ES384 is an ordinary key rotation, and neither key ever
// verifies the other's algorithm.
func TestTokenES256ToES384Rotation(t *testing.T) {
	old, oldKey := newTestJWK(t, "old", "verify")
	fresh, freshKey := newTestJWK384(t, "new", "sign", nil)
	ts := mustTokenService(t, configWithKeys(t, string(testSecret()), old, fresh))

	if got, want := ts.validMethods(), []string{AlgES256, AlgES384, AlgHS256}; !slices.Equal(got, want) {
		t.Errorf("validMethods = %v, want %v", got, want)
	}
	for name, token := range map[string]string{
		"old kid":     signRaw(t, jwt.SigningMethodES256, "old", oldKey),
		"old, no kid": signRaw(t, jwt.SigningMethodES256, "", oldKey),
		"new kid":     signRaw(t, jwt.SigningMethodES384, "new", freshKey),
		"new, no kid": signRaw(t, jwt.SigningMethodES384, "", freshKey),
		"legacy":      signRaw(t, jwt.SigningMethodHS256, "", testSecret()),
	} {
		if _, err := ts.Verify(context.Background(), token); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	_, strangerKey := newTestJWK384(t, "x", "sign", nil)
	for name, token := range map[string]string{
		"kid of another algorithm": signRaw(t, jwt.SigningMethodES384, "old", freshKey),
		"foreign key":              signRaw(t, jwt.SigningMethodES384, "new", strangerKey),
		"foreign key, no kid":      signRaw(t, jwt.SigningMethodES384, "", strangerKey),
	} {
		if _, err := ts.Verify(context.Background(), token); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	// An ES384 token is refused where only ES256 is configured.
	only256 := mustTokenService(t, configWithKeys(t, "", func() string { s, _ := newTestJWK(t, "k", "sign"); return s }()))
	if _, err := only256.Verify(context.Background(), signRaw(t, jwt.SigningMethodES384, "", freshKey)); err == nil {
		t.Error("ES384 accepted by an ES256-only configuration")
	}
}

func TestES384RejectsMismatchedKeys(t *testing.T) {
	for name, overrides := range map[string]map[string]string{
		"ES256 on P-384":  {"alg": "ES256"},
		"ES384 on P-256":  {"crv": "P-256"},
		"P-521":           {"crv": "P-521", "alg": ""},
		"point off curve": {"x": "AQ"},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := newTestJWK384(t, "k", "sign", overrides)
			if _, err := NewTokenService(configWithKeys(t, "", raw)); err == nil {
				t.Error("accepted")
			}
		})
	}
}

// The OIDC ID token is signed like the access token.
func TestES384IDToken(t *testing.T) {
	raw, key := newTestJWK384(t, "k384", "sign", nil)
	cfg := configWithKeys(t, "", raw)
	a := newAPI(Deps{Config: cfg, Tokens: mustTokenService(t, cfg)})
	signed, err := a.signIDToken(context.Background(), idTokenParams{User: &User{ID: "u1"}, ClientID: "client", Scopes: []string{ScopeOpenID}})
	if err != nil {
		t.Fatal(err)
	}
	if alg, kid := peekHeader(signed); alg != "ES384" || kid != "k384" {
		t.Errorf("header = %s/%s, want ES384/k384", alg, kid)
	}
	if _, err := jwt.Parse(signed, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithValidMethods([]string{"ES384"}), jwt.WithAudience("client")); err != nil {
		t.Errorf("ID token: %v", err)
	}
	if code, _ := jsonRequest(t, mustTokenService(t, cfg), cfg, "/.well-known/jwks.json"); code != http.StatusOK {
		t.Errorf("jwks = %d", code)
	}
}
