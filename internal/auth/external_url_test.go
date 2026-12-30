package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dilion-io/dilion/ports"
)

// publishedURLs is every address of its own API the server hands out.
type publishedURLs struct {
	link, hook, callback, issuer, saml string
}

func urlsFor(t *testing.T, a *api, instance, host string) (out publishedURLs) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/v1/authorize", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r = r.WithContext(ports.ContextWithInstance(r.Context(), instance))
	rec := httptest.NewRecorder()
	a.siteMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		link, err := a.actionLink(r, mailSignup, "tok", "signup", "")
		if err != nil {
			t.Fatal(err)
		}
		saml, err := samlSPBaseURL(a.site(r.Context()), sharedSAMLScope)
		if err != nil {
			t.Fatal(err)
		}
		link, _, _ = strings.Cut(link, "?")
		out = publishedURLs{link, a.hookSiteURL(r), a.externalCallbackURL(r), issuerURL(a.site(r.Context()), nil), saml.String()}
	})).ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", instance, rec.Code, rec.Body.String())
	}
	return out
}

func underAPI(base string) publishedURLs {
	return publishedURLs{base + "/verify", base, base + "/callback", base, base + "/sso/"}
}

func TestAPIExternalURL(t *testing.T) {
	const site, host = "https://app.example", "api.internal"
	unset := publishedURLs{site + "/auth/v1/verify", site, "https://" + host + "/auth/v1/callback", site + "/auth/v1", site + "/auth/v1/sso/"}

	for name, tc := range map[string]struct {
		url, host string
		want      publishedURLs
	}{
		"unset changes nothing": {"", host, unset},
		"set":                   {"https://auth.example/auth/v1", host, underAPI("https://auth.example/auth/v1")},
		"trailing slash":        {"https://auth.example/auth/v1/", host, underAPI("https://auth.example/auth/v1")},
		"API at the root":       {"https://auth.example", host, underAPI("https://auth.example")},
		"the site's host is no longer one of the API's": {"https://auth.example/auth/v1", "app.example", underAPI("https://auth.example/auth/v1")},
		// As upstream, only mail follows MAILER_EXTERNAL_HOSTS.
		"an external host": {"https://auth.example/auth/v1", "alt.example", publishedURLs{
			"https://alt.example/auth/v1/verify", "https://alt.example/auth/v1", "https://auth.example/auth/v1/callback",
			"https://auth.example/auth/v1", "https://auth.example/auth/v1/sso/"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			cfg.SiteURL, cfg.APIExternalURL = site, tc.url
			cfg.Mailer.ExternalHosts = []string{"alt.example"}
			if got := urlsFor(t, newSecurityTestAPI(t, cfg), ports.DefaultInstanceID, tc.host); got != tc.want {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}

	// A configured mail path is resolved against the host, as upstream.
	cfg := testConfig()
	cfg.APIExternalURL = "https://auth.example"
	cfg.Mailer.URLPaths.Confirmation = "/auth/v1/verify"
	if got := urlsFor(t, newSecurityTestAPI(t, cfg), ports.DefaultInstanceID, host).link; got != "https://auth.example/auth/v1/verify" {
		t.Errorf("link with a configured path = %q", got)
	}
}

// The server's API_EXTERNAL_URL is one address, and the embedder tells instances
// apart by request: another instance's callback or email link on it would land in
// the wrong database.
func TestAPIExternalURLPerInstance(t *testing.T) {
	const server = "https://server.example/auth/v1"
	settings := map[string]*ports.AuthSettings{
		"site-only": {SiteURL: "https://a.example"},
		"own-api":   {SiteURL: "https://b.example", APIExternalURL: "https://api.b.example/auth/v1/"},
		"api-only":  {APIExternalURL: "https://api.c.example/auth/v1"},
	}
	cfg := testConfig()
	cfg.SiteURL, cfg.APIExternalURL = "https://app.example", server
	withSource := newSecurityTestAPI(t, cfg)
	withSource.siteSource = func(_ context.Context, id string) (*ports.AuthSettings, error) { return settings[id], nil }
	withoutSource := newSecurityTestAPI(t, cfg)

	const host = "tenant.example"
	onSite := func(site string) publishedURLs {
		return publishedURLs{site + "/auth/v1/verify", site, "https://" + host + "/auth/v1/callback", site + "/auth/v1", site + "/auth/v1/sso/"}
	}
	for _, tc := range []struct {
		name     string
		api      *api
		instance string
		want     publishedURLs
	}{
		{"default", withSource, ports.DefaultInstanceID, underAPI(server)},
		{"instance with its own site", withSource, "site-only", onSite("https://a.example")},
		{"instance with its own API address", withSource, "own-api", underAPI("https://api.b.example/auth/v1")},
		{"instance with only an API address", withSource, "api-only", underAPI("https://api.c.example/auth/v1")},
		{"instance without settings", withSource, "unknown", onSite("https://app.example")},
		{"default without a source", withoutSource, ports.DefaultInstanceID, underAPI(server)},
		{"instance without a source", withoutSource, "tenant", onSite("https://app.example")},
	} {
		if got := urlsFor(t, tc.api, tc.instance, host); got != tc.want {
			t.Errorf("%s:\ngot  %+v\nwant %+v", tc.name, got, tc.want)
		}
	}

	// The resolved settings are cached; a changed address must still show.
	settings["own-api"].APIExternalURL = "https://moved.example/auth/v1"
	if got := urlsFor(t, withSource, "own-api", host); got != underAPI("https://moved.example/auth/v1") {
		t.Errorf("after a change: %+v", got)
	}
	if cfg.APIExternalURL != server {
		t.Errorf("the server configuration changed to %q", cfg.APIExternalURL)
	}
}

func TestAPIExternalURLConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"upstream's documented name", map[string]string{"API_EXTERNAL_URL": "https://a.example/auth/v1"}, "https://a.example/auth/v1"},
		{"gotrue prefix wins over it", map[string]string{"API_EXTERNAL_URL": "https://a.example", "GOTRUE_API_EXTERNAL_URL": "https://b.example"}, "https://b.example"},
		{"dilion prefix wins over both", map[string]string{"API_EXTERNAL_URL": "https://a.example", "GOTRUE_API_EXTERNAL_URL": "https://b.example", "DILION_AUTH_API_EXTERNAL_URL": "https://c.example"}, "https://c.example"},
		{"an empty value turns it off", map[string]string{"API_EXTERNAL_URL": "https://a.example", "DILION_AUTH_API_EXTERNAL_URL": ""}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.APIExternalURL != tc.want {
				t.Errorf("APIExternalURL = %q, want %q", cfg.APIExternalURL, tc.want)
			}
		})
	}
	for _, bad := range []string{"auth.example/auth/v1", "/auth/v1", "ftp://auth.example", "https://auth.example/auth/v1?x=1", "https://u:p@auth.example"} {
		t.Setenv("DILION_AUTH_API_EXTERNAL_URL", bad)
		if _, err := LoadConfig(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
