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

// urlsFor asks for each of them; one that cannot be built is "".
func urlsFor(t *testing.T, a *api, instance, host string) (out publishedURLs) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/v1/authorize", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r = r.WithContext(ports.ContextWithInstance(r.Context(), instance))
	rec := httptest.NewRecorder()
	a.siteMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		link, _ := a.actionLink(r, mailSignup, "tok", "signup", "")
		out.link, _, _ = strings.Cut(link, "?")
		out.hook = a.hookSiteURL(r)
		out.callback = a.externalCallbackURL(r)
		out.issuer, _ = a.issuer(r.Context(), nil)
		if saml, err := samlSPBaseURL(a.site(r.Context()), sharedSAMLScope); err == nil {
			out.saml = saml.String()
		}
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

	for name, tc := range map[string]struct {
		url, host string
		want      publishedURLs
	}{
		"set":                              {"https://auth.example/auth/v1", host, underAPI("https://auth.example/auth/v1")},
		"trailing slash":                   {"https://auth.example/auth/v1/", host, underAPI("https://auth.example/auth/v1")},
		"API at the root":                  {"https://auth.example", host, underAPI("https://auth.example")},
		"the site's host is not the API's": {"https://auth.example/auth/v1", "app.example", underAPI("https://auth.example/auth/v1")},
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
	// SITE_URL never stands in, and only the callback can follow the request.
	none := publishedURLs{callback: "https://" + host + "/auth/v1/callback"}
	for _, tc := range []struct {
		name     string
		api      *api
		instance string
		want     publishedURLs
	}{
		{"default", withSource, ports.DefaultInstanceID, underAPI(server)},
		{"instance with only a site", withSource, "site-only", none},
		{"instance with its own API address", withSource, "own-api", underAPI("https://api.b.example/auth/v1")},
		{"instance with only an API address", withSource, "api-only", underAPI("https://api.c.example/auth/v1")},
		{"instance without settings", withSource, "unknown", none},
		{"default without a source", withoutSource, ports.DefaultInstanceID, underAPI(server)},
		{"instance without a source", withoutSource, "tenant", none},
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
		{"no configuration at all", nil, DefaultAPIExternalURL},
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

// SITE_URL used to stand in for the address of the API. A deployment that relied
// on it must learn that at boot, not from the links in its users' mail.
func TestAPIExternalURLRequiredWithSiteURL(t *testing.T) {
	t.Setenv("DILION_AUTH_SITE_URL", "https://app.example/")
	_, err := LoadConfig()
	if err == nil || !strings.Contains(err.Error(), "API_EXTERNAL_URL") || !strings.Contains(err.Error(), "https://app.example/auth/v1") {
		t.Fatalf("err = %v, want one naming the variable and the value used so far", err)
	}
	t.Setenv("DILION_AUTH_API_EXTERNAL_URL", "https://app.example/auth/v1")
	if _, err := LoadConfig(); err != nil {
		t.Fatal(err)
	}
}
