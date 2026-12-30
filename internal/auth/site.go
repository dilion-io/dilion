package auth

// Per-instance site settings: SiteURL, URIAllowList and APIExternalURL.
//
// Config is one value shared by every instance a mount serves. The fields that
// name an instance's addresses — where its users are sent back to, which other
// addresses may be, and where its own API answers — cannot be shared by a
// platform that serves one workspace per instance, so Deps.Settings
// (ports.AuthSettingsSource) supplies them per instance. siteMiddleware
// resolves them once per request and every read goes through a.site(ctx), which
// returns Config with those fields replaced — or Config itself when the instance
// has none.
//
// The server's APIExternalURL is never handed down to another instance. The
// embedder tells instances apart by request, usually by host, so a callback or an
// email link on the server's one address would reach the wrong database.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dilion-io/dilion/ports"
)

type siteCtxKey struct{}

// siteEntry caches one instance's resolved Config with the settings it was
// built from, so a change in what the source returns rebuilds it.
type siteEntry struct {
	settings ports.AuthSettings
	cfg      *Config
}

// siteMiddleware resolves the request's instance settings before any handler
// runs, so a failing source fails the request up front instead of halfway
// through building an email or a redirect.
func (a *api) siteMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.siteSource == nil {
			next.ServeHTTP(w, r)
			return
		}
		cfg, err := a.resolveSite(r.Context())
		if err != nil {
			a.writeError(r, w, internalServerError("Error loading instance auth settings").withInternal(err))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), siteCtxKey{}, cfg)))
	})
}

// site is the configuration whose SiteURL, URIAllowList and APIExternalURL
// apply to the request's instance. Only those fields differ from a.cfg.
func (a *api) site(ctx context.Context) *Config {
	if cfg, ok := ctx.Value(siteCtxKey{}).(*Config); ok {
		return cfg
	}
	return a.serverSite(ports.InstanceFromContext(ctx))
}

// serverSite is what an instance gets from the server's own configuration.
func (a *api) serverSite(instanceID string) *Config {
	if instanceID == ports.DefaultInstanceID {
		return a.cfg
	}
	out := *a.cfg
	out.APIExternalURL = ""
	return &out
}

func (a *api) resolveSite(ctx context.Context) (*Config, error) {
	instanceID := ports.InstanceFromContext(ctx)
	s, err := a.siteSource(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return a.serverSite(instanceID), nil
	}
	if v, ok := a.siteCache.Load(instanceID); ok {
		e := v.(siteEntry)
		if e.settings.SiteURL == s.SiteURL && e.settings.APIExternalURL == s.APIExternalURL && slices.Equal(e.settings.URIAllowList, s.URIAllowList) &&
			(e.settings.URIAllowList == nil) == (s.URIAllowList == nil) {
			return e.cfg, nil
		}
	}
	cfg, err := a.serverSite(instanceID).withSite(*s)
	if err != nil {
		return nil, fmt.Errorf("instance %q: %w", instanceID, err)
	}
	a.siteCache.Store(instanceID, siteEntry{
		settings: ports.AuthSettings{SiteURL: s.SiteURL, URIAllowList: slices.Clone(s.URIAllowList), APIExternalURL: s.APIExternalURL},
		cfg:      cfg,
	})
	return cfg, nil
}

// withSite returns a copy of c with s applied. The copy shares everything
// else with c, which is read-only.
func (c *Config) withSite(s ports.AuthSettings) (*Config, error) {
	out := *c
	if s.SiteURL != "" {
		u, err := url.Parse(s.SiteURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("auth: SiteURL %q is not an absolute URL", s.SiteURL)
		}
		out.SiteURL = s.SiteURL
	}
	if s.APIExternalURL != "" {
		var err error
		if out.APIExternalURL, err = parseAPIExternalURL(s.APIExternalURL); err != nil {
			return nil, err
		}
	}
	if s.URIAllowList != nil {
		out.URIAllowList = slices.Clone(s.URIAllowList)
		// compile appends to allowGlobs[:0]; left shared, it would overwrite
		// the server's own matchers.
		out.allowGlobs = nil
		if err := out.compile(); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// parseAPIExternalURL checks an APIExternalURL and drops its trailing slash:
// paths are appended to it, by this server and by send_email hook receivers.
func parseAPIExternalURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.ContainsAny(raw, "?#") {
		return "", fmt.Errorf("auth: API_EXTERNAL_URL %q is not an absolute http(s) URL without a query", raw)
	}
	return raw, nil
}

// apiURL is the address this API is published at for the request's instance,
// without a trailing slash. Only an instance other than the default can lack one.
func (a *api) apiURL(ctx context.Context) (string, error) {
	if u := a.site(ctx).APIExternalURL; u != "" {
		return u, nil
	}
	return "", internalServerError("The public address of this API is not configured").withInternal(
		fmt.Errorf("instance %q has no APIExternalURL; return one from WithAuthSettingsSource", ports.InstanceFromContext(ctx)))
}
