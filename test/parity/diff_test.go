//go:build parity

package parity

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
)

func unsignedToken(claims string) string {
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

func paths(diffs []Diff) []string {
	var out []string
	for _, d := range diffs {
		out = append(out, d.Path)
	}
	return out
}

func assertPaths(t *testing.T, got []Diff, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("diffs = %v, want paths %v", got, want)
	}
	for i := range want {
		if got[i].Path != want[i] {
			t.Errorf("diffs = %v, want paths %v", paths(got), want)
		}
	}
}

func TestDiffRedirect(t *testing.T) {
	session := func(method string) string {
		return "http://app/done#token_type=bearer&access_token=" + url.QueryEscape(unsignedToken(`{"role":"authenticated","amr":[{"method":"`+method+`","timestamp":1}]}`))
	}
	const longA, longB = "6f1c1f0e-3a34-4b38-9d3a-1a7a3f1d2c4b", "0b8f5a52-7a0e-4f7e-8f55-77d1f7a5b9e1"
	for name, tc := range map[string]struct {
		dilion, upstream string
		want             []string
	}{
		"mount prefix":             {"http://api/auth/v1/verify", "http://api/verify", nil},
		"minted code":              {"http://app/?code=a", "http://app/?code=b", nil},
		"minted state":             {"http://idp/?state=" + longA, "http://idp/?state=" + longB, nil},
		"client state is compared": {"http://app/?state=abc", "http://app/?state=xyz", []string{"Location.query.state"}},
		"missing code":             {"http://app/", "http://app/?code=b", []string{"Location.query.code(presence)"}},
		"error description":        {"http://app/?error_description=a", "http://app/?error_description=b", []string{"Location.query.error_description"}},
		"same session":             {session("oauth"), session("oauth"), nil},
		"session of another kind":  {session("otp"), session("oauth"), []string{"amr[0].method"}},
	} {
		t.Run(name, func(t *testing.T) { assertPaths(t, DiffRedirect("Location", tc.dilion, tc.upstream), tc.want...) })
	}
}

// An allowance for one member must not hide a difference in its neighbours.
func TestDeviationKeysNarrowTheEntry(t *testing.T) {
	devs, err := LoadDeviations(relToThisFile("deviations.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op    string
		diff  Diff
		known bool
	}{
		{"authSamlAcs", Diff{Kind: "jwt-claim", Path: "amr[0].provider"}, false},
		{"authToken", Diff{Kind: "jwt-claim", Path: "amr[0].method"}, false},
		{"authGetUser", Diff{Kind: "body", Path: "user_metadata.sub"}, true},
		{"authGetUser", Diff{Kind: "body", Path: "user_metadata.full_name"}, false},
		{"authExternalCallbackGet", Diff{Kind: "redirect", Path: "Location.fragment.error(presence)"}, true},
		{"authExternalCallbackGet", Diff{Kind: "redirect", Path: "Location.fragment.access_token(presence)"}, false},
		{"authExternalCallbackGet", Diff{Kind: "redirect", Path: "Location.query.error(presence)"}, false},
		{mailOp, Diff{Kind: "body", Path: "email_data.email_action_type"}, false},
		{mailOp, Diff{Kind: "body", Path: "email_data.token_hash"}, false},
	} {
		if dev := Match(devs, tc.op, tc.diff); (dev != nil) != tc.known {
			t.Errorf("Match(%s, %s) = %v, want known=%v", tc.op, tc.diff.Path, dev, tc.known)
		}
	}
}

func TestSucceeded(t *testing.T) {
	for _, tc := range []struct {
		status   int
		location string
		want     bool
	}{
		{200, "", true},
		{302, "http://app/?code=x", true},
		{303, "http://app/#access_token=x", true},
		{303, "http://app/?error=access_denied", false},
		{303, "http://app/#error=access_denied", false},
		{302, "", false},
		{404, "http://app/", false},
	} {
		if got := succeeded(tc.status, http.Header{"Location": {tc.location}}); got != tc.want {
			t.Errorf("succeeded(%d, %q) = %v, want %v", tc.status, tc.location, got, tc.want)
		}
	}
}
