# Provenance of `openapi.yaml`

| | |
|---|---|
| Source URL | https://raw.githubusercontent.com/supabase/auth/master/openapi.yaml |
| Upstream commit | [`de07a71a7245e11076c5cc385afd6cd55b71ef76`](https://github.com/supabase/auth/commit/de07a71a7245e11076c5cc385afd6cd55b71ef76) — "fix(mfa): prevent lockout removing last factor after recovery sign-in", authored 2026-12-02. The file is identical at tag `v2.201.0`, the parity baseline |
| Commit lookup | `curl -s 'https://api.github.com/repos/supabase/auth/commits?path=openapi.yaml&per_page=1'` |
| Fetched | 2026-12-30 |
| sha256 | `63e0ca169e6ff16d69aee562e9b688253d2fa48abadc17164dd847fb576cb1e4` |
| Size | 155969 bytes, 4371 lines |

The file is vendored **verbatim** — byte-for-byte as served. Do not edit it.
`make upstream-spec-check` diffs it against upstream master and is the signal
to review upstream changes; editing it locally would silence that signal.

## Surface

46 paths, 64 operations, 17 named schemas under `components.schemas`:

```
AccessTokenResponseSchema     IdentitySchema                 SAMLAttributeMappingSchema
CredentialCreationOptions     MFAFactorSchema                SSOProviderSchema
CredentialRequestOptions      MFARecoveryCodesSchema         TOTPPhoneChallengeResponse
CustomOAuthProviderSchema     MFARecoveryCodesStatusSchema   UserSchema
ErrorSchema                   OAuthClientSchema              WebAuthnChallengeResponse
GoTrueSecurity                PublicKeyCredentialDescriptor
```

For comparison, Dilion implements 75 operations; the passkeys routes have no
entry in this document at all.

## Known spec bugs

One construct makes the document fail to load in kin-openapi, and is worked
around in-memory by `gen.go` (never by editing this file):

- `WebAuthnChallengeResponse.webauthn` carries a `discriminator` on a `oneOf`
  of inline (non-`$ref`) alternatives with no `mapping`.

`gen.go` also still handles a *response* `$ref` where a *schema* is required.
Upstream has fixed its only occurrences (`GET /user` 401 and 403), so that fixup
now matches nothing.

Further semantic bugs — properties the document declares that upstream's own Go
code never emits, and properties it omits that upstream does emit — are
catalogued as `knownSpecGaps` in `internal/auth/upstream_conformance_test.go`.

## Regenerating

```sh
make upstream-spec-sync    # re-fetch + regenerate + refresh this file's hash by hand
go generate ./internal/auth/upstreamspec/   # regenerate types.gen.go only
```

`go generate` is idempotent: running it twice produces a byte-identical
`types.gen.go`.
