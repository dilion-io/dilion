package auth

// One-time tokens: the storage layer behind every email flow (signup
// confirmation, magic link, recovery, invite, email change, reauthentication).
//
// # Upstream parity
//
// This file reproduces github.com/supabase/auth/internal/models/one_time_token.go
// and the token primitives of internal/crypto:
//
//   - the token a user sees is an OTP: `Mailer.OTPLength` characters,
//     zero-padded, drawn from crypto/rand (crypto.GenerateOtp);
//   - what is STORED is never the OTP but a hash of it, and that hash is also
//     what the emailed link carries as its `token` / `token_hash` parameter.
//     Upstream stores `sha224_hex(emailOrPhone + otp)` (crypto.GenerateTokenHash);
//     Dilion leads it with a random salt, `salt + sha224_hex(salt + emailOrPhone
//     + otp)` (newTokenHash). Unsalted, the link value is a function of a
//     six-digit code and a known address, so anyone could compute every
//     candidate link and try them at /verify {token_hash} without ever hitting
//     the per-account limit on typed codes. A typed OTP recomputes the hash
//     with the salt read from the stored value (tokenHashMatches);
//   - a PKCE flow prefixes the stored hash with "pkce_" (api/pkce.go
//     addFlowPrefixToToken) so /verify can tell the two flows apart from the
//     token alone.
//
// # Dual write
//
// Upstream master still dual-writes: the hash goes BOTH into the legacy
// auth.users column (confirmation_token, recovery_token,
// email_change_token_current/new, reauthentication_token) AND into
// auth.one_time_tokens. Dilion does the same, deliberately:
//
//   - POST /verify with {email, token} resolves the user by email and compares
//     against the legacy column (upstream verifyUserAndToken), so the columns
//     are not vestigial;
//   - POST/GET /verify with a token_hash resolves through one_time_tokens,
//     whose hash index makes the lookup a single equality probe.
//
// # Schema notes (migrations/0110_auth_one_time_tokens.sql)
//
//   - UNIQUE (user_id, token_type): at most ONE live token per type per user.
//     Issuing is therefore an UPSERT on that key, which is also how upstream
//     behaves (CreateOneTimeToken deletes then inserts).
//   - created_at / updated_at are `timestamp WITHOUT time zone` — the only
//     auth.* table where that is true. Every value written here is a UTC
//     instant and every value read back is re-stamped as UTC (see utcNaive),
//     so a server running in a non-UTC zone cannot skew OTP expiry.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
)

// One-time token types. The strings are the labels of the
// auth.one_time_token_type enum and of upstream's OneTimeTokenType.String().
const (
	tokenTypeConfirmation       = "confirmation_token"
	tokenTypeReauthentication   = "reauthentication_token"
	tokenTypeRecovery           = "recovery_token"
	tokenTypeEmailChangeNew     = "email_change_token_new"
	tokenTypeEmailChangeCurrent = "email_change_token_current"
	tokenTypePhoneChange        = "phone_change_token"
)

// pkcePrefix marks a stored token hash as belonging to a PKCE flow
// (upstream api.PKCEPrefix).
const pkcePrefix = "pkce_"

// oneTimeToken is one auth.one_time_tokens row.
type oneTimeToken struct {
	ID        string
	UserID    string
	TokenType string
	TokenHash string
	RelatesTo string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ---- token primitives ------------------------------------------------------

// newOTP mints a one-time code of `length` characters from the configured
// character set.
func (a *api) newOTP(length int) (string, error) {
	return generateOTP(length, a.cfg.OTPCharacterSet)
}

// generateOTP returns a uniformly random string of exactly `length` characters
// drawn from characterSet. It is upstream's crypto.GenerateOtp.
//
// One number is drawn below size^length and written in base `size`, rather than
// one random byte per character: that is uniform for any set size, where a byte
// modulo the size is not.
func generateOTP(length int, characterSet string) (string, error) {
	if length < MinOTPLength || length > MaxOTPLength {
		length = DefaultOTPLength
	}
	characters := []rune(characterSet)
	if len(characters) == 0 {
		characters = []rune(DefaultOTPCharacterSet)
	}
	size := big.NewInt(int64(len(characters)))
	n, err := rand.Int(rand.Reader, new(big.Int).Exp(size, big.NewInt(int64(length)), nil))
	if err != nil {
		return "", err
	}
	otp, digit := make([]rune, length), new(big.Int)
	for i := length - 1; i >= 0; i-- {
		n.DivMod(n, size, digit)
		otp[i] = characters[digit.Int64()]
	}
	return string(otp), nil
}

// generateTokenHash is upstream's crypto.GenerateTokenHash: the lowercase hex
// SHA-224 of the recipient (email or phone) concatenated with the OTP.
//
// The recipient is part of the pre-image on purpose: it binds a token to the
// address it was mailed to, so a token harvested for one address cannot be
// replayed against another.
func generateTokenHash(emailOrPhone, otp string) string {
	return fmt.Sprintf("%x", sha256.Sum224([]byte(emailOrPhone+otp)))
}

// tokenSaltHexLen is the length of the hex salt that leads a stored token hash.
const tokenSaltHexLen = 32

// newTokenHash returns what is stored for a fresh one-time token, and mailed
// as its link: 128 random bits of salt, hex, followed by
// sha224_hex(salt + recipient + otp). The salt makes the link value
// unguessable; the recipient still binds the token to its address.
func newTokenHash(recipient, otp string) (string, error) {
	var b [tokenSaltHexLen / 2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	salt := hex.EncodeToString(b[:])
	return salt + generateTokenHash(salt+recipient, otp), nil
}

// tokenHashMatches reports whether otp, sent to recipient, is the token stored
// as stored, which may carry the PKCE prefix. A bare upstream-style hash, as
// written before tokens were salted, still matches.
func tokenHashMatches(stored, recipient, otp string) bool {
	h := strings.TrimPrefix(stored, pkcePrefix)
	var want string
	switch len(h) {
	case tokenSaltHexLen + 2*sha256.Size224:
		want = h[:tokenSaltHexLen] + generateTokenHash(h[:tokenSaltHexLen]+recipient, otp)
	case 2 * sha256.Size224:
		want = generateTokenHash(recipient, otp)
	default:
		return false
	}
	return subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1
}

// addFlowPrefix stamps a token hash with the flow it belongs to. Only the PKCE
// flow carries a prefix; the implicit flow stores the bare hash.
func addFlowPrefix(hash string, pkce bool) string {
	if pkce {
		return pkcePrefix + hash
	}
	return hash
}

// isPKCEToken reports whether a token value came out of a PKCE flow.
func isPKCEToken(token string) bool { return strings.HasPrefix(token, pkcePrefix) }

// utcNaive normalizes a `timestamp without time zone` value read from Postgres:
// pgx hands it back with a zero offset but no location, and every writer in this
// package stores UTC, so re-stamping it as UTC is lossless and makes arithmetic
// against a.now() correct.
func utcNaive(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

// ---- storage ---------------------------------------------------------------

// issueOneTimeToken writes (or replaces) the user's live token of this type.
//
// It is an UPSERT on the UNIQUE (user_id, token_type) index, which is exactly
// upstream's "clear then create" with one statement instead of two: requesting a
// second magic link invalidates the first, and there is never more than one live
// token of a kind per user.
func issueOneTimeToken(ctx context.Context, q querier, userID, relatesTo, tokenHash, tokenType string, now time.Time) error {
	_, err := q.Exec(ctx, `
		insert into auth.one_time_tokens (id, user_id, token_type, token_hash, relates_to, created_at, updated_at)
		values ($1::uuid, $2::uuid, $3::auth.one_time_token_type, $4, lower($5), $6, $6)
		on conflict (user_id, token_type) do update set
			token_hash = excluded.token_hash,
			relates_to = excluded.relates_to,
			updated_at = excluded.updated_at`,
		uuid.NewString(), userID, tokenType, tokenHash, relatesTo, now.UTC())
	return err
}

const oneTimeTokenColumns = `id::text, user_id::text, token_type::text, token_hash, relates_to, created_at, updated_at`

// findOneTimeToken looks a token up by its hash, restricted to the given types.
//
// The lookup is a strict equality probe on token_hash, which is what the HASH
// index on that column supports (a hash index answers `=` and nothing else).
// Upstream accepts at most two types per lookup; this signature accepts any
// number because the SQL costs the same.
func findOneTimeToken(ctx context.Context, q querier, tokenHash string, tokenTypes ...string) (*oneTimeToken, error) {
	var t oneTimeToken
	err := q.QueryRow(ctx, `
		select `+oneTimeTokenColumns+`
		from auth.one_time_tokens
		where token_hash = $1 and token_type::text = any($2::text[])
		limit 1`, tokenHash, tokenTypes).
		Scan(&t.ID, &t.UserID, &t.TokenType, &t.TokenHash, &t.RelatesTo, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	t.CreatedAt = utcNaive(t.CreatedAt)
	t.UpdatedAt = utcNaive(t.UpdatedAt)
	return &t, nil
}

// findOneTimeTokenAnyFlow resolves a token hash that may or may not carry the
// PKCE prefix. GET /verify hands over the value verbatim from the email link
// (prefixed for PKCE); POST /verify with {email, token} computes the bare hash.
// Trying both keeps one code path for the two.
func findOneTimeTokenAnyFlow(ctx context.Context, q querier, tokenHash string, tokenTypes ...string) (*oneTimeToken, error) {
	t, err := findOneTimeToken(ctx, q, tokenHash, tokenTypes...)
	if err == nil || !isNoRows(err) {
		return t, err
	}
	if isPKCEToken(tokenHash) {
		return nil, err
	}
	return findOneTimeToken(ctx, q, pkcePrefix+tokenHash, tokenTypes...)
}

// clearOneTimeToken drops one live token of a user.
func clearOneTimeToken(ctx context.Context, q querier, userID, tokenType string) error {
	_, err := q.Exec(ctx,
		`delete from auth.one_time_tokens where user_id = $1::uuid and token_type::text = $2`, userID, tokenType)
	return err
}

// clearAllOneTimeTokens drops every live token of a user. Upstream calls this
// whenever a token is successfully consumed (models.User.Confirm / Recover /
// ConfirmEmailChange / ConfirmReauthentication): confirming an address retires
// every pending link on the account, not just the one that was clicked.
func clearAllOneTimeTokens(ctx context.Context, q querier, userID string) error {
	_, err := q.Exec(ctx, `delete from auth.one_time_tokens where user_id = $1::uuid`, userID)
	return err
}

// clearPendingTokens retires every outstanding confirmation, recovery,
// email-change, phone-change and reauthentication token of a user, in BOTH
// places a token lives: the auth.one_time_tokens row that a {token_hash} link is
// looked up in, and the auth.users column that a typed {email, token} OTP is
// compared against. Clearing only one leaves the other redeemable.
//
// It is what upstream's models.User.UpdatePassword does: a new password may mean the account was compromised, so a link mailed before the
// change must not sign anyone in after it. A pending address change keeps its
// target (`new_email`) but can no longer be confirmed. Use
// clearPendingTokensAndChanges when the target is untrusted too.
func clearPendingTokens(ctx context.Context, q querier, userID string, now time.Time) error {
	return clearPendingTokenColumns(ctx, q, userID, now, map[string]any{})
}

// clearPendingTokensAndChanges is upstream's models.User.ClearAllPendingTokens:
// clearPendingTokens that also abandons a half-finished email or phone change.
// It runs when the account's own address was replaced by someone other than the
// holder of the old one — an administrator, or an identity unlink — because
// everything still in flight was sent to, or requested from, the old address.
func clearPendingTokensAndChanges(ctx context.Context, q querier, userID string, now time.Time) error {
	return clearPendingTokenColumns(ctx, q, userID, now, map[string]any{
		"email_change":                "",
		"email_change_confirm_status": zeroConfirmation,
		"phone_change":                "",
	})
}

func clearPendingTokenColumns(ctx context.Context, q querier, userID string, now time.Time, set map[string]any) error {
	for _, col := range []string{
		"confirmation_token", "recovery_token", "email_change_token_current",
		"email_change_token_new", "phone_change_token", "reauthentication_token",
	} {
		set[col] = ""
	}
	// The sent_at stamps go with the tokens they date, as upstream: a stamp
	// without a token would only delay the next, legitimate mail.
	for _, col := range []string{
		"confirmation_sent_at", "recovery_sent_at", "email_change_sent_at",
		"phone_change_sent_at", "reauthentication_sent_at",
	} {
		set[col] = nil
	}
	if _, err := updateUserFields(ctx, q, userID, now, set); err != nil {
		return err
	}
	return clearAllOneTimeTokens(ctx, q, userID)
}

// clearUnconfirmedPassword is upstream's models.User.ClearUnconfirmedPassword:
// it drops a password set before the account's email was confirmed, because
// whoever set it may not own the address. Without it an attacker signs up with
// the victim's address, waits for the victim to confirm the account through a
// magic link or a recovery mail, and then signs in with the password they chose.
//
// Dilion stores a second kind of password, the OPAQUE record, which a signup can
// create with encrypted_password NULL. The database trigger that drops the
// record fires only when encrypted_password CHANGES (migration 0117), so it is
// deleted here explicitly.
//
// The condition is evaluated by the database, not on a user read earlier: an
// account confirmed in the meantime keeps its password. Reports whether
// anything was removed.
func clearUnconfirmedPassword(ctx context.Context, q querier, userID string, now time.Time) (bool, error) {
	opaque, err := q.Exec(ctx, `
		delete from dilion_auth.opaque_credentials c using auth.users u
		where c.user_id = $1::uuid and u.id = c.user_id and u.email_confirmed_at is null`, userID)
	if err != nil {
		return false, err
	}
	password, err := q.Exec(ctx, `
		update auth.users set encrypted_password = null, updated_at = $2
		where id = $1::uuid and email_confirmed_at is null and coalesce(encrypted_password, '') <> ''`, userID, now)
	if err != nil {
		return false, err
	}
	return opaque.RowsAffected()+password.RowsAffected() > 0, nil
}

// ---- legacy auth.users token columns --------------------------------------

// userTokenColumns is the projection of the legacy token columns that
// verifyUserAndToken (POST /verify with {email, token}) compares against, plus
// the email-change confirmation counter. They are NOT part of store.go's
// userColumns because they must never reach a response body.
type userTokens struct {
	ConfirmationToken        string
	RecoveryToken            string
	EmailChangeTokenCurrent  string
	EmailChangeTokenNew      string
	ReauthenticationToken    string
	EmailChangeConfirmStatus int
}

func findUserTokens(ctx context.Context, q querier, userID string) (*userTokens, error) {
	var t userTokens
	err := q.QueryRow(ctx, `
		select coalesce(confirmation_token, ''), coalesce(recovery_token, ''),
		       coalesce(email_change_token_current, ''), coalesce(email_change_token_new, ''),
		       coalesce(reauthentication_token, ''), coalesce(email_change_confirm_status, 0)
		from auth.users where id = $1::uuid`, userID).
		Scan(&t.ConfirmationToken, &t.RecoveryToken, &t.EmailChangeTokenCurrent,
			&t.EmailChangeTokenNew, &t.ReauthenticationToken, &t.EmailChangeConfirmStatus)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ---- OTP validity ----------------------------------------------------------

// isOTPExpired reports whether a token sent at sentAt has outlived Mailer.OTPExp.
func (a *api) isOTPExpired(sentAt *time.Time) bool {
	if sentAt == nil {
		return true
	}
	return a.now().After(sentAt.Add(a.cfg.Mailer.OTPExpDuration()))
}

// isOTPValid is upstream's isOtpValid: otp, sent to recipient, must be the
// token stored (tokenHashMatches, PKCE prefix tolerated) and still inside the
// expiry window.
func (a *api) isOTPValid(stored, recipient, otp string, sentAt *time.Time) bool {
	if stored == "" || sentAt == nil {
		return false
	}
	if a.isOTPExpired(sentAt) {
		return false
	}
	return tokenHashMatches(stored, recipient, otp)
}
