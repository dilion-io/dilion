package auth

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The longest code, from a set that needs HTML escaping and mixes case, works
// everywhere a code is typed: it reaches the user intact and is compared
// exactly.
func TestCustomOTPShapeEndToEnd(t *testing.T) {
	const set = "ABCDEFabcdef&<>\"%+="
	code := regexp.MustCompile(`[` + regexp.QuoteMeta(set) + `]{64}`)

	t.Run("email", func(t *testing.T) {
		cfg := emailTestConfig()
		cfg.OTPCharacterSet, cfg.Mailer.OTPLength = set, 64
		env := newEmailEnv(t, cfg)
		_, mail := env.unconfirmedSignup(t, "long@example.com", "password-1")
		_, line, _ := strings.Cut(mail.Text, "Or enter this code: ")
		otp := strings.TrimSuffix(line, "\n")
		if !code.MatchString(otp) || len(otp) != 64 {
			t.Fatalf("code = %q", otp)
		}
		if _, html := renderActionMail("h", "s", "", otp); strings.ContainsAny(otp, "&<>\"") && strings.Contains(html, otp) {
			t.Error("the code is not escaped in the HTML part")
		}
		body := map[string]any{"type": mailSignup, "email": "long@example.com", "token": strings.ToLower(otp)}
		if rec := env.do(t, http.MethodPost, "/verify", body, ""); rec.Code != http.StatusForbidden {
			t.Errorf("lower-cased code = %d, want 403", rec.Code)
		}
		body["token"] = otp
		decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/verify", body, ""), http.StatusOK)
	})

	t.Run("sms", func(t *testing.T) {
		env := newPhoneEnv(t, func(c *Config) { c.OTPCharacterSet, c.SMS.OTPLength = set, 64 })
		if rec := env.do(t, http.MethodPost, "/signup", map[string]any{"phone": testPhone, "password": testPassword}, ""); rec.Code != http.StatusOK {
			t.Fatalf("signup = %d %s", rec.Code, rec.Body.String())
		}
		msgs := env.sms.to(testPhone)
		if len(msgs) != 1 {
			t.Fatalf("messages = %d", len(msgs))
		}
		otp := strings.TrimPrefix(msgs[0].Body, "Your code is ")
		if len(otp) != 64 || !code.MatchString(otp) {
			t.Fatalf("sms = %q", msgs[0].Body)
		}
		decodeInto[AccessTokenResponse](t, env.do(t, http.MethodPost, "/verify",
			map[string]any{"type": smsVerification, "phone": testPhone, "token": otp}, ""), http.StatusOK)
	})
}
