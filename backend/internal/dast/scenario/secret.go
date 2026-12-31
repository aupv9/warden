package scenario

import (
	"regexp"
	"slices"
	"strings"
)

// secretRe are credentials with a shape of their own. Low on false alarms, so
// far from complete: it catches slips, and Gitleaks screens evidence.
var secretRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY` +
	`|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}` + // JWT
	`|\b(AKIA|ASIA)[0-9A-Z]{16}\b` +
	`|\bgh[pousr]_[A-Za-z0-9]{36}` + `|\bgithub_pat_[A-Za-z0-9_]{36}` + `|\bglpat-[A-Za-z0-9_-]{20}` +
	`|\bxox[abeprs]-[A-Za-z0-9-]{10,}` + `|\b[sr]k_live_[A-Za-z0-9]{16,}` + `|\bAIza[A-Za-z0-9_-]{35}` +
	`|(?i:\b(bearer|basic) [a-z0-9+/_.~-]{20,}={0,2})`)

func looksSecret(s string) bool { return secretRe.MatchString(s) }

var secretNames = []string{"token", "secret", "password", "passwd", "pwd", "pin", "otp", "cvv", "cvc", "jwt",
	"session", "sessionid", "cookie", "credential", "credentials", "auth", "authorization", "apikey", "signature",
	"card", "pan", "iban", "ssn"}

var camel = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// secretName: a value under such a name (a JSON pointer, a capture) is never
// shown, whatever it looks like.
func secretName(s string) bool {
	s = strings.ToLower(camel.ReplaceAllString(s, "${1}_$2"))
	words := strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
	for i, w := range words {
		if slices.Contains(secretNames, strings.TrimSuffix(w, "s")) || slices.Contains(secretNames, w) ||
			w == "key" && i > 0 && slices.Contains([]string{"api", "access", "private", "secret"}, words[i-1]) {
			return true
		}
	}
	return false
}
