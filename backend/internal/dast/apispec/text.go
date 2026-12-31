package apispec

import (
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxTitle = 200
	maxName  = 128 // a parameter's or property's name
	maxValue = 100 // an example or enum value
)

// plain reports whether text from the document may be kept: short, printable,
// and nothing a reader of the rendered document could take for a reference or
// another host.
func plain(s string, limit int) bool {
	if s == "" || len(s) > limit || !utf8.ValidString(s) || strings.Contains(s, "//") || strings.Contains(s, "$ref") {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// cleanTitle keeps the words of a title that are plain.
func cleanTitle(s string) string {
	var words []string
	size := 0
	for _, w := range strings.Fields(strings.ToValidUTF8(s, "")) {
		w = strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) || r == utf8.RuneError {
				return -1
			}
			return r
		}, w)
		if !plain(w, maxTitle) || secretValue(w) {
			continue
		}
		if size += len(w) + 1; size > maxTitle {
			break
		}
		words = append(words, w)
	}
	if len(words) == 0 {
		return "API"
	}
	return strings.Join(words, " ")
}

var (
	secretNames = regexp.MustCompile(`(?i)passw|passphrase|passcode|pwd|secret|token|api[-_ ]?key|access[-_ ]?key|private[-_ ]?key|credential|authori[sz]ation|session|cookie|jwt|signature|card[-_ ]?num|cvv|cvc|otp|^pin$`)
	secretStart = regexp.MustCompile(`(?i)^(bearer|basic|token)\s|^(ey[JK]|AKIA|ASIA|gh[a-z]_|github_pat_|glpat-|sk[-_]|pk[-_]|rk[-_]|xox[a-z]-|AIza|wdn_)|-----BEGIN`)
	tokenRun    = regexp.MustCompile(`[A-Za-z0-9+/_=.~-]{20,}`)
	uuidShape   = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

// secretValue: descriptions are often written with a real key as the example.
// Dropping a harmless one costs nothing: the scanner makes up a value.
func secretValue(s string) bool {
	if secretStart.MatchString(s) {
		return true
	}
	for _, run := range tokenRun.FindAllString(s, -1) {
		if !uuidShape.MatchString(run) && strings.ContainsAny(run, "0123456789") && strings.IndexFunc(run, unicode.IsLetter) >= 0 {
			return true
		}
	}
	return false
}

// number accepts what every reader prints and reads alike. PostgreSQL's jsonb
// writes 1e300 out in full, which would make a small document a large one.
func number(f float64) bool {
	a := math.Abs(f)
	return a == 0 || a >= 1e-6 && a <= 1e15
}
