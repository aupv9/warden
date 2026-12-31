package service

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

// A scenario is stored in plain text and shown to everyone who can see the
// project's results, and nothing in it needs a credential: the egress proxy
// signs its actors in. secretProblems refuses the ones people paste most. It
// is a courtesy, not a guarantee: a password or a short random string passes,
// and the API process has no Gitleaks to ask.
var secretPrefixes = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z ]{0,40}PRIVATE KEY`)},
	{"a Warden API token", regexp.MustCompile(`wdn_[a-z2-7]{8}_[a-z2-7]{52}`)},
	{"an AWS access key", regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?:$|[^A-Za-z0-9])`)},
	{"a GitHub token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{36}`)},
	{"a GitLab token", regexp.MustCompile(`gl(?:pat|ptt|dt|rt|cbt)-[A-Za-z0-9_-]{20}`)},
	{"a Slack token", regexp.MustCompile(`xox[abeprs]-[A-Za-z0-9-]{10}|xapp-[0-9]-[A-Za-z0-9-]{10}|hooks\.slack\.com/services/T`)},
	{"a Stripe key", regexp.MustCompile(`[sr]k_(?:live|test)_[A-Za-z0-9]{16}|whsec_[A-Za-z0-9+/]{16}`)},
	{"a Google key", regexp.MustCompile(`AIza[A-Za-z0-9_-]{35}|ya29\.[A-Za-z0-9_-]{20}|GOCSPX-[A-Za-z0-9_-]{20}`)},
	{"an npm token", regexp.MustCompile(`npm_[A-Za-z0-9]{36}`)},
	{"a PyPI token", regexp.MustCompile(`pypi-[A-Za-z0-9_-]{50}`)},
	{"a SendGrid key", regexp.MustCompile(`SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16}`)},
	{"an API key", regexp.MustCompile(`(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{20}`)},
	{"a JSON Web Token", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8}`)},
	{"a URL with a password", regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^/\s:@'"]{1,128}:[^/\s@'"]{1,128}@`)},
}

var (
	// '/' is left out although base64 has it: paths would be candidates.
	randomRun = regexp.MustCompile(`[A-Za-z0-9+_=-]{32,}`)
	uuidRun   = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
)

// maxSecretProblems: enough to find them; the rest show up on the next try.
const maxSecretProblems = 10

// secretProblems names the lines of body that hold what looks like a secret.
// The message never repeats it.
func secretProblems(body string) []RuleProblem {
	var out []RuleProblem
	for i, line := range strings.Split(body, "\n") {
		if what := secretIn(line); what != "" {
			out = append(out, RuleProblem{Line: ptr(i + 1), Message: "looks like it holds " + what +
				": a scenario is not a place for secrets, give the target a credential and name its actor instead"})
			if len(out) == maxSecretProblems {
				break
			}
		}
	}
	return out
}

func secretIn(line string) string {
	for _, p := range secretPrefixes {
		if p.re.MatchString(line) {
			return p.what
		}
	}
	for _, run := range randomRun.FindAllString(uuidRun.ReplaceAllString(line, " "), -1) {
		if looksRandom(run) {
			return "a random key or token"
		}
	}
	return ""
}

// looksRandom tells a generated token from an identifier: letters and digits
// change class (lower, upper, digit) at almost every character of a random
// string, and only between words in a name such as orderWithDiscountCode2.
func looksRandom(s string) bool {
	var lower, upper, digit, seps, turns int
	counts := map[rune]int{}
	prev := 0
	for _, r := range s {
		counts[r]++
		class := 0
		switch {
		case unicode.IsDigit(r):
			digit++
			class = 1
		case unicode.IsLower(r):
			lower++
			class = 2
		case unicode.IsUpper(r):
			upper++
			class = 3
		default:
			seps++
		}
		if prev != 0 && class != 0 && class != prev {
			turns++
		}
		prev = class
	}
	n := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	if digit < 3 || lower+upper < 3 || entropy < 3 {
		return false
	}
	if lower > 0 && upper > 0 {
		return float64(turns)/n >= 0.42
	}
	return seps <= 2 && float64(turns)/n >= 0.25 // hex, base32, base36
}
