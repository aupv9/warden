package dast

import (
	"net/url"
	"path"
	"slices"
	"strings"
)

// Scope decides whether a request may leave the egress proxy.
type Scope struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
	Methods []string `json:"methods"`
}

// Scope is what the profile may request.
func (c Config) Scope(p Profile) Scope {
	m := SafeMethods
	if p.Active() {
		m = c.Methods
	}
	return Scope{Include: slices.Clone(c.IncludePaths), Exclude: slices.Clone(c.ExcludePaths), Methods: slices.Clone(m)}
}

// ValidPath: a path with exactly one spelling, for settings people write.
func ValidPath(p string) bool {
	if len(p) == 0 || len(p) > maxPathLen || p[0] != '/' || strings.ContainsAny(p, "?#\\;%") {
		return false
	}
	for _, r := range p {
		if r <= ' ' || r == 0x7f || r == '\uFFFD' {
			return false
		}
	}
	c := path.Clean(p)
	return p == c || p == c+"/"
}

// under: p is prefix or below it, by whole segments.
func under(p, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// decodeRounds: servers and the proxies before them decode a path once, some
// twice. A path still changing after this many rounds is refused.
const decodeRounds = 4

// readings are the paths a server might take an escaped request path for:
// as sent, and decoded each number of times, with "\" read as "/", ";params"
// dropped and dot segments resolved. ok is false for a path nobody could
// read reliably.
func readings(escaped string) (out []string, ok bool) {
	if len(escaped) == 0 || escaped[0] != '/' {
		return nil, false
	}
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	cur := escaped
	for range decodeRounds {
		add(cur)
		plain := strings.ReplaceAll(cur, `\`, "/")
		add(path.Clean(plain))
		segs := strings.Split(plain, "/")
		for i, s := range segs {
			segs[i], _, _ = strings.Cut(s, ";")
		}
		add(path.Clean(strings.Join(segs, "/")))
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			return out, true // an invalid escape is a literal "%"
		}
		if strings.ContainsRune(next, 0) {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// Path reports whether an escaped request path is in scope however the server
// reads it: every reading is included and none is excluded. Exclusions ignore
// case, since many servers do and an exclusion protects the target.
func (s Scope) Path(escaped string) bool {
	rs, ok := readings(escaped)
	if !ok {
		return false
	}
	for _, r := range rs {
		if !slices.ContainsFunc(s.Include, func(p string) bool { return under(r, p) }) {
			return false
		}
		lower := strings.ToLower(r)
		if slices.ContainsFunc(s.Exclude, func(p string) bool { return under(lower, strings.ToLower(p)) }) {
			return false
		}
	}
	return true
}

// Allows: method and escaped path are both in scope.
func (s Scope) Allows(method, escapedPath string) bool {
	return slices.Contains(s.Methods, method) && s.Path(escapedPath)
}
