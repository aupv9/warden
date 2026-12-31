package dast

import (
	"path"
	"slices"
	"strconv"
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
		resolved(plain, add)
		// A decoded "?" or "#" ends the path for a server that parses twice.
		if i := strings.IndexAny(plain, "?#"); i > 0 {
			resolved(plain[:i], add)
		}
		// "//host/path" is a path to most servers, a URL to some.
		if rest, found := strings.CutPrefix(plain, "//"); found {
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				resolved(rest[i:], add)
			}
		}
		next := unescape(cur)
		if next == cur {
			return out, true
		}
		if strings.IndexByte(next, 0) >= 0 {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// resolved adds p without dot segments: as it is, with each segment's ;params
// dropped, and as Windows opens it, without trailing dots and spaces.
func resolved(p string, add func(string)) {
	add(path.Clean(p))
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i], _, _ = strings.Cut(s, ";")
	}
	add(path.Clean(strings.Join(segs, "/")))
	for i, s := range segs {
		s = strings.TrimRight(s, " \t\r\n")
		if strings.Trim(s, ".") != "" {
			s = strings.TrimRight(s, ". \t\r\n")
		}
		segs[i] = s
	}
	add(path.Clean(strings.Join(segs, "/")))
}

// unescape decodes the valid %-escapes and keeps the others as they are, as
// lenient servers do. Giving up at an invalid one instead would hide whatever
// follows it: "/x%/%2e%2e/admin".
func unescape(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b = append(b, byte(v))
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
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

// Template reports whether a path with {placeholders} can be in scope, each
// placeholder standing for part of one segment. It is for telling an author
// early: the proxy decides on the path really sent.
func (s Scope) Template(p string) bool {
	if !strings.Contains(p, "{") {
		return s.Path(p)
	}
	segs := strings.Split(p, "/")
	open := func(seg string) bool { return strings.Contains(seg, "{") }
	fixed := strings.ToLower(strings.Join(segs[:slices.IndexFunc(segs, open)], "/"))
	if slices.ContainsFunc(s.Exclude, func(e string) bool { return under(fixed, strings.ToLower(e)) }) {
		return false
	}
	return slices.ContainsFunc(s.Include, func(in string) bool {
		for i, want := range strings.Split(strings.TrimSuffix(in, "/"), "/") {
			if i >= len(segs) || segs[i] != want && !open(segs[i]) {
				return false
			}
		}
		return true
	})
}

// ExcludedPath reports whether a request to path is what exclude rules out,
// however the server reads it. It is for the requests Warden makes itself, such
// as a sign-in, which need not be in include_paths.
func ExcludedPath(exclude []string, path string) bool {
	return !Scope{Include: []string{"/"}, Exclude: exclude}.Path(path)
}
