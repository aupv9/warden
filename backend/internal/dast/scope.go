package dast

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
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
	return p == c || p == c+"/" && c != "/"
}

// under: p is prefix or below it, by whole segments.
func under(p, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// decodeRounds: servers and the proxies before them decode a path once, some
// twice. A path still changing after this many rounds is refused.
const decodeRounds = 4

// percentU: IIS reads "%u0061" as "a". No other server does, and no link needs it.
var percentU = regexp.MustCompile(`%[uU][0-9a-fA-F]{4}`)

// overlongLeads begin a character written with more bytes than it needs, from
// two to six: C0 AE is ".". That isn't UTF-8, but lenient decoders read it. Text
// in GBK or KOI8-R is full of the same bytes, so they can't just be refused.
const overlongLeads = "\xC0\xE0\xF0\xF8\xFC"

// utf8Reader is a decoder that takes the overlong forms of some lengths: bit i
// stands for overlongLeads[i]. The bit after those is for one that doesn't look
// whether the bytes that follow are continuation bytes.
type utf8Reader int

const (
	sloppy      utf8Reader = 1 << len(overlongLeads)
	utf8Readers utf8Reader = sloppy << 1
)

// form returns which overlong form c may begin, or -1.
func form(c byte) int {
	if c == 0xC1 {
		c = 0xC0
	}
	return strings.IndexByte(overlongLeads, c)
}

// readersFor are the forms s may hold, as a utf8Reader that takes them all.
func readersFor(s string) (d utf8Reader) {
	for i := range len(s) {
		if f := form(s[i]); f >= 0 {
			d |= 1<<f | sloppy
		}
	}
	return d
}

// read writes overlong characters the short way. A NUL ends the text, as it
// does in C.
func (d utf8Reader) read(s string) string {
	b := make([]byte, 0, len(s))
next:
	for i := 0; i < len(s); i++ {
		f := form(s[i])
		if f < 0 || d&(1<<f) == 0 || i+f+1 >= len(s) {
			b = append(b, s[i])
			continue
		}
		r := rune(s[i] & 1) // the other bits of a lead that matter are 0
		for _, c := range []byte(s[i+1 : i+f+2]) {
			if c&0xC0 != 0x80 && d&sloppy == 0 {
				b = append(b, s[i])
				continue next
			}
			r = r<<6 | rune(c&0x3F)
		}
		if r >= []rune{0x80, 0x800, 0x10000, 0x200000, 0x4000000}[f] { // the length it needs
			b = append(b, s[i])
			continue
		}
		if r == 0 {
			break
		}
		b = utf8.AppendRune(b, r)
		i += f + 1
	}
	return string(b)
}

// readings are the paths a server might take an escaped request path for:
// as sent, and decoded each number of times, with "\" read as "/", ";params"
// dropped and dot segments resolved, by each utf8Reader. ok is false for a path
// nobody could read reliably.
func readings(escaped string) (out []string, ok bool) {
	if len(escaped) == 0 || escaped[0] != '/' {
		return nil, false
	}
	var has utf8Reader // in out: another reader finds nothing new
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
			has |= readersFor(s)
		}
	}
	for d := range utf8Readers {
		if d&^has != 0 || d == sloppy {
			continue
		}
		cur := []string{escaped}
		if v := d.read(escaped); v != escaped { // bytes that came unescaped
			cur = append(cur, v)
		}
		for round := 0; len(cur) > 0; round++ {
			if round == decodeRounds {
				return nil, false
			}
			var next []string
			for _, s := range cur {
				if percentU.MatchString(s) {
					return nil, false
				}
				read(s, add)
				n := unescape(s)
				if n == s {
					continue
				}
				if strings.IndexByte(n, 0) >= 0 {
					return nil, false
				}
				// The characters may be read after this round or after a later one.
				for _, v := range []string{n, d.read(n)} {
					if !slices.Contains(next, v) {
						next = append(next, v)
					}
				}
			}
			cur = next
		}
	}
	return out, true
}

// read adds what a server makes of a path that it doesn't decode any more. To
// most servers "\" is a character like any other, to some it is a "/": then
// "/a\b/../../x" goes up to another place.
func read(p string, add func(string)) {
	add(p)
	for _, p := range []string{p, strings.ReplaceAll(p, `\`, "/")} {
		resolved(p, add)
		// A decoded "?" or "#" ends the path for a server that parses twice.
		if i := strings.IndexAny(p, "?#"); i > 0 {
			resolved(p[:i], add)
		}
		// "//host/path" is a path to most servers, a URL to some.
		if rest, found := strings.CutPrefix(p, "//"); found {
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				resolved(rest[i:], add)
			}
		}
	}
}

// resolved adds p without dot segments: as it is, with each segment's ;params
// dropped, and as Windows opens it, without trailing dots and spaces.
func resolved(p string, add func(string)) {
	segs := strings.Split(p, "/")
	climb(segs, add)
	for i, s := range segs {
		segs[i], _, _ = strings.Cut(s, ";")
	}
	climb(segs, add)
	for i, s := range segs {
		s = strings.TrimRight(s, " \t\r\n")
		if strings.Trim(s, ".") != "" {
			s = strings.TrimRight(s, ". \t\r\n")
		}
		segs[i] = s
	}
	climb(segs, add)
}

// climb adds the path of these segments, the first of which is empty, without
// "." and "..". Most servers make one "/" of two first; by RFC 3986, 5.2.4, ".."
// removes the empty segment between them, so "/a//../x" is "/a/x" and not "/x".
func climb(segs []string, add func(string)) {
	add(path.Clean(strings.Join(segs, "/")))
	out := make([]string, 0, len(segs))
	for i, s := range segs {
		switch {
		case s == "..":
			out = out[:max(1, len(out)-1)]
		case s != "." || i == 0:
			out = append(out, s)
		}
	}
	rfc := "/" + strings.Join(out[1:], "/")
	add(rfc)
	add(path.Clean(rfc))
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

// ExcludedPath reports whether path is under one of the exclude prefixes, in
// any way a server might read it. It is for the requests Warden makes itself:
// signing in may need a POST, and a page outside the included paths, but never
// one that was excluded.
func ExcludedPath(exclude []string, path string) bool {
	return !Scope{Include: []string{"/"}, Exclude: exclude}.Path(path)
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

// overriding are the names, as OverrideName spells them, by which frameworks
// and proxies take another method or URL than the request line's: _method, and
// X- headers such as X-HTTP-Method-Override, X-Original-URL or X-Forwarded-Uri;
// a "method override" is one under any name.
var overriding = func() *regexp.Regexp {
	const what = `(?:method|url|uri|path|destination_?url)`
	return regexp.MustCompile(`^(?:_method|.*method_?overrid.*|x_(?:.*_)?(?:(?:http_?)?` + what + `_?overrid.*|(?:http|original|rewrite|override|forwarded|proxy)_?` + what + `))$`)
}()

// OverrideName reports whether a header or parameter with this name, encoded
// or not, may stand for the method or URL of a request. Servers for CGI, and PHP
// for parameters, make "_" of other characters; PHP also ends a name at a NUL and
// drops spaces before it; Rack drops brackets around it and any backslash.
func OverrideName(name string) bool {
	if len(name) < len("_method") {
		return false // a body may have a million of them
	}
	if strings.ContainsAny(name, "%+") {
		name = unescape(percentU.ReplaceAllStringFunc(strings.ReplaceAll(name, "+", " "), func(e string) string {
			v, _ := strconv.ParseUint(e[2:], 16, 16)
			return string(rune(v))
		}))
	}
	name, _, _ = strings.Cut(name, "\x00")
	return overriding.MatchString(strings.ToLower(mangled.Replace(strings.Trim(unquoted.Replace(name), " \t\r\n[]"))))
}

var (
	unquoted = strings.NewReplacer(`\`, "", `"`, "", "'", "")
	mangled  = strings.NewReplacer(".", "_", " ", "_", "[", "_", "-", "_")
)
