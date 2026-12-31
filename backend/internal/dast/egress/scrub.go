package egress

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

// A target may echo what the proxy sent it: a debug page, a "remember me"
// form, a session id in a link. scrubber takes every known secret out of a
// response before a scanner sees it. It reads the response as a decoder would,
// one character at a time, each in any of the spellings of units, so mixed and
// needless escapes match too; base64 and hex change more than a character at a
// time and are patterns of their own.
//
// It is a net for echoes, not for a target that works together with a
// compromised scanner: those can always agree on another encoding.

const (
	redacted = "warden-redacted"
	// minSecret: anything shorter is also part of ordinary words.
	minSecret = 4
	// shortSecret: a password like "admin" is matched only as a whole value
	// ("admin", =admin&), or half of the pages would be cut up, and the gaps
	// would tell the password.
	shortSecret = 8
)

type pattern struct {
	text  string
	whole bool // only between delimiters
}

type scrubber struct {
	first   [256][]pattern
	pair    [1024]uint64 // the first two bytes of every pattern
	longest int
}

func newScrubber(secrets []string) *scrubber {
	s := &scrubber{}
	add := s.add
	for _, sec := range secrets {
		add(sec, len(sec) < shortSecret)
		if len(sec) < shortSecret {
			add(base64.RawStdEncoding.EncodeToString([]byte(sec)), true)
			continue
		}
		// The secret may stand anywhere in what was encoded: once per
		// alignment, without the characters it shares with its neighbours.
		for pad := range 3 {
			std := base64.RawStdEncoding.EncodeToString(append(make([]byte, pad), sec...))
			std = std[[3]int{0, 2, 3}[pad]:]
			if (pad+len(sec))%3 != 0 {
				std = std[:len(std)-1]
			}
			add(std, false)
			add(strings.NewReplacer("+", "-", "/", "_").Replace(std), false)
		}
		h := hex.EncodeToString([]byte(sec))
		add(h, false)
		add(strings.ToUpper(h), false)
	}
	return s
}

func (s *scrubber) add(t string, whole bool) {
	if len(t) < minSecret || slices.Contains(s.first[t[0]], pattern{t, whole}) {
		return
	}
	s.first[t[0]] = append(s.first[t[0]], pattern{t, whole})
	k := uint16(t[0])<<8 | uint16(t[1])
	s.pair[k/64] |= 1 << (k % 64)
	s.longest = max(s.longest, len(t))
}

// folded finds the same in lower case: header names lose theirs.
func (s *scrubber) folded() *scrubber {
	f := &scrubber{}
	for _, ps := range s.first {
		for _, p := range ps {
			f.add(strings.ToLower(p.text), p.whole)
		}
	}
	return f
}

// secretForms are the secrets a value stands for: itself, what a server
// decodes it to, and the long parts of a signed one ("s:<session id>.<mac>",
// a JWT's signature), which applications print on their own.
func secretForms(v string) []string {
	v = strings.Trim(v, `"`)
	out := []string{v}
	if d, err := url.PathUnescape(v); err == nil && d != v {
		out = append(out, d)
	}
	for _, p := range strings.FieldsFunc(out[len(out)-1], func(r rune) bool { return strings.ContainsRune(".:|~!&=,; ", r) }) {
		// Every JWT of one issuer starts with the same header.
		if len(p) >= 20 && !strings.HasPrefix(p, "eyJ") && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func plainByte(c byte) bool { return c != '%' && c != '\\' && c != '&' && c != '+' && c != 0 }

// clean returns b without secrets; b itself when there are none.
func (s *scrubber) clean(b []byte) []byte {
	if s.longest == 0 {
		return b
	}
	var out []byte
	last := 0
	for i := 0; i < len(b); {
		if i+1 < len(b) && plainByte(b[i]) && plainByte(b[i+1]) {
			if k := uint16(b[i])<<8 | uint16(b[i+1]); s.pair[k/64]&(1<<(k%64)) == 0 {
				i++
				continue
			}
		}
		end := 0
		for _, u := range units(b, i) {
			for _, p := range s.first[u.v[0]] {
				if e := match(b, i, p.text); e > end && (!p.whole || delimited(b, i, e)) {
					end = e
				}
			}
		}
		if end == 0 {
			i++
			continue
		}
		out = append(append(out, b[last:i]...), redacted...)
		i, last = end, end
	}
	if last == 0 {
		return b
	}
	return append(out, b[last:]...)
}

func (s *scrubber) cleanString(v string) string { return string(s.clean([]byte(v))) }

func delimited(b []byte, i, end int) bool {
	return (i == 0 || strings.IndexByte("\"'=:>", b[i-1]) >= 0 || strings.HasSuffix(string(b[max(0, i-2):i]), ": ") || strings.HasSuffix(strings.ToLower(string(b[max(0, i-3):i])), "%3d")) &&
		(end == len(b) || strings.IndexByte("\"'&<,;\\ \t\r\n%}", b[end]) >= 0)
}

// unit is one way to read the character at a position.
type unit struct {
	v     [4]byte
	n     int // bytes of v
	width int // bytes read
}

func byteUnit(c byte, width int) unit { return unit{v: [4]byte{c}, n: 1, width: width} }

func runeUnit(r rune, width int) unit {
	u := unit{width: width}
	u.n = utf8.EncodeRune(u.v[:], r)
	return u
}

func hexVal(b []byte) (rune, bool) {
	n, err := strconv.ParseUint(string(b), 16, 32)
	return rune(n), err == nil
}

func isDigit(c byte, base int) bool {
	return c >= '0' && c <= '9' || base == 16 && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F')
}

var entities = map[string]byte{"amp": '&', "lt": '<', "gt": '>', "quot": '"', "apos": '\'', "plus": '+', "equals": '=', "sol": '/', "colon": ':', "period": '.', "percnt": '%'}

func units(b []byte, i int) []unit {
	out := append(make([]unit, 0, 3), byteUnit(b[i], 1))
	rest := b[i+1:]
	switch b[i] {
	case '+':
		out = append(out, byteUnit(' ', 1))
	case '%':
		// Any number of "25" in between: escaped again and again.
		n := 0
		for n < 8 && len(rest) >= n+4 && rest[n] == '2' && rest[n+1] == '5' {
			n += 2
		}
		for ; n >= 0; n -= 2 {
			if len(rest) >= n+2 {
				if v, ok := hexVal(rest[n : n+2]); ok {
					out = append(out, byteUnit(byte(v), n+3))
				}
			}
		}
		if len(rest) >= 5 && (rest[0] == 'u' || rest[0] == 'U') {
			if v, ok := hexVal(rest[1:5]); ok {
				out = append(out, runeUnit(v, 6))
			}
		}
	case '\\':
		n := 0 // backslashes of JSON within JSON
		for n < 7 && n < len(rest)-1 && rest[n] == '\\' {
			n++
		}
		if len(rest) == 0 {
			break
		}
		if n > 0 {
			out = append(out, byteUnit('\\', 2))
		}
		e, tail := rest[n], rest[n+1:]
		switch e {
		case 'u', 'x':
			digits := 4
			if e == 'x' {
				digits = 2
			}
			if len(tail) < digits {
				break
			}
			v, ok := hexVal(tail[:digits])
			if !ok {
				break
			}
			w := n + 2 + digits
			if next := tail[digits:]; e == 'u' && utf16.IsSurrogate(v) {
				k := 0
				for k < len(next) && next[k] == '\\' {
					k++
				}
				if len(next) >= k+5 && next[k] == 'u' {
					if lo, ok := hexVal(next[k+1 : k+5]); ok {
						v, w = utf16.DecodeRune(v, lo), w+k+5
					}
				}
			}
			out = append(out, runeUnit(v, w))
		default:
			out = append(out, byteUnit(e, n+2))
		}
	case '&':
		if len(rest) > 1 && rest[0] == '#' {
			digits, base := rest[1:min(len(rest), 24)], 10
			w := 2
			if digits[0] == 'x' || digits[0] == 'X' {
				digits, base, w = digits[1:], 16, 3
			}
			n := 0
			for n < len(digits) && isDigit(digits[n], base) {
				n++
			}
			v, err := strconv.ParseUint(string(digits[:n]), base, 21)
			if err != nil {
				break
			}
			// Browsers don't insist on the semicolon.
			if w += n; n < len(digits) && digits[n] == ';' {
				w++
			}
			out = append(out, runeUnit(rune(v), w))
			break
		}
		if end := slices.Index(rest[:min(len(rest), 12)], ';'); end > 0 {
			if c, ok := entities[strings.ToLower(string(rest[:end]))]; ok {
				out = append(out, byteUnit(c, end+2))
				break
			}
		}
		// The four oldest are read without a semicolon too.
		for _, name := range []string{"amp", "lt", "gt", "quot"} {
			if len(rest) >= len(name) && strings.EqualFold(string(rest[:len(name)]), name) {
				out = append(out, byteUnit(entities[name], len(name)+1))
			}
		}
	case 0: // UTF-16BE
		if len(rest) > 0 {
			out = append(out, byteUnit(rest[0], 2))
		}
	default:
		if len(rest) > 0 && rest[0] == 0 { // UTF-16LE
			out = append(out, byteUnit(b[i], 2))
		}
	}
	return out
}

// match returns where text ends when b spells it from i on, else 0. The steps
// are bounded, since a text of escape characters could be read in many ways.
func match(b []byte, i int, text string) int {
	type at struct{ i, j int }
	stack := append(make([]at, 0, 4), at{i, 0})
	for steps := 16*len(text) + 64; len(stack) > 0 && steps > 0; steps-- {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for p.j < len(text) && p.i+1 < len(b) && plainByte(b[p.i]) && b[p.i+1] != 0 && b[p.i] == text[p.j] {
			p.i, p.j = p.i+1, p.j+1
		}
		if p.j == len(text) {
			return p.i
		}
		if p.i >= len(b) {
			continue
		}
		for _, u := range units(b, p.i) {
			if strings.HasPrefix(text[p.j:], string(u.v[:u.n])) {
				stack = append(stack, at{p.i + u.width, p.j + u.n})
			}
		}
	}
	return 0
}

// droppedAnswer: headers of one connection, and what the proxy writes itself.
func droppedAnswer(name string) bool {
	switch n := norm(name); n {
	case "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "content-encoding",
		"alt-svc", "accept-ranges", "content-range":
		return true
	default:
		return strings.HasPrefix(n, "proxy-") || strings.HasPrefix(n, "x-warden-")
	}
}

// cleanHeader copies the headers a scanner may see. names finds secrets in a
// header's name, where upper and lower case are lost.
func (s *scrubber) cleanHeader(h http.Header, names *scrubber) http.Header {
	out := http.Header{}
	conn := map[string]bool{}
	for _, v := range h["Connection"] {
		for _, t := range strings.Split(v, ",") {
			conn[strings.ToLower(strings.TrimSpace(t))] = true
		}
	}
	for name, vs := range h {
		l := strings.ToLower(name)
		if droppedAnswer(name) || conn[l] || !httpguts.ValidHeaderFieldName(name) || names.cleanString(l) != l {
			continue
		}
		for _, v := range vs {
			if v = s.cleanString(v); httpguts.ValidHeaderFieldValue(v) {
				out[name] = append(out[name], v)
			}
		}
	}
	return out
}
