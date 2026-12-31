package egress

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"sort"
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
	rest  bool // and the characters of a token that follow
}

// seenPrefix is how much of a token that merely came by in an answer is
// compared: the target makes those up, and long ones that differ only at their
// end would cost it nothing and the proxy hours.
const seenPrefix = 64

// scrubber holds its patterns sorted, so those that begin alike are compared
// as one: what a search costs depends on the page and not on their number. An
// application that makes a new session cookie for every answer has hundreds,
// all with the same beginning.
type scrubber struct {
	pats    []pattern
	pair    [1024]uint64 // the first two bytes of every pattern
	longest int
}

// perByte is the work for each byte of an answer. An ordinary page needs less
// than ten: most characters begin no pattern, and most that do fail at the next
// few. Only a page and tokens that both repeat themselves, made for each other,
// need more than this.
const perByte = 32

// work bounds what searching one answer may cost.
type work struct {
	ctx  context.Context
	left int // characters looked at, about
}

func (w *work) spend(n int) bool {
	before := w.left
	w.left -= n
	if before>>20 != w.left>>20 && w.ctx != nil && w.ctx.Err() != nil {
		w.left = 0
	}
	return w.left > 0
}

// newScrubber finds secrets whole, and tokens seen by their beginning.
func newScrubber(secrets, seen []string) *scrubber {
	s := &scrubber{}
	for _, sec := range secrets {
		s.forms(sec, false)
	}
	for _, t := range seen {
		s.forms(t[:min(len(t), seenPrefix)], len(t) > seenPrefix)
	}
	s.sort()
	return s
}

func (s *scrubber) sort() {
	slices.SortFunc(s.pats, func(a, b pattern) int { return strings.Compare(a.text, b.text) })
	s.pats = slices.Compact(s.pats)
	for _, p := range s.pats {
		k := uint16(p.text[0])<<8 | uint16(p.text[1])
		s.pair[k/64] |= 1 << (k % 64)
		s.longest = max(s.longest, len(p.text))
	}
}

func (s *scrubber) forms(sec string, rest bool) {
	add := func(t string, whole bool) {
		if len(t) >= minSecret {
			s.pats = append(s.pats, pattern{t, whole, rest})
		}
	}
	add(sec, len(sec) < shortSecret)
	if len(sec) < shortSecret {
		add(base64.RawStdEncoding.EncodeToString([]byte(sec)), true)
		return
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

// folded finds the same in lower case: header names lose theirs.
func (s *scrubber) folded() *scrubber {
	f := &scrubber{pats: slices.Clone(s.pats)}
	for i := range f.pats {
		f.pats[i].text = strings.ToLower(f.pats[i].text)
	}
	f.sort()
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

// clean returns b without secrets; b itself when there are none. ok is false
// when w was used up before the end.
func (s *scrubber) clean(b []byte, w *work) (_ []byte, ok bool) {
	if s.longest == 0 {
		return b, true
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
		end, ok := s.find(b, i, w)
		if !ok {
			return nil, false
		}
		if end == 0 {
			i++
			continue
		}
		out = append(append(out, b[last:i]...), redacted...)
		i, last = end, end
	}
	if last == 0 {
		return b, true
	}
	return append(out, b[last:]...), true
}

// find returns where the longest pattern ends that b spells from i on, else 0.
// ok is false when w was used up.
func (s *scrubber) find(b []byte, i int, w *work) (end int, ok bool) {
	// pats[lo:hi] all begin with the first n bytes read, up to b[i].
	type at struct{ i, lo, hi, n int }
	var more [8]at
	var buf [4]unit
	for stack := append(more[:0], at{i, 0, len(s.pats), 0}); len(stack) > 0; {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for p.lo < p.hi {
			if t := s.pats[p.lo]; len(t.text) == p.n {
				e := p.i
				if t.rest {
					e = tokenEnd(b, e, w)
				}
				if e > end && (!t.whole || delimited(b, i, e)) {
					end = e
				}
				p.lo++
				continue
			}
			if p.i >= len(b) {
				break
			}
			if !w.spend(1) {
				return 0, false
			}
			// As long as the first and the last go on alike, so do all between.
			x, y := s.pats[p.lo].text, s.pats[p.hi-1].text
			from := p.n
			for p.n < min(len(x), len(y)) && p.i+1 < len(b) && plainByte(b[p.i]) && b[p.i+1] != 0 && x[p.n] == b[p.i] && y[p.n] == b[p.i] {
				p.i, p.n = p.i+1, p.n+1
			}
			if p.n > from {
				w.spend(p.n - from)
				continue
			}
			if plainByte(b[p.i]) && (p.i+1 == len(b) || b[p.i+1] != 0) {
				p.lo, p.hi = s.narrow(p.lo, p.hi, p.n, b[p.i])
				p.i, p.n = p.i+1, p.n+1
				continue
			}
			w.spend(3)
			for _, u := range units(buf[:0], b, p.i) {
				q := at{p.i + u.width, p.lo, p.hi, p.n}
				for _, c := range u.v[:u.n] {
					for q.lo < q.hi && len(s.pats[q.lo].text) == q.n {
						q.lo++
					}
					q.lo, q.hi = s.narrow(q.lo, q.hi, q.n, c)
					q.n++
				}
				if q.lo < q.hi {
					stack = append(stack, q)
				}
			}
			break
		}
	}
	return end, w.left > 0
}

// narrow returns which of pats[lo:hi], all longer than n, go on with c.
func (s *scrubber) narrow(lo, hi, n int, c byte) (int, int) {
	if lo == hi || s.pats[lo].text[n] == c && s.pats[hi-1].text[n] == c {
		return lo, hi
	}
	lo += sort.Search(hi-lo, func(i int) bool { return s.pats[lo+i].text[n] >= c })
	return lo, lo + sort.Search(hi-lo, func(i int) bool { return s.pats[lo+i].text[n] > c })
}

func (s *scrubber) cleanString(v string, w *work) (string, bool) {
	b, ok := s.clean([]byte(v), w)
	return string(b), ok
}

func tokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("+/=_.~:|-", c) >= 0
}

// tokenEnd returns where the token that goes on at i ends, in whatever
// spelling.
func tokenEnd(b []byte, i int, w *work) int {
	var buf [4]unit
	for i < len(b) && w.spend(1) {
		if tokenByte(b[i]) && (i+1 == len(b) || b[i+1] != 0) {
			i++
			continue
		}
		w.spend(3)
		width := 0
		for _, u := range units(buf[:0], b, i) {
			if u.n == 1 && tokenByte(u.v[0]) {
				width = max(width, u.width)
			}
		}
		if width == 0 {
			break
		}
		i += width
	}
	return i
}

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

// units appends to out the ways to read the character at b[i].
func units(out []unit, b []byte, i int) []unit {
	out = append(out, byteUnit(b[i], 1))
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
func (s *scrubber) cleanHeader(h http.Header, names *scrubber, w *work) (_ http.Header, ok bool) {
	out := http.Header{}
	conn := map[string]bool{}
	for _, v := range h["Connection"] {
		for _, t := range strings.Split(v, ",") {
			conn[strings.ToLower(strings.TrimSpace(t))] = true
		}
	}
	for name, vs := range h {
		l := strings.ToLower(name)
		if droppedAnswer(name) || conn[l] || !httpguts.ValidHeaderFieldName(name) {
			continue
		}
		c, ok := names.cleanString(l, w)
		if !ok {
			return nil, false
		}
		if c != l {
			continue
		}
		for _, v := range vs {
			if v, ok = s.cleanString(v, w); !ok {
				return nil, false
			}
			if httpguts.ValidHeaderFieldValue(v) {
				out[name] = append(out[name], v)
			}
		}
	}
	return out, true
}
