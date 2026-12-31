package scenario

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// text is a string with {captures} in it. "{{" and "}}" are literal braces.
type text []part

// part is literal text, or the name of a variable or capture.
type part struct{ lit, ref string }

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func literal(s string) text {
	if s == "" {
		return nil
	}
	return text{{lit: s}}
}

func parseText(s string) (text, error) {
	var out text
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			out = append(out, part{lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case (c == '{' || c == '}') && i+1 < len(s) && s[i+1] == c:
			lit.WriteByte(c)
			i++
		case c == '{':
			end := strings.IndexByte(s[i:], '}')
			if end < 0 || !nameRe.MatchString(s[i+1:i+end]) {
				return nil, errors.New("after { comes the name of a variable or capture (a-z, 0-9, _) and }; write {{ for a brace")
			}
			flush()
			out = append(out, part{ref: s[i+1 : i+end]})
			i += end
		case c == '}':
			return nil, errors.New("} without {; write }} for a brace")
		default:
			lit.WriteByte(c)
		}
	}
	flush()
	return out, nil
}

// source is the text as written, and parses to the same text.
func (t text) source() string {
	var b strings.Builder
	for _, p := range t {
		if p.ref != "" {
			b.WriteString("{" + p.ref + "}")
		} else {
			b.WriteString(strings.NewReplacer("{", "{{", "}", "}}").Replace(p.lit))
		}
	}
	return b.String()
}

func (t text) refs() []string {
	var out []string
	for _, p := range t {
		if p.ref != "" {
			out = append(out, p.ref)
		}
	}
	return out
}

// whole is the name when the text is one {name} and nothing else: such a
// value keeps its JSON type.
func (t text) whole() string {
	if len(t) == 1 {
		return t[0].ref
	}
	return ""
}

// env holds a round's variables and captures. Captures come from the target
// and are hostile: each use below decides what may go where.
type env map[string]scalar

func (e env) get(name string) (scalar, error) {
	v, ok := e[name]
	if !ok {
		return scalar{}, fmt.Errorf("{%s} has no value", name)
	}
	return v, nil
}

func (e env) expand(t text) (string, error) {
	var b strings.Builder
	for _, p := range t {
		if p.ref == "" {
			b.WriteString(p.lit)
			continue
		}
		v, err := e.get(p.ref)
		if err != nil {
			return "", err
		}
		b.WriteString(v.text())
		if b.Len() > maxRequestBody {
			return "", errors.New("a value is too large")
		}
	}
	return b.String(), nil
}

const (
	maxPathValue   = 256
	maxHeaderValue = 1024
)

// pathValue: a captured value stays inside its segment however often a server
// decodes the path, so it can't lead to another route than the one approved.
// What would need that trust ("/", "\", "%", ";", "?", "#") is refused rather
// than escaped: gateways and servers disagree about its escaped forms.
func pathValue(name, s string) error {
	if s == "" || len(s) > maxPathValue || !utf8.ValidString(s) {
		return fmt.Errorf("{%s} is empty or too long to be used in a path", name)
	}
	for _, r := range s {
		if !unicode.In(r, unicode.L, unicode.M, unicode.Nd) && !strings.ContainsRune("-_.~:@!$&'()*+,= |", r) {
			return fmt.Errorf("{%s} holds a character that can't be used in a path", name)
		}
	}
	return nil
}

// path returns the escaped request path. Its segments are the template's.
func (e env) path(t text) (string, error) {
	var out, seg strings.Builder
	end := func() error {
		s := seg.String()
		// ".", ".." and look-alikes such as ".. " are other places.
		if s != "" && strings.Trim(s, ". ") == "" {
			return errors.New("a path segment would be only dots")
		}
		out.WriteString(url.PathEscape(s))
		seg.Reset()
		return nil
	}
	for _, p := range t {
		if p.ref != "" {
			v, err := e.get(p.ref)
			if err != nil {
				return "", err
			}
			if err := pathValue(p.ref, v.text()); err != nil {
				return "", err
			}
			seg.WriteString(v.text())
			continue
		}
		for i, s := range strings.Split(p.lit, "/") {
			if i > 0 {
				if err := end(); err != nil {
					return "", err
				}
				out.WriteByte('/')
			}
			seg.WriteString(s)
		}
	}
	if err := end(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// header returns a header's value: one line of visible ASCII.
func (e env) header(t text) (string, error) {
	s, err := e.expand(t)
	if err != nil {
		return "", err
	}
	if len(s) > maxHeaderValue || strings.TrimSpace(s) != s {
		return "", errors.New("a header's value is too long or has white space around it")
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "", errors.New("a header's value holds a character headers can't carry")
		}
	}
	return s, nil
}

// query encodes the parameters in their order.
func (e env) query(ps []param) (string, error) {
	var b strings.Builder
	for i, q := range ps {
		s, err := e.expand(q.value)
		if err != nil {
			return "", err
		}
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(q.name) + "=" + url.QueryEscape(s))
	}
	return b.String(), nil
}
