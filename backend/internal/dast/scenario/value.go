package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// scalar is a plain JSON value: a variable, a capture or an operand. Lists
// and objects are never captured.
type scalar struct {
	kind byte // 's' string, 'n' number, 'b' boolean, 0 null
	s    string
}

func (v scalar) text() string {
	if v.kind == 0 {
		return "null"
	}
	return v.s
}

func (v scalar) json() []byte {
	if v.kind == 's' {
		return jsonString(v.s)
	}
	return []byte(v.text())
}

func jsonString(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// scalarOf reads a value decoded with UseNumber.
func scalarOf(v any) (scalar, bool) {
	switch x := v.(type) {
	case nil:
		return scalar{}, true
	case string:
		return scalar{'s', x}, true
	case json.Number:
		return scalar{'n', x.String()}, true
	case bool:
		return scalar{'b', strconv.FormatBool(x)}, true
	}
	return scalar{}, false
}

var numberRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// number is the exact decimal value; money must not be compared as floats.
// Length and exponent are bounded: 1e999999999 would take gigabytes. A string
// that holds a number counts, since many APIs send amounts as "10.00".
func (v scalar) number() (*big.Rat, bool) {
	if v.kind != 'n' && v.kind != 's' || len(v.s) > 64 || !numberRe.MatchString(v.s) {
		return nil, false
	}
	if i := strings.IndexAny(v.s, "eE"); i >= 0 {
		if e, err := strconv.Atoi(v.s[i+1:]); err != nil || e > 400 || e < -400 {
			return nil, false
		}
	}
	return new(big.Rat).SetString(v.s)
}

// holds reports whether "a op b" is true; ok is false when the two can't be
// compared that way.
func holds(op string, a, b scalar) (result, ok bool) {
	na, oka := a.number()
	nb, okb := b.number()
	numeric := oka && okb && (a.kind == 'n' || b.kind == 'n')
	switch op {
	case opEquals, opNotEquals:
		eq := a == b
		if numeric {
			eq = na.Cmp(nb) == 0
		} else if !eq && (a.kind == 'n' && !oka || b.kind == 'n' && !okb) {
			return false, false // a number too large to compare
		}
		return eq == (op == opEquals), true
	}
	if !oka || !okb {
		return false, false
	}
	c := na.Cmp(nb)
	switch op {
	case opLess:
		return c < 0, true
	case opGreater:
		return c > 0, true
	case opAtMost:
		return c <= 0, true
	case opAtLeast:
		return c >= 0, true
	}
	return false, false
}

// value is a JSON body as written, with {captures} in its strings.
type value struct {
	kind   byte // 's' text, 'n' number, 'b' boolean, 0 null, 'l' list, 'm' object
	text   text
	raw    string // number, boolean
	float  bool   // the number's YAML tag
	list   []value
	fields []field
}

type field struct {
	name  string
	value value
}

func (v value) refs(add func(string)) {
	for _, r := range v.text.refs() {
		add(r)
	}
	for _, e := range v.list {
		e.refs(add)
	}
	for _, f := range v.fields {
		f.value.refs(add)
	}
}

// scalar is the operand's value.
func (v value) scalar(e env) (scalar, error) {
	switch v.kind {
	case 's':
		if n := v.text.whole(); n != "" {
			return e.get(n)
		}
		s, err := e.expand(v.text)
		return scalar{'s', s}, err
	case 'n', 'b':
		return scalar{v.kind, v.raw}, nil
	}
	return scalar{}, nil
}

const maxRequestBody = 128 << 10

func (v value) appendJSON(b []byte, e env) ([]byte, error) {
	if len(b) > maxRequestBody {
		return nil, errors.New("the request body is too large")
	}
	var err error
	switch v.kind {
	case 'l':
		b = append(b, '[')
		for i, x := range v.list {
			if i > 0 {
				b = append(b, ',')
			}
			if b, err = x.appendJSON(b, e); err != nil {
				return nil, err
			}
		}
		return append(b, ']'), nil
	case 'm':
		b = append(b, '{')
		for i, f := range v.fields {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(append(b, jsonString(f.name)...), ':')
			if b, err = f.value.appendJSON(b, e); err != nil {
				return nil, err
			}
		}
		return append(b, '}'), nil
	}
	s, err := v.scalar(e)
	return append(b, s.json()...), err
}

// node renders the value for the canonical form.
func (v value) node() *yaml.Node {
	switch v.kind {
	case 's':
		return strNode(v.text.source())
	case 'n':
		tag := "!!int"
		if v.float {
			tag = "!!float"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: v.raw}
	case 'b':
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: v.raw}
	case 'l':
		n := seqNode()
		for _, e := range v.list {
			n.Content = append(n.Content, e.node())
		}
		return n
	case 'm':
		n := mapNode()
		for _, f := range v.fields {
			add(n, f.name, f.value.node())
		}
		return n
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
}

// pointer looks up a JSON pointer (RFC 6901).
func pointer(doc any, ptr string) (any, bool) {
	for _, tok := range strings.Split(ptr, "/")[1:] {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch d := doc.(type) {
		case map[string]any:
			v, ok := d[tok]
			if !ok {
				return nil, false
			}
			doc = v
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(d) || strconv.Itoa(i) != tok {
				return nil, false
			}
			doc = d[i]
		default:
			return nil, false
		}
	}
	return doc, true
}

var pointerRe = regexp.MustCompile(`^(/([^~/]|~[01])*)+$`)
