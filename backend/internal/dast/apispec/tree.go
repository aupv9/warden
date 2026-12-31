package apispec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Limits of the document as written, before anything is built from it.
const (
	maxNodes    = 200_000
	maxNesting  = 100
	maxProblems = 50
)

type kind uint8

const (
	kindMap kind = iota
	kindList
	kindString
	kindNumber
	kindBool
	kindNull
)

// node is a JSON or YAML value with its position: one tree for both syntaxes,
// so both get the same checks. Aliases, tags and duplicate keys never get in.
type node struct {
	kind      kind
	line, col int
	text      string // a scalar as written
	num       float64
	keys      []string // in document order
	fields    map[string]*node
	list      []*node
}

// get returns a mapping's field, nil when n is no mapping or has no such field.
func (n *node) get(key string) *node {
	if n == nil {
		return nil
	}
	return n.fields[key]
}

func (n *node) str() string {
	if n == nil || n.kind != kindString {
		return ""
	}
	return n.text
}

func (n *node) isTrue() bool { return n != nil && n.kind == kindBool && n.text == "true" }

func (n *node) at() (line, col int) {
	if n == nil {
		return 0, 0
	}
	return n.line, n.col
}

// problems is capped so a hostile body can't make the answer large.
type problems struct{ list []Problem }

func (p *problems) add(line, col int, format string, args ...any) {
	if len(p.list) < maxProblems {
		p.list = append(p.list, Problem{Line: line, Column: col, Message: fmt.Sprintf(format, args...)})
	}
}

func (p *problems) node(n *node, format string, args ...any) {
	l, c := n.at()
	p.add(l, c, format, args...)
}

// quote shows a piece of the document in a message.
func quote(s string) string {
	const shown = 80
	long := len(s) > shown*utf8.UTFMax
	if long { // it may be most of the document, and in many messages
		s = s[:shown*utf8.UTFMax]
	}
	r := []rune(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?")))
	if long || len(r) > shown {
		return `"` + string(r[:min(len(r), shown)]) + `…"`
	}
	return `"` + string(r) + `"`
}

func readTree(p *problems, body []byte) *node {
	var root *node
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		root = readJSON(p, body)
	} else {
		root = readYAML(p, body)
	}
	if len(p.list) > 0 {
		return nil
	}
	return root
}

var (
	errTooMany = fmt.Errorf("the document has more than %d values", maxNodes)
	errTooDeep = fmt.Errorf("the document is nested more than %d levels deep", maxNesting)
)

// posError is a syntax problem at a position.
type posError struct {
	line, col int
	msg       string
}

func (e *posError) Error() string { return e.msg }

func report(p *problems, err error) {
	var pe *posError
	if errors.As(err, &pe) {
		p.add(pe.line, pe.col, "%s", pe.msg)
		return
	}
	p.add(0, 0, "%s", err)
}

type jsonReader struct {
	body       []byte
	dec        *json.Decoder
	off        int
	line, col  int
	nodes      int
	duplicates *problems
}

func readJSON(p *problems, body []byte) *node {
	r := &jsonReader{body: body, dec: json.NewDecoder(bytes.NewReader(body)), line: 1, col: 1, duplicates: p}
	r.dec.UseNumber()
	n, err := r.value(0)
	if err == nil {
		r.locate()
		if _, end := r.dec.Token(); !errors.Is(end, io.EOF) {
			err = &posError{r.line, r.col, "text after the end of the JSON document"}
		}
	}
	if err != nil {
		report(p, err)
		return nil
	}
	return n
}

// locate moves line and col to the next token.
func (r *jsonReader) locate() {
	end := int(r.dec.InputOffset())
	for r.off < len(r.body) && (r.off < end || strings.IndexByte(" \t\r\n,:", r.body[r.off]) >= 0) {
		switch c := r.body[r.off]; {
		case c == '\n':
			r.line, r.col = r.line+1, 1
		case c < 0x80 || c >= 0xc0: // not a UTF-8 continuation byte
			r.col++
		}
		r.off++
	}
}

func (r *jsonReader) token() (json.Token, error) {
	r.locate()
	t, err := r.dec.Token()
	if err != nil {
		msg := err.Error()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || msg == "unexpected end of JSON input" {
			msg = "the document ends early"
		}
		return nil, &posError{r.line, r.col, "invalid JSON: " + msg}
	}
	return t, nil
}

func (r *jsonReader) value(depth int) (*node, error) {
	if depth > maxNesting {
		return nil, &posError{r.line, r.col, errTooDeep.Error()}
	}
	if r.nodes++; r.nodes > maxNodes {
		return nil, errTooMany
	}
	t, err := r.token()
	if err != nil {
		return nil, err
	}
	n := &node{line: r.line, col: r.col}
	switch t := t.(type) {
	case string:
		n.kind, n.text = kindString, t
	case json.Number:
		n.kind, n.text = kindNumber, t.String()
		// Out of range is ±Inf, which no use of a number accepts.
		n.num, _ = strconv.ParseFloat(n.text, 64)
	case bool:
		n.kind, n.text = kindBool, strconv.FormatBool(t)
	case nil:
		n.kind = kindNull
	case json.Delim:
		if t == '[' {
			n.kind = kindList
			for r.dec.More() {
				v, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				n.list = append(n.list, v)
			}
		} else {
			n.kind, n.fields = kindMap, map[string]*node{}
			for r.dec.More() {
				k, err := r.token()
				if err != nil {
					return nil, err
				}
				key, line, col := k.(string), r.line, r.col
				v, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				n.set(r.duplicates, key, v, line, col)
			}
		}
		if _, err := r.token(); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// set refuses duplicate keys: which one counts depends on the reader, so what
// a person reviewed might not be what is scanned.
func (n *node) set(p *problems, key string, v *node, line, col int) {
	if _, dup := n.fields[key]; dup {
		p.add(line, col, "duplicate key %s", quote(key))
		return
	}
	n.keys = append(n.keys, key)
	n.fields[key] = v
}

var (
	yamlLine = regexp.MustCompile(`^yaml: line (\d{1,7}): `)
	// A directive starts a line, after what the decoder takes for a line break.
	yamlDirective = regexp.MustCompile(`(?:^|[\r\n\x{85}\x{2028}\x{2029}])\x{FEFF}*%`)
	yamlVersion   = regexp.MustCompile(`^(?:[ \t]*(?:#[^\n]*)?\n)*%YAML[ \t]`)
)

// noDirectives refuses directives before the decoder compares each %TAG with
// all others, and each tag with them: seconds for a small document. A leading
// %YAML becomes a comment: the decoder refuses 1.2, which this reads as well.
func noDirectives(p *problems, body []byte) []byte {
	if m := yamlVersion.Find(body); m != nil {
		body = bytes.Clone(body)
		body[bytes.LastIndexByte(m, '%')] = '#'
	}
	if m := yamlDirective.FindIndex(body); m != nil {
		p.add(1+bytes.Count(body[:m[1]], []byte("\n")), 1, "YAML directives (lines that start with %%) are not supported, but for one %%YAML at the top")
		return nil
	}
	return body
}

func readYAML(p *problems, body []byte) (root *node) {
	if body = noDirectives(p, body); body == nil {
		return nil
	}
	defer func() {
		// Third-party code fed hostile input: a panic is a refused document.
		if recover() != nil {
			p.add(0, 0, "not valid YAML")
			root = nil
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(body))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil {
		msg, line := strings.TrimPrefix(err.Error(), "yaml: "), 0
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			line, _ = strconv.Atoi(m[1])
			msg = err.Error()[len(m[0]):]
		}
		if r := []rune(msg); len(r) > 200 {
			msg = string(r[:200]) + "…"
		}
		p.add(line, 0, "invalid YAML: %s", msg)
		return nil
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		p.add(extra.Line, 0, "must be a single YAML document")
		return nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		p.add(0, 0, "the document is empty")
		return nil
	}
	nodes := 0
	n, err := fromYAML(p, doc.Content[0], 0, &nodes)
	if err != nil {
		report(p, err)
		return nil
	}
	return n
}

func fromYAML(p *problems, y *yaml.Node, depth int, nodes *int) (*node, error) {
	if depth > maxNesting {
		return nil, &posError{y.Line, y.Column, errTooDeep.Error()}
	}
	if *nodes++; *nodes > maxNodes {
		return nil, errTooMany
	}
	n := &node{line: y.Line, col: y.Column}
	switch {
	case y.Kind == yaml.AliasNode || y.Anchor != "":
		return nil, &posError{y.Line, y.Column, "YAML anchors and aliases are not supported; write the value out or use $ref"}
	case y.Style&yaml.TaggedStyle != 0:
		return nil, &posError{y.Line, y.Column, "YAML tags are not supported"}
	}
	switch y.Kind {
	case yaml.SequenceNode:
		n.kind = kindList
		for _, c := range y.Content {
			v, err := fromYAML(p, c, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			n.list = append(n.list, v)
		}
	case yaml.MappingNode:
		n.kind, n.fields = kindMap, map[string]*node{}
		for i := 0; i+1 < len(y.Content); i += 2 {
			k := y.Content[i]
			// Status codes are numbers; their spelling is the key.
			if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || k.Anchor != "" || k.Style&yaml.TaggedStyle != 0 {
				return nil, &posError{k.Line, k.Column, "keys must be plain text (no merge keys, anchors or tags)"}
			}
			v, err := fromYAML(p, y.Content[i+1], depth+1, nodes)
			if err != nil {
				return nil, err
			}
			n.set(p, k.Value, v, k.Line, k.Column)
		}
	default:
		n.kind, n.text = kindString, y.Value
		switch y.Tag {
		case "!!int", "!!float":
			n.kind = kindNumber
			if err := y.Decode(&n.num); err != nil {
				n.kind = kindString
			}
		case "!!bool":
			var b bool
			if y.Decode(&b) == nil {
				n.kind, n.text = kindBool, strconv.FormatBool(b)
			}
		case "!!null":
			n.kind, n.text = kindNull, ""
		}
	}
	return n, nil
}
