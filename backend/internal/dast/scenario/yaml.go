package scenario

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// The YAML is walked as a yaml.Node tree, like internal/rules does, so
// anchors, aliases (billion laughs), merge keys and tags are refused before
// anything is built from them.
const (
	maxDepth    = 16
	maxNodes    = 5000
	maxProblems = 50
)

// problems collects what is wrong, capped so a hostile body can't make the
// answer large.
type problems struct{ list []Problem }

func (p *problems) add(line, col int, format string, args ...any) {
	if len(p.list) < maxProblems {
		p.list = append(p.list, Problem{Line: line, Column: col, Message: fmt.Sprintf(format, args...)})
	}
}

func (p *problems) at(n *yaml.Node, format string, args ...any) {
	p.add(n.Line, n.Column, format, args...)
}

// decodeYAML returns the root node of the only document, or nil with problems.
func decodeYAML(p *problems, body []byte) (root *yaml.Node) {
	defer func() {
		// The decoder is third-party code fed hostile input; a panic there
		// is a refused body, not a crashed API.
		if recover() != nil {
			p.add(0, 0, "the scenario is not valid YAML")
			root = nil
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(body))
	var n, extra yaml.Node
	if err := dec.Decode(&n); err != nil {
		if errors.Is(err, io.EOF) {
			p.add(0, 0, "the scenario is empty")
		} else {
			yamlProblem(p, err)
		}
		return nil
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		p.add(extra.Line, 0, "the scenario must be a single YAML document")
		return nil
	}
	if n.Kind != yaml.DocumentNode || len(n.Content) != 1 {
		p.add(0, 0, "the scenario is empty")
		return nil
	}
	return n.Content[0]
}

var yamlLineRe = regexp.MustCompile(`^yaml: line (\d{1,7}): `)

func yamlProblem(p *problems, err error) {
	msg, line := err.Error(), 0
	if m := yamlLineRe.FindStringSubmatch(msg); m != nil {
		line, _ = strconv.Atoi(m[1])
		msg = msg[len(m[0]):]
	}
	p.add(line, 0, "invalid YAML: %s", shorten(strings.TrimPrefix(msg, "yaml: "), 200))
}

// checkTree refuses the YAML a scenario doesn't need and that would make what
// is stored differ from what was read, and bounds depth and size.
func checkTree(p *problems, root *yaml.Node) bool {
	count, before := 0, len(p.list)
	var walk func(n *yaml.Node, depth int) bool
	walk = func(n *yaml.Node, depth int) bool {
		if count++; count > maxNodes {
			p.add(0, 0, "the scenario has more than %d YAML nodes", maxNodes)
			return false
		}
		if depth > maxDepth {
			p.at(n, "the scenario is nested more than %d levels deep", maxDepth)
			return false
		}
		switch {
		case n.Kind == yaml.AliasNode:
			p.at(n, "YAML aliases are not allowed")
			return len(p.list) < maxProblems
		case n.Anchor != "":
			p.at(n, "YAML anchors are not allowed")
		case n.Style&yaml.TaggedStyle != 0:
			p.at(n, "YAML tags are not allowed")
		}
		switch n.Kind {
		case yaml.ScalarNode:
			checkText(p, n, "a value", n.Value, maxText, true)
		case yaml.MappingNode:
			seen := map[string]bool{}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				switch {
				case k.Tag == "!!merge":
					p.at(k, "YAML merge keys (<<) are not allowed")
				case k.Kind != yaml.ScalarNode || k.Tag != "!!str":
					p.at(k, "names must be plain strings; quote this one")
				case seen[k.Value]:
					p.at(k, "duplicate field %s", quote(k.Value))
				}
				seen[k.Value] = true
			}
		}
		for _, c := range n.Content {
			if !walk(c, depth+1) {
				return false
			}
		}
		return len(p.list) < maxProblems
	}
	walk(root, 0)
	return len(p.list) == before
}

// checkBytes refuses what no scenario needs anywhere, comments included:
// invalid UTF-8, NUL and bidirectional controls, which can make text read
// differently from what it does to the person approving it.
func checkBytes(p *problems, body []byte) bool {
	line, col := 1, 1
	for i := 0; i < len(body); {
		r, n := utf8.DecodeRune(body[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			p.add(line, col, "the scenario is not valid UTF-8")
			return false
		case r == 0:
			p.add(line, col, "the scenario contains a NUL character")
			return false
		case isBidi(r):
			p.add(line, col, "the scenario contains a Unicode bidirectional control character (U+%04X)", r)
			return false
		}
		if r == '\n' {
			line, col = line+1, 1
		} else {
			col++
		}
		i += n
	}
	return true
}

func isBidi(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
}

// printable: no control, format (zero-width, tag) or private characters; the
// zero-width joiner is allowed because emoji need it.
func printable(r rune) bool {
	switch {
	case r >= 0x20 && r < 0x7f, r == 0x200D:
		return true
	case r == utf8.RuneError, r == 0x2028, r == 0x2029, isBidi(r), unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co):
		return false
	}
	return unicode.IsPrint(r) || unicode.IsSpace(r)
}

func checkText(p *problems, n *yaml.Node, what, s string, limit int, multiline bool) bool {
	if len(s) > limit {
		p.at(n, "%s is %d bytes; the limit is %d", what, len(s), limit)
		return false
	}
	for _, r := range s {
		if r == '\t' || r == '\n' && multiline {
			continue
		}
		if !printable(r) {
			p.at(n, "%s contains a control or unprintable character (U+%04X)", what, r)
			return false
		}
	}
	return true
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// quote shows a name from the body in a message.
func quote(s string) string { return strconv.Quote(shorten(s, 64)) }

// Rendering.

func encodeYAML(n *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var yaml11Words = []string{"y", "yes", "n", "no", "true", "false", "on", "off", "null", "~", "=", "<<", ".inf", ".nan"}

// strNode is a string node, quoted when YAML 1.1 or 1.2 would read it as
// something else, or when its white space is easy to lose.
func strNode(s string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
	switch {
	case s == "", slices.Contains(yaml11Words, strings.ToLower(s)), strings.ContainsAny(s[:1], "0123456789+-."),
		strings.Contains(s, "\t"), strings.Contains(s, " \n"), strings.Contains(s, "\n "), strings.HasSuffix(s, "\n\n"),
		strings.TrimSpace(s) != strings.TrimSuffix(s, "\n"):
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

func mapNode() *yaml.Node { return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"} }

func seqNode(items ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}
}

func add(m *yaml.Node, key string, v *yaml.Node) { m.Content = append(m.Content, strNode(key), v) }

func intNode(i int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(i)}
}

func flow(n *yaml.Node) *yaml.Node { n.Style |= yaml.FlowStyle; return n }
