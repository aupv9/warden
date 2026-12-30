package rulepack

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Limits of a rule file. Upstream's largest is 22 KB.
const (
	maxRuleFile  = 256 << 10
	maxRuleNodes = 20_000
	maxRuleDepth = 64
	// maxRuleID keeps a full id, with the "data.rules." Opengrep adds, under
	// the 256 characters the SARIF parser keeps.
	maxRuleID = 240
)

var (
	// The rule schema's own pattern. Opengrep refuses the whole config, not
	// just the rule, when an id doesn't match it.
	ruleIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	cweRe    = regexp.MustCompile(`^CWE-0*([0-9]+)`)
)

// languages maps every language name Opengrep v1.30 accepts (`opengrep show
// supported-languages`) to its canonical one, the manifest's. An unknown name
// in one rule makes Opengrep give up on the whole config, so it has to be
// caught here.
var languages = map[string]string{
	"apex": "apex", "bash": "bash", "sh": "bash", "c": "c", "c#": "csharp", "csharp": "csharp",
	"c++": "cpp", "cpp": "cpp", "cairo": "cairo", "circom": "circom", "clojure": "clojure",
	"crystal": "crystal", "dart": "dart", "docker": "dockerfile", "dockerfile": "dockerfile",
	"elixir": "elixir", "ex": "elixir", "generic": "generic", "go": "go", "golang": "go",
	"hack": "hack", "hcl": "terraform", "terraform": "terraform", "tf": "terraform",
	"html": "html", "java": "java", "javascript": "javascript", "js": "javascript",
	"json": "json", "jsonnet": "jsonnet", "julia": "julia", "kotlin": "kotlin", "kt": "kotlin",
	"lisp": "lisp", "lua": "lua", "move_on_aptos": "move_on_aptos", "move_on_sui": "move_on_sui",
	"none": "regex", "regex": "regex", "ocaml": "ocaml", "php": "php", "promql": "promql",
	"proto": "protobuf", "proto3": "protobuf", "protobuf": "protobuf",
	"py": "python", "python": "python", "python2": "python", "python3": "python",
	"ql": "ql", "r": "r", "ruby": "ruby", "rust": "rust", "scala": "scala", "scheme": "scheme",
	"sol": "solidity", "solidity": "solidity", "swift": "swift", "ts": "typescript",
	"typescript": "typescript", "vb": "vb", "vue": "vue", "xml": "xml", "yaml": "yaml",
}

var ruleSeverities = []string{"ERROR", "WARNING", "INFO", "CRITICAL", "HIGH", "MEDIUM", "LOW"}

// rule is one rule of a rule file, with the lines of the file that hold it.
// The mirror gets those lines, not a re-encoding: what a pattern means depends
// on its exact text (block scalars, quoting, what YAML 1.1 reads as a bool).
type rule struct {
	id        string
	langs     []string // canonical, sorted
	severity  string
	taint     bool
	message   string
	meta      map[string][]string // the metadata's scalars and lists of scalars
	node      *yaml.Node
	lines     []string
	firstLine int // 1-based line of lines[0] in the file
	col       int // 0-based column of the list item
}

func (r *rule) metaOne(key string) string {
	if v := r.meta[key]; len(v) == 1 {
		return v[0]
	}
	return ""
}

// cwes are the rule's CWE numbers, without leading zeros.
func (r *rule) cwes() []string {
	var out []string
	for _, v := range r.meta["cwe"] {
		if m := cweRe.FindStringSubmatch(v); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// confidence is high, medium, low, or "" when the rule states none.
func (r *rule) confidence() string {
	c := strings.ToLower(r.metaOne("confidence"))
	if c == "high" || c == "medium" || c == "low" {
		return c
	}
	return ""
}

var errNoRules = errors.New("not a rule file")

// parseRules parses a rule file from an untrusted tree. A problem that keeps
// one rule from being used is in that rule's error (bad, by index); err is for
// the whole file.
func parseRules(data []byte) (rules []*rule, bad []error, err error) {
	if len(data) > maxRuleFile {
		return nil, nil, fmt.Errorf("larger than %d bytes", maxRuleFile)
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, nil, errors.New("not UTF-8 text")
	}
	// YAML reads CRLF as a line feed. A lone CR, NEL, LS or PS is a line break
	// to some readers and not to others: refused, as lines matter here.
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	if bytes.ContainsAny(data, "\r\u0085\u2028\u2029") {
		return nil, nil, errors.New("holds a line break other than LF or CRLF")
	}
	doc, err := decodeYAML(data)
	if err != nil {
		return nil, nil, err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		// The last value of a file without a final line feed has none either,
		// but gets one once another rule follows it: strip it there instead.
		if data, doc, err = endWithLF(data, doc); err != nil {
			return nil, nil, err
		}
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode {
		return nil, nil, errNoRules
	}
	var list *yaml.Node
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value != "rules" {
			if len(top.Content) == 2 {
				return nil, nil, errNoRules
			}
			return nil, nil, fmt.Errorf("top-level key %q: only \"rules\" is allowed", clip(top.Content[i].Value))
		}
		list = top.Content[i+1]
	}
	if list == nil {
		return nil, nil, errNoRules
	}
	if list.Kind != yaml.SequenceNode || list.Style&yaml.FlowStyle != 0 {
		return nil, nil, errors.New("\"rules\" must be a block list")
	}
	lines := strings.SplitAfter(string(data), "\n")
	starts := make([]int, 0, len(list.Content)+1)
	for _, n := range list.Content {
		starts = append(starts, itemStart(lines, n))
	}
	starts = append(starts, len(lines))
	for i, n := range list.Content {
		r, rerr := parseRule(n, lines, starts[i], starts[i+1])
		rules, bad = append(rules, r), append(bad, rerr)
	}
	return rules, bad, nil
}

// itemStart is the index of the line with n's dash: n's own line, or one above
// it with nothing else in between ("-" on its own line). -1: not found.
func itemStart(lines []string, n *yaml.Node) int {
	for i := min(n.Line, len(lines)) - 1; i >= 0; i-- {
		if s := strings.TrimLeft(lines[i], " "); strings.HasPrefix(s, "-") {
			return i
		} else if i < n.Line-1 && s != "\n" && s[0] != '#' {
			break
		}
	}
	return -1
}

// parseRule reads one rule: enough to know that Opengrep will take it (a
// config it can't take at all stops every scan) and to choose by. The patterns
// themselves only the scanner can check (see CheckLoaded).
func parseRule(n *yaml.Node, lines []string, start, end int) (*rule, error) {
	r := &rule{node: n, meta: map[string][]string{}}
	if n.Kind != yaml.MappingNode || n.Style&yaml.FlowStyle != 0 {
		return r, errors.New("a rule must be a block mapping")
	}
	f := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		f[n.Content[i].Value] = n.Content[i+1]
	}
	if id := f["id"]; id != nil && id.Kind == yaml.ScalarNode {
		r.id = id.Value
	}
	if !ruleIDRe.MatchString(r.id) || len(r.id) > maxRuleID {
		id := r.id
		r.id = ""
		return r, fmt.Errorf("id %q must be 1-%d letters, digits, '.', '_' or '-'", clip(id), maxRuleID)
	}
	for _, k := range []string{"message", "severity"} {
		if v := f[k]; v == nil || v.Kind != yaml.ScalarNode || v.Tag != "!!str" || v.Value == "" {
			return r, fmt.Errorf("missing %s", k)
		}
	}
	r.message, r.severity = f["message"].Value, f["severity"].Value
	if !slices.Contains(ruleSeverities, r.severity) {
		return r, fmt.Errorf("unknown severity %q", clip(r.severity))
	}
	if err := r.readLanguages(f["languages"]); err != nil {
		return r, err
	}
	if err := checkMode(f); err != nil {
		return r, err
	}
	r.taint = f["mode"] != nil && f["mode"].Value == "taint"
	if m := f["metadata"]; m != nil {
		if m.Kind != yaml.MappingNode {
			return r, errors.New("metadata must be a mapping")
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := m.Content[i].Value, m.Content[i+1]
			switch v.Kind {
			case yaml.ScalarNode:
				r.meta[k] = []string{v.Value}
			case yaml.SequenceNode:
				for _, e := range v.Content {
					if e.Kind == yaml.ScalarNode {
						r.meta[k] = append(r.meta[k], e.Value)
					}
				}
			}
		}
	}

	// The item's lines, from its dash to the next item's.
	if start < 0 || start >= end {
		return r, errors.New("the rule's lines can't be told apart")
	}
	r.lines, r.firstLine, r.col = lines[start:end], start+1, strings.IndexByte(lines[start], '-')
	return r, nil
}

func (r *rule) readLanguages(v *yaml.Node) error {
	if v == nil || v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
		return errors.New("languages must be a non-empty list")
	}
	for _, e := range v.Content {
		c, ok := languages[strings.ToLower(e.Value)] // Opengrep takes "C#" too
		if !ok || e.Kind != yaml.ScalarNode {
			return fmt.Errorf("unknown language %q", clip(e.Value))
		}
		if !slices.Contains(r.langs, c) {
			r.langs = append(r.langs, c)
		}
	}
	slices.Sort(r.langs)
	// Opengrep drops such a rule: "invalid language generic".
	if len(v.Content) > 1 && (slices.Contains(r.langs, "generic") || slices.Contains(r.langs, "regex")) {
		return errors.New("generic and regex can't be combined with another language")
	}
	return nil
}

// checkMode: search and taint rules only. The other modes change what further
// rules scan (extract) or run over other rules' results (join).
func checkMode(f map[string]*yaml.Node) error {
	mode := "search"
	if m := f["mode"]; m != nil {
		mode = m.Value
	}
	need := []string{"pattern", "patterns", "pattern-either", "pattern-regex", "match"}
	switch mode {
	case "search":
	case "taint":
		if f["taint"] != nil {
			return nil
		}
		if f["pattern-sources"] == nil || f["pattern-sinks"] == nil {
			return errors.New("a taint rule needs pattern-sources and pattern-sinks")
		}
		return nil
	default:
		return fmt.Errorf("unsupported mode %q", clip(mode))
	}
	for _, k := range need {
		if f[k] != nil {
			return nil
		}
	}
	return errors.New("no pattern")
}

// itemCol is the column every rule has in the mirror's files.
const itemCol = 8

// render returns the rule as an item of a "rules:" list indented by itemCol:
// its own lines with the id replaced by newID and, unless score is "" or the
// rule has one, a security-severity in its metadata. want is that item as a
// tree. The text is parsed again and must be exactly want, so an edit that
// means anything else is an error and never reaches a scan.
func (r *rule) render(newID, score string) (text string, want *yaml.Node, err error) {
	want = clone(r.node)
	lines := slices.Clone(r.lines)
	at := func(n *yaml.Node) (int, int, bool) { // index into lines, byte column
		l, c := n.Line-r.firstLine, n.Column-1
		return l, c, l >= 0 && l < len(lines) && c >= 0 && c <= len(lines[l])
	}

	var insertAt int
	var insert string
	for i := 0; i+1 < len(want.Content); i += 2 {
		k, v := want.Content[i], want.Content[i+1]
		switch k.Value {
		case "id":
			l, c, ok := at(v)
			quoted := v.Value
			switch {
			case v.Style&yaml.DoubleQuotedStyle != 0:
				quoted = `"` + v.Value + `"`
			case v.Style&yaml.SingleQuotedStyle != 0:
				quoted = "'" + v.Value + "'"
			}
			if !ok || !strings.HasPrefix(lines[l][c:], quoted) {
				return "", nil, errors.New("can't find the id in the rule's text")
			}
			lines[l] = lines[l][:c] + strings.Replace(quoted, v.Value, newID, 1) + lines[l][c+len(quoted):]
			v.Value = newID
		case "metadata":
			if score == "" || r.meta["security-severity"] != nil || len(v.Content) == 0 {
				continue
			}
			l, c, ok := at(v.Content[0])
			if !ok || v.Style&yaml.FlowStyle != 0 || strings.Trim(lines[l][:c], " ") != "" {
				return "", nil, errors.New("metadata must be a block mapping")
			}
			insertAt, insert = l, strings.Repeat(" ", c)+"security-severity: "+strconv.Quote(score)+"\n"
			v.Content = append([]*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "security-severity"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: score, Style: yaml.DoubleQuotedStyle},
			}, v.Content...)
		}
	}
	if insert != "" {
		lines = slices.Insert(lines, insertAt, insert)
	}

	if r.col > itemCol {
		return "", nil, fmt.Errorf("the rule is indented by more than %d columns", itemCol)
	}
	pad := strings.Repeat(" ", itemCol-r.col)
	var b strings.Builder
	for _, l := range lines {
		if l == "" {
			continue
		}
		// A line of only spaces may be content of a block scalar.
		if l != "\n" {
			b.WriteString(pad)
		}
		b.WriteString(l)
	}
	text = b.String()
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	got, err := decodeList(text)
	if err != nil {
		return "", nil, fmt.Errorf("the edited rule: %w", err)
	}
	if len(got) != 1 || !sameTree(got[0], want) {
		return "", nil, errors.New("editing the rule's text would change its meaning")
	}
	return text, want, nil
}

// decodeList parses rendered items back.
func decodeList(items string) ([]*yaml.Node, error) {
	doc, err := decodeAny([]byte("rules:\n" + items))
	if err != nil {
		return nil, err
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode || len(top.Content) != 2 || top.Content[1].Kind != yaml.SequenceNode {
		return nil, errors.New("not a rule list")
	}
	return top.Content[1].Content, nil
}

// endWithLF ends data with a line feed without changing what it says: a block
// scalar that runs to the end of the file may have to drop the new line feed.
func endWithLF(data []byte, doc *yaml.Node) ([]byte, *yaml.Node, error) {
	out := append(slices.Clone(data), '\n')
	if got, err := decodeYAML(out); err == nil && sameTree(got, doc) {
		return out, got, nil
	}
	last := doc
	for len(last.Content) > 0 {
		last = last.Content[len(last.Content)-1]
	}
	lines := strings.SplitAfter(string(out), "\n")
	if last.Line > 0 && last.Line <= len(lines) {
		lines[last.Line-1] = strings.TrimRight(lines[last.Line-1], " \n") + "-\n" // "|" → "|-"
		out = []byte(strings.Join(lines, ""))
		if got, err := decodeYAML(out); err == nil && sameTree(got, doc) {
			return out, got, nil
		}
	}
	return nil, nil, errors.New("no line feed at the end of the file, and adding one would change it")
}

// decodeYAML parses one document and refuses everything a rule doesn't need:
// anchors and aliases (billion laughs), merge keys, explicit tags, duplicate
// keys (Opengrep refuses the whole config), and trees over the limits.
func decodeYAML(data []byte) (*yaml.Node, error) {
	doc, err := decodeAny(data)
	if err != nil {
		return nil, err
	}
	type item struct {
		n     *yaml.Node
		depth int
	}
	stack := []item{{doc, 0}}
	for count := 0; len(stack) > 0; count++ {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := it.n
		switch {
		case count > maxRuleNodes:
			return nil, fmt.Errorf("more than %d YAML nodes", maxRuleNodes)
		case it.depth > maxRuleDepth:
			return nil, fmt.Errorf("line %d: nested more than %d levels deep", n.Line, maxRuleDepth)
		case n.Kind == yaml.AliasNode || n.Anchor != "":
			return nil, fmt.Errorf("line %d: YAML anchors and aliases are not allowed", n.Line)
		case n.Style&yaml.TaggedStyle != 0:
			return nil, fmt.Errorf("line %d: YAML tags are not allowed", n.Line)
		}
		if n.Kind == yaml.MappingNode {
			seen := map[string]bool{}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" {
					return nil, fmt.Errorf("line %d: keys must be plain strings", k.Line)
				}
				if seen[k.Value] {
					return nil, fmt.Errorf("line %d: duplicate key %q", k.Line, clip(k.Value))
				}
				seen[k.Value] = true
			}
		}
		for _, c := range n.Content {
			stack = append(stack, item{c, it.depth + 1})
		}
	}
	return doc, nil
}

func decodeAny(data []byte) (doc *yaml.Node, err error) {
	defer func() {
		// Third-party parser, hostile input: a panic there is a refused file.
		if p := recover(); p != nil {
			doc, err = nil, errors.New("not valid YAML")
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var n, extra yaml.Node
	if err := dec.Decode(&n); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errNoRules
		}
		return nil, fmt.Errorf("not valid YAML: %s", clip(err.Error()))
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one YAML document")
	}
	if n.Kind != yaml.DocumentNode || len(n.Content) != 1 {
		return nil, errNoRules
	}
	return &n, nil
}

// sameTree: the same YAML apart from comments and positions.
func sameTree(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || a.Style != b.Style || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameTree(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

func clone(n *yaml.Node) *yaml.Node {
	c := *n
	c.Content = make([]*yaml.Node, len(n.Content))
	for i := range n.Content {
		c.Content[i] = clone(n.Content[i])
	}
	return &c
}

// clip bounds untrusted text in an error message (shown with %q).
func clip(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:80]) + "…"
	}
	return s
}
