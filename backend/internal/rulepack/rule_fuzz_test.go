package rulepack

import (
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// FuzzRender: a rule from an untrusted file either is refused or reaches the
// mirror meaning exactly what the file says, apart from its id and score, and
// stays inside its own list item: the rules around it are untouched. Read back
// with a plain decoder, not with the package's own comparison.
func FuzzRender(f *testing.F) {
	for _, s := range []string{
		"rules:\n" + ruleYAML("x", "go", securityMeta) + ruleYAML("y", "C#, java"),
		"rules:\n-\n  id: 'x'\n  languages: [go]\n  severity: ERROR\n  message: >-\n    a\n    b\n  pattern: |\n    a\n      \n    b",
		"rules:\r\n- id: x\r\n  languages: [go]\r\n  severity: ERROR\r\n  message: m\r\n  pattern: |+\r\n    a\r\n\r\n",
		"# c\nrules:\n  # c\n  - id: \"x\" # c\n    mode: taint\n    languages: [py]\n    severity: LOW\n    message: m\n    pattern-sources: [{pattern: a}]\n    pattern-sinks:\n    - pattern: b\n    metadata:\n      impact: LOW\n",
		"rules:\n- id: x\n  message: m\n  severity: ERROR\n  languages: [go]\n  pattern: 'a\n\n    b'\n  metadata:\n    cwe: [\"CWE-1: a\"]\n    impact: HIGH\n  options: {a: yes, 1: ~}\n",
		"rules:\n  - &a\n    id: x\n  - *a\n",
	} {
		f.Add([]byte(s))
	}
	const before, after = "        - id: before\n", "        - id: after\n"
	f.Fuzz(func(t *testing.T, data []byte) {
		rules, bad, err := parseRules(data)
		if err != nil {
			if rules != nil {
				t.Fatal("rules of a refused file")
			}
			return
		}
		var src struct{ Rules []any }
		text := string(data)
		if err := yaml.Unmarshal([]byte(text), &src); err != nil {
			return // e.g. a value its tag doesn't fit: the nodes were compared
		}
		if len(src.Rules) != len(rules) || len(bad) != len(rules) {
			t.Fatalf("%d rules, %d errors for %d rules", len(rules), len(bad), len(src.Rules))
		}
		for i, r := range rules {
			if bad[i] != nil {
				continue
			}
			id := "go.lang.security." + r.id
			item, _, err := r.render(id, "7.5")
			if err != nil {
				continue
			}
			var out struct{ Rules []any }
			if err := yaml.Unmarshal([]byte("rules:\n"+before+item+after), &out); err != nil {
				t.Fatalf("%v:\n%s", err, item)
			}
			if len(out.Rules) != 3 || !reflect.DeepEqual(out.Rules[0], map[string]any{"id": "before"}) || !reflect.DeepEqual(out.Rules[2], map[string]any{"id": "after"}) {
				t.Fatalf("the item leaks into its neighbours: %v\n%s", out.Rules, item)
			}
			got, ok := field(out.Rules[1], "id")
			if !ok || got != id || !ruleIDRe.MatchString(r.id) {
				t.Fatalf("id %v, want %s", got, id)
			}
			want := src.Rules[i]
			setField(out.Rules[1], "id", r.id)
			meta, _ := field(out.Rules[1], "metadata")
			if orig, ok := field(want, "metadata"); ok && orig != nil {
				if _, had := field(orig, "security-severity"); !had {
					if s, ok := field(meta, "security-severity"); ok && s != "7.5" {
						t.Fatalf("score %v", s)
					}
					deleteField(meta, "security-severity")
				}
			}
			if !reflect.DeepEqual(out.Rules[1], want) && !strings.Contains(strings.ToLower(text), ".nan") {
				t.Fatalf("got  %#v\nwant %#v\n%s", out.Rules[1], want, item)
			}
		}
	})
}

// yaml.v3 decodes a mapping into map[string]any, or into map[any]any when a
// key isn't a string.
func field(m any, k string) (any, bool) {
	switch m := m.(type) {
	case map[string]any:
		v, ok := m[k]
		return v, ok
	case map[any]any:
		v, ok := m[k]
		return v, ok
	}
	return nil, false
}

func setField(m any, k string, v any) {
	switch m := m.(type) {
	case map[string]any:
		m[k] = v
	case map[any]any:
		m[k] = v
	}
}

func deleteField(m any, k string) {
	switch m := m.(type) {
	case map[string]any:
		delete(m, k)
	case map[any]any:
		delete(m, k)
	}
}
