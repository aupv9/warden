package sarif

import (
	"fmt"
	"strings"
	"testing"
)

func TestOneIssuePerMatch(t *testing.T) {
	res := func(rule, uri string, line, col, end int) string {
		return fmt.Sprintf(`{"ruleId":%q,"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q},
			"region":{"startLine":%d,"startColumn":%d,"endLine":%d,"endColumn":%d}}}]}`, rule, uri, line, col, line, end)
	}
	noColumns := `{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/b.js"},"region":{"startLine":3}}}]}`
	for _, c := range []struct {
		name, tool string
		results    []string
		want       int
	}{
		{"one sink, three sources", "opengrep", []string{res("r", "src/a.js", 3, 1, 9), res("r", "src/a.js", 3, 1, 9), res("r", "src/a.js", 3, 1, 9)}, 1},
		{"two sinks on one line", "opengrep", []string{res("r", "src/a.js", 3, 1, 9), res("r", "src/a.js", 3, 12, 20)}, 2},
		{"two rules", "opengrep", []string{res("r", "src/a.js", 3, 1, 9), res("s", "src/a.js", 3, 1, 9)}, 2},
		{"two files", "opengrep", []string{res("r", "src/a.js", 3, 1, 9), res("r", "src/b.js", 3, 1, 9)}, 2},
		{"place not exact: keep both", "opengrep", []string{noColumns, noColumns}, 2},
		{"other tools are left alone", "checkov", []string{res("r", "src/a.js", 3, 1, 9), res("r", "src/a.js", 3, 1, 9)}, 2},
	} {
		doc, err := Decode(strings.NewReader(`{"runs":[{"results":[` + strings.Join(c.results, ",") + `]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(doc.(map[string]any), c.tool, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(got), c.want)
		}
	}
}
