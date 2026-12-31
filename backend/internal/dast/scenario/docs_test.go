package scenario

import (
	"os"
	"strings"
	"testing"
)

// What people copy from: the README's example and the web UI's template.
func TestDocumentedScenariosParse(t *testing.T) {
	for file, marks := range map[string][2]string{
		"../../../../README.md":                {"```yaml\nkey: ", "\n```"},
		"../../../../frontend/src/lib/dast.ts": {"SCENARIO_TEMPLATE = `", "`;"},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(string(b), marks[0])
		body, _, end := strings.Cut(rest, marks[1])
		if !ok || !end {
			t.Fatalf("%s: no scenario", file)
		}
		if strings.HasSuffix(marks[0], "key: ") {
			body = "key: " + body
		}
		if _, ps := Parse([]byte(body)); len(ps) > 0 {
			t.Errorf("%s: %+v", file, ps)
		}
	}
}
