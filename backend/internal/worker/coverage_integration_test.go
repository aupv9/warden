//go:build integration

package worker

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

// A rule that leaves the mirror takes none of its issues with it: they stay
// open until a scan that ran the rule doesn't find them. Warden's retired
// guardrails are the exception, and a file Opengrep gave up on fixes nothing.
func TestRemovedRulesKeepTheirIssues(t *testing.T) {
	it := newITest(t)
	it.env.GuardRatio = 1
	hit := func(rule string) st.M {
		return st.M{"ruleId": rule, "level": "error", "message": st.M{"text": "m"}, "locations": []any{st.Loc("/src/app/a.py", 1)}}
	}
	rule := func(id string) st.M { return st.M{"id": id} }
	const guard = "data.rules.warden.unsafe-archive-extract"
	scan := func(results []any, rules ...any) {
		t.Helper()
		it.sb.docs = map[string]st.M{"opengrep": st.Doc(results, rules...)}
		it.sourceScan("opengrep")
	}
	want := func(when string, status map[string]string) {
		t.Helper()
		for id, w := range status {
			var s string
			it.one(fmt.Sprintf(`SELECT status::text FROM issue WHERE project_id = '%s' AND rule_id = '%s'`, it.project, id), &s)
			if s != w {
				t.Errorf("%s: %s is %s, want %s", when, id, s, w)
			}
		}
	}
	scan([]any{hit("data.rules.kept"), hit("data.rules.dropped"), hit(guard)}, rule("data.rules.kept"), rule("data.rules.dropped"), rule(guard))
	want("first scan", map[string]string{"kept": "open", "dropped": "open", "warden.unsafe-archive-extract": "open"})

	// The next mirror has neither dropped nor the guardrail.
	scan([]any{hit("data.rules.kept")}, rule("data.rules.kept"))
	want("rules removed", map[string]string{"kept": "open", "dropped": "open", "warden.unsafe-archive-extract": "fixed"})

	// kept timed out on the file: not finding anything there means nothing.
	// dropped is back, and did finish.
	timedOut := st.Doc([]any{}, rule("data.rules.kept"), rule("data.rules.dropped"))
	timedOut["runs"].([]any)[0].(st.M)["invocations"] = []any{st.M{"toolExecutionNotifications": []any{
		st.M{"descriptor": st.M{"id": "Timeout"}, "level": "warning", "message": st.M{"text": "Timeout when running data.rules.kept on /src/app/a.py:\n "}}}}}
	it.sb.docs = map[string]st.M{"opengrep": timedOut}
	it.sourceScan("opengrep")
	want("timeout", map[string]string{"kept": "open", "dropped": "fixed"})

	// Both finished, and found nothing.
	scan([]any{}, rule("data.rules.kept"), rule("data.rules.dropped"))
	want("both finished", map[string]string{"kept": "fixed", "dropped": "fixed"})
}

func TestScanCoverageIsStored(t *testing.T) {
	it := newITest(t)
	it.env.MirrorDir = t.TempDir()
	_ = os.Mkdir(filepath.Join(it.env.MirrorDir, "opengrep"), 0o700)
	if err := os.WriteFile(filepath.Join(it.env.MirrorDir, "opengrep", "manifest.json"),
		[]byte(`{"version":"1","languages":{"python":1},"rules":{"r1":{"languages":["python"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	it.sb.docs = map[string]st.M{"opengrep": st.Doc([]any{}, st.M{"id": "data.rules.r1"})}
	id := it.sourceScan("opengrep")
	var raw []byte
	it.one(fmt.Sprintf(`SELECT coverage FROM scan WHERE id = '%s'`, id), &raw)
	var c coverage.Report
	if err := json.Unmarshal(raw, &c); err != nil || c.Files != 1 || len(c.Languages) != 1 || c.Languages[0] != (coverage.Language{Name: "python", Files: 1, Rules: 1}) {
		t.Fatalf("%s %v", raw, err)
	}
	// Image scans don't say what they read.
	image, _ := it.imageScan("ghcr.io/acme/api")
	it.env.Images = map[string]string{"trivy": testImages["opengrep"]}
	it.sb.files = map[string]string{"trivy.json": `{"Results":[]}`}
	it.run(image)
	var null bool
	it.one(fmt.Sprintf(`SELECT coverage IS NULL AND status = 'completed' FROM scan WHERE id = '%s'`, image), &null)
	if !null {
		t.Fatal("image scan with coverage")
	}
}
