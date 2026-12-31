package gate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

var today = time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)

func writeSarif(t *testing.T, level string) string {
	t.Helper()
	doc := st.Doc([]any{st.M{"ruleId": "r", "level": level, "message": st.M{"text": "m"}, "locations": []any{st.Loc("a.py", 1, "x")}}})
	b, _ := json.Marshal(doc)
	p := filepath.Join(t.TempDir(), level+".sarif")
	_ = os.WriteFile(p, b, 0o644)
	return p
}

func run(t *testing.T, opts Options) (int, string) {
	t.Helper()
	opts.Today = today
	var out bytes.Buffer
	code, err := Run(opts, &out)
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String()
}

func writeBaseline(t *testing.T, entries map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(entries)
	p := filepath.Join(t.TempDir(), "baseline.json")
	_ = os.WriteFile(p, b, 0o644)
	return p
}

func TestGateBlocksAndBaselineAccepts(t *testing.T) {
	f := writeSarif(t, "error")
	code, out := run(t, Options{Inputs: []Input{{Tool: "opengrep", File: f}}, FailOn: severity.High})
	if code != 1 {
		t.Fatalf("code %d\n%s", code, out)
	}
	var fp string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "fingerprint") {
			fs := strings.Fields(line)
			fp = fs[len(fs)-1]
		}
	}
	bl := writeBaseline(t, map[string]any{fp: map[string]string{
		"reason": "test fixture, not production code", "expires": today.AddDate(0, 0, 30).Format(time.DateOnly),
	}})
	if code, out := run(t, Options{Inputs: []Input{{Tool: "opengrep", File: f}}, FailOn: severity.High, Baseline: bl}); code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
}

func fingerprintOf(t *testing.T, f string) string {
	t.Helper()
	report := filepath.Join(t.TempDir(), "r.json")
	run(t, Options{Inputs: []Input{{Tool: "opengrep", File: f}}, JSONOut: report})
	var rows []Row
	b, _ := os.ReadFile(report)
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 {
		t.Fatal(err, rows)
	}
	return rows[0].Fingerprint
}

func TestGateIgnoresInvalidBaselineEntries(t *testing.T) {
	f := writeSarif(t, "error")
	fp := fingerprintOf(t, f)
	for name, entry := range map[string]any{
		"expired":     map[string]string{"reason": "long enough reason here....", "expires": "2020-01-01"},
		"too far out": map[string]string{"reason": "long enough reason here....", "expires": today.AddDate(0, 0, 181).Format(time.DateOnly)},
		"short":       map[string]string{"reason": "too short", "expires": today.AddDate(0, 0, 30).Format(time.DateOnly)},
		"no expiry":   map[string]string{"reason": "long enough reason here...."},
		"bad date":    map[string]string{"reason": "long enough reason here....", "expires": "soon"},
		"wrong type":  []string{"x"},
	} {
		code, out := run(t, Options{Inputs: []Input{{Tool: "opengrep", File: f}}, FailOn: severity.High, Baseline: writeBaseline(t, map[string]any{fp: entry})})
		if code != 1 || !strings.Contains(out, "baseline:") {
			t.Errorf("%s: code %d\n%s", name, code, out)
		}
	}
}

func TestGatePassesBelowThreshold(t *testing.T) {
	if code, out := run(t, Options{Inputs: []Input{{Tool: "opengrep", File: writeSarif(t, "warning")}}}); code != 0 {
		t.Fatalf("code %d\n%s", code, out)
	}
}

func TestMissingBaselineFileIsEmpty(t *testing.T) {
	acc, probs, err := LoadBaseline(filepath.Join(t.TempDir(), "nope.json"), today)
	if err != nil || len(acc) != 0 || len(probs) != 0 {
		t.Fatal(acc, probs, err)
	}
}

// Checkov findings are rated by the embedded table (OSS Checkov has no
// severities); a check the table doesn't know stays medium. The severity
// isn't part of the fingerprint, so baselines written before the table
// still match.
func TestGateRatesCheckovByTable(t *testing.T) {
	doc := st.Doc([]any{
		st.M{"ruleId": "CKV_K8S_16", "level": "error", "message": st.M{"text": "Container should not be privileged"},
			"locations": []any{st.Loc("deploy/pod.yaml", 9, "privileged: true")}},
		st.M{"ruleId": "CKV_XYZ_999999", "level": "error", "message": st.M{"text": "custom"},
			"locations": []any{st.Loc("deploy/pod.yaml", 3, "kind: Pod")}},
	})
	b, _ := json.Marshal(doc)
	f := filepath.Join(t.TempDir(), "checkov.sarif")
	_ = os.WriteFile(f, b, 0o644)

	report := filepath.Join(t.TempDir(), "r.json")
	code, out := run(t, Options{Inputs: []Input{{Tool: "checkov", File: f}}, FailOn: severity.High, JSONOut: report})
	if code != 1 {
		t.Fatalf("a privileged container must block at high: code %d\n%s", code, out)
	}
	var rows []Row
	rb, _ := os.ReadFile(report)
	if err := json.Unmarshal(rb, &rows); err != nil || len(rows) != 2 {
		t.Fatal(err, rows)
	}
	got := map[string]Row{}
	for _, r := range rows {
		got[r.Rule] = r
	}
	if got["CKV_K8S_16"].Severity != string(severity.Checkov("CKV_K8S_16", severity.CheckovTable())) ||
		got["CKV_K8S_16"].Severity != "high" || got["CKV_XYZ_999999"].Severity != "medium" {
		t.Fatalf("%+v", rows)
	}

	plain, err := sarif.Parse(st.RoundTrip(doc), "checkov", sarif.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range fingerprint.Assign(plain, sarif.Finding.Key, sarif.Finding.Line) {
		if item.Finding.Severity != severity.Medium || got[item.Finding.RuleID].Fingerprint != item.Fingerprint {
			t.Fatalf("fingerprint changed with the table: %+v vs %+v", item, got[item.Finding.RuleID])
		}
	}
}

// Two rules on one call are one row, as they are one issue; the baseline
// speaks for one rule, not for the flaw.
func TestGateMergesRulesOfOneFlaw(t *testing.T) {
	result := func(rule, level string) any {
		return st.M{"ruleId": rule, "level": level, "message": st.M{"text": "m"}, "locations": []any{st.M{"physicalLocation": st.M{
			"artifactLocation": st.M{"uri": "a.py"},
			"region":           st.M{"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 9, "snippet": st.M{"text": "x"}}}}}}
	}
	rule := func(id string) any {
		return st.M{"id": id, "properties": st.M{"tags": []any{"CWE-78: OS Command Injection"}}}
	}
	doc := st.M{"runs": []any{st.M{
		"tool":    st.M{"driver": st.M{"name": "o", "rules": []any{rule("wdn.a"), rule("b.audit")}}},
		"results": []any{result("b.audit", "error"), result("wdn.a", "warning")},
	}}}
	b, _ := json.Marshal(doc)
	f := filepath.Join(t.TempDir(), "x.sarif")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "r.json")
	gate := func(accept ...string) (int, string, []Row) {
		entries := map[string]any{}
		for _, fp := range accept {
			entries[fp] = map[string]string{"reason": "long enough reason here....", "expires": today.AddDate(0, 0, 30).Format(time.DateOnly)}
		}
		code, out := run(t, Options{Inputs: []Input{{Tool: "opengrep", File: f}}, FailOn: severity.High, JSONOut: report, Baseline: writeBaseline(t, entries)})
		var rows []Row
		b, _ := os.ReadFile(report)
		if err := json.Unmarshal(b, &rows); err != nil {
			t.Fatal(err)
		}
		return code, out, rows
	}
	code, out, rows := gate()
	if code != 1 || len(rows) != 1 || rows[0].Rule != "wdn.a" || rows[0].Severity != "high" || len(rows[0].Also) != 1 ||
		!strings.Contains(out, "high=1, medium=0") || !strings.Contains(out, "also b.audit, fingerprint "+rows[0].Also[0].Fingerprint) {
		t.Fatalf("%d\n%s%+v", code, out, rows)
	}
	own, other := rows[0].Fingerprint, rows[0].Also[0].Fingerprint
	if code, _, rows = gate(own); code != 1 || len(rows) != 2 {
		t.Fatalf("accepting one rule accepted another: %d %+v", code, rows)
	}
	if code, _, rows = gate(other); code != 0 || len(rows) != 2 || rows[0].Accepted == rows[1].Accepted {
		t.Fatalf("%d %+v", code, rows)
	}
	if code, _, _ = gate(own, other); code != 0 {
		t.Fatal(code)
	}
}

// Opengrep's and Joern's findings of one flaw are one row, as they are one issue.
func TestGateMergesTheTwoTools(t *testing.T) {
	write := func(rule, uri string) string {
		doc := st.M{"runs": []any{st.M{
			"tool": st.M{"driver": st.M{"rules": []any{st.M{"id": rule, "shortDescription": st.M{"text": "t"}, "properties": st.M{"tags": []any{"CWE-78"}}}}}},
			"results": []any{st.M{"ruleId": rule, "level": "error", "message": st.M{"text": "m"}, "locations": []any{st.M{"physicalLocation": st.M{
				"artifactLocation": st.M{"uri": uri}, "region": st.M{"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 9}}}}}},
		}}}
		b, _ := json.Marshal(doc)
		f := filepath.Join(t.TempDir(), "x.sarif")
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	src, report := t.TempDir(), filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(filepath.Join(src, "a.py"), []byte("run(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const flow = "wdn.flow.python.command-injection"
	code, out := run(t, Options{Inputs: []Input{{Tool: "joern", File: write(flow, "a.py")}, {Tool: "opengrep", File: write("wdn.a", "/src/a.py")}},
		FailOn: severity.High, JSONOut: report, SourceRoot: src})
	var rows []Row
	b, _ := os.ReadFile(report)
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	if code != 1 || len(rows) != 1 || rows[0].Tool != "opengrep" || rows[0].Rule != "wdn.a" || len(rows[0].Also) != 1 || rows[0].Also[0].Rule != flow {
		t.Fatalf("%d\n%s%+v", code, out, rows)
	}
}
