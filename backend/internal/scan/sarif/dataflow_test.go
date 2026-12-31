package sarif_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

// step is a trace location as Opengrep writes it, with the code it quotes.
func step(uri any, line any, code string) st.M {
	msg := st.M{"text": "Propagator : '" + code + "' @ 'x'"}
	return st.M{"nestingLevel": 0, "location": st.M{"message": msg, "physicalLocation": st.M{
		"artifactLocation": st.M{"uri": uri},
		"region":           st.M{"startLine": line, "endLine": line, "message": msg, "snippet": st.M{"text": code}}}}}
}

func flowDoc(ruleID string, locs any) st.M {
	return st.Doc([]any{st.M{"ruleId": ruleID, "message": st.M{"text": "m"}, "locations": []any{st.Loc("/src/app/a.py", 9)},
		"codeFlows": []any{st.M{"threadFlows": []any{st.M{"locations": locs}}}}}})
}

func flowOf(t *testing.T, locs any) []sarif.FlowStep {
	t.Helper()
	return one(t, parse(t, flowDoc("r", locs), "opengrep", sarif.Options{RootDir: "app"})).DataFlow
}

func render(steps []sarif.FlowStep) string {
	var out []string
	for _, s := range steps {
		out = append(out, fmt.Sprintf("%s %s:%d", s.Kind, s.FilePath, s.Line))
	}
	return strings.Join(out, ", ")
}

// testdata/opengrep-taint.sarif is the output of the pinned Opengrep image run
// like a scan (rules in /data/rules and /rules, the upload in /src) with
// --taint-intrafile --dataflow-traces.
func TestOpengrepRealTaintOutput(t *testing.T) {
	doc, err := sarif.Load(filepath.Join("testdata", "opengrep-taint.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sarif.Parse(doc, "opengrep", sarif.Options{RootDir: "shop-main",
		OrgRules: map[string]severity.Severity{"org.taint": severity.High}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		if f.FilePath != "app/a.py" {
			t.Fatalf("path %q", f.FilePath)
		}
		key := fmt.Sprintf("%s:%d", f.RuleID, f.Line())
		got[key] = fmt.Sprintf("%s/%s %s", f.Severity, f.Confidence, render(f.DataFlow))
		// No code, not even an org rule's (its other fields are checked in
		// TestOrgOpengrepFindingCarriesNoMatchedCode).
		b, _ := json.Marshal(f.DataFlow)
		for _, code := range []string{"flask", "execute", "Source:", "Propagator", "Call:"} {
			if strings.Contains(string(b), code) {
				t.Errorf("%s: %q in the data flow: %s", key, code, b)
			}
		}
	}
	const before = "source app/a.py:12, step app/a.py:13, step app/a.py:14, step app/a.py:4, step app/a.py:3, step app/a.py:14, "
	const viaRun = before + "step app/a.py:16, step app/a.py:7, sink app/a.py:8"
	const direct = before + "sink app/a.py:17"
	want := map[string]string{
		"python.taint-sql:8":  "critical/high " + viaRun, // security-severity 9.3
		"python.taint-sql:17": "critical/high " + direct,
		"python.taint-low:8":  "medium/low " + viaRun, // level error, but low confidence and score 5.0
		"python.taint-low:17": "medium/low " + direct,
		"python.taint-req:8":  "low/ " + viaRun, // no metadata: level note
		"python.taint-req:17": "low/ " + direct,
		"python.plain:15":     "medium/medium ", // a search rule: no trace
		// The org's severity stands, whatever confidence its metadata states.
		"org.taint:8":  "high/low " + viaRun,
		"org.taint:17": "high/low " + direct,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s:\n got %s\nwant %s", k, got[k], w)
		}
	}
	if len(got) != len(want) || len(fs) != len(want) {
		t.Fatalf("%d findings, %v", len(fs), got)
	}
}

func TestDataFlowLongTraceKeepsBothEnds(t *testing.T) {
	var locs []any
	for i := 1; i <= 5000; i++ {
		locs = append(locs, step("/src/app/a.py", i, "x"))
	}
	got := flowOf(t, locs)
	if len(got) != sarif.MaxFlowSteps {
		t.Fatalf("%d steps", len(got))
	}
	for i, s := range got {
		line, kind := i+1, "step"
		if i >= sarif.MaxFlowSteps/2 {
			line = 5000 - (sarif.MaxFlowSteps - 1 - i)
		}
		switch i {
		case 0:
			kind = "source"
		case sarif.MaxFlowSteps - 1:
			kind = "sink"
		}
		if s.Line != line || s.Kind != kind {
			t.Fatalf("step %d: %+v, want %s at %d", i, s, kind, line)
		}
	}
	// Exactly the cap, and one more.
	if got := flowOf(t, locs[:sarif.MaxFlowSteps]); len(got) != sarif.MaxFlowSteps || got[25].Line != 26 {
		t.Fatal(render(got))
	}
	if got := flowOf(t, locs[:sarif.MaxFlowSteps+1]); len(got) != sarif.MaxFlowSteps || got[24].Line != 25 || got[25].Line != 27 {
		t.Fatal(render(got))
	}
}

func TestDataFlowRepeatedLines(t *testing.T) {
	a := func(line int) any { return step("app/a.py", line, "x") }
	for want, locs := range map[string][]any{
		// Source and sink stay, even on one line.
		"source a.py:3, sink a.py:3":                            {a(3), a(3), a(3), a(3)},
		"source a.py:3, step a.py:5, step b.py:5, sink a.py:9":  {a(3), a(3), a(5), a(5), step("app/b.py", 5, "x"), a(9), a(9)},
		"source a.py:3, step a.py:5, step a.py:3, sink a.py:5":  {a(3), a(5), a(3), a(5)},
		"source a.py:1, step sub/c.py:2, sink pkg/src/lib.py:7": {a(1), step("file:///src/app/./sub//c.py", 2, "x"), step("/src/app/pkg/src/lib.py", 7, "x")},
	} {
		if got := render(flowOf(t, locs)); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

// Attacks: every field the trace is read from, of a wrong type, missing, huge
// or pointing out of the upload.
func TestDataFlowHostile(t *testing.T) {
	good := step("/src/app/a.py", 1, "x")
	end := step("/src/app/a.py", 9, "x")
	badSteps := map[string]any{
		"null":             nil,
		"string":           "x",
		"number":           7,
		"empty":            st.M{},
		"location string":  st.M{"location": "x"},
		"location list":    st.M{"location": []any{good}},
		"physical list":    st.M{"location": st.M{"physicalLocation": []any{1}}},
		"region string":    st.M{"location": st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": "a.py"}, "region": "3"}}},
		"uri missing":      step(nil, 3, "x"),
		"uri number":       step(5, 3, "x"),
		"uri object":       step(st.M{"uri": "a.py"}, 3, "x"),
		"uri empty":        step("", 3, "x"),
		"uri huge":         step("/src/"+strings.Repeat("a", 1<<20), 3, "x"),
		"uri of dots":      step("././", 3, "x"),
		"outside absolute": step("/etc/passwd", 3, "x"),
		"outside file url": step("file:///etc/passwd", 3, "x"),
		"mount prefix":     step("/srcfoo/a.py", 3, "x"),
		"mount itself":     step("/src", 3, "x"),
		"climbing":         step("/src/../etc/passwd", 3, "x"),
		"climbing encoded": step("/src/%2e%2e/etc/passwd", 3, "x"),
		"climbing windows": step(`..\..\etc\passwd`, 3, "x"),
		"nul":              step("/src/app/a%00.py", 3, "x"),
		"newline":          step("/src/app/a\n.py", 3, "x"),
		"escape":           step("/src/app/\x1b[31ma.py", 3, "x"),
		"bad utf-8":        step("/src/app/%ff.py", 3, "x"),
		"line missing":     step("/src/app/a.py", nil, "x"),
		"line zero":        step("/src/app/a.py", 0, "x"),
		"line negative":    step("/src/app/a.py", -4, "x"),
		"line fraction":    step("/src/app/a.py", 1.5, "x"),
		"line huge":        step("/src/app/a.py", json.Number("99999999999999999999"), "x"),
		"line over int32":  step("/src/app/a.py", 1<<31, "x"),
		"line string":      step("/src/app/a.py", "3", "x"),
	}
	for name, bad := range badSteps {
		if got := render(flowOf(t, []any{good, bad, end})); got != "source a.py:1, sink a.py:9" {
			t.Errorf("%s in the middle: %s", name, got)
		}
		// Without its own source or sink a trace would name the wrong one.
		if got := flowOf(t, []any{bad, good, end}); got != nil {
			t.Errorf("%s first: %s", name, render(got))
		}
		if got := flowOf(t, []any{good, end, bad}); got != nil {
			t.Errorf("%s last: %s", name, render(got))
		}
	}
	for name, locs := range map[string]any{"null": nil, "string": "x", "object": good, "empty": []any{}, "one": []any{good}} {
		if got := flowOf(t, locs); got != nil {
			t.Errorf("locations %s: %s", name, render(got))
		}
	}
	for name, flows := range map[string]any{
		"string": "x", "object": st.M{}, "empty": []any{}, "of strings": []any{"x"},
		"threads string": []any{st.M{"threadFlows": "x"}}, "threads empty": []any{st.M{"threadFlows": []any{}}},
		"thread null": []any{st.M{"threadFlows": []any{nil}}},
	} {
		doc := flowDoc("r", []any{})
		doc["runs"].([]any)[0].(st.M)["results"].([]any)[0].(st.M)["codeFlows"] = flows
		if got := one(t, parse(t, doc, "opengrep", sarif.Options{})).DataFlow; got != nil {
			t.Errorf("codeFlows %s: %s", name, render(got))
		}
	}
	// Only Opengrep's are read.
	if got := one(t, parse(t, flowDoc("CKV_1", []any{good, end}), "checkov", sarif.Options{})).DataFlow; got != nil {
		t.Errorf("checkov: %s", render(got))
	}
}

func TestOpengrepConfidence(t *testing.T) {
	for _, c := range []struct {
		tags any
		want string
	}{
		{[]any{"CWE-89: x", "HIGH CONFIDENCE", "security"}, "high"},
		{[]any{"medium CONFIDENCE"}, "medium"}, // Opengrep keeps the rule's case
		{[]any{"Low confidence "}, "low"},
		{[]any{"LOW CONFIDENCE", "LOW CONFIDENCE"}, "low"},
		{[]any{"LOW CONFIDENCE", "HIGH CONFIDENCE"}, ""},
		{[]any{"VERY HIGH CONFIDENCE", "CONFIDENCE", "HIGHCONFIDENCE", "not HIGH CONFIDENCE", "HIGH CONFIDENCE!"}, ""},
		{[]any{7, nil, st.M{"x": "LOW CONFIDENCE"}, []any{"LOW CONFIDENCE"}}, ""},
		{"LOW CONFIDENCE", ""},
		{[]any{"LOW" + strings.Repeat(" ", 1<<16) + "CONFIDENCE"}, ""},
		{nil, ""},
	} {
		doc := st.Doc([]any{st.M{"ruleId": "r", "level": "error", "message": st.M{"text": "HIGH CONFIDENCE"},
			"properties": st.M{"tags": []any{"LOW CONFIDENCE"}}, "locations": []any{st.Loc("a.py", 1)}}},
			st.M{"id": "r", "properties": st.M{"tags": c.tags}})
		for _, tool := range []string{"opengrep", "checkov"} {
			want := c.want
			if tool == "checkov" {
				want = ""
			}
			f := one(t, parse(t, doc, tool, sarif.Options{}))
			if f.Confidence != want {
				t.Errorf("%s %v: %q, want %q", tool, c.tags, f.Confidence, want)
			}
			if tool == "opengrep" && (f.Severity == severity.Medium) != (want == "low") {
				t.Errorf("%v: severity %s", c.tags, f.Severity)
			}
		}
	}
}

// Hostile scores: off the scale or not a number, they are no score.
func TestOpengrepSecuritySeverityHostile(t *testing.T) {
	for _, c := range []struct {
		v    any
		want severity.Severity
	}{
		{"7.5", severity.High}, {7.5, severity.High}, {" 9.0 ", severity.Critical}, {"3.9", severity.Low},
		{"NaN", severity.High}, {"Inf", severity.High}, {"-1", severity.High}, {"11", severity.High}, {"1e400", severity.High},
		{"", severity.High}, {"high", severity.High}, {true, severity.High}, {[]any{9.9}, severity.High}, {st.M{}, severity.High}, {nil, severity.High},
	} {
		doc := st.Doc([]any{st.M{"ruleId": "r", "level": "error", "message": st.M{"text": "m"}, "locations": []any{st.Loc("a.py", 1)}}},
			st.M{"id": "r", "properties": st.M{"security-severity": c.v}})
		if f := one(t, parse(t, doc, "opengrep", sarif.Options{})); f.Severity != c.want {
			t.Errorf("%v: %s, want %s", c.v, f.Severity, c.want)
		}
	}
}

// CWE tags are looked up by "CWE-<n>": leading zeros go, junk isn't one.
func TestCWETagsNormalized(t *testing.T) {
	doc := st.Doc([]any{st.M{"ruleId": "r", "message": st.M{"text": "m"}, "locations": []any{st.Loc("a.py", 1)}}},
		st.M{"id": "r", "properties": st.M{"tags": []any{"CWE-089: SQL Injection", "CWE-89", "CWE-0", "CWE-", "xCWE-7", "CWE-12345678", "CWE-79 and CWE-22", 5}}})
	if f := one(t, parse(t, doc, "opengrep", sarif.Options{})); !slices.Equal(f.CWE, []string{"CWE-22", "CWE-79", "CWE-89"}) {
		t.Fatal(f.CWE)
	}
}

// checkFlow is what FuzzParse asserts of every data flow: bounded, from a
// source to a sink, inside the upload, storable, and no line twice in a row.
func checkFlow(t *testing.T, f sarif.Finding) {
	t.Helper()
	if !slices.Contains([]string{"", "high", "medium", "low"}, f.Confidence) || (f.Confidence != "" && f.Tool != "opengrep" && f.Tool != "joern") {
		t.Fatalf("%s confidence %q", f.Tool, f.Confidence)
	}
	if f.Confidence == "low" && severity.Rank(f.Severity) < severity.Rank(severity.Medium) {
		t.Fatalf("low confidence, %s", f.Severity)
	}
	n := len(f.DataFlow)
	if n == 0 {
		return
	}
	if f.Tool != "opengrep" && f.Tool != "joern" || n < 2 || n > sarif.MaxFlowSteps {
		t.Fatalf("%s: %d steps", f.Tool, n)
	}
	for i, s := range f.DataFlow {
		want := "step"
		switch i {
		case 0:
			want = "source"
		case n - 1:
			want = "sink"
		}
		if s.Kind != want || s.Line < 1 || s.Line > 1<<31-1 {
			t.Fatalf("step %d of %d: %+v", i, n, s)
		}
		if s.FilePath == "" || len(s.FilePath) > 2048 || strings.HasPrefix(s.FilePath, "/") || strings.ContainsAny(s.FilePath, "\x00\n\r\x1b") ||
			slices.Contains(strings.Split(s.FilePath, "/"), "..") {
			t.Fatalf("step path %q", s.FilePath)
		}
		if i > 0 && i < n-1 && s.FilePath == f.DataFlow[i-1].FilePath && s.Line == f.DataFlow[i-1].Line {
			t.Fatalf("step %d repeats the one before: %+v", i, s)
		}
	}
	// Postgres takes it as jsonb, and it reads back the same (valid UTF-8).
	b, err := json.Marshal(f.DataFlow)
	if err != nil || strings.Contains(string(b), `\u0000`) {
		t.Fatalf("%s %v", b, err)
	}
	var back []sarif.FlowStep
	if err := json.Unmarshal(b, &back); err != nil || !slices.Equal(back, f.DataFlow) {
		t.Fatalf("%s read back as %+v (%v)", b, back, err)
	}
}
