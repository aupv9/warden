package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

type m = map[string]any

func place(uri string, line int) m {
	return m{"physicalLocation": m{"artifactLocation": m{"uri": uri}, "region": m{"startLine": line}}}
}

// flowSARIF is a report as warden-flow writes it: one flow, from a.py to b.py.
func flowSARIF(warden m) []byte {
	b, _ := json.Marshal(m{"version": "2.1.0", "runs": []any{m{
		"tool": m{"driver": m{"name": "warden-flow", "version": "4.0.708", "rules": []any{m{
			"id": "wdn.flow.python.x", "shortDescription": m{"text": "x"}, "defaultConfiguration": m{"level": "error"},
			"properties": m{"security-severity": "8.8", "tags": []any{"CWE-78: x", "HIGH CONFIDENCE"}},
		}}}},
		"results": []any{m{
			"ruleId": "wdn.flow.python.x", "level": "error", "message": m{"text": "x"}, "locations": []any{place("src/b.py", 2)},
			"codeFlows": []any{m{"threadFlows": []any{m{"locations": []any{m{"location": place("src/a.py", 2)}, m{"location": place("src/b.py", 2)}}}}}},
		}},
		"properties": m{"warden": warden},
	}}})
	return b
}

func noResults(t *testing.T, warden m) []byte {
	doc := m{}
	if err := json.Unmarshal(flowSARIF(warden), &doc); err != nil {
		t.Fatal(err)
	}
	doc["runs"].([]any)[0].(m)["results"] = []any{}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeRun stands in for the sandbox: it writes the report and ends as told.
type fakeRun struct {
	t      *testing.T
	calls  int
	report []byte
	run    sandbox.ToolRun
}

func (f *fakeRun) Run(_ context.Context, spec sandbox.ToolSpec, c sandbox.RunConfig) sandbox.ToolRun {
	f.calls++
	if _, err := os.Stat(filepath.Join(c.ScanDir, "src/src/a.py")); err != nil {
		f.t.Errorf("the code isn't staged: %v", err)
	}
	r := f.run
	r.Tool = spec.Name
	if f.report != nil {
		r.Sarif = filepath.Join(c.ScanDir, "result.sarif")
		if err := os.WriteFile(r.Sarif, f.report, 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	return r
}

func testScanner(t *testing.T, f *fakeRun) *flowScanner {
	return &flowScanner{spec: sandbox.Tools[toolJoern], image: "sha256:" + strings.Repeat("a", 64), work: t.TempDir(), cache: filepath.Join(t.TempDir(), "flow"), run: f.Run, max: -1}
}

func testJob(t *testing.T, name, code string) flowJob {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{}
	for n, body := range map[string]string{"src/a.py": code, "src/b.py": "import os\n"} {
		p := filepath.Join(dir, filepath.Base(n))
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files[n] = p
	}
	j, err := filesJob(name, files)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestFlowCache(t *testing.T) {
	ctx := context.Background()
	f := &fakeRun{t: t, report: flowSARIF(m{"languages": []any{m{"name": "python", "files": 2, "analyzed": 1, "complete": true}}, "timeout": []any{}, "too_large": []any{}, "tool_error": []any{}, "rules_incomplete": []any{}, "parse_error": []any{"src/a.py"}}),
		run: sandbox.ToolRun{Status: sandbox.Succeeded, DurationMS: 1500}}
	s := testScanner(t, f)
	one, two := testJob(t, "one", "a\n"), testJob(t, "two", "b\n")
	same := testJob(t, "another name", "a\n")
	scan := func(want int, jobs ...flowJob) []*flowResult {
		t.Helper()
		before := f.calls
		out, err := s.scanAll(ctx, jobs)
		if err != nil {
			t.Fatal(err)
		}
		if n := f.calls - before; n != want {
			t.Fatalf("%d scans, want %d", n, want)
		}
		return out
	}

	out := scan(1, one, same) // the same code is scanned once
	r := out[0]
	if out[1] != r || r.Status != flowOK || r.Seconds != 1.5 || r.Files != 2 || r.Lines != 2 || r.Version != "4.0.708" || !r.Notes.lost("src/a.py") || r.Notes.lost("src/b.py") {
		t.Fatalf("%+v", r)
	}
	// A project's own top-level src/ stays in the paths.
	if len(r.Findings) != 1 || r.Findings[0].FilePath != "src/b.py" || r.Findings[0].Severity != severity.High || !slices.Equal(r.Findings[0].CWE, []string{"CWE-78"}) ||
		len(r.Findings[0].DataFlow) != 2 || r.Findings[0].DataFlow[0].FilePath != "src/a.py" {
		t.Fatalf("%+v", r.Findings)
	}
	scan(1, one, two) // goes on: only the new one
	scan(0, one, two)

	// Anything the result depends on makes it another result.
	old := *s
	s.image = "sha256:" + strings.Repeat("b", 64)
	scan(1, one)
	s.image = old.image
	s.spec.Memory = "8g"
	scan(1, one)
	s.spec = old.spec
	s.spec.Command = append(slices.Clone(s.spec.Command), "x")
	scan(1, one)
	s.spec = old.spec

	// A broken entry, or one stopped before its metadata, is no result.
	base := filepath.Join(s.cache, s.key(one))
	if err := os.WriteFile(base+".sarif.gz", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	scan(1, one)
	if err := os.Remove(base + ".json"); err != nil {
		t.Fatal(err)
	}
	scan(1, one)

	// The limit leaves the rest for the next run.
	three, four := testJob(t, "three", "c\n"), testJob(t, "four", "d\n")
	s.max = 0
	if got := scan(0, one, three); got[0] == nil || got[1] != nil {
		t.Fatalf("%v", got)
	}
	s.max = 1
	if got := scan(1, one, three, four); got[1] == nil || got[2] != nil {
		t.Fatalf("%v", got)
	}
	scan(1, one, three, four)
	if left, _ := os.ReadDir(s.work); len(left) > 0 {
		t.Errorf("%d checkouts are left", len(left))
	}
}

func TestFlowEndings(t *testing.T) {
	ctx := context.Background()
	langs := func(complete bool) []any {
		return []any{m{"name": "python", "files": 2, "analyzed": 2, "complete": complete}}
	}
	report := flowSARIF(m{"languages": langs(true), "rules_incomplete": []any{"wdn.flow.python.x"}})
	for name, c := range map[string]struct {
		run    sandbox.ToolRun
		report []byte
		want   string
	}{
		"incomplete": {sandbox.ToolRun{Status: sandbox.Timeout, Partial: true}, report, flowIncomplete},
		"timeout":    {sandbox.ToolRun{Status: sandbox.Timeout, Error: "timeout"}, nil, flowTimeout},
		"killed":     {sandbox.ToolRun{Status: sandbox.Failed, ExitCode: 137}, nil, flowMemory},
		"heap":       {sandbox.ToolRun{Status: sandbox.Failed, ExitCode: 3}, nil, flowMemory},
		"exception":  {sandbox.ToolRun{Status: sandbox.Failed, ExitCode: 1, Error: "x"}, nil, flowFailed},
		// It says 0 and means 10: the worker goes by the report.
		"says incomplete": {sandbox.ToolRun{Status: sandbox.Succeeded}, flowSARIF(m{"languages": langs(false)}), flowIncomplete},
		"a file short":    {sandbox.ToolRun{Status: sandbox.Succeeded}, flowSARIF(m{"languages": []any{m{"name": "python", "files": 1, "analyzed": 1, "complete": true}}}), flowIncomplete},
		// What the worker refuses is no result here either.
		"a file that isn't there": {sandbox.ToolRun{Status: sandbox.Succeeded}, flowSARIF(m{"languages": langs(true), "timeout": []any{"src/c.py"}}), flowFailed},
		"a finding elsewhere":     {sandbox.ToolRun{Status: sandbox.Succeeded}, []byte(strings.ReplaceAll(string(report), "src/b.py", "src/c.py")), flowFailed},
		"no JSON":                 {sandbox.ToolRun{Status: sandbox.Succeeded}, []byte("{"), flowFailed},
	} {
		f := &fakeRun{t: t, run: c.run, report: c.report}
		s := testScanner(t, f)
		j := testJob(t, name, "a\n")
		for range 2 {
			got, err := s.scanAll(ctx, []flowJob{j})
			if err != nil || got[0].Status != c.want {
				t.Fatalf("%s: %+v %v", name, got[0], err)
			}
		}
		if f.calls != 1 {
			t.Errorf("%s: %d scans", name, f.calls)
		}
		s.retry = true
		if _, err := s.scanAll(ctx, []flowJob{j}); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1, false: 2}[c.want == flowIncomplete]; f.calls != want {
			t.Errorf("%s: %d scans after -flow-retry, want %d", name, f.calls, want)
		}
	}

	// Docker's own errors, and a stop, are no result: nothing is kept.
	f := &fakeRun{t: t, run: sandbox.ToolRun{Status: sandbox.Failed, ExitCode: 125, Error: "no such image"}}
	s := testScanner(t, f)
	j := testJob(t, "x", "a\n")
	if _, err := s.scanAll(ctx, []flowJob{j}); err == nil || s.load(j) != nil {
		t.Errorf("docker's error is kept as a result: %v", err)
	}
	stopped, cancel := context.WithCancel(ctx)
	s.run = func(context.Context, sandbox.ToolSpec, sandbox.RunConfig) sandbox.ToolRun {
		cancel()
		return sandbox.ToolRun{Status: sandbox.Failed, Error: "cancelled"}
	}
	if _, err := s.scanAll(stopped, []flowJob{j}); !errors.Is(err, context.Canceled) || s.load(j) != nil {
		t.Errorf("a stopped scan is kept: %v", err)
	}
	// Code that can't be fetched costs that project only.
	f.run, f.report = sandbox.ToolRun{Status: sandbox.Succeeded}, report
	s.run = f.Run
	gone := flowJob{Name: "gone", Code: "gone", stage: func(context.Context, string) error { return errNoFiles }}
	got, err := s.scanAll(ctx, []flowJob{gone, j})
	if err != nil || got[0] != nil || got[1] == nil {
		t.Errorf("%v %v", got, err)
	}
	// Code over the limits is a result: leaving it out would flatter Joern.
	huge := flowJob{Name: "huge", Code: "huge", stage: func(context.Context, string) error { return fmt.Errorf("x: %w", errTooLarge) }}
	for range 2 {
		if got, err = s.scanAll(ctx, []flowJob{huge}); err != nil || got[0] == nil || got[0].Status != flowTooLarge {
			t.Errorf("%v %v", got, err)
		}
	}
	if f := summarize("x", got); f.Scans != 1 || f.Median != 0 {
		t.Errorf("%+v", f)
	}
}

func TestScoreFlow(t *testing.T) {
	const pyA, pyB = "def view():\n    run(request.args)\n", "def run(x):\n    os.system(x)\ndef other(x):\n    os.system(x)\n"
	mk := func(id, fn, file string) *cve {
		return &cve{ID: id, CVE: "CVE-2020-1111", CWE: 78, Class: "cmdi", Labels: []label{{File: file, Func: fn}}, Patched: &source{}}
	}
	sink, step, og, none, oom := mk("sink", "run", "src/b.py"), mk("step", "view", "src/a.py"), mk("og", "other", "src/b.py"), mk("none", "run", "src/b.py"), mk("oom", "run", "src/b.py")
	skipped := &cve{ID: "skipped", Skip: "gone"}
	r := &cveRun{name: "x", language: "python", cves: []*cve{sink, step, og, none, oom, skipped}, spans: map[string]scopes{}}
	for _, c := range r.cves {
		for _, side := range []string{"vulnerable", "patched"} {
			p := c.prefix("x", side)
			r.spans[p+"src/a.py"], r.spans[p+"src/b.py"] = spansOf("a.py", []byte(pyA)), spansOf("b.py", []byte(pyB))
		}
	}
	r.findings = []sarif.Finding{finding("og", og.prefix("x", "vulnerable")+"src/b.py", 4, severity.High, "CWE-78")}
	f := finding("flow", "src/b.py", 2, severity.Medium, "CWE-78")
	f.DataFlow = []sarif.FlowStep{{FilePath: "src/a.py", Line: 2}, {FilePath: "src/b.py", Line: 2}}
	hit := &flowResult{flowMeta: flowMeta{Status: flowOK, Notes: flowNotes{ToolError: []string{"src/a.py"}}}, Findings: []sarif.Finding{f}}
	empty := &flowResult{flowMeta: flowMeta{Status: flowOK}}
	before := map[*cve]*flowResult{sink: hit, step: hit, og: empty, oom: {flowMeta: flowMeta{Status: flowMemory}}}
	after := map[*cve]*flowResult{sink: hit, og: empty}
	sc := scoreFlow(r, false, before, after)

	for row, want := range map[string]rowSum{
		// "step": the sink is outside the labelled function, which only a step is in.
		toolOpengrep: {tally: tally{TP: 1, FN: 3, TN: 3}, High: 1, Step: tally{TP: 1, FN: 3, TN: 3}},
		toolJoern:    {tally: tally{TP: 1, FN: 3, FP: 1, TN: 2}, Step: tally{TP: 2, FN: 2, FP: 1, TN: 2}},
		rowBoth:      {tally: tally{TP: 2, FN: 2, FP: 1, TN: 2}, High: 1, Step: tally{TP: 3, FN: 1, FP: 1, TN: 2}},
	} {
		if *sc.Scores[row] != want {
			t.Errorf("%s: got %+v, want %+v", row, *sc.Scores[row], want)
		}
	}
	if sc.NotScanned != 1 || sc.FixedNotScanned != 1 || sc.FixedAssumed != 1 || sc.Population != 5 || sc.whole() {
		t.Errorf("%+v", sc)
	}
	g := sc.Boards[rowBoth]
	if g.Name != "x+joern" || !g.Gated || g.Total != sc.Scores[rowBoth].tally || *g.Classes["cmdi"] != g.Total || !slices.Equal(g.Missed, []string{"step", "oom"}) || !slices.Equal(g.FalseAlarms, []string{"sink"}) {
		t.Errorf("%+v", g)
	}
	sc.Feasible = summarize("x", []*flowResult{hit, hit, empty, nil})
	md := markdownFlowCVE([]*flowScore{sc}, map[string]map[string]string{"x": {"CVE-2020-1111": "cross-file"}})
	for _, want := range []string{"| x | Opengrep | 4 | 1 | 1 | 3 | 0 |", "| x | Joern | 4 | 1 | 0 | 3 | 1 |", "| x | both | 4 | 2 | 1 | 3 | 1 | 50% (15–85%) | 33% | 67% | 3 | 1 |",
		"x: 4 of 5 CVEs. Only Joern finds 1, 0 of them as High or above.", "`cross-file` 1 of 3", "1 vulnerable versions have no report", "In 1 a labelled file", "1 CVEs aren't in these numbers", "| x | 2 | 2 | 0 | 0 | 0 | 0 | 0 |"} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	if md := markdownFlowCVE([]*flowScore{sc}, nil); strings.Contains(md, "By why") {
		t.Error("the misses of an unread set are explained")
	}
}

// A step in Java counts by the data set's own rule, as in the IRIS paper.
func TestFlowStepsJava(t *testing.T) {
	c := &cve{ID: "c", Class: "pathtraver", CWE: 22, Labels: []label{{"A.java", "A", "bad"}}}
	r := &cveRun{name: "x", language: "java", cves: []*cve{c}, spans: map[string]scopes{"x/c/vulnerable/A.java": spansOf("A.java", []byte(javaSrc))}}
	f := finding("flow", "B.java", 2, severity.High, "CWE-22")
	f.DataFlow = []sarif.FlowStep{{FilePath: "A.java", Line: 7}, {FilePath: "B.java", Line: 2}}
	sc := scoreFlow(r, false, map[*cve]*flowResult{c: {flowMeta: flowMeta{Status: flowOK}, Findings: []sarif.Finding{f}}}, nil)
	if s := sc.Scores[toolJoern]; s.TP != 1 || s.Step.TP != 1 || !sc.whole() {
		t.Errorf("%+v", s)
	}
}

func flowCVEs(ids ...string) (out []*cve) {
	for _, id := range ids {
		src := source{ID: id, Repo: "https://github.com/o/" + id, Commit: oidA}
		fixed := src
		fixed.Commit = oidB
		out = append(out, &cve{ID: id, CVE: "CVE-2020-1111", Class: "cmdi", CWE: 78, Labels: []label{{File: "src/b.py", Func: "run"}}, Vulnerable: src, Patched: &fixed})
	}
	return out
}

// The sample follows from the ids: not from the order of the data set, nor from
// what turns out about a CVE later.
func TestDraw(t *testing.T) {
	ids := []string{}
	for i := range 40 {
		ids = append(ids, "p"+strings.Repeat("x", i))
	}
	cves := flowCVEs(ids...)
	cves[3].Skip = "no label"
	names := func(in []*cve) (out []string) {
		for _, c := range in {
			out = append(out, c.ID)
		}
		return out
	}
	got := draw("fresh-java", cves)
	slices.Reverse(cves)
	if again := names(draw("fresh-java", cves)); len(got) != flowSample["fresh-java"] || !slices.Equal(names(got), again) || slices.Contains(again, "pxxx") {
		t.Fatalf("%v %v", names(got), again)
	}
	r := &cveRun{cves: cves, sample: got}
	got[0].Skip = "can't be fetched"
	if n := len(r.scored(true)); n != len(got)-1 {
		t.Errorf("%d CVEs: one that can't be fetched is replaced", n)
	}
	if len(r.scored(false)) != 38 || len(draw("another set", cves)) != 0 {
		t.Error("the whole set")
	}
}

func TestRunFlowCVE(t *testing.T) {
	ctx := context.Background()
	cves := flowCVEs("hit", "miss", "outside")
	r := &cveRun{name: "x", language: "python", cves: cves, sample: cves[:2], spans: map[string]scopes{}}
	for _, c := range cves {
		for _, side := range []string{"vulnerable", "patched"} {
			r.spans[c.prefix("x", side)+"src/b.py"] = spansOf("b.py", []byte("def run(x):\n    os.system(x)\n"))
		}
	}
	runs := []*cveRun{r}
	s := testScanner(t, nil)
	// Results as an earlier run left them, by the code they are of.
	put := func(c *cve, patched, finds bool) {
		t.Helper()
		b := flowSARIF(m{})
		if !finds {
			b = noResults(t, m{})
		}
		p := filepath.Join(t.TempDir(), "r")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		j := flowSide{r, c, patched}.job("")
		if err := s.store(j, flowMeta{Code: j.Code, Image: s.image, Status: flowOK}, p); err != nil {
			t.Fatal(err)
		}
	}
	s.max = 0
	out, err := runFlowCVE(ctx, s, runs, flowOptions{sample: true})
	if err != nil || out[0].NotScanned != 2 || s.left != 2 {
		t.Fatalf("%+v, %d left, %v", out[0], s.left, err)
	}
	put(cves[0], false, true)
	put(cves[1], false, false)
	put(cves[2], false, true) // has a result, but isn't in the sample
	s.max = 0
	if out, err = runFlowCVE(ctx, s, runs, flowOptions{sample: true}); err != nil {
		t.Fatal(err)
	}
	// Only the fixed version of the hit is left to scan.
	if x := out[0]; s.left != 1 || len(x.CVEs) != 2 || x.FixedNotScanned != 1 || x.FixedAssumed != 1 || x.Scores[toolJoern].tally != (tally{TP: 1, FN: 1, TN: 1}) {
		t.Fatalf("%+v %+v, %d left", x, x.Scores[toolJoern], s.left)
	}
	put(cves[0], true, true)
	out, err = runFlowCVE(ctx, s, runs, flowOptions{sample: true})
	if err != nil || s.left != 0 || out[0].Scores[toolJoern].tally != (tally{TP: 1, FN: 1, FP: 1, TN: 1}) || out[0].whole() {
		t.Fatalf("%+v, %d left, %v", out[0].Scores[toolJoern], s.left, err)
	}
	if md := markdownFlowCVE(out, nil); !strings.Contains(md, "x: 2 of 3 CVEs, a random sample.") {
		t.Error(md)
	}
	if _, err := runFlowCVE(ctx, s, []*cveRun{{name: "x", language: "go", cves: cves}}, flowOptions{}); err == nil {
		t.Error("a language without rules is accepted")
	}

	// Vulnerable versions come first, and every version is in exactly one shard.
	sides, err := flowSides(runs, false, true)
	if err != nil || len(sides) != 6 || sides[2].patched || !sides[3].patched {
		t.Fatalf("%+v %v", sides, err)
	}
	n := 0
	for shard := 1; shard <= 3; shard++ {
		if _, err := scanFlowCVE(ctx, s, runs, flowOptions{shard: shard, shards: 3}); err != nil {
			t.Fatal(err)
		}
		n += s.left
	}
	if n != 2 { // of 6 versions 4 have a result
		t.Errorf("%d versions in the shards", n)
	}
}

func TestInterval(t *testing.T) {
	for _, c := range []struct {
		k, n int
		want string
	}{{0, 0, "-"}, {0, 15, "0–20%"}, {15, 30, "33–67%"}, {30, 30, "89–100%"}} {
		if got := interval(c.k, c.n); got != c.want {
			t.Errorf("%d of %d: %s, want %s", c.k, c.n, got, c.want)
		}
	}
}

func TestUsage(t *testing.T) {
	id := strings.Repeat("a", 64)
	for name, files := range map[string]map[string]string{
		"v1": {"memory/docker/" + id + "/memory.stat": "cache 9\ntotal_rss 2097152\n", "cpuacct/docker/" + id + "/cpuacct.usage": "1500000000\n"},
		"v2": {"system.slice/docker-" + id + ".scope/memory.stat": "anon 2097152\nfile 9\n", "system.slice/docker-" + id + ".scope/cpu.stat": "usage_usec 1500000\n"},
	} {
		root := t.TempDir()
		for p, body := range files {
			p = filepath.Join(root, p)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if m, c := usage(root, id); m != 2 || c != 1.5 {
			t.Errorf("%s: %v MB, %v s", name, m, c)
		}
	}
	if m, c := usage(t.TempDir(), id); m != 0 || c != 0 {
		t.Error("a usage without a cgroup")
	}
}

func TestFlowCases(t *testing.T) {
	c, err := loadWarden("../../../benchmarks/corpus")
	if err != nil {
		t.Fatal(err)
	}
	units, err := flowUnits(c, external{}, "")
	if err != nil || len(units) != len(flowExt) {
		t.Fatalf("%d units, %v", len(units), err)
	}
	var target testCase
	for _, tc := range c.Cases {
		if tc.Group == "warden-interfile/python" && tc.Vulnerable {
			target = tc
		}
	}
	reg := target.Regions[0]
	langs := func(name string) m {
		for _, u := range units {
			if u.Language == name {
				return m{"languages": []any{m{"name": name, "files": len(u.Files), "analyzed": len(u.Files), "complete": true}}}
			}
		}
		return nil
	}
	b := flowSARIF(langs("python"))
	b = []byte(strings.ReplaceAll(string(b), "src/b.py", strings.TrimPrefix(reg.File, "warden/python/")))
	doc := m{}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	run := doc["runs"].([]any)[0].(m)
	run["results"].([]any)[0].(m)["locations"] = []any{place(strings.TrimPrefix(reg.File, "warden/python/"), reg.Start+1)}
	run["tool"].(m)["driver"].(m)["rules"].([]any)[0].(m)["properties"].(m)["tags"] = []any{"CWE-" + map[string]string{"sqli": "89", "cmdi": "78", "pathtraver": "22", "ssrf": "918"}[target.Class]}
	b, _ = json.Marshal(doc)
	s := testScanner(t, nil)
	s.run = func(_ context.Context, _ sandbox.ToolSpec, rc sandbox.RunConfig) sandbox.ToolRun {
		p := filepath.Join(rc.ScanDir, "r.sarif")
		body := b
		if _, err := os.Stat(filepath.Join(rc.ScanDir, "src", strings.TrimPrefix(reg.File, "warden/python/"))); err != nil {
			lang := "java"
			if kt, _ := filepath.Glob(filepath.Join(rc.ScanDir, "src/*.kt")); len(kt) > 0 {
				lang = "kotlin"
			}
			body = bytes.ReplaceAll(noResults(t, langs(lang)), []byte("flow.python"), []byte("flow."+lang))
		}
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return sandbox.ToolRun{Status: sandbox.Succeeded, Sarif: p}
	}
	fc, err := runFlowCases(context.Background(), s, units, c.Cases, nil)
	if err != nil || len(fc.failed) > 0 {
		t.Fatalf("%v %v", err, fc.failed)
	}
	both := fc.boards[rowBoth]
	g := both.group("warden-interfile+joern/python")
	if g == nil || !g.Gated || g.Total.TP != 1 {
		t.Fatalf("%+v", g)
	}
	if both.group("warden+joern/go") != nil || fc.boards[toolOpengrep].group("warden-interfile/python").Total.TP != 0 {
		t.Error("a language without rules is scored, or Joern's finding is Opengrep's")
	}
	// The thresholds of both tools are checked only when both ran.
	limits := thresholds{}
	limits.update(both)
	if bad := limits.check(both, flowCorpora([]string{wardenCorpus})); len(bad) > 0 {
		t.Error(bad)
	}
	if bad := limits.check(fc.boards[toolOpengrep], []string{"owasp-java"}); len(bad) != len(fc.boards[toolOpengrep].Groups)-len(units) {
		t.Errorf("%q", bad)
	}
	if !strings.Contains(fc.markdown(), "| warden-interfile/python | both | 1 |") {
		t.Error(fc.markdown())
	}
	s.cache, s.max = t.TempDir(), 0
	if fc, err = runFlowCases(context.Background(), s, units, c.Cases, nil); err != nil || len(fc.failed) != len(units) {
		t.Errorf("a unit without a scan passes: %v %v", fc.failed, err)
	}
}

func TestOWASPUnit(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"code/BenchmarkTest00001.py", "code/BenchmarkTest00002.py", "helpers/h.py", ".git/x.py", "README.md"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &corpus{Name: "o", Files: map[string]string{"o/BenchmarkTest00001.py": "x"}} // a sample
	e := external{Language: "python", Ext: ".py", Cases: "code"}
	u, err := flowUnits(c, e, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(u[0].Files) != 2 || u[0].Files["helpers/h.py"] == "" || u[0].Case["code/BenchmarkTest00001.py"] != "o/BenchmarkTest00001.py" {
		t.Errorf("%+v", u[0])
	}
	c.Files["o/BenchmarkTest00009.py"] = "x"
	if _, err := flowUnits(c, e, dir); err == nil {
		t.Error("a missing case passes")
	}
}

func TestQuantile(t *testing.T) {
	v := []float64{5, 1, 4, 2, 3, 6, 7, 8, 9, 10}
	if quantile(v, 0.5) != 5 || quantile(v, 0.9) != 9 || quantile(v, 1) != 10 || quantile(nil, 0.5) != 0 {
		t.Error(quantile(v, 0.5), quantile(v, 0.9), quantile(v, 1))
	}
}

// -update writes between these markers, at the end of hours of scans.
func TestReadmeSections(t *testing.T) {
	raw, err := os.ReadFile("../../../benchmarks/README.md")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "README.md")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"results", "joern-results", "cve-results", "cve-joern-results"} {
		if err := updateReadme(p, s, "| "+s+" |\n"); err != nil {
			t.Error(err)
		}
	}
	got, _ := os.ReadFile(p)
	if n := strings.Count(string(got), "results |\n<!-- "); n != 4 {
		t.Errorf("%d sections written", n)
	}
}
