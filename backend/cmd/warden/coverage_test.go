package main

import (
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
)

func run1(tool, status string) map[string]any { return map[string]any{"tool": tool, "status": status} }

func TestIncompleteScan(t *testing.T) {
	runs := map[string]any{"tools": []string{"gitleaks", "opengrep", "trivy"},
		"tool_runs": []any{run1("gitleaks", "succeeded"), run1("opengrep", "timeout"), run1("trivy", "failed")}}
	oldGate := map[string]any{"status": "partial", "finished": true, "pass": true, "fail_on": "high", "counts": map[string]int{}, "blocking": []any{}}
	newGate := func(pass bool) map[string]any {
		return map[string]any{"status": "partial", "finished": true, "pass": pass, "fail_on": "high", "counts": map[string]int{}, "blocking": []any{},
			"complete": false, "incomplete_tools": []string{"opengrep", "trivy"}, "fail_on_incomplete": !pass}
	}
	const gap = "the scan is incomplete: opengrep (timeout), trivy (failed) didn't finish"
	for name, c := range map[string]struct {
		gate map[string]any
		args []string
		sent string
		code int
		want string
	}{
		"strict":                    {newGate(false), nil, "true", exitGateFailed, "accept incomplete scans with --allow-incomplete"},
		"allowed":                   {newGate(true), []string{"--allow-incomplete"}, "false", exitPass, "PASS"},
		"older server, strict":      {oldGate, nil, "true", exitGateFailed, "accept incomplete scans with --allow-incomplete"},
		"older server, but allowed": {oldGate, []string{"--allow-incomplete"}, "false", exitPass, "PASS"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			f.statuses, f.scanExtra, f.gate = []string{"partial"}, runs, c.gate
			r := f.run(t, f.token, testDeps(), c.args...)
			if r.code != c.code || f.failIncomplete != c.sent || !strings.Contains(r.stdout, gap) || !strings.Contains(r.stdout, c.want) {
				t.Fatalf("sent %q: %+v", f.failIncomplete, r)
			}
		})
	}

	// A server that says nothing about tools, and one whose scan is complete.
	f := newFakeServer(t)
	f.statuses, f.gate = []string{"partial"}, oldGate
	if r := f.run(t, f.token, testDeps()); r.code != exitGateFailed || !strings.Contains(r.stdout, "incomplete: a scanner didn't finish") {
		t.Fatalf("%+v", r)
	}
	f = newFakeServer(t)
	if r := f.run(t, f.token, testDeps()); r.code != exitPass || strings.Contains(r.stdout, "incomplete") || strings.Contains(r.stdout, "coverage") {
		t.Fatalf("%+v", r)
	}
	// Issues and an incomplete scan: the issues are listed as before.
	f = newFakeServer(t)
	failingGate(f)
	f.gate["status"], f.gate["complete"], f.gate["incomplete_tools"] = "partial", false, []string{"trivy"}
	if r := f.run(t, f.token, testDeps()); r.code != exitGateFailed || !strings.Contains(r.stdout, "WEB-1") || !strings.Contains(r.stdout, "trivy didn't finish") ||
		!strings.Contains(r.stdout, "2 blocking issue(s)") {
		t.Fatalf("%+v", r)
	}
}

func TestCoverageSummary(t *testing.T) {
	f := newFakeServer(t)
	f.scanExtra = map[string]any{"tools": []string{"opengrep"}, "coverage": map[string]any{"files": 120, "rule_errors": 2,
		"skipped": []any{
			map[string]any{"tool": "", "reason": "excluded_dir", "count": 12, "examples": []string{"build/EXAMPLE-NOT-SHOWN"}},
			map[string]any{"tool": "opengrep", "reason": "too_large", "count": 3, "examples": []string{}},
			map[string]any{"tool": "opengrep", "reason": "new\x1b[2Jreason", "count": 1, "examples": []string{}},
			map[string]any{"tool": "x", "reason": "timeout", "count": 0, "examples": []string{}}},
		"languages": []any{
			map[string]any{"name": "Go", "files": 100, "rules": 40},
			map[string]any{"name": "Ja\x1b[31mva\u202e", "files": 20, "rules": 0},
			map[string]any{"name": "Empty", "files": 0, "rules": 0}}}}
	r := f.run(t, f.token, testDeps())
	for _, want := range []string{"==> coverage: 120 files scanned\n",
		"==> not fully scanned: 12 in dependency or build directories, 3 too large (opengrep), 1 new?[2Jreason (opengrep)\n",
		"2 rule(s) couldn't be loaded", "no code analysis rules for Ja?[31mva? (20 files): that code was not analyzed"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in\n%s", want, r.stdout)
		}
	}
	if r.code != exitPass || strings.ContainsAny(r.stdout, "\x1b\u202e") || strings.Contains(r.stdout, "NOT-SHOWN") || strings.Contains(r.stdout, "Empty") {
		t.Fatalf("%+v", r)
	}
	// Without Opengrep among the tools, a language without rules says nothing.
	f.scanExtra["tools"] = []string{"gitleaks"}
	if r := f.run(t, f.token, testDeps()); strings.Contains(r.stdout, "analysis rules") {
		t.Fatalf("%+v", r)
	}
}

func TestCommentBodySaysWhatIsMissing(t *testing.T) {
	c := bodyClient()
	no := false
	g := gate{Status: "partial", Finished: true, FailOn: "high", Counts: map[string]int{}, Complete: &no}
	for _, h := range append([]string{"a, b", `c\`, "@x, @y"}, hostile...) {
		g.IncompleteTools = append(g.IncompleteTools, h)
		g.runs = append(g.runs, toolRun{Tool: h, Status: h})
		g.noRules = append(g.noRules, coverage.Language{Name: h, Files: 3})
	}
	body := c.commentBody(g, "x")
	checkBody(t, c, body)
	if !strings.HasPrefix(body, commentMarker(c.o.project, "")+"\n### Warden: failed\n\nNo active issues at or above High were found, but the scan is incomplete.") ||
		!strings.Contains(body, "**Incomplete scan:**") || !strings.Contains(body, "**No code analysis rules for:**") || !strings.Contains(body, " more. That code") {
		t.Fatal(body)
	}
	g = gate{Status: "partial", Finished: true, Pass: true, FailOn: "high", Counts: map[string]int{}, Complete: &no, IncompleteTools: []string{"trivy"},
		noRules: []coverage.Language{{Name: "Swift", Files: 2}}}
	if body = c.commentBody(g, "x"); !strings.Contains(body, "### Warden: passed (incomplete scan)") ||
		!strings.Contains(body, "**Incomplete scan:** trivy didn't finish, so issues may be missing.\n") ||
		!strings.Contains(body, `**No code analysis rules for:** Swift \(2 files\). That code was not analyzed.`) {
		t.Fatal(body)
	}
}

func TestIgnoreContext(t *testing.T) {
	ignoring := map[string]any{"status": "completed", "finished": true, "pass": true, "fail_on": "high", "counts": map[string]int{"low": 1}, "blocking": []any{},
		"ignore_context": []string{"test", "vendored"}, "ignored": []any{
			map[string]any{"code_context": "test", "counts": map[string]int{"critical": 1, "high": 2}, "kev": 0},
			map[string]any{"code_context": "vendored", "counts": map[string]int{}, "kev": 1},
			map[string]any{"code_context": "x\x1b[2J", "counts": map[string]int{}, "kev": 0}}}
	f := newFakeServer(t)
	f.gate = ignoring
	r := f.run(t, f.token, testDeps(), "--ignore-context", "test, vendored,test")
	if r.code != exitPass || strings.Join(f.ignoreContext, " ") != "test vendored" || strings.Contains(r.stdout, "\x1b") ||
		!strings.Contains(r.stdout, "==> not counted (--ignore-context): test code (critical 1, high 2, medium 0, low 0); vendored code (critical 0, high 0, medium 0, low 0, known exploited 1)\n") ||
		!strings.Contains(r.stdout, "no active issues at or above high outside test code and vendored code (") {
		t.Fatalf("%v %+v", f.ignoreContext, r)
	}
	// Nothing is asked for by default, and nothing said.
	f = newFakeServer(t)
	if r := f.run(t, f.token, testDeps()); r.code != exitPass || f.ignoreContext != nil || strings.Contains(r.stdout, "ignore-context") {
		t.Fatalf("%v %+v", f.ignoreContext, r)
	}
	// An older server counts everything: the gate is stricter than asked, and
	// says so.
	f = newFakeServer(t)
	failingGate(f)
	if r := f.run(t, f.token, testDeps(), "--ignore-context", "test"); r.code != exitGateFailed || !strings.Contains(r.stdout, "doesn't know --ignore-context; every issue counts") {
		t.Fatalf("%+v", r)
	}
	for _, bad := range []string{"app", "test,app", "Test", "all"} {
		if r := newFakeServer(t).run(t, f.token, testDeps(), "--ignore-context", bad); r.code != exitError || !strings.Contains(r.stderr, "--ignore-context: must be test, vendored or generated") {
			t.Fatalf("%s: %+v", bad, r)
		}
	}
}

func TestCommentBodySaysWhatIsNotCounted(t *testing.T) {
	c := bodyClient()
	g := gate{Status: "completed", Finished: true, Pass: true, FailOn: "high", Counts: map[string]int{}, IgnoreContext: []string{"test"},
		Ignored: []ignoredContext{{Context: "test", Counts: map[string]int{"critical": 1}}}}
	body := c.commentBody(g, "x")
	checkBody(t, c, body)
	if !strings.Contains(body, "### Warden: passed\n\nNo active issues at or above High outside test code.\n") ||
		!strings.Contains(body, "\n**Not counted:** this gate ignores test code (Critical 1 · High 0 · Medium 0 · Low 0).\n") {
		t.Fatal(body)
	}
	// A failing gate that ignores nothing marks where each issue is.
	g = gate{Status: "completed", Finished: true, FailOn: "high", Counts: map[string]int{"high": 2}, Blocking: []issue{
		{Key: "WEB-1", Severity: "high", CodeContext: "app"}, {Key: "WEB-2", Severity: "high", CodeContext: "vendored", KEV: true}}}
	body = c.commentBody(g, "x")
	checkBody(t, c, body)
	if strings.Contains(body, "Not counted") || strings.Count(body, "In vendored code") != 1 || strings.Contains(body, "In app") {
		t.Fatal(body)
	}
}

func TestLimitedFilesAreNamed(t *testing.T) {
	f := newFakeServer(t)
	f.scanExtra = map[string]any{"coverage": map[string]any{"files": 9, "languages": []any{},
		"skipped": []any{map[string]any{"tool": "opengrep", "reason": "limited", "count": 4, "examples": []string{}}}}}
	if r := f.run(t, f.token, testDeps()); !strings.Contains(r.stdout, "4 minified, generated or very slow files that got a shorter analysis (opengrep)") {
		t.Fatalf("%+v", r)
	}
}
