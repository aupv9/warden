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
