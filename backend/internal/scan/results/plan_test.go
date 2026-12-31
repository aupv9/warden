package results

import (
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

func line(n int) *int { return &n }

func finding(tool, rule, path string, ln int) sarif.Finding {
	return sarif.Finding{Tool: tool, RuleID: rule, Title: rule, Severity: severity.High, FilePath: path,
		ContentKey: fingerprint.CodeContentKey([]string{rule + path}), StartLine: line(ln), EndLine: line(ln)}
}

func fpOf(f sarif.Finding) string {
	return fingerprint.Fingerprint(f.Tool, f.RuleID, f.FilePath, f.ContentKey, 0)
}

func runs(st map[string]sandbox.ToolStatus) []sandbox.ToolRun {
	var out []sandbox.ToolRun
	for t, s := range st {
		out = append(out, sandbox.ToolRun{Tool: t, Status: s})
	}
	return out
}

func existing(f sarif.Finding, st issuestate.Status, lastSeen uuid.UUID) ExistingIssue {
	return ExistingIssue{ID: uuid.New(), Fingerprint: fpOf(f), Tool: f.Tool, RuleID: f.RuleID, FilePath: f.FilePath, Status: st, Severity: f.Severity, LastSeenScanID: lastSeen}
}

var (
	scanA  = uuid.New()
	scanB  = uuid.New()
	allOK  = runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "trivy": sandbox.Succeeded})
	fA     = finding("opengrep", "sqli", "a.py", 3)
	fB     = finding("opengrep", "xss", "b.py", 9)
	fTrivy = finding("trivy", "CVE-2026-1", "go.mod", 0)
)

func TestNewFindingsOpenIssues(t *testing.T) {
	p, err := BuildPlan(PlanInput{ScanID: scanA, Runs: allOK, GuardRatio: 0.5,
		Findings: map[string][]sarif.Finding{"opengrep": {fA, fB}, "trivy": {fTrivy}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.New) != 3 || p.Stats != (Stats{New: 3, Total: 3}) || len(p.Seen)+len(p.Fix) != 0 {
		t.Fatalf("%+v", p)
	}
	if p.ToolCounts["opengrep"] != 2 || p.ToolCounts["trivy"] != 1 {
		t.Fatalf("%v", p.ToolCounts)
	}
}

func TestIdenticalFindingsInOneFileGetDistinctIssues(t *testing.T) {
	a, b := fA, fA
	b.StartLine = line(40)
	p, _ := BuildPlan(PlanInput{ScanID: scanA, Runs: allOK, Findings: map[string][]sarif.Finding{"opengrep": {a, b}}})
	if len(p.New) != 2 || p.New[0].Fingerprint == p.New[1].Fingerprint {
		t.Fatalf("%+v", p.New)
	}
}

func TestSeenAgainOncePerScan(t *testing.T) {
	e := existing(fA, issuestate.Assigned, scanA)
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e},
		Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if len(p.Seen) != 1 || !p.Seen[0].SeenAgain || p.Seen[0].Reopen || len(p.New) != 0 {
		t.Fatalf("%+v", p)
	}
	// Already recorded for scanB (e.g. replay): no second event.
	e.LastSeenScanID = scanB
	p, _ = BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e},
		Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if p.Seen[0].SeenAgain {
		t.Fatal("seen_again twice in one scan")
	}
}

func TestFixedOrVerifiedIssueReopens(t *testing.T) {
	for _, st := range []issuestate.Status{issuestate.Fixed, issuestate.Verified} {
		e := existing(fA, st, scanA)
		p, err := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e},
			Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Seen) != 1 || !p.Seen[0].Reopen || p.Seen[0].SeenAgain || p.Stats.Reopened != 1 {
			t.Fatalf("%s: %+v", st, p)
		}
	}
}

func TestExceptionsKeepStatusButRecordOccurrence(t *testing.T) {
	for _, st := range []issuestate.Status{issuestate.FalsePositive, issuestate.RiskAccepted} {
		e := existing(fA, st, scanA)
		p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e},
			Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
		if len(p.Seen) != 1 || p.Seen[0].Reopen || p.Seen[0].SeenAgain || len(p.New) != 0 || p.Stats.Total != 1 {
			t.Fatalf("%s: %+v", st, p)
		}
	}
	// ...and they are never auto-fixed when they disappear.
	e := existing(fA, issuestate.RiskAccepted, scanA)
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e}, GuardRatio: 1})
	if len(p.Fix) != 0 || p.NeedsConfirmation {
		t.Fatalf("%+v", p)
	}
}

func TestSeverityChangeUnlessOverridden(t *testing.T) {
	e := existing(fA, issuestate.Open, scanA)
	e.Severity = severity.Low
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e},
		Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if p.Seen[0].NewSeverity != severity.High {
		t.Fatalf("%+v", p.Seen[0])
	}
	e.SeverityOverridden = true
	p, _ = BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{e},
		Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if p.Seen[0].NewSeverity != "" {
		t.Fatal("overridden severity changed")
	}
}

func TestMissingActiveIssuesAreFixed(t *testing.T) {
	gone := existing(fB, issuestate.InProgress, scanA)
	kept := existing(fA, issuestate.Open, scanA)
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{gone, kept}, GuardRatio: 0.5,
		Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if len(p.Fix) != 1 || p.Fix[0].ID != gone.ID || p.Stats.Fixed != 1 || p.NeedsConfirmation {
		t.Fatalf("%+v", p)
	}
}

// A tool that failed or timed out didn't look, so its issues stay open.
func TestFailedToolIssuesAreNotFixed(t *testing.T) {
	trivyIssue := existing(fTrivy, issuestate.Open, scanA)
	keep := []ExistingIssue{trivyIssue, existing(fA, issuestate.Open, scanA), existing(fB, issuestate.Open, scanA)}
	for _, st := range []sandbox.ToolStatus{sandbox.Failed, sandbox.Timeout, sandbox.Skipped} {
		r := runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "trivy": st})
		p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: r, Existing: keep, GuardRatio: 1,
			Findings: map[string][]sarif.Finding{"opengrep": {fA, fB}, "trivy": {fTrivy}}})
		if len(p.Fix) != 0 || len(p.New) != 0 {
			t.Fatalf("%s: %+v", st, p)
		}
		if _, ok := p.ToolCounts["trivy"]; ok || p.Stats.Total != 2 {
			t.Fatalf("%s: findings of a failed tool counted: %+v", st, p)
		}
	}
	// A tool that wasn't selected for this scan doesn't fix anything either.
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded}),
		Existing: keep, GuardRatio: 1, Findings: map[string][]sarif.Finding{"opengrep": {fA, fB}}})
	if len(p.Fix) != 0 {
		t.Fatalf("%+v", p.Fix)
	}
}

func TestAutoFixGuard(t *testing.T) {
	var ex []ExistingIssue
	for i := range 10 {
		ex = append(ex, existing(finding("opengrep", "r", "f.py", i+1), issuestate.Open, scanA))
		ex[i].Fingerprint = uuid.NewString() // distinct identities
	}
	// All 10 vanish: 10 > 0.5*10 → nothing fixed, flag for confirmation.
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: ex, GuardRatio: 0.5})
	if len(p.Fix) != 0 || !p.NeedsConfirmation || p.Stats.Fixed != 0 {
		t.Fatalf("%+v", p)
	}
	// Exactly half vanish: allowed.
	keep := map[string][]sarif.Finding{}
	for i := range 5 {
		f := finding("opengrep", "r", "f.py", i+1)
		ex[i].Fingerprint = fpOf(f)
		keep["opengrep"] = append(keep["opengrep"], f)
	}
	p, _ = BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: ex, GuardRatio: 0.5, Findings: keep})
	if len(p.Fix) != 5 || p.NeedsConfirmation {
		t.Fatalf("fix %d needs %v", len(p.Fix), p.NeedsConfirmation)
	}
	for _, c := range []struct {
		cand, active int
		ratio        float64
		want         bool
	}{
		{0, 0, 0, true},
		{1, 1, 0.5, true},  // a small project fixing its only issue
		{4, 4, 0.5, true},  // below the minimum the ratio doesn't apply
		{5, 5, 0.5, false}, // a wrong upload closing everything
		{5, 10, 0.5, true},
		{6, 10, 0.5, false},
		{3, 3, 1, true},
		{5, 10, 0, false},
	} {
		if AutoFixAllowed(c.cand, c.active, c.ratio) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

// A retried attempt replays the plan against the state the first one wrote.
func TestReplayIsIdempotent(t *testing.T) {
	gone := existing(fB, issuestate.Open, scanA)
	reg := existing(fTrivy, issuestate.Fixed, scanA)
	in := PlanInput{ScanID: scanB, Runs: allOK, GuardRatio: 1, Existing: []ExistingIssue{gone, reg},
		Findings: map[string][]sarif.Finding{"opengrep": {fA}, "trivy": {fTrivy}}}
	first, _ := BuildPlan(in)
	if len(first.New) != 1 || len(first.Fix) != 1 || first.Stats.Reopened != 1 {
		t.Fatalf("%+v", first)
	}
	// State after applying the first plan.
	gone.Status, reg.Status, reg.LastSeenScanID = issuestate.Fixed, issuestate.Reopened, scanB
	created := existing(fA, issuestate.Open, scanB)
	in.Existing = []ExistingIssue{gone, reg, created}
	second, _ := BuildPlan(in)
	if len(second.New)+len(second.Fix)+second.Stats.Reopened != 0 {
		t.Fatalf("replay changed state: %+v", second)
	}
	for _, s := range second.Seen {
		if s.SeenAgain || s.Reopen || s.NewSeverity != "" {
			t.Fatalf("replay emitted an event: %+v", s)
		}
	}
}

func TestDuplicateFingerprintsCountOnce(t *testing.T) {
	p, _ := BuildPlan(PlanInput{ScanID: scanA, Runs: allOK, Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if p.Stats.Total != 1 {
		t.Fatal(p.Stats)
	}
	// Fingerprints skips tools that didn't succeed.
	if got := Fingerprints(map[string][]sarif.Finding{"trivy": {fTrivy}}, map[string]bool{}); len(got) != 0 {
		t.Fatal(got)
	}
}

func existingRule(f sarif.Finding) ExistingIssue {
	e := existing(f, issuestate.Open, scanA)
	e.RuleID = f.RuleID
	return e
}

// An org rule's issue is auto-fixed only by a scan that ran the rule (its
// tool succeeded too). A disabled, deleted, out-of-scope or invalid rule
// didn't look: its issues stay open. Warden's rules behave as before.
func TestOrgRuleIssuesFixedOnlyWhenTheRuleRan(t *testing.T) {
	org := finding("opengrep", "org.no-eval", "a.py", 1)
	otherTool := finding("gitleaks", "org.no-eval", "b.py", 1) // same key, other tool
	builtin := finding("opengrep", "sqli", "c.py", 1)
	ex := []ExistingIssue{existingRule(org), existingRule(otherTool), existingRule(builtin)}
	ok := runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "gitleaks": sandbox.Succeeded})
	fixed := func(p Plan) map[string]bool {
		m := map[string]bool{}
		for _, e := range p.Fix {
			m[e.Tool+":"+e.RuleID] = true
		}
		return m
	}

	// Not run (disabled, deleted, out of scope): only the built-in issue goes.
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: ok, Existing: ex, GuardRatio: 1})
	if got := fixed(p); len(got) != 1 || !got["opengrep:sqli"] {
		t.Fatal(got)
	}
	// Ran for opengrep only: the gitleaks rule of the same key stays open.
	p, _ = BuildPlan(PlanInput{ScanID: scanB, Runs: ok, Existing: ex, GuardRatio: 1,
		OrgRulesRun: map[RuleRun]bool{{"opengrep", "org.no-eval"}: true}})
	if got := fixed(p); len(got) != 2 || !got["opengrep:org.no-eval"] || got["gitleaks:org.no-eval"] {
		t.Fatal(got)
	}
	// Ran, but the tool failed: nothing of that tool is fixed.
	failed := runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Failed, "gitleaks": sandbox.Succeeded})
	p, _ = BuildPlan(PlanInput{ScanID: scanB, Runs: failed, Existing: ex, GuardRatio: 1,
		OrgRulesRun: map[RuleRun]bool{{"opengrep", "org.no-eval"}: true, {"gitleaks", "org.no-eval"}: true}})
	if got := fixed(p); len(got) != 1 || !got["gitleaks:org.no-eval"] {
		t.Fatal(got)
	}
	// Found again: seen, not fixed, whatever OrgRulesRun says.
	p, _ = BuildPlan(PlanInput{ScanID: scanB, Runs: ok, Existing: ex, GuardRatio: 1,
		Findings:    map[string][]sarif.Finding{"opengrep": {org}},
		OrgRulesRun: map[RuleRun]bool{{"opengrep", "org.no-eval"}: true}})
	if got := fixed(p); len(got) != 1 || !got["opengrep:sqli"] || len(p.Seen) != 1 {
		t.Fatal(got, p.Seen)
	}
}

// Only rules of tools that succeeded are recorded, and only they count as run.
func TestOrgRulesRun(t *testing.T) {
	in := Input{
		Runs: runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "gitleaks": sandbox.Timeout}),
		OrgRules: []OrgRuleRef{
			{RuleID: "org.a", Tool: "opengrep", Version: 2, SHA256: "x"},
			{RuleID: "org.b", Tool: "gitleaks", Version: 1, SHA256: "y"},
		},
	}
	refs, ran := orgRulesRun(in)
	if len(refs) != 1 || refs[0].RuleID != "org.a" || len(ran) != 1 || !ran[RuleRun{"opengrep", "org.a"}] {
		t.Fatal(refs, ran)
	}
	if refs, _ := orgRulesRun(Input{}); refs == nil || len(refs) != 0 {
		t.Fatal("org_rules must be [] when none ran")
	}
}

// Not finding an issue means it is gone only if its rule ran on its file.
func TestAutoFixNeedsTheRuleToHaveLooked(t *testing.T) {
	loaded := func(ids ...string) map[string]map[string]bool {
		m := map[string]bool{}
		for _, id := range ids {
			m[id] = true
		}
		return map[string]map[string]bool{"opengrep": m}
	}
	issue := func(f sarif.Finding) ExistingIssue {
		e := existing(f, issuestate.Open, scanA)
		e.RuleID, e.FilePath = f.RuleID, f.FilePath
		return e
	}
	ok := map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "trivy": sandbox.Succeeded}
	retired := finding("opengrep", "warden.unsafe-archive-extract", "main.go", 3)
	for name, c := range map[string]struct {
		issue     sarif.Finding
		loaded    map[string]map[string]bool
		unscanned map[string]map[string][]string
		runs      map[string]sandbox.ToolStatus
		fixed     bool
	}{
		"rule ran":                         {issue: fA, loaded: loaded("sqli", "xss"), fixed: true},
		"rule gone from the pack":          {issue: fA, loaded: loaded("xss")},
		"no rule loaded":                   {issue: fA, loaded: loaded()},
		"tool that doesn't list its rules": {issue: fTrivy, loaded: loaded("sqli"), fixed: true},
		"another tool's rule of that id":   {issue: finding("checkov", "sqli", "a.tf", 1), loaded: loaded("sqli"), runs: map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded}},
		"file given up on":                 {issue: fA, loaded: loaded("sqli"), unscanned: map[string]map[string][]string{"opengrep": {"a.py": nil}}},
		"rule gave up on the file":         {issue: fA, loaded: loaded("sqli"), unscanned: map[string]map[string][]string{"opengrep": {"a.py": {"x", "sqli"}}}},
		"another rule gave up on it":       {issue: fA, loaded: loaded("sqli"), unscanned: map[string]map[string][]string{"opengrep": {"a.py": {"xss"}}}, fixed: true},
		"another file given up on":         {issue: fA, loaded: loaded("sqli"), unscanned: map[string]map[string][]string{"opengrep": {"b.py": nil}}, fixed: true},
		"file another tool gave up on":     {issue: fA, loaded: loaded("sqli"), unscanned: map[string]map[string][]string{"trivy": {"a.py": nil}}, fixed: true},
		"retired guardrail":                {issue: retired, loaded: loaded("sqli"), fixed: true},
		"retired guardrail, tool failed":   {issue: retired, runs: map[string]sandbox.ToolStatus{"opengrep": sandbox.Failed, "trivy": sandbox.Succeeded}},
		"retired id of another tool":       {issue: finding("checkov", "warden.exec-via-shell", "x", 1), loaded: loaded(), runs: map[string]sandbox.ToolStatus{"checkov": sandbox.Succeeded}, fixed: true},
	} {
		st := c.runs
		if st == nil {
			st = ok
		}
		p, err := BuildPlan(PlanInput{ScanID: scanB, Runs: runs(st), Existing: []ExistingIssue{issue(c.issue)}, GuardRatio: 0.5,
			RulesLoaded: c.loaded, Unscanned: c.unscanned})
		if err != nil || (len(p.Fix) == 1) != c.fixed || p.Stats.Fixed != len(p.Fix) || p.NeedsConfirmation {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	// A finding still updates the issue, whatever the lists say.
	p, _ := BuildPlan(PlanInput{ScanID: scanB, Runs: allOK, Existing: []ExistingIssue{issue(fA)}, RulesLoaded: loaded(),
		Findings: map[string][]sarif.Finding{"opengrep": {fA}}})
	if len(p.Seen) != 1 || len(p.New) != 0 {
		t.Fatalf("%+v", p)
	}
}

// A run that didn't get to some files keeps what it found in the others, and
// fixes issues in those only.
func TestPartialRunCountsForTheFilesItSaw(t *testing.T) {
	kept, gone, unseen := finding("opengrep", "sqli", "a.py", 1), finding("opengrep", "sqli", "b.py", 2), finding("opengrep", "sqli", "slow.py", 3)
	fresh := finding("opengrep", "sqli", "c.py", 4)
	in := PlanInput{
		ScanID: scanB, GuardRatio: 0.5,
		Runs:      []sandbox.ToolRun{{Tool: "opengrep", Status: sandbox.Timeout, Partial: true}},
		Findings:  map[string][]sarif.Finding{"opengrep": {kept, fresh}},
		Existing:  []ExistingIssue{existing(kept, issuestate.Open, scanA), existing(gone, issuestate.Open, scanA), existing(unseen, issuestate.Open, scanA)},
		Unscanned: map[string]map[string][]string{"opengrep": {"slow.py": nil}},
	}
	p, err := BuildPlan(in)
	if err != nil || len(p.New) != 1 || len(p.Seen) != 1 || len(p.Fix) != 1 || p.Fix[0].FilePath != "b.py" || p.ToolCounts["opengrep"] != 2 {
		t.Errorf("%+v %v", p, err)
	}
	in.Runs[0].Partial = false
	if p, err := BuildPlan(in); err != nil || len(p.New)+len(p.Seen)+len(p.Fix) != 0 {
		t.Errorf("a run that timed out without results: %+v %v", p, err)
	}
}
