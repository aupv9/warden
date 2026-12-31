package results

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// cmdi is a command injection that rule finds on one call.
func cmdi(rule string, sev severity.Severity) sarif.Finding {
	f := finding("opengrep", rule, "a.py", 10)
	f.CWE, f.Severity, f.Place = []string{"CWE-78"}, sev, &sarif.Place{Line: 10, Col: 5, EndLine: 10, EndCol: 40}
	return f
}

var (
	fOwn   = cmdi("wdn.python.command-injection", severity.Medium)
	fFlask = cmdi("python.flask.subprocess-injection", severity.High)
	fAudit = cmdi("python.audit.subprocess", severity.Low)
)

// repo plays a project's issues through scans: it applies what a plan says the
// way applier does.
type repo struct {
	t      *testing.T
	issues []ExistingIssue
}

func (r *repo) add(f sarif.Finding, status issuestate.Status, change ...func(*ExistingIssue)) uuid.UUID {
	e := existing(f, status, uuid.New())
	e.Number, e.CWE = len(r.issues)+1, f.CWE
	for _, c := range change {
		c(&e)
	}
	r.issues = append(r.issues, e)
	return e.ID
}

func (r *repo) get(id uuid.UUID) *ExistingIssue {
	return &r.issues[slices.IndexFunc(r.issues, func(e ExistingIssue) bool { return e.ID == id })]
}

func (r *repo) scan(in PlanInput, fs ...sarif.Finding) Plan {
	r.t.Helper()
	in.ScanID, in.GuardRatio, in.Findings = uuid.New(), 1, map[string][]sarif.Finding{}
	for _, f := range fs {
		in.Findings[f.Tool] = append(in.Findings[f.Tool], f)
	}
	if in.Runs == nil {
		in.Runs = allOK
	}
	in.Existing = r.issues
	p, err := BuildPlan(in)
	if err != nil {
		r.t.Fatal(err)
	}
	r.apply(in, p)
	// Nothing changes when the same scan is processed again.
	in.Existing = r.issues
	again, err := BuildPlan(in)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(again.New)+len(again.Fix)+len(again.Duplicates) != 0 {
		r.t.Fatalf("not settled: %+v", again)
	}
	for _, s := range again.Seen {
		if s.Merge != nil || s.Reopen || s.SeenAgain || s.NewSeverity != "" {
			r.t.Fatalf("not settled: %+v %+v", s, s.Merge)
		}
	}
	return p
}

func (r *repo) apply(in PlanInput, p Plan) {
	for _, s := range p.Seen {
		e := r.get(s.Issue.ID)
		e.LastSeenScanID = in.ScanID
		if s.NewSeverity != "" {
			e.Severity = s.NewSeverity
		}
		if s.Reopen {
			e.Status, e.DuplicateOf = issuestate.Reopened, nil
		}
		if m := s.Merge; m != nil {
			e.Rules, e.CWE = m.Rules, s.Finding.CWE
			if m.Renamed != "" {
				e.RuleID, e.Tool = s.Finding.RuleID, s.Finding.Tool
			}
		}
	}
	for _, d := range p.Duplicates {
		of := d.Of.ID
		r.get(d.Issue.ID).Status, r.get(d.Issue.ID).DuplicateOf = issuestate.Fixed, &of
	}
	for _, e := range p.Fix {
		r.get(e.ID).Status = issuestate.Fixed
	}
	for _, n := range p.New {
		if slices.ContainsFunc(r.issues, func(e ExistingIssue) bool { return e.Fingerprint == n.Fingerprint }) {
			r.t.Fatal("UNIQUE (project_id, fingerprint)")
		}
		r.issues = append(r.issues, ExistingIssue{ID: uuid.New(), Fingerprint: n.Fingerprint, Tool: n.Finding.Tool, RuleID: n.Finding.RuleID,
			FilePath: n.Finding.FilePath, Status: issuestate.Open, Severity: n.Finding.Severity, LastSeenScanID: in.ScanID,
			Number: len(r.issues) + 1, CWE: n.Finding.CWE, Rules: n.Rules})
	}
}

// String shows the issues as "number status severity rule+also", closed
// duplicates as "=number".
func (r *repo) String() string {
	var out []string
	for i, e := range r.issues {
		s := string(rune('1'+i)) + " " + string(e.Status) + " " + string(e.Severity) + " " + short(e.RuleID)
		for _, a := range e.alsoRules() {
			s += "+" + short(a)
		}
		if e.DuplicateOf != nil {
			s += " =" + string(rune('0'+r.get(*e.DuplicateOf).Number))
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func short(rule string) string {
	switch rule {
	case fOwn.RuleID:
		return "own"
	case fFlask.RuleID:
		return "flask"
	case fAudit.RuleID:
		return "audit"
	}
	return rule
}

func (r *repo) want(s string) {
	r.t.Helper()
	if r.String() != s {
		r.t.Fatalf("\n got %s\nwant %s", r, s)
	}
}

// ranRules is a scan whose Opengrep loaded only these rules.
func ranRules(rules ...sarif.Finding) PlanInput {
	m := map[string]bool{}
	for _, f := range rules {
		m[f.RuleID] = true
	}
	return PlanInput{RulesLoaded: map[string]map[string]bool{"opengrep": m}}
}

func TestOneFlawIsOneIssue(t *testing.T) {
	r := &repo{t: t}
	p := r.scan(PlanInput{}, fAudit, fFlask, fOwn)
	r.want("1 open high own+audit+flask")
	if p.Stats != (Stats{New: 1, Total: 1}) || p.ToolCounts["opengrep"] != 1 || p.New[0].Fingerprint != fpOf(fOwn) {
		t.Fatalf("%+v", p)
	}
	// Two of three gone: still there, no longer High, which only flask said.
	r.scan(PlanInput{}, fOwn)
	r.want("1 open medium own")
	if r.issues[0].Rules != nil {
		t.Fatal(r.issues[0].Rules)
	}
	r.scan(PlanInput{})
	r.want("1 fixed medium own")
	// Any of its rules brings it back; one that left it opens it again under the
	// same place only if the issue still knows it.
	r.scan(PlanInput{}, fOwn, fFlask)
	r.want("1 reopened high own+flask")
}

// The first scan after the upgrade finds one issue per rule.
func TestDuplicatesFromBeforeAreMerged(t *testing.T) {
	r := &repo{t: t}
	r.add(fAudit, issuestate.Open)
	r.add(fOwn, issuestate.Open)
	r.add(fFlask, issuestate.Open)
	p := r.scan(PlanInput{}, fAudit, fFlask, fOwn)
	r.want("1 fixed low audit =2, 2 open high own+audit+flask, 3 fixed high flask =2")
	if p.Stats != (Stats{Merged: 2, Total: 1}) || p.NeedsConfirmation {
		t.Fatalf("%+v", p.Stats)
	}
	// Known before: raised by an issue that was there, so nothing for
	// blocking_new.
	if p.Seen[0].Merge.Worse {
		t.Error("counted as new")
	}

	for _, c := range []struct {
		name   string
		change func(*ExistingIssue)
		want   string
	}{
		{"assigned", func(e *ExistingIssue) { e.Status, e.Assigned = issuestate.Assigned, true }, "1 assigned high audit+flask+own, 2 fixed medium own =1"},
		{"in progress", func(e *ExistingIssue) { e.Status = issuestate.InProgress }, "1 in_progress high audit+flask+own, 2 fixed medium own =1"},
		{"commented", func(e *ExistingIssue) { e.Commented = true }, "1 open high audit+flask+own, 2 fixed medium own =1"},
		// Decisions: they stand, for the rule they were made on.
		{"false positive", func(e *ExistingIssue) { e.Status = issuestate.FalsePositive }, "1 false_positive low audit, 2 open high own+flask"},
		{"risk accepted", func(e *ExistingIssue) { e.Status = issuestate.RiskAccepted }, "1 risk_accepted low audit, 2 open high own+flask"},
		{"asked for", func(e *ExistingIssue) { e.PendingException = true }, "1 open low audit, 2 open high own+flask"},
		{"severity set by hand", func(e *ExistingIssue) { e.SeverityOverridden = true }, "1 open low audit, 2 open high own+flask"},
	} {
		r := &repo{t: t}
		r.add(fAudit, issuestate.Open, c.change)
		r.add(fOwn, issuestate.Open)
		r.scan(PlanInput{}, fAudit, fFlask, fOwn)
		if r.String() != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, r, c.want)
		}
	}
}

// The auto-fix guard is about findings that vanished; an upgrade that merges
// most of a project's issues isn't one.
func TestMergingIsNotHeldByTheGuard(t *testing.T) {
	r := &repo{t: t}
	var fs []sarif.Finding
	for i := range 10 {
		for _, f := range []sarif.Finding{fOwn, fFlask, fAudit} {
			f.FilePath = "f" + string(rune('0'+i)) + ".py"
			r.add(f, issuestate.Open)
			fs = append(fs, f)
		}
	}
	in := PlanInput{ScanID: scanB, Runs: allOK, GuardRatio: 0.5, Existing: r.issues, Findings: map[string][]sarif.Finding{"opengrep": fs}}
	p, err := BuildPlan(in)
	if err != nil || p.NeedsConfirmation || p.Stats != (Stats{Merged: 20, Total: 10}) {
		t.Fatalf("%+v %v", p.Stats, err)
	}
}

// A decision covers what the issue named, never a rule that comes later.
func TestADecisionDoesNotCoverALaterRule(t *testing.T) {
	for _, st := range []issuestate.Status{issuestate.FalsePositive, issuestate.RiskAccepted} {
		r := &repo{t: t}
		r.scan(PlanInput{}, fAudit, fOwn)
		r.want("1 open medium own+audit")
		r.issues[0].Status = st
		// Both rules it named: covered.
		p := r.scan(PlanInput{}, fAudit, fOwn)
		if len(p.New) != 0 || p.Stats.Reopened != 0 {
			t.Fatalf("%+v", p)
		}
		r.scan(PlanInput{}, fAudit)
		r.want("1 " + string(st) + " low own+audit")
		// A new, worse rule isn't.
		p = r.scan(PlanInput{}, fAudit, fOwn, fFlask)
		r.want("1 " + string(st) + " medium own+audit, 2 open high flask")
		if p.Stats.New != 1 {
			t.Fatalf("%+v", p.Stats)
		}
		// Taken back (or expired): one flaw, one issue again.
		r.issues[0].Status = issuestate.Open
		r.scan(PlanInput{}, fAudit, fOwn, fFlask)
		r.want("1 open high own+audit+flask, 2 fixed high flask =1")
	}
}

// A decided issue that a rule named long ago doesn't cover that rule, though
// it still has its fingerprint.
func TestARenamedDecidedIssueDoesNotCoverItsOldRule(t *testing.T) {
	r := &repo{t: t}
	r.scan(PlanInput{}, fOwn, fAudit)
	r.scan(PlanInput{}, fAudit)
	r.want("1 open low audit")
	r.issues[0].Status = issuestate.FalsePositive
	r.scan(PlanInput{}, fOwn, fAudit)
	r.want("1 false_positive low audit, 2 open medium own")
	if r.issues[1].Fingerprint == fpOf(fOwn) {
		t.Fatal("the fingerprint is taken")
	}
	r.scan(PlanInput{}, fOwn, fAudit)
	r.want("1 false_positive low audit, 2 open medium own")
	r.scan(PlanInput{}, fAudit)
	r.want("1 false_positive low audit, 2 fixed medium own")
	r.scan(PlanInput{}, fOwn)
	r.want("1 false_positive low audit, 2 reopened medium own")
}

// A closed issue comes back for a rule that no decision covers. A rule it
// remembers that a decision covers stays there, also when it reported the flaw
// and then gave up on the file: that isn't "didn't look".
func TestAReopenedIssueLeavesDecidedRulesAlone(t *testing.T) {
	for _, in := range []PlanInput{{}, {Unscanned: map[string]map[string][]string{"opengrep": {"a.py": {fAudit.RuleID}}}}} {
		r := &repo{t: t}
		r.add(fAudit, issuestate.Fixed)
		r.issues[0].Severity = severity.High
		r.issues[0].Rules = map[string]string{fAudit.RuleID: fpOf(fAudit), fOwn.RuleID: fpOf(fOwn)}
		r.add(fFlask, issuestate.RiskAccepted)
		r.issues[1].Rules = map[string]string{fFlask.RuleID: fpOf(fFlask), fAudit.RuleID: fpOf(fAudit)}
		r.issues[0].Fingerprint = "of an earlier name"
		r.scan(in, fOwn, fFlask, fAudit)
		r.want("1 reopened medium own, 2 risk_accepted high flask+audit")
	}
}

func TestTheLeadingRuleLeavesThePack(t *testing.T) {
	r := &repo{t: t}
	r.scan(PlanInput{}, fOwn, fFlask)
	p := r.scan(ranRules(fFlask, fAudit), fFlask)
	// Same issue, named by the rule that is left. The one that is gone didn't
	// look, so it still counts for closing the issue.
	r.want("1 open high flask+own")
	if m := p.Seen[0].Merge; m == nil || m.Renamed != fOwn.RuleID || len(m.Added) != 0 || p.Stats.New != 0 {
		t.Fatalf("%+v", p.Seen[0].Merge)
	}
	r.scan(ranRules(fFlask, fAudit))
	r.want("1 open high flask+own")
	// It is back and finds nothing either.
	r.scan(ranRules(fFlask, fOwn))
	r.want("1 fixed high flask+own")

	// Loaded, looked and silent: it has left the issue.
	r = &repo{t: t}
	r.scan(PlanInput{}, fOwn, fFlask)
	r.scan(ranRules(fFlask, fOwn), fFlask)
	r.want("1 open high flask")
	r.scan(ranRules(fFlask))
	r.want("1 fixed high flask")
	// The issue is found again by the fingerprint of its new name, and by its
	// first one.
	r.scan(ranRules(fFlask), fFlask)
	r.want("1 reopened high flask")
	r.scan(ranRules(fFlask, fOwn), fOwn)
	r.want("1 reopened medium own")
}

// A rule that gave up on the file changes neither the name nor the severity,
// and keeps the issue open.
func TestARuleThatGaveUpStays(t *testing.T) {
	gaveUp := func(rules ...string) PlanInput {
		return PlanInput{Unscanned: map[string]map[string][]string{"opengrep": {"a.py": rules}}}
	}
	r := &repo{t: t}
	r.scan(PlanInput{}, fOwn, fFlask, fAudit)
	r.scan(gaveUp(fOwn.RuleID, fFlask.RuleID), fAudit)
	r.want("1 open high own+audit+flask")
	r.scan(gaveUp(fFlask.RuleID))
	r.want("1 open high own+audit+flask")
	r.scan(gaveUp()) // the whole file
	r.want("1 open high own+audit+flask")
	r.scan(PlanInput{})
	r.want("1 fixed high own+audit+flask")

	// Only a rule the issue doesn't know reports it: nothing says that it is
	// the same flaw, so there are two until the others look again.
	r = &repo{t: t}
	r.scan(PlanInput{}, fOwn, fFlask)
	r.scan(gaveUp(fOwn.RuleID, fFlask.RuleID), fAudit)
	r.want("1 open high own+flask, 2 open low audit")
	r.scan(PlanInput{}, fOwn, fFlask, fAudit)
	r.want("1 open high own+audit+flask, 2 fixed low audit =1")
}

func TestAWorseRuleJoins(t *testing.T) {
	r := &repo{t: t}
	r.scan(PlanInput{}, fAudit)
	p := r.scan(PlanInput{}, fAudit, fFlask)
	r.want("1 open high audit+flask")
	if m := p.Seen[0].Merge; m == nil || !m.Worse || !slices.Equal(m.Added, []string{fFlask.RuleID}) {
		t.Fatalf("%+v", m)
	}
	// A milder one isn't news.
	r = &repo{t: t}
	r.scan(PlanInput{}, fFlask)
	if p := r.scan(PlanInput{}, fAudit, fFlask); p.Seen[0].Merge.Worse {
		t.Fatal("worse")
	}
	// Nor is a rule of its own that now rates it higher.
	r = &repo{t: t}
	r.scan(PlanInput{}, fAudit)
	up := fAudit
	up.Severity = severity.High
	if p := r.scan(PlanInput{}, up); p.Seen[0].Merge != nil || p.Seen[0].NewSeverity != severity.High {
		t.Fatalf("%+v", p.Seen[0])
	}
}

// All closed: the one that stood for the flaw comes back, once.
func TestReopeningAMergedIssue(t *testing.T) {
	r := &repo{t: t}
	r.add(fAudit, issuestate.Open)
	r.add(fOwn, issuestate.Open)
	r.scan(PlanInput{}, fAudit, fOwn)
	r.scan(PlanInput{})
	r.want("1 fixed low audit =2, 2 fixed medium own+audit")
	p := r.scan(PlanInput{}, fAudit)
	r.want("1 fixed low audit =2, 2 reopened low audit")
	if p.Stats != (Stats{Reopened: 1, Total: 1}) {
		t.Fatalf("%+v", p.Stats)
	}
	// Two that were fixed separately, before any merge.
	r = &repo{t: t}
	r.add(fAudit, issuestate.Verified)
	r.add(fOwn, issuestate.Fixed)
	r.scan(PlanInput{}, fAudit, fOwn)
	r.want("1 verified low audit, 2 reopened medium own+audit")
}

// Two findings that were one flaw drift apart: neither is lost.
func TestAFlawThatSplits(t *testing.T) {
	r := &repo{t: t}
	r.scan(PlanInput{}, fOwn, fFlask)
	moved := fFlask
	moved.Place = &sarif.Place{Line: 50, Col: 1, EndLine: 50, EndCol: 9}
	r.scan(PlanInput{}, fOwn, moved)
	r.want("1 open medium own, 2 open high flask")
}

func TestOtherFindingsAreNotMerged(t *testing.T) {
	other := cmdi("python.sqli", severity.High)
	other.CWE = []string{"CWE-89"}
	org := cmdi("org.no-subprocess", severity.High)
	r := &repo{t: t}
	r.scan(PlanInput{}, fOwn, other, org)
	if len(r.issues) != 3 {
		t.Fatal(r)
	}
	in := PlanInput{Runs: runs(map[string]sandbox.ToolStatus{"opengrep": sandbox.Failed})}
	r.scan(in)
	if slices.ContainsFunc(r.issues, func(e ExistingIssue) bool { return e.Status != issuestate.Open }) {
		t.Fatal(r)
	}
}

// Whatever happens in whatever order, a finding is on an open issue, or on one
// a person decided on that names its rule; and each flaw has one undecided
// open issue.
func FuzzMergeHidesNothing(f *testing.F) {
	f.Add([]byte{0x07, 0x00, 0x11, 0x07, 0x00, 0x00, 0x02, 0x70, 0x00, 0x07})
	f.Add([]byte{0x01, 0x00, 0x22, 0x07, 0x10, 0x00, 0x06, 0x00, 0x33, 0x07})
	all := []sarif.Finding{fOwn, fFlask, fAudit}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &repo{t: t}
		for ; len(b) >= 3 && len(r.issues) < 9; b = b[3:] {
			var found, loaded []sarif.Finding
			for i, x := range all {
				if b[0]>>i&1 == 1 {
					found = append(found, x)
				}
				if b[0]>>i&1 == 1 || b[0]>>(4+i)&1 == 0 {
					loaded = append(loaded, x)
				}
			}
			in := ranRules(loaded...)
			in.Runs = allOK
			if b[1]&1 == 1 {
				in.Unscanned = map[string]map[string][]string{"opengrep": {"a.py": {all[b[1]>>4%3].RuleID}}}
			}
			before := map[uuid.UUID]ExistingIssue{}
			for _, e := range r.issues {
				before[e.ID] = e
			}
			r.scan(in, found...)
			undecided := 0
			for _, e := range r.issues {
				if e.active() && !e.decided() && e.LastSeenScanID != uuid.Nil && slices.ContainsFunc(found, func(x sarif.Finding) bool { return e.rules()[x.RuleID] == fpOf(x) }) {
					undecided++
				}
				was, ok := before[e.ID]
				if ok && was.decided() && was.Status != issuestate.Fixed && !slices.Equal(was.alsoRules(), e.alsoRules()) {
					t.Fatalf("a decided issue took on rules: %s", r)
				}
				// Fixed means that every rule looked, or that another issue has it.
				if ok && was.active() && e.Status == issuestate.Fixed && e.DuplicateOf == nil {
					for rule := range was.rules() {
						if !in.ruleLooked(e, rule) || slices.ContainsFunc(found, func(x sarif.Finding) bool { return x.RuleID == rule }) {
							t.Fatalf("fixed though %s: %s", rule, r)
						}
					}
				}
			}
			if undecided > 1 {
				t.Fatalf("%d open issues of one flaw: %s", undecided, r)
			}
			for _, x := range found {
				if !slices.ContainsFunc(r.issues, func(e ExistingIssue) bool {
					return e.rules()[x.RuleID] == fpOf(x) && (e.active() || e.decided() && severity.Rank(e.Severity) <= severity.Rank(x.Severity) || e.SeverityOverridden)
				}) {
					t.Fatalf("%s is hidden: %s", short(x.RuleID), r)
				}
			}
			// A person does something.
			if len(r.issues) > 0 {
				e := &r.issues[int(b[2]&0xf)%len(r.issues)]
				if e.active() || e.Status == issuestate.FalsePositive || e.Status == issuestate.RiskAccepted {
					switch b[2] >> 4 {
					case 1:
						e.Status = issuestate.FalsePositive
					case 2:
						e.Status = issuestate.RiskAccepted
					case 3:
						e.PendingException = !e.PendingException
					case 4:
						e.Status = issuestate.InProgress
					case 5:
						e.Status = issuestate.Reopened
					case 6:
						e.Severity, e.SeverityOverridden = severity.Info, true
					}
				}
			}
		}
	})
}

func TestCodeContextOfOtherTools(t *testing.T) {
	for _, c := range []struct {
		tool, rule, path, target, given, want string
	}{
		{"opengrep", "r", "tests/a.py", "", "generated", "generated"},
		{"external", "r", "tests/a.py", "(import) x", "", "test"},
		{"trivy", "CVE-1", "tests/go.mod", "", "", "test"},
		{"trivy", "CVE-1", "vendor/x/package-lock.json", "", "", "app"},
		{"trivy", "CVE-1", "tests/usr/lib", "ghcr.io/x/y", "", "app"},
		{"trivy", "malicious:MAL-1", "tests/package-lock.json", "", "", "app"},
	} {
		if got := CodeContext(sarif.Finding{Tool: c.tool, RuleID: c.rule, FilePath: c.path, CodeContext: c.given}, c.target); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
