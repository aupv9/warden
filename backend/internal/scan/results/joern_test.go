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

// fFlow is the flaw of fOwn, fFlask and fAudit as Joern reports it.
var fFlow = func() sarif.Finding {
	f := cmdi("wdn.flow.python.command-injection", severity.High)
	f.Tool = "joern"
	f.DataFlow = []sarif.FlowStep{{Kind: "source", FilePath: "web.py", Line: 3}, {Kind: "sink", FilePath: "a.py", Line: 10}}
	return f
}()

// ran is a scan with these final tool statuses ("" for a tool that wasn't
// asked). Joern's rules are finished unless unfinished.
func ran(opengrep, joern sandbox.ToolStatus, unfinished ...string) PlanInput {
	// Runs isn't nil, which repo.scan takes for "every tool succeeded".
	in := PlanInput{Runs: []sandbox.ToolRun{}, RulesLoaded: map[string]map[string]bool{}, Unfinished: map[string]map[string]bool{}}
	if opengrep != "" {
		in.Runs = append(in.Runs, sandbox.ToolRun{Tool: "opengrep", Status: opengrep})
		if opengrep == sandbox.Succeeded {
			in.RulesLoaded["opengrep"] = map[string]bool{fOwn.RuleID: true, fFlask.RuleID: true, fAudit.RuleID: true}
		}
	}
	if joern != "" {
		in.Runs = append(in.Runs, sandbox.ToolRun{Tool: "joern", Status: joern, Partial: len(unfinished) > 0})
		if joern == sandbox.Succeeded || len(unfinished) > 0 {
			in.RulesLoaded["joern"] = map[string]bool{fFlow.RuleID: true}
			in.Unfinished["joern"] = map[string]bool{}
			for _, u := range unfinished {
				in.Unfinished["joern"][u] = true
			}
		}
	}
	return in
}

const (
	good = sandbox.Succeeded
	bad  = sandbox.Failed
)

func (r *repo) step(in PlanInput, want string, fs ...sarif.Finding) Plan {
	r.t.Helper()
	p := r.scan(in, fs...)
	if got := strings.ReplaceAll(r.String(), fFlow.RuleID, "FLOW"); got != want {
		r.t.Fatalf("\n got %s\nwant %s", got, want)
	}
	return p
}

func (r *repo) tool(i int, want string) {
	r.t.Helper()
	if r.issues[i].Tool != want {
		r.t.Fatalf("issue %d is of tool %s, not %s", i+1, r.issues[i].Tool, want)
	}
}

func TestOpengrepAndJoernFromTheStart(t *testing.T) {
	r := &repo{t: t}
	p := r.step(ran(good, good), "1 open high own+FLOW", fOwn, fFlow)
	r.tool(0, "opengrep")
	if p.ToolCounts["opengrep"] != 1 || p.ToolCounts["joern"] != 1 || p.Stats.Total != 1 || len(p.New[0].Finding.DataFlow) != 2 {
		t.Fatalf("%+v", p)
	}
	// Without Joern, with Joern failed, unfinished: the same issue. Only Joern
	// rated it High, and it hasn't taken that back.
	for _, in := range []PlanInput{ran(good, ""), ran(good, bad), ran(good, sandbox.Timeout), ran(good, sandbox.Timeout, fFlow.RuleID)} {
		p := r.step(in, "1 open high own+FLOW", fOwn)
		if s := p.Seen[0]; !s.KeepFlow || s.Merge != nil || s.NewSeverity != "" {
			t.Fatalf("%+v", s)
		}
	}
	// Opengrep failed or wasn't asked: its rule keeps the name.
	for _, in := range []PlanInput{ran(bad, good), ran("", good)} {
		r.step(in, "1 open high own+FLOW", fFlow)
		r.tool(0, "opengrep")
	}
	// Opengrep looked and found nothing: Joern still does, so it goes on as
	// Joern's; and back.
	r.step(ran(good, good), "1 open high FLOW", fFlow)
	r.tool(0, "joern")
	r.step(ran(good, good), "1 open high own+FLOW", fOwn, fFlow)
	r.tool(0, "opengrep")
	// Joern looked and found nothing: only Opengrep's is left, as it rates it.
	r.step(ran(good, good), "1 open medium own", fOwn)
	r.step(ran(good, good), "1 fixed medium own")
}

// Neither tool finds it: fixed only when both looked.
func TestASharedIssueIsFixedOnlyWhenBothLooked(t *testing.T) {
	for name, c := range map[string]struct {
		in    PlanInput
		fixed bool
	}{
		"both looked":             {ran(good, good), true},
		"Joern not asked":         {ran(good, ""), false},
		"Joern failed":            {ran(good, bad), false},
		"Joern ran out of time":   {ran(good, sandbox.Timeout), false},
		"rule unfinished":         {ran(good, sandbox.Timeout, fFlow.RuleID), false},
		"another rule unfinished": {ran(good, sandbox.Timeout, "wdn.flow.java.xxe"), true},
		"Opengrep not asked":      {ran("", good), false},
		"Opengrep failed":         {ran(bad, good), false},
		"rule left the image": {func() PlanInput {
			in := ran(good, good)
			in.RulesLoaded["joern"] = map[string]bool{"wdn.flow.python.other": true}
			return in
		}(), false},
	} {
		r := &repo{t: t}
		r.scan(ran(good, good), fOwn, fFlow)
		r.scan(c.in)
		if got := r.issues[0].Status == issuestate.Fixed; got != c.fixed {
			t.Errorf("%s: fixed %v", name, got)
		}
		// Joern's own issue doesn't depend on Opengrep.
		r = &repo{t: t}
		r.scan(ran(good, good), fFlow)
		r.scan(c.in)
		if got, want := r.issues[0].Status == issuestate.Fixed, c.fixed || strings.HasPrefix(name, "Opengrep"); got != want {
			t.Errorf("%s, Joern's own issue: fixed %v", name, got)
		}
		// Nor Opengrep's on Joern.
		r = &repo{t: t}
		r.scan(ran(good, good), fOwn)
		r.scan(c.in)
		if got, want := r.issues[0].Status == issuestate.Fixed, !strings.HasPrefix(name, "Opengrep"); got != want {
			t.Errorf("%s, Opengrep's own issue: fixed %v", name, got)
		}
	}
}

// Joern found it first; then Opengrep's rules are updated and report it too.
func TestOpengrepJoinsJoernsIssue(t *testing.T) {
	r := &repo{t: t}
	r.step(ran(good, good), "1 open high FLOW", fFlow)
	r.issues[0].Status, r.issues[0].Assigned, r.issues[0].Commented = issuestate.InProgress, true, true
	id := r.issues[0].ID
	p := r.step(ran(good, good), "1 in_progress high own+FLOW", fOwn, fFlow)
	r.tool(0, "opengrep")
	if m := p.Seen[0].Merge; m == nil || m.Renamed != fFlow.RuleID || !slices.Equal(m.Added, []string{fOwn.RuleID}) || m.Worse ||
		p.Stats != (Stats{Total: 1}) || r.issues[0].ID != id || r.issues[0].Fingerprint != fpOf(fFlow) {
		t.Fatalf("%+v %+v", p.Stats, p.Seen[0].Merge)
	}
	// Found again by Opengrep's rule alone, and reopened by it.
	r.step(ran(good, ""), "1 in_progress high own+FLOW", fOwn)
	r.step(ran(good, good), "1 fixed high own+FLOW")
	r.step(ran(good, ""), "1 reopened high own+FLOW", fOwn)
}

// Opengrep found it first; Joern is turned on, off and on again.
func TestJoernJoinsOpengrepsIssue(t *testing.T) {
	r := &repo{t: t}
	r.step(ran(good, ""), "1 open medium own", fOwn)
	r.issues[0].Status, r.issues[0].Assigned = issuestate.Assigned, true
	p := r.step(ran(good, good), "1 assigned high own+FLOW", fOwn, fFlow)
	if m := p.Seen[0].Merge; m == nil || m.Renamed != "" || !m.Worse {
		t.Fatalf("%+v", m)
	}
	r.step(ran(good, ""), "1 assigned high own+FLOW", fOwn)
	r.step(ran(good, good), "1 assigned high own+FLOW", fOwn, fFlow)
	r.tool(0, "opengrep")
}

// Each tool opened an issue while the other didn't run; the first scan with both
// makes them one, and work on either survives.
func TestSeparateIssuesOfTwoToolsBecomeOne(t *testing.T) {
	r := &repo{t: t}
	r.step(ran("", good), "1 open high FLOW", fFlow)
	r.step(ran(good, bad), "1 open high FLOW, 2 open medium own", fOwn)
	p := r.step(ran(good, good), "1 fixed high FLOW =2, 2 open high own+FLOW", fOwn, fFlow)
	if p.Stats != (Stats{Merged: 1, Total: 1}) {
		t.Fatalf("%+v", p.Stats)
	}

	r = &repo{t: t}
	r.step(ran("", good), "1 open high FLOW", fFlow)
	r.step(ran(good, bad), "1 open high FLOW, 2 open medium own", fOwn)
	r.issues[0].Status, r.issues[0].Assigned = issuestate.Assigned, true
	r.step(ran(good, good), "1 assigned high own+FLOW, 2 fixed medium own =1", fOwn, fFlow)
	r.tool(0, "opengrep")
}

// A decision covers what the issue named, whichever tool comes later.
func TestADecisionOnOneToolsFinding(t *testing.T) {
	for _, st := range []issuestate.Status{issuestate.FalsePositive, issuestate.RiskAccepted} {
		s := string(st)
		r := &repo{t: t}
		r.step(ran(good, ""), "1 open medium own", fOwn)
		r.issues[0].Status = st
		r.step(ran(good, good), "1 "+s+" medium own, 2 open high FLOW", fOwn, fFlow)
		r.step(ran(good, ""), "1 "+s+" medium own, 2 open high FLOW", fOwn)
		r.step(ran(good, good), "1 "+s+" medium own, 2 fixed high FLOW", fOwn)

		r = &repo{t: t}
		r.step(ran(good, good), "1 open high FLOW", fFlow)
		r.issues[0].Status = st
		r.step(ran(good, good), "1 "+s+" high FLOW, 2 open medium own", fOwn, fFlow)
		r.tool(0, "joern")

		// On an issue both name it covers both, in every kind of scan.
		r = &repo{t: t}
		r.step(ran(good, good), "1 open high own+FLOW", fOwn, fFlow)
		r.issues[0].Status = st
		for _, in := range []PlanInput{ran(good, good), ran(good, ""), ran(bad, good)} {
			var fs []sarif.Finding
			for _, f := range []sarif.Finding{fOwn, fFlow} {
				if in.hasResults(f.Tool) {
					fs = append(fs, f)
				}
			}
			r.step(in, "1 "+s+" high own+FLOW", fs...)
		}
		r.step(ran(good, good), "1 "+s+" high own+FLOW", fFlow)
		r.tool(0, "opengrep")
	}
}

// An import can neither report as Joern nor touch what Joern reported, not even
// with a rule of Joern's name.
func TestAnImportLeavesJoernAlone(t *testing.T) {
	r := &repo{t: t}
	r.step(ran(good, good), "1 open high FLOW", fFlow)
	fake := fFlow
	fake.Tool = sarif.ToolExternal
	in := PlanInput{Import: true, Runs: []sandbox.ToolRun{{Tool: sarif.ToolExternal, Status: good}},
		RulesLoaded: map[string]map[string]bool{"joern": {fFlow.RuleID: true}}}
	r.step(in, "1 open high FLOW")
	p := r.scan(in, fake)
	if len(p.New) != 1 || p.New[0].Finding.Tool != sarif.ToolExternal || r.issues[0].Status != issuestate.Open {
		t.Fatalf("%+v %s", p, r)
	}
	for _, in := range []Input{
		{Import: &Import{Tool: "codeql"}, Findings: map[string][]sarif.Finding{"joern": {fFlow}}},
		{Import: &Import{Tool: "codeql"}, Findings: map[string][]sarif.Finding{sarif.ToolExternal: {fFlow}}},
		{Import: &Import{Tool: "codeql"}, Runs: []sandbox.ToolRun{{Tool: "joern", Status: good}}},
	} {
		if checkImport(in) == nil {
			t.Errorf("taken: %+v", in)
		}
	}
}

// Whatever the two tools find, fail at or are asked, in any order: nothing is
// closed while a tool reports it or didn't look, a finding is on an issue, a
// flaw has one undecided open issue once a scan saw all its rules, and
// Opengrep's rule names it when it reports it.
func FuzzTwoTools(f *testing.F) {
	f.Add([]byte{0x01, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x0c, 0x00, 0x00})
	f.Add([]byte{0x0c, 0x00, 0x10, 0x07, 0x02, 0x00, 0x05, 0x00, 0x40, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x01, 0x00, 0x38, 0x0e, 0x0a, 0x00}) // a scan of neither tool
	flow2 := fFlow
	flow2.RuleID = "wdn.flow.python.shell"
	all := []sarif.Finding{fOwn, fAudit, fFlow, flow2}
	states := []sandbox.ToolStatus{good, bad, "", good}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &repo{t: t}
		for ; len(b) >= 3 && len(r.issues) < 9; b = b[3:] {
			in := ran(states[b[1]&3], states[b[1]>>2&3])
			if in.RulesLoaded["joern"] != nil {
				in.RulesLoaded["joern"][flow2.RuleID] = true
				if b[1]&0x10 != 0 {
					in.Unfinished["joern"][fFlow.RuleID] = true
				}
				if b[1]&0x20 != 0 {
					in.Unfinished["joern"][flow2.RuleID] = true
				}
			}
			var found []sarif.Finding
			for i, x := range all {
				if b[0]>>i&1 == 1 && in.hasResults(x.Tool) {
					found = append(found, x)
				}
			}
			reports := func(rule string) bool {
				return slices.ContainsFunc(found, func(x sarif.Finding) bool { return x.RuleID == rule })
			}
			before := map[uuid.UUID]ExistingIssue{}
			for _, e := range r.issues {
				before[e.ID] = e
			}
			p := r.scan(in, found...)
			undecided := 0
			for _, e := range r.issues {
				seen := slices.ContainsFunc(found, func(x sarif.Finding) bool { return e.rules()[x.RuleID] == fpOf(x) })
				if e.active() && !e.decided() && seen {
					undecided++
					byOpengrep := slices.ContainsFunc(found, func(x sarif.Finding) bool { return x.Tool == "opengrep" && e.rules()[x.RuleID] != "" })
					if byOpengrep && e.Tool != "opengrep" {
						t.Fatalf("named by Joern: %s", r)
					}
				}
				if e.Tool != sarif.RuleTool(e.Tool, e.RuleID) {
					t.Fatalf("tool %s, rule %s", e.Tool, e.RuleID)
				}
				was, ok := before[e.ID]
				if ok && was.active() && e.Status == issuestate.Fixed && e.DuplicateOf == nil {
					for rule := range was.rules() {
						if !in.ruleLooked(was, rule) || reports(rule) {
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
					return e.rules()[x.RuleID] == fpOf(x) && (e.active() || e.decided())
				}) {
					t.Fatalf("%s is hidden: %s", x.RuleID, r)
				}
			}
			for tool, n := range p.ToolCounts {
				has := slices.ContainsFunc(found, func(x sarif.Finding) bool { return x.Tool == tool })
				if has != (n > 0) || n > p.Stats.Total {
					t.Fatalf("%s counts %d of %d", tool, n, p.Stats.Total)
				}
			}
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
					}
				}
			}
		}
	})
}
