package results

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/codecontext"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/flaw"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// One flaw is one issue: findings of different rules at one place (flaw.Group)
// make a single issue. What follows keeps that from losing anything:
//
//   - Identity. Findings keep the fingerprints they had before merging, and an
//     issue remembers those of every rule it stands for (issue.rule_fingerprints).
//     It is found again by any of them, so it survives a rule that leaves the
//     pack, and a rule that joins doesn't open a second issue.
//   - Decisions. A false positive, an accepted risk (also one only asked for) and
//     a severity set by hand were decided on what the issue said at the time. They
//     cover the rules it named then and no other: a rule that joins later opens an
//     issue of its own, even at the same place. "This use of a shell is fine" was
//     never said about it, and an issue nobody sees any more must not swallow it.
//   - Duplicates from before the merge. The one with work on it stays; the others
//     are closed with a note that names it. Those with a decision are left alone.
//   - Fixing. An issue is fixed only when every rule it stands for looked and none
//     of them found it (PlanInput.looked). A rule that didn't run stays among
//     the issue's rules, and the severity isn't lowered while one is missing.
//   - Two tools. Opengrep's and Joern's findings of one flaw are one issue, and
//     every rule answers to its own tool (sarif.RuleTool): a tool that failed or
//     wasn't asked didn't look. So a project that turns Joern off keeps the
//     issues Joern reported, the shared ones too, until Joern looks again or a
//     person closes them; closing them would say that somebody checked.
//     Opengrep's rule names the issue whenever it reports the flaw, also when
//     Joern was first (sight), because Opengrep is the one that runs in every
//     scan: a name that needs Joern would change with each scan without it.

// MergeChange is what changes on an issue whose rules did.
type MergeChange struct {
	// Rules is the new ExistingIssue.Rules (nil: only RuleID, with the issue's
	// own fingerprint), AlsoRules the ones besides Finding.RuleID, sorted.
	Rules     map[string]string
	AlsoRules []string
	// Added are the rules that joined; Renamed is the rule that named the issue
	// until now, when it doesn't any more.
	Added   []string
	Renamed string
	// Worse: a rule that joined rates the flaw higher than any open issue did.
	Worse bool
}

// Duplicate is an open issue that Of now stands for.
type Duplicate struct {
	Issue ExistingIssue
	Of    ExistingIssue
}

// claim matches issues to groups: an issue belongs to the group that holds a
// finding with its fingerprint, else to the one with a finding it remembers. Its
// own fingerprint comes first because it is unique in the project: a group
// that has it can't open an issue of its own. claimed[n] are group n's issues,
// by number.
func claim(groups [][]flaw.Member, existing []ExistingIssue) [][]ExistingIssue {
	groupOf := map[string]int{}
	for n, g := range groups {
		for _, m := range g {
			groupOf[m.Fingerprint] = n
		}
	}
	claimed := make([][]ExistingIssue, len(groups))
	for _, e := range existing {
		n, ok := groupOf[e.Fingerprint]
		if !ok {
			n, ok = remembered(e, groupOf)
		}
		if ok {
			claimed[n] = append(claimed[n], e)
		}
	}
	for _, es := range claimed {
		slices.SortFunc(es, func(a, b ExistingIssue) int {
			return cmp.Or(cmp.Compare(a.Number, b.Number), cmp.Compare(a.Fingerprint, b.Fingerprint))
		})
	}
	return claimed
}

// remembered looks for a finding of e's rules, the one that names it first.
func remembered(e ExistingIssue, groupOf map[string]int) (int, bool) {
	if n, ok := groupOf[e.Rules[e.RuleID]]; ok {
		return n, true
	}
	for _, rule := range slices.Sorted(maps.Keys(e.Rules)) {
		if n, ok := groupOf[e.Rules[rule]]; ok {
			return n, true
		}
	}
	return 0, false
}

// decided: a person judged the issue as it was, or was asked to.
func (e ExistingIssue) decided() bool {
	return e.Status == issuestate.FalsePositive || e.Status == issuestate.RiskAccepted || e.PendingException || e.SeverityOverridden
}

type settled struct {
	fresh      []NewIssue
	seen       []Sighting
	duplicates []Duplicate
	tools      map[string]int // how many of fresh and seen each tool reported
}

// count adds one issue made of ms to every tool that reported it.
func (s *settled) count(ms []flaw.Member) {
	done := map[string]bool{}
	for _, m := range ms {
		if t := m.Finding.Tool; !done[t] {
			done[t] = true
			s.tools[t]++
		}
	}
}

// settle decides what the findings g, all of one flaw, do to the issues that
// belong to them. taken are the fingerprints of all issues.
func (in PlanInput) settle(g []flaw.Member, issues []ExistingIssue, taken map[string]bool) (out settled) {
	out.tools = map[string]int{}
	var open []ExistingIssue // without a decision
	owned := map[string]bool{}
	for _, e := range issues {
		if e.decided() {
			continue
		}
		open = append(open, e)
		if e.active() {
			for _, fp := range e.rules() {
				owned[fp] = true
			}
		}
	}
	// What the decisions cover, by fingerprint. An issue's own finding is its
	// own; one it only remembers may since be on an open issue, which nobody
	// decided on.
	covered := map[string]uuid.UUID{}
	for _, e := range issues {
		if fp := e.rules()[e.RuleID]; e.decided() && fp == e.Fingerprint {
			covered[fp] = e.ID
		}
	}
	for _, e := range issues {
		if !e.decided() {
			continue
		}
		for _, fp := range e.rules() {
			if covered[fp] == uuid.Nil && !owned[fp] {
				covered[fp] = e.ID
			}
		}
	}
	decided := map[uuid.UUID][]flaw.Member{}
	judged := map[string]bool{} // the fingerprints in decided
	var rest []flaw.Member
	for _, m := range g {
		if id := covered[m.Fingerprint]; id != uuid.Nil {
			decided[id] = append(decided[id], m)
			judged[m.Fingerprint] = true
		} else {
			rest = append(rest, m)
		}
	}
	for _, e := range issues {
		if ms := decided[e.ID]; ms != nil {
			out.seen = append(out.seen, in.sight(e, ms, nil, false))
			out.count(ms)
		}
	}
	if len(rest) == 0 {
		return out
	}
	out.count(rest)
	if len(open) == 0 {
		n := NewIssue{Fingerprint: rest[0].Fingerprint, Finding: flaw.Merge(rest, "")}
		if len(rest) > 1 {
			n.Rules = ruleFingerprints(rest)
		}
		// A decided issue may hold the fingerprint of a rule that stopped
		// naming it before the decision. It doesn't cover the rule, so the new
		// issue takes another fingerprint and is found by the one it remembers.
		for taken[n.Fingerprint] {
			n.Rules = ruleFingerprints(rest)
			n.Fingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte("again\n"+n.Fingerprint)))
		}
		taken[n.Fingerprint] = true
		out.fresh = append(out.fresh, n)
		return out
	}
	keep := pick(open, rest)
	s := in.sight(keep, rest, judged, true)
	if keep.active() {
		worst := severity.Rank(keep.Severity)
		for _, e := range open {
			if e.ID == keep.ID || !e.active() {
				continue
			}
			worst = min(worst, severity.Rank(e.Severity))
			out.duplicates = append(out.duplicates, Duplicate{Issue: e, Of: keep})
		}
		// Rated worse than any open issue did, by a rule that wasn't there: it
		// would have been a new issue, and blocking_new must see it as one.
		if s.Merge != nil && len(s.Merge.Added) > 0 && s.NewSeverity != "" && severity.Rank(s.NewSeverity) < worst {
			s.Merge.Worse = true
		}
	}
	out.seen = append(out.seen, s)
	return out
}

func ruleFingerprints(ms []flaw.Member) map[string]string {
	out := make(map[string]string, len(ms))
	for _, m := range ms {
		out[m.Finding.RuleID] = m.Fingerprint
	}
	return out
}

// pick chooses the issue that goes on standing for the flaw: an open one before
// a closed one, then the one with the most work on it, so nobody's assignment or
// discussion ends up on a closed issue while an untouched one stays. Then the
// one that wasn't closed as a duplicate, that knows most of the rules, that has
// the name a new issue would get, and the oldest.
func pick(issues []ExistingIssue, ms []flaw.Member) ExistingIssue {
	work := func(e ExistingIssue) int {
		switch {
		case !e.active():
			return -1
		case e.Status == issuestate.InProgress:
			return 3
		case e.Assigned:
			return 2
		case e.Commented:
			return 1
		}
		return 0
	}
	original := func(e ExistingIssue) int {
		if e.DuplicateOf != nil {
			return 0
		}
		return 1
	}
	knows := func(e ExistingIssue) (n int) {
		rules := e.rules()
		for _, m := range ms {
			if m.Fingerprint == e.Fingerprint || rules[m.Finding.RuleID] == m.Fingerprint {
				n++
			}
		}
		return n
	}
	leads := func(e ExistingIssue) int {
		if e.RuleID == ms[0].Finding.RuleID {
			return 1
		}
		return 0
	}
	return slices.MinFunc(issues, func(a, b ExistingIssue) int { // higher first; issues are sorted by number
		return cmp.Or(cmp.Compare(work(b), work(a)), cmp.Compare(original(b), original(a)), cmp.Compare(knows(b), knows(a)),
			cmp.Compare(leads(b), leads(a)), cmp.Compare(a.Number, b.Number))
	})
}

// sight is e found again as ms. join: ms are all that is found of the flaw, and
// e now stands for them; otherwise a decision holds e to what it is. judged are
// the findings that a decision on another issue covers: their rules did report
// the flaw, so they aren't missing from e, even if they gave up on the file after.
func (in PlanInput) sight(e ExistingIssue, ms []flaw.Member, judged map[string]bool, join bool) Sighting {
	now := ruleFingerprints(ms)
	old := e.rules()
	looked := func(rule string) bool { return judged[old[rule]] || in.ruleLooked(e, rule) }
	// The name stays as long as its rule reports the flaw, whatever rule would
	// name a new issue: a title that changes back and forth helps nobody. A
	// rule that gave up on the file this once keeps it too. The exception is
	// Joern's: it hands the name to Opengrep's rule once that reports the flaw,
	// and gets it back only when Opengrep looked and no longer does.
	lead := e.RuleID
	if _, found := now[lead]; !found && (!in.ruleLoaded(e.Tool, lead) || looked(lead)) {
		lead = ms[0].Finding.RuleID
	}
	if join && sarif.RuleTool(e.Tool, lead) == sarif.ToolJoern && ms[0].Finding.Tool != sarif.ToolJoern {
		lead = ms[0].Finding.RuleID
	}
	s := Sighting{Issue: e, Finding: flaw.Merge(ms, lead)}

	missing := false // a rule of e's that didn't look
	for rule, fp := range old {
		if _, found := now[rule]; !found && !looked(rule) {
			missing = true
			now[rule] = fp
		}
	}
	s.KeepFlow = missing && len(s.Finding.DataFlow) == 0
	sev := s.Finding.Severity
	if missing && severity.Rank(e.Severity) < severity.Rank(sev) {
		sev = e.Severity // the rule that rated it so may still find it
	}
	if !e.SeverityOverridden && sev != e.Severity {
		s.NewSeverity = sev
	}
	if now[lead] == "" {
		lead = s.Finding.RuleID
	}
	if !join || maps.Equal(old, now) && lead == e.RuleID {
		s.Finding.AlsoRules = e.alsoRules()
		return s
	}

	c := &MergeChange{Rules: now, AlsoRules: others(now, lead)}
	if len(now) == 1 && now[e.RuleID] == e.Fingerprint {
		c.Rules = nil
	}
	for _, r := range slices.Sorted(maps.Keys(now)) {
		if old[r] == "" {
			c.Added = append(c.Added, r)
		}
	}
	if lead != e.RuleID {
		c.Renamed = e.RuleID
	}
	if missing { // nor are the weaknesses it named gone
		s.Finding.CWE = append(slices.Clone(s.Finding.CWE), e.CWE...)
		slices.Sort(s.Finding.CWE)
		s.Finding.CWE = slices.Compact(s.Finding.CWE)
	}
	s.Finding.AlsoRules = c.AlsoRules
	s.Merge = c
	return s
}

// alsoRules are the rules e stands for besides the one that names it.
func (e ExistingIssue) alsoRules() []string { return others(e.Rules, e.RuleID) }

func others(rules map[string]string, name string) []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(rules)), func(r string) bool { return r == name })
}

// CodeContext is the issue.code_context of a finding of a scan of target.
func CodeContext(f sarif.Finding, target string) string {
	if f.CodeContext != "" {
		return f.CodeContext
	}
	switch {
	case f.Tool == "trivy" && (target != "" || IsMalicious(f)):
		// An image's packages are what runs, and a malicious package has run
		// wherever its lockfile is.
		return codecontext.App
	case f.Tool == "trivy":
		// The path is a lockfile's. Whose code the package is, or how the
		// lockfile was written, isn't the question; whose tests ask for it is.
		if codecontext.Path(f.FilePath) == codecontext.Test {
			return codecontext.Test
		}
		return codecontext.App
	}
	return codecontext.Path(f.FilePath)
}
