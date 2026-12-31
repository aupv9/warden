// Package results turns a scan's findings into tracked issues: dedupe by
// fingerprint, open new issues, reopen regressions, auto-fix what disappeared.
// The decisions are pure (BuildPlan); Process loads state and applies the plan
// in the caller's transaction.
package results

import (
	"fmt"
	"maps"
	"slices"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/flaw"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// ExistingIssue is the part of an issue row the plan needs.
type ExistingIssue struct {
	ID                 uuid.UUID
	Fingerprint        string
	Tool               string
	RuleID             string
	FilePath           string
	Status             issuestate.Status
	Severity           severity.Severity
	SeverityOverridden bool
	LastSeenScanID     uuid.UUID
	// The rest is read for Opengrep's and Joern's issues only: what merging needs (merge.go).
	Number int
	CWE    []string
	// Rules are the rules whose findings the issue stands for, RuleID among
	// them, each with its finding's fingerprint. nil for an issue of one rule
	// that has always had that name: RuleID and Fingerprint say it all.
	Rules            map[string]string
	DuplicateOf      *uuid.UUID
	Assigned         bool
	Commented        bool
	PendingException bool
}

func (e ExistingIssue) active() bool { return slices.Contains(issuestate.Active, e.Status) }

// rules are the fingerprints of e's findings by rule.
func (e ExistingIssue) rules() map[string]string {
	if len(e.Rules) > 0 {
		return e.Rules
	}
	return map[string]string{e.RuleID: e.Fingerprint}
}

// tools are those of e's rules, e's own first.
func (e ExistingIssue) tools() []string {
	out := []string{sarif.RuleTool(e.Tool, e.RuleID)}
	for _, rule := range slices.Sorted(maps.Keys(e.Rules)) {
		if t := sarif.RuleTool(e.Tool, rule); !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

type PlanInput struct {
	ScanID     uuid.UUID
	Runs       []sandbox.ToolRun // final tool statuses of this scan
	Findings   map[string][]sarif.Finding
	Existing   []ExistingIssue // every issue of the project, any status
	GuardRatio float64         // max fraction of active issues one scan may auto-fix
	// OrgRulesRun are the org rules this scan ran, for tools that succeeded
	// (scan.org_rules). An org rule's issue is auto-fixed only when its rule
	// ran: a rule that was disabled, deleted, scoped to other projects or no
	// longer valid didn't look, so its issues stay open.
	OrgRulesRun map[RuleRun]bool
	// RulesLoaded: by tool, every rule its run loaded (orchestrator.Outcome).
	// An issue whose rule is gone from the mirror, or didn't load, stays open:
	// nothing looked for it. A tool that isn't here doesn't list its rules, and
	// succeeding is all that is known about it.
	RulesLoaded map[string]map[string]bool
	// Unscanned: by tool, the files its run left out (too large), or the rules
	// that gave up on them (none listed: all). Their issues there stay open for
	// the same reason.
	Unscanned map[string]map[string][]string
	// Unfinished: by tool, the loaded rules that didn't look everywhere (Joern's,
	// see sarif.FlowReport). Theirs isn't a matter of single files: a flow is
	// lost with any file on its way, not only with the one the issue is in.
	Unfinished map[string]map[string]bool
	// Import: the scan imports another tool's results (kind import). It
	// matches, reopens and fixes only issues of tool external; any other
	// scan only issues of other tools. Targets keep them apart already
	// ('(import) …' is no image repository); this keeps an import from ever
	// touching a Warden scanner's issue, and the other way round.
	Import bool
}

// retiredRules are Warden's internal guardrails (rules/guardrails), which
// releases before 0.8 also ran on customers' code. No scan loads them any
// more, and what they opened there says nothing about that code ("use
// zipcheck.Extract"), so any succeeded Opengrep scan may fix it.
var retiredRules = map[string]bool{
	"warden.unsafe-archive-extract":      true,
	"warden.docker-socket-in-sandbox":    true,
	"warden.exec-via-shell":              true,
	"warden.jwt-unverified":              true,
	"warden.tls-verify-disabled":         true,
	"warden.rls-setting-not-fail-closed": true,
}

// looked reports whether every rule that e stands for looked for it in this
// scan, so that not finding it means it is gone. (Whether an org rule ran is
// checked apart.)
func (in PlanInput) looked(e ExistingIssue) bool {
	for rule := range e.rules() {
		if !in.ruleLooked(e, rule) {
			return false
		}
	}
	return true
}

// ruleLooked reports whether rule ran and saw e's file to the end: its tool,
// which may be another than e's, left results, loaded the rule and finished it.
func (in PlanInput) ruleLooked(e ExistingIssue, rule string) bool {
	tool := sarif.RuleTool(e.Tool, rule)
	if !in.hasResults(tool) || !in.ruleLoaded(e.Tool, rule) || in.Unfinished[tool][rule] {
		return false
	}
	if tool == "opengrep" && retiredRules[rule] {
		return true
	}
	gaveUp, ok := in.Unscanned[tool][e.FilePath]
	return !ok || len(gaveUp) > 0 && !slices.Contains(gaveUp, rule)
}

func (in PlanInput) hasResults(tool string) bool {
	return slices.ContainsFunc(in.Runs, func(r sandbox.ToolRun) bool { return r.Tool == tool && withResults(r) })
}

// ruleLoaded reports whether rule, of an issue of issueTool, is one that its
// tool loaded.
func (in PlanInput) ruleLoaded(issueTool, rule string) bool {
	tool := sarif.RuleTool(issueTool, rule)
	if tool == "opengrep" && retiredRules[rule] {
		return true
	}
	loaded, known := in.RulesLoaded[tool]
	return !known || loaded[rule]
}

// RuleRun names a rule of a tool (keys are unique per tool, not across tools).
type RuleRun struct{ Tool, RuleID string }

type NewIssue struct {
	Fingerprint string
	Finding     sarif.Finding
	Rules       map[string]string // ExistingIssue.Rules
}

// Sighting is an existing issue found again by this scan.
type Sighting struct {
	Issue       ExistingIssue
	Finding     sarif.Finding
	Reopen      bool              // fixed/verified → reopened
	SeenAgain   bool              // first sighting of an active issue in this scan: one seen_again event
	NewSeverity severity.Severity // set when the scanner's severity changed and nobody overrode it
	// Merge is set when what the issue stands for changed (merge.go).
	Merge *MergeChange
	// KeepFlow: Finding has no data flow, but a rule of the issue that didn't
	// look may be the one that showed it, so the issue keeps the one it has as
	// long as its place is the same.
	KeepFlow bool
}

type Stats struct {
	New      int `json:"new"`
	Fixed    int `json:"fixed"`
	Reopened int `json:"reopened"`
	Total    int `json:"total"`
	// Merged: issues closed because another one reports the same flaw. They
	// aren't in Fixed: nothing in the code was.
	Merged int `json:"merged"`
}

type Plan struct {
	New  []NewIssue
	Seen []Sighting
	Fix  []ExistingIssue
	// Duplicates are open issues of a flaw that another issue now stands for.
	Duplicates []Duplicate
	// NeedsConfirmation: the auto-fix guard tripped, so nothing was fixed.
	NeedsConfirmation bool
	// ToolCounts are the issues each tool with results reported. One that two
	// tools report counts for both, and once in Stats.Total.
	ToolCounts map[string]int
	Stats      Stats
	// Components: how the component inventory changed; nil when it was kept
	// (Trivy didn't succeed).
	Components *ComponentStats
	// OrgRules: the org rules recorded on the scan (Input.OrgRules of tools
	// that succeeded).
	OrgRules []OrgRuleRef
}

// ToolsWithResults are the tools whose findings count in this scan. Only their
// issues may be auto-fixed: a tool that failed or timed out didn't look. One
// that ran out of time on some files (Partial) names them, and the issues in
// those files stay open (PlanInput.Unscanned).
func ToolsWithResults(runs []sandbox.ToolRun) map[string]bool {
	ok := map[string]bool{}
	for _, r := range runs {
		if withResults(r) {
			ok[r.Tool] = true
		}
	}
	return ok
}

func withResults(r sandbox.ToolRun) bool { return r.Status == sandbox.Succeeded || r.Partial }

// Fingerprints assigns fingerprints tool by tool (in a stable order).
func Fingerprints(findings map[string][]sarif.Finding, tools map[string]bool) []fingerprint.Fingerprinted[sarif.Finding] {
	names := make([]string, 0, len(findings))
	for t := range findings {
		if tools[t] {
			names = append(names, t)
		}
	}
	slices.Sort(names)
	var out []fingerprint.Fingerprinted[sarif.Finding]
	for _, t := range names {
		out = append(out, fingerprint.Assign(findings[t], sarif.Finding.Key, sarif.Finding.Line)...)
	}
	return out
}

// AutoFixGuardMin: a scan may always fix fewer issues than this. Below it the
// ratio would block the common case of a small project fixing its only finding,
// and a wrong upload can't close much anyway.
const AutoFixGuardMin = 5

// AutoFixAllowed is the guard against a truncated or wrong upload closing
// everything: a scan that would fix AutoFixGuardMin or more issues may fix at
// most ratio of the project's active issues.
func AutoFixAllowed(candidates, active int, ratio float64) bool {
	return candidates < AutoFixGuardMin || float64(candidates) <= ratio*float64(active)
}

// BuildPlan decides what this scan does to the project's issues. Replaying it
// against the state it produced yields no new issues, events or fixes.
func BuildPlan(in PlanInput) (Plan, error) {
	succeeded := ToolsWithResults(in.Runs)
	for t := range succeeded {
		if (t == sarif.ToolExternal) != in.Import {
			delete(succeeded, t)
		}
	}
	var existing []ExistingIssue
	for _, e := range in.Existing {
		if (e.Tool == sarif.ToolExternal) == in.Import {
			existing = append(existing, e)
		}
	}
	in.Existing = existing
	active := 0
	for _, e := range in.Existing {
		if e.active() {
			active++
		}
	}

	p := Plan{ToolCounts: map[string]int{}}
	for t := range succeeded {
		p.ToolCounts[t] = 0
	}
	seen := map[string]bool{}
	var found []flaw.Member
	for _, fp := range Fingerprints(in.Findings, succeeded) {
		if !seen[fp.Fingerprint] {
			seen[fp.Fingerprint] = true
			found = append(found, fp)
		}
	}
	// One issue per flaw: findings and issues are matched group by group.
	groups := flaw.Group(found)
	claimed := claim(groups, in.Existing)
	touched, taken := map[uuid.UUID]bool{}, map[string]bool{}
	for _, e := range in.Existing {
		taken[e.Fingerprint] = true
	}
	for n, g := range groups {
		for _, e := range claimed[n] {
			touched[e.ID] = true
		}
		res := in.settle(g, claimed[n], taken)
		p.New = append(p.New, res.fresh...)
		p.Duplicates = append(p.Duplicates, res.duplicates...)
		for _, s := range res.seen {
			switch {
			case s.Issue.active():
				s.SeenAgain = s.Issue.LastSeenScanID != in.ScanID
			case s.Issue.Status == issuestate.Fixed || s.Issue.Status == issuestate.Verified:
				if _, err := issuestate.Check(s.Issue.Status, issuestate.Reopened, issuestate.System); err != nil {
					return Plan{}, fmt.Errorf("reopen %s: %w", s.Issue.ID, err)
				}
				s.Reopen = true
				p.Stats.Reopened++
			default:
				// false_positive / risk_accepted: an approved exception keeps the
				// status; the occurrence is still recorded.
			}
			p.Seen = append(p.Seen, s)
		}
		for tool, n := range res.tools {
			p.ToolCounts[tool] += n
		}
		p.Stats.Total += len(res.fresh) + len(res.seen)
	}
	for _, d := range p.Duplicates {
		if _, err := issuestate.Check(d.Issue.Status, issuestate.Fixed, issuestate.System); err != nil {
			return Plan{}, fmt.Errorf("close duplicate %s: %w", d.Issue.ID, err)
		}
	}

	var candidates []ExistingIssue
	for _, e := range in.Existing {
		if !e.active() || touched[e.ID] {
			continue
		}
		if sarif.IsOrgRule(e.Tool, e.RuleID) && !in.OrgRulesRun[RuleRun{e.Tool, e.RuleID}] {
			continue
		}
		if !in.looked(e) {
			continue
		}
		if _, err := issuestate.Check(e.Status, issuestate.Fixed, issuestate.System); err != nil {
			continue
		}
		candidates = append(candidates, e)
	}
	if AutoFixAllowed(len(candidates), active, in.GuardRatio) {
		p.Fix = candidates
	} else {
		p.NeedsConfirmation = true
	}
	p.Stats.New = len(p.New)
	p.Stats.Merged = len(p.Duplicates)
	p.Stats.Fixed = len(p.Fix)
	return p, nil
}
