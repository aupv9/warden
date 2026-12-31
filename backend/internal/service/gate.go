package service

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/codecontext"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// maxBlocking caps the blocking issues a gate lists (the counts are complete).
const maxBlocking = 100

// gateFailOn are the accepted fail_on levels; failing on info would make every
// finding blocking, which no CI pipeline wants.
var gateFailOn = []severity.Severity{severity.Critical, severity.High, severity.Medium, severity.Low}

// GateRepo is the scan-gate part of Repo. Both methods count only active issues
// (open, assigned, in_progress, reopened) that have an occurrence in the scan.
type GateRepo interface {
	// ScanIssueCounts counts those issues per code context and severity, and
	// those with a CVE in KEV. A context without issues may be missing.
	ScanIssueCounts(ctx context.Context, scanID uuid.UUID) ([]ContextCounts, error)
	// ScanIssues lists q's issues, most severe first, the application's own
	// code before the rest.
	ScanIssues(ctx context.Context, scanID uuid.UUID, q ScanIssueQuery) ([]IssueSummary, error)
	// ScanNewIssues returns those of issueIDs that the scan created
	// (first seen in it) or reopened, or whose flaw another rule now rates
	// worse than any did before, with the same truth as the scan's
	// stats: the issue's first_seen_scan_id and the events the scan wrote.
	ScanNewIssues(ctx context.Context, scanID uuid.UUID, issueIDs []uuid.UUID) ([]uuid.UUID, error)
}

// ContextCounts are a scan's active issues in one code context.
type ContextCounts struct {
	Context string         `json:"code_context"`
	Counts  SeverityCounts `json:"counts"`
	KEV     int            `json:"kev"`
}

// ScanIssueQuery: a scan's active issues with one of Severities (or, with KEV,
// a CVE in KEV), without those in IgnoreContexts.
type ScanIssueQuery struct {
	Severities     []string
	KEV            bool
	IgnoreContexts []string
	Now            time.Time
	Limit          int
}

// Gate is a CI verdict on one scan.
type Gate struct {
	ScanID    uuid.UUID `json:"scan_id"`
	Status    string    `json:"status"`
	Finished  bool      `json:"finished"`
	FailOn    string    `json:"fail_on"`
	FailOnKEV bool      `json:"fail_on_kev"`
	// FailOnIncomplete: a scan that isn't Complete doesn't pass.
	FailOnIncomplete bool `json:"fail_on_incomplete"`
	// Complete: every tool the scan selected succeeded. IncompleteTools are
	// those that didn't (failed, timed out, skipped, or not finished yet), in
	// the scan's order: what they would have found is unknown.
	Complete        bool           `json:"complete"`
	IncompleteTools []string       `json:"incomplete_tools"`
	Pass            bool           `json:"pass"`
	Counts          SeverityCounts `json:"counts"`
	KEV             int            `json:"kev"`
	Blocking        []IssueSummary `json:"blocking"`
	// BlockingNew: the ids from Blocking (in its order) that this scan
	// created, reopened or found worse by another rule; the rest were already open. `warden scan
	// --comment` marks them New on the pull request.
	BlockingNew []uuid.UUID `json:"blocking_new"`
	// IgnoreContext are the code contexts the caller asked to leave out, and
	// Ignored what that left out, one entry for each: Counts, KEV and Blocking
	// don't have these issues, so a gate that ignores something always says
	// what.
	IgnoreContext []string        `json:"ignore_context"`
	Ignored       []ContextCounts `json:"ignored"`
}

func finishedStatus(s string) bool {
	return s == "completed" || s == "partial" || s == "failed" || s == "cancelled"
}

func (c SeverityCounts) of(s severity.Severity) int {
	switch s {
	case severity.Critical:
		return c.Critical
	case severity.High:
		return c.High
	case severity.Medium:
		return c.Medium
	case severity.Low:
		return c.Low
	case severity.Info:
		return c.Info
	}
	return 0
}

// GateOptions are a gate's query parameters as received ("" for the default).
type GateOptions struct {
	FailOn           string // critical, high (default), medium or low
	FailOnKEV        string // "true" or "false" (default)
	FailOnIncomplete string // "true" (default) or "false"
	// IgnoreContext: code contexts that don't count (test, vendored,
	// generated). None by default: whoever writes the code picks its paths, so
	// a project has to decide that a finding in tests/ doesn't matter to it.
	IgnoreContext []string
}

// Gate reports whether a scan passes: it must have finished (completed or
// partial; failed and cancelled scans never pass) with no active issue at or
// above FailOn and, with FailOnKEV, none with a CVE in KEV whatever its
// severity. Issues in the code contexts of IgnoreContext don't count towards
// either; the answer says how many there were. Unless FailOnIncomplete is "false", every selected tool must have
// succeeded too: a scanner that crashed or timed out found nothing, which is
// not the same as there being nothing. false_positive and risk_accepted issues never
// block. Readable with view_results; for API tokens, scan:write.
func (s *Service) Gate(ctx context.Context, a *Actor, scanID uuid.UUID, o GateOptions) (Gate, error) {
	failOn := o.FailOn
	if failOn == "" {
		failOn = string(severity.High)
	}
	level := severity.Severity(failOn)
	fe := fieldErrors{}
	if !slices.Contains(gateFailOn, level) {
		fe.add("fail_on", "must be critical, high, medium or low")
	}
	flag := func(name, v string, def bool) bool {
		switch v {
		case "":
			return def
		case "true", "false":
			return v == "true"
		}
		fe.add(name, "must be true or false")
		return def
	}
	kev := flag("fail_on_kev", o.FailOnKEV, false)
	failIncomplete := flag("fail_on_incomplete", o.FailOnIncomplete, true)
	ignore := []string{}
	for _, c := range splitValues(o.IgnoreContext) {
		if c == codecontext.App || !slices.Contains(codecontext.All, c) {
			fe.add("ignore_context", "must be test, vendored or generated")
			continue
		}
		ignore = appendUnique(ignore, c)
	}
	var out Gate
	err := s.inOrg(ctx, a, func(r Repo) error {
		sc, role, err := scanAccess(ctx, r, a, scanID, false)
		if err != nil {
			return err
		}
		if !rbac.Can(rbac.ViewResults, a.OrgRole, role, false) {
			return errForbidden()
		}
		if err := fe.err(); err != nil {
			return err
		}
		runs, err := r.ToolRuns(ctx, scanID)
		if err != nil {
			return err
		}
		incomplete := incompleteTools(sc.Tools, runs)
		byContext, err := r.ScanIssueCounts(ctx, scanID)
		if err != nil {
			return err
		}
		var counts SeverityCounts
		kevCount := 0
		ignored := make([]ContextCounts, len(ignore))
		for i, c := range ignore {
			ignored[i].Context = c
		}
		for _, c := range byContext {
			if i := slices.Index(ignore, c.Context); i >= 0 {
				ignored[i] = c
				continue
			}
			for _, sv := range severity.All {
				counts.Add(string(sv), c.Counts.of(sv))
			}
			kevCount += c.KEV
		}
		var blockingLevels []string
		n := 0
		for _, sv := range severity.All[:severity.Rank(level)+1] {
			blockingLevels = append(blockingLevels, string(sv))
			n += counts.of(sv)
		}
		blocked := n > 0 || (kev && kevCount > 0)
		blocking, err := r.ScanIssues(ctx, scanID, ScanIssueQuery{Severities: blockingLevels, KEV: kev, IgnoreContexts: ignore, Now: s.now(), Limit: maxBlocking})
		if err != nil {
			return err
		}
		if blocking == nil {
			blocking = []IssueSummary{}
		}
		newIDs, err := blockingNew(ctx, r, scanID, blocking)
		if err != nil {
			return err
		}
		finished := finishedStatus(sc.Status)
		out = Gate{
			ScanID: scanID, Status: sc.Status, Finished: finished, FailOn: failOn, FailOnKEV: kev,
			FailOnIncomplete: failIncomplete, Complete: len(incomplete) == 0, IncompleteTools: incomplete,
			Pass: finished && (sc.Status == "completed" || sc.Status == "partial") && !blocked &&
				(len(incomplete) == 0 || !failIncomplete),
			Counts: counts, KEV: kevCount, Blocking: blocking, BlockingNew: newIDs,
			IgnoreContext: ignore, Ignored: ignored,
		}
		return nil
	})
	return out, err
}

// incompleteTools are the tools of a scan without a succeeded run. A tool
// without any run counts: every finished scan has one per tool.
func incompleteTools(tools []string, runs []ToolRun) []string {
	out := []string{}
	for _, t := range tools {
		if !slices.ContainsFunc(runs, func(r ToolRun) bool { return r.Tool == t && r.Status == "succeeded" }) {
			out = append(out, t)
		}
	}
	return out
}

// blockingNew keeps blocking's order and lists each id once, whatever the
// repository returns, so the response always holds `blocking_new ⊆ blocking`.
func blockingNew(ctx context.Context, r Repo, scanID uuid.UUID, blocking []IssueSummary) ([]uuid.UUID, error) {
	out := []uuid.UUID{}
	if len(blocking) == 0 {
		return out, nil
	}
	ids := make([]uuid.UUID, len(blocking))
	for i, b := range blocking {
		ids[i] = b.ID
	}
	found, err := r.ScanNewIssues(ctx, scanID, ids)
	if err != nil {
		return nil, err
	}
	isNew := make(map[uuid.UUID]bool, len(found))
	for _, id := range found {
		isNew[id] = true
	}
	for _, id := range ids {
		if isNew[id] {
			out = append(out, id)
			delete(isNew, id)
		}
	}
	return out, nil
}
