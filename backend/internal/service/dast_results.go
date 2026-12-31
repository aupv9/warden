package service

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
)

// What dynamic scans add to scans, issues and the gate.

// KindDast is the kind of dynamic scans. CreateScan never makes one: they have
// no upload, and start under checks of their own (dast/launch).
const KindDast = dast.Kind

// ScanDast is set on dynamic scans.
type ScanDast struct {
	TargetID      uuid.UUID     `json:"target_id"`
	TargetKey     string        `json:"target_key"`
	TargetName    string        `json:"target_name"`
	BaseURL       string        `json:"base_url"`
	Version       int           `json:"version"`
	Profile       string        `json:"profile"`
	RetestIssueID *uuid.UUID    `json:"retest_issue_id"`
	Summary       *dast.Summary `json:"summary"`
}

// IssueHTTP is where a dynamic finding is, and the proof that was kept.
type IssueHTTP struct {
	Method     string         `json:"method"`
	Path       string         `json:"path"`
	Param      *string        `json:"param"`
	URLCount   *int           `json:"url_count"`
	Confidence string         `json:"confidence"`
	Evidence   *dast.Evidence `json:"evidence"`
}

// RelatedIssue is a static finding that may be the cause of a dynamic one. It
// is only a suggestion: nothing is changed because of it.
type RelatedIssue struct {
	ID       uuid.UUID `json:"id"`
	Key      string    `json:"key"`
	Title    string    `json:"title"`
	Tool     string    `json:"tool"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Reason   string    `json:"reason"` // RelatedCWE or RelatedRoute
}

const (
	RelatedCWE   = "cwe"
	RelatedRoute = "cwe_route"
	maxRelated   = 10
)

// RelatedQuery selects static findings related to a dynamic one.
type RelatedQuery struct {
	ProjectID uuid.UUID
	CWE       []string
	// Routes are literal texts; a finding whose snippet or file path contains
	// one names the same route.
	Routes []string
	Limit  int
}

type DASTResultRepo interface {
	// RelatedIssues lists the project's active issues of static tools that
	// share a CWE with q: those naming the route first, then by severity.
	RelatedIssues(ctx context.Context, q RelatedQuery) ([]RelatedIssue, error)
}

// DecodeScanSummary reads scan.dast_summary. A summary that can't be read is
// nil, which the gate treats as a scan that proved nothing.
func DecodeScanSummary(raw []byte) *dast.Summary {
	if len(raw) == 0 {
		return nil
	}
	var s dast.Summary
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	if s.Auth == "" {
		s.Auth = dast.AuthNone
	}
	if s.Blocked == nil {
		s.Blocked = map[string]int64{}
	}
	s.Warnings, s.Scenarios = nonNil(s.Warnings), nonNil(s.Scenarios)
	for i := range s.Scenarios {
		o := &s.Scenarios[i]
		o.Asserts, o.Leftover = nonNil(o.Asserts), nonNil(o.Leftover)
	}
	return &s
}

// DecodeEvidence reads issue.http_evidence; nil when there is none.
func DecodeEvidence(raw []byte) *dast.Evidence {
	if len(raw) == 0 {
		return nil
	}
	var e dast.Evidence
	if json.Unmarshal(raw, &e) != nil {
		return nil
	}
	if e.RequestHeaders == nil {
		e.RequestHeaders = map[string]string{}
	}
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = map[string]string{}
	}
	e.Steps = nonNil(e.Steps)
	return &e
}

// dastGateProblem is why a finished dynamic scan can't pass, "" for any other
// scan.
func dastGateProblem(sc Scan) string {
	if sc.Kind != KindDast || (sc.Status != "completed" && sc.Status != "partial") {
		return ""
	}
	if sc.Dast == nil || sc.Dast.Summary == nil {
		return "truncated" // nothing shows that it looked at anything
	}
	return sc.Dast.Summary.GateProblem()
}

const (
	minRouteLen      = 6
	minRouteSegments = 2
	maxRoutes        = 8
)

// routeLiterals returns the parts of an endpoint's path that code naming the
// route would contain: runs of segments between parameters, since each
// framework writes the parameters its own way. A run of one short segment
// ("/api", "/v1") would match anything and is left out. path comes from the
// scanned application; the results are only ever compared as plain text.
func routeLiterals(path string) []string {
	var out []string
	var run []string
	flush := func() {
		text := "/" + strings.Join(run, "/")
		if (len(run) >= minRouteSegments || len(run) == 1 && len(text) >= minRouteLen) &&
			!slices.Contains(out, text) && len(out) < maxRoutes {
			out = append(out, text)
		}
		run = nil
	}
	for _, seg := range strings.Split(path, "/") {
		switch {
		case strings.ContainsAny(seg, "{}"):
			flush()
		case seg != "":
			run = append(run, seg)
		}
	}
	flush()
	return out
}

// decorateDAST fills in what decorate does for dynamic issues; for others,
// only the empty values.
func decorateDAST(ctx context.Context, r Repo, a *Actor, role rbac.Role, iss *Issue) error {
	iss.Related = []RelatedIssue{}
	if !dast.IsTool(iss.Tool) {
		return nil
	}
	iss.CanRetest = iss.Retestable && a.Token == nil && rbac.Can(rbac.RunDAST, a.OrgRole, role, false)
	if len(iss.CWE) == 0 || iss.HTTP == nil {
		return nil
	}
	related, err := r.RelatedIssues(ctx, RelatedQuery{ProjectID: iss.ProjectID, CWE: iss.CWE, Routes: routeLiterals(iss.HTTP.Path), Limit: maxRelated})
	if related != nil {
		iss.Related = related
	}
	return err
}
