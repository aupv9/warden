package service

import (
	"context"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/compliance"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// confidences are the values of an issue's confidence (issue.confidence).
var confidences = []string{"high", "medium", "low"}

func knownOWASP(id string) bool {
	s, _ := compliance.Get(compliance.OWASP2021)
	_, ok := s.Category(id)
	return ok
}

// ComplianceRepo counts issues for the compliance report.
type ComplianceRepo interface {
	// CWECounts counts q's matches (no cursor, no limit) per severity and set
	// of CWEs, those compliance.EffectiveCWEs gives.
	CWECounts(ctx context.Context, q IssueQuery) ([]CWECount, error)
}

type CWECount struct {
	CWEs     []string
	Severity string
	N        int
}

// ComplianceReport is a standard's categories with the active issues in each.
// An issue counts once in every category it maps to, so the categories may add
// up to more than the issues there are, and once in Unmapped when it maps to
// none.
type ComplianceReport struct {
	Standard   string               `json:"standard"`
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	Categories []ComplianceCategory `json:"categories"`
	Unmapped   SeverityCounts       `json:"unmapped"`
}

type ComplianceCategory struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Open SeverityCounts `json:"open"`
}

// Compliance counts the active issues the caller can see per category of a
// standard, in one project (an archived one too) or in every unarchived one:
// the issue list's visibility. A project the caller can't see is a 404, not a
// report without findings, which would read as compliant. Not for API tokens
// (the API's allow-list leaves the route out; checked again here).
func (s *Service) Compliance(ctx context.Context, a *Actor, standard, projectID string) (ComplianceReport, error) {
	fe := fieldErrors{}
	std, ok := compliance.Get(standard)
	if !ok {
		fe.add("standard", "must be owasp-2021, cwe-top25 or pci-dss-4")
	}
	var project *uuid.UUID
	if projectID != "" {
		id, err := uuid.Parse(projectID)
		if err != nil {
			fe.add("project_id", "must be a UUID")
		}
		project = &id
	}
	if err := fe.err(); err != nil {
		return ComplianceReport{}, err
	}
	var counts []CWECount
	err := s.inOrg(ctx, a, func(r Repo) error {
		if a.Token != nil {
			return errForbidden()
		}
		if project != nil {
			role, err := projectAccess(ctx, r, a, *project)
			if err != nil {
				return err
			}
			if !rbac.Can(rbac.ViewResults, a.OrgRole, role, false) {
				return errForbidden()
			}
		}
		q := IssueQuery{Vis: a.vis(), ProjectID: project, Now: s.now()}
		for _, st := range issuestate.Active {
			q.Statuses = append(q.Statuses, string(st))
		}
		var err error
		counts, err = r.CWECounts(ctx, q)
		return err
	})
	if err != nil {
		return ComplianceReport{}, err
	}
	out := ComplianceReport{Standard: std.ID, Name: std.Name, Version: std.Version, Categories: make([]ComplianceCategory, len(std.Categories))}
	for i, c := range std.Categories {
		out.Categories[i] = ComplianceCategory{ID: c.ID, Name: c.Name}
	}
	for _, c := range counts {
		in := std.Match(c.CWEs, severity.Severity(c.Severity))
		for _, i := range in {
			out.Categories[i].Open.Add(c.Severity, c.N)
		}
		if len(in) == 0 {
			out.Unmapped.Add(c.Severity, c.N)
		}
	}
	return out, nil
}
