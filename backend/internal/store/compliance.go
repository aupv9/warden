package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/domain/compliance"
	"github.com/aupv9/warden/backend/internal/service"
)

// effectiveCWEs is compliance.EffectiveCWEs in SQL (up to order and repeats):
// the issue's CWEs and the one its tool implies. TestComplianceSQLMatchesGo
// compares them.
const effectiveCWEs = `(coalesce(i.cwe, '{}') || CASE
		WHEN i.tool = 'gitleaks' THEN '{` + compliance.SecretCWE + `}'::text[]
		WHEN i.tool = 'trivy' AND NOT ` + licenseRule + ` THEN '{` + compliance.ComponentCWE + `}'::text[]
		WHEN i.tool = 'checkov' THEN '{` + compliance.MisconfigurationCWE + `}'::text[]
		ELSE '{}'::text[] END)`

// owaspCWEs are the CWEs of an OWASP Top 10 2021 category; none, which matches
// no issue, for an unknown id (the service has refused those).
func owaspCWEs(id string) []string {
	s, _ := compliance.Get(compliance.OWASP2021)
	c, _ := s.Category(id)
	if c.CWEs == nil {
		return []string{}
	}
	return c.CWEs
}

// buildCWECounts counts q's matches per severity and effective CWEs.
func buildCWECounts(q service.IssueQuery) (string, args) {
	var a args
	q.After = nil
	return `SELECT ` + effectiveCWEs + `, i.severity::text, count(*)` + issueBase + issueWhere(&a, q) + ` GROUP BY 1, 2`, a
}

func (r *Repo) CWECounts(ctx context.Context, q service.IssueQuery) ([]service.CWECount, error) {
	sql, a := buildCWECounts(q)
	rows, _ := r.tx.Query(ctx, sql, a...)
	return collect(rows, func(row pgx.CollectableRow) (service.CWECount, error) {
		var c service.CWECount
		return c, row.Scan(&c.CWEs, &c.Severity, &c.N)
	})
}
