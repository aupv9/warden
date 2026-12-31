package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/service"
)

// What dynamic scans add to scans and issues.

// dastScanCols are scanSelect's dynamic-scan columns, all null for other scans.
type dastScanCols struct {
	id, retest                  *uuid.UUID
	key, name, baseURL, profile *string
	version                     *int
	summary                     []byte
}

func (d dastScanCols) scan() *service.ScanDast {
	// All or none (scan_dast_fields).
	if d.id == nil || d.key == nil || d.name == nil || d.baseURL == nil || d.profile == nil || d.version == nil {
		return nil
	}
	return &service.ScanDast{TargetID: *d.id, TargetKey: *d.key, TargetName: *d.name, BaseURL: *d.baseURL, Version: *d.version,
		Profile: *d.profile, RetestIssueID: d.retest, Summary: service.DecodeScanSummary(d.summary)}
}

// retestable: the issue's target can be scanned again (Issue.Retestable).
const retestable = `(p.archived_at IS NULL AND EXISTS (SELECT 1 FROM dast_target dt WHERE dt.project_id = i.project_id
	AND i.target = '` + dast.TargetPrefix + `' || dt.key AND dt.verified_at IS NOT NULL AND dt.archived_at IS NULL))`

// RelatedIssues compares the routes with strpos: they come from the scanned
// application and must not be read as a pattern.
func (r *Repo) RelatedIssues(ctx context.Context, q service.RelatedQuery) ([]service.RelatedIssue, error) {
	rows, _ := r.tx.Query(ctx, `SELECT i.id, p.key || '-' || i.number, i.title, i.tool, i.severity::text, i.status::text, m.route
		FROM issue i JOIN project p ON p.id = i.project_id
		CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM unnest($3::text[]) t
			WHERE strpos(i.snippet, t) > 0 OR strpos(i.file_path, t) > 0) AS route) m
		WHERE i.project_id = $1 AND i.cwe && $2::text[] AND NOT starts_with(i.target, $4) AND i.status IN `+activeStatuses+`
		ORDER BY m.route DESC, i.severity, i.number LIMIT $5`, q.ProjectID, q.CWE, q.Routes, dast.TargetPrefix, q.Limit)
	return collect(rows, func(row pgx.CollectableRow) (service.RelatedIssue, error) {
		var (
			x     service.RelatedIssue
			route bool
		)
		err := row.Scan(&x.ID, &x.Key, &x.Title, &x.Tool, &x.Severity, &x.Status, &route)
		x.Reason = service.RelatedCWE
		if route {
			x.Reason = service.RelatedRoute
		}
		return x, err
	})
}
