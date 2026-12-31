package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/service"
)

// Dynamic scans. Every dast_* table has forced RLS; every query runs under the
// caller's app.org_id.

func (r *Repo) DASTPaused(ctx context.Context, orgID uuid.UUID) (bool, error) {
	var on bool
	err := r.tx.QueryRow(ctx, `SELECT dast_paused FROM organization WHERE id = $1`, orgID).Scan(&on)
	return on, mapErr(err)
}

// SetDASTPaused waits for launch's lock on the org row: a scan being created is
// committed, and seen by the caller's next statement, once this returns.
func (r *Repo) SetDASTPaused(ctx context.Context, orgID uuid.UUID, paused bool) (bool, error) {
	tag, err := r.tx.Exec(ctx, `UPDATE organization SET dast_paused = $2 WHERE id = $1 AND dast_paused <> $2`, orgID, paused)
	return tag.RowsAffected() > 0, mapErr(err)
}

// CancelDASTScans is limited to the org by RLS on scan; the
// worker sees the status and stops a running one.
func (r *Repo) CancelDASTScans(ctx context.Context, c service.DASTCancel) (int, error) {
	var a args
	sql := `UPDATE scan SET status = 'cancelled', finished_at = now(), error_code = nullif(` + a.add(c.Code) + `, '')
		WHERE kind = 'dast' AND status IN ('queued'`
	if c.Running {
		sql += `, 'running'`
	}
	sql += `)`
	if c.TargetID != nil {
		sql += ` AND dast_target_id = ` + a.add(*c.TargetID)
	}
	if c.ActiveOnly {
		sql += ` AND dast_profile <> '` + string(dast.Passive) + `'`
	}
	tag, err := r.tx.Exec(ctx, sql, a...)
	return int(tag.RowsAffected()), mapErr(err)
}

func (r *Repo) LockDASTProject(ctx context.Context, projectID uuid.UUID) error {
	_, err := r.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('warden.dast_targets:' || $1::text, 0))`, projectID)
	return err
}

func (r *Repo) CountDASTTargets(ctx context.Context, projectID uuid.UUID) (active, all int, err error) {
	err = r.tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE archived_at IS NULL), count(*) FROM dast_target WHERE project_id = $1`,
		projectID).Scan(&active, &all)
	return active, all, err
}

func (r *Repo) InsertDASTTarget(ctx context.Context, t service.NewDASTTarget) error {
	_, err := r.tx.Exec(ctx, `INSERT INTO dast_target (id, org_id, project_id, key, name, base_url, environment, verification_token,
			created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
		t.ID, t.OrgID, t.ProjectID, t.Key, t.Name, t.BaseURL, string(t.Environment), t.Token, t.CreatedBy, t.At)
	return mapErr(err)
}

// InsertDASTVersion reads the actors itself: no caller can forget one.
func (r *Repo) InsertDASTVersion(ctx context.Context, v service.NewDASTVersion) error {
	spec, sum := `$5::jsonb, $10::text`, (*string)(nil)
	if v.KeepSpec {
		const kept = ` FROM dast_target_version p WHERE p.target_id = $3 AND p.version = $4 - 1 AND $5::jsonb IS NULL AND $10::text IS NULL)`
		spec = `(SELECT p.api_spec` + kept + `, (SELECT p.api_spec_sha256` + kept
	} else if v.Spec != nil {
		sum = new(fmt.Sprintf("%x", sha256.Sum256(v.Spec)))
	}
	creds, err := r.DASTCredentials(ctx, v.TargetID)
	if err != nil {
		return err
	}
	actors, err := json.Marshal(service.DASTActors(creds))
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(ctx, `INSERT INTO dast_target_version (id, org_id, target_id, version, api_spec, api_spec_sha256, config, created_by, created_at, actors, environment)
		VALUES ($1, $2, $3, $4, `+spec+`, $6, $7, $8, $9, $11)`,
		v.ID, v.OrgID, v.TargetID, v.Version, v.Spec, v.Config, v.CreatedBy, v.At, actors, sum, string(v.Environment))
	return mapErr(err)
}

// specSummary is what lists show of a version's description, which can be
// megabytes.
const specSummary = `v.api_spec->>'format', v.api_spec->>'title',
	CASE jsonb_typeof(v.api_spec->'operations') WHEN 'array' THEN jsonb_array_length(v.api_spec->'operations') ELSE 0 END, v.api_spec_sha256`

func apiSpec(format, title *string, operations *int, sum *string) *service.DASTAPISpec {
	if format == nil || operations == nil || sum == nil {
		return nil
	}
	s := &service.DASTAPISpec{Format: *format, Operations: *operations, SHA256: *sum}
	if title != nil {
		s.Title = *title
	}
	return s
}

// dastTargetSelect: $1 is the time approvals are judged at.
const dastTargetSelect = `SELECT t.id, t.org_id, t.project_id, t.key, t.name, t.base_url, t.environment, t.current_version, v.id, v.config,
		` + specSummary + `,
		t.verified_method, t.verified_at, t.verify_checked_at, t.verify_error, t.verification_token,
		ap.approved_until, ap.pending, ap.expired_at,
		ls.id, ls.status::text, ls.dast_profile, ls.created_at, ls.finished_at,
		(SELECT count(*) FROM issue i WHERE i.project_id = t.project_id AND i.target = '(dast) ' || t.key AND i.status IN ` + activeStatuses + `),
		ARRAY(SELECT c.actor FROM dast_credential c WHERE c.target_id = t.id ORDER BY c.actor),
		t.archived_at IS NOT NULL, u.id, u.email::text, u.display_name, t.created_at, t.updated_at
	FROM dast_target t
	JOIN dast_target_version v ON v.target_id = t.id AND v.version = t.current_version
	JOIN app_user u ON u.id = t.created_by
	CROSS JOIN LATERAL (
		SELECT max(a.expires_at) FILTER (WHERE a.status = 'approved' AND a.expires_at > $1) AS approved_until,
			coalesce(bool_or(a.status = 'pending' AND a.expires_at > $1), false) AS pending,
			max(a.expires_at) FILTER (WHERE a.status = 'approved' AND a.expires_at <= $1) AS expired_at
		FROM dast_approval a WHERE a.version_id = v.id) ap
	LEFT JOIN LATERAL (
		SELECT s.id, s.status, s.dast_profile, s.created_at, s.finished_at FROM scan s
		WHERE s.project_id = t.project_id AND s.dast_target_id = t.id ORDER BY s.created_at DESC, s.id DESC LIMIT 1) ls ON true`

func scanDASTTarget(row pgx.CollectableRow) (service.DASTTarget, error) {
	var (
		t                     service.DASTTarget
		config                []byte
		format, title, sum    *string
		operations            *int
		approvedUntil         *service.Time
		expiredAt             *service.Time
		pending               bool
		lsID                  *uuid.UUID
		lsStatus, lsProfile   *string
		lsCreated, lsFinished *service.Time
	)
	err := row.Scan(&t.ID, &t.OrgID, &t.ProjectID, &t.Key, &t.Name, &t.BaseURL, (*string)(&t.Environment), &t.Version, &t.VersionID, &config,
		&format, &title, &operations, &sum,
		&t.Verification.Method, &t.Verification.VerifiedAt, &t.Verification.CheckedAt, &t.Verification.Error, &t.Verification.Token,
		&approvedUntil, &pending, &expiredAt,
		&lsID, &lsStatus, &lsProfile, &lsCreated, &lsFinished,
		&t.OpenIssues, &t.Actors, &t.Archived, &t.CreatedBy.ID, &t.CreatedBy.Email, &t.CreatedBy.DisplayName, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return t, err
	}
	t.Verification.Verified = t.Verification.VerifiedAt != nil
	t.APISpec = apiSpec(format, title, operations, sum)
	switch {
	case approvedUntil != nil:
		t.Approval, t.ApprovalExpiresAt = "approved", approvedUntil
	case pending:
		t.Approval = "pending"
	case expiredAt != nil:
		t.Approval, t.ApprovalExpiresAt = "expired", expiredAt
	default:
		t.Approval = "none"
	}
	if lsID != nil && lsStatus != nil && lsProfile != nil && lsCreated != nil {
		t.LastScan = &service.DASTLastScan{ID: *lsID, Status: *lsStatus, Profile: dast.Profile(*lsProfile), CreatedAt: *lsCreated, FinishedAt: lsFinished}
	}
	return t, json.Unmarshal(config, &t.Config)
}

func (r *Repo) DASTTargets(ctx context.Context, projectID uuid.UUID, archived bool, now time.Time) ([]service.DASTTarget, error) {
	rows, _ := r.tx.Query(ctx, dastTargetSelect+` WHERE t.project_id = $2 AND (t.archived_at IS NOT NULL) = $3 ORDER BY t.key`,
		now, projectID, archived)
	return collect(rows, scanDASTTarget)
}

func (r *Repo) DASTTarget(ctx context.Context, id uuid.UUID, now time.Time) (service.DASTTarget, error) {
	rows, _ := r.tx.Query(ctx, dastTargetSelect+` WHERE t.id = $2`, now, id)
	t, err := pgx.CollectExactlyOneRow(rows, scanDASTTarget)
	return t, mapErr(err)
}

func (r *Repo) LockDASTTarget(ctx context.Context, id uuid.UUID) error {
	var one int
	return mapErr(r.tx.QueryRow(ctx, `SELECT 1 FROM dast_target WHERE id = $1 FOR UPDATE`, id).Scan(&one))
}

func (r *Repo) UpdateDASTTarget(ctx context.Context, t service.DASTTarget, at time.Time) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_target SET name = $2, environment = $3, current_version = $4,
			archived_at = CASE WHEN $5 THEN coalesce(archived_at, $6) END, updated_at = $6
		WHERE id = $1`, t.ID, t.Name, string(t.Environment), t.Version, t.Archived, at)
	return mapErr(err)
}

func (r *Repo) RecordDASTVerification(ctx context.Context, id uuid.UUID, res verify.Result, at time.Time) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_target SET verified_method = nullif($2, ''),
			verified_at = CASE WHEN $2 <> '' THEN $4::timestamptz END, verify_checked_at = $4, verify_error = nullif($3, '')
		WHERE id = $1`, id, res.Method, res.Error, at)
	return mapErr(err)
}

func (r *Repo) DASTVersions(ctx context.Context, targetID uuid.UUID, after *service.DASTVersionCursor, limit int) ([]service.DASTTargetVersion, error) {
	a := args{targetID}
	sql := `SELECT v.version, v.environment, v.config, v.actors, ` + specSummary + `, u.id, u.email::text, u.display_name, v.created_at
		FROM dast_target_version v JOIN app_user u ON u.id = v.created_by WHERE v.target_id = $1`
	if after != nil {
		sql += ` AND v.version < ` + a.add(after.Version)
	}
	rows, _ := r.tx.Query(ctx, sql+` ORDER BY v.version DESC LIMIT `+a.add(limit), a...)
	return collect(rows, func(row pgx.CollectableRow) (service.DASTTargetVersion, error) {
		var (
			v                  service.DASTTargetVersion
			config             []byte
			format, title, sum *string
			operations         *int
		)
		if err := row.Scan(&v.Version, (*string)(&v.Environment), &config, &v.Actors, &format, &title, &operations, &sum, &v.CreatedBy.ID, &v.CreatedBy.Email,
			&v.CreatedBy.DisplayName, &v.CreatedAt); err != nil {
			return v, err
		}
		v.APISpec = apiSpec(format, title, operations, sum)
		return v, json.Unmarshal(config, &v.Config)
	})
}

func (r *Repo) DASTSpec(ctx context.Context, targetID uuid.UUID) (*apispec.API, error) {
	var raw []byte
	err := r.tx.QueryRow(ctx, `SELECT v.api_spec FROM dast_target t
		JOIN dast_target_version v ON v.target_id = t.id AND v.version = t.current_version WHERE t.id = $1`, targetID).Scan(&raw)
	if err != nil || raw == nil {
		return nil, mapErr(err)
	}
	api := &apispec.API{}
	if err := json.Unmarshal(raw, api); err != nil {
		return nil, fmt.Errorf("api description of target %s: %w", targetID, err)
	}
	return api, nil
}

func (r *Repo) DASTEndpoints(ctx context.Context, targetID uuid.UUID, after *service.DASTEndpointCursor, limit int) ([]service.DASTEndpoint, error) {
	a := args{targetID}
	sql := `SELECT method, path, last_status, requests, last_scan_id, first_seen_at, last_seen_at FROM dast_endpoint WHERE target_id = $1`
	if after != nil {
		sql += ` AND (path, method) > (` + a.add(after.Path) + `, ` + a.add(after.Method) + `)`
	}
	rows, _ := r.tx.Query(ctx, sql+` ORDER BY path, method LIMIT `+a.add(limit), a...)
	return collect(rows, func(row pgx.CollectableRow) (service.DASTEndpoint, error) {
		var e service.DASTEndpoint
		return e, row.Scan(&e.Method, &e.Path, &e.LastStatus, &e.Requests, &e.LastScanID, &e.FirstSeenAt, &e.LastSeenAt)
	})
}

func (r *Repo) CountDASTEndpoints(ctx context.Context, targetID uuid.UUID, ops [][2]string) (total, seen int, err error) {
	methods, paths := make([]string, len(ops)), make([]string, len(ops))
	for i, o := range ops {
		methods[i], paths[i] = o[0], o[1]
	}
	err = r.tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE (method, path) IN (SELECT * FROM unnest($2::text[], $3::text[])))
		FROM dast_endpoint WHERE target_id = $1`, targetID, methods, paths).Scan(&total, &seen)
	return total, seen, err
}

var errNoQueue = errors.New("job queue not configured")
