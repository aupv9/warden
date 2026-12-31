package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/service"
)

// Business scenarios (00017_dast.sql). Every table has forced RLS; deleted
// scenarios are left out everywhere.

func (r *Repo) ScenarioTarget(ctx context.Context, projectID, targetID uuid.UUID) (service.ScenarioTarget, error) {
	t := service.ScenarioTarget{ID: targetID, ProjectID: projectID}
	var config []byte
	err := r.tx.QueryRow(ctx, `SELECT t.key, t.environment, t.archived_at IS NOT NULL,
			ARRAY(SELECT c.actor FROM dast_credential c WHERE c.target_id = t.id ORDER BY c.actor), v.config
		FROM dast_target t JOIN dast_target_version v ON v.target_id = t.id AND v.version = t.current_version
		WHERE t.id = $1 AND t.project_id = $2`, targetID, projectID).
		Scan(&t.Key, &t.Environment, &t.Archived, &t.Actors, &config)
	if err != nil {
		return t, mapErr(err)
	}
	return t, json.Unmarshal(config, &t.Config)
}

func (r *Repo) ScenarioAPISpec(ctx context.Context, targetID uuid.UUID) (*apispec.API, error) {
	var raw []byte
	if err := r.tx.QueryRow(ctx, `SELECT v.api_spec FROM dast_target t
		JOIN dast_target_version v ON v.target_id = t.id AND v.version = t.current_version WHERE t.id = $1`, targetID).Scan(&raw); err != nil {
		return nil, mapErr(err)
	}
	if raw == nil {
		return nil, nil
	}
	api := &apispec.API{}
	if err := json.Unmarshal(raw, api); err != nil {
		return nil, fmt.Errorf("stored api_spec: %w", err)
	}
	return api, nil
}

func (r *Repo) LockScenarioTarget(ctx context.Context, targetID uuid.UUID) error {
	_, err := r.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('warden.dast_scenarios:' || $1::text, 0))`, targetID)
	return err
}

const dastScenarioSelect = `SELECT s.id, s.org_id, s.target_id, s.key, s.title, s.severity::text, s.enabled, s.current_version,
		cu.id, cu.email::text, cu.display_name, s.created_at, s.updated_at, v.body, v.sha256,
		vu.id, vu.email::text, vu.display_name, au.id, au.email::text, au.display_name, v.approved_at
	FROM dast_scenario s JOIN dast_scenario_version v ON v.scenario_id = s.id AND v.version = s.current_version
	JOIN app_user cu ON cu.id = s.created_by JOIN app_user vu ON vu.id = v.created_by
	LEFT JOIN app_user au ON au.id = v.approved_by
	WHERE s.deleted_at IS NULL AND s.target_id = $1`

func scanDASTScenario(row pgx.CollectableRow) (service.DASTScenario, error) {
	var (
		s             service.DASTScenario
		aID           *uuid.UUID
		aEmail, aName *string
	)
	err := row.Scan(&s.ID, &s.OrgID, &s.TargetID, &s.Key, &s.Title, &s.Severity, &s.Enabled, &s.Version,
		&s.CreatedBy.ID, &s.CreatedBy.Email, &s.CreatedBy.DisplayName, &s.CreatedAt, &s.UpdatedAt, &s.Body, &s.SHA256,
		&s.VersionCreatedBy.ID, &s.VersionCreatedBy.Email, &s.VersionCreatedBy.DisplayName, &aID, &aEmail, &aName, &s.ApprovedAt)
	s.ApprovedBy = userRef(aID, aEmail, aName)
	return s, err
}

func (r *Repo) DASTScenarios(ctx context.Context, targetID uuid.UUID) ([]service.DASTScenario, error) {
	rows, _ := r.tx.Query(ctx, dastScenarioSelect+` ORDER BY s.key`, targetID)
	return collect(rows, scanDASTScenario)
}

func (r *Repo) DASTScenario(ctx context.Context, targetID, id uuid.UUID) (service.DASTScenario, error) {
	rows, _ := r.tx.Query(ctx, dastScenarioSelect+` AND s.id = $2`, targetID, id)
	s, err := pgx.CollectExactlyOneRow(rows, scanDASTScenario)
	return s, mapErr(err)
}

func (r *Repo) InsertDASTScenario(ctx context.Context, s service.DASTScenario) error {
	if _, err := r.tx.Exec(ctx, `INSERT INTO dast_scenario (id, org_id, target_id, key, title, severity, enabled, current_version, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::severity, $7, $8, $9, $10, $11)`,
		s.ID, s.OrgID, s.TargetID, s.Key, s.Title, s.Severity, s.Enabled, s.Version, s.CreatedBy.ID, s.CreatedAt.T(), s.UpdatedAt.T()); err != nil {
		return mapErr(err)
	}
	return r.appendScenarioVersion(ctx, s)
}

func (r *Repo) UpdateDASTScenario(ctx context.Context, s service.DASTScenario, newVersion bool) error {
	if _, err := r.tx.Exec(ctx, `UPDATE dast_scenario SET title = $2, severity = $3::severity, enabled = $4, current_version = $5, updated_at = $6
		WHERE id = $1 AND deleted_at IS NULL`, s.ID, s.Title, s.Severity, s.Enabled, s.Version, s.UpdatedAt.T()); err != nil {
		return mapErr(err)
	}
	if !newVersion {
		return nil
	}
	return r.appendScenarioVersion(ctx, s)
}

func (r *Repo) appendScenarioVersion(ctx context.Context, s service.DASTScenario) error {
	_, err := r.tx.Exec(ctx, `INSERT INTO dast_scenario_version (id, org_id, scenario_id, version, body, sha256, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		ids.New(), s.OrgID, s.ID, s.Version, s.Body, s.SHA256, s.VersionCreatedBy.ID, s.UpdatedAt.T())
	return mapErr(err)
}

// ApproveDASTScenario: the table's CHECK also refuses the version's author.
func (r *Repo) ApproveDASTScenario(ctx context.Context, id uuid.UUID, version int, by uuid.UUID, at time.Time) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_scenario_version SET approved_by = $3, approved_at = $4
		WHERE scenario_id = $1 AND version = $2 AND approved_by IS NULL`, id, version, by, at)
	return mapErr(err)
}

func (r *Repo) DeleteDASTScenario(ctx context.Context, id uuid.UUID, at time.Time) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_scenario SET deleted_at = $2, updated_at = $2 WHERE id = $1 AND deleted_at IS NULL`, id, at)
	return mapErr(err)
}

func (r *Repo) DASTScenarioVersions(ctx context.Context, id uuid.UUID, before, limit int) ([]service.DASTScenarioVersion, error) {
	rows, _ := r.tx.Query(ctx, `SELECT v.version, v.body, v.sha256, cu.id, cu.email::text, cu.display_name, v.created_at,
			au.id, au.email::text, au.display_name, v.approved_at
		FROM dast_scenario_version v JOIN app_user cu ON cu.id = v.created_by LEFT JOIN app_user au ON au.id = v.approved_by
		WHERE v.scenario_id = $1 AND ($2 = 0 OR v.version < $2) ORDER BY v.version DESC LIMIT $3`, id, before, limit)
	return collect(rows, func(row pgx.CollectableRow) (service.DASTScenarioVersion, error) {
		var (
			v             service.DASTScenarioVersion
			aID           *uuid.UUID
			aEmail, aName *string
		)
		err := row.Scan(&v.Version, &v.Body, &v.SHA256, &v.CreatedBy.ID, &v.CreatedBy.Email, &v.CreatedBy.DisplayName, &v.CreatedAt,
			&aID, &aEmail, &aName, &v.ApprovedAt)
		v.ApprovedBy = userRef(aID, aEmail, aName)
		return v, err
	})
}

// maxScenarioRuns bounds how many summaries DASTScenarioRuns reads. A scenario
// scan runs every approved scenario, so only one that is long disabled falls out.
const maxScenarioRuns = 50

func (r *Repo) DASTScenarioRuns(ctx context.Context, projectID, targetID uuid.UUID) (map[string]service.ScenarioRun, error) {
	rows, _ := r.tx.Query(ctx, `WITH runs AS (
			SELECT s.finished_at, s.dast_summary->'scenarios' AS scenarios FROM scan s
			WHERE s.project_id = $1 AND s.dast_target_id = $2 AND s.finished_at IS NOT NULL
				AND s.dast_summary @? '$.scenarios[*]'
			ORDER BY s.finished_at DESC LIMIT $3)
		SELECT DISTINCT ON (o->>'key') o->>'key', o->>'result', runs.finished_at
		FROM runs CROSS JOIN LATERAL jsonb_path_query(runs.scenarios, '$[*]') o
		WHERE o->>'key' IS NOT NULL AND o->>'result' IN ('passed', 'violated', 'inconclusive')
		ORDER BY o->>'key', runs.finished_at DESC`, projectID, targetID, maxScenarioRuns)
	out := map[string]service.ScenarioRun{}
	var (
		key string
		run service.ScenarioRun
	)
	_, err := pgx.ForEachRow(rows, []any{&key, &run.Result, &run.At}, func() error {
		out[key] = run
		return nil
	})
	return out, err
}
