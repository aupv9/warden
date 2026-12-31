package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/service"
)

const dastScheduleSelect = `SELECT s.id, s.org_id, s.target_id, s.profile, s.weekdays, s.time_of_day, s.timezone, s.enabled,
		s.next_run_at, s.last_run_at, s.last_scan_id, s.last_error, u.id, u.email::text, u.display_name, s.created_at
	FROM dast_schedule s JOIN app_user u ON u.id = s.created_by WHERE s.target_id = $1`

func scanDASTSchedule(row pgx.CollectableRow) (service.DASTSchedule, error) {
	var s service.DASTSchedule
	err := row.Scan(&s.ID, &s.OrgID, &s.TargetID, &s.Profile, &s.Weekdays, &s.Time, &s.Timezone, &s.Enabled,
		&s.NextRunAt, &s.LastRunAt, &s.LastScanID, &s.LastError, &s.CreatedBy.ID, &s.CreatedBy.Email, &s.CreatedBy.DisplayName, &s.CreatedAt)
	return s, err
}

func (r *Repo) DASTSchedules(ctx context.Context, targetID uuid.UUID) ([]service.DASTSchedule, error) {
	rows, _ := r.tx.Query(ctx, dastScheduleSelect+` ORDER BY s.created_at, s.id`, targetID)
	return collect(rows, scanDASTSchedule)
}

func (r *Repo) DASTSchedule(ctx context.Context, targetID, id uuid.UUID) (service.DASTSchedule, error) {
	rows, _ := r.tx.Query(ctx, dastScheduleSelect+` AND s.id = $2`, targetID, id)
	s, err := pgx.CollectExactlyOneRow(rows, scanDASTSchedule)
	return s, mapErr(err)
}

func (r *Repo) InsertDASTSchedule(ctx context.Context, s service.DASTSchedule) error {
	_, err := r.tx.Exec(ctx, `INSERT INTO dast_schedule (id, org_id, target_id, profile, weekdays, time_of_day, timezone, enabled,
			next_run_at, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)`, s.ID, s.OrgID, s.TargetID, s.Profile, s.Weekdays, s.Time, s.Timezone,
		s.Enabled, s.NextRunAt.T(), s.CreatedBy.ID, s.CreatedAt.T())
	return mapErr(err)
}

func (r *Repo) UpdateDASTSchedule(ctx context.Context, s service.DASTSchedule, at time.Time) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_schedule SET profile = $2, weekdays = $3, time_of_day = $4, timezone = $5, enabled = $6,
			next_run_at = $7, updated_at = $8, created_by = $9 WHERE id = $1`, s.ID, s.Profile, s.Weekdays, s.Time, s.Timezone, s.Enabled,
		s.NextRunAt.T(), at, s.CreatedBy.ID)
	return mapErr(err)
}

func (r *Repo) DeleteDASTSchedule(ctx context.Context, id uuid.UUID) error {
	_, err := r.tx.Exec(ctx, `DELETE FROM dast_schedule WHERE id = $1`, id)
	return mapErr(err)
}
