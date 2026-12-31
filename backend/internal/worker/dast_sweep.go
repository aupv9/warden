package worker

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/aupv9/warden/backend/internal/auditlog"
	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/metrics"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/zipcheck"
)

// SweepDASTArgs settles dynamic scans whose worker died and starts the
// scheduled ones that are due, every minute. The first comes first: a dead
// scan would keep its target's next one from starting.
type SweepDASTArgs struct{}

func (SweepDASTArgs) Kind() string { return "sweep_dast" }

func (SweepDASTArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{MaxAttempts: 1} // the next minute's does the same
}

type SweepDASTWorker struct {
	river.WorkerDefaults[SweepDASTArgs]
	Env *Env
}

func (SweepDASTWorker) Timeout(*river.Job[SweepDASTArgs]) time.Duration { return 5 * time.Minute }

func (w SweepDASTWorker) Work(ctx context.Context, _ *river.Job[SweepDASTArgs]) error {
	if w.Env == nil {
		return errNoEnv
	}
	defer kickDispatch(ctx)
	return w.Env.SweepDAST(ctx)
}

const (
	dastStale     = launch.HeartbeatStale
	dastAbandoned = "1 day" // queued with no worker taking it
	// scheduleGrace: a run this late (no worker was up) is left out. Night
	// scans must not start when people come to work.
	scheduleGrace = time.Hour

	// Schedules' last_error besides launch's codes.
	codeScheduleMissed  = "SCHEDULE_MISSED"
	codeScheduleInvalid = "SCHEDULE_INVALID"
	// codeScheduleCreator: who the schedule runs as may no longer start a scan.
	codeScheduleCreator = "SCHEDULE_CREATOR_NOT_ALLOWED"
)

func (e *Env) SweepDAST(ctx context.Context) error {
	return e.forEachOrg(ctx, "sweep_dast", func(org uuid.UUID) error {
		return errors.Join(e.failStaleDAST(ctx, org), e.runSchedules(ctx, org))
	})
}

// failStaleDAST uses the database's clock, like the heartbeat.
func (e *Env) failStaleDAST(ctx context.Context, org uuid.UUID) error {
	type stale struct {
		ID    uuid.UUID
		Tools []string
	}
	var swept []stale
	err := e.Tx(ctx, org, func(db DB) error {
		rows, err := db.Query(ctx, `SELECT id, tools FROM scan WHERE kind = 'dast' AND (
			status = 'running' AND coalesce(heartbeat_at, started_at, created_at) < now() - $1::interval OR
			status = 'cancelled' AND heartbeat_at < now() - $1::interval OR
			status = 'queued' AND created_at < now() - $2::interval)
			ORDER BY id LIMIT $3 FOR UPDATE SKIP LOCKED`, dastStale, dastAbandoned, sweepBatch)
		if err != nil {
			return err
		}
		scans, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stale])
		if err != nil {
			return err
		}
		for _, s := range scans {
			if err := failDASTScan(ctx, db, org, s.ID, s.Tools, dast.ErrInterrupted, nil, e.DAST.toolImages()); err != nil {
				return err
			}
			// A cancelled one stays cancelled; it is settled now.
			if _, err := db.Exec(ctx, `UPDATE scan SET heartbeat_at = NULL WHERE id = $1 AND status = 'cancelled'`, s.ID); err != nil {
				return err
			}
			e.Log.Warn("dynamic scan settled: its worker is gone", "scan_id", s.ID, "org_id", org)
		}
		swept = scans
		return nil
	})
	if err != nil {
		return fmt.Errorf("stale dynamic scans: %w", err)
	}
	metrics.DASTStale(len(swept))
	// The dead worker may have run on this host (or in this cluster). Without
	// its worker's pings the proxy should have stopped, so what is left of a
	// scanner only wastes memory. That is no reason to leave the one container
	// with a way out running. Killing what isn't there does nothing.
	for _, s := range swept {
		for _, t := range s.Tools {
			if t != dast.ToolTLS {
				e.Sandbox.Kill(s.ID.String(), t)
			}
		}
		e.Sandbox.Kill(s.ID.String(), sandbox.EgressTool)
		if err := zipcheck.RemoveAll(filepath.Join(e.ScratchDir, s.ID.String())); err != nil {
			e.Log.Warn("scratch directory of a dead dynamic scan not removed", "scan_id", s.ID, "err", err)
		}
	}
	return nil
}

type dueSchedule struct {
	ID, TargetID, CreatedBy uuid.UUID
	ProjectID               uuid.UUID
	Profile                 string
	Weekdays                []int
	TimeOfDay, Timezone     string
	NextRunAt               time.Time
	Target                  string
}

// runSchedules starts what is due, one transaction each: one schedule's
// trouble doesn't hold up the others.
func (e *Env) runSchedules(ctx context.Context, org uuid.UUID) error {
	for range sweepBatch {
		found, err := e.runSchedule(ctx, org)
		if err != nil {
			return fmt.Errorf("scheduled dynamic scans: %w", err)
		}
		if !found {
			return nil
		}
	}
	return nil
}

func (e *Env) runSchedule(ctx context.Context, org uuid.UUID) (found bool, err error) {
	var started bool
	err = e.Tx(ctx, org, func(db DB) error {
		now := e.Now().UTC()
		rows, err := db.Query(ctx, `SELECT s.id, s.target_id, s.created_by, t.project_id, s.profile, s.weekdays, s.time_of_day, s.timezone, s.next_run_at, t.key
			FROM dast_schedule s JOIN dast_target t ON t.id = s.target_id
			WHERE s.enabled AND s.next_run_at <= $1 ORDER BY s.next_run_at, s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED`, now)
		if err != nil {
			return err
		}
		s, err := pgx.CollectOneRow(rows, pgx.RowToStructByPos[dueSchedule])
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		next, err := dast.NextRun(s.Weekdays, s.TimeOfDay, s.Timezone, now)
		if err != nil || !next.After(now) {
			e.Log.Error("dynamic scan schedule turned off: it has no next run", "schedule_id", s.ID, "org_id", org, "err", err)
			_, err := db.Exec(ctx, `UPDATE dast_schedule SET enabled = false, last_error = $2 WHERE id = $1`, s.ID, codeScheduleInvalid)
			return err
		}
		scan, code := (*uuid.UUID)(nil), ""
		switch {
		case !e.DAST.Enabled:
			code = dast.ErrDisabled
		case now.Sub(s.NextRunAt) > scheduleGrace:
			code = codeScheduleMissed
		default:
			// A refusal, or a failure of this one schedule, must not undo
			// the advance of next_run_at.
			if _, err := db.Exec(ctx, `SAVEPOINT launch`); err != nil {
				return err
			}
			id, err := e.launchScheduled(ctx, db, org, s, now)
			if err == nil {
				scan, started = &id, true
				break
			}
			if _, err := db.Exec(ctx, `ROLLBACK TO SAVEPOINT launch`); err != nil {
				return err
			}
			var refused bool
			if code, refused = permissionCode(err); !refused {
				code = CodeInternal
				e.Log.Error("scheduled dynamic scan not started", "schedule_id", s.ID, "org_id", org, "err", err)
			}
		}
		_, err = db.Exec(ctx, `UPDATE dast_schedule SET next_run_at = $2, last_run_at = $3, last_scan_id = coalesce($4, last_scan_id), last_error = $5
			WHERE id = $1`, s.ID, next, now, scan, nullString(code))
		return err
	})
	if found && err == nil {
		metrics.DASTScheduled(started)
	}
	return found, err
}

func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// mayRunDAST: a schedule outlives its author's role, account or membership.
func mayRunDAST(ctx context.Context, db DB, org, project, user uuid.UUID) (bool, error) {
	var orgRole, projectRole string
	err := db.QueryRow(ctx, `SELECT m.role::text, coalesce((SELECT p.role::text FROM project_member p WHERE p.project_id = $3 AND p.user_id = m.user_id), '')
		FROM org_member m JOIN app_user u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2 AND u.is_active`, org, user, project).
		Scan(&orgRole, &projectRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil && rbac.Can(rbac.RunDAST, rbac.Role(orgRole), rbac.Role(projectRole), false), err
}

// launchScheduled creates the scan as its schedule's author and enqueues it.
func (e *Env) launchScheduled(ctx context.Context, db DB, org uuid.UUID, s dueSchedule, now time.Time) (uuid.UUID, error) {
	if ok, err := mayRunDAST(ctx, db, org, s.ProjectID, s.CreatedBy); err != nil {
		return uuid.Nil, err
	} else if !ok {
		return uuid.Nil, &launch.Error{Code: codeScheduleCreator}
	}
	id, err := e.DAST.Create(ctx, db, launch.Request{OrgID: org, TargetID: s.TargetID, Profile: dast.Profile(s.Profile), UserID: s.CreatedBy, Now: now})
	if err != nil {
		return id, err
	}
	if err := enqueueDAST(ctx, db, RunDASTArgs{OrgID: org, ScanID: id}); err != nil {
		return id, err
	}
	return id, auditlog.Append(ctx, db, auditlog.Record{OrgID: org, Action: "scan.created", TargetType: "scan", TargetID: id.String(),
		Data: map[string]any{"kind": dast.Kind, "target": dast.TargetName(s.Target), "profile": s.Profile, "schedule_id": s.ID.String()}})
}

// enqueueDAST inserts the job in the scan's transaction. Tests replace it.
var enqueueDAST = func(ctx context.Context, db DB, args RunDASTArgs) error {
	c, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return fmt.Errorf("enqueue run_dast: %w", err)
	}
	tx, ok := db.(pgx.Tx)
	if !ok {
		return errors.New("enqueue run_dast: not a pgx transaction")
	}
	_, err = c.InsertTx(ctx, tx, args, nil)
	return err
}
