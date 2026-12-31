package service

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/ids"
)

// Schedules of dynamic scans. A schedule only says when: the worker's sweep
// starts the scan under the same checks as anyone's (verified, approved, in its
// window, not paused) and records in last_error why a run didn't start. So a
// schedule for an active profile can be saved before its approval.
//
// The scan runs as whoever last wrote the schedule (created_by), who must be
// allowed to start one by hand: then, and still when it is due (the sweep).

const maxSchedules = 10 // per target

type DASTSchedule struct {
	ID         uuid.UUID  `json:"id"`
	Profile    string     `json:"profile"`
	Weekdays   []int      `json:"weekdays"` // ISO: 1 Monday … 7 Sunday
	Time       string     `json:"time"`
	Timezone   string     `json:"timezone"`
	Enabled    bool       `json:"enabled"`
	NextRunAt  Time       `json:"next_run_at"`
	LastRunAt  *Time      `json:"last_run_at"`
	LastScanID *uuid.UUID `json:"last_scan_id"`
	LastError  *string    `json:"last_error"`
	CreatedBy  UserRef    `json:"created_by"`
	CreatedAt  Time       `json:"created_at"`

	OrgID    uuid.UUID `json:"-"`
	TargetID uuid.UUID `json:"-"`
}

// DASTScheduleRepo is the schedule part of Repo.
type DASTScheduleRepo interface {
	// DASTSchedules lists the target's schedules, oldest first.
	DASTSchedules(ctx context.Context, targetID uuid.UUID) ([]DASTSchedule, error)
	DASTSchedule(ctx context.Context, targetID, id uuid.UUID) (DASTSchedule, error)
	InsertDASTSchedule(ctx context.Context, s DASTSchedule) error
	// UpdateDASTSchedule writes profile, weekdays, time, timezone, enabled,
	// next_run_at and created_by; the last run is the worker's.
	UpdateDASTSchedule(ctx context.Context, s DASTSchedule, at time.Time) error
	DeleteDASTSchedule(ctx context.Context, id uuid.UUID) error
}

type DASTScheduleInput struct {
	Profile  string `json:"profile"`
	Weekdays []int  `json:"weekdays"`
	Time     string `json:"time"`
	Timezone string `json:"timezone"`
	Enabled  *bool  `json:"enabled"`
}

// apply validates in for a target in env and writes it to sc, with the next
// run after now.
func (in DASTScheduleInput) apply(sc *DASTSchedule, env dast.Environment, now time.Time) error {
	fe := fieldErrors{}
	profile := dast.Profile(in.Profile)
	if !profile.Valid() {
		fe.add("profile", "must be passive, api, full or scenario")
	} else if !env.Allows(profile) {
		fe.add("profile", fmt.Sprintf("a target in %s can't run it", env))
	}
	days := slices.Clone(in.Weekdays)
	slices.Sort(days)
	if len(days) == 0 || days[0] < 1 || days[len(days)-1] > 7 || len(slices.Compact(slices.Clone(days))) != len(days) {
		fe.add("weekdays", "must be distinct days from 1 (Monday) to 7 (Sunday)")
	}
	if !dast.ValidTimezone(in.Timezone) {
		fe.add("timezone", "must be an IANA time zone, e.g. Europe/Berlin")
	}
	if in.Enabled == nil {
		fe.add("enabled", "is required")
	}
	// Everything else being fine, only the time can be wrong.
	if _, err := dast.NextRun([]int{1}, in.Time, "UTC", now); err != nil {
		fe.add("time", "must be HH:MM, 00:00 to 23:59")
	}
	if err := fe.err(); err != nil {
		return err
	}
	next, err := dast.NextRun(days, in.Time, in.Timezone, now)
	if err != nil {
		return errField("time", err.Error())
	}
	sc.Profile, sc.Weekdays, sc.Time, sc.Timezone, sc.Enabled, sc.NextRunAt = in.Profile, days, in.Time, in.Timezone, *in.Enabled, Time(next)
	return nil
}

func (s *Service) auditSchedule(ctx context.Context, r Repo, a *Actor, what string, sc DASTSchedule) error {
	return s.audit(ctx, r, a, "dast_schedule."+what, "dast_schedule", sc.ID.String(), map[string]any{
		"id": sc.ID.String(), "target_id": sc.TargetID.String(), "profile": sc.Profile, "weekdays": sc.Weekdays, "time": sc.Time,
		"timezone": sc.Timezone, "enabled": sc.Enabled,
	})
}

func (s *Service) DASTSchedules(ctx context.Context, a *Actor, projectID, targetID uuid.UUID) (Items[DASTSchedule], error) {
	out := Items[DASTSchedule]{Items: []DASTSchedule{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, _, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ViewResults, false)
		if err != nil {
			return err
		}
		list, err := r.DASTSchedules(ctx, t.ID)
		if list != nil {
			out.Items = list
		}
		return err
	})
	return out, err
}

// scheduleTarget is the target of a schedule being written.
func scheduleTarget(ctx context.Context, r Repo, a *Actor, projectID, targetID uuid.UUID) (ScenarioTarget, error) {
	t, role, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, true)
	if err == nil && !rbac.Can(rbac.RunDAST, a.OrgRole, role, false) {
		return ScenarioTarget{}, errForbidden()
	}
	return t, err
}

func (s *Service) CreateDASTSchedule(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in DASTScheduleInput) (DASTSchedule, error) {
	var out DASTSchedule
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := scheduleTarget(ctx, r, a, projectID, targetID)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		sc := DASTSchedule{ID: ids.New(), OrgID: a.OrgID, TargetID: t.ID, CreatedBy: UserRef{ID: a.UserID}, CreatedAt: Time(now)}
		if err := in.apply(&sc, t.Environment, now); err != nil {
			return err
		}
		if err := r.LockScenarioTarget(ctx, t.ID); err != nil {
			return err
		}
		list, err := r.DASTSchedules(ctx, t.ID)
		if err != nil {
			return err
		}
		if len(list) >= maxSchedules {
			return errField("request", fmt.Sprintf("a target can have at most %d schedules", maxSchedules))
		}
		if err := r.InsertDASTSchedule(ctx, sc); err != nil {
			return err
		}
		if out, err = r.DASTSchedule(ctx, t.ID, sc.ID); err != nil {
			return err
		}
		return s.auditSchedule(ctx, r, a, "created", out)
	})
	return out, err
}

// UpdateDASTSchedule replaces a schedule; the next run is counted from now, so
// one that was disabled doesn't catch up on the runs it missed. It becomes the
// caller's: nobody chooses what runs in someone else's name.
func (s *Service) UpdateDASTSchedule(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID, in DASTScheduleInput) (DASTSchedule, error) {
	var out DASTSchedule
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := scheduleTarget(ctx, r, a, projectID, targetID)
		if err != nil {
			return err
		}
		sc, err := r.DASTSchedule(ctx, t.ID, id)
		if err != nil {
			return notFound(err)
		}
		now := s.now().UTC()
		if err := in.apply(&sc, t.Environment, now); err != nil {
			return err
		}
		sc.CreatedBy = UserRef{ID: a.UserID}
		if err := r.UpdateDASTSchedule(ctx, sc, now); err != nil {
			return err
		}
		if out, err = r.DASTSchedule(ctx, t.ID, id); err != nil {
			return notFound(err) // deleted meanwhile
		}
		return s.auditSchedule(ctx, r, a, "updated", out)
	})
	return out, err
}

func (s *Service) DeleteDASTSchedule(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID) error {
	return s.inOrg(ctx, a, func(r Repo) error {
		t, _, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, false)
		if err != nil {
			return err
		}
		sc, err := r.DASTSchedule(ctx, t.ID, id)
		if err != nil {
			return notFound(err)
		}
		if err := r.DeleteDASTSchedule(ctx, id); err != nil {
			return err
		}
		return s.auditSchedule(ctx, r, a, "deleted", sc)
	})
}
