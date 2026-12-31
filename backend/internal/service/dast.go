package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	apperrors "github.com/aupv9/common-go/errors"
	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/secretbox"
)

// Dynamic scans (internal/dast): what may be scanned (dast_targets.go), who
// allowed it (dast_approvals.go), the actors Warden signs in as
// (dast_credentials.go) and starting a scan (dast_scans.go).

// ScopeDASTRun lets an API token run dynamic scans of existing targets: it
// can't change a target, its scope or its credentials.
const ScopeDASTRun = "dast:run"

// DASTVerifier is own.Verifier. An error says nothing about the host.
type DASTVerifier interface {
	Check(ctx context.Context, origin dast.Origin, token string, insecure bool) (verify.Result, error)
}

// DASTConfig is what the dynamic scan routes need from the server (dast.*).
type DASTConfig struct {
	// Enabled is dast.enabled: without it everything stays readable and
	// nothing changes.
	Enabled bool
	// Caps are the ceilings on a target's limits.
	Caps dast.Caps
	// RateLimitPerHour: dynamic scans one user may start (≤ 0: unlimited).
	RateLimitPerHour int
	// Keys (secrets.key): nil makes credentials unavailable.
	Keys *secretbox.Keyring
	// Verifier checks who controls a host; nil verifies nothing.
	Verifier DASTVerifier
	// ParseSpec is apispec.Parse when nil (tests replace it).
	ParseSpec func(body []byte) (*apispec.API, []apispec.Problem)
}

type DASTLimits struct {
	MaxRPS         int `json:"max_rps"`
	MaxConnections int `json:"max_connections"`
	MaxRequests    int `json:"max_requests"`
	MaxMinutes     int `json:"max_minutes"`
}

// DASTOrg is GET /orgs/{id}/dast.
type DASTOrg struct {
	Enabled          bool       `json:"enabled"`
	Paused           bool       `json:"paused"`
	Limits           DASTLimits `json:"limits"`
	PendingApprovals int        `json:"pending_approvals"`
}

// DASTCancel selects unfinished dynamic scans to cancel: the org's, or one
// target's.
type DASTCancel struct {
	TargetID   *uuid.UUID
	ActiveOnly bool // not the passive ones
	Running    bool // running scans too, not only queued ones
	Code       string
}

// DASTRepo is the data access of dynamic scans. Every method runs under the
// org's app.org_id (all dast_* tables have forced RLS).
type DASTRepo interface {
	DASTPaused(ctx context.Context, orgID uuid.UUID) (bool, error)
	// SetDASTPaused reports whether it changed; it waits for scans being started.
	SetDASTPaused(ctx context.Context, orgID uuid.UUID, paused bool) (bool, error)
	CancelDASTScans(ctx context.Context, c DASTCancel) (int, error)

	DASTTargetRepo     // dast_targets.go
	DASTApprovalRepo   // dast_approvals.go
	DASTCredentialRepo // dast_credentials.go
	DASTScanRepo       // dast_scans.go
}

// dastMessages are the refusals of launch, by code.
var dastMessages = map[string]string{
	dast.ErrDisabled:      "dynamic scans are turned off on this server (dast.enabled)",
	dast.ErrPaused:        "dynamic scans of this organization are paused",
	dast.ErrNotVerified:   "the target isn't verified: prove that you control its host first",
	dast.ErrNotApproved:   "this profile needs an approval of the target's current version by a security lead",
	dast.ErrOutsideWindow: "the approval doesn't allow a scan at this time",
	launch.ErrRunning:     "a dynamic scan of this target is queued or running",
}

func errDAST(code string) error { return apperrors.Conflict(code, dastMessages[code]) }

func errDASTVersionConflict() error {
	return apperrors.Conflict("VERSION_CONFLICT", "it was changed by someone else; reload it and try again")
}

// dastEnabled refuses every change while dynamic scans are off.
func (s *Service) dastEnabled() error {
	if !s.cfg.DAST.Enabled {
		return errDAST(dast.ErrDisabled)
	}
	return nil
}

// launchError maps a refusal of launch.Create to the API's errors: 409 for what
// someone has to allow or wait for, 422 for what is wrong with the target's
// settings or the request.
func launchError(err error) error {
	var le *launch.Error
	if !errors.As(err, &le) {
		return err
	}
	switch le.Code {
	case launch.ErrNotFound:
		return errNotFound()
	case launch.ErrProjectArchived:
		return errProjectArchived()
	case launch.ErrEnvironment:
		return errField("profile", "production targets never run scenarios, and a retest needs the profile that found the issue")
	case launch.ErrNoSpec:
		return errField("profile", "api needs an API description: add one to the target")
	case launch.ErrNoAuthCheck:
		return errField("auth_check", "the target has credentials: set config.auth_check, so that a scan can tell whether it is signed in")
	case launch.ErrNoScenario:
		return errField("scenario_keys", "every scenario must exist, be enabled and have an approved current version")
	}
	return errDAST(le.Code)
}

// dastProject checks perm in a project the caller can see. No API token gets
// here but for the routes dast:run opens.
func dastProject(ctx context.Context, r Repo, a *Actor, projectID uuid.UUID, perm rbac.Perm) error {
	role, err := projectAccess(ctx, r, a, projectID)
	if err != nil {
		return err
	}
	if a.Token != nil && !(a.Token.Has(ScopeDASTRun) && (perm == rbac.ViewResults || perm == rbac.RunDAST)) {
		return errForbidden()
	}
	if !rbac.Can(perm, a.OrgRole, role, false) {
		return errForbidden()
	}
	return nil
}

// dastTarget is dastProject for one target of the project. lock keeps the
// target's row until the end of the transaction: whatever changes a target,
// its approvals or credentials, or starts a scan, goes one at a time.
func (s *Service) dastTarget(ctx context.Context, r Repo, a *Actor, projectID, targetID uuid.UUID, perm rbac.Perm, lock bool) (DASTTarget, error) {
	if err := dastProject(ctx, r, a, projectID, perm); err != nil {
		return DASTTarget{}, err
	}
	if lock {
		if err := r.LockDASTTarget(ctx, targetID); err != nil {
			return DASTTarget{}, notFound(err)
		}
	}
	t, err := r.DASTTarget(ctx, targetID, s.now())
	if err != nil {
		return DASTTarget{}, notFound(err)
	}
	if t.ProjectID != projectID {
		return DASTTarget{}, errNotFound()
	}
	return t, nil
}

// requireActiveTarget: neither the target nor its project is archived.
func requireActiveTarget(ctx context.Context, r Repo, t DASTTarget) error {
	if t.Archived {
		return errConflict("the target is archived")
	}
	return requireNotArchived(ctx, r, t.ProjectID)
}

// DAST describes dynamic scanning in the org to any member. It works when
// dast.enabled is false, which is what it then says.
func (s *Service) DAST(ctx context.Context, a *Actor) (DASTOrg, error) {
	var out DASTOrg
	err := s.inOrg(ctx, a, func(r Repo) error {
		var err error
		out, err = s.dastOrg(ctx, r, a)
		return err
	})
	return out, err
}

func (s *Service) dastOrg(ctx context.Context, r Repo, a *Actor) (DASTOrg, error) {
	c := s.cfg.DAST.Caps
	out := DASTOrg{Enabled: s.cfg.DAST.Enabled,
		Limits: DASTLimits{MaxRPS: c.RPS, MaxConnections: c.Connections, MaxRequests: c.Requests, MaxMinutes: c.Minutes}}
	var err error
	if out.Paused, err = r.DASTPaused(ctx, a.OrgID); err != nil {
		return out, notFound(err)
	}
	out.PendingApprovals, err = r.CountPendingDASTApprovals(ctx, a.vis(), s.now())
	return out, err
}

type DASTPauseInput struct {
	Paused *bool `json:"paused"`
}

// SetDASTPaused is the org's kill switch: queued dynamic scans are cancelled
// here, running ones stop when their worker sees it, within seconds. It is not
// refused when dast.enabled is false: stopping must always work.
func (s *Service) SetDASTPaused(ctx context.Context, a *Actor, in DASTPauseInput) (DASTOrg, error) {
	var out DASTOrg
	err := s.inOrg(ctx, a, func(r Repo) error {
		if a.Token != nil || a.OrgRole != rbac.OrgAdmin && !rbac.Can(rbac.ApproveDAST, a.OrgRole, "", false) {
			return errForbidden()
		}
		if in.Paused == nil {
			return errField("paused", "is required")
		}
		changed, err := r.SetDASTPaused(ctx, a.OrgID, *in.Paused)
		if err != nil {
			return err
		}
		if changed {
			action, data := "dast.resumed", map[string]any{}
			if *in.Paused {
				n, err := r.CancelDASTScans(ctx, DASTCancel{Code: dast.ErrPaused})
				if err != nil {
					return err
				}
				action, data["cancelled"] = "dast.paused", n
			}
			if err := s.audit(ctx, r, a, action, "org", a.OrgID.String(), data); err != nil {
				return err
			}
		}
		out, err = s.dastOrg(ctx, r, a)
		return err
	})
	return out, err
}

// auditedAtMost holds a per-target hourly limit counted from the audit log.
// The caller holds a lock that serializes the attempts.
func (s *Service) auditedAtMost(ctx context.Context, r Repo, a *Actor, action string, target uuid.UUID, limit int, msg string) error {
	now, id := s.now().UTC(), target.String()
	n, oldest, err := r.AuditSince(ctx, AuditCount{OrgID: a.OrgID, Action: action, TargetID: &id, Since: now.Add(-time.Hour)})
	if err != nil {
		return err
	}
	if n >= limit {
		return rateLimited(oldest.Add(time.Hour).Sub(now), msg)
	}
	return nil
}

// storable encodes v for a jsonb column that holds at most limit bytes of
// text; false when it doesn't fit. jsonb has no NUL character and prints a
// space after each ":" and ",".
func storable(v any, limit int) ([]byte, bool) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	s := string(raw)
	return raw, len(s)+strings.Count(s, ":")+strings.Count(s, ",") <= limit && !strings.Contains(s, `\u0000`)
}
