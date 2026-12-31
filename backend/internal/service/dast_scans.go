package service

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
)

const (
	maxScenarioKeys      = 100
	auditDASTScanStarted = "dast.scan_started"
)

type CreateDASTScanInput struct {
	Profile      string   `json:"profile"`
	ScenarioKeys []string `json:"scenario_keys"`
}

// DASTRetest is where and how to look for one dynamic issue again.
type DASTRetest struct {
	TargetID uuid.UUID
	// Profile is the least intrusive one that has found the issue.
	Profile dast.Profile
}

type DASTScanRepo interface {
	// CreateDASTScan runs launch.Create (its *launch.Error passes through) and
	// enqueues worker.RunDASTArgs in the current transaction.
	CreateDASTScan(ctx context.Context, r launch.Request) (uuid.UUID, error)
	// DASTRetest returns ErrNotFound for an issue that isn't dynamic.
	DASTRetest(ctx context.Context, issueID uuid.UUID) (DASTRetest, error)
}

// CreateDASTScan queues a dynamic scan of a target. Whether it may run now is
// launch's decision, taken under the locks a pause or a revocation also takes.
func (s *Service) CreateDASTScan(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in CreateDASTScanInput) (Scan, error) {
	var out Scan
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	fe := fieldErrors{}
	profile := dast.Profile(in.Profile)
	if !profile.Valid() {
		fe.add("profile", "must be passive, api, full or scenario")
	}
	if len(in.ScenarioKeys) > maxScenarioKeys {
		fe.add("scenario_keys", "must list at most 100 scenarios")
	} else if len(in.ScenarioKeys) > 0 && profile != dast.Scenario {
		fe.add("scenario_keys", "is only for profile scenario")
	}
	for i, k := range in.ScenarioKeys {
		if !validText(k) || slices.Contains(in.ScenarioKeys[:i], k) {
			fe.add("scenario_keys", "must be distinct scenario keys")
			break
		}
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.RunDAST, false)
		if err != nil {
			return err
		}
		if err := fe.err(); err != nil {
			return err
		}
		if t.Archived {
			return errConflict("the target is archived")
		}
		out, err = s.startDASTScan(ctx, r, a, launch.Request{TargetID: targetID, Profile: profile, ScenarioKeys: in.ScenarioKeys},
			map[string]any{"project_id": projectID.String(), "key": t.Key})
		return err
	})
	return out, err
}

// RetestIssue scans again for one dynamic issue: its rule on its endpoint, with
// the least intrusive profile that has found it.
func (s *Service) RetestIssue(ctx context.Context, a *Actor, issueID uuid.UUID) (Scan, error) {
	var out Scan
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		iss, role, err := issueAccess(ctx, r, a, issueID, false, s)
		if err != nil {
			return err
		}
		if a.Token != nil || !rbac.Can(rbac.RunDAST, a.OrgRole, role, false) {
			return errForbidden()
		}
		if !dast.IsTool(iss.Tool) {
			return errConflict("only issues found by dynamic scans can be retested")
		}
		rt, err := r.DASTRetest(ctx, issueID)
		if err != nil {
			return notFound(err)
		}
		t, err := r.DASTTarget(ctx, rt.TargetID, s.now())
		if err != nil {
			return notFound(err)
		}
		if t.Archived {
			return errConflict("the target is archived")
		}
		out, err = s.startDASTScan(ctx, r, a, launch.Request{TargetID: rt.TargetID, Profile: rt.Profile, RetestIssueID: &issueID},
			map[string]any{"project_id": iss.ProjectID.String(), "key": t.Key, "retest_issue_id": issueID.String()})
		return err
	})
	return out, err
}

func (s *Service) startDASTScan(ctx context.Context, r Repo, a *Actor, req launch.Request, data map[string]any) (Scan, error) {
	if err := s.checkDASTRate(ctx, r, a); err != nil {
		return Scan{}, err
	}
	req.OrgID, req.UserID, req.Now = a.OrgID, a.UserID, s.now()
	if a.Token != nil {
		req.TokenID = &a.Token.ID
	}
	id, err := r.CreateDASTScan(ctx, req)
	if err != nil {
		return Scan{}, launchError(err)
	}
	sc, err := r.Scan(ctx, id, false)
	if err != nil {
		return Scan{}, err
	}
	data["target_id"], data["profile"], data["tools"] = req.TargetID.String(), string(req.Profile), sc.Tools
	if len(req.ScenarioKeys) > 0 {
		data["scenario_keys"] = strings.Join(req.ScenarioKeys, ",")
	}
	return sc, s.audit(ctx, r, a, auditDASTScanStarted, "scan", id.String(), data)
}

// checkDASTRate holds dast.rate_limit_per_hour. It counts what the user
// started, from the audit log: runs of schedules they made don't use it up.
func (s *Service) checkDASTRate(ctx context.Context, r Repo, a *Actor) error {
	limit := s.cfg.DAST.RateLimitPerHour
	if limit <= 0 {
		return nil
	}
	if err := r.LockScanRate(ctx, a.UserID); err != nil {
		return err
	}
	now := s.now()
	n, oldest, err := r.AuditSince(ctx, AuditCount{OrgID: a.OrgID, Action: auditDASTScanStarted, ActorID: &a.UserID, Since: now.Add(-oneHour)})
	if err != nil {
		return err
	}
	if n >= limit {
		return rateLimited(oldest.Add(oneHour).Sub(now), fmt.Sprintf("you started %d dynamic scans in the last hour; try again later", n))
	}
	return nil
}
