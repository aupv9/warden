package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	apperrors "github.com/aupv9/common-go/errors"
	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/ids"
)

// Business scenarios of a dynamic scan target (internal/dast/scenario parses
// and runs them).
//
// A scenario changes data on a running system, so it takes two people: one
// with manage_dast_scenarios writes a version, one with approve_dast who
// didn't write that version approves it, and only approved versions run (the
// worker checks again). What is stored, shown to the approver and run is the
// body Warden rendered from what it parsed, so nothing the parser ignored can
// hide in it. Versions are append-only: any change of the body needs a new
// approval. Reads need view_results. API tokens can't use these routes
// (internal/api's allow-list); the service refuses them too.
//
// Audit entries carry ids, key, version and sha256, never the body.

// ScenarioParser is scenario.Parse's signature (Config.ParseScenario, for tests).
type ScenarioParser func(body []byte) (scenario.Info, []scenario.Problem)

// ScenarioDrafter is scenario.Drafts' signature (Config.DraftScenarios).
type ScenarioDrafter func(kind string, api *apispec.API, owner, other string, operations [][2]string) ([]scenario.Draft, []scenario.Skipped)

const (
	maxScenarios       = 200 // per target
	maxDraftOperations = 100
	maxScenarioTitle   = 200
)

var (
	scenarioKeyRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	dastActorRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// DASTScenarioSummary is a scenario as lists show it. Actors and Methods come
// from parsing the stored body.
type DASTScenarioSummary struct {
	ID         uuid.UUID `json:"id"`
	TargetID   uuid.UUID `json:"target_id"`
	Key        string    `json:"key"`
	RuleID     string    `json:"rule_id"`
	Title      string    `json:"title"`
	Severity   string    `json:"severity"`
	Enabled    bool      `json:"enabled"`
	Version    int       `json:"version"`
	Approved   bool      `json:"approved"`
	Actors     []string  `json:"actors"`
	Methods    []string  `json:"methods"`
	LastResult *string   `json:"last_result"`
	LastRunAt  *Time     `json:"last_run_at"`
	CreatedBy  UserRef   `json:"created_by"`
	UpdatedAt  Time      `json:"updated_at"`

	OrgID     uuid.UUID `json:"-"`
	CreatedAt Time      `json:"-"`
}

// DASTScenario adds the current version.
type DASTScenario struct {
	DASTScenarioSummary
	Body             string   `json:"body"`
	VersionCreatedBy UserRef  `json:"version_created_by"`
	ApprovedBy       *UserRef `json:"approved_by"`
	ApprovedAt       *Time    `json:"approved_at"`
	CanApprove       bool     `json:"can_approve"`

	SHA256 string `json:"-"`
}

type DASTScenarioVersion struct {
	Version    int      `json:"version"`
	Body       string   `json:"body"`
	SHA256     string   `json:"sha256"`
	CreatedBy  UserRef  `json:"created_by"`
	CreatedAt  Time     `json:"created_at"`
	ApprovedBy *UserRef `json:"approved_by"`
	ApprovedAt *Time    `json:"approved_at"`
}

type DASTScenarioValidation struct {
	OK       bool          `json:"ok"`
	Key      *string       `json:"key"`
	Title    *string       `json:"title"`
	Severity *string       `json:"severity"`
	Actors   []string      `json:"actors"`
	Methods  []string      `json:"methods"`
	Body     *string       `json:"body"`
	Problems []RuleProblem `json:"problems"`
}

type DASTScenarioDraft struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

type DASTSkippedOperation struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type DASTScenarioDrafts struct {
	Items   []DASTScenarioDraft    `json:"items"`
	Skipped []DASTSkippedOperation `json:"skipped"`
}

// ScenarioTarget is what scenarios and schedules need of their target.
type ScenarioTarget struct {
	ID          uuid.UUID
	ProjectID   uuid.UUID
	Key         string
	Environment dast.Environment
	Archived    bool
	// Actors with a credential, sorted.
	Actors []string
	// Config of the current version.
	Config dast.Config
}

// ScenarioRun is a scenario's outcome in a finished scan.
type ScenarioRun struct {
	Result string
	At     Time
}

// DASTScenarioRepo is the scenario part of Repo. Deleted scenarios are
// invisible to every method.
type DASTScenarioRepo interface {
	// ScenarioTarget returns the project's target; ErrNotFound if there is none.
	ScenarioTarget(ctx context.Context, projectID, targetID uuid.UUID) (ScenarioTarget, error)
	// ScenarioAPISpec returns the current version's API description, nil if it
	// has none.
	ScenarioAPISpec(ctx context.Context, targetID uuid.UUID) (*apispec.API, error)
	// LockScenarioTarget serializes writes of a target's scenarios and
	// schedules, so limits hold and a version is read and replaced in one go.
	LockScenarioTarget(ctx context.Context, targetID uuid.UUID) error
	// DASTScenarios lists the target's scenarios by key.
	DASTScenarios(ctx context.Context, targetID uuid.UUID) ([]DASTScenario, error)
	DASTScenario(ctx context.Context, targetID, id uuid.UUID) (DASTScenario, error)
	// InsertDASTScenario adds the scenario and its version 1, both by
	// CreatedBy (ErrConflict for a key that is taken).
	InsertDASTScenario(ctx context.Context, s DASTScenario) error
	// UpdateDASTScenario writes title, severity, enabled and version, and with
	// newVersion appends that version, by VersionCreatedBy.
	UpdateDASTScenario(ctx context.Context, s DASTScenario, newVersion bool) error
	ApproveDASTScenario(ctx context.Context, id uuid.UUID, version int, by uuid.UUID, at time.Time) error
	DeleteDASTScenario(ctx context.Context, id uuid.UUID, at time.Time) error
	// DASTScenarioVersions lists versions below before (0: from the newest),
	// newest first.
	DASTScenarioVersions(ctx context.Context, id uuid.UUID, before, limit int) ([]DASTScenarioVersion, error)
	// DASTScenarioRuns returns each scenario key's outcome in the newest
	// finished scan that ran it.
	DASTScenarioRuns(ctx context.Context, projectID, targetID uuid.UUID) (map[string]ScenarioRun, error)
}

type CreateDASTScenarioInput struct {
	Body    string `json:"body"`
	Enabled *bool  `json:"enabled"`
}

type UpdateDASTScenarioInput struct {
	Version *int    `json:"version"`
	Body    *string `json:"body"`
	Enabled *bool   `json:"enabled"`
}

type ApproveDASTScenarioInput struct {
	Version *int `json:"version"`
}

type DASTOperationInput struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type DASTScenarioDraftsInput struct {
	Kind       string               `json:"kind"`
	Owner      string               `json:"owner"`
	Other      string               `json:"other"`
	Operations []DASTOperationInput `json:"operations"`
}

func errScenarioInvalid(problems []RuleProblem) error {
	list := make([]any, len(problems))
	for i, p := range problems {
		list[i] = p
	}
	return apperrors.Invalid("SCENARIO_INVALID", "the scenario is invalid").
		WithHTTPStatus(http.StatusUnprocessableEntity).WithMetadata("problems", list)
}

func errScenarioVersionConflict() error {
	return apperrors.Conflict("VERSION_CONFLICT", "the scenario was changed by someone else; reload it and try again")
}

// scenarioTarget loads a target the caller can see and checks perm on its
// project. write also refuses archived projects and targets.
func scenarioTarget(ctx context.Context, r Repo, a *Actor, projectID, targetID uuid.UUID, perm rbac.Perm, write bool) (ScenarioTarget, rbac.Role, error) {
	role, err := projectAccess(ctx, r, a, projectID)
	if err != nil {
		return ScenarioTarget{}, "", err
	}
	if a.Token != nil || !rbac.Can(perm, a.OrgRole, role, false) {
		return ScenarioTarget{}, "", errForbidden()
	}
	t, err := r.ScenarioTarget(ctx, projectID, targetID)
	if err != nil {
		return ScenarioTarget{}, "", notFound(err)
	}
	if write {
		if err := requireNotArchived(ctx, r, projectID); err != nil {
			return ScenarioTarget{}, "", err
		}
		if t.Archived {
			return ScenarioTarget{}, "", errConflict("the target is archived")
		}
	}
	return t, role, nil
}

func (s *Service) parseScenario(body []byte) (scenario.Info, []scenario.Problem) {
	if s.cfg.ParseScenario != nil {
		return s.cfg.ParseScenario(body)
	}
	return scenario.Parse(body)
}

func validScenarioBody(fe fieldErrors, body string) {
	if body == "" || len(body) > scenario.MaxBody || !validText(body) {
		fe.add("body", fmt.Sprintf("must be 1-%d bytes of UTF-8 text", scenario.MaxBody))
	}
}

// checkScenario parses body for target t. Like Service.parse for rules, it
// checks what the parser returned against what the schema stores.
func (s *Service) checkScenario(t ScenarioTarget, body string) (scenario.Info, []RuleProblem) {
	info, problems := s.parseScenario([]byte(body))
	secrets := secretProblems(body)
	if len(problems) > 0 {
		out := make([]RuleProblem, 0, len(problems)+len(secrets))
		for _, p := range problems[:min(len(problems), maxProblems)] {
			rp := RuleProblem{Message: p.Message}
			if p.Line > 0 {
				rp.Line = ptr(p.Line)
			}
			if p.Column > 0 {
				rp.Column = ptr(p.Column)
			}
			out = append(out, rp)
		}
		return scenario.Info{}, append(out, secrets...)
	}
	if secrets != nil {
		return scenario.Info{}, secrets
	}
	one := func(msg string) (scenario.Info, []RuleProblem) {
		return scenario.Info{}, []RuleProblem{{Message: msg}}
	}
	switch {
	case !scenarioKeyRe.MatchString(info.Key):
		return one("the id must be 1-64 characters: a-z, 0-9 or '-', starting and ending with a letter or digit")
	case strings.TrimSpace(info.Title) == "" || utf8.RuneCountInString(info.Title) > maxScenarioTitle || !validText(info.Title) ||
		strings.ContainsFunc(info.Title, isControl):
		return one(fmt.Sprintf("the title must be 1-%d characters", maxScenarioTitle))
	case !slices.Contains(severities, string(info.Severity)):
		return one("the severity must be critical, high, medium, low or info")
	case len(info.Canonical) == 0 || len(info.Canonical) > scenario.MaxBody || !validText(string(info.Canonical)):
		return one(fmt.Sprintf("the scenario must be at most %d bytes as Warden stores it", scenario.MaxBody))
	case secretProblems(string(info.Canonical)) != nil:
		// Written with escapes, or over several lines. No line: it would be
		// one of a text the author hasn't seen.
		return one("looks like it holds a secret: give the target a credential and name its actor instead")
	}
	var missing []RuleProblem
	for _, actor := range info.Actors {
		if actor == dast.Anonymous || slices.Contains(t.Actors, actor) {
			continue
		}
		if !dastActorRe.MatchString(actor) {
			return one("an actor's name must be 1-32 characters: a-z, 0-9 or '_', starting with a letter")
		}
		missing = append(missing, RuleProblem{Message: fmt.Sprintf("the target has no credential for actor %q", actor)})
		if len(missing) == maxProblems {
			break
		}
	}
	if missing != nil {
		return scenario.Info{}, missing
	}
	if outside := outOfScope(t.Config.Scope(dast.Scenario), info); outside != nil {
		return scenario.Info{}, outside
	}
	return info, nil
}

// outOfScope: the proxy would refuse these requests, and the scenario never
// come to a conclusion. Better its author hears it than reads "inconclusive".
func outOfScope(scope dast.Scope, info scenario.Info) []RuleProblem {
	var out []RuleProblem
	for _, m := range info.Methods {
		if !slices.Contains(scope.Methods, m) {
			out = append(out, RuleProblem{Message: fmt.Sprintf("the target's settings don't allow the method %s", m)})
		}
	}
	for _, p := range info.Paths {
		if len(out) == maxProblems {
			break
		}
		if !scope.Template(p) {
			out = append(out, RuleProblem{Message: fmt.Sprintf("the path %s is outside the target's scope", p)})
		}
	}
	return out
}

// scenarioUses is what lists show of a scenario's body.
type scenarioUses struct{ actors, methods []string }

// scenarioCache keeps scenarioUses by the body's SHA-256, so that a list of
// 200 scenarios isn't 200 parses each time. The content is a function of the
// key alone: sharing it between orgs tells neither anything.
type scenarioCache struct {
	mu sync.Mutex
	m  map[string]scenarioUses
}

const maxScenarioCache = 5000

func (s *Service) scenarioUses(sc DASTScenario) scenarioUses {
	c := &s.scenarios
	c.mu.Lock()
	u, ok := c.m[sc.SHA256]
	c.mu.Unlock()
	if ok {
		return u
	}
	// A body a newer parser refuses reads as using nothing; it won't run either.
	info, problems := s.parseScenario([]byte(sc.Body))
	if len(problems) == 0 {
		u = scenarioUses{actors: info.Actors, methods: info.Methods}
	}
	if u.actors == nil {
		u.actors = []string{}
	}
	if u.methods == nil {
		u.methods = []string{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= maxScenarioCache {
		c.m = map[string]scenarioUses{}
	}
	c.m[sc.SHA256] = u
	return u
}

// fillScenario adds what isn't stored: rule id, actors, methods, the last run
// and what the caller may do.
func (s *Service) fillScenario(a *Actor, role rbac.Role, sc *DASTScenario, runs map[string]ScenarioRun) {
	sc.RuleID = dast.ScenarioRulePrefix + sc.Key
	sc.Approved = sc.ApprovedBy != nil
	sc.CanApprove = rbac.Can(rbac.ApproveDAST, a.OrgRole, role, false) && sc.VersionCreatedBy.ID != a.UserID
	u := s.scenarioUses(*sc)
	sc.Actors, sc.Methods = u.actors, u.methods
	// An earlier run is of a deleted scenario that had the same key.
	if run, ok := runs[sc.Key]; ok && !run.At.T().Before(sc.CreatedAt.T()) {
		sc.LastResult, sc.LastRunAt = &run.Result, &run.At
	}
}

// loadScenario reads a scenario as the caller sees it.
func (s *Service) loadScenario(ctx context.Context, r Repo, a *Actor, role rbac.Role, t ScenarioTarget, id uuid.UUID) (DASTScenario, error) {
	sc, err := r.DASTScenario(ctx, t.ID, id)
	if err != nil {
		return DASTScenario{}, notFound(err)
	}
	runs, err := r.DASTScenarioRuns(ctx, t.ProjectID, t.ID)
	if err != nil {
		return DASTScenario{}, err
	}
	s.fillScenario(a, role, &sc, runs)
	return sc, nil
}

func scenarioAudit(sc DASTScenario) map[string]any {
	return map[string]any{"id": sc.ID.String(), "target_id": sc.TargetID.String(), "key": sc.Key, "version": sc.Version, "sha256": sc.SHA256}
}

func (s *Service) auditScenario(ctx context.Context, r Repo, a *Actor, what string, sc DASTScenario) error {
	return s.audit(ctx, r, a, "dast_scenario."+what, "dast_scenario", sc.ID.String(), scenarioAudit(sc))
}

// DASTScenarios lists a target's scenarios, by key.
func (s *Service) DASTScenarios(ctx context.Context, a *Actor, projectID, targetID uuid.UUID) (Items[DASTScenarioSummary], error) {
	out := Items[DASTScenarioSummary]{Items: []DASTScenarioSummary{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, role, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ViewResults, false)
		if err != nil {
			return err
		}
		list, err := r.DASTScenarios(ctx, t.ID)
		if err != nil {
			return err
		}
		runs, err := r.DASTScenarioRuns(ctx, t.ProjectID, t.ID)
		for i := range list {
			s.fillScenario(a, role, &list[i], runs)
			out.Items = append(out.Items, list[i].DASTScenarioSummary)
		}
		return err
	})
	return out, err
}

func (s *Service) DASTScenario(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID) (DASTScenario, error) {
	var out DASTScenario
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, role, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ViewResults, false)
		if err != nil {
			return err
		}
		out, err = s.loadScenario(ctx, r, a, role, t, id)
		return err
	})
	return out, err
}

// DASTScenarioVersions lists a scenario's history, newest first.
func (s *Service) DASTScenarioVersions(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID, p PageParams) (Page[DASTScenarioVersion], error) {
	var out Page[DASTScenarioVersion]
	limit, err := p.limit()
	if err != nil {
		return out, err
	}
	before := 0
	if p.Cursor != "" {
		var c RuleVersionCursor
		if err := decodeCursor(p.Cursor, &c); err != nil {
			return out, err
		}
		if c.Version < 2 {
			return out, errField("cursor", "invalid cursor")
		}
		before = c.Version
	}
	err = s.inOrg(ctx, a, func(r Repo) error {
		t, _, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ViewResults, false)
		if err != nil {
			return err
		}
		if _, err := r.DASTScenario(ctx, t.ID, id); err != nil {
			return notFound(err)
		}
		rows, err := r.DASTScenarioVersions(ctx, id, before, limit+1)
		if err != nil {
			return err
		}
		out.Items, out.NextCursor = page(rows, limit, func(v DASTScenarioVersion) any { return RuleVersionCursor{Version: v.Version} })
		return nil
	})
	return out, err
}

// ValidateDASTScenario checks a body against the target without storing it;
// problems are a result here, not an error.
func (s *Service) ValidateDASTScenario(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in CreateDASTScenarioInput) (DASTScenarioValidation, error) {
	out := DASTScenarioValidation{Actors: []string{}, Methods: []string{}, Problems: []RuleProblem{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, _, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTScenarios, false)
		if err != nil {
			return err
		}
		fe := fieldErrors{}
		validScenarioBody(fe, in.Body)
		if err := fe.err(); err != nil {
			return err
		}
		info, problems := s.checkScenario(t, in.Body)
		if problems != nil {
			out.Problems = problems
			return nil
		}
		out.OK, out.Key, out.Title = true, &info.Key, &info.Title
		out.Severity, out.Body = ptr(string(info.Severity)), ptr(string(info.Canonical))
		if info.Actors != nil {
			out.Actors = info.Actors
		}
		if info.Methods != nil {
			out.Methods = info.Methods
		}
		return nil
	})
	return out, err
}

// CreateDASTScenario adds a scenario, version 1, not approved.
func (s *Service) CreateDASTScenario(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in CreateDASTScenarioInput) (DASTScenario, error) {
	var out DASTScenario
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, role, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTScenarios, true)
		if err != nil {
			return err
		}
		fe := fieldErrors{}
		validScenarioBody(fe, in.Body)
		if err := fe.err(); err != nil {
			return err
		}
		info, problems := s.checkScenario(t, in.Body)
		if problems != nil {
			return errScenarioInvalid(problems)
		}
		if err := r.LockScenarioTarget(ctx, t.ID); err != nil {
			return err
		}
		existing, err := r.DASTScenarios(ctx, t.ID)
		if err != nil {
			return err
		}
		if len(existing) >= maxScenarios {
			return errConflict(fmt.Sprintf("a target can have at most %d scenarios", maxScenarios))
		}
		now, by := Time(s.now().UTC()), UserRef{ID: a.UserID}
		sc := DASTScenario{
			DASTScenarioSummary: DASTScenarioSummary{ID: ids.New(), OrgID: a.OrgID, TargetID: t.ID, Key: info.Key, Title: info.Title,
				Severity: string(info.Severity), Enabled: in.Enabled == nil || *in.Enabled, Version: 1, CreatedBy: by, CreatedAt: now, UpdatedAt: now},
			Body: string(info.Canonical), SHA256: ruleSum(info.Canonical), VersionCreatedBy: by,
		}
		if err := r.InsertDASTScenario(ctx, sc); errors.Is(err, ErrConflict) {
			return errConflict(fmt.Sprintf("the target already has a scenario %q", info.Key))
		} else if err != nil {
			return err
		}
		if out, err = s.loadScenario(ctx, r, a, role, t, sc.ID); err != nil {
			return err
		}
		return s.auditScenario(ctx, r, a, "created", out)
	})
	return out, err
}

// UpdateDASTScenario changes the body, enabled or both, if version is the
// current one. A new body is a new version, which nobody has approved; its key
// can't change.
func (s *Service) UpdateDASTScenario(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID, in UpdateDASTScenarioInput) (DASTScenario, error) {
	var out DASTScenario
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, role, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTScenarios, true)
		if err != nil {
			return err
		}
		fe := fieldErrors{}
		if in.Version == nil || *in.Version < 1 {
			fe.add("version", "is required: the version you read")
		}
		if in.Body == nil && in.Enabled == nil {
			fe.add("request", "must change at least one field")
		}
		if in.Body != nil {
			validScenarioBody(fe, *in.Body)
		}
		if err := fe.err(); err != nil {
			return err
		}
		if err := r.LockScenarioTarget(ctx, t.ID); err != nil {
			return err
		}
		sc, err := r.DASTScenario(ctx, t.ID, id)
		if err != nil {
			return notFound(err)
		}
		if *in.Version != sc.Version {
			return errScenarioVersionConflict()
		}
		updated, toggled := false, false
		if in.Body != nil {
			info, problems := s.checkScenario(t, *in.Body)
			if problems != nil {
				return errScenarioInvalid(problems)
			}
			if info.Key != sc.Key {
				// Its issues and past scans name biz.<key>: a new id is a new scenario.
				return errScenarioInvalid([]RuleProblem{{Message: fmt.Sprintf("the id can't change (it is %q); add a new scenario for a new id", sc.Key)}})
			}
			if sum := ruleSum(info.Canonical); sum != sc.SHA256 {
				sc.Title, sc.Severity, sc.Body, sc.SHA256 = info.Title, string(info.Severity), string(info.Canonical), sum
				sc.Version++
				sc.VersionCreatedBy, updated = UserRef{ID: a.UserID}, true
			}
		}
		if in.Enabled != nil && *in.Enabled != sc.Enabled {
			sc.Enabled, toggled = *in.Enabled, true
		}
		if updated || toggled {
			sc.UpdatedAt = Time(s.now().UTC())
			if err := r.UpdateDASTScenario(ctx, sc, updated); err != nil {
				return err
			}
		}
		if out, err = s.loadScenario(ctx, r, a, role, t, id); err != nil {
			return err
		}
		if updated {
			if err := s.auditScenario(ctx, r, a, "updated", out); err != nil {
				return err
			}
		}
		if toggled {
			what := "disabled"
			if out.Enabled {
				what = "enabled"
			}
			return s.auditScenario(ctx, r, a, what, out)
		}
		return nil
	})
	return out, err
}

// ApproveDASTScenario approves the current version, which the approver names
// (what they read) and must not have written. Approving twice changes nothing.
func (s *Service) ApproveDASTScenario(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID, in ApproveDASTScenarioInput) (DASTScenario, error) {
	var out DASTScenario
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, role, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ApproveDAST, true)
		if err != nil {
			return err
		}
		if in.Version == nil || *in.Version < 1 {
			return errField("version", "is required: the version you read")
		}
		if err := r.LockScenarioTarget(ctx, t.ID); err != nil {
			return err
		}
		sc, err := r.DASTScenario(ctx, t.ID, id)
		if err != nil {
			return notFound(err)
		}
		if *in.Version != sc.Version {
			return errScenarioVersionConflict()
		}
		if sc.VersionCreatedBy.ID == a.UserID {
			return forbiddenMsg("you wrote this version: someone else has to approve it")
		}
		approved := sc.ApprovedBy == nil
		if approved {
			if err := r.ApproveDASTScenario(ctx, id, sc.Version, a.UserID, s.now().UTC()); err != nil {
				return err
			}
		}
		if out, err = s.loadScenario(ctx, r, a, role, t, id); err != nil || !approved {
			return err
		}
		return s.auditScenario(ctx, r, a, "approved", out)
	})
	return out, err
}

// DeleteDASTScenario soft-deletes a scenario: its versions and issues stay,
// and its key can be used again.
func (s *Service) DeleteDASTScenario(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID) error {
	return s.inOrg(ctx, a, func(r Repo) error {
		t, _, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTScenarios, false)
		if err != nil {
			return err
		}
		if err := r.LockScenarioTarget(ctx, t.ID); err != nil {
			return err
		}
		sc, err := r.DASTScenario(ctx, t.ID, id)
		if err != nil {
			return notFound(err)
		}
		if err := r.DeleteDASTScenario(ctx, id, s.now().UTC()); err != nil {
			return err
		}
		return s.auditScenario(ctx, r, a, "deleted", sc)
	})
}

// DraftDASTScenarios writes scenarios from the target's API description for a
// person to complete, review and save; nothing is stored.
func (s *Service) DraftDASTScenarios(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in DASTScenarioDraftsInput) (DASTScenarioDrafts, error) {
	out := DASTScenarioDrafts{Items: []DASTScenarioDraft{}, Skipped: []DASTSkippedOperation{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, _, err := scenarioTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTScenarios, false)
		if err != nil {
			return err
		}
		fe := fieldErrors{}
		if in.Kind != "bola" && in.Kind != "bfla" {
			fe.add("kind", "must be bola or bfla")
		}
		if !slices.Contains(t.Actors, in.Owner) {
			fe.add("owner", "must be an actor with a credential on this target")
		}
		// Someone who isn't signed in at all may not either.
		if in.Other != dast.Anonymous && !slices.Contains(t.Actors, in.Other) {
			fe.add("other", "must be an actor with a credential on this target, or "+dast.Anonymous)
		} else if in.Other == in.Owner {
			fe.add("other", "must be another actor than owner")
		}
		if len(in.Operations) > maxDraftOperations {
			fe.add("operations", fmt.Sprintf("must list at most %d operations", maxDraftOperations))
		}
		var ops [][2]string
		for _, o := range in.Operations {
			if !slices.Contains(dast.ActiveMethods, o.Method) || !strings.HasPrefix(o.Path, "/") || len(o.Path) > 1024 || !validText(o.Path) {
				fe.add("operations", "must be operations of the API description")
				break
			}
			ops = append(ops, [2]string{o.Method, o.Path})
		}
		if err := fe.err(); err != nil {
			return err
		}
		api, err := r.ScenarioAPISpec(ctx, t.ID)
		if err != nil {
			return err
		}
		if api == nil {
			return errField("target", "has no API description to write drafts from")
		}
		draft := scenario.Drafts
		if s.cfg.DraftScenarios != nil {
			draft = s.cfg.DraftScenarios
		}
		drafts, skipped := draft(in.Kind, api, in.Owner, in.Other, ops)
		for _, d := range drafts {
			out.Items = append(out.Items, DASTScenarioDraft{Key: d.Key, Title: d.Title, Body: string(d.Body)})
		}
		for _, k := range skipped {
			out.Skipped = append(out.Skipped, DASTSkippedOperation(k))
		}
		return nil
	})
	return out, err
}
