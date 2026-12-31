// Package launch creates dynamic scans: the one place that decides whether one
// may start, for the API, schedules and retests alike. The worker checks again
// right before traffic starts (Check).
package launch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/ids"
)

// DB is a transaction scoped to the org.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type Request struct {
	OrgID, TargetID uuid.UUID
	Profile         dast.Profile
	UserID          uuid.UUID  // scan.created_by
	TokenID         *uuid.UUID // the API token, if any
	RetestIssueID   *uuid.UUID
	ScenarioKeys    []string // empty: every enabled scenario with an approved current version
	Now             time.Time
}

// HeartbeatStale is how old a running scan's heartbeat gets before its worker
// counts as dead: several missed beats.
const HeartbeatStale = "2 minutes"

// Refusals besides the dast.Err* codes. The last four are about the target's
// settings or the request, not about permission: the API answers them with 422.
const (
	ErrRunning         = "DAST_SCAN_RUNNING"
	ErrProjectArchived = "PROJECT_ARCHIVED"
	ErrNotFound        = "NOT_FOUND"

	// ErrEnvironment: the target's environment never runs this profile, or the
	// profile can't retest this issue.
	ErrEnvironment = "DAST_PROFILE_NOT_ALLOWED"
	// ErrNoSpec: profile api without an API description.
	ErrNoSpec = "DAST_API_SPEC_MISSING"
	// ErrNoAuthCheck: the target has credentials but nothing tells whether an
	// actor is signed in, so a scan that lost its session would look clean.
	ErrNoAuthCheck = "DAST_AUTH_CHECK_MISSING"
	// ErrNoScenario: nothing to run, or a scenario asked for isn't enabled and approved.
	ErrNoScenario = "DAST_SCENARIO_MISSING"
)

// Error is a refusal: Code is a dast.Err* code or one of those above.
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

func refuse(code string) error { return &Error{Code: code} }

// Grant is what a scan may do now.
type Grant struct {
	// Until is when it has to stop: the window's or the approval's end; zero
	// when neither limits it.
	Until time.Time
}

// State is what the decision depends on, read under lock.
type State struct {
	Paused, ProjectArchived, TargetArchived bool
	Verified                                bool
	Environment                             dast.Environment
	HasSpec                                 bool
	HasAuthCheck, HasCredentials            bool
	// Scenarios are the keys of the enabled scenarios whose current version is approved.
	Scenarios []string
	// Approvals are the approved ones of the current version, expired or not.
	Approvals []Approval
}

type Approval struct {
	Window    *dast.Window
	ExpiresAt time.Time
}

// Decide says whether a scan with profile p may run at now, and until when.
// scenarios limits profile scenario to those keys when not empty.
func (s State) Decide(p dast.Profile, scenarios []string, now time.Time) (Grant, error) {
	var g Grant
	switch {
	case s.TargetArchived:
		return g, refuse(ErrNotFound)
	case s.ProjectArchived:
		return g, refuse(ErrProjectArchived)
	case s.Paused:
		return g, refuse(dast.ErrPaused)
	case !s.Verified:
		return g, refuse(dast.ErrNotVerified)
	case !s.Environment.Allows(p):
		return g, refuse(ErrEnvironment)
	case p == dast.API && !s.HasSpec:
		return g, refuse(ErrNoSpec)
	case s.HasCredentials && !s.HasAuthCheck:
		return g, refuse(ErrNoAuthCheck)
	case p == dast.Scenario && (len(s.Scenarios) == 0 ||
		slices.ContainsFunc(scenarios, func(k string) bool { return !slices.Contains(s.Scenarios, k) })):
		return g, refuse(ErrNoScenario)
	case !p.Active():
		return g, nil
	}
	code := dast.ErrNotApproved
	for _, a := range s.Approvals {
		if !now.Before(a.ExpiresAt) || a.Window == nil && s.Environment == dast.Production {
			continue
		}
		until := a.ExpiresAt
		if a.Window != nil {
			closes, open := a.Window.Closes(now)
			if !open {
				code = dast.ErrOutsideWindow
				continue
			}
			if closes.Before(until) {
				until = closes
			}
		}
		if until.After(g.Until) {
			g.Until = until
		}
	}
	if g.Until.IsZero() {
		return g, refuse(code)
	}
	return g, nil
}

type target struct {
	State
	ID, ProjectID, VersionID uuid.UUID
	Key                      string
	Origin                   dast.Origin
}

// load reads the target under lock. Whatever takes a permission away (a new
// version, a revoked approval, archiving) locks the target, and the kill switch
// updates the org, so either they see the scan that create adds or it sees them.
// While somebody stores a scan's results the project is locked, for as long as
// that takes, so a new scan waits for it before it holds the org: the kill
// switch would have to wait too, and it doesn't hold the target while it waits
// (see lock).
//
// A check locks nothing but the target. It is repeated every few seconds, so
// what isn't committed yet is seen by the next one, but it must never wait for
// the project.
func load(ctx context.Context, db DB, org, id uuid.UUID, create bool) (target, error) {
	t := target{ID: id}
	pause, share, approvals := `SELECT dast_paused FROM organization WHERE id = $1`, ` FOR SHARE OF t`, ``
	if create {
		pause, share, approvals = pause+` FOR SHARE`, ``, ` FOR SHARE`
		if err := lock(ctx, db, id); err != nil {
			return t, err
		}
	} else {
		// At once: any later statement may have to wait.
		if err := db.QueryRow(ctx, pause, org).Scan(&t.Paused); err != nil {
			return t, noRows(err)
		}
		if t.Paused {
			return t, refuse(dast.ErrPaused)
		}
	}
	var (
		baseURL string
		version int
	)
	err := db.QueryRow(ctx, `SELECT t.project_id, t.key, t.base_url, t.environment, t.current_version, t.verified_at IS NOT NULL,
			t.archived_at IS NOT NULL, p.archived_at IS NOT NULL
		FROM dast_target t JOIN project p ON p.id = t.project_id WHERE t.id = $1`+share, id).
		Scan(&t.ProjectID, &t.Key, &baseURL, (*string)(&t.Environment), &version, &t.Verified, &t.TargetArchived, &t.ProjectArchived)
	if err != nil {
		return t, noRows(err)
	}
	if create {
		if err := db.QueryRow(ctx, pause, org).Scan(&t.Paused); err != nil {
			return t, noRows(err)
		}
	}
	if t.Origin, err = dast.ParseBaseURL(baseURL); err != nil {
		return t, fmt.Errorf("target %s: base url: %w", id, err)
	}
	// A second statement: it sees what committed while the first one waited.
	err = db.QueryRow(ctx, `SELECT v.id, v.api_spec IS NOT NULL, coalesce(jsonb_typeof(v.config->'auth_check') = 'object', false),
			EXISTS (SELECT 1 FROM dast_credential c WHERE c.target_id = v.target_id)
		FROM dast_target_version v WHERE v.target_id = $1 AND v.version = $2`, id, version).
		Scan(&t.VersionID, &t.HasSpec, &t.HasAuthCheck, &t.HasCredentials)
	if err != nil {
		return t, err
	}
	rows, err := db.Query(ctx, `SELECT s.key FROM dast_scenario s
			JOIN dast_scenario_version v ON v.scenario_id = s.id AND v.version = s.current_version
		WHERE s.target_id = $1 AND s.enabled AND s.deleted_at IS NULL AND v.approved_at IS NOT NULL ORDER BY s.key`, id)
	if err != nil {
		return t, err
	}
	if t.Scenarios, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return t, err
	}
	rows, err = db.Query(ctx, `SELECT scan_window, expires_at FROM dast_approval WHERE version_id = $1 AND status = 'approved'`+approvals, t.VersionID)
	if err != nil {
		return t, err
	}
	t.Approvals, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Approval, error) {
		var (
			a   Approval
			raw []byte
		)
		if err := row.Scan(&raw, &a.ExpiresAt); err != nil {
			return a, err
		}
		if raw != nil {
			a.Window = &dast.Window{}
			return a, json.Unmarshal(raw, a.Window)
		}
		return a, nil
	})
	return t, err
}

// lock takes the target and then its project, the order everybody keeps, but
// waits for the project without the target: a revocation, a change of the target
// and the checks of its running scan need that one meanwhile. A savepoint gives
// back what was locked after it.
func lock(ctx context.Context, db DB, id uuid.UUID) error {
	exec := func(sql string) error { _, err := db.Exec(ctx, sql); return err }
	if err := exec(`SAVEPOINT dast_lock`); err != nil {
		return err
	}
	for {
		var one int
		err := db.QueryRow(ctx, `SELECT 1 FROM dast_target t JOIN project p ON p.id = t.project_id WHERE t.id = $1
			FOR UPDATE OF t FOR SHARE OF p NOWAIT`, id).Scan(&one)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "55P03" { // lock_not_available
			return noRows(err)
		}
		if err := exec(`ROLLBACK TO SAVEPOINT dast_lock`); err != nil {
			return err
		}
		if err := db.QueryRow(ctx, `SELECT 1 FROM project WHERE id = (SELECT project_id FROM dast_target WHERE id = $1) FOR SHARE`, id).Scan(&one); err != nil {
			return noRows(err)
		}
		if err := exec(`ROLLBACK TO SAVEPOINT dast_lock`); err != nil {
			return err
		}
	}
}

func noRows(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse(ErrNotFound)
	}
	return err
}

// Tools are the tools a scan runs: a retest only the issue's own, and nothing
// looks at the TLS of a target that has none.
func Tools(p dast.Profile, origin dast.Origin, retest string) []string {
	if retest != "" {
		return []string{retest}
	}
	return slices.DeleteFunc(slices.Clone(dast.ProfileTools(p)), func(t string) bool {
		return t == dast.ToolTLS && origin.Scheme != "https"
	})
}

// Create checks the target, its approval, window and the kill switch, and
// inserts the queued scan with its tools (the worker adds a scan_tool_run for
// each when it starts, as for other scans). The caller, in the same transaction,
// enqueues worker.RunDASTArgs and writes the audit entry. Permissions and rate
// limits are the caller's. After an error the transaction must be rolled back.
func Create(ctx context.Context, db DB, r Request) (uuid.UUID, error) {
	if !r.Profile.Valid() {
		return uuid.Nil, refuse(ErrEnvironment)
	}
	t, err := load(ctx, db, r.OrgID, r.TargetID, true)
	if err != nil {
		return uuid.Nil, err
	}
	retest, scenarios := "", r.ScenarioKeys
	if r.RetestIssueID != nil {
		// Only an issue of this very target: its rule runs against this origin.
		var rule string
		err := db.QueryRow(ctx, `SELECT tool, rule_id FROM issue WHERE id = $1 AND project_id = $2 AND target = $3`,
			*r.RetestIssueID, t.ProjectID, dast.TargetName(t.Key)).Scan(&retest, &rule)
		if err != nil {
			return uuid.Nil, noRows(err)
		}
		if (retest == dast.ToolScenario) != (r.Profile == dast.Scenario) {
			return uuid.Nil, refuse(ErrEnvironment)
		}
		if retest == dast.ToolScenario {
			scenarios = []string{strings.TrimPrefix(rule, dast.ScenarioRulePrefix)}
		}
	}
	if _, err := t.Decide(r.Profile, scenarios, r.Now); err != nil {
		return uuid.Nil, err
	}
	// A cancelled scan may still be cleaning up on the target. Its worker clears
	// the heartbeat when it is done; one that was only queued never had any.
	var running bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan WHERE dast_target_id = $1 AND kind = 'dast'
		AND (status IN ('queued', 'running') OR status = 'cancelled' AND heartbeat_at > now() - $2::interval))`, t.ID, HeartbeatStale).Scan(&running); err != nil {
		return uuid.Nil, err
	}
	if running {
		return uuid.Nil, refuse(ErrRunning)
	}
	id := ids.New()
	// There is no upload: the file columns stay NULL as for a pulled image, and
	// source_deleted_at is set so the retention sweep has nothing to look for.
	_, err = db.Exec(ctx, `INSERT INTO scan (id, org_id, project_id, created_by, via_token, status, queued_at, source_deleted_at,
			file_name, tools, kind, target, dast_target_id, dast_version_id, dast_profile, dast_retest_issue_id)
		VALUES ($1, $2, $3, $4, $5, 'queued', now(), now(), $6, $7, 'dast', $8, $9, $10, $11, $12)`,
		id, r.OrgID, t.ProjectID, r.UserID, r.TokenID, t.Key, Tools(r.Profile, t.Origin, retest), dast.TargetName(t.Key),
		t.ID, t.VersionID, string(r.Profile), r.RetestIssueID)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == "scan_dast_active" {
		return uuid.Nil, refuse(ErrRunning)
	}
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// Check repeats Create's checks for a scan that exists, except the running
// one: target not archived, verified, version still current, approval valid,
// window open, environment allows the profile, org not paused. Call it before
// locking the scan's row: whatever stops scans locks the target first and its
// scans after.
func Check(ctx context.Context, db DB, scanID uuid.UUID, now time.Time) (Grant, error) {
	var (
		org, targetID, versionID uuid.UUID
		profile                  dast.Profile
		scenarioRule             *string
	)
	err := db.QueryRow(ctx, `SELECT s.org_id, s.dast_target_id, s.dast_version_id, s.dast_profile, i.rule_id
		FROM scan s LEFT JOIN issue i ON i.id = s.dast_retest_issue_id AND i.tool = 'scenario'
		WHERE s.id = $1 AND s.kind = 'dast'`, scanID).Scan(&org, &targetID, &versionID, (*string)(&profile), &scenarioRule)
	if err != nil {
		return Grant{}, noRows(err)
	}
	t, err := load(ctx, db, org, targetID, false)
	if err != nil {
		return Grant{}, err
	}
	var keys []string
	if scenarioRule != nil {
		keys = []string{strings.TrimPrefix(*scenarioRule, dast.ScenarioRulePrefix)}
	}
	g, err := t.Decide(profile, keys, now)
	if err != nil {
		return Grant{}, err
	}
	// What was approved and started is not what the target is now.
	if t.VersionID != versionID {
		return Grant{}, refuse(dast.ErrNotApproved)
	}
	return g, nil
}
