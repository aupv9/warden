// Package launch creates dynamic scans: the one place that decides whether one
// may start, for the API, schedules and retests alike. The worker checks again
// right before traffic starts (Check).
package launch

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aupv9/warden/backend/internal/dast"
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

// Error is a refusal: Code is a dast.Err* code, "DAST_SCAN_RUNNING",
// "PROJECT_ARCHIVED" or "NOT_FOUND".
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

// Create checks the target, its approval, window and the kill switch, and
// inserts the queued scan with its tools. The caller, in the same transaction,
// enqueues worker.RunDASTArgs and writes the audit entry. Permissions and rate
// limits are the caller's.
func Create(ctx context.Context, db DB, r Request) (uuid.UUID, error) {
	return uuid.Nil, errors.New("launch: not implemented")
}

// Grant is what a scan may do now.
type Grant struct {
	// Until is when it has to stop: the window's or the approval's end; zero
	// when neither limits it.
	Until time.Time
}

// Check repeats Create's checks for a scan that exists, except the running
// one: target not archived, verified, version still current, approval valid,
// window open, environment allows the profile, org not paused.
func Check(ctx context.Context, db DB, scanID uuid.UUID, now time.Time) (Grant, error) {
	return Grant{}, errors.New("launch: not implemented")
}
