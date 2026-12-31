package worker

import (
	"github.com/google/uuid"
	"github.com/riverqueue/river"
)

// QueueDAST runs dynamic scans apart from the others: they take hours and
// would otherwise hold the slots of scans developers wait for.
const QueueDAST = "dast"

// RunDASTArgs is enqueued with the scan's row (dast/launch). An active scan
// changes data on the target, so it is never retried.
type RunDASTArgs struct {
	OrgID  uuid.UUID `json:"org_id"`
	ScanID uuid.UUID `json:"scan_id"`
	// ScenarioKeys limits profile scenario to these (launch.Request); empty is
	// every enabled scenario with an approved current version. A retest's are
	// its issue's (dast_retest_issue_id).
	ScenarioKeys []string `json:"scenario_keys,omitempty"`
}

func (RunDASTArgs) Kind() string { return "run_dast" }

func (RunDASTArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueDAST, MaxAttempts: 1}
}

// TestDASTCredentialArgs signs in with one credential and records the outcome
// on it (last_used_at, last_error).
type TestDASTCredentialArgs struct {
	OrgID        uuid.UUID `json:"org_id"`
	CredentialID uuid.UUID `json:"credential_id"`
}

func (TestDASTCredentialArgs) Kind() string { return "test_dast_credential" }

func (TestDASTCredentialArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueDAST, MaxAttempts: 1}
}
