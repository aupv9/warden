package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/session"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// credentialTestTime bounds one sign-in, the proxy's start included.
const credentialTestTime = 2 * time.Minute

type TestDASTCredentialWorker struct {
	river.WorkerDefaults[TestDASTCredentialArgs]
	Env *Env
}

func (TestDASTCredentialWorker) Timeout(*river.Job[TestDASTCredentialArgs]) time.Duration {
	return dastSetup + credentialTestTime
}

func (w TestDASTCredentialWorker) Work(ctx context.Context, job *river.Job[TestDASTCredentialArgs]) error {
	if w.Env == nil {
		return errNoEnv
	}
	return w.Env.TestDASTCredential(ctx, job.Args)
}

// TestDASTCredential signs in with one credential through a proxy of its own
// and no scanner, and records the outcome on it. A sign-in is traffic too: it
// needs a verified target and the kill switch off. It needs no approval, though
// its path and fields are what a manager of the target chose: the service keeps
// it out of exclude_paths, and limits and audits the tests.
func (e *Env) TestDASTCredential(ctx context.Context, args TestDASTCredentialArgs) error {
	d := &e.DAST
	log := e.Log.With("credential_id", args.CredentialID, "org_id", args.OrgID)
	if e.dastStopping() {
		return river.JobSnooze(30 * time.Second)
	}
	if !d.Enabled || d.Egress == nil {
		log.Warn("credential not tested: dynamic scans are off on this worker")
		return nil
	}
	r := &dastRun{e: e, org: args.OrgID, scan: uuid.New(), log: log}
	r.row.Profile = dast.Passive
	var cred dastCredential
	allowed := false
	err := r.tx(ctx, func(db DB) error {
		if err := db.QueryRow(ctx, `SELECT c.id, c.actor, c.is_default, c.kind, c.config, c.secret_enc, c.key_id, c.updated_at,
			t.id, t.base_url, t.verification_token, v.config,
			t.archived_at IS NULL AND t.verified_at IS NOT NULL AND NOT (SELECT dast_paused FROM organization WHERE id = c.org_id)
			FROM dast_credential c JOIN dast_target t ON t.id = c.target_id
			JOIN dast_target_version v ON v.target_id = t.id AND v.version = t.current_version
			WHERE c.id = $1`, args.CredentialID).Scan(&cred.ID, &cred.Actor, &cred.Default, &cred.Kind, &cred.Config, &cred.Sealed, &cred.KeyID,
			&cred.UpdatedAt, &r.row.TargetID, &r.row.BaseURL, &r.row.Token, &r.row.Config, &allowed); err != nil {
			return err
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return river.JobCancel(fmt.Errorf("credential %s not found", args.CredentialID))
	}
	if err != nil {
		return err
	}
	if !allowed {
		log.Warn("credential not tested: the target isn't verified or dynamic scans are paused")
		return nil
	}
	if err := r.parse(nil); err != nil {
		return river.JobCancel(err)
	}
	code := e.signIn(ctx, r, cred)
	if code == dast.ErrInterrupted {
		return nil // says nothing about the credential
	}
	lastError := ""
	if code != "" {
		if lastError = credentialErrors[code]; lastError == "" {
			lastError = "blocked"
		}
		log.Info("credential test failed", "code", code)
	}
	e.credentialUsed(args.OrgID, cred, lastError, log)
	return nil
}

// signIn returns "" or a dast.Err* code.
func (e *Env) signIn(ctx context.Context, r *dastRun, cred dastCredential) string {
	d := &e.DAST
	ctx, cancel := context.WithTimeout(ctx, dastSetup)
	defer cancel()
	go func() {
		defer cancel()
		e.awaitPause(ctx, r.org)
	}()
	interrupted := func(code string) string {
		if errors.Is(ctx.Err(), context.Canceled) {
			return dast.ErrInterrupted
		}
		return code
	}
	address := d.Address
	if d.Own != nil {
		own, err := d.Own(ctx)
		if err != nil {
			r.log.Warn("credential not tested", "err", err)
			return dast.ErrInterrupted
		}
		address.Deny = slices.Concat(address.Deny, own.Deny)
	}
	policy := dast.EgressPolicy{ScanID: r.scan.String(), Origin: r.origin, Scope: r.config.Scope(dast.Passive), Address: address,
		InsecureTLS: r.config.AllowInvalidTLS, Resolvers: d.Resolvers, MaxRPS: r.config.MaxRPS, MaxConnections: r.config.MaxConnections,
		MaxRequests: min(r.config.MaxRequests, 100), Clients: []dast.EgressClient{}, AuthCheck: r.config.AuthCheck}
	res := d.Verify(ctx, policy.Address, policy.Resolvers, r.origin, r.row.Token, r.config.AllowInvalidTLS)
	if code := verifyCode(res); code != "" {
		return interrupted(code)
	}
	actor, err := d.actor(r.org, cred)
	if err != nil {
		r.log.Warn("credential can't be opened", "key_id", cred.KeyID, "err", err)
		return dast.ErrAuthFailed
	}
	policy.Actors = []dast.EgressActor{actor}
	policy.Deadline = time.Now().Add(credentialTestTime).UTC()
	proc, err := d.Egress.StartEgress(ctx, sandbox.EgressSpec{ScanID: r.scan.String(), Image: d.Images["egress"], Runtime: e.Runtime,
		Network: d.Network, Timeout: credentialTestTime + time.Minute})
	if err != nil {
		r.log.Warn("credential not tested: no egress proxy", "err", err)
		return dast.ErrInterrupted
	}
	defer func() {
		if err := proc.Close(); err != nil {
			r.log.Error("egress proxy not removed", "err", err)
		}
	}()
	defer context.AfterFunc(ctx, func() { _ = proc.Close() })()
	policy.Address = denyScanNetwork(policy.Address, proc.Ref())
	sess, err := d.Start(ctx, proc, policy)
	if err != nil {
		var se *session.Error
		if errors.As(err, &se) && se.Code != dast.ErrEgress {
			return interrupted(se.Code)
		}
		r.log.Warn("credential not tested", "err", err)
		return dast.ErrInterrupted
	}
	defer sess.Kill()
	if sess.Auth()[cred.Actor] != dast.AuthOK {
		return interrupted(dast.ErrAuthFailed)
	}
	return ""
}

// awaitPause returns when the org's kill switch is on or the worker stops.
func (e *Env) awaitPause(ctx context.Context, org uuid.UUID) {
	tick := time.NewTicker(dastPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.dastStop.done():
			return
		case <-tick.C:
		}
		paused := false
		if err := e.Tx(ctx, org, func(db DB) error {
			return db.QueryRow(ctx, `SELECT dast_paused FROM organization WHERE id = $1`, org).Scan(&paused)
		}); err == nil && paused {
			return
		}
	}
}
