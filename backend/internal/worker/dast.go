package worker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/dast/session"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/metrics"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/zipcheck"
)

// RunDAST runs one dynamic scan. Unlike the other kinds it acts on a system
// that isn't Warden's, so the order is: ask every permission again, start the
// egress proxy, run the tools one after another, stop the proxy, and only then
// look at what came back. Traffic can be ended at any moment (dast_watch.go).
// A scan that began is never run again: it changed data on the target.

const (
	// dastSetup bounds everything before the first tool: verification, the
	// proxy's start and signing in.
	dastSetup = 5 * time.Minute
	// dastFinish bounds everything after the last request: the report,
	// parsing, screening (Gitleaks, 5 minutes at most) and the database.
	dastFinish = 20 * time.Minute
	// toolGrace is what a tool gets past its share, or past the end of
	// traffic, to write its report.
	toolGrace = 2 * time.Minute
	// sessionStop bounds the proxy's last report.
	sessionStop = 30 * time.Second
	// parseTime bounds reading one tool's report, which takes seconds. The
	// target shaped it, and the worker has other scans to run.
	parseTime = 5 * time.Minute
)

// Tests shorten it.
var haltGrace = 90 * time.Second

// DASTTimeout is run_dast's: dast.max_minutes and what surrounds it.
func DASTTimeout(maxMinutes int) time.Duration {
	return time.Duration(maxMinutes)*time.Minute + dastSetup + toolGrace + dastFinish
}

type DASTWorker struct {
	river.WorkerDefaults[RunDASTArgs]
	Env        *Env
	MaxRuntime time.Duration
}

func (w *DASTWorker) Timeout(*river.Job[RunDASTArgs]) time.Duration { return w.MaxRuntime }

func (w *DASTWorker) Work(ctx context.Context, job *river.Job[RunDASTArgs]) error {
	if w.Env == nil {
		return errNoEnv
	}
	defer kickDispatch(ctx)
	return w.Env.RunDAST(ctx, job.Args)
}

type dastCredential struct {
	ID        uuid.UUID
	Actor     string
	Default   bool
	Kind      string
	Config    []byte
	Sealed    []byte
	KeyID     string
	UpdatedAt time.Time
}

// dastRow is what a scan runs with.
type dastRow struct {
	ProjectID, TargetID uuid.UUID
	Target              string // scan.target
	Tools               []string
	Profile             dast.Profile
	RetestIssue         *uuid.UUID
	BaseURL, Token      string
	Config, Spec        []byte
	Credentials         []dastCredential
	Scenarios           []dastScenarioRow
	Retest              *engine.Retest
	RetestTool          string
	RetestPrint         string // the issue's fingerprint
	RetestSiteWide      bool
	OrgRules            scanOrgRules
}

type dastScenarioRow struct {
	Key               string
	Version           int
	Enabled, Approved bool
	Body              []byte
}

// dastRun is one scan while it runs.
type dastRun struct {
	e         *Env
	org, scan uuid.UUID
	row       dastRow
	log       *slog.Logger
	started   time.Time
	origin    dast.Origin
	config    dast.Config
	spec      *apispec.API
	scenarios []engine.Scenario
	outcomes  []dast.ScenarioOutcome // of scenarios that can't run
	// actorsOf and requestsOf tell of each scenario that runs what its result
	// depends on.
	actorsOf   map[string][]string
	requestsOf map[string][]scenario.Request
	warnings   []string
	guard      *dastGuard
}

// dastFailure ends a scan as failed.
type dastFailure struct {
	code string
	err  error // for the log
}

func (f *dastFailure) Error() string { return fmt.Sprintf("%s: %v", f.code, f.err) }

func failDAST(code string, err error) error { return &dastFailure{code, err} }

var dastCode = regexp.MustCompile(`^[A-Z][A-Z_]{0,63}$`)

// RunDAST returns an error only to snooze a job that hasn't begun; every other
// outcome is written to the scan.
func (e *Env) RunDAST(ctx context.Context, args RunDASTArgs) error {
	if e.dastStopping() {
		return river.JobSnooze(30 * time.Second) // for a worker that stays
	}
	r := &dastRun{e: e, org: args.OrgID, scan: args.ScanID, started: time.Now(), actorsOf: map[string][]string{}, requestsOf: map[string][]scenario.Request{},
		log: e.Log.With("scan_id", args.ScanID, "org_id", args.OrgID, "kind", dast.Kind)}
	status, err := r.claim(ctx)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return river.JobCancel(fmt.Errorf("dynamic scan %s not found", args.ScanID))
	case err != nil:
		// Nothing was sent to the target yet, and a job has one attempt only.
		r.log.Warn("dynamic scan not loaded; trying again", "err", err)
		return river.JobSnooze(30 * time.Second)
	}
	switch orchestrator.ScanStatus(status) {
	case orchestrator.Queued: // claimed
	case orchestrator.Running:
		// Another job of this scan began it and is gone.
		return r.finishFailed(ctx, dast.ErrInterrupted, nil)
	case orchestrator.Cancelled:
		return r.finishCancelled(ctx, nil)
	default:
		return nil
	}

	r.guard = newDASTGuard(ctx, e, r.org, r.scan, r.log)
	defer r.guard.close()
	go r.guard.watch()

	out, err := r.traffic(args.ScenarioKeys)
	fin, cancel := context.WithTimeout(context.WithoutCancel(ctx), dastFinish)
	defer cancel()
	defer r.cleanScratch()
	if err == nil {
		err = r.store(fin, out)
	}
	return r.settle(fin, out, err)
}

// settle writes the final status of a scan that didn't store results.
func (r *dastRun) settle(ctx context.Context, out *dastTraffic, err error) error {
	if err == nil {
		return nil
	}
	if stop := r.guard.stopped(); stop != nil && !errors.Is(err, errDASTStored) {
		if stop.cancelled {
			return r.finishCancelled(ctx, r.remains(ctx, out))
		}
		err = failDAST(stop.code, stop)
	}
	if errors.Is(err, results.ErrScanNotRunning) || errors.Is(err, errDASTCancelled) {
		return r.finishCancelled(ctx, nil)
	}
	code := CodeInternal
	var f *dastFailure
	if errors.As(err, &f) && dastCode.MatchString(f.code) {
		code = f.code
	}
	r.log.Warn("dynamic scan failed", "code", code, "err", err)
	if code == dast.ErrTargetTLS && out != nil && r.wantsTLS() {
		switch stored, err := r.storeTLS(ctx, out); {
		case stored:
			return nil
		case errors.Is(err, results.ErrScanNotRunning) || errors.Is(err, errDASTCancelled):
			return r.finishCancelled(ctx, nil)
		case err != nil:
			r.log.Warn("the target's TLS findings aren't stored", "err", err)
		}
	}
	sum := r.remains(ctx, out)
	if sum == nil && out != nil && out.session {
		s := out.summary(r)
		s.Warnings, s.Scenarios = nil, nil // unscreened
		sum = &s
	}
	return r.finishFailed(ctx, code, sum)
}

var (
	errDASTCancelled = errors.New("cancelled")
	// errDASTStored marks errors after traffic, which a late stop didn't cause.
	errDASTStored = errors.New("results not stored")
)

func (r *dastRun) tx(ctx context.Context, fn func(DB) error) error { return r.e.Tx(ctx, r.org, fn) }

// claim loads the scan and marks a queued one running. The status returned is
// the one it had.
func (r *dastRun) claim(ctx context.Context) (status string, err error) {
	err = r.tx(ctx, func(db DB) error {
		w := &r.row
		var profile string
		if err := db.QueryRow(ctx, `SELECT s.status, s.project_id, s.target, s.tools, s.dast_profile, s.dast_retest_issue_id,
			t.id, t.base_url, t.verification_token, v.config, v.api_spec
			FROM scan s JOIN dast_target t ON t.id = s.dast_target_id JOIN dast_target_version v ON v.id = s.dast_version_id
			WHERE s.id = $1 AND s.kind = 'dast' FOR UPDATE OF s`, r.scan).Scan(&status, &w.ProjectID, &w.Target, &w.Tools, &profile, &w.RetestIssue,
			&w.TargetID, &w.BaseURL, &w.Token, &w.Config, &w.Spec); err != nil {
			return err
		}
		w.Profile = dast.Profile(profile)
		if status != string(orchestrator.Queued) {
			return nil
		}
		rows, err := db.Query(ctx, `SELECT id, actor, is_default, kind, config, secret_enc, key_id, updated_at FROM dast_credential
			WHERE target_id = $1 ORDER BY actor`, w.TargetID)
		if err != nil {
			return err
		}
		if w.Credentials, err = pgx.CollectRows(rows, pgx.RowToStructByPos[dastCredential]); err != nil {
			return err
		}
		if w.Profile == dast.Scenario {
			rows, err := db.Query(ctx, `SELECT s.key, s.current_version, s.enabled, v.approved_by IS NOT NULL, v.body::bytea
				FROM dast_scenario s JOIN dast_scenario_version v ON v.scenario_id = s.id AND v.version = s.current_version
				WHERE s.target_id = $1 AND s.deleted_at IS NULL ORDER BY s.key`, w.TargetID)
			if err != nil {
				return err
			}
			if w.Scenarios, err = pgx.CollectRows(rows, pgx.RowToStructByPos[dastScenarioRow]); err != nil {
				return err
			}
		}
		if w.RetestIssue != nil {
			w.Retest = &engine.Retest{}
			if err := db.QueryRow(ctx, `SELECT tool, rule_id, http_method, http_path, coalesce(http_param, ''), fingerprint, http_url_count IS NOT NULL FROM issue
				WHERE id = $1 AND project_id = $2 AND target = $3 AND http_method IS NOT NULL`, *w.RetestIssue, w.ProjectID, w.Target).
				Scan(&w.RetestTool, &w.Retest.RuleID, &w.Retest.Method, &w.Retest.Path, &w.Retest.Param, &w.RetestPrint, &w.RetestSiteWide); err != nil {
				return fmt.Errorf("retested issue: %w", err)
			}
		}
		if w.OrgRules, err = loadOrgRules(ctx, db, r.org, w.ProjectID, []string{"gitleaks"}, r.log); err != nil {
			return err
		}
		_, err = db.Exec(ctx, `UPDATE scan SET status = 'running', started_at = coalesce(started_at, now()), heartbeat_at = now() WHERE id = $1`, r.scan)
		return err
	})
	return status, err
}

// dastTraffic is what the time on the network produced.
type dastTraffic struct {
	session bool // a session existed: the report means something
	report  dast.EgressReport
	cut     string
	actors  []string // used
	runs    []sandbox.ToolRun
	outputs map[string]engine.Output
	// asked are the scenarios the runner was given.
	asked []engine.Scenario
}

// traffic does everything that talks to the target. When it returns, the proxy
// and every tool's container are gone.
func (r *dastRun) traffic(scenarioKeys []string) (*dastTraffic, error) {
	ctx := r.guard.ctx
	defer r.guard.trafficOver()
	d := &r.e.DAST
	if !d.Enabled {
		return nil, failDAST(dast.ErrDisabled, errors.New("dast.enabled is off on this worker"))
	}
	if err := r.parse(scenarioKeys); err != nil {
		return nil, err
	}
	setup, cancel := context.WithTimeout(ctx, dastSetup)
	defer cancel()
	policy, err := r.policy(setup)
	if err != nil {
		return nil, err
	}
	if err := r.verify(setup, policy); err != nil {
		return nil, err
	}
	image := d.Images["egress"]
	if image == "" || d.Egress == nil {
		return nil, failDAST(dast.ErrEgress, errors.New("no egress proxy image or backend"))
	}
	proc, err := d.Egress.StartEgress(setup, sandbox.EgressSpec{ScanID: r.scan.String(), Image: image, Runtime: r.e.Runtime,
		Network: d.Network, Timeout: time.Until(policy.Deadline) + dastSetup + toolGrace})
	if err != nil {
		return nil, failDAST(dast.ErrEgress, fmt.Errorf("start the egress proxy: %w", err))
	}
	defer func() {
		if err := proc.Close(); err != nil {
			r.log.Error("egress proxy not removed", "err", err)
		}
	}()
	// The kill switch works from here on, also while the proxy signs in.
	unhook := context.AfterFunc(ctx, func() { _ = proc.Close() })
	defer unhook()

	policy.Address = denyScanNetwork(policy.Address, proc.Ref())
	opened := time.Now()
	sess, err := d.Start(setup, proc, policy)
	if err != nil {
		var se *session.Error
		if errors.As(err, &se) {
			r.credentialError(se.Code, policy.Actors)
			metrics.DASTHalted(se.Code)
			if se.TLS != nil {
				return &dastTraffic{report: dast.EgressReport{TLS: se.TLS}, outputs: map[string]engine.Output{}}, failDAST(se.Code, err)
			}
			return nil, failDAST(se.Code, err)
		}
		return nil, failDAST(dast.ErrEgress, err)
	}
	unkill := context.AfterFunc(ctx, sess.Kill)
	defer unkill()

	out := &dastTraffic{session: true, outputs: map[string]engine.Output{}}
	for _, a := range policy.Actors {
		out.actors = append(out.actors, a.Name)
	}
	if err := r.signedIn(sess, out.actors); err != nil {
		sess.Kill()
		r.credentialStates(sess.Auth(), out.actors)
		return nil, err
	}
	r.runTools(sess, proc.Ref(), policy, out)
	if ctx.Err() == nil {
		stopCtx, cancel := context.WithTimeout(ctx, sessionStop)
		out.report = sess.Stop(stopCtx)
		cancel()
	}
	if ctx.Err() != nil {
		out.session = false // killed: whatever the report says is incomplete
		if s := r.guard.stopped(); s != nil {
			metrics.DASTHalted(s.code)
		}
		return out, r.guard.stopped()
	}
	metrics.DASTTraffic(out.report.Requests, out.report.Blocked, time.Since(opened).Seconds())
	r.credentialStates(out.report.Auth, out.actors)
	if s := r.guard.stopped(); s != nil { // wound down
		metrics.DASTHalted(s.code)
		return out, s
	}
	return out, r.judge(out, policy)
}

// judge decides whether the traffic was a scan at all, and why it was cut.
func (r *dastRun) judge(out *dastTraffic, policy dast.EgressPolicy) error {
	switch h := out.report.Halted; h {
	case "":
	case dast.CutRequests, dast.CutTime, dast.CutWindow, dast.CutTargetErrors, dast.CutAuthLost:
		out.cut = h
	default:
		metrics.DASTHalted(h)
		if !dastCode.MatchString(h) {
			h = dast.ErrEgress
		}
		return failDAST(h, errors.New("the egress proxy stopped the scan"))
	}
	if (out.cut == "" || out.cut == dast.CutTime) && r.guard.softCut() {
		out.cut = dast.CutWindow
	}
	// The proxy only knows its deadline, not whose it was.
	if out.cut == dast.CutTime && r.guard.windowEnds(policy.Deadline) {
		out.cut = dast.CutWindow
	}
	if out.cut != "" {
		metrics.DASTHalted(out.cut)
	}
	// The retest of a TLS issue runs no tool: the proxy's handshake is the test.
	ran := len(r.tools()) == 0 && r.wantsTLS() && out.report.TLS != nil
	for _, run := range out.runs {
		ran = ran || run.Status == sandbox.Succeeded
	}
	if !ran {
		switch out.cut {
		case dast.CutTime:
			return failDAST(CodeTimeout, errors.New("no tool finished"))
		case dast.CutWindow:
			return failDAST(dast.ErrOutsideWindow, errors.New("the window closed before a tool finished"))
		}
		return failDAST("ALL_SCANNERS_FAILED", errors.New("no tool finished"))
	}
	return nil
}

// parse reads the stored configuration and picks the scenarios.
func (r *dastRun) parse(keys []string) error {
	var err error
	if r.origin, err = dast.ParseBaseURL(r.row.BaseURL); err != nil {
		return failDAST(CodeInternal, fmt.Errorf("target's base URL: %w", err))
	}
	if err := json.Unmarshal(r.row.Config, &r.config); err != nil {
		return failDAST(CodeInternal, fmt.Errorf("target's configuration: %w", err))
	}
	c, caps := &r.config, r.e.DAST.Caps
	c.MaxRPS, c.MaxConnections = min(c.MaxRPS, caps.RPS), min(c.MaxConnections, caps.Connections)
	c.MaxRequests, c.MaxMinutes = min(c.MaxRequests, caps.Requests), min(c.MaxMinutes, caps.Minutes)
	if c.MaxRPS < 1 || c.MaxConnections < 1 || c.MaxRequests < 1 || c.MaxMinutes < 1 || len(c.IncludePaths) == 0 {
		return failDAST(CodeInternal, errors.New("target's configuration has no limits"))
	}
	if r.row.Profile == dast.Scenario || r.row.Retest != nil {
		c.MinEndpoints = 0 // these never set out to cover the site
	}
	if len(r.row.Spec) > 0 && string(r.row.Spec) != "null" {
		r.spec = &apispec.API{}
		if err := json.Unmarshal(r.row.Spec, r.spec); err != nil {
			return failDAST(CodeInternal, fmt.Errorf("target's API description: %w", err))
		}
	}
	if r.row.Profile == dast.Scenario {
		return r.pickScenarios(keys)
	}
	return nil
}

func inconclusive(key string, version int, reason string) dast.ScenarioOutcome {
	return dast.ScenarioOutcome{Key: key, Version: version, Result: dast.Inconclusive, Reason: &reason,
		Asserts: []dast.AssertOutcome{}, Leftover: []string{}}
}

// pickScenarios: the ones asked for, or every enabled one with an approved
// current version. One that was asked for and can't run is inconclusive, so
// the gate doesn't read its absence as a pass.
func (r *dastRun) pickScenarios(keys []string) error {
	if r.row.Retest != nil {
		keys = []string{strings.TrimPrefix(r.row.Retest.RuleID, dast.ScenarioRulePrefix)}
	}
	have := map[string]bool{}
	waiting := 0
	for _, s := range r.row.Scenarios {
		have[s.Key] = true
		if len(keys) > 0 && !slices.Contains(keys, s.Key) {
			continue
		}
		skip := func(why string) { r.outcomes = append(r.outcomes, inconclusive(s.Key, s.Version, why)) }
		switch {
		case len(keys) == 0 && !s.Enabled:
			continue
		case len(keys) == 0 && !s.Approved:
			waiting++
			continue
		case !s.Enabled:
			skip("the scenario is turned off")
			continue
		case !s.Approved:
			skip("its current version isn't approved")
			continue
		}
		// Parsed again: one a stricter Warden refuses must not run.
		info, problems := r.e.DAST.ParseScenario(s.Body)
		if len(problems) > 0 || info.Key != s.Key {
			skip("the scenario is no longer valid")
			continue
		}
		missing := ""
		for _, a := range info.Actors {
			if !slices.ContainsFunc(r.row.Credentials, func(c dastCredential) bool { return c.Actor == a }) {
				missing = a
			}
		}
		if missing != "" {
			skip("no credential for actor " + missing)
			continue
		}
		r.scenarios = append(r.scenarios, engine.Scenario{Key: s.Key, Version: s.Version, Body: s.Body})
		r.actorsOf[s.Key], r.requestsOf[s.Key] = info.Actors, info.Requests
	}
	for _, k := range keys {
		if !have[k] {
			r.outcomes = append(r.outcomes, inconclusive(k, 0, "the scenario doesn't exist"))
		}
	}
	if waiting > 0 {
		r.warnings = append(r.warnings, fmt.Sprintf("%d scenarios wait for approval and weren't run", waiting))
	}
	if len(r.scenarios) == 0 {
		return failDAST(dast.ErrNotApproved, errors.New("no approved scenario to run"))
	}
	return nil
}

// tools are the ones to run, in order: Nuclei before ZAP, which fills any time
// it gets. TLS isn't run; it is read off the proxy's report.
func (r *dastRun) tools() []string {
	var out []string
	for _, t := range []string{dast.ToolNuclei, dast.ToolZAP, dast.ToolScenario} {
		if slices.Contains(r.row.Tools, t) && (r.row.Retest == nil || r.row.RetestTool == t) {
			out = append(out, t)
		}
	}
	return out
}

func (r *dastRun) wantsTLS() bool {
	return slices.Contains(r.row.Tools, dast.ToolTLS) && (r.row.Retest == nil || r.row.RetestTool == dast.ToolTLS)
}

func newProxyToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.RawURLEncoding.EncodeToString(b)
}

// policy asks for permission and builds everything the proxy enforces.
func (r *dastRun) policy(ctx context.Context) (dast.EgressPolicy, error) {
	d := &r.e.DAST
	until, err := r.guard.permission(ctx)
	if err != nil {
		return dast.EgressPolicy{}, err
	}
	address := dast.AddressPolicy{AllowPrivate: d.Address.AllowPrivate, Deny: slices.Clone(d.Address.Deny)}
	if d.Own != nil {
		own, err := d.Own(ctx)
		if err != nil {
			return dast.EgressPolicy{}, failDAST(dast.ErrEgress, err)
		}
		address.Deny = append(address.Deny, own.Deny...)
	}
	deadline := time.Now().Add(time.Duration(r.config.MaxMinutes) * time.Minute)
	if !until.IsZero() && until.Before(deadline) {
		deadline = until
	}
	p := dast.EgressPolicy{ScanID: r.scan.String(), Origin: r.origin, Scope: r.config.Scope(r.row.Profile), Address: address,
		InsecureTLS: r.config.AllowInvalidTLS, Resolvers: d.Resolvers, MaxRPS: r.config.MaxRPS, MaxConnections: r.config.MaxConnections,
		MaxRequests: r.config.MaxRequests, Deadline: deadline.UTC(), Clients: []dast.EgressClient{}, Actors: []dast.EgressActor{},
		Templates: r.spec.Templates()}
	var actors []string
	for _, t := range r.tools() {
		c := dast.EgressClient{Name: t, Token: newProxyToken()}
		if t == dast.ToolScenario {
			c.AnyActor = true
			for _, as := range r.actorsOf {
				actors = append(actors, as...)
			}
		} else {
			for _, cred := range r.row.Credentials {
				if cred.Default {
					c.Actor = cred.Actor
					actors = append(actors, cred.Actor)
				}
			}
		}
		p.Clients = append(p.Clients, c)
	}
	// Only the actors this scan uses sign in.
	for _, c := range r.row.Credentials {
		if !slices.Contains(actors, c.Actor) {
			continue
		}
		a, err := d.actor(r.org, c)
		if err != nil {
			return dast.EgressPolicy{}, failDAST(dast.ErrAuthFailed, fmt.Errorf("credential %s (key %q): %w", c.ID, c.KeyID, err))
		}
		p.Actors = append(p.Actors, a)
	}
	if len(p.Actors) > 0 {
		p.AuthCheck = r.config.AuthCheck
	}
	return p, nil
}

// denyScanNetwork: only the scanner is there, and it isn't the target.
func denyScanNetwork(a dast.AddressPolicy, ref sandbox.EgressRef) dast.AddressPolicy {
	if ref.Subnet.IsValid() {
		a.Deny = append(slices.Clone(a.Deny), ref.Subnet)
	}
	return a
}

// actor opens a credential for the proxy, the only one that ever gets it.
func (s *DASTSettings) actor(org uuid.UUID, c dastCredential) (dast.EgressActor, error) {
	a := dast.EgressActor{Name: c.Actor, Kind: c.Kind}
	if err := json.Unmarshal(c.Config, &a.Config); err != nil {
		return a, errors.New("invalid configuration")
	}
	var err error
	a.Secret, err = dast.OpenCredential(s.Keys, org, c.ID, c.KeyID, c.Sealed)
	return a, err
}

// verify asks the target's host again, right before traffic: a name may have
// changed hands since it was verified.
func (r *dastRun) verify(ctx context.Context, p dast.EgressPolicy) error {
	res := r.e.DAST.Verify(ctx, p.Address, p.Resolvers, r.origin, r.row.Token, r.config.AllowInvalidTLS)
	if ctx.Err() != nil {
		return failDAST(dast.ErrUnreachable, ctx.Err())
	}
	code := verifyCode(res)
	if err := r.e.recordVerify(ctx, r.org, r.row.TargetID, res); err != nil {
		r.log.Warn("verification result not recorded", "err", err)
	}
	if code != "" {
		return failDAST(code, errors.New("verification: "+res.Error))
	}
	return nil
}

func verifyCode(res verify.Result) string {
	switch {
	case res.Method != "" && res.Error == "":
		return ""
	case res.Error == verify.Unreachable:
		return dast.ErrUnreachable
	case res.Error == verify.Blocked:
		return dast.ErrTargetBlocked
	}
	return dast.ErrNotVerified
}

// recordVerify shows the last check on the target. It doesn't take the
// verification away: every scan asks again anyway, and a resolver's hiccup
// shouldn't make people verify a target anew.
func (e *Env) recordVerify(ctx context.Context, org, target uuid.UUID, res verify.Result) error {
	var bad *string
	switch res.Error {
	case verify.NotFound, verify.Mismatch, verify.Unreachable, verify.Blocked:
		bad = &res.Error
	}
	return e.Tx(ctx, org, func(db DB) error {
		_, err := db.Exec(ctx, `UPDATE dast_target SET verify_checked_at = now(), verify_error = $2 WHERE id = $1`, target, bad)
		return err
	})
}

// signedIn: a scan as a signed-out user would look clean for the wrong
// reason. Scenarios can do with some of their actors.
func (r *dastRun) signedIn(sess DASTSession, actors []string) error {
	states := sess.Auth()
	ok := 0
	for _, a := range actors {
		if states[a] == dast.AuthOK {
			ok++
		}
	}
	if len(actors) == 0 || ok == len(actors) || r.row.Profile == dast.Scenario && ok > 0 {
		return nil
	}
	metrics.DASTHalted(dast.ErrAuthFailed)
	return failDAST(dast.ErrAuthFailed, errors.New("the target didn't accept the credential"))
}

// credentialStates records on each credential whether it worked, unless it was
// changed meanwhile.
func (r *dastRun) credentialStates(states map[string]dast.AuthState, used []string) {
	bad := map[dast.AuthState]string{dast.AuthFailed: "auth_failed", dast.AuthLost: "auth_lost"}
	for _, c := range r.row.Credentials {
		st, known := states[c.Actor]
		if !known || !slices.Contains(used, c.Actor) {
			continue
		}
		r.e.credentialUsed(r.org, c, bad[st], r.log)
	}
}

// credentialError: an error of the whole session is a credential's only if
// there is just one.
func (r *dastRun) credentialError(code string, actors []dast.EgressActor) {
	if len(actors) != 1 || credentialErrors[code] == "" {
		return
	}
	for _, c := range r.row.Credentials {
		if c.Actor == actors[0].Name {
			r.e.credentialUsed(r.org, c, credentialErrors[code], r.log)
		}
	}
}

// credentialErrors are dast_credential.last_error by session error.
var credentialErrors = map[string]string{
	dast.ErrAuthFailed: "auth_failed", dast.ErrUnreachable: "unreachable", dast.ErrTargetTLS: "unreachable", dast.ErrTargetBlocked: "blocked",
}

func (e *Env) credentialUsed(org uuid.UUID, c dastCredential, lastError string, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var bad *string
	if lastError != "" {
		bad = &lastError
	}
	if err := e.Tx(ctx, org, func(db DB) error {
		_, err := db.Exec(ctx, `UPDATE dast_credential SET last_used_at = now(), last_error = $2 WHERE id = $1 AND updated_at = $3`, c.ID, bad, c.UpdatedAt)
		return err
	}); err != nil {
		log.Warn("credential state not recorded", "credential_id", c.ID, "err", err)
	}
}

// runTools runs the tools in turn until one is told to stop.
func (r *dastRun) runTools(sess DASTSession, ref sandbox.EgressRef, p dast.EgressPolicy, out *dastTraffic) {
	tools := r.tools()
	for i, name := range tools {
		if r.guard.soft.Err() != nil || isClosed(sess.Halted()) {
			return // the rest are recorded as skipped
		}
		left := time.Until(p.Deadline)
		if left < 30*time.Second && i > 0 {
			out.cut = dast.CutTime
			return
		}
		share := left
		if rest := len(tools) - i; rest > 1 {
			share = left / 3
		}
		in := engine.Input{ScanID: r.scan.String(), Profile: r.row.Profile, Origin: r.origin, Config: r.config, Spec: r.spec,
			ProxyAddr: ref.Addr, ProxyToken: p.Clients[i].Token, CAPEM: sess.CA(), Minutes: max(1, int(share/time.Minute)), Retest: r.row.Retest}
		if name == dast.ToolScenario {
			in.Scenarios, out.asked = r.scenarios, r.scenarios
		}
		run, output, late := r.runTool(sess, ref, r.e.DAST.Engines[name], name, in, share, p.Deadline)
		out.runs = append(out.runs, run)
		if late {
			out.cut = dast.CutTime
		}
		if run.Status == sandbox.Succeeded {
			out.outputs[name] = output
		}
		// A tool that used up its share was stopped, not done. ZAP and Nuclei
		// stop themselves a little earlier, and their exit code hides it.
		if output.Cut || time.Duration(run.DurationMS)*time.Millisecond >= share {
			out.cut = dast.CutTime
		}
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (r *dastRun) setTool(run sandbox.ToolRun) {
	version, digest := imageInfo(r.e.DAST.image(run.Tool))
	var dur *int64
	if run.Status != sandbox.Running {
		dur = &run.DurationMS
		metrics.ToolRun(run.Tool, string(run.Status))
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.guard.ctx), 10*time.Second)
	defer cancel()
	if err := r.tx(ctx, func(db DB) error {
		_, err := db.Exec(ctx, upsertToolRun, ids.New(), r.org, r.scan, run.Tool, version, digest, string(run.Status), dur, toolError(run))
		return err
	}); err != nil {
		r.log.Warn("tool status not recorded", "tool", run.Tool, "err", err)
	}
}

// runTool runs one tool and reads its report. Each has a directory of its own:
// it holds the tool's proxy token, which another tool must not see. late: it
// was stopped before the proxy's deadline, to clean up.
func (r *dastRun) runTool(sess DASTSession, ref sandbox.EgressRef, t engine.Tool, name string, in engine.Input, share time.Duration, deadline time.Time) (_ sandbox.ToolRun, _ engine.Output, late bool) {
	failed := func(why string, err error) (sandbox.ToolRun, engine.Output, bool) {
		r.log.Warn("dynamic scan tool didn't run", "tool", name, "why", why, "err", err)
		run := sandbox.ToolRun{Tool: name, Status: sandbox.Failed, Error: why}
		r.setTool(run)
		return run, engine.Output{}, false
	}
	image := r.e.DAST.image(name)
	if t == nil || image == "" {
		return failed(errNoImage, nil)
	}
	files, err := t.Files(in)
	if err != nil {
		return failed("its input can't be built", err)
	}
	dir := filepath.Join(r.scratch(), name)
	if err := writeDASTFiles(filepath.Join(dir, "src"), files); err != nil {
		return failed("its input can't be written", err)
	}
	spec := t.Spec(in)
	if !spec.Network || spec.Name != name || spec.NeedsHMACKey || spec.OrgRules != "" || spec.StopGrace > 0 && name != dast.ToolScenario {
		return failed("unexpected tool specification", nil)
	}
	if spec.StopGrace > 0 && time.Until(deadline) <= spec.StopGrace {
		run, output, _ := failed("no time was left for it", nil)
		return run, output, true
	}
	if limit := share + toolGrace; spec.Timeout <= 0 || spec.Timeout > limit {
		spec.Timeout = limit
	}
	r.setTool(sandbox.ToolRun{Tool: name, Status: sandbox.Running})

	// A tool that cleans up outlives soft, and is told to stop while the proxy
	// still has time for it: the teardown belongs inside the window too.
	alive, stop := r.guard.soft, context.Context(nil)
	if spec.StopGrace > 0 {
		var cancel context.CancelFunc
		stop, cancel = context.WithDeadline(r.guard.soft, deadline.Add(-spec.StopGrace))
		defer cancel()
		alive = r.guard.ctx
		r.guard.cleansUp()
	}
	ctx, cancel := context.WithCancel(alive)
	defer cancel()
	kill := func() { r.e.Sandbox.Kill(r.scan.String(), name) }
	defer context.AfterFunc(alive, kill)()
	cfg := sandbox.RunConfig{ScanID: r.scan.String(), ScanDir: dir, Image: image, Runtime: r.e.Runtime, MirrorDir: r.e.MirrorDir, Egress: ref}
	if stop != nil {
		cfg.Stop = stop.Done()
	}
	done := make(chan sandbox.ToolRun, 1)
	go func() {
		done <- r.e.Sandbox.Run(ctx, spec, cfg)
	}()
	var run sandbox.ToolRun
	halted, grace := sess.Halted(), (<-chan time.Time)(nil)
	for waiting := true; waiting; {
		select {
		case run = <-done:
			waiting = false
		case <-halted:
			// Without traffic the tool soon ends by itself and its report is
			// worth having, unless the scan failed as a whole.
			halted = nil
			wait := haltGrace
			if strings.HasPrefix(sess.Reason(), "DAST_") || sess.Reason() == dast.ErrInterrupted {
				wait = 0
			}
			grace = time.After(wait)
		case <-grace:
			grace = nil
			cancel()
			go kill()
		}
	}
	run.Tool = name
	late = stop != nil && errors.Is(stop.Err(), context.DeadlineExceeded)
	if spec.StopGrace > 0 && run.Status != sandbox.Succeeded {
		r.warnings = append(r.warnings, name+": it was removed before it had cleaned up; test data may be left on the target")
	}
	var output engine.Output
	if run.Status == sandbox.Succeeded {
		if output, err = parseDAST(r.guard.ctx, t, run.Sarif, in); err != nil {
			r.log.Warn("dynamic scan report rejected", "tool", name, "err", truncate(fmt.Sprintf("%q", err.Error()), 300))
			run.Status, run.Error = sandbox.Failed, "report rejected"
			output = engine.Output{}
		}
	} else {
		// Not its stderr: it may quote what the target answered.
		r.log.Warn("dynamic scan tool did not succeed", "tool", name, "status", run.Status, "exit_code", run.ExitCode)
	}
	r.setTool(run)
	return run, output, late
}

// parseDAST reads a tool's report, which the target shaped: a parser's panic
// must cost this tool, not the worker, and the kill switch works here too.
func parseDAST(ctx context.Context, t engine.Tool, path string, in engine.Input) (out engine.Output, err error) {
	defer func() {
		if p := recover(); p != nil {
			out, err = engine.Output{}, errors.New("the parser panicked")
		}
	}()
	st, err := os.Lstat(path)
	if err != nil {
		return out, errors.New("no report")
	}
	if !st.Mode().IsRegular() || st.Size() > engine.MaxReport {
		return out, errors.New("not a regular file, or too large")
	}
	ctx, cancel := context.WithTimeout(ctx, parseTime)
	defer cancel()
	return t.Parse(ctx, path, in)
}

func (r *dastRun) scratch() string { return filepath.Join(r.e.ScratchDir, r.scan.String()) }

func (r *dastRun) cleanScratch() {
	if err := zipcheck.RemoveAll(r.scratch()); err != nil {
		r.log.Error("scratch directory not removed; the worker's startup cleanup will retry", "err", err)
	}
}

// writeDASTFiles writes what Warden generated for a tool, readable for the
// sandbox user. The names are Warden's own, but the content of a scenario or
// an API description named some of them once.
func writeDASTFiles(src string, files map[string][]byte) error {
	if err := os.MkdirAll(src, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer root.Close()
	for name, body := range files {
		if !filepath.IsLocal(name) || name == "." {
			return fmt.Errorf("file name %q", name)
		}
		if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
		if err != nil {
			return err
		}
		_, err = f.Write(body)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	// Whatever the umask took away.
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o755)
		}
		return os.Chmod(p, 0o444)
	})
}

func (r *dastRun) finishFailed(ctx context.Context, code string, sum *dast.Summary) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeTimeout)
	defer cancel()
	var raw []byte
	if sum != nil {
		var err error
		if raw, err = json.Marshal(sum); err != nil {
			return err
		}
	}
	err := r.tx(ctx, func(db DB) error {
		return failDASTScan(ctx, db, r.org, r.scan, r.row.Tools, code, raw, r.e.DAST.toolImages())
	})
	if err != nil {
		// Left running; the stale sweep fails it once the heartbeat stopped.
		r.log.Error("failed scan not recorded", "code", code, "err", err)
		return err
	}
	metrics.ScanFinished(dast.Kind, string(orchestrator.Failed), time.Since(r.started))
	return nil
}

// failDASTScan: a scan cancelled meanwhile stays cancelled.
func failDASTScan(ctx context.Context, db DB, org, scan uuid.UUID, tools []string, code string, summary []byte, images map[string]string) error {
	tag, err := db.Exec(ctx, `UPDATE scan SET status = 'failed', error_code = $2, finished_at = now(), dast_summary = $3
		WHERE id = $1 AND kind = 'dast' AND status IN ('queued', 'running')`, scan, code, summary)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		if err := notify.Insert(ctx, db, notify.Event{OrgID: org, Type: notify.ScanFinished, Payload: notify.Payload{ScanID: notify.ID(scan)}}); err != nil {
			return err
		}
	}
	return skipUnfinishedTools(ctx, db, org, scan, tools, images)
}

// finishCancelled: the scan was marked when somebody cancelled it. Without a
// heartbeat its target is free for the next scan (launch.Create).
func (r *dastRun) finishCancelled(ctx context.Context, sum *dast.Summary) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeTimeout)
	defer cancel()
	var raw []byte
	if sum != nil {
		var err error
		if raw, err = json.Marshal(sum); err != nil {
			return err
		}
	}
	if err := r.tx(ctx, func(db DB) error {
		if _, err := db.Exec(ctx, `UPDATE scan SET finished_at = coalesce(finished_at, now()), dast_summary = $2, heartbeat_at = NULL WHERE id = $1 AND status = 'cancelled'`, r.scan, raw); err != nil {
			return err
		}
		return skipUnfinishedTools(ctx, db, r.org, r.scan, r.row.Tools, r.e.DAST.toolImages())
	}); err != nil {
		return err
	}
	metrics.ScanFinished(dast.Kind, string(orchestrator.Cancelled), time.Since(r.started))
	return nil
}

// permissionCode maps launch.Check's refusal to a scan error code.
func permissionCode(err error) (string, bool) {
	var le *launch.Error
	if !errors.As(err, &le) {
		return "", false
	}
	if !dastCode.MatchString(le.Code) {
		return CodeInternal, true
	}
	return le.Code, true
}
