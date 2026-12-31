package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/metrics"
	"github.com/aupv9/warden/backend/internal/scan/importer"
	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// maxDASTFindings bounds what one scan can store. A target that makes a
// scanner report more has lost the scan its proof, not Warden its database.
var maxDASTFindings = 10_000

const (
	// Summary limits: scan.dast_summary takes 64 KiB.
	maxDASTWarnings  = 50
	maxDASTText      = 300
	maxDASTSummary   = 56 << 10 // of its JSON
	maxOutcomeAssert = 50
	maxOutcomeLeft   = 20
)

// collected is what the tools reported, cleaned and matched against what the
// proxy saw. Its texts are not screened yet.
type collected struct {
	findings  []results.DASTFinding
	outcomes  []dast.ScenarioOutcome
	warnings  []string
	endpoints []dast.Endpoint
	proof     dast.Proof
	auth      dast.AuthState
	normal    int // endpoints that answered normally
	partial   bool
}

// worstAuth is Summary.Auth. An actor the proxy doesn't mention wasn't proved
// to be signed in.
func worstAuth(states map[string]dast.AuthState, used []string) dast.AuthState {
	rank := []dast.AuthState{dast.AuthNone, dast.AuthOK, dast.AuthLost, dast.AuthFailed}
	worst := 0
	for _, a := range used {
		i := slices.Index(rank, states[a])
		if i < 1 {
			i = slices.Index(rank, dast.AuthFailed)
		}
		worst = max(worst, i)
	}
	return rank[worst]
}

func countNormal(eps []dast.Endpoint) int {
	seen := map[[2]string]bool{}
	for _, e := range eps {
		if e.Normal {
			seen[[2]string{e.Method, e.Path}] = true
		}
	}
	return len(seen)
}

// collect turns the tools' outputs into findings and a proof. Whatever weakens
// the scan makes the proof weaker here, in one place.
func (r *dastRun) collect(t *dastTraffic) collected {
	c := collected{warnings: slices.Clone(r.warnings), endpoints: results.CleanEndpoints(t.report.Endpoints)}
	c.auth = worstAuth(t.report.Auth, t.actors)
	c.normal = countNormal(c.endpoints)

	if r.wantsTLS() {
		run := sandbox.ToolRun{Tool: dast.ToolTLS, Status: sandbox.Succeeded}
		switch {
		case r.origin.Scheme != "https":
			run.Status = sandbox.Skipped
		case t.report.TLS == nil:
			run.Status, run.Error = sandbox.Failed, "no TLS connection was seen"
		default:
			t.outputs[dast.ToolTLS] = r.e.DAST.TLS(r.origin, t.report.TLS, r.e.Now())
		}
		t.runs = append(t.runs, run)
		r.setTool(run)
	}

	signedOut := map[string]bool{}
	for _, a := range t.actors {
		signedOut[a] = t.report.Auth[a] != dast.AuthOK
	}
	complete := t.cut == "" && t.report.Halted == "" && c.auth != dast.AuthFailed && c.auth != dast.AuthLost && c.normal >= r.config.MinEndpoints
	proof := dast.Proof{Rules: map[string]map[string]bool{}, Normal: results.NormalEndpoints(t.report.Endpoints),
		Params: results.SentParams(t.report.Endpoints), Passed: map[[2]string]bool{}}
	if t.report.TLS != nil {
		// The proxy looked at the certificate itself.
		proof.Normal[dast.EndpointKey{Tool: dast.ToolTLS, Method: "GET", Path: "/"}] = true
		proof.Normal[dast.EndpointKey{Tool: dast.ToolTLS, Method: "GET", Path: results.SiteWidePath}] = true
	}

	var found []dast.Finding
	for _, tool := range slices.Sorted(maps.Keys(t.outputs)) {
		out := t.outputs[tool]
		proof.Rules[tool] = out.Rules
		if out.Incomplete {
			complete, c.partial = false, true
		}
		for _, w := range out.Warnings {
			c.warnings = append(c.warnings, tool+": "+w)
		}
		foreign := 0
		for _, f := range out.Findings {
			ok := f.Tool == tool
			if tool == dast.ToolScenario {
				_, asked := r.actorsOf[strings.TrimPrefix(f.RuleID, dast.ScenarioRulePrefix)]
				ok = ok && asked && strings.HasPrefix(f.RuleID, dast.ScenarioRulePrefix)
			}
			if !ok {
				foreign++
				continue
			}
			found = append(found, f)
		}
		if foreign > 0 {
			complete = false
			c.warnings = append(c.warnings, fmt.Sprintf("%s: %d findings that aren't its own were dropped", tool, foreign))
		}
	}
	outcomes, conclusive := r.scenarioOutcomes(t, signedOut)
	c.outcomes = append(outcomes, r.outcomes...)
	if out, ok := t.outputs[dast.ToolScenario]; ok {
		for k := range out.Passed {
			// A cut scan's refused requests can look like the target's own
			// "forbidden", which is what many assertions wait for.
			if conclusive[strings.TrimPrefix(k[0], dast.ScenarioRulePrefix)] && strings.HasPrefix(k[0], dast.ScenarioRulePrefix) && t.cut == "" && t.report.Halted == "" {
				proof.Passed[k] = true
			}
		}
	}

	var dropped int
	c.findings, dropped = results.FingerprintDAST(r.row.Target, found)
	if dropped > 0 {
		c.warnings = append(c.warnings, fmt.Sprintf("%d malformed findings were dropped", dropped))
	}
	if over := len(c.findings) - maxDASTFindings; over > 0 {
		c.findings, complete, proof.Passed = c.findings[:maxDASTFindings], false, nil
		c.partial = true
		c.warnings = append(c.warnings, fmt.Sprintf("only the first %d findings were kept; %d were dropped", maxDASTFindings, over))
	}
	if t.report.Dropped > 0 {
		c.warnings = append(c.warnings, fmt.Sprintf("%d endpoints were seen but not listed", t.report.Dropped))
	}
	proof.Complete = complete
	c.proof = proof
	return c
}

// scenarioOutcomes gives every scenario the runner got an outcome: one it
// doesn't mention, whose actor wasn't signed in to the end, or whose requests
// the proxy didn't see answered is inconclusive. "User B can't read A's order"
// also holds when B isn't signed in. A violation stands, but what else of that
// scenario passed counts as little: conclusive are those whose passed
// assertions may fix an issue.
func (r *dastRun) scenarioOutcomes(t *dastTraffic, signedOut map[string]bool) (out []dast.ScenarioOutcome, conclusive map[string]bool) {
	conclusive = map[string]bool{}
	reported := map[string]dast.ScenarioOutcome{}
	for _, o := range t.outputs[dast.ToolScenario].Outcomes {
		if _, dup := reported[o.Key]; !dup {
			reported[o.Key] = o
		}
	}
	for _, s := range t.asked {
		o, ok := reported[s.Key]
		if !ok || (o.Result != dast.Passed && o.Result != dast.Violated && o.Result != dast.Inconclusive) {
			out = append(out, inconclusive(s.Key, s.Version, "the runner didn't report it"))
			continue
		}
		o.Version = s.Version
		why := ""
		if q, missing := scenario.Unseen(r.requestsOf[s.Key], t.report.Endpoints, r.spec.Templates()); missing {
			why = fmt.Sprintf("the proxy saw no answer for step %s (%s %s)", q.Step, q.Method, q.Path)
			if t.report.Dropped > 0 {
				why += "; more endpoints were seen than are listed"
			}
		}
		if len(r.requestsOf[s.Key]) == 0 {
			why = "it is unknown what it asks for"
		}
		for _, a := range r.actorsOf[s.Key] {
			if signedOut[a] {
				why = "actor " + a + " wasn't signed in"
			}
		}
		if why != "" {
			if o.Result == dast.Passed {
				o.Result, o.Reason = dast.Inconclusive, &why
			}
			o.Asserts = slices.Clone(o.Asserts)
			for i := range o.Asserts {
				if o.Asserts[i].Result == dast.Passed {
					o.Asserts[i].Result = dast.Inconclusive
				}
			}
		}
		conclusive[s.Key] = why == "" && o.Result != dast.Inconclusive
		out = append(out, o)
	}
	return out, conclusive
}

// cleanOutcome bounds an outcome's texts and lists.
func cleanOutcome(o dast.ScenarioOutcome) dast.ScenarioOutcome {
	if o.Reason != nil {
		s := importer.CleanLine(*o.Reason, maxDASTText)
		o.Reason = &s
	}
	asserts, left := []dast.AssertOutcome{}, []string{}
	for _, a := range o.Asserts {
		if len(asserts) < maxOutcomeAssert && (a.Result == dast.Passed || a.Result == dast.Violated || a.Result == dast.Inconclusive) {
			asserts = append(asserts, dast.AssertOutcome{ID: importer.CleanLine(a.ID, 64), Result: a.Result})
		}
	}
	for _, l := range o.Leftover {
		if len(left) < maxOutcomeLeft {
			left = append(left, importer.CleanLine(l, 100))
		}
	}
	o.Key, o.Asserts, o.Leftover = importer.CleanLine(o.Key, 64), asserts, left
	return o
}

func cleanWarnings(ws []string) []string {
	out := []string{}
	for _, w := range ws {
		if w = importer.CleanLine(w, maxDASTText); w != "" && !slices.Contains(out, w) && len(out) < maxDASTWarnings {
			out = append(out, w)
		}
	}
	return out
}

// summary is scan.dast_summary without what only collect knows.
func (t *dastTraffic) summary(r *dastRun) dast.Summary {
	s := dast.Summary{Requests: max(t.report.Requests, 0), Blocked: map[string]int64{}, Endpoints: countNormal(results.CleanEndpoints(t.report.Endpoints)),
		MinEndpoints: r.config.MinEndpoints, Auth: worstAuth(t.report.Auth, t.actors), Warnings: []string{}, Scenarios: []dast.ScenarioOutcome{}}
	for _, k := range []string{dast.BlockClient, dast.BlockOrigin, dast.BlockScope, dast.BlockAddress, dast.BlockBudget, dast.BlockRequest} {
		if n := t.report.Blocked[k]; n > 0 {
			s.Blocked[k] = n
		}
	}
	if t.cut != "" {
		s.Truncated = &t.cut
	}
	return s
}

// retested reports whether a retest looked again at what its issue is about.
// It did if it found the issue again, or could show it fixed. Nothing found
// because the page was down, or its parameter wasn't sent, isn't a clean scan.
func (r *dastRun) retested(c collected) bool {
	t := r.row.Retest
	if slices.ContainsFunc(c.findings, func(f results.DASTFinding) bool { return f.Fingerprint == r.row.RetestPrint }) {
		return true
	}
	if r.row.RetestTool == dast.ToolScenario {
		// A race that passed fixes nothing, but it was tried.
		return slices.ContainsFunc(c.outcomes, func(o dast.ScenarioOutcome) bool {
			return slices.ContainsFunc(o.Asserts, func(a dast.AssertOutcome) bool { return a.ID == t.Param && a.Result != dast.Inconclusive })
		})
	}
	method, path := t.Method, t.Path
	if r.row.RetestSiteWide {
		method, path = "GET", results.SiteWidePath
	}
	return c.proof.Fixed(r.row.RetestTool, t.RuleID, method, path, t.Param)
}

// digest collects what the tools reported, cleaned and screened.
func (r *dastRun) digest(ctx context.Context, t *dastTraffic, late bool) (collected, error) {
	c := r.collect(t)
	for i := range c.outcomes {
		c.outcomes[i] = cleanOutcome(c.outcomes[i])
	}
	c.warnings = cleanWarnings(c.warnings)
	err := r.screen(ctx, &c, late)
	return c, err
}

// remainsTime bounds screening what a stopped scan left: a stopping worker has
// little time, and the rest of it goes to winding down.
const remainsTime = 30 * time.Second

// remains is the summary of a scenario scan that ends without results. What it
// left on the target is worth knowing all the same; whatever else it found
// isn't stored. It is nil for the other scans.
func (r *dastRun) remains(ctx context.Context, t *dastTraffic) *dast.Summary {
	if t == nil || !t.session || r.row.Profile != dast.Scenario {
		return nil
	}
	screening, cancel := context.WithTimeout(ctx, remainsTime)
	defer cancel()
	c, err := r.digest(screening, t, true)
	if err != nil {
		withoutTexts(&c)
	}
	sum := t.summary(r)
	sum.Endpoints, sum.Warnings = c.normal, cleanWarnings(c.warnings)
	for _, o := range c.outcomes {
		// One that never ran would hide what its last run said.
		if o.Result != dast.Inconclusive || len(o.Leftover) > 0 {
			sum.Scenarios = append(sum.Scenarios, o)
		}
	}
	fitSummary(&sum)
	return &sum
}

// store screens what the tools found and records it with the scan's status.
func (r *dastRun) store(ctx context.Context, t *dastTraffic) error {
	c, err := r.digest(ctx, t, false)
	if err != nil {
		return errors.Join(errDASTStored, err)
	}

	sum := t.summary(r)
	sum.Endpoints, sum.Warnings, sum.Scenarios = c.normal, cleanWarnings(c.warnings), c.outcomes
	if sum.Scenarios == nil {
		sum.Scenarios = []dast.ScenarioOutcome{}
	}
	// An inconclusive scenario says so itself, with its reason.
	doubt := slices.ContainsFunc(c.outcomes, func(o dast.ScenarioOutcome) bool { return o.Result == dast.Inconclusive })
	if r.row.Retest != nil && !doubt {
		sum.MinEndpoints, sum.Endpoints = 1, 0
		if r.retested(c) {
			sum.Endpoints = 1
		}
	}
	fitSummary(&sum)
	status := orchestrator.Completed
	if t.cut != "" || c.partial || c.auth == dast.AuthFailed || c.auth == dast.AuthLost ||
		slices.ContainsFunc(t.runs, func(run sandbox.ToolRun) bool {
			return run.Status != sandbox.Succeeded && run.Status != sandbox.Skipped
		}) || doubt {
		status = orchestrator.Partial
	}
	return r.record(ctx, t, c, sum, status, "")
}

// storeTLS records why a target's TLS kept the scan from starting, which is a
// finding of its own (an expired certificate). The scan failed all the same: it
// looked at nothing else, so it proves nothing fixed. stored is false if there
// is nothing to record.
func (r *dastRun) storeTLS(ctx context.Context, t *dastTraffic) (stored bool, err error) {
	c, err := r.digest(ctx, t, false)
	if err != nil || len(c.findings) == 0 {
		return false, err
	}
	c.proof = dast.Proof{}
	sum := t.summary(r)
	sum.Warnings = cleanWarnings(c.warnings)
	fitSummary(&sum)
	if err := r.record(ctx, t, c, sum, orchestrator.Failed, dast.ErrTargetTLS); err != nil {
		return false, err
	}
	return true, nil
}

// recordRetries are the pauses between tries to store a scan: a deadlock is
// over at once, a failover takes a while. Tests shorten them.
var recordRetries = []time.Duration{200 * time.Millisecond, 2 * time.Second, 10 * time.Second, 30 * time.Second}

// record stores everything in one transaction. It tries again when the
// database, not the data, was the trouble: the scan can't be run again.
func (r *dastRun) record(ctx context.Context, t *dastTraffic, c collected, sum dast.Summary, status orchestrator.ScanStatus, code string) error {
	var plan results.DASTPlan
	var err error
	for try := 0; ; try++ {
		plan, err = r.recordOnce(ctx, t, c, sum, status, code)
		if try > 0 && errors.Is(err, results.ErrScanNotRunning) && r.recorded(ctx, status, code) {
			err = nil // the last try was committed and only its answer got lost
		}
		if err == nil || try == len(recordRetries) || !dbTrouble(err) {
			break
		}
		r.log.Warn("dynamic scan's results not stored; trying again", "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(recordRetries[try]):
		}
	}
	if err != nil {
		return errors.Join(errDASTStored, err)
	}
	metrics.ScanFinished(dast.Kind, string(status), time.Since(r.started))
	r.log.Info("dynamic scan finished", "status", status, "requests", sum.Requests, "endpoints", sum.Endpoints, "cut", t.cut,
		"new", plan.Stats.New, "fixed", plan.Stats.Fixed, "reopened", plan.Stats.Reopened, "total", plan.Stats.Total,
		"needs_confirmation", plan.NeedsConfirmation)
	return nil
}

// recorded: the scan already has this very result, which only record writes.
func (r *dastRun) recorded(ctx context.Context, status orchestrator.ScanStatus, code string) (same bool) {
	err := r.tx(ctx, func(db DB) error {
		return db.QueryRow(ctx, `SELECT status = $2 AND coalesce(error_code, '') = $3 FROM scan WHERE id = $1`, r.scan, string(status), code).Scan(&same)
	})
	return err == nil && same
}

// dbTrouble: a deadlock, a lost connection or a server that went away.
func dbTrouble(err error) bool {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code == "40P01" || pe.Code == "40001" || strings.HasPrefix(pe.Code, "08") || strings.HasPrefix(pe.Code, "57P")
	}
	var ce *pgconn.ConnectError
	var ne net.Error
	return pgconn.SafeToRetry(err) || errors.As(err, &ce) || errors.As(err, &ne) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (r *dastRun) recordOnce(ctx context.Context, t *dastTraffic, c collected, sum dast.Summary, status orchestrator.ScanStatus, code string) (plan results.DASTPlan, err error) {
	err = r.tx(ctx, func(db DB) error {
		var err error
		plan, err = results.ProcessDAST(ctx, db, results.DASTInput{
			OrgID: r.org, ProjectID: r.row.ProjectID, ScanID: r.scan, TargetID: r.row.TargetID, Target: r.row.Target, Status: string(status), ErrorCode: code,
			Runs: t.runs, Findings: c.findings, Proof: c.proof, Endpoints: c.endpoints, Described: r.described(), Summary: sum,
			Retest: r.row.RetestIssue, GuardRatio: r.e.GuardRatio, Now: r.e.Now().UTC(),
		})
		if err != nil {
			return err
		}
		return skipUnfinishedTools(ctx, db, r.org, r.scan, r.row.Tools, r.e.DAST.toolImages())
	})
	return plan, err
}

// fitSummary makes s fit its column: details go first, then outcomes, the
// inconclusive ones last, so the gate still sees that there was one.
func fitSummary(s *dast.Summary) {
	fits := func() bool { return results.JSONSize(s) <= maxDASTSummary }
	if fits() {
		return
	}
	s.Warnings = s.Warnings[:min(len(s.Warnings), 5)]
	for i := range s.Scenarios {
		s.Scenarios[i].Asserts, s.Scenarios[i].Leftover = []dast.AssertOutcome{}, []string{}
	}
	rank := func(o dast.ScenarioOutcome) int {
		return slices.Index([]dast.ScenarioResult{dast.Inconclusive, dast.Violated, dast.Passed}, o.Result)
	}
	slices.SortStableFunc(s.Scenarios, func(a, b dast.ScenarioOutcome) int { return rank(a) - rank(b) })
	for !fits() && len(s.Scenarios) > 1 {
		s.Scenarios = s.Scenarios[:len(s.Scenarios)/2]
	}
}

// described are the API description's operations as the proxy names them.
func (r *dastRun) described() []string {
	if r.spec == nil {
		return nil
	}
	ts := r.spec.Templates()
	var out []string
	for _, o := range r.spec.Operations {
		out = append(out, strings.ToUpper(o.Method)+" "+dast.Template(o.Path, ts))
	}
	return out
}
