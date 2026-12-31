//go:build integration

package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/nuclei"
	"github.com/aupv9/warden/backend/internal/dast/zap"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// How a dynamic scan ends when its time, the database or somebody else gets in
// the way.

// realParser reads files with the tool's own parser; the rest is a fake.
type realParser struct {
	engine.Tool
	parser engine.Tool
	files  map[string]string // the report is ""
}

func (p realParser) Parse(ctx context.Context, path string, in engine.Input) (engine.Output, error) {
	for name, body := range p.files {
		at := path
		if name != "" {
			at = filepath.Join(filepath.Dir(path), name)
		}
		if err := os.WriteFile(at, []byte(body), 0o600); err != nil {
			return engine.Output{}, err
		}
	}
	return p.parser.Parse(ctx, path, in)
}

// ZAP and Nuclei stop themselves a little before their time is up and exit
// with 0. That scan must neither look complete nor pass the gate.
func TestDASTToolsOwnTimeLimit(t *testing.T) {
	w := newDynWorld(t)
	fakes := map[string]engine.Tool{"zap": w.env.DAST.Engines["zap"], "nuclei": w.env.DAST.Engines["nuclei"]}
	zapReport := func(errs, warns string) realParser {
		return realParser{fakes["zap"], zap.Tool{}, map[string]string{"": `{"site":[],"statistics":{},"afPlanErrors":[` + errs + `],"afPlanWarns":[` + warns + `]}`}}
	}
	nucleiReport := func(trace string) realParser {
		return realParser{fakes["nuclei"], nuclei.Tool{}, map[string]string{"": "", "trace.jsonl": trace}}
	}
	const done = `{"done":true}` + "\n"
	for _, c := range []struct {
		name            string
		zap, nuclei     engine.Tool
		status, problem string
	}{
		{"both done", zapReport("", ""), nucleiReport(done), "completed", ""},
		{"zap out of time", zapReport("", `"Plan stopped after reaching maximum duration 5 mins"`), nucleiReport(done), "partial", "truncated"},
		{"nuclei out of time", zapReport("", ""), nucleiReport(""), "partial", "truncated"},
		{"zap's plan failed", zapReport(`"Job spider failed"`, ""), nucleiReport(done), "partial", "tools"},
	} {
		w.env.DAST.Engines["zap"], w.env.DAST.Engines["nuclei"] = c.zap, c.nuclei
		id := w.queue("full", allTools)
		w.runDAST(id)
		status, _, sum := w.scanState(id)
		if got := dast.GateProblem(status, &sum); status != c.status || got != c.problem {
			t.Errorf("%s: %s, gate problem %q", c.name, status, got)
		}
		if c.problem == "truncated" && (sum.Truncated == nil || *sum.Truncated != dast.CutTime) {
			t.Errorf("%s: %+v", c.name, sum)
		}
	}
}

// A retest that didn't try the issue's rule on its endpoint, with its
// parameter, is no clean scan; one that did passes, whatever tool it is.
func TestDASTRetestGate(t *testing.T) {
	w := newDynWorld(t)
	tlsRules := map[string]bool{"tls-old": true}
	old := dast.Finding{Tool: "tls", RuleID: "tls-old", Title: "x", Severity: "high", Confidence: dast.High, Method: "GET", Path: "/"}
	w.env.DAST.TLS = func(dast.Origin, *dast.TLSInfo, time.Time) engine.Output {
		return engine.Output{Rules: tlsRules, Findings: []dast.Finding{old}}
	}
	w.runDAST(w.queue("full", allTools))
	w.env.DAST.TLS = func(dast.Origin, *dast.TLSInfo, time.Time) engine.Output { return engine.Output{Rules: tlsRules} }
	issue := map[string]uuid.UUID{}
	for _, tool := range []string{"zap", "nuclei", "tls"} {
		var id uuid.UUID
		w.one(fmt.Sprintf(`SELECT id FROM issue WHERE project_id = '%s' AND tool = '%s'`, w.project, tool), &id)
		issue[tool] = id
	}
	for _, c := range []struct {
		name, tool string
		change     func()
		problem    string
		state      string
	}{
		{"zap: page down", "zap", func() { w.report.Endpoints[0].Normal, w.report.Endpoints[0].Last = false, 503 }, "coverage", "open"},
		{"zap: another page", "zap", func() { w.report.Endpoints[0].Path = "/" }, "coverage", "open"},
		{"zap: parameter not sent", "zap", func() { w.report.Endpoints[0].Params = []string{"page"} }, "coverage", "open"},
		{"zap: rule skipped", "zap", func() { w.outputs["zap"] = engine.Output{} }, "coverage", "open"},
		{"zap: out of time", "zap", func() { w.outputs["zap"] = engine.Output{Cut: true} }, "truncated", "open"},
		{"zap: still there", "zap", func() { w.good() }, "", "open"},
		{"zap: gone", "zap", func() {}, "", "fixed"},
		{"nuclei: page down", "nuclei", func() { w.report.Endpoints[1].Normal = false }, "coverage", "open"},
		{"nuclei: gone", "nuclei", func() {}, "", "fixed"},
		{"tls: not probed", "tls", func() { tlsRules = nil }, "coverage", "open"},
		{"tls: gone, nothing else seen", "tls", func() { tlsRules, w.report.Endpoints = map[string]bool{"tls-old": true}, nil }, "", "fixed"},
	} {
		w.good()
		w.clean()
		c.change()
		id := w.queue("full", c.tool, fmt.Sprintf("dast_retest_issue_id = '%s'", issue[c.tool]))
		w.runDAST(id)
		status, code, sum := w.scanState(id)
		var state string
		w.one(fmt.Sprintf(`SELECT status::text FROM issue WHERE id = '%s'`, issue[c.tool]), &state)
		if got := dast.GateProblem(status, &sum); status == "failed" || got != c.problem || state != c.state {
			t.Errorf("%s: scan %s %s, gate problem %q, issue %s", c.name, status, code, got, state)
		}
	}
}

// loopTool's parser only ends with its context.
type loopTool struct {
	engine.Tool
	began func()
}

func (l loopTool) Parse(ctx context.Context, _ string, _ engine.Input) (engine.Output, error) {
	l.began()
	<-ctx.Done()
	return engine.Output{}, ctx.Err()
}

// The kill switch also ends a parser the target keeps busy.
func TestDASTKillSwitchEndsParser(t *testing.T) {
	w := newDynWorld(t)
	began := make(chan struct{})
	w.env.DAST.Engines["zap"] = loopTool{w.env.DAST.Engines["zap"], func() { close(began) }}
	id := w.queue("full", allTools)
	done := make(chan error, 1)
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	<-began
	w.mu.Lock()
	w.refuse = dast.ErrPaused
	w.mu.Unlock()
	w.wait(done)
	w.settled(id)
	if status, code, _ := w.scanState(id); status != "failed" || code != dast.ErrPaused {
		t.Error(status, code)
	}
}

// A commit whose answer got lost isn't done twice, nor taken for a failure.
func TestDASTStoredAnswerLost(t *testing.T) {
	w := newDynWorld(t)
	old := recordRetries
	recordRetries = []time.Duration{0, 0}
	defer func() { recordRetries = old }()
	id := w.queue("full", allTools)
	tx, lost := w.env.Tx, 0
	w.env.Tx = func(ctx context.Context, org uuid.UUID, fn func(DB) error) error {
		err := tx(ctx, org, fn)
		var status string
		if w.one(fmt.Sprintf(`SELECT status::text FROM scan WHERE id = '%s'`, id), &status); err == nil && status == "completed" && lost == 0 {
			lost++
			return io.ErrUnexpectedEOF
		}
		return err
	}
	w.runDAST(id)
	if status, code, _ := w.scanState(id); lost != 1 || status != "completed" || code != "" || w.issueStates() != "40012=open cve-x=open" {
		t.Error(lost, status, code, w.issueStates())
	}
	if !strings.Contains(w.logs.String(), "dynamic scan finished") {
		t.Error("the scan is logged as failed")
	}
}

// Revoking an approval and archiving a target lock the target, then cancel its
// scans. A beat that is due must not deadlock with them: the revocation would
// fail and the scan go on.
func TestDASTHeartbeatDoesNotBlockRevocation(t *testing.T) {
	w := newDynWorld(t)
	w.env.DAST.Check = func(ctx context.Context, db DB, id uuid.UUID, now time.Time) (launch.Grant, error) {
		return launch.Check(ctx, db, id, now)
	}
	dastPollQuery = 20 * time.Second
	defer func() { dastPollQuery = 4 * time.Second }()
	id := w.queue("passive", allTools, "status = 'running'", "heartbeat_at = now()")
	g := newDASTGuard(t.Context(), w.env, w.org, id, w.env.Log)
	polled := make(chan error, 1)
	err := db.WithOrg(t.Context(), ownerPool, w.org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM dast_target WHERE id = $1 FOR UPDATE`, w.target); err != nil {
			return err
		}
		go func() { _, err := g.poll(context.Background(), true); polled <- err }()
		// Longer than deadlock_timeout: the one that waits last is the victim.
		time.Sleep(1300 * time.Millisecond)
		_, err := tx.Exec(t.Context(), `UPDATE scan SET status = 'cancelled', finished_at = now() WHERE id = $1`, id)
		return err
	})
	if err != nil {
		t.Error("the revocation failed:", err)
	}
	if err := <-polled; err != nil {
		t.Error(err)
	}
	if stop, err := g.poll(t.Context(), true); err != nil || stop == nil || !stop.cancelled {
		t.Errorf("%+v %v", stop, err)
	}
}

// holdProject locks the project's row, as storing a scan's results does, until
// release is called.
func (w *dynWorld) holdProject() (release func()) {
	held, done, over := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		over <- db.WithOrg(context.Background(), ownerPool, w.org, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `SELECT 1 FROM project WHERE id = $1 FOR UPDATE`, w.project)
			close(held)
			<-done
			return err
		})
	}()
	<-held
	return sync.OnceFunc(func() {
		close(done)
		if err := <-over; err != nil {
			w.t.Error(err)
		}
	})
}

// Another scan of the project that is being stored neither hides the kill
// switch from a running one nor stops it.
func TestDASTKillSwitchWhileStoring(t *testing.T) {
	for code, press := range map[string]string{
		dast.ErrPaused:      `UPDATE organization SET dast_paused = true WHERE id = '%[1]s'`,
		dast.ErrNotVerified: `UPDATE dast_target SET verified_at = NULL, verified_method = NULL WHERE id = '%[2]s'`,
	} {
		t.Run(code, func(t *testing.T) {
			w := newDynWorld(t)
			w.env.DAST.Check = func(ctx context.Context, db DB, id uuid.UUID, now time.Time) (launch.Grant, error) {
				return launch.Check(ctx, db, id, now)
			}
			blind := dastBlind
			dastBlind = 500 * time.Millisecond
			defer func() { dastBlind = blind }()
			w.hold, w.started = true, make(chan string, 1)
			id := w.queue("passive", allTools)
			done := make(chan error, 1)
			go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
			<-w.started
			release := w.holdProject()
			defer release()
			select {
			case <-w.procs[0].closed:
				t.Fatal("stopped though nobody asked for it")
			case <-time.After(time.Second):
			}
			owner(t, w.org, fmt.Sprintf(press, w.org, w.target))
			select {
			case <-w.procs[0].closed:
			case <-time.After(20 * dastPoll):
				t.Error("the traffic goes on")
			}
			release()
			w.wait(done)
			w.settled(id)
			if status, got, _ := w.scanState(id); status != "failed" || got != code {
				t.Errorf("%s %s", status, got)
			}
		})
	}
}

// Nor does a new scan that waits for the project hold up the switch, which it
// sees once it goes on, or whoever needs the target: a revocation, and the
// checks of its running scan.
func TestDASTCreateDoesNotBlockPause(t *testing.T) {
	w := newDynWorld(t)
	release := w.holdProject()
	defer release()
	created := make(chan error, 1)
	go func() { created <- w.create() }()
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		w.one(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%FROM dast_target%')`, &waiting)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := db.WithOrg(ctx, ownerPool, w.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT 1 FROM dast_target WHERE id = $1 FOR UPDATE`, w.target)
		return err
	}); err != nil {
		t.Error("the target is locked:", err)
	}
	if err := db.WithOrg(ctx, ownerPool, w.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE organization SET dast_paused = true WHERE id = $1`, w.org)
		return err
	}); err != nil {
		t.Error("the switch can't be pressed:", err)
	}
	release()
	var le *launch.Error
	if err := <-created; !errors.As(err, &le) || le.Code != dast.ErrPaused {
		t.Error("the scan doesn't see the switch:", err)
	}
}

// create is what the API and schedules do.
func (w *dynWorld) create() error {
	rollback := errors.New("rollback")
	err := db.WithOrg(w.t.Context(), appPool, w.org, func(tx pgx.Tx) error {
		if _, err := launch.Create(w.t.Context(), tx, launch.Request{OrgID: w.org, TargetID: w.target, Profile: dast.Passive, UserID: w.user, Now: time.Now()}); err != nil {
			return err
		}
		return rollback
	})
	if errors.Is(err, rollback) {
		return nil
	}
	return err
}

func isRunning(err error) bool {
	var le *launch.Error
	return errors.As(err, &le) && le.Code == launch.ErrRunning
}

// A cancelled scenario scan that still cleans up keeps its target: a new scan
// would find its test data, and end its session.
func TestDASTWindingDownKeepsTarget(t *testing.T) {
	w := newDynWorld(t)
	winding, finish := make(chan struct{}), make(chan struct{})
	w.windDown = func(context.Context) { close(winding); <-finish }
	id, done := w.scenarioScan(0)
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET status = 'cancelled', finished_at = now() WHERE id = '%s'`, id))
	<-winding
	if err := w.create(); !isRunning(err) {
		t.Error("another scan started:", err)
	}
	// It goes on beating, so neither the sweep nor another worker's startup
	// takes it for dead.
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET heartbeat_at = now() - interval '1 hour' WHERE id = '%s'`, id))
	time.Sleep(500 * time.Millisecond)
	if err := w.env.SweepDAST(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.create(); !isRunning(err) {
		t.Error("it stopped beating:", err)
	}
	if active, err := w.env.activeScans(t.Context()); err != nil || !active[id.String()] {
		t.Error("another worker would remove its container", err)
	}
	close(finish)
	w.wait(done)
	w.settled(id)
	if err := w.create(); err != nil {
		t.Error("the target isn't free again:", err)
	}
	if active, _ := w.env.activeScans(t.Context()); active[id.String()] {
		t.Error("it still counts as active")
	}
}

// If the worker died while it cleaned up, the target is free once the
// heartbeat is stale, and the sweep removes what is left, the proxy too.
func TestDASTStaleCancelledScan(t *testing.T) {
	w := newDynWorld(t)
	w.killed = make(chan string, 100)
	killed := func() string {
		var s []string
		for {
			select {
			case k := <-w.killed:
				s = append(s, k)
			default:
				return strings.Join(s, " ")
			}
		}
	}
	w.queue("full", allTools, "status = 'cancelled'", "finished_at = now()") // never began
	if err := w.create(); err != nil {
		t.Error("a scan that never began keeps the target:", err)
	}
	id := w.queue("scenario", "scenario", "status = 'cancelled'", "finished_at = now()", "heartbeat_at = now() - interval '110 seconds'")
	if err := w.create(); !isRunning(err) {
		t.Error("a fresh heartbeat doesn't count:", err)
	}
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET heartbeat_at = now() - interval '3 minutes' WHERE id = '%s'`, id))
	if err := w.create(); err != nil {
		t.Error("a dead worker keeps the target:", err)
	}
	for _, want := range []string{"scenario " + sandbox.EgressTool, ""} { // once
		if err := w.env.SweepDAST(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := killed(); got != want {
			t.Errorf("killed %q, want %q", got, want)
		}
	}
	if status, code, _ := w.scanState(id); status != "cancelled" || code != "" {
		t.Error(status, code)
	}
	w.settled(id)
	w.queue("full", allTools, "status = 'running'", "heartbeat_at = now() - interval '3 minutes'")
	if err := w.env.SweepDAST(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := killed(); got != "zap nuclei "+sandbox.EgressTool {
		t.Errorf("killed %q", got)
	}
}
