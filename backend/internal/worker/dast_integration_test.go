//go:build integration

package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/egress"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/session"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
	"github.com/aupv9/warden/backend/internal/secretbox"
)

// dynWorld is a dynamic scan's surroundings: everything of internal/dast and
// the sandbox is a fake, the database is real.
type dynWorld struct {
	*itest
	target, version uuid.UUID
	logs            *syncBuffer

	mu       sync.Mutex
	policies []dast.EgressPolicy
	procs    []*fakeProc
	sess     *fakeSession
	grant    launch.Grant
	refuse   string // launch.Check's code
	checkErr error  // no answer from launch.Check
	verified verify.Result
	startErr error
	report   dast.EgressReport
	auth     map[string]dast.AuthState
	inputs   map[string]engine.Input
	outputs  map[string]engine.Output
	specs    map[string]sandbox.ToolSpec
	runcfg   map[string]sandbox.RunConfig
	status   map[string]sandbox.ToolStatus
	// started: a tool's container is up; hold keeps it until killed.
	started chan string
	hold    bool
	killed  chan string
	// windDown is what a tool with a StopGrace does when it is told to stop.
	windDown func(ctx context.Context)
	screen   sandbox.ToolStatus
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type fakeProc struct {
	spec   sandbox.EgressSpec
	once   sync.Once
	closed chan struct{}
	at     time.Time
}

func (p *fakeProc) Stdin() io.WriteCloser { return nil }
func (p *fakeProc) Stdout() io.Reader     { return nil }
func (p *fakeProc) Ref() sandbox.EgressRef {
	return sandbox.EgressRef{Addr: "172.30.0.2:3128", Network: "n", Subnet: netip.MustParsePrefix("172.30.0.0/16")}
}
func (p *fakeProc) Done() <-chan struct{} { return p.closed }
func (p *fakeProc) Err() error            { return nil }
func (p *fakeProc) Close() error {
	p.once.Do(func() { p.at = time.Now(); close(p.closed) })
	return nil
}

type fakeSession struct {
	w      *dynWorld
	halted chan struct{}
	reason string
}

func (s *fakeSession) CA() []byte                      { return []byte("ca") }
func (s *fakeSession) Auth() map[string]dast.AuthState { return s.w.auth }
func (s *fakeSession) Halted() <-chan struct{}         { return s.halted }
func (s *fakeSession) Reason() string                  { return s.reason }
func (s *fakeSession) Stop(context.Context) dast.EgressReport {
	r := s.w.report
	if r.Auth == nil {
		r.Auth = s.w.auth
	}
	return r
}
func (s *fakeSession) Kill() {}

type fakeEngine struct {
	w    *dynWorld
	name string
}

func (e fakeEngine) Name() string { return e.name }
func (e fakeEngine) Files(in engine.Input) (map[string][]byte, error) {
	e.w.mu.Lock()
	defer e.w.mu.Unlock()
	e.w.inputs[e.name] = in
	return map[string][]byte{"plan.json": []byte(in.ProxyToken)}, nil
}
func (e fakeEngine) Spec(engine.Input) sandbox.ToolSpec {
	s := sandbox.ToolSpec{Name: e.name, Network: true, SarifName: "report.json", Command: []string{"x"}}
	if e.name == "scenario" {
		s.StopGrace = 30 * time.Second
	}
	return s
}
func (e fakeEngine) Parse(context.Context, string, engine.Input) (engine.Output, error) {
	return e.w.outputs[e.name], nil
}

// Reserved, StartEgress, Run and Kill make dynWorld the sandbox.
func (w *dynWorld) Reserved(context.Context, string) ([]netip.Addr, error) { return nil, nil }

func (w *dynWorld) StartEgress(_ context.Context, spec sandbox.EgressSpec) (sandbox.EgressProc, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := &fakeProc{spec: spec, closed: make(chan struct{})}
	w.procs = append(w.procs, p)
	return p, nil
}

func (w *dynWorld) Run(ctx context.Context, spec sandbox.ToolSpec, c sandbox.RunConfig) sandbox.ToolRun {
	w.mu.Lock()
	w.specs[spec.Name], w.runcfg[spec.Name] = spec, c
	w.mu.Unlock()
	out := filepath.Join(c.ScanDir, "out")
	_ = os.MkdirAll(out, 0o755)
	report := filepath.Join(out, "report.json")
	if spec.Name == "gitleaks" {
		if w.screen != sandbox.Succeeded {
			return sandbox.ToolRun{Tool: spec.Name, Status: w.screen, Error: st.FakeSecret}
		}
		b, _ := json.Marshal(screeningGitleaks(c.ScanDir))
		_ = os.WriteFile(report, b, 0o600)
		return sandbox.ToolRun{Tool: spec.Name, Status: sandbox.Succeeded, Sarif: report}
	}
	if w.started != nil {
		w.started <- spec.Name
	}
	if w.hold {
		select {
		case <-ctx.Done():
		case <-c.Stop:
			// A kill closes both, in no order.
			if time.Sleep(20 * time.Millisecond); ctx.Err() == nil {
				w.windDown(ctx)
			}
		}
		if ctx.Err() != nil {
			return sandbox.ToolRun{Tool: spec.Name, Status: sandbox.Failed, Error: "cancelled"}
		}
	}
	_ = os.WriteFile(report, []byte("{}"), 0o600)
	s := sandbox.Succeeded
	if x, ok := w.status[spec.Name]; ok {
		s = x
	}
	return sandbox.ToolRun{Tool: spec.Name, Status: s, DurationMS: 5, Sarif: report, Error: "stderr quoting " + st.FakeSecret}
}

func (w *dynWorld) Kill(_, tool string) {
	select {
	case w.killed <- tool:
	default:
	}
}

const targetPassword = "s3cret-of-the-target" // looks like none; stands for one

func newDynWorld(t *testing.T) *dynWorld {
	it := newITest(t)
	w := &dynWorld{itest: it, target: uuid.New(), version: uuid.New(), logs: &syncBuffer{}, screen: sandbox.Succeeded, killed: make(chan string, 10),
		verified: verify.Result{Method: verify.DNS}, auth: map[string]dast.AuthState{}, inputs: map[string]engine.Input{},
		outputs: map[string]engine.Output{}, specs: map[string]sandbox.ToolSpec{}, runcfg: map[string]sandbox.RunConfig{}, status: map[string]sandbox.ToolStatus{}}
	owner(t, it.org,
		fmt.Sprintf(`INSERT INTO dast_target (id, org_id, project_id, key, name, base_url, environment, verification_token, verified_method, verified_at, created_by)
			VALUES ('%s', '%s', '%s', 'shop', 'Shop', 'https://shop.example.com', 'staging', '%s', 'dns', now(), '%s')`,
			w.target, it.org, it.project, strings.Repeat("a", 32), it.user),
		fmt.Sprintf(`INSERT INTO org_member (org_id, user_id, role) VALUES ('%s', '%s', 'member')`, it.org, it.user),
		fmt.Sprintf(`INSERT INTO project_member (org_id, project_id, user_id, role) VALUES ('%s', '%s', '%s', 'owner')`, it.org, it.project, it.user))
	cfg := dast.DefaultConfig()
	cfg.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200}
	w.configure(cfg)

	keys, err := secretbox.Parse("k1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	it.env.Sandbox = w
	it.env.Log = slog.New(slog.NewTextHandler(w.logs, nil))
	digest := "@sha256:" + strings.Repeat("d", 64)
	engines := map[string]engine.Tool{}
	for _, n := range []string{"zap", "nuclei", "scenario"} {
		engines[n] = fakeEngine{w, n}
	}
	it.env.DAST = DASTSettings{Enabled: true, Keys: keys, Egress: w, Engines: engines, ParseScenario: fakeParseScenario,
		Images: map[string]string{"egress": "warden:1" + digest, "zap": "zap:2" + digest, "nuclei": "nuclei:3" + digest},
		Caps:   dast.Caps{RPS: 50, Connections: 20, Requests: 1000, Minutes: 240},
		Verify: func(context.Context, dast.AddressPolicy, []string, dast.Origin, string, bool) verify.Result {
			return w.verified
		},
		TLS: func(dast.Origin, *dast.TLSInfo, time.Time) engine.Output {
			return engine.Output{Rules: map[string]bool{"expired": true}}
		},
		Check: func(context.Context, DB, uuid.UUID, time.Time) (launch.Grant, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.checkErr != nil {
				return launch.Grant{}, w.checkErr
			}
			if w.refuse != "" {
				return launch.Grant{}, &launch.Error{Code: w.refuse}
			}
			return w.grant, nil
		},
		Start: func(_ context.Context, _ sandbox.EgressProc, p dast.EgressPolicy) (DASTSession, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.policies = append(w.policies, p)
			if err := proxyRefuses(p); err != nil {
				w.t.Error(err)
				return nil, err
			}
			if w.startErr != nil {
				return nil, w.startErr
			}
			w.sess = &fakeSession{w: w, halted: make(chan struct{})}
			return w.sess, nil
		},
		Create: func(ctx context.Context, db DB, r launch.Request) (uuid.UUID, error) {
			if w.refuse != "" {
				return uuid.Nil, &launch.Error{Code: w.refuse}
			}
			id := uuid.New()
			_, err := db.Exec(ctx, `INSERT INTO scan (id, org_id, project_id, created_by, status, file_name, tools, kind, target, dast_target_id, dast_version_id, dast_profile)
				VALUES ($1, $2, $3, $4, 'queued', '', '{zap,nuclei,tls}', 'dast', '(dast) shop', $5, $6, $7)`, id, r.OrgID, it.project, r.UserID, r.TargetID, w.version, string(r.Profile))
			return id, err
		},
	}
	w.good()

	poll, beat, grace := dastPoll, dastBeat, haltGrace
	dastPoll, dastBeat, haltGrace = 50*time.Millisecond, 100*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { dastPoll, dastBeat, haltGrace = poll, beat, grace })
	return w
}

// proxyRefuses gives the policy to the real egress proxy, over its real
// protocol, and lets go of it at once: a fake proxy takes policies that no scan
// could start with.
func proxyRefuses(p dast.EgressPolicy) error {
	if len(p.Resolvers) == 0 {
		p.Resolvers = []string{"127.0.0.1:9"} // the test asks nobody for the target
	}
	line, err := json.Marshal(dast.Command{Type: dast.CmdPolicy, Policy: &p})
	if err != nil {
		return err
	}
	var out, logs bytes.Buffer
	egress.Main(bytes.NewReader(append(line, '\n')), &out, &logs)
	if strings.Contains(out.String(), `"type":"`+dast.EventError+`"`) {
		return fmt.Errorf("the egress proxy refuses the worker's policy: %s", out.String())
	}
	if !strings.Contains(logs.String(), "stdin closed") {
		return fmt.Errorf("the egress proxy didn't take the worker's policy: %s", logs.String())
	}
	return nil
}

// good is a scan that saw everything and found two issues.
func (w *dynWorld) good() {
	xss := zapFinding("40012", "/search", "q")
	w.outputs["zap"] = engine.Output{Findings: []dast.Finding{xss}, Rules: map[string]bool{"40012": true}}
	n := zapFinding("cve-x", "/items/{id}", "")
	n.Tool = "nuclei"
	w.outputs["nuclei"] = engine.Output{Findings: []dast.Finding{n}, Rules: map[string]bool{"cve-x": true}}
	w.report = dast.EgressReport{Requests: 120, Blocked: map[string]int64{"scope": 3}, TLS: &dast.TLSInfo{}, Endpoints: []dast.Endpoint{
		{Client: "zap", Method: "GET", Path: "/search", Last: 200, Requests: 100, Normal: true, Params: []string{"q"}},
		{Client: "nuclei", Method: "GET", Path: "/items/{id}", Last: 200, Requests: 20, Normal: true}}}
}

func (w *dynWorld) clean() {
	for _, n := range []string{"zap", "nuclei"} {
		o := w.outputs[n]
		o.Findings = nil
		w.outputs[n] = o
	}
}

func (w *dynWorld) configure(cfg dast.Config) {
	raw, _ := json.Marshal(cfg)
	w.version = uuid.New()
	var n int
	w.one(fmt.Sprintf(`SELECT count(*) + 1 FROM dast_target_version WHERE target_id = '%s'`, w.target), &n)
	owner(w.t, w.org, fmt.Sprintf(`INSERT INTO dast_target_version (id, org_id, target_id, version, environment, config, created_by) VALUES ('%s', '%s', '%s', %d, 'staging', '%s', '%s')`,
		w.version, w.org, w.target, n, raw, w.user), fmt.Sprintf(`UPDATE dast_target SET current_version = %d WHERE id = '%s'`, n, w.target))
}

func (w *dynWorld) credential(actor string, def bool) uuid.UUID {
	id := uuid.New()
	enc, keyID, err := w.env.DAST.Keys.Seal([]byte(`{"password":"`+targetPassword+`"}`), []byte("dast_credential\x00"+w.org.String()+"\x00"+id.String()+"\x00secret_enc"))
	if err != nil {
		w.t.Fatal(err)
	}
	owner(w.t, w.org, fmt.Sprintf(`INSERT INTO dast_credential (id, org_id, target_id, actor, is_default, kind, secret_enc, key_id, created_by)
		VALUES ('%s', '%s', '%s', '%s', %v, 'basic', '\x%x', '%s', '%s')`, id, w.org, w.target, actor, def, enc, keyID, w.user))
	return id
}

// queue inserts a queued scan; extra is "column = value" pairs applied to it.
func (w *dynWorld) queue(profile string, tools string, set ...string) uuid.UUID {
	id := uuid.New()
	stmts := []string{fmt.Sprintf(`INSERT INTO scan (id, org_id, project_id, created_by, status, file_name, tools, kind, target, dast_target_id, dast_version_id, dast_profile)
		VALUES ('%s', '%s', '%s', '%s', 'queued', '', '{%s}', 'dast', '(dast) shop', '%s', '%s', '%s')`, id, w.org, w.project, w.user, tools, w.target, w.version, profile)}
	for _, s := range set {
		stmts = append(stmts, fmt.Sprintf(`UPDATE scan SET %s WHERE id = '%s'`, s, id))
	}
	owner(w.t, w.org, stmts...)
	return id
}

func (w *dynWorld) runDAST(id uuid.UUID, keys ...string) {
	w.t.Helper()
	if err := w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id, ScenarioKeys: keys}); err != nil {
		w.t.Fatal(err)
	}
	w.settled(id)
}

// settled: whatever happened, nothing is left behind.
func (w *dynWorld) settled(id uuid.UUID) {
	w.t.Helper()
	if _, err := os.Stat(filepath.Join(w.env.ScratchDir, id.String())); !errors.Is(err, os.ErrNotExist) {
		w.t.Error("scratch directory left behind", err)
	}
	for _, p := range w.procs {
		if !isClosed(p.closed) {
			w.t.Error("an egress proxy is left running")
		}
	}
	var open int
	w.one(fmt.Sprintf(`SELECT (SELECT count(*) FROM scan WHERE id = '%s' AND (status IN ('queued', 'running') OR finished_at IS NULL)) +
		(SELECT count(*) FROM scan_tool_run WHERE scan_id = '%s' AND status IN ('queued', 'running'))`, id, id), &open)
	if open != 0 {
		w.t.Error("the scan or one of its tools isn't settled")
	}
	if s := w.logs.String(); strings.Contains(s, targetPassword) || strings.Contains(s, st.FakeSecret) {
		w.t.Error("a secret in the logs:", s)
	}
}

func (w *dynWorld) scanState(id uuid.UUID) (status, code string, sum dast.Summary) {
	w.t.Helper()
	var raw []byte
	w.one(fmt.Sprintf(`SELECT status::text, coalesce(error_code, ''), coalesce(dast_summary, '{}') FROM scan WHERE id = '%s'`, id), &status, &code, &raw)
	if err := json.Unmarshal(raw, &sum); err != nil {
		w.t.Fatal(err)
	}
	return status, code, sum
}

func (w *dynWorld) issueStates() string {
	var s string
	w.one(fmt.Sprintf(`SELECT coalesce(string_agg(rule_id || '=' || status::text, ' ' ORDER BY rule_id), '') FROM issue WHERE project_id = '%s'`, w.project), &s)
	return s
}

const allTools = "zap,nuclei,tls"

func TestRunDAST(t *testing.T) {
	w := newDynWorld(t)
	cred := w.credential("alice", true)
	w.credential("mallory", false) // not used by these tools
	w.auth["alice"] = dast.AuthOK
	w.env.DAST.Address = dast.AddressPolicy{}
	w.env.DAST.Own = func(context.Context) (dast.AddressPolicy, error) {
		return dast.AddressPolicy{Deny: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}}, nil
	}
	first := w.queue("full", allTools)
	w.runDAST(first)
	status, code, sum := w.scanState(first)
	if status != "completed" || code != "" || sum.Requests != 120 || sum.Blocked["scope"] != 3 || sum.Endpoints != 1 || // not nuclei's
		sum.Auth != dast.AuthOK || sum.GateProblem() != "" {
		t.Fatalf("%s %s %+v", status, code, sum)
	}
	if got := w.issueStates(); got != "40012=open cve-x=open" {
		t.Fatal(got)
	}
	p := w.policies[0]
	if len(p.Actors) != 1 || p.Actors[0].Name != "alice" || p.Actors[0].Secret.Password != targetPassword || p.AuthCheck == nil ||
		len(p.Clients) != 2 || p.Clients[0].Token == p.Clients[1].Token || len(p.Clients[0].Token) < 43 || p.Clients[0].Actor != "alice" ||
		len(p.Address.Deny) != 2 || p.Address.Deny[1].String() != "172.30.0.0/16" || p.MaxRequests != 1000 || time.Until(p.Deadline) > time.Hour {
		t.Fatalf("policy %+v", p)
	}
	// A tool gets its own token and nothing of the credential or the other tool.
	for _, name := range []string{"zap", "nuclei"} {
		in, _ := json.Marshal(w.inputs[name])
		if strings.Contains(string(in), targetPassword) {
			t.Error(name, "was given the credential")
		}
		if !strings.HasSuffix(w.runcfg[name].ScanDir, "/"+name) || w.runcfg[name].Egress.Addr == "" {
			t.Errorf("%s ran with %+v", name, w.runcfg[name])
		}
	}
	if w.runcfg["gitleaks"].Egress.Addr != "" || w.specs["gitleaks"].Network {
		t.Error("the screening got a network")
	}
	var used bool
	var lastError *string
	w.one(fmt.Sprintf(`SELECT last_used_at IS NOT NULL, last_error FROM dast_credential WHERE id = '%s'`, cred), &used, &lastError)
	if !used || lastError != nil {
		t.Error("credential", used, lastError)
	}
	var image string
	w.one(fmt.Sprintf(`SELECT image_digest FROM scan_tool_run WHERE scan_id = '%s' AND tool = 'zap'`, first), &image)
	if !strings.HasPrefix(image, "sha256:dddd") {
		t.Error("image", image)
	}

	// The issues are gone and everything was looked at again: fixed.
	w.clean()
	w.runDAST(w.queue("full", allTools))
	if got := w.issueStates(); got != "40012=fixed cve-x=fixed" {
		t.Fatal(got)
	}
	w.good()
	w.runDAST(w.queue("full", allTools))
	if got := w.issueStates(); got != "40012=reopened cve-x=reopened" {
		t.Fatal(got)
	}

	// Running it again does nothing.
	w.clean()
	w.runDAST(first)
	if got := w.issueStates(); got != "40012=reopened cve-x=reopened" {
		t.Fatal(got)
	}
}

// Scans that didn't really look fix nothing and never pass the gate.
func TestDASTWeakScansFixNothing(t *testing.T) {
	w := newDynWorld(t)
	w.credential("alice", true)
	w.auth["alice"] = dast.AuthOK
	w.runDAST(w.queue("full", allTools))
	const open = "40012=open cve-x=open"
	if got := w.issueStates(); got != open {
		t.Fatal(got)
	}
	for name, c := range map[string]struct {
		weaken       func()
		status, code string
		fixed        string
	}{
		"truncated":       {func() { w.report.Halted = dast.CutRequests }, "partial", "", open},
		"signed out":      {func() { w.report.Auth = map[string]dast.AuthState{"alice": dast.AuthLost} }, "partial", "", open},
		"never signed in": {func() { w.auth["alice"] = dast.AuthFailed }, "failed", dast.ErrAuthFailed, open},
		"endpoint down": {func() {
			for i := range w.report.Endpoints {
				w.report.Endpoints[i].Normal, w.report.Endpoints[i].Last = false, 503
			}
		}, "completed", "", open},
		"proxy lost":            {func() { w.report.Halted = dast.ErrEgress }, "failed", dast.ErrEgress, open},
		"hostile halt":          {func() { w.report.Halted = "x'; --" }, "failed", dast.ErrEgress, open},
		"tools failed":          {func() { w.status["zap"], w.status["nuclei"] = sandbox.Failed, sandbox.Timeout }, "failed", "ALL_SCANNERS_FAILED", open},
		"window about to close": {func() { w.grant.Until = time.Now().Add(20 * time.Second) }, "failed", dast.ErrOutsideWindow, open},
		"signing in fails":      {func() { w.startErr = &session.Error{Code: dast.ErrAuthFailed} }, "failed", dast.ErrAuthFailed, open},
		"not verified":          {func() { w.verified = verify.Result{Error: verify.Mismatch} }, "failed", dast.ErrNotVerified, open},
		"blocked address":       {func() { w.verified = verify.Result{Error: verify.Blocked} }, "failed", dast.ErrTargetBlocked, open},
		"no approval":           {func() { w.refuse = dast.ErrNotApproved }, "failed", dast.ErrNotApproved, open},
		"own database unresolved": {func() {
			w.env.DAST.Own = func(context.Context) (dast.AddressPolicy, error) {
				return dast.AddressPolicy{}, errors.New("no address")
			}
		}, "failed", dast.ErrEgress, open},
		"no proxy image": {func() { delete(w.env.DAST.Images, "egress") }, "failed", dast.ErrEgress, open},
		"off":            {func() { w.env.DAST.Enabled = false }, "failed", dast.ErrDisabled, open},
	} {
		w.good()
		w.clean()
		w.auth, w.status, w.grant, w.refuse, w.startErr, w.verified = map[string]dast.AuthState{"alice": dast.AuthOK}, map[string]sandbox.ToolStatus{}, launch.Grant{}, "", nil, verify.Result{Method: verify.HTTP}
		w.env.DAST.Enabled, w.env.DAST.Own = true, nil
		w.env.DAST.Images["egress"] = "warden:1@sha256:" + strings.Repeat("d", 64)
		c.weaken()
		proxies := len(w.procs)
		id := w.queue("full", allTools)
		w.runDAST(id)
		status, code, sum := w.scanState(id)
		if status != c.status || code != c.code || w.issueStates() != c.fixed {
			t.Errorf("%s: %s %s, issues %s", name, status, code, w.issueStates())
		}
		if status != "failed" && dast.GateProblem(status, &sum) == "" {
			t.Errorf("%s: passes the gate", name)
		}
		if slices.Contains([]string{dast.ErrNotVerified, dast.ErrTargetBlocked, dast.ErrNotApproved, dast.ErrOutsideWindow, dast.ErrDisabled}, code) && len(w.procs) != proxies {
			t.Errorf("%s: a proxy was started", name)
		}
	}

	// nuclei proves its own finding gone; what zap would have seen is unknown.
	w.good()
	w.clean()
	w.auth, w.status, w.grant, w.refuse, w.startErr, w.verified = map[string]dast.AuthState{"alice": dast.AuthOK}, map[string]sandbox.ToolStatus{"zap": sandbox.Failed}, launch.Grant{}, "", nil, verify.Result{Method: verify.HTTP}
	w.env.DAST.Enabled, w.env.DAST.Own = true, nil
	w.env.DAST.Images["egress"] = "warden:1@sha256:" + strings.Repeat("d", 64)
	id := w.queue("full", allTools)
	w.runDAST(id)
	if status, _, sum := w.scanState(id); status != "partial" || dast.GateProblem(status, &sum) != "tools" || w.issueStates() != "40012=open cve-x=fixed" {
		t.Errorf("one tool failed: %s, gate problem %q, issues %s", status, dast.GateProblem(status, &sum), w.issueStates())
	}
	var verr *string
	w.one(fmt.Sprintf(`SELECT verify_error FROM dast_target WHERE id = '%s'`, w.target), &verr)
	if verr != nil {
		t.Log("last check:", *verr) // whichever case of the map ran last
	}
}

// A scan is killed well within the ten seconds promised, from the button to the
// closed proxy, whichever button it is.
func TestDASTKillSwitch(t *testing.T) {
	for name, c := range map[string]struct {
		press        func(w *dynWorld, id uuid.UUID)
		status, code string
	}{
		"cancel": {func(w *dynWorld, id uuid.UUID) {
			owner(w.t, w.org, fmt.Sprintf(`UPDATE scan SET status = 'cancelled' WHERE id = '%s'`, id))
		}, "cancelled", ""},
		"pause":   {func(w *dynWorld, _ uuid.UUID) { w.mu.Lock(); w.refuse = dast.ErrPaused; w.mu.Unlock() }, "failed", dast.ErrPaused},
		"revoke":  {func(w *dynWorld, _ uuid.UUID) { w.mu.Lock(); w.refuse = dast.ErrNotApproved; w.mu.Unlock() }, "failed", dast.ErrNotApproved},
		"SIGTERM": {func(w *dynWorld, _ uuid.UUID) { w.env.StopDAST() }, "failed", dast.ErrInterrupted},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDynWorld(t)
			dastPoll = 2 * time.Second // the real one: this measures the promise
			w.hold, w.started = true, make(chan string, 1)
			id := w.queue("full", allTools)
			done := make(chan error, 1)
			go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
			<-w.started
			pressed := time.Now()
			c.press(w, id)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("still running after ten seconds")
			}
			if took := w.procs[0].at.Sub(pressed); took > 5*time.Second {
				t.Errorf("the proxy closed after %s", took)
			}
			select {
			case tool := <-w.killed:
				if tool != "nuclei" {
					t.Error("killed", tool)
				}
			case <-time.After(5 * time.Second):
				t.Error("the scanner's container wasn't removed")
			}
			w.settled(id)
			if status, code, _ := w.scanState(id); status != c.status || code != c.code {
				t.Errorf("%s %s", status, code)
			}
			if got := w.issueStates(); got != "" {
				t.Error("a killed scan stored issues", got)
			}
		})
	}
}

// scenarioScan queues a scan of one approved scenario and returns once its
// runner is up.
func (w *dynWorld) scenarioScan(until time.Duration) (id uuid.UUID, done chan error) {
	w.t.Helper()
	w.credential("alice", false)
	w.auth = map[string]dast.AuthState{"alice": dast.AuthOK}
	other, sc := uuid.New(), uuid.New()
	owner(w.t, w.org, fmt.Sprintf(`INSERT INTO app_user (id, keycloak_sub, email, display_name) VALUES ('%s', '%s', '%s@x.test', 'v')`, other, other, other),
		fmt.Sprintf(`INSERT INTO dast_scenario (id, org_id, target_id, key, title, severity, created_by) VALUES ('%s', '%s', '%s', 'orders', 't', 'high', '%s')`, sc, w.org, w.target, w.user),
		fmt.Sprintf(`INSERT INTO dast_scenario_version (id, org_id, scenario_id, version, body, sha256, created_by, approved_by, approved_at)
			VALUES ('%s', '%s', '%s', 1, 'orders alice', '%s', '%s', '%s', now())`, uuid.New(), w.org, sc, strings.Repeat("0", 64), w.user, other))
	why := "the scan was stopped"
	w.outputs["scenario"] = engine.Output{Outcomes: []dast.ScenarioOutcome{{Key: "orders", Result: dast.Inconclusive, Reason: &why,
		Leftover: []string{"undo (DELETE /orders/{id}): status 500 " + st.FakeSecret, "undo2 (DELETE /carts/{id}): status 500"}}}}
	w.report = dast.EgressReport{Requests: 4}
	w.hold, w.started = true, make(chan string, 1)
	if until > 0 {
		w.grant.Until = time.Now().Add(until)
	}
	id = w.queue("scenario", "scenario")
	done = make(chan error, 1)
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	<-w.started
	return id, done
}

func (w *dynWorld) wait(done chan error) {
	w.t.Helper()
	select {
	case err := <-done:
		if err != nil {
			w.t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		w.t.Fatal("still running")
	}
}

// A scenario scan that is cancelled, whose worker stops or whose time is up
// cleans up first, with the proxy still there, and says what it couldn't.
func TestDASTScenarioWindsDown(t *testing.T) {
	cancel := func(w *dynWorld, id uuid.UUID) {
		owner(w.t, w.org, fmt.Sprintf(`UPDATE scan SET status = 'cancelled', finished_at = now() WHERE id = '%s'`, id))
	}
	for name, c := range map[string]struct {
		until              time.Duration
		press              func(w *dynWorld, id uuid.UUID)
		status, code, cuts string
	}{
		"cancel": {0, cancel, "cancelled", "", ""},
		// Nobody refused anything: the database was busy for a moment.
		"cancel, no answer": {0, func(w *dynWorld, id uuid.UUID) {
			w.mu.Lock()
			w.checkErr = context.DeadlineExceeded
			w.mu.Unlock()
			cancel(w, id)
		}, "cancelled", "", ""},
		"SIGTERM":       {0, func(w *dynWorld, _ uuid.UUID) { w.env.StopDAST() }, "failed", dast.ErrInterrupted, ""},
		"window closes": {65 * time.Second, func(w *dynWorld, _ uuid.UUID) {}, "partial", "", dast.CutWindow},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDynWorld(t)
			if c.until > 0 { // the runner's grace starts in a moment
				w.env.DAST.Engines["scenario"] = gracedEngine{w.env.DAST.Engines["scenario"], c.until - 3*time.Second}
			}
			cleaned := false
			w.windDown = func(ctx context.Context) {
				select {
				case <-ctx.Done():
				case <-time.After(300 * time.Millisecond): // several polls
					cleaned = !isClosed(w.procs[0].closed)
				}
			}
			id, done := w.scenarioScan(c.until)
			c.press(w, id)
			w.wait(done)
			w.settled(id)
			status, code, sum := w.scanState(id)
			if !cleaned || status != c.status || code != c.code || (sum.Truncated == nil) != (c.cuts == "") || sum.Truncated != nil && *sum.Truncated != c.cuts {
				t.Errorf("cleaned up: %v; %s %s %+v", cleaned, status, code, sum)
			}
			if len(sum.Scenarios) != 1 || !slices.Equal(sum.Scenarios[0].Leftover, []string{withheldText, "undo2 (DELETE /carts/{id}): status 500"}) || sum.Requests != 4 {
				t.Errorf("%+v", sum)
			}
		})
	}
}

// gracedEngine's tool wants this long to clean up.
type gracedEngine struct {
	engine.Tool
	grace time.Duration
}

func (e gracedEngine) Spec(in engine.Input) sandbox.ToolSpec {
	s := e.Tool.Spec(in)
	s.StopGrace = e.grace
	return s
}

// The kill switch takes no notice of test data, not even of a scan that is
// cleaning up; and cleaning up has an end.
func TestDASTKillSwitchBeatsCleaningUp(t *testing.T) {
	owned := func(set string) func(w *dynWorld, id uuid.UUID) {
		return func(w *dynWorld, id uuid.UUID) {
			owner(w.t, w.org, fmt.Sprintf(`UPDATE scan SET status = 'cancelled', finished_at = now()%s WHERE id = '%s'`, set, id))
		}
	}
	cancel := owned("")
	refuse := func(code string) func(w *dynWorld, id uuid.UUID) {
		return func(w *dynWorld, _ uuid.UUID) { w.mu.Lock(); w.refuse, w.checkErr = code, nil; w.mu.Unlock() }
	}
	silent := func(w *dynWorld, id uuid.UUID) {
		w.mu.Lock()
		w.checkErr = context.DeadlineExceeded
		w.mu.Unlock()
		cancel(w, id)
	}
	for name, c := range map[string]struct {
		press        []func(w *dynWorld, id uuid.UUID)
		wind         bool // it winds down before it is killed
		status, code string
	}{
		"pause":   {[]func(*dynWorld, uuid.UUID){refuse(dast.ErrPaused)}, false, "failed", dast.ErrPaused},
		"changed": {[]func(*dynWorld, uuid.UUID){refuse(dast.ErrNotApproved)}, false, "failed", dast.ErrNotApproved},
		"revoked": {[]func(*dynWorld, uuid.UUID){owned(", error_code = 'DAST_NOT_APPROVED'")}, false, "cancelled", dast.ErrNotApproved},
		"archived": {[]func(*dynWorld, uuid.UUID){func(w *dynWorld, id uuid.UUID) { // in one transaction, really
			w.mu.Lock()
			defer w.mu.Unlock()
			w.refuse = dast.ErrNotApproved
			cancel(w, id)
		}}, false, "cancelled", ""},
		"cancel+pause":             {[]func(*dynWorld, uuid.UUID){cancel, refuse(dast.ErrPaused)}, true, "cancelled", ""},
		"cancel, no answer, pause": {[]func(*dynWorld, uuid.UUID){silent, refuse(dast.ErrPaused)}, true, "cancelled", ""},
		"never ends":               {[]func(*dynWorld, uuid.UUID){cancel}, true, "cancelled", ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDynWorld(t)
			winding := make(chan struct{})
			w.windDown = func(ctx context.Context) { close(winding); <-ctx.Done() }
			old := dastWind
			if dastWind = time.Minute; name == "never ends" {
				dastWind = time.Second
			}
			defer func() { dastWind = old }()
			id, done := w.scenarioScan(0)
			c.press[0](w, id)
			if c.wind {
				select {
				case <-winding:
				case <-time.After(10 * time.Second):
					t.Fatal("it doesn't wind down")
				}
			}
			for _, press := range c.press[1:] {
				press(w, id)
			}
			pressed := time.Now()
			w.wait(done)
			if took := time.Since(pressed); took > 8*time.Second {
				t.Errorf("took %s", took)
			}
			if !c.wind && isClosed(winding) {
				t.Error("it was allowed to clean up")
			}
			w.settled(id)
			if status, code, _ := w.scanState(id); status != c.status || code != c.code {
				t.Errorf("%s %s", status, code)
			}
			select {
			case <-w.killed:
			case <-time.After(5 * time.Second):
				t.Error("the runner's container wasn't removed")
			}
		})
	}
}

// A closing window ends the scan in good order: what was found counts.
func TestDASTWindowCloses(t *testing.T) {
	w := newDynWorld(t)
	w.started = make(chan string, 2)
	id := w.queue("full", allTools)
	w.grant.Until = time.Now().Add(2 * time.Minute)
	clock := time.Now
	var mu sync.Mutex
	w.env.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock() }
	done := make(chan error, 1)
	zap := w.env.DAST.Engines["zap"]
	w.env.DAST.Engines["zap"] = closingEngine{zap, func() {
		mu.Lock()
		clock = func() time.Time { return time.Now().Add(3 * time.Minute) }
		mu.Unlock()
		w.mu.Lock()
		w.refuse, w.hold = dast.ErrOutsideWindow, true
		w.mu.Unlock()
	}}
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.settled(id)
	status, _, sum := w.scanState(id)
	if status != "partial" || sum.Truncated == nil || *sum.Truncated != dast.CutWindow || w.issueStates() != "cve-x=open" {
		t.Fatalf("%s %+v %s", status, sum, w.issueStates())
	}
}

type closingEngine struct {
	engine.Tool
	close func()
}

func (e closingEngine) Spec(in engine.Input) sandbox.ToolSpec { e.close(); return e.Tool.Spec(in) }

// A proxy that halts ends a tool that doesn't notice.
func TestDASTHaltEndsTool(t *testing.T) {
	w := newDynWorld(t)
	w.hold, w.started = true, make(chan string, 1)
	w.report.Halted = dast.CutTargetErrors
	id := w.queue("full", allTools)
	done := make(chan error, 1)
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	<-w.started
	w.mu.Lock()
	w.sess.reason = dast.CutTargetErrors
	close(w.sess.halted)
	w.mu.Unlock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
	w.settled(id)
	if status, code, sum := w.scanState(id); status != "failed" || code != "ALL_SCANNERS_FAILED" || sum.Truncated == nil {
		t.Errorf("%s %s %+v", status, code, sum)
	}
	if _, ran := w.specs["zap"]; ran {
		t.Error("another tool started without traffic")
	}
}

// A worker that is stopping leaves a queued scan to others; a scan somebody
// else began is never begun again.
func TestDASTNeverTwice(t *testing.T) {
	w := newDynWorld(t)
	id := w.queue("full", allTools, "status = 'running'")
	w.runDAST(id)
	if status, code, _ := w.scanState(id); status != "failed" || code != dast.ErrInterrupted || len(w.procs) != 0 {
		t.Fatal(status, code)
	}
	id = w.queue("full", allTools)
	w.env.StopDAST()
	var snooze *river.JobSnoozeError
	if err := w.env.RunDAST(t.Context(), RunDASTArgs{OrgID: w.org, ScanID: id}); !errors.As(err, &snooze) {
		t.Fatal(err)
	}
	if status, _, _ := w.scanState(id); status != "queued" {
		t.Fatal(status)
	}
	// Nor does run_scan take one.
	var cancel *river.JobCancelError
	if err := w.env.RunScan(t.Context(), orchestrator.Job{ScanID: id.String(), OrgID: w.org.String()}, 1); !errors.As(err, &cancel) {
		t.Fatal(err)
	}
	if status, _, _ := w.scanState(id); status != "queued" {
		t.Fatal("run_scan settled a dynamic scan:", status)
	}
}

// Secrets in what the target answered are screened out; without a screening
// nothing it said is stored.
func TestDASTScreeningStored(t *testing.T) {
	w := newDynWorld(t)
	secret := st.FakeSecret
	leak := func() {
		f := zapFinding("40012", "/reset/"+secret, "q")
		f.Description, f.Evidence.Match = "saw "+secret, secret
		w.outputs["zap"] = engine.Output{Findings: []dast.Finding{f}, Rules: map[string]bool{"40012": true}, Warnings: []string{"odd: " + secret}}
		w.report.Endpoints = append(w.report.Endpoints, dast.Endpoint{Client: "zap", Method: "GET", Path: "/reset/" + secret, Last: 200, Normal: true})
	}
	stored := func(pattern string) (n int) {
		w.one(fmt.Sprintf(`SELECT (SELECT count(*) FROM issue i WHERE i::text LIKE '%[1]s') + (SELECT count(*) FROM occurrence o WHERE o::text LIKE '%[1]s') +
			(SELECT count(*) FROM dast_endpoint e WHERE e::text LIKE '%[1]s') + (SELECT count(*) FROM scan s WHERE s::text LIKE '%[1]s')`, "%"+pattern+"%"), &n)
		return n
	}
	leak()
	w.runDAST(w.queue("full", allTools))
	if n := stored(secret); n != 0 {
		t.Fatal("the secret is stored in", n, "rows")
	}
	if got := w.issueStates(); got != "40012=open cve-x=open" || stored("possible secret") == 0 {
		t.Fatal(got)
	}

	w = newDynWorld(t)
	leak()
	w.screen = sandbox.Failed
	id := w.queue("full", allTools)
	w.runDAST(id)
	if n := stored(secret); n != 0 {
		t.Fatal("the secret is stored in", n, "rows")
	}
	var evidence int
	w.one(fmt.Sprintf(`SELECT count(*) FROM issue WHERE project_id = '%s' AND (http_evidence IS NOT NULL OR description IS NOT NULL)`, w.project), &evidence)
	_, _, sum := w.scanState(id)
	if evidence != 0 || w.issueStates() != "40012=open cve-x=open" || len(sum.Warnings) != 1 || !strings.Contains(sum.Warnings[0], "screening") {
		t.Fatal(evidence, w.issueStates(), sum.Warnings)
	}
}

// A retest runs its issue's tool only and settles that issue only.
func TestDASTRetest(t *testing.T) {
	w := newDynWorld(t)
	w.runDAST(w.queue("full", allTools))
	var issue uuid.UUID
	w.one(fmt.Sprintf(`SELECT id FROM issue WHERE project_id = '%s' AND tool = 'zap'`, w.project), &issue)
	w.clean()
	w.specs = map[string]sandbox.ToolSpec{}
	id := w.queue("full", "zap", fmt.Sprintf("dast_retest_issue_id = '%s'", issue))
	// It reports something new, too: not a retest's business.
	o := w.outputs["zap"]
	o.Findings = []dast.Finding{zapFinding("99999", "/new", "")}
	w.outputs["zap"] = o
	w.runDAST(id)
	if status, _, _ := w.scanState(id); status != "completed" || w.issueStates() != "40012=fixed cve-x=open" {
		t.Fatal(status, w.issueStates())
	}
	if r := w.inputs["zap"].Retest; r == nil || r.RuleID != "40012" || r.Path != "/search" || r.Param != "q" {
		t.Errorf("%+v", r)
	}
	if _, ran := w.specs["nuclei"]; ran {
		t.Error("the retest ran nuclei")
	}
}

// A certificate the proxy refuses fails the scan and is a finding; that scan
// fixes nothing, not even another TLS issue it doesn't see.
func TestDASTRefusedTLS(t *testing.T) {
	w := newDynWorld(t)
	finding := func(rule string) engine.Output {
		return engine.Output{Rules: map[string]bool{"tls-expired": true, "tls-old": true}, Findings: []dast.Finding{{Tool: "tls", RuleID: rule, Title: "x",
			Severity: severity.High, Confidence: dast.High, Method: "GET", Path: "/", Description: "Issued to " + st.FakeSecret}}}
	}
	w.env.DAST.TLS = func(_ dast.Origin, i *dast.TLSInfo, _ time.Time) engine.Output {
		if i != nil && i.VerifyError == "expired" {
			return finding("tls-expired")
		}
		return finding("tls-old")
	}
	w.runDAST(w.queue("full", allTools))
	before := w.issueStates()
	if !strings.Contains(before, "tls-old=open") {
		t.Fatal(before)
	}
	w.startErr = &session.Error{Code: dast.ErrTargetTLS, TLS: &dast.TLSInfo{VerifyError: "expired"}}
	id := w.queue("full", allTools)
	w.runDAST(id)
	w.settled(id)
	status, code, sum := w.scanState(id)
	if status != "failed" || code != dast.ErrTargetTLS || sum.Endpoints != 0 {
		t.Errorf("%s %s %+v", status, code, sum)
	}
	after := w.issueStates()
	if !strings.Contains(after, "tls-expired=open") || strings.Contains(after, "fixed") || len(after) <= len(before) {
		t.Errorf("%s, then %s", before, after)
	}
	var leaked, events int
	w.one(fmt.Sprintf(`SELECT count(*) FROM issue WHERE description LIKE '%%%s%%'`, st.FakeSecret), &leaked)
	w.one(fmt.Sprintf(`SELECT count(*) FROM outbox_event WHERE type = 'scan.finished' AND payload->>'scan_id' = '%s'`, id), &events)
	if leaked != 0 || events != 1 {
		t.Errorf("%d descriptions with a secret, %d events", leaked, events)
	}

	// Without a finding, or for a scan that wasn't asked, it just fails.
	w.startErr = &session.Error{Code: dast.ErrTargetTLS, TLS: &dast.TLSInfo{VerifyError: "expired"}}
	w.env.DAST.TLS = func(dast.Origin, *dast.TLSInfo, time.Time) engine.Output { return engine.Output{} }
	id = w.queue("full", allTools)
	w.runDAST(id)
	w.settled(id)
	if status, code, _ := w.scanState(id); status != "failed" || code != dast.ErrTargetTLS || w.issueStates() != after {
		t.Errorf("%s %s %s", status, code, w.issueStates())
	}
}

func TestDASTScenarios(t *testing.T) {
	w := newDynWorld(t)
	w.credential("alice", false)
	w.credential("bob", false)
	w.auth = map[string]dast.AuthState{"alice": dast.AuthOK, "bob": dast.AuthOK}
	other := uuid.New()
	owner(t, w.org, fmt.Sprintf(`INSERT INTO app_user (id, keycloak_sub, email, display_name) VALUES ('%s', '%s', '%s@x.test', 'v')`, other, other, other))
	for key, approved := range map[string]bool{"orders": true, "draft": false} {
		id, approval := uuid.New(), "NULL, NULL"
		if approved {
			approval = fmt.Sprintf("'%s', now()", other)
		}
		owner(t, w.org, fmt.Sprintf(`INSERT INTO dast_scenario (id, org_id, target_id, key, title, severity, created_by) VALUES ('%s', '%s', '%s', '%s', 't', 'high', '%s')`, id, w.org, w.target, key, w.user),
			fmt.Sprintf(`INSERT INTO dast_scenario_version (id, org_id, scenario_id, version, body, sha256, created_by, approved_by, approved_at)
				VALUES ('%s', '%s', '%s', 1, '%s alice bob', '%s', '%s', %s)`, uuid.New(), w.org, id, key, strings.Repeat("0", 64), w.user, approval))
	}
	violated := dast.Finding{Tool: "scenario", RuleID: "biz.orders", Title: "Orders leak", Severity: severity.High, Confidence: dast.High, Method: "GET", Path: "/orders/{id}", Param: "a1"}
	w.outputs["scenario"] = engine.Output{Findings: []dast.Finding{violated}, Outcomes: []dast.ScenarioOutcome{{Key: "orders", Result: dast.Violated}}}
	w.report = dast.EgressReport{Requests: 4}
	id := w.queue("scenario", "scenario")
	w.runDAST(id) // a violation needs no witness; a pass does
	status, _, sum := w.scanState(id)
	if status != "completed" || w.issueStates() != "biz.orders=open" || len(sum.Scenarios) != 1 || len(sum.Warnings) != 1 {
		t.Fatalf("%s %s %+v", status, w.issueStates(), sum)
	}
	if p := w.policies[0]; len(p.Actors) != 2 || len(p.Clients) != 1 || !p.Clients[0].AnyActor {
		t.Fatalf("%+v", p)
	}

	w.outputs["scenario"] = engine.Output{Outcomes: []dast.ScenarioOutcome{{Key: "orders", Result: dast.Passed}}, Passed: map[[2]string]bool{{"biz.orders", "a1"}: true}}
	// bob isn't signed in, so nobody else's order proves nothing.
	w.auth["bob"] = dast.AuthFailed
	id = w.queue("scenario", "scenario")
	w.runDAST(id, "orders", "draft")
	status, _, sum = w.scanState(id)
	if status != "partial" || w.issueStates() != "biz.orders=open" || len(sum.Scenarios) != 2 || sum.GateProblem() == "" {
		t.Fatalf("%s %s %+v", status, w.issueStates(), sum)
	}
	w.auth["bob"] = dast.AuthOK
	w.runDAST(w.queue("scenario", "scenario"))
	if got := w.issueStates(); got != "biz.orders=open" {
		t.Fatal("fixed by requests the proxy never saw:", got)
	}
	w.report.Endpoints = []dast.Endpoint{{Client: "scenario", Method: "GET", Path: "/orders/{id}", Requests: 2, Last: 403}}
	w.runDAST(w.queue("scenario", "scenario"))
	if got := w.issueStates(); got != "biz.orders=fixed" {
		t.Fatal(got)
	}
}

func TestDASTHeartbeatAndStaleSweep(t *testing.T) {
	w := newDynWorld(t)
	w.hold, w.started = true, make(chan string, 1)
	id := w.queue("full", allTools)
	done := make(chan error, 1)
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	<-w.started
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET heartbeat_at = now() - interval '1 hour' WHERE id = '%s'`, id))
	time.Sleep(500 * time.Millisecond)
	if err := w.env.SweepDAST(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := w.scanState(id); status != "running" {
		t.Fatal("a live scan was swept:", status)
	}
	// Taken for dead (its machine slept): the sweep settles it, and the
	// worker, once it looks again, stops.
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET status = 'failed', error_code = 'INTERRUPTED', finished_at = now() WHERE id = '%s'`, id))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a swept scan goes on")
	}

	stale := w.queue("full", allTools, "status = 'running'", "heartbeat_at = now() - interval '3 minutes'")
	_ = os.MkdirAll(filepath.Join(w.env.ScratchDir, stale.String(), "zap", "src"), 0o755)
	if err := w.env.SweepDAST(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.settled(stale)
	if status, code, _ := w.scanState(stale); status != "failed" || code != dast.ErrInterrupted {
		t.Fatal(status, code)
	}
	var events int
	w.one(fmt.Sprintf(`SELECT count(*) FROM outbox_event WHERE type = 'scan.finished' AND payload->>'scan_id' = '%s'`, stale), &events)
	if events != 1 {
		t.Error("nobody is told", events)
	}
	waiting := w.queue("full", allTools, "created_at = now() - interval '23 hours'")
	_ = w.env.SweepDAST(t.Context())
	if status, _, _ := w.scanState(waiting); status != "queued" {
		t.Fatal(status)
	}
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET created_at = now() - interval '25 hours' WHERE id = '%s'`, waiting))
	_ = w.env.SweepDAST(t.Context())
	if status, _, _ := w.scanState(waiting); status != "failed" {
		t.Fatal(status)
	}
}

func TestDASTSchedules(t *testing.T) {
	w := newDynWorld(t)
	var jobs []RunDASTArgs
	old := enqueueDAST
	enqueueDAST = func(_ context.Context, _ DB, a RunDASTArgs) error { jobs = append(jobs, a); return nil }
	defer func() { enqueueDAST = old }()
	schedule := func(due string) uuid.UUID {
		id := uuid.New()
		owner(t, w.org, `DELETE FROM dast_schedule`, fmt.Sprintf(`INSERT INTO dast_schedule (id, org_id, target_id, profile, weekdays, time_of_day, timezone, next_run_at, created_by)
			VALUES ('%s', '%s', '%s', 'passive', '{1,2,3,4,5,6,7}', '02:00', 'Asia/Ho_Chi_Minh', now() + interval '%s', '%s')`, id, w.org, w.target, due, w.user))
		return id
	}
	state := func(id uuid.UUID) (next bool, scan *uuid.UUID, lastError string, enabled bool) {
		w.one(fmt.Sprintf(`SELECT next_run_at > now(), last_scan_id, coalesce(last_error, ''), enabled FROM dast_schedule WHERE id = '%s'`, id), &next, &scan, &lastError, &enabled)
		return
	}
	sweep := func() {
		t.Helper()
		if err := w.env.SweepDAST(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	schedule("1 hour")
	if sweep(); len(jobs) != 0 {
		t.Fatal("started early")
	}
	id := schedule("-1 minute")
	sweep()
	sweep()
	next, scan, lastError, _ := state(id)
	if len(jobs) != 1 || !next || scan == nil || *scan != jobs[0].ScanID || lastError != "" {
		t.Fatal(len(jobs), next, scan, lastError)
	}
	var audits int
	w.one(fmt.Sprintf(`SELECT count(*) FROM audit_log WHERE action = 'scan.created' AND target_id = '%s' AND actor_id IS NULL`, scan), &audits)
	if audits != 1 {
		t.Error("not in the audit log")
	}

	// The target is busy now, for real: the unique index, not a fake, refuses.
	// Whatever the reason, the schedule moves on and says why.
	id = schedule("-1 minute")
	sweep()
	if next, scan, lastError, _ := state(id); !next || scan != nil || lastError != CodeInternal || len(jobs) != 1 {
		t.Fatal(next, scan, lastError)
	}
	w.refuse = dast.ErrPaused
	id = schedule("-1 minute")
	sweep()
	if next, _, lastError, _ := state(id); !next || lastError != dast.ErrPaused {
		t.Fatal(next, lastError)
	}
	w.refuse = ""
	id = schedule("-5 hours")
	sweep()
	if next, _, lastError, _ := state(id); !next || lastError != codeScheduleMissed || len(jobs) != 1 {
		t.Fatal("a missed night scan ran by day:", next, lastError)
	}
	id = schedule("-1 minute")
	owner(t, w.org, fmt.Sprintf(`UPDATE dast_schedule SET timezone = 'Mars/Base' WHERE id = '%s'`, id))
	sweep()
	if _, _, lastError, enabled := state(id); enabled || lastError != codeScheduleInvalid {
		t.Fatal(enabled, lastError)
	}
	w.env.DAST.Enabled = false
	id = schedule("-1 minute")
	sweep()
	if next, _, lastError, _ := state(id); !next || lastError != dast.ErrDisabled {
		t.Fatal(next, lastError)
	}
}

// A schedule runs as its author, who must still be allowed to start a scan;
// launch itself, not the fake, refuses the archived project.
func TestDASTScheduleCreator(t *testing.T) {
	w := newDynWorld(t)
	var jobs int
	old := enqueueDAST
	enqueueDAST = func(context.Context, DB, RunDASTArgs) error { jobs++; return nil }
	defer func() { enqueueDAST = old }()
	w.env.DAST.Create = func(ctx context.Context, db DB, r launch.Request) (uuid.UUID, error) {
		return launch.Create(ctx, db, r)
	}
	id := uuid.New()
	owner(t, w.org, fmt.Sprintf(`INSERT INTO dast_schedule (id, org_id, target_id, profile, weekdays, time_of_day, timezone, next_run_at, created_by)
		VALUES ('%s', '%s', '%s', 'passive', '{1,2,3,4,5,6,7}', '02:00', 'UTC', now(), '%s')`, id, w.org, w.target, w.user))
	member := func(role string) string {
		return fmt.Sprintf(`UPDATE project_member SET role = '%s' WHERE user_id = '%s'`, role, w.user)
	}
	orgRole := func(role string) string {
		return fmt.Sprintf(`UPDATE org_member SET role = '%s' WHERE user_id = '%s'`, role, w.user)
	}
	active := func(on bool) string {
		return fmt.Sprintf(`UPDATE app_user SET is_active = %v WHERE id = '%s'`, on, w.user)
	}
	archived := func(at string) string {
		return fmt.Sprintf(`UPDATE project SET archived_at = %s WHERE id = '%s'`, at, w.project)
	}
	const settle = `UPDATE scan SET status = 'completed', finished_at = now()`
	for _, c := range []struct {
		name string
		set  []string
		want string
	}{
		{"project owner", nil, ""},
		{"project archived", []string{archived("now()")}, launch.ErrProjectArchived},
		{"viewer", []string{archived("NULL"), member("viewer")}, codeScheduleCreator},
		{"org admin", []string{orgRole("org_admin")}, codeScheduleCreator},
		{"security lead", []string{orgRole("security_lead")}, ""},
		{"deactivated", []string{active(false)}, codeScheduleCreator},
		{"developer again", []string{active(true), orgRole("member"), member("developer")}, ""},
		{"out of the project", []string{fmt.Sprintf(`DELETE FROM project_member WHERE user_id = '%s'`, w.user)}, codeScheduleCreator},
		{"out of the org", []string{orgRole("security_lead"), fmt.Sprintf(`DELETE FROM org_member WHERE user_id = '%s'`, w.user)}, codeScheduleCreator},
	} {
		before := jobs
		owner(t, w.org, append(c.set, settle+fmt.Sprintf(` WHERE org_id = '%s'`, w.org),
			fmt.Sprintf(`UPDATE dast_schedule SET next_run_at = now() - interval '1 minute' WHERE id = '%s'`, id))...)
		if err := w.env.SweepDAST(t.Context()); err != nil {
			t.Fatal(c.name, err)
		}
		var next, enabled bool
		var got string
		w.one(fmt.Sprintf(`SELECT next_run_at > now(), enabled, coalesce(last_error, '') FROM dast_schedule WHERE id = '%s'`, id), &next, &enabled, &got)
		if got != c.want || !next || !enabled || (jobs > before) != (c.want == "") {
			t.Errorf("%s: last_error %q, want %q; %d jobs, next %v, enabled %v", c.name, got, c.want, jobs-before, next, enabled)
		}
	}
}

func TestDASTCredentialTest(t *testing.T) {
	w := newDynWorld(t)
	id := w.credential("alice", true)
	w.auth["alice"] = dast.AuthOK
	run := func() (used bool, lastError string) {
		t.Helper()
		owner(t, w.org, fmt.Sprintf(`UPDATE dast_credential SET last_used_at = NULL, last_error = NULL WHERE id = '%s'`, id))
		if err := w.env.TestDASTCredential(t.Context(), TestDASTCredentialArgs{OrgID: w.org, CredentialID: id}); err != nil {
			t.Fatal(err)
		}
		w.one(fmt.Sprintf(`SELECT last_used_at IS NOT NULL, coalesce(last_error, '') FROM dast_credential WHERE id = '%s'`, id), &used, &lastError)
		for _, p := range w.procs {
			if !isClosed(p.closed) {
				t.Error("a proxy is left running")
			}
		}
		return used, lastError
	}
	if used, e := run(); !used || e != "" {
		t.Fatal(used, e)
	}
	if p := w.policies[0]; len(p.Clients) != 0 || len(p.Actors) != 1 || time.Until(p.Deadline) > credentialTestTime || slices.Contains(p.Scope.Methods, "POST") {
		t.Fatalf("%+v", p)
	}
	w.auth["alice"] = dast.AuthFailed
	if used, e := run(); !used || e != "auth_failed" {
		t.Fatal(used, e)
	}
	w.startErr = &session.Error{Code: dast.ErrTargetBlocked}
	if _, e := run(); e != "blocked" {
		t.Fatal(e)
	}
	w.startErr = &session.Error{Code: dast.ErrEgress}
	if used, e := run(); used || e != "" {
		t.Fatal("Warden's own trouble is blamed on the credential:", e)
	}
	w.verified, w.startErr = verify.Result{Error: verify.Unreachable}, nil
	if _, e := run(); e != "unreachable" {
		t.Fatal(e)
	}
	n := len(w.procs)
	owner(t, w.org, fmt.Sprintf(`UPDATE organization SET dast_paused = true WHERE id = '%s'`, w.org))
	if used, _ := run(); used || len(w.procs) != n {
		t.Fatal("signed in although dynamic scans are paused")
	}
	if s := w.logs.String(); strings.Contains(s, targetPassword) {
		t.Fatal("the password is in the logs")
	}
}

// Through River itself: the job runs from its queue, a scheduled scan is
// enqueued in its transaction, and stopping the worker ends a running scan.
func TestDASTThroughRiver(t *testing.T) {
	w := newDynWorld(t)
	ctx := context.Background()
	client, err := NewClient(appPool, Options{ScanTimeout: time.Minute, ScanSlots: 1, DASTSlots: 1, DASTMaxMinutes: 240, Env: w.env, Queues: []string{"dast", "default"}})
	if err != nil {
		t.Fatal(err)
	}
	w.hold, w.started = true, make(chan string, 1)
	owner(t, w.org, fmt.Sprintf(`INSERT INTO dast_schedule (id, org_id, target_id, profile, weekdays, time_of_day, timezone, next_run_at, created_by)
		VALUES ('%s', '%s', '%s', 'passive', '{1}', '02:00', 'UTC', now() - interval '1 minute', '%s')`, uuid.New(), w.org, w.target, w.user))
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.started:
	case <-time.After(20 * time.Second):
		_ = client.StopAndCancel(ctx)
		t.Fatal("the scheduled scan didn't start")
	}
	w.env.StopDAST()
	stop, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := client.Stop(stop); err != nil {
		t.Fatal("the worker didn't stop:", err)
	}
	var id uuid.UUID
	w.one(fmt.Sprintf(`SELECT last_scan_id FROM dast_schedule WHERE org_id = '%s'`, w.org), &id)
	w.settled(id)
	if status, code, _ := w.scanState(id); status != "failed" || code != dast.ErrInterrupted {
		t.Fatal(status, code)
	}
	var attempts int
	var state string
	if err := ownerPool.QueryRow(ctx, `SELECT attempt, state::text FROM river_job WHERE kind = 'run_dast' AND args->>'scan_id' = $1`, id.String()).Scan(&attempts, &state); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || state != "completed" {
		t.Fatal(attempts, state)
	}
}
