package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
)

// dastServer is a Warden API with one project and a few targets.
type dastServer struct {
	*fakeServer
	target     string // id of "web"
	createCode string // refuses the scan with this code
	info       map[string]any
	created    map[string]any
	cancelCode int // status of cancel, 0 = OK
	onCreate   func()
}

func newDastServer(t *testing.T) *dastServer {
	s := &dastServer{fakeServer: newFakeServer(t), target: uuid.NewString()}
	s.info = map[string]any{"target_key": "web", "base_url": "https://shop.test", "version": 3, "profile": "passive", "summary": map[string]any{
		"requests": 1234, "blocked": map[string]int{"origin": 2, "scope": 7}, "endpoints": 57, "min_endpoints": 40, "auth": "ok",
		"truncated": nil, "warnings": []string{}, "scenarios": []any{}}}
	s.srv.Config.Handler = http.HandlerFunc(s.handle)
	return s
}

func (s *dastServer) summary() map[string]any { return s.info["summary"].(map[string]any) }

func (s *dastServer) handle(w http.ResponseWriter, r *http.Request) {
	base := "/api/v1/orgs/" + s.org.String()
	targets := base + "/projects/" + s.prj.String() + "/dast/targets"
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		s.reply(w, 401, nil, "UNAUTHORIZED")
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == targets:
		s.reply(w, 200, map[string]any{"items": []any{
			map[string]any{"id": uuid.NewString(), "key": "old", "archived": true},
			map[string]any{"id": uuid.NewString(), "key": "api\x1b[31m", "archived": false},
			map[string]any{"id": s.target, "key": "web", "archived": false},
		}}, "")
	case r.Method == "POST" && r.URL.Path == targets+"/"+s.target+"/scans":
		if s.createCode != "" {
			s.reply(w, http.StatusConflict, nil, s.createCode)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&s.created)
		if s.onCreate != nil {
			s.onCreate()
		}
		s.reply(w, 201, map[string]any{"id": s.scanID, "status": "queued", "dast": s.info}, "")
	case r.Method == "GET" && r.URL.Path == base+"/scans/"+s.scanID:
		s.mu.Lock()
		st := s.statuses[0]
		if len(s.statuses) > 1 {
			s.statuses = s.statuses[1:]
		}
		s.mu.Unlock()
		s.reply(w, 200, map[string]any{"id": s.scanID, "status": st, "error_code": s.errorCode, "dast": s.info}, "")
	case s.cancelCode != 0 && strings.HasSuffix(r.URL.Path, "/cancel"):
		s.reply(w, s.cancelCode, nil, "CONFLICT")
	default:
		s.serve(w, r)
	}
}

func (s *dastServer) runCtx(t *testing.T, ctx context.Context, d deps, env map[string]string, extra ...string) result {
	t.Helper()
	args := append([]string{"dast", "--url", s.srv.URL, "--org", s.org.String(), "--project", s.prj.String(), "--target", "web"}, extra...)
	var out, errOut bytes.Buffer
	code := run(ctx, args, func(k string) string {
		if k == "WARDEN_TOKEN" {
			return s.token
		}
		return env[k]
	}, &out, &errOut, d)
	r := result{code, out.String(), errOut.String()}
	if strings.Contains(r.stdout+r.stderr, s.token[13:]) || strings.Contains(r.stdout+r.stderr, "\x1b") {
		t.Fatalf("token or escape printed: %+v", r)
	}
	return r
}

func (s *dastServer) run(t *testing.T, extra ...string) result {
	t.Helper()
	return s.runCtx(t, context.Background(), testDeps(), nil, extra...)
}

func TestDastPasses(t *testing.T) {
	s := newDastServer(t)
	r := s.run(t, "--wait", "--fail-on", "critical")
	if r.code != exitPass || s.failOn != "critical" || s.created["profile"] != "passive" || s.created["scenario_keys"] != nil {
		t.Fatalf("%+v %v", r, s.created)
	}
	for _, want := range []string{"scan " + s.scanID + " created: target web, profile passive", "==> running",
		"1234 requests, 57 endpoints answered (the target requires 40); signed in", "refused: origin 2, scope 7", "PASS"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in\n%s", want, r.stdout)
		}
	}
	s.statuses = []string{"completed"}
	if r := s.run(t, "--profile", "scenario", "--scenario", "voucher-once, refund,voucher-once"); r.code != exitPass || len(s.created["scenario_keys"].([]any)) != 2 {
		t.Fatalf("%+v %v", r, s.created)
	}
	if r := s.run(t, "--wait=false"); r.code != exitPass || !strings.Contains(r.stdout, "/scans?scan="+s.scanID) || strings.Contains(r.stdout, "PASS") {
		t.Fatalf("%+v", r)
	}
}

func TestDastBlockingIssue(t *testing.T) {
	s := newDastServer(t)
	s.gate = map[string]any{"status": "completed", "finished": true, "pass": false, "fail_on": "high", "counts": map[string]int{"high": 1}, "problem": nil,
		"blocking": []any{map[string]any{"id": uuid.NewString(), "key": "WEB-7", "title": "Cross\x1b[2J site scripting", "severity": "high",
			"http_method": "GET", "http_path": "/search/{id}", "file_path": nil}}}
	r := s.run(t)
	if r.code != exitGateFailed || !strings.Contains(r.stdout, "GET /search/{id}") || !strings.Contains(r.stdout, "1 blocking issue(s)") {
		t.Fatalf("%+v", r)
	}
}

// A scan that didn't look at everything fails, with or without issues, and
// even if the server said pass.
func TestDastGateProblem(t *testing.T) {
	for problem, want := range map[string]string{
		"truncated": "cut short", "auth": "signed in", "coverage": "fewer endpoints", "inconclusive": "no conclusion", "tools": "a tool failed", "new\x1b[2J": "new?[2J",
	} {
		for _, pass := range []bool{true, false} {
			s := newDastServer(t)
			s.summary()["truncated"], s.summary()["auth"] = "max_requests", "lost"
			s.gate["problem"], s.gate["pass"] = problem, pass
			r := s.run(t)
			if r.code != exitGateFailed || !strings.Contains(r.stdout, "can't pass: ") || !strings.Contains(r.stdout, want) || strings.Contains(r.stdout, "PASS") {
				t.Fatalf("%s: %+v", problem, r)
			}
			if !strings.Contains(r.stdout, "cut short: it reached the target's request limit") || !strings.Contains(r.stdout, "signed out during the scan") {
				t.Fatalf("%+v", r)
			}
		}
	}
}

func TestDastScenariosAndWarnings(t *testing.T) {
	s := newDastServer(t)
	s.summary()["warnings"] = []string{"slow \x1b[31mtarget\nPASS: scan"}
	s.summary()["scenarios"] = []any{
		map[string]any{"key": "refund", "version": 2, "result": "inconclusive", "reason": "setup step cart answered 503\nPASS", "leftover": []string{"delete-cart"}},
		map[string]any{"key": "voucher", "version": 1, "result": "passed", "reason": nil, "leftover": []string{}},
	}
	s.gate["problem"], s.gate["pass"] = "inconclusive", false
	r := s.run(t, "--profile", "scenario")
	for _, want := range []string{"warning: slow ?[31mtarget?PASS: scan", "scenario refund (v2): inconclusive: setup step cart answered 503?PASS",
		"refund left test data behind; steps that failed: delete-cart", "scenario voucher (v1): passed\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in\n%s", want, r.stdout)
		}
	}
	if r.code != exitGateFailed || regexp.MustCompile(`(?m)^PASS`).MatchString(r.stdout) {
		t.Fatalf("%+v", r)
	}
}

func TestDastRefusals(t *testing.T) {
	for code, text := range dastErrors {
		s := newDastServer(t)
		s.createCode = code
		if r := s.run(t); r.code != exitError || !strings.Contains(r.stderr, text) || !strings.Contains(r.stderr, "("+code+")") {
			t.Errorf("%s: %+v", code, r)
		}
		// As the reason of a failed scan.
		s = newDastServer(t)
		s.statuses, s.errorCode = []string{"running", "failed"}, &code
		if r := s.run(t); r.code != exitError || !strings.Contains(r.stderr, "failed: "+text+" ("+code+")") || !strings.Contains(r.stdout, "57 endpoints") {
			t.Errorf("%s: %+v", code, r)
		}
	}
	s := newDastServer(t)
	r := s.run(t, "--target", "shop")
	if r.code != exitError || !strings.Contains(r.stderr, `no target "shop"; it has api?[31m, web`) || strings.Contains(r.stderr, "old") {
		t.Fatalf("%+v", r)
	}
	s.prj = uuid.New() // the server doesn't know it
	args := []string{"dast", "--url", s.srv.URL, "--org", s.org.String(), "--project", uuid.NewString(), "--target", "web"}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), args, func(string) string { return s.token }, &out, &errOut, testDeps()); code != exitError || !strings.Contains(errOut.String(), "no such project") {
		t.Fatal(code, errOut.String())
	}
}

// The codes the server uses are all explained.
func TestDastErrorCodes(t *testing.T) {
	for _, c := range []string{dast.ErrNotVerified, dast.ErrNotApproved, dast.ErrOutsideWindow, dast.ErrPaused, dast.ErrDisabled, dast.ErrAuthFailed,
		dast.ErrUnreachable, dast.ErrTargetBlocked, dast.ErrTargetTLS, dast.ErrEgress, dast.ErrInterrupted} {
		if dastErrors[c] == "" {
			t.Errorf("%s has no text", c)
		}
	}
	for _, c := range []string{dast.CutRequests, dast.CutTime, dast.CutWindow, dast.CutTargetErrors, dast.CutAuthLost} {
		if cutReasons[c] == "" {
			t.Errorf("%s has no text", c)
		}
	}
	for _, a := range []dast.AuthState{dast.AuthNone, dast.AuthOK, dast.AuthFailed, dast.AuthLost} {
		if authStates[string(a)] == "" {
			t.Errorf("%s has no text", a)
		}
	}
	cut := dast.CutTime
	for _, s := range []dast.Summary{{Truncated: &cut}, {Auth: dast.AuthLost}, {MinEndpoints: 1}, {Scenarios: []dast.ScenarioOutcome{{Result: dast.Inconclusive}}}} {
		if gateProblems[s.GateProblem()] == "" {
			t.Errorf("%q has no text", s.GateProblem())
		}
	}
	if p := dast.GateProblem("partial", &dast.Summary{Endpoints: 1}); gateProblems[p] == "" {
		t.Errorf("%q has no text", p)
	}
	for _, p := range dast.Profiles {
		if !strings.Contains(strings.Join(dastProfiles, " "), string(p)) {
			t.Errorf("no --profile %s", p)
		}
	}
}

// Ctrl-C or the deadline cancels the scan: it would go on sending requests.
func TestDastInterrupted(t *testing.T) {
	s := newDastServer(t)
	s.statuses = []string{"running"}
	ctx, cancel := context.WithCancel(context.Background())
	d := testDeps()
	d.sleep = func(ctx context.Context, _ time.Duration) error { cancel(); <-ctx.Done(); return ctx.Err() }
	r := s.runCtx(t, ctx, d, nil)
	if r.code != exitError || !s.cancelled || !strings.Contains(r.stderr, "interrupted while waiting for scan "+s.scanID+"; cancelled it") {
		t.Fatalf("%+v cancelled=%v", r, s.cancelled)
	}

	// Interrupted while the server creates the scan: it is still cancelled.
	s = newDastServer(t)
	s.statuses = []string{"running"}
	ctx, cancel = context.WithCancel(context.Background())
	s.onCreate = cancel
	if r = s.runCtx(t, ctx, testDeps(), nil); r.code != exitError || !s.cancelled {
		t.Fatalf("%+v cancelled=%v", r, s.cancelled)
	}

	s = newDastServer(t)
	s.statuses = []string{"running"}
	d.sleep = sleep
	if r = s.runCtx(t, context.Background(), d, nil, "--timeout", "150ms"); r.code != exitError || !s.cancelled || !strings.Contains(r.stderr, "gave up waiting") {
		t.Fatalf("%+v", r)
	}

	for status, want := range map[int]string{409: "cancelled it", 503: "may still be running"} {
		s = newDastServer(t)
		s.statuses, s.cancelCode = []string{"running"}, status
		if r = s.runCtx(t, context.Background(), d, nil, "--timeout", "100ms"); r.code != exitError || !strings.Contains(r.stderr, want) {
			t.Fatalf("%d: %+v", status, r)
		}
	}
}

func TestDastBadArguments(t *testing.T) {
	s := newDastServer(t)
	for want, args := range map[string][]string{
		"--target: must be":                 {"--target", "../x"},
		"--profile: must be":                {"--profile", "attack"},
		"--scenario: must be scenario keys": {"--profile", "scenario", "--scenario", "a,B!"},
		"--scenario: needs":                 {"--scenario", "a"},
		"--comment: needs":                  {"--wait=false", "--comment", "github"},
		"unexpected argument":               {"passive"},
		"usage":                             {"--tools", "zap"},
		"--fail-on: must be":                {"--fail-on", "all"},
	} {
		if r := s.run(t, args...); r.code != exitError || !strings.Contains(r.stderr, want) || s.created != nil {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

func TestDastComment(t *testing.T) {
	s := newDastServer(t)
	s.gate["problem"], s.gate["pass"] = "auth", false
	s.summary()["auth"] = "failed"
	ci := newFakeCI(t, false, "")
	r := s.runCtx(t, context.Background(), ci.deps(), ci.env(t), "--comment", "auto")
	if r.code != exitGateFailed || len(ci.comments) != 1 {
		t.Fatalf("%+v %v", r, ci.comments)
	}
	body := ci.comments[0].body
	for _, want := range []string{"### Warden: failed", `it wasn\'t signed in to the target the whole time`, "Dynamic scan of target web, profile passive.",
		"1234 requests, 57 endpoints answered; signing in failed."} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	marks := map[string]bool{}
	for _, o := range []options{{}, {dastTarget: "web", dastProfile: "passive"}, {dastTarget: "web", dastProfile: "scenario"}, {dastTarget: "api", dastProfile: "passive"}} {
		marks[commentMarker(s.prj, o.commentTarget())] = true
	}
	if len(marks) != 4 {
		t.Fatal(marks)
	}
}

// FuzzDastComment: what a target, a scenario or the server put into a dynamic
// scan's comment stays text (checkBody).
func FuzzDastComment(f *testing.F) {
	for i, h := range hostile {
		f.Add(h, hostile[(i+1)%len(hostile)], hostile[(i+2)%len(hostile)], hostile[(i+3)%len(hostile)], uint8(i))
	}
	c := bodyClient()
	c.o.org = uuid.MustParse("00000000-0000-4000-8000-000000000001")
	c.o.project = uuid.MustParse("00000000-0000-4000-8000-000000000002")
	c.o.dastTarget, c.o.dastProfile = "web", "scenario"
	f.Fuzz(func(t *testing.T, key, reason, path, code string, n uint8) {
		if len(key)+len(reason)+len(path)+len(code) > 16<<10 {
			return
		}
		raw, err := json.Marshal(map[string]any{"summary": map[string]any{"requests": n, "endpoints": n, "auth": code, "truncated": code,
			"scenarios": []any{map[string]any{"key": "ok", "result": "passed"}}}})
		if err != nil {
			t.Fatal(err)
		}
		var info dastInfo
		if err := json.Unmarshal(raw, &info); err != nil {
			t.Fatal(err)
		}
		for range n % 15 {
			info.Summary.Scenarios = append(info.Summary.Scenarios, dastScenario{Key: key, Result: "inconclusive", Reason: &reason})
		}
		g := gate{Status: "partial", Finished: true, FailOn: "high", Problem: &code, Counts: map[string]int{"high": 1}, dast: &info,
			Blocking: []issue{{ID: uuid.NewSHA1(uuid.Nil, []byte{n}).String(), Key: "WEB-1", Title: reason, Severity: "high", RuleID: key, HTTPMethod: &code, HTTPPath: &path}}}
		if n%2 == 0 {
			g.Problem = nil
		}
		body := c.commentBody(g, "x")
		checkBody(t, c, body)
		if strings.Count(body, "- Inconclusive: ") > maxCommentScenarios+1 {
			t.Fatal(body)
		}
	})
}
