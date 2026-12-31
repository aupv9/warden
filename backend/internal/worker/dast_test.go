package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/scan/importer"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
	"github.com/aupv9/warden/backend/internal/secretbox"
	"github.com/aupv9/warden/backend/internal/worker/dbtest"
)

func zapFinding(rule, path, param string) dast.Finding {
	return dast.Finding{Tool: "zap", RuleID: rule, Title: "Title " + rule, Description: "What it is", Severity: severity.High, Confidence: dast.High,
		Method: "GET", Path: path, Param: param, Evidence: &dast.Evidence{URL: "https://shop.example.com" + path, Match: "match"}}
}

// unitRun is a dastRun whose traffic is over. Its database takes tool runs.
func unitRun(t *testing.T) *dastRun {
	fake := dbtest.Loose(t, dbtest.Step{Prefix: "INSERT INTO scan_tool_run", Affected: 1})
	e := &Env{Now: time.Now, Log: quietLog(), Tx: func(_ context.Context, _ uuid.UUID, fn func(DB) error) error { return fn(fake) }}
	e.DAST.TLS = func(dast.Origin, *dast.TLSInfo, time.Time) engine.Output {
		return engine.Output{Rules: map[string]bool{"expired": true}}
	}
	r := &dastRun{e: e, org: uuid.New(), scan: uuid.New(), log: quietLog(), actorsOf: map[string][]string{}, requestsOf: map[string][]scenario.Request{}, config: dast.DefaultConfig(),
		origin: dast.Origin{Scheme: "https", Host: "shop.example.com", Port: 443}}
	r.row.Target, r.row.Tools, r.row.Profile = "(dast) shop", []string{"zap", "nuclei", "tls"}, dast.Full
	r.guard = newDASTGuard(t.Context(), e, r.org, r.scan, r.log)
	return r
}

func goodTraffic() *dastTraffic {
	return &dastTraffic{session: true, actors: []string{"user"},
		runs: []sandbox.ToolRun{{Tool: "zap", Status: sandbox.Succeeded}},
		outputs: map[string]engine.Output{"zap": {Findings: []dast.Finding{zapFinding("40012", "/search", "q")},
			Rules: map[string]bool{"40012": true, "40018": true}}},
		report: dast.EgressReport{Requests: 9, Auth: map[string]dast.AuthState{"user": dast.AuthOK}, TLS: &dast.TLSInfo{},
			Endpoints: []dast.Endpoint{{Client: "zap", Method: "GET", Path: "/items", Normal: true, Last: 200}}}}
}

// Everything that weakens a scan takes away its proof.
func TestDASTProof(t *testing.T) {
	fixed := func(p dast.Proof) bool { return p.Fixed("zap", "40018", "GET", "/items", "id") }
	if c := unitRun(t).collect(goodTraffic()); !fixed(c.proof) || !c.proof.Fixed("tls", "expired", "GET", "/", "") || c.auth != dast.AuthOK || c.normal != 1 {
		t.Fatalf("%+v", c.proof)
	}
	for name, weaken := range map[string]func(*dastRun, *dastTraffic){
		"truncated":        func(_ *dastRun, tr *dastTraffic) { tr.cut = dast.CutTime },
		"halted":           func(_ *dastRun, tr *dastTraffic) { tr.report.Halted = dast.CutRequests },
		"signed out":       func(_ *dastRun, tr *dastTraffic) { tr.report.Auth["user"] = dast.AuthLost },
		"never signed in":  func(_ *dastRun, tr *dastTraffic) { tr.report.Auth["user"] = dast.AuthFailed },
		"actor not listed": func(_ *dastRun, tr *dastTraffic) { tr.report.Auth = nil },
		"too few endpoints": func(r *dastRun, _ *dastTraffic) {
			r.config.MinEndpoints = 2
		},
		"another tool's finding": func(_ *dastRun, tr *dastTraffic) {
			out := tr.outputs["zap"]
			out.Findings = append(out.Findings, dast.Finding{Tool: "scenario", RuleID: "biz.x", Method: "GET", Path: "/", Severity: severity.Low})
			tr.outputs["zap"] = out
		},
		"tool failed": func(_ *dastRun, tr *dastTraffic) { delete(tr.outputs, "zap") },
	} {
		r, tr := unitRun(t), goodTraffic()
		weaken(r, tr)
		if c := r.collect(tr); fixed(c.proof) {
			t.Errorf("%s: still proves a fix", name)
		}
	}
	old := maxDASTFindings
	defer func() { maxDASTFindings = old }()
	maxDASTFindings = 0
	if c := unitRun(t).collect(goodTraffic()); fixed(c.proof) || len(c.findings) != 0 || !c.partial {
		t.Error("dropped findings still prove a fix")
	}
}

// A scenario proves itself only with its own actors signed in, a full run and
// a conclusive outcome, and only for scenarios that were asked for.
func TestDASTScenarioProof(t *testing.T) {
	setup := func() (*dastRun, *dastTraffic) {
		r := unitRun(t)
		r.row.Profile, r.row.Tools = dast.Scenario, []string{"scenario"}
		r.actorsOf = map[string][]string{"orders": {"alice", "bob"}, "refund": {"carol"}}
		r.requestsOf = map[string][]scenario.Request{
			"orders": {{Step: "make", Method: "POST", Path: "/orders"}, {Step: "read", Method: "GET", Path: "/orders/{o}"}},
			"refund": {{Step: "ask", Method: "POST", Path: "/refunds"}},
		}
		asked := []engine.Scenario{{Key: "orders", Version: 3}, {Key: "refund", Version: 1}}
		pass := func(k string) dast.ScenarioOutcome {
			return dast.ScenarioOutcome{Key: k, Version: 99, Result: dast.Passed}
		}
		return r, &dastTraffic{session: true, asked: asked, actors: []string{"alice", "bob", "carol"},
			runs: []sandbox.ToolRun{{Tool: "scenario", Status: sandbox.Succeeded}},
			outputs: map[string]engine.Output{"scenario": {Outcomes: []dast.ScenarioOutcome{pass("orders"), pass("refund"), pass("intruder")},
				Passed:   map[[2]string]bool{{"biz.orders", "a1"}: true, {"biz.refund", "a1"}: true, {"biz.intruder", "a1"}: true},
				Findings: []dast.Finding{{Tool: "scenario", RuleID: "biz.intruder", Method: "GET", Path: "/", Severity: severity.Low}}}},
			report: dast.EgressReport{Auth: map[string]dast.AuthState{"alice": "ok", "bob": "ok", "carol": "ok"}, Endpoints: []dast.Endpoint{
				{Client: "scenario", Method: "POST", Path: "/orders", Requests: 1, Last: 201, Normal: true},
				{Client: "scenario", Method: "GET", Path: "/orders/{id}", Requests: 1, Last: 403},
				{Client: "scenario", Method: "POST", Path: "/refunds", Requests: 1, Last: 422, Normal: true}}}}
	}
	fixed := func(c collected, key string) bool { return c.proof.Fixed("scenario", "biz."+key, "GET", "/", "a1") }

	r, tr := setup()
	c := r.collect(tr)
	if !fixed(c, "orders") || !fixed(c, "refund") || fixed(c, "intruder") || len(c.findings) != 0 || len(c.outcomes) != 2 || c.outcomes[0].Version != 3 {
		t.Fatalf("%+v %+v", c.proof, c.outcomes)
	}
	r, tr = setup()
	tr.report.Auth["bob"] = dast.AuthLost
	if c := r.collect(tr); fixed(c, "orders") || !fixed(c, "refund") || c.outcomes[0].Result != dast.Inconclusive {
		t.Error("a signed-out actor's scenario counts, or takes another one with it")
	}
	// The runner's word alone doesn't count, for the asserted step or another;
	// nor when the scenario was violated elsewhere.
	for name, hide := range map[string]func(*dastTraffic){
		"never sent":     func(tr *dastTraffic) { tr.report.Endpoints = tr.report.Endpoints[:1:1] },
		"never answered": func(tr *dastTraffic) { tr.report.Endpoints[1].Last = 0 },
		"another tool's": func(tr *dastTraffic) { tr.report.Endpoints[1].Client = "zap" },
		"setup unseen":   func(tr *dastTraffic) { tr.report.Endpoints = tr.report.Endpoints[1:] },
		"signed out":     func(tr *dastTraffic) { tr.report.Auth["bob"] = dast.AuthLost },
	} {
		r, tr = setup()
		hide(tr)
		tr.outputs["scenario"].Outcomes[0].Asserts = []dast.AssertOutcome{{ID: "a1", Result: dast.Passed}}
		if c := r.collect(tr); fixed(c, "orders") || c.outcomes[0].Result != dast.Inconclusive || c.outcomes[0].Reason == nil || c.outcomes[0].Asserts[0].Result != dast.Inconclusive {
			t.Errorf("%s: %+v", name, c.outcomes[0])
		}
		tr.outputs["scenario"].Outcomes[0].Result = dast.Violated
		if c := r.collect(tr); fixed(c, "orders") || c.outcomes[0].Result != dast.Violated {
			t.Errorf("%s, violated: %+v", name, c.outcomes[0])
		}
	}
	r, tr = setup()
	delete(r.requestsOf, "orders")
	if c := r.collect(tr); fixed(c, "orders") {
		t.Error("a scenario nobody knows proves something")
	}
	r, tr = setup()
	tr.cut = dast.CutRequests
	if c := r.collect(tr); fixed(c, "orders") {
		t.Error("a cut scan proves a scenario")
	}
	r, tr = setup()
	tr.outputs["scenario"].Outcomes[0].Result = "splendid"
	if c := r.collect(tr); fixed(c, "orders") || c.outcomes[0].Result != dast.Inconclusive {
		t.Error("an unknown result counts")
	}
}

func TestDynamicTargetPrefix(t *testing.T) {
	if key, ok := notify.DynamicTarget(dast.TargetName("shop")); !ok || key != "shop" {
		t.Error("notify and dast disagree on a dynamic target's prefix")
	}
	if _, ok := notify.DynamicTarget("ghcr.io/acme/dast"); ok {
		t.Error("an image is taken for a dynamic target")
	}
}

func TestWorstAuth(t *testing.T) {
	s := map[string]dast.AuthState{"a": "ok", "b": "lost", "c": "failed", "d": "??"}
	for want, used := range map[dast.AuthState][]string{"none": nil, "ok": {"a"}, "lost": {"a", "b"}, "failed": {"b", "c"}} {
		if got := worstAuth(s, used); got != want {
			t.Errorf("%v: %s", used, got)
		}
	}
	if worstAuth(s, []string{"d"}) != dast.AuthFailed || worstAuth(s, []string{"nobody"}) != dast.AuthFailed {
		t.Error("an unknown state counts as signed in")
	}
}

func TestPickScenarios(t *testing.T) {
	r := unitRun(t)
	r.e.DAST.ParseScenario = fakeParseScenario
	r.row.Credentials = []dastCredential{{Actor: "alice"}}
	row := func(key, actor string, enabled, approved bool) dastScenarioRow {
		return dastScenarioRow{Key: key, Version: 1, Enabled: enabled, Approved: approved, Body: []byte(key + " " + actor)}
	}
	r.row.Scenarios = []dastScenarioRow{row("good", "alice", true, true), row("off", "alice", false, true), row("draft", "alice", true, false),
		row("nobody", "bob", true, true), {Key: "renamed", Version: 1, Enabled: true, Approved: true, Body: []byte("other alice")}}
	keys := func() (run, not []string) {
		for _, s := range r.scenarios {
			run = append(run, s.Key)
		}
		for _, o := range r.outcomes {
			if o.Result != dast.Inconclusive || o.Reason == nil {
				t.Errorf("%+v", o)
			}
			not = append(not, o.Key)
		}
		r.scenarios, r.outcomes = nil, nil
		return run, not
	}
	if err := r.pickScenarios(nil); err != nil {
		t.Fatal(err)
	}
	if run, not := keys(); !slices.Equal(run, []string{"good"}) || !slices.Equal(not, []string{"nobody", "renamed"}) || len(r.warnings) != 1 {
		t.Error("all:", run, not, r.warnings)
	}
	if err := r.pickScenarios([]string{"good", "draft", "off", "gone"}); err != nil {
		t.Fatal(err)
	}
	if run, not := keys(); !slices.Equal(run, []string{"good"}) || !slices.Equal(not, []string{"off", "draft", "gone"}) {
		t.Error("chosen:", run, not)
	}
	var f *dastFailure
	if err := r.pickScenarios([]string{"draft"}); !errors.As(err, &f) || f.code != dast.ErrNotApproved {
		t.Error("ran without an approved scenario:", err)
	}
}

// fakeParseScenario reads "key actor actor …".
func fakeParseScenario(body []byte) (scenario.Info, []scenario.Problem) {
	f := strings.Fields(string(body))
	if len(f) == 0 {
		return scenario.Info{}, []scenario.Problem{{Message: "empty"}}
	}
	return scenario.Info{Key: f[0], Actors: f[1:], Requests: []scenario.Request{{Step: "s", Method: "GET", Path: "/orders/{o}"}}}, nil
}

func screenedSample(secret string) *collected {
	reason := "answered " + secret
	f := zapFinding("40012", "/reset/"+secret, "q")
	f.Description = "The page\nshows " + secret
	f.Evidence = &dast.Evidence{URL: "https://x/" + secret, RequestLine: "GET /" + secret, Match: "ok", Attack: secret,
		RequestHeaders: map[string]string{"origin": secret}, ResponseHeaders: map[string]string{"location": "/?t=" + secret, "server": "nginx"},
		Steps: []dast.StepEvidence{{ID: "s1", Request: "GET /", Expected: "403", Actual: secret}}}
	fs, _ := results.FingerprintDAST("(dast) shop", []dast.Finding{f, zapFinding("10038", "/items", "")})
	return &collected{findings: fs, warnings: []string{"zap: " + secret, "fine"}, endpoints: []dast.Endpoint{{Path: "/reset/" + secret}, {Path: "/items"}},
		outcomes: []dast.ScenarioOutcome{{Key: "k", Reason: &reason, Leftover: []string{secret}, Asserts: []dast.AssertOutcome{{ID: "a1"}}}},
		proof:    dast.Proof{Complete: true}}
}

// secretLines is a Gitleaks that finds secret.
func secretLines(s *importer.Screen, secret string) (out []importer.Lines) {
	for i, l := range strings.Split(string(s.Bytes()), "\n") {
		if strings.Contains(l, secret) {
			out = append(out, importer.Lines{Start: i + 1, End: i + 1})
		}
	}
	return out
}

func dump(t testing.TB, c *collected) string {
	b, err := json.Marshal([]any{c.findings, c.endpoints, c.outcomes, c.warnings})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDASTScreening(t *testing.T) {
	secret := st.FakeSecret
	c := screenedSample(secret)
	id := c.findings[0].Fingerprint
	s := importer.NewScreen(dastStrings(c))
	matched, _ := s.Matched(secretLines(s, secret))
	applyScreen(c, matched)
	if out := dump(t, c); strings.Contains(out, secret) {
		t.Fatal("a secret is stored:", out)
	}
	f := c.findings[0]
	if len(c.findings) != 2 || f.Fingerprint != id || !f.Withheld || f.Path != withheldPath || f.Title != "Title 40012" || f.Evidence.Match != "ok" ||
		f.Evidence.ResponseHeaders["server"] != "nginx" || len(c.endpoints) != 1 || c.warnings[1] != "fine" || !c.proof.Complete {
		t.Errorf("%+v", c)
	}
	// A rule id that looks like a secret drops the finding, and with it the proof.
	c = screenedSample("x")
	c.findings[1].RuleID = secret
	s = importer.NewScreen(dastStrings(c))
	matched, _ = s.Matched(secretLines(s, secret))
	if applyScreen(c, matched); len(c.findings) != 1 || c.proof.Complete || !c.partial {
		t.Errorf("%+v", c.proof)
	}

	// Without a screening nothing the target wrote is kept.
	c = screenedSample(secret)
	withoutTexts(c)
	if out := dump(t, c); strings.Contains(out, secret) || strings.Contains(out, "nginx") || strings.Contains(out, "What it is") {
		t.Fatal("unscreened text is stored:", out)
	}
	if c.findings[0].Fingerprint != id || c.findings[1].Path != "/items" || len(c.warnings) != 1 {
		t.Errorf("%+v", c)
	}
	for p, want := range map[string]bool{"/": true, "/api/v1/users/{id}": true, "/order-items": true, "/getOrder": true, "/index.html": true,
		"/" + secret: false, "/t/0a1b2c3d4e5f": false, "/Zm9vYmFyCg==": false, "/" + strings.Repeat("a", 40): false} {
		if plainPath(p) != want {
			t.Errorf("plainPath(%q) = %v", p, !want)
		}
	}
}

// Whichever lines Gitleaks reports, no text on one of them is kept.
func FuzzDASTScreen(f *testing.F) {
	f.Add("/a", "q", "title", "one\ntwo", "attack", "match", "warn", uint16(3), uint16(5))
	f.Add("/a/b", "", "/a/b", "\n\n", "x\ny", "x", "x\ny", uint16(1), uint16(1))
	f.Fuzz(func(t *testing.T, path, param, title, text, attack, match, warn string, from, to uint16) {
		in := zapFinding("1", path, param)
		in.Title, in.Description, in.Remediation = title, text, match
		in.Evidence = &dast.Evidence{URL: path, Attack: attack, Match: match, ResponseHeaders: map[string]string{"server": text},
			Steps: []dast.StepEvidence{{Actual: attack, Expected: warn}}}
		fs, _ := results.FingerprintDAST("(dast) shop", []dast.Finding{in})
		c := &collected{findings: fs, warnings: cleanWarnings([]string{warn}), endpoints: results.CleanEndpoints([]dast.Endpoint{{Method: "GET", Path: path}}),
			outcomes: []dast.ScenarioOutcome{cleanOutcome(dast.ScenarioOutcome{Key: "k", Reason: &warn, Leftover: []string{attack}})}}
		s := importer.NewScreen(dastStrings(c))
		// The strings a match on lines lo to hi touches.
		lo, hi := int(from%64), int(to%64)
		hit, line := map[string]bool{}, 1
		seen := map[string]bool{"": true}
		for _, str := range dastStrings(c) {
			if seen[str] {
				continue
			}
			seen[str] = true
			last := line + strings.Count(str, "\n")
			if line <= max(lo, hi) && last >= lo {
				hit[str] = true
			}
			line = last + 1
		}
		matched, n := s.Matched([]importer.Lines{{Start: lo, End: hi}})
		if n != len(hit) {
			t.Fatalf("%d strings matched, want %d", n, len(hit))
		}
		applyScreen(c, matched)
		for _, kept := range dastStrings(c) {
			if hit[kept] && kept != withheldText && kept != withheldPath {
				t.Fatalf("%q is on lines %d to %d and was kept", kept, lo, hi)
			}
		}
	})
}

func TestWriteDASTFiles(t *testing.T) {
	src := filepath.Join(t.TempDir(), "zap", "src")
	if err := writeDASTFiles(src, map[string][]byte{"plan.yaml": []byte("a"), "rules/x.yaml": []byte("b")}); err != nil {
		t.Fatal(err)
	}
	for p, mode := range map[string]os.FileMode{"plan.yaml": 0o444, "rules": fs.ModeDir | 0o755, "rules/x.yaml": 0o444} {
		if fi, err := os.Stat(filepath.Join(src, p)); err != nil || fi.Mode() != mode {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	for _, name := range []string{"../x", "/etc/x", ".", "a/../../x"} {
		if err := writeDASTFiles(filepath.Join(t.TempDir(), "src"), map[string][]byte{name: nil}); err == nil {
			t.Errorf("%q written", name)
		}
	}
}

type panicTool struct{ engine.Tool }

func (panicTool) Parse(string, engine.Input) (engine.Output, error) { panic("boom") }

func TestParseDASTHostileReport(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "r.json")
	_ = os.WriteFile(report, []byte("{}"), 0o600)
	if _, err := parseDAST(panicTool{}, report, engine.Input{}); err == nil {
		t.Error("a panic isn't an error")
	}
	link := filepath.Join(dir, "link.json")
	_ = os.Symlink(report, link)
	for _, p := range []string{link, dir, filepath.Join(dir, "none")} {
		if _, err := parseDAST(panicTool{}, p, engine.Input{}); err == nil || strings.Contains(err.Error(), "panicked") {
			t.Errorf("%s was parsed: %v", p, err)
		}
	}
	big := filepath.Join(dir, "big.json")
	_ = os.WriteFile(big, nil, 0o600)
	_ = os.Truncate(big, engine.MaxReport+1)
	if _, err := parseDAST(panicTool{}, big, engine.Input{}); err == nil || strings.Contains(err.Error(), "panicked") {
		t.Error("an oversized report was parsed")
	}
}

func TestFitSummary(t *testing.T) {
	reason := strings.Repeat("\u20ac", 300)
	var s dast.Summary
	for i := range 200 {
		o := dast.ScenarioOutcome{Key: fmt.Sprint("s", i), Result: dast.Passed, Reason: &reason}
		if i == 199 {
			o.Result = dast.Inconclusive
		}
		s.Scenarios = append(s.Scenarios, o)
	}
	for range maxDASTWarnings {
		s.Warnings = append(s.Warnings, reason)
	}
	fitSummary(&s)
	if n := results.JSONSize(s); n > maxDASTSummary {
		t.Fatal(n)
	}
	if s.GateProblem() != "inconclusive" {
		t.Error("the gate lost the inconclusive scenario")
	}
}

// Warden's own services are denied by address, or no scan starts.
func TestOwnAddresses(t *testing.T) {
	cfg := &config.Config{}
	pw := st.FakeSecret
	cfg.Database.DSN = "postgres://u:" + pw + "@db.internal:5432/warden"
	cfg.Storage.Endpoint, cfg.Storage.PublicEndpoint = "http://s3.internal:8333", "https://files.example.com"
	cfg.OIDC.Issuer, cfg.SMTP.Host, cfg.SMTP.PublicBaseURL = "https://id.example.com/realms/x", "10.0.0.25", "https://warden.internal"
	var logs bytes.Buffer
	o := newOwnAddresses(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	o.interfaces = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(172, 19, 0, 7), Mask: net.CIDRMask(16, 32)}}, nil
	}
	reserved := func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("10.0.0.5")}, nil
	}
	o.reserved = reserved
	hosts := map[string]string{"db.internal": "10.0.0.5", "s3.internal": "fd12::8", "id.example.com": "203.0.113.7", "warden.internal": "10.0.0.9", "files.example.com": "8.8.4.4"}
	o.lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		ip, ok := hosts[h]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	denied := func() string {
		p, err := o.resolve(t.Context())
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, d := range p.Deny {
			out = append(out, d.String())
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	want := "10.0.0.25/32 10.0.0.5/32 10.0.0.9/32 172.19.0.1/32 172.19.0.7/32 203.0.113.7/32 fd12::8/128"
	if got := denied(); got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	// A resolver that fails later changes nothing.
	delete(hosts, "db.internal")
	if got := denied(); got != want {
		t.Fatal(got)
	}
	o.reserved = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("docker is away") }
	if got := denied(); got != "docker is away" {
		t.Fatal("started without the host's address:", got)
	}
	o.reserved = reserved
	o.last = map[string][]netip.Addr{}
	if got := denied(); !strings.Contains(got, "database doesn't resolve") || strings.Contains(got, pw) || strings.Contains(logs.String(), pw) {
		t.Fatal("started without the database's address:", got)
	}

	file := filepath.Join(t.TempDir(), "resolv.conf")
	_ = os.WriteFile(file, []byte("# x\nnameserver 127.0.0.11\nnameserver 10.1.1.1\nnameserver fd00::53\nnameserver fe80::1%eth0\nnameserver\noptions x\n"), 0o600)
	if got := systemResolvers(file); !slices.Equal(got, []string{"10.1.1.1:53", "[fd00::53]:53"}) {
		t.Error(got)
	}
	// In a container of a user-defined network, Docker's is the only one; its
	// comment tells where that forwards to.
	const embedded = "# Generated by Docker Engine.\n\nnameserver 127.0.0.11\noptions ndots:0\n\n# Based on host file: '/etc/resolv.conf' (internal resolver)\n"
	for comment, want := range map[string]string{
		"# ExtServers: [host(203.0.113.53) 10.9.9.9 fd00::53]\n# Overrides: []": "[203.0.113.53:53 10.9.9.9:53 [fd00::53]:53]",
		"# ExtServers: [host(127.0.0.53)]":                                      "[]", // systemd-resolved
		"# ExtServers: [x host( )]":                                             "[]",
		"":                                                                      "[]",
	} {
		_ = os.WriteFile(file, []byte(embedded+comment+"\n"), 0o600)
		if got := systemResolvers(file); fmt.Sprint(got) != want {
			t.Errorf("%q: %v", comment, got)
		}
	}
}

func TestDASTNextRun(t *testing.T) {
	from := time.Date(2026, 3, 27, 12, 0, 0, 0, time.UTC) // a Friday; Berlin changes its clocks on Sunday the 29th
	for _, c := range []struct {
		days []int
		at   string
		zone string
		want string
	}{
		{[]int{5}, "13:30", "UTC", "2026-03-27T13:30:00Z"},
		{[]int{5}, "12:00", "UTC", "2026-04-03T12:00:00Z"},
		{[]int{1, 7}, "03:00", "Europe/Berlin", "2026-03-29T01:00:00Z"},
		{[]int{6}, "02:00", "Asia/Ho_Chi_Minh", "2026-03-27T19:00:00Z"},
	} {
		got, err := dast.NextRun(c.days, c.at, c.zone, from)
		if err != nil || got.Format(time.RFC3339) != c.want {
			t.Errorf("%+v: %s %v", c, got, err)
		}
	}
	for _, zone := range []string{"", "Local", "Mars/Base"} {
		if _, err := dast.NextRun([]int{1}, "01:00", zone, from); err == nil {
			t.Errorf("zone %q accepted", zone)
		}
	}
}

// A sealed secret opens only for its own row, and no error quotes it.
func TestOpenDASTCredential(t *testing.T) {
	keys, err := secretbox.Parse("k1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	org, id := uuid.New(), uuid.New()
	ad := func(org, id uuid.UUID) []byte {
		return []byte("dast_credential\x00" + org.String() + "\x00" + id.String() + "\x00secret_enc")
	}
	enc, keyID, err := keys.Seal([]byte(`{"password":"`+st.FakeSecret+`"}`), ad(org, id))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := dast.OpenCredential(keys, org, id, keyID, enc); err != nil || s.Password != st.FakeSecret {
		t.Fatal(err)
	}
	if _, err := dast.OpenCredential(keys, org, uuid.New(), keyID, enc); err == nil {
		t.Error("opened for another row")
	}
	enc, keyID, _ = keys.Seal([]byte(st.FakeSecret), ad(org, id))
	if _, err := dast.OpenCredential(keys, org, id, keyID, enc); err == nil || strings.Contains(err.Error(), st.FakeSecret[:4]) {
		t.Error("error:", err)
	}
	if _, err := dast.OpenCredential(nil, org, id, keyID, enc); err == nil {
		t.Error("opened without a key")
	}
}

func TestNewDASTSettings(t *testing.T) {
	cfg := &config.Config{}
	if s, err := newDASTSettings(cfg, nil, DockerSandbox{}, quietLog()); err != nil || s.Enabled || s.Egress != nil {
		t.Fatal("off:", err)
	}
	cfg.DAST.Enabled = true
	if _, err := newDASTSettings(cfg, nil, noEgress{}, quietLog()); err == nil || !strings.Contains(err.Error(), "egress proxy") {
		t.Fatal("a backend without a proxy was accepted:", err)
	}
	cfg.App.Env = config.EnvProd
	if _, err := newDASTSettings(cfg, nil, noEgress{}, quietLog()); err == nil || !strings.Contains(err.Error(), "WARDEN_DAST__IMAGES") {
		t.Fatal("prod without images was accepted:", err)
	}
}

type noEgress struct{}

func (noEgress) Run(context.Context, sandbox.ToolSpec, sandbox.RunConfig) sandbox.ToolRun {
	return sandbox.ToolRun{}
}
func (noEgress) Kill(string, string) {}
