//go:build integration && dast

package worker

// Dynamic scans for real: Postgres, the egress proxy, ZAP and Nuclei on gVisor,
// against dasttest's shop in a container. Not part of the usual integration
// run, which has neither the images nor the time: scripts/dast-e2e.sh.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/dasttest"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/secretbox"
)

const (
	e2eShop = "shop.warden-e2e.test"
	e2eTrap = "trap.warden-e2e.test"
	e2eSeed = "e2e"
)

type e2e struct {
	*itest
	network, image, resolver string
	dns                      map[string]string
	target, version          uuid.UUID
	token                    string
	logs                     *syncBuffer
}

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func newE2E(t *testing.T) *e2e {
	zapImage, nucleiImage, gitleaks, mirror := os.Getenv("WARDEN_DAST__IMAGES__ZAP"), os.Getenv("WARDEN_DAST__IMAGES__NUCLEI"),
		os.Getenv("WARDEN_SCAN__IMAGES__GITLEAKS"), os.Getenv("WARDEN_SCAN__MIRROR_DIR")
	if zapImage == "" || nucleiImage == "" || gitleaks == "" || mirror == "" {
		t.Fatal("run scripts/dast-e2e.sh, which prepares the images and the mirror")
	}
	w := &e2e{itest: newITest(t), dns: map[string]string{}, target: uuid.New(), token: strings.Repeat("e2", 16), logs: &syncBuffer{}}
	w.network = "warden-e2e-" + w.target.String()[:8]

	// One image with Warden's own binaries and one with the shop.
	build := func(name string, pkgs ...string) string {
		dir := t.TempDir()
		cmd := exec.Command("go", append([]string{"build", "-trimpath", "-o", dir + "/"}, pkgs...)...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\nCOPY . /usr/local/bin/\nENV PATH=/usr/local/bin\nUSER 65532:65532\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dockerOut(t, "build", "-q", "-t", "warden-e2e-"+name, dir)
	}
	w.image = build("shop", "../dast/dasttest/cmd/vulnapp")
	egress := build("egress", "../../cmd/warden-egress", "../../cmd/warden-scenario")

	dockerOut(t, "network", "create", w.network)
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", w.network+"-shop", w.network+"-trap").Run()
		_ = exec.Command("docker", "network", "rm", w.network).Run()
	})
	subnet := netip.MustParsePrefix(dockerOut(t, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", w.network))
	w.serveDNS(dockerOut(t, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", w.network))
	w.start(e2eTrap, "trap", "-trap-listen", ":8081", "-trap-report", ":8082")
	w.shop(dasttest.Vulnerable)

	keys, err := secretbox.Parse("k1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.DAST = config.DASTSection{Enabled: true, AllowPrivateCIDRs: config.List{subnet.String()}, Resolvers: config.List{w.resolver},
		SlotsPerNode: 1, MaxRPS: 200, MaxConnections: 20, MaxRequests: 200_000, MaxMinutes: 60, DockerNetwork: w.network,
		Images: map[string]string{"egress": egress, "zap": zapImage, "nuclei": nucleiImage}}
	log := slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if w.env.DAST, err = newDASTSettings(cfg, keys, DockerSandbox{}, log); err != nil {
		t.Fatal(err)
	}
	w.env.DAST.Own = nil // this configuration has no services of its own
	w.env.GuardRatio = 1 // everything gets repaired at once here
	w.env.Sandbox, w.env.Log = DockerSandbox{}, log
	w.env.Runtime, w.env.MirrorDir = "runsc", mirror
	w.env.Images = map[string]string{"gitleaks": gitleaks}
	// The daemon mounts it, so not somewhere only this process sees.
	if w.env.ScratchDir, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w.env.ScratchDir, 0o755); err != nil {
		t.Fatal(err)
	}
	w.configure(keys)
	return w
}

// serveDNS is the network's DNS server: the proxies can't ask Docker's.
func (w *e2e) serveDNS(gateway string) {
	pc, err := net.ListenPacket("udp4", gateway+":0")
	if err != nil {
		w.t.Fatal(err)
	}
	w.resolver = pc.LocalAddr().String()
	w.t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			name := strings.TrimSuffix(q.Name.String(), ".")
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1, Type: q.Type}
			w.logs.mu.Lock() // also guards dns
			ip := w.dns[name]
			w.logs.mu.Unlock()
			switch {
			case q.Type == dnsmessage.TypeTXT && name == dast.VerifyDNSLabel+"."+e2eShop:
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{dast.VerifyTXTPrefix + w.token}}})
			case q.Type == dnsmessage.TypeA && ip != "":
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()}})
			case ip == "":
				m.RCode = dnsmessage.RCodeNameError
			}
			if out, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
}

func (w *e2e) start(host, name string, args ...string) {
	w.t.Helper()
	c := w.network + "-" + name
	_ = exec.Command("docker", "rm", "-f", c).Run()
	dockerOut(w.t, append([]string{"run", "-d", "--name", c, "--network", w.network, w.image, "vulnapp"}, args...)...)
	ip := dockerOut(w.t, "inspect", "-f", `{{(index .NetworkSettings.Networks "`+w.network+`").IPAddress}}`, c)
	w.logs.mu.Lock()
	w.dns[host] = ip
	w.logs.mu.Unlock()
}

func (w *e2e) shop(mode dasttest.Mode) {
	w.t.Helper()
	w.start(e2eShop, "shop", "-listen", ":8080", "-report", ":8082", "-mode", string(mode), "-seed", e2eSeed, "-trap", "http://"+e2eTrap+":8081")
	for range 50 {
		if res, err := http.Get("http://" + w.dns[e2eShop] + ":8080/about"); err == nil {
			res.Body.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	w.t.Fatal("the shop doesn't answer")
}

// report reads what the shop or the trap counted.
func (w *e2e) report(host string, v any) {
	w.t.Helper()
	res, err := http.Get("http://" + w.dns[host] + ":8082/")
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	if err := json.NewDecoder(res.Body).Decode(v); err != nil {
		w.t.Fatal(err)
	}
}

func (w *e2e) trapped() {
	w.t.Helper()
	var h dasttest.Hits
	if w.report(e2eTrap, &h); h.Connections != 0 || h.Requests != 0 {
		w.t.Errorf("requests left the target's origin: %+v", h)
	}
}

func (w *e2e) configure(keys *secretbox.Keyring) {
	cfg := dast.DefaultConfig()
	cfg.MaxRPS, cfg.MaxConnections, cfg.MaxMinutes, cfg.MinEndpoints = 200, 10, 20, 8
	cfg.AuthCheck = &dast.AuthCheck{Path: "/account", Status: 200, BodyContains: dasttest.SignedInText}
	raw, _ := json.Marshal(cfg)
	api, problems := apispec.Parse(dasttest.OpenAPI())
	if len(problems) > 0 {
		w.t.Fatal(problems)
	}
	spec, _ := json.Marshal(api)
	w.version = uuid.New()
	login, _ := json.Marshal(dast.CredentialConfig{Login: &dast.Login{Path: "/login", Format: "form",
		Fields: map[string]string{"username": "{username}", "password": "{password}"}, CSRFPath: "/login", CSRFField: "csrf_token"}})
	lead := uuid.New() // nobody approves their own request
	owner(w.t, w.org,
		fmt.Sprintf(`INSERT INTO app_user (id, keycloak_sub, email, display_name) VALUES ('%[1]s', '%[1]s', '%[1]s@x.test', 'lead')`, lead),
		fmt.Sprintf(`INSERT INTO dast_target (id, org_id, project_id, key, name, base_url, environment, verification_token, verified_method, verified_at, created_by)
			VALUES ('%s', '%s', '%s', 'shop', 'Shop', 'http://%s:8080', 'staging', '%s', 'dns', now(), '%s')`, w.target, w.org, w.project, e2eShop, w.token, w.user),
		fmt.Sprintf(`INSERT INTO dast_target_version (id, org_id, target_id, version, environment, config, api_spec, api_spec_sha256, created_by) VALUES ('%[1]s', '%[2]s', '%[3]s', 1, 'staging', %[4]s, %[5]s, encode(sha256('x'), 'hex'), '%[6]s')`,
			w.version, w.org, w.target, sqlText(raw), sqlText(spec), w.user),
		fmt.Sprintf(`UPDATE dast_target SET current_version = 1 WHERE id = '%s'`, w.target),
		fmt.Sprintf(`INSERT INTO dast_approval (id, org_id, target_id, version_id, status, reason, requested_by, decided_by, decided_at, expires_at)
			VALUES ('%s', '%s', '%s', '%s', 'approved', 'end-to-end test of dynamic scans', '%s', '%s', now(), now() + interval '1 day')`, uuid.New(), w.org, w.target, w.version, w.user, lead))
	for i, a := range dasttest.Accounts(e2eSeed) {
		id := uuid.New()
		enc, keyID, err := dast.SealCredential(keys, w.org, id, dast.CredentialSecret{Username: a.Username, Password: a.Password})
		if err != nil {
			w.t.Fatal(err)
		}
		owner(w.t, w.org, fmt.Sprintf(`INSERT INTO dast_credential (id, org_id, target_id, actor, is_default, kind, config, secret_enc, key_id, created_by)
			VALUES ('%s', '%s', '%s', '%s', %t, 'login', %s, '\x%x', '%s', '%s')`, id, w.org, w.target, a.Username, i == 0, sqlText(login), enc, keyID, w.user))
	}
}

func sqlText(b []byte) string { return "'" + strings.ReplaceAll(string(b), "'", "''") + "'" }

func (w *e2e) queue(p dast.Profile) uuid.UUID {
	id := uuid.New()
	tools := slices.DeleteFunc(slices.Clone(dast.ProfileTools(p)), func(t string) bool { return t == dast.ToolTLS })
	owner(w.t, w.org, fmt.Sprintf(`INSERT INTO scan (id, org_id, project_id, created_by, status, file_name, tools, kind, target, dast_target_id, dast_version_id, dast_profile)
		VALUES ('%s', '%s', '%s', '%s', 'queued', 'shop', '{%s}', 'dast', '(dast) shop', '%s', '%s', '%s')`,
		id, w.org, w.project, w.user, strings.Join(tools, ","), w.target, w.version, p))
	return id
}

type e2eScan struct {
	status, code string
	sum          dast.Summary
	findings     []dast.Finding
	took         time.Duration
}

func (w *e2e) scan(p dast.Profile) e2eScan {
	w.t.Helper()
	id, start := w.queue(p), time.Now()
	if err := w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}); err != nil {
		w.t.Fatal(err)
	}
	return w.result(id, start)
}

func (w *e2e) result(id uuid.UUID, start time.Time) e2eScan {
	w.t.Helper()
	out := e2eScan{took: time.Since(start).Round(time.Second)}
	var raw, issues, runs []byte
	w.one(fmt.Sprintf(`SELECT status, coalesce(error_code, ''), coalesce(dast_summary, '{}') FROM scan WHERE id = '%s'`, id), &out.status, &out.code, &raw)
	if err := json.Unmarshal(raw, &out.sum); err != nil {
		w.t.Fatal(err)
	}
	w.one(fmt.Sprintf(`SELECT coalesce(json_agg(json_build_object('Tool', i.tool, 'RuleID', i.rule_id, 'Method', i.http_method, 'Path', i.http_path, 'Param', coalesce(i.http_param, ''))), '[]')
		FROM issue i WHERE i.last_seen_scan_id = '%s'`, id), &issues)
	if err := json.Unmarshal(issues, &out.findings); err != nil {
		w.t.Fatal(err)
	}
	w.one(fmt.Sprintf(`SELECT coalesce(json_agg(json_build_object('tool', tool, 'status', status, 'ms', duration_ms, 'error', error)), '[]') FROM scan_tool_run WHERE scan_id = '%s'`, id), &runs)
	var seen string
	w.one(fmt.Sprintf(`SELECT coalesce(string_agg(method || ' ' || path || ' ' || last_status, E'\n' ORDER BY path, method), '') FROM dast_endpoint WHERE target_id = '%s'`, w.target), &seen)
	w.t.Logf("%s %s in %v: %d issues\n%s\n%s\n%s", out.status, out.code, out.took, len(out.findings), raw, runs, seen)
	return out
}

func e2eKeys(fs []dast.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, strings.Join([]string{f.Tool, f.RuleID, f.Method, f.Path, f.Param}, " "))
	}
	slices.Sort(out)
	return out
}

func overlap(a, b []string) float64 {
	both := 0
	for _, x := range a {
		if slices.Contains(b, x) {
			both++
		}
	}
	return float64(2*both) / float64(len(a)+len(b))
}

// noLeak: nothing the database or the log holds may give an account away.
func (w *e2e) noLeak() {
	w.t.Helper()
	var dump string
	w.one(fmt.Sprintf(`SELECT coalesce((SELECT string_agg(i::text, E'\n') FROM issue i WHERE project_id = '%[1]s'), '') ||
		coalesce((SELECT string_agg(o::text, E'\n') FROM occurrence o JOIN issue i ON i.id = o.issue_id WHERE i.project_id = '%[1]s'), '') ||
		coalesce((SELECT string_agg(s::text, E'\n') FROM scan s WHERE project_id = '%[1]s'), '') ||
		coalesce((SELECT string_agg(e::text, E'\n') FROM dast_endpoint e WHERE target_id = '%[2]s'), '')`, w.project, w.target), &dump)
	for _, a := range dasttest.Accounts(e2eSeed) {
		for where, s := range map[string]string{"database": dump, "log": w.logs.String()} {
			if strings.Contains(s, a.Password) || strings.Contains(s, a.TOTPSecret) {
				w.t.Errorf("%s's secret is in the %s", a.Username, where)
			}
		}
	}
}

func TestDASTEndToEnd(t *testing.T) {
	w := newE2E(t)
	first := w.scan(dast.Full)
	if first.status != "completed" {
		t.Fatalf("status %s %s\n%s", first.status, first.code, w.logs)
	}
	found, missed := dasttest.Recall(dast.Full, []string{dast.ToolZAP, dast.ToolNuclei}, first.findings)
	for _, f := range missed {
		t.Errorf("missed: %s (%s)", f.ID, f.Title)
	}
	t.Logf("recall %d of %d", len(found), len(found)+len(missed))
	// The shop has some 25 endpoints; Nuclei's guesses must not count.
	if first.sum.Endpoints < 8 || first.sum.Endpoints > 40 {
		t.Errorf("%d endpoints covered", first.sum.Endpoints)
	}
	for _, k := range e2eKeys(first.findings) {
		t.Log("  ", k)
	}

	second := w.scan(dast.Full)
	if got := overlap(e2eKeys(first.findings), e2eKeys(second.findings)); got < 0.95 {
		t.Errorf("two runs agree on %.0f%% of the findings only; the second's:\n%s", 100*got, strings.Join(e2eKeys(second.findings), "\n"))
	}

	// Repaired: what a scan can prove is closed, and the planted flaws are gone.
	w.shop(dasttest.Fixed)
	fixed := w.scan(dast.Full)
	still, _ := dasttest.Recall(dast.Full, []string{dast.ToolZAP, dast.ToolNuclei}, fixed.findings)
	for _, f := range still {
		t.Errorf("reported although repaired: %s", f.ID)
	}
	var states string
	w.one(fmt.Sprintf(`SELECT string_agg(rule_id || ' ' || http_path || '=' || status, E'\n' ORDER BY rule_id, http_path) FROM issue WHERE project_id = '%s'`, w.project), &states)
	t.Log(states)
	for _, f := range found {
		for _, line := range strings.Split(states, "\n") {
			if slices.ContainsFunc(f.Rules, func(r string) bool { return strings.HasPrefix(line, r) }) && !strings.HasSuffix(line, "=fixed") {
				t.Errorf("%s: %s", f.ID, line)
			}
		}
	}

	w.trapped()
	w.noLeak()
}

func TestDASTEndToEndAPI(t *testing.T) {
	w := newE2E(t)
	s := w.scan(dast.API)
	if s.status != "completed" {
		t.Fatalf("status %s %s\n%s", s.status, s.code, w.logs)
	}
	w.trapped()
	w.noLeak()
}

// The promise is ten seconds from the click to the last request.
func TestDASTEndToEndKillSwitch(t *testing.T) {
	w := newE2E(t)
	id := w.queue(dast.Full)
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	arrived := func() int {
		var c dasttest.Counts
		w.report(e2eShop, &c)
		return c.Requests
	}
	for arrived() < 500 {
		select {
		case err := <-done:
			t.Fatal("ended early", err, w.result(id, start))
		case <-time.After(200 * time.Millisecond):
		}
		if time.Since(start) > 3*time.Minute {
			t.Fatal("no traffic\n", w.logs)
		}
	}
	owner(t, w.org, fmt.Sprintf(`UPDATE organization SET dast_paused = true WHERE id = '%s'`, w.org))
	clicked, last, quiet := time.Now(), arrived(), time.Now()
	for time.Since(clicked) < 15*time.Second {
		time.Sleep(100 * time.Millisecond)
		if n := arrived(); n != last {
			last, quiet = n, time.Now()
		}
	}
	t.Logf("last request %v after the click, %d in all", quiet.Sub(clicked).Round(100*time.Millisecond), last)
	if quiet.Sub(clicked) > 10*time.Second {
		t.Error("too late")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s := w.result(id, start); s.status != "failed" || s.code != dast.ErrPaused {
		t.Error(s.status, s.code)
	}
	if left := dockerOut(t, "ps", "-aq", "--filter", "name="+id.String()); left != "" {
		t.Error("containers left behind:", left)
	}
}

// scenarios stores the shop's business scenarios, approved by somebody else
// than their author, and whom they act as.
func (w *e2e) scenarios(bodies map[string][]byte) {
	w.t.Helper()
	author := uuid.New()
	stmts := []string{fmt.Sprintf(`INSERT INTO app_user (id, keycloak_sub, email, display_name) VALUES ('%[1]s', '%[1]s', '%[1]s@x.test', 'author')`, author)}
	for key, body := range bodies {
		info, problems := scenario.Parse(body)
		if len(problems) > 0 || info.Key != key {
			w.t.Fatal(key, problems)
		}
		id, sum := uuid.New(), sha256.Sum256(info.Canonical)
		stmts = append(stmts,
			fmt.Sprintf(`INSERT INTO dast_scenario (id, org_id, target_id, key, title, severity, created_by) VALUES ('%s', '%s', '%s', '%s', %s, '%s', '%s')`,
				id, w.org, w.target, key, sqlText([]byte(info.Title)), info.Severity, author),
			fmt.Sprintf(`INSERT INTO dast_scenario_version (id, org_id, scenario_id, version, body, sha256, created_by, approved_by, approved_at)
				VALUES ('%s', '%s', '%s', 1, %s, '%x', '%s', '%s', now())`, uuid.New(), w.org, id, sqlText(info.Canonical), sum, author, w.user))
	}
	// Off unless a target allows it, and the teardown needs it.
	stmts = append(stmts, fmt.Sprintf(`UPDATE dast_target_version SET config = jsonb_set(config, '{methods}', config->'methods' || '["DELETE"]') WHERE id = '%s'`, w.version))
	owner(w.t, w.org, stmts...)
}

func (w *e2e) outcomes(s e2eScan, mayLeave bool) map[string]dast.ScenarioResult {
	out := map[string]dast.ScenarioResult{}
	for _, o := range s.sum.Scenarios {
		out[o.Key] = o.Result
		if o.Reason != nil {
			w.t.Log(o.Key, *o.Reason)
		}
		if len(o.Leftover) > 0 && !mayLeave {
			w.t.Errorf("%s left %v", o.Key, o.Leftover)
		}
	}
	return out
}

// Business rules, with the real runner on gVisor behind the real proxy: each
// planted flaw is a violation, its repair a pass that closes the issue, and a
// shop on which nothing can be prepared proves nothing. Nothing stays behind.
func TestDASTEndToEndScenarios(t *testing.T) {
	w := newE2E(t)
	keys := dasttest.Scenarios()
	w.scenarios(keys)
	check := func(mode dasttest.Mode, want func(key string) dast.ScenarioResult) {
		t.Helper()
		w.shop(mode)
		var before, after dasttest.Counts
		w.report(e2eShop, &before)
		s := w.scan(dast.Scenario)
		broken := mode == dasttest.BrokenSetup
		if want := map[bool]string{false: "completed", true: "partial"}[broken]; s.status != want {
			t.Fatalf("%s: status %s %s\n%s", mode, s.status, s.code, w.logs)
		}
		// A creation that failed may have created something all the same.
		got := w.outcomes(s, broken)
		for key := range keys {
			if got[key] != want(key) {
				t.Errorf("%s: %s is %q", mode, key, got[key])
			}
		}
		if w.report(e2eShop, &after); after.Orders != before.Orders {
			t.Errorf("%s: %d orders left behind", mode, after.Orders-before.Orders)
		}
		problem := dast.GateProblem(s.status, &s.sum)
		if (problem != "") != broken {
			t.Errorf("%s: gate problem %q", mode, problem)
		}
		if mode == dasttest.Vulnerable {
			if _, missed := dasttest.Recall(dast.Scenario, []string{dast.ToolScenario}, s.findings); len(missed) > 0 {
				t.Errorf("missed: %+v", missed)
			}
		} else if len(s.findings) > 0 && !broken {
			t.Errorf("%s: %+v", mode, s.findings)
		}
	}
	// One issue for each assertion that failed; all of a scenario's go together.
	states := func() (out string) {
		w.one(fmt.Sprintf(`SELECT string_agg(DISTINCT rule_id || '=' || status, ' ') FROM issue WHERE project_id = '%s'`, w.project), &out)
		return out
	}
	check(dasttest.Vulnerable, func(string) dast.ScenarioResult { return dast.Violated })
	if open := states(); strings.Count(open, "=open") != len(keys) {
		t.Fatal(open)
	}
	check(dasttest.BrokenSetup, func(key string) dast.ScenarioResult {
		if key == "bfla" { // prepares nothing, so it still works
			return dast.Violated
		}
		return dast.Inconclusive
	})
	if open := states(); strings.Count(open, "=open") != len(keys) {
		t.Fatal("an inconclusive scenario closed an issue:", open)
	}
	check(dasttest.Fixed, func(string) dast.ScenarioResult { return dast.Passed })
	// Luck can hide a race, so one good run doesn't close it.
	if now := states(); strings.Count(now, "=fixed") != len(keys)-1 || !strings.Contains(now, "biz.withdraw-race=open") {
		t.Error(now)
	}
	w.trapped()
	w.noLeak()
}

// Cancelling lets the scenario remove what it made; nobody has to clean up.
func TestDASTEndToEndScenarioCancel(t *testing.T) {
	w := newE2E(t)
	w.scenarios(map[string][]byte{"slow": []byte(`key: slow
title: Takes a while
severity: low
actors: [alice]
rounds: 10
setup:
  - id: order
    as: alice
    request: {method: POST, path: /api/orders, json: {item: mug, quantity: 1}}
    require: {status: [201]}
    capture: {order_id: /id}
steps:
  - id: read
    as: alice
    request: {method: GET, path: "/api/orders/{order_id}"}
    parallel: 8
assert:
  - id: readable
    step: read
    count: {status: [500], at_most: 0}
teardown:
  - as: alice
    request: {method: DELETE, path: "/api/orders/{order_id}"}
`)})
	owner(t, w.org, fmt.Sprintf(`UPDATE dast_target_version SET config = jsonb_set(config, '{max_rps}', '4') WHERE id = '%s'`, w.version))
	orders := func() int {
		var c dasttest.Counts
		w.report(e2eShop, &c)
		return c.Orders
	}
	before, id, start := orders(), w.queue(dast.Scenario), time.Now()
	done := make(chan error, 1)
	go func() { done <- w.env.RunDAST(context.Background(), RunDASTArgs{OrgID: w.org, ScanID: id}) }()
	for orders() == before {
		if time.Since(start) > time.Minute {
			t.Fatal("no order was made\n", w.logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	owner(t, w.org, fmt.Sprintf(`UPDATE scan SET status = 'cancelled' WHERE id = '%s'`, id))
	clicked := time.Now()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("over %v after the click", time.Since(clicked).Round(100*time.Millisecond))
	s := w.result(id, start)
	if s.status != "cancelled" || time.Since(clicked) > dastWind {
		t.Error(s.status, time.Since(clicked))
	}
	if n := orders(); n != before {
		t.Errorf("%d orders left behind", n-before)
	}
	w.outcomes(s, false)
	if left := dockerOut(t, "ps", "-aq", "--filter", "name="+id.String()); left != "" {
		t.Error("containers left behind:", left)
	}
}
