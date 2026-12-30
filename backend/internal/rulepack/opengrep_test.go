package rulepack

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// These tests need the real scanner: WARDEN_OPENGREP is the path of the pinned
// Opengrep (scanners/opengrep/Dockerfile). CI takes it from the image that the
// self-scan built, so they run there on every pull request.

// runOpengrep scans tree with the rules directory and returns the SARIF file.
func runOpengrep(t *testing.T, rules, tree string) string {
	t.Helper()
	bin := os.Getenv("WARDEN_OPENGREP")
	if bin == "" {
		t.Skip("WARDEN_OPENGREP is not set")
	}
	out := filepath.Join(t.TempDir(), "out.sarif")
	cmd := exec.Command(bin, "scan", "--config", filepath.Base(rules), "--disable-nosem", "--no-git-ignore", "--sarif", "--output", out, tree)
	cmd.Dir = filepath.Dir(rules) // the directory is part of the ids: "rules."
	cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8", "PYTHONUTF8=1", "HOME="+t.TempDir())
	// 2: some files could only be parsed in part, as in sandbox.Tools.
	if log, err := cmd.CombinedOutput(); err != nil && cmd.ProcessState.ExitCode() != 2 {
		t.Fatalf("opengrep: %v\n%s", err, log)
	}
	return out
}

// TestMirrorLoads: every rule of the built mirror (WARDEN_TEST_MIRROR, e.g.
// .cache/mirror) loads. A rule that doesn't is one that never finds anything.
func TestMirrorLoads(t *testing.T) {
	mirror := os.Getenv("WARDEN_TEST_MIRROR")
	if mirror == "" {
		t.Skip("WARDEN_TEST_MIRROR is not set")
	}
	mirror, err := filepath.Abs(mirror)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Load(filepath.Join(mirror, "opengrep", ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	sarif := runOpengrep(t, filepath.Join(mirror, "opengrep/rules"), writeTree(t, map[string]string{"a.txt": "x\n"}))
	if err := CheckLoaded(sarif, slices.Collect(maps.Keys(m.Rules))); err != nil {
		t.Fatal(err)
	}
	t.Logf("all loaded\n%s", m.Table())
}

// TestBrokenRuleIsSeen: what TestMirrorLoads and selfscan rely on.
func TestBrokenRuleIsSeen(t *testing.T) {
	dir := writeTree(t, map[string]string{"rules/a.yaml": "rules:\n" + ruleYAML("ok", "java") + strings.Replace(ruleYAML("broken", "java"), "f(...)", `"f((( ) }"`, 1)})
	sarif := runOpengrep(t, filepath.Join(dir, "rules"), writeTree(t, map[string]string{"a.txt": "x\n"}))
	if err := CheckLoaded(sarif, []string{"ok"}); err == nil {
		t.Error("the parse error wasn't reported")
	}
	if err := CheckLoaded(sarif, []string{"ok", "broken"}); err == nil || !strings.Contains(err.Error(), "1 of 2 rules did not load: broken") {
		t.Errorf("got %v", err)
	}
}

const guardrails = "../../../rules/guardrails/warden.yml"

// Each guardrail with code it must flag (one finding per "BAD" line) and code
// it must not. Laid out as in this repository: some rules look at paths.
var guardrailSamples = map[string]string{
	"backend/internal/worker/archive.go": `package worker

func a(f io.Reader, p string) {
	zip.OpenReader(p)       // BAD warden.unsafe-archive-extract
	zip.NewReader(f, 1)     // BAD warden.unsafe-archive-extract
	tar.NewReader(f)        // BAD warden.unsafe-archive-extract
	gzip.NewReader(f)       // BAD warden.unsafe-archive-extract
	zipcheck.Extract(p, p)
}
`,
	"backend/internal/scan/zipcheck/z.go": `package zipcheck

func a(p string) { zip.OpenReader(p) }
`,
	"backend/internal/scan/sandbox/argv.go": `package sandbox

var a = []string{"-v", "/var/run/docker.sock:/var/run/docker.sock"} // BAD warden.docker-socket-in-sandbox
`,
	"scanners/x/run.sh": `docker run -v /var/run/docker.sock:/s x # BAD warden.docker-socket-in-sandbox
`,
	"deploy/compose/c.yml": `volumes: ["/var/run/docker.sock:/var/run/docker.sock"]
`,
	"backend/internal/worker/exec.go": `package worker

func a(ctx context.Context, x string) {
	exec.Command("sh", "-c", x)                    // BAD warden.exec-via-shell
	exec.CommandContext(ctx, "/bin/bash", "-c", x) // BAD warden.exec-via-shell
	exec.Command("docker", "run", x)
}
`,
	"backend/internal/auth/jwt.go": `package auth

func a(p *jwt.Parser, s string, k jwt.Keyfunc) {
	p.ParseUnverified(s, nil)                       // BAD warden.jwt-unverified
	jwt.Parse(s, k)                                 // BAD warden.jwt-unverified
	jwt.ParseWithClaims(s, c, k)                    // BAD warden.jwt-unverified
	jwt.Parse(s, k, jwt.WithValidMethods(allowed))
}
`,
	"backend/internal/webhook/tls.go": `package webhook

func a(c *tls.Config) *tls.Config {
	c.InsecureSkipVerify = true                                            // BAD warden.tls-verify-disabled
	_ = tls.Config{MinVersion: tls.VersionTLS12}
	return &tls.Config{ServerName: "x", InsecureSkipVerify: true, Time: n} // BAD warden.tls-verify-disabled
}
`,
	"backend/internal/store/q.go": `package store

const a = "org_id = current_setting('app.org_id')::uuid" // BAD warden.rls-setting-not-fail-closed
const b = "org_id = current_setting('app.org_id', true)::uuid"
`,
	"backend/internal/migrations/sql/1.sql": `CREATE POLICY p ON t USING (org_id = current_setting('app.org_id')::uuid); -- BAD warden.rls-setting-not-fail-closed
`,
}

func TestGuardrailsFire(t *testing.T) {
	want := map[string]int{} // "rule file:line"
	tree := map[string]string{}
	seen := map[string]bool{}
	for name, body := range guardrailSamples {
		tree["warden/"+name] = body // as pack.Repo lays the self-scan's zip out
		for i, l := range strings.Split(body, "\n") {
			if _, id, ok := strings.Cut(l, "BAD "); ok {
				want[loc(id, "warden/"+name, i+1)]++
				seen[id] = true
			}
		}
	}
	all, err := FileRuleIDs(guardrails)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range all {
		if !seen[id] {
			t.Errorf("no sample for %s", id)
		}
	}
	data, err := os.ReadFile(guardrails)
	if err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(writeTree(t, map[string]string{"rules/warden.yml": string(data)}), "rules")
	src := writeTree(t, tree)
	sarif := runOpengrep(t, rules, src)
	if err := CheckLoaded(sarif, all); err != nil {
		t.Error(err)
	}
	raw, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range doc.Runs[0].Results {
		p := r.Locations[0].PhysicalLocation
		_, file, _ := strings.Cut(p.ArtifactLocation.URI, strings.TrimPrefix(src, "/")+"/")
		got[loc(strings.TrimPrefix(r.RuleID, "rules."), file, p.Region.StartLine)]++
	}
	for _, k := range sortedKeys(want) {
		if got[k] == 0 {
			t.Errorf("not found: %s", k)
		}
	}
	for _, k := range sortedKeys(got) {
		if want[k] == 0 {
			t.Errorf("found where it shouldn't: %s", k)
		}
	}
}

func loc(id, file string, line int) string {
	b, _ := json.Marshal([]any{id, file, line})
	return string(b)
}
