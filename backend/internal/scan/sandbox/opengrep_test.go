package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeOpengrep behaves as its targets' content says: SLOW never ends (unless the
// light flags are set: SLOW-ONCE), CRASH ends as Opengrep does when its engine
// is killed. It reports every file holding "eval", and logs its arguments.
const fakeOpengrep = `#!/usr/bin/env python3
import json, os, sys, time
a = sys.argv[1:]
if a == ["--version"]:
    print("fake"); sys.exit()
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(a) + "\n")
if os.environ.get("FAKE_EXIT"):
    print("no such config", file=sys.stderr); sys.exit(int(os.environ["FAKE_EXIT"]))
out = a[a.index("--output") + 1]
targets = a[a.index("--sarif") + 3:]
assert all(t.startswith("/") for t in targets), targets
light = "--taint-intrafile" not in a
notes, results = [], []
for t in targets:
    if os.path.isdir(t):
        assert not os.listdir(t)
        continue
    body = open(t, errors="replace").read()
    if "SLOW" in body and not (light and "SLOW-ONCE" in body):
        if os.fork() == 0:  # the engine is a child, which a kill has to reach
            time.sleep(3600)
        time.sleep(3600)
    if "CRASH" in body:
        notes, results = [{"descriptor": {"id": "SemgrepError"}, "message": {"text": "killed"}}], []
        break
    if "eval" in body:
        results.append({"ruleId": "r", "locations": [{"physicalLocation": {"artifactLocation": {"uri": t}}}]})
rules = [{"id": "r"}, {"id": "s"}]
json.dump({"runs": [{"tool": {"driver": {"name": "fake", "semanticVersion": "1.2.3", "rules": rules}}, "results": results,
    "invocations": [{"toolExecutionNotifications": notes}]}]}, open(out, "w"))
sys.exit(2 if notes else 0)
`

type driverRun struct {
	code    int
	stderr  string
	results []string // the files with a result, relative to src
	said    struct{ Reduced, Timeout, Tool_error []string }
	runs    [][]string // the arguments of each Opengrep run
	rules   int
	version string
	took    time.Duration
}

// runDriver runs the real driver, with the worker's own arguments, over files.
// Its time limits are cut to seconds.
func runDriver(t *testing.T, seconds int, files map[string]string, env ...string) driverRun {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatal("this test needs python3: the driver runs with the scanner image's")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		write := func() error { return os.WriteFile(p, []byte(body), 0o644) }
		if to, ok := strings.CutPrefix(body, "LINK "); ok {
			write = func() error { return os.Symlink(to, p) }
		}
		if err := write(); err != nil {
			t.Fatal(err)
		}
	}
	bin, home, log := filepath.Join(dir, "bin"), filepath.Join(dir, "home"), filepath.Join(dir, "log")
	for _, d := range []string{bin, home} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "opengrep"), []byte(fakeOpengrep), 0o755); err != nil {
		t.Fatal(err)
	}
	script := opengrepDriver
	for _, c := range [][2]string{{"MIN_LIMIT = 150 ", "MIN_LIMIT = 1.5 "}, {"FULL_LIMIT = 360 ", "FULL_LIMIT = 3 "}, {"RETRY_LIMIT = 240 ", "RETRY_LIMIT = 2 "}} {
		if strings.Count(script, c[0]) != 1 {
			t.Fatalf("%q is not in the driver", c[0])
		}
		script = strings.Replace(script, c[0], c[1], 1)
	}
	cmd := slices.Clone(Tools["opengrep"].Command)
	cmd[3], cmd[4] = script, fmt.Sprint(seconds)
	out := filepath.Join(dir, "result.sarif")
	for i, a := range cmd {
		switch a {
		case "/src":
			cmd[i] = src
		case "/out/result.sarif":
			cmd[i] = out
		}
	}
	c := exec.Command(cmd[0], cmd[1:]...)
	c.Env = append(os.Environ(), append(env, "HOME="+home, "FAKE_LOG="+log, "PATH="+bin+":"+os.Getenv("PATH"))...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	started := time.Now()
	err := c.Run()
	r := driverRun{stderr: stderr.String(), took: time.Since(started)}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		r.code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(log); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var a []string
			if err := json.Unmarshal([]byte(l), &a); err != nil {
				t.Fatal(err)
			}
			r.runs = append(r.runs, a)
		}
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		return r
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					SemanticVersion string
					Rules           []any
				}
			}
			Properties struct {
				Warden struct {
					Reduced, Timeout []string
					ToolError        []string `json:"tool_error"`
				}
			}
			Results []struct {
				Locations []struct {
					PhysicalLocation struct{ ArtifactLocation struct{ URI string } }
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Runs) != 1 {
		t.Fatalf("%v: %s", err, raw)
	}
	run := doc.Runs[0]
	r.rules, r.version = len(run.Tool.Driver.Rules), run.Tool.Driver.SemanticVersion
	r.said.Reduced, r.said.Timeout, r.said.Tool_error = run.Properties.Warden.Reduced, run.Properties.Warden.Timeout, run.Properties.Warden.ToolError
	for _, x := range run.Results {
		r.results = append(r.results, strings.TrimPrefix(x.Locations[0].PhysicalLocation.ArtifactLocation.URI, src+"/"))
	}
	slices.Sort(r.results)
	if left, _ := filepath.Glob(filepath.Join(home, "warden-opengrep", "*", "result.sarif")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	return r
}

func TestOpengrepDriverOrdinaryUpload(t *testing.T) {
	r := runDriver(t, 60, map[string]string{"a.py": "eval(x)", "b/c.js": "eval(x)", "README": "eval", "ok.go": "package a"})
	if r.code != 0 || !slices.Equal(r.results, []string{"README", "a.py", "b/c.js"}) || r.rules != 2 || r.version != "1.2.3" {
		t.Fatalf("%+v", r)
	}
	if len(r.said.Reduced)+len(r.said.Timeout)+len(r.said.Tool_error) != 0 {
		t.Fatalf("%+v", r.said)
	}
	// One run, with every production flag and both CPUs.
	if len(r.runs) != 1 {
		t.Fatalf("%d runs", len(r.runs))
	}
	want := append([]string{"scan", "--config", "/data/rules"}, opengrepFlags("2")...)
	for _, a := range want[:len(want)-3] {
		if !slices.Contains(r.runs[0], a) {
			t.Errorf("%s is missing in %q", a, r.runs[0])
		}
	}
	if !strings.Contains(r.stderr, "Ran 2 rules on 4 files") {
		t.Error(r.stderr)
	}
	if r := runDriver(t, 60, nil); r.code != 0 || len(r.results) != 0 {
		t.Fatalf("empty upload: %+v", r)
	}
}

// File names are data: whole arguments under /src, whatever they hold.
func TestOpengrepDriverHostileNames(t *testing.T) {
	files := map[string]string{}
	var want []string
	for _, n := range []string{"--config=x.py", "-j", "a\n--config\nb.py", "$(id).py", "`id`.py", "a;b.py", "'\".py", "*.py", "[a].py", "@x.py",
		"sp ace.py", "é.py", "d/--output", "--/--.py", "/src.py"} {
		n = strings.TrimPrefix(n, "/")
		files[n] = "eval"
		want = append(want, n)
	}
	slices.Sort(want)
	r := runDriver(t, 60, files)
	if r.code != 0 || !slices.Equal(r.results, want) {
		t.Fatalf("got %q\nwant %q\n%s", r.results, want, r.stderr)
	}
}

// A link is not a file of the upload (zipcheck lets none through anyway), and
// a file over the size limit is left out, as when Opengrep walks /src itself.
func TestOpengrepDriverSkipsLinksAndTooLarge(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "x.py")
	if err := os.WriteFile(outside, []byte("eval"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := runDriver(t, 60, map[string]string{"a.py": "eval", "big.py": "eval" + strings.Repeat("\n#", OpengrepMaxTargetBytes/2),
		"link.py": "LINK " + outside, "dir": "LINK " + filepath.Dir(outside), "loop": "LINK ."})
	if r.code != 0 || !slices.Equal(r.results, []string{"a.py"}) {
		t.Fatalf("%+v", r)
	}
}

// Files are heavy by content, not by name: they get the light analysis, all
// others the full one.
func TestOpengrepDriverHeavyFiles(t *testing.T) {
	minified := "eval(x);" + strings.Repeat("var a=1;", 5000)
	r := runDriver(t, 60, map[string]string{
		"app.js":        minified,
		"lib/x.min.js":  "eval(x)\n" + strings.Repeat("var a = 1;\n", 5000), // only its name says so
		"bundle.js":     "eval(x)\n" + strings.Repeat("var a = 1;\n", 50000),
		"small.min.js":  "eval(x);" + strings.Repeat("var a=1;", 100),
		"data.json":     minified,
		"one-string.py": "eval(x)\n" + strings.Repeat("a = 1\n", 9000) + "s = '" + strings.Repeat("x", 30000) + "'\n",
	})
	if r.code != 0 || len(r.results) != 6 {
		t.Fatalf("%+v", r)
	}
	if want := []string{"app.js", "bundle.js"}; !slices.Equal(r.said.Reduced, want) {
		t.Fatalf("reduced %q, want %q", r.said.Reduced, want)
	}
	if len(r.runs) != 2 {
		t.Fatalf("%d runs", len(r.runs))
	}
	for _, a := range r.runs {
		light := slices.ContainsFunc(a, func(s string) bool { return strings.HasSuffix(s, "/app.js") })
		if light == slices.Contains(a, "--taint-intrafile") || !slices.Contains(a, "--disable-nosem") {
			t.Errorf("light %t: %q", light, a)
		}
	}
}

// One slow file with an ordinary name loses neither the others' results nor
// its own, if the light analysis gets through it.
func TestOpengrepDriverSlowFile(t *testing.T) {
	files := map[string]string{"src/slow.js": "SLOW-ONCE eval"}
	for i := range 40 {
		files[fmt.Sprintf("src/%d.js", i)] = "eval"
	}
	r := runDriver(t, 60, files)
	if r.code != 0 || len(r.results) != 41 {
		t.Fatalf("%+v", r)
	}
	if !slices.Contains(r.said.Reduced, "src/slow.js") || len(r.said.Reduced) > 20 || len(r.said.Timeout) != 0 {
		t.Fatalf("%+v", r.said)
	}
}

// Files that never finish are named, all of them, in bounded time; every
// result found meanwhile is kept.
func TestOpengrepDriverManySlowFiles(t *testing.T) {
	files := map[string]string{"evil.min.js": "SLOW" + strings.Repeat("var a=1;", 5000)}
	for i := range 30 {
		files[fmt.Sprintf("ok/%d.py", i)] = "eval"
	}
	for i := range 25 {
		files[fmt.Sprintf("slow/%d.py", i)] = "SLOW eval" + strings.Repeat("#", 20*i)
	}
	r := runDriver(t, 25, files)
	if r.code != exitIncomplete {
		t.Fatalf("%+v", r)
	}
	if r.took > 40*time.Second {
		t.Fatalf("took %s with a budget of 25 s", r.took)
	}
	// Whatever isn't lost has its result.
	lost := map[string]bool{}
	for _, p := range r.said.Timeout {
		lost[p] = true
	}
	for name := range files {
		if strings.HasPrefix(name, "slow/") && !lost[name] {
			t.Errorf("%s isn't reported", name)
		}
		if strings.HasPrefix(name, "ok/") && lost[name] == slices.Contains(r.results, name) {
			t.Errorf("%s: lost %t", name, lost[name])
		}
	}
	if len(r.results) == 0 {
		t.Error("no results at all")
	}
	if !strings.Contains(r.stderr, "files not analyzed") {
		t.Error(r.stderr)
	}
}

// Opengrep whose engine was killed claims success, with no results.
func TestOpengrepDriverCrash(t *testing.T) {
	files := map[string]string{"bad.py": "CRASH"}
	for i := range 8 {
		files[fmt.Sprintf("%d.py", i)] = "eval"
	}
	r := runDriver(t, 60, files)
	if r.code != exitIncomplete || len(r.results) != 8 || !slices.Equal(r.said.Tool_error, []string{"bad.py"}) {
		t.Fatalf("%+v", r)
	}
	if r = runDriver(t, 60, map[string]string{"bad.py": "CRASH"}); r.code != 2 || r.rules != 0 {
		t.Fatalf("nothing analyzed: %+v", r)
	}
}

// A mistake in the command line or the rules is nobody's file: it fails at once.
func TestOpengrepDriverFatal(t *testing.T) {
	r := runDriver(t, 60, map[string]string{"a.py": "eval", "b.py": "eval"}, "FAKE_EXIT=7")
	if r.code != 7 || len(r.runs) != 1 || !strings.Contains(r.stderr, "no such config") {
		t.Fatalf("%+v", r)
	}
	if Tools["opengrep"].okExit(7) {
		t.Fatal("7 is an ok exit")
	}
}

// Nothing finished: a timeout that names every file, not a failure.
func TestOpengrepDriverNothingFinished(t *testing.T) {
	r := runDriver(t, 3, map[string]string{"a.py": "SLOW", "b.py": "SLOW"})
	if r.code != exitIncomplete || !slices.Equal(r.said.Timeout, []string{"a.py", "b.py"}) || r.took > 15*time.Second {
		t.Fatalf("%+v", r)
	}
}

func TestForDeadline(t *testing.T) {
	for _, c := range []struct {
		tool string
		full int                      // the budget when there is time enough
		left map[time.Duration][2]int // budget planned with, from and to
	}{
		{"opengrep", 1320, map[time.Duration][2]int{2 * time.Hour: {1320, 1320}, 10 * time.Minute: {410, 420}, 10 * time.Second: {60, 60}}},
		{"joern", 780, map[time.Duration][2]int{2 * time.Hour: {780, 780}, 10 * time.Minute: {470, 480}, 10 * time.Second: {60, 60}}},
	} {
		spec := Tools[c.tool]
		full := fmt.Sprint(c.full)
		if got := spec.ForDeadline(context.Background()).Command[spec.BudgetArg]; got != full {
			t.Fatal(c.tool, got)
		}
		for left, want := range c.left {
			ctx, cancel := context.WithTimeout(context.Background(), left)
			got := spec.ForDeadline(ctx)
			cancel()
			var n int
			if _, err := fmt.Sscan(got.Command[spec.BudgetArg], &n); err != nil || n < want[0] || n > want[1] {
				t.Errorf("%s, %s left: %s", c.tool, left, got.Command[spec.BudgetArg])
			}
			if len(got.Command) != len(spec.Command) {
				t.Errorf("%s: %v", c.tool, got.Command)
			}
		}
		if Tools[c.tool].Command[spec.BudgetArg] != full {
			t.Fatal("Tools modified")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, spec := range []ToolSpec{Tools["trivy"], {Command: []string{"x"}, BudgetArg: 1}, {Command: []string{"x", "y"}, BudgetArg: 1}} {
		if !slices.Equal(spec.ForDeadline(ctx).Command, spec.Command) {
			t.Fatal("a tool without a budget changed")
		}
	}
}

func TestFinished(t *testing.T) {
	og := Tools["opengrep"]
	if r := og.Finished(0, 5, "/s", "/o"); r.Status != Succeeded || r.Partial || r.Sarif != "/s" {
		t.Fatalf("%+v", r)
	}
	if r := og.Finished(exitIncomplete, 5, "/s", "/o"); r.Status != Timeout || !r.Partial || r.Sarif != "/s" || r.Error == "" {
		t.Fatalf("%+v", r)
	}
	if !og.okExit(exitIncomplete) || og.okExit(2) || Tools["trivy"].okExit(exitIncomplete) {
		t.Fatal("okExit")
	}
}
