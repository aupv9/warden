package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// The committed corpus loads: every marker has a label, every class both a
// vulnerable and a safe case, in every language.
func TestCommittedCorpus(t *testing.T) {
	c, err := loadWarden("../../../benchmarks/corpus")
	if err != nil {
		t.Fatal(err)
	}
	perLanguage := map[string]int{}
	for _, tc := range c.Cases {
		perLanguage[tc.Language]++
	}
	for _, lang := range []string{"csharp", "go", "java", "javascript", "kotlin", "php", "python", "ruby"} {
		if perLanguage[lang] < 20 {
			t.Errorf("%s: %d cases", lang, perLanguage[lang])
		}
	}
	src := t.TempDir()
	if err := c.stage(src); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(src, "warden/php/src/ReportService.php")); err != nil {
		t.Errorf("sources are staged under their real name: %v", err)
	}
	externals, err := loadExternals("../../../benchmarks/corpora.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range externals {
		if len(e.Commit) != 40 || !strings.HasPrefix(e.Repo, "https://") {
			t.Errorf("%s isn't pinned: %+v", name, e)
		}
	}
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWardenCorpusErrors(t *testing.T) {
	const ok = "# bench:begin sqli-1\nx\n# bench:end sqli-1\n# bench:begin sqli-2\ny\n# bench:end sqli-2\n"
	one := func(id, class string, cwe, vulnerable, kind string) string {
		return `{"id":"` + id + `","class":"` + class + `","cwe":` + cwe + `,"vulnerable":` + vulnerable + `,"kind":"` + kind + `"}`
	}
	good := one("sqli-1", "sqli", "89", "true", "direct") + "," + one("sqli-2", "sqli", "89", "false", "direct")
	for _, tc := range []struct{ name, src, cases, want string }{
		{"good", ok, good, ""},
		{"no marker", ok, good + "," + one("sqli-3", "sqli", "89", "true", "direct"), "no bench:begin"},
		{"listed twice", ok, good + "," + one("sqli-2", "sqli", "89", "true", "direct"), "listed twice"},
		{"no label", ok + "# bench:begin xss-1\n# bench:end xss-1\n", good, "not in the manifest"},
		{"unclosed", "# bench:begin sqli-1\n", good, "isn't closed"},
		{"nested", "# bench:begin sqli-1\n# bench:begin sqli-2\n", good, "doesn't match"},
		{"wrong end", "# bench:begin sqli-1\n# bench:end sqli-2\n", good, "doesn't match"},
		{"typo in a marker", "# bench:begin sqli-1\n# bench:stop sqli-1\n", good, "malformed"},
		{"CWE of another class", ok, one("sqli-1", "sqli", "79", "true", "direct"), "not of class"},
		{"unknown class", ok, one("sqli-1", "sqlinjection", "89", "true", "direct"), "not of class"},
		{"unknown kind", ok, one("sqli-1", "sqli", "89", "true", "hard"), "unknown kind"},
		{"no safe twin", ok, one("sqli-1", "sqli", "89", "true", "direct") + "," + one("sqli-2", "sqli", "89", "true", "direct"), "no counterpart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{
				"ruby/a.rb.txt":      tc.src,
				"ruby/manifest.json": `{"language":"ruby","cases":[` + tc.cases + `]}`,
			})
			_, err := loadWarden(dir)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	dir := t.TempDir()
	write(t, dir, map[string]string{"ruby/a.rb": ok, "ruby/manifest.json": `{"language":"ruby","cases":[` + good + `]}`})
	if _, err := loadWarden(dir); err == nil {
		t.Error("a source that scanners would read as code must be refused")
	}
}

func TestOWASP(t *testing.T) {
	csv := "# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1\n"
	files := map[string]string{}
	for i, label := range []string{"true", "true", "true", "false", "false", "false"} {
		name := "BenchmarkTest0000" + string(rune('1'+i))
		csv += name + ",sqli," + label + ",89\n"
		files["cases/"+name+".java"] = "class A {}"
	}
	files["expected.csv"] = csv
	dir := t.TempDir()
	write(t, dir, files)
	e := external{Language: "java", Expected: "expected.csv", Cases: "cases", Ext: ".java"}
	c, err := loadOWASP("owasp-java", e, dir)
	if err != nil || len(c.Cases) != 6 || c.Cases[0].Class != "sqli" || !c.Cases[0].Vulnerable || c.Cases[5].Vulnerable {
		t.Fatalf("%+v, %v", c, err)
	}
	e.Sample = 3
	if c, err = loadOWASP("owasp-java", e, dir); err != nil || len(c.Cases) != 2 || c.Cases[0].Vulnerable == c.Cases[1].Vulnerable {
		t.Errorf("a sample keeps both labels: %+v, %v", c, err)
	}
	for name, row := range map[string]string{
		"a path as a name":  "../../etc/passwd,sqli,true,89\n",
		"unknown category":  "BenchmarkTest00001,quantum,true,1\n",
		"unknown label":     "BenchmarkTest00001,sqli,maybe,89\n",
		"missing case file": "BenchmarkTest09999,sqli,true,89\n",
	} {
		write(t, dir, map[string]string{"expected.csv": row})
		if _, err := loadOWASP("owasp-java", e, dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := os.Remove(filepath.Join(dir, "cases/BenchmarkTest00001.java")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hostname", filepath.Join(dir, "cases/BenchmarkTest00001.java")); err != nil {
		t.Fatal(err)
	}
	write(t, dir, map[string]string{"expected.csv": "BenchmarkTest00001,sqli,true,89\n"})
	if _, err := loadOWASP("owasp-java", e, dir); err == nil {
		t.Error("a symlink was followed out of the corpus")
	}
}

// The benchmark must measure the worker's command, whatever it becomes.
func TestProductionCommand(t *testing.T) {
	spec, err := productionSpec(nil)
	if err != nil || !slices.Equal(spec.Command, sandbox.Tools["opengrep"].Command) {
		t.Fatalf("%v, %v", spec.Command, err)
	}
	before := slices.Clone(sandbox.Tools["opengrep"].Command)
	spec, err = productionSpec([]string{"--sarif", "--made-up", "--config", "/elsewhere", "-j", "1"})
	if err != nil || !slices.Equal(sandbox.Tools["opengrep"].Command, before) {
		t.Fatalf("the shared spec changed, or %v", err)
	}
	n := 0
	for _, a := range spec.Command {
		if a == "--sarif" {
			n++
		}
	}
	if n != 1 || !slices.Contains(spec.Command, "--made-up") || slices.Contains(spec.Command, "/elsewhere") {
		t.Errorf("%v", spec.Command)
	}
	for _, a := range localArgv(spec.Command) {
		if strings.HasPrefix(a, "/src") || strings.HasPrefix(a, "/data") || strings.HasPrefix(a, "/out") {
			t.Errorf("%q still points at a sandbox mount", a)
		}
	}
	got := localArgv([]string{"sh", "-c", "opengrep scan --config=/data/rules --output '/out/r.sarif' /src", "/srcset", "/usr/src/x"})
	want := []string{"sh", "-c", "opengrep scan --config=data/rules --output 'out/r.sarif' src", "/srcset", "/usr/src/x"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

// Opengrep exits 0 when it skips every file, as for a git-ignored directory.
func TestEmptyScanIsAnError(t *testing.T) {
	for stderr, ok := range map[string]bool{
		"…\nRan 112 rules on 2740 files: 2162 findings.\n": true,
		"Ran 1 rule on 1 file: 0 findings.":                true,
		"Ran 0 rules on 0 files: 0 findings.":              false,
		"Nothing to scan.":                                 false,
	} {
		if err := scannedFiles(stderr); (err == nil) != ok {
			t.Errorf("%q: %v", stderr, err)
		}
	}
}

// The SARIF is what Opengrep 1.30.2 writes for a rule that times out, a file it
// can't parse and a rule it can't load.
func TestNotices(t *testing.T) {
	const sarif = `{"runs":[{"tool":{"driver":{"semanticVersion":"1.30.2"}},"results":[],"invocations":[{"executionSuccessful":true,
	 "toolExecutionNotifications":[%s]}]}]}`
	note := func(kind, text string) string {
		return `{"descriptor":{"id":"` + kind + `"},"level":"warning","message":{"text":"` + text + `"}}`
	}
	timeout := note("Timeout", `Timeout when running data.rules.slow on src/A.java:\n `)
	harmless := note("Syntax error", `Syntax error at line src/D.java:1:\n x`) + "," + note("Rule parse error", "Rule parse error in rule r")
	for _, tc := range []struct {
		name, notes string
		total, lost int
	}{
		{"clean", "", 0, 0},
		{"repeatable", harmless, 2, 0},
		{"a timeout", harmless + "," + timeout, 3, 1},
		{"out of memory", note("Out of memory", "x"), 1, 1},
		{"a kind we don't know", note("Something new", "x"), 1, 1},
		{"no kind", `{"message":{"text":"x"}}`, 1, 1},
	} {
		p := filepath.Join(t.TempDir(), "r.sarif")
		if err := os.WriteFile(p, []byte(fmt.Sprintf(sarif, tc.notes)), 0o644); err != nil {
			t.Fatal(err)
		}
		version, ns, err := runInfo(p)
		if err != nil || version != "1.30.2" || len(ns) != tc.total || len(lossyNotices(ns)) != tc.lost {
			t.Errorf("%s: %q, %+v, %v", tc.name, version, ns, err)
		}
		r := report{Notices: ns}
		if got := strings.Contains(r.markdown(), "lower bound"); got != (tc.lost > 0) {
			t.Errorf("%s: the report must say when findings were lost:\n%s", tc.name, r.markdown())
		}
		if tc.name == "a timeout" && !strings.Contains(r.markdown(), "Timeout ×1") {
			t.Errorf("no timeout count next to the scores:\n%s", r.markdown())
		}
	}
}

// What the driver adds to the SARIF when files got a shorter analysis or none:
// the results stay, the files are named, and the benchmark cases fail.
func TestPartialScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"src/a.py": "eval(x)\n", "src/b.py": "", "src/c.py": "", "src/d.py": ""})
	c := &corpus{Name: "x", Files: map[string]string{}}
	for _, f := range []string{"a.py", "b.py", "c.py", "d.py"} {
		c.Files[f] = filepath.Join(root, "src", f)
	}
	scan := func(lists string) (*scanResult, error) {
		write(t, root, map[string]string{"reports/x.sarif": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep OSS","semanticVersion":"1.30.2","rules":[]}},
		 "properties":{"warden":` + lists + `},"invocations":[],"results":[{"ruleId":"data.rules.r","message":{"text":"m"},
		 "locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/a.py"},"region":{"startLine":1}}}]}]}]}`})
		s := &scanner{work: t.TempDir(), reports: filepath.Join(root, "reports"), rescore: true}
		return s.scan(t.Context(), c)
	}
	r, err := scan(`{"reduced":["b.py"],"timeout":["c.py"],"tool_error":["d.py"],"runs":["run 1"]}`)
	if err != nil || len(r.Findings) != 1 || len(r.Notices) != 3 || len(lossyNotices(r.Notices)) != 3 || r.Notes.Unanalyzed != 2 {
		t.Fatalf("%+v, %v", r, err)
	}
	if r.notFully("a.py", "r") || !r.notFully("b.py", "r") || !r.notFully("c.py", "r") {
		t.Error("the wrong files count as not analyzed")
	}
	if f := unanalyzed([]*scanResult{r}); len(f) != 1 || !strings.Contains(f[0], "2 files") {
		t.Errorf("a partial run passes: %v", f)
	}
	if r, err = scan(`{"reduced":["b.py"],"timeout":[],"tool_error":[]}`); err != nil || len(unanalyzed([]*scanResult{r})) != 0 {
		t.Errorf("%+v, %v", r, err)
	}
	for _, bad := range []string{`{"timeout":["../x"]}`, `{"timeout":["/etc/passwd"]}`, `{"timeout":["other.py"]}`, `{"timeout":7}`} {
		if _, err := scan(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
	if got := shownCommand([]string{"python3", "-c", "a\nb", "scan"}); !slices.Equal(got, []string{"python3", "-c", "<opengrep_driver.py>", "scan"}) {
		t.Error(got)
	}
}

// Both mirror layouts: one file per rule and one per language.
func TestCountRuleFiles(t *testing.T) {
	split, merged := t.TempDir(), t.TempDir()
	write(t, split, map[string]string{"go/security/a.yaml": "", "go/security/b.yml": "", "README.md": ""})
	write(t, merged, map[string]string{"go/rules.yaml": ""})
	if n, err := countRuleFiles(split); n != 2 || err != nil {
		t.Errorf("split: %d, %v", n, err)
	}
	if n, err := countRuleFiles(merged); n != 1 || err != nil {
		t.Errorf("merged: %d, %v", n, err)
	}
	if _, err := countRuleFiles(t.TempDir()); err == nil {
		t.Error("an empty rules directory is an error")
	}
}

func TestUpdateReadme(t *testing.T) {
	const (
		resultsBegin = "<!-- results:begin (written by warden-bench -update) -->"
		resultsEnd   = "<!-- results:end -->"
	)
	p := filepath.Join(t.TempDir(), "README.md")
	write(t, filepath.Dir(p), map[string]string{"README.md": "a\n" + resultsBegin + "\nold\n" + resultsEnd + "\nb\n"})
	r := report{Date: "2026-01-02", Opengrep: "1", Command: []string{"opengrep"}}
	r.addGroups(score(sampleCases(), nil))
	for range 2 {
		if err := updateReadme(p, "results", r.markdown()); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	if !strings.HasPrefix(s, "a\n"+resultsBegin+"\n2026-01-02") || !strings.HasSuffix(s, resultsEnd+"\nb\n") ||
		strings.Contains(s, "old") || strings.Count(s, "| warden/go ") != 1 {
		t.Errorf("%s", s)
	}
	write(t, filepath.Dir(p), map[string]string{"README.md": "no section"})
	if updateReadme(p, "results", "x") == nil {
		t.Error("a README without the section must be an error")
	}
}
