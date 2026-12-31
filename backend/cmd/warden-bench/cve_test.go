package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

const (
	projectHead = "id,project_slug,cve_id,cwe_id,cwe_name,github_username,github_repository_name,github_tag,github_url,advisory_id,buggy_commit_id,fix_commit_ids\n"
	fixHead     = "project_slug,cve_id,github_username,github_repository_name,commit,file,class,class_start,class_end,method,method_start,method_end,signature\n"
)

func projectRow(slug, cve, cwe, url, buggy, fixes string) string {
	return strings.Join([]string{"1", slug, cve, cwe, "name", "o", "r", "v1", url, "", buggy, fixes}, ",") + "\n"
}

func fixRow(slug, cve, file, class, method string) string {
	return strings.Join([]string{slug, cve, "o", "r", oidA, file, class, "1", "9", method, "2", "3", "void f()"}, ",") + "\n"
}

func TestLoadCWEBenchJava(t *testing.T) {
	info := projectHead +
		projectRow("o__r_CVE-2020-1111_1.0", "CVE-2020-1111", "CWE-022", "https://github.com/o/r", oidA, oidA+";"+oidB) +
		projectRow("o__r_CVE-2020-2222_1.0", "CVE-2020-2222", "CWE-079", "https://github.com/o/r", oidA, "") +
		projectRow("o__r_CVE-2020-3333_1.0", "CVE-2020-3333", "CWE-094", "https://github.com/o/r", oidA, oidB)
	fix := fixHead +
		fixRow("o__r_CVE-2020-1111_1.0", "CVE-2020-1111", "src/main/java/A.java", "A", "f") +
		fixRow("o__r_CVE-2020-1111_1.0", "CVE-2020-1111", "src/main/java/A.java", "A", "f") + // twice
		fixRow("o__r_CVE-2020-1111_1.0", "CVE-2020-1111", "src/test/java/ATest.java", "ATest", "f") +
		fixRow("another-slug", "CVE-2020-2222", "B.java", "B", "g") // found by CVE and repository
	got, err := loadCWEBenchJava([]byte(info), []byte(fix))
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := got[0], got[1], got[2]
	if want := []label{{"src/main/java/A.java", "A", "f"}}; !slices.Equal(a.Labels, want) || a.Class != "pathtraver" {
		t.Errorf("labels %v, class %s", a.Labels, a.Class)
	}
	if a.Vulnerable.Commit != oidA || a.Patched == nil || a.Patched.Commit != oidB {
		t.Errorf("the last fix commit is the fixed version: %+v %+v", a.Vulnerable, a.Patched)
	}
	if b.Labels[0].File != "B.java" || b.Patched != nil || b.Skip != "" {
		t.Errorf("%+v", b)
	}
	if c.Skip == "" {
		t.Error("a CVE without a labelled function is scored")
	}
}

func TestLoadersRefuse(t *testing.T) {
	good := projectRow("s", "CVE-2020-1111", "CWE-022", "https://github.com/o/r", oidA, "")
	label := fixRow("s", "CVE-2020-1111", "A.java", "A", "f")
	var many strings.Builder
	for i := range maxLabels + 1 {
		many.WriteString(fixRow("s", "CVE-2020-1111", "A.java", "A", fmt.Sprintf("f%d", i)))
	}
	for name, in := range map[string][2]string{
		"no column":         {"a,b\n1,2\n", fixHead},
		"empty":             {"", fixHead},
		"uneven rows":       {projectHead + "1,2\n", fixHead},
		"slug with a path":  {projectHead + projectRow("../s", "CVE-2020-1111", "CWE-022", "https://github.com/o/r", oidA, ""), fixHead + label},
		"not a CVE":         {projectHead + projectRow("s", "x", "CWE-022", "https://github.com/o/r", oidA, ""), fixHead + label},
		"a CWE we lack":     {projectHead + projectRow("s", "CVE-2020-1111", "CWE-999", "https://github.com/o/r", oidA, ""), fixHead + label},
		"a CWE of text":     {projectHead + projectRow("s", "CVE-2020-1111", "22; x", "https://github.com/o/r", oidA, ""), fixHead + label},
		"path to a parent":  {projectHead + good, fixHead + fixRow("s", "CVE-2020-1111", "../../etc/passwd", "A", "f")},
		"absolute path":     {projectHead + good, fixHead + fixRow("s", "CVE-2020-1111", "/etc/passwd", "A", "f")},
		"too many labels":   {projectHead + good, fixHead + many.String()},
		"too many rows":     {projectHead + strings.Repeat(good, maxDatasetRows+1), fixHead},
		"an unclosed quote": {projectHead + `"` + good, fixHead},
	} {
		if _, err := loadCWEBenchJava([]byte(in[0]), []byte(in[1])); err == nil {
			t.Errorf("java, %s: accepted", name)
		}
	}
	const head = "CVE,CWE Type,CWE Name,vul position,project\n"
	for name, row := range map[string]string{
		"path to a parent":     "CVE-2020-1111,22,x,../../a.py:f,https://github.com/o/r",
		"absolute path":        "CVE-2020-1111,22,x,/etc/passwd:f,https://github.com/o/r",
		"a function with code": "CVE-2020-1111,22,x,a.py:f(),https://github.com/o/r",
		"no place":             "CVE-2020-1111,22,x,,https://github.com/o/r",
		"not a CVE":            "x,22,x,a.py:f,https://github.com/o/r",
		"a CWE we lack":        "CVE-2020-1111,1,x,a.py:f,https://github.com/o/r",
	} {
		if _, err := loadPySASTBench([]byte(head+row+"\n"), nil); err == nil {
			t.Errorf("python, %s: accepted", name)
		}
	}
}

func TestLoadPySASTBench(t *testing.T) {
	const link = "https://github.com/o/r"
	raw := "\ufeffCVE,CWE Type,CWE Name,vul position,project\n" +
		"https://cve.example/?name=CVE-2020-1111,\"94;664,707\",x,a/b.py:C.m; a/c.py:f,o/r" + link + "\n" +
		"https://cve.example/?name=CVE-2020-2222,78;707,x,a/b.py:C:m," + link + "\n" +
		"https://cve.example/?name=CVE-2020-3333,22,x,a/b.py," + link + "\n"
	got, err := loadPySASTBench([]byte(raw), map[string]pin{
		"CVE-2020-1111": {Vulnerable: oidA, Patched: oidB},
		"CVE-2020-2222": {Vulnerable: oidA, Repo: "https://github.com/p/q"},
		"CVE-2020-3333": {Note: "no source"},
	})
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := got[0], got[1], got[2]
	if a.CWE != 94 || a.Class != "codeinj" || !slices.Equal(a.Labels, []label{{File: "a/b.py", Func: "C.m"}, {File: "a/c.py", Func: "f"}}) {
		t.Errorf("%+v", a)
	}
	if a.Vulnerable.Repo != link || a.Patched == nil || a.Patched.Commit != oidB {
		t.Errorf("%+v %+v", a.Vulnerable, a.Patched)
	}
	if b.Labels[0].Func != "C.m" || b.Vulnerable.Repo != "https://github.com/p/q" || b.Patched != nil {
		t.Errorf("%+v", b)
	}
	if c.Skip != "no source" || c.Labels[0].Func != "" {
		t.Errorf("%+v", c)
	}
}

// The files of a fetched data set may be links to anywhere.
func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	for p, b := range map[string][]byte{secret: []byte("x"), filepath.Join(dir, "ok.csv"): []byte("a"), filepath.Join(dir, "big.csv"): make([]byte, maxDatasetBytes+1)} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(secret, filepath.Join(dir, "link.csv")); err != nil {
		t.Fatal(err)
	}
	if b, err := readCapped(dir, "ok.csv"); err != nil || string(b) != "a" {
		t.Fatalf("%q %v", b, err)
	}
	for _, n := range []string{"link.csv", "big.csv", "../x", ".", "none.csv"} {
		if _, err := readCapped(dir, n); err == nil {
			t.Errorf("%s was read", n)
		}
	}
}

const (
	javaSrc = `package p;
class A {
  void safe() {
    g();
  }
  void bad(String s) {
    open(s);
  }
  class B {
    void bad() {
      x();
    }
  }
}
`
	pySrc = `import os
class C:
    def m(self):
        os.system(x)
    def other(self):
        pass
def m():
    os.system(y)
`
)

func finding(rule, file string, line int, sev severity.Severity, cwe ...string) sarif.Finding {
	return sarif.Finding{RuleID: rule, FilePath: file, StartLine: &line, Severity: sev, CWE: cwe}
}

func TestJudge(t *testing.T) {
	spans := map[string]scopes{"v/A.java": spansOf("A.java", []byte(javaSrc)), "v/c.py": spansOf("c.py", []byte(pySrc))}
	java := &cve{Class: "pathtraver", Labels: []label{{"A.java", "A", "bad"}}}
	python := &cve{Class: "cmdi", Labels: []label{{File: "c.py", Func: "C.m"}}}
	flow := finding("r", "v/A.java", 4, severity.Low, "CWE-22")
	flow.DataFlow = []sarif.FlowStep{{FilePath: "v/A.java", Line: 7}}
	for name, c := range map[string]struct {
		cve  *cve
		f    sarif.Finding
		want verdict
	}{
		"right":                    {java, finding("r", "v/A.java", 7, severity.High, "CWE-22"), verdict{Found: true, High: true, Place: true, File: true, Rules: []string{"r"}}},
		"right, medium":            {java, finding("r", "v/A.java", 7, severity.Medium, "CWE-73"), verdict{Found: true, Place: true, File: true, Rules: []string{"r"}}},
		"another class":            {java, finding("r", "v/A.java", 7, severity.High, "CWE-79"), verdict{Place: true, Rules: []string{"r"}}},
		"another function":         {java, finding("r", "v/A.java", 4, severity.High, "CWE-22"), verdict{File: true}},
		"the same name, elsewhere": {java, finding("r", "v/A.java", 11, severity.High, "CWE-22"), verdict{File: true}},
		"a flow passes through":    {java, flow, verdict{Found: true, Place: true, File: true, Rules: []string{"r"}}},
		"another version's file":   {java, finding("r", "w/A.java", 7, severity.High, "CWE-22"), verdict{}},
		"python method":            {python, finding("r", "v/c.py", 4, severity.High, "CWE-78"), verdict{Found: true, High: true, Place: true, File: true, Rules: []string{"r"}}},
		"python, the file":         {&cve{Class: "cmdi", Labels: []label{{File: "c.py"}}}, finding("r", "v/c.py", 8, severity.High, "CWE-78"), verdict{Found: true, High: true, Place: true, File: true, Rules: []string{"r"}}},
		"python, other function":   {python, finding("r", "v/c.py", 8, severity.High, "CWE-78"), verdict{File: true}},
	} {
		got := c.cve.judge([]sarif.Finding{c.f}, spans, "v/")
		if got.Found != c.want.Found || got.High != c.want.High || got.Place != c.want.Place || got.File != c.want.File || !slices.Equal(got.Rules, c.want.Rules) {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
	if n := java.present(spans, "v/"); n != 1 {
		t.Errorf("%d labels present", n)
	}
	if n := (&cve{Labels: []label{{"A.java", "A", "gone"}}}).present(spans, "v/"); n != 0 {
		t.Errorf("%d labels present", n)
	}
}

func TestResolveLabels(t *testing.T) {
	spans := map[string]scopes{"v/c.py": spansOf("c.py", []byte(pySrc))}
	c := &cve{Labels: []label{{File: "c.py", Func: "C.m"}, {File: "c.py", Func: "other"}, {File: "c.py", Func: "gone"}, {File: "c.py"}}}
	if n := c.resolve(spans, "v/"); n != 1 {
		t.Errorf("%d completed", n)
	}
	// "C.m" is exact, so the plain m isn't meant; "gone" stays, to be counted as missing.
	if want := []label{{File: "c.py", Func: "C.m"}, {File: "c.py", Func: "C.other"}, {File: "c.py", Func: "gone"}, {File: "c.py"}}; !slices.Equal(c.Labels, want) {
		t.Errorf("got %v", c.Labels)
	}
}

func TestCVEScore(t *testing.T) {
	s, g := &cveScore{Name: "x", CWEs: map[int]*cweSum{}}, &groupScore{Name: "x", Classes: map[string]*tally{}}
	yes, no := verdict{Found: true, High: true, Place: true}, verdict{}
	for _, r := range []cveResult{
		{ID: "found", CWE: 22, Vulnerable: yes, Patched: &no, Labels: 1},
		{ID: "still", CWE: 22, Vulnerable: yes, Patched: &yes, Labels: 1, Completed: 1},
		{ID: "missed", CWE: 22, Vulnerable: no, Labels: 0},
		{ID: "left out", CWE: 22, Vulnerable: yes, Skip: "gone"},
	} {
		s.add(r, g, "pathtraver")
	}
	if want := (tally{TP: 2, FN: 1, FP: 1, TN: 1}); g.Total != want || *g.Classes["pathtraver"] != want || s.CWEs[22].tally != want {
		t.Errorf("got %+v", g.Total)
	}
	if s.Total != 4 || s.Skipped != 1 || s.NoFix != 1 || s.High != 2 || !slices.Equal(g.Missed, []string{"missed"}) || !slices.Equal(g.FalseAlarms, []string{"still"}) {
		t.Errorf("%+v %+v", s, g)
	}
	md := markdownCVE([]*cveScore{s})
	for _, want := range []string{"| x | 22 | 3 | 2 | 2 | 2 | 2 | 1 | 67% | 67% |", "4 CVEs, 1 left out (gone: 1)", "1 of the scored ones have no fixed version", "1 have a label that names no function", "In 1 the vulnerable version"} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
}

func TestMisses(t *testing.T) {
	root := t.TempDir()
	if m, err := loadMisses(root); m != nil || err != nil {
		t.Fatalf("%v %v", m, err)
	}
	if m, err := loadMisses("../../.."); err != nil || len(m) == 0 {
		t.Fatalf("the committed file: %v %v", m, err)
	}
	if err := os.Mkdir(filepath.Join(root, "benchmarks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "benchmarks/cve-misses.json"), []byte(`{"x":{"CVE-2020-1111":"bad luck"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMisses(root); err == nil {
		t.Error("an unknown reason is accepted")
	}
	md := markdownMisses([]*cveScore{{Name: "x", Results: []cveResult{
		{CVE: "CVE-2020-1111"}, {CVE: "CVE-2020-2222"}, // the second one nobody read
		{CVE: "CVE-2020-4444", Lost: []string{"a.py: timeout"}},
		{CVE: "CVE-2020-3333", Vulnerable: verdict{Found: true}}, // found since: no longer counted
	}}}, map[string]map[string]string{"x": {"CVE-2020-1111": "library", "CVE-2020-3333": "library", "CVE-2020-4444": "library"}})
	if !strings.Contains(md, "is in the project | 1 |") || !strings.Contains(md, "| not read yet | 1 |") || !strings.Contains(md, "a labelled file | 1 |") {
		t.Error(md)
	}
}

func TestWholeSummary(t *testing.T) {
	s := &cveScore{Results: []cveResult{
		{Full: &volume{Lines: 10_000, High: 3, Alerts: 4, Hits: 1, Found: true}, Vulnerable: verdict{Found: true}},
		{Full: &volume{Lines: 10_000, High: 1}},
		{Full: &volume{Error: "x"}},
		{},
	}}
	got := wholeSummary(s)
	for _, want := range []string{"2 scanned (1 failed), 20000 lines", "1 CVEs found (0 differ", "false discovery rate 75% over the 1 projects", "2.0 per 10,000 lines"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if wholeSummary(&cveScore{Results: []cveResult{{}}}) != "" {
		t.Error("a summary without scans")
	}
}

// A label that a loader accepts can be fetched and never leads out of the tree.
func FuzzDatasets(f *testing.F) {
	f.Add([]byte(projectHead+projectRow("s", "CVE-2020-1111", "CWE-022", "https://github.com/o/r", oidA, oidB)), []byte(fixHead+fixRow("s", "CVE-2020-1111", "a/A.java", "A", "f")))
	f.Add([]byte("CVE,CWE Type,vul position,project\nCVE-2020-1111,22,../a.py:f,https://github.com/o/r\n"), []byte(`{"CVE-2020-1111":{"vulnerable":"x","note":""}}`))
	f.Add([]byte("CVE,CWE Type,vul position,project\nCVE-2020-1111,22,a.py:C.f; b.py,https://github.com/o/r\n"), []byte(`{}`))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var pins map[string]pin
		_ = decodeStrict(b, &pins)
		java, _ := loadCWEBenchJava(a, b)
		python, _ := loadPySASTBench(a, pins)
		for _, c := range slices.Concat(java, python) {
			if !projectID.MatchString(c.ID) || accepted[c.Class] == nil || len(c.Labels) > maxLabels {
				t.Fatalf("unusable: %+v", c)
			}
			for _, l := range c.Labels {
				if !filepath.IsLocal(l.File) || strings.Contains(l.File, "..") && slices.Contains(strings.Split(l.File, "/"), "..") {
					t.Fatalf("path %q", l.File)
				}
			}
			if len(c.Labels) == 0 && c.Skip == "" {
				t.Fatal("scored without a label")
			}
		}
	})
}

func TestCVESetsFile(t *testing.T) {
	root := "../../.."
	sets, err := loadCVESets(root)
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range sets {
		if e.File != "" {
			if filepath.Base(e.File) != e.File || e.Repo != "" || e.License == "" {
				t.Errorf("%s: %+v", name, e)
			}
			continue
		}
		if (source{ID: name, Repo: e.Repo, Commit: e.Commit}).check() != nil || e.License == "" || e.Paper == "" {
			t.Errorf("%s: %+v", name, e)
		}
		if e.Pins == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, "benchmarks", e.Pins))
		if err != nil {
			t.Fatal(err)
		}
		pins := map[string]pin{}
		if err := decodeStrict(raw, &pins); err != nil {
			t.Fatal(err)
		}
		for id, p := range pins {
			if !cveID.MatchString(id) || p.Note == "" || p.Vulnerable != "" && !commitID.MatchString(p.Vulnerable) || p.Patched != "" && !commitID.MatchString(p.Patched) || p.Vulnerable == p.Patched {
				t.Errorf("%s: %+v", id, p)
			}
		}
	}
	if _, err := loadCVESets(t.TempDir()); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}
