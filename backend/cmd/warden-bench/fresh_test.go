package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/codecontext"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/intel"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

func freshJSON(entries ...string) []byte {
	return []byte(`{"source":{"name":"","license":"","fetched":"","sha256":{},"seed":""},"funnel":{},"sets":{"fresh-java":[` + strings.Join(entries, ",") + `]}}`)
}

func freshEntry(id string) string {
	return fmt.Sprintf(`{"cve":%q,"cwe":918,"repo":"https://github.com/o/r","vulnerable":%q,"patched":%q,"labels":[{"file":"src/main/java/A.java","class":"A","func":"f"}]}`, id, oidA, oidB)
}

func TestLoadFresh(t *testing.T) {
	ok := freshEntry("CVE-2024-1111")
	got, err := loadFresh(freshJSON(ok), "fresh-java")
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if c := got[0]; c.Class != "ssrf" || c.Vulnerable.Commit != oidA || c.Patched.Commit != oidB || !slices.Equal(c.Labels, []label{{"src/main/java/A.java", "A", "f"}}) || c.Skip != "" {
		t.Errorf("%+v", c)
	}
	var many []string
	for i := range maxLabels + 1 {
		many = append(many, fmt.Sprintf(`{"file":"A.java","func":"f%d"}`, i))
	}
	for name, c := range map[string][2]string{
		"another host":         {"https://github.com/o/r", "https://evil.example/o/r"},
		"a command":            {"https://github.com/o/r", "ext::sh -c id"},
		"a branch":             {oidA, "main"},
		"an option as commit":  {oidB, "--upload-pack=x"},
		"no fixed version":     {oidB, ""},
		"the same version":     {oidB, oidA},
		"id with a path":       {"CVE-2024-1111", "../CVE-2024-1111"},
		"a CWE we lack":        {"918", "1"},
		"path to a parent":     {"src/main/java/A.java", "../A.java"},
		"absolute path":        {"src/main/java/A.java", "/etc/A.java"},
		"another language":     {"A.java", "A.py"},
		"a function with code": {`"func":"f"`, `"func":"f() { x(); }"`},
		"a function of markup": {`"func":"f"`, `"func":"<img>"`},
		"a class with a pipe":  {`"class":"A"`, `"class":"A | B"`},
		"no function":          {`"func":"f"`, `"func":""`},
		"a long name":          {`"func":"f"`, `"func":"` + strings.Repeat("f", maxFreshName+1) + `"`},
		"no labels":            {`{"file":"src/main/java/A.java","class":"A","func":"f"}`, ""},
		"too many labels":      {`{"file":"src/main/java/A.java","class":"A","func":"f"}`, strings.Join(many, ",")},
		"code in the list":     {`"cwe":918`, `"cwe":918,"code":"x"`},
	} {
		bad := strings.Replace(ok, c[0], c[1], 1)
		if bad == ok {
			t.Fatalf("%s: nothing changed", name)
		}
		if _, err := loadFresh(freshJSON(bad), "fresh-java"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := loadFresh(freshJSON(ok), "other"); err == nil {
		t.Error("an unknown set is accepted")
	}
}

// The committed list follows its own rules, as far as the list alone can show.
func TestFreshFile(t *testing.T) {
	const root = "../../.."
	raw, err := os.ReadFile(filepath.Join(root, "benchmarks/cve-fresh.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f freshFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Source.Seed != freshSeed || len(f.Source.SHA256) != len(freshLangs) {
		t.Errorf("%+v", f.Source)
	}
	names := map[string]bool{}
	for _, l := range freshLangs {
		set, err := loadFresh(raw, l.set)
		if err != nil {
			t.Fatal(err)
		}
		if len(set) == 0 || len(set) > freshPerLanguage {
			t.Errorf("%s: %d CVEs", l.set, len(set))
		}
		for _, c := range set {
			if n := repoName(c.Vulnerable.Repo); names[n] {
				t.Errorf("%s: a second CVE of %s", c.CVE, n)
			} else {
				names[n] = true
			}
			files := c.files()
			if len(files) > freshMaxFiles || slices.ContainsFunc(files, func(p string) bool { return codecontext.Path(p) != codecontext.App }) {
				t.Errorf("%s: files %v", c.CVE, files)
			}
		}
	}
	var excluded map[string][]string
	if raw, err = os.ReadFile(filepath.Join(root, "benchmarks/cve-fresh-exclude.json")); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &excluded); err != nil {
		t.Fatal(err)
	}
	for _, repos := range excluded {
		for _, r := range repos {
			if names[repoName(r)] {
				t.Errorf("%s is in the set", r)
			}
		}
	}
}

type entry struct{ name, body string }

func zipOf(t testing.TB, entries ...entry) *bytes.Reader {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err == nil {
			_, err = f.Write([]byte(e.body))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b.Bytes())
}

func advisory(id, published, cwe string, urls ...string) string {
	refs := make([]string, len(urls))
	for i, u := range urls {
		refs[i] = fmt.Sprintf(`{"type":"WEB","url":%q}`, u)
	}
	return fmt.Sprintf(`{"id":"GHSA-%s","published":%q,"aliases":["CVE-%s"],"references":[%s],"database_specific":{"cwe_ids":[%s]}}`,
		id, published, id, strings.Join(refs, ","), cwe)
}

func TestReadAdvisories(t *testing.T) {
	// Nothing is written, whatever the entries are called, and one bad entry
	// doesn't cost the others.
	z := zipOf(t, entry{"../../x.json", advisory("2024-1111", "2024-02-01T00:00:00Z", `"CWE-22"`)}, entry{"bad.json", "{"},
		entry{"huge.json", `{"id":"` + strings.Repeat("a", intel.MaxOSVEntryBytes) + `"}`}, entry{"x.txt", "{}"}, entry{"list.json", "[1]"})
	got, err := readAdvisories(z, z.Size())
	if err != nil || len(got) != 1 || got[0].ID != "GHSA-2024-1111" {
		t.Fatalf("%v %v", got, err)
	}
	if z = zipOf(t); err == nil {
		if _, err := readAdvisories(z, z.Size()); err == nil {
			t.Error("an empty dump is accepted")
		}
	}
	if _, err := readAdvisories(strings.NewReader("not a zip"), 9); err == nil {
		t.Error("something else than a zip is accepted")
	}
}

func TestCandidates(t *testing.T) {
	const day = "2024-02-01T00:00:00Z"
	link := func(repo, id string) string { return "https://github.com/" + repo + "/commit/" + id }
	for name, c := range map[string]struct {
		in   []string
		want []candidate
	}{
		"kept": {[]string{advisory("2024-1111", day, `"CWE-20","CWE-918","CWE-79"`, link("O/R.git", oidA)+"#diff-1", "https://example.org/x")},
			[]candidate{{"CVE-2024-1111", 918, "https://github.com/O/R", oidA}}},
		"two advisories of one CVE": {[]string{
			strings.Replace(advisory("2024-1111", day, "", link("o/r", oidA)), `"GHSA-2024-1111"`, `"PYSEC-1"`, 1), advisory("2024-1111", day, `"CWE-22"`, link("O/r", oidA)+".patch")},
			[]candidate{{"CVE-2024-1111", 22, "https://github.com/o/r", oidA}}},
		"published before": {[]string{advisory("2024-1111", "2023-12-31T23:59:59Z", `"CWE-22"`, link("o/r", oidA))}, nil},
		"published after":  {[]string{advisory("2024-1111", freshUntil+"T00:00:00Z", `"CWE-22"`, link("o/r", oidA))}, nil},
		"first published before": {[]string{advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA)),
			strings.Replace(advisory("2024-1111", "2022-01-01T00:00:00Z", ""), `"GHSA-2024-1111"`, `"PYSEC-1"`, 1)}, nil},
		"no date":              {[]string{advisory("2024-1111", "soon", `"CWE-22"`, link("o/r", oidA))}, nil},
		"another CWE":          {[]string{advisory("2024-1111", day, `"CWE-20"`, link("o/r", oidA))}, nil},
		"withdrawn":            {[]string{strings.Replace(advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA)), `"published"`, `"withdrawn":"x","published"`, 1)}, nil},
		"two CVEs":             {[]string{strings.Replace(advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA)), `["CVE-`, `["CVE-2024-9999","CVE-`, 1)}, nil},
		"two commits":          {[]string{advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA), link("o/r", oidB))}, nil},
		"one more, shortened":  {[]string{advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA), link("o/r", oidB[:8]))}, nil},
		"a shortened one":      {[]string{advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA[:8]))}, nil},
		"a longer id":          {[]string{advisory("2024-1111", day, `"CWE-22"`, link("o/r", oidA+"a"))}, nil},
		"another host":         {[]string{advisory("2024-1111", day, `"CWE-22"`, "https://github.com.evil.example/o/r/commit/"+oidA)}, nil},
		"user in the link":     {[]string{advisory("2024-1111", day, `"CWE-22"`, "https://github.com@evil.example/o/r/commit/"+oidA)}, nil},
		"an option as a name":  {[]string{advisory("2024-1111", day, `"CWE-22"`, link("--upload-pack=x/r", oidA))}, nil},
		"a CVE with a path":    {[]string{advisory("2024-1111/../x", day, `"CWE-22"`, link("o/r", oidA))}, nil},
		"a CVE worked on":      {[]string{advisory("2020-1", day, `"CWE-22"`, link("o/r", oidA)), advisory("2020-1111", day, `"CWE-22"`, link("o/r", oidA))}, nil},
		"a fork of one we had": {[]string{advisory("2024-1111", day, `"CWE-22"`, link("fork/Known.git", oidA))}, nil},
	} {
		var in []osvAdvisory
		for _, s := range c.in {
			var a osvAdvisory
			if err := json.Unmarshal([]byte(s), &a); err != nil {
				t.Fatal(err)
			}
			in = append(in, a)
		}
		got, _ := candidates(in, map[string]bool{"CVE-2020-1111": true, "known": true})
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestParseDiff(t *testing.T) {
	const zero = "0000000000000000000000000000000000000000"
	raw := treeOf(":100644 100644 "+oidA+" "+oidB+" M", "a/A.java",
		":000000 100644 "+zero+" "+oidB+" A", "New.java",
		":100755 000000 "+oidA+" "+zero+" D", "Old.java",
		":100644 120000 "+oidA+" "+oidB+" T", "link.java", // became a link
		":120000 120000 "+oidA+" "+oidB+" M", "links.java",
		":160000 160000 "+oidA+" "+oidB+" M", "sub.java",
		":100644 100644 "+oidA+" "+oidB+" M", "../out.java",
		":100644 100644 "+oidA+" "+oidB+" M", "/etc/x.java")
	got, err := parseDiff(raw)
	want := []change{{"a/A.java", oidA, oidB}, {"New.java", "", oidB}, {"Old.java", oidA, ""}, {"link.java", oidA, ""}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %+v %v", got, err)
	}
	if got, err := parseDiff(nil); got != nil || err != nil {
		t.Errorf("an empty diff: %v %v", got, err)
	}
	for _, bad := range [][]byte{treeOf("x"), treeOf("x", "y"), treeOf(":100644 100644 --x "+oidB+" M", "a"), treeOf(":1 2 " + oidA + " " + oidB + " M")} {
		if _, err := parseDiff(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestChangedFunctions(t *testing.T) {
	const java = `import a.B;
class A {
  int max = 1;
  @Get
  void same() {
    g(); // x
  }
  void fixed(String s) {
    open(s);
  }
  void gone() { }
  Runnable r = new Runnable() {
    public void run() {
      go();
    }
  };
  class In {
    void same() {
      h();
    }
  }
}
`
	names := func(file, before, after string) []string {
		var out []string
		for _, l := range changedFunctions(file, []byte(before), []byte(after)) {
			if l.File != file {
				t.Errorf("%+v", l)
			}
			out = append(out, l.Class+"#"+l.Func)
		}
		return out
	}
	edit := func(src string, pairs ...string) string { return strings.NewReplacer(pairs...).Replace(src) }
	for name, c := range map[string]struct {
		after string
		want  []string
	}{
		"nothing":                 {java, nil},
		"layout and comments":     {edit(java, "    g(); // x", "\n      // why\n\tg(); // x\n"), nil},
		"imports, fields, marks":  {edit(java, "a.B", "a.C", "max = 1", "max = 2", "@Get", "@Post"), nil},
		"a line":                  {edit(java, "open(s)", "open(clean(s))"), []string{"A#fixed"}},
		"a line more":             {edit(java, "    open(s)", "    check(s);\n    open(s)"), []string{"A#fixed"}},
		"the parameters":          {edit(java, "fixed(String s)", "fixed(Path s)"), []string{"A#fixed"}},
		"a function gone":         {edit(java, "  void gone() { }\n", ""), []string{"A#gone"}},
		"only a new one":          {edit(java, "  void gone()", "  void added() { x(); }\n  void gone()"), nil},
		"in an anonymous class":   {edit(java, "go();", "stop();"), []string{"#run"}},
		"in a class in the class": {edit(java, "h();", "i();"), []string{"In#same"}},
		"the file gone":           {"", []string{"A#same", "A#fixed", "A#gone", "#run", "In#same"}},
	} {
		if got := names("A.java", java, c.after); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
	for name, c := range map[string]struct {
		after string
		want  []string
	}{
		"module code":  {edit(pySrc, "import os", "import os, re"), nil},
		"a method":     {edit(pySrc, "os.system(x)", "run(x)"), []string{"#C.m"}},
		"a function":   {edit(pySrc, "os.system(y)", "run(y)"), []string{"#m"}},
		"a decorator":  {edit(pySrc, "    def other", "    @safe\n    def other"), nil},
		"only comment": {edit(pySrc, "        pass", "        # nothing\n        pass"), nil},
	} {
		if got := names("c.py", pySrc, c.after); !slices.Equal(got, c.want) {
			t.Errorf("python, %s: got %v, want %v", name, got, c.want)
		}
	}
	// What a label says, the scoring finds: a finding in the function counts.
	c := &cve{Class: "pathtraver"}
	for _, l := range changedFunctions("A.java", []byte(java), []byte(edit(java, "go();", "stop();"))) {
		c.Labels = append(c.Labels, label(l))
	}
	if v := c.judge([]sarif.Finding{finding("r", "v/A.java", 14, severity.High, "CWE-22")}, map[string]scopes{"v/A.java": spansOf("A.java", []byte(java))}, "v/"); !v.Found {
		t.Error("a finding in the labelled function isn't counted")
	}
}

func TestPick(t *testing.T) {
	var cands []candidate
	for i := range 30 {
		cands = append(cands, candidate{CVE: fmt.Sprintf("CVE-2024-%04d", i), Repo: fmt.Sprintf("https://github.com/o/r%d", i/2)})
	}
	inspect := func(_ context.Context, c candidate) (freshCVE, string, error) {
		if c.CVE == "CVE-2024-0002" {
			return freshCVE{}, dropParents, nil
		}
		return freshCVE{CVE: c.CVE, Repo: c.Repo}, "", nil
	}
	// r1's first CVE drops out, so its second one is taken; r3 was there before.
	set, steps, err := pick(context.Background(), cands, map[string]bool{"r3": true}, 5, inspect)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range set {
		got = append(got, c.CVE[9:])
	}
	if want := []string{"0000", "0003", "0004", "0008", "0010"}; !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	sum := 0
	for _, s := range steps[1:] {
		sum += s.CVEs
	}
	if steps[0].CVEs != 11 || sum != 11 || steps[1].CVEs != 5 || steps[len(steps)-1].CVEs != 5 {
		t.Errorf("%+v", steps)
	}
	if set, _, err := pick(context.Background(), cands[:4], map[string]bool{}, 5, inspect); err != nil || len(set) != 2 {
		t.Errorf("fewer than wanted: %v %v", set, err)
	}
	stop := errors.New("stop")
	if _, _, err := pick(context.Background(), cands, map[string]bool{}, 5, func(context.Context, candidate) (freshCVE, string, error) {
		return freshCVE{}, "", stop
	}); !errors.Is(err, stop) {
		t.Errorf("got %v", err)
	}
}

// Whatever an advisory says, what comes out names a repository on github.com, a
// full commit and nothing that is excluded.
func FuzzAdvisories(f *testing.F) {
	f.Add([]byte(advisory("2024-1111", "2024-02-01T00:00:00Z", `"CWE-22"`, "https://github.com/o/r/commit/"+oidA)), "r")
	f.Add([]byte(advisory("2024-1111", "2024-02-01T00:00:00Z", `"CWE-22"`, "https://github.com/o/../commit/"+oidA)), "")
	f.Add([]byte(`{"id":"CVE-2024-1111","database_specific":[1],"references":null}`), "x")
	f.Fuzz(func(t *testing.T, raw []byte, name string) {
		var a osvAdvisory
		if json.Unmarshal(raw, &a) != nil {
			return
		}
		got, steps := candidates([]osvAdvisory{a, a}, map[string]bool{name: true})
		if len(got) > 1 || len(got) != steps[len(steps)-1].CVEs {
			t.Fatalf("%+v %+v", got, steps)
		}
		for _, c := range got {
			if (source{ID: c.CVE, Repo: c.Repo, Commit: c.Commit}).check() != nil || !fullCVE.MatchString(c.CVE) || cweClass[c.CWE] == "" || repoName(c.Repo) == name {
				t.Fatalf("%+v", c)
			}
		}
	})
}

// The labels of any two versions are names that the committed list may hold,
// and a version compared with itself has none.
func FuzzChangedFunctions(f *testing.F) {
	f.Add([]byte(javaSrc), []byte(strings.ReplaceAll(javaSrc, "open", "x")), true)
	f.Add([]byte(pySrc), []byte("def m(self):\n  a"), false)
	f.Fuzz(func(t *testing.T, before, after []byte, java bool) {
		file := "c.py"
		if java {
			file = "A.java"
		}
		if got := changedFunctions(file, before, before); got != nil {
			t.Fatalf("changed against itself: %+v", got)
		}
		spans := spansOf(file, before)
		for _, l := range changedFunctions(file, before, after) {
			if err := l.check(filepath.Ext(file)); err != nil {
				t.Fatal(err)
			}
			if c := (&cve{Labels: []label{label(l)}}); c.present(map[string]scopes{file: spans}, "") != 1 {
				t.Fatalf("the vulnerable version has no %+v", l)
			}
		}
	})
}

// The list comes with a pull request, and the job that reads it fetches what it names.
func FuzzLoadFresh(f *testing.F) {
	f.Add(freshJSON(freshEntry("CVE-2024-1111")))
	f.Add(freshJSON(strings.Replace(freshEntry("CVE-2024-1111"), "src/main", "..", 1)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := loadFresh(raw, "fresh-java")
		if err != nil {
			return
		}
		for _, c := range got {
			if c.Vulnerable.check() != nil || c.Patched.check() != nil || accepted[c.Class] == nil || len(c.Labels) == 0 {
				t.Fatalf("%+v", c)
			}
			for _, l := range c.Labels {
				if !filepath.IsLocal(l.File) || strings.ContainsAny(l.Func+l.Class, " \r\n|<>`") {
					t.Fatalf("%+v", l)
				}
			}
		}
	})
}
