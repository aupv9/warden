package orchestrator

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/rulepack"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

func zipOf(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store}) // a large file of one byte would be a zip bomb
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(files[name]))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

var testPack = &rulepack.Manifest{Version: "1", Languages: map[string]int{"python": 2, "javascript": 1, "typescript": 1, "json": 1},
	Rules: map[string]rulepack.Rule{
		"python.a": {Languages: []string{"python"}},
		"python.b": {Languages: []string{"python"}}, // didn't load
		"js.a":     {Languages: []string{"javascript", "typescript"}},
		"js.b":     {Languages: []string{"js"}},
		"json.a":   {Languages: []string{"json"}},
	}}

// opengrepDoc is an Opengrep run that loaded rules and reported notes.
func opengrepSarif(rules []string, notes ...[2]string) st.M {
	var rs, ns []any
	for _, r := range rules {
		rs = append(rs, st.M{"id": r})
	}
	for _, n := range notes {
		ns = append(ns, st.M{"descriptor": st.M{"id": n[0]}, "level": "warning", "message": st.M{"text": n[1]}})
	}
	return st.M{"version": "2.1.0", "runs": []any{st.M{"results": []any{}, "tool": st.M{"driver": st.M{"rules": rs}},
		"invocations": []any{st.M{"toolExecutionNotifications": ns}}}}}
}

func skipsOf(r *coverage.Report) map[string]string {
	out := map[string]string{}
	for _, s := range r.Skipped {
		out[s.Tool+"/"+string(s.Reason)] = fmt.Sprintf("%d %s", s.Count, strings.Join(s.Examples, " "))
	}
	return out
}

func TestSourceCoverage(t *testing.T) {
	big := "x = 1\n" + strings.Repeat("#", sandbox.OpengrepMaxTargetBytes)
	data, sha := zipOf(t, map[string]string{
		"app/a.py": "x = 1\n", "app/big.py": big, "app/exact.py": big[:sandbox.OpengrepMaxTargetBytes], "app/slow.py": "x", "app/bad.py": "x",
		"app/Big.java": strings.Repeat("/", sandbox.OpengrepMaxTargetBytes+1), // no rules for Java anyway
		"app/i.ts":     "x", "app/m.mts": "x", "app/README": "hi", "app/deploy": "#!/usr/bin/perl\n",
		"app/package-lock.json": strings.Repeat(" ", sandbox.OpengrepMaxTargetBytes+1),
		"app/web/package.json":  `{"dependencies":{"x":"1"}}`,
		"app/pom.xml":           "<project><dependencies><dependency>…",
	})
	d := newDeps(t, data, map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "trivy": sandbox.Succeeded})
	d.opengrepDoc = opengrepSarif([]string{"data.rules.python.a", "data.rules.js.a", "data.rules.js.b", "data.rules.json.a", "rules.org.mine"},
		[2]string{"Timeout", "Timeout when running data.rules.python.a on /src/app/slow.py:\n "},
		[2]string{"Syntax error", "Syntax error at line /src/app/bad.py:2:\n `secret` was unexpected"},
		[2]string{"Rule parse error", "Rule parse error in rule data.rules.python.b:\n invalid"},
		[2]string{"Timeout", "Timeout when running data.rules.python.a on /src/app/gone.py:\n "})
	d.trivyOut = map[string]string{"trivy.json": `{"Results":[]}`}
	j := newJob(sha, "opengrep", "trivy")
	j.RulePack = testPack
	j.OrgRules = map[string]OrgRules{"opengrep": {Config: []byte("rules:\n  - id: org.mine\n    languages: [py]\n  - id: org.unloaded\n    languages: [py]\n")}}
	out, err := Execute(context.Background(), j, d)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != Completed {
		t.Fatalf("%+v", out)
	}
	c := out.Coverage
	if c == nil || c.Files != 13 || c.RuleErrors != 1 {
		t.Fatalf("%+v", c)
	}
	wantLangs := "[{python 5 2 0} {java 1 0 0} {json 2 1 0} {perl 1 0 0} {typescript 1 2 0} {typescript (not scanned) 1 0 0}]"
	gotLangs := slices.Clone(c.Languages)
	slices.SortFunc(gotLangs, func(a, b coverage.Language) int {
		if a.Name == "python" || b.Name == "python" {
			return b.Files - a.Files
		}
		return strings.Compare(a.Name, b.Name)
	})
	if fmt.Sprint(gotLangs) != wantLangs || c.Languages[0].Name != "python" || c.Languages[1].Name != "json" {
		t.Fatalf("%v", c.Languages)
	}
	want := map[string]string{
		"opengrep/timeout":              "2 slow.py", // the second one's file isn't in the upload
		"opengrep/parse_error":          "1 bad.py",
		"opengrep/too_large":            "1 big.py",
		"trivy/unresolved_dependencies": "2 pom.xml web/package.json",
	}
	if got := skipsOf(c); !maps.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if u := out.Unscanned["opengrep"]; len(u) != 2 || !slices.Equal(u["slow.py"], []string{"python.a"}) || u["big.py"] != nil {
		t.Fatalf("%v", out.Unscanned)
	}
	if l := out.RulesLoaded["opengrep"]; len(l) != 5 || !l["python.a"] || l["python.b"] || !l["org.mine"] {
		t.Fatalf("%v", l)
	}
	// It fits the API's shape: lists, never null.
	if b, _ := json.Marshal(c); strings.Contains(string(b), "null") {
		t.Fatal(string(b))
	}
}

// Without Opengrep's results nothing got SAST; without a manifest nobody
// knows what the rules cover. Neither fails the scan.
func TestCoverageWithoutOpengrepOrManifest(t *testing.T) {
	data, sha := zipOf(t, map[string]string{"a.py": "x", "c.yaml": "a: b", "package.json": `{"dependencies":{"x":"1"}}`})
	for _, c := range []struct {
		name    string
		tools   []string
		results map[string]sandbox.ToolStatus
		pack    *rulepack.Manifest
		langs   string
		skips   int
		known   bool
	}{
		{"not selected", []string{"checkov"}, map[string]sandbox.ToolStatus{"checkov": sandbox.Succeeded}, testPack, "[{python 1 0 0}]", 0, false},
		{"failed", []string{"checkov", "opengrep"}, map[string]sandbox.ToolStatus{"checkov": sandbox.Succeeded, "opengrep": sandbox.Failed}, testPack, "[{python 1 0 0}]", 0, false},
		{"no manifest", []string{"opengrep"}, map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded}, nil, "[]", 0, true},
		// Trivy failed: which dependencies it couldn't resolve isn't the point.
		{"trivy failed", []string{"opengrep", "trivy"}, map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "trivy": sandbox.Timeout}, testPack, "[{python 1 1 0}]", 0, true},
	} {
		d := newDeps(t, data, c.results)
		d.opengrepDoc = opengrepSarif([]string{"data.rules.python.a"})
		j := newJob(sha, c.tools...)
		j.RulePack = c.pack
		out, err := Execute(context.Background(), j, d)
		if err != nil || out.Coverage == nil || out.Coverage.Files != 3 || fmt.Sprint(out.Coverage.Languages) != c.langs || len(out.Coverage.Skipped) != c.skips {
			t.Fatalf("%s: %+v %v", c.name, out, err)
		}
		if (out.RulesLoaded["opengrep"] != nil) != c.known {
			t.Fatalf("%s: %v", c.name, out.RulesLoaded)
		}
	}
}

func TestDetectLanguage(t *testing.T) {
	head := func(s string) func() []byte { return func() []byte { return []byte(s) } }
	for _, c := range []struct {
		path string
		exec bool
		head string
		want string
		ok   bool
	}{
		{"a/B.java", false, "", "java", true}, {"x.cs", false, "", "csharp", true}, {"x.C", false, "", "cpp", true}, {"x.h", false, "", "c", true},
		{"Dockerfile", false, "", "dockerfile", true}, {"Dockerfile.prod", false, "", "dockerfile", false}, {"Containerfile", false, "", "dockerfile", false},
		{"X.PY", false, "", "python", false}, {"m.mts", false, "", "typescript", false}, {"c.vue", false, "", "vue", false},
		{"README", false, "hello", "", false}, {"a.png", true, "\x89PNG", "", false}, {"empty", true, "", "", false}, {".py", false, "", "python", true},
		{"bin/run", true, "#!/bin/bash\nx", "bash", true}, {"bin/run", false, "#!/bin/bash\nx", "bash", false}, {"bin/run", true, "#!/bin/bash -e\n", "bash", false},
		{"run", true, "#!/usr/bin/env python3\n", "python", true}, {"run", true, "#!/usr/bin/env python3.11\n", "python", false},
		{"run", true, "#!/usr/bin/env -S python3 -u\n", "python", false}, {"run.cgi", true, "#!/usr/bin/php", "php", true},
		{"run.cgi", false, "#!/usr/bin/php", "", false}, {"run", true, "#!/usr/bin/perl\n", "perl", false}, {"run", true, "#!", "", false},
		{"run", true, "#!/usr/bin/env\n", "", false}, {"run", true, "#!/usr/bin/env ts-node\n", "typescript", true},
	} {
		if l, ok := detectLanguage(c.path, c.exec, head(c.head)); l != c.want || ok != c.ok {
			t.Errorf("%s %q: %q %t", c.path, c.head, l, ok)
		}
	}
}

// Opengrep's driver tells code from data by the same extensions as the
// coverage report: code it doesn't know of would never get the light analysis.
func TestDriverKnowsCodeExtensions(t *testing.T) {
	raw, err := os.ReadFile("../sandbox/opengrep_driver.py")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(raw), `CODE = set("""`)
	list, _, ok := strings.Cut(list, `""".split())`)
	if !ok {
		t.Fatal("no CODE in the driver")
	}
	known := strings.Fields(list)
	for ext, lang := range langByExt {
		if slices.Contains(known, ext[1:]) == (dataLangs[lang] || lang == "json") {
			t.Errorf("%s (%s): in the driver's list %t", ext, lang, slices.Contains(known, ext[1:]))
		}
	}
}

func TestLanguageReportIsBounded(t *testing.T) {
	files := map[langKey]int{}
	for i := range 200 {
		files[langKey{fmt.Sprintf("l%03d", i), true}] = 1
	}
	files[langKey{"go", true}], files[langKey{"go", false}] = 5, 5
	got := languageReport(files, map[string]int{"go": 3})
	if len(got) != coverage.MaxLanguages || got[0] != (coverage.Language{Name: "go", Files: 5, Rules: 3}) || got[1] != (coverage.Language{Name: "go" + NotScannedSuffix, Files: 5}) {
		t.Fatalf("%+v", got)
	}
}

// Up to the threshold only the rules that gave up on a file are lost; from it
// on, the others didn't run either.
func TestManyTimeoutsLoseTheFile(t *testing.T) {
	data, sha := zipOf(t, map[string]string{"a.py": "x", "b.py": "x"})
	d := newDeps(t, data, map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded})
	var notes [][2]string
	timeout := func(rule int, file string) {
		notes = append(notes, [2]string{"Timeout", fmt.Sprintf("Timeout when running r%d on /src/%s:\n ", rule, file)})
	}
	timeout(1, "a.py")
	timeout(2, "a.py")
	for i := range sandbox.OpengrepTimeoutThreshold - 1 {
		timeout(i, "b.py")
	}
	notes = append(notes, [2]string{"Out of memory", "Out of memory when running r99 on /src/b.py:\n "})
	d.opengrepDoc = opengrepSarif([]string{"r1"}, notes...)
	out, err := Execute(context.Background(), newJob(sha, "opengrep"), d)
	if err != nil {
		t.Fatal(err)
	}
	u := out.Unscanned["opengrep"]
	if b, ok := u["b.py"]; len(u) != 2 || !slices.Equal(u["a.py"], []string{"r1", "r2"}) || !ok || b != nil {
		t.Fatalf("%v", u)
	}
	if got := skipsOf(out.Coverage); got["opengrep/timeout"] != "2 a.py b.py" || got["opengrep/tool_error"] != "1 b.py" {
		t.Fatalf("%v", got)
	}
}

func withDriverNotes(doc st.M, said st.M) st.M {
	doc["runs"].([]any)[0].(st.M)["properties"] = st.M{"warden": said}
	return doc
}

// Files with the light analysis are reported, and don't make a scan incomplete;
// files without any do. Neither lets an issue there be fixed.
func TestLimitedAndUnanalyzedFiles(t *testing.T) {
	data, sha := zipOf(t, map[string]string{"app/x.min.js": "x", "app/slow.py": "x", "app/ok.py": "x", "app/bad.py": "x"})
	finding := st.M{"ruleId": "data.rules.python.a", "message": st.M{"text": "m"}, "locations": []any{st.M{"physicalLocation": st.M{
		"artifactLocation": st.M{"uri": "/src/app/ok.py"}, "region": st.M{"startLine": 1}}}}}
	for _, c := range []struct {
		name     string
		run      sandbox.ToolRun
		said     st.M
		notes    [][2]string
		status   ScanStatus
		tool     sandbox.ToolStatus
		findings int
		lost     string
	}{
		{"limited", sandbox.ToolRun{Status: sandbox.Succeeded}, st.M{"reduced": []any{"app/x.min.js"}}, nil, Completed, sandbox.Succeeded, 1, "x.min.js"},
		{"timeout", sandbox.ToolRun{Status: sandbox.Timeout, Partial: true}, st.M{"reduced": []any{"app/x.min.js"}, "timeout": []any{"app/slow.py"}, "tool_error": []any{"app/bad.py"}}, nil,
			Partial, sandbox.Timeout, 1, "bad.py slow.py x.min.js"},
		// The exit code and the report disagree.
		{"timeout reported alone", sandbox.ToolRun{Status: sandbox.Succeeded}, st.M{"timeout": []any{"app/slow.py"}}, nil, Partial, sandbox.Timeout, 1, "slow.py"},
		{"which files isn't said", sandbox.ToolRun{Status: sandbox.Timeout, Partial: true}, st.M{}, nil, Failed, sandbox.Failed, 0, ""},
		{"a file that isn't there", sandbox.ToolRun{Status: sandbox.Timeout, Partial: true}, st.M{"timeout": []any{"app/gone.py"}}, nil, Failed, sandbox.Failed, 0, ""},
		{"engine killed", sandbox.ToolRun{Status: sandbox.Succeeded}, st.M{}, [][2]string{{"SemgrepError", "the engine was killed"}}, Failed, sandbox.Failed, 0, ""},
		{"no report", sandbox.ToolRun{Status: sandbox.Timeout}, st.M{}, nil, Failed, sandbox.Timeout, 0, ""},
	} {
		d := newDeps(t, data, map[string]sandbox.ToolStatus{"opengrep": c.run.Status})
		d.partial = c.run.Partial
		d.opengrepDoc = withDriverNotes(opengrepSarif([]string{"data.rules.python.a"}, c.notes...), c.said)
		d.opengrepDoc["runs"].([]any)[0].(st.M)["results"] = []any{finding}
		out, err := Execute(context.Background(), newJob(sha, "opengrep"), d)
		if err != nil {
			t.Fatal(err)
		}
		if out.Status != c.status || out.Runs[0].Status != c.tool || d.toolStatus["opengrep"] != c.tool || len(out.Findings["opengrep"]) != c.findings {
			t.Errorf("%s: %+v, stored %s", c.name, out, d.toolStatus["opengrep"])
		}
		if out.Runs[0].Partial != (c.status == Partial) {
			t.Errorf("%s: partial %t", c.name, out.Runs[0].Partial)
		}
		var lost []string
		for f, rules := range out.Unscanned["opengrep"] {
			if rules != nil {
				t.Errorf("%s: only %v lost on %s", c.name, rules, f)
			}
			lost = append(lost, f)
		}
		slices.Sort(lost)
		if got := strings.Join(lost, " "); got != c.lost {
			t.Errorf("%s: unscanned %q", c.name, got)
		}
		if c.name == "timeout" {
			want := map[string]string{"opengrep/limited": "1 x.min.js", "opengrep/timeout": "1 slow.py", "opengrep/tool_error": "1 bad.py"}
			if got := skipsOf(out.Coverage); !maps.Equal(got, want) {
				t.Errorf("%v", got)
			}
		}
	}
}

// What the pinned Trivy reports for each of these was measured (manifests.go).
func TestUnresolvedManifests(t *testing.T) {
	npm := `{"dependencies":{"lodash":"4.17.0"}}`
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"maven":                    {map[string]string{"pom.xml": "<dependency>"}, "pom.xml"},
		"maven without any":        {map[string]string{"pom.xml": "<project/>"}, ""},
		"gradle":                   {map[string]string{"a/build.gradle": "dependencies { }", "b/build.gradle.kts": "\n  dependencies {", "c/build.gradle": "plugins {}"}, "a/build.gradle b/build.gradle.kts"},
		"gradle locked":            {map[string]string{"build.gradle": "dependencies {", "gradle.lockfile": ""}, ""},
		"gradle's old lock format": {map[string]string{"build.gradle": "dependencies {", "gradle/dependency-locks/x.lockfile": ""}, "build.gradle"},
		"npm":                      {map[string]string{"package.json": npm, "x/package.json": `{"type":"module"}`, "y/package.json": `{"devDependencies":{"x":"1"}}`}, "package.json"},
		"npm locks":                {map[string]string{"a/package.json": npm, "a/package-lock.json": "", "b/package.json": npm, "b/yarn.lock": "", "c/package.json": npm, "c/pnpm-lock.yaml": "", "d/package.json": npm, "d/bun.lock": ""}, ""},
		"npm locks Trivy can't read": {map[string]string{"a/package.json": npm, "a/bun.lockb": "", "b/package.json": npm, "b/npm-shrinkwrap.json": ""},
			"a/package.json b/package.json"},
		"npm workspaces":             {map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "yarn.lock": "", "packages/a/package.json": npm}, ""},
		"pnpm workspaces":            {map[string]string{"pnpm-workspace.yaml": "", "pnpm-lock.yaml": "", "packages/a/package.json": npm}, ""},
		"a lock above, no workspace": {map[string]string{"package.json": npm, "yarn.lock": "", "examples/a/package.json": npm}, "examples/a/package.json"},
		"pip pinned":                 {map[string]string{"requirements.txt": "# x\ndjango==1.2 \\\n  --hash=sha256:x\nfoo[bar]==1.0; python_version < \"3\"\n"}, ""},
		"pip unpinned":               {map[string]string{"a/requirements.txt": "django==1.2\nrequests\n", "b/requirements.txt": "x>=1; python_version == \"3.8\"", "c/requirements.txt": "x==1.*", "d/requirements.txt": "-r base.txt\n"}, "a/requirements.txt b/requirements.txt c/requirements.txt d/requirements.txt"},
		"pip files Trivy ignores":    {map[string]string{"requirements-dev.txt": "x==1", "requirements/prod.txt": "x==1", "requirements_empty.txt": "# x\n", "notes.txt": "x"}, "requirements-dev.txt requirements/prod.txt"},
		"python projects": {map[string]string{"a/pyproject.toml": "[project]\ndependencies = [\n  # c\n  \"x\"]", "b/pyproject.toml": "[tool.poetry.dependencies]\nx=\"1\"", "c/pyproject.toml": "[tool.ruff]\n",
			"d/pyproject.toml": "[project]\ndependencies = []", "e/pyproject.toml": "dependencies=['x']", "e/uv.lock": "", "f/Pipfile": "[packages]", "g/Pipfile": "[packages]", "g/Pipfile.lock": "", "h/setup.py": "setup(install_requires=['x'])"},
			"a/pyproject.toml b/pyproject.toml f/Pipfile h/setup.py"},
		"nuget":      {map[string]string{"a/A.csproj": `<PackageReference Include="x"/>`, "b/B.fsproj": `<PackageReference Include="x"/>`, "b/packages.lock.json": "", "c/C.csproj": "<Project/>"}, "a/A.csproj"},
		"php":        {map[string]string{"a/composer.json": `{"require":{"php":">=8","a/b":"1"}}`, "b/composer.json": `{"require":{"php":">=8"}}`, "c/composer.json": `{"require":{"a/b":"1"}}`, "c/composer.lock": ""}, "a/composer.json"},
		"ruby":       {map[string]string{"a/Gemfile": "gem 'x'", "b/Gemfile": "gem 'x'", "b/Gemfile.lock": "", "c/gems.rb": "gem 'x'", "c/gems.locked": ""}, "a/Gemfile c/gems.rb"},
		"rust":       {map[string]string{"Cargo.toml": "[workspace]\n", "Cargo.lock": "", "a/Cargo.toml": "[dependencies]\nx=1", "b/Cargo.toml": "[package]"}, ""},
		"rust alone": {map[string]string{"a/Cargo.toml": "[dependencies.x]\n"}, "a/Cargo.toml"},
		"others": {map[string]string{"pubspec.yaml": "dependencies:\n", "mix.exs": `{:phoenix, "1"}`, "Package.swift": ".package(url:", "Podfile": "  pod 'x'", "build.sbt": "libraryDependencies += x", "conanfile.txt": "[requires]"},
			"Package.swift Podfile build.sbt conanfile.txt mix.exs pubspec.yaml"},
		"hostile content": {map[string]string{"package.json": `{"dependencies":[1]}`, "composer.json": `[`, "Cargo.toml": "\xff\x00", "x.csproj": ""}, ""},
	} {
		m := manifests{exists: func(p string) bool { _, ok := c.files[p]; return ok }, read: func(p string) []byte {
			if s, ok := c.files[p]; ok {
				return []byte(s)
			}
			return nil
		}}
		var got []string
		for _, p := range slices.Sorted(maps.Keys(c.files)) {
			if m.unresolved(p) {
				got = append(got, p)
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Thousands of packages below one large manifest read it once.
func TestUnresolvedManifestsReadAWorkspaceRootOnce(t *testing.T) {
	reads := map[string]int{}
	m := manifests{exists: func(p string) bool { return p == "package.json" || p == "yarn.lock" }, read: func(p string) []byte {
		reads[p]++
		if p == "package.json" {
			return []byte(`{"workspaces":["p"]}`)
		}
		return []byte(`{"dependencies":{"x":"1"}}`)
	}}
	for i := range 5000 {
		if m.unresolved(fmt.Sprintf("p/%d/package.json", i)) {
			t.Fatal(i)
		}
	}
	if reads["package.json"] != 1 {
		t.Fatal(reads["package.json"])
	}
	start := time.Now()
	if m.unresolved(strings.Repeat("a/", 2000) + "package.json"); time.Since(start) > time.Second {
		t.Fatal("deep manifest is slow")
	}
}

// The tree is read through os.Root: nothing outside it, no links, bounded.
func TestSourceTreeStaysInside(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	_ = os.Mkdir(src, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "outside"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(src, "in"), []byte("0123456789"), 0o600)
	_ = os.WriteFile(filepath.Join(src, "empty"), nil, 0o600)
	_ = os.Symlink("../outside", filepath.Join(src, "link"))
	_ = os.Symlink("in", filepath.Join(src, "inlink"))
	root, err := os.OpenRoot(src)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	tree := sourceTree{root}
	for _, p := range []string{"../outside", "link", "inlink", "/etc/passwd", "", ".", "in/x", "in\x00", strings.Repeat("a", 5000)} {
		if tree.exists(p) || tree.head(p, 10) != nil {
			t.Errorf("%q", p)
		}
	}
	if b := tree.head("in", 4); string(b) != "0123" {
		t.Fatalf("%q", b)
	}
	if b := tree.head("empty", 4); b == nil || len(b) != 0 {
		t.Fatalf("%v", b)
	}
}

// Names and contents of an upload decide what is detected, never how much
// work it is or whether it panics.
func FuzzDetect(f *testing.F) {
	f.Add("a/run", "#!/usr/bin/env -S FOO=1 python3 -u\n", true)
	f.Add("x/requirements/dev.txt", "-r a\nx==1;y\n", false)
	f.Add("package.json", `{"dependencies":{"a":1}}`, false)
	f.Add("a/b/Cargo.toml", "[target.'cfg(unix)'.dependencies]\n", false)
	f.Fuzz(func(t *testing.T, name, content string, exec bool) {
		l, ok := detectLanguage(name, exec, func() []byte { return []byte(content) })
		if ok && !scannedLangs[l] {
			t.Fatalf("%q scanned, but not a language Opengrep finds files of", l)
		}
		m := manifests{exists: func(p string) bool { return p == name }, read: func(p string) []byte {
			if p == name {
				return []byte(content)
			}
			return nil
		}}
		if _, manifest := manifestOf(name); m.unresolved(name) && !manifest {
			t.Fatalf("%q isn't a manifest", name)
		}
	})
}
