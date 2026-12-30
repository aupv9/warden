package reach

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	"github.com/aupv9/warden/backend/internal/scan/trivyjson"
)

func write(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// dep is a vulnerable package: "path eco name", direct and needed by no other
// package unless told otherwise.
type dep struct {
	path, eco, name  string
	indirect, shared bool
}

func inputs(deps []dep) (fs []sarif.Finding, ps []trivyjson.Package) {
	for _, d := range deps {
		rel := trivyjson.Direct
		if d.indirect {
			rel = trivyjson.Indirect
		}
		fs = append(fs, sarif.Finding{Tool: "trivy", RuleID: "CVE-x", Severity: "high", FilePath: d.path, PackageName: d.name, PackageVersion: "1", Dependency: rel})
		ps = append(ps, trivyjson.Package{Class: trivyjson.ClassLangPackages, Ecosystem: d.eco, Name: d.name, MatchName: ecosystem.MatchName(d.eco, d.name),
			Version: "1", FilePath: d.path, Standalone: !d.indirect && !d.shared})
	}
	return fs, ps
}

// none: the upload check left nothing out.
var none = []coverage.Skip{}

func annotate(t testing.TB, files map[string]string, skipped []coverage.Skip, deps ...dep) []string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, files)
	fs, ps := inputs(deps)
	if skipped == nil {
		skipped = none
	}
	if err := Annotate(context.Background(), dir, "", skipped, fs, ps); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range fs {
		out = append(out, f.Reachability)
	}
	return out
}

func npm(name string) dep  { return dep{path: "package-lock.json", eco: "npm", name: name} }
func pypi(name string) dep { return dep{path: "poetry.lock", eco: "PyPI", name: name} }
func gomod(name string) dep {
	return dep{path: "go.mod", eco: "Go", name: name}
}

func TestVerdicts(t *testing.T) {
	indirect := func(d dep) dep { d.indirect = true; return d }
	shared := func(d dep) dep { d.shared = true; return d }
	at := func(d dep, p string) dep { d.path = p; return d }
	for _, tc := range []struct {
		name  string
		files map[string]string
		dep   dep
		want  string
	}{
		{"js require", map[string]string{"a.js": `const _ = require("lodash/fp")`}, npm("lodash"), Imported},
		{"js none", map[string]string{"a.js": `const x = require("express")`}, npm("lodash"), NotImported},
		{"js indirect, imported", map[string]string{"a.js": `import x from "lodash"`}, indirect(npm("lodash")), Imported},
		{"js indirect", map[string]string{"a.js": `1`}, indirect(npm("lodash")), ""},
		{"js needed by another package", map[string]string{"a.js": `1`}, shared(npm("lodash")), ""},
		{"js no code at all", map[string]string{"a.py": `1`}, npm("lodash"), ""},
		{"js longer name", map[string]string{"a.js": `import "lodash-es"; import "lodash.merge"`}, npm("lodash"), NotImported},
		{"js scoped", map[string]string{"a.ts": `export * from '@scope/pkg/sub'`}, npm("@scope/pkg"), Imported},
		{"js other in scope", map[string]string{"a.ts": `export * from '@scope/other'`}, npm("@scope/pkg"), NotImported},
		{"js relative", map[string]string{"a.js": `require("./lodash")`}, npm("lodash"), NotImported},
		{"js mocked only", map[string]string{"a.js": `jest.mock("lodash")`}, npm("lodash"), ""},
		{"js comment", map[string]string{"a.js": "// require('lodash')\n"}, npm("lodash"), ""},
		{"js dynamic", map[string]string{"a.js": `require(name)`}, npm("lodash"), ""},
		{"js dynamic elsewhere", map[string]string{"a.js": `import _ from "lodash"`, "b.js": "import(`${x}/y`)"}, npm("lodash"), Imported},
		{"js own path", map[string]string{"a.js": "require(`./locale/${x}`); require('./' + x); import('/x' + y)"}, npm("lodash"), NotImported},
		{"js escape", map[string]string{"a.js": `require("lod\x61sh")`}, npm("lodash"), ""},
		{"js in vue", map[string]string{"a.vue": "<template><p>it's</p></template>\n<script>\nimport _ from 'lodash'\n</script>"}, npm("lodash"), Imported},
		{"js after jsx text", map[string]string{"a.jsx": "const a = <p>don't `</p>\nconst b = require('lodash')"}, npm("lodash"), Imported},
		{"js only node_modules", map[string]string{"node_modules/x/a.js": `require("lodash")`, "a.js": "1"}, npm("lodash"), NotImported},
		{"js script", map[string]string{"a.js": "1", "package.json": `{"dependencies":{"serve":"1"},"scripts":{"start":"serve -s"}}`}, npm("serve"), ""},
		{"js command", map[string]string{"a.js": "1", "package.json": `{"scripts":{"build":"ng build"}}`}, npm("@angular/cli"), ""},
		{"js manifest", map[string]string{"a.js": "1", "package.json": `{"dependencies":{"serve":"1"}}`}, npm("serve"), NotImported},
		{"js broken manifest", map[string]string{"a.js": "1", "package.json": `{"dependencies":{"serve":"1"}`}, npm("serve"), ""},
		{"js scope's command", map[string]string{"a.js": "1", "package.json": `{"scripts":{"build":"svgr ./x"}}`}, npm("@svgr/cli"), ""},
		{"js scoped command", map[string]string{"a.js": "1", "package.json": `{"scripts":{"build":"cyclonedx-esbuild ./x"}}`}, npm("@cyclonedx/cyclonedx-esbuild"), ""},
		{"js alias", map[string]string{"a.js": "import 'ts'", "package.json": `{"dependencies":{"a":"npm:b@1","ts":"npm:@x/ts6@^6.0.2"}}`}, npm("@x/ts6"), ""},
		{"js copied", map[string]string{"a.js": "copy(`node_modules/${x}`)"}, npm("lodash"), ""},
		{"js copied by python", map[string]string{"a.js": "1", "copy.py": "ROOT / 'node_modules'"}, npm("lodash"), ""},
		{"js python without it", map[string]string{"a.js": "1", "x.py": "import x"}, npm("lodash"), NotImported},
		{"js css", map[string]string{"a.js": "1", "a.scss": `@import "~bootstrap/scss/x";`}, npm("bootstrap"), ""},
		{"js html", map[string]string{"a.js": "1", "i.html": `<script src="/node_modules/jquery/dist/jquery.js">`}, npm("jquery"), ""},
		{"js Dockerfile", map[string]string{"a.js": "1", "Dockerfile": "RUN npx serve@14"}, npm("serve"), ""},
		{"js types", map[string]string{"a.ts": "1"}, npm("@types/node"), ""},
		{"js plugin", map[string]string{"a.ts": "1"}, npm("eslint-plugin-x"), ""},
		{"js driver", map[string]string{"a.ts": "1"}, npm("pg"), ""},
		{"js other service", map[string]string{"a/i.js": "require('lodash')", "b/i.js": "1"}, at(npm("lodash"), "b/package-lock.json"), ""},
		{"js this service", map[string]string{"a/i.js": "require('lodash')", "b/i.js": "1"}, at(npm("lodash"), "a/package-lock.json"), Imported},
		{"js sibling prefix", map[string]string{"ab/i.js": "require('lodash')", "a/i.js": "1"}, at(npm("lodash"), "a/package-lock.json"), ""},
		{"js lockfile apart", map[string]string{"src/i.js": "require('lodash')"}, at(npm("lodash"), "deps/package-lock.json"), Imported},

		{"py import", map[string]string{"a.py": "import os, requests as r"}, pypi("requests"), Imported},
		{"py from", map[string]string{"a.py": "def f():\n    from requests.adapters import (  # x\n  A,\n B)"}, pypi("requests"), Imported},
		{"py none", map[string]string{"a.py": "import os"}, pypi("requests"), NotImported},
		{"py mapped", map[string]string{"a.py": "import jwt"}, pypi("PyJWT"), Imported},
		{"py mapped, none", map[string]string{"a.py": "import os"}, pypi("PyJWT"), NotImported},
		{"py namespace", map[string]string{"a.py": "from google.cloud import storage"}, pypi("google-cloud-storage"), Imported},
		{"py other in namespace", map[string]string{"a.py": "from google.cloud import bigquery"}, pypi("google-cloud-storage"), NotImported},
		{"py unknown name", map[string]string{"a.py": "import os"}, pypi("some-lib"), ""},
		{"py unknown name, imported", map[string]string{"a.py": "import some_lib.x"}, pypi("Some.Lib"), Imported},
		{"py relative", map[string]string{"a.py": "from .requests import x\nfrom . import requests"}, pypi("requests"), ""}, // named
		{"py string only", map[string]string{"a.py": "APPS = ['corsheaders']"}, pypi("django-cors-headers"), ""},
		{"py docstring", map[string]string{"a.py": "'''\nimport jwt\n'''"}, pypi("pyjwt"), ""},
		{"py dynamic", map[string]string{"a.py": "importlib.import_module(x)"}, pypi("requests"), ""},
		{"py by string", map[string]string{"a.py": "importlib.import_module('requests')"}, pypi("requests"), Imported},
		{"py computed", map[string]string{"a.py": "__import__('req' + 'uests')"}, pypi("requests"), ""},
		{"py server", map[string]string{"a.py": "import os"}, pypi("gunicorn"), ""},
		{"py implicit", map[string]string{"a.py": "import os"}, pypi("cryptography"), ""},
		{"py command", map[string]string{"a.py": "import os", "Procfile": "web: flask run"}, pypi("flask"), ""},
		{"py pyproject", map[string]string{"a.py": "import os", "pyproject.toml": "[tool.poetry.dependencies]\nflask = '1'\n"}, pypi("flask"), NotImported},
		{"py pyproject tool", map[string]string{"a.py": "import os", "pyproject.toml": "[tool.x]\nuse = 'flask'\n"}, pypi("flask"), ""},

		{"go import", map[string]string{"go.mod": "module x", "a.go": "package a\nimport (\n\t_ \"github.com/a/b/c\"\n)"}, gomod("github.com/a/b"), Imported},
		{"go none", map[string]string{"go.mod": "module x", "a.go": "package a\nimport \"github.com/a/bc\""}, gomod("github.com/a/b"), ""},
		{"go replaced", map[string]string{"go.mod": "module x\nreplace (\n\tgithub.com/old/b v1.0.0 => github.com/a/b v1.2.0 // x\n)", "a.go": "package a\nimport \"github.com/old/b/c\""},
			gomod("github.com/a/b"), Imported},
		{"other ecosystem", map[string]string{"a.rb": "require 'rack'"}, dep{path: "Gemfile.lock", eco: "RubyGems", name: "rack"}, ""},
	} {
		if got := annotate(t, tc.files, nil, tc.dep)[0]; got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestGoNestedModule(t *testing.T) {
	got := annotate(t, map[string]string{"go.mod": "module x", "a.go": "package a\nimport \"cloud.google.com/go/storage/x\""}, nil,
		gomod("cloud.google.com/go"), gomod("cloud.google.com/go/storage"))
	if !slices.Equal(got, []string{"", Imported}) {
		t.Fatal(got)
	}
}

// Two versions in one lockfile: the code gets the direct one.
func TestTwoVersions(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"a.js": "import 'lodash'"})
	fs, ps := inputs([]dep{npm("lodash"), {path: "package-lock.json", eco: "npm", name: "lodash", indirect: true}})
	fs[1].PackageVersion, ps[1].Version = "2", "2"
	if err := Annotate(context.Background(), dir, "", none, fs, ps); err != nil || fs[0].Reachability != Imported || fs[1].Reachability != "" {
		t.Fatal(err, fs)
	}
}

func TestRootDirAndUntouched(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"app-main/web/a.js": "import 'lodash'"})
	fs, ps := inputs([]dep{{path: "web/package-lock.json", eco: "npm", name: "lodash"}})
	other := sarif.Finding{Tool: "opengrep", FilePath: "web/a.js", Severity: "low"}
	fs = append(fs, other)
	want := fs[0]
	want.Reachability = Imported
	if err := Annotate(context.Background(), dir, "app-main", none, fs, ps); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(fs[0]) != fmt.Sprint(want) || fmt.Sprint(fs[1]) != fmt.Sprint(other) {
		t.Fatalf("%+v", fs)
	}
}

// What the upload check left out may import anything, unless it is plainly
// other people's code.
func TestSkipped(t *testing.T) {
	files := map[string]string{"a.js": "1", "a.py": "1"}
	skip := func(r coverage.Reason, n int, ex ...string) []coverage.Skip {
		return []coverage.Skip{{Reason: r, Count: n, Examples: ex}}
	}
	for _, tc := range []struct {
		skipped  []coverage.Skip
		js, pyth string
	}{
		{nil, NotImported, NotImported},
		{skip(coverage.ExcludedDir, 2, "node_modules/a/b.js", "x/vendor/c.py"), NotImported, NotImported},
		{skip(coverage.ExcludedDir, 1, "build/lib/x.py"), NotImported, ""},
		{skip(coverage.ExcludedDir, 9, "node_modules/a/b.js"), "", ""},
		{skip(coverage.NotRegular, 1, "src"), "", ""},
		{skip(coverage.NotRegular, 1, "lib.js"), "", NotImported},
		{skip(coverage.LargeBinary, 1, "logo.png"), NotImported, NotImported},
	} {
		got := annotate(t, files, tc.skipped, npm("lodash"), pypi("requests"))
		if !slices.Equal(got, []string{tc.js, tc.pyth}) {
			t.Errorf("%+v: %q", tc.skipped, got)
		}
	}
}

func TestSkippedUnknown(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"a.js": "import 'express'"})
	fs, ps := inputs([]dep{npm("lodash"), npm("express")})
	if err := Annotate(context.Background(), dir, "", nil, fs, ps); err != nil || fs[0].Reachability != "" || fs[1].Reachability != Imported {
		t.Fatal(err, fs)
	}
}

// A link is never followed: not out of the upload, not inside it.
func TestLinks(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, map[string]string{"x.js": "require('lodash')", "d/y.js": "require('lodash')"})
	dir := t.TempDir()
	write(t, dir, map[string]string{"a.js": "1"})
	for from, to := range map[string]string{"l.js": outside + "/x.js", "d": outside + "/d", "loop": "."} {
		if err := os.Symlink(to, filepath.Join(dir, from)); err != nil {
			t.Fatal(err)
		}
	}
	fs, ps := inputs([]dep{npm("lodash")})
	if err := Annotate(context.Background(), dir, "", none, fs, ps); err != nil || fs[0].Reachability != "" {
		t.Fatal(err, fs[0].Reachability)
	}
	// A lockfile's path is the report's: hostile too.
	write(t, outside, map[string]string{"go.mod": "replace a.b/c => d.e/f v1"})
	write(t, dir, map[string]string{"a.go": "package a\nimport \"a.b/c\""})
	fs, ps = inputs([]dep{{path: "../" + filepath.Base(outside) + "/go.mod", eco: "Go", name: "d.e/f"}})
	if err := Annotate(context.Background(), dir, "", none, fs, ps); err != nil || fs[0].Reachability != "" {
		t.Fatal(err, fs[0].Reachability)
	}
}

func TestLimits(t *testing.T) {
	set := func(p *int64, v int64) func() { old := *p; *p = v; return func() { *p = old } }
	files := map[string]string{"a.js": "import 'express'", "z.js": "1;" + strings.Repeat(" ", 1000)}
	deps := []dep{npm("express"), npm("lodash")}
	if got := annotate(t, files, nil, deps...); !slices.Equal(got, []string{Imported, NotImported}) {
		t.Fatal(got)
	}
	for name, limit := range map[string]func() func(){
		"file":  func() func() { return set(&maxFileBytes, 500) },
		"total": func() func() { return set(&maxBytes, 10) },
		"files": func() func() { old := maxFiles; maxFiles = 1; return func() { maxFiles = old } },
	} {
		undo := limit()
		if got := annotate(t, files, nil, deps...); !slices.Equal(got, []string{Imported, ""}) {
			t.Errorf("%s: %q", name, got)
		}
		undo()
	}
	old := maxTime
	maxTime = 0
	if got := annotate(t, files, nil, deps...); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("time: %q", got)
	}
	maxTime = old
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fs, ps := inputs(deps)
	if err := Annotate(ctx, t.TempDir(), "", none, fs, ps); err == nil || fs[1].Reachability != "" {
		t.Error("canceled:", err, fs)
	}
}

// Input made to be slow takes about as long as any other of its size: under half
// a second here, where anything quadratic in a megabyte takes many minutes.
func TestHostileTime(t *testing.T) {
	n := int(maxFileBytes) - 10
	fill := func(s string) string { return strings.Repeat(s, n/len(s)) }
	for name, content := range map[string]string{
		"quotes": fill(`"`), "backticks": fill("`"), "templates": fill("`${"), "slashes": fill("=/"), "comments": fill("/*"), "regex": fill("(/["),
		"requires": fill("require("), "froms": fill("from "), "dots": "import " + fill("a."), "names": "from a import " + fill("b,"),
		"slash name": `require("` + fill("a/") + `")`, "one word": fill("a"), "backslashes": fill("\\\n"), "triple": fill("'''"),
		"parens": fill("("), "nul": fill("\x00"), "invalid": fill("\xff"), "import calls": fill("__import__('"), "at": fill("@a/"), "spaces": "import" + fill(" "),
		"long from": "from " + fill("a.") + " import " + "b", "from paren": fill("from a import (#\n"), "dot space": "import a" + fill(" ."), "bang": fill("'a!"),
	} {
		start := time.Now()
		annotate(t, map[string]string{"a.js": content, "a.py": content, "a.go": content, "a.sh": content, "package.json": content, "go.mod": content},
			nil, npm("lodash"), pypi("requests"), gomod("a.b/c"))
		d := time.Since(start)
		t.Log(name, d)
		if d > raceFactor*5*time.Second {
			t.Errorf("%s: %s", name, d)
		}
	}
}

// FuzzAnnotate: whatever the files hold, the answer is one of the three, a
// package that the last lines import is never "not imported", and adding a
// mention never makes a package "not imported".
func FuzzAnnotate(f *testing.F) {
	for _, s := range []string{
		"const a = `x ${ {a: `y`} } z`; import('b')", "x = a / b / c; y = /[/'\"]/.test(z)", "'''doc''' ; from . import x\nimport a.b, c as d",
		"import {\n a,\n} from 'x'", "a = f\"{x!r}\" + r'\\'", "if x: import lodash", "`", "/*", "\\", "require(",
	} {
		f.Add(s)
	}
	// Without the disk, which would take most of the time.
	run := func(js, py, config string) []string {
		s := &scan{seen: map[pkg]bool{}, named: map[pkg]bool{}, distributions: map[string]bool{}, commands: map[string][]string{}}
		fs, ps := inputs([]dep{npm("lodash"), pypi("requests"), gomod("a.b/c")})
		of := s.collect(fs, ps)
		for l, src := range []string{golang: js, javascript: js, python: py} {
			s.code[l]++
			s.source(lang(l), "a", []byte(src))
		}
		for _, name := range []string{"c.sh", "package.json", "pyproject.toml"} {
			s.config(name, []byte(config))
		}
		var out []string
		for i := range fs {
			out = append(out, s.verdict(of[i], fs[i].Dependency))
		}
		return out
	}
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 1<<16 {
			return
		}
		plain := run(src, src, src)
		for i, r := range plain {
			if r != "" && r != Imported && (r != NotImported || i == 2) {
				t.Fatalf("%q", plain)
			}
		}
		named := run(src, src, src+"\nlodash requests\n")
		if named[0] == NotImported || named[1] == NotImported {
			t.Fatalf("named: %q", named)
		}
		after := run(src+"\nimport x from 'lodash'\n", src+"\nimport requests\n", "")
		if after[0] == NotImported || after[1] == NotImported {
			t.Fatalf("imported at the end: %q", after)
		}
		before := run("import x from 'lodash'\n"+src, "import requests\n"+src, "")
		if !slices.Equal(before[:2], []string{Imported, Imported}) {
			t.Fatalf("imported at the start: %q", before)
		}
	})
}

func TestTables(t *testing.T) {
	for name := range maps.Keys(pythonNames) {
		if ecosystem.MatchName("PyPI", name) != name || slices.Contains(pythonSame, name) {
			t.Error(name)
		}
	}
	for _, name := range pythonImplicit {
		if _, ok := pythonNames[name]; !ok && !slices.Contains(pythonSame, name) {
			t.Error("unknown anyway:", name)
		}
	}
	for _, name := range pythonSame {
		if ecosystem.MatchName("PyPI", name) != name {
			t.Error(name)
		}
	}
}
