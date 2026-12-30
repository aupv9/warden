package trivyjson

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// realReport is Trivy 0.75's report (fs mode, sandbox.trivyFlags) on
// generated lockfiles of every format, trimmed to the packages; the SARIF
// converted from it keeps one vulnerability per package.
func realReport(t *testing.T) *Report {
	t.Helper()
	r, err := Load("testdata/lockfiles.trivy.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range r.Packages {
		r.Packages[i].FilePath = r.Packages[i].Target
	}
	return r
}

func TestAnnotateRealReport(t *testing.T) {
	doc, err := sarif.Load("testdata/lockfiles.sarif")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sarif.Parse(doc, "trivy", sarif.Options{})
	if err != nil || len(fs) < 60 {
		t.Fatal(len(fs), err)
	}
	realReport(t).Annotate(fs)
	type key struct{ path, pkg string }
	got := map[key]sarif.Finding{}
	for _, f := range fs {
		got[key{f.FilePath, f.PackageName}] = f
	}
	for _, tc := range []struct {
		path, pkg, dep string
		chain          []string
	}{
		{"npm/package-lock.json", "lodash", Direct, []string{"lodash@4.17.15"}},
		{"npm/package-lock.json", "qs", Indirect, []string{"express@4.16.0", "qs@6.5.1"}},
		{"yarn/yarn.lock", "qs", Indirect, []string{"express@4.16.0", "qs@6.5.1"}},
		{"pnpm/pnpm-lock.yaml", "qs", Indirect, []string{"express@4.16.0", "qs@6.5.1"}},
		{"poetry/poetry.lock", "idna", Indirect, []string{"requests@2.25.0", "idna@2.10"}},
		{"uv/uv.lock", "idna", Indirect, []string{"requests@2.25.0", "idna@2.10"}},
		{"composer/composer.lock", "guzzlehttp/psr7", Indirect, []string{"guzzlehttp/guzzle@6.5.0", "guzzlehttp/psr7@1.9.1"}},
		{"bundler/Gemfile.lock", "actionview", Indirect, []string{"rails@6.0.0", "actionview@6.0.0"}},
		{"cargo/Cargo.lock", "hyper", Direct, []string{"hyper@0.14.10"}},
		{"nuget/packages.lock.json", "System.IdentityModel.Tokens.Jwt", Indirect, []string{
			"Microsoft.AspNetCore.Authentication.JwtBearer@5.0.0", "Microsoft.IdentityModel.Protocols.OpenIdConnect@6.7.1", "System.IdentityModel.Tokens.Jwt@6.7.1"}},
		{"maven/pom.xml", "org.apache.logging.log4j:log4j-core", Direct, []string{"org.apache.logging.log4j:log4j-core@2.14.1"}},
		{"go/go.mod", "github.com/gin-gonic/gin", Direct, []string{"github.com/gin-gonic/gin@v1.7.0"}},
		// go.mod says a module is indirect, but not what brings it in: the
		// root "depends on" all of them, which isn't a chain.
		{"go/go.mod", "golang.org/x/crypto", Indirect, nil},
		// These formats don't tell.
		{"pipenv/Pipfile.lock", "requests", "", nil},
		{"gradle/gradle.lockfile", "org.apache.logging.log4j:log4j-core", "", nil},
	} {
		f, ok := got[key{tc.path, tc.pkg}]
		if !ok {
			t.Errorf("no finding for %s in %s", tc.pkg, tc.path)
			continue
		}
		if f.Dependency != tc.dep || !reflect.DeepEqual(f.DependencyPath, tc.chain) {
			t.Errorf("%s in %s: %q %v, want %q %v", tc.pkg, tc.path, f.Dependency, f.DependencyPath, tc.dep, tc.chain)
		}
	}
}

// Workspaces: Cargo marks a member's dependencies direct; npm lists the
// member itself as the direct one, so the chain names the member.
func TestAnnotateWorkspaces(t *testing.T) {
	r := realReport(t)
	fs := []sarif.Finding{
		{Tool: "trivy", FilePath: "ws-cargo/Cargo.lock", PackageName: "hyper", PackageVersion: "0.14.10"},
		{Tool: "trivy", FilePath: "ws-npm/package-lock.json", PackageName: "express", PackageVersion: "4.16.0"},
		{Tool: "trivy", FilePath: "ws-req/requirements.txt", PackageName: "flask", PackageVersion: "1.1.2"},
		{Tool: "opengrep", FilePath: "ws-cargo/Cargo.lock", PackageName: "hyper", PackageVersion: "0.14.10"},
		{Tool: "trivy", FilePath: "other/Cargo.lock", PackageName: "hyper", PackageVersion: "0.14.10"},
		{Tool: "trivy", FilePath: "ws-cargo/Cargo.lock", PackageName: "hyper", PackageVersion: "0.14.11"},
	}
	r.Annotate(fs)
	if fs[0].Dependency != Direct || fs[1].Dependency != Indirect ||
		!reflect.DeepEqual(fs[1].DependencyPath, []string{"@me/a@1.0.0", "express@4.16.0"}) {
		t.Fatalf("%+v", fs[:2])
	}
	for _, f := range fs[2:] {
		if f.Dependency != "" || f.DependencyPath != nil {
			t.Errorf("annotated %+v", f)
		}
	}
}

func dpkg(name, relationship string, deps ...string) M {
	return M{"ID": name + "@1", "Name": name, "Version": "1", "Relationship": relationship, "DependsOn": deps}
}

func annotateOne(t *testing.T, r *Report, name string) sarif.Finding {
	t.Helper()
	for i := range r.Packages {
		r.Packages[i].FilePath = r.Packages[i].Target
	}
	fs := []sarif.Finding{{Tool: "trivy", FilePath: "l", PackageName: name, PackageVersion: "1"}}
	r.Annotate(fs)
	return fs[0]
}

func TestAnnotateHostileGraphs(t *testing.T) {
	lock := func(pkgs ...any) *Report {
		return parse(t, report(M{"Target": "l", "Class": "lang-pkgs", "Type": "npm", "Packages": pkgs}))
	}
	// Cycles, self references, dangling edges and repeated ids; the shortest chain wins.
	r := lock(dpkg("a", "direct", "a@1", "b@1", "nowhere@9"), dpkg("b", "indirect", "a@1", "c@1"), dpkg("c", "indirect", "b@1", "d@1"),
		dpkg("e", "direct", "d@1"), dpkg("d", "indirect", "c@1"), dpkg("d", "indirect"), dpkg("island", "indirect", "island@1"))
	if f := annotateOne(t, r, "d"); f.Dependency != Indirect || !reflect.DeepEqual(f.DependencyPath, []string{"e@1", "d@1"}) {
		t.Fatalf("%+v", f)
	}
	if f := annotateOne(t, r, "island"); f.Dependency != Indirect || f.DependencyPath != nil {
		t.Fatalf("%+v", f)
	}
	// Listed as both: direct.
	r = lock(dpkg("a", "indirect"), dpkg("a", "direct"), dpkg("a", "indirect"), dpkg("x", "sideways"))
	if f := annotateOne(t, r, "a"); f.Dependency != Direct || len(f.DependencyPath) != 1 {
		t.Fatalf("%+v", f)
	}
	if f := annotateOne(t, r, "x"); f.Dependency != "" || f.DependencyPath != nil {
		t.Fatalf("%+v", f)
	}
	// A chain as long as the column allows is kept, a longer one dropped, not cut.
	var chain []any
	for i := range 40 {
		rel := "indirect"
		if i == 0 {
			rel = "direct"
		}
		chain = append(chain, dpkg(fmt.Sprintf("n%d", i), rel, fmt.Sprintf("n%d@1", i+1)))
	}
	r = lock(chain...)
	if f := annotateOne(t, r, "n31"); len(f.DependencyPath) != sarif.MaxDependencyPath {
		t.Fatal(len(f.DependencyPath))
	}
	if f := annotateOne(t, r, "n32"); f.Dependency != Indirect || f.DependencyPath != nil {
		t.Fatalf("%+v", f)
	}
	// Strings are cleaned like every other: nothing Postgres or a terminal minds.
	r = lock(M{"ID": "x", "Name": "e\x00vil\u202e", "Version": "1", "Relationship": "direct"})
	if f := annotateOne(t, r, "e\x00vil\u202e"); f.Dependency != Direct || strings.ContainsAny(f.DependencyPath[0], "\x00\u202e") {
		t.Fatalf("%+v", f)
	}
}

// A dense graph and many findings on one package listed many times: linear
// work, so far below the limit even with the race detector.
func TestAnnotateTime(t *testing.T) {
	const n = 400
	all := make([]string, n)
	for i := range all {
		all[i] = fmt.Sprintf("p%d@1", i)
	}
	var pkgs []any
	for i := range n {
		pkgs = append(pkgs, dpkg(fmt.Sprintf("p%d", i), map[bool]string{true: "direct", false: "indirect"}[i == 0], all...))
	}
	for range 20_000 {
		pkgs = append(pkgs, dpkg("same", "indirect"))
	}
	r := parse(t, report(M{"Target": "l", "Class": "lang-pkgs", "Type": "npm", "Packages": pkgs}))
	r.Packages[0].FilePath = "l"
	fs := make([]sarif.Finding, 50_000)
	for i := range fs {
		fs[i] = sarif.Finding{Tool: "trivy", FilePath: "l", PackageName: "same", PackageVersion: "1"}
	}
	fs[0].PackageName = fmt.Sprintf("p%d", n-1)
	start := time.Now()
	r.Annotate(fs)
	if d := time.Since(start); d > 10*time.Second {
		t.Fatal(d)
	}
	if len(fs[0].DependencyPath) != 2 || fs[1].Dependency != Indirect {
		t.Fatalf("%+v", fs[0])
	}
}

func TestTooManyEdges(t *testing.T) {
	g := newGraph(false)
	g.add("a@1", "a", "1", Direct, []string{"b@1"})
	g.add("b@1", "b", "1", Indirect, nil)
	if dep, path := g.find("b", "1"); dep != Indirect || path != nil {
		t.Fatal(dep, path)
	}
	if dep, path := g.find("a", "1"); dep != Direct || len(path) != 1 {
		t.Fatal(dep, path)
	}
}

// FuzzAnnotate: whatever the report says, a chain is within the caps, starts
// at a direct dependency, ends at the finding's package, repeats nothing and
// follows edges the report has; only the dependency fields change.
func FuzzAnnotate(f *testing.F) {
	seed := func(pkgs ...any) {
		f.Add(report(M{"Target": "l", "Class": "lang-pkgs", "Type": "npm", "Packages": pkgs}))
	}
	seed(dpkg("a", "direct", "b@1"), dpkg("b", "indirect", "a@1", "c@1"), dpkg("c", "indirect", "c@1"))
	seed(dpkg("a", "root", "b@1"), dpkg("b", "indirect", "c@1"), dpkg("c", "direct", "b@1"), dpkg("c", "indirect"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		r, err := Parse(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		var fs []sarif.Finding
		for i := range r.Packages {
			p := &r.Packages[i]
			p.FilePath = p.Target
			fs = append(fs, sarif.Finding{Tool: "trivy", FilePath: p.Target, PackageName: p.Name, PackageVersion: p.Version, Severity: "high"})
		}
		r.Annotate(fs)
		for _, x := range fs {
			if x.Severity != "high" || x.Reachability != "" {
				t.Fatalf("%+v", x)
			}
			if x.Dependency != "" && x.Dependency != Direct && x.Dependency != Indirect {
				t.Fatalf("dependency %q", x.Dependency)
			}
			n := len(x.DependencyPath)
			if n == 0 {
				continue
			}
			if x.Dependency == "" || n > sarif.MaxDependencyPath || x.DependencyPath[n-1] != x.PackageName+"@"+x.PackageVersion ||
				(x.Dependency == Direct) != (n == 1) {
				t.Fatalf("%+v", x)
			}
			seen := map[string]bool{}
			g := r.graphs[x.FilePath]
			for i, e := range x.DependencyPath {
				checkClean(t, "chain entry", strings.TrimSpace(e), MaxPkgName+MaxPkgVersion+1)
				if seen[e] {
					t.Fatalf("%q twice in %v", e, x.DependencyPath)
				}
				seen[e] = true
				ok := i == n-1
				if !ok {
					// Names may hold an "@" of their own: try every split.
					for at := range e {
						k, found := g.byName[nameVersion{e[:at], strings.TrimPrefix(e[at:], "@")}]
						if !found || e[at] != '@' {
							continue
						}
						for _, d := range slices.Concat(g.nodes[k].deps...) {
							if j, found := g.byID[d]; found && g.nodes[j].name+"@"+g.nodes[j].version == x.DependencyPath[i+1] {
								ok = true
							}
						}
					}
				}
				if !ok {
					t.Fatalf("no edge after %q in %v", e, x.DependencyPath)
				}
			}
		}
	})
}

// Standalone: only where the lockfile lists dependencies and none is this one.
func TestStandalone(t *testing.T) {
	got := map[[2]string]bool{}
	for _, p := range realReport(t).Packages {
		got[[2]string{p.FilePath, p.Name}] = p.Standalone
	}
	for k, want := range map[[2]string]bool{
		{"npm/package-lock.json", "lodash"}: true, {"npm/package-lock.json", "express"}: true, {"npm/package-lock.json", "qs"}: false,
		{"yarn/yarn.lock", "lodash"}: false, {"poetry/poetry.lock", "requests"}: true, {"poetry/poetry.lock", "urllib3"}: false,
		{"ws-npm/package-lock.json", "express"}:   false, // a workspace member needs it
		{"go/go.mod", "github.com/gin-gonic/gin"}: false, {"ws-req/requirements.txt", "flask"}: false, {"pipenv/Pipfile.lock", "requests"}: false,
		{"maven/pom.xml", "org.apache.logging.log4j:log4j-core"}: false,
	} {
		if v, ok := got[k]; !ok || v != want {
			t.Errorf("%v: %v %v, want %v", k, v, ok, want)
		}
	}
	r := parse(t, report(M{"Target": "l", "Class": "lang-pkgs", "Type": "npm", "Packages": []any{
		dpkg("a", "direct", "a@1"), dpkg("b", "direct", "c@1"), dpkg("c", "direct", "b@1")}}))
	if !r.Packages[0].Standalone || r.Packages[1].Standalone || r.Packages[2].Standalone {
		t.Fatalf("%+v", r.Packages)
	}
}
