// Package reach tells whether a project's own code imports a vulnerable
// package. It reads the uploaded source in the worker, so the input is
// hostile: files are read through an os.Root and only when regular, never
// executed, each byte is looked at a constant number of times (small scanners,
// no backtracking), and files, bytes and time are capped.
//
// The answer only ranks issues (like KEV and EPSS): severity, status, SLA and
// the gate never depend on it. It is one of
//
//   - imported: a file next to or below the lockfile imports the package, a
//     direct or an indirect one;
//   - not_imported: the project asks for the package itself, no other package
//     does (trivyjson.Package.Standalone), and nothing in the upload imports or
//     even names it;
//   - "" (unknown): everything else. That includes an indirect package that
//     the code doesn't import, and a direct one that another package needs
//     too: that package may use it, so "not imported" would hide what matters.
//     It also includes every package when a file couldn't be read, or the code
//     computes what it imports.
//
// Ecosystems: npm and PyPI, where an import names its package (PyPI with the
// table in pypi.go), and Go modules, for which only imported is said: a go.mod
// doesn't tell which modules need another. Maven, Gradle, NuGet, Composer, RubyGems and Cargo
// stay unknown: a Java package or a gem's require path doesn't tell the
// artifact, and Bundler and Composer load without an import.
package reach

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	"github.com/aupv9/warden/backend/internal/scan/trivyjson"
)

// Values of sarif.Finding.Reachability.
const (
	Imported    = "imported"
	NotImported = "not_imported"
)

// Limits. Past one, the packages found so far stay imported, and nothing is
// said to be not imported. Variables for the tests.
var (
	maxFiles     = 50_000
	maxFileBytes = int64(1 << 20)
	maxBytes     = int64(256 << 20)
	maxTime      = time.Minute
	// maxManifests lockfiles get an answer; a file's imports count for each
	// one above it.
	maxManifests = 200
)

// maxName bounds what is looked up as a package or module name.
const maxName = 256

// lang is a language whose imports are read.
type lang int

const (
	golang lang = iota
	javascript
	python
	langs // how many
)

var byEcosystem = map[string]lang{ecosystem.Go: golang, ecosystem.Npm: javascript, ecosystem.PyPI: python}

var byExt = map[string]lang{
	".go": golang,
	".js": javascript, ".mjs": javascript, ".cjs": javascript, ".jsx": javascript,
	".ts": javascript, ".mts": javascript, ".cts": javascript, ".tsx": javascript,
	".vue": javascript, ".svelte": javascript, ".astro": javascript, ".coffee": javascript,
	".py": python, ".pyi": python, ".pyw": python, ".pyx": python,
}

// thirdParty directories hold other people's code.
var thirdParty = []string{"node_modules", "bower_components", "vendor", "site-packages", ".venv", "venv", ".git", ".yarn"}

// pkg is a vulnerable package: its name normalized as ecosystem.MatchName does
// for PyPI and npm, a module path as go.mod writes it.
type pkg struct {
	lang lang
	name string
}

// manifest is a lockfile with vulnerable packages.
type manifest struct {
	path string
	dir  string // "" for the root
	lang lang
	// files: source files of the language next to or below it.
	files    int
	imported map[string]bool
	// modules: every module a go.mod lists, by the path the code imports it as
	// (a replaced one's), with the path Trivy reports.
	modules map[string]string
}

type scan struct {
	root *os.Root
	// rootDir is the upload's single top-level directory, "" if none: findings'
	// paths don't have it.
	rootDir   string
	manifests []*manifest
	// wanted: what each import name (npm package, Python module, Go module)
	// stands for among the vulnerable packages.
	wanted [langs]map[string][]string
	// distributions are the vulnerable PyPI packages' own names.
	distributions map[string]bool
	// commands: what the vulnerable npm packages may call their commands.
	commands map[string][]string
	// seen: imported somewhere; named: mentioned in a way that may load it.
	seen, named map[pkg]bool
	// blind: some of the language's code wasn't read or can't be told.
	blind [langs]bool
	// code: source files read, by language.
	code  [langs]int
	files int
	bytes int64
}

// Annotate sets Reachability on Trivy's vulnerability findings from the source
// under dir, where the upload was extracted. packages are the report's (with
// FilePath), skipped is what the upload check left out of dir; nil means that
// it isn't known, and then no package is not imported. Findings keep everything
// else, and an error (an unreadable tree, a canceled context)
// leaves the rest unknown.
func Annotate(ctx context.Context, dir, rootDir string, skipped []coverage.Skip, findings []sarif.Finding, packages []trivyjson.Package) error {
	s := &scan{rootDir: rootDir, seen: map[pkg]bool{}, named: map[pkg]bool{}, distributions: map[string]bool{}, commands: map[string][]string{}}
	of := s.collect(findings, packages)
	if len(s.manifests) == 0 {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	s.root = root
	s.leftOut(skipped)
	for _, m := range s.manifests {
		if m.lang == golang {
			s.readGoMod(m)
		}
	}
	limited, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	err = s.walk(limited)
	if err != nil {
		s.blind = [langs]bool{true, true, true}
	}
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		err = nil // a limit like the others
	}
	for i, t := range of {
		findings[i].Reachability = s.verdict(t, findings[i].Dependency)
	}
	return err
}

type subject struct {
	manifest   *manifest
	name       string
	standalone bool
	// ambiguous: the lockfile has other versions of the package, and the code
	// gets one that is installed for it, not one nested in another package.
	ambiguous bool
}

// collect finds the findings' packages in the supported ecosystems, by index.
func (s *scan) collect(findings []sarif.Finding, packages []trivyjson.Package) map[int]subject {
	type key struct{ path, name, version string }
	known, versions := map[key]*trivyjson.Package{}, map[key]int{}
	for i := range packages {
		p := &packages[i]
		if _, ok := byEcosystem[p.Ecosystem]; ok && p.Class == trivyjson.ClassLangPackages {
			known[key{p.FilePath, p.Name, p.Version}] = p
			versions[key{path: p.FilePath, name: p.Name}]++
		}
	}
	for l := range s.wanted {
		s.wanted[l] = map[string][]string{}
	}
	type place struct {
		path string
		lang lang
	}
	of, places := map[int]subject{}, map[place]*manifest{}
	for i, f := range findings {
		p, ok := known[key{f.FilePath, f.PackageName, f.PackageVersion}]
		if f.Tool != "trivy" || !ok || len(f.PackageName) > maxName {
			continue
		}
		l, name := byEcosystem[p.Ecosystem], p.Name
		if l != golang {
			name = p.MatchName
		}
		m := places[place{f.FilePath, l}]
		if m == nil {
			if len(s.manifests) >= maxManifests {
				continue
			}
			m = &manifest{path: f.FilePath, dir: dirOf(f.FilePath), lang: l, imported: map[string]bool{}}
			places[place{f.FilePath, l}] = m
			s.manifests = append(s.manifests, m)
		}
		of[i] = subject{m, name, p.Standalone, versions[key{path: p.FilePath, name: p.Name}] > 1}
		names := []string{name}
		if l == python {
			names = pythonModules(name)
			s.distributions[name] = true
		}
		if l == javascript {
			for _, c := range npmCommandNames(name) {
				if !slices.Contains(s.commands[c], name) {
					s.commands[c] = append(s.commands[c], name)
				}
			}
		}
		for _, n := range names {
			if !slices.Contains(s.wanted[l][n], name) {
				s.wanted[l][n] = append(s.wanted[l][n], name)
			}
		}
	}
	for _, p := range packages {
		if m := places[place{p.FilePath, golang}]; m != nil && p.Ecosystem == ecosystem.Go {
			if m.modules == nil {
				m.modules = map[string]string{}
			}
			m.modules[p.Name] = p.Name
		}
	}
	return of
}

func dirOf(p string) string {
	if d := path.Dir(p); d != "." {
		return d
	}
	return ""
}

func (s *scan) verdict(t subject, dependency string) string {
	m, p := t.manifest, pkg{t.manifest.lang, t.name}
	switch {
	case t.ambiguous && dependency != trivyjson.Direct:
		return ""
	case m.imported[t.name]:
		return Imported
	case s.seen[p]:
		// Imported by code elsewhere. A lockfile without any code around it
		// (requirements/prod.txt) belongs to that code; otherwise the other
		// code may well be another service.
		if m.files == 0 {
			return Imported
		}
		return ""
	case dependency != trivyjson.Direct, !t.standalone, s.blind[m.lang], s.named[p], s.code[m.lang] == 0:
		return ""
	case m.lang == golang:
		return ""
	case m.lang == javascript && (strings.HasPrefix(t.name, "@types/") || npmPlugin(t.name) || slices.Contains(npmImplicit, t.name)):
		return ""
	case m.lang == python && !pythonKnown(t.name):
		return ""
	}
	return NotImported
}

// leftOut marks the languages of files the upload check dropped. Their names
// are examples only, so more of them than examples can be anything.
func (s *scan) leftOut(skipped []coverage.Skip) {
	if skipped == nil {
		s.blind = [langs]bool{true, true, true}
	}
	for _, k := range skipped {
		if k.Tool != "" || (k.Reason != coverage.ExcludedDir && k.Reason != coverage.NotRegular && k.Reason != coverage.Duplicate) {
			continue
		}
		if k.Count > len(k.Examples) {
			s.blind = [langs]bool{true, true, true}
			return
		}
		for _, e := range k.Examples {
			if isThirdParty(e) {
				continue
			}
			ext := strings.ToLower(path.Ext(e))
			if l, ok := byExt[ext]; ok {
				s.blind[l] = true
			} else if ext == "" { // maybe a directory
				s.blind = [langs]bool{true, true, true}
			}
		}
	}
}

func isThirdParty(p string) bool {
	return slices.ContainsFunc(strings.Split(p, "/"), func(d string) bool { return slices.Contains(thirdParty, d) })
}

func (s *scan) walk(ctx context.Context) error {
	return fs.WalkDir(s.root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if slices.Contains(thirdParty, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		l, source := byExt[strings.ToLower(path.Ext(p))]
		wanted := source && len(s.wanted[l]) > 0
		// Python may copy npm packages out of node_modules.
		copies := l == python && len(s.wanted[javascript]) > 0
		if (source && !wanted && !copies) || (!source && !isConfig(p)) {
			return nil
		}
		if !d.Type().IsRegular() { // zipcheck writes none
			if source {
				s.blind[l] = true
			}
			return nil
		}
		b, ok, err := s.read(p)
		if err != nil {
			return err
		}
		if !ok {
			if source {
				s.blind[l] = true
				s.blind[javascript] = s.blind[javascript] || copies
			} // else data, not configuration
			return nil
		}
		// As findings name it.
		rel := fingerprint.NormPath(p, s.rootDir, false)
		if copies && source && bytes.Contains(b, []byte("node_modules")) {
			s.quoted(b)
		}
		if wanted {
			s.code[l]++
			s.source(l, rel, b)
		} else if !source {
			s.config(path.Base(rel), b)
		}
		return nil
	})
}

// read returns a file's content, or ok=false when a limit is hit.
func (s *scan) read(p string) (b []byte, ok bool, err error) {
	if s.files >= maxFiles || s.bytes >= maxBytes {
		s.blind = [langs]bool{true, true, true}
		return nil, false, nil
	}
	f, err := s.root.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, false, err
	}
	s.files++
	s.bytes += int64(len(b))
	return b, int64(len(b)) <= maxFileBytes, nil
}

// source reads one file of the project's own code.
func (s *scan) source(l lang, rel string, b []byte) {
	var over []*manifest // the lockfiles it is next to or below
	for _, m := range s.manifests {
		if m.lang == l && (m.dir == "" || strings.HasPrefix(rel, m.dir+"/")) {
			m.files++
			over = append(over, m)
		}
	}
	hit := func(name string) {
		for _, n := range s.wanted[l][name] {
			s.seen[pkg{l, n}] = true
			for _, m := range over {
				m.imported[n] = true
			}
		}
	}
	switch l {
	case golang:
		s.goFile(b, over)
	case javascript:
		if !scanJS(b, func(spec string) { hit(npmName(spec)) }) {
			s.blind[l] = true
		}
		s.quoted(b)
	case python:
		if !scanPython(b, hit) {
			s.blind[l] = true
		}
		if path.Base(rel) != "setup.py" { // names every dependency
			words(b, s.pythonWord)
		}
	}
}

// prefixes calls fn with a, a.b and a.b.c for a.b.c, up to maxName bytes: no
// name that is looked up is longer.
func prefixes(s string, sep byte, fn func(string)) {
	for i := 1; i < len(s); i++ {
		if i > maxName {
			return
		}
		if s[i] == sep {
			fn(s[:i])
		}
	}
	if s != "" && len(s) <= maxName {
		fn(s)
	}
}
