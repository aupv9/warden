package orchestrator

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Dependency manifests without a lockfile. Trivy runs offline, so it knows only
// what files in the upload say. Measured with the pinned image (0.75) and
// Warden's flags:
//
//   - pom.xml: direct dependencies with a literal version; nothing they bring in.
//   - requirements.txt: the lines pinned with ==; the others are left out
//     without a word. Other requirements*.txt files are never read.
//   - Everything else here (build.gradle, package.json, *.csproj, composer.json,
//     Gemfile, Cargo.toml, …) yields no package at all without its lockfile,
//     and neither do lockfiles Trivy doesn't know: bun.lockb,
//     npm-shrinkwrap.json, pdm.lock, gems.locked, Gradle's gradle/dependency-locks/.
//
// That a manifest counts means "its dependencies are not (all) known", never
// that one of them is vulnerable.

// maxManifestBytes is how much of a manifest is looked at.
const maxManifestBytes = 1 << 20

type manifestKind struct {
	// deps reports whether the manifest names dependencies a lockfile would resolve.
	deps func(b []byte) bool
	// locks next to it that Trivy reads; none: nothing in an upload resolves it.
	locks []string
	// workspace reports whether a manifest of the same name in a directory
	// above makes that directory's lockfile cover this one too. nil: never.
	workspace func(b []byte) bool
	// workspaceFile above does the same by being there.
	workspaceFile string
}

func matches(re string) func([]byte) bool { return regexp.MustCompile(re).Match }

var (
	npmManifest = manifestKind{
		deps: func(b []byte) bool {
			var p struct {
				Dependencies         map[string]any `json:"dependencies"`
				OptionalDependencies map[string]any `json:"optionalDependencies"`
			}
			return json.Unmarshal(b, &p) == nil && len(p.Dependencies)+len(p.OptionalDependencies) > 0
		},
		locks: []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"},
		workspace: func(b []byte) bool {
			var p struct {
				Workspaces any `json:"workspaces"`
			}
			return json.Unmarshal(b, &p) == nil && p.Workspaces != nil
		},
		workspaceFile: "pnpm-workspace.yaml",
	}
	pythonLocks   = []string{"poetry.lock", "uv.lock", "Pipfile.lock", "pylock.toml"}
	gradle        = manifestKind{deps: matches(`(?m)^\s*dependencies\s*\{`), locks: []string{"gradle.lockfile"}}
	dotnet        = manifestKind{deps: matches(`<PackageReference\s`), locks: []string{"packages.lock.json"}}
	manifestKinds = map[string]manifestKind{
		"pom.xml":          {deps: matches(`<dependency>|<parent>`)},
		"build.gradle":     gradle,
		"build.gradle.kts": gradle,
		"package.json":     npmManifest,
		"requirements.txt": {deps: unpinned, locks: pythonLocks},
		"Pipfile":          {deps: matches(`(?m)^\s*\[packages\]`), locks: pythonLocks},
		"pyproject.toml": {
			deps:      matches(`(?m)^\s*dependencies\s*=\s*\[\s*(#[^\n]*\s+)*["']|^\s*\[tool\.poetry\.dependencies\]`),
			locks:     append([]string{"requirements.txt"}, pythonLocks...),
			workspace: matches(`(?m)^\s*\[tool\.uv\.workspace\]`),
		},
		"setup.py":      {deps: matches(`install_requires\s*=\s*[^\s\]]`), locks: append([]string{"requirements.txt", "pyproject.toml"}, pythonLocks...)},
		"composer.json": {deps: composerDeps, locks: []string{"composer.lock"}},
		"Gemfile":       {deps: matches(`(?m)^\s*(gem\s*\(?\s*["']|gemspec\b)`), locks: []string{"Gemfile.lock"}},
		"gems.rb":       {deps: matches(`(?m)^\s*(gem\s*\(?\s*["']|gemspec\b)`)},
		"Cargo.toml": {
			deps:      matches(`(?m)^\s*\[(target\..*\.)?dependencies(\.[^\]]+)?\]`),
			locks:     []string{"Cargo.lock"},
			workspace: matches(`(?m)^\s*\[workspace[\].]`),
		},
		"pubspec.yaml":  {deps: matches(`(?m)^dependencies:`), locks: []string{"pubspec.lock"}},
		"mix.exs":       {deps: matches(`\{:\w+,`), locks: []string{"mix.lock"}},
		"Package.swift": {deps: matches(`\.package\s*\(`), locks: []string{"Package.resolved"}},
		"Podfile":       {deps: matches(`(?m)^\s*pod\s*\(?\s*["']`), locks: []string{"Podfile.lock"}},
		"build.sbt":     {deps: matches(`libraryDependencies`), locks: []string{"build.sbt.lock"}},
		"conanfile.txt": {deps: matches(`(?m)^\s*\[requires\]`), locks: []string{"conan.lock"}},
		"conanfile.py":  {deps: matches(`\brequires\b`), locks: []string{"conan.lock"}},
	}
	requirementsName = regexp.MustCompile(`(?i)^requirements[\w.-]*\.txt$`)
)

// manifestOf returns how the file at rel is handled when it is a dependency manifest.
func manifestOf(rel string) (manifestKind, bool) {
	name := path.Base(rel)
	if k, ok := manifestKinds[name]; ok {
		return k, true
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".csproj", ".fsproj", ".vbproj":
		return dotnet, true
	case ".txt":
		// requirements-dev.txt, requirements/prod.txt: Trivy reads neither.
		if requirementsName.MatchString(name) || path.Base(path.Dir(rel)) == "requirements" {
			return manifestKind{deps: func(b []byte) bool { return len(requirements(b)) > 0 }}, true
		}
	}
	return manifestKind{}, false
}

// requirements are the requirement lines of a pip file, options left out.
func requirements(b []byte) []string {
	var out []string
	for l := range bytes.Lines(b) {
		s, _, _ := strings.Cut(string(l), "#")
		if s = strings.TrimSpace(s); s != "" && !strings.HasPrefix(s, "-") {
			out = append(out, s)
		}
	}
	return out
}

// unpinned: requirements.txt has a line Trivy leaves out, or includes a file
// Trivy doesn't read.
func unpinned(b []byte) bool {
	for l := range bytes.Lines(b) {
		if s := strings.TrimSpace(string(l)); strings.HasPrefix(s, "-r") || strings.HasPrefix(s, "--requirement") {
			return true
		}
	}
	for _, r := range requirements(b) {
		r, _, _ = strings.Cut(r, ";") // python_version == "3.8" pins nothing
		if !strings.Contains(r, "==") || strings.Contains(r, "*") {
			return true
		}
	}
	return false
}

// composerDeps: a composer.json that requires packages, not only the platform.
func composerDeps(b []byte) bool {
	var c struct {
		Require map[string]any `json:"require"`
	}
	if json.Unmarshal(b, &c) != nil {
		return false
	}
	for name := range c.Require {
		if strings.Contains(name, "/") {
			return true
		}
	}
	return false
}

// maxWorkspaceUp is how many directories above a manifest are searched for the
// workspace it may belong to.
const maxWorkspaceUp = 32

// manifests looks for unresolved manifests in one upload.
type manifests struct {
	read   func(rel string) []byte // the start of a file; nil when it can't be read
	exists func(rel string) bool
	// covered caches, by manifest path, whether its directory's lockfile covers
	// the manifests below: thousands of packages may share one large root.
	covered map[string]bool
}

// unresolved reports whether the manifest at rel names dependencies that no
// file of the upload resolves for Trivy.
func (m *manifests) unresolved(rel string) bool {
	k, ok := manifestOf(rel)
	if !ok || m.locked(path.Dir(rel), k) || !k.deps(m.read(rel)) {
		return false
	}
	dir := path.Dir(rel)
	for i := 0; k.workspace != nil && dir != "." && i < maxWorkspaceUp; i++ {
		dir = path.Dir(dir)
		if m.coversBelow(dir, path.Base(rel), k) {
			return false
		}
	}
	return true
}

func (m *manifests) locked(dir string, k manifestKind) bool {
	for _, l := range k.locks {
		if m.exists(path.Join(dir, l)) {
			return true
		}
	}
	return false
}

func (m *manifests) coversBelow(dir, name string, k manifestKind) bool {
	p := path.Join(dir, name)
	c, ok := m.covered[p]
	if !ok {
		c = m.locked(dir, k) &&
			(k.workspaceFile != "" && m.exists(path.Join(dir, k.workspaceFile)) || m.exists(p) && k.workspace(m.read(p)))
		if m.covered == nil {
			m.covered = map[string]bool{}
		}
		m.covered[p] = c
	}
	return c
}
