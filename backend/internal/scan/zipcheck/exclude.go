package zipcheck

import (
	"archive/zip"
	"bytes"
	"path"
	"slices"
	"strings"
)

// Which directories are left out of the scanned tree.
//
// Dependencies and build output are not the project's own source: scanning
// them costs most of the scan's time and reports other people's code. But a
// directory's name proves nothing (com/acme/build/ is a Java package,
// build/ in a Go repository holds its CI scripts), and whoever writes the
// upload picks the names. So:
//
//   - By name alone, at any depth, only what nobody names their own source:
//     .git, node_modules, .venv and .terraform.
//   - Names that source uses too (vendor, venv, env, dist, build) need the file
//     the tool that fills them leaves behind, next to the project's manifest.
//     Without it the directory is scanned like any other.
//   - In dist and build beside a build manifest, only the file types a build
//     writes and nobody scans for (bundles, compiled code) are left out. Every
//     other file there is scanned: source, Dockerfiles, IaC, and the
//     lockfiles and manifests Trivy reads.
//
// Someone who wants to hide code can still plant a package.json in
// node_modules/evil/ or a modules.txt. No rule on names or contents
// prevents that (vendored code can be modified as well), so the last rule is
// that nothing is left out silently: every file is counted in Result.Skipped
// as excluded_dir, with examples, and the scan's coverage shows it.
//
// Trivy (fs mode, offline) reads lockfiles and manifests, never the installed
// packages, so a dependency directory adds nothing to the root's
// lockfile except the dependencies' own dev lockfiles.
var excludedByName = []string{".git", "node_modules", ".venv", ".terraform"}

// buildManifests make a dist or build directory next to them a build's output.
var buildManifests = []string{
	"package.json", "build.gradle", "build.gradle.kts", "pom.xml", "setup.py", "pyproject.toml", "CMakeLists.txt", "meson.build",
}

// markerNames are the files that decide whether a directory is excluded.
var markerNames = append([]string{
	"modules.txt", "go.mod", "go.work", "installed.json", "composer.json", "Gemfile", "pyvenv.cfg",
}, buildManifests...)

// buildOutput is what builds write: bundles with their assets, and compiled code.
var buildOutput = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true, ".html": true, ".htm": true,
	".class": true, ".jar": true, ".war": true, ".o": true, ".a": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true,
	".pyc": true, ".whl": true,
}

// markers returns the paths of the archive's marker files. Names are cleaned as
// Extract cleans them; an entry it will refuse is ignored here.
func markers(files []*zip.File) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		name, _, _ := decodeName(f)
		if strings.HasSuffix(name, "/") || !slices.Contains(markerNames, path.Base(strings.ReplaceAll(name, `\`, "/"))) {
			continue
		}
		if parts, err := validatePath(name); err == nil {
			out[path.Join(parts...)] = true
		}
	}
	return out
}

// excluded reports whether the file at parts is in a dependency directory or is
// build output (see excludedByName).
func excluded(parts []string, present map[string]bool) bool {
	dirs := parts[:len(parts)-1]
	for i, d := range dirs {
		if slices.Contains(excludedByName, d) {
			return true
		}
		parent, dir := path.Join(dirs[:i]...), path.Join(dirs[:i+1]...)
		switch d {
		case "vendor":
			// Go, Composer and Bundler; any other vendor/ is source.
			if present[dir+"/modules.txt"] && (present[path.Join(parent, "go.mod")] || present[path.Join(parent, "go.work")]) ||
				present[dir+"/composer/installed.json"] && present[path.Join(parent, "composer.json")] ||
				i+1 < len(dirs) && dirs[i+1] == "bundle" && present[path.Join(parent, "Gemfile")] {
				return true
			}
		case "venv", "env":
			if present[dir+"/pyvenv.cfg"] {
				return true
			}
		case "dist", "build":
			if buildOutput[strings.ToLower(path.Ext(parts[len(parts)-1]))] &&
				slices.ContainsFunc(buildManifests, func(m string) bool { return present[path.Join(parent, m)] }) {
				return true
			}
		}
	}
	return false
}

// headBytes is how much of a file isArchive looks at (a tar's magic is at 257).
const headBytes = 512

// archiveMagic starts the archives and compressed files no scanner opens.
// Office documents and jars are zips too, and their content isn't read either.
var archiveMagic = [][]byte{
	[]byte("PK\x03\x04"), {0x1f, 0x8b}, []byte("BZh"), []byte("\xfd7zXZ\x00"), []byte("7z\xbc\xaf\x27\x1c"), []byte("Rar!\x1a\x07"), {0x28, 0xb5, 0x2f, 0xfd},
}

// isArchive reports whether a kept file is an archive, by its content, so that
// renaming one doesn't hide it; .zip counts whatever it holds.
func isArchive(name string, head []byte) bool {
	return strings.EqualFold(path.Ext(name), ".zip") ||
		slices.ContainsFunc(archiveMagic, func(m []byte) bool { return bytes.HasPrefix(head, m) }) ||
		len(head) >= 262 && string(head[257:262]) == "ustar"
}
