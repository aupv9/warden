// Package codecontext tells test, vendored and generated code from the
// application's own (issue.code_context), by path conventions and, for
// generated and minified files, by content.
//
// The label only filters and ranks. It never changes an issue's severity,
// status or SLA, and never hides or closes one: whoever writes the upload picks
// its paths and contents, and a developer can move code into tests/. So the
// scan gate counts every context unless its caller asks otherwise.
//
// Whenever a convention isn't clear, the answer is App.
package codecontext

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	App       = "app"
	Test      = "test"
	Vendored  = "vendored"
	Generated = "generated"
)

// All are the values of issue.code_context, App first.
var All = []string{App, Test, Vendored, Generated}

const (
	// HeadBytes is how much of a file IsGenerated wants.
	HeadBytes = 64 << 10
	// maxPath: a longer path is App without a look.
	maxPath = 4096
	// A generator says so at the top of the file.
	markerLines = 40
	markerBytes = 8 << 10
	// A script is minified when most of it is on lines this long. Small files
	// aren't judged: one long line in a snippet proves nothing.
	longLine    = 500
	minMinified = 2 << 10
)

// Directories that hold other people's code, wherever they are. A plain vendor/
// isn't among them (assetDirs): com/acme/vendor and app/models/vendor are about
// suppliers.
var vendoredDirs = set("node_modules", "bower_components", "jspm_packages", "third_party", "third-party", "thirdparty", "3rdparty",
	"site-packages", "dist-packages", "_vendor", "_vendored", "godeps", "pods", "carthage")

// Below these, vendor/ holds libraries served to browsers.
var assetDirs = set("static", "assets", "public", "js", "javascript", "javascripts", "css", "stylesheets", "scripts", "lib", "libs", "wwwroot", "www")

var testDirs = set("__tests__", "__mocks__", "__fixtures__", "testdata", "test-data", "test_data", "e2e", "cypress",
	"integration-tests", "integration_tests", "integration-test", "integration_test", "unit-tests", "unit_tests",
	"functional-tests", "functional_tests", "androidtest", "testfixtures", "integrationtest")

// A test/ below one of these may be a page or an endpoint named test.
var routeDirs = set("pages", "routes", "controllers", "views", "templates", "api", "models", "components")

var specExts = set(".rb", ".erb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

var generatedDirs = set("__generated__", "generated", "generated-sources", "generated-src")

// testProject is a directory named after what it tests: Shop.Api.Tests,
// Shop.IntegrationTests (.NET), ShopTests, ShopUITests (Xcode).
var testProject = regexp.MustCompile(`\.(?:[A-Za-z0-9]+)?Tests?$|[a-z0-9](?:UI)?Tests$`)

// testFile are the names a test runner looks for.
var testFile = regexp.MustCompile(`_test\.(?:go|py|rb|rs|dart|exs|c|cc|cpp|cxx)$|_unittest\.(?:cc|cpp)$|_spec\.rb$` +
	`|^test_[^/]*\.py$|^(?:conftest|tests)\.py$` +
	`|\.(?:test|spec|e2e|cy)\.(?:js|jsx|ts|tsx|mjs|cjs|mts|cts|vue)$` +
	`|[a-z0-9](?:Tests?|TestCase|IT)\.(?:java|kt|scala|groovy)$|[a-z0-9]Spec\.(?:groovy|kt|scala)$|[A-Za-z0-9]Tests\.cs$`)

// vendoredFile is a released file of a well-known browser library. The version
// has to be there: resources/js/bootstrap.js starts a Laravel application.
var vendoredFile = regexp.MustCompile(`^(?:jquery|jquery[.-]ui|bootstrap|angular|react|react-dom|vue|lodash|underscore|backbone|moment|d3|handlebars|ember|knockout|modernizr|require|popper|chart|select2)[.-]v?\d+\.\d+[0-9A-Za-z.-]*\.(?:js|css)$`)

var generatedFile = regexp.MustCompile(`[.-]min\.(?:js|css|mjs|cjs)$|\.(?:js|css|mjs|cjs)\.map$` +
	`|\.pb(?:\.gw)?\.go$|_pb2(?:_grpc)?\.pyi?$|\.pb\.(?:cc|h)$|_pb\.(?:js|ts|d\.ts)$` +
	`|\.(?:g|freezed)\.dart$|\.(?:g|g\.i|designer|generated)\.cs$` +
	`|\.(?:generated|gen)\.(?:go|js|jsx|ts|tsx|java|kt|py|rs|swift)$|_generated\.go$|^zz_generated[^/]*\.go$`)

// marker is a generator's note, in a comment near the top: Go's convention
// (https://go.dev/s/generatedcode) in any comment style, or @generated.
var (
	goMarker  = regexp.MustCompile(`(?i)\bcode generated\b.*\bdo not edit\b`)
	atMarker  = regexp.MustCompile(`(?:^|[^\w.@/-])@generated\b`)
	comment   = regexp.MustCompile(`^\s*(?://|/\*|\*|#|--|;|%|<!--|"""|''')`)
	scriptExt = set(".js", ".mjs", ".cjs", ".css")
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// Path returns the context p's name gives it, relative to the project's root.
// p is hostile: it is only compared, never opened. Vendored wins over Test (a
// library's own tests are the library's) and Test over Generated.
func Path(p string) string {
	if p == "" || len(p) > maxPath {
		return App
	}
	segs := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	dirs, name := segs[:len(segs)-1], segs[len(segs)-1]
	low := make([]string, len(dirs))
	for i, d := range dirs {
		low[i] = strings.ToLower(d)
	}
	ext := strings.ToLower(path.Ext(name))
	// Maven and Gradle keep an application's own code in src/main, whatever
	// the packages below it are called.
	main := len(low)
	for i := 1; i < len(low); i++ {
		if low[i-1] == "src" && low[i] == "main" {
			main = i - 1
			break
		}
	}

	for i, d := range low {
		if vendoredDirs[d] && i < main || vendorDir(low, i) && i < main {
			return Vendored
		}
		// ASP.NET restores browser libraries into wwwroot/lib.
		if d == "lib" && i > 0 && low[i-1] == "wwwroot" && i < len(low)-1 {
			return Vendored
		}
	}
	if vendoredFile.MatchString(strings.ToLower(name)) {
		return Vendored
	}

	for i, d := range low[:main] {
		switch {
		case testDirs[d], testProject.MatchString(dirs[i]):
			return Test
		case d == "test" || d == "tests":
			if i == 0 || !routeDirs[low[i-1]] {
				return Test
			}
		case d == "spec" || d == "specs":
			if specExts[ext] {
				return Test
			}
		}
	}
	if main == len(low) && testFile.MatchString(name) {
		return Test
	}

	if generatedFile.MatchString(strings.ToLower(name)) || slices.ContainsFunc(low, func(d string) bool { return generatedDirs[d] }) {
		return Generated
	}
	return App
}

// vendorDir reports whether dirs[i] is a vendor/ of other people's code: at the
// root, below a directory of web assets, or holding Go modules
// (vendor/github.com/…), Composer's or Bundler's packages.
func vendorDir(dirs []string, i int) bool {
	if dirs[i] != "vendor" && dirs[i] != "vendors" {
		return false
	}
	if i == 0 || assetDirs[dirs[i-1]] {
		return true
	}
	return i+1 < len(dirs) && (strings.Contains(dirs[i+1], ".") || dirs[i+1] == "bundle" || dirs[i+1] == "composer")
}

// IsGenerated reports whether a file called name that starts with head (at most
// HeadBytes of it count) was written by a program: it says so in a comment
// near its top, or it is a minified script or stylesheet.
func IsGenerated(name string, head []byte) bool {
	head = head[:min(len(head), HeadBytes)]
	top := head[:min(len(head), markerBytes)]
	for range markerLines {
		line, rest, more := bytes.Cut(top, []byte("\n"))
		if comment.Match(line) && (goMarker.Match(line) || atMarker.Match(line)) {
			return true
		}
		if !more {
			break
		}
		top = rest
	}
	if !scriptExt[strings.ToLower(path.Ext(name))] || len(head) < minMinified {
		return false
	}
	long := 0
	for line := range bytes.SplitSeq(head, []byte("\n")) {
		if len(line) >= longLine {
			long += len(line)
		}
	}
	return long*10 >= len(head)*8
}
