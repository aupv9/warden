package orchestrator

import (
	"cmp"
	"maps"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/rulepack"
)

// Which files Opengrep scans as which language, by the names rule manifests
// use. The tables are what Opengrep 1.30.2 does, measured in Warden's sandbox
// with one rule per language and a file per name: matching is by extension or
// file name, case-sensitive, and for any other name by the #! line, but only
// of an executable file.
var (
	langByExt  = map[string]string{}
	langByName = map[string]string{"Dockerfile": "dockerfile", "dockerfile": "dockerfile"}
	// interpreters of #! lines. Opengrep takes these names alone: "#!/bin/bash",
	// "#!/usr/bin/env python3", but not "#!/bin/bash -e" or python3.11.
	interpreters = map[string]string{
		"bash": "bash", "sh": "bash", "dash": "bash", "ksh": "bash", "zsh": "bash", "ash": "bash", "csh": "bash", "tcsh": "bash",
		"fish": "bash", "mksh": "bash", "rbash": "bash", "pwsh": "bash",
		"node": "javascript", "nodejs": "javascript", "js": "javascript", "ts-node": "typescript",
		"python": "python", "python2": "python", "python3": "python", "ruby": "ruby", "php": "php", "lua": "lua",
		"crystal": "crystal", "hhvm": "hack", "ocaml": "ocaml", "scala": "scala",
	}
)

// Files that are clearly code, but that Opengrep doesn't pick up, so no rule
// reads them whatever the pack holds. (Dependency manifests that happen to be
// code, such as a Gemfile, aren't here: see manifests.go.)
var (
	notScannedExt = map[string]string{
		".cts": "typescript", ".mts": "typescript", ".pyw": "python", ".pyx": "python", ".php5": "php", ".inc": "php",
		".csx": "csharp", ".cshtml": "csharp", ".razor": "csharp", ".rake": "ruby", ".ru": "ruby",
		".erb": "ruby", ".ksh": "bash", ".zsh": "bash", ".sc": "scala", ".ino": "cpp", ".bas": "vb", ".vbs": "vb",
		// Languages Opengrep doesn't scan, under names of our own (and vue,
		// which it knows in rules but finds no files for).
		".vue": "vue", ".svelte": "svelte", ".jsp": "jsp", ".jspx": "jsp", ".aspx": "aspnet", ".ascx": "aspnet", ".asp": "asp",
		".pl": "perl", ".pm": "perl", ".ps1": "powershell", ".psm1": "powershell", ".groovy": "groovy",
		".m": "objective-c", ".mm": "objective-c", ".hs": "haskell", ".erl": "erlang", ".fs": "fsharp", ".fsx": "fsharp",
		".pas": "delphi", ".dpr": "delphi", ".cob": "cobol", ".cbl": "cobol", ".abap": "abap", ".pls": "plsql", ".pkb": "plsql",
		".f90": "fortran", ".zig": "zig", ".nim": "nim", ".cfm": "coldfusion", ".cfc": "coldfusion",
	}
	notScannedName   = map[string]string{"Containerfile": "dockerfile", "Rakefile": "ruby", "Vagrantfile": "ruby", "Jenkinsfile": "groovy"}
	notScannedInterp = map[string]string{"perl": "perl", "groovy": "groovy", "deno": "typescript", "bun": "typescript"}
)

// NotScannedSuffix marks a language entry for files Opengrep doesn't pick up
// by their name (Component.mts, a "#!/bin/bash -e" script without an
// extension): code of a language it may well have rules for, that no rule
// read. Such an entry's Rules is 0; the language's scanned files are counted
// in its own entry.
const NotScannedSuffix = " (not scanned)"

// dataLangs are formats rather than code: listed only when rules read them,
// since "no SAST" means nothing for a JSON file.
var dataLangs = map[string]bool{"json": true, "yaml": true, "xml": true, "html": true, "dockerfile": true, "terraform": true,
	"proto": true, "jsonnet": true, "promql": true}

// alsoRules: the other languages whose rules read a language's files. Opengrep
// runs JavaScript rules on TypeScript, not the reverse. (Both C and C++ rules
// run on .h files, which count as C.)
var alsoRules = map[string]string{"typescript": "javascript"}

// langAliases are the other names Opengrep takes for a language in a rule.
var langAliases = map[string]string{"c#": "csharp", "c++": "cpp", "docker": "dockerfile", "ex": "elixir", "golang": "go",
	"hcl": "terraform", "tf": "terraform", "js": "javascript", "ts": "typescript", "kt": "kotlin", "py": "python", "python2": "python",
	"python3": "python", "proto3": "proto", "protobuf": "proto", "sh": "bash", "sol": "solidity"}

// scannedLangs are the languages Opengrep finds files of.
var scannedLangs = map[string]bool{}

func init() {
	for lang, exts := range map[string]string{
		"apex": ".cls .trigger", "bash": ".bash .sh", "c": ".c .h", "cairo": ".cairo", "circom": ".circom",
		"clojure": ".clj .cljc .cljs .edn", "cpp": ".C .c++ .cc .cpp .cxx .hh .hpp .hxx .inl .ipp .pcc .tpp",
		"crystal": ".cr", "csharp": ".cs", "dart": ".dart", "dockerfile": ".Dockerfile .dockerfile", "elixir": ".ex .exs",
		"go": ".go", "hack": ".hack .hck", "html": ".htm .html", "java": ".java", "javascript": ".cjs .js .jsx .mjs",
		"json": ".ipynb .json", "jsonnet": ".jsonnet .libsonnet", "julia": ".jl", "kotlin": ".kt .ktm .kts",
		"lisp": ".cl .el .lisp", "lua": ".lua", "ocaml": ".ml .mli", "php": ".php .phtml .tpl", "promql": ".promql",
		"proto": ".proto", "python": ".py .pyi", "ql": ".ql .qll", "r": ".R .r", "ruby": ".rb", "rust": ".rs",
		"scala": ".scala", "scheme": ".scm", "solidity": ".sol", "swift": ".swift", "terraform": ".hcl .tf .tfvars",
		"typescript": ".ts .tsx", "vb": ".vb", "xml": ".plist .xml", "yaml": ".yaml .yml",
	} {
		scannedLangs[lang] = true
		for _, e := range strings.Fields(exts) {
			langByExt[e] = lang
		}
	}
}

// detectLanguage names the language of the file at rel ("" when it is no
// code Warden knows), and whether Opengrep picks the file up. head returns
// the start of the file's content; it is only called for a file whose name
// doesn't tell.
func detectLanguage(rel string, executable bool, head func() []byte) (lang string, scanned bool) {
	name := path.Base(rel)
	if l, ok := langByName[name]; ok {
		return l, true
	}
	ext := path.Ext(name)
	if l, ok := langByExt[ext]; ok {
		return l, true
	}
	// Only executable files matter to Opengrep, but a script that isn't one is
	// code no rule read.
	if executable || ext == "" {
		if l, exact := shebang(head()); l != "" {
			return l, exact && executable
		}
	}
	if l, ok := notScannedName[name]; ok {
		return l, false
	}
	if strings.HasPrefix(name, "Dockerfile.") {
		return "dockerfile", false
	}
	ext = strings.ToLower(ext)
	if l, ok := notScannedExt[ext]; ok {
		return l, false
	}
	return langByExt[ext], false // e.g. .PY
}

// shebangBytes is how much of a file shebang looks at.
const shebangBytes = 256

// shebang reads a #! line; exact when Opengrep reads it the same way.
func shebang(head []byte) (lang string, exact bool) {
	line, ok := strings.CutPrefix(string(head[:min(len(head), shebangBytes)]), "#!")
	if !ok {
		return "", false
	}
	line, _, _ = strings.Cut(line, "\n")
	args := strings.Fields(line)
	if len(args) == 0 {
		return "", false
	}
	cmd := path.Base(args[0])
	exact = len(args) == 1
	if cmd == "env" {
		exact, cmd = len(args) == 2, ""
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
				cmd = path.Base(a)
				break
			}
		}
	}
	if l, ok := interpreters[cmd]; ok {
		return l, exact
	}
	// python3.11, php8.2: a version Opengrep doesn't know.
	return cmp.Or(interpreters[strings.TrimRight(cmd, "0123456789.")], notScannedInterp[cmd]), false
}

// languageRules counts, per language, the rules that read its files: the
// mirror's (pack) and the org's (their rendered config) that Opengrep loaded.
// A rule of several languages counts once in each.
func languageRules(pack *rulepack.Manifest, orgConfig []byte, loaded map[string]bool) map[string]int {
	out := map[string]int{}
	add := func(id string, langs []string) {
		if !loaded[id] {
			return
		}
		has := map[string]bool{}
		for _, l := range langs {
			l = strings.ToLower(l)
			has[cmp.Or(langAliases[l], l)] = true
		}
		for l, from := range alsoRules {
			has[l] = has[l] || has[from]
		}
		for l, ok := range has {
			if ok {
				out[l]++
			}
		}
	}
	if pack != nil {
		for id, r := range pack.Rules {
			add(id, r.Languages)
		}
	}
	var org struct {
		Rules []struct {
			ID        string   `yaml:"id"`
			Languages []string `yaml:"languages"`
		} `yaml:"rules"`
	}
	// internal/rules rendered it; an error only leaves the org's rules uncounted.
	if yaml.Unmarshal(orgConfig, &org) == nil {
		for _, r := range org.Rules {
			add(r.ID, r.Languages)
		}
	}
	return out
}

// langKey is a language's files that Opengrep picks up, or those it doesn't.
type langKey struct {
	name    string
	scanned bool
}

// languageReport turns file counts into coverage.languages, most files first.
func languageReport(files map[langKey]int, rules map[string]int) []coverage.Language {
	out := []coverage.Language{}
	for _, k := range slices.SortedFunc(maps.Keys(files), func(a, b langKey) int {
		if d := cmp.Or(files[b]-files[a], strings.Compare(a.name, b.name)); d != 0 || a == b {
			return d
		}
		if a.scanned {
			return -1
		}
		return 1
	}) {
		if dataLangs[k.name] && (!k.scanned || rules[k.name] == 0) {
			continue
		}
		l := coverage.Language{Name: k.name, Files: files[k]}
		switch {
		case k.scanned:
			l.Rules = rules[k.name]
		case scannedLangs[k.name]:
			l.Name += NotScannedSuffix
		}
		if len(out) == coverage.MaxLanguages {
			break
		}
		out = append(out, l)
	}
	return out
}
