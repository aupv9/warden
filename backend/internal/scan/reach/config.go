package reach

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
)

// Files besides source code that can name a package the project runs: a start
// command, a plugin list, a CI job. Only a mention matters, which keeps a
// package from being called not imported; none makes it imported.
var (
	configExts = []string{
		".json", ".json5", ".jsonc", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".conf", ".env", ".service", ".properties", ".sh", ".bash",
		".ps1", ".bat", ".cmd", ".mk", ".tf", ".html", ".htm", ".mdx", ".css", ".scss", ".sass", ".less", ".styl", ".pug", ".ejs", ".hbs",
		".jinja", ".jinja2", ".j2", ".ipynb", ".pth",
	}
	configNames = []string{"procfile", "makefile", "justfile", "jenkinsfile", "vagrantfile", "brewfile"}
	// lockfiles name every package.
	lockfiles = []string{"package-lock.json", "npm-shrinkwrap.json", "packages.lock.json", "pnpm-lock.yaml"}
	// dependencyKeys of package.json, and its texts.
	dependencyKeys = []string{
		"dependencies", "devDependencies", "peerDependencies", "peerDependenciesMeta", "optionalDependencies", "bundledDependencies",
		"bundleDependencies", "resolutions", "overrides", "pnpm", "name", "description", "keywords", "repository", "homepage", "bugs", "author",
	}
)

func isConfig(p string) bool {
	base := strings.ToLower(path.Base(p))
	if slices.Contains(lockfiles, base) {
		return false
	}
	ext := path.Ext(base)
	return slices.Contains(configExts, ext) || slices.Contains(configNames, base) ||
		strings.Contains(base, "dockerfile") || strings.Contains(base, "containerfile") ||
		// Files without an extension may be scripts, .babelrc is configuration.
		ext == "" || ext == base
}

// config marks the packages that a file named base mentions.
func (s *scan) config(base string, b []byte) {
	switch strings.ToLower(base) {
	case "package.json":
		var doc map[string]json.RawMessage
		if json.Unmarshal(b, &doc) == nil {
			for k, v := range doc {
				if !slices.Contains(dependencyKeys, k) {
					words(v, s.mention)
				}
				// "typescript": "npm:@typescript/typescript6@6": imported by
				// another name.
				for rest := string(v); ; {
					_, alias, ok := strings.Cut(rest, `"npm:`)
					if !ok {
						break
					}
					value, _, _ := strings.Cut(alias, `"`)
					words([]byte(value), s.mention)
					rest = alias
				}
			}
			return
		}
	case "pyproject.toml", "setup.cfg", "pipfile":
		b = withoutDependencies(b)
	}
	words(b, s.mention)
}

// withoutDependencies drops the sections of a TOML or INI file that list what
// the project depends on.
func withoutDependencies(b []byte) []byte {
	var out []byte
	skip := false
	for line := range strings.Lines(string(b)) {
		if t := strings.TrimSpace(line); strings.HasPrefix(line, "[") && strings.Contains(t, "]") {
			section := strings.Trim(t[:strings.LastIndexByte(t, ']')], "[] ")
			skip = section == "project" || section == "options" || section == "options.extras_require" || section == "packages" ||
				section == "dev-packages" || section == "dependency-groups" || strings.Contains(section, "dependencies")
		}
		if !skip {
			out = append(out, line...)
		}
	}
	return out
}

// words calls fn with every word of b: letters, digits and _ - . / @ $.
func words(b []byte, fn func(string)) {
	for i := 0; i < len(b); i++ {
		start := i
		for i < len(b) && (identByte(b[i]) || b[i] == '-' || b[i] == '.' || b[i] == '/' || b[i] == '@') {
			i++
		}
		if i > start {
			fn(string(b[start:i]))
		}
	}
}

// mention marks what a word of a configuration file names: a package, a
// package's command, or a path through one (node_modules/x/dist/x.js).
func (s *scan) mention(w string) {
	js, py := len(s.wanted[javascript]) > 0, len(s.wanted[python]) > 0
	scope := ""
	for part := range strings.SplitSeq(w, "/") {
		if len(part) > 0 && len(part) <= maxName {
			if js {
				s.npmMention(scope, part)
			}
			if py {
				s.pythonWord(part)
			}
		}
		scope = part
	}
}

func (s *scan) npmMention(scope, part string) {
	mark := func(name string) {
		for _, n := range s.wanted[javascript][strings.ToLower(name)] {
			s.named[pkg{javascript, n}] = true
		}
	}
	if at := strings.LastIndexByte(part, '@'); at > 0 { // lodash@4
		part = part[:at]
	}
	mark(strings.Trim(part, ".")) // the end of a sentence
	if strings.HasPrefix(scope, "@") && len(scope) <= maxName {
		mark(scope + "/" + part)
	}
	for _, n := range s.commands[strings.ToLower(part)] {
		s.named[pkg{javascript, n}] = true
	}
	if name, ok := npmCommands[part]; ok {
		mark(name)
	}
}
