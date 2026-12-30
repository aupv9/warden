package reach

import "strings"

// npmImplicit are packages that others load by a name the code doesn't have
// to write: a database driver, an optional peer, what a compiler emits.
var npmImplicit = []string{
	"pg", "pg-native", "pg-hstore", "mysql", "mysql2", "sqlite3", "better-sqlite3", "tedious", "oracledb", "mariadb", "mongodb",
	"redis", "ioredis", "amqplib", "kafkajs", "sharp", "canvas", "react-dom", "bufferutil", "utf-8-validate", "encoding", "tslib",
	"core-js", "regenerator-runtime", "@swc/helpers", "sass", "node-sass", "less", "postcss", "autoprefixer", "typescript", "graphql",
	"class-validator", "class-transformer",
}

// npmPlugin reports whether a package is loaded under a short name ("env" for
// @babel/preset-env) or by its framework.
func npmPlugin(name string) bool {
	for _, x := range []string{"@babel/", "babel-", "@nestjs/", "eslint-", "@typescript-eslint/", "postcss-", "-plugin", "-preset", "-config", "-loader"} {
		if strings.HasPrefix(name, x) || (x[0] == '-' && strings.Contains(name, x)) {
			return true
		}
	}
	return false
}

// npmCommandNames guesses the commands of a package: its name, for @scope/name
// also scope, name and scope-name, and each without -cli (@svgr/cli's is svgr,
// webpack-cli's webpack). npmCommands has those that are named otherwise.
func npmCommandNames(name string) []string {
	names := []string{name}
	if scope, n, ok := strings.Cut(strings.TrimPrefix(name, "@"), "/"); ok {
		names = []string{scope, n, scope + "-" + n}
	}
	for _, n := range names {
		if short := strings.TrimSuffix(n, "-cli"); short != n {
			names = append(names, short)
		}
	}
	return names
}

var npmCommands = map[string]string{
	"tsc": "typescript", "ng": "@angular/cli", "nest": "@nestjs/cli", "vue-cli-service": "@vue/cli-service", "babel": "@babel/cli",
	"playwright": "@playwright/test", "sentry-cli": "@sentry/cli", "storybook": "@storybook/cli", "start-storybook": "@storybook/react",
	"tailwindcss": "@tailwindcss/cli", "graphql-codegen": "@graphql-codegen/cli", "electron-forge": "@electron-forge/cli",
	"remix": "@remix-run/dev", "react-router": "@react-router/dev", "changeset": "@changesets/cli", "commitlint": "@commitlint/cli",
	"openapi-generator-cli": "@openapitools/openapi-generator-cli", "redocly": "@redocly/cli", "web-dev-server": "@web/dev-server",
	"uglifyjs": "uglify-js", "cleancss": "clean-css-cli", "r.js": "requirejs", "r_js": "requirejs",
	"svelte-kit": "@sveltejs/kit",
}

// npmName is the package of an import specifier: lodash/fp is in lodash,
// @scope/name/x in @scope/name. "" for relative paths, URLs and built-ins.
func npmName(spec string) string {
	if len(spec) > 2*maxName {
		spec = spec[:2*maxName]
	}
	spec, _, _ = strings.Cut(spec, "?") // bundler queries: "x.svg?raw"
	spec = strings.TrimPrefix(spec, "~")
	if i := strings.LastIndex(spec, "node_modules/"); i >= 0 {
		spec = spec[i+len("node_modules/"):]
	}
	if i := strings.LastIndexByte(spec, '!'); i >= 0 { // webpack: "style-loader!./x"
		spec = spec[i+1:]
	}
	if spec == "" || spec[0] == '.' || spec[0] == '/' || strings.Contains(spec, ":") {
		return ""
	}
	parts := strings.SplitN(spec, "/", 3)
	name := parts[0]
	if name[0] == '@' {
		if len(parts) < 2 || parts[1] == "" {
			return ""
		}
		name += "/" + parts[1]
	}
	if len(name) > maxName {
		return ""
	}
	return strings.ToLower(name)
}

func identByte(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isSpace(c byte) bool { return c == ' ' || (c >= '\t' && c <= '\r') }

// jsScanner is a tokenizer for as much of JavaScript and TypeScript as finding
// imports takes. JSX text, or a regular expression mistaken for a division,
// can hide the rest of a line from it; quoted catches the names there.
type jsScanner struct {
	b []byte
	i int
	// last is the previous token: a word, a punctuation byte, or "0" for
	// numbers and strings.
	last string
	// templates holds, for each `${` still open, how many braces are open in it.
	templates []int
}

const (
	maxTemplates = 100
	// maxRegex bounds how far each slash is looked at.
	maxRegex = 1000
)

// jsToken is a string (its content), a word or a punctuation byte.
type jsToken struct {
	text string
	str  bool
	// open: a template string that goes on with `${`; escaped: the content has
	// escapes, so text isn't its value.
	open, escaped bool
}

// next returns the next token, false at the end of the file.
func (s *jsScanner) next() (jsToken, bool) {
	b := s.b
	for s.i < len(b) {
		c := b[s.i]
		switch {
		case isSpace(c):
			s.i++
		case c == '/' && s.i+1 < len(b) && b[s.i+1] == '/':
			for s.i < len(b) && b[s.i] != '\n' {
				s.i++
			}
		case c == '/' && s.i+1 < len(b) && b[s.i+1] == '*':
			s.i += 2
			for s.i < len(b) && !(b[s.i] == '*' && s.i+1 < len(b) && b[s.i+1] == '/') {
				s.i++
			}
			s.i = min(s.i+2, len(b))
		case c == '\'' || c == '"':
			return s.str(c), true
		case c == '`':
			s.i++
			return s.template(), true
		case c == '/' && s.regex():
			s.last = "0"
		case c >= '0' && c <= '9':
			for s.i < len(b) && (identByte(b[s.i]) || b[s.i] == '.') {
				s.i++
			}
			s.last = "0"
		case identByte(c):
			start := s.i
			for s.i < len(b) && identByte(b[s.i]) {
				s.i++
			}
			s.last = string(b[start:s.i])
			return jsToken{text: s.last}, true
		default:
			s.i++
			if n := len(s.templates); n > 0 {
				switch c {
				case '{':
					s.templates[n-1]++
				case '}':
					if s.templates[n-1]--; s.templates[n-1] < 0 {
						s.templates = s.templates[:n-1]
						s.template() // the rest of the string
						continue
					}
				}
			}
			s.last = string(c)
			return jsToken{text: s.last}, true
		}
	}
	return jsToken{}, false
}

// str reads a quoted string, which ends at its quote or at the line's end.
func (s *jsScanner) str(quote byte) jsToken {
	s.i++
	t := jsToken{str: true}
	start := s.i
	for s.i < len(s.b) && s.b[s.i] != quote && s.b[s.i] != '\n' {
		if s.b[s.i] == '\\' {
			t.escaped = true
			s.i++
		}
		s.i++
	}
	end := min(s.i, len(s.b))
	t.text = string(s.b[start:end])
	s.i = min(end+1, len(s.b))
	s.last = "0"
	return t
}

// template reads a template string from s.i up to its end or the next `${`.
func (s *jsScanner) template() jsToken {
	t := jsToken{str: true}
	start := s.i
	for s.i < len(s.b) && s.b[s.i] != '`' {
		if s.b[s.i] == '\\' {
			t.escaped = true
			s.i++
		} else if s.b[s.i] == '$' && s.i+1 < len(s.b) && s.b[s.i+1] == '{' {
			t.open = true
			break
		}
		s.i++
	}
	end := min(s.i, len(s.b))
	t.text = string(s.b[start:end])
	s.i = min(end+1, len(s.b))
	s.last = "0"
	if t.open {
		s.i = min(end+2, len(s.b))
		s.templates = append(s.templates, 0)
		s.last = "{"
	}
	return t
}

// regex skips a regular expression literal at s.i, or returns false when the
// slash is a division (after a value) or no expression ends on the line.
func (s *jsScanner) regex() bool {
	switch s.last {
	case "0", ")", "]", "}":
		return false
	case "", "return", "typeof", "case", "in", "of", "do", "else", "void", "delete", "throw", "new", "await", "yield", "instanceof":
	default:
		if identByte(s.last[0]) {
			return false
		}
	}
	class := false
	for i := s.i + 1; i < min(len(s.b), s.i+maxRegex) && s.b[i] != '\n'; i++ {
		switch s.b[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				s.i = i + 1
				return true
			}
		}
	}
	return false
}

// scanJS calls hit with every module specifier the file imports: import and
// export from, import(), require() and require.resolve(). It returns false when
// the code computes what it imports, or can't be followed.
func scanJS(b []byte, hit func(spec string)) bool {
	s := &jsScanner{b: b}
	known := true
	var t jsToken
	var prev [4]string // the last tokens, newest first
	push := func(x string) { prev[3], prev[2], prev[1], prev[0] = prev[2], prev[1], prev[0], x }
	ok := true
	for t, ok = s.next(); ok; t, ok = s.next() {
		if len(s.templates) > maxTemplates {
			return false
		}
		call := prev[0] == "(" && (prev[1] == "require" || prev[1] == "import" || (prev[1] == "resolve" && prev[2] == "." && prev[3] == "require"))
		switch {
		case call && prev[2] == "function":
			// function require(name) {…}: a definition
		case call && !t.str:
			known = known && t.text == ")"
		case call:
			// A path of the project's own, or a package's file, may be computed;
			// the package itself may not.
			whole := !t.open && (s.peek() == ')' || s.peek() == ',')
			switch {
			case strings.HasPrefix(t.text, "./"), strings.HasPrefix(t.text, "../"), strings.HasPrefix(t.text, "/"):
			case t.escaped, !whole && !strings.Contains(strings.TrimPrefix(t.text, npmName(t.text)), "/"):
				known = false
			default:
				hit(t.text)
			}
		case t.str && (prev[0] == "from" || prev[0] == "import") && !t.open:
			if t.escaped {
				known = false
			} else {
				hit(t.text)
			}
		}
		if t.str {
			push("0")
		} else {
			push(t.text)
		}
	}
	return known
}

// peek returns the next byte that isn't a space, 0 at the end.
func (s *jsScanner) peek() byte {
	for i := s.i; i < len(s.b); i++ {
		if !isSpace(s.b[i]) {
			return s.b[i]
		}
	}
	return 0
}

// quoted marks the npm packages that a file names right after a quote,
// wherever that is: jest.mock("x"), a list of plugins, a require that
// scanJS couldn't see. Also what looks like a computed import.
func (s *scan) quoted(b []byte) {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\'', '"', '`':
			end := i + 1
			for end < len(b) && specifierByte(b[end]) {
				end++
			}
			s.npmWord(b[i+1 : end])
			i = end - 1
		case '(':
			if i+1 < len(b) && identByte(b[i+1]) && (calls(b[:i], "require") || calls(b[:i], "import")) {
				s.blind[javascript] = true
			}
		}
	}
}

// calls reports whether b ends with the word fn, and isn't its definition.
func calls(b []byte, fn string) bool {
	before, ok := strings.CutSuffix(string(b[max(0, len(b)-len(fn)-10):]), fn)
	return ok && !strings.HasSuffix(before, "function ") && (before == "" || !identByte(before[len(before)-1]))
}

func specifierByte(c byte) bool {
	return c == '@' || c == '/' || c == '.' || c == '-' || c == '~' || c == '!' || c == '?' || (identByte(c) && c != '$' && c < 0x80)
}

func (s *scan) npmWord(w []byte) {
	if strings.HasSuffix(strings.TrimRight(string(w[max(0, len(w)-maxName):]), "/"), "node_modules") {
		s.blind[javascript] = true // a path to a package, computed
	}
	for _, n := range s.wanted[javascript][npmName(string(w))] {
		s.named[pkg{javascript, n}] = true
	}
}
