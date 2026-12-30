package reach

import (
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
)

// maxNames bounds the names of one import statement.
const maxNames = 10_000

// pyScanner reads Python far enough to know where statements start and where
// strings and comments are.
type pyScanner struct {
	b []byte
	i int
}

func pyIdent(c byte) bool { return identByte(c) && c != '$' }

// blank skips spaces, continued lines and, inside parentheses, comments and
// newlines.
func (s *pyScanner) blank(inside bool) {
	for s.i < len(s.b) {
		switch c := s.b[s.i]; {
		case c == '\n' && !inside:
			return
		case isSpace(c):
			s.i++
		case c == '\\' && s.i+1 < len(s.b) && (s.b[s.i+1] == '\n' || s.b[s.i+1] == '\r'):
			s.i += 2
			if s.i < len(s.b) && s.b[s.i-1] == '\r' && s.b[s.i] == '\n' {
				s.i++
			}
		case c == '#' && inside:
			s.comment()
		default:
			return
		}
	}
}

func (s *pyScanner) comment() {
	for s.i < len(s.b) && s.b[s.i] != '\n' {
		s.i++
	}
}

// dotted reads a.b.c with spaces allowed around the dots, leading dots included.
func (s *pyScanner) dotted() string {
	var out []byte
	for {
		start := s.i
		for s.i < len(s.b) && (pyIdent(s.b[s.i]) || s.b[s.i] == '.') {
			s.i++
		}
		out = append(out, s.b[start:s.i]...)
		if s.i == start {
			return string(out)
		}
		at := s.i
		s.blank(false)
		if s.i >= len(s.b) || (s.b[s.i] != '.' && out[len(out)-1] != '.') || at == s.i || !(pyIdent(s.b[s.i]) || s.b[s.i] == '.') ||
			strings.HasPrefix(string(s.b[s.i:min(s.i+7, len(s.b))]), "import ") {
			s.i = at
			return string(out)
		}
	}
}

func (s *pyScanner) word() string {
	start := s.i
	for s.i < len(s.b) && pyIdent(s.b[s.i]) {
		s.i++
	}
	return string(s.b[start:s.i])
}

// str reads the string literal whose quote is at s.i. ok is false when its
// content isn't its value (escapes, or unterminated).
func (s *pyScanner) str() (text string, ok bool) {
	q := s.b[s.i]
	if s.i+2 < len(s.b) && s.b[s.i+1] == q && s.b[s.i+2] == q {
		s.i += 3
		start := s.i
		for ; s.i < len(s.b); s.i++ {
			if s.b[s.i] == '\\' {
				s.i++
			} else if s.b[s.i] == q && s.i+2 < len(s.b) && s.b[s.i+1] == q && s.b[s.i+2] == q {
				text = string(s.b[start:s.i])
				s.i += 3
				return text, !strings.Contains(text, `\`)
			}
		}
		s.i = len(s.b)
		return "", false
	}
	s.i++
	start := s.i
	for ; s.i < len(s.b) && s.b[s.i] != '\n'; s.i++ {
		if s.b[s.i] == '\\' {
			s.i++
		} else if s.b[s.i] == q {
			text = string(s.b[start:s.i])
			s.i++
			return text, !strings.Contains(text, `\`)
		}
	}
	s.i = min(s.i, len(s.b))
	return "", false
}

// scanPython calls hit with every module the file imports, by statement ("a" and
// "a.b" for import a.b, "a.b.c" too for from a.b import c, which may be one) or by
// __import__ and importlib. It returns false when the code computes what it
// imports, or looks modules up by entry point.
func scanPython(b []byte, hit func(module string)) bool {
	s := &pyScanner{b: b}
	known := true
	statement, depth, def := true, 0, false
	for s.i < len(b) {
		switch c := b[s.i]; {
		case c == '\n':
			s.i++
			statement = statement || depth == 0
		case isSpace(c):
			s.i++
		case c == '\\':
			s.i++
			s.i = min(s.i+1, len(b))
		case c == '#':
			s.comment()
		case c == '\'' || c == '"':
			s.str()
			statement = false
		case pyIdent(c):
			word := s.word()
			start := statement && depth == 0
			statement = false
			switch {
			case start && word == "import":
				s.imports(hit)
			case start && word == "from":
				s.from(hit)
			case def: // def import_module(…)
			case word == "__import__" || word == "import_module":
				known = s.call(hit) && known
			case word == "iter_entry_points" || word == "entry_points" || word == "load_entry_point":
				known = false
			}
			def = word == "def"
		default:
			switch c {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth = max(depth-1, 0)
			}
			statement = depth == 0 && (c == ';' || c == ':')
			s.i++
		}
	}
	return known
}

// imports reads what follows "import": a, b.c as d
func (s *pyScanner) imports(hit func(string)) {
	for range maxNames {
		s.blank(false)
		name := s.dotted()
		if name == "" {
			return
		}
		if name[0] != '.' {
			prefixes(name, '.', hit)
		}
		s.blank(false)
		if at := s.i; s.word() == "as" {
			s.blank(false)
			s.word()
			s.blank(false)
		} else {
			s.i = at
		}
		if s.i >= len(s.b) || s.b[s.i] != ',' {
			return
		}
		s.i++
	}
}

// from reads what follows "from": a.b import c, d as e
func (s *pyScanner) from(hit func(string)) {
	s.blank(false)
	module := s.dotted()
	s.blank(false)
	if module == "" || module[0] == '.' || s.word() != "import" {
		return
	}
	prefixes(module, '.', hit)
	if len(module) > maxName {
		return
	}
	s.blank(false)
	inside := s.i < len(s.b) && s.b[s.i] == '('
	if inside {
		s.i++
	}
	for range maxNames {
		s.blank(inside)
		name := s.word()
		if name == "" {
			break
		}
		if len(name) <= maxName {
			hit(module + "." + name)
		}
		s.blank(inside)
		if at := s.i; s.word() == "as" {
			s.blank(inside)
			s.word()
			s.blank(inside)
		} else {
			s.i = at
		}
		if s.i >= len(s.b) || s.b[s.i] != ',' {
			break
		}
		s.i++
	}
	if inside && s.i < len(s.b) && s.b[s.i] == ')' {
		s.i++
	}
}

// call reads the argument of __import__(…) or import_module(…), if it is
// called here; false when that isn't one plain string.
func (s *pyScanner) call(hit func(string)) bool {
	s.blank(false)
	if s.i >= len(s.b) || s.b[s.i] != '(' {
		return true
	}
	at := s.i // the caller counts the parenthesis
	defer func() { s.i = at }()
	s.i++
	s.blank(true)
	if s.i >= len(s.b) || (s.b[s.i] != '\'' && s.b[s.i] != '"') {
		return false
	}
	module, ok := s.str()
	s.blank(true)
	if !ok || s.i >= len(s.b) || (s.b[s.i] != ')' && s.b[s.i] != ',') {
		return false
	}
	if !strings.HasPrefix(module, ".") {
		prefixes(module, '.', hit)
	}
	return true
}

// pythonWord marks the PyPI packages a word names, by distribution or module.
func (s *scan) pythonWord(w string) {
	if len(w) > 2*maxName {
		return
	}
	if n := ecosystem.MatchName(ecosystem.PyPI, strings.Trim(w, ".-")); s.distributions[n] {
		s.named[pkg{python, n}] = true
	}
	prefixes(strings.Trim(w, ".-"), '.', func(module string) {
		for _, n := range s.wanted[python][module] {
			s.named[pkg{python, n}] = true
		}
	})
}
