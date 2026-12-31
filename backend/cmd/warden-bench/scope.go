package main

import (
	"slices"
	"strings"
)

// The CVE data sets label a vulnerable place by function name, so a finding's
// line has to be turned into the function around it. This reads just enough of
// Java and Python for that: strings, comments and nesting. It never fails: on
// code it doesn't understand a span is missing or too long, never a crash.

// span is a class or a function of a file, by line.
type span struct {
	Name       string // Python: the dotted path, "Class.method.inner"
	Class      bool
	Start, End int
}

// scopes is every class and function of one file, in order of Start.
type scopes []span

// spansOf reads the file's classes and functions by its extension; nil for
// another language.
func spansOf(file string, src []byte) scopes {
	switch {
	case strings.HasSuffix(file, ".java"):
		return javaSpans(string(src))
	case strings.HasSuffix(file, ".py"):
		return pythonSpans(string(src))
	}
	return nil
}

// innermost is the last span that starts before the line and still holds it;
// nested spans start later than the ones around them. "" when there is none.
func (s scopes) innermost(line int, class bool) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i].Class == class && s[i].Start <= line && line <= s[i].End {
			return s[i].Name
		}
	}
	return ""
}

// path is the innermost class or function around a line, by its dotted path.
func (s scopes) path(line int) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i].Start <= line && line <= s[i].End {
			return s[i].Name
		}
	}
	return ""
}

func (s scopes) sorted() scopes {
	slices.SortStableFunc(s, func(a, b span) int { return a.Start - b.Start })
	return s
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

type token struct {
	text string
	line int
}

// javaTokens drops comments and turns every string or character literal into "".
func javaTokens(src string) []token {
	var out []token
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			stop := len(src)
			if end >= 0 {
				stop = i + 2 + end + 2
			}
			line += strings.Count(src[i:stop], "\n")
			i = stop
		case strings.HasPrefix(src[i:], `"""`):
			start := line
			for i += 3; i < len(src) && !strings.HasPrefix(src[i:], `"""`); i++ {
				if src[i] == '\\' && i+1 < len(src) && src[i+1] != '\n' {
					i++
				} else if src[i] == '\n' {
					line++
				}
			}
			i = min(i+3, len(src))
			out = append(out, token{"", start})
		case c == '"' || c == '\'':
			// A literal ends with its line: a stray quote can't swallow the file.
			for i++; i < len(src) && src[i] != c && src[i] != '\n'; i++ {
				if src[i] == '\\' && i+1 < len(src) && src[i+1] != '\n' {
					i++
				}
			}
			if i < len(src) && src[i] == c {
				i++
			}
			out = append(out, token{"", line})
		case isIdent(c):
			j := i
			for j < len(src) && isIdent(src[j]) {
				j++
			}
			out = append(out, token{src[i:j], line})
			i = j
		default:
			out = append(out, token{src[i : i+1], line})
			i++
		}
	}
	return out
}

var javaKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "synchronized": true,
	"try": true, "else": true, "do": true, "return": true, "new": true, "throw": true, "case": true,
}

// javaSpans finds the classes (an anonymous one has the name "") and the
// methods and constructors with a body. A method starts at the line of its name.
func javaSpans(src string) scopes {
	type frame struct {
		span  int // index in out, -1 for a plain block
		class bool
	}
	var out scopes
	var stack []frame
	var head []token // since the last ; { or }
	last := 1
	for _, t := range javaTokens(src) {
		last = t.line
		switch t.text {
		case "{":
			inClass, class := false, ""
			if n := len(stack); n > 0 && stack[n-1].class {
				inClass, class = true, out[stack[n-1].span].Name
			}
			name, start, kind := javaBlock(head, inClass, class)
			f := frame{span: -1, class: kind == blockClass}
			if kind != blockPlain {
				if start == 0 {
					start = t.line
				}
				f.span = len(out)
				out = append(out, span{Name: name, Class: f.class, Start: start})
			}
			stack, head = append(stack, f), head[:0]
		case "}":
			if n := len(stack); n > 0 {
				if i := stack[n-1].span; i >= 0 {
					out[i].End = t.line
				}
				stack = stack[:n-1]
			}
			head = head[:0]
		case ";":
			head = head[:0]
		default:
			head = append(head, t)
		}
	}
	for _, f := range stack { // unclosed: up to the end of the file
		if f.span >= 0 {
			out[f.span].End = last
		}
	}
	return out.sorted()
}

const (
	blockPlain = iota
	blockClass
	blockMethod
)

// javaBlock says what a { opens, from the tokens before it, inside the class of
// that name or not in a class body at all. A start of 0 means the line of the
// brace.
func javaBlock(head []token, inClass bool, class string) (name string, start, kind int) {
	at := func(i int) string {
		if i < 0 || i >= len(head) {
			return ""
		}
		return head[i].text
	}
	depth := 0
	for i, t := range head {
		switch t.text {
		case "(":
			depth++
		case ")":
			depth--
		case "class", "interface", "enum", "record":
			// Not "Foo.class", nor a variable named record. A head may start
			// inside parentheses (after an annotation's {…}), hence depth <= 0.
			next := at(i + 1)
			if depth > 0 || at(i-1) == "." || next == "" || !isIdent(next[0]) || next == "instanceof" ||
				(t.text == "record" && at(i+2) != "(" && at(i+2) != "<") {
				continue
			}
			return next, head[i+1].line, blockClass
		}
	}
	if inClass { // "void f() throws A, B {"
		for i, t := range head {
			if t.text == "throws" && at(i-1) == ")" {
				head = head[:i]
				break
			}
		}
	}
	n := len(head)
	if n == 0 {
		return "", 0, blockPlain // a block, or an initializer
	}
	if head[n-1].text != ")" {
		if t := head[n-1]; class != "" && t.text == class {
			return t.text, t.line, blockMethod // a record's compact constructor
		}
		return "", 0, blockPlain
	}
	open, depth := -1, 0
	for i := n - 1; i >= 0 && open < 0; i-- {
		switch head[i].text {
		case ")":
			depth++
		case "(":
			if depth--; depth == 0 {
				open = i
			}
		}
	}
	id := open - 1
	// "new" before a possibly qualified, generic type: an anonymous class.
	i := id
	for angle := 0; i >= 0; i-- {
		switch t := head[i].text; {
		case t == ">":
			angle++
			continue
		case t == "<":
			angle--
			continue
		case t == "new":
			return "", 0, blockClass
		case angle > 0 || t == ".":
			continue
		case t != "" && isIdent(t[0]) && (at(i-1) == "." || at(i-1) == "new"):
			continue
		}
		break
	}
	if !inClass || id < 0 || at(id) == "" || !isIdent(at(id)[0]) || javaKeywords[at(id)] {
		return "", 0, blockPlain
	}
	return head[id].text, head[id].line, blockMethod
}

// pythonSpans finds classes and functions by indentation. A function starts at
// its def line, not at a decorator, and ends with its last statement.
func pythonSpans(src string) scopes {
	type open struct {
		span, indent int
	}
	var out scopes
	var stack []open
	end := 0 // last line of the previous statement
	line := 1
	pop := func(indent int) {
		for n := len(stack); n > 0 && stack[n-1].indent >= indent; n = len(stack) {
			out[stack[n-1].span].End = end
			stack = stack[:n-1]
		}
	}
	for i := 0; i < len(src); {
		// The indentation of a logical line; a tab goes to the next multiple of 8.
		indent := 0
		for ; i < len(src) && (src[i] == ' ' || src[i] == '\t' || src[i] == '\f'); i++ {
			if src[i] == '\t' {
				indent += 8 - indent%8
			} else if src[i] == ' ' {
				indent++
			}
		}
		if i >= len(src) {
			break
		}
		if src[i] == '\n' || src[i] == '\r' || src[i] == '#' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			i++
			line++
			continue
		}
		first, start := i, line
		i, line = pythonStatement(src, i, line)
		pop(indent)
		if name, class := pythonDef(src[first:i]); name != "" {
			if n := len(stack); n > 0 {
				name = out[stack[n-1].span].Name + "." + name
			}
			// A hostile file can nest without end; its names would grow with it.
			if len(stack) < 100 {
				stack = append(stack, open{len(out), indent})
				out = append(out, span{Name: name, Class: class, Start: start})
			}
		}
		end = max(start, line-1)
	}
	pop(-1)
	return out
}

// pythonStatement returns where the statement that starts at i ends, with the
// line after it: brackets, long strings and backslashes carry it over lines.
func pythonStatement(src string, i, line int) (int, int) {
	depth := 0
	for i < len(src) {
		switch c := src[i]; c {
		case '\n':
			i++
			line++
			if depth <= 0 {
				return i, line
			}
		case '\\':
			if i+1 < len(src) && src[i+1] == '\r' {
				i++
			}
			if i+1 < len(src) && src[i+1] == '\n' {
				line++
			}
			i += 2
		case '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case '(', '[', '{':
			depth++
			i++
		case ')', ']', '}':
			depth--
			i++
		case '"', '\'':
			q, long := src[i:i+1], false
			if strings.HasPrefix(src[i:], strings.Repeat(q, 3)) {
				q, long = strings.Repeat(q, 3), true
			}
			for i += len(q); i < len(src) && !strings.HasPrefix(src[i:], q); i++ {
				if src[i] == '\\' && i+1 < len(src) {
					i++
				}
				if src[i] == '\n' {
					if !long && src[i-1] != '\\' {
						break // unterminated: leave the newline to the caller
					}
					line++
				}
			}
			if strings.HasPrefix(src[min(i, len(src)):], q) {
				i += len(q)
			}
		default:
			i++
		}
	}
	return len(src), line + 1
}

// pythonDef is the name a "def", "async def" or "class" statement defines.
func pythonDef(stmt string) (name string, class bool) {
	f := strings.TrimLeft(strings.TrimPrefix(stmt, "async "), " \t")
	rest, ok := strings.CutPrefix(f, "def ")
	if !ok {
		if rest, ok = strings.CutPrefix(f, "class "); !ok {
			return "", false
		}
		class = true
	}
	rest = strings.TrimLeft(rest, " \t")
	n := 0
	for n < len(rest) && isIdent(rest[n]) {
		n++
	}
	return rest[:n], class
}
