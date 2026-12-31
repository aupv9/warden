package apispec

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
)

// GraphQL schemas (SDL). Only types, fields, arguments and enum values are
// kept: descriptions, directives and default values are read and dropped.

const (
	maxTypes      = 5000
	maxFields     = 2000 // of one type; also enum values and union members
	maxArgs       = 100
	maxListDepth  = 8
	maxValueDepth = 32
	maxGQLName    = 128
	graphQLPath   = "/graphql"
)

var (
	sdlKeywords = []string{"schema", "type", "interface", "union", "enum", "input", "scalar", "directive", "extend"}
	// A schema doesn't say where it is served, so a comment may.
	pathComment = regexp.MustCompile(`(?m)^#[ \t]*warden-path:[ \t]*([^\s]+)[ \t]*\r?$`)
	rootOps     = []string{"query", "mutation", "subscription"}
	builtin     = []string{"Int", "Float", "String", "Boolean", "ID"}
)

// isSDL: the first thing that isn't a comment or a description is a GraphQL
// keyword not used as a YAML key.
func isSDL(body []byte) bool {
	l := &lexer{src: body, line: 1, col: 1}
	t := l.next()
	for t.kind == tokString {
		t = l.next()
	}
	return t.kind == tokName && slices.Contains(sdlKeywords, t.text) && l.next().text != ":"
}

type tokKind uint8

const (
	tokEOF tokKind = iota
	tokName
	tokPunct
	tokString
	tokNumber
	tokBad
)

type token struct {
	kind      tokKind
	text      string // for tokBad, what is wrong
	line, col int
}

type lexer struct {
	src       []byte
	off       int
	line, col int
}

func (l *lexer) advance(n int) {
	for range n {
		c := l.src[l.off]
		l.off++
		if c == '\n' {
			l.line, l.col = l.line+1, 1
		} else if utf8.RuneStart(c) {
			l.col++
		}
	}
}

func isNameStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (l *lexer) next() token {
	for l.off < len(l.src) {
		switch c := l.src[l.off]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			l.advance(1)
			continue
		case c == '#':
			n := bytes.IndexByte(l.src[l.off:], '\n')
			if n < 0 {
				n = len(l.src) - l.off
			}
			l.advance(n)
			continue
		}
		break
	}
	t := token{line: l.line, col: l.col}
	if l.off >= len(l.src) {
		return t
	}
	rest := l.src[l.off:]
	span := func(ok func(byte) bool) int {
		n := 1
		for n < len(rest) && ok(rest[n]) {
			n++
		}
		return n
	}
	switch c := rest[0]; {
	case isNameStart(c):
		n := span(func(c byte) bool { return isNameStart(c) || isDigit(c) })
		t.kind, t.text = tokName, string(rest[:n])
		l.advance(n)
	case isDigit(c) || c == '-':
		n := span(func(c byte) bool { return isDigit(c) || strings.IndexByte(".eE+-", c) >= 0 })
		t.kind, t.text = tokNumber, string(rest[:n])
		l.advance(n)
	case bytes.HasPrefix(rest, []byte("...")):
		t.kind, t.text = tokPunct, "..."
		l.advance(3)
	case strings.IndexByte("!$&()/:=@[]{|}", c) >= 0:
		t.kind, t.text = tokPunct, string(c)
		l.advance(1)
	case c == '"':
		n := stringEnd(rest)
		if n < 0 {
			t.kind, t.text = tokBad, "a string is not closed"
			l.advance(len(rest))
			break
		}
		t.kind = tokString // the text is never used
		l.advance(n)
	default:
		r, _ := utf8.DecodeRune(rest)
		t.kind, t.text = tokBad, "unexpected character "+quote(string(r))
		l.advance(len(rest))
	}
	return t
}

// stringEnd is the length of the string rest starts with, -1 if it never ends.
func stringEnd(rest []byte) int {
	if bytes.HasPrefix(rest, []byte(`"""`)) {
		for i := 3; i < len(rest); i++ {
			if bytes.HasPrefix(rest[i:], []byte(`\"""`)) {
				i += 3
			} else if bytes.HasPrefix(rest[i:], []byte(`"""`)) {
				return i + 3
			}
		}
		return -1
	}
	for i := 1; i < len(rest) && rest[i] != '\n'; i++ {
		switch rest[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

type gqlField struct {
	name, typ, named string // typ as written: [User!]!; named: User
	args             []gqlField
	line, col        int
}

type gqlType struct {
	kind, name string // type, interface, input, union, enum or scalar
	line, col  int
	implements []string
	fields     []gqlField
	members    []string // of a union or enum
	extended   bool     // only extensions seen so far
}

type gqlParser struct {
	*problems
	lex   lexer
	tok   token
	types map[string]*gqlType
	roots map[string]string // query, mutation, subscription
	fail  bool              // a syntax error: nothing after it can be trusted
}

func parseGraphQL(p *problems, body []byte) *API {
	g := &gqlParser{problems: p, lex: lexer{src: body, line: 1, col: 1}, types: map[string]*gqlType{}, roots: map[string]string{}}
	endpoint := graphQLPath
	if m := pathComment.FindSubmatch(body); m != nil {
		if endpoint = string(m[1]); !dast.ValidPath(endpoint) || strings.ContainsAny(endpoint, "{}") || !plain(endpoint, 512) {
			p.add(1+bytes.Count(body[:bytes.Index(body, m[0])], []byte("\n")), 1, "warden-path must be a plain path such as /api/graphql")
			return nil
		}
	}
	g.read()
	for !g.fail && g.tok.kind != tokEOF {
		g.definition()
	}
	if len(p.list) > 0 {
		return nil
	}
	g.check()
	if len(p.list) > 0 {
		return nil
	}
	api := &API{Format: "graphql", Title: "GraphQL", GraphQLPath: endpoint, SDL: g.render(endpoint)}
	// To a target a GraphQL API is one operation.
	api.Operations = []Operation{{Method: "POST", Path: endpoint, Params: []Param{}, BodyType: jsonType, Body: &Schema{
		Type: "object", Required: []string{"query"},
		Properties: map[string]*Schema{"query": {Type: "string"}, "variables": {Type: "object"}},
	}}}
	if !fits(api, MaxStored) {
		p.add(0, 0, "the schema is larger than %d MiB", MaxStored>>20)
		return nil
	}
	return api
}

func (g *gqlParser) read() {
	g.tok = g.lex.next()
	if g.tok.kind == tokBad {
		g.bad("%s", g.tok.text)
	}
}

func (g *gqlParser) bad(format string, args ...any) {
	if !g.fail {
		g.add(g.tok.line, g.tok.col, format, args...)
	}
	g.fail = true
	g.tok = token{} // every loop stops at EOF
}

func (g *gqlParser) found() string {
	switch g.tok.kind {
	case tokEOF:
		return "the end"
	case tokString:
		return "a string"
	}
	return quote(g.tok.text)
}

func (g *gqlParser) is(p string) bool { return g.tok.kind == tokPunct && g.tok.text == p }

// accept reads p if it is next.
func (g *gqlParser) accept(p string) bool {
	if g.is(p) {
		g.read()
		return true
	}
	return false
}

func (g *gqlParser) expect(p string) {
	if !g.accept(p) {
		g.bad("expected %q, found %s", p, g.found())
	}
}

func (g *gqlParser) name() string {
	if g.tok.kind != tokName {
		g.bad("expected a name, found %s", g.found())
		return ""
	}
	if len(g.tok.text) > maxGQLName || strings.HasPrefix(g.tok.text, "__") {
		g.bad("the name %s is longer than %d characters or starts with __", quote(g.tok.text), maxGQLName)
		return ""
	}
	n := g.tok.text
	g.read()
	return n
}

func (g *gqlParser) description() {
	if g.tok.kind == tokString {
		g.read()
	}
}

func (g *gqlParser) definition() {
	g.description()
	extend := false
	if g.tok.kind == tokName && g.tok.text == "extend" {
		extend = true
		g.read()
	}
	kw := g.tok
	if kw.kind != tokName || !slices.Contains(sdlKeywords, kw.text) || extend && (kw.text == "extend" || kw.text == "directive") {
		g.bad("expected a type definition, found %s", g.found())
		return
	}
	g.read()
	switch kw.text {
	case "schema":
		g.schemaDef()
		return
	case "directive":
		g.directiveDef()
		return
	}
	t := &gqlType{kind: kw.text, line: g.tok.line, col: g.tok.col, extended: extend}
	t.name = g.name()
	if t.kind == "type" || t.kind == "interface" {
		if g.tok.kind == tokName && g.tok.text == "implements" {
			g.read()
			g.accept("&")
			for {
				t.implements = append(t.implements, g.name())
				if len(t.implements) > maxFields {
					g.bad("too many interfaces")
				}
				// Before 2018 the names were separated by spaces.
				if !g.accept("&") && g.tok.kind != tokName || g.fail || g.atKeyword() {
					break
				}
			}
		}
	}
	g.directives()
	switch t.kind {
	case "type", "interface", "input":
		if g.accept("{") {
			t.fields = g.fieldList("}", t.kind != "input", maxFields)
		}
	case "enum":
		if g.accept("{") {
			for !g.fail && !g.is("}") {
				g.description()
				t.members = append(t.members, g.name())
				g.directives()
				if len(t.members) > maxFields {
					g.bad("an enum has more than %d values", maxFields)
				}
			}
			g.expect("}")
		}
	case "union":
		if g.accept("=") {
			g.accept("|")
			for !g.fail {
				t.members = append(t.members, g.name())
				if len(t.members) > maxFields {
					g.bad("a union has more than %d members", maxFields)
				}
				if !g.accept("|") {
					break
				}
			}
		}
	}
	if !g.fail {
		g.define(t)
	}
}

// atKeyword: with interfaces separated by spaces, "type A implements B type C"
// is ambiguous only when A has no body, which is refused anyway.
func (g *gqlParser) atKeyword() bool {
	return g.tok.kind == tokName && slices.Contains(sdlKeywords, g.tok.text)
}

// define adds a type, or an extension's parts to the type it extends.
func (g *gqlParser) define(t *gqlType) {
	have := g.types[t.name]
	switch {
	case slices.Contains(builtin, t.name) && t.kind == "scalar":
		return
	case have == nil:
		if len(g.types) == maxTypes {
			g.bad("the schema has more than %d types", maxTypes)
			return
		}
		g.types[t.name] = t
		return
	case have.kind != t.kind || !have.extended && !t.extended:
		g.add(t.line, t.col, "type %s is defined twice", quote(t.name))
		return
	}
	if len(have.fields)+len(t.fields) > maxFields || len(have.members)+len(t.members) > maxFields {
		g.bad("type %s has more than %d members", quote(t.name), maxFields)
		return
	}
	have.extended = have.extended && t.extended
	have.implements = append(have.implements, t.implements...)
	have.fields = append(have.fields, t.fields...)
	have.members = append(have.members, t.members...)
}

func (g *gqlParser) schemaDef() {
	g.directives()
	if !g.accept("{") {
		return // extend schema @link(...)
	}
	for !g.fail && !g.is("}") {
		g.description()
		at := g.tok
		op := g.name()
		g.expect(":")
		typ := g.name()
		if !slices.Contains(rootOps, op) {
			g.add(at.line, at.col, "schema has query, mutation and subscription, not %s", quote(op))
		} else if g.roots[op] != "" && g.roots[op] != typ {
			g.add(at.line, at.col, "%s is given twice", op)
		}
		g.roots[op] = typ
		g.directives()
		if len(g.list) >= maxProblems {
			g.bad("too many problems")
		}
	}
	g.expect("}")
}

// directiveDef reads a directive's definition; none is kept.
func (g *gqlParser) directiveDef() {
	g.expect("@")
	g.name()
	if g.accept("(") {
		g.fieldList(")", false, maxArgs)
	}
	if g.tok.kind == tokName && g.tok.text == "repeatable" {
		g.read()
	}
	if g.tok.kind != tokName || g.tok.text != "on" {
		g.bad("expected \"on\", found %s", g.found())
		return
	}
	g.read()
	g.accept("|")
	for !g.fail {
		g.name()
		if !g.accept("|") {
			break
		}
	}
}

// fieldList reads fields, input fields or arguments up to end.
func (g *gqlParser) fieldList(end string, withArgs bool, limit int) []gqlField {
	var out []gqlField
	for !g.fail && !g.is(end) {
		g.description()
		f := gqlField{line: g.tok.line, col: g.tok.col}
		f.name = g.name()
		if withArgs && g.accept("(") {
			f.args = g.fieldList(")", false, maxArgs)
		}
		g.expect(":")
		f.typ, f.named = g.typeRef(0)
		if !withArgs && g.accept("=") {
			g.value(0)
		}
		g.directives()
		if out = append(out, f); len(out) > limit {
			g.bad("more than %d fields or arguments in one place", limit)
		}
	}
	g.expect(end)
	return out
}

func (g *gqlParser) typeRef(depth int) (typ, named string) {
	if depth > maxListDepth {
		g.bad("lists are nested more than %d levels deep", maxListDepth)
		return "", ""
	}
	if g.accept("[") {
		typ, named = g.typeRef(depth + 1)
		g.expect("]")
		typ = "[" + typ + "]"
	} else {
		named = g.name()
		typ = named
	}
	if g.accept("!") {
		typ += "!"
	}
	return typ, named
}

func (g *gqlParser) directives() {
	for !g.fail && g.accept("@") {
		g.name()
		if g.accept("(") {
			for !g.fail && !g.is(")") {
				g.name()
				g.expect(":")
				g.value(0)
			}
			g.expect(")")
		}
	}
}

// value reads a default or a directive's argument.
func (g *gqlParser) value(depth int) {
	switch {
	case depth > maxValueDepth:
		g.bad("a value is nested more than %d levels deep", maxValueDepth)
	case g.accept("["):
		for !g.fail && !g.is("]") {
			g.value(depth + 1)
		}
		g.expect("]")
	case g.accept("{"):
		for !g.fail && !g.is("}") {
			g.name()
			g.expect(":")
			g.value(depth + 1)
		}
		g.expect("}")
	case g.tok.kind == tokName || g.tok.kind == tokString || g.tok.kind == tokNumber:
		g.read()
	default:
		g.bad("expected a value, found %s", g.found())
	}
}

// check refuses what a GraphQL library would: it reads the rendered schema.
func (g *gqlParser) check() {
	implicit := len(g.roots) == 0
	for _, op := range rootOps {
		def := strings.ToUpper(op[:1]) + op[1:]
		if t := g.types[def]; g.roots[op] == "" && (implicit || op == "query") && t != nil && t.kind == "type" {
			g.roots[op] = def
		}
	}
	for _, op := range rootOps {
		if n := g.roots[op]; n != "" && (g.types[n] == nil || g.types[n].kind != "type") {
			g.add(0, 0, "the schema's %s type %s is not defined", op, quote(n))
		}
	}
	if g.roots["query"] == "" {
		g.add(0, 0, "the schema has no query type")
	}
	for _, name := range sortedKeys(g.types) {
		t := g.types[name]
		if slices.Contains(builtin, name) {
			g.add(t.line, t.col, "%s is a built-in type", quote(name))
		}
		for _, i := range t.implements {
			if g.types[i] == nil || g.types[i].kind != "interface" {
				g.add(t.line, t.col, "%s implements %s, which is not an interface here", quote(name), quote(i))
			}
		}
		switch t.kind {
		case "enum", "union":
			if len(t.members) == 0 {
				g.add(t.line, t.col, "%s %s is empty", t.kind, quote(name))
			}
			if t.kind == "union" {
				for _, m := range t.members {
					if g.types[m] == nil || g.types[m].kind != "type" {
						g.add(t.line, t.col, "union %s has %s, which is not a type here", quote(name), quote(m))
					}
				}
			}
		case "type", "interface", "input":
			if len(t.fields) == 0 {
				g.add(t.line, t.col, "%s %s has no fields", t.kind, quote(name))
			}
			g.checkFields(t.fields, t.kind == "input")
			for _, f := range t.fields {
				g.checkFields(f.args, true)
			}
		}
	}
}

func (g *gqlParser) checkFields(fs []gqlField, input bool) {
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.name] {
			g.add(f.line, f.col, "field %s is defined twice", quote(f.name))
		}
		seen[f.name] = true
		if slices.Contains(builtin, f.named) {
			continue
		}
		t := g.types[f.named]
		switch {
		case t == nil:
			g.add(f.line, f.col, "type %s is not defined", quote(f.named))
		case t.kind == "scalar" || t.kind == "enum":
		case input != (t.kind == "input"):
			g.add(f.line, f.col, "%s can't be used here: input and output types don't mix", quote(f.named))
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func byName(x, y gqlField) int { return cmp.Compare(x.name, y.name) }

func (g *gqlParser) render(endpoint string) string {
	var b strings.Builder
	if endpoint != graphQLPath {
		fmt.Fprintf(&b, "# warden-path: %s\n", endpoint)
	}
	b.WriteString("schema {\n")
	for _, op := range rootOps {
		if n := g.roots[op]; n != "" {
			fmt.Fprintf(&b, "  %s: %s\n", op, n)
		}
	}
	b.WriteString("}\n")
	for _, name := range sortedKeys(g.types) {
		t := g.types[name]
		fmt.Fprintf(&b, "%s %s", t.kind, name)
		slices.Sort(t.implements)
		if im := slices.Compact(t.implements); len(im) > 0 {
			b.WriteString(" implements " + strings.Join(im, " & "))
		}
		slices.Sort(t.members)
		members := slices.Compact(t.members)
		switch t.kind {
		case "union":
			b.WriteString(" = " + strings.Join(members, " | "))
		case "enum":
			b.WriteString(" {\n  " + strings.Join(members, "\n  ") + "\n}")
		case "type", "interface", "input":
			b.WriteString(" {\n")
			slices.SortFunc(t.fields, byName)
			for _, f := range t.fields {
				b.WriteString("  " + f.name)
				if len(f.args) > 0 {
					slices.SortFunc(f.args, byName)
					var as []string
					for _, a := range f.args {
						as = append(as, a.name+": "+a.typ)
					}
					b.WriteString("(" + strings.Join(as, ", ") + ")")
				}
				b.WriteString(": " + f.typ + "\n")
			}
			b.WriteString("}")
		}
		b.WriteString("\n")
	}
	return b.String()
}
