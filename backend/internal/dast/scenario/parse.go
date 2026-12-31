package scenario

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

var (
	keyRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	idRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,38}[a-z0-9])?$`)
	cweRe    = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}$`)
	headerRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
)

// requestHeaders are the headers a scenario may set. The list is closed:
// others can carry a credential, reroute the request behind a proxy
// (x-original-url) or change its method after it was approved
// (x-http-method-override).
var requestHeaders = []string{
	"accept", "accept-language", "content-language", "if-match", "if-none-match", "if-modified-since",
	"if-unmodified-since", "prefer", "idempotency-key", "x-idempotency-key", "x-request-id", "x-correlation-id",
	"x-requested-with", "x-csrf-token", "x-xsrf-token", "x-tenant-id", "x-organization-id", "x-workspace-id",
	"x-api-version", "api-version",
}

// secretHeaders of a response are never captured.
var secretHeaders = []string{
	"set-cookie", "set-cookie2", "authorization", "www-authenticate", "authentication-info",
	"proxy-authenticate", "proxy-authorization", "proxy-authentication-info",
}

type parser struct {
	*problems
	known map[string]*yaml.Node // variables and captures defined so far
	used  map[string]bool       // actors
}

// fields returns a mapping's values by name, refusing names not in allowed.
func (p *parser) fields(n *yaml.Node, what string, allowed ...string) map[string]*yaml.Node {
	if n.Kind != yaml.MappingNode {
		p.at(n, "%s must be a mapping", what)
		return nil
	}
	out := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if !slices.Contains(allowed, k.Value) {
			p.at(k, "unknown field %s in %s; known: %s", quote(k.Value), what, strings.Join(allowed, ", "))
			continue
		}
		out[k.Value] = n.Content[i+1]
	}
	return out
}

func (p *parser) items(n *yaml.Node, what string, lo, hi int) []*yaml.Node {
	if n.Kind != yaml.SequenceNode || len(n.Content) < lo || len(n.Content) > hi {
		p.at(n, "%s must be a list of %d to %d", what, lo, hi)
		return nil
	}
	return n.Content
}

func (p *parser) str(n *yaml.Node, what string) (string, bool) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		p.at(n, "%s must be a string; quote it if it is", what)
		return "", false
	}
	return n.Value, true
}

// line is a required string of 1 to limit bytes on one line.
func (p *parser) line(n *yaml.Node, what string, limit int) string {
	s, ok := p.str(n, what)
	if !ok || !checkText(p.problems, n, what, s, limit, false) {
		return ""
	}
	if strings.TrimSpace(s) == "" {
		p.at(n, "%s is empty", what)
	}
	return s
}

func (p *parser) match(n *yaml.Node, what string, re *regexp.Regexp, rule string) string {
	s, ok := p.str(n, what)
	if ok && !re.MatchString(s) {
		p.at(n, "%s must be %s", what, rule)
		return ""
	}
	return s
}

const idRule = "1 to 40 of a-z, 0-9, _ and -, with a letter or digit at both ends"

func (p *parser) integer(n *yaml.Node, what string, lo, hi int) int {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!int" && len(n.Value) <= 9 && numberRe.MatchString(n.Value) {
		if i, err := strconv.Atoi(n.Value); err == nil && i >= lo && i <= hi {
			return i
		}
	}
	p.at(n, "%s must be a whole number from %d to %d", what, lo, hi)
	return lo
}

// text reads a string with {captures}, each defined before it is used.
func (p *parser) text(n *yaml.Node, what string) (text, bool) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		p.at(n, "%s must be a string, a number, true or false", what)
		return nil, false
	}
	t, err := parseText(n.Value)
	if err != nil {
		p.at(n, "%s: %v", what, err)
		return nil, false
	}
	p.notSecret(n, what)
	ok := true
	for _, r := range t.refs() {
		if p.known[r] == nil {
			p.at(n, "%s: {%s} isn't a variable, nor captured by an earlier step", what, r)
			ok = false
		}
	}
	return t, ok
}

// notSecret: a scenario is stored and shown as it is, so it names actors and
// never holds a credential. This only catches well-known shapes.
func (p *parser) notSecret(n *yaml.Node, what string) {
	if looksSecret(n.Value) {
		p.at(n, "%s looks like a secret; a scenario names actors, whose credentials the target holds", what)
	}
}

func (p *parser) doc(n *yaml.Node) *doc {
	f := p.fields(n, "the scenario", "key", "title", "description", "remediation", "severity", "cwe",
		"actors", "variables", "rounds", "setup", "steps", "assert", "teardown")
	if f == nil {
		return nil
	}
	for _, k := range []string{"key", "title", "severity", "steps", "assert"} {
		if f[k] == nil {
			p.at(n, "missing %q", k)
		}
	}
	p.known, p.used = map[string]*yaml.Node{}, map[string]bool{}
	d := &doc{Rounds: 1}
	if v := f["key"]; v != nil {
		d.Key = p.match(v, "key", keyRe, "1 to 64 of a-z, 0-9 and -, with a letter or digit at both ends")
	}
	if v := f["title"]; v != nil {
		d.Title = p.line(v, "title", maxTitle)
		p.notSecret(v, "title")
	}
	for name, dst := range map[string]*string{"description": &d.Description, "remediation": &d.Remediation} {
		v := f[name]
		if v == nil {
			continue
		}
		if s, ok := p.str(v, name); ok && checkText(p.problems, v, name, s, maxDescription, true) {
			if strings.TrimSpace(s) == "" {
				p.at(v, "%s is empty", name)
			}
			p.notSecret(v, name)
			*dst = s
		}
	}
	if v := f["severity"]; v != nil {
		s, ok := p.str(v, "severity")
		if d.Severity = severity.Severity(s); ok && !slices.Contains(severity.All, d.Severity) {
			p.at(v, "severity must be critical, high, medium, low or info")
		}
	}
	if v := f["cwe"]; v != nil {
		list := []*yaml.Node{v}
		if v.Kind == yaml.SequenceNode {
			list = p.items(v, "cwe", 1, maxCWE)
		}
		for _, e := range list {
			c := p.match(e, "cwe", cweRe, "like CWE-639")
			if slices.Contains(d.CWE, c) {
				p.at(e, "%s is listed twice", c)
			}
			d.CWE = append(d.CWE, c)
		}
	}
	if v := f["actors"]; v != nil {
		for _, e := range p.items(v, "actors", 0, maxActors) {
			a := p.match(e, "an actor", nameRe, "the name of a credential of the target")
			switch {
			case a == dast.Anonymous:
				p.at(e, "anonymous is always there; don't list it")
			case slices.Contains(d.Actors, a):
				p.at(e, "%s is listed twice", a)
			}
			d.Actors = append(d.Actors, a)
		}
		slices.Sort(d.Actors)
	}
	if v := f["variables"]; v != nil {
		p.variables(v, d)
	}
	if v := f["rounds"]; v != nil {
		d.Rounds = p.integer(v, "rounds", 1, maxRounds)
	}
	ids := map[string]bool{}
	if v := f["setup"]; v != nil {
		d.Setup = p.steps(v, "setup", d.Actors, ids, 0)
	}
	if v := f["steps"]; v != nil {
		d.Steps = p.steps(v, "steps", d.Actors, ids, 1)
	}
	if v := f["assert"]; v != nil {
		p.asserts(v, d)
	}
	if v := f["teardown"]; v != nil {
		d.Teardown = p.steps(v, "teardown", d.Actors, ids, 0)
		// A step without an id gets one, so that a report can name it.
		n := 0
		for i := range d.Teardown {
			for d.Teardown[i].ID == "" {
				if n++; !ids["teardown-"+strconv.Itoa(n)] {
					d.Teardown[i].ID = "teardown-" + strconv.Itoa(n)
				}
			}
		}
	}
	for _, a := range d.Actors {
		if a != "" && !p.used[a] {
			p.at(f["actors"], "no step uses the actor %s", a)
		}
	}
	if d.Rounds > 1 && !d.race() {
		p.at(f["rounds"], "rounds are for races: no step has parallel")
	}
	requests := 0
	for _, s := range d.all() {
		requests += s.times()
	}
	if requests *= d.Rounds; requests > maxRequests {
		p.at(n, "the scenario sends %d requests; the limit is %d", requests, maxRequests)
	}
	return d
}

func (p *parser) variables(n *yaml.Node, d *doc) {
	if n.Kind != yaml.MappingNode || len(n.Content)/2 > maxVariables {
		p.at(n, "variables must be a mapping of at most %d", maxVariables)
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		x := variable{Name: k.Value}
		if !p.define(k) {
			continue
		}
		if v.Kind == yaml.MappingNode {
			g := p.fields(v, "a variable", "generate")["generate"]
			if g == nil {
				p.at(v, "a variable is a value, or {generate: %s}", strings.Join(generators, "|"))
				continue
			}
			if x.Generate, _ = p.str(g, "generate"); !slices.Contains(generators, x.Generate) {
				p.at(g, "generate must be one of %s", strings.Join(generators, ", "))
			}
		} else {
			w, ok := p.plain(v, "a variable")
			if !ok {
				continue
			}
			p.notSecret(v, "the variable "+k.Value)
			// A variable's text is literal: it holds no {captures}.
			if x.Value, x.Float = (scalar{w.kind, w.raw}), w.float; w.kind == 's' {
				x.Value.s = v.Value
			}
		}
		d.Vars = append(d.Vars, x)
	}
}

// define makes a name known; variables and captures share their names.
func (p *parser) define(k *yaml.Node) bool {
	switch {
	case !nameRe.MatchString(k.Value):
		p.at(k, "the name %s must be 1 to 32 of a-z, 0-9 and _, starting with a letter", quote(k.Value))
		return false
	case p.known[k.Value] != nil:
		p.at(k, "%s is already defined on line %d", k.Value, p.known[k.Value].Line)
		return false
	}
	p.known[k.Value] = k
	return true
}

func (p *parser) steps(n *yaml.Node, phase string, actors []string, ids map[string]bool, lo int) []step {
	var out []step
	for _, e := range p.items(n, phase, lo, maxSteps) {
		out = append(out, p.step(e, phase, actors, ids))
	}
	return out
}

func (p *parser) step(n *yaml.Node, phase string, actors []string, ids map[string]bool) step {
	s := step{Repeat: 1, Parallel: 1}
	allowed := []string{"id", "as", "request", "capture", "require"}
	if phase == "steps" {
		allowed = append(allowed, "repeat", "parallel")
	}
	f := p.fields(n, "a step of "+phase, allowed...)
	if f == nil {
		return s
	}
	if v := f["id"]; v != nil {
		s.ID = p.match(v, "id", idRe, idRule)
		if s.ID != "" && ids[s.ID] {
			p.at(v, "another step has the id %s", s.ID)
		}
		ids[s.ID] = true
	} else if phase != "teardown" {
		p.at(n, "a step needs an id")
	}
	if v := f["as"]; v == nil {
		p.at(n, "a step needs \"as\": an actor, or anonymous")
	} else if a, ok := p.str(v, "as"); ok {
		if a != dast.Anonymous && !slices.Contains(actors, a) {
			p.at(v, "%s is not one of the scenario's actors", quote(a))
		}
		s.As, p.used[a] = a, true
	}
	if v := f["request"]; v == nil {
		p.at(n, "a step needs a request")
	} else {
		s.Request = p.request(v)
	}
	if v := f["require"]; v != nil {
		s.Require = p.require(v)
	}
	if v := f["repeat"]; v != nil {
		s.Repeat = p.integer(v, "repeat", 1, maxRepeat)
	}
	if v := f["parallel"]; v != nil {
		s.Parallel = p.integer(v, "parallel", 1, maxParallel)
		if s.Repeat > 1 {
			p.at(v, "a step takes repeat or parallel, not both")
		}
	}
	if s.times() > 1 && s.Require != nil && len(s.Require.JSON) > 0 {
		p.at(f["require"], "a repeated or parallel step can only require a status")
	}
	// Last: a step can't use what it captures itself.
	if v := f["capture"]; v != nil {
		if s.times() > 1 {
			p.at(v, "a repeated or parallel step can't capture: it has many answers")
		}
		s.Captures = p.captures(v)
	}
	return s
}

func (p *parser) captures(n *yaml.Node) (out []capture) {
	if n.Kind != yaml.MappingNode || len(n.Content)/2 > maxParams {
		p.at(n, "capture must be a mapping of at most %d names", maxParams)
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		from, ok := p.str(v, "a capture")
		if !ok || !p.define(k) {
			continue
		}
		if h, isHeader := strings.CutPrefix(from, "header:"); isHeader {
			h = strings.ToLower(strings.TrimSpace(h))
			if !headerRe.MatchString(h) || slices.Contains(secretHeaders, h) || strings.HasPrefix(h, "x-warden-") {
				p.at(v, "the header %s can't be captured", quote(h))
				continue
			}
			from = "header:" + h
		} else if from != "status" && !p.pointer(v, from) {
			continue
		}
		out = append(out, capture{k.Value, from})
	}
	return out
}

func (p *parser) pointer(n *yaml.Node, s string) bool {
	if len(s) > 256 || !pointerRe.MatchString(s) {
		p.at(n, "%s must be a JSON pointer such as /items/0/id", quote(s))
		return false
	}
	return true
}

func (p *parser) request(n *yaml.Node) (r request) {
	f := p.fields(n, "request", "method", "path", "query", "headers", "json", "form")
	if f == nil {
		return r
	}
	if v := f["method"]; v == nil {
		p.at(n, "a request needs a method")
	} else if r.Method, _ = p.str(v, "method"); !slices.Contains(dast.ActiveMethods, r.Method) {
		p.at(v, "method must be one of %s", strings.Join(dast.ActiveMethods, ", "))
	}
	if v := f["path"]; v == nil {
		p.at(n, "a request needs a path")
	} else if s, ok := p.str(v, "path"); ok {
		switch {
		case !dast.ValidPath(s) || len(s) > 512:
			p.at(v, "path must start with / and be written plainly: no host, query, %%-escape, .. or //")
		case strings.Contains(s, "{{") || strings.Contains(s, "}}"):
			p.at(v, "a path can't hold braces besides {captures}")
		default:
			r.Path, _ = p.text(v, "path")
		}
	}
	if v := f["query"]; v != nil {
		r.Query = p.params(v, "query")
	}
	if v := f["headers"]; v != nil {
		r.Headers = p.params(v, "headers")
		for i, h := range r.Headers {
			r.Headers[i].name = strings.ToLower(h.name)
			switch {
			case !slices.Contains(requestHeaders, r.Headers[i].name):
				p.at(v, "the header %s can't be set; allowed: %s", quote(h.name), strings.Join(requestHeaders, ", "))
			case slices.ContainsFunc(r.Headers[:i], func(o param) bool { return o.name == r.Headers[i].name }):
				p.at(v, "the header %s is set twice", quote(h.name))
			}
		}
	}
	if f["json"] != nil && f["form"] != nil {
		p.at(f["form"], "a request takes json or form, not both")
	}
	if v := f["json"]; v != nil {
		j := p.value(v)
		r.JSON = &j
	}
	if v := f["form"]; v != nil {
		if r.Form = p.params(v, "form"); r.Form == nil {
			r.Form = []param{}
		}
	}
	if (r.JSON != nil || r.Form != nil) && slices.Contains(dast.SafeMethods, r.Method) {
		p.at(n, "a %s request has no body", r.Method)
	}
	return r
}

func (p *parser) params(n *yaml.Node, what string) (out []param) {
	if n.Kind != yaml.MappingNode || len(n.Content)/2 > maxParams {
		p.at(n, "%s must be a mapping of at most %d names", what, maxParams)
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if !p.fieldName(k) {
			continue
		}
		t, _ := p.text(v, what+" "+quote(k.Value))
		out = append(out, param{k.Value, t})
		if what == "headers" {
			// Fails here rather than in every run.
			if len(t.refs()) > 0 {
				t0 := text{{lit: "x"}} // white space next to a capture isn't at an end
				for _, x := range t {
					t0 = append(t0, part{lit: x.lit})
				}
				t0 = append(t0, part{lit: "x"})
				t = t0
			}
			if _, err := (env{}).header(t); err != nil {
				p.at(v, "%s: %v", quote(k.Value), err)
			}
		}
	}
	return out
}

// fieldName: names of parameters and object members hold no captures, and
// braces in them are refused so that nobody thinks they do.
func (p *parser) fieldName(k *yaml.Node) bool {
	if k.Value == "" || len(k.Value) > 128 || strings.ContainsAny(k.Value, "{}\n\t") {
		p.at(k, "the name %s must be 1 to 128 characters without braces: names hold no captures", quote(k.Value))
		return false
	}
	return true
}

func (p *parser) value(n *yaml.Node) (v value) {
	switch n.Kind {
	case yaml.SequenceNode:
		v.kind = 'l'
		for _, e := range n.Content {
			v.list = append(v.list, p.value(e))
		}
		return v
	case yaml.MappingNode:
		v.kind = 'm'
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; p.fieldName(k) {
				v.fields = append(v.fields, field{k.Value, p.value(n.Content[i+1])})
			}
		}
		return v
	}
	v, ok := p.plain(n, "a value")
	if ok && v.kind == 's' {
		v.text, _ = p.text(n, "a value")
	}
	return v
}

// plain reads a scalar; the caller reads a string's text.
func (p *parser) plain(n *yaml.Node, what string) (value, bool) {
	if n.Kind == yaml.ScalarNode {
		switch n.Tag {
		case "!!str", "!!timestamp": // JSON has no dates
			return value{kind: 's'}, true
		case "!!bool":
			return value{kind: 'b', raw: strings.ToLower(n.Value)}, true
		case "!!int", "!!float":
			if len(n.Value) <= 64 && numberRe.MatchString(n.Value) {
				return value{kind: 'n', raw: n.Value, float: n.Tag == "!!float"}, true
			}
			p.at(n, "write %s as a plain decimal number, or quote it", quote(n.Value))
			return value{}, false
		case "!!null":
			if n.Value != "" {
				return value{}, true
			}
			p.at(n, "%s is missing; write null or \"\" if it is meant to be empty", what)
			return value{}, false
		}
	}
	p.at(n, "%s must be a string, a number, true, false or null", what)
	return value{}, false
}

// operand is the value something is compared with.
func (p *parser) operand(n *yaml.Node, what string) value {
	if n.Kind != yaml.ScalarNode {
		p.at(n, "%s must be a plain value or a {capture}", what)
		return value{}
	}
	return p.value(n)
}

func (p *parser) statuses(n *yaml.Node) (out []int) {
	list := []*yaml.Node{n}
	if n.Kind != yaml.ScalarNode {
		list = p.items(n, "status", 1, maxStatuses)
	}
	for _, e := range list {
		s := p.integer(e, "status", 200, 599)
		if slices.Contains(out, s) {
			p.at(e, "status %d is listed twice", s)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (p *parser) require(n *yaml.Node) *require {
	r := &require{}
	f := p.fields(n, "require", "status", "json")
	if f["status"] == nil && f["json"] == nil {
		p.at(n, "require needs a status or json")
		return r
	}
	if v := f["status"]; v != nil {
		r.Status = p.statuses(v)
	}
	if v := f["json"]; v != nil {
		list := []*yaml.Node{v}
		if v.Kind == yaml.SequenceNode {
			list = p.items(v, "json", 1, maxChecks)
		}
		for _, e := range list {
			r.JSON = append(r.JSON, p.check(e))
		}
	}
	return r
}

// operator finds the one comparison among f.
func (p *parser) operator(n *yaml.Node, f map[string]*yaml.Node, ops []string) string {
	op := ""
	for _, o := range ops {
		if f[o] == nil {
			continue
		}
		if op != "" {
			p.at(f[o], "takes %s or %s, not both", op, o)
		}
		op = o
	}
	if op == "" && f != nil {
		p.at(n, "needs one of %s", strings.Join(ops, ", "))
	}
	return op
}

func (p *parser) check(n *yaml.Node) (c check) {
	ops := append(slices.Clone(compareOps), opExists, opAbsent)
	f := p.fields(n, "json", append([]string{"path"}, ops...)...)
	if v := f["path"]; v == nil {
		p.at(n, "json needs a path: a JSON pointer such as /total")
	} else if s, ok := p.str(v, "path"); ok && p.pointer(v, s) {
		c.Path = s
	}
	switch c.Op = p.operator(n, f, ops); c.Op {
	case "":
	case opExists, opAbsent:
		if v := f[c.Op]; v.Kind != yaml.ScalarNode || v.Tag != "!!bool" || strings.ToLower(v.Value) != "true" {
			p.at(v, "%s must be true", c.Op)
		}
	default:
		c.Want = p.operand(f[c.Op], c.Op)
	}
	return c
}

func (p *parser) asserts(n *yaml.Node, d *doc) {
	kinds := []string{"status", "json", "body_excludes", "count", "compare"}
	ids := map[string]bool{}
	for _, e := range p.items(n, "assert", 1, maxAsserts) {
		var a assertion
		f := p.fields(e, "an assertion", append([]string{"id", "step"}, kinds...)...)
		if f == nil {
			continue
		}
		if v := f["id"]; v == nil {
			p.at(e, "an assertion needs an id: issues are told apart by it")
		} else if a.ID = p.match(v, "id", idRe, idRule); a.ID != "" && ids[a.ID] {
			p.at(v, "another assertion has the id %s", a.ID)
		}
		ids[a.ID] = true
		kind := p.operator(e, f, kinds)
		var s *step
		switch v := f["step"]; {
		case kind == "compare":
			if v != nil {
				p.at(v, "compare takes no step: it compares captures")
			}
		case v == nil:
			p.at(e, "an assertion needs a step")
		default:
			if a.Step, _ = p.str(v, "step"); d.step(a.Step) == nil {
				p.at(v, "there is no step %s in steps", quote(a.Step))
			}
			s = d.step(a.Step)
		}
		if s != nil && kind != "" {
			if many := s.times() > 1; many != (kind == "count") {
				if many {
					p.at(e, "%s has many answers; use count", s.ID)
				} else {
					p.at(e, "count is for steps with repeat or parallel")
				}
			}
		}
		switch kind {
		case "status":
			a.Status = p.statuses(f[kind])
			p.unauthorized(f[kind], d, s, a.Status)
		case "json":
			c := p.check(f[kind])
			a.JSON = &c
		case "body_excludes":
			if t, ok := p.text(f[kind], kind); ok {
				if a.Excludes = t.whole(); a.Excludes == "" {
					p.at(f[kind], "body_excludes takes one {capture} or variable")
				}
			}
		case "count":
			a.Count = p.count(f[kind])
			p.unauthorized(f[kind], d, s, a.Count.Status)
		case "compare":
			a.Compare = p.comparison(f[kind])
			if a.Step = d.capturedBy(a.Compare); a.Step == "" {
				p.at(f[kind], "compare needs a value captured in steps")
			}
		}
		d.Asserts = append(d.Asserts, a)
	}
}

// unauthorized: 401 from a signed-in actor also means its sign-in was lost,
// which would make "B can't read it" hold for the wrong reason. An earlier
// step of the actor has to show that it was signed in.
func (p *parser) unauthorized(n *yaml.Node, d *doc, s *step, statuses []int) {
	if s == nil || !s.signedIn() || !slices.Contains(statuses, 401) {
		return
	}
	for _, o := range d.Setup {
		if o.As == s.As && o.success() {
			return
		}
	}
	for _, o := range d.Steps {
		if o.ID == s.ID {
			break
		}
		if o.As == s.As && o.Require.success() {
			return
		}
	}
	p.at(n, "401 also means that %s isn't signed in: use 403 or 404, or add an earlier step of %s that requires a 2xx status", s.As, s.As)
}

// success: a setup step has to succeed even without a require.
func (s step) success() bool {
	return s.Require == nil || len(s.Require.Status) == 0 || s.Require.success()
}

func (r *require) success() bool {
	return r != nil && len(r.Status) > 0 && !slices.ContainsFunc(r.Status, func(c int) bool { return c > 299 })
}

func (p *parser) count(n *yaml.Node) *count {
	c := &count{}
	ops := []string{opAtMost, opExactly}
	f := p.fields(n, "count", append([]string{"status"}, ops...)...)
	if v := f["status"]; v != nil {
		c.Status = p.statuses(v)
	} else {
		p.at(n, "count needs a status")
	}
	if c.Op = p.operator(n, f, ops); c.Op != "" {
		c.N = p.integer(f[c.Op], c.Op, 0, max(maxRepeat, maxParallel))
	}
	return c
}

func (p *parser) comparison(n *yaml.Node) *comparison {
	c := &comparison{}
	f := p.fields(n, "compare", append([]string{"left"}, compareOps...)...)
	if v := f["left"]; v != nil {
		c.Left = p.operand(v, "left")
	} else {
		p.at(n, "compare needs left")
	}
	if c.Op = p.operator(n, f, compareOps); c.Op != "" {
		c.Right = p.operand(f[c.Op], c.Op)
	}
	return c
}

// capturedBy is the last of the steps that captured an operand: where the
// broken rule showed.
func (d *doc) capturedBy(c *comparison) string {
	refs := append(c.Left.text.refs(), c.Right.text.refs()...)
	id := ""
	for _, s := range d.Steps {
		if slices.ContainsFunc(s.Captures, func(c capture) bool { return slices.Contains(refs, c.Name) }) {
			id = s.ID
		}
	}
	return id
}
