package scenario

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

type Draft struct {
	Key, Title string
	Body       []byte // parses without problems
}

type Skipped struct{ Method, Path, Reason string }

const maxDrafts = 100

// Drafts writes scenarios for a person to complete and review. kind is "bola"
// (what owner can read, other tries to) or "bfla" (operations other must not
// be able to use). operations limits it to those (method, path) pairs when
// not empty.
//
// A draft guesses what a description doesn't say, where an object's id is in
// an answer above all; its comments say what to check. A wrong guess makes the
// scenario inconclusive, not passed: the owner has to succeed first.
func Drafts(kind string, api *apispec.API, owner, other string, operations [][2]string) ([]Draft, []Skipped) {
	drafts, skipped := []Draft{}, []Skipped{}
	skip := func(m, p, why string) { skipped = append(skipped, Skipped{m, p, why}) }
	if api == nil {
		return drafts, skipped
	}
	seen := map[[2]string]bool{}
	keys := map[string]bool{}
	for i := range api.Operations {
		op := &api.Operations[i]
		id := [2]string{op.Method, op.Path}
		asked := slices.Contains(operations, id)
		if len(operations) > 0 && !asked || seen[id] {
			continue
		}
		seen[id] = true
		if len(drafts) >= maxDrafts {
			skip(op.Method, op.Path, fmt.Sprintf("only %d drafts are made at a time", maxDrafts))
			continue
		}
		if !op.Secured && !asked {
			skip(op.Method, op.Path, "the description says it needs no sign-in")
			continue
		}
		if owner == other {
			skip(op.Method, op.Path, "it takes two different actors")
			continue
		}
		b := &drafter{api: api, owner: owner, other: other, names: map[string]bool{}}
		d, why := b.draft(kind, op)
		if why != "" {
			skip(op.Method, op.Path, why)
			continue
		}
		base := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(kind+"-"+op.Method+"-"+op.Path), "-"), "-")
		d.Key = strings.Trim(base[:min(len(base), 58)], "-")
		for n := 2; keys[d.Key]; n++ {
			d.Key = strings.Trim(base[:min(len(base), 58)], "-") + "-" + strconv.Itoa(n)
		}
		body, err := d.render()
		if err != nil {
			skip(op.Method, op.Path, "a draft can't be written for it")
			continue
		}
		full := append([]byte(b.comments()), body...)
		if info, probs := Parse(full); len(probs) > 0 {
			skip(op.Method, op.Path, "a draft would not be valid: "+shorten(probs[0].Message, 200))
		} else {
			keys[d.Key] = true
			drafts = append(drafts, Draft{Key: info.Key, Title: info.Title, Body: full})
		}
	}
	for _, id := range operations {
		if !seen[id] {
			seen[id] = true
			skip(id[0], id[1], "the API description has no such operation")
		}
	}
	return drafts, skipped
}

var (
	slugRe    = regexp.MustCompile(`[^a-z0-9]+`)
	notNameRe = regexp.MustCompile(`[^a-z0-9]+`)
	paramRe   = regexp.MustCompile(`\{([^{}/]+)\}`)
)

type drafter struct {
	api          *apispec.API
	owner, other string
	names        map[string]bool
	vars         []variable
	notes        []string
	real         bool // the object in the path comes from the target, so it exists
}

func (b *drafter) note(format string, args ...any) {
	if n := fmt.Sprintf(format, args...); !slices.Contains(b.notes, n) {
		b.notes = append(b.notes, n)
	}
}

func (b *drafter) comments() string {
	var out strings.Builder
	out.WriteString("# A draft from the API description. Before saving it, check that:\n")
	for _, n := range b.notes {
		out.WriteString("# - " + tidy(n, 400) + "\n")
	}
	return out.String()
}

// name makes a unique variable or capture name out of a parameter's.
func (b *drafter) name(s string) string {
	s = strings.Trim(notNameRe.ReplaceAllString(strings.ToLower(camel.ReplaceAllString(s, "${1}_$2")), "_"), "_")
	if s == "" || s[0] < 'a' {
		s = "p_" + s
	}
	s = strings.Trim(s[:min(len(s), 28)], "_")
	out := s
	for n := 2; b.names[out]; n++ {
		out = s + "_" + strconv.Itoa(n)
	}
	b.names[out] = true
	return out
}

func (b *drafter) find(method, path string) *apispec.Operation {
	for i := range b.api.Operations {
		if o := &b.api.Operations[i]; o.Method == method && strings.TrimSuffix(o.Path, "/") == strings.TrimSuffix(path, "/") {
			return o
		}
	}
	return nil
}

func (b *drafter) draft(kind string, op *apispec.Operation) (*doc, string) {
	if !slices.Contains(dast.ActiveMethods, op.Method) || op.Method == "OPTIONS" || op.Method == "HEAD" {
		return nil, "scenarios don't test " + shorten(op.Method, 16)
	}
	params := paramRe.FindAllStringSubmatch(op.Path, -1)
	d := &doc{Rounds: 1, Severity: severity.High}
	switch kind {
	case "bola":
		if op.Method != "GET" {
			return nil, "only reading (GET) is drafted for bola"
		}
		if len(params) == 0 {
			return nil, "its path names no object"
		}
		d.Title = tidy(b.other+" can't read an object of "+b.owner+": GET "+op.Path, maxTitle)
		d.CWE = []string{"CWE-639"}
		d.Description = "An actor must not read what belongs to another by knowing its id (broken object level authorization)."
	case "bfla":
		d.Title = tidy(b.other+" can't use "+op.Method+" "+op.Path, maxTitle)
		d.CWE = []string{"CWE-862"}
		d.Description = "An actor without the role for an operation must not be able to use it (broken function level authorization)."
	default:
		return nil, "unknown kind of draft"
	}
	path, why := b.object(d, op, params)
	if why != "" {
		return nil, why
	}
	req, why := b.request(op, path)
	if why != "" {
		return nil, why
	}
	denied := []int{403, 404}
	read := step{ID: "allowed", As: b.owner, Request: req, Repeat: 1, Parallel: 1, Require: &require{Status: []int{200}}}
	if op.Method == "GET" {
		d.Setup = append(d.Setup, read)
		b.note("%s may do this: the step \"allowed\" shows that the request works.", b.owner)
	} else {
		b.note("If %s can do this after all, the scenario really does it: use data that may change.", b.other)
		if o := b.find("GET", op.Path); !b.real && o != nil && len(params) > 0 {
			if read.Request, why = b.request(o, path); why == "" {
				read.ID = "exists"
				d.Setup = append(d.Setup, read)
				b.real = true
			}
		}
		if !b.real {
			// A 404 could as well mean that there is no such thing.
			denied = []int{403}
		}
		if req.JSON != nil || req.Form != nil {
			b.note("The body is one %s could send: an invalid one may be refused (400, 422) before the role is looked at.", b.owner)
		}
	}
	if b.other == dast.Anonymous {
		denied = append([]int{401}, denied...)
	}
	d.Steps = append(d.Steps, step{ID: "attempt", As: b.other, Request: req, Repeat: 1, Parallel: 1})
	d.Asserts = append(d.Asserts, assertion{ID: "denied", Step: "attempt", Status: denied})
	b.note("A refusal is answered with status %s.", list(denied))
	d.Vars = b.vars
	d.Actors = []string{b.owner, b.other}
	d.Actors = slices.DeleteFunc(d.Actors, func(a string) bool {
		return a == dast.Anonymous || !slices.ContainsFunc(d.all(), func(s step) bool { return s.As == a })
	})
	slices.Sort(d.Actors)
	return d, ""
}

// object gives every parameter of the path a value. The last one is an object
// of the owner: created, if the API can, or taken from a list.
func (b *drafter) object(d *doc, op *apispec.Operation, params [][]string) (text, string) {
	values := map[string]text{}
	for i, p := range params {
		if values[p[1]] != nil {
			continue
		}
		name := b.name(p[1])
		values[p[1]] = text{{ref: name}}
		collection, _, _ := strings.Cut(op.Path, "/{"+p[1]+"}")
		if i == len(params)-1 && collection != op.Path && collection != "" {
			known := func(path string) text { return substitute(path, values) }
			if o := b.find("POST", collection); o != nil && o != op {
				if req, why := b.request(o, known(collection)); why == "" {
					b.real = true
					d.Setup = append(d.Setup, step{ID: "create", As: b.owner, Request: req, Repeat: 1, Parallel: 1,
						Captures: []capture{{Name: name, From: "/id"}}})
					b.note("The new object's id is at /id in the answer to POST %s, and its body is one the target accepts.", collection)
					item := collection + "/{" + p[1] + "}"
					if o := b.find("DELETE", item); o != nil {
						d.Teardown = append(d.Teardown, step{ID: "remove", As: b.owner, Repeat: 1, Parallel: 1,
							Request: request{Method: "DELETE", Path: known(item)}})
						b.note("The target's methods include DELETE, which the clean-up needs.")
					} else {
						b.note("Nothing deletes what the step \"create\" makes: add a teardown if the target needs one.")
					}
					continue
				}
			}
			if o := b.find("GET", collection); o != nil {
				if req, why := b.request(o, known(collection)); why == "" {
					b.real = true
					d.Setup = append(d.Setup, step{ID: "list", As: b.owner, Request: req, Repeat: 1, Parallel: 1,
						Captures: []capture{{Name: name, From: "/0/id"}}})
					b.note("GET %s answers with a list whose first item belongs to %s, with its id at /0/id (often /items/0/id or /data/0/id).", collection, b.owner)
					continue
				}
			}
		}
		b.vars = append(b.vars, variable{Name: name, Value: scalar{'s', "REPLACE-ME"}})
		b.note("The variable %s is replaced by one of %s.", name, b.owner)
	}
	return substitute(op.Path, values), ""
}

// substitute puts captures in a described path's {parameters}.
func substitute(path string, values map[string]text) text {
	var out text
	at := 0
	for _, m := range paramRe.FindAllStringSubmatchIndex(path, -1) {
		out = append(append(out, literal(path[at:m[0]])...), values[path[m[2]:m[3]]]...)
		at = m[1]
	}
	return append(out, literal(path[at:])...)
}

func (b *drafter) request(op *apispec.Operation, path text) (request, string) {
	r := request{Method: op.Method, Path: path}
	for _, p := range op.Params {
		if !p.Required || p.In == "path" {
			continue
		}
		v := b.sample(p.Schema, p.Name, 0)
		t := v.text
		if v.kind != 's' {
			t = literal(string(v.raw))
		}
		switch {
		case p.In == "query":
			r.Query = append(r.Query, param{p.Name, t})
		case !slices.Contains(requestHeaders, strings.ToLower(p.Name)):
			return r, "it needs the header " + quote(p.Name) + ", which scenarios can't send"
		default:
			r.Headers = append(r.Headers, param{strings.ToLower(p.Name), t})
		}
	}
	if op.Body == nil || slices.Contains(dast.SafeMethods, op.Method) {
		return r, ""
	}
	v := b.sample(op.Body, "", 0)
	if op.BodyType != "application/x-www-form-urlencoded" {
		r.JSON = &v
		return r, ""
	}
	r.Form = []param{}
	for _, f := range v.fields {
		t := f.value.text
		if f.value.kind != 's' {
			t = literal(f.value.raw)
		}
		r.Form = append(r.Form, param{f.name, t})
	}
	return r, ""
}

// generated is a variable shared by all fields of one kind.
func (b *drafter) generated(kind string) value {
	for _, v := range b.vars {
		if v.Generate == kind {
			return value{kind: 's', text: text{{ref: v.Name}}}
		}
	}
	v := variable{Name: b.name("new_" + kind), Generate: kind}
	b.vars = append(b.vars, v)
	return value{kind: 's', text: text{{ref: v.Name}}}
}

// sample invents a value for a schema.
func (b *drafter) sample(s *apispec.Schema, name string, depth int) value {
	str := func(t string) value { return value{kind: 's', text: literal(t)} }
	if s == nil {
		return str("test")
	}
	if s.Example != nil {
		if v, ok := jsonValue(s.Example, 0); ok {
			return v
		}
	}
	if len(s.Enum) > 0 {
		if v, ok := jsonValue(s.Enum[0], 0); ok {
			return v
		}
	}
	switch s.Type {
	case "integer", "number":
		n := "1"
		if s.Minimum != nil && *s.Minimum > 1 && *s.Minimum < 1e15 {
			n = strconv.FormatInt(int64(*s.Minimum)+1, 10)
		}
		if s.Maximum != nil && *s.Maximum < 1 {
			n = "0"
		}
		return value{kind: 'n', raw: n}
	case "boolean":
		return value{kind: 'b', raw: "true"}
	case "array":
		v := value{kind: 'l'}
		if s.Items != nil && depth < 4 {
			v.list = []value{b.sample(s.Items, name, depth+1)}
		}
		return v
	case "object", "":
		if s.Type == "" && len(s.Properties) == 0 {
			break
		}
		v := value{kind: 'm'}
		if depth >= 4 {
			return v
		}
		names := s.Required
		if len(names) == 0 {
			for n := range s.Properties {
				names = append(names, n)
			}
			slices.Sort(names)
			names = names[:min(len(names), 10)]
		}
		for _, n := range names {
			if p := s.Properties[n]; p != nil && !slices.ContainsFunc(v.fields, func(f field) bool { return f.name == n }) {
				v.fields = append(v.fields, field{n, b.sample(p, n, depth+1)})
			}
		}
		return v
	}
	switch s.Format {
	case "email":
		return b.generated("email")
	case "uuid":
		return b.generated("uuid")
	case "date":
		return str("2030-01-31")
	case "date-time":
		return str("2030-01-31T12:00:00Z")
	case "uri", "url":
		return str("https://example.com/")
	}
	if strings.Contains(strings.ToLower(name), "email") {
		return b.generated("email")
	}
	t := "test"
	if s.MaxLength != nil && *s.MaxLength >= 0 {
		t = t[:min(len(t), *s.MaxLength)]
	}
	return str(t)
}

// jsonValue turns an example into a literal body value.
func jsonValue(v any, depth int) (value, bool) {
	if depth > 6 {
		return value{}, false
	}
	switch x := v.(type) {
	case []any:
		out := value{kind: 'l'}
		for _, e := range x[:min(len(x), 20)] {
			w, ok := jsonValue(e, depth+1)
			if !ok {
				return value{}, false
			}
			out.list = append(out.list, w)
		}
		return out, true
	case map[string]any:
		out := value{kind: 'm'}
		names := make([]string, 0, len(x))
		for n := range x {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names[:min(len(names), 30)] {
			w, ok := jsonValue(x[n], depth+1)
			if !ok {
				return value{}, false
			}
			out.fields = append(out.fields, field{n, w})
		}
		return out, true
	case string:
		return value{kind: 's', text: literal(x)}, len(x) <= 500
	case float64, int, int64, json.Number:
		b, err := json.Marshal(x)
		s := string(b)
		return value{kind: 'n', raw: s, float: strings.ContainsAny(s, ".eE")}, err == nil && numberRe.MatchString(s)
	case bool:
		return value{kind: 'b', raw: strconv.FormatBool(x)}, true
	case nil:
		return value{}, true
	}
	return value{}, false
}
