package apispec

import (
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
)

// Limits of the parsed API.
const (
	maxOperations = 5000
	maxParams     = 100
	maxProperties = 500 // of one object
	maxEnum       = 50  // values kept
	maxRefHops    = 16
	// maxVisits bounds the work of expanding references: a few of them can
	// describe an exponentially large schema. Whatever a reference can make
	// Warden read again is charged for (spend), read once (enums, refs) or
	// refused by its length, or a small document costs minutes.
	maxVisits = 300_000
	maxServer = 4096 // bytes of a server's URL
)

// schemaDepths are tried in turn until the expanded API fits: a recursive or
// heavily shared schema loses its deepest levels, not the whole API.
var schemaDepths = []int{8, 5, 3, 2, 1}

// builder builds an API from a document's tree.
type builder struct {
	*problems
	root  *node
	v2    bool // Swagger 2.0
	depth int  // schema levels kept

	visits, size int
	over         bool // over budget: whatever is built now is thrown away

	refs  map[*node]*node // where each $ref leads
	enums map[enumKey]enumValues
	bases map[*node]serverBase // of each list of servers
}

type serverBase struct {
	path string
	ok   bool
}

type enumKey struct {
	list *node
	typ  string
}

type enumValues struct {
	list []any
	size int
}

func parseOpenAPI(p *problems, body []byte, limit int) *API {
	root := readTree(p, body)
	if root == nil {
		return nil
	}
	if root.kind != kindMap {
		p.node(root, "not an OpenAPI document: the top level must be an object")
		return nil
	}
	v2 := false
	version := root.get("openapi")
	if version == nil {
		version, v2 = root.get("swagger"), true
	}
	major := ""
	if version != nil {
		major, _, _ = strings.Cut(version.text, ".")
	}
	switch {
	case root.get("__schema") != nil || root.get("data").get("__schema") != nil:
		p.node(root, "this is a GraphQL introspection result; export the schema as SDL instead")
		return nil
	case version == nil:
		p.node(root, "not an API description: expected OpenAPI 3 (openapi), Swagger 2.0 (swagger) or a GraphQL schema")
		return nil
	case v2 && major != "2" || !v2 && major != "3":
		p.node(version, "unsupported version %s: use OpenAPI 3.0, 3.1 or Swagger 2.0", quote(version.text))
		return nil
	}
	externalRefs(p, root)
	if len(p.list) > 0 {
		return nil
	}
	for _, d := range schemaDepths {
		b := &builder{problems: &problems{}, root: root, v2: v2, depth: d, refs: map[*node]*node{}, enums: map[enumKey]enumValues{}, bases: map[*node]serverBase{}}
		api := b.api()
		if len(b.list) > 0 {
			p.list = b.list
			return nil
		}
		if !b.over && fits(api, limit) {
			return api
		}
	}
	p.add(0, 0, "the API is larger than %d MiB once its references are written out", limit>>20)
	return nil
}

// externalRefs refuses every reference out of the document, also those in
// parts that are otherwise ignored: Warden fetches nothing, and a person
// should know that part is missing. Vendor extensions aren't part of the API.
func externalRefs(p *problems, n *node) {
	external(p, n.get("$ref"))
	for _, k := range n.keys {
		if !strings.HasPrefix(k, "x-") {
			externalRefs(p, n.fields[k])
		}
	}
	for _, c := range n.list {
		externalRefs(p, c)
	}
}

func external(p *problems, r *node) bool {
	if r == nil || r.kind != kindString || strings.HasPrefix(r.text, "#") {
		return false
	}
	p.node(r, "external reference %s: Warden reads no other document; bundle the description into one file", quote(r.text))
	return true
}

// deref follows references within the document. It returns nil, after a
// problem, for one that leads nowhere.
func (b *builder) deref(n *node) *node {
	for hops := 0; ; hops++ {
		r := n.get("$ref")
		if r == nil || r.kind != kindString {
			return n
		}
		if external(b.problems, r) { // reached through an extension
			return nil
		}
		if hops == maxRefHops {
			b.node(r, "reference %s goes round in a circle", quote(r.text))
			return nil
		}
		to, known := b.refs[r]
		if !known {
			to = b.pointer(r.text)
			b.refs[r] = to
		}
		if to == nil {
			b.node(r, "reference %s: not found in the document", quote(r.text))
			return nil
		}
		n = to
	}
}

var unescapePointer = strings.NewReplacer("~1", "/", "~0", "~")

func (b *builder) pointer(ref string) *node {
	frag, err := url.PathUnescape(strings.TrimPrefix(ref, "#"))
	if err != nil {
		return nil
	}
	n := b.root
	for _, k := range strings.Split(frag, "/")[1:] {
		if n.kind == kindList {
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(n.list) {
				return nil
			}
			n = n.list[i]
			continue
		}
		if n = n.get(unescapePointer.Replace(k)); n == nil {
			return nil
		}
	}
	if n == b.root {
		return nil
	}
	return n
}

func (b *builder) api() *API {
	api := &API{Format: "openapi", Title: cleanTitle(b.root.get("info").get("title").str()), Operations: []Operation{}}
	base, ok := b.base(b.root, "")
	if !ok {
		return api
	}
	global := b.root.get("security")
	paths := b.root.get("paths")
	if paths == nil || paths.kind != kindMap {
		b.node(b.root, "the description has no paths")
		return api
	}
	seen := map[string]bool{}
	for _, raw := range slices.Sorted(slices.Values(paths.keys)) {
		if b.over {
			return api
		}
		if strings.HasPrefix(raw, "x-") {
			continue
		}
		item := b.deref(paths.fields[raw])
		if item == nil || item.kind != kindMap {
			continue
		}
		itemBase, ok := b.base(item, base)
		if !ok {
			continue
		}
		for _, m := range dast.ActiveMethods {
			op := item.get(strings.ToLower(m))
			if op == nil || op.kind != kindMap {
				continue
			}
			opBase, ok := b.base(op, itemBase)
			if !ok {
				continue
			}
			path, names, bad := joinPath(opBase, raw)
			if bad != "" {
				b.node(paths.fields[raw], "path %s: %s", quote(raw), bad)
				break
			}
			// Paths that differ only in their parameters' names are one endpoint.
			// OpenAPI forbids them but real descriptions have them (/cards/{id}
			// and /cards/{filter}): the first stands for both.
			key := m + " " + shape(path)
			if seen[key] {
				continue
			}
			seen[key] = true
			if len(api.Operations) == maxOperations {
				b.add(0, 0, "the API has more than %d operations", maxOperations)
				return api
			}
			api.Operations = append(api.Operations, b.operation(m, path, names, item, op, global))
			if b.over {
				return api
			}
		}
	}
	if len(api.Operations) == 0 && !b.over {
		b.node(paths, "the description has no operations")
	}
	unifyNames(api.Operations)
	slices.SortFunc(api.Operations, func(x, y Operation) int {
		if c := strings.Compare(x.Path, y.Path); c != 0 {
			return c
		}
		return strings.Compare(x.Method, y.Method)
	})
	return api
}

// base is the path part of n's first server, or of a Swagger document's
// basePath; def when it has none. The host is ignored: the target's is fixed.
func (b *builder) base(n *node, def string) (string, bool) {
	if b.v2 {
		if n != b.root {
			return def, true
		}
		at := n.get("basePath")
		return b.plainBase(at, at.str())
	}
	servers := n.get("servers")
	if servers == nil || len(servers.list) == 0 {
		return def, true
	}
	// Thousands of paths may share them.
	out, known := b.bases[servers]
	if !known {
		out.path, out.ok = b.server(servers.list[0])
		b.bases[servers] = out
	}
	return out.path, out.ok
}

func (b *builder) server(n *node) (string, bool) {
	at := n.get("url")
	raw := at.str()
	size := len(raw)
	if vars := n.get("variables"); vars != nil {
		b.spend(len(vars.keys))
		for _, k := range vars.keys {
			if size > maxServer || b.over {
				break
			}
			v := vars.fields[k].get("default")
			if v == nil || len(k) >= len(raw) {
				continue
			}
			// Measured first: a short URL can name a variable a thousand times,
			// and its default be nearly as long as the document.
			name := "{" + k + "}"
			if size += strings.Count(raw, name) * (len(v.text) - len(name)); size <= maxServer {
				raw = strings.ReplaceAll(raw, name, v.text)
			}
		}
	}
	if b.over {
		return "", false
	}
	if size > maxServer {
		b.node(at, "the server's URL %s is longer than %d bytes", quote(raw), maxServer)
		return "", false
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		_, path, _ := strings.Cut(raw[i+3:], "/")
		raw = "/" + path
	} else if strings.HasPrefix(raw, "//") {
		_, path, _ := strings.Cut(raw[2:], "/")
		raw = "/" + path
	}
	return b.plainBase(at, raw)
}

func (b *builder) plainBase(at *node, raw string) (string, bool) {
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return "", true
	}
	if raw[0] != '/' {
		raw = "/" + raw
	}
	if !dast.ValidPath(raw) || strings.ContainsAny(raw, "{}") {
		b.node(at, "the server's path %s must be written plainly: no query, no %%-escapes, no . or .. segments, no variables without a default", quote(raw))
		return "", false
	}
	return raw, true
}

var pathParam = regexp.MustCompile(`^\{([A-Za-z0-9_.-]{1,64})\}$`)

// joinPath returns a template dast.Template can match, with its parameters.
func joinPath(base, raw string) (path string, names []string, bad string) {
	if !strings.HasPrefix(raw, "/") {
		return "", nil, "must start with /"
	}
	const plainly = "must be written plainly: at most 512 characters, no query, no %-escapes, no empty, . or .. segments"
	if path = base + raw; len(path) > 512 {
		return "", nil, plainly
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		m := pathParam.FindStringSubmatch(s)
		switch {
		case m != nil:
			if slices.Contains(names, m[1]) {
				return "", nil, "uses a parameter twice"
			}
			names = append(names, m[1])
			segs[i] = "x"
		case strings.ContainsAny(s, "{}"):
			return "", nil, "a parameter must be a whole segment, named with letters, digits, _ . and - (at most 64)"
		}
	}
	if !dast.ValidPath(strings.Join(segs, "/")) || !dast.ValidPath(strings.NewReplacer("{", "", "}", "").Replace(path)) || !plain(path, 512) {
		return "", nil, plainly
	}
	return path, names, ""
}

// shape is a path template without its parameters' names.
func shape(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") {
			segs[i] = "{}"
		}
	}
	return strings.Join(segs, "/")
}

// unifyNames gives every operation on one endpoint the same template, the one
// dast.Template picks, or its coverage would be counted under another name.
func unifyNames(ops []Operation) {
	first := map[string]string{}
	for _, o := range ops {
		if p, ok := first[shape(o.Path)]; !ok || o.Path < p {
			first[shape(o.Path)] = o.Path
		}
	}
	for i := range ops {
		o := &ops[i]
		to := first[shape(o.Path)]
		if to == o.Path {
			continue
		}
		was, now := strings.Split(o.Path, "/"), strings.Split(to, "/")
		names := map[string]string{}
		for j := range was {
			if strings.HasPrefix(was[j], "{") {
				names[strings.Trim(was[j], "{}")] = strings.Trim(now[j], "{}")
			}
		}
		for j := range o.Params {
			if o.Params[j].In == "path" {
				o.Params[j].Name = names[o.Params[j].Name]
			}
		}
		o.Path = to
		sortParams(o.Params)
	}
}

func sortParams(ps []Param) {
	slices.SortFunc(ps, func(x, y Param) int {
		if c := strings.Compare(x.In, y.In); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
}

var (
	headerName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	// The scanner's HTTP client or the egress proxy sets these; a described
	// value would break the request or replace the actor's credential.
	reservedHeader = regexp.MustCompile(`(?i)^(accept|authorization|connection|content-.*|cookie|expect|host|keep-alive|proxy-.*|te|trailer|transfer-encoding|upgrade|x-warden-.*|x-forwarded-.*|forwarded)$`)
)

func (b *builder) operation(method, path string, names []string, item, op, global *node) Operation {
	o := Operation{Method: method, Path: path, Params: []Param{}}
	sec := op.get("security")
	if sec == nil {
		sec = global
	}
	o.Secured = b.secured(sec)

	var form *Schema
	seen := map[[2]string]bool{}
	for _, level := range []*node{op, item} { // the operation's own win
		list := level.get("parameters")
		if list == nil {
			continue
		}
		if b.spend(len(list.list)); b.over {
			return o
		}
		for _, ref := range list.list {
			pn := b.deref(ref)
			if pn == nil {
				continue
			}
			in, name := pn.get("in").str(), pn.get("name").str()
			if !slices.Contains(paramPlaces, in) { // cookie: the proxy owns them
				continue
			}
			if len(name) > maxName {
				b.node(pn, "parameter %s: the name must be 1 to %d printable characters", quote(name), maxName)
				continue
			}
			if seen[[2]string{in, name}] {
				continue
			}
			seen[[2]string{in, name}] = true
			if len(seen) > maxParams {
				b.node(ref, "%s %s has more than %d parameters", method, quote(path), maxParams)
				return o
			}
			switch in {
			case "path":
				if !slices.Contains(names, name) {
					continue
				}
			case "header":
				if reservedHeader.MatchString(name) {
					continue
				}
				if !headerName.MatchString(name) {
					b.node(pn, "header parameter %s is not a valid header name", quote(name))
					continue
				}
			case "body":
				if b.v2 {
					o.Body, o.BodyType = b.schema(pn.get("schema"), "", nil, 0), jsonType
				}
				continue
			}
			if !plain(name, maxName) {
				b.node(pn, "parameter %s: the name must be 1 to %d printable characters", quote(name), maxName)
				continue
			}
			s, hint := pn.get("schema"), b.example(pn)
			if c := pn.get("content"); s == nil && c != nil && len(c.keys) > 0 {
				b.spend(len(c.keys))
				s = c.fields[slices.Min(c.keys)].get("schema")
			}
			if b.v2 {
				s = pn
			}
			sch := b.schema(s, name, hint, 0)
			required := in == "path" || pn.get("required").isTrue()
			if in == "formData" {
				if form == nil {
					form = &Schema{Type: "object", Properties: map[string]*Schema{}}
				}
				form.Properties[name] = sch
				if required {
					form.Required = append(form.Required, name)
				}
				continue
			}
			o.Params = append(o.Params, Param{Name: name, In: in, Required: required, Schema: sch})
		}
	}
	for _, name := range names {
		if !slices.ContainsFunc(o.Params, func(p Param) bool { return p.In == "path" && p.Name == name }) {
			o.Params = append(o.Params, Param{Name: name, In: "path", Required: true, Schema: &Schema{Type: "string"}})
		}
	}
	sortParams(o.Params)
	if form != nil && b.consumesForm(op) {
		slices.Sort(form.Required)
		o.Body, o.BodyType = form, formType
	}
	if !b.v2 {
		b.requestBody(&o, op)
	}
	if method == "GET" || method == "HEAD" || method == "OPTIONS" {
		o.Body, o.BodyType = nil, ""
	}
	return o
}

const (
	jsonType = "application/json"
	formType = "application/x-www-form-urlencoded"
)

// paramPlaces are where a parameter Warden sends can be.
var paramPlaces = []string{"path", "header", "query", "formData", "body"}

// consumesForm: a Swagger form that must be multipart isn't one Warden sends.
func (b *builder) consumesForm(op *node) bool {
	c := op.get("consumes")
	if c == nil {
		c = b.root.get("consumes")
	}
	if c != nil {
		b.spend(len(c.list))
	}
	return c == nil || len(c.list) == 0 || slices.ContainsFunc(c.list, func(n *node) bool { return mediaType(n.str()) == formType })
}

func mediaType(s string) string {
	if len(s) > 256 {
		return ""
	}
	s, _, _ = strings.Cut(strings.ToLower(s), ";")
	s = strings.TrimSpace(s)
	if s == "*/*" || strings.HasPrefix(s, "application/") && strings.HasSuffix(s, "+json") {
		return jsonType
	}
	return s
}

func (b *builder) requestBody(o *Operation, op *node) {
	rb := op.get("requestBody")
	if rb == nil {
		return
	}
	if rb = b.deref(rb); rb == nil {
		return
	}
	content := rb.get("content")
	if content == nil || content.kind != kindMap {
		return
	}
	b.spend(len(content.keys))
	for _, want := range []string{jsonType, formType} {
		for _, k := range slices.Sorted(slices.Values(content.keys)) {
			if mediaType(k) != want {
				continue
			}
			m := content.fields[k]
			o.Body, o.BodyType = b.schema(m.get("schema"), "", b.example(m), 0), want
			return
		}
	}
}

// secured: some requirement, and none that is empty (anonymous access).
func (b *builder) secured(sec *node) bool {
	if sec == nil || len(sec.list) == 0 {
		return false
	}
	b.spend(len(sec.list))
	return !slices.ContainsFunc(sec.list, func(n *node) bool { return len(n.keys) == 0 })
}

// example is the example of a parameter or media type: example, or the
// value of the first of examples.
func (b *builder) example(n *node) *node {
	if n == nil {
		return nil
	}
	if e := n.get("example"); e != nil {
		return e
	}
	if es := n.get("examples"); es != nil {
		if len(es.list) > 0 {
			return es.list[0]
		}
		if len(es.keys) > 0 {
			b.spend(len(es.keys))
			return es.fields[slices.Min(es.keys)].get("value")
		}
	}
	return nil
}

// view is a schema with its allOf, oneOf and anyOf folded in.
type view struct {
	typ, format         string
	enum, example       *node
	min, max, maxLength *node
	items               *node
	names               []string
	props               map[string]*node
	required            map[string]bool
}

func setIf(dst **node, v *node) {
	if *dst == nil {
		*dst = v
	}
}

func (b *builder) fold(v *view, n *node, seen map[*node]bool) {
	if n = b.deref(n); n == nil || n.kind != kindMap || seen[n] || b.over {
		return
	}
	seen[n] = true
	b.spend(1 + len(n.keys))
	if v.typ == "" {
		v.typ = b.typeOf(n)
	}
	if f := n.get("format").str(); v.format == "" && formatName.MatchString(f) {
		v.format = f
	}
	enum := n.get("enum")
	if enum == nil && n.get("const") != nil {
		enum = &node{kind: kindList, list: []*node{n.get("const")}}
	}
	setIf(&v.enum, enum)
	setIf(&v.example, b.example(n))
	setIf(&v.example, n.get("default"))
	setIf(&v.min, n.get("minimum"))
	setIf(&v.max, n.get("maximum"))
	setIf(&v.min, n.get("exclusiveMinimum"))
	setIf(&v.max, n.get("exclusiveMaximum"))
	setIf(&v.maxLength, n.get("maxLength"))
	setIf(&v.items, n.get("items"))
	if ps := n.get("properties"); ps != nil {
		b.spend(len(ps.keys))
		for _, k := range ps.keys {
			if len(k) > maxName { // dropped by properties anyway
				continue
			}
			if _, dup := v.props[k]; !dup {
				if v.props == nil {
					v.props = map[string]*node{}
				}
				v.props[k] = ps.fields[k]
				v.names = append(v.names, k)
			}
		}
	}
	if r := n.get("required"); r != nil {
		b.spend(len(r.list))
		for _, x := range r.list {
			if v.required == nil {
				v.required = map[string]bool{}
			}
			if k := x.str(); len(k) <= maxName {
				v.required[k] = true
			}
		}
	}
	if all := n.get("allOf"); all != nil {
		b.spend(len(all.list))
		for _, c := range all.list {
			b.fold(v, c, seen)
		}
	}
	// One alternative is enough to build a request the server accepts.
	for _, k := range []string{"oneOf", "anyOf"} {
		if alt := n.get(k); alt != nil {
			b.spend(len(alt.list))
			for _, c := range alt.list {
				if t := c.get("type"); t != nil && (t.kind == kindNull || t.text == "null") {
					continue
				}
				b.fold(v, c, seen)
				break
			}
		}
	}
}

var (
	schemaTypes = []string{"string", "number", "integer", "boolean", "object", "array"}
	formatName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
)

func (b *builder) typeOf(n *node) string {
	t := n.get("type")
	if t != nil && t.kind == kindList { // 3.1: [string, "null"]
		b.spend(len(t.list))
		for _, x := range t.list {
			if slices.Contains(schemaTypes, x.str()) {
				return x.text
			}
		}
	}
	if slices.Contains(schemaTypes, t.str()) {
		return t.text
	}
	switch {
	case n.get("properties") != nil:
		return "object"
	case n.get("items") != nil:
		return "array"
	}
	return ""
}

// spend counts work and stored bytes against the budget.
func (b *builder) spend(visits int) {
	if b.visits += visits; b.visits > maxVisits || b.size > MaxStored {
		b.over = true
	}
}

// schema renders one schema at depth. name is the parameter or property it
// describes, hint an example given further up.
func (b *builder) schema(n *node, name string, hint *node, depth int) *Schema {
	var v view
	b.fold(&v, n, map[*node]bool{})
	s := &Schema{Type: v.typ}
	if b.over {
		return s
	}
	if hint == nil {
		hint = v.example
	}
	if s.Type == "" {
		s.Type = "string"
		if v.enum != nil && len(v.enum.list) > 0 {
			s.Type = v.enum.list[0].scalarType()
		} else if hint != nil {
			s.Type = hint.scalarType()
		} else if depth == 0 && name == "" { // a body nobody described
			s.Type = "object"
		}
	}
	b.size += 40 + len(name) + len(v.format)
	switch s.Type {
	case "object":
		s.Format = ""
		if depth < b.depth {
			b.properties(s, v, name, hint, depth)
		}
		return s
	case "array":
		s.Items = &Schema{Type: "string"}
		if depth >= b.depth {
			var iv view
			if b.fold(&iv, v.items, map[*node]bool{}); iv.typ == "object" {
				s.Items.Type = "object"
			}
			return s
		}
		if v.items != nil {
			var h *node
			if hint != nil && len(hint.list) > 0 {
				h = hint.list[0]
			}
			s.Items = b.schema(v.items, name, h, depth+1)
		}
		return s
	case "string":
		if l := v.maxLength; l != nil && l.kind == kindNumber && l.num >= 0 && l.num <= 1<<30 {
			i := int(l.num)
			s.MaxLength = &i
		}
	case "integer", "number":
		s.Minimum, s.Maximum = bound(v.min), bound(v.max)
	}
	s.Format = v.format
	if v.enum != nil {
		e := b.enum(v.enum, s.Type)
		b.size += e.size
		s.Enum = e.list
	}
	if x := hint.value(s.Type); x != nil && !secretNames.MatchString(name) && (s.Enum == nil || slices.Contains(s.Enum, x)) {
		b.size += len(hint.text) + 12
		s.Example = x
	}
	return s
}

// enum is the values of an enum worth keeping. One may be long and referenced
// thousands of times, so it is read once.
func (b *builder) enum(list *node, typ string) enumValues {
	key := enumKey{list, typ}
	out, known := b.enums[key]
	if known {
		return out
	}
	for _, e := range list.list {
		x := e.value(typ)
		if x == nil || slices.Contains(out.list, x) {
			continue
		}
		if len(out.list) == maxEnum {
			break
		}
		out.size += len(e.text) + 4
		out.list = append(out.list, x)
	}
	b.enums[key] = out
	return out
}

func (b *builder) properties(s *Schema, v view, name string, hint *node, depth int) {
	if len(v.names) > maxProperties {
		b.node(v.props[v.names[maxProperties]], "an object has more than %d properties", maxProperties)
		return
	}
	for _, k := range v.names {
		p := v.props[k]
		// readOnly: the server refuses or ignores it in a request.
		if !plain(k, maxName) || p.get("readOnly").isTrue() {
			continue
		}
		if s.Properties == nil {
			s.Properties = map[string]*Schema{}
		}
		s.Properties[k] = b.schema(p, k, hint.get(k), depth+1)
		if b.over {
			return
		}
		if v.required[k] {
			s.Required = append(s.Required, k)
			b.size += len(k) + 3
		}
	}
	slices.Sort(s.Required)
}

func bound(n *node) *float64 {
	if n == nil || n.kind != kindNumber || !number(n.num) {
		return nil
	}
	f := n.num + 0 // no negative zero
	return &f
}

func (n *node) scalarType() string {
	switch n.kind {
	case kindMap:
		return "object"
	case kindList:
		return "array"
	case kindNumber:
		if n.num == math.Trunc(n.num) {
			return "integer"
		}
		return "number"
	case kindBool:
		return "boolean"
	}
	return "string"
}

// value is a scalar as typ, nil when it isn't one worth keeping: values that
// look like a credential are dropped here, whatever they belong to.
func (n *node) value(typ string) any {
	if n == nil {
		return nil
	}
	switch typ {
	case "string":
		// Unquoted YAML such as 2024 or true is still meant as a string here.
		if n.kind != kindMap && n.kind != kindList && n.kind != kindNull && plain(n.text, maxValue) && !secretValue(n.text) {
			return n.text
		}
	case "integer", "number":
		if n.kind == kindNumber && number(n.num) && (typ == "number" || n.num == math.Trunc(n.num)) {
			return n.num + 0
		}
	case "boolean":
		if n.kind == kindBool {
			return n.text == "true"
		}
	}
	return nil
}
