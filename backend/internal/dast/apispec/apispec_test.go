package apispec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const shop = `openapi: 3.1.0
info:
  title: Shop API https://evil.example/ (v2)
  description: ignored
servers:
  - url: https://{region}.shop.example/{base}/
    variables:
      region: { default: eu }
      base: { default: v1 }
security: [{ bearer: [] }]
paths:
  /users/{id}:
    parameters:
      - { name: id, in: path, required: true, schema: { type: integer, minimum: 1, example: 7 } }
      - { name: session, in: cookie, schema: { type: string } }
      - { name: Authorization, in: header, schema: { type: string } }
      - { name: X-Trace, in: header, schema: { type: string, maxLength: 20 } }
    get:
      parameters:
        - { name: "filter[name]", in: query, schema: { type: [string, "null"], enum: [new, old, null, "https://evil.example"] } }
      responses: { 200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/User" } } } } }
    trace: { responses: {} }
  /users/{user}:
    put:
      security: [{ bearer: [] }, {}]
      requestBody: { $ref: "#/components/requestBodies/User" }
  /login:
    post:
      security: []
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              required: [password, user, ghost]
              properties:
                user: { type: string, example: alice }
                password: { type: string, default: hunter2 }
                remember: { type: boolean, example: true }
components:
  requestBodies:
    User:
      content:
        application/vnd.shop+json:
          example: { name: Ann, tags: [a, b] }
          schema: { $ref: "#/components/schemas/User" }
  schemas:
    Base:
      type: object
      required: [name]
      properties:
        id: { type: integer, readOnly: true }
        name: { type: string }
    User:
      allOf:
        - $ref: "#/components/schemas/Base"
        - type: object
          properties:
            tags: { type: array, items: { type: string } }
            friend: { $ref: "#/components/schemas/User" }
            level: { oneOf: [{ type: "null" }, { type: integer, exclusiveMinimum: 2 }] }
`

func mustParse(t *testing.T, body string) *API {
	t.Helper()
	api, ps := Parse([]byte(body))
	if len(ps) > 0 || api == nil {
		t.Fatalf("problems: %+v", ps)
	}
	return api
}

func find(t *testing.T, a *API, method, path string) Operation {
	t.Helper()
	for _, o := range a.Operations {
		if o.Method == method && o.Path == path {
			return o
		}
	}
	t.Fatalf("no %s %s in %v", method, path, a.Templates())
	return Operation{}
}

// checkAPI holds what every accepted description must satisfy.
func checkAPI(t *testing.T, a *API) {
	t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var back API
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(&back, a) {
		t.Fatalf("the JSON round trip changed the API (%v):\n%s\n%+v\n%+v", err, b, a, back)
	}
	if len(b) > MaxStored {
		t.Fatalf("stored %d bytes", len(b))
	}
	const origin = "https://target.test:8443"
	doc, err := a.OpenAPI(origin)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc) > MaxStored || strings.Contains(string(doc), "$ref") {
		t.Fatalf("rendered %d bytes: %.500s", len(doc), doc)
	}
	if rest := strings.Replace(string(doc), `"servers":[{"url":"`+origin+`"}]`, "", 1); strings.Contains(rest, "//") || strings.Contains(rest, `\/`) {
		t.Fatalf("another host in %s", rest)
	}
	if strings.Contains(a.SDL, "//") || strings.ContainsAny(a.SDL, `"@$`) {
		t.Fatalf("SDL: %s", a.SDL)
	}
	src := doc
	if a.Format == "graphql" {
		src = []byte(a.SDL)
	}
	again, ps := parse(src, MaxStored)
	if len(ps) > 0 || !reflect.DeepEqual(again, a) {
		t.Fatalf("the rendered document reads differently: %+v\n%s\n%+v\n%+v", ps, src, a, again)
	}
	if len(a.Operations) == 0 || len(a.Operations) > maxOperations {
		t.Fatal(len(a.Operations))
	}
	for i, o := range a.Operations {
		concrete := strings.Split(o.Path, "/")
		for i, s := range concrete {
			if strings.HasPrefix(s, "{") {
				concrete[i] = "x"
			}
		}
		if p := strings.Join(concrete, "/"); !dast.ValidPath(p) || dast.Template(p, []string{o.Path}) != o.Path {
			t.Fatalf("path %q", o.Path)
		}
		if i > 0 && a.Operations[i-1].Path > o.Path {
			t.Fatal("not sorted")
		}
	}
}

func TestParse(t *testing.T) {
	a := mustParse(t, shop)
	checkAPI(t, a)
	if a.Title != "Shop API (v2)" || len(a.Operations) != 3 {
		t.Fatalf("%q %v", a.Title, a.Templates())
	}
	get := find(t, a, "GET", "/v1/users/{id}")
	if !get.Secured || get.Body != nil || len(get.Params) != 3 {
		t.Fatalf("%+v", get)
	}
	if p := get.Params[1]; p.In != "path" || p.Schema.Type != "integer" || p.Schema.Example != 7.0 || *p.Schema.Minimum != 1 || !p.Required {
		t.Fatalf("%+v %+v", p, p.Schema)
	}
	if p := get.Params[2]; p.Name != "filter[name]" || !reflect.DeepEqual(p.Schema.Enum, []any{"new", "old"}) {
		t.Fatalf("%+v %+v", p, p.Schema)
	}
	// PUT /users/{user} is the same endpoint: one name for both.
	put := find(t, a, "PUT", "/v1/users/{id}")
	if put.Secured || put.BodyType != "application/json" || len(put.Params) != 1 || put.Params[0].Name != "id" {
		t.Fatalf("%+v", put)
	}
	b := put.Body
	if b.Properties["id"] != nil || !reflect.DeepEqual(b.Required, []string{"name"}) || b.Properties["name"].Example != "Ann" ||
		b.Properties["tags"].Items.Example != "a" || b.Properties["level"].Type != "integer" || b.Properties["friend"].Properties["friend"] == nil {
		t.Fatalf("%+v", b)
	}
	login := find(t, a, "POST", "/v1/login")
	f := login.Body.Properties
	if login.Secured || login.BodyType != formType || f["password"].Example != nil || f["user"].Example != "alice" || f["remember"].Example != true ||
		!reflect.DeepEqual(login.Body.Required, []string{"password", "user"}) {
		t.Fatalf("%+v %+v", login, login.Body)
	}
	// JSON input gives the same API as YAML.
	doc, _ := a.OpenAPI("http://localhost:8080/")
	if j := mustParse(t, string(doc)); !reflect.DeepEqual(j, a) {
		t.Fatal("JSON differs")
	}
	if _, err := a.OpenAPI("https://u:p@host/x"); err == nil {
		t.Fatal("bad origin accepted")
	}
}

func TestSwagger2(t *testing.T) {
	a := mustParse(t, `{"swagger":"2.0","host":"evil.example","basePath":"/api","schemes":["http"],
"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"X-Key"}},
"parameters":{"q":{"name":"q","in":"query","type":"string","default":"shoes"}},
"definitions":{"O":{"type":"object","properties":{"qty":{"type":"integer","maximum":9}}}},
"paths":{"/orders":{"post":{"security":[{"k":[]}],"parameters":[{"in":"body","name":"b","schema":{"$ref":"#/definitions/O"}}]},
 "get":{"parameters":[{"$ref":"#/parameters/q"},{"name":"ids","in":"query","type":"array","items":{"type":"integer"}}]}},
"/form":{"post":{"consumes":["application/x-www-form-urlencoded"],"parameters":[{"in":"formData","name":"a","type":"string","required":true}]}},
"/file":{"post":{"consumes":["multipart/form-data"],"parameters":[{"in":"formData","name":"f","type":"file"}]}}}}`)
	checkAPI(t, a)
	o := find(t, a, "POST", "/api/orders")
	if !o.Secured || *o.Body.Properties["qty"].Maximum != 9 || o.BodyType != jsonType {
		t.Fatalf("%+v", o)
	}
	g := find(t, a, "GET", "/api/orders")
	if g.Secured || g.Params[1].Schema.Example != "shoes" || g.Params[0].Schema.Items.Type != "integer" {
		t.Fatalf("%+v", g)
	}
	if f := find(t, a, "POST", "/api/form"); f.BodyType != formType || f.Body.Required[0] != "a" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, a, "POST", "/api/file"); f.Body != nil {
		t.Fatalf("%+v", f)
	}
}

func openapi(paths string) string {
	return `{"openapi":"3.0.0","info":{"title":"t"},"paths":` + paths + `}`
}

func TestRefused(t *testing.T) {
	op := `{"get":{}}`
	for name, c := range map[string]struct {
		body, want string
		line       int
	}{
		"empty":              {" \n", "empty", 0},
		"utf8":               {"openapi: \xff", "UTF-8", 0},
		"too large":          {strings.Repeat("a", MaxBody+1), "larger", 0},
		"not a description":  {"hello: world", "not an API description", 1},
		"not a mapping":      {"[1]", "must be an object", 1},
		"openapi 4":          {`{"openapi":"4.0"}`, "unsupported version", 1},
		"swagger 1":          {`swagger: "1.2"`, "unsupported version", 1},
		"introspection":      {`{"data":{"__schema":{}}}`, "SDL", 1},
		"syntax":             {"{\n\"a\": 1,\n]", "invalid JSON", 3},
		"cut short":          {`{"openapi": "3.0.0"`, "ends early", 1},
		"trailing":           {"{}\n{}", "after the end", 2},
		"yaml syntax":        {"openapi: 3.0.0\npaths:\n  a: [", "invalid YAML", 3},
		"two documents":      {"a: 1\n---\nb: 2", "single YAML", 2},
		"alias bomb":         {"a: &a [x]\nb: [*a, *a]", "aliases", 1},
		"merge key":          {"openapi: 3.0.0\n<<: {a: 1}", "keys must be", 2},
		"tag":                {"openapi: !!binary aGk=", "tags", 1},
		"custom tag":         {"openapi: !x a", "tags", 1},
		"duplicate key":      {"{\"openapi\":\"3.0.0\",\n\"paths\":{},\"paths\":{}}", "duplicate key", 2},
		"duplicate yaml key": {"openapi: 3.0.0\npaths: {}\npaths: {}", "duplicate key", 3},
		"deep":               {strings.Repeat(`{"a":`, 200) + "1" + strings.Repeat("}", 200), "nested", 1},
		"deep yaml":          {"a: " + strings.Repeat("[", 200) + strings.Repeat("]", 200), "nested", 1},
		"many values":        {`{"a":[` + strings.Repeat("0,", maxNodes) + `0]}`, "values", 0},
		"no paths":           {`{"openapi":"3.0.0"}`, "no paths", 1},
		"no operations":      {openapi(`{"/a":{}}`), "no operations", 1},
		"http ref":           {"openapi: 3.0.0\npaths:\n  /a:\n    $ref: http://169.254.169.254/x", "external reference", 4},
		"file ref":           {"openapi: 3.0.0\npaths:\n  /a:\n    get:\n      x: { $ref: ../../etc/passwd }", "external reference", 5},
		"file url ref":       {openapi(`{"/a":{"get":{"responses":{"200":{"$ref":"file:///etc/passwd"}}}}}`), "external reference", 1},
		"other document ref": {openapi(`{"/a":{"$ref":"other.yaml#/a"}}`), "external reference", 1},
		"missing ref":        {openapi(`{"/a":{"$ref":"#/nope"}}`), "not found", 1},
		"ref to itself":      {openapi(`{"/a":{"$ref":"#/paths/~1a"}}`), "circle", 1},
		"query in path":      {openapi(`{"/a?b=c":` + op + `}`), "plainly", 1},
		"escape in path":     {openapi(`{"/%2e%2e/a":` + op + `}`), "plainly", 1},
		"dots in path":       {openapi(`{"/../a":` + op + `}`), "plainly", 1},
		"dots in name":       {openapi(`{"/a/{..}":` + op + `}`), "plainly", 1},
		"host in path":       {openapi(`{"//evil.example/a":` + op + `}`), "plainly", 1},
		"partial segment":    {openapi(`{"/a/{id}.json":` + op + `}`), "whole segment", 1},
		"relative path":      {openapi(`{"a":` + op + `}`), "start with /", 1},
		"same param twice":   {openapi(`{"/{a}/{a}":` + op + `}`), "twice", 1},
		"ref in extension":   {openapi(`{"/a":{"$ref":"#/paths/x-a"},"x-a":{"$ref":"https://evil.example/a"}}`), "external reference", 1},
		"bad base":           {`{"openapi":"3.0.0","servers":[{"url":"https://a.example/%2e%2e/x"}],"paths":{"/a":` + op + `}}`, "server's path", 1},
		"base variable":      {`{"openapi":"3.0.0","servers":[{"url":"/{v}"}],"paths":{"/a":` + op + `}}`, "server's path", 1},
		"param name":         {openapi(`{"/a":{"get":{"parameters":[{"in":"query","name":"a\u0000b"}]}}}`), "printable", 1},
		"header injection":   {openapi(`{"/a":{"get":{"parameters":[{"in":"header","name":"X: y\r\nHost"}]}}}`), "header name", 1},
	} {
		t.Run(name, func(t *testing.T) {
			a, ps := Parse([]byte(c.body))
			if a != nil || len(ps) == 0 || !strings.Contains(ps[0].Message, c.want) || ps[0].Line != c.line {
				t.Fatalf("%v %+v", a, ps)
			}
		})
	}
}

func TestTolerated(t *testing.T) {
	a := mustParse(t, openapi(`{"/c/{id}":{"get":{}},"/c/{filter}":{"get":{},"put":{}},"/d":{"get":{"x-policy":{"$ref":"../policies.yaml"}}}}`))
	checkAPI(t, a)
	if got := strings.Join(a.Templates(), " "); got != "/c/{filter} /c/{filter} /d" {
		t.Fatal(got)
	}
}

func TestCaps(t *testing.T) {
	var b strings.Builder
	for i := range maxOperations + 1 {
		fmt.Fprintf(&b, `"/%d":{"get":{}},`, i)
	}
	all := b.String()
	if _, ps := Parse([]byte(openapi("{" + strings.TrimSuffix(all, ",") + "}"))); len(ps) != 1 || !strings.Contains(ps[0].Message, "operations") {
		t.Fatalf("%+v", ps)
	}
	a := mustParse(t, openapi("{"+strings.TrimSuffix(all[strings.Index(all, ",")+1:], ",")+"}"))
	if len(a.Operations) != maxOperations {
		t.Fatal(len(a.Operations))
	}
	b.Reset()
	for i := range maxParams + 1 {
		fmt.Fprintf(&b, `{"in":"query","name":"p%d"},`, i)
	}
	if _, ps := Parse([]byte(openapi(`{"/a":{"get":{"parameters":[` + strings.TrimSuffix(b.String(), ",") + `]}}}`))); len(ps) != 1 || !strings.Contains(ps[0].Message, "parameters") {
		t.Fatalf("%+v", ps)
	}
	b.Reset()
	for i := range maxProperties + 1 {
		fmt.Fprintf(&b, `"p%d":{},`, i)
	}
	if _, ps := Parse([]byte(openapi(`{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{` + strings.TrimSuffix(b.String(), ",") + `}}}}}}}}`))); len(ps) != 1 || !strings.Contains(ps[0].Message, "properties") {
		t.Fatalf("%+v", ps)
	}
	b.Reset()
	for i := range 50_000 {
		fmt.Fprintf(&b, `"v%d",`, i)
	}
	a = mustParse(t, openapi(`{"/a":{"get":{"parameters":[{"in":"query","name":"q","schema":{"enum":[`+strings.TrimSuffix(b.String(), ",")+`]}}]}}}`))
	if n := len(a.Operations[0].Params[0].Schema.Enum); n != maxEnum {
		t.Fatal(n)
	}
	// Problems don't grow with the document either.
	if _, ps := Parse([]byte(openapi(`{"/a":[` + strings.Repeat(`{"$ref":"x"},`, 1000) + `1]}`))); len(ps) != maxProblems {
		t.Fatal(len(ps))
	}
}

// Shared references describe exponentially large schemas in a few lines, and
// every one of these must be answered quickly.
func TestReferenceBombs(t *testing.T) {
	var defs strings.Builder
	const n = 60
	for i := range n {
		fmt.Fprintf(&defs, `"S%d":{"type":"object","properties":{`, i)
		for j := range 10 {
			if j > 0 {
				defs.WriteByte(',')
			}
			fmt.Fprintf(&defs, `"p%d":{"$ref":"#/components/schemas/S%d"}`, j, (i+1)%n)
		}
		defs.WriteString("}},")
	}
	var all strings.Builder // each allOf names every other
	for i := range n {
		fmt.Fprintf(&all, `"A%d":{"allOf":[`, i)
		for j := range n {
			if j > 0 {
				all.WriteByte(',')
			}
			fmt.Fprintf(&all, `{"$ref":"#/components/schemas/A%d"}`, j)
		}
		all.WriteString("]},")
	}
	body := func(ref string) string {
		return `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/` + ref + `"}}}}}}},"components":{"schemas":{` +
			defs.String() + all.String() + `"Self":{"allOf":[{"$ref":"#/components/schemas/Self"}],"properties":{"self":{"$ref":"#/components/schemas/Self"}}},"L":{"type":"array","items":{"$ref":"#/components/schemas/L"}}}}}`
	}
	for _, ref := range []string{"S0", "A0", "Self", "L"} {
		start := time.Now()
		a := mustParse(t, body(ref))
		checkAPI(t, a)
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %s", ref, d)
		}
	}
	// Many operations sharing one wide body: too large at any depth.
	var props, ops strings.Builder
	for i := range 400 {
		fmt.Fprintf(&props, `"property_number_%d":{"type":"string"},`, i)
	}
	for i := range 4000 {
		fmt.Fprintf(&ops, `"/%d":{"post":{"requestBody":{"$ref":"#/components/requestBodies/B"}}},`, i)
	}
	_, ps := Parse([]byte(`{"openapi":"3.0.0","paths":{` + strings.TrimSuffix(ops.String(), ",") + `},"components":{"requestBodies":{"B":{"content":{"application/json":{"schema":{"type":"object","properties":{` + strings.TrimSuffix(props.String(), ",") + `}}}}}}}}`))
	if len(ps) != 1 || !strings.Contains(ps[0].Message, "larger than") {
		t.Fatalf("%+v", ps)
	}
}

// A long part of the document, read again by thousands of references to it,
// must not cost its length each time: it kept a core of the API busy for minutes.
func TestSharedPartsAreReadOnce(t *testing.T) {
	const big = 600_000
	join := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(f(i))
		}
		return b.String()
	}
	same := func(n int, s string) string { return join(n, func(int) string { return s }) }
	paths := func(n int, item string) string {
		return "{" + join(n, func(i int) string { return fmt.Sprintf(`"/%d":%s`, i, item) }) + "}"
	}
	doc := func(paths, rest string) string {
		return `{"openapi":"3.0.0","info":{"title":"t"},"paths":` + paths + `,` + rest + `}`
	}
	// props is a body of n properties, all of the schema #/x.
	props := func(n int, x string) string {
		return doc(`{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/0"}}}}}}}`,
			`"components":{`+join((n+399)/400, func(i int) string {
				return fmt.Sprintf(`"%d":{"properties":{"next":{"$ref":"#/components/%d"},%s}}`, i, i+1, join(400, func(j int) string { return fmt.Sprintf(`"p%d":{"$ref":"#/x"}`, j) }))
			})+fmt.Sprintf(`,"%d":{}},"x":`, (n+399)/400)+x)
	}
	long := strings.Repeat("a", big)
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{
		"equal enum values":    {props(2000, `{"type":"string","enum":[`+same(150_000, `"a"`)+`]}`), true},
		"useless enum values":  {props(2000, `{"type":"string","enum":[`+same(150_000, `{}`)+`]}`), true},
		"long reference":       {doc(`{"/a":{"get":{"parameters":[`+same(99, `{"$ref":"#/x"}`)+`]}}}`, `"x":{"$ref":"#/`+long[:400_000]+`"},"`+long[:400_000]+`":{"in":"query","name":"q"}`), true},
		"types":                {props(2000, `{"type":[`+same(150_000, `"x"`)+`]}`), false},
		"null alternatives":    {props(2000, `{"oneOf":[`+same(40_000, `{"type":"null"}`)+`]}`), false},
		"allOf of nothing":     {props(2000, `{"allOf":[`+same(150_000, `0`)+`]}`), false},
		"examples":             {props(2000, `{"examples":{`+join(50_000, func(i int) string { return fmt.Sprintf(`"%d":0`, i) })+`}}`), false},
		"required":             {props(2000, `{"required":["`+long+`"]}`), true},
		"long property":        {props(2000, `{"properties":{"`+long+`":{}}}`), true},
		"equal parameters":     {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"get":{},"parameters":[`+same(20_000, `{"in":"query","name":"q"}`)+`]}`), false},
		"long parameter name":  {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"get":{},"parameters":[{"in":"header","name":"content-`+long+`"}]}`), false},
		"long parameter place": {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"get":{},"parameters":[{"in":"`+long+`","name":"q"}]}`), true},
		"security":             {doc(paths(3000, `{"get":{}}`), `"security":[`+same(70_000, `{"a":0}`)+`]`), false},
		"media types":          {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"post":{"requestBody":{"content":{`+join(50_000, func(i int) string { return fmt.Sprintf(`"%d":0`, i) })+`}}}}`), false},
		"long media type":      {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"post":{"requestBody":{"content":{"`+long+`":0}}}}`), true},
		"server variables":     {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"get":{},"servers":[{"url":"/v","variables":{`+join(30_000, func(i int) string { return fmt.Sprintf(`"%d":{"default":""}`, i) })+`}}]}`), true},
		"long server default":  {doc(paths(1000, `{"$ref":"#/x"}`), `"x":{"get":{},"servers":[{"url":"`+strings.Repeat("{a}", 1365)+`","variables":{"a":{"default":"`+long+`"}}}]}`), false},
		"server defaults":      {doc(paths(1000, `{"get":{},"servers":[{"url":"`+strings.Repeat("{a}", 150)+`","variables":{"a":{"default":"`+strings.Repeat("a", 100)+`"}}}]}`), `"x":0`), false},
		"long server":          {doc(paths(3000, `{"$ref":"#/x"}`), `"x":{"get":{},"servers":[{"url":"`+long+`"}]}`), false},
		"many path parameters": {openapi(`{"` + strings.ReplaceAll(join(80_000, func(i int) string { return fmt.Sprintf(`/{%d}`, i) }), ",", "") + `":{"get":{}}}`), false},
	} {
		if len(c.body) > MaxBody {
			t.Errorf("%s: %d bytes are refused by their size", name, len(c.body))
			continue
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		a, ps := Parse([]byte(c.body))
		runtime.ReadMemStats(&after)
		// Of all that was allocated, so also of what was in use at once.
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 512 {
			t.Errorf("%s allocated %d MB", name, mb)
		}
		if (a != nil) != c.ok {
			t.Errorf("%s: %.300v", name, ps)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("%s took %s", name, d)
		} else {
			t.Logf("%s: %d bytes, %s", name, len(c.body), d)
		}
	}
	// An ordinary enum used all over a large API is no attack.
	a := mustParse(t, props(6000, `{"type":"string","enum":[`+join(250, func(i int) string { return fmt.Sprintf(`"C%d"`, i) })+`]}`))
	if e := a.Operations[0].Body.Properties["p7"]; len(e.Enum) != maxEnum {
		t.Fatalf("%+v", e)
	}
}

func TestSecretExamplesAreDropped(t *testing.T) {
	// Built here: nothing in the repository looks like a credential.
	jwt := "ey" + "Jhb" + strings.Repeat("Aa1", 10)
	random := strings.Repeat("q7", 16)
	for _, v := range []string{jwt, random, "AK" + "IA" + strings.Repeat("Q", 16), "Bearer abc", "gh" + "p_" + "x", "-----BE" + "GIN KEY-----"} {
		a := mustParse(t, openapi(fmt.Sprintf(`{"/a":{"get":{"parameters":[{"in":"query","name":"q","example":%q,"schema":{"enum":[%q,"ok"],"default":%q}}]}}}`, v, v, v)))
		if b, _ := json.Marshal(a); strings.Contains(string(b), v) {
			t.Errorf("%q kept: %s", v, b)
		}
	}
	for _, name := range []string{"password", "api_key", "X-Api-Key", "clientSecret", "refresh_token", "sessionId"} {
		a := mustParse(t, openapi(fmt.Sprintf(`{"/a":{"post":{"requestBody":{"content":{"application/json":{"example":{%q:"swordfish"},"schema":{"properties":{%q:{"type":"string","example":"swordfish"}}}}}}}}}`, name, name)))
		if b, _ := json.Marshal(a); strings.Contains(string(b), "swordfish") {
			t.Errorf("%s: %s", name, b)
		}
	}
	for _, v := range []string{"alice", "2024-01-31T10:00:00Z", "a@shop.example", "0b5b9f3e-6f0f-4a43-9d57-1c6b1c5b0a11"} {
		a := mustParse(t, openapi(fmt.Sprintf(`{"/a":{"get":{"parameters":[{"in":"query","name":"q","example":%q}]}}}`, v)))
		if a.Operations[0].Params[0].Schema.Example != v {
			t.Errorf("%q dropped", v)
		}
	}
}

// What is stored must stay under the column's limit as PostgreSQL prints it.
func TestNumbersStayShort(t *testing.T) {
	a := mustParse(t, openapi(`{"/a":{"get":{"parameters":[{"in":"query","name":"q","schema":{"type":"number","minimum":-1e300,"maximum":1e-300,"enum":[1e308,1e999,5,-0.0],"maxLength":-1}}]}}}`))
	s := a.Operations[0].Params[0].Schema
	if s.Minimum != nil || s.Maximum != nil || len(s.Enum) != 2 || math.Signbit(s.Enum[1].(float64)) {
		t.Fatalf("%+v", s)
	}
	checkAPI(t, a)
	checkAPI(t, mustParse(t, "openapi: 3.0.0\npaths: {/a: {get: {parameters: [{in: query, name: q, schema: {type: number, minimum: .nan, maximum: .inf, enum: [.nan, 0x1F]}}]}}}"))
}

func TestGraphQL(t *testing.T) {
	const sdl = `"""
openapi: a description
"""
schema @link(url: "https://specs.example/v2", import: ["@key"]) { query: Root mutation: M }
directive @key(fields: String! = "id") repeatable on OBJECT | INTERFACE
scalar DateTime @specifiedBy(url: "https://x.example")
"A user" type User implements Node & Named @key(fields: "id") {
  "The id" id: ID!
  name(upper: Boolean = false, tags: [String!]! = ["a", "b"]): String @deprecated(reason: """no "longer" \""" used""")
  born: DateTime
  friends(filter: Filter = {name: "x", max: -1.5e3, nested: {a: [1, $]}}): [User!]!
}
` // the "$" is not a value: refused below
	if _, ps := Parse([]byte(sdl)); len(ps) != 1 || ps[0].Line != 11 || !strings.Contains(ps[0].Message, "expected a value") {
		t.Fatalf("%+v", ps)
	}
	a := mustParse(t, "# warden-path: /api/graphql\n"+strings.Replace(sdl, "$", "ENUM", 1)+`
interface Node { id: ID! } interface Named { name(upper: Boolean, tags: [String!]!): String }
input Filter { name: String, max: Float, nested: Filter }
type Root { me: User search(q: String!): [Hit] }
extend type Root { extra(kind: Kind): Int }
type M { rename(id: ID!, name: String!): User }
union Hit = | User | Root
enum Kind { A @deprecated B }
extend enum Kind { C }
`)
	checkAPI(t, a)
	want := `# warden-path: /api/graphql
schema {
  query: Root
  mutation: M
}
scalar DateTime
input Filter {
  max: Float
  name: String
  nested: Filter
}
union Hit = Root | User
enum Kind {
  A
  B
  C
}
type M {
  rename(id: ID!, name: String!): User
}
interface Named {
  name(tags: [String!]!, upper: Boolean): String
}
interface Node {
  id: ID!
}
type Root {
  extra(kind: Kind): Int
  me: User
  search(q: String!): [Hit]
}
type User implements Named & Node {
  born: DateTime
  friends(filter: Filter): [User!]!
  id: ID!
  name(tags: [String!]!, upper: Boolean): String
}
`
	if a.SDL != want || a.GraphQLPath != "/api/graphql" || a.Templates()[0] != "/api/graphql" {
		t.Fatalf("%s", a.SDL)
	}
	if d := mustParse(t, "type Query { a: Int }"); d.GraphQLPath != "/graphql" {
		t.Fatal(d.GraphQLPath)
	}

	for body, want := range map[string]string{
		"type Query { a: Missing }":                                    "not defined",
		"type Query { a: Int a: Int }":                                 "defined twice",
		"type Query { a: Int } type Query { b: Int }":                  "defined twice",
		"type A { a: Int }":                                            "no query type",
		"schema { query: Q }":                                          "not defined",
		"schema { query: Q select: Q } type Q { a: Int }":              "not \"select\"",
		"type Query {}":                                                "no fields",
		"type Query { a: Int } enum E {}":                              "empty",
		"type Query { a: Int } union U = Query | E enum E { A }":       "not a type here",
		"type Query implements X { a: Int }":                           "not an interface",
		"type Query { a(b: Query): Int }":                              "don't mix",
		"type Query { a: Int":                                          "expected",
		"type Query { __a: Int }":                                      "starts with __",
		"type Query { a: " + strings.Repeat("[", 500) + "Int }":        "nested",
		"type Query { a(b: Int = " + strings.Repeat("[", 500) + "): I": "nested",
		"type Query { a: Int } \"never closed":                         "not closed",
		"type Query { a: Int } \\":                                     "unexpected character",
		"type Query { a: Int } query { a }":                            "expected a type definition",
		"type " + strings.Repeat("Q", 200) + " { a: Int }":             "longer than",
		"# warden-path: https://evil.example\ntype Query { a: Int }":   "plain path",
	} {
		if a, ps := Parse([]byte(body)); a != nil || len(ps) == 0 || !strings.Contains(ps[0].Message, want) {
			t.Errorf("%.60s: %+v", body, ps)
		}
	}
	var many strings.Builder
	many.WriteString("type Query { a: Int }\n")
	for i := range maxTypes {
		fmt.Fprintf(&many, "scalar S%d\n", i)
	}
	if _, ps := Parse([]byte(many.String())); len(ps) != 1 || !strings.Contains(ps[0].Message, "types") {
		t.Fatalf("%+v", ps)
	}
}

func directives(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%%TAG !%d! b\n", i)
	}
	return b.String()
}

// The decoder's work on directives is quadratic, so none may reach it, however
// the line with it begins.
func TestYAMLDirectives(t *testing.T) {
	const api = "openapi: 3.0.0\npaths: {/a: {get: {}}}\n"
	for name, body := range map[string]string{
		"none": api, "1.1": "%YAML 1.1\n---\n" + api, "1.2": "%YAML 1.2\n---\n" + api,
		"after comments": "# shop\r\n\n%YAML 1.2 # new\r\n---\r\n" + api,
		"percent":        api + "x-a: |\n  %TAG\nx-b: 50%\n",
	} {
		if a, ps := Parse([]byte(body)); a == nil {
			t.Errorf("%s: %v", name, ps)
		}
	}
	for name, c := range map[string]struct {
		body string
		line int
	}{
		"tag":            {"%TAG ! b\n---\n" + api, 1},
		"bom":            {"\ufeff\ufeff%TAG ! b\n---\n" + api, 1},
		"cr":             {"# x\r%TAG ! b\r---\n" + api, 1},
		"next line":      {"\u0085%TAG ! b\n---\n" + api, 1},
		"line separator": {"#\u2028%TAG ! b\n---\n" + api, 1},
		"after %YAML":    {"%YAML 1.2\n%TAG ! b\n---\n" + api, 2},
		"on its line":    {"%YAML 1.2\r%TAG ! b\n---\n" + api, 1},
		"two versions":   {"%YAML 1.2\n%YAML 1.2\n---\n" + api, 2},
		"unknown":        {"%YAMLISH\n---\n" + api, 1},
		"in the middle":  {api + "%YAML 1.1\n", 3},
		"next document":  {api + "...\n%TAG ! b\n---\n" + api, 4},
	} {
		if a, ps := Parse([]byte(c.body)); a != nil || len(ps) != 1 || ps[0].Line != c.line || !strings.Contains(ps[0].Message, "directives") {
			t.Errorf("%s: %+v", name, ps)
		}
	}
}

// Worst cases of each reader at the largest size accepted.
func TestLargeBodiesAreRead(t *testing.T) {
	fill := func(prefix, unit string) string {
		return prefix + strings.Repeat(unit, (MaxBody-len(prefix))/len(unit))
	}
	for name, body := range map[string]string{
		"comments":     fill("openapi: 3.0.0\n", "#\n"),
		"list":         fill("openapi: 3.0.0\npaths:\n", "- \n"),
		"flow":         fill("a: [", "{},"),
		"json":         fill(`{"a":[`, "{},"),
		"nested json":  fill("", `{"a":`),
		"nested yaml":  fill("a: ", "["),
		"sdl comments": fill("type Query { a: Int }\n", "#\n"),
		"sdl fields":   fill("type Query { ", "a:Int "),
		"sdl strings":  fill("type Query { ", `""`),
		"sdl open":     fill("type Query { ", `"""\`),
		"backslashes":  fill(`{"openapi":"`, `\\`),
		"block scalar": fill("openapi: |\n", " a\n"),
		"questions":    fill("", "? "),
		"dup keys":     fill("{", `"a":1,`),
		"yaml tags":    directives(35_000) + "---\na: [" + strings.Repeat("!34999!x 1,", 40_000) + "1]\n",
	} {
		start := time.Now()
		if a, _ := Parse([]byte(body)); a != nil && name != "sdl comments" {
			t.Errorf("%s: accepted", name)
		}
		if d := time.Since(start); d > 8*time.Second {
			t.Errorf("%s took %s", name, d)
		} else {
			t.Logf("%s: %s", name, d)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(shop))
	f.Add([]byte(openapi(`{"/a/{b}":{"post":{"parameters":[{"in":"path","name":"b","schema":{"type":"integer","enum":[1,2.5,"x"]}}],"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/paths/~1a~1{b}/post/requestBody/content/application~1json/schema/properties/x","properties":{"x":{"items":{"const":3}}}}}}}}}}`)))
	f.Add([]byte(`{"swagger":"2.0","basePath":"/x","paths":{"/f":{"post":{"parameters":[{"in":"formData","name":"a","type":"string"},{"in":"body","schema":{"allOf":[{"type":"array"},{"default":[1]}]}}]}}}}`))
	f.Add([]byte("schema { query: Q } type Q implements I { a(b: [Int!]! = [1]): S @x(y: \"\") } interface I { a(b: [Int!]!): S } scalar S"))
	f.Add([]byte("# warden-path: /q\nunion U = Query extend type Query { u: U e: E } enum E { A } input N { n: N }"))
	f.Add([]byte("%YAML 1.2\n%TAG !a! b\n---\na: !a!x 1\n"))
	f.Add([]byte(openapi(`{"/a":{"get":{},"servers":[{"url":"{a}{a}{a}","variables":{"a":{"default":"/v1/v1"}}}]}}`)))
	f.Add([]byte("openapi: 3.0.0\nservers: [{url: '//h/v1'}]\npaths:\n  /a: {get: {parameters: [{in: query, name: q, content: {a/b: {schema: {type: boolean, example: yes}}}}]}}"))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 32<<10 {
			return
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		a, ps := Parse(body)
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("%d bytes took %s", len(body), d)
		}
		if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 512<<20 {
			t.Fatalf("%d bytes allocated %d MB", len(body), (after.TotalAlloc-before.TotalAlloc)>>20)
		}
		if a != nil && bytes.HasPrefix(body, []byte("%")) && !bytes.HasPrefix(body, []byte("%YAML")) {
			t.Fatal("a directive was read")
		}
		if (a == nil) == (len(ps) == 0) || len(ps) > maxProblems {
			t.Fatalf("%v %v", a, ps)
		}
		for _, p := range ps {
			if p.Message == "" || p.Line < 0 || p.Column < 0 || p.Line > len(body)+1 {
				t.Fatalf("%+v", p)
			}
		}
		if a != nil {
			checkAPI(t, a)
		}
	})
}
