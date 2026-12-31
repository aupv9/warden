package egress

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

func names(t *testing.T, query, ct, body string) []string {
	t.Helper()
	r := &request{method: "POST", path: "/", query: query, body: []byte(body), fields: []field{{"Content-Type", ct}}}
	if why, _ := r.refused(dast.Scope{Include: []string{"/"}, Methods: []string{"POST"}}); why != "" {
		t.Errorf("%s: refused as %s", body, why)
	}
	return r.names
}

// The names for JSON are what ZAP 2.17.1's JsonParamParser returns for the same
// text; it was run on each of these.
func TestParamNames(t *testing.T) {
	const js, form = "application/json; charset=utf-8", "application/x-www-form-urlencoded"
	for _, c := range []struct{ query, ct, body, want string }{
		{"?a=1&b&=x&a=2&%63=3&%zz=1&d%00=1&%ff=1&e+f=1;g=2", "", "", "a|b|c|e f"},
		{"?id[]=1&id[]=2&x[k]=1", "", "", "id[]|id[0]|id[1]|x[k]"},
		{"?q=1", form, "a.b=1&c", "q|a.b|c"},
		{"?q=1", "text/plain", "a.b=1&c", "q"},
		{"", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"n\"\r\n\r\n1\r\n--b--\r\n", "x|f"},
		{"", js, `{"a":"1","b":2,"c":true,"d":null,"e":{"f":-1.5e3,"a":"x"}}`, "a|b|f"},
		{"", js, `{"tags":["x",1,true,["y"]],"items":[{"id":1},{"id":2,"n":[]}],"o":{}}`, "tags[0]|tags[1]|tags[3][0]|id"},
		{"", js, ` [ "a" , {"b" : [ [ 1 ] ]} ] `, "@items[0]|b[0][0]"},
		{"", js, `"text"`, "@items"},
		{"", js, `5`, ""},
		{"", js, `{"a\u0062\"":1,"é":2}`, `a\u0062\"|é`},
		{"", js, `{"a":1`, ""},
	} {
		if got := strings.Join(names(t, c.query, c.ct, c.body), "|"); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.query, c.body, got, c.want)
		}
	}
	var many strings.Builder
	for i := range 100_000 {
		fmt.Fprintf(&many, "&p%d=1", i)
	}
	if got := names(t, "?"+strings.Repeat("a", dast.MaxParamName+1)+"=1", form, many.String()); len(got) != dast.MaxParams || got[0] != "p0" {
		t.Errorf("%d names", len(got))
	}
	start := time.Now()
	if got := names(t, "", js, strings.Repeat("[", 9999)+"1"+strings.Repeat("]", 9999)); len(got) != 0 || time.Since(start) > time.Second {
		t.Errorf("%d names after %v", len(got), time.Since(start))
	}
}

// Names count only for answers that were normal, in a session that held, and
// never with a secret in them.
func TestParamsAreProof(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	fresh := strings.Repeat("f1", 20)
	a.extra = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("bad") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		if r.URL.Path == "/refresh" {
			fmt.Fprintf(w, `{"token":%q}`, fresh)
		}
	}
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{tune: func(p *proxy) { p.keepTick = time.Hour }}).ready()
	r.auth("alice")
	c := r.client("scenario+alice")
	get(t, c, a.URL+"/x?lost=1")
	a.forget()
	get(t, c, a.URL+"/private") // finds out, signs in again
	get(t, c, a.URL+"/x?a=value-1&"+strings.NewReplacer("%", "%25", "&", "%26", "+", "%2B", `"`, "%22").Replace(pass)+"=1&my-"+fresh+"=1")
	get(t, c, a.URL+"/x?bad=1&worse=1")
	get(t, c, a.URL+"/refresh")
	rep := r.report()
	got := map[string][]string{}
	for _, e := range rep.Endpoints {
		if e.Params == nil {
			t.Errorf("%s: null", e.Path)
		}
		got[e.Path] = e.Params
	}
	if !slices.Equal(got["/x"], []string{"a"}) || len(got) != 3 {
		t.Errorf("%v", got)
	}
	if b, _ := json.Marshal(rep); strings.Contains(string(b), "value-1") || strings.Contains(string(b), fresh) || strings.Contains(string(b), pass[:20]) {
		t.Errorf("%s", b)
	}
}

// An attack the proxy refused was never tried, however many harmless requests
// with the same parameter arrived.
func TestLostAttacksProveNothing(t *testing.T) {
	target := newRecorder(t, nil)
	p := testPolicy(t, target.URL)
	p.Scope.Methods = append(p.Scope.Methods, "PUT")
	r := startRig(t, p, hooks{}).ready()
	host := target.host()
	const form = "application/x-www-form-urlencoded"
	send := func(user, path, ct, body string) reply {
		return r.raw("POST http://" + host + path + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: " + ct + "\r\nContent-Length: " + itoa(len(body)) + "\r\n" + proxyAuth(user) + "\r\n" + body)
	}
	upload := func(file string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"" + file + "\"\r\nContent-Type: text/plain\r\n\r\n1\r\n--b--\r\n"
	}
	const multi = "multipart/form-data; boundary=b"
	for _, path := range []string{"/upload", "/lost", "/lost/7", "/length", "/chunk", "/utf8", "/line"} {
		if got := send("zap", path, multi, upload("a.txt")); got.status != 200 {
			t.Errorf("%s: %+v", path, got)
		}
	}
	// ZAP's, put between the quotes as they are.
	for _, file := range []string{`"><scrIpt>alert(1);</scRipt>`, `a" AND "1"="1" -- `, `a";start-sleep -s 15`, `c:/Windows/system.ini`, `' + '`, `<img src=x onerror=prompt()>`, `http://www.google.com/?a=b;c:d`} {
		if got := send("zap", "/upload", multi, upload(file)); got.status != 200 {
			t.Errorf("%s: %+v", file, got)
		}
	}
	// Those with a newline can't go out: only the file's name wasn't tested.
	both := func(file string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nx\r\n" + upload(file)
	}
	if got := send("zap", "/form2", multi, both("a.txt")); got.status != 200 {
		t.Errorf("%+v", got)
	}
	for _, file := range []string{"any\r\nSet-cookie: Tamper=1", "any\nSet-cookie: Tamper=1", "\ncat /etc/passwd\n", "a\x00", "a\tb"} {
		if got := send("zap", "/form2", multi, both(file)); got.status != 400 {
			t.Errorf("%q: %+v", file, got)
		}
	}
	if n := len(target.requests()); n != 15 {
		t.Errorf("%d requests", n)
	}
	if got := send("zap", "/lost", multi, upload(`x"; name="_method`)); got.status != 400 {
		t.Errorf("%+v", got)
	}
	if got := send("zap", "/lost/8", form, "doc=1&_method=DELETE"); got.status != 403 {
		t.Errorf("%+v", got)
	}
	for path, field := range map[string]string{
		"/length": "Content-Length: 1, 1\r\n",
		"/chunk":  "Transfer-Encoding: chunked\r\n",
		"/line":   " folded: x\r\n",
	} {
		if got := r.raw("POST http://" + host + path + "?doc=x HTTP/1.1\r\nHost: " + host + "\r\n" + field + proxyAuth("zap") + "\r\nzz\r\n"); got.status != 400 {
			t.Errorf("%s: %+v", path, got)
		}
	}
	if got := r.raw("POST http://" + host + "/utf8?doc=\xe9 HTTP/1.1\r\nHost: " + host + "\r\n" + proxyAuth("zap") + "\r\n"); got.status != 400 {
		t.Errorf("%+v", got)
	}
	// Whose it was stands after what can't be read.
	for _, path := range []string{"/late", "/long"} {
		if got := send("zap", path, form, "doc=1"); got.status != 200 {
			t.Errorf("%+v", got)
		}
	}
	for _, target := range []string{"/late?doc=x\ny", "/long?doc=" + strings.Repeat("x", 70000)} {
		if got := r.raw("POST http://" + host + target + " HTTP/1.1\r\nHost: " + host + "\r\n" + proxyAuth("zap") + "\r\n"); got.status != 400 {
			t.Errorf("%+v", got)
		}
	}
	// Another client's loss is its own, and nonsense for a _method, which the
	// forms of some frameworks all have, says nothing about the other fields.
	send("scenario+anonymous", "/form", form, "a=1&_method=DELETE")
	for _, attack := range []string{"PUT' AND '1'='1", "/form", "http://" + host + "/form"} {
		if got := send("zap", "/form", form, "a=1&_method="+attack); got.status != 403 {
			t.Errorf("%s: %+v", attack, got)
		}
	}
	if got := send("zap", "/form", form, "a=1&_method=put"); got.status != 200 {
		t.Errorf("%+v", got)
	}
	got := map[string]string{}
	for _, e := range r.report().Endpoints {
		if !e.Normal {
			t.Errorf("%+v", e)
		}
		got[e.Path] = strings.Join(e.Params, "|")
	}
	if want := map[string]string{"/upload": "doc", "/lost": "", "/lost/{id}": "", "/length": "", "/chunk": "", "/utf8": "", "/line": "", "/form": "a", "/form2": "title", "/late": "", "/long": ""}; !maps.Equal(got, want) {
		t.Errorf("%q", got)
	}

	// Many broken parts are as good as all, and cost no more.
	many := &request{method: "POST", path: "/", fields: []field{{"Content-Type", multi}}, body: []byte(strings.Repeat("--b\r\nContent-Disposition: form-data; name=\"doc\"\r\nX: y\r\n\r\n\r\n", 50000) + "--b--")}
	if why, l := many.refused(p.Scope); why != dast.BlockRequest || !l.all && len(l.names) != 0 || len(many.damaged) > dast.MaxParams+1 {
		t.Errorf("%s %v %d", why, l.all, len(many.damaged))
	}
	c := newCoverage()
	c.add(endpointKey{"zap", "GET", "/"}, 200, true, []string{"a"})
	for i := range dast.MaxEndpoints + 1 {
		c.lose(endpointKey{"zap", "GET", "/x" + itoa(i)}, loss{all: true})
	}
	if es, _ := c.report(); len(es[0].Params) != 0 || len(c.lost) != 0 {
		t.Errorf("%+v", es)
	}
}

// Whatever parsers make of the client's boundary, quotes and newlines, they get
// the parts the proxy read, in one form.
func TestMultipartIsWrittenAnew(t *testing.T) {
	const cd = "Content-Disposition: form-data; "
	for name, c := range map[string]struct{ ct, body, want string }{
		"plain":            {"multipart/form-data; boundary=b", "--b\r\n" + cd + "name=x\r\n\r\n1\r\n--b--", cd + "name=\"x\"\r\n\r\n1"},
		"escaped boundary": {`multipart/form-data; boundary="a\/b"`, "--a/b\r\n" + cd + "name=\"a\"\r\n\r\n1\r\n--a\\/b\r\n" + cd + "name=\"_method\"\r\n\r\nDELETE\r\n--a\\/b--\r\n\r\n--a/b--\r\n", cd + "name=\"a\"\r\n\r\n1\r\n--a\\/b\r\n" + cd + "name=\"_method\"\r\n\r\nDELETE\r\n--a\\/b--\r\n"},
		"after a quote":    {"multipart/form-data; boundary=b", "--b\r\n" + cd + "name='_method'x\r\n\r\nDELETE\r\n--b--\r\n", cd + "name=\"'_method'x\"\r\n\r\nDELETE"},
		"unquoted":         {"multipart/form-data; boundary=b", "--b\r\n" + cd + "name=_method/x\r\n\r\nDELETE\r\n--b--\r\n", cd + "name=\"_method/x\"\r\n\r\nDELETE"},
		"bare newlines":    {"multipart/form-data; boundary=b", "--b\n" + cd + "name=\"a\"\n\nz; name=_method\r\n\r\nDELETE\n--b--\n", cd + "name=\"a\"\r\n\r\nz; name=_method\r\n\r\nDELETE"},
		"file first":       {"multipart/form-data; boundary=b", "--b\r\nContent-Length: 7\r\ncontent-type: text/plain\r\n" + cd + "filename=\"f\"; name=\"x\"\r\n\r\n1\r\n--b--", cd + "name=\"x\"; filename=\"f\"\r\nContent-Type: text/plain\r\n\r\n1"},
	} {
		r := &request{method: "POST", path: "/", fields: []field{{"Content-Type", c.ct}}, body: []byte(c.body)}
		if why, _ := r.refused(dast.Scope{Include: []string{"/"}, Methods: []string{"POST"}}); why != "" {
			t.Errorf("%s: %s", name, why)
			continue
		}
		b, ok := strings.CutPrefix(r.fields[0].value, "multipart/form-data; boundary=")
		if want := "--" + b + "\r\n" + c.want + "\r\n--" + b + "--\r\n"; !ok || len(b) < 20 || strings.Contains(c.body, b) || string(r.body) != want {
			t.Errorf("%s: %q\n%q", name, r.fields[0].value, r.body)
		}
	}
}

func TestParamsFitTheReport(t *testing.T) {
	c, p := newCoverage(), newPending()
	for i := range dast.MaxEndpoints {
		var ns []string
		for j := range dast.MaxParams + 10 {
			ns = append(ns, itoa(j)+strings.Repeat(`"`, i%3*100))
		}
		k := endpointKey{"zap", "GET", "/" + strings.Repeat(`"`, 500) + itoa(i)}
		c.add(k, 200, true, ns)
		c.add(k, 200, false, []string{"not normal"})
		p.add(k, ns)
	}
	es, _ := c.report()
	b, _ := json.Marshal(dast.Event{Type: dast.EventReport, Report: &dast.EgressReport{Endpoints: es}})
	if len(es[0].Params) != dast.MaxParams || slices.Contains(es[0].Params, "not normal") || len(b) >= dast.MaxMessage || c.names > maxNameBytes || p.bytes > maxNameBytes {
		t.Errorf("%d names, %d bytes", len(es[0].Params), len(b))
	}
}
