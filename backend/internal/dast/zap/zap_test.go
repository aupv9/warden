package zap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/report"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

func input(t testing.TB, origin string, p dast.Profile) engine.Input {
	o, err := dast.ParseBaseURL(origin)
	if err != nil {
		t.Fatal(err)
	}
	c := dast.DefaultConfig()
	c.ExcludePaths = []string{"/admin"}
	return engine.Input{Profile: p, Origin: o, Config: c, Minutes: 20,
		ProxyAddr: "172.20.0.2:3128", ProxyToken: fmt.Sprintf("%032x", rand.Uint64())}
}

func shop() *apispec.API {
	return &apispec.API{Title: "shop", Operations: []apispec.Operation{
		{Method: "GET", Path: "/users/{id}"}, {Method: "DELETE", Path: "/users/{id}"}, {Method: "POST", Path: "/users"}, {Method: "GET", Path: "/admin/x"},
	}}
}

// fakeRender lists what the plan asked for.
func fakeRender(t *testing.T) {
	old := renderOpenAPI
	t.Cleanup(func() { renderOpenAPI = old })
	renderOpenAPI = func(a *apispec.API, origin string) ([]byte, error) {
		var ops []string
		for _, o := range a.Operations {
			ops = append(ops, o.Method+" "+o.Path)
		}
		return []byte(strings.Join(ops, ",")), nil
	}
}

func TestTable(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "scanners", "images.lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		ZAP struct {
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
		} `json:"zap"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		t.Fatal(err)
	}
	if rules.Version != lock.ZAP.Version {
		t.Errorf("rules are for ZAP %q, images.lock.json pins %q", rules.Version, lock.ZAP.Version)
	}
	d, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "scanners", "zap", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"ARG ZAP_VERSION=" + lock.ZAP.Version, "ARG ZAP_SHA256=" + lock.ZAP.SHA256} {
		if lock.ZAP.SHA256 == "" || !strings.Contains(string(d), l+"\n") {
			t.Errorf("Dockerfile doesn't have %s", l)
		}
	}
	for _, s := range severity.All {
		if strings.TrimSpace(rules.Rubric[string(s)]) == "" {
			t.Errorf("rubric has no %s entry", s)
		}
	}
	// Every rule that ran in a scan with everything on is in the table.
	ran, err := os.ReadFile("testdata/rules.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range strings.Fields(string(ran)) {
		if rules.get(id) == nil && rules.Off[id] == "" {
			t.Errorf("rule %s is neither on nor off", id)
		}
	}
	for id, ns := range needs {
		for _, n := range append(ns, id) {
			if rules.Active[n] == nil {
				t.Errorf("rule %s needs %s", id, n)
			}
		}
	}
	for _, s := range []string{`{}`, `{"x":1}`,
		`{"version":"1","active":{"1":{"name":"a"}},"passive":{"1":{"name":"b"}}}`,
		`{"version":"1","active":{"1":{"name":"a"}},"passive":{"2":{"name":"b","severity":"bad"}}}`,
		`{"version":"1","active":{"1":{"name":"a"}},"passive":{"2":{"name":"b"}},"off":{"1":"why"}}`} {
		if _, err := parseTable([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

type planDoc struct {
	Env struct {
		Contexts []struct {
			Name         string
			URLs         []string
			IncludePaths []string
			ExcludePaths []string
		}
		Parameters map[string]any
	}
	Jobs []struct {
		Type             string
		AlwaysRun        bool
		Parameters       map[string]any
		Rules            []map[string]any
		PolicyDefinition struct {
			DefaultThreshold string
			Rules            []map[string]any
		}
	}
}

func readPlan(t *testing.T, in engine.Input) (planDoc, map[string][]byte) {
	t.Helper()
	files, err := Tool{}.Files(in)
	if err != nil {
		t.Fatal(err)
	}
	var p planDoc
	if err := json.Unmarshal(files[planFile], &p); err != nil {
		t.Fatal(err)
	}
	return p, files
}

func (p planDoc) types() string {
	var out []string
	for _, j := range p.Jobs {
		out = append(out, j.Type)
	}
	return strings.Join(out, " ")
}

func TestPlans(t *testing.T) {
	fakeRender(t)
	const pre, active = "passiveScan-config ", "passiveScan-wait activeScan-config activeScan report"
	spec := shop()
	graph := shop()
	graph.SDL, graph.GraphQLPath = "type Query { a: Int }", "/graphql"
	for _, c := range []struct {
		name    string
		profile dast.Profile
		spec    *apispec.API
		retest  *engine.Retest
		jobs    string
		ops     string
	}{
		{"passive", dast.Passive, nil, nil, pre + "spider passiveScan-wait report", ""},
		{"passive with a description", dast.Passive, graph, nil, pre + "openapi spider passiveScan-wait report", "GET /users/{id}"},
		{"full", dast.Full, nil, nil, pre + "spider " + active, ""},
		{"api", dast.API, spec, nil, pre + "openapi " + active, "GET /users/{id},POST /users"},
		{"graphql", dast.API, graph, nil, pre + "openapi graphql " + active, "GET /users/{id},POST /users"},
		{"retest described", dast.API, graph, &engine.Retest{RuleID: "40018", Method: "GET", Path: "/users/{id}", Param: "id"}, pre + "openapi " + active, "GET /users/{id}"},
		{"retest graphql", dast.API, graph, &engine.Retest{RuleID: "40018", Method: "POST", Path: "/graphql", Param: "id"}, pre + "graphql " + active, ""},
		{"retest passive page", dast.Passive, nil, &engine.Retest{RuleID: "90022", Method: "GET", Path: "/broken"}, pre + "requestor passiveScan-wait report", ""},
		{"retest a form", dast.Full, nil, &engine.Retest{RuleID: "40012", Method: "POST", Path: "/comment", Param: "text"}, pre + "spider " + active, ""},
		{"retest a query", dast.Full, nil, &engine.Retest{RuleID: "40012", Method: "GET", Path: "/search", Param: "q"}, pre + "spider " + active, ""},
		// Whatever stored the text has to be asked again, not only the page that shows it.
		{"retest stored XSS", dast.Full, graph, &engine.Retest{RuleID: "40014", Method: "GET", Path: "/users/{id}", Param: "text"},
			pre + "openapi graphql spider " + active, "GET /users/{id},POST /users"},
		{"retest stored XSS of an api scan", dast.API, graph, &engine.Retest{RuleID: "40014", Method: "GET", Path: "/users/{id}", Param: "text"},
			pre + "openapi graphql " + active, "GET /users/{id},POST /users"},
	} {
		in := input(t, "http://shop.test", c.profile)
		in.Spec, in.Retest = c.spec, c.retest
		p, files := readPlan(t, in)
		if p.types() != c.jobs || string(files[openAPIFile]) != c.ops {
			t.Errorf("%s: %s; %s", c.name, p.types(), files[openAPIFile])
		}
		if !p.Jobs[len(p.Jobs)-1].AlwaysRun {
			t.Errorf("%s: a cut scan wouldn't report", c.name)
		}
		if secs := p.Env.Parameters["maxDuration"].(float64); secs < 60 || secs > (Tool{}).Spec(in).Timeout.Seconds()-60 {
			t.Errorf("%s: %v s", c.name, secs)
		}
		for _, j := range p.Jobs {
			switch j.Type {
			case "passiveScan-config":
				if j.Parameters["disableAllRules"] != true {
					t.Errorf("%s: rules not in the table are on", c.name)
				}
			case "activeScan":
				if n := len(j.PolicyDefinition.Rules); j.PolicyDefinition.DefaultThreshold != "off" || c.retest == nil && n != len(rules.Active) || c.retest != nil && n != 1+len(needs[c.retest.RuleID]) {
					t.Errorf("%s: %+v", c.name, j.PolicyDefinition)
				}
			case "spider":
				if j.Parameters["postForm"] != c.profile.Active() || j.Parameters["processForm"] != c.profile.Active() {
					t.Errorf("%s: %v", c.name, j.Parameters)
				}
			}
		}
		for n, b := range files {
			if n != configFile && bytes.Contains(b, []byte(in.ProxyToken)) {
				t.Errorf("%s: token in %s", c.name, n)
			}
		}
		if strings.Contains(strings.Join(Tool{}.Spec(in).Command, " "), in.ProxyToken) {
			t.Error("token in argv")
		}
		if !strings.Contains(string(files[configFile]), "network.connection.httpProxy.password="+in.ProxyToken+"\n") {
			t.Error("no token in the config")
		}
	}
}

func TestPlanRefuses(t *testing.T) {
	fakeRender(t)
	for name, edit := range map[string]func(*engine.Input){
		"api without a description": func(i *engine.Input) { i.Profile = dast.API },
		"scenario":                  func(i *engine.Input) { i.Profile = dast.Scenario },
		"address":                   func(i *engine.Input) { i.ProxyAddr = "proxy:3128" },
		"no token":                  func(i *engine.Input) { i.ProxyToken = "" },
		"unknown rule":              func(i *engine.Input) { i.Retest = &engine.Retest{RuleID: "1", Method: "GET", Path: "/"} },
		"rule that is off":          func(i *engine.Input) { i.Retest = &engine.Retest{RuleID: "40026", Method: "GET", Path: "/"} },
		"unknown alert":             func(i *engine.Input) { i.Retest = &engine.Retest{RuleID: "40012-77", Method: "GET", Path: "/"} },
		"method":                    func(i *engine.Input) { i.Retest = &engine.Retest{RuleID: "40012", Method: "DELETE", Path: "/"} },
		"active rule, passive scan": func(i *engine.Input) {
			i.Profile, i.Retest = dast.Passive, &engine.Retest{RuleID: "40012", Method: "GET", Path: "/"}
		},
	} {
		in := input(t, "http://shop.test", dast.Full)
		edit(&in)
		if _, err := (Tool{}).Files(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	renderOpenAPI = func(*apispec.API, string) ([]byte, error) { return nil, errors.New("x") }
	in := input(t, "http://shop.test", dast.API)
	in.Spec = shop()
	if _, err := (Tool{}).Files(in); err == nil {
		t.Error("a description that can't be rendered is ignored")
	}
}

func TestContext(t *testing.T) {
	in := input(t, "http://shop.test:8080", dast.Full)
	in.Config.IncludePaths = []string{"/shop", "/a.b/"}
	in.Config.SeedPaths = []string{"/shop/${HOME}", "/elsewhere", "/shop/admin"}
	in.Config.ExcludePaths = []string{"/shop/admin"}
	p, files := readPlan(t, in)
	c := p.Env.Contexts[0]
	want := []string{"http://shop.test:8080/shop", "http://shop.test:8080/a.b/", "http://shop.test:8080/shop/$%7BHOME%7D"}
	if !slices.Equal(c.URLs, want) || bytes.Contains(files[planFile], []byte("${")) {
		t.Errorf("start at %q", c.URLs)
	}
	match := func(res []string, u string) bool {
		return slices.ContainsFunc(res, func(re string) bool { return regexp.MustCompile("^(?:" + re + ")$").MatchString(u) })
	}
	for u, ok := range map[string]bool{
		"http://shop.test:8080/shop": true, "http://shop.test:8080/shop/x?y": true, "http://shop.test:8080/shop?y": true, "http://shop.test:8080/a.b/x": true,
		"http://shop.test:8080/shopping": false, "http://shopxtest:8080/shop": false, "http://shop.test:8080/axb/": false, "http://shop.test:8080/": false,
		"http://shop.test:8080/shop/admin": false, "http://shop.test:8080/shop/ADMIN/x": false, "http://shop.test:8080/shop/administrator": true,
	} {
		if got := match(c.IncludePaths, u) && !match(c.ExcludePaths, u); got != ok {
			t.Errorf("%s in scope: %v", u, got)
		}
	}
	in = input(t, "http://shop.test", dast.Full)
	in.Retest = &engine.Retest{RuleID: "40012", Method: "GET", Path: "/users/{id}/a.b", Param: "q"}
	p, _ = readPlan(t, in)
	for u, ok := range map[string]bool{
		"http://shop.test/users/7/a.b?q=1": true, "http://shop.test/users/7/a.b": true, "http://shop.test/users/7/8/a.b": false, "http://shop.test/users/7/axb": false, "http://shop.test/": false,
	} {
		if match(p.Env.Contexts[1].IncludePaths, u) != ok {
			t.Errorf("%s at the endpoint: %v", u, !ok)
		}
	}
}

func parseFile(t testing.TB, name string, in engine.Input) engine.Output {
	t.Helper()
	out, err := Tool{}.Parse(t.Context(), filepath.Join("testdata", name), in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func lines(out engine.Output) []string {
	var s []string
	for _, f := range out.Findings {
		s = append(s, fmt.Sprint(f.RuleID, " ", f.Severity, " ", f.Confidence, " ", f.Method, " ", f.Path, " ", f.Param))
	}
	return s
}

// testdata/{full,api}.json are from runs of the built image against a small
// vulnerable server, cut to four instances an alert.
func TestParseGolden(t *testing.T) {
	out := parseFile(t, "full.json", input(t, "http://shop.test", dast.Full))
	check(t, out, "http://shop.test/")
	want := []string{
		"10010 low medium GET / ", "10020-1 medium medium GET / ", "10021 low medium GET / ", "10036-2 low high GET / ", "10038-1 medium high GET / ",
		"10054-1 low medium GET / ", "10062 high medium GET /profile ", "10202 medium low GET / ", "20019 medium medium GET /go to",
		"40012 high medium POST /comment text", "40012 high medium GET /search q", "40018 critical low GET /products id", "40035 medium high GET /.git/config ",
		// One alert in the report, of confidence low: the file that was read
		// (6-2) stands on its own, and so does the guess (6-5).
		"6 high medium GET /file name", "6-5 low low GET /go to",
		"90020 critical medium GET /file name", "90022 medium medium GET /broken ",
	}
	if got := lines(out); !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	for id, m := range map[string]map[string]*rule{"active": rules.Active, "passive": rules.Passive} {
		for r := range m {
			if !out.Rules[r] {
				t.Errorf("%s rule %s ran, but isn't proven", id, r)
			}
		}
	}
	for r := range out.Rules {
		if p, _ := rules.split(r); p == "" {
			t.Errorf("rule %s proven", r)
		}
	}
	for _, f := range out.Findings {
		if f.RuleID == "10062" && strings.Contains(f.Evidence.Match, "4111") {
			t.Error("a card number is kept")
		}
	}

	out = parseFile(t, "api.json", input(t, "https://shop.test", dast.API))
	check(t, out, "https://shop.test/")
	want = []string{"10021 low medium GET / ", "10035-1 low high GET / ", "40018 critical low POST /api/v1/users name", "40035 medium high GET /.git/config "}
	if got := lines(out); !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if out := parseFile(t, "api.json", input(t, "http://shop.test", dast.API)); len(out.Findings) != 0 || len(out.Warnings) != 1 {
		t.Errorf("another origin's findings: %v %v", lines(out), out.Warnings)
	}
}

// Two scans of an unchanged site by the upstream image: each sampled other
// pages for the passive rules, and the findings are still the same.
func TestTwoRunsAgree(t *testing.T) {
	in := input(t, "http://shop.test", dast.Full)
	a, b := lines(parseFile(t, "run1.json", in)), lines(parseFile(t, "run2.json", in))
	if len(a) == 0 || !slices.Equal(a, b) {
		t.Errorf("%q\n%q", a, b)
	}
}

// doc builds a report with one alert; stats are those of a complete run.
func doc(alert map[string]any, edit func(stats map[string]any, top map[string]any)) string {
	stats := map[string]any{
		"stats.auto.job.passiveScan-wait.run": 1, "stats.auto.job.activeScan-config.run": 1, "stats.auto.job.activeScan.run": 1,
		"stats.pscan.90022.time": 0, "stats.pscan.10038.time": 5, "stats.ascan.40012.started": 1, "stats.ascan.40012.time": 9, "stats.ascan.50003.time": 1,
		"stats.ascan.started.policy.user": 1, "stats.other": "text",
	}
	for _, id := range []string{"40014", "40016", "40017"} {
		stats["stats.ascan."+id+".started"], stats["stats.ascan."+id+".time"] = 1, 1
	}
	top := map[string]any{"site": []any{map[string]any{"@name": "x", "alerts": []any{alert}}}, "statistics": stats, "afPlanErrors": []any{}, "afPlanWarns": []any{}}
	if edit != nil {
		edit(stats, top)
	}
	b, _ := json.Marshal(top)
	return string(b)
}

func xss(uri string) map[string]any {
	return map[string]any{"pluginid": "40012", "alertRef": "40012", "name": "XSS", "riskcode": "3", "confidence": "2", "cweid": "79", "desc": "<p>d</p>", "solution": "<p>s</p>",
		"instances": []any{map[string]any{"uri": uri, "method": "GET", "param": "q", "attack": "a", "evidence": "e", "request-header": "GET / HTTP/1.1\r\n", "response-header": "HTTP/1.1 200 OK\r\n"}}}
}

func TestProven(t *testing.T) {
	const u = "http://shop.test/search?q=1"
	in := input(t, "http://shop.test", dast.Full)
	for _, c := range []struct {
		name   string
		edit   func(stats, top map[string]any)
		has    []string
		hasnot []string
	}{
		{"complete", nil, []string{"40012", "40014", "90022", "10038", "10038-1"}, []string{"50003", "40018", "10021"}},
		{"cut in the active scan", func(_, top map[string]any) { top["afPlanWarns"] = []any{timeUp + " of 7 second(s)"} }, []string{"90022"}, []string{"40012", "40014"}},
		{"cut in the crawl", func(s, top map[string]any) {
			top["afPlanWarns"] = []any{timeUp + " of 7 second(s)"}
			delete(s, "stats.auto.job.activeScan-config.run")
		}, nil, []string{"40012", "90022"}},
		{"stopped", func(s, _ map[string]any) { s["stats.ascan.stopped"] = 1 }, []string{"90022"}, []string{"40012"}},
		{"skipped", func(s, _ map[string]any) { s["stats.ascan.40012.skipped"] = 1 }, []string{"40014"}, []string{"40012"}},
		{"never ended", func(s, _ map[string]any) { delete(s, "stats.ascan.40012.time") }, []string{"40014"}, []string{"40012"}},
		{"half of persistent XSS", func(s, _ map[string]any) { delete(s, "stats.ascan.40017.started") }, []string{"40012"}, []string{"40014"}},
		{"alert limit", func(s, _ map[string]any) {
			s["stats.ascan.40012.alerts"], s["stats.pscan.90022.alerts"] = maxAlerts, maxAlerts
		}, []string{"40014", "10038"}, []string{"40012", "90022"}},
		{"plan error", func(_, top map[string]any) { top["afPlanErrors"] = []any{"x"} }, nil, []string{"40012", "90022"}},
		{"another warning", func(_, top map[string]any) { top["afPlanWarns"] = []any{"Job spider error accessing URL"} }, []string{"40012", "90022"}, nil},
	} {
		out, err := parse(t.Context(), strings.NewReader(doc(xss(u), c.edit)), in)
		if err != nil || len(out.Findings) != 1 {
			t.Fatal(c.name, err)
		}
		for _, id := range c.has {
			if !out.Rules[id] {
				t.Errorf("%s: %s isn't proven", c.name, id)
			}
		}
		for _, id := range c.hasnot {
			if out.Rules[id] {
				t.Errorf("%s: %s is proven", c.name, id)
			}
		}
	}
	// ZAP kept only a sample of a rule's alerts.
	a := xss(u)
	a["systemic"] = true
	if out, err := parse(t.Context(), strings.NewReader(doc(a, nil)), in); err != nil || out.Rules["40012"] {
		t.Error("a sampled rule is proven", err)
	}
	// The proxy refused the scanner: everything ran and nothing was seen.
	if _, err := parse(t.Context(), strings.NewReader(doc(xss(u), func(_, top map[string]any) {
		top["afPlanWarns"] = []any{"Job spider error accessing URL http://shop.test/ status code returned : 407 expected 200"}
	})), in); err == nil {
		t.Error("a refused scan reads as clean")
	}

	in.Retest = &engine.Retest{RuleID: "40012", Method: "GET", Path: "/other"}
	out, err := parse(t.Context(), strings.NewReader(doc(xss(u), nil)), in)
	if err != nil || len(out.Findings) != 0 || len(out.Rules) != 1 || !out.Rules["40012"] {
		t.Errorf("retest: %v %v %v", lines(out), out.Rules, err)
	}
	in.Retest.Path = "/search"
	if out, _ := parse(t.Context(), strings.NewReader(doc(xss(u), nil)), in); len(out.Findings) != 1 {
		t.Error("retest: lost its finding")
	}
}

// A scan that didn't get to the end, or to all it found, says so in a field:
// the worker can't tell from an exit code or a warning.
func TestParseCutAndIncomplete(t *testing.T) {
	in := input(t, "http://shop.test", dast.Full)
	u := "http://shop.test/search?q=1"
	many := func(n int, edit func(n int, i map[string]any)) map[string]any {
		a := xss(u)
		one := a["instances"].([]any)[0].(map[string]any)
		var is []any
		for n := range n {
			i := maps.Clone(one)
			edit(n, i)
			is = append(is, i)
		}
		a["instances"] = is
		return a
	}
	for _, c := range []struct {
		name            string
		alert           map[string]any
		edit            func(stats, top map[string]any)
		cut, incomplete bool
	}{
		{"whole", xss(u), nil, false, false},
		{"out of time", xss(u), func(_, top map[string]any) { top["afPlanWarns"] = []any{timeUp + " 5 mins"} }, true, false},
		{"stopped", xss(u), func(s, _ map[string]any) { s["stats.ascan.stopped"] = 1 }, true, false},
		{"plan error", xss(u), func(_, top map[string]any) { top["afPlanErrors"] = []any{"x"} }, false, true},
		{"too many findings", many(report.MaxFindings+1, func(n int, i map[string]any) { i["param"] = fmt.Sprint("p", n) }), nil, false, true},
		{"too many instances", many(maxHeld+1, func(int, map[string]any) {}), nil, false, true},
		{"too many kinds", many(maxKinds+1, func(n int, i map[string]any) { i["alertRef"] = fmt.Sprint("40012-", n) }), nil, false, true},
	} {
		out, err := parse(t.Context(), strings.NewReader(doc(c.alert, c.edit)), in)
		if err != nil || out.Cut != c.cut || out.Incomplete != c.incomplete {
			t.Errorf("%s: cut %v, incomplete %v, %v", c.name, out.Cut, out.Incomplete, err)
		}
		if (c.cut || c.incomplete) && out.Rules["40012"] {
			t.Errorf("%s: 40012 is proven", c.name)
		}
	}
}

// Instances with an alertRef each must not have the group's long texts cleaned
// for each of them; and what does take long ends with the scan.
func TestParseIsBounded(t *testing.T) {
	in := input(t, "http://shop.test", dast.Full)
	a := xss("http://shop.test/search?q=1")
	html := strings.Repeat("<a", 20_000) + strings.Repeat(">", 20_000)
	a["desc"], a["solution"], a["name"] = html, html, html
	one := a["instances"].([]any)[0].(map[string]any)
	var is []any
	for n := range 5000 {
		i := maps.Clone(one)
		i["alertRef"] = fmt.Sprint("40012-", n)
		is = append(is, i)
	}
	a["instances"] = is
	body := doc(a, nil)
	start := time.Now()
	if _, err := parse(t.Context(), strings.NewReader(body), in); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("%v for %d bytes", d, len(body))
	}

	// Quotes that are found in each other's marks and make new ones.
	is = nil
	for n := range 5000 {
		i := maps.Clone(one)
		i["evidence"], i["attack"] = grow[n%len(grow)], grow[(n+1)%len(grow)]
		is = append(is, i)
	}
	a = xss("http://shop.test/search?q=1")
	a["desc"], a["instances"] = "[…", is
	small, stopSmall := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopSmall()
	if _, err := parse(small, strings.NewReader(doc(a, nil)), in); err != nil {
		t.Error("quotes in quotes:", err)
	}
	// As many different quotes as are held, on a text full of near misses.
	held := make([]instance, maxHeld)
	for n := range held {
		held[n].Evidence, held[n].Attack = scalar(strings.Repeat("a", 90)+fmt.Sprint(n)), scalar(strings.Repeat("a", 4+n%report.MaxText))
	}
	start = time.Now()
	if got, err := unquote(t.Context(), strings.Repeat("a", report.MaxText), held); got != "[…]" || err != nil || time.Since(start) > 20*time.Second {
		t.Errorf("%.50q %v after %v", got, err, time.Since(start))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := unquote(ctx, "text", held); !errors.Is(err, context.Canceled) {
		t.Error("went on after the scan was stopped", err)
	}
	if out, err := parse(ctx, strings.NewReader(body), in); !errors.Is(err, context.Canceled) || len(out.Findings) > 0 {
		t.Error("read on after the scan was stopped", err)
	}
	// Also when the whole report is in memory already.
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	p := &parser{ctx: ctx, dec: json.NewDecoder(strings.NewReader("[1,2,3]"))}
	n := 0
	if err := p.array(func() error { n++; cancel(); return p.skip() }); !errors.Is(err, context.Canceled) || n != 1 {
		t.Errorf("%d items, %v", n, err)
	}
}

// grow made a description double with each round when quotes were replaced in
// turn: a mark holds the first one, and the last makes new marks.
var grow = []string{"[…", "[…", "[…", "[…", "]]]]"}

func TestUnquote(t *testing.T) {
	quotes := func(qs ...string) (held []instance) {
		for _, q := range qs {
			held = append(held, instance{Evidence: scalar(q)})
		}
		return held
	}
	last := quotes(make([]string, maxHeld)...)
	last[maxHeld-1].Attack = "hunter2"
	for _, c := range []struct {
		desc string
		held []instance
		want string
	}{
		{"The page has hunter2 in it, twice: hunter2.", quotes("hunter2"), "The page has […] in it, twice: […]."},
		{"a hunter2", last, "a […]"},
		{"key=hunter2;", quotes("hunter2;", "key=hunter2"), "[…]"}, // they overlap
		{"key=hunter2;", quotes("key=", "hunter2"), "[…];"},
		{"[x] is […] and […]", quotes("[…", "[…]]", "x] is"), "[[…] […]] and […]]"},
		{"a = b", quotes("=", " = "), "a = b"},
		{"pässwörd!", quotes("pässwörd"), "[…]!"},
		{"", quotes("hunter2"), ""},
	} {
		if got, err := unquote(t.Context(), c.desc, c.held); got != c.want || err != nil {
			t.Errorf("%q: %q, want %q, %v", c.desc, got, c.want, err)
		}
	}
}

func TestParseHostile(t *testing.T) {
	in := input(t, "http://shop.test", dast.Full)
	password := fmt.Sprintf("%016x", rand.Uint64())
	big := strings.Repeat("A", 1<<20)
	one := func(edit func(a, i map[string]any)) engine.Output {
		t.Helper()
		a := xss("http://shop.test/search?q=1")
		edit(a, a["instances"].([]any)[0].(map[string]any))
		out, err := parse(t.Context(), strings.NewReader(doc(a, nil)), in)
		if err != nil {
			t.Fatal(err)
		}
		check(t, out, "http://shop.test/")
		return out
	}

	// A password the page showed: in the evidence, nowhere else.
	for _, id := range []string{"40012", "10010", "10062", "90022", "10024", "77"} {
		out := one(func(a, i map[string]any) {
			a["pluginid"], a["alertRef"] = id, id
			a["desc"] = "<p>The page has " + password + " in it.</p>"
			i["evidence"] = password
			if id != "40012" && id != "77" {
				i["param"] = password
			}
		})
		if len(out.Findings) != 1 {
			t.Fatal(id, out)
		}
		f := out.Findings[0]
		f.Evidence = nil
		if s := fmt.Sprintf("%+v", f); strings.Contains(s, password) {
			t.Errorf("%s: %s", id, s)
		}
	}

	for name, edit := range map[string]func(a, i map[string]any){
		"huge": func(a, i map[string]any) {
			for _, k := range []string{"name", "desc", "solution"} {
				a[k] = big
			}
			a["pluginid"] = "77"
			for _, k := range []string{"param", "attack", "evidence", "request-header", "response-header"} {
				i[k] = big
			}
			i["uri"] = "http://shop.test/" + big
		},
		"wrong types": func(a, i map[string]any) {
			a["name"], a["desc"], a["cweid"], a["riskcode"] = 7, []any{1}, map[string]any{}, nil
			i["param"], i["evidence"], i["request-header"] = true, map[string]any{"a": "b"}, 1.5
		},
		"markup and control characters": func(a, i map[string]any) {
			a["pluginid"], a["name"], a["desc"] = "77", "<script>x\u202e\x00", "<img src=x onerror=1>&lt;b&gt;"
			i["param"] = "a\x00\nb\u202e" + strings.Repeat("é", 400)
		},
	} {
		if out := one(edit); len(out.Findings) != 1 {
			t.Errorf("%s: %d findings", name, len(out.Findings))
		}
	}
	for name, edit := range map[string]func(a, i map[string]any){
		"other origin":   func(_, i map[string]any) { i["uri"] = "http://shop.test.evil.example/" },
		"user name":      func(_, i map[string]any) { i["uri"] = "http://a:b@shop.test/" },
		"method":         func(_, i map[string]any) { i["method"] = "GET\r\nX: y" },
		"false positive": func(a, _ map[string]any) { a["confidence"] = "0" },
		"rule id":        func(a, _ map[string]any) { a["pluginid"] = "../../x" },
		"the proxy's page": func(_, i map[string]any) {
			i["response-header"] = "HTTP/1.1 403 Forbidden\r\nX-Warden-Error: scope\r\n"
		},
	} {
		if out := one(edit); len(out.Findings) != 0 {
			t.Errorf("%s: %v", name, lines(out))
		}
	}
	for _, s := range []string{"", "[]", "{}", `{"site":{}}`, `{"site":[]}`, `{"site":[],"statistics":[]}`, `{"site":[{"alerts":[{"instances":[` + `"` + password + `"`, "<html>" + password} {
		if _, err := parse(t.Context(), strings.NewReader(s), in); err == nil || strings.Contains(err.Error(), password) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// check holds for whatever was parsed.
func check(t *testing.T, out engine.Output, base string) {
	t.Helper()
	seen := map[string]bool{}
	if len(out.Findings) > report.MaxFindings {
		t.Errorf("%d findings", len(out.Findings))
	}
	for _, f := range out.Findings {
		id := strings.Join([]string{f.RuleID, f.Method, f.Path, f.Param}, "\x00")
		if seen[id] {
			t.Errorf("twice: %q", id)
		}
		seen[id] = true
		if f.Tool != dast.ToolZAP || f.RuleID == "" || f.Title == "" || len(f.Title) > report.MaxTitle || len(f.Description) > report.MaxText || len(f.Remediation) > report.MaxText ||
			!slices.Contains(severity.All, f.Severity) || f.Confidence == "" || !regexp.MustCompile(`^[A-Z]{1,16}$`).MatchString(f.Method) ||
			!strings.HasPrefix(f.Path, "/") || len(f.Path) > 1024 || len([]rune(f.Param)) > 256 || f.URLCount < 1 ||
			strings.ContainsAny(f.Title+f.Description+f.Remediation+f.Path+f.Param, "\x00\x1b\u202e") ||
			f.SiteWide && (f.Path != "/" || f.Method != "GET" || f.Param != "") {
			t.Errorf("%.400q", fmt.Sprintf("%+v", f))
		}
		if !strings.HasPrefix(f.Evidence.URL, base) || strings.Contains(f.Evidence.URL, "#") {
			t.Errorf("URL %.100q", f.Evidence.URL)
		}
		for _, h := range []map[string]string{f.Evidence.RequestHeaders, f.Evidence.ResponseHeaders} {
			for k := range h {
				if !slices.Contains(dast.EvidenceHeaders, k) {
					t.Errorf("header %q", k)
				}
			}
		}
		if b, err := json.Marshal(f.Evidence); err != nil || len(b) > 65536 {
			t.Errorf("evidence of %d bytes: %v", len(b), err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, n := range []string{"full.json", "api.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(doc(xss("http://shop.test/a?b#c"), nil)))
	a := xss("http://shop.test/a")
	var is []any
	for n := range 60 {
		is = append(is, map[string]any{"uri": "http://shop.test/a", "method": "GET", "evidence": grow[n%len(grow)]})
	}
	a["desc"], a["instances"] = "[…", is
	f.Add([]byte(doc(a, nil)))
	in := input(f, "http://shop.test", dast.Full)
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := parse(t.Context(), bytes.NewReader(b), in)
		if err != nil {
			if len(out.Findings) != 0 || len(out.Rules) != 0 {
				t.Error("results next to an error")
			}
			return
		}
		check(t, out, "http://shop.test/")
		for id := range out.Rules {
			if _, r := rules.split(id); r != nil && r.active && out.Cut {
				t.Errorf("%q proven by a scan that was cut", id)
			}
			if p, _ := rules.split(id); p == "" {
				t.Errorf("rule %q proven", id)
			}
		}
	})
}

// FuzzUnquote: whatever the quotes, however often they come, none is left in
// the description, and it grows by a quarter at most (a mark for four bytes).
func FuzzUnquote(f *testing.F) {
	f.Add("[…", "[…", "]]]]", uint8(200))
	f.Add("a […]…]]] b", "…]]]", "]…]…", uint8(9))
	f.Add("The page has hunter2 in it", "hunter2", " in ", uint8(1))
	f.Add("aaaaaaaaaaa", "aaaa", "aaaaa", uint8(1))
	f.Fuzz(func(t *testing.T, desc, a, b string, times uint8) {
		desc = report.Text(desc, report.MaxText)
		held := []instance{}
		for range times {
			held = append(held, instance{Evidence: scalar(a)}, instance{Attack: scalar(a)}, instance{Evidence: scalar(b), Attack: scalar(a)})
		}
		got, err := unquote(t.Context(), desc, held)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) > len(desc)*5/4+1 || !utf8.ValidString(got) {
			t.Fatalf("%d bytes became %d", len(desc), len(got))
		}
		for _, q := range []string{a, b} {
			q = report.Text(q, report.MaxText)
			if times > 0 && len(q) >= 4 && slices.ContainsFunc(strings.Split(got, "[…]"), func(s string) bool { return strings.Contains(s, q) }) {
				t.Fatalf("%q still has %q", got, q)
			}
		}
	})
}
