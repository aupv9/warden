package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

func exampleInput() engine.Input {
	in := engine.Input{
		Origin: dast.Origin{Scheme: "https", Host: "shop.example", Port: 443}, Config: dast.DefaultConfig(), Minutes: 5,
		ProxyAddr: "10.0.0.2:3128", ProxyToken: strings.Repeat("tok", 12), CAPEM: []byte("ca"),
	}
	for i, e := range Examples() {
		info, _ := Parse(e.Body)
		in.Scenarios = append(in.Scenarios, engine.Scenario{Key: e.Key, Version: i + 1, Body: info.Canonical})
	}
	return in
}

func TestFilesAndSpec(t *testing.T) {
	in := exampleInput()
	files, err := Tool{}.Files(in)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	var r runInput
	if err := json.Unmarshal(files["run.json"], &r); err != nil || r.ProxyToken != in.ProxyToken || r.Seconds != 290 || len(r.Scenarios) != 6 {
		t.Fatalf("%+v %v", r, err)
	}
	s := Tool{}.Spec(in)
	if !s.Network || s.SarifFile() != "scenario.json" || s.Timeout.Minutes() < 5 || strings.Contains(fmt.Sprintf("%+v", s), in.ProxyToken) {
		t.Fatalf("%+v", s)
	}
	in.Retest = &engine.Retest{RuleID: "biz.voucher-once", Param: "rejected"}
	files, _ = Tool{}.Files(in)
	r = runInput{}
	if _ = json.Unmarshal(files["run.json"], &r); len(r.Scenarios) != 1 || r.Scenarios[0].Key != "voucher-once" {
		t.Fatalf("%+v", r.Scenarios)
	}
	in.Retest, in.Scenarios[0].Key = nil, "other"
	if _, err := (Tool{}).Files(in); err == nil {
		t.Error("a key that isn't the body's")
	}
}

// reportOf is a report in which every step went well and every assertion has
// the same result.
func reportOf(in engine.Input, res dast.ScenarioResult) report {
	var r report
	for _, s := range in.Scenarios {
		d, _ := parse(s.Body)
		sr := d.inconclusive(s.Version, "")
		for _, x := range slices.Concat(d.Setup, d.Steps) {
			sr.Steps = append(sr.Steps, stepReport{ID: x.ID, Status: 200, Actual: "status 200", OK: true})
		}
		for i := range sr.Asserts {
			sr.Asserts[i].Result, sr.Asserts[i].Actual = res, "status 200"
		}
		r.Scenarios = append(r.Scenarios, sr)
	}
	return r
}

func enc(v any) []byte { b, _ := json.Marshal(v); return b }

func TestParseReport(t *testing.T) {
	in := exampleInput()
	in.Spec = &apispec.API{Operations: []apispec.Operation{{Method: "GET", Path: "/orders/{orderId}"}}}
	out, err := parseReport(t.Context(), enc(reportOf(in, dast.Violated)), in)
	if err != nil || len(out.Findings) != 11 || len(out.Passed) != 0 || len(out.Outcomes) != 6 {
		t.Fatalf("%+v %v", out, err)
	}
	find := func(rule, param string) dast.Finding {
		i := slices.IndexFunc(out.Findings, func(f dast.Finding) bool { return f.RuleID == rule && f.Param == param })
		return out.Findings[i]
	}
	f := find("biz.order-access", "refused")
	if f.Method != "GET" || f.Path != "/orders/{orderId}" || f.Severity != severity.High || f.CWE[0] != "CWE-639" || f.Tool != "scenario" ||
		f.Evidence.URL != "https://shop.example/orders/{order_id}" || f.Evidence.Steps[3].Expected != "status 403 or 404" || f.Evidence.Status != 200 {
		t.Errorf("%+v\n%+v", f, f.Evidence)
	}
	// A comparison is where the later value was read.
	if f := find("biz.negative-quantity", "total-not-lower"); f.Method != "GET" || f.Path != "/carts/{id}" {
		t.Errorf("%+v", f)
	}
	out, _ = parseReport(t.Context(), enc(reportOf(in, dast.Passed)), in)
	if len(out.Findings) != 0 || len(out.Passed) != 9 || !out.Passed[[2]string{"biz.voucher-once", "rejected"}] {
		t.Errorf("%+v", out)
	}
	// A retest speaks of its own assertion only.
	in.Retest = &engine.Retest{RuleID: "biz.order-access", Param: "refused"}
	r := reportOf(in, dast.Violated)
	r.Scenarios = r.Scenarios[2:3]
	if r.Scenarios[0].Key != "order-access" {
		t.Fatal(r.Scenarios[0].Key)
	}
	if out, err = parseReport(t.Context(), enc(r), in); err != nil || len(out.Findings) != 1 || len(out.Outcomes) != 1 {
		t.Errorf("%+v %v", out, err)
	}
}

func TestHostileReport(t *testing.T) {
	in := exampleInput()
	for name, b := range map[string]string{
		"empty": "", "not json": "{", "array": "[]x", "unknown field": `{"scenarios":[],"sarif":1}`, "trailing": `{"scenarios":[]}{}`,
		"unknown scenario": `{"scenarios":[{"key":"other","version":1}]}`, "other version": `{"scenarios":[{"key":"admin-only","version":9}]}`,
		"twice": `{"scenarios":[{"key":"admin-only","version":1},{"key":"admin-only","version":1}]}`,
	} {
		if out, err := parseReport(t.Context(), []byte(b), in); err == nil {
			t.Errorf("%s: %+v", name, out)
		}
	}
	// What doesn't fit the scenario proves nothing and finds nothing.
	for name, change := range map[string]func(*scenarioReport){
		"no steps":        func(r *scenarioReport) { r.Steps = nil },
		"fewer asserts":   func(r *scenarioReport) { r.Asserts = r.Asserts[1:] },
		"other assert":    func(r *scenarioReport) { r.Asserts[0].ID = "x" },
		"other step":      func(r *scenarioReport) { r.Steps[0].ID = "x" },
		"unknown result":  func(r *scenarioReport) { r.Asserts[0].Result = "fine" },
		"status":          func(r *scenarioReport) { r.Steps[0].Status = -7 },
		"failed step":     func(r *scenarioReport) { r.Steps[0].OK = false },
		"unknown cleanup": func(r *scenarioReport) { r.Leftover = []stepReport{{ID: "x"}} },
	} {
		r := reportOf(in, dast.Passed)
		for i := range r.Scenarios {
			change(&r.Scenarios[i])
		}
		out, err := parseReport(t.Context(), enc(r), in)
		if err != nil || len(out.Passed)+len(out.Findings)+len(out.Rules) > 0 || len(out.Outcomes) != 6 ||
			out.Outcomes[0].Result != dast.Inconclusive || out.Outcomes[0].Reason == nil {
			t.Errorf("%s: %+v %v", name, out, err)
		}
	}
	if out, err := parseReport(t.Context(), []byte(`{"scenarios":[]}`), in); err != nil || out.Outcomes[5].Result != dast.Inconclusive {
		t.Errorf("%+v %v", out, err)
	}
	r := reportOf(in, dast.Violated)
	r.Scenarios[0].Asserts[0].Actual = "a\r\nb\x00\u202e" + strings.Repeat("é", 9999)
	out, err := parseReport(t.Context(), enc(r), in)
	if m := out.Findings[0].Evidence.Match; err != nil || len(m) > maxCell || strings.ContainsAny(m, "\r\n\x00\u202e") || !utf8.ValidString(m) {
		t.Errorf("%q", m)
	}
	big := t.TempDir() + "/big"
	f, _ := os.Create(big)
	_ = f.Truncate(maxReport + 1)
	_ = f.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := parseReport(ctx, []byte(`{"scenarios":[]}`), in); !errors.Is(err, context.Canceled) || len(out.Outcomes) > 0 {
		t.Error("read on after the scan was stopped", err)
	}
	if _, err := (Tool{}).Parse(t.Context(), big, in); err == nil {
		t.Error("too large")
	}
}

// The largest results still fit the columns they are stored in.
func TestSizes(t *testing.T) {
	long := func(s string, n int) string { return s + strings.Repeat("x", n-len(s)) }
	var steps, asserts, down strings.Builder
	path := long("/", 500) + "PATH"
	for i := range maxSteps {
		fmt.Fprintf(&steps, "  - {id: %s, as: ann, request: {method: DELETE, path: %s}}\n", long(fmt.Sprintf("s%d-", i), 40), path)
		fmt.Fprintf(&down, "  - {id: %s, as: ann, request: {method: DELETE, path: %s}}\n", long(fmt.Sprintf("d%d-", i), 40), path)
		fmt.Fprintf(&asserts, "  - {id: %s, step: %s, status: 403}\n", long(fmt.Sprintf("a%d-", i), 40), long("s0-", 40))
	}
	setup := strings.ReplaceAll(steps.String(), "id: s", "id: p")
	in := exampleInput()
	in.Scenarios = nil
	for i := range maxScenarios {
		key := long(fmt.Sprintf("k%d-", i), 64)
		body := strings.Replace(scen("setup:\n"+setup+"teardown:\n"+down.String(), steps.String(), asserts.String()), "key: a", "key: "+key, 1)
		if i > 0 { // one with long paths is enough
			body = strings.ReplaceAll(body, path, "/")
		}
		info, probs := Parse([]byte(body))
		if len(probs) > 0 {
			t.Fatal(probs)
		}
		in.Scenarios = append(in.Scenarios, engine.Scenario{Key: key, Version: 1, Body: info.Canonical})
	}
	r := reportOf(in, dast.Violated)
	for i := range r.Scenarios {
		s := &r.Scenarios[i]
		s.Reason = strings.Repeat(`"`, 500)
		for j := range s.Steps {
			s.Steps[j].Actual = strings.Repeat(`"`, 500)
		}
		for j := range s.Asserts {
			s.Asserts[j].Actual = strings.Repeat(`"`, 500)
		}
		s.Asserts[0].Result = dast.Inconclusive
		d, _ := parse(in.Scenarios[i].Body)
		for _, x := range d.Teardown {
			s.Leftover = append(s.Leftover, stepReport{ID: x.ID, Actual: strings.Repeat(`"`, 500)})
		}
	}
	b := enc(r)
	if len(b) > maxReport {
		t.Errorf("a report of %d bytes", len(b))
	}
	out, err := parseReport(t.Context(), b, in)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(enc(out.Outcomes)); n > 45<<10 || len(out.Outcomes) != maxScenarios || len(out.Warnings) > 25 {
		t.Errorf("outcomes of %d bytes, %d warnings", n, len(out.Warnings))
	}
	if n := len(enc(out.Findings[0].Evidence)); n > 60<<10 || len(out.Findings[0].Evidence.Steps) > dast.MaxEvidenceSteps {
		t.Errorf("evidence of %d bytes", n)
	}
}

// FuzzReport: a hostile report never names what wasn't run, proves a race
// fixed, contradicts itself or carries text that isn't fit to be shown.
func FuzzReport(f *testing.F) {
	in := exampleInput()
	for _, res := range []dast.ScenarioResult{dast.Passed, dast.Violated, dast.Inconclusive} {
		f.Add(enc(reportOf(in, res)))
	}
	f.Add([]byte(`{"scenarios":[{"key":"admin-only","version":1,"reason":"\u202e","steps":[],"asserts":[],"leftover":[]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := parseReport(t.Context(), b, in)
		if err != nil {
			return
		}
		if len(out.Outcomes) != len(in.Scenarios) {
			t.Fatalf("%d outcomes", len(out.Outcomes))
		}
		text := func(s string, limit int) {
			if len(s) > limit || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !printable(r) || r == '\n' }) {
				t.Fatalf("text %q", s)
			}
		}
		for i, o := range out.Outcomes {
			rule := "biz." + o.Key
			if o.Key != in.Scenarios[i].Key || o.Version != in.Scenarios[i].Version {
				t.Fatalf("%+v", o)
			}
			if o.Result == dast.Inconclusive && (o.Reason == nil || out.Rules[rule]) {
				t.Fatalf("%+v", o)
			}
			if o.Reason != nil {
				text(*o.Reason, 200)
			}
			for _, a := range o.Asserts {
				if out.Passed[[2]string{rule, a.ID}] && (a.Result != dast.Passed || o.Key == "withdraw-race") {
					t.Fatalf("proof from %+v", o)
				}
			}
			for _, l := range o.Leftover {
				text(l, 300)
			}
		}
		for _, x := range out.Findings {
			if out.Passed[[2]string{x.RuleID, x.Param}] || !out.Rules[x.RuleID] || x.Confidence != dast.High || !strings.HasPrefix(x.Path, "/") {
				t.Fatalf("%+v", x)
			}
			for _, s := range x.Evidence.Steps {
				text(s.Actual, maxCell)
				text(s.Expected, maxCell)
			}
		}
	})
}

func shopAPI() *apispec.API {
	str := func(format string) *apispec.Schema { return &apispec.Schema{Type: "string", Format: format} }
	id := func(n string) []apispec.Param {
		return []apispec.Param{{Name: n, In: "path", Required: true, Schema: str("uuid")}}
	}
	one := 1.0
	order := &apispec.Schema{Type: "object", Required: []string{"sku", "quantity", "contact"}, Properties: map[string]*apispec.Schema{
		"sku": {Type: "string", Example: "MUG {1}"}, "quantity": {Type: "integer", Minimum: &one}, "contact": str("email"),
		"gift": {Type: "boolean"}, "notes": {Type: "array", Items: str("")},
	}}
	return &apispec.API{Format: "openapi", Operations: []apispec.Operation{
		{Method: "GET", Path: "/orders", Secured: true},
		{Method: "POST", Path: "/orders", Secured: true, Body: order, BodyType: "application/json"},
		{Method: "GET", Path: "/orders/{orderId}", Secured: true, Params: id("orderId")},
		{Method: "DELETE", Path: "/orders/{orderId}", Secured: true, Params: id("orderId")},
		{Method: "GET", Path: "/invoices", Secured: true, Params: []apispec.Param{{Name: "year", In: "query", Required: true, Schema: &apispec.Schema{Type: "integer", Example: 2026.0}}}},
		{Method: "GET", Path: "/invoices/{id}.pdf", Secured: true, Params: id("id")},
		{Method: "GET", Path: "/invoices/{id}", Secured: true, Params: id("id")},
		{Method: "GET", Path: "/teams/{team-id}/members/{member-id}", Secured: true},
		{Method: "PUT", Path: "/admin/users/{id}/role", Secured: true, Params: id("id"), BodyType: "application/x-www-form-urlencoded",
			Body: &apispec.Schema{Type: "object", Properties: map[string]*apispec.Schema{"role": {Type: "string", Enum: []any{"admin"}}}}},
		{Method: "POST", Path: "/admin/reports", Secured: true},
		{Method: "GET", Path: "/public/{id}", Params: id("id")},
		{Method: "GET", Path: "/signed/{id}", Secured: true, Params: append(id("id"), apispec.Param{Name: "X-Signature", In: "header", Required: true})},
	}}
}

func TestDrafts(t *testing.T) {
	why := func(s []Skipped, method, path string) string {
		for _, x := range s {
			if x.Method == method && x.Path == path {
				return x.Reason
			}
		}
		return ""
	}
	drafts, skipped := Drafts("bola", shopAPI(), "alice", "bob", nil)
	keys := map[string]string{}
	for _, d := range drafts {
		in, probs := Parse(d.Body)
		if len(probs) > 0 || in.Key != d.Key || in.Title != d.Title || !slices.Equal(in.Actors, []string{"alice", "bob"}) || in.CWE[0] != "CWE-639" {
			t.Errorf("%+v %+v\n%s", in, probs, d.Body)
		}
		keys[d.Key] = string(d.Body)
	}
	if len(keys) != 4 {
		t.Fatalf("%d drafts: %+v", len(keys), skipped)
	}
	for _, want := range []string{"order_id: /id", "MUG {{1}}", "{new_email}", "method: DELETE", "id: allowed", "# - The new object's id"} {
		if !strings.Contains(keys["bola-get-orders-orderid"], want) {
			t.Errorf("no %q in\n%s", want, keys["bola-get-orders-orderid"])
		}
	}
	if s := keys["bola-get-invoices-id"]; !strings.Contains(s, "id: /0/id") || !strings.Contains(s, `year: "2026"`) {
		t.Error(s)
	}
	if s := keys["bola-get-teams-team-id-members-member-id"]; !strings.Contains(s, "REPLACE-ME") {
		t.Error(s)
	}
	for _, c := range [][3]string{
		{"GET", "/orders", "names no object"}, {"POST", "/orders", "only reading"},
		{"GET", "/public/{id}", "no sign-in"}, {"GET", "/signed/{id}", "X-Signature"},
	} {
		if got := why(skipped, c[0], c[1]); !strings.Contains(got, c[2]) {
			t.Errorf("%v: %q", c, got)
		}
	}

	drafts, skipped = Drafts("bfla", shopAPI(), "root", "bob", [][2]string{
		{"PUT", "/admin/users/{id}/role"}, {"POST", "/admin/reports"}, {"DELETE", "/orders/{orderId}"}, {"GET", "/orders"}, {"GET", "/nope"}, {"GET", "/nope"},
	})
	if len(drafts) != 4 || len(skipped) != 1 || skipped[0].Reason == "" {
		t.Fatalf("%+v %+v", drafts, skipped)
	}
	for _, d := range drafts {
		s := string(d.Body)
		// Without a known object a 404 proves nothing.
		if known := strings.Contains(d.Key, "orders"); strings.Contains(s, "[403, 404]") != known || !strings.Contains(s, "CWE-862") {
			t.Errorf("%s", s)
		}
	}
	if d, s := Drafts("bfla", shopAPI(), "bob", "anonymous", [][2]string{{"GET", "/orders"}}); len(d) != 1 || !bytes.Contains(d[0].Body, []byte("[401, 403, 404]")) {
		t.Errorf("%+v %+v", d, s)
	}
	for _, kind := range []string{"bola", "bfla", "x"} {
		if d, _ := Drafts(kind, nil, "a", "b", nil); len(d) != 0 {
			t.Error(d)
		}
	}
	if d, _ := Drafts("x", shopAPI(), "a", "b", nil); len(d) != 0 {
		t.Error(d)
	}
	if d, s := Drafts("bola", shopAPI(), "a", "a", nil); len(d) != 0 || len(s) == 0 {
		t.Error(d)
	}
}

// Drafts of a hostile description still parse, or are skipped.
func FuzzDrafts(f *testing.F) {
	f.Add("/a/{b}", "x", "y")
	f.Add("/a/{b}/../{b}", "{", "\n# x\nkey: b")
	f.Add("/{}{}/{a-b}{a_b}", "\u202e", "1e3")
	f.Add("//x/{"+strings.Repeat("a", 200)+"}", "no", "- ")
	f.Fuzz(func(t *testing.T, path, name, example string) {
		api := &apispec.API{Operations: []apispec.Operation{
			{Method: "GET", Path: path, Secured: true, Params: []apispec.Param{{Name: name, In: "query", Required: true, Schema: &apispec.Schema{Type: "string", Example: example}}}},
			{Method: "PATCH", Path: path, Secured: true, BodyType: "application/json", Body: &apispec.Schema{Type: "object",
				Properties: map[string]*apispec.Schema{name: {Enum: []any{example}}, "n": {Example: json.Number(example)}}}},
		}}
		for _, kind := range []string{"bola", "bfla"} {
			drafts, skipped := Drafts(kind, api, "ann", "bob", nil)
			if len(drafts)+len(skipped) != 2 {
				t.Fatalf("%d drafts, %d skipped", len(drafts), len(skipped))
			}
			for _, d := range drafts {
				in, probs := Parse(d.Body)
				// Trying a change needs no owner, unless it reads something first.
				if len(probs) > 0 || in.Key != d.Key || !slices.Equal(in.Actors, []string{"ann", "bob"}) && (kind == "bola" || !slices.Equal(in.Actors, []string{"bob"})) {
					t.Fatalf("%+v\n%s", probs, d.Body)
				}
			}
		}
	})
}
