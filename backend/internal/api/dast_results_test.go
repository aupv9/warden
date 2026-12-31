package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

// dastIssue adds an open issue of target shop.
func (e *env) dastIssue(severity, method, path, confidence string, cwe ...string) uuid.UUID {
	id := e.f.AddIssue(e.web, severity, "open", nil)
	e.f.SetIssue(id, func(i *servicetest.IssueRow) {
		i.Tool, i.RuleID, i.Target, i.CWE, i.Retestable = dast.ToolZAP, "zap.40018", dast.TargetName("shop"), cwe, true
		i.HTTP = &service.IssueHTTP{Method: method, Path: path, Confidence: confidence}
	})
	return id
}

func idSet(items []any) string {
	var out []string
	for _, i := range items {
		out = append(out, i.(map[string]any)["id"].(string))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func uuidSet(l ...uuid.UUID) string {
	var out []string
	for _, id := range l {
		out = append(out, id.String())
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestDASTScanReadModel(t *testing.T) {
	e, target, _ := scenarioEnv(t)
	sc := e.f.AddDASTScan(target, e.u[dev], "completed", dast.Full, &dast.Summary{Requests: 12, Auth: dast.AuthOK})
	r := e.do("GET", "/scans/"+sc.String(), viewer, nil)
	e.expect(r, 200, "")
	d, _ := r.obj()["dast"].(map[string]any)
	conforms(t, "Scan", r.obj())
	conforms(t, "DastScanInfo", d)
	conforms(t, "DastSummary", d["summary"].(map[string]any))
	if r.obj()["kind"] != "dast" || r.obj()["target"] != "(dast) shop" || fmt.Sprint(r.obj()["tools"]) != "[zap nuclei tls]" ||
		d["target_key"] != "shop" || d["profile"] != "full" || d["retest_issue_id"] != nil {
		t.Fatal(r.body)
	}
	plain := e.f.AddScan(e.web, e.u[dev], "completed", 10)
	if r := e.do("GET", "/scans/"+plain.String(), viewer, nil); r.obj()["dast"] != nil {
		t.Fatal(r.body)
	}
	if r := e.do("GET", "/projects/"+e.web.String()+"/scans", viewer, nil); len(r.items()) != 2 {
		t.Fatal(r.body)
	}

	// No upload, no start: a dynamic scan isn't made here.
	r = e.do("POST", "/projects/"+e.web.String()+"/scans", dev, map[string]any{"kind": "dast", "file_name": "a.zip", "file_size": 1,
		"sha256": strings.Repeat("a", 64)})
	e.expect(r, 422, "VALIDATION_FAILED")
	if f := r.Error.Metadata["fields"].(map[string]any); f["kind"] == nil {
		t.Fatal(r.body)
	}
	for _, tool := range dast.Tools {
		e.expect(e.do("POST", "/projects/"+e.web.String()+"/scans", dev, map[string]any{"tools": []string{tool}, "file_name": "a.zip", "file_size": 1,
			"sha256": strings.Repeat("a", 64)}), 422, "VALIDATION_FAILED")
	}
	e.expect(e.do("POST", "/scans/"+sc.String()+"/start", dev, nil), 409, "CONFLICT")

	running := e.f.AddDASTScan(target, e.u[dev], "running", dast.Full, nil)
	e.expect(e.do("POST", "/scans/"+running.String()+"/cancel", viewer, nil), 403, "FORBIDDEN")
	e.expect(e.do("POST", "/scans/"+running.String()+"/cancel", dev, nil), 200, "")

	// Targets lists.
	for _, p := range []string{"/targets?kind=dast", "/projects/" + e.web.String() + "/targets"} {
		r := e.do("GET", p, viewer, nil)
		e.expect(r, 200, "")
		if !slices.ContainsFunc(r.items(), func(i any) bool {
			m := i.(map[string]any)
			return m["target"] == "(dast) shop" && m["kind"] == "dast"
		}) {
			t.Fatal(p, r.body)
		}
	}
	if r := e.do("GET", "/targets?kind=image", viewer, nil); len(r.items()) != 0 {
		t.Fatal(r.body)
	}
	e.expect(e.do("GET", "/targets?kind=zap", viewer, nil), 422, "VALIDATION_FAILED")
}

func TestDASTGate(t *testing.T) {
	e, target, _ := scenarioEnv(t)
	cut := dast.CutTime
	gate := func(sc uuid.UUID, q string) map[string]any {
		r := e.do("GET", "/scans/"+sc.String()+"/gate"+q, dev, nil)
		e.expect(r, 200, "")
		conforms(t, "Gate", r.obj())
		return r.obj()
	}
	clean := e.f.AddDASTScan(target, e.u[dev], "completed", dast.Full, &dast.Summary{Endpoints: 9, MinEndpoints: 9})
	if g := gate(clean, ""); g["pass"] != true || g["problem"] != nil {
		t.Fatal(g)
	}
	// Without a single issue, a scan that didn't look doesn't pass.
	for want, s := range map[string]*dast.Summary{"truncated": {Truncated: &cut}, "auth": {Auth: dast.AuthFailed},
		"coverage": {Endpoints: 1, MinEndpoints: 2}, "inconclusive": {Scenarios: []dast.ScenarioOutcome{{Key: "a", Result: dast.Inconclusive}}}} {
		if g := gate(e.f.AddDASTScan(target, e.u[dev], "completed", dast.Full, s), ""); g["pass"] != false || g["problem"] != want {
			t.Fatal(want, g)
		}
	}
	if g := gate(e.f.AddDASTScan(target, e.u[dev], "partial", dast.Full, &dast.Summary{Endpoints: 9, MinEndpoints: 9}), ""); g["pass"] != false || g["problem"] != "tools" {
		t.Fatal(g)
	}
	if g := gate(e.f.AddDASTScan(target, e.u[dev], "completed", dast.Full, nil), ""); g["pass"] != false || g["problem"] != "truncated" {
		t.Fatal(g)
	}

	// Low confidence: counted, never blocking, not even in KEV.
	guess := e.dastIssue("critical", "GET", "/a", "low")
	e.f.SetIssue(guess, func(i *servicetest.IssueRow) { i.CVE = []string{"CVE-2024-0001"} })
	kev := e.f.Now
	e.f.SetIntel("CVE-2024-0001", servicetest.IntelRow{KEVAdded: &kev})
	e.f.AddOccurrence(guess, clean)
	g := gate(clean, "?fail_on=low&fail_on_kev=true")
	if g["pass"] != true || len(g["blocking"].([]any)) != 0 || g["counts"].(map[string]any)["critical"] != 1.0 || g["kev"] != 1.0 {
		t.Fatal(g)
	}
	sure := e.dastIssue("high", "GET", "/b", "medium")
	e.f.AddOccurrence(sure, clean)
	g = gate(clean, "")
	if g["pass"] != false || idSet(g["blocking"].([]any)) != sure.String() || g["problem"] != nil {
		t.Fatal(g)
	}
}

func TestDASTIssues(t *testing.T) {
	e, _, _ := scenarioEnv(t)
	iss := e.dastIssue("high", "GET", "/api/v1/users/{id}/orders", "high", "CWE-89")
	plain := e.dastIssue("low", "GET", "/", "medium")
	other := e.dastIssue("low", "GET", "/", "medium")
	e.f.SetIssue(other, func(i *servicetest.IssueRow) { i.Target, i.Retestable = dast.TargetName("web"), false })
	static := func(severity, status, tool, snippet, file, cwe string) uuid.UUID {
		id := e.f.AddIssue(e.web, severity, status, nil)
		e.f.SetIssue(id, func(i *servicetest.IssueRow) {
			i.Tool, i.Snippet, i.FilePath, i.CWE = tool, &snippet, &file, []string{cwe}
		})
		return id
	}
	worst := static("critical", "open", "opengrep", "db.query(q)", "db.py", "CWE-89")
	route := static("low", "in_progress", "opengrep", `r.GET("/:id/orders", h)`, "routes.go", "CWE-89")
	static("critical", "fixed", "opengrep", "/orders", "a.py", "CWE-89")
	static("critical", "open", "opengrep", "/orders", "a.py", "CWE-79")
	image := e.f.AddIssue(e.web, "high", "open", nil)
	e.f.SetIssue(image, func(i *servicetest.IssueRow) { i.Target, i.Tool = "ghcr.io/acme/api", "trivy" })
	elsewhere := e.f.AddIssue(e.api, "critical", "open", nil)
	e.f.SetIssue(elsewhere, func(i *servicetest.IssueRow) { i.CWE = []string{"CWE-89"} })

	before := e.f.IssueRow(worst)
	r := e.do("GET", "/issues/"+iss.String(), dev, nil)
	e.expect(r, 200, "")
	conforms(t, "Issue", r.obj())
	conforms(t, "HttpLocation", r.obj()["http"].(map[string]any))
	if r.obj()["http_method"] != "GET" || r.obj()["http_path"] != "/api/v1/users/{id}/orders" || r.obj()["can_retest"] != true {
		t.Fatal(r.body)
	}
	rel := r.obj()["related"].([]any)
	if len(rel) != 2 {
		t.Fatal(rel)
	}
	a, b := rel[0].(map[string]any), rel[1].(map[string]any)
	conforms(t, "RelatedIssue", a)
	if a["id"] != route.String() || a["reason"] != "cwe_route" || b["id"] != worst.String() || b["reason"] != "cwe" {
		t.Fatal(rel)
	}
	if after := e.f.IssueRow(worst); after.Version != before.Version || after.Status != before.Status {
		t.Fatal("a suggestion changed an issue")
	}
	// can_retest: the role and the target.
	if r := e.do("GET", "/issues/"+iss.String(), viewer, nil); r.obj()["can_retest"] != false {
		t.Fatal(r.body)
	}
	if r := e.do("GET", "/issues/"+other.String(), dev, nil); r.obj()["can_retest"] != false {
		t.Fatal(r.body)
	}
	r = e.do("GET", "/issues/"+worst.String(), dev, nil)
	if r.obj()["http"] != nil || r.obj()["http_path"] != nil || len(r.obj()["related"].([]any)) != 0 || r.obj()["can_retest"] != false {
		t.Fatal(r.body)
	}
	// Never more than ten.
	for range 12 {
		static("info", "open", "opengrep", "", "x.py", "CWE-89")
	}
	if r := e.do("GET", "/issues/"+iss.String(), dev, nil); len(r.obj()["related"].([]any)) != 10 {
		t.Fatal(r.body)
	}

	list := func(q string) []any {
		t.Helper()
		r := e.do("GET", "/issues"+q, viewer, nil)
		e.expect(r, 200, "")
		return r.items()
	}
	for q, want := range map[string]string{
		"?source=dast":                      uuidSet(iss, plain, other),
		"?dast_target=shop":                 uuidSet(iss, plain),
		"?dast_target=web&source=dast":      uuidSet(other),
		"?dast_target=nope":                 "",
		"?tool=zap&severity=high":           uuidSet(iss),
		"?tool=nuclei":                      "",
		"?source=image":                     uuidSet(image),
		"?source=image&dast_target=":        uuidSet(image),
		"?source=dast&target=ghcr.io/x/api": "",
	} {
		if got := idSet(list(q)); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
	conforms(t, "IssueSummary", list("?source=dast")[0].(map[string]any))
	for _, q := range []string{"?source=zap", "?dast_target=Shop", "?dast_target=a--%25", "?dast_target=" + strings.Repeat("a", 41), "?dast_target=shop&source=code"} {
		e.expect(e.do("GET", "/issues"+q, viewer, nil), 422, "VALIDATION_FAILED")
	}

	// Export: new columns at the end, the path guarded like any other cell.
	e.f.SetIssue(plain, func(i *servicetest.IssueRow) {
		i.HTTP = &service.IssueHTTP{Method: "POST", Path: "=HYPERLINK(\"http://evil\")\r\n/x", Confidence: "low"}
	})
	if n := len(exportColumns); strings.Join(exportColumns[n-3:], " ") != "updated_at http_method http_path" {
		t.Fatal(exportColumns)
	}
	rows := readCSV(t, e.export("?dast_target=shop&severity=low", dev))
	if len(rows) != 1 || rows[0][17] != "POST" || rows[0][18] != "'=HYPERLINK(\"http://evil\")  /x" {
		t.Fatalf("%q", rows)
	}
	last := e.f.AuditLog()[len(e.f.AuditLog())-1]
	if last.Action != "issues.exported" || last.Data["dast_target"] != "shop" || last.Data["source"] != "dast" {
		t.Fatal(last)
	}
}

func TestDASTAssignRule(t *testing.T) {
	e := newEnv(t)
	rule := func(tool string) map[string]any {
		return map[string]any{"items": []any{map[string]any{"match": map[string]any{"tool": tool}, "assignee_id": e.u[dev].String()}}}
	}
	for _, tool := range dast.Tools {
		e.expect(e.do("PUT", "/projects/"+e.web.String()+"/assign-rules", lead, rule(tool)), 200, "")
	}
	e.expect(e.do("PUT", "/projects/"+e.web.String()+"/assign-rules", lead, rule("burp")), 422, "VALIDATION_FAILED")
}
