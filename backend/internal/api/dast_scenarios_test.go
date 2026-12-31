package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

// scenarioEnv has a staging target "shop" in WEB with actors alice and bob.
func scenarioEnv(t *testing.T, opts ...func(*service.Config)) (*env, uuid.UUID, string) {
	e := newEnv(t, append(opts, func(c *service.Config) { c.ParseScenario = servicetest.ParseScenario })...)
	id := e.f.AddScenarioTarget(e.web, "shop", "bob", "alice")
	return e, id, "/projects/" + e.web.String() + "/dast/targets/" + id.String()
}

// conforms checks obj's keys against a schema of the OpenAPI document: every
// one of ours lists all its properties as required and allows no other.
func conforms(t *testing.T, schema string, obj map[string]any) {
	t.Helper()
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string       `json:"required"`
				Properties map[string]any `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openAPI, &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Components.Schemas[schema]
	if len(s.Properties) == 0 {
		t.Fatalf("no schema %s", schema)
	}
	for _, k := range s.Required {
		if _, ok := obj[k]; !ok {
			t.Errorf("%s: %s missing", schema, k)
		}
	}
	for k := range obj {
		if _, ok := s.Properties[k]; !ok {
			t.Errorf("%s: %s is not documented", schema, k)
		}
	}
}

func scenarioBody(key string, extra ...string) string {
	return "# internal-note\nid: " + key + "\ntitle: Title of " + key + "\nactors: alice bob\nmethods: GET POST\n" + strings.Join(extra, "\n")
}

func (e *env) createScenario(base, who, key string) map[string]any {
	e.t.Helper()
	r := e.do("POST", base+"/scenarios", who, map[string]any{"body": scenarioBody(key)})
	e.expect(r, 201, "")
	conforms(e.t, "DastScenario", r.obj())
	return r.obj()
}

func problems(r resp) []string {
	if r.Error == nil {
		return nil
	}
	var out []string
	l, _ := r.Error.Metadata["problems"].([]any)
	for _, p := range l {
		out = append(out, p.(map[string]any)["message"].(string))
	}
	return out
}

func TestDASTScenarioLifecycle(t *testing.T) {
	e, target, base := scenarioEnv(t)
	sc := e.createScenario(base, owner, "no-idor")
	if sc["rule_id"] != "biz.no-idor" || sc["version"] != 1.0 || sc["approved"] != false || sc["enabled"] != true || sc["can_approve"] != false ||
		sc["title"] != "Title of no-idor" || sc["severity"] != "high" || sc["target_id"] != target.String() ||
		fmt.Sprint(sc["actors"], sc["methods"]) != "[alice bob] [GET POST]" || sc["last_result"] != nil ||
		strings.Contains(sc["body"].(string), "internal-note") {
		t.Fatal(sc)
	}
	path := base + "/scenarios/" + sc["id"].(string)
	approve := func(who string, v int) resp { return e.do("POST", path+"/approve", who, map[string]any{"version": v}) }

	// Same key: 409. The list is by key and has no bodies.
	e.expect(e.do("POST", base+"/scenarios", owner, map[string]any{"body": scenarioBody("no-idor")}), 409, "CONFLICT")
	e.createScenario(base, lead, "a-first")
	l := e.do("GET", base+"/scenarios", viewer, nil)
	if len(l.items()) != 2 || l.items()[0].(map[string]any)["key"] != "a-first" {
		t.Fatal(l.body)
	}
	conforms(t, "DastScenarioSummary", l.items()[0].(map[string]any))

	// Approval: only a security lead, only the current version, never one's own.
	e.expect(approve(owner, 1), 403, "FORBIDDEN")
	e.expect(approve(dev, 1), 403, "FORBIDDEN")
	e.expect(approve(admin, 1), 403, "FORBIDDEN")
	e.expect(e.do("POST", path+"/approve", lead, map[string]any{}), 422, "VALIDATION_FAILED")
	e.expect(approve(lead, 2), 409, "VERSION_CONFLICT")
	if r := e.do("GET", path, lead, nil); r.obj()["can_approve"] != true {
		t.Fatal(r.body)
	}
	r := approve(lead, 1)
	e.expect(r, 200, "")
	if o := r.obj(); o["approved"] != true || o["approved_by"].(map[string]any)["email"] != lead || o["approved_at"] == nil {
		t.Fatal(r.body)
	}
	e.expect(approve(lead, 1), 200, "") // no second audit entry

	// Disabling keeps the version and its approval.
	r = e.do("PATCH", path, owner, map[string]any{"version": 1, "enabled": false})
	if e.expect(r, 200, ""); r.obj()["enabled"] != false || r.obj()["approved"] != true || r.obj()["version"] != 1.0 {
		t.Fatal(r.body)
	}
	// So does sending the same scenario with other comments.
	r = e.do("PATCH", path, owner, map[string]any{"version": 1, "body": "# other\n" + scenarioBody("no-idor")})
	if e.expect(r, 200, ""); r.obj()["version"] != 1.0 || r.obj()["approved"] != true {
		t.Fatal(r.body)
	}
	// A new body is a new version nobody approved, whoever wrote it.
	r = e.do("PATCH", path, lead, map[string]any{"version": 1, "body": scenarioBody("no-idor", "step: DELETE /everything")})
	if e.expect(r, 200, ""); r.obj()["version"] != 2.0 || r.obj()["approved"] != false || r.obj()["approved_by"] != nil || r.obj()["can_approve"] != false {
		t.Fatal(r.body)
	}
	e.expect(approve(lead, 1), 409, "VERSION_CONFLICT") // what was read isn't what is there
	e.expect(approve(lead, 2), 403, "FORBIDDEN")        // the lead wrote it, though not version 1
	e.expect(e.do("PATCH", path, owner, map[string]any{"version": 1, "enabled": true}), 409, "VERSION_CONFLICT")
	// The key can't change.
	r = e.do("PATCH", path, owner, map[string]any{"version": 2, "body": scenarioBody("other")})
	e.expect(r, 422, "SCENARIO_INVALID")

	// History, newest first, with who approved what.
	r = e.do("GET", path+"/versions?limit=1", viewer, nil)
	e.expect(r, 200, "")
	conforms(t, "DastScenarioVersion", r.items()[0].(map[string]any))
	if r.items()[0].(map[string]any)["version"] != 2.0 || r.obj()["next_cursor"] == nil {
		t.Fatal(r.body)
	}
	r = e.do("GET", path+"/versions?limit=1&cursor="+r.obj()["next_cursor"].(string), viewer, nil)
	if v := r.items()[0].(map[string]any); v["version"] != 1.0 || v["approved_by"] == nil || r.obj()["next_cursor"] != nil {
		t.Fatal(r.body)
	}
	e.expect(e.do("GET", path+"/versions?limit=0", viewer, nil), 422, "VALIDATION_FAILED")
	e.expect(e.do("GET", path+"/versions?cursor=x", viewer, nil), 422, "VALIDATION_FAILED")

	// Delete: gone, and the key is free.
	e.expect(e.do("DELETE", path, dev, nil), 403, "FORBIDDEN")
	e.expect(e.do("DELETE", path, owner, nil), 204, "")
	for _, m := range []string{"GET", "DELETE"} {
		e.expect(e.do(m, path, owner, nil), 404, "NOT_FOUND")
	}
	e.expect(e.do("GET", path+"/versions", owner, nil), 404, "NOT_FOUND")
	e.expect(approve(lead, 2), 404, "NOT_FOUND")
	e.createScenario(base, owner, "no-idor")

	var actions []string
	for _, a := range e.f.AuditLog() {
		if strings.HasPrefix(a.Action, "dast_scenario.") {
			actions = append(actions, strings.TrimPrefix(a.Action, "dast_scenario."))
			raw, _ := json.Marshal(a.Data)
			if len(a.Data) != 5 || strings.Contains(string(raw), "everything") || strings.Contains(string(raw), "Title") || a.Data["sha256"] == "" {
				t.Fatalf("%s: %s", a.Action, raw)
			}
		}
	}
	if got := strings.Join(actions, " "); got != "created created approved disabled updated deleted created" {
		t.Fatal(got)
	}
}

func TestDASTScenarioRefused(t *testing.T) {
	e, target, base := scenarioEnv(t)
	config := func(change func(*dast.Config)) {
		e.f.SetScenarioTarget(target, func(r *servicetest.ScenarioTargetRow) { change(&r.Config) })
	}
	config(func(c *dast.Config) { c.IncludePaths, c.ExcludePaths = []string{"/api"}, []string{"/api/admin"} })
	post := func(who, body string) resp { return e.do("POST", base+"/scenarios", who, map[string]any{"body": body}) }
	secret := "gh" + "p_" + strings.Repeat("aB3", 12)
	for name, c := range map[string]struct{ body, want string }{
		"parser":  {"id: x\nbad\n", "bad line"},
		"key":     {scenarioBody("UPPER"), "the id must be"},
		"title":   {scenarioBody("x", "title: "+strings.Repeat("t", 201)), "the title must be"},
		"level":   {scenarioBody("x", "severity: urgent"), "the severity must be"},
		"actor":   {scenarioBody("x", "actors: alice mallory"), `no credential for actor "mallory"`},
		"method":  {scenarioBody("x", "methods: GET DELETE"), "don't allow the method DELETE"},
		"path":    {scenarioBody("x", "paths: /api/a /login/{id}"), "the path /login/{id} is outside the target's scope"},
		"exclude": {scenarioBody("x", "paths: /api/a /api/admin/{id}"), "the path /api/admin/{id} is outside"},
		"secret":  {scenarioBody("x", "header: "+secret), "looks like it holds a GitHub token"},
		"comment": {scenarioBody("x", "# "+secret), "looks like it holds a GitHub token"},
	} {
		r := post(owner, c.body)
		e.expect(r, 422, "SCENARIO_INVALID")
		if ps := problems(r); len(ps) != 1 || !strings.Contains(ps[0], c.want) {
			t.Errorf("%s: %q", name, ps)
		}
		if strings.Contains(r.body, secret) {
			t.Errorf("%s: the answer repeats the secret", name)
		}
		// validate says the same as a result.
		v := e.do("POST", base+"/scenarios/validate", owner, map[string]any{"body": c.body})
		e.expect(v, 200, "")
		conforms(t, "DastScenarioValidation", v.obj())
		if v.obj()["ok"] != false || v.obj()["body"] != nil || len(v.obj()["problems"].([]any)) != 1 {
			t.Errorf("%s: %s", name, v.body)
		}
	}
	for _, body := range []string{"", "x\x00y", strings.Repeat("a", scenario.MaxBody+1)} {
		e.expect(post(owner, body), 422, "VALIDATION_FAILED")
	}
	e.expect(e.do("POST", base+"/scenarios", owner, map[string]any{"body": "id: x", "approved": true}), 422, "VALIDATION_FAILED")
	// Without a credential nobody signs in: anonymous is no actor to look for.
	e.expect(post(owner, "id: anon\nactors: "+dast.Anonymous), 201, "")

	v := e.do("POST", base+"/scenarios/validate", owner, map[string]any{"body": scenarioBody("ok")})
	if o := v.obj(); o["ok"] != true || o["key"] != "ok" || o["severity"] != "high" || strings.Contains(o["body"].(string), "#") {
		t.Fatal(v.body)
	}

	sc := e.createScenario(base, owner, "s")
	path := base + "/scenarios/" + sc["id"].(string)
	withDelete := map[string]any{"version": 1, "body": scenarioBody("s", "methods: DELETE", "paths: /api/{id}")}
	e.expect(e.do("PATCH", path, owner, withDelete), 422, "SCENARIO_INVALID")
	config(func(c *dast.Config) { c.Methods = append(c.Methods, "DELETE") })
	e.expect(e.do("PATCH", path, owner, withDelete), 200, "")
	e.expect(e.do("PATCH", path, owner, map[string]any{"version": 1}), 422, "VALIDATION_FAILED")
	e.expect(e.do("PATCH", path, owner, map[string]any{"enabled": false}), 422, "VALIDATION_FAILED")
	e.expect(e.do("PATCH", path, owner, map[string]any{"version": 2, "body": "bad"}), 422, "SCENARIO_INVALID")
}

func TestDASTScenarioAccess(t *testing.T) {
	e, target, base := scenarioEnv(t)
	sc := e.createScenario(base, owner, "s")
	id := sc["id"].(string)
	other := e.f.AddScenarioTarget(e.api, "api")
	sameProject := e.f.AddScenarioTarget(e.web, "web")
	elsewhere := "/projects/" + e.api.String() + "/dast/targets/"

	type call struct {
		method, path string
		body         any
	}
	reads := []call{{"GET", "/scenarios", nil}, {"GET", "/scenarios/" + id, nil}, {"GET", "/scenarios/" + id + "/versions", nil}, {"GET", "/schedules", nil}}
	writes := []call{
		{"POST", "/scenarios", map[string]any{"body": scenarioBody("n")}}, {"POST", "/scenarios/validate", map[string]any{"body": "x"}},
		{"POST", "/scenarios/drafts", map[string]any{"kind": "bola", "owner": "alice", "other": "bob"}},
		{"PATCH", "/scenarios/" + id, map[string]any{"version": 1, "enabled": false}}, {"DELETE", "/scenarios/" + id, nil},
		{"POST", "/schedules", schedule("passive")}, {"PUT", "/schedules/" + id, schedule("passive")}, {"DELETE", "/schedules/" + id, nil},
	}
	for _, c := range reads {
		for _, who := range []string{viewer, dev, owner, lead, admin} {
			e.expect(e.do(c.method, base+c.path, who, c.body), 200, "")
		}
		e.expect(e.do(c.method, base+c.path, outsider, c.body), 404, "NOT_FOUND")
		e.expect(e.do(c.method, base+c.path, stranger, c.body), 404, "NOT_FOUND")
	}
	for _, c := range writes {
		for _, who := range []string{viewer, dev} {
			e.expect(e.do(c.method, base+c.path, who, c.body), 403, "FORBIDDEN")
		}
		e.expect(e.do(c.method, base+c.path, outsider, c.body), 404, "NOT_FOUND")
	}
	e.expect(e.do("POST", base+"/scenarios", admin, map[string]any{"body": scenarioBody("n")}), 403, "FORBIDDEN")

	// A target or scenario reached through the wrong parent isn't there.
	for _, b := range []string{elsewhere + target.String(), base[:strings.LastIndex(base, "/")+1] + other.String(),
		base[:strings.LastIndex(base, "/")+1] + uuid.NewString(), base[:strings.LastIndex(base, "/")+1] + "x"} {
		e.expect(e.do("GET", b+"/scenarios", lead, nil), 404, "NOT_FOUND")
		e.expect(e.do("GET", b+"/schedules", lead, nil), 404, "NOT_FOUND")
	}
	for _, b := range []string{elsewhere + other.String(), "/projects/" + e.web.String() + "/dast/targets/" + sameProject.String()} {
		e.expect(e.do("GET", b+"/scenarios/"+id, lead, nil), 404, "NOT_FOUND")
		e.expect(e.do("PATCH", b+"/scenarios/"+id, lead, map[string]any{"version": 1, "enabled": false}), 404, "NOT_FOUND")
		e.expect(e.do("DELETE", b+"/scenarios/"+id, lead, nil), 404, "NOT_FOUND")
		e.expect(e.do("POST", b+"/scenarios/"+id+"/approve", lead, map[string]any{"version": 1}), 404, "NOT_FOUND")
	}

	// API tokens: no route is theirs.
	for route := range tokenRoutes {
		if strings.Contains(route, "/scenarios") || strings.Contains(route, "/schedules") {
			t.Fatal(route)
		}
	}

	// Archived: readable, not writable.
	e.f.SetScenarioTarget(target, func(r *servicetest.ScenarioTargetRow) { r.Archived = true })
	e.expect(e.do("GET", base+"/scenarios/"+id, viewer, nil), 200, "")
	e.expect(e.do("POST", base+"/scenarios", owner, map[string]any{"body": scenarioBody("n")}), 409, "CONFLICT")
	e.expect(e.do("POST", base+"/scenarios/"+id+"/approve", lead, map[string]any{"version": 1}), 409, "CONFLICT")
	e.expect(e.do("POST", base+"/schedules", owner, schedule("passive")), 409, "CONFLICT")
	e.f.SetScenarioTarget(target, func(r *servicetest.ScenarioTargetRow) { r.Archived = false })
	e.f.ArchiveProject(e.web)
	e.expect(e.do("PATCH", base+"/scenarios/"+id, owner, map[string]any{"version": 1, "enabled": false}), 409, "PROJECT_ARCHIVED")
}

func TestDASTScenarioLimitAndLastRun(t *testing.T) {
	e, target, base := scenarioEnv(t)
	sc := e.createScenario(base, owner, "s0")
	summary := func(r dast.ScenarioResult) *dast.Summary {
		return &dast.Summary{Scenarios: []dast.ScenarioOutcome{{Key: "s0", Version: 1, Result: r}, {Key: "gone", Result: dast.Violated}}}
	}
	last := func() any {
		r := e.do("GET", base+"/scenarios/"+sc["id"].(string), viewer, nil).obj()
		if (r["last_result"] == nil) != (r["last_run_at"] == nil) {
			t.Fatal(r)
		}
		return r["last_result"]
	}
	e.f.AddDASTScan(target, e.u[dev], "completed", dast.Scenario, summary(dast.Violated))
	if last() != "violated" {
		t.Fatal(last())
	}
	e.f.AddDASTScan(target, e.u[dev], "partial", dast.Scenario, summary(dast.Passed))
	e.f.AddDASTScan(target, e.u[dev], "completed", dast.Passive, &dast.Summary{}) // ran no scenario
	if last() != "passed" {
		t.Fatal(last())
	}
	// The same key again is another scenario: it hasn't run.
	e.expect(e.do("DELETE", base+"/scenarios/"+sc["id"].(string), owner, nil), 204, "")
	e.f.Now = e.f.Now.Add(1e9)
	if sc = e.createScenario(base, owner, "s0"); sc["last_result"] != nil {
		t.Fatal(sc)
	}
	for i := 1; i < 200; i++ {
		e.createScenario(base, owner, fmt.Sprintf("s%d", i))
	}
	e.expect(e.do("POST", base+"/scenarios", owner, map[string]any{"body": scenarioBody("one-more")}), 409, "CONFLICT")
}

func TestDASTScenarioDrafts(t *testing.T) {
	var got []any
	e, target, base := scenarioEnv(t, func(c *service.Config) {
		c.DraftScenarios = func(kind string, api *apispec.API, owner, other string, ops [][2]string) ([]scenario.Draft, []scenario.Skipped) {
			got = []any{kind, api.Title, owner, other, ops}
			return []scenario.Draft{{Key: "d", Title: "D", Body: []byte("id: d\n")}}, []scenario.Skipped{{Method: "GET", Path: "/x", Reason: "no id"}}
		}
	})
	in := map[string]any{"kind": "bola", "owner": "alice", "other": "bob"}
	e.expect(e.do("POST", base+"/scenarios/drafts", owner, in), 422, "VALIDATION_FAILED") // no API description
	e.f.SetScenarioTarget(target, func(r *servicetest.ScenarioTargetRow) { r.API = &apispec.API{Title: "Shop"} })
	r := e.do("POST", base+"/scenarios/drafts", owner, in)
	e.expect(r, 200, "")
	conforms(t, "DastScenarioDrafts", r.obj())
	if fmt.Sprint(got) != "[bola Shop alice bob []]" || r.items()[0].(map[string]any)["body"] != "id: d\n" ||
		r.obj()["skipped"].([]any)[0].(map[string]any)["reason"] != "no id" {
		t.Fatal(got, r.body)
	}
	in["other"], in["operations"] = dast.Anonymous, []any{map[string]any{"method": "GET", "path": "/users/{id}"}}
	e.expect(e.do("POST", base+"/scenarios/drafts", owner, in), 200, "")
	if fmt.Sprint(got[4]) != "[[GET /users/{id}]]" {
		t.Fatal(got)
	}
	if n := len(e.do("GET", base+"/scenarios", owner, nil).items()); n != 0 {
		t.Fatal("drafts were stored")
	}
	many := slices.Repeat([]any{map[string]any{"method": "GET", "path": "/"}}, 101)
	for _, over := range []map[string]any{{"kind": "sqli"}, {"owner": "mallory"}, {"owner": dast.Anonymous}, {"other": "mallory"}, {"other": "alice"},
		{"operations": many}, {"operations": []any{map[string]any{"method": "TRACE", "path": "/"}}},
		{"operations": []any{map[string]any{"method": "GET", "path": "https://evil.example"}}}} {
		bad := map[string]any{"kind": "bola", "owner": "alice", "other": "bob"}
		for k, v := range over {
			bad[k] = v
		}
		e.expect(e.do("POST", base+"/scenarios/drafts", owner, bad), 422, "VALIDATION_FAILED")
	}
}

func schedule(profile string) map[string]any {
	return map[string]any{"profile": profile, "weekdays": []int{5, 1}, "time": "22:30", "timezone": "Asia/Ho_Chi_Minh", "enabled": true}
}

func TestDASTSchedules(t *testing.T) {
	e, target, base := scenarioEnv(t) // the clock is Monday 2026-10-26 12:00 UTC, 19:00 in Hanoi
	r := e.do("POST", base+"/schedules", owner, schedule("api"))
	e.expect(r, 201, "")
	s := r.obj()
	conforms(t, "DastSchedule", s)
	if s["next_run_at"] != "2026-10-26T15:30:00Z" || fmt.Sprint(s["weekdays"]) != "[1 5]" || s["last_run_at"] != nil ||
		s["created_by"].(map[string]any)["email"] != owner {
		t.Fatal(r.body)
	}
	path := base + "/schedules/" + s["id"].(string)
	up := schedule("scenario")
	up["weekdays"], up["enabled"] = []int{7}, false
	// An org admin manages targets but may not run scans: a schedule would do it
	// for them. Deleting one only takes a scan away.
	for _, who := range []string{admin, dev, viewer} {
		e.expect(e.do("POST", base+"/schedules", who, schedule("passive")), 403, "FORBIDDEN")
		e.expect(e.do("PUT", path, who, up), 403, "FORBIDDEN")
	}
	// It runs as whoever wrote it last.
	r = e.do("PUT", path, lead, up)
	if e.expect(r, 200, ""); r.obj()["next_run_at"] != "2026-11-01T15:30:00Z" || r.obj()["enabled"] != false || r.obj()["profile"] != "scenario" ||
		r.obj()["created_by"].(map[string]any)["email"] != lead {
		t.Fatal(r.body)
	}

	for field, v := range map[string]any{"profile": "aggressive", "weekdays": []int{1, 1}, "time": "7:00", "timezone": "Local", "enabled": nil} {
		bad := schedule("passive")
		bad[field] = v
		r := e.do("POST", base+"/schedules", owner, bad)
		e.expect(r, 422, "VALIDATION_FAILED")
		if f, _ := r.Error.Metadata["fields"].(map[string]any); len(f) != 1 || f[field] == nil {
			t.Errorf("%s: %s", field, r.body)
		}
	}
	for _, days := range [][]int{{}, {0}, {8}, {1, 2, 3, 4, 5, 6, 7, 7}} {
		bad := schedule("passive")
		bad["weekdays"] = days
		e.expect(e.do("POST", base+"/schedules", owner, bad), 422, "VALIDATION_FAILED")
	}
	// Production never runs scenarios.
	e.f.SetScenarioTarget(target, func(r *servicetest.ScenarioTargetRow) { r.Environment = dast.Production })
	e.expect(e.do("POST", base+"/schedules", lead, schedule("scenario")), 422, "VALIDATION_FAILED")
	e.expect(e.do("PUT", path, lead, schedule("scenario")), 422, "VALIDATION_FAILED")

	for range 9 {
		e.expect(e.do("POST", base+"/schedules", owner, schedule("passive")), 201, "")
	}
	e.expect(e.do("POST", base+"/schedules", owner, schedule("passive")), 422, "VALIDATION_FAILED")
	e.expect(e.do("DELETE", path, admin, nil), 204, "")
	e.expect(e.do("DELETE", path, owner, nil), 404, "NOT_FOUND")
	e.expect(e.do("PUT", path, owner, schedule("passive")), 404, "NOT_FOUND")
	if n := len(e.do("GET", base+"/schedules", viewer, nil).items()); n != 9 {
		t.Fatal(n)
	}
	var actions []string
	for _, a := range e.f.AuditLog() {
		if strings.HasPrefix(a.Action, "dast_schedule.") && a.Data["target_id"] == target.String() {
			actions = append(actions, a.Action)
		}
	}
	if len(actions) != 12 || actions[1] != "dast_schedule.updated" || actions[11] != "dast_schedule.deleted" {
		t.Fatal(actions)
	}
}
