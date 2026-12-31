package api

import (
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

// contextEnv: a High in each code context, the app's last by id, and a Critical
// in a test, all seen in one scan.
func contextEnv(t *testing.T) (*env, uuid.UUID, map[string]uuid.UUID) {
	e := newEnv(t)
	sc := e.f.AddScan(e.web, e.u[dev], "completed", 10)
	ids := map[string]uuid.UUID{}
	add := func(name, sev, context string) {
		id := e.f.AddIssue(e.web, sev, "open", nil)
		e.f.AddOccurrence(id, sc)
		e.f.SetIssue(id, func(r *servicetest.IssueRow) { r.CodeContext = context })
		ids[name] = id
	}
	add("test critical", "critical", "test")
	add("test", "high", "test")
	add("vendored", "high", "vendored")
	add("generated", "high", "generated")
	add("app", "high", "") // not scanned since the upgrade: NULL in the database
	return e, sc, ids
}

func TestCodeContextFilter(t *testing.T) {
	e, _, ids := contextEnv(t)
	for _, c := range []struct {
		query string
		n     int
	}{
		{"", 5}, {"?code_context=app", 1}, {"?code_context=test", 2}, {"?code_context=test&code_context=vendored", 3},
		{"?code_context=vendored,generated", 2}, {"?code_context=", 5}, {"?code_context=test&severity=high", 1},
	} {
		r := e.do("GET", "/issues"+c.query, lead, nil)
		e.expect(r, 200, "")
		if len(r.items()) != c.n {
			t.Errorf("%s: %s", c.query, r.body)
		}
		if n := len(readCSV(t, e.export(c.query, lead))); n != c.n {
			t.Errorf("export%s: %d rows", c.query, n)
		}
	}
	for _, q := range []string{"?code_context=App", "?code_context=prod", "?code_context=test,x", "?code_context=null"} {
		e.expect(e.do("GET", "/issues"+q, lead, nil), 422, "VALIDATION_FAILED")
		e.expect(e.do("GET", "/issues/counts"+q, lead, nil), 422, "VALIDATION_FAILED")
		if w := e.export(q, lead); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("export%s: %d", q, w.Code)
		}
	}
	if o := e.do("GET", "/issues/counts?code_context=test", lead, nil).obj(); o["active"] != 2.0 {
		t.Fatal(o)
	}
	a := e.f.AuditLog()
	e.export("?code_context=test", lead)
	if a = e.f.AuditLog(); !slices.Equal(a[len(a)-1].Data["code_context"].([]string), []string{"test"}) {
		t.Fatal(a[len(a)-1].Data)
	}

	// The app's code first within a severity, never before a worse one, and
	// paging by one neither skips nor repeats.
	var got []string
	next := ""
	for range 6 {
		r := e.do("GET", "/issues?sort=-severity&limit=1"+next, lead, nil)
		e.expect(r, 200, "")
		got = append(got, r.items()[0].(map[string]any)["id"].(string))
		c, _ := r.obj()["next_cursor"].(string)
		if c == "" {
			break
		}
		next = "&cursor=" + c
	}
	if len(got) != 5 || got[0] != ids["test critical"].String() || got[1] != ids["app"].String() {
		t.Fatal(got)
	}
}

// By default a gate counts every context: code can be moved into tests/.
func TestGateIgnoreContext(t *testing.T) {
	e, sc, ids := contextEnv(t)
	path := "/scans/" + sc.String() + "/gate"
	r := e.do("GET", path, dev, nil)
	g := r.obj()
	if g["pass"] != false || len(g["blocking"].([]any)) != 5 || len(g["ignore_context"].([]any)) != 0 || len(g["ignored"].([]any)) != 0 ||
		g["counts"].(map[string]any)["high"] != 4.0 {
		t.Fatal(r.body)
	}
	if g["blocking"].([]any)[1].(map[string]any)["id"] != ids["app"].String() {
		t.Fatal(r.body)
	}
	r = e.do("GET", path+"?ignore_context=test&ignore_context=vendored,test", dev, nil)
	g = r.obj()
	ignored := g["ignored"].([]any)
	if g["pass"] != false || len(g["blocking"].([]any)) != 2 || len(g["ignore_context"].([]any)) != 2 || len(ignored) != 2 ||
		g["counts"].(map[string]any)["critical"] != 0.0 || g["counts"].(map[string]any)["high"] != 2.0 {
		t.Fatal(r.body)
	}
	if x := ignored[0].(map[string]any); x["code_context"] != "test" || x["kev"] != 0.0 || x["counts"].(map[string]any)["critical"] != 1.0 || x["counts"].(map[string]any)["high"] != 1.0 {
		t.Fatal(r.body)
	}
	e.f.SetIssue(ids["app"], func(r *servicetest.IssueRow) { r.Status = "false_positive" })
	r = e.do("GET", path+"?ignore_context=test,vendored,generated", dev, nil)
	if g = r.obj(); g["pass"] != true || len(g["blocking"].([]any)) != 0 || len(g["ignored"].([]any)) != 3 {
		t.Fatal(r.body)
	}
	// The application's own code can't be left out, nor anything unknown.
	for _, bad := range []string{"app", "test,app", "TEST", "all"} {
		e.expect(e.do("GET", path+"?ignore_context="+bad, dev, nil), 422, "VALIDATION_FAILED")
	}
	// A context without issues is listed all the same.
	clean := e.f.AddScan(e.web, e.u[dev], "completed", 10)
	r = e.do("GET", "/scans/"+clean.String()+"/gate?ignore_context=generated", dev, nil)
	if g = r.obj(); g["pass"] != true || g["ignored"].([]any)[0].(map[string]any)["code_context"] != "generated" {
		t.Fatal(r.body)
	}
}

func TestMergedIssue(t *testing.T) {
	e, _, ids := contextEnv(t)
	dup := e.f.AddIssue(e.web, "low", "fixed", nil)
	e.f.SetIssue(dup, func(r *servicetest.IssueRow) { of := ids["app"]; r.DuplicateOf = &of })
	e.f.SetIssue(ids["app"], func(r *servicetest.IssueRow) { r.AlsoRules = []string{"flask.subprocess"} })
	d := e.do("GET", "/issues/"+dup.String(), dev, nil)
	e.expect(d, 200, "")
	if of := d.obj()["duplicate_of"].(map[string]any); of["id"] != ids["app"].String() || of["key"] != "WEB-5" {
		t.Fatal(d.body)
	}
	r := e.do("GET", "/issues?q=flask.sub", dev, nil)
	if l := r.items(); len(l) != 1 || l[0].(map[string]any)["also_rules"].([]any)[0] != "flask.subprocess" || l[0].(map[string]any)["code_context"] != "app" {
		t.Fatal(r.body)
	}
}
