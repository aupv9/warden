package api

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

func TestProjectUpgradesAPI(t *testing.T) {
	e := newEnv(t)
	direct, imported := "direct", "imported"
	id := uuid.New()
	group := func(pkg, version string, change func(*service.UpgradeGroup)) service.UpgradeGroup {
		g := service.UpgradeGroup{Upgrade: service.Upgrade{PackageName: pkg, PackageVersion: version, FilePath: "package-lock.json"}, Ecosystem: "npm"}
		change(&g)
		return g
	}
	e.f.SetUpgrades(e.web,
		group("lodash", "4.17.15", func(g *service.UpgradeGroup) {
			g.Dependency, g.Reachability, g.KEV, g.Open.High, g.IssueIDs = &direct, &imported, true, 2, []uuid.UUID{id}
			g.DependencyPath = []string{"lodash@4.17.15"}
			g.FixedVersions = []string{"4.17.19", "4.17.21, 5.0.1"}
		}),
		group("malicious-fix", "1.0.0", func(g *service.UpgradeGroup) {
			g.FixedVersions, g.MaliciousVersions = []string{"1.0.1, 2.0.0"}, []string{"1.0.1", "1.0.2"}
		}),
		group("malicious", "1.0.0", func(g *service.UpgradeGroup) { g.FixedVersions, g.AllMalicious = []string{"1.0.1"}, true }),
		group("not-in-inventory", "1.0.0", func(g *service.UpgradeGroup) { g.FixedVersions, g.Ecosystem = []string{"1.0.1"}, "" }),
		group("no-fix", "1.0.0", func(g *service.UpgradeGroup) {}),
		group("Foo", "1.0rc1", func(g *service.UpgradeGroup) {
			g.Ecosystem, g.FixedVersions, g.MaliciousVersions = "PyPI", []string{"1.0"}, []string{"1.0.0"}
		}),
	)
	p := "/projects/" + e.web.String() + "/upgrades"
	r := e.do("GET", p, viewer, nil)
	e.expect(r, 200, "")
	items := r.items()
	want := []any{"4.17.21", "2.0.0", nil, nil, nil, nil}
	if len(items) != len(want) {
		t.Fatal(r.body)
	}
	for i, it := range items {
		if m := it.(map[string]any); m["recommended_version"] != want[i] {
			t.Errorf("%v: %v, want %v", m["package_name"], m["recommended_version"], want[i])
		}
	}
	first := items[0].(map[string]any)
	if first["dependency"] != "direct" || first["reachability"] != "imported" || first["kev"] != true || first["target"] != "" ||
		first["open"].(map[string]any)["high"] != 2.0 || first["issue_ids"].([]any)[0] != id.String() || len(first["dependency_path"].([]any)) != 1 {
		t.Fatal(r.body)
	}
	last := items[4].(map[string]any)
	if last["dependency"] != nil || last["reachability"] != nil || last["issue_ids"] == nil || last["dependency_path"] == nil {
		t.Fatal(r.body) // empty lists, not null
	}

	// Another project without vulnerabilities: an empty list.
	if r := e.do("GET", "/projects/"+e.api.String()+"/upgrades", lead, nil); r.code != 200 || r.items() == nil || len(r.items()) != 0 {
		t.Fatal(r.body)
	}
	// Not a member of the project or the org: it doesn't exist.
	e.expect(e.do("GET", "/projects/"+e.api.String()+"/upgrades", viewer, nil), 404, "NOT_FOUND")
	e.expect(e.do("GET", p, outsider, nil), 404, "NOT_FOUND")
	e.expect(e.do("GET", p, stranger, nil), 404, "NOT_FOUND")
	e.expect(e.do("GET", "/projects/x/upgrades", viewer, nil), 404, "NOT_FOUND")

	_, issueTok := e.newToken(lead, e.web, "issues:read")
	_, scanTok := e.newToken(owner, e.web, "scan:write")
	e.expect(e.doTok("GET", p, issueTok, nil), 200, "")
	e.expect(e.doTok("GET", p, scanTok, nil), 403, "TOKEN_SCOPE")
	e.expect(e.doTok("GET", "/projects/"+e.api.String()+"/upgrades", issueTok, nil), 404, "NOT_FOUND")

	e.f.Fail["ProjectUpgrades"] = errors.New("boom")
	e.expect(e.do("GET", p, viewer, nil), 500, "INTERNAL")
}

func TestDependencyFilters(t *testing.T) {
	e := newEnv(t)
	for _, x := range [][2]string{{"direct", "imported"}, {"direct", "not_imported"}, {"indirect", ""}, {"", ""}} {
		id := e.f.AddIssue(e.web, "high", "open", nil)
		e.f.SetIssue(id, func(i *servicetest.IssueRow) { i.Tool, i.Dependency, i.Reachability = "trivy", x[0], x[1] })
	}
	total := len(e.do("GET", "/issues", viewer, nil).items())
	for q, want := range map[string]int{
		"dependency=direct": 2, "dependency=indirect": 1, "reachability=imported": 1, "reachability=not_imported": 1,
		"dependency=direct&reachability=imported": 1, "dependency=indirect&reachability=imported": 0, "dependency=&reachability=": total,
	} {
		r := e.do("GET", "/issues?"+q, viewer, nil)
		e.expect(r, 200, "")
		if len(r.items()) != want || r.obj()["counts_by_severity"].(map[string]any)["high"] != float64(want) && want != total {
			t.Errorf("%s: %s", q, r.body)
		}
	}
	for _, q := range []string{"dependency=transitive", "reachability=unknown", "dependency=direct,indirect"} {
		e.expect(e.do("GET", "/issues?"+q, viewer, nil), 422, "VALIDATION_FAILED")
		e.expect(e.do("GET", "/issues/export.csv?"+q, viewer, nil), 422, "VALIDATION_FAILED")
	}
	if rows := readCSV(t, e.export("?dependency=direct&reachability=imported", lead)); len(rows) != 1 {
		t.Fatal(rows)
	}
	log := e.f.AuditLog()
	if d := log[len(log)-1].Data; d["dependency"] != "direct" || d["reachability"] != "imported" {
		t.Fatal(d)
	}
}

// The saved views' counts take the list's finding filters and agree with it.
func TestIssueCountsFilters(t *testing.T) {
	e := newEnv(t)
	high, low := "high", "low"
	for _, x := range []servicetest.IssueRow{
		{Tool: "opengrep", Confidence: &high, CWE: []string{"CWE-89"}}, {Tool: "opengrep", Confidence: &low, CWE: []string{"CWE-89"}},
		{Tool: "gitleaks"}, {Tool: "trivy", Dependency: "direct", Reachability: "imported"}, {Tool: "trivy", Dependency: "direct"},
		{Tool: "trivy", Dependency: "indirect"},
	} {
		id := e.f.AddIssue(e.web, "high", "open", nil)
		e.f.SetIssue(id, func(i *servicetest.IssueRow) {
			i.Tool, i.Confidence, i.CWE, i.Dependency, i.Reachability = x.Tool, x.Confidence, x.CWE, x.Dependency, x.Reachability
		})
	}
	seen := map[float64]bool{}
	for _, q := range []string{"", "confidence=high", "confidence=low&confidence=high", "confidence=medium", "owasp=A03:2021", "owasp=A07:2021",
		"dependency=direct", "dependency=indirect", "reachability=imported", "reachability=not_imported", "dependency=direct&reachability=imported",
		"owasp=A03:2021&confidence=high", "owasp=A06:2021&dependency=direct"} {
		q += "&project_id=" + e.web.String()
		r := e.do("GET", "/issues/counts?"+q, viewer, nil)
		e.expect(r, 200, "")
		n := r.obj()["active"].(float64)
		if list := e.do("GET", "/issues?"+q, viewer, nil).items(); float64(len(list)) != n {
			t.Errorf("%s: %v active, %d listed", q, n, len(list))
		}
		seen[n] = true
	}
	if len(seen) < 4 {
		t.Fatalf("the filters did nothing: %v", seen)
	}
	for _, q := range []string{"confidence=HIGH", "confidence=high,x", "owasp=A3", "dependency=transitive", "reachability=unknown", "project_id=x"} {
		e.expect(e.do("GET", "/issues/counts?"+q, viewer, nil), 422, "VALIDATION_FAILED")
		e.expect(e.do("GET", "/issues?"+q, viewer, nil), 422, "VALIDATION_FAILED")
	}
	e.expect(e.do("GET", "/issues/counts?dependency=direct&project_id="+e.api.String(), viewer, nil), 404, "NOT_FOUND")
	e.expect(e.do("GET", "/issues/counts?dependency=direct", stranger, nil), 404, "NOT_FOUND")
}
