//go:build integration

package store_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/service"
)

type vulnRow struct {
	pkg, version, path, target, fixed string
	severity, status, rule, cve       string
	dependency, reachability          string
	chain                             []string
}

func vulnIssue(t *testing.T, f orgFixture, project uuid.UUID, n int, v vulnRow) uuid.UUID {
	t.Helper()
	id := ids.New()
	null := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	if v.rule == "" {
		v.rule = "CVE-x"
	}
	if v.status == "" {
		v.status = "open"
	}
	ownerExec(t, f.id, `INSERT INTO issue (id, org_id, project_id, number, fingerprint, tool, rule_id, title, severity, status,
		first_seen_scan_id, last_seen_scan_id, file_path, package_name, package_version, fixed_version, target, cve,
		dependency, dependency_path, reachability)
		VALUES ($1, $2, $3, $4, $5, 'trivy', $6, 't', $7, $8, $9, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
		id, f.id, project, n, fmt.Sprintf("%064d", n), v.rule, v.severity, v.status, f.scan, v.path, v.pkg, v.version, null(v.fixed), v.target,
		[]string{v.cve}, null(v.dependency), v.chain, null(v.reachability))
	return id
}

func TestProjectUpgrades(t *testing.T) {
	w := newWorld(t)
	f, g := w.org("UPG"), w.org("UPH")
	lead := w.actor("UPGlead", f.id)
	other := must(w.svc.CreateProject(ctx, lead, service.CreateProjectInput{Key: "OTH", Name: "Other"}))
	kev := "CVE-" + "2099-81001"
	ownerExec(t, f.id, `INSERT INTO vuln_intel (cve, kev_added, kev_ransomware) VALUES ($1, '2026-01-02', false) ON CONFLICT DO NOTHING`, kev)
	ownerExec(t, f.id, `INSERT INTO malicious_package (id, ecosystem, name, match_name, all_versions, versions, modified) VALUES
		('MAL-2026-81', 'npm', 'left-pad', 'left-pad', false, '{1.3.1,1.3.2}', now()), ('MAL-2026-82', 'npm', 'gone', 'gone', true, '{}', now()) ON CONFLICT DO NOTHING`)

	const lock = "package-lock.json"
	component(t, f.id, f.project, f.scan, "", "npm", "Lodash", "4.17.15", lock)
	component(t, f.id, f.project, f.scan, "", "npm", "left-pad", "1.3.0", lock)
	component(t, f.id, f.project, f.scan, "", "npm", "gone", "1.0.0", lock)
	component(t, f.id, f.project, f.scan, "", "PyPI", "same", "1.0", "requirements.txt")
	component(t, f.id, f.project, f.scan, "", "npm", "same", "1.0", lock)
	component(t, f.id, f.project, f.scan, "ghcr.io/acme/web", "Maven", "org.a:b", "1.0", "ghcr.io/acme/web::Java")

	chain := []string{"express@4.16.0", "lodash@4.17.15"}
	low := vulnIssue(t, f, f.project, 1, vulnRow{pkg: "lodash", version: "4.17.15", path: lock, severity: "low", fixed: "4.17.21, 5.0.1", dependency: "indirect", chain: chain})
	crit := vulnIssue(t, f, f.project, 2, vulnRow{pkg: "lodash", version: "4.17.15", path: lock, severity: "critical", fixed: "4.17.19", dependency: "indirect", chain: chain, reachability: "imported", cve: kev})
	vulnIssue(t, f, f.project, 3, vulnRow{pkg: "lodash", version: "4.17.15", path: lock, severity: "critical", fixed: "9.9.9", status: "fixed"})
	vulnIssue(t, f, f.project, 4, vulnRow{pkg: "lodash", version: "4.17.15", path: lock, severity: "high", rule: "license:GPL-3.0"})
	vulnIssue(t, f, f.project, 5, vulnRow{pkg: "lodash", version: "4.17.15", path: lock, severity: "critical", rule: "malicious:MAL-1"})
	vulnIssue(t, f, f.project, 6, vulnRow{pkg: "lodash", version: "4.17.15", path: "web/" + lock, severity: "high"})
	vulnIssue(t, f, f.project, 7, vulnRow{pkg: "left-pad", version: "1.3.0", path: lock, severity: "medium", fixed: "1.3.1, 2.0.0", dependency: "direct", reachability: "not_imported"})
	vulnIssue(t, f, f.project, 8, vulnRow{pkg: "gone", version: "1.0.0", path: lock, severity: "medium", fixed: "1.0.1"})
	// The same name in two ecosystems: the one at the issue's path counts (1.0.post1 is a version in PyPI only).
	vulnIssue(t, f, f.project, 9, vulnRow{pkg: "same", version: "1.0", path: "requirements.txt", severity: "low", fixed: "1.0.post1"})
	// An image's jar: the inventory has it under another path.
	vulnIssue(t, f, f.project, 10, vulnRow{pkg: "org.a:b", version: "1.0", path: "ghcr.io/acme/web::app/b.jar", target: "ghcr.io/acme/web", severity: "low", fixed: "1.0.1.RELEASE"})
	vulnIssue(t, f, other.ID, 11, vulnRow{pkg: "elsewhere", version: "1.0", path: lock, severity: "critical", fixed: "1.1.0"})
	vulnIssue(t, g, g.project, 12, vulnRow{pkg: "foreign", version: "1.0", path: lock, severity: "critical", fixed: "1.1.0"})

	out := must(w.svc.Upgrades(ctx, lead, f.project))
	var got []string
	for _, u := range out.Items {
		rec := "-"
		if u.RecommendedVersion != nil {
			rec = *u.RecommendedVersion
		}
		got = append(got, u.PackageName+" "+u.FilePath+" "+rec)
	}
	want := []string{"lodash package-lock.json 4.17.21", "lodash web/package-lock.json -", "gone package-lock.json -", "left-pad package-lock.json 2.0.0",
		"org.a:b ghcr.io/acme/web::app/b.jar 1.0.1.RELEASE", "same requirements.txt 1.0.post1"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	u := out.Items[0]
	if !u.KEV || u.Open != (service.SeverityCounts{Critical: 1, Low: 1}) || len(u.IssueIDs) != 2 || u.IssueIDs[0] != crit || u.IssueIDs[1] != low ||
		u.Dependency == nil || *u.Dependency != "indirect" || strings.Join(u.DependencyPath, " ") != strings.Join(chain, " ") ||
		u.Reachability == nil || *u.Reachability != "imported" {
		t.Fatalf("%+v", u)
	}
	if u := out.Items[1]; u.KEV || u.Dependency != nil || u.Reachability != nil || len(u.DependencyPath) != 0 {
		t.Fatalf("%+v", u)
	}

	// The limits.
	if err := w.db.InOrg(ctx, f.id, func(r service.Repo) error {
		gs, err := r.ProjectUpgrades(ctx, f.project, 1, 1)
		if len(gs) != 1 || len(gs[0].IssueIDs) != 1 || gs[0].Open.Critical != 1 {
			t.Errorf("%+v", gs)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Isolation: not through the service, nor in SQL alone.
	if _, err := w.svc.Upgrades(ctx, w.actor("UPHlead", g.id), f.project); code(err) != "NOT_FOUND" {
		t.Fatal(err)
	}
	if _, err := w.svc.Upgrades(ctx, w.actor("UPGdev", f.id), other.ID); code(err) != "NOT_FOUND" {
		t.Fatal(err)
	}
	if err := w.db.InOrg(ctx, g.id, func(r service.Repo) error {
		gs, err := r.ProjectUpgrades(ctx, f.project, 200, 50)
		if len(gs) != 0 {
			t.Errorf("another org's rows: %+v", gs)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDependencyFilterSQL(t *testing.T) {
	w := newWorld(t)
	f, g := w.org("DEP"), w.org("DEQ")
	lead := w.actor("DEPlead", f.id)
	base := vulnRow{version: "1", path: "package-lock.json", severity: "high"}
	for i, x := range [][3]string{{"a", "direct", "imported"}, {"b", "direct", "not_imported"}, {"c", "indirect", ""}, {"d", "", ""}} {
		v := base
		v.pkg, v.dependency, v.reachability = x[0], x[1], x[2]
		vulnIssue(t, f, f.project, i+1, v)
		vulnIssue(t, g, g.project, i+1, v)
	}
	for _, tc := range []struct{ dep, reach, want string }{
		{"direct", "", "a b"}, {"indirect", "", "c"}, {"", "imported", "a"}, {"", "not_imported", "b"}, {"indirect", "imported", ""}, {"", "", "a b c d"},
	} {
		p := must(w.svc.Issues(ctx, lead, service.IssueFilter{Dependency: tc.dep, Reachability: tc.reach, ProjectID: f.project.String(), Tool: "trivy"}))
		found := map[string]bool{}
		for _, i := range p.Items {
			found[*i.PackageName] = true
		}
		var got []string
		for _, n := range []string{"a", "b", "c", "d"} {
			if found[n] {
				got = append(got, n)
			}
		}
		if strings.Join(got, " ") != tc.want || p.CountsBySeverity.High != len(got) {
			t.Errorf("%+v: %v %+v", tc, got, p.CountsBySeverity)
		}
	}
}

// The saved views' counts agree with the filtered list, for every caller.
func TestIssueTotalsMatchList(t *testing.T) {
	w := newWorld(t)
	f, g := w.org("CNT"), w.org("CNU")
	lead := w.actor("CNTlead", f.id)
	hidden := must(w.svc.CreateProject(ctx, lead, service.CreateProjectInput{Key: "HID", Name: "Hidden"}))
	n := 0
	for _, p := range []struct {
		org     orgFixture
		project uuid.UUID
	}{{f, f.project}, {f, hidden.ID}, {g, g.project}} {
		for _, q := range []qualityIssue{
			{severity: "high", status: "open", tool: "opengrep", rule: "a", cwes: []string{"CWE-89"}, confidence: ptr("high")},
			{severity: "low", status: "assigned", tool: "opengrep", rule: "a", cwes: []string{"CWE-89"}, confidence: ptr("low")},
			{severity: "low", status: "fixed", tool: "opengrep", rule: "a", cwes: []string{"CWE-89"}, confidence: ptr("high")},
			{severity: "high", status: "open", tool: "gitleaks", rule: "aws"},
		} {
			n++
			addQuality(t, p.org, p.project, n, q)
		}
		for _, x := range [][3]string{{"direct", "imported", "open"}, {"direct", "not_imported", "open"}, {"indirect", "", "reopened"}, {"direct", "imported", "fixed"}} {
			n++
			vulnIssue(t, p.org, p.project, n, vulnRow{pkg: "p", version: "1", path: "l", severity: "medium", dependency: x[0], reachability: x[1], status: x[2]})
		}
	}
	for _, tc := range []struct {
		f    service.IssueFilter
		want int // in one project
	}{
		{service.IssueFilter{}, 6},
		{service.IssueFilter{Confidence: []string{"high"}}, 1},
		{service.IssueFilter{Confidence: []string{"high", "low"}}, 2},
		{service.IssueFilter{Confidence: []string{"medium"}}, 0},
		{service.IssueFilter{OWASP: "A03:2021"}, 2},
		{service.IssueFilter{OWASP: "A07:2021"}, 1},
		{service.IssueFilter{OWASP: "A06:2021", Dependency: "direct"}, 2},
		{service.IssueFilter{Dependency: "indirect"}, 1},
		{service.IssueFilter{Reachability: "imported"}, 1},
		{service.IssueFilter{Dependency: "direct", Reachability: "not_imported"}, 1},
		{service.IssueFilter{Dependency: "indirect", Confidence: []string{"high"}}, 0},
	} {
		for _, who := range []struct {
			name     string
			a        *service.Actor
			project  string
			projects int
		}{
			{"lead", lead, "", 2}, {"lead, one project", lead, f.project.String(), 1}, {"dev", w.actor("CNTdev", f.id), "", 1},
			{"other org", w.actor("CNUlead", g.id), "", 1},
		} {
			tc.f.ProjectID = who.project
			tot := must(w.svc.IssueTotals(ctx, who.a, tc.f))
			c := must(w.svc.Issues(ctx, who.a, tc.f)).CountsBySeverity
			if listed := c.Critical + c.High + c.Medium + c.Low + c.Info; tot.Active != listed || tot.Active != tc.want*who.projects {
				t.Errorf("%s %+v: %d active, %d listed, want %d", who.name, tc.f, tot.Active, listed, tc.want*who.projects)
			}
		}
	}
	if _, err := w.svc.IssueTotals(ctx, w.actor("CNUlead", g.id), service.IssueFilter{ProjectID: f.project.String()}); code(err) != "NOT_FOUND" {
		t.Fatal(err)
	}
}
