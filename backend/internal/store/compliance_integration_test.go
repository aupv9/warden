//go:build integration

package store_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/compliance"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/service"
)

type qualityIssue struct {
	severity, status, tool, rule string
	cwes                         []string // nil: NULL
	confidence                   *string
}

func addQuality(t *testing.T, f orgFixture, project uuid.UUID, n int, q qualityIssue) uuid.UUID {
	t.Helper()
	id := ids.New()
	var external *string
	target := ""
	if q.tool == service.ToolExternal {
		external, target = ptr("codeql"), "(import) codeql"
	}
	ownerExec(t, f.id, `INSERT INTO issue (id, org_id, project_id, number, fingerprint, tool, rule_id, title, severity, status,
		first_seen_scan_id, last_seen_scan_id, file_path, cwe, confidence, external_tool, target, data_flow)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 't', $8, $9, $10, $10, 'a.py', $11, $12, $13, $14, '[{"kind":"source","file_path":"a.py","line":3}]')`,
		id, f.id, project, n, fmt.Sprintf("%064d", n), q.tool, q.rule, q.severity, q.status, f.scan, q.cwes, q.confidence, external, target)
	return id
}

func countsOf(r service.ComplianceReport) string {
	n := func(c service.SeverityCounts) int { return c.Critical + c.High + c.Medium + c.Low + c.Info }
	var out []string
	for _, c := range r.Categories {
		if k := n(c.Open); k > 0 {
			out = append(out, fmt.Sprintf("%s=%d", c.ID, k))
		}
	}
	return strings.Join(append(out, fmt.Sprintf("unmapped=%d", n(r.Unmapped))), " ")
}

// The report has the issue list's visibility: another org's issues never
// count, whoever asks and however; members count their projects; archived
// projects only when asked for by id.
func TestComplianceVisibility(t *testing.T) {
	w := newWorld(t)
	f, g := w.org("CPA"), w.org("CPZ")
	lead, dev := w.actor("CPAlead", f.id), w.actor("CPAdev", f.id)
	other := must(w.svc.CreateProject(ctx, lead, service.CreateProjectInput{Key: "CPB", Name: "Other"}))
	archived := must(w.svc.CreateProject(ctx, lead, service.CreateProjectInput{Key: "CPC", Name: "Archived"}))

	addQuality(t, f, f.project, 1, qualityIssue{severity: "high", status: "open", tool: "opengrep", rule: "sqli", cwes: []string{"CWE-89", "CWE-564"}})
	addQuality(t, f, f.project, 2, qualityIssue{severity: "high", status: "reopened", tool: "opengrep", rule: "pw", cwes: []string{"CWE-259"}})
	for i, st := range []string{"fixed", "verified", "false_positive", "risk_accepted"} {
		addQuality(t, f, f.project, 3+i, qualityIssue{severity: "critical", status: st, tool: "opengrep", rule: "sqli", cwes: []string{"CWE-89"}})
	}
	addQuality(t, f, f.project, 7, qualityIssue{severity: "low", status: "assigned", tool: "opengrep", rule: "x"})
	addQuality(t, f, other.ID, 1, qualityIssue{severity: "medium", status: "open", tool: "opengrep", rule: "ssrf", cwes: []string{"CWE-918"}})
	addQuality(t, f, archived.ID, 1, qualityIssue{severity: "medium", status: "open", tool: "gitleaks", rule: "aws"})
	ownerExec(t, f.id, `UPDATE project SET archived_at = now() WHERE id = $1`, archived.ID)
	addQuality(t, g, g.project, 1, qualityIssue{severity: "critical", status: "open", tool: "opengrep", rule: "sqli", cwes: []string{"CWE-89"}})

	for _, c := range []struct {
		name    string
		a       *service.Actor
		project string
		want    string // "" for a 404
	}{
		// CWE-259 is in A02 and A07: one issue, counted in both. The SQL
		// injection's two CWEs are both in A03: counted once.
		{"lead", lead, "", "A02:2021=1 A03:2021=1 A07:2021=1 A10:2021=1 unmapped=1"},
		{"admin", w.actor("CPAadmin", f.id), "", "A02:2021=1 A03:2021=1 A07:2021=1 A10:2021=1 unmapped=1"},
		{"member", dev, "", "A02:2021=1 A03:2021=1 A07:2021=1 unmapped=1"},
		{"lead, one project", lead, other.ID.String(), "A10:2021=1 unmapped=0"},
		{"lead, archived project", lead, archived.ID.String(), "A07:2021=1 unmapped=0"},
		{"member, project not theirs", dev, other.ID.String(), ""},
		{"member, archived project not theirs", dev, archived.ID.String(), ""},
		{"another org's project", lead, g.project.String(), ""},
		{"no project", lead, uuid.NewString(), ""},
		{"not a member", w.actor("CPZlead", f.id), "", ""},
		{"not a member, by project", w.actor("CPZlead", f.id), f.project.String(), ""},
		{"the other org's own", w.actor("CPZlead", g.id), "", "A03:2021=1 unmapped=0"},
	} {
		r, err := w.svc.Compliance(ctx, c.a, compliance.OWASP2021, c.project)
		if c.want == "" {
			if code(err) != "NOT_FOUND" {
				t.Errorf("%s: %v %s", c.name, err, countsOf(r))
			}
			continue
		}
		if err != nil || countsOf(r) != c.want {
			t.Errorf("%s: %s (%v), want %s", c.name, countsOf(r), err, c.want)
		}
	}
	// The raw repository under one org reads no other's, whatever it is asked.
	err := w.db.InOrg(ctx, f.id, func(r service.Repo) error {
		got, err := r.CWECounts(ctx, service.IssueQuery{Vis: service.Visibility{OrgID: g.id, All: true}})
		if err == nil && len(got) != 0 {
			t.Errorf("read %+v", got)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	r := must(w.svc.Compliance(ctx, lead, compliance.PCIDSS4, ""))
	if got := countsOf(r); got != "6.2.4-injection=1 6.2.4-business-logic=1 6.2.4-access-control=1 6.2.4-high-risk=2 unmapped=1" {
		t.Fatal(got)
	}
	// The confidence filter and the new columns, on the same rows.
	addQuality(t, f, f.project, 8, qualityIssue{severity: "info", status: "open", tool: "opengrep", rule: "c", cwes: []string{"CWE-79"}, confidence: ptr("low")})
	p := must(w.svc.Issues(ctx, lead, service.IssueFilter{Confidence: []string{"low", "medium"}, OWASP: "A03:2021"}))
	if len(p.Items) != 1 || p.Items[0].Key != "CPA-8" || p.CountsBySeverity.Info != 1 || p.CountsBySeverity.High != 0 {
		t.Fatalf("%+v", p)
	}
	iss := must(w.svc.Issue(ctx, dev, p.Items[0].ID))
	if !slices.Equal(iss.OWASP, []string{"A03:2021"}) || iss.Confidence == nil || *iss.Confidence != "low" || len(iss.DataFlow) != 1 {
		t.Fatalf("%+v", iss)
	}
	rows, _, err := export(w, dev, service.IssueFilter{OWASP: "A07:2021"})
	if err != nil || keys(rows) != "CPA-2" || rows[0].Confidence != nil || !slices.Equal(rows[0].OWASP, []string{"A02:2021", "A07:2021"}) {
		t.Fatalf("%+v %v", rows, err)
	}
}

// The store's effectiveCWEs and compliance.EffectiveCWEs agree, so the owasp
// filter, Issue.owasp and the report never disagree about an issue.
func TestComplianceSQLMatchesGo(t *testing.T) {
	w := newWorld(t)
	f := w.org("CSG")
	lead := w.actor("CSGlead", f.id)
	n := 0
	want := map[string][]string{} // category -> keys
	std, _ := compliance.Get(compliance.OWASP2021)
	for _, tool := range []string{"opengrep", "gitleaks", "trivy", "checkov", "joern", service.ToolExternal} {
		for _, rule := range []string{"x", "license:MIT", "license", "LICENSE:MIT", "malicious:MAL-1", "org.x"} {
			for _, cwes := range [][]string{nil, {}, {"CWE-89"}, {"CWE-259", "CWE-89"}, {"CWE-798"}, {"CWE-1035", "CWE-16"}, {"CWE-1"}, {"junk", ""}} {
				n++
				addQuality(t, f, f.project, n, qualityIssue{severity: "medium", status: "open", tool: tool, rule: rule, cwes: cwes})
				key := fmt.Sprintf("CSG-%d", n)
				got := compliance.OWASP(tool, rule, cwes)
				if len(got) == 0 {
					want[""] = append(want[""], key)
				}
				for _, c := range got {
					want[c] = append(want[c], key)
				}
			}
		}
	}
	report := must(w.svc.Compliance(ctx, lead, compliance.OWASP2021, ""))
	for i, c := range std.Categories {
		rows, _, err := export(w, lead, service.IssueFilter{OWASP: c.ID})
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Split(keys(rows), ",")
		if len(rows) == 0 {
			got = nil
		}
		slices.Sort(got)
		slices.Sort(want[c.ID])
		if !slices.Equal(got, want[c.ID]) {
			t.Errorf("%s: SQL %v, Go %v", c.ID, got, want[c.ID])
		}
		if report.Categories[i].Open.Medium != len(want[c.ID]) {
			t.Errorf("%s: the report has %d, want %d", c.ID, report.Categories[i].Open.Medium, len(want[c.ID]))
		}
	}
	if report.Unmapped.Medium != len(want[""]) || len(want[""]) == 0 {
		t.Errorf("unmapped: %d, want %d", report.Unmapped.Medium, len(want[""]))
	}
}
