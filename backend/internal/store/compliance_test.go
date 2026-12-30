package store

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service"
)

func TestBuildComplianceQueries(t *testing.T) {
	q := service.IssueQuery{Vis: service.Visibility{OrgID: uuid.New(), UserID: uuid.New()}, Now: time.Now(), Statuses: []string{"open"},
		Confidences: []string{"high"}, OWASP: "A10:2021", Sort: service.SortDueAt, Limit: 10,
		After: &service.IssueCursor{Sort: service.SortDueAt, ID: uuid.New()}}
	wants := []string{"i.confidence = ANY($", effectiveCWEs + " && $", "project_member vm", "p.archived_at IS NULL", "p.org_id = $"}
	for name, build := range map[string]func(service.IssueQuery) (string, args){
		"list": buildIssueList, "counts": buildIssueCounts, "export": buildIssueExport, "cwes": buildCWECounts,
	} {
		sql, a := build(q)
		checkParams(t, sql, a)
		for _, w := range wants {
			if !strings.Contains(sql, w) {
				t.Errorf("%s: %q missing: %s", name, w, sql)
			}
		}
		if name == "cwes" && (strings.Contains(sql, "i.due_at IS NULL") || strings.Contains(sql, "LIMIT")) {
			t.Errorf("the report is paged: %s", sql)
		}
		found := false
		for _, v := range a {
			if c, ok := v.([]string); ok && len(c) == 1 && c[0] == "CWE-918" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no CWEs of A10 in %v", name, a)
		}
	}
	// An id the service should have refused matches nothing, rather than all.
	if got := owaspCWEs("A99:2021"); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
}
