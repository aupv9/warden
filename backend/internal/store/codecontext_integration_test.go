//go:build integration

package store_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/service"
)

// The code context in SQL: the filter in the list, the counts and the export,
// the order and its paging, and the gate.
func TestCodeContextSQL(t *testing.T) {
	w := newWorld(t)
	f, g := w.org("CTX"), w.org("CTY")
	lead := w.actor("CTXlead", f.id)
	due := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Millisecond)
	n := 0
	add := func(sev, context string, due *time.Time) uuid.UUID {
		n++
		id := addQuality(t, f, f.project, n, qualityIssue{severity: sev, status: "open", tool: "opengrep", rule: "r"})
		var c *string // NULL, what an issue has that no scan has seen since the migration
		if context != "" {
			c = &context
		}
		ownerExec(t, f.id, `UPDATE issue SET code_context = $2, due_at = $3 WHERE id = $1`, id, c, due)
		ownerExec(t, f.id, `INSERT INTO occurrence (org_id, issue_id, scan_id, raw) VALUES ($1, $2, $3, '{}')`, f.id, id, f.scan)
		return id
	}
	for _, d := range []*time.Time{&due, nil} {
		for _, c := range []string{"test", "vendored", "", "generated", "app", "test"} {
			add("high", c, d)
			add("low", c, d)
		}
	}
	addQuality(t, g, g.project, 1, qualityIssue{severity: "high", status: "open", tool: "opengrep", rule: "r"})

	for _, c := range []struct {
		contexts []string
		want     int
	}{{nil, 24}, {[]string{"app"}, 8}, {[]string{"test"}, 8}, {[]string{"test", "vendored"}, 12}, {[]string{"generated"}, 4}} {
		fl := service.IssueFilter{CodeContext: c.contexts}
		p := must(w.svc.Issues(ctx, lead, fl))
		rows, _, err := export(w, lead, fl)
		if err != nil || len(p.Items) != c.want || p.CountsBySeverity.High+p.CountsBySeverity.Low != c.want || len(rows) != c.want ||
			must(w.svc.IssueTotals(ctx, lead, fl)).Active != c.want {
			t.Errorf("%v: %d items, %+v, %d rows (%v)", c.contexts, len(p.Items), p.CountsBySeverity, len(rows), err)
		}
	}

	// Page by page is the whole list, in one order: the due date or severity
	// first, then the application's code.
	for _, sort := range []string{service.SortDueAt, service.SortSeverity, service.SortUpdatedAt} {
		all := must(w.svc.Issues(ctx, lead, service.IssueFilter{Sort: sort})).Items
		var paged []service.IssueSummary
		fl := service.IssueFilter{Sort: sort, PageParams: service.PageParams{Limit: "5"}}
		for range 10 {
			p := must(w.svc.Issues(ctx, lead, fl))
			paged = append(paged, p.Items...)
			if p.NextCursor == nil {
				break
			}
			fl.Cursor = *p.NextCursor
		}
		if len(paged) != len(all) {
			t.Fatalf("%s: %d of %d", sort, len(paged), len(all))
		}
		for i := range all {
			if all[i].ID != paged[i].ID {
				t.Fatalf("%s: page order differs at %d", sort, i)
			}
			if i == 0 || sort == service.SortUpdatedAt {
				continue
			}
			a, b := all[i-1], all[i]
			same := sort == service.SortSeverity && a.Severity == b.Severity || sort == service.SortDueAt && (a.DueAt == nil) == (b.DueAt == nil)
			if same && a.CodeContext != "app" && b.CodeContext == "app" {
				t.Fatalf("%s: %s before %s", sort, a.CodeContext, b.CodeContext)
			}
		}
	}

	gate := func(ignore ...string) service.Gate {
		return must(w.svc.Gate(ctx, lead, f.scan, service.GateOptions{FailOn: "high", IgnoreContext: ignore}))
	}
	if g := gate(); g.Counts.High != 12 || len(g.Blocking) != 12 || g.Blocking[0].CodeContext != "app" || g.Blocking[11].CodeContext == "app" || len(g.Ignored) != 0 {
		t.Fatalf("%+v", g)
	}
	if g := gate("test", "generated"); g.Counts.High != 6 || len(g.Blocking) != 6 || g.Ignored[0].Counts.High != 4 || g.Ignored[1].Counts.Low != 2 {
		t.Fatalf("%+v", g)
	}
	// Only the application's own code is left, the issues without a label too.
	if g := gate("test", "generated", "vendored"); g.Counts.High != 4 || len(g.Blocking) != 4 || g.Pass {
		t.Fatalf("%+v", g)
	}
}

// What merging leaves in the database, read back: the duplicate points to its
// issue, isn't a fix in the metrics, and a rule that rates a flaw worse is new
// to the gate.
func TestMergedIssuesSQL(t *testing.T) {
	w := newWorld(t)
	f := w.org("MRG")
	lead := w.actor("MRGlead", f.id)
	keep := addQuality(t, f, f.project, 1, qualityIssue{severity: "high", status: "open", tool: "opengrep", rule: "wdn.cmd"})
	dup := addQuality(t, f, f.project, 2, qualityIssue{severity: "high", status: "fixed", tool: "opengrep", rule: "flask.sub_process"})
	fixed := addQuality(t, f, f.project, 3, qualityIssue{severity: "high", status: "fixed", tool: "opengrep", rule: "x"})
	ownerExec(t, f.id, `UPDATE issue SET also_rules = '{flask.sub_process,100%}' WHERE id = $1`, keep)
	ownerExec(t, f.id, `UPDATE issue SET duplicate_of = $2 WHERE id = $1`, dup, keep)
	for _, id := range []uuid.UUID{dup, fixed} {
		ownerExec(t, f.id, `INSERT INTO issue_event (org_id, issue_id, type, from_value, to_value) VALUES ($1, $2, 'status_changed', 'open', 'fixed')`, f.id, id)
	}

	iss := must(w.svc.Issue(ctx, lead, dup))
	if iss.DuplicateOf == nil || iss.DuplicateOf.ID != keep || iss.DuplicateOf.Key != "MRG-1" || iss.AlsoRules == nil {
		t.Fatalf("%+v", iss)
	}
	if iss = must(w.svc.Issue(ctx, lead, keep)); iss.DuplicateOf != nil || fmt.Sprint(iss.AlsoRules) != "[flask.sub_process 100%]" {
		t.Fatalf("%+v", iss)
	}
	// flow_from is another file than the issue's, or nothing.
	for flow, want := range map[string]string{
		`[{"kind":"source","file_path":"web.py","line":3},{"kind":"sink","file_path":"a.py","line":9}]`: "web.py:3",
		`[{"kind":"source","file_path":"a.py","line":3},{"kind":"sink","file_path":"a.py","line":9}]`:   "",
		`[]`: "",
	} {
		ownerExec(t, f.id, `UPDATE issue SET file_path = 'a.py', data_flow = $2::jsonb WHERE id = $1`, keep, flow)
		got := ""
		if at := must(w.svc.Issue(ctx, lead, keep)).FlowFrom; at != nil {
			got = fmt.Sprintf("%s:%d", at.FilePath, at.Line)
		}
		if got != want {
			t.Errorf("%s: flow_from %q", flow, got)
		}
	}
	for q, want := range map[string]int{"sub_process": 1, "subXprocess": 0, "100%": 1, "0%0": 0, "wdn.cmd": 1} {
		if p := must(w.svc.Issues(ctx, lead, service.IssueFilter{Q: q})); len(p.Items) != want {
			t.Errorf("q=%s: %d", q, len(p.Items))
		}
	}
	m := must(w.svc.Metrics(ctx, lead, service.MetricsFilter{}))
	n := 0
	for _, d := range m.FixedByDay {
		n += d.Count
	}
	if n != 1 {
		t.Errorf("%d fixed, want 1", n)
	}
	// Reopened by an older release: an issue like any other.
	ownerExec(t, f.id, `UPDATE issue SET status = 'reopened' WHERE id = $1`, dup)
	if iss = must(w.svc.Issue(ctx, lead, dup)); iss.DuplicateOf != nil {
		t.Fatal("an open issue is a duplicate")
	}

	ownerExec(t, f.id, `INSERT INTO occurrence (org_id, issue_id, scan_id, raw) VALUES ($1, $2, $3, '{}')`, f.id, keep, f.scan)
	ownerExec(t, f.id, `UPDATE issue SET first_seen_scan_id = $2 WHERE id = $1`, keep, laterScan(t, f))
	event := func(note string, actor *uuid.UUID) {
		ownerExec(t, f.id, `INSERT INTO issue_event (org_id, issue_id, actor_id, type, from_value, to_value, note)
			VALUES ($1, $2, $3, 'severity_changed', 'low', 'high', $4)`, f.id, keep, actor, note)
	}
	event(results.WorseNote(uuid.New()), nil) // another scan's
	event(results.WorseNote(f.scan), &lead.UserID)
	if g := must(w.svc.Gate(ctx, lead, f.scan, service.GateOptions{})); len(g.Blocking) != 1 || len(g.BlockingNew) != 0 {
		t.Fatalf("%+v", g)
	}
	event(results.WorseNote(f.scan), nil)
	if g := must(w.svc.Gate(ctx, lead, f.scan, service.GateOptions{})); len(g.BlockingNew) != 1 {
		t.Fatalf("%+v", g)
	}
	if !strings.Contains(results.WorseNote(f.scan), f.scan.String()) {
		t.Fatal("the note doesn't name the scan")
	}
}

func laterScan(t *testing.T, f orgFixture) uuid.UUID {
	id := uuid.New()
	ownerExec(t, f.id, `INSERT INTO scan (id, org_id, project_id, created_by, status, file_name, tools)
		SELECT $1, org_id, project_id, created_by, 'completed', 'a.zip', tools FROM scan WHERE id = $2`, id, f.scan)
	return id
}
