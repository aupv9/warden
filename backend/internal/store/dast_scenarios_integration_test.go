//go:build integration

package store_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

// dastTarget seeds a verified staging target with version 1 and credentials.
func (w *world) dastTarget(f orgFixture, by uuid.UUID, key string, actors ...string) (target, version uuid.UUID) {
	w.t.Helper()
	target, version = ids.New(), ids.New()
	ownerExec(w.t, f.id, `INSERT INTO dast_target (id, org_id, project_id, key, name, base_url, environment, verification_token, verified_method, verified_at, created_by)
		VALUES ($1, $2, $3, $4, 'Target ' || $4, 'https://' || $4 || '.example.com', 'staging', repeat('a', 32), 'dns', now(), $5)`, target, f.id, f.project, key, by)
	ownerExec(w.t, f.id, `INSERT INTO dast_target_version (id, org_id, target_id, version, environment, config, created_by) VALUES ($1, $2, $3, 1, 'staging', $5, $4)`,
		version, f.id, target, by, dast.DefaultConfig())
	for _, a := range actors {
		ownerExec(w.t, f.id, `INSERT INTO dast_credential (id, org_id, target_id, actor, kind, secret_enc, key_id, created_by)
			VALUES ($1, $2, $3, $4, 'bearer', '\x00', 'k1', $5)`, ids.New(), f.id, target, a, by)
	}
	return target, version
}

// dastScan seeds a finished scan of a target.
func (w *world) dastScan(f orgFixture, by, target, version uuid.UUID, key, status, summary string, finished time.Time) uuid.UUID {
	w.t.Helper()
	id := ids.New()
	ownerExec(w.t, f.id, `INSERT INTO scan (id, org_id, project_id, status, kind, target, file_name, file_size, object_key, tools, created_by,
			started_at, finished_at, dast_target_id, dast_version_id, dast_profile, dast_summary)
		VALUES ($1, $2, $3, $4, 'dast', '(dast) ' || $5, '', 0, '', '{zap,nuclei,scenario,tls}', $6, $7::timestamptz - interval '1 minute', $7, $8, $9, 'full', $10::jsonb)`,
		id, f.id, f.project, status, key, by, finished, target, version, summary)
	return id
}

func (w *world) dastIssue(f orgFixture, scan uuid.UUID, n int, severity, key, method, path, confidence string) uuid.UUID {
	w.t.Helper()
	id := ids.New()
	ownerExec(w.t, f.id, `INSERT INTO issue (id, org_id, project_id, number, fingerprint, tool, rule_id, title, severity, status,
			first_seen_scan_id, last_seen_scan_id, target, cwe, http_method, http_path, http_param, http_url_count, confidence, http_evidence)
		VALUES ($1, $2, $3, $4, $5, 'zap', 'zap.40018', 'SQL injection', $6, 'open', $7, $7, '(dast) ' || $8, '{CWE-89}', $9, $10, 'q', 2, $11,
			'{"url": "https://shop.example.com/", "status": 500, "later_field": 1}')`,
		id, f.id, f.project, n, fmt.Sprintf("%064d", n), severity, scan, key, method, path, confidence)
	ownerExec(w.t, f.id, `INSERT INTO occurrence (org_id, issue_id, scan_id, raw) VALUES ($1, $2, $3, '{}')`, f.id, id, scan)
	return id
}

func (w *world) dastService(clock *time.Time) *service.Service {
	svc := service.New(w.db, w.objs, service.Config{ParseScenario: servicetest.ParseScenario,
		DraftScenarios: func(_ string, api *apispec.API, _, _ string, _ [][2]string) ([]scenario.Draft, []scenario.Skipped) {
			return []scenario.Draft{{Key: "d", Title: api.Title, Body: []byte("id: d")}}, nil
		}}, nil)
	svc.SetClock(func() time.Time { return *clock })
	return svc
}

func TestDASTScenariosAgainstSchema(t *testing.T) {
	w := newWorld(t)
	clock := time.Now().UTC().Truncate(time.Microsecond)
	svc := w.dastService(&clock)
	a, b := w.org("DSA"), w.org("DSB")
	owner, lead, dev := w.actor("DSAowner", a.id), w.actor("DSAlead", a.id), w.actor("DSAdev", a.id)
	otherLead := w.actor("DSBlead", b.id)
	target, version := w.dastTarget(a, owner.UserID, "shop", "alice", "bob")
	theirs, _ := w.dastTarget(b, otherLead.UserID, "shop", "alice")
	body := "# note\nid: no-idor\ntitle: No IDOR\nseverity: critical\nactors: alice bob\n"

	sc, err := svc.CreateDASTScenario(ctx, owner, a.project, target, service.CreateDASTScenarioInput{Body: body})
	if err != nil || sc.Version != 1 || sc.Approved || sc.Severity != "critical" || strings.Contains(sc.Body, "#") || len(sc.Actors) != 2 {
		t.Fatal(sc, err)
	}
	for _, c := range []struct {
		body, want string
	}{{body, "CONFLICT"}, {"id: x\nactors: alice\nmethods: DELETE", "SCENARIO_INVALID"}, {"id: x\nactors: carol", "SCENARIO_INVALID"}, {"id: x\nkey: gh" + "p_" + strings.Repeat("aB3", 12), "SCENARIO_INVALID"}} {
		if _, err := svc.CreateDASTScenario(ctx, owner, a.project, target, service.CreateDASTScenarioInput{Body: c.body}); code(err) != c.want {
			t.Fatal(c.want, err)
		}
	}

	// The other org: its own target takes the same key, ours isn't there, by any path.
	if _, err := svc.CreateDASTScenario(ctx, otherLead, b.project, theirs, service.CreateDASTScenarioInput{Body: "id: no-idor\nactors: alice"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][2]uuid.UUID{{a.project, target}, {b.project, target}} {
		if _, err := svc.DASTScenario(ctx, otherLead, p[0], p[1], sc.ID); code(err) != "NOT_FOUND" {
			t.Fatal(err)
		}
	}
	if _, err := svc.DASTScenario(ctx, otherLead, b.project, theirs, sc.ID); code(err) != "NOT_FOUND" {
		t.Fatal(err)
	}

	// Approval, a new version, its history.
	approve := func(who *service.Actor, v int) (service.DASTScenario, error) {
		return svc.ApproveDASTScenario(ctx, who, a.project, target, sc.ID, service.ApproveDASTScenarioInput{Version: &v})
	}
	if _, err := approve(owner, 1); code(err) != "FORBIDDEN" {
		t.Fatal(err)
	}
	if got, err := approve(lead, 1); err != nil || !got.Approved || got.ApprovedBy.ID != lead.UserID {
		t.Fatal(got, err)
	}
	clock = clock.Add(time.Minute)
	up, err := svc.UpdateDASTScenario(ctx, lead, a.project, target, sc.ID, service.UpdateDASTScenarioInput{Version: ptr(1), Body: ptr(body + "step: 2\n")})
	if err != nil || up.Version != 2 || up.Approved || up.VersionCreatedBy.ID != lead.UserID || up.CreatedBy.ID != owner.UserID {
		t.Fatal(up, err)
	}
	if _, err := approve(lead, 2); code(err) != "FORBIDDEN" {
		t.Fatal(err)
	}
	vs := must(svc.DASTScenarioVersions(ctx, dev, a.project, target, sc.ID, service.PageParams{}))
	if len(vs.Items) != 2 || vs.Items[0].ApprovedBy != nil || vs.Items[1].ApprovedBy == nil || vs.Items[1].Body != sc.Body {
		t.Fatal(vs)
	}

	// Last results: the newest finished scan that ran it, this target's, since it exists.
	last := func() string {
		s := must(svc.DASTScenario(ctx, dev, a.project, target, sc.ID))
		if l := must(svc.DASTScenarios(ctx, dev, a.project, target)).Items; len(l) != 1 || (l[0].LastResult == nil) != (s.LastResult == nil) {
			t.Fatal(l)
		}
		if s.LastResult == nil {
			return ""
		}
		return *s.LastResult
	}
	if last() != "" {
		t.Fatal(last())
	}
	outcome := func(r string) string {
		return `{"scenarios": [{"key": "no-idor", "version": 1, "result": "` + r + `"}]}`
	}
	w.dastScan(a, dev.UserID, target, version, "shop", "completed", outcome("violated"), clock.Add(time.Minute))
	w.dastScan(a, dev.UserID, target, version, "shop", "completed", outcome("passed"), clock.Add(2*time.Minute))
	w.dastScan(a, dev.UserID, target, version, "shop", "completed", `{"scenarios": []}`, clock.Add(3*time.Minute))
	w.dastScan(a, dev.UserID, target, version, "shop", "completed", `{"scenarios": "?"}`, clock.Add(4*time.Minute))
	w.dastScan(a, dev.UserID, target, version, "shop", "failed", `{"scenarios": [{"key": 7}, 1, null]}`, clock.Add(5*time.Minute))
	if last() != "passed" {
		t.Fatal(last())
	}

	// Drafts read the current version's description.
	in := service.DASTScenarioDraftsInput{Kind: "bola", Owner: "alice", Other: "bob"}
	if _, err := svc.DraftDASTScenarios(ctx, owner, a.project, target, in); code(err) != "VALIDATION_FAILED" {
		t.Fatal(err)
	}
	ownerExec(t, a.id, `UPDATE dast_target_version SET api_spec = '{"title": "Shop"}', api_spec_sha256 = encode(sha256('x'), 'hex') WHERE id = $1`, version)
	if d, err := svc.DraftDASTScenarios(ctx, owner, a.project, target, in); err != nil || d.Items[0].Title != "Shop" {
		t.Fatal(d, err)
	}

	// Two saves at once: one version 3.
	errs := make(chan error, 2)
	for i := range 2 {
		go func() {
			_, err := svc.UpdateDASTScenario(ctx, owner, a.project, target, sc.ID,
				service.UpdateDASTScenarioInput{Version: ptr(2), Body: ptr(fmt.Sprintf("%sstep: %d\n", body, 10+i))})
			errs <- err
		}()
	}
	if got := []string{code(<-errs), code(<-errs)}; !slices.Contains(got, "") || !slices.Contains(got, "VERSION_CONFLICT") {
		t.Fatal(got)
	}

	// Soft delete; the versions stay and the key is free.
	if err := svc.DeleteDASTScenario(ctx, owner, a.project, target, sc.ID); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Hour)
	again := must(svc.CreateDASTScenario(ctx, owner, a.project, target, service.CreateDASTScenarioInput{Body: body}))
	if again.ID == sc.ID || again.LastResult != nil {
		t.Fatal(again)
	}
	var n int
	ownerOne(t, a.id, `SELECT count(*) FROM dast_scenario_version WHERE scenario_id = $1`, []any{sc.ID}, &n)
	if n != 3 {
		t.Fatal(n)
	}
	ownerOne(t, a.id, `SELECT count(*) FROM audit_log WHERE action LIKE 'dast_scenario.%' AND data::text LIKE '%step%'`, nil, &n)
	if n != 0 {
		t.Fatal("a body in the audit log")
	}

	// Grants and constraints, as the app's role.
	for sql, state := range map[string]string{
		`DELETE FROM dast_scenario`:                                                      "42501",
		`DELETE FROM dast_scenario_version`:                                              "42501",
		`UPDATE dast_scenario SET key = 'x'`:                                             "42501",
		`UPDATE dast_scenario SET target_id = target_id`:                                 "42501",
		`UPDATE dast_scenario_version SET body = 'x'`:                                    "42501",
		`UPDATE dast_scenario_version SET created_by = NULL`:                             "42501",
		`UPDATE dast_scenario_version SET approved_by = created_by, approved_at = now()`: "23514",
	} {
		err := db.WithOrg(ctx, w.pool, a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql); return err })
		if err == nil || !strings.Contains(err.Error(), "SQLSTATE "+state) {
			t.Errorf("%s: %v", sql, err)
		}
	}
	// RLS: no rows of org a from org b, none at all without an org, and no
	// writing for another org.
	err = db.WithOrg(ctx, w.pool, b.id, func(tx pgx.Tx) error {
		for _, table := range []string{"dast_scenario", "dast_scenario_version", "dast_schedule"} {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE org_id = $1`, a.id).Scan(&n); err != nil || n != 0 {
				t.Fatal(table, n, err)
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO dast_scenario (id, org_id, target_id, key, title, severity, created_by) VALUES ($1, $2, $3, 'k', 't', 'low', $4)`,
			ids.New(), a.id, target, owner.UserID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatal(err)
	}
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM dast_scenario`).Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestDASTSchedulesAgainstSchema(t *testing.T) {
	w := newWorld(t)
	clock := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC) // Saturday; Berlin's clocks go back that night
	svc := w.dastService(&clock)
	a, b := w.org("DCA"), w.org("DCB")
	owner, dev, other := w.actor("DCAowner", a.id), w.actor("DCAdev", a.id), w.actor("DCBlead", b.id)
	target, version := w.dastTarget(a, owner.UserID, "shop")
	in := service.DASTScheduleInput{Profile: "passive", Weekdays: []int{7, 1}, Time: "04:00", Timezone: "Europe/Berlin", Enabled: ptr(true)}
	s, err := svc.CreateDASTSchedule(ctx, owner, a.project, target, in)
	if err != nil || !s.NextRunAt.T().Equal(time.Date(2026, 10, 25, 3, 0, 0, 0, time.UTC)) {
		t.Fatal(s, err)
	}
	if _, err := svc.CreateDASTSchedule(ctx, dev, a.project, target, in); code(err) != "FORBIDDEN" {
		t.Fatal(err)
	}
	if _, err := svc.DASTSchedules(ctx, other, a.project, target); code(err) != "NOT_FOUND" {
		t.Fatal(err)
	}
	// What the sweep records shows, and an edit keeps it.
	scan := w.dastScan(a, dev.UserID, target, version, "shop", "completed", `{}`, clock)
	ownerExec(t, a.id, `UPDATE dast_schedule SET last_run_at = $2, last_scan_id = $3, last_error = 'DAST_PAUSED' WHERE id = $1`, s.ID, clock, scan)
	in.Profile, in.Weekdays = "scenario", []int{3}
	up, err := svc.UpdateDASTSchedule(ctx, owner, a.project, target, s.ID, in)
	if err != nil || up.Profile != "scenario" || !up.NextRunAt.T().Equal(time.Date(2026, 10, 28, 3, 0, 0, 0, time.UTC)) {
		t.Fatal(up, err)
	}
	l := must(svc.DASTSchedules(ctx, dev, a.project, target)).Items
	if len(l) != 1 || *l[0].LastScanID != scan || *l[0].LastError != "DAST_PAUSED" || l[0].Weekdays[0] != 3 || l[0].CreatedBy.ID != owner.UserID {
		t.Fatal(l)
	}
	if err := svc.DeleteDASTSchedule(ctx, owner, a.project, target, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateDASTSchedule(ctx, owner, a.project, target, s.ID, in); code(err) != "NOT_FOUND" {
		t.Fatal(err)
	}
}

func TestDASTReadModels(t *testing.T) {
	w := newWorld(t)
	f := w.org("DRM")
	dev := w.actor("DRMdev", f.id)
	target, version := w.dastTarget(f, dev.UserID, "shop")
	now := time.Now().UTC()
	sc := w.dastScan(f, dev.UserID, target, version, "shop", "completed", `{"requests": 7, "endpoints": 3, "min_endpoints": 3, "auth": "ok", "later_field": {}}`, now)

	got := must(w.svc.Scan(ctx, dev, sc))
	if got.Dast == nil || got.Dast.TargetID != target || got.Dast.BaseURL != "https://shop.example.com" || got.Dast.Version != 1 ||
		got.Dast.Summary == nil || got.Dast.Summary.Requests != 7 || got.Dast.Summary.Scenarios == nil {
		t.Fatalf("%+v", got.Dast)
	}
	if s := must(w.svc.Scan(ctx, dev, f.scan)); s.Dast != nil {
		t.Fatal(s.Dast)
	}
	if l := must(w.svc.Scans(ctx, dev, f.project, service.PageParams{})).Items; len(l) != 2 {
		t.Fatal(l)
	}

	guess := w.dastIssue(f, sc, 1, "critical", "shop", "GET", "/api/users/{id}/%", "low")
	g := must(w.svc.Gate(ctx, dev, sc, "low", "true"))
	if !g.Pass || len(g.Blocking) != 0 || g.Counts.Critical != 1 || g.Problem != nil {
		t.Fatalf("%+v", g)
	}
	sure := w.dastIssue(f, sc, 2, "high", "shop", "POST", "/users", "medium")
	if g := must(w.svc.Gate(ctx, dev, sc, "", "")); g.Pass || len(g.Blocking) != 1 || g.Blocking[0].ID != sure || g.Counts.Critical != 1 || g.Counts.High != 1 {
		t.Fatalf("%+v", g)
	}
	cut := w.dastScan(f, dev.UserID, target, version, "shop", "partial", `{"truncated": "`+string(dast.CutRequests)+`"}`, now)
	if g := must(w.svc.Gate(ctx, dev, cut, "", "")); g.Pass || g.Problem == nil || *g.Problem != "truncated" {
		t.Fatalf("%+v", g)
	}

	// Related: same project and CWE, active, static. The route is compared as
	// text: "/api/users" is in one file, and % matches nothing by itself.
	byCWE := w.issue(f, 3, "critical", "open", nil, nil)
	byRoute := w.issue(f, 4, "low", "assigned", &dev.UserID, nil)
	ownerExec(t, f.id, `UPDATE issue SET snippet = 'app.get("/api/users/:id/%")' WHERE id = $1`, byRoute)
	w.issue(f, 5, "critical", "fixed", nil, nil)
	noCWE := w.issue(f, 6, "critical", "open", nil, nil)
	ownerExec(t, f.id, `UPDATE issue SET cwe = '{CWE-79}' WHERE id = $1`, noCWE)
	i := must(w.svc.Issue(ctx, dev, guess))
	if i.HTTP == nil || *i.HTTP.Param != "q" || i.HTTP.Confidence != "low" || i.HTTP.Evidence.Status != 500 || i.HTTP.Evidence.Steps == nil || !i.CanRetest {
		t.Fatalf("%+v", i)
	}
	if len(i.Related) != 2 || i.Related[0].ID != byRoute || i.Related[0].Reason != "cwe_route" || i.Related[1].ID != byCWE || i.Related[1].Reason != "cwe" {
		t.Fatal(i.Related)
	}
	if x := must(w.svc.Issue(ctx, dev, byCWE)); x.HTTP != nil || x.CanRetest || x.Related == nil || len(x.Related) != 0 {
		t.Fatalf("%+v", x)
	}
	// A target that is no longer verified can't be retested.
	ownerExec(t, f.id, `UPDATE dast_target SET verified_at = NULL, verified_method = NULL WHERE id = $1`, target)
	if must(w.svc.Issue(ctx, dev, guess)).CanRetest {
		t.Fatal("retest of an unverified target")
	}

	for name, c := range map[string]struct {
		f    service.IssueFilter
		want int
	}{
		"source":    {service.IssueFilter{Source: "dast"}, 2},
		"target":    {service.IssueFilter{DastTarget: "shop", Severity: []string{"high"}}, 1},
		"other":     {service.IssueFilter{DastTarget: "shop2"}, 0},
		"tool":      {service.IssueFilter{Tool: "zap"}, 2},
		"image":     {service.IssueFilter{Source: "image"}, 0},
		"code":      {service.IssueFilter{Source: "code", Status: []string{"open"}}, 2},
		"path text": {service.IssueFilter{Q: "/{id}/%"}, 1},
	} {
		if p, err := w.svc.Issues(ctx, dev, c.f); err != nil || len(p.Items) != c.want {
			t.Errorf("%s: %d %v", name, len(p.Items), err)
		}
	}
	var rows []service.IssueExportRow
	if err := w.svc.ExportIssues(ctx, dev, service.IssueFilter{DastTarget: "shop"}, func(service.IssueExport) error { return nil },
		func(r service.IssueExportRow) error { rows = append(rows, r); return nil }); err != nil || len(rows) != 2 || rows[0].HTTPPath == nil {
		t.Fatal(rows, err)
	}
	if l := must(w.svc.OrgTargets(ctx, dev, "dast")).Items; len(l) != 1 || l[0].Kind != "dast" || l[0].Target != "(dast) shop" {
		t.Fatal(l)
	}
	if l := must(w.svc.OrgTargets(ctx, dev, "image")).Items; len(l) != 0 {
		t.Fatal(l)
	}
	if sum := must(w.svc.Scan(ctx, dev, cut)).Dast.Summary; *sum.Truncated != dast.CutRequests {
		t.Fatalf("%+v", sum)
	}

	// Dynamic scans are started elsewhere, by who may run them.
	if _, err := w.svc.CreateScan(ctx, dev, f.project, service.CreateScanInput{Kind: "dast", FileName: "a.zip", FileSize: 1, SHA256: strings.Repeat("a", 64)}); code(err) != "VALIDATION_FAILED" {
		t.Fatal(err)
	}
}
