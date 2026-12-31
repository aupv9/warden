package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service"
)

func TestRepoDASTScan(t *testing.T) {
	target := uuid.New()
	row := func(summary []byte) []any {
		r := []any{uuid.New(), uuid.New(), uuid.New(), "completed", "", int64(0), []string{"zap", "nuclei", "tls"}, nil, service.ScanStats{},
			now, now, now, now, "", "", uuid.New(), "a@b.c", "A", nil, nil, nil, "dast", "(dast) shop", nil,
			nil, nil, nil, nil, nil, nil, nil, nil, nil, service.ScanRuleRefs{}, false, nil, nil, nil, nil, nil, nil, nil}
		return append(r, target, "shop", "Shop", "https://shop.example.com", 3, "full", nil, summary)
	}
	for name, c := range map[string]struct {
		raw     string
		summary bool
	}{
		"none":        {"", false},
		"not a match": {`{"requests": "many"}`, false},
		"sparse":      {`{"requests": 5, "endpoints": 2, "scenarios": [{"key": "a", "version": 1, "result": "passed"}]}`, true},
	} {
		r, _ := repoWith(on(map[string][][]any{"FROM scan s JOIN app_user": {row([]byte(c.raw))}}))
		s, err := r.Scan(ctx, uuid.New(), false)
		if err != nil || s.Dast == nil || s.Dast.TargetID != target || s.Dast.Version != 3 || s.Dast.Profile != "full" || (s.Dast.Summary != nil) != c.summary {
			t.Fatalf("%s: %+v %v", name, s.Dast, err)
		}
		// Whatever the worker left out renders as the contract's empty value.
		b, _ := json.Marshal(s.Dast)
		if c.summary && !strings.Contains(string(b), `"blocked":{},"endpoints":2,"min_endpoints":0,"auth":"none","truncated":null,"warnings":[]`) ||
			c.summary && !strings.Contains(string(b), `"reason":null,"asserts":[],"leftover":[]`) {
			t.Fatal(string(b))
		}
	}
}

func TestRepoDASTIssue(t *testing.T) {
	iss, proj, scan := uuid.New(), uuid.New(), uuid.New()
	row := issueRow(iss, proj, scan, true)
	row[6], row[19] = "zap", "(dast) shop"
	row[24], row[25] = "GET", "/users/{id}"
	copy(row[len(row)-5:], []any{"q", 4, "low", []byte(`{"url": "https://shop.example.com/users/1", "status": 200}`), true})
	r, tx := repoWith(on(map[string][][]any{"fs.created_at": {row}, "CROSS JOIN LATERAL (SELECT EXISTS": {
		{uuid.New(), "WEB-2", "SQLi", "opengrep", "high", "open", true}, {uuid.New(), "WEB-3", "SQLi", "opengrep", "low", "open", false}}}))
	i, err := r.Issue(ctx, iss, false, now)
	if err != nil || *i.HTTPMethod != "GET" || i.HTTP == nil || i.HTTP.Path != "/users/{id}" || *i.HTTP.Param != "q" || *i.HTTP.URLCount != 4 ||
		i.HTTP.Confidence != "low" || !i.Retestable || i.HTTP.Evidence == nil || i.HTTP.Evidence.Steps == nil || i.HTTP.Evidence.RequestHeaders == nil {
		t.Fatalf("%+v %v", i.HTTP, err)
	}
	rel, err := r.RelatedIssues(ctx, service.RelatedQuery{ProjectID: proj, CWE: []string{"CWE-89"}, Routes: []string{"/users%"}, Limit: 10})
	if err != nil || len(rel) != 2 || rel[0].Reason != service.RelatedRoute || rel[1].Reason != service.RelatedCWE {
		t.Fatal(rel, err)
	}
	if q := tx.sqls[len(tx.sqls)-1]; strings.Contains(q, "LIKE") || strings.Contains(q, "/users") {
		t.Fatal("a route is data, not a pattern:", q)
	}
}

func TestRepoScenariosAndSchedules(t *testing.T) {
	id, org, target, user, other := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	r, tx := repoWith(on(map[string][][]any{
		"FROM dast_target t JOIN": {{"shop", "staging", false, []string{"alice", "bob"}, []byte(`{"methods": ["GET"]}`)}},
		"SELECT v.api_spec":       {{[]byte(`{"format": "openapi", "operations": [{"method": "GET", "path": "/users"}]}`)}},
		"FROM dast_scenario s JOIN": {{id, org, target, "no-idor", "No IDOR", "high", true, 2, user, "a@b.c", "A", now, now, "body", "sum",
			user, "a@b.c", "A", other, "o@b.c", "O", now}},
		"SELECT v.version, v.body": {{2, "body", "sum", user, "a@b.c", "A", now, nil, nil, nil, nil}},
		"WITH runs AS":             {{"no-idor", "violated", now}},
		"FROM dast_schedule s": {{id, org, target, "passive", []int{1, 7}, "22:30", "UTC", true, now, nil, nil, "DAST_PAUSED",
			user, "a@b.c", "A", now}},
	}))
	if x, err := r.ScenarioTarget(ctx, uuid.New(), target); err != nil || x.Key != "shop" || len(x.Actors) != 2 || x.ID != target || len(x.Config.Methods) != 1 {
		t.Fatal(x, err)
	}
	if api, err := r.ScenarioAPISpec(ctx, target); err != nil || api.Operations[0].Path != "/users" {
		t.Fatal(api, err)
	}
	if l, err := r.DASTScenarios(ctx, target); err != nil || len(l) != 1 || l[0].Version != 2 || l[0].ApprovedBy.ID != other {
		t.Fatal(l, err)
	}
	s, err := r.DASTScenario(ctx, target, id)
	if err != nil || s.VersionCreatedBy.ID != user || s.ApprovedAt == nil {
		t.Fatal(s, err)
	}
	if v, err := r.DASTScenarioVersions(ctx, id, 0, 5); err != nil || v[0].ApprovedBy != nil || v[0].Body != "body" {
		t.Fatal(v, err)
	}
	if runs, err := r.DASTScenarioRuns(ctx, uuid.New(), target); err != nil || runs["no-idor"].Result != "violated" {
		t.Fatal(runs, err)
	}
	sc, err := r.DASTSchedule(ctx, target, id)
	if err != nil || sc.Weekdays[1] != 7 || *sc.LastError != "DAST_PAUSED" || sc.LastRunAt != nil {
		t.Fatal(sc, err)
	}
	if l, err := r.DASTSchedules(ctx, target); err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	for _, err := range []error{
		r.LockScenarioTarget(ctx, target), r.InsertDASTScenario(ctx, s), r.UpdateDASTScenario(ctx, s, false), r.UpdateDASTScenario(ctx, s, true),
		r.ApproveDASTScenario(ctx, id, 2, other, now), r.DeleteDASTScenario(ctx, id, now),
		r.InsertDASTSchedule(ctx, sc), r.UpdateDASTSchedule(ctx, sc, now), r.DeleteDASTSchedule(ctx, id),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, q := range tx.sqls {
		if strings.HasPrefix(q, "INSERT INTO dast_scenario_version") {
			n++
		}
	}
	if n != 2 {
		t.Fatal("a version for the insert and for the new body, not for enabled:", n)
	}

	empty, _ := repoWith(on(map[string][][]any{"SELECT v.api_spec": {{nil}}}))
	if api, err := empty.ScenarioAPISpec(ctx, target); api != nil || err != nil {
		t.Fatal(api, err)
	}
	if _, err := empty.ScenarioTarget(ctx, org, target); !errors.Is(err, service.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := empty.DASTScenario(ctx, target, id); !errors.Is(err, service.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := empty.DASTSchedule(ctx, target, id); !errors.Is(err, service.ErrNotFound) {
		t.Fatal(err)
	}
	broken, _ := repoWith(on(map[string][][]any{"SELECT v.api_spec": {{[]byte(`{"operations": 1}`)}}}))
	if _, err := broken.ScenarioAPISpec(ctx, target); err == nil {
		t.Fatal("a stored description that can't be read")
	}
	bad, _ := repoWith(failing)
	for _, err := range []error{
		bad.InsertDASTScenario(ctx, s), bad.UpdateDASTScenario(ctx, s, true), bad.InsertDASTSchedule(ctx, sc),
	} {
		if !errors.Is(err, errDB) {
			t.Fatal(err)
		}
	}
}
