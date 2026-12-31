//go:build integration

package results_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

func call(rule string, sev severity.Severity) sarif.Finding {
	f := fnd("opengrep", rule, "src/a.py", sev, "subprocess.run(x)")
	f.CWE, f.Place, f.CodeContext = []string{"CWE-78"}, &sarif.Place{Line: 3, Col: 1, EndLine: 3, EndCol: 20}, "app"
	return f
}

// legacy adds an issue the way releases before merging wrote it.
func (f *fixture) legacy(number int, fi sarif.Finding, status string, due time.Time, scan uuid.UUID) uuid.UUID {
	id := uuid.New()
	ownerTx(f.t, f.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO issue (id, org_id, project_id, number, fingerprint, tool, rule_id, title, severity,
			status, file_path, start_line, end_line, cwe, first_seen_scan_id, last_seen_scan_id, due_at)
			VALUES ($1, $2, $3, $4, $5, 'opengrep', $6, $6, $7, $8, $9, 3, 3, $10, $11, $11, $12)`, id, f.org, f.project, number,
			fingerprint.Fingerprint("opengrep", fi.RuleID, fi.FilePath, fi.ContentKey, 0), fi.RuleID, string(fi.Severity), status, fi.FilePath, fi.CWE, scan, due)
		return err
	})
	return id
}

func (f *fixture) text(q string, args ...any) string {
	f.t.Helper()
	var s string
	ownerTx(f.t, f.org, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), q, args...).Scan(&s) })
	return s
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	ownerTx(f.t, f.org, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), q, args...); return err })
}

const issueState = `SELECT concat_ws(' ', number, status, severity, rule_id, coalesce(array_to_string(also_rules, '+'), '-'), code_context,
	(SELECT 'of ' || number FROM issue d WHERE d.id = issue.duplicate_of)) FROM issue WHERE id = $1`

// The first scan after the upgrade, end to end: three issues of one flaw, one
// of them with a comment, and one that somebody judged.
func TestMergeUpgrade(t *testing.T) {
	f := newFixture(t)
	own, flask, audit, tmpl := call("wdn.cmd", severity.Medium), call("flask.sub", severity.High), call("audit.sub", severity.Low), call("tmpl.sub", severity.Low)
	old := f.scan("opengrep")
	now := time.Now().UTC().Truncate(time.Second)
	a := f.legacy(1, audit, "open", now.Add(100*24*time.Hour), old)
	b := f.legacy(2, flask, "open", now.Add(10*24*time.Hour), old)
	c := f.legacy(3, tmpl, "false_positive", now.Add(100*24*time.Hour), old)
	f.exec(`INSERT INTO comment (id, org_id, issue_id, author_id, body) VALUES ($1, $2, $3, $4, 'on it')`, uuid.New(), f.org, a, f.user)
	f.exec(`UPDATE project SET issue_seq = 3 WHERE id = $1`, f.project)

	s := f.scan("opengrep")
	fs := map[string][]sarif.Finding{"opengrep": {own, flask, audit, tmpl}}
	p, err := f.process(s, ok("opengrep"), fs)
	if err != nil {
		t.Fatal(err)
	}
	if p.Stats != (results.Stats{Merged: 1, Total: 2}) {
		t.Fatalf("%+v", p.Stats)
	}
	for id, want := range map[uuid.UUID]string{
		a: "1 open high audit.sub flask.sub+wdn.cmd app",
		b: "2 fixed high flask.sub - of 1",
		c: "3 false_positive low tmpl.sub - app",
	} {
		if got := f.text(issueState, id); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	// The earliest due date of the three goes on.
	if f.count(`SELECT count(*) FROM issue WHERE id = $1 AND due_at = $2`, a, now.Add(10*24*time.Hour)) != 1 {
		t.Error("due date")
	}
	if got := f.text(`SELECT note FROM issue_event WHERE issue_id = $1 AND type = 'status_changed'`, b); got != "the same flaw as WEB-1, which goes on (merged by scan "+s.String()+")" {
		t.Error(got)
	}
	if got := f.text(`SELECT string_agg(type || ':' || coalesce(to_value, ''), ' ' ORDER BY id) FROM issue_event WHERE issue_id = $1`, a); got !=
		"severity_changed:high merged:flask.sub wdn.cmd seen_again:"+s.String() {
		t.Error(got)
	}
	if f.count(`SELECT count(*) FROM occurrence WHERE scan_id = $1`, s) != 2 ||
		f.text(`SELECT raw->>'also_rules' FROM occurrence WHERE scan_id = $1 AND issue_id = $2`, s, a) != `["flask.sub", "wdn.cmd"]` {
		t.Error("occurrences")
	}

	// Nothing more happens in the next one, and all rules silent fixes it.
	version := f.count(`SELECT version FROM issue WHERE id = $1`, a)
	if p, err = f.process(f.scan("opengrep"), ok("opengrep"), fs); err != nil || p.Stats != (results.Stats{Total: 2}) || f.count(`SELECT version FROM issue WHERE id = $1`, a) != version {
		t.Fatalf("%+v %v", p.Stats, err)
	}
	if p, err = f.process(f.scan("opengrep"), ok("opengrep"), nil); err != nil || p.Stats != (results.Stats{Fixed: 1}) {
		t.Fatalf("%+v %v", p.Stats, err)
	}
	// The older release reopens a duplicate, which it knows as fixed; this one
	// merges it again.
	f.exec(`UPDATE issue SET status = 'reopened' WHERE id = ANY($1)`, []uuid.UUID{a, b})
	if p, err = f.process(f.scan("opengrep"), ok("opengrep"), fs); err != nil || p.Stats.Merged != 1 {
		t.Fatalf("%+v %v", p.Stats, err)
	}
	if got := f.text(issueState, b); got != "2 fixed high flask.sub - of 1" && !strings.HasSuffix(got, " of 1") {
		t.Error(got)
	}
	// Only the audit rule is left, then the issue is renamed when it goes.
	if _, err = f.process(f.scan("opengrep"), ok("opengrep"), map[string][]sarif.Finding{"opengrep": {own}}); err != nil {
		t.Fatal(err)
	}
	if got := f.text(issueState, a); got != "1 reopened medium wdn.cmd  app" {
		t.Error(got)
	}
	if got := f.text(`SELECT note FROM issue_event WHERE issue_id = $1 AND type = 'merged' ORDER BY id DESC LIMIT 1`, a); got != "rule audit.sub no longer reports it, wdn.cmd does" {
		t.Error(got)
	}
}

// A new issue knows its rules from the start, a duplicate that comes back alone
// is one again, and a rule that joins brings its deadline.
func TestMergeFromTheStart(t *testing.T) {
	f := newFixture(t)
	own, flask := call("wdn.cmd", severity.Low), call("flask.sub", severity.High)
	own.CodeContext, flask.CodeContext = "test", "test"
	if _, err := f.process(f.scan("opengrep"), ok("opengrep"), map[string][]sarif.Finding{"opengrep": {own}}); err != nil {
		t.Fatal(err)
	}
	s := f.scan("opengrep")
	if _, err := f.process(s, ok("opengrep"), map[string][]sarif.Finding{"opengrep": {flask, own}}); err != nil {
		t.Fatal(err)
	}
	id := uuid.MustParse(f.text(`SELECT id::text FROM issue WHERE project_id = $1`, f.project))
	if got := f.text(issueState, id); got != "1 open high wdn.cmd flask.sub test" {
		t.Fatal(got)
	}
	if f.count(`SELECT count(*) FROM issue WHERE id = $1 AND due_at < now() + interval '31 days'`, id) != 1 {
		t.Error("a High that joined a Low is due like a Low")
	}
	if f.count(`SELECT count(*) FROM issue_event WHERE issue_id = $1 AND type = 'severity_changed' AND note = $2`, id, results.WorseNote(s)) != 1 {
		t.Error("no note for blocking_new")
	}
	// Hostile or strange values can't get in, and another org sees nothing.
	for _, q := range []string{
		`UPDATE issue SET code_context = 'prod' WHERE id = $1`, `UPDATE issue SET duplicate_of = id WHERE id = $1`, `UPDATE issue SET rule_fingerprints = '[]' WHERE id = $1`,
	} {
		if err := db.WithOrg(context.Background(), appPool, f.org, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), q, id); return err }); err == nil {
			t.Error(q)
		}
	}
	if err := db.WithOrg(context.Background(), appPool, uuid.New(), func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM issue WHERE also_rules IS NOT NULL`).Scan(&n); err != nil || n != 0 {
			t.Error(n, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// An approval that is under way when the scan is processed counts: the plan
// waits for it.
func TestMergeWaitsForADecision(t *testing.T) {
	f := newFixture(t)
	audit, flask := call("audit.sub", severity.Low), call("flask.sub", severity.High)
	if _, err := f.process(f.scan("opengrep"), ok("opengrep"), map[string][]sarif.Finding{"opengrep": {audit}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := f.scan("opengrep")
	done := make(chan error, 1)
	if err := db.WithOrg(ctx, appPool, f.org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE issue SET status = 'false_positive', version = version + 1 WHERE project_id = $1`, f.project); err != nil {
			return err
		}
		go func() {
			_, err := f.process(s, ok("opengrep"), map[string][]sarif.Finding{"opengrep": {audit, flask}})
			done <- err
		}()
		select {
		case err := <-done:
			t.Errorf("processed under an open decision: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.text(`SELECT string_agg(status || ' ' || rule_id, ', ' ORDER BY number) FROM issue WHERE project_id = $1`, f.project); got != "false_positive audit.sub, open flask.sub" {
		t.Fatal(got)
	}
}
