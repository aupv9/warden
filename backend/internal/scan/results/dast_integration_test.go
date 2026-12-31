//go:build integration

package results_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// dastTarget creates a target with one version.
func (f *fixture) dastTarget(key string) (target, version uuid.UUID) {
	target, version = uuid.New(), uuid.New()
	ctx := context.Background()
	ownerTx(f.t, f.org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO dast_target (id, org_id, project_id, key, name, base_url, environment, verification_token, created_by)
			VALUES ($1, $2, $3, $4, 'Shop', 'https://shop.example.com', 'staging', $5, $6)`, target, f.org, f.project, key, strings.Repeat("a", 32), f.user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO dast_target_version (id, org_id, target_id, version, environment, config, created_by) VALUES ($1, $2, $3, 1, 'staging', '{}', $4)`,
			version, f.org, target, f.user)
		return err
	})
	return target, version
}

func (f *fixture) dastScan(target, version uuid.UUID, key string, tools ...string) uuid.UUID {
	id := uuid.New()
	ctx := context.Background()
	ownerTx(f.t, f.org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO scan (id, org_id, project_id, created_by, status, file_name, tools, kind, target, dast_target_id, dast_version_id, dast_profile)
			VALUES ($1, $2, $3, $4, 'running', 'shop', $5, 'dast', $6, $7, $8, 'full')`, id, f.org, f.project, f.user, tools, dast.TargetName(key), target, version); err != nil {
			return err
		}
		for _, t := range tools {
			if _, err := tx.Exec(ctx, `INSERT INTO scan_tool_run (id, org_id, scan_id, tool, tool_version, image_digest, status)
				VALUES ($1, $2, $3, $4, '', '', 'succeeded')`, uuid.New(), f.org, id, t); err != nil {
				return err
			}
		}
		return nil
	})
	return id
}

func (f *fixture) processDAST(in results.DASTInput) (results.DASTPlan, error) {
	in.OrgID, in.ProjectID, in.GuardRatio, in.Now = f.org, f.project, 0.5, time.Now().UTC()
	if in.Status == "" {
		in.Status = "completed"
	}
	if in.Summary.Blocked == nil {
		in.Summary = dast.Summary{Blocked: map[string]int64{}, Warnings: []string{}, Scenarios: []dast.ScenarioOutcome{}, Auth: dast.AuthNone}
	}
	var plan results.DASTPlan
	err := db.WithOrg(context.Background(), appPool, f.org, func(tx pgx.Tx) error {
		var err error
		plan, err = results.ProcessDAST(context.Background(), tx, in)
		return err
	})
	return plan, err
}

func TestDASTLifecycle(t *testing.T) {
	f := newFixture(t)
	target, version := f.dastTarget("shop")
	// The most an issue can hold: every column at its limit.
	big := strings.Repeat("\u20ac\"<", 3000)
	xss := dast.Finding{Tool: "zap", RuleID: "40012", Title: big, Description: big, Remediation: big, Severity: severity.High, Confidence: dast.Medium,
		CWE: []string{"CWE-79"}, Method: "GET", Path: "/" + strings.Repeat("\u00e9", 2000), Param: big,
		Evidence: &dast.Evidence{URL: big, Match: big + "\x00", RequestHeaders: map[string]string{"Origin": big}, Status: 200}}
	for range 60 {
		xss.Evidence.Steps = append(xss.Evidence.Steps, dast.StepEvidence{ID: big, Actor: big, Request: big, Expected: big, Actual: big})
	}
	header := dast.Finding{Tool: "zap", RuleID: "10038", Title: "No CSP", Severity: severity.Low, Confidence: dast.High, Method: "GET", SiteWide: true, URLCount: 12}
	fs, dropped := results.FingerprintDAST(dast.TargetName("shop"), []dast.Finding{xss, header})
	if len(fs) != 2 || dropped != 0 {
		t.Fatal(len(fs), dropped)
	}
	// Issues of other kinds in the same project, which no dynamic scan touches.
	src := f.scan("opengrep")
	if _, err := f.process(src, ok("opengrep"), map[string][]sarif.Finding{"opengrep": {fnd("opengrep", "r1", "a.py", severity.High, "x")}}); err != nil {
		t.Fatal(err)
	}

	endpoints := []dast.Endpoint{{Client: "zap", Method: "GET", Path: fs[0].Path, Last: 200, Requests: 3, Normal: true, Params: []string{fs[0].Param}},
		{Client: "nuclei", Method: "GET", Path: fs[0].Path, Last: 200, Requests: 2, Normal: true},
		{Client: "zap", Method: "GET", Path: "/guess", Last: 404, Requests: 1}, {Client: "zap", Method: "POST", Path: "/described", Last: 500, Requests: 1},
		{Client: "zap", Method: "get", Path: "/bad"}, {Client: "zap", Method: "GET", Path: "bad"}}
	proof := dast.Proof{Complete: true, Rules: map[string]map[string]bool{"zap": {"40012": true, "10038": true}}, Normal: results.NormalEndpoints(endpoints),
		Params: results.SentParams(endpoints)}
	scan := func(in results.DASTInput) (uuid.UUID, results.DASTPlan) {
		t.Helper()
		in.ScanID, in.TargetID, in.Target, in.Runs = f.dastScan(target, version, "shop", "zap"), target, dast.TargetName("shop"), ok("zap")
		in.Described = []string{"POST /described"}
		p, err := f.processDAST(in)
		if err != nil {
			t.Fatal(err)
		}
		return in.ScanID, p
	}
	status := func(rule string) string { return f.issues()[rule].Status }

	first, p := scan(results.DASTInput{Findings: fs, Proof: proof, Endpoints: endpoints})
	if p.Stats.New != 2 || status("40012") != "open" || status("10038") != "open" {
		t.Fatalf("%+v", p.Stats)
	}
	if n := f.count(`SELECT count(*) FROM issue WHERE target = '(dast) shop' AND http_evidence IS NOT NULL AND due_at IS NOT NULL AND confidence = 'medium'`); n != 1 {
		t.Fatal("evidence, due date or confidence missing")
	}
	if n := f.count(`SELECT count(*) FROM occurrence WHERE scan_id = $1 AND file_path IS NULL`, first); n != 2 {
		t.Fatal("occurrences", n)
	}
	if n := f.count(`SELECT count(*) FROM outbox_event WHERE type = 'scan.finished' AND payload->>'scan_id' = $1`, first.String()); n != 1 {
		t.Fatal("no scan.finished", n)
	}
	// Inventory: what answered or is described; guesses stay out.
	if n, r := f.count(`SELECT count(*) FROM dast_endpoint`), f.count(`SELECT requests FROM dast_endpoint WHERE method = 'GET'`); n != 2 || r != 5 {
		t.Fatal("endpoints", n, r)
	}

	// Seen again without evidence (screening failed): the old one stays.
	bare := slices.Clone(fs)
	bare[0].Title, bare[0].Description, bare[0].Evidence, bare[0].Path, bare[0].Withheld = bare[0].RuleID, "", nil, "/{redacted}", true
	scan(results.DASTInput{Findings: bare, Proof: proof})
	if n := f.count(`SELECT count(*) FROM issue WHERE rule_id = '40012' AND http_evidence IS NOT NULL AND title <> rule_id AND description IS NOT NULL AND http_path <> '/{redacted}'`); n != 1 {
		t.Fatal("a withheld sighting overwrote the issue")
	}

	// Not found, but the scan proves nothing: nothing changes.
	weak := proof
	weak.Complete = false
	if _, p := scan(results.DASTInput{Proof: weak, Status: "partial"}); p.Stats.Fixed != 0 || status("40012") != "open" {
		t.Fatalf("an incomplete scan fixed %d", p.Stats.Fixed)
	}
	// A complete one that saw the endpoint answer fixes both.
	if _, p := scan(results.DASTInput{Proof: proof}); p.Stats.Fixed != 2 || status("40012") != "fixed" || status("10038") != "fixed" {
		t.Fatalf("%+v", p.Stats)
	}
	if status("r1") != "open" {
		t.Fatal("a dynamic scan touched a source issue")
	}
	if _, p := scan(results.DASTInput{Findings: fs[:1], Proof: proof}); p.Stats.Reopened != 1 || status("40012") != "reopened" {
		t.Fatalf("%+v", p.Stats)
	}

	// The other way round: a source scan that finds nothing fixes its own issue only.
	if _, err := f.process(f.scan("opengrep"), ok("opengrep"), nil); err != nil {
		t.Fatal(err)
	}
	if status("r1") != "fixed" || status("40012") != "reopened" {
		t.Fatal(status("r1"), status("40012"))
	}
	// Another target's scan doesn't either.
	other, otherVersion := f.dastTarget("admin")
	if _, err := f.processDAST(results.DASTInput{ScanID: f.dastScan(other, otherVersion, "admin", "zap"), TargetID: other, Target: dast.TargetName("admin"),
		Runs: ok("zap"), Proof: proof}); err != nil {
		t.Fatal(err)
	}
	if status("40012") != "reopened" {
		t.Fatal("another target's scan fixed it")
	}
	// Nor may either processor take the other's scan.
	dyn := f.dastScan(target, version, "shop", "zap")
	if _, err := f.process(dyn, ok("zap"), nil); err == nil {
		t.Fatal("Process took a dynamic scan")
	}
	if _, err := f.processDAST(results.DASTInput{ScanID: src, TargetID: target, Target: dast.TargetName("shop"), Runs: ok("zap")}); !errors.Is(err, results.ErrScanNotRunning) {
		t.Fatal(err)
	}
	ownerTx(t, f.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE scan SET status = 'cancelled' WHERE id = $1`, dyn)
		return err
	})
	if _, err := f.processDAST(results.DASTInput{ScanID: dyn, TargetID: target, Target: dast.TargetName("shop"), Runs: ok("zap"), Proof: proof}); !errors.Is(err, results.ErrScanNotRunning) {
		t.Fatal("a cancelled scan was stored", err)
	}
}

// Storing a scan while another one is started on its target: both lock the
// target and then the project, so neither is a deadlock's victim.
func TestDASTLockOrder(t *testing.T) {
	f := newFixture(t)
	target, version := f.dastTarget("shop")
	scan := f.dastScan(target, version, "shop", "zap")
	stored := make(chan error, 1)
	ctx := context.Background()
	err := db.WithOrg(ctx, appPool, f.org, func(tx pgx.Tx) error {
		var x any
		if err := tx.QueryRow(ctx, `SELECT id FROM dast_target WHERE id = $1 FOR UPDATE`, target).Scan(&x); err != nil {
			return err
		}
		go func() {
			_, err := f.processDAST(results.DASTInput{ScanID: scan, TargetID: target, Target: dast.TargetName("shop"), Runs: ok("zap"),
				Endpoints: []dast.Endpoint{{Client: "zap", Method: "GET", Path: "/new", Last: 200, Normal: true}}})
			stored <- err
		}()
		time.Sleep(500 * time.Millisecond)
		return tx.QueryRow(ctx, `SELECT id FROM project WHERE id = $1 FOR SHARE`, f.project).Scan(&x)
	})
	if err != nil {
		t.Error("starting a scan:", err)
	}
	if err := <-stored; err != nil {
		t.Error("storing one:", err)
	}
}
