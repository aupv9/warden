//go:build integration

package results_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Real Opengrep output, parsed and stored: the issue has the rule's confidence
// and the trace as locations, and nowhere (the occurrence included) the code
// the trace quotes. A later scan follows the rule: a new confidence, no trace.
func TestConfidenceAndDataFlowAreStored(t *testing.T) {
	f := newFixture(t)
	doc, err := sarif.Load(filepath.Join("..", "sarif", "testdata", "opengrep-taint.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sarif.Parse(doc, "opengrep", sarif.Options{RootDir: "shop-main", OrgRules: map[string]severity.Severity{"org.taint": severity.High}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range fs {
		fs[i].Place = nil // several rules find the same flaw here; look at each
	}
	if _, err := f.process(f.scan("opengrep"), ok("opengrep"), map[string][]sarif.Finding{"opengrep": fs}); err != nil {
		t.Fatal(err)
	}
	read := func(rule string) (sev, confidence, flow string) {
		ownerTx(t, f.org, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT severity, coalesce(confidence, '-'), coalesce(data_flow::text, '-')
				FROM issue WHERE project_id = $1 AND rule_id = $2 AND start_line IN (17, 15)`, f.project, rule).Scan(&sev, &confidence, &flow)
		})
		return
	}
	sev, conf, flow := read("python.taint-low")
	if sev != "medium" || conf != "low" || strings.Count(flow, `"kind"`) != 7 || !strings.Contains(flow, `"kind": "sink"`) ||
		!strings.Contains(flow, `"file_path": "app/a.py"`) {
		t.Fatal(sev, conf, flow)
	}
	if sev, conf, flow := read("python.plain"); sev != "medium" || conf != "medium" || flow != "-" {
		t.Fatal(sev, conf, flow)
	}
	if _, conf, _ := read("python.taint-req"); conf != "-" {
		t.Fatal(conf)
	}
	for _, q := range []string{
		`SELECT count(*) FROM issue WHERE org_id = $1 AND data_flow::text ~ 'flask|execute|Propagator'`,
		`SELECT count(*) FROM occurrence WHERE org_id = $1 AND (raw->'data_flow')::text ~ 'flask|execute|Propagator'`,
	} {
		if f.count(q, f.org) != 0 {
			t.Errorf("code stored with the trace: %s", q)
		}
	}
	if f.count(`SELECT count(*) FROM occurrence WHERE org_id = $1 AND raw ? 'data_flow'`, f.org) != 8 {
		t.Error("occurrences without the trace")
	}

	for i := range fs {
		fs[i].Confidence, fs[i].DataFlow = "high", nil
	}
	if _, err := f.process(f.scan("opengrep"), ok("opengrep"), map[string][]sarif.Finding{"opengrep": fs}); err != nil {
		t.Fatal(err)
	}
	if _, conf, flow := read("python.taint-low"); conf != "high" || flow != "-" {
		t.Fatal(conf, flow)
	}
}
