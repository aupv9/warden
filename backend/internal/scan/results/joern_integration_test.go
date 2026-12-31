//go:build integration

package results_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// The life of an issue that both tools report, in the database: Joern finds it,
// Opengrep's rules learn it, Joern fails, is turned off, comes back, and at last
// both look and find nothing. What people did to it stays.
func TestJoernAndOpengrepShareAnIssue(t *testing.T) {
	f := newFixture(t)
	const flowRule, ogRule = "wdn.flow.python.command-injection", "wdn.cmd"
	og := call(ogRule, severity.Medium)
	flow := call(flowRule, severity.High)
	flow.Tool = "joern"
	flow.DataFlow = []sarif.FlowStep{{Kind: "source", FilePath: "src/web.py", Line: 7}, {Kind: "sink", FilePath: "src/a.py", Line: 3}}

	scan := func(opengrep, joern sandbox.ToolStatus, unfinished bool, fs ...sarif.Finding) (uuid.UUID, results.Plan) {
		t.Helper()
		in := results.Input{OrgID: f.org, ProjectID: f.project, Status: "completed", GuardRatio: 1, Now: time.Now().UTC(),
			Findings: map[string][]sarif.Finding{}, RulesLoaded: map[string]map[string]bool{}, Unfinished: map[string]map[string]bool{}}
		var tools []string
		add := func(tool, rule string, st sandbox.ToolStatus) {
			if st == "" {
				return
			}
			tools = append(tools, tool)
			in.Runs = append(in.Runs, sandbox.ToolRun{Tool: tool, Status: st, Partial: st == sandbox.Timeout})
			if st != sandbox.Failed {
				in.RulesLoaded[tool] = map[string]bool{rule: true}
			}
		}
		add("opengrep", ogRule, opengrep)
		add("joern", flowRule, joern)
		if unfinished {
			in.Unfinished["joern"] = map[string]bool{flowRule: true}
		}
		for _, x := range fs {
			in.Findings[x.Tool] = append(in.Findings[x.Tool], x)
		}
		in.ScanID = f.scan(tools...)
		var plan results.Plan
		if err := db.WithOrg(context.Background(), appPool, f.org, func(tx pgx.Tx) error {
			var err error
			plan, err = results.Process(context.Background(), tx, in)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return in.ScanID, plan
	}
	const good, bad, late = sandbox.Succeeded, sandbox.Failed, sandbox.Timeout

	_, p := scan(good, good, false, flow)
	if p.Stats != (results.Stats{New: 1, Total: 1}) {
		t.Fatalf("%+v", p.Stats)
	}
	id := uuid.MustParse(f.text(`SELECT id::text FROM issue WHERE project_id = $1`, f.project))
	state := func(want string) {
		t.Helper()
		if got := f.text(`SELECT concat_ws(' ', tool, rule_id, coalesce(nullif(array_to_string(also_rules, '+'), ''), '-'), status, severity, coalesce(jsonb_array_length(data_flow), 0))
			FROM issue WHERE id = $1`, id); got != want {
			t.Fatalf("got  %s\nwant %s", got, want)
		}
		if n := f.count(`SELECT count(*) FROM issue WHERE project_id = $1`, f.project); n != 1 {
			t.Fatalf("%d issues", n)
		}
	}
	state("joern " + flowRule + " - open high 2")
	f.exec(`INSERT INTO comment (id, org_id, issue_id, author_id, body) VALUES ($1, $2, $3, $4, 'on it')`, uuid.New(), f.org, id, f.user)
	f.exec(`UPDATE issue SET status = 'in_progress', assignee_id = $2 WHERE id = $1`, id, f.user)

	both := "opengrep " + ogRule + " " + flowRule + " in_progress high 2"
	scan(good, good, false, og, flow)
	state(both)
	if got := f.text(`SELECT note FROM issue_event WHERE issue_id = $1 AND type = 'merged' ORDER BY id DESC LIMIT 1`, id); got != "rule "+ogRule+" reports it and names it from now on" {
		t.Error(got)
	}
	// Joern fails, runs out of time, isn't asked: its rating and its flow stay.
	scan(good, bad, false, og)
	state(both)
	scan(good, late, true, og)
	state(both)
	scan(good, "", false, og)
	state(both)
	// Opengrep finds nothing, but Joern didn't look; the reverse; neither ran to its end.
	scan(good, "", false)
	state(both)
	scan(bad, good, false)
	state(both)
	scan(good, late, true)
	state(both)
	// Opengrep looked and doesn't report it any more: Joern's alone.
	scan(good, good, false, flow)
	state("joern " + flowRule + " - in_progress high 2")
	scan(good, good, false, og, flow)
	state(both)
	// The code moved while Joern was off: the old flow would point at other lines.
	moved := og
	start, end := 9, 9
	moved.StartLine, moved.EndLine = &start, &end
	scan(good, "", false, moved)
	state("opengrep " + ogRule + " " + flowRule + " in_progress high 0")
	scan(good, good, false, og, flow)
	state(both)

	last, p := scan(good, good, false)
	if p.Stats != (results.Stats{Fixed: 1}) {
		t.Fatalf("%+v", p.Stats)
	}
	state("opengrep " + ogRule + " " + flowRule + " fixed high 2")
	if got := f.text(`SELECT note FROM issue_event WHERE issue_id = $1 AND type = 'status_changed' ORDER BY id DESC LIMIT 1`, id); got != "not found by opengrep and joern in scan "+last.String() {
		t.Error(got)
	}
	if f.count(`SELECT count(*) FROM issue WHERE id = $1 AND assignee_id = $2 AND EXISTS (SELECT 1 FROM comment WHERE issue_id = $1)`, id, f.user) != 1 {
		t.Error("the assignee or the comment is gone")
	}
	// Either tool finds it again: the same issue, reopened.
	scan(good, "", false, og)
	state("opengrep " + ogRule + " " + flowRule + " reopened high 2")
}
