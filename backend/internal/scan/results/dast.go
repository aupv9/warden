package results

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/scan/importer"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Dynamic scans have their own plan. The other kinds read "not found by a tool
// that succeeded" as fixed; here the page may have been down, out of reach or
// behind a login that failed, so only dast.Proof closes an issue. The rest
// (identity, reopening, exceptions, the guard, SLA, auto-assign, events) is
// the same, and so is the transaction: everything with the final status, or
// nothing.

// SiteWidePath stands for "any page" in Proof.Normal, with method GET: a
// finding about the whole site has path "/", but "/" itself may redirect or
// not exist. No request path is "*".
const SiteWidePath = "*"

// NormalEndpoints is Proof.Normal: the endpoints the egress proxy saw answer
// normally, each for the client (the tool) that asked, under the path an issue
// would have. A tool that got any page has looked at the site as a whole.
func NormalEndpoints(eps []dast.Endpoint) map[dast.EndpointKey]bool {
	out := map[dast.EndpointKey]bool{}
	for _, e := range eps {
		if e, ok := cleanEndpoint(e); ok && e.Normal && dast.IsTool(e.Client) {
			out[dast.EndpointKey{Tool: e.Client, Method: e.Method, Path: e.Path}] = true
			if e.Method == "GET" {
				out[dast.EndpointKey{Tool: e.Client, Method: "GET", Path: SiteWidePath}] = true
			}
		}
	}
	return out
}

// SentParams is Proof.Params: what each tool sent to the endpoints that
// answered it normally. A name an issue couldn't have as its param, being too
// long or unprintable, is left out: another one could be cut to the same text.
func SentParams(eps []dast.Endpoint) map[dast.EndpointKey]map[string]bool {
	out := map[dast.EndpointKey]map[string]bool{}
	for _, e := range eps {
		e, ok := cleanEndpoint(e)
		if !ok || !e.Normal || !dast.IsTool(e.Client) {
			continue
		}
		k := dast.EndpointKey{Tool: e.Client, Method: e.Method, Path: e.Path}
		for _, p := range e.Params {
			if p == "" || importer.CleanLine(p, maxDASTParam) != p {
				continue
			}
			if out[k] == nil {
				out[k] = map[string]bool{}
			}
			out[k][p] = true
		}
	}
	return out
}

// CleanEndpoints are the endpoints dast_endpoint can take, Normal only where
// that tells something about coverage. Nuclei asks every site for the same few
// thousand paths, and one that redirects what it doesn't know answers them all
// "normally": counted, they would hide that nothing of the application itself
// was reached.
func CleanEndpoints(eps []dast.Endpoint) []dast.Endpoint {
	out := make([]dast.Endpoint, 0, len(eps))
	for _, e := range eps {
		if e, ok := cleanEndpoint(e); ok {
			e.Normal = e.Normal && e.Client != dast.ToolNuclei
			out = append(out, e)
		}
	}
	return out
}

// DASTFinding is a cleaned finding with its identity, taken before screening:
// a path that had to be withheld still belongs to the same issue.
type DASTFinding struct {
	dast.Finding
	Fingerprint string
	// Withheld: Path or Param was replaced because of what it held.
	Withheld bool
}

// FingerprintDAST cleans findings, drops what can't be an issue and keeps the
// first of each identity.
func FingerprintDAST(target string, fs []dast.Finding) (out []DASTFinding, dropped int) {
	seen := map[string]bool{}
	for _, f := range fs {
		c, ok := CleanDAST(f)
		if !ok {
			dropped++
			continue
		}
		fp := fingerprint.DAST(c.Tool, c.RuleID, target, c.Method, c.Path, c.Param)
		if !seen[fp] {
			seen[fp] = true
			out = append(out, DASTFinding{Finding: c, Fingerprint: fp})
		}
	}
	return out, dropped
}

// DASTIssue is an existing issue of the target.
type DASTIssue struct {
	ExistingIssue
	Method, Path, Param string
	SiteWide            bool
}

type DASTPlanInput struct {
	ScanID   uuid.UUID
	Runs     []sandbox.ToolRun
	Findings []DASTFinding
	Existing []DASTIssue // every dynamic issue of the target, any status
	Proof    dast.Proof
	// Retest: the one issue the scan may touch. It creates none.
	Retest     *uuid.UUID
	GuardRatio float64
}

type DASTSighting struct {
	Sighting // Finding unused
	Finding  DASTFinding
}

type DASTPlan struct {
	New               []DASTFinding
	Seen              []DASTSighting
	Fix               []DASTIssue
	NeedsConfirmation bool
	ToolCounts        map[string]int
	Stats             Stats
}

// BuildDASTPlan decides what a dynamic scan does to its target's issues.
func BuildDASTPlan(in DASTPlanInput) (DASTPlan, error) {
	succeeded := SucceededTools(in.Runs)
	p := DASTPlan{ToolCounts: map[string]int{}}
	for t := range succeeded {
		if !dast.IsTool(t) {
			return DASTPlan{}, fmt.Errorf("tool %s in a dynamic scan", t)
		}
		p.ToolCounts[t] = 0
	}
	byFP := map[string]DASTIssue{}
	active := 0
	for _, e := range in.Existing {
		if !dast.IsTool(e.Tool) {
			return DASTPlan{}, fmt.Errorf("an issue of tool %s on a dynamic target", e.Tool)
		}
		byFP[e.Fingerprint] = e
		if e.active() {
			active++
		}
	}
	mine := func(id uuid.UUID) bool { return in.Retest == nil || *in.Retest == id }

	seen := map[string]bool{}
	for _, f := range in.Findings {
		if !succeeded[f.Tool] || seen[f.Fingerprint] {
			continue
		}
		e, known := byFP[f.Fingerprint]
		if in.Retest != nil && (!known || !mine(e.ID)) {
			continue // a retest's tool may report more than it was asked for
		}
		seen[f.Fingerprint] = true
		p.ToolCounts[f.Tool]++
		p.Stats.Total++
		if !known {
			p.New = append(p.New, f)
			continue
		}
		s := DASTSighting{Sighting: Sighting{Issue: e.ExistingIssue}, Finding: f}
		if !e.SeverityOverridden && f.Severity != e.Severity {
			s.NewSeverity = f.Severity
		}
		switch {
		case e.active():
			s.SeenAgain = e.LastSeenScanID != in.ScanID
		case e.Status == issuestate.Fixed || e.Status == issuestate.Verified:
			if _, err := issuestate.Check(e.Status, issuestate.Reopened, issuestate.System); err != nil {
				return DASTPlan{}, fmt.Errorf("reopen %s: %w", e.ID, err)
			}
			s.Reopen = true
			p.Stats.Reopened++
		default:
			// false_positive / risk_accepted keep their status.
		}
		p.Seen = append(p.Seen, s)
	}

	var candidates []DASTIssue
	for _, e := range in.Existing {
		if !e.active() || seen[e.Fingerprint] || !succeeded[e.Tool] || !mine(e.ID) {
			continue
		}
		method, path := e.Method, e.Path
		if e.SiteWide {
			method, path = "GET", SiteWidePath
		}
		if !in.Proof.Fixed(e.Tool, e.RuleID, method, path, e.Param) {
			continue
		}
		if _, err := issuestate.Check(e.Status, issuestate.Fixed, issuestate.System); err != nil {
			continue
		}
		candidates = append(candidates, e)
	}
	if AutoFixAllowed(len(candidates), active, in.GuardRatio) {
		p.Fix = candidates
	} else {
		p.NeedsConfirmation = true
	}
	p.Stats.New, p.Stats.Fixed = len(p.New), len(p.Fix)
	return p, nil
}

// DASTInput is a finished dynamic scan. Its texts are screened already.
type DASTInput struct {
	OrgID, ProjectID, ScanID uuid.UUID
	TargetID                 uuid.UUID
	Target                   string // scan.target
	Status                   string // completed, partial, or failed with an ErrorCode
	ErrorCode                string
	Runs                     []sandbox.ToolRun
	Findings                 []DASTFinding
	Proof                    dast.Proof
	Endpoints                []dast.Endpoint // of the proxy's report
	Described                []string        // the API description's operations: "GET /users/{id}"
	Summary                  dast.Summary
	Retest                   *uuid.UUID
	GuardRatio               float64
	Now                      time.Time
}

// ProcessDAST is Process for a dynamic scan: it applies the findings to the
// target's issues, updates its endpoint inventory and marks the scan
// finished, all in the caller's transaction.
func ProcessDAST(ctx context.Context, db DB, in DASTInput) (DASTPlan, error) {
	if !strings.HasPrefix(in.Target, dast.TargetPrefix) {
		return DASTPlan{}, errors.New("not a dynamic scan's target")
	}
	// Target, project, scan: the order in which a new scan and whatever stops one
	// lock them (launch.Create, a revoked approval). The inventory's foreign key
	// would take the first of them last, and a deadlock costs the whole scan.
	var one int
	err := db.QueryRow(ctx, `SELECT 1 FROM dast_target WHERE id = $1 FOR KEY SHARE`, in.TargetID).Scan(&one)
	if err != nil {
		return DASTPlan{}, fmt.Errorf("lock target: %w", err)
	}
	var seq int
	if err := db.QueryRow(ctx, `SELECT issue_seq FROM project WHERE id = $1 FOR UPDATE`, in.ProjectID).Scan(&seq); err != nil {
		return DASTPlan{}, fmt.Errorf("lock project: %w", err)
	}
	var status string
	err = db.QueryRow(ctx, `SELECT status FROM scan WHERE id = $1 AND project_id = $2 AND kind = 'dast' FOR UPDATE`,
		in.ScanID, in.ProjectID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return DASTPlan{}, fmt.Errorf("scan %s: %w", in.ScanID, ErrScanNotRunning)
	}
	if err != nil {
		return DASTPlan{}, fmt.Errorf("lock scan: %w", err)
	}
	if status != "running" {
		return DASTPlan{}, fmt.Errorf("scan %s is %s: %w", in.ScanID, status, ErrScanNotRunning)
	}
	var rawSLA []byte
	var sla SLA
	if err := db.QueryRow(ctx, `SELECT sla_days FROM organization WHERE id = $1`, in.OrgID).Scan(&rawSLA); err != nil {
		return DASTPlan{}, fmt.Errorf("load org sla: %w", err)
	}
	if err := json.Unmarshal(rawSLA, &sla); err != nil {
		return DASTPlan{}, fmt.Errorf("organization.sla_days: %w", err)
	}
	existing, err := loadDASTIssues(ctx, db, in.ProjectID, in.Target)
	if err != nil {
		return DASTPlan{}, err
	}
	plan, err := BuildDASTPlan(DASTPlanInput{ScanID: in.ScanID, Runs: in.Runs, Findings: in.Findings, Existing: existing,
		Proof: in.Proof, Retest: in.Retest, GuardRatio: in.GuardRatio})
	if err != nil {
		return DASTPlan{}, err
	}
	a := applier{db: db, sla: sla, in: Input{OrgID: in.OrgID, ProjectID: in.ProjectID, ScanID: in.ScanID, Target: in.Target, Now: in.Now}}
	if len(plan.New) > 0 {
		if a.rules, a.eligible, err = loadAssignRules(ctx, db, in.ProjectID); err != nil {
			return DASTPlan{}, err
		}
	}
	if err := a.applyDAST(ctx, plan); err != nil {
		return DASTPlan{}, err
	}
	if err := upsertEndpoints(ctx, db, in); err != nil {
		return DASTPlan{}, err
	}
	stats, _ := json.Marshal(plan.Stats)
	summary, err := json.Marshal(in.Summary)
	if err != nil {
		return DASTPlan{}, err
	}
	if _, err := db.Exec(ctx, `UPDATE scan SET status = $2, error_code = nullif($7, ''), stats = $3, needs_confirmation = $4, finished_at = $5,
		dast_summary = $6 WHERE id = $1`, in.ScanID, in.Status, stats, plan.NeedsConfirmation, in.Now, summary, in.ErrorCode); err != nil {
		return DASTPlan{}, fmt.Errorf("finish scan: %w", err)
	}
	return plan, a.outbox(ctx, notify.ScanFinished, notify.Payload{ScanID: notify.ID(in.ScanID)})
}

func loadDASTIssues(ctx context.Context, db DB, projectID uuid.UUID, target string) ([]DASTIssue, error) {
	rows, err := db.Query(ctx, `SELECT id, fingerprint, tool, rule_id, status, severity, severity_overridden, last_seen_scan_id,
		http_method, http_path, coalesce(http_param, ''), http_url_count IS NOT NULL
		FROM issue WHERE project_id = $1 AND target = $2`, projectID, target)
	if err != nil {
		return nil, fmt.Errorf("load issues: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (DASTIssue, error) {
		var e DASTIssue
		var st, sev string
		err := r.Scan(&e.ID, &e.Fingerprint, &e.Tool, &e.RuleID, &st, &sev, &e.SeverityOverridden, &e.LastSeenScanID,
			&e.Method, &e.Path, &e.Param, &e.SiteWide)
		e.Status, e.Severity = issuestate.Status(st), severity.Severity(sev)
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("load issues: %w", err)
	}
	return out, nil
}

func (a applier) applyDAST(ctx context.Context, p DASTPlan) error {
	if len(p.New) > 0 {
		var last int
		if err := a.db.QueryRow(ctx, `UPDATE project SET issue_seq = issue_seq + $2 WHERE id = $1 RETURNING issue_seq`,
			a.in.ProjectID, len(p.New)).Scan(&last); err != nil {
			return fmt.Errorf("allocate issue numbers: %w", err)
		}
		first := last - len(p.New) + 1
		for i, f := range p.New {
			if err := a.createDAST(ctx, first+i, f); err != nil {
				return err
			}
		}
	}
	for _, s := range p.Seen {
		if err := a.sightingDAST(ctx, s); err != nil {
			return err
		}
	}
	for _, e := range p.Fix {
		if _, err := a.transition(ctx, e.ExistingIssue, issuestate.Fixed, nil,
			"tested again and not found by "+e.Tool+" in scan "+a.in.ScanID.String()); err != nil {
			return err
		}
	}
	for tool, n := range p.ToolCounts {
		if _, err := a.db.Exec(ctx, `UPDATE scan_tool_run SET findings_count = $3 WHERE scan_id = $1 AND tool = $2`,
			a.in.ScanID, tool, n); err != nil {
			return fmt.Errorf("findings count: %w", err)
		}
	}
	return nil
}

// dastColumns are the finding's values for issue.http_param, http_url_count
// and http_evidence.
func dastColumns(f DASTFinding) (param *string, urls *int, evidence []byte, err error) {
	if f.SiteWide {
		urls = &f.URLCount
	}
	if f.Evidence != nil {
		if evidence, err = json.Marshal(f.Evidence); err != nil {
			return nil, nil, nil, err
		}
	}
	return nullable(f.Param), urls, evidence, nil
}

func (a applier) createDAST(ctx context.Context, number int, f DASTFinding) error {
	id, now := ids.New(), a.in.Now
	status, assignee := issuestate.Open, (*uuid.UUID)(nil)
	// Path globs are about files: a rule with one never matches a URL.
	rule, user := a.autoAssign(sarif.Finding{Tool: f.Tool, Severity: f.Severity})
	if rule > 0 {
		if _, err := issuestate.Check(issuestate.Open, issuestate.Assigned, issuestate.System); err != nil {
			return err
		}
		status, assignee = issuestate.Assigned, &user
	}
	param, urls, evidence, err := dastColumns(f)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(ctx, `INSERT INTO issue (id, org_id, project_id, number, fingerprint, tool, rule_id, title, description, remediation,
		severity, status, assignee_id, cwe, cve, first_seen_scan_id, last_seen_scan_id, due_at, created_at, updated_at, target,
		http_method, http_path, http_param, http_url_count, confidence, http_evidence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $17, $18, $18, $19, $20, $21, $22, $23, $24, $25)`,
		id, a.in.OrgID, a.in.ProjectID, number, f.Fingerprint, f.Tool, f.RuleID, f.Title, nullable(f.Description), nullable(f.Remediation),
		string(f.Severity), string(status), assignee, f.CWE, f.CVE, a.in.ScanID, a.sla.DueAt(f.Severity, now), now, a.in.Target,
		f.Method, f.Path, param, urls, string(f.Confidence), evidence); err != nil {
		return fmt.Errorf("create issue: %w", err)
	}
	if err := a.event(ctx, id, EventCreated, nil, ptr(string(issuestate.Open)), ""); err != nil {
		return err
	}
	if rule > 0 {
		note := "auto-assign rule " + strconv.Itoa(rule)
		if err := a.event(ctx, id, EventStatusChanged, ptr(string(issuestate.Open)), ptr(string(issuestate.Assigned)), note); err != nil {
			return err
		}
		if err := a.event(ctx, id, EventAssigned, nil, ptr(user.String()), note); err != nil {
			return err
		}
		if err := a.outbox(ctx, notify.IssueAssigned, notify.Payload{IssueID: notify.ID(id), UserID: notify.ID(user)}); err != nil {
			return err
		}
	}
	return a.occurrenceDAST(ctx, id, f)
}

func (a applier) sightingDAST(ctx context.Context, s DASTSighting) error {
	f, id, now := s.Finding, s.Issue.ID, a.in.Now
	param, urls, evidence, err := dastColumns(f)
	if err != nil {
		return err
	}
	// Evidence and texts follow the latest scan, unless screening withheld
	// them: then what an earlier scan could show stays.
	if _, err := a.db.Exec(ctx, `UPDATE issue SET last_seen_scan_id = $2, confidence = $3, http_url_count = $4,
		http_evidence = coalesce($5, http_evidence), description = coalesce($6, description), remediation = coalesce($7, remediation),
		title = CASE WHEN $8 = rule_id THEN title ELSE $8 END,
		http_path = CASE WHEN $11 THEN http_path ELSE $9 END, http_param = CASE WHEN $11 THEN http_param ELSE $10 END
		WHERE id = $1`, id, a.in.ScanID, string(f.Confidence), urls, evidence, nullable(f.Description), nullable(f.Remediation),
		f.Title, f.Path, param, f.Withheld); err != nil {
		return fmt.Errorf("update issue: %w", err)
	}
	sev := s.Issue.Severity
	if s.NewSeverity != "" {
		if _, err := a.db.Exec(ctx, `UPDATE issue SET severity = $2, version = version + 1, updated_at = $3 WHERE id = $1`,
			id, string(s.NewSeverity), now); err != nil {
			return fmt.Errorf("update severity: %w", err)
		}
		if err := a.event(ctx, id, EventSeverityChanged, ptr(string(sev)), ptr(string(s.NewSeverity)), ""); err != nil {
			return err
		}
		sev = s.NewSeverity
	}
	if s.Reopen {
		changed, err := a.transition(ctx, s.Issue, issuestate.Reopened, a.sla.DueAt(sev, now), ReopenNote(a.in.ScanID))
		if err != nil {
			return err
		}
		if changed {
			if err := a.outbox(ctx, notify.IssueReopened, notify.Payload{IssueID: notify.ID(id)}); err != nil {
				return err
			}
		}
	}
	if s.SeenAgain {
		if err := a.event(ctx, id, EventSeenAgain, nil, ptr(a.in.ScanID.String()), ""); err != nil {
			return err
		}
	}
	return a.occurrenceDAST(ctx, id, f)
}

// occurrenceDAST links the issue to the scan (the gate counts these) and
// keeps the finding as this scan saw it.
func (a applier) occurrenceDAST(ctx context.Context, issueID uuid.UUID, f DASTFinding) error {
	raw, err := json.Marshal(f.Finding)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(ctx, `INSERT INTO occurrence (org_id, issue_id, scan_id, file_path, start_line, raw)
		VALUES ($1, $2, $3, NULL, NULL, $4) ON CONFLICT (issue_id, scan_id) DO NOTHING`, a.in.OrgID, issueID, a.in.ScanID, raw); err != nil {
		return fmt.Errorf("occurrence: %w", err)
	}
	return nil
}

// maxTargetEndpoints caps a target's inventory: a site that answers every
// path would grow it with each scan. Those not seen for longest go first.
var maxTargetEndpoints = dast.MaxEndpoints

// upsertEndpoints records what the proxy saw answer. A path that only ever
// answered 404 or an error is a scanner's guess: it joins the inventory only
// if the API description names it, and updates one that is there already.
// requests and last_status are the last scan's.
func upsertEndpoints(ctx context.Context, db DB, in DASTInput) error {
	type key struct{ method, path string }
	byKey := map[key]*dast.Endpoint{}
	var order []key
	for _, e := range in.Endpoints {
		e, ok := cleanEndpoint(e)
		if !ok {
			continue
		}
		k := key{e.Method, e.Path}
		have := byKey[k]
		if have == nil {
			byKey[k] = &e
			order = append(order, k)
			continue
		}
		have.Requests += e.Requests
		if e.Normal && !have.Normal {
			have.Last, have.Normal = e.Last, true
		}
	}
	if len(order) == 0 {
		return nil
	}
	described := map[string]bool{}
	for _, t := range in.Described {
		described[t] = true
	}
	var (
		methods, paths []string
		statuses       []int32
		requests       []int64
		insert         []bool
	)
	for _, k := range order {
		e := byKey[k]
		methods, paths = append(methods, k.method), append(paths, k.path)
		statuses, requests = append(statuses, int32(e.Last)), append(requests, e.Requests)
		insert = append(insert, e.Normal || described[k.method+" "+k.path])
	}
	const seen = `SELECT * FROM unnest($1::text[], $2::text[], $3::int[], $4::bigint[], $5::bool[]) AS u(method, path, status, requests, known)`
	if _, err := db.Exec(ctx, `UPDATE dast_endpoint e SET last_status = u.status, requests = u.requests, last_scan_id = $6, last_seen_at = $7
		FROM (`+seen+`) u WHERE e.target_id = $8 AND e.method = u.method AND e.path = u.path`,
		methods, paths, statuses, requests, insert, in.ScanID, in.Now, in.TargetID); err != nil {
		return fmt.Errorf("update endpoints: %w", err)
	}
	if !slices.Contains(insert, true) {
		return nil
	}
	if _, err := db.Exec(ctx, `INSERT INTO dast_endpoint (org_id, target_id, method, path, last_status, requests, last_scan_id, first_seen_at, last_seen_at)
		SELECT $9, $8, u.method, u.path, u.status, u.requests, $6, $7, $7 FROM (`+seen+`) u WHERE u.known
		ON CONFLICT (target_id, method, path) DO NOTHING`,
		methods, paths, statuses, requests, insert, in.ScanID, in.Now, in.TargetID, in.OrgID); err != nil {
		return fmt.Errorf("add endpoints: %w", err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM dast_endpoint WHERE target_id = $1 AND (method, path) IN (
		SELECT method, path FROM dast_endpoint WHERE target_id = $1 ORDER BY last_seen_at DESC, requests DESC, method, path OFFSET $2)`,
		in.TargetID, maxTargetEndpoints); err != nil {
		return fmt.Errorf("prune endpoints: %w", err)
	}
	return nil
}
