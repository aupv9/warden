package results

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aupv9/warden/backend/internal/domain/autoassign"
	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/licensepolicy"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	"github.com/aupv9/warden/backend/internal/scan/trivyjson"
)

// DB is the subset of pgx.Tx the processor uses. Process must run inside one
// transaction with app.org_id set (db.WithOrg).
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ErrScanNotRunning: the scan was cancelled (or already finished) meanwhile, so
// it must not touch any issue.
var ErrScanNotRunning = errors.New("scan is not running")

// Event types written by the system (actor_id NULL).
const (
	EventCreated         = "created"
	EventStatusChanged   = "status_changed"
	EventSeenAgain       = "seen_again"
	EventSeverityChanged = "severity_changed"
	EventAssigned        = "assigned"
	// EventMerged: other rules of the same flaw joined the issue or left it.
	// to_value are the rules it now stands for besides its own.
	EventMerged = "merged"
)

// ReopenNote is the note of the status_changed event a scan writes when it
// reopens an issue. The scan gate's blocking_new reads it back
// (store.ScanNewIssues): issue_event has no scan column, and the note names
// the scan exactly.
func ReopenNote(scanID uuid.UUID) string { return "found again in scan " + scanID.String() }

// WorseNote is the note of the severity_changed event of an issue that a rule
// joined in this scan which rates it higher than before. Without merging that
// would be a new issue, so blocking_new counts it as one (store.ScanNewIssues).
func WorseNote(scanID uuid.UUID) string {
	return "another rule rates it higher in scan " + scanID.String()
}

type Input struct {
	OrgID, ProjectID, ScanID uuid.UUID
	Status                   string // final scan status: completed or partial
	// Target is the scan's target (the image repository, (history) for
	// history scans; "" for source scans). Only the project's issues with this
	// target are matched and auto-fixed, so image, history and source scans
	// never close each other's issues.
	Target   string
	Runs     []sandbox.ToolRun
	Findings map[string][]sarif.Finding
	// Licenses: Trivy's package licenses (FilePath set); the org's license
	// policy, read in the processing transaction, decides which are issues.
	Licenses []trivyjson.License
	// Packages: every package Trivy reported (FilePath set), nil when Trivy
	// didn't succeed. They replace the (project, target)'s component
	// inventory and are matched against malicious-package advisories.
	Packages   []trivyjson.Package
	GuardRatio float64
	Now        time.Time
	// SBOM is recorded on the scan with the results, or not at all.
	SBOM *SBOM
	// History is recorded on a history scan: the commits Gitleaks read.
	History *History
	// OrgRules are the org rules the scan ran (scan.org_rules). Only those
	// of tools that succeeded are recorded, and only their issues may be
	// auto-fixed (PlanInput.OrgRulesRun).
	OrgRules []OrgRuleRef
	// Import is set for an import scan (kind import): its findings are all
	// of tool external, and only the target's external issues of the same
	// import tool are matched and auto-fixed. nil for every other scan, whose
	// findings then can't be external and which never touches an external
	// issue.
	Import *Import
	// RulesLoaded and Unscanned: which rules ran and which files they didn't
	// reach, by tool (PlanInput).
	RulesLoaded map[string]map[string]bool
	Unscanned   map[string]map[string][]string
	// Unfinished: by tool, the loaded rules that didn't look everywhere (PlanInput).
	Unfinished map[string]map[string]bool
	// Coverage is recorded on the scan (scan.coverage); nil when unknown.
	Coverage *coverage.Report
}

// Import is an import scan's tool (issue.external_tool of every issue it
// opens) and what it recorded (scan.import_tool_version, import_results,
// import_dropped, import_screened).
type Import struct {
	Tool                       string
	ToolVersion                string
	Results, Dropped, Screened int
}

// OrgRuleRef is one org rule a scan ran: its id ("org.<key>"), tool, the
// version and body hash that ran, and the scan_rule row it came from, which
// tells apart two rules of one key after a delete and re-add (scan.org_rules,
// API ScanRuleRef; rows written before v0.7 have no scan_rule_id).
type OrgRuleRef struct {
	RuleID     string    `json:"rule_id"`
	Tool       string    `json:"tool"`
	Version    int       `json:"version"`
	SHA256     string    `json:"sha256"`
	ScanRuleID uuid.UUID `json:"scan_rule_id"`
}

// orgRulesRun are in's org rules of tools that succeeded.
func orgRulesRun(in Input) ([]OrgRuleRef, map[RuleRun]bool) {
	ok := ToolsWithResults(in.Runs)
	refs := []OrgRuleRef{}
	run := map[RuleRun]bool{}
	for _, r := range in.OrgRules {
		if ok[r.Tool] {
			refs = append(refs, r)
			run[RuleRun{r.Tool, r.RuleID}] = true
		}
	}
	return refs, run
}

// History is a history scan's scan.history_commits and history_truncated.
type History struct {
	Commits   int
	Truncated bool
}

// SBOM is the stored SBOM of a scan (scan.sbom_* columns): the CycloneDX
// file and, if it was stored too, the SPDX one (SPDXKey "" when not).
type SBOM struct {
	Key        string
	Size       int64
	SHA256     string
	Components int
	ExpiresAt  time.Time

	SPDXKey    string
	SPDXSize   int64
	SPDXSHA256 string
}

// SLA is organization.sla_days: days to fix, by severity (info has none).
type SLA map[string]int

func (s SLA) DueAt(sev severity.Severity, now time.Time) *time.Time {
	days, ok := s[string(sev)]
	if !ok || days <= 0 {
		return nil
	}
	t := now.Add(time.Duration(days) * 24 * time.Hour)
	return &t
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Process applies a finished scan's findings to the project's issues and marks
// the scan finished, all in the caller's transaction, so a retried attempt
// either sees the scan finished or redoes everything.
func Process(ctx context.Context, db DB, in Input) (Plan, error) {
	var status string
	err := db.QueryRow(ctx, `SELECT status FROM scan WHERE id = $1 AND project_id = $2 FOR UPDATE`, in.ScanID, in.ProjectID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return Plan{}, fmt.Errorf("scan %s: %w", in.ScanID, ErrScanNotRunning)
	}
	if err != nil {
		return Plan{}, fmt.Errorf("lock scan: %w", err)
	}
	if status != "running" {
		return Plan{}, fmt.Errorf("scan %s is %s: %w", in.ScanID, status, ErrScanNotRunning)
	}
	// Serializes processors of the same project (issue numbers, dedupe).
	var projectKey string
	if err := db.QueryRow(ctx, `SELECT key FROM project WHERE id = $1 FOR UPDATE`, in.ProjectID).Scan(&projectKey); err != nil {
		return Plan{}, fmt.Errorf("lock project: %w", err)
	}
	var rawSLA, rawPolicy []byte
	var sla SLA
	var policy licensepolicy.Policy
	if err := db.QueryRow(ctx, `SELECT sla_days, license_policy FROM organization WHERE id = $1`, in.OrgID).Scan(&rawSLA, &rawPolicy); err != nil {
		return Plan{}, fmt.Errorf("load org policy: %w", err)
	}
	if err := json.Unmarshal(rawSLA, &sla); err != nil {
		return Plan{}, fmt.Errorf("organization.sla_days: %w", err)
	}
	if err := json.Unmarshal(rawPolicy, &policy); err != nil {
		return Plan{}, fmt.Errorf("organization.license_policy: %w", err)
	}
	if err := checkImport(in); err != nil {
		return Plan{}, err
	}
	findings := in.Findings
	switch {
	case in.Import != nil:
		// Another tool's findings: no history, no image layers.
	case in.Target == "":
	case in.Target == fingerprint.HistoryPath:
		// One finding per rule and secret, at the oldest commit that added it.
		findings = map[string][]sarif.Finding{}
		for tool, fs := range in.Findings {
			findings[tool] = sarif.CollapseHistory(fs)
		}
	default:
		// An image: one finding per rule and secret, at the lowest layer that
		// holds it (Trivy's findings have no layer and pass through).
		findings = map[string][]sarif.Finding{}
		for tool, fs := range in.Findings {
			findings[tool] = sarif.CollapseImageLayers(fs)
		}
	}
	if ToolsWithResults(in.Runs)["trivy"] {
		mal, err := MaliciousFindings(ctx, db, in.Packages)
		if err != nil {
			return Plan{}, err
		}
		if lic := append(LicenseFindings(in.Licenses, policy), mal...); len(lic) > 0 {
			all := map[string][]sarif.Finding{}
			maps.Copy(all, findings)
			all["trivy"] = append(slices.Clone(all["trivy"]), lic...)
			findings = all
		}
	}
	existing, err := loadIssues(ctx, db, in.ProjectID, in.Target, in.Import)
	if err != nil {
		return Plan{}, err
	}
	refs, ran := orgRulesRun(in)
	plan, err := BuildPlan(PlanInput{ScanID: in.ScanID, Runs: in.Runs, Findings: findings, Existing: existing, GuardRatio: in.GuardRatio,
		OrgRulesRun: ran, RulesLoaded: in.RulesLoaded, Unscanned: in.Unscanned, Unfinished: in.Unfinished, Import: in.Import != nil})
	if err != nil {
		return Plan{}, err
	}
	plan.OrgRules = refs
	a := applier{db: db, in: in, sla: sla, projectKey: projectKey}
	if len(plan.New) > 0 {
		if a.rules, a.eligible, err = loadAssignRules(ctx, db, in.ProjectID); err != nil {
			return Plan{}, err
		}
	}
	if err := a.apply(ctx, plan); err != nil {
		return Plan{}, err
	}
	if in.Packages != nil && ToolsWithResults(in.Runs)["trivy"] && (in.Status == "completed" || in.Status == "partial") {
		if plan.Components, err = replaceComponents(ctx, db, in); err != nil {
			return Plan{}, err
		}
	}
	return plan, nil
}

// checkImport: an import scan's runs and findings are tool external's
// alone, and no other scan's are.
func checkImport(in Input) error {
	imported := in.Import != nil
	if imported && in.Import.Tool == "" {
		return errors.New("import scan without its tool")
	}
	for _, r := range in.Runs {
		if (r.Tool == sarif.ToolExternal) != imported {
			return fmt.Errorf("tool %s in a scan with import %t", r.Tool, imported)
		}
	}
	for tool, fs := range in.Findings {
		if (tool == sarif.ToolExternal) != imported {
			return fmt.Errorf("findings of %s in a scan with import %t", tool, imported)
		}
		for _, f := range fs {
			if f.Tool != tool {
				return fmt.Errorf("a finding of %s among %s's", f.Tool, tool)
			}
		}
	}
	return nil
}

// loadIssues reads the issues of the scan's target. An import scan reads
// only the external issues of its import tool: the target ('(import) <tool>
// [<category>]') already names it, and the filter makes sure.
func loadIssues(ctx context.Context, db DB, projectID uuid.UUID, target string, imp *Import) ([]ExistingIssue, error) {
	// Opengrep's and Joern's issues are locked first: whether one is a false
	// positive, or about to be (a pending exception), decides which rules may
	// join it, so that mustn't change under the plan. Everything that decides on
	// an issue locks its row.
	if imp == nil {
		if _, err := db.Exec(ctx, `SELECT id FROM issue WHERE project_id = $1 AND target = $2 AND tool IN ('opengrep', 'joern') ORDER BY id FOR UPDATE`,
			projectID, target); err != nil {
			return nil, fmt.Errorf("lock issues: %w", err)
		}
	}
	q := `SELECT id, fingerprint, tool, rule_id, coalesce(file_path, ''), status, severity, severity_overridden, last_seen_scan_id,
		number, cwe, rule_fingerprints, duplicate_of, assignee_id IS NOT NULL,
		tool IN ('opengrep', 'joern') AND EXISTS (SELECT 1 FROM comment c WHERE c.issue_id = issue.id),
		tool IN ('opengrep', 'joern') AND EXISTS (SELECT 1 FROM exception_request x WHERE x.issue_id = issue.id AND x.status = 'pending')
		FROM issue WHERE project_id = $1 AND target = $2`
	args := []any{projectID, target}
	if imp != nil {
		q += ` AND tool = 'external' AND external_tool = $3`
		args = append(args, imp.Tool)
	}
	rows, err := db.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("load issues: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExistingIssue, error) {
		var e ExistingIssue
		var st, sev string
		var rules []byte
		err := r.Scan(&e.ID, &e.Fingerprint, &e.Tool, &e.RuleID, &e.FilePath, &st, &sev, &e.SeverityOverridden, &e.LastSeenScanID,
			&e.Number, &e.CWE, &rules, &e.DuplicateOf, &e.Assigned, &e.Commented, &e.PendingException)
		e.Status, e.Severity = issuestate.Status(st), severity.Severity(sev)
		if err == nil && rules != nil {
			err = json.Unmarshal(rules, &e.Rules)
		}
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("load issues: %w", err)
	}
	return out, nil
}

type applier struct {
	db  DB
	in  Input
	sla SLA
	// projectKey starts issue keys in notes ("WEB-41").
	projectKey string
	// Auto-assign rules and the users they may assign to: current project
	// members who are active users and still in the org.
	rules    []autoassign.Rule
	eligible map[uuid.UUID]bool
	// createNote is the note of a new issue's created event (Inject).
	createNote string
}

// loadAssignRules reads the project's rules (and, if there are any, who they
// may still assign to). A rule whose assignee left the project is skipped.
func loadAssignRules(ctx context.Context, db DB, projectID uuid.UUID) ([]autoassign.Rule, map[uuid.UUID]bool, error) {
	var raw []byte
	if err := db.QueryRow(ctx, `SELECT assign_rules FROM project WHERE id = $1`, projectID).Scan(&raw); err != nil {
		return nil, nil, fmt.Errorf("load assign rules: %w", err)
	}
	var rules []autoassign.Rule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, nil, fmt.Errorf("project.assign_rules: %w", err)
	}
	if len(rules) == 0 {
		return nil, nil, nil
	}
	rows, err := db.Query(ctx, `SELECT pm.user_id FROM project_member pm
		JOIN app_user u ON u.id = pm.user_id AND u.is_active
		JOIN org_member m ON m.org_id = pm.org_id AND m.user_id = pm.user_id
		WHERE pm.project_id = $1`, projectID)
	if err != nil {
		return nil, nil, fmt.Errorf("load project members: %w", err)
	}
	members, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, nil, fmt.Errorf("load project members: %w", err)
	}
	eligible := make(map[uuid.UUID]bool, len(members))
	for _, m := range members {
		eligible[m] = true
	}
	return rules, eligible, nil
}

// outbox writes a notification event in the processing transaction.
func (a applier) outbox(ctx context.Context, typ string, p notify.Payload) error {
	return notify.Insert(ctx, a.db, notify.Event{OrgID: a.in.OrgID, Type: typ, Payload: p})
}

func (a applier) event(ctx context.Context, issueID uuid.UUID, typ string, from, to *string, note string) error {
	_, err := a.db.Exec(ctx, `INSERT INTO issue_event (org_id, issue_id, actor_id, type, from_value, to_value, note)
		VALUES ($1, $2, NULL, $3, $4, $5, $6)`, a.in.OrgID, issueID, typ, from, to, nullable(note))
	if err != nil {
		return fmt.Errorf("issue event %s: %w", typ, err)
	}
	return nil
}

// occurrence stores the normalized finding (bounded by the SARIF parser's caps,
// snippets already masked for Gitleaks), never the raw scanner output.
func (a applier) occurrence(ctx context.Context, issueID uuid.UUID, f sarif.Finding) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = a.db.Exec(ctx, `INSERT INTO occurrence (org_id, issue_id, scan_id, file_path, start_line, raw)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (issue_id, scan_id) DO NOTHING`,
		a.in.OrgID, issueID, a.in.ScanID, nullable(f.FilePath), f.StartLine, raw)
	if err != nil {
		return fmt.Errorf("occurrence: %w", err)
	}
	return nil
}

func ptr(s string) *string { return &s }

func (a applier) apply(ctx context.Context, p Plan) error {
	now := a.in.Now
	if len(p.New) > 0 {
		var last int
		// One UPDATE … RETURNING for the batch; the project row is locked above.
		if err := a.db.QueryRow(ctx, `UPDATE project SET issue_seq = issue_seq + $2 WHERE id = $1 RETURNING issue_seq`,
			a.in.ProjectID, len(p.New)).Scan(&last); err != nil {
			return fmt.Errorf("allocate issue numbers: %w", err)
		}
		first := last - len(p.New) + 1
		for i, n := range p.New {
			if err := a.create(ctx, first+i, n, now); err != nil {
				return err
			}
		}
	}
	for _, s := range p.Seen {
		if err := a.sighting(ctx, s, now); err != nil {
			return err
		}
	}
	for _, d := range p.Duplicates {
		if err := a.duplicate(ctx, d); err != nil {
			return err
		}
	}
	for _, e := range p.Fix {
		if _, err := a.transition(ctx, e, issuestate.Fixed, nil, "not found by "+strings.Join(e.tools(), " and ")+" in scan "+a.in.ScanID.String()); err != nil {
			return err
		}
	}
	if err := notifyMalicious(ctx, a.db, a.in, p); err != nil {
		return err
	}
	for tool, n := range p.ToolCounts {
		if _, err := a.db.Exec(ctx, `UPDATE scan_tool_run SET findings_count = $3 WHERE scan_id = $1 AND tool = $2`,
			a.in.ScanID, tool, n); err != nil {
			return fmt.Errorf("findings count: %w", err)
		}
	}
	stats, _ := json.Marshal(p.Stats)
	orgRules := p.OrgRules
	if orgRules == nil {
		orgRules = []OrgRuleRef{}
	}
	refs, err := json.Marshal(orgRules)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(ctx, `UPDATE scan SET status = $2, error_code = NULL, stats = $3, needs_confirmation = $4, finished_at = $5,
		org_rules = $6 WHERE id = $1`, a.in.ScanID, a.in.Status, stats, p.NeedsConfirmation, now, refs); err != nil {
		return fmt.Errorf("finish scan: %w", err)
	}
	if c := a.in.Coverage; c != nil {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if _, err := a.db.Exec(ctx, `UPDATE scan SET coverage = $2 WHERE id = $1`, a.in.ScanID, raw); err != nil {
			return fmt.Errorf("record coverage: %w", err)
		}
	}
	if s := a.in.SBOM; s != nil {
		var spdxSize *int64
		if s.SPDXKey != "" {
			spdxSize = &s.SPDXSize
		}
		if _, err := a.db.Exec(ctx, `UPDATE scan SET sbom_key = $2, sbom_size = $3, sbom_sha256 = $4, sbom_components = $5,
			sbom_expires_at = $6, sbom_spdx_key = $7, sbom_spdx_size = $8, sbom_spdx_sha256 = $9 WHERE id = $1`,
			a.in.ScanID, s.Key, s.Size, s.SHA256, s.Components, s.ExpiresAt,
			nullable(s.SPDXKey), spdxSize, nullable(s.SPDXSHA256)); err != nil {
			return fmt.Errorf("record sbom: %w", err)
		}
	}
	if im := a.in.Import; im != nil {
		if _, err := a.db.Exec(ctx, `UPDATE scan SET import_tool_version = $2, import_results = $3, import_dropped = $4,
			import_screened = $5 WHERE id = $1`, a.in.ScanID, nullable(im.ToolVersion), im.Results, im.Dropped, im.Screened); err != nil {
			return fmt.Errorf("record import: %w", err)
		}
		// The import's one tool run reports the tool that produced the file.
		if _, err := a.db.Exec(ctx, `UPDATE scan_tool_run SET tool_version = $3 WHERE scan_id = $1 AND tool = $2`,
			a.in.ScanID, sarif.ToolExternal, im.ToolVersion); err != nil {
			return fmt.Errorf("record import tool version: %w", err)
		}
	}
	if h := a.in.History; h != nil {
		if _, err := a.db.Exec(ctx, `UPDATE scan SET history_commits = $2, history_truncated = $3 WHERE id = $1`,
			a.in.ScanID, h.Commits, h.Truncated); err != nil {
			return fmt.Errorf("record history: %w", err)
		}
	}
	return a.outbox(ctx, notify.ScanFinished, notify.Payload{ScanID: notify.ID(a.in.ScanID)})
}

// commit returns a history finding's issue.commit_sha, committed_at and
// commit_count (all nil for other findings).
func commit(f sarif.Finding) (sha *string, at *time.Time, count *int) {
	if c := f.Commit; c != nil {
		return &c.SHA, c.Date, &c.Count
	}
	return nil, nil, nil
}

// imageLayer returns an image-layer finding's issue.image_layer_digest,
// image_layer_index and image_layer_count (all nil for other findings).
func imageLayer(f sarif.Finding) (digest *string, index, count *int) {
	if l := f.ImageLayer; l != nil {
		return &l.Digest, &l.Index, &l.Count
	}
	return nil, nil, nil
}

// dataFlow is a finding's issue.data_flow (nil when it has none).
func dataFlow(f sarif.Finding) ([]byte, error) {
	if len(f.DataFlow) == 0 {
		return nil, nil
	}
	return json.Marshal(f.DataFlow)
}

// autoAssign returns the first matching rule (1-based) whose assignee is
// still eligible, or 0.
func (a applier) autoAssign(f sarif.Finding) (int, uuid.UUID) {
	n := autoassign.First(a.rules, autoassign.Issue{FilePath: f.FilePath, Tool: f.Tool, Severity: string(f.Severity)},
		func(u uuid.UUID) bool { return a.eligible[u] })
	if n < 0 {
		return 0, uuid.Nil
	}
	return n + 1, a.rules[n].AssigneeID
}

func (a applier) create(ctx context.Context, number int, n NewIssue, now time.Time) error {
	f := n.Finding
	id := ids.New()
	status, assignee := issuestate.Open, (*uuid.UUID)(nil)
	rule, user := a.autoAssign(f)
	if rule > 0 {
		if _, err := issuestate.Check(issuestate.Open, issuestate.Assigned, issuestate.System); err != nil {
			return err
		}
		status, assignee = issuestate.Assigned, &user
	}
	sha, committed, commits := commit(f)
	layer, layerIndex, layers := imageLayer(f)
	var external *string
	if f.Tool == sarif.ToolExternal {
		if a.in.Import == nil {
			return errors.New("an external finding outside an import scan")
		}
		external = &a.in.Import.Tool
	}
	flow, err := dataFlow(f)
	if err != nil {
		return err
	}
	rules, err := ruleSet(n.Rules)
	if err != nil {
		return err
	}
	_, err = a.db.Exec(ctx, `INSERT INTO issue (id, org_id, project_id, number, fingerprint, tool, rule_id, title,
		description, remediation, severity, status, file_path, start_line, end_line, snippet, cwe, cve,
		package_name, package_version, fixed_version, first_seen_scan_id, last_seen_scan_id, due_at, created_at, updated_at, assignee_id, target,
		license_category, commit_sha, committed_at, commit_count, image_layer_digest, image_layer_index, image_layer_count, external_tool,
		confidence, data_flow, dependency, dependency_path, reachability, code_context, also_rules, rule_fingerprints)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $24, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $21, $22, $23, $23, $25, $26,
		$27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40, $41, $42)`,
		id, a.in.OrgID, a.in.ProjectID, number, n.Fingerprint, f.Tool, f.RuleID, f.Title,
		nullable(f.Description), nullable(f.Remediation), string(f.Severity), nullable(f.FilePath), f.StartLine, f.EndLine,
		nullable(f.Snippet), f.CWE, f.CVE, nullable(f.PackageName), nullable(f.PackageVersion), nullable(f.FixedVersion),
		a.in.ScanID, a.sla.DueAt(f.Severity, now), now, string(status), assignee, a.in.Target, nullable(f.LicenseCategory),
		sha, committed, commits, layer, layerIndex, layers, external,
		nullable(f.Confidence), flow, nullable(f.Dependency), f.DependencyPath, nullable(f.Reachability),
		CodeContext(f, a.in.Target), f.AlsoRules, rules)
	if err != nil {
		return fmt.Errorf("create issue: %w", err)
	}
	if err := a.event(ctx, id, EventCreated, nil, ptr(string(issuestate.Open)), a.createNote); err != nil {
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
	return a.occurrence(ctx, id, f)
}

func (a applier) sighting(ctx context.Context, s Sighting, now time.Time) error {
	f, id := s.Finding, s.Issue.ID
	// Location and snippet follow the code (and the license category, Trivy's
	// classification; for a secret in history, the oldest commit that added
	// it, which a rewrite may change; for a secret in an image, the lowest
	// layer that holds it, which a rebuild changes); this isn't a
	// user-visible edit, so version and updated_at stay put.
	sha, committed, commits := commit(f)
	layer, layerIndex, layers := imageLayer(f)
	flow, err := dataFlow(f)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(ctx, `UPDATE issue SET last_seen_scan_id = $2, file_path = $3, start_line = $4, end_line = $5,
		snippet = $6, license_category = $7, commit_sha = $8, committed_at = $9, commit_count = $10,
		image_layer_digest = $11, image_layer_index = $12, image_layer_count = $13,
		confidence = $14, data_flow = CASE WHEN $20 AND file_path IS NOT DISTINCT FROM $3 AND start_line IS NOT DISTINCT FROM $4
			THEN data_flow ELSE $15 END, dependency = $16, dependency_path = $17, reachability = $18,
		code_context = $19 WHERE id = $1`,
		id, a.in.ScanID, nullable(f.FilePath), f.StartLine, f.EndLine,
		nullable(f.Snippet), nullable(f.LicenseCategory), sha, committed, commits, layer, layerIndex, layers,
		nullable(f.Confidence), flow, nullable(f.Dependency), f.DependencyPath, nullable(f.Reachability),
		CodeContext(f, a.in.Target), s.KeepFlow); err != nil {
		return fmt.Errorf("update issue: %w", err)
	}
	sev := s.Issue.Severity
	if s.NewSeverity != "" {
		if _, err := a.db.Exec(ctx, `UPDATE issue SET severity = $2, version = version + 1, updated_at = $3 WHERE id = $1`,
			id, string(s.NewSeverity), now); err != nil {
			return fmt.Errorf("update severity: %w", err)
		}
		note := ""
		if s.Merge != nil && s.Merge.Worse {
			note = WorseNote(a.in.ScanID)
		}
		if err := a.event(ctx, id, EventSeverityChanged, ptr(string(sev)), ptr(string(s.NewSeverity)), note); err != nil {
			return err
		}
		sev = s.NewSeverity
	}
	if s.Merge != nil {
		if err := a.merge(ctx, s, sev, now); err != nil {
			return err
		}
	}
	if s.Reopen {
		due := a.sla.DueAt(sev, now)
		changed, err := a.transition(ctx, s.Issue, issuestate.Reopened, due, ReopenNote(a.in.ScanID))
		if err != nil {
			return err
		}
		if changed && s.Issue.DuplicateOf != nil {
			if _, err := a.db.Exec(ctx, `UPDATE issue SET duplicate_of = NULL WHERE id = $1`, id); err != nil {
				return fmt.Errorf("reopen duplicate: %w", err)
			}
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
	return a.occurrence(ctx, id, f)
}

// ruleSet is issue.rule_fingerprints: nil when the issue's rule_id and
// fingerprint say it all.
func ruleSet(rules map[string]string) ([]byte, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	return json.Marshal(rules)
}

// merge records which rules an issue now stands for, and says so in its
// history. When another rule names it from now on, its text comes along.
func (a applier) merge(ctx context.Context, s Sighting, sev severity.Severity, now time.Time) error {
	id, m, f := s.Issue.ID, s.Merge, s.Finding
	rules, err := ruleSet(m.Rules)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(ctx, `UPDATE issue SET also_rules = $2, rule_fingerprints = $3, cwe = $4, version = version + 1, updated_at = $5
		WHERE id = $1`, id, m.AlsoRules, rules, f.CWE, now); err != nil {
		return fmt.Errorf("merge rules: %w", err)
	}
	note := ""
	if m.Renamed != "" {
		if _, err := a.db.Exec(ctx, `UPDATE issue SET rule_id = $2, title = $3, description = $4, remediation = $5, tool = $6 WHERE id = $1`,
			id, f.RuleID, f.Title, nullable(f.Description), nullable(f.Remediation), f.Tool); err != nil {
			return fmt.Errorf("rename issue: %w", err)
		}
		note = "rule " + m.Renamed + " no longer reports it, " + f.RuleID + " does"
		if f.Tool == "opengrep" && sarif.RuleTool(s.Issue.Tool, m.Renamed) == sarif.ToolJoern {
			note = "rule " + f.RuleID + " reports it and names it from now on" // whether or not Joern still does
		}
	}
	// A rule that joins with a worse severity mustn't be due later than the
	// issue it would have opened.
	if len(m.Added) > 0 {
		if _, err := a.db.Exec(ctx, `UPDATE issue SET due_at = least(due_at, $2) WHERE id = $1`, id, a.sla.DueAt(sev, now)); err != nil {
			return fmt.Errorf("merge due date: %w", err)
		}
	}
	return a.event(ctx, id, EventMerged, ptr(strings.Join(s.Issue.alsoRules(), " ")), ptr(strings.Join(m.AlsoRules, " ")), note)
}

// duplicate closes an open issue of a flaw that another issue stands for. It is
// fixed for the workflow, since nothing is left to do on it, and duplicate_of
// says why. The other one is due when the first of them was.
func (a applier) duplicate(ctx context.Context, d Duplicate) error {
	key := a.projectKey + "-" + strconv.Itoa(d.Of.Number)
	changed, err := a.transition(ctx, d.Issue, issuestate.Fixed, nil,
		"the same flaw as "+key+", which goes on (merged by scan "+a.in.ScanID.String()+")")
	if err != nil || !changed {
		return err
	}
	if _, err := a.db.Exec(ctx, `UPDATE issue SET duplicate_of = $2 WHERE id = $1`, d.Issue.ID, d.Of.ID); err != nil {
		return fmt.Errorf("mark duplicate: %w", err)
	}
	if _, err := a.db.Exec(ctx, `UPDATE issue SET due_at = least(issue.due_at, d.due_at) FROM issue d WHERE issue.id = $1 AND d.id = $2`,
		d.Of.ID, d.Issue.ID); err != nil {
		return fmt.Errorf("merge due date: %w", err)
	}
	return nil
}

// transition moves an issue as the System actor. The status guard in WHERE
// makes a concurrent user change win: then nothing is written (false).
func (a applier) transition(ctx context.Context, e ExistingIssue, to issuestate.Status, due *time.Time, note string) (bool, error) {
	if _, err := issuestate.Check(e.Status, to, issuestate.System); err != nil {
		return false, err
	}
	q := `UPDATE issue SET status = $3, version = version + 1, updated_at = $4 WHERE id = $1 AND status = $2`
	args := []any{e.ID, string(e.Status), string(to), a.in.Now}
	if to == issuestate.Reopened {
		q = `UPDATE issue SET status = $3, version = version + 1, updated_at = $4, due_at = $5 WHERE id = $1 AND status = $2`
		args = append(args, due)
	}
	tag, err := a.db.Exec(ctx, q, args...)
	if err != nil {
		return false, fmt.Errorf("transition issue: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	return true, a.event(ctx, e.ID, EventStatusChanged, ptr(string(e.Status)), ptr(string(to)), note)
}
