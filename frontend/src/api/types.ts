// API types, mirroring the v0.1 to v0.8 (wave 1) API contracts field for field (snake_case, as on the wire).
// Every screen imports from this one module so it can later be replaced by types generated
// from the backend's openapi.json (`npm run gen:api` writes src/api/schema.d.ts).

export type UUID = string;
/** RFC 3339 timestamp, UTC. */
export type Timestamp = string;

export interface UserRef {
  id: UUID;
  email: string;
  display_name: string;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type OrgRole = "org_admin" | "security_lead" | "member";
export type ProjectRole = "owner" | "developer" | "viewer";
export type IssueStatus =
  | "open"
  | "assigned"
  | "in_progress"
  | "fixed"
  | "verified"
  | "reopened"
  | "false_positive"
  | "risk_accepted";
export type ScanStatus = "pending_upload" | "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
export type ToolStatus = "queued" | "running" | "succeeded" | "failed" | "timeout" | "skipped";
/** Warden's own scanners: the only tools a scan, a project's defaults or a pull can choose. */
export type ScannerTool = "gitleaks" | "opengrep" | "trivy" | "checkov" | "joern";
/** v0.8: a tool as the server reports it. `external` marks scans and issues imported from another
 *  tool (POST …/scans/import); which one is in `Scan.import.tool` / `Issue.external_tool`. The
 *  server answers 422 wherever `external` would be chosen as a scan's tool. */
export type Tool = ScannerTool | "external";
/** v0.8: the tool whose results were imported: codeql, gitlab-sast, semgrep, snyk-code,
 *  sonarqube, or `external.<key>` for any other (IMPORT_TOOL_RE in lib/imports.ts). Typed
 *  `string` like the contract; it comes from the uploader, so it is shown as text only. */
export type ImportTool = string;

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

export interface ItemList<T> {
  items: T[];
}

// ---- Me ----

export interface MeOrg {
  id: UUID;
  name: string;
  role: OrgRole;
}

/** Server configuration limits (scan.* settings). */
export interface Limits {
  upload_max_mb: number;
  unzip_max_mb: number;
  unzip_max_files: number;
  scan_timeout_minutes: number;
  scans_per_hour: number;
  /** v0.3: size limit for `docker save` archives (image scans). */
  image_upload_max_mb: number;
  /** v0.4 wave 2: size limit for `git bundle` uploads (history scans, from the CLI only). */
  history_upload_max_mb: number;
  /** v0.4 wave 2: a history scan reads at most this many commits (the newest are kept). */
  history_max_commits: number;
}

export interface Me {
  id: UUID;
  sub: string;
  email: string;
  name: string | null;
  mfa: boolean;
  orgs: MeOrg[];
  limits: Limits;
  /** v0.2: orgs where the caller's role requires two-factor sign-in and this session has none. */
  mfa_required_orgs: UUID[];
}

// ---- Orgs ----

export interface Org {
  id: UUID;
  name: string;
  sla_days: SlaDays;
  my_role: OrgRole;
}

export interface OrgSummary {
  open_issues: number;
  critical_high_open: number;
  past_sla: number;
  exceptions_pending: number;
}

export interface OrgMember {
  user: UserRef & { is_active: boolean };
  role: OrgRole;
  mfa: boolean | null;
  projects: { id: UUID; key: string; role: ProjectRole }[];
}

export interface AddOrgMemberBody {
  email: string;
  role: OrgRole;
}

// ---- Sign-in settings (GET /orgs/{org_id}/sign-in, PUT /orgs/{org_id}/sign-in-policy) ----

export type SignInKeyStatus = "ok" | "error" | "not_loaded";
/** `keys.error` when status is "error". The field itself is typed `string` so a category the
 *  server adds later still fits; lib/signIn.ts words these and falls back for anything else. */
export type SignInKeyError = "unreachable" | "http_status" | "invalid_document" | "issuer_mismatch" | "no_usable_keys";

/** How Warden trusts the identity provider, and the org's sign-in policy. Read-only except
 *  `policy`. Org admins and security leads only. */
export interface SignInSettings {
  provider: {
    issuer: string;
    audience: string;
    algorithms: string[];
    /** Pinned by `oidc.jwks_url`; null = discovered from the issuer. */
    keys_url: string | null;
    /** Operator-provided link to the IdP's admin console (`oidc.console_url`). Checked before it becomes a link. */
    console_url: string | null;
  };
  keys: {
    status: SignInKeyStatus;
    count: number;
    /** Last successful fetch. */
    fetched_at: Timestamp | null;
    error: string | null;
  };
  mfa: {
    amr: string[];
    acr: string[];
    /** Required by the server config; the org can't remove these. */
    instance_roles: OrgRole[];
    /** Added by this org (= policy.mfa_roles). */
    org_roles: OrgRole[];
    /** instance_roles ∪ org_roles, in the order org_admin, security_lead, member. */
    effective_roles: OrgRole[];
  };
  policy: SignInPolicyInput;
}

/** PUT /orgs/{org_id}/sign-in-policy (org admins only). Both fields are required. */
export interface SignInPolicyInput {
  mfa_roles: OrgRole[];
  /** Lowercase DNS names, at most 20; empty = any domain. */
  allowed_email_domains: string[];
}

// ---- Projects ----

export interface Project {
  id: UUID;
  key: string;
  name: string;
  description: string | null;
  default_tools: Tool[];
  my_role: ProjectRole | null;
  open_by_severity: SeverityCounts;
  past_sla: number;
  last_scan: { id: UUID; status: ScanStatus; created_at: Timestamp; finished_at: Timestamp | null } | null;
  created_at: Timestamp;
  /** v0.2: archived projects take no new scans; their issues stay readable. */
  archived_at: Timestamp | null;
}

export interface CreateProjectBody {
  key: string;
  name: string;
  description?: string;
  default_tools?: ScannerTool[];
}

export interface UpdateProjectBody {
  default_tools: ScannerTool[];
}

export interface ProjectMember {
  user: UserRef;
  role: ProjectRole;
}

// ---- Scans ----

export interface ToolRun {
  tool: Tool;
  tool_version: string;
  status: ToolStatus;
  findings_count: number | null;
  duration_ms: number | null;
  error: string | null;
}

export interface Scan {
  id: UUID;
  project_id: UUID;
  status: ScanStatus;
  file_name: string;
  file_size: number;
  tools: Tool[];
  error_code: string | null;
  /** v0.8: `merged` counts issues closed because another one stands for the same flaw; they are
   *  not in `fixed`. */
  stats: { new: number; fixed: number; reopened: number; total: number; merged: number };
  created_by: UserRef;
  created_at: Timestamp;
  queued_at: Timestamp | null;
  started_at: Timestamp | null;
  finished_at: Timestamp | null;
  tool_runs?: ToolRun[];
  /** v0.2: the API token that created the scan (CI), or null for a scan from the UI. */
  via_token: TokenRef | null;
  /** v0.3: what was uploaded: a .zip of source code or a `docker save` .tar. */
  kind: ScanKind;
  /** v0.3: image repository without tag (image scans); "" for source scans. */
  target: string;
  /** v0.3: the full image reference given at upload, for display only. */
  image_ref: string | null;
  /** v0.3: the scan's SBOM, while it is kept (download with GET …/sbom). `size` is the
   *  CycloneDX file's; v0.4 adds `formats`, the files the scan produced. */
  sbom: { components: number; size: number; formats: SbomFormat[] } | null;
  /** v0.4 wave 2: history scans that finished: how many commits Gitleaks read, and whether
   *  `history_max_commits` cut the history short (the newest commits are kept). */
  history: { commits: number; truncated: boolean } | null;
  /** v0.6: the org rules this scan ran (empty when none). Issues from a rule not listed here are
   *  never auto-fixed by this scan. */
  org_rules: ScanRuleRef[];
  /** v0.7 wave 2: the worker pulled the image from its registry (POST …/scans/pull) instead of an
   *  upload. `image_ref` is then the digest-pinned reference it pulled. */
  pulled: boolean;
  /** v0.8: set on import scans (kind `import`): another tool's report, uploaded from CI with
   *  `warden import`. null on every other kind. */
  import: ScanImport | null;
  /** v0.8 wave 2: what the scan looked at and what it left out. null until the scan finishes, and
   *  for scans that recorded none (from before v0.8). */
  coverage: ScanCoverage | null;
}

/** v0.8 wave 2: why files weren't (fully) scanned. The first five come from the upload check
 *  (`tool` ""), the others from a scanner. */
export type CoverageReason =
  | "excluded_dir"
  | "not_regular"
  | "nested_archive"
  | "duplicate"
  | "large_binary"
  | "too_large"
  | "parse_error"
  | "timeout"
  | "tool_error"
  | "unresolved_dependencies"
  | "limited";

export interface CoverageSkip {
  /** The scanner; "" for the upload check, before any scanner ran. */
  tool: string;
  reason: CoverageReason;
  count: number;
  /** At most 5 paths from the upload (hostile text); `count` is complete. */
  examples: string[];
}

export interface CoverageLanguage {
  name: string;
  files: number;
  /** Opengrep rules for the language; 0 means its code got no SAST. */
  rules: number;
  /** Files of the language that Joern followed data through; absent or 0: it wasn't run, doesn't
   *  know the language, or didn't get to the end of it. */
  flow_files?: number;
}

export interface ScanCoverage {
  files: number;
  skipped: CoverageSkip[];
  languages: CoverageLanguage[];
  /** Rules a scanner couldn't load. */
  rule_errors: number;
}

export type ImportFormat = "sarif" | "gitlab-sast";

/** v0.8: an import scan's source. The counts are null until the worker processed the report. */
export interface ScanImport {
  tool: ImportTool;
  /** Separates runs of one tool (CodeQL: one per language, e.g. `/language:python/`); "" when
   *  none. An import fixes only issues of its own tool and category. */
  category: string;
  format: ImportFormat;
  /** From the report (SARIF `tool.driver.version`). */
  tool_version: string | null;
  /** Results read. */
  results: number | null;
  /** Results refused (a path outside the source root, over a limit). */
  dropped: number | null;
  /** Strings dropped because Gitleaks matched them (they looked like secrets). */
  screened: number | null;
}

/** v0.4 wave 2 adds `history`: a `git bundle` from `warden scan --history` (CLI only), Gitleaks
 *  only, target `(history)`. */
export type ScanKind = "source" | "image" | "history" | "import";
/** What the web UI can upload: a browser can't build a git bundle, and (v0.8) imports come from
 *  CI only (`warden import`). */
export type UploadKind = Exclude<ScanKind, "history" | "import">;
/** v0.4: the SBOM files a scan can have. */
export type SbomFormat = "cyclonedx-json" | "spdx-json";
/** v0.4: `?format=` of GET …/sbom. */
export type SbomFormatParam = "cyclonedx" | "spdx";

export interface CreateScanBody {
  file_name: string;
  file_size: number;
  sha256: string;
  tools?: ScannerTool[];
  /** v0.3; the server's default is "source". */
  kind?: ScanKind;
  /** v0.3, image scans: repository without tag or digest (IMAGE_TARGET_RE). */
  target?: string;
  /** v0.3, image scans: tag or digest reference, for display. */
  image_ref?: string;
}

/** v0.3: GET /orgs/{org}/scans/{scan}/sbom. `url` is a 5-minute presigned GET served as an
 *  attachment; the UI only follows it (http(s) only) and never reads the file. */
export interface SbomDownload {
  url: string;
  expires_at: Timestamp;
  format: SbomFormat;
  size: number;
  sha256: string;
  components: number;
}

export interface PresignedUpload {
  method: "PUT";
  url: string;
  headers: Record<string, string>;
  expires_at: Timestamp;
}

export interface CreateScanResponse {
  scan: Scan;
  upload: PresignedUpload;
}

// ---- Issues ----

export interface IssueSummary {
  id: UUID;
  key: string;
  project_id: UUID;
  title: string;
  severity: Severity;
  status: IssueStatus;
  tool: Tool;
  rule_id: string;
  file_path: string | null;
  start_line: number | null;
  package_name: string | null;
  package_version: string | null;
  fixed_version: string | null;
  assignee: UserRef | null;
  due_at: Timestamp | null;
  past_sla: boolean;
  updated_at: Timestamp;
  /** v0.3: image repository for issues from image scans; "" for source code. */
  target: string;
  /** v0.3: one of the issue's CVEs is in the CISA KEV catalog. Ranking only. */
  kev: boolean;
  /** v0.3: highest FIRST EPSS score (0..1) of the issue's CVEs. Ranking only. */
  epss: number | null;
  /** v0.4: Trivy license category, for license-policy issues (null otherwise). */
  license_category: LicenseCategory | null;
  /** v0.8: the tool an imported issue (tool `external`) came from; null otherwise. */
  external_tool: ImportTool | null;
  /** v0.8 wave 2: the rule's confidence; null when it states none. */
  confidence: Confidence | null;
  /** v0.8 wave 2: whether the project asks for the vulnerable package itself. null: unknown. */
  dependency: DependencyKind | null;
  /** v0.8 wave 2: whether the project's code imports the vulnerable package; null: unknown. Like
   *  KEV and EPSS it only ranks: never severity, status or SLA. */
  reachability: Reachability | null;
  /** v0.8: whose code the issue is in, from its path and the start of the file. Ranking only, and
   *  "app" whenever the server isn't sure. */
  code_context: CodeContext;
  /** v0.8: other rules that report the same flaw at the same place; Joern's start with wdn.flow. */
  also_rules: string[];
  /** Where the data flow starts, when that is another file than the issue's. */
  flow_from: { file_path: string; line: number } | null;
}

export type CodeContext = "app" | "test" | "vendored" | "generated";
export type Confidence = "high" | "medium" | "low";
export type DependencyKind = "direct" | "indirect";
export type Reachability = "imported" | "not_imported";

/** v0.8 wave 2: one location of a taint finding's path. Never code: nothing redacts it. */
export interface FlowStep {
  kind: "source" | "step" | "sink";
  file_path: string;
  /** 0 when the scanner gave none. */
  line: number;
}

export interface IssuePage extends Page<IssueSummary> {
  counts_by_severity: SeverityCounts;
}

export interface Issue extends IssueSummary {
  description: string | null;
  remediation: string | null;
  /** Already masked by the server (`AKIA****`). Never a raw secret. */
  snippet: string | null;
  end_line: number | null;
  cwe: string[];
  cve: string[];
  first_seen_scan: { id: UUID; created_at: Timestamp };
  last_seen_scan: { id: UUID; created_at: Timestamp };
  occurrences: number;
  version: number;
  allowed_transitions: IssueStatus[];
  can_assign: boolean;
  can_request_exception: boolean;
  pending_exception_id: UUID | null;
  /** v0.3: percentile (0..1) of `epss` among all scored CVEs. */
  epss_percentile: number | null;
  /** v0.3: date (YYYY-MM-DD) the first of the CVEs was added to KEV. */
  kev_added: string | null;
  /** v0.3: KEV marks a CVE as used in ransomware campaigns. */
  kev_ransomware: boolean;
  /** v0.4 wave 2, secrets in git history (target `(history)`): the oldest commit that added the
   *  secret (file_path and start_line are from it) and how many commits added it. The sha is
   *  shown as text, never linked; author, email and message are never kept. */
  commit: IssueCommit | null;
  /** v0.6: set when the issue comes from one of the org's own rules (rule_id `org.<key>`).
   *  `name` and `scan_rule_id` are null once the rule was deleted. */
  org_rule: IssueOrgRule | null;
  /** v0.7 wave 2: a secret Gitleaks found in an image's layers: the lowest layer that holds it,
   *  set even when a later layer deletes the file (it is still in the image). */
  image_layer: IssueImageLayer | null;
  /** v0.8 wave 2: from source to sink; empty when the scanner reported no path. */
  data_flow: FlowStep[];
  /** v0.8 wave 2: the packages that bring the vulnerable one in, from the direct dependency to it. */
  dependency_path: string[];
  /** v0.8 wave 2: OWASP Top 10 2021 category ids ("A03:2021"), derived from the CWEs when read.
   *  Optional until the endpoint has it (contract.check.ts). */
  owasp: string[];
  /** v0.8: set on an issue that was closed (Fixed) because this other one stands for the same flaw. */
  duplicate_of: { id: UUID; key: string } | null;
}

export interface IssueImageLayer {
  /** `sha256:<64 hex>`; shown as text with a copy button, never a link. */
  digest: string;
  /** 0 = the base layer. */
  index: number;
  /** How many layers hold this secret. */
  count: number;
}

export interface IssueOrgRule {
  rule_id: string;
  name: string | null;
  scan_rule_id: UUID | null;
}

export interface IssueCommit {
  sha: string;
  committed_at: Timestamp | null;
  count: number;
}

export type IssueSort = "due_at" | "-severity" | "-updated_at" | "-epss";

export interface TransitionBody {
  to: IssueStatus;
  version: number;
  assignee_id?: UUID;
  reason?: string;
}

export interface BulkAssignBody {
  issue_ids: UUID[];
  assignee_id: UUID;
}

/** POST /issues/assign. v0.5 wave 2: `skipped` counts the issues left unchanged (not assignable
 *  by the caller, in a status that can't be assigned, or in a project the assignee isn't a
 *  member of). */
export interface BulkAssignResult {
  updated: number;
  skipped: number;
}

export type IssueEventType =
  | "created"
  | "status_changed"
  | "assigned"
  | "seen_again"
  | "severity_changed"
  | "commented"
  | "exception_requested"
  | "exception_decided"
  | "merged";

export interface IssueEvent {
  id: UUID;
  type: IssueEventType;
  /** null = system */
  actor: UserRef | null;
  from_value: string | null;
  to_value: string | null;
  note: string | null;
  created_at: Timestamp;
}

export interface Comment {
  id: UUID;
  author: UserRef;
  body: string;
  created_at: Timestamp;
  edited_at: Timestamp | null;
}

// ---- Exceptions ----

export type ExceptionType = "false_positive" | "risk_accepted";
export type ExceptionStatus = "pending" | "approved" | "rejected" | "expired";
/** The list filter: `expiring` = approved risk_accepted expiring within 14 days. */
export type ExceptionTab = "pending" | "approved" | "rejected" | "expiring";

export interface ExceptionRequest {
  id: UUID;
  issue: { id: UUID; key: string; title: string; severity: Severity; status: IssueStatus };
  type: ExceptionType;
  reason: string;
  status: ExceptionStatus;
  requested_by: UserRef;
  decided_by: UserRef | null;
  decision_note: string | null;
  expires_at: Timestamp | null;
  decided_at: Timestamp | null;
  created_at: Timestamp;
}

export interface CreateExceptionBody {
  type: ExceptionType;
  reason: string;
  expires_at?: Timestamp;
}

export interface DecisionBody {
  decision: "approve" | "reject";
  note?: string;
  expires_at?: Timestamp;
}

// ---- Audit log ----

export interface AuditEntry {
  id: UUID;
  actor: UserRef | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  ip: string | null;
  data: unknown;
  created_at: Timestamp;
}

export const AUDIT_ACTIONS = [
  "token.created",
  "token.revoked",
  "org.policy_changed",
  "project.archived",
  "project.unarchived",
  "member.added",
  "member.role_changed",
  "member.removed",
  "project.created",
  "project_member.set",
  "project_member.removed",
  "scan.created",
  "scan.started",
  "scan.cancelled",
  "issue.transitioned",
  "issue.assigned",
  "exception.requested",
  "exception.decided",
  "org.sign_in_policy_changed",
  "user.relinked",
  "user.relink_allowed",
  "org.license_policy_changed",
  // v0.4 wave 2
  "webhook.created",
  "webhook.updated",
  "webhook.deleted",
  "webhook.secret_rotated",
  // v0.5 wave 2
  "audit.verified",
] as const;

/** v0.5 wave 2: POST /orgs/{org}/audit-log/verify recomputes the org's hash chain. */
export interface AuditVerification {
  /** Every entry's hash matches its content and the previous entry's hash. */
  ok: boolean;
  /** Entries checked (the org's whole log). */
  entries: number;
  /** The first entry whose hash doesn't match (numeric id, as a string), if any. */
  first_bad_id: string | null;
  verified_at: Timestamp;
}

// ---- v0.2: API tokens and the scan gate ----

export type TokenScope = "scan:write" | "issues:read";

/** A token named on a scan (`Scan.via_token`); openapi schema TokenRef. */
export interface TokenRef {
  id: UUID;
  name: string;
  prefix: string;
}
export const TOKEN_SCOPES: TokenScope[] = ["scan:write", "issues:read"];

export interface ApiToken {
  id: UUID;
  name: string;
  /** 8 lowercase base32 characters; the token reads `wdn_<prefix>_<secret>`. */
  prefix: string;
  scopes: string[];
  created_by: UserRef;
  created_at: Timestamp;
  expires_at: Timestamp;
  last_used_at: Timestamp | null;
  revoked_at: Timestamp | null;
}

/** openapi schema CreateTokenRequest. */
export interface CreateTokenBody {
  name: string;
  scopes: TokenScope[];
  expires_in_days: number;
}

/** The only response that carries `secret`. The UI keeps it in the dialog's state only. */
export interface CreatedToken {
  token: ApiToken;
  secret: string;
}

export interface Gate {
  scan_id: UUID;
  status: ScanStatus;
  finished: boolean;
  fail_on: Severity;
  pass: boolean;
  counts: SeverityCounts;
  blocking: IssueSummary[];
  /** v0.3: an active KEV issue blocks whatever its severity. */
  fail_on_kev: boolean;
  /** v0.3: active issues in this scan with a CVE in KEV. */
  kev: number;
  /** v0.4 wave 2: ids from `blocking` that this scan created or reopened (`warden scan --comment`). */
  blocking_new: UUID[];
  /** v0.8 wave 2: every selected scanner succeeded. Optional until the endpoint has them
   *  (contract.check.ts), like the two below. */
  complete: boolean;
  /** Selected scanners whose run didn't succeed. */
  incomplete_tools: string[];
  /** Whether an incomplete scan fails the gate (default true; `warden scan --allow-incomplete`). */
  fail_on_incomplete: boolean;
  /** v0.8: contexts the caller asked not to count (`warden scan --ignore-context`), and what that
   *  left out of the counts and of `blocking`. */
  ignore_context: Exclude<CodeContext, "app">[];
  ignored: { code_context: Exclude<CodeContext, "app">; counts: SeverityCounts; kev: number }[];
}

// ---- v0.8 wave 2: compliance and upgrades ----

export type ComplianceStandard = "owasp-2021" | "cwe-top25" | "pci-dss-4";

export interface ComplianceCategory {
  /** "A03:2021", "CWE-79", "6.2.4". */
  id: string;
  name: string;
  open: SeverityCounts;
}

/** GET /orgs/{org}/compliance: active issues per category of a standard, for the projects the
 *  caller can see (or one). An issue can count in several categories. */
export interface Compliance {
  standard: ComplianceStandard;
  name: string;
  version: string;
  categories: ComplianceCategory[];
  /** Active issues that no category covers. */
  unmapped: SeverityCounts;
}

/** GET /orgs/{org}/projects/{p}/upgrades: one vulnerable package version, most severe first. */
export interface Upgrade {
  package_name: string;
  package_version: string;
  file_path: string;
  /** Image repository; "" for source code. */
  target: string;
  dependency: DependencyKind | null;
  reachability: Reachability | null;
  /** `name@version` from the project's own dependency to the package; for an indirect one the first
   *  entry is what to upgrade. Not in the contract; the endpoint adds it. */
  dependency_path: string[];
  /** The lowest version that fixes every open issue that has a fix; null when none has one or no
   *  version is certain. Issues without a fix stay open after the upgrade. */
  recommended_version: string | null;
  kev: boolean;
  open: SeverityCounts;
  /** At most 50. */
  issue_ids: UUID[];
}

// ---- v0.2: notifications ----

export type NotificationType =
  | "issue.assigned"
  | "issue.reopened"
  | "exception.requested"
  | "exception.decided"
  | "scan.finished"
  | "sla.due_soon"
  | "sla.overdue"
  // v0.4: an OSV malicious-package advisory matched a component (at scan time or later).
  | "component.malicious"
  // v0.4 wave 2: Warden turned a webhook off after failed deliveries (org admins, security leads).
  | "webhook.disabled";

export const NOTIFICATION_TYPES: NotificationType[] = [
  "issue.assigned",
  "issue.reopened",
  "exception.requested",
  "exception.decided",
  "scan.finished",
  "sla.due_soon",
  "sla.overdue",
  "component.malicious",
  "webhook.disabled",
];

export interface Notification {
  id: UUID;
  org_id: UUID;
  type: NotificationType;
  /** Server-built text such as "WEB-41 assigned to you". Rendered as text. */
  title: string;
  /** An app path, e.g. /orgs/…/issues/…. */
  link: string;
  actor: UserRef | null;
  read_at: Timestamp | null;
  created_at: Timestamp;
}

export interface UnreadCount {
  count: number;
}

export type MarkReadBody = { ids: UUID[] } | { all: true };

export interface NotificationPref {
  type: NotificationType;
  email: boolean;
}

// ---- v0.2: policy and automation ----

export interface SlaDays {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface UpdatePolicyBody {
  sla_days: SlaDays;
  recompute_open?: boolean;
}

export interface AssignRule {
  match: { path_glob?: string; tool?: Tool; severity_at_least?: Severity };
  assignee_id: UUID;
}

// ---- v0.2: metrics ----

export type MetricsDays = 30 | 90 | 180;
export const METRICS_DAYS: MetricsDays[] = [30, 90, 180];

export interface OpenByDay {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface DayCount {
  date: string;
  count: number;
}

export interface Metrics {
  days: number;
  open_by_day: OpenByDay[];
  mttr_hours: { critical: number | null; high: number | null; medium: number | null; low: number | null };
  sla: { fixed_in_time: number; fixed_late: number; open_overdue: number };
  new_by_day: DayCount[];
  fixed_by_day: DayCount[];
}

export interface IssueCounts {
  active: number;
  mine: number;
  past_sla: number;
  secrets: number;
  /** v0.3: active issues with a CVE in KEV. */
  kev: number;
  /** v0.3: active license-policy issues. */
  licenses: number;
  /** v0.4: active malicious-package issues. */
  malicious: number;
}

// ---- v0.3: license policy and vulnerability data ----

/** block: High issue (fails the default gate); review: Medium issue; allow: no issue. */
export type LicenseAction = "allow" | "review" | "block";
/** Trivy's license categories, most to least restrictive. */
export type LicenseCategory = "forbidden" | "restricted" | "reciprocal" | "notice" | "permissive" | "unencumbered" | "unknown";
export const LICENSE_CATEGORIES: LicenseCategory[] = ["forbidden", "restricted", "reciprocal", "notice", "permissive", "unencumbered", "unknown"];
export const LICENSE_ACTIONS: LicenseAction[] = ["allow", "review", "block"];

/** PUT /orgs/{org}/license-policy (security lead). Allow beats Deny beats the category. */
export interface LicensePolicyInput {
  categories: Record<LicenseCategory, LicenseAction>;
  /** SPDX ids always blocked; at most 100. */
  deny: string[];
  /** SPDX ids never reported; at most 100, no overlap with deny. */
  allow: string[];
}

export interface LicensePolicy extends LicensePolicyInput {
  /** False when every category is allow and deny is empty: no license issues are created. */
  enabled: boolean;
}

/** v0.4: `osv_mal:<ecosystem>` is the OSV malicious-package feed for one ecosystem. */
export type VulnDataName = "trivy_db" | "kev" | "epss" | `osv_mal:${string}`;

export interface VulnDataSource {
  /** A VulnDataName. Typed `string` (the contract only gives a pattern), so a feed the UI
   *  doesn't know yet is still listed under its raw name. */
  name: string;
  /** When the publisher last updated it, as recorded by the mirror. */
  updated_at: Timestamp | null;
  /** When the worker loaded it; null for trivy_db (Trivy reads the mirror itself). */
  loaded_at: Timestamp | null;
  records: number | null;
  /** updated_at missing or older than 7 days. */
  stale: boolean;
  /** v0.4, OSV only: advisories skipped because their version ranges aren't supported. */
  unsupported: number | null;
}

export interface VulnData {
  sources: VulnDataSource[];
}

// ---- v0.4: component inventory ----

/** OSV ecosystem name (npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist) or, for OS
 *  packages, the purl type (apk, deb, rpm, …). */
export type Ecosystem = string;

/** GET /orgs/{org}/components: one row per (ecosystem, name, version), from each (project,
 *  target)'s latest scan where Trivy succeeded. Names, versions, paths and purls come from
 *  scanned lockfiles and images: untrusted text, rendered as text only. */
export interface ComponentSummary {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  purl: string | null;
  licenses: string[];
  /** Visible projects whose current scans contain it. */
  projects: number;
  /** Distinct (project, target) pairs. */
  targets: number;
  /** Active Trivy issues on this package and version in those projects. */
  open_issues: number;
  /** Listed by an OSV malicious-package advisory. */
  malicious: boolean;
}

/** GET /orgs/{org}/components/usage: where one component is used. */
export interface ComponentUsage {
  project_id: UUID;
  project_key: string;
  project_name: string;
  /** Image repository, or "" for source code. */
  target: string;
  /** Lockfile or image layer target where Trivy found it (untrusted text). */
  path: string;
  scan_id: UUID;
  scanned_at: Timestamp;
  first_seen: Timestamp;
}

/** GET /orgs/{org}/projects/{p}/components. */
export interface ProjectComponent {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  purl: string | null;
  licenses: string[];
  target: string;
  path: string;
  first_seen: Timestamp;
  open_issues: number;
  malicious: boolean;
}

/** GET /orgs/{org}/projects/{p}/targets: source code (""), each scanned image repository and
 *  (v0.4 wave 2) `(history)` with kind `history`. */
export interface ProjectTarget {
  target: string;
  kind: ScanKind;
  last_scan_at: Timestamp | null;
  open_issues: number;
}

/** v0.5 wave 2: GET /orgs/{org}/targets, the targets of every project the caller sees on the
 *  issue list (for the Image filter without a project in scope). Ordered by project key, then
 *  target. */
export interface OrgTarget extends ProjectTarget {
  project_id: UUID;
  project_key: string;
  project_name: string;
}

/** v0.5 wave 2: GET /orgs/{org}/components/ecosystems, ordered by count, descending. */
export interface EcosystemCount {
  ecosystem: Ecosystem;
  /** Distinct (name, version) pairs. */
  components: number;
}

// ---- v0.4 wave 2: webhooks and Slack (manage_integrations) ----

/** generic: a signed JSON POST (Standard Webhooks); slack: a Slack Incoming Webhook. */
export type WebhookKind = "generic" | "slack";
export type WebhookEventType =
  | "scan.finished"
  | "issue.assigned"
  | "issue.reopened"
  | "exception.requested"
  | "exception.decided"
  | "component.malicious";
export const WEBHOOK_EVENT_TYPES: WebhookEventType[] = [
  "scan.finished",
  "issue.assigned",
  "issue.reopened",
  "exception.requested",
  "exception.decided",
  "component.malicious",
];
export type WebhookDeliveryState = "pending" | "delivered" | "failed";
export type WebhookDeliveryType = WebhookEventType | "webhook.test";
export type WebhookDeliveryError =
  | "timeout"
  | "dns"
  | "connect"
  | "tls"
  | "blocked_address"
  | "redirect"
  | "http_status"
  | "disabled"
  | "key_unavailable";

/** A webhook as listed. The URL itself is never returned (for Slack it is the credential):
 *  `url_hint` is scheme and host only, shown as text, never as a link. */
export interface Webhook {
  id: UUID;
  kind: WebhookKind;
  name: string;
  url_hint: string;
  events: WebhookEventType[];
  /** Empty: every project, including new ones. */
  project_ids: UUID[];
  /** Issue events below this severity aren't sent; null sends all. */
  min_severity: Severity | null;
  enabled: boolean;
  /** failures: turned off by Warden after repeated failed deliveries (or 410 Gone). */
  disabled_reason: "failures" | null;
  consecutive_failures: number;
  last_delivery: { at: Timestamp; state: WebhookDeliveryState; status_code: number | null } | null;
  created_by: UserRef;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** GET /orgs/{org}/webhooks. `available` is false when the server has no secrets.key. */
export interface WebhookList {
  items: Webhook[];
  available: boolean;
}

/** openapi CreateWebhookRequest. */
export interface CreateWebhookBody {
  kind: WebhookKind;
  name: string;
  url: string;
  events: WebhookEventType[];
  project_ids?: UUID[];
  min_severity?: Severity | null;
}

/** openapi UpdateWebhookRequest: only the fields sent change; the kind can't. */
export interface UpdateWebhookBody {
  name?: string;
  url?: string;
  events?: WebhookEventType[];
  project_ids?: UUID[];
  min_severity?: Severity | null;
  /** true also resets consecutive_failures and disabled_reason. */
  enabled?: boolean;
}

/** The only responses that carry a signing secret. The UI keeps it in the dialog's state only. */
export interface CreatedWebhook {
  webhook: Webhook;
  /** Generic webhooks: `whsec_…`, shown once. null for Slack. */
  secret: string | null;
}
export interface WebhookSecret {
  secret: string;
}

export interface WebhookDelivery {
  id: UUID;
  type: WebhookDeliveryType;
  state: WebhookDeliveryState;
  attempts: number;
  status_code: number | null;
  error: WebhookDeliveryError | null;
  created_at: Timestamp;
  last_attempt_at: Timestamp | null;
  next_attempt_at: Timestamp | null;
  delivered_at: Timestamp | null;
}

// ---- v0.5: the web UI's OIDC settings (GET /web-config, public) ----

/** Read once at startup (auth/webConfig.ts checks every field before use). */
export interface WebConfig {
  /** OIDC issuer URL. */
  issuer: string;
  client_id: string;
  /** Space-separated; includes `openid`. */
  scope: string;
  /** Sent as the `audience` authorization parameter when set. */
  audience: string | null;
}

// ---- v0.6: the org's own scan rules ----

/** Org rules exist for Opengrep (SAST) and Gitleaks (secrets) only. */
export type ScanRuleTool = "opengrep" | "gitleaks";
export const SCAN_RULE_TOOLS: ScanRuleTool[] = ["opengrep", "gitleaks"];

/** One reason a rule body is refused; `line` is 1-based in the submitted body, when known. */
export interface RuleProblem {
  line: number | null;
  column: number | null;
  message: string;
}

/** One rule of the org. `body` is the canonical form Warden rendered from the parsed rule, not
 *  the text as submitted; findings carry `rule_id` (org.<key>). */
export interface ScanRule {
  id: UUID;
  tool: ScanRuleTool;
  key: string;
  rule_id: string;
  name: string;
  body: string;
  sha256: string;
  version: number;
  enabled: boolean;
  severity: Severity;
  /** null: every project of the org. */
  project_ids: UUID[] | null;
  created_by: UserRef | null;
  updated_by: UserRef | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface CreateScanRuleBody {
  tool: ScanRuleTool;
  name: string;
  body: string;
  enabled?: boolean;
  project_ids?: UUID[] | null;
}

export interface UpdateScanRuleBody {
  /** The version that was read (optimistic lock: 409 VERSION_CONFLICT otherwise). */
  version: number;
  name?: string;
  body?: string;
  enabled?: boolean;
  project_ids?: UUID[] | null;
}

export interface ScanRuleVersion {
  version: number;
  body: string;
  sha256: string;
  name: string;
  enabled: boolean;
  project_ids: UUID[] | null;
  created_by: UserRef | null;
  created_at: Timestamp;
}

export interface RuleValidation {
  ok: boolean;
  key: string | null;
  severity: Severity | null;
  /** The canonical form Warden would store. */
  body: string | null;
  problems: RuleProblem[];
}

export interface ValidateRuleBody {
  tool: ScanRuleTool;
  body: string;
}

/** POST …/scan-rules/tests. The snippet runs in the scanner sandbox and is deleted when the run
 *  ends; the UI keeps it in the test dialog's state only (hooks/scanRules.ts). */
export interface RuleTestRequest {
  tool: ScanRuleTool;
  body: string;
  /** Decides the language for Opengrep. */
  filename: string;
  snippet: string;
}

export type RuleTestState = "queued" | "running" | "done" | "failed";
export type RuleTestError = "timeout" | "scanner_failed" | "rule_invalid";

export interface RuleTestFinding {
  line: number;
  end_line: number | null;
  /** The rule's message (Opengrep) or description (Gitleaks); never matched text. */
  message: string;
}

export interface RuleTest {
  id: UUID;
  state: RuleTestState;
  findings: RuleTestFinding[];
  error: RuleTestError | null;
  created_at: Timestamp;
  finished_at: Timestamp | null;
}

/** An org rule a scan ran, at the version it ran. */
export interface ScanRuleRef {
  rule_id: string;
  tool: ScanRuleTool;
  version: number;
  sha256: string;
  /** v0.7: the rule that ran, by id: it survives a delete and re-add of the same key. Null on
   *  scans recorded before v0.7. */
  scan_rule_id: UUID | null;
}

// ---- v0.7 wave 2: registry credentials and pulled images ----

/** Why the last pull or test with a credential failed. */
export type RegistryError = "unauthorized" | "unreachable" | "blocked";
export const REGISTRY_ERRORS: RegistryError[] = ["unauthorized", "unreachable", "blocked"];

/** Credentials Warden pulls images with, for one registry host (manage_registries). The password
 *  or token is write-only: the API never returns it. */
export interface RegistryCredential {
  id: UUID;
  /** Lower case host (and port), e.g. ghcr.io or registry.example.com:5000. */
  host: string;
  username: string;
  created_by: UserRef | null;
  created_at: Timestamp;
  updated_at: Timestamp;
  last_used_at: Timestamp | null;
  last_error: RegistryError | null;
}

export interface CreateRegistryCredentialBody {
  host: string;
  username: string;
  password: string;
}

export interface UpdateRegistryCredentialBody {
  username?: string;
  password?: string;
}

/** POST …/registries/{id}/test. */
export interface RegistryTestResult {
  ok: boolean;
  error: RegistryError | null;
}

/** POST …/projects/{p}/scans/pull: an image pinned by digest; Warden never pulls by tag. */
export interface PullScanBody {
  image_ref: string;
  /** trivy and/or gitleaks; the server's default is both. */
  tools?: ScannerTool[];
}

/** v0.8: POST …/projects/{p}/scans/import, then PUT the report and POST …/start like an upload.
 *  Only the CLI calls it (`warden import`); the web UI has no import button. Here for the mock
 *  and the contract check. */
export interface ImportScanBody {
  tool: ImportTool;
  /** The server's default is sarif. */
  format?: ImportFormat;
  category?: string;
  /** `.sarif` or `.json`. */
  file_name: string;
  file_size: number;
  sha256: string;
}

// ---- Errors ----

/** `error.code` values the API can answer (openapi schema Error). */
export type ApiErrorCode =
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "NOT_FOUND"
  | "VALIDATION_FAILED"
  | "CONFLICT"
  | "VERSION_CONFLICT"
  | "INVALID_TRANSITION"
  | "USER_NOT_FOUND"
  | "UPLOAD_MISMATCH"
  | "RATE_LIMITED"
  | "MFA_REQUIRED"
  | "TOKEN_SCOPE"
  | "PROJECT_ARCHIVED"
  // 409 from PUT …/sign-in-policy: the change would require two-factor for the caller's own
  // role, and the caller's current sign-in has no second factor.
  | "MFA_NOT_ENABLED"
  | "PAYLOAD_TOO_LARGE"
  | "METHOD_NOT_ALLOWED"
  | "INTERNAL"
  // v0.5 wave 2: 409 from POST …/webhooks, which used to answer CONFLICT for both cases.
  | "WEBHOOK_LIMIT"
  | "SECRETS_KEY_MISSING"
  // v0.6: 422 from the scan-rule endpoints, with metadata.problems: RuleProblem[].
  | "RULE_INVALID";

// ---- Enumerations used by the UI ----

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
/** Warden's scanners, in the order the UI lists them. Never `external` (v0.8), which no scan chooses. */
export const TOOLS: ScannerTool[] = ["gitleaks", "opengrep", "trivy", "checkov", "joern"];
/** What a new project starts with, as the server's default. Joern is opt-in: it needs an image that
 *  not every server has. */
export const DEFAULT_TOOLS: ScannerTool[] = ["gitleaks", "opengrep", "trivy", "checkov"];
export const ISSUE_STATUSES: IssueStatus[] = [
  "open",
  "assigned",
  "in_progress",
  "fixed",
  "verified",
  "reopened",
  "false_positive",
  "risk_accepted",
];
export const ACTIVE_STATUSES: IssueStatus[] = ["open", "assigned", "in_progress", "reopened"];
export const ORG_ROLES: OrgRole[] = ["org_admin", "security_lead", "member"];
export const PROJECT_ROLES: ProjectRole[] = ["owner", "developer", "viewer"];
