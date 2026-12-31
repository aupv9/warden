import type { QueryParams } from "../api/client";
import { ISSUE_STATUSES, SEVERITIES, TOOLS } from "../api/types";
import type { CodeContext, Confidence, DependencyKind, IssueSort, IssueStatus, Reachability, ScannerTool, Severity } from "../api/types";
import { importToolLabel, isImportTool } from "./imports";
import { formatEpss, isImageTarget } from "./intel";
import { isOwaspId, owaspLabel } from "./owasp";
import { CODE_CONTEXT_LABELS, CODE_CONTEXTS, CONFIDENCE_LABELS, CONFIDENCES, DEPENDENCIES, DEPENDENCY_LABELS, REACHABILITIES, REACHABILITY_LABELS } from "./quality";

// Issue list filters live in the URL (shareable, back button works). The URL is untrusted
// input: every value is checked against the contract's enums before it reaches the API.

export type StatusFilter = "active" | "all" | IssueStatus;
/** v0.3: Trivy issues only: dependency vulnerabilities or license-policy issues; v0.4 adds
 *  malicious packages (OSV MAL- advisories). */
export type IssueKindFilter = "vulnerability" | "license" | "malicious";
/** v0.3: issues from source scans or from image scans; v0.4 wave 2 adds history scans
 *  (secrets in git history, target `(history)`); v0.8 imports from another tool (tool external). */
export type IssueSourceFilter = "code" | "image" | "history" | "import";

export interface IssueFilters {
  q: string;
  /** "" = all projects the caller can see. */
  project: string;
  status: StatusFilter;
  severity: Severity[];
  /** "" = anyone; "me"; "none"; or a user id. */
  assignee: string;
  /** A Warden scanner. Imported issues are filtered by `externalTool` instead. */
  tool: ScannerTool | "";
  pastSla: boolean;
  sort: IssueSort;
  /** v0.3 */
  kind: IssueKindFilter | "";
  /** v0.3: only issues with a CVE in CISA KEV. */
  kev: boolean;
  /** v0.3: EPSS at least this (0..1); null = any. */
  epssMin: number | null;
  /** v0.3 */
  source: IssueSourceFilter | "";
  /** v0.3: one image repository ("" = any). */
  target: string;
  /** v0.8: issues imported from this tool (an ImportTool; "" = any). Implies tool external. */
  externalTool: string;
  /** v0.8 wave 2: the rule's confidence; empty = any, issues whose rule states none included. */
  confidence: Confidence[];
  /** v0.8 wave 2: one OWASP Top 10 2021 category id ("A03:2021"; "" = any). */
  owasp: string;
  /** v0.8 wave 2: whether the project asks for the vulnerable package itself. */
  dependency: DependencyKind | "";
  /** v0.8 wave 2: whether the project's code imports the vulnerable package. */
  reachability: Reachability | "";
  /** v0.8: whose code; empty = all of it. */
  codeContext: CodeContext[];
}

export const DEFAULT_FILTERS: IssueFilters = {
  q: "",
  project: "",
  status: "active",
  severity: [],
  assignee: "",
  tool: "",
  pastSla: false,
  sort: "due_at",
  kind: "",
  kev: false,
  epssMin: null,
  source: "",
  target: "",
  externalTool: "",
  confidence: [],
  owasp: "",
  dependency: "",
  reachability: "",
  codeContext: [],
};

export const SORTS: IssueSort[] = ["due_at", "-severity", "-updated_at", "-epss"];
export const ISSUE_KINDS: IssueKindFilter[] = ["vulnerability", "malicious", "license"];
export const ISSUE_SOURCES: IssueSourceFilter[] = ["code", "image", "history", "import"];
/** The EPSS presets offered in the UI; the URL may carry any value from 0 to 1. */
export const EPSS_PRESETS = [0.01, 0.1, 0.5] as const;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_Q = 200;

function oneOf<T extends string>(value: string | null, allowed: readonly T[]): T | undefined {
  return value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : undefined;
}

/** A plain decimal from 0 to 1 ("0.1", "1", ".5"); no exponents, signs, NaN or junk. */
export function parseEpssMin(raw: string | null): number | null {
  if (raw === null || !/^(?:0|1|0?\.\d{1,6}|1\.0{1,6})$/.test(raw)) return null;
  const n = Number(raw);
  return n > 0 && n <= 1 ? n : null;
}

export function parseIssueFilters(sp: URLSearchParams): IssueFilters {
  const status = sp.get("status");
  const assignee = sp.get("assignee") ?? "";
  const project = sp.get("project") ?? "";
  const severities = new Set(sp.getAll("severity"));
  const target = sp.get("target") ?? "";
  const externalTool = sp.get("external_tool") ?? "";
  const confidences = new Set(sp.getAll("confidence"));
  const owasp = sp.get("owasp");
  const contexts = new Set(sp.getAll("code_context"));
  return {
    q: (sp.get("q") ?? "").trim().slice(0, MAX_Q),
    project: UUID_RE.test(project) ? project : "",
    status:
      status === "all" || status === "active" ? status : (oneOf(status, ISSUE_STATUSES) ?? DEFAULT_FILTERS.status),
    // Canonical order, no duplicates, unknown values dropped.
    severity: SEVERITIES.filter((s) => severities.has(s)),
    assignee: assignee === "me" || assignee === "none" || UUID_RE.test(assignee) ? assignee : "",
    tool: oneOf(sp.get("tool"), TOOLS) ?? "",
    pastSla: sp.get("past_sla") === "true",
    sort: oneOf(sp.get("sort"), SORTS) ?? DEFAULT_FILTERS.sort,
    kind: oneOf(sp.get("kind"), ISSUE_KINDS) ?? "",
    kev: sp.get("kev") === "true",
    epssMin: parseEpssMin(sp.get("epss_min")),
    source: oneOf(sp.get("source"), ISSUE_SOURCES) ?? "",
    target: isImageTarget(target) ? target : "",
    externalTool: isImportTool(externalTool) ? externalTool : "",
    confidence: CONFIDENCES.filter((c) => confidences.has(c)),
    owasp: isOwaspId(owasp) ? owasp : "",
    dependency: oneOf(sp.get("dependency"), DEPENDENCIES) ?? "",
    reachability: oneOf(sp.get("reachability"), REACHABILITIES) ?? "",
    codeContext: CODE_CONTEXTS.filter((c) => contexts.has(c)),
  };
}

/** URL form: defaults are left out so a plain /issues link means "the default view". */
export function issueFiltersToSearch(f: IssueFilters): URLSearchParams {
  const sp = new URLSearchParams();
  if (f.q) sp.set("q", f.q);
  if (f.project) sp.set("project", f.project);
  if (f.status !== DEFAULT_FILTERS.status) sp.set("status", f.status);
  for (const s of f.severity) sp.append("severity", s);
  if (f.assignee) sp.set("assignee", f.assignee);
  if (f.tool) sp.set("tool", f.tool);
  if (f.pastSla) sp.set("past_sla", "true");
  if (f.kind) sp.set("kind", f.kind);
  if (f.kev) sp.set("kev", "true");
  if (f.epssMin !== null) sp.set("epss_min", String(f.epssMin));
  if (f.source) sp.set("source", f.source);
  if (f.target) sp.set("target", f.target);
  if (f.externalTool) sp.set("external_tool", f.externalTool);
  for (const c of f.confidence) sp.append("confidence", c);
  if (f.owasp) sp.set("owasp", f.owasp);
  if (f.dependency) sp.set("dependency", f.dependency);
  if (f.reachability) sp.set("reachability", f.reachability);
  for (const c of f.codeContext) sp.append("code_context", c);
  if (f.sort !== DEFAULT_FILTERS.sort) sp.set("sort", f.sort);
  return sp;
}

/** The filters as sent to the API: GET /issues adds `limit`; GET /issues/export.csv takes the same
 *  filters (contract.check.ts checks both against the contract). */
export type IssueFilterQuery = {
  project_id: string | undefined;
  status: IssueStatus[] | undefined;
  severity: Severity[] | undefined;
  assignee: string | undefined;
  tool: ScannerTool | undefined;
  past_sla: "true" | undefined;
  kind: IssueKindFilter | undefined;
  kev: "true" | undefined;
  epss_min: string | undefined;
  source: IssueSourceFilter | undefined;
  target: string | undefined;
  external_tool: string | undefined;
  confidence: Confidence[] | undefined;
  owasp: string | undefined;
  dependency: DependencyKind | undefined;
  reachability: Reachability | undefined;
  code_context: CodeContext[] | undefined;
  q: string | undefined;
  sort: IssueSort | undefined;
};

/** Query for GET /orgs/{org}/issues. `fixedProject` comes from the route on a project's Issues tab. */
export function issueFiltersToApiQuery(f: IssueFilters, fixedProject?: string): QueryParams {
  return { ...issueFilterQuery(f, fixedProject), limit: 50 };
}

/** v0.5 wave 2: the query for GET /orgs/{org}/issues/export.csv: the list's filters, no paging. */
export function issueFilterQuery(f: IssueFilters, fixedProject?: string): IssueFilterQuery {
  const project = fixedProject ?? f.project;
  return {
    project_id: project || undefined,
    status: f.status === "all" ? ISSUE_STATUSES : f.status === "active" ? undefined : [f.status],
    severity: f.severity.length ? f.severity : undefined,
    assignee: f.assignee || undefined,
    tool: f.tool || undefined,
    past_sla: f.pastSla ? "true" : undefined,
    kind: f.kind || undefined,
    kev: f.kev ? "true" : undefined,
    epss_min: f.epssMin !== null ? String(f.epssMin) : undefined,
    source: f.source || undefined,
    target: f.target || undefined,
    external_tool: f.externalTool || undefined,
    ...qualityQuery(f),
    q: f.q || undefined,
    sort: f.sort === DEFAULT_FILTERS.sort ? undefined : f.sort,
  };
}

/** v0.8 wave 2: the filters that narrow every saved view instead of being part of one: they are
 *  kept when the view changes, and GET /issues/counts takes them too, so a view's count is the
 *  number of issues it opens. */
export type QualityQuery = Pick<IssueFilterQuery, "confidence" | "owasp" | "dependency" | "reachability" | "code_context">;
export function qualityQuery(f: IssueFilters): QualityQuery {
  return {
    confidence: f.confidence.length ? f.confidence : undefined,
    owasp: f.owasp || undefined,
    dependency: f.dependency || undefined,
    reachability: f.reachability || undefined,
    code_context: f.codeContext.length ? f.codeContext : undefined,
  };
}

/** The Image filter's choices, grouped by project when no project is in scope. */
export interface TargetGroup {
  /** "WEB · Web storefront"; null for the one ungrouped list (a project in scope). */
  label: string | null;
  targets: string[];
}

type TargetRow = { target: string; kind: string };
type OrgTargetRow = TargetRow & { project_id: string; project_key: string; project_name: string };

/** v0.4: with a project in scope, its image repositories (GET …/projects/{p}/targets).
 *  v0.5 wave 2: without one, every visible project's (GET /orgs/{org}/targets), grouped by
 *  project in the server's order. Only image targets with a well-formed repository are offered
 *  ((history) and source code aren't images); a target already in the URL stays listed. */
export function imageTargetGroups(
  scoped: boolean,
  projectTargets: TargetRow[] | undefined,
  orgTargets: OrgTargetRow[] | undefined,
  current: string,
): TargetGroup[] {
  const ok = (t: TargetRow) => t.kind === "image" && isImageTarget(t.target);
  let groups: TargetGroup[];
  if (scoped) {
    groups = [{ label: null, targets: (projectTargets ?? []).filter(ok).map((t) => t.target) }];
  } else {
    const byProject = new Map<string, TargetGroup>();
    for (const t of orgTargets ?? []) {
      if (!ok(t)) continue;
      const g = byProject.get(t.project_id) ?? { label: `${t.project_key} · ${t.project_name}`, targets: [] };
      if (!g.targets.includes(t.target)) g.targets.push(t.target);
      byProject.set(t.project_id, g);
    }
    groups = [...byProject.values()];
  }
  groups = groups.filter((g) => g.targets.length > 0);
  if (current && !groups.some((g) => g.targets.includes(current))) {
    if (scoped) groups = [{ label: null, targets: [...(groups[0]?.targets ?? []), current] }];
    else groups.push({ label: "From the link", targets: [current] });
  }
  return groups;
}

export function toggleSeverity(f: IssueFilters, s: Severity): IssueFilters {
  const has = f.severity.includes(s);
  const next = new Set(has ? f.severity.filter((x) => x !== s) : [...f.severity, s]);
  return { ...f, severity: SEVERITIES.filter((x) => next.has(x)) };
}

export function toggleConfidence(f: IssueFilters, c: Confidence): IssueFilters {
  const next = f.confidence.includes(c) ? f.confidence.filter((x) => x !== c) : [...f.confidence, c];
  return { ...f, confidence: CONFIDENCES.filter((x) => next.includes(x)) };
}

export function toggleCodeContext(f: IssueFilters, c: CodeContext): IssueFilters {
  const next = f.codeContext.includes(c) ? f.codeContext.filter((x) => x !== c) : [...f.codeContext, c];
  return { ...f, codeContext: CODE_CONTEXTS.filter((x) => next.includes(x)) };
}

const STATUS_WORDS: Record<string, string> = {
  active: "Active",
  all: "All statuses",
  open: "Open",
  assigned: "Assigned",
  in_progress: "In progress",
  fixed: "Fixed",
  verified: "Verified",
  reopened: "Reopened",
  false_positive: "False positive",
  risk_accepted: "Risk accepted",
};
const SEVERITY_WORDS: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const TOOL_WORDS: Record<ScannerTool, string> = { gitleaks: "Gitleaks", opengrep: "Opengrep", trivy: "Trivy", checkov: "Checkov", joern: "Joern" };
export const KIND_LABELS: Record<IssueKindFilter, string> = { vulnerability: "Vulnerabilities", malicious: "Malicious packages", license: "Licenses" };
export const SOURCE_LABELS: Record<IssueSourceFilter, string> = { code: "Source code", image: "Container images", history: "Git history", import: "Imported" };

/** "EPSS ≥ 10%" */
export function epssMinText(n: number): string {
  return `EPSS ≥ ${formatEpss(n) ?? String(n)}`;
}

/** The active filters in words, e.g. ["Active", "Critical", "Past SLA only", "Web storefront"]. */
export function describeFilters(f: IssueFilters, names: { project?: string; assignee?: string } = {}): string[] {
  const words = [STATUS_WORDS[f.status] ?? f.status];
  for (const s of f.severity) words.push(SEVERITY_WORDS[s]);
  if (f.pastSla) words.push("Past SLA only");
  if (f.kev) words.push("Known exploited");
  if (f.epssMin !== null) words.push(epssMinText(f.epssMin));
  if (f.kind) words.push(KIND_LABELS[f.kind]);
  if (f.tool) words.push(TOOL_WORDS[f.tool]);
  if (f.source) words.push(SOURCE_LABELS[f.source]);
  if (f.target) words.push(`Image ${f.target}`);
  if (f.externalTool) words.push(`Imported from ${importToolLabel(f.externalTool)}`);
  for (const c of f.confidence) words.push(`${CONFIDENCE_LABELS[c]} confidence`);
  if (f.owasp) words.push(owaspLabel(f.owasp));
  if (f.dependency) words.push(`${DEPENDENCY_LABELS[f.dependency]} dependencies`);
  if (f.reachability) words.push(REACHABILITY_LABELS[f.reachability]);
  for (const c of f.codeContext) words.push(CODE_CONTEXT_LABELS[c]);
  if (f.assignee) words.push(names.assignee ?? "One assignee");
  if (names.project) words.push(names.project);
  if (f.q) words.push(`“${f.q}”`);
  return words;
}

export function hasActiveFilters(f: IssueFilters): boolean {
  return issueFiltersToSearch({ ...f, sort: DEFAULT_FILTERS.sort }).toString() !== "";
}

// ---- Saved views: presets of the URL filters above (no state of their own) ----

export type SavedView = "active" | "mine" | "past_sla" | "kev" | "malicious" | "secrets" | "licenses";

export const SAVED_VIEWS: { id: SavedView; label: string }[] = [
  { id: "active", label: "Active" },
  { id: "mine", label: "Assigned to me" },
  { id: "past_sla", label: "Past SLA" },
  { id: "kev", label: "Exploited (KEV)" },
  { id: "malicious", label: "Malicious" },
  { id: "secrets", label: "Secrets" },
  { id: "licenses", label: "Licenses" },
];

const VIEW_PRESETS: Record<SavedView, Partial<IssueFilters>> = {
  active: {},
  mine: { assignee: "me" },
  past_sla: { pastSla: true },
  kev: { kev: true },
  malicious: { kind: "malicious" },
  secrets: { tool: "gitleaks" },
  licenses: { kind: "license" },
};

/** The filters for a saved view. The search text, sort and project scope are kept, and (v0.8 wave
 *  2) so are confidence, OWASP category, dependency, reachability and code context. */
export function applyView(f: IssueFilters, view: SavedView): IssueFilters {
  const { confidence, owasp, dependency, reachability, codeContext } = f;
  return { ...DEFAULT_FILTERS, q: f.q, sort: f.sort, project: f.project, confidence, owasp, dependency, reachability, codeContext, ...VIEW_PRESETS[view] };
}

/** The saved view these filters are exactly, or null for a custom set of filters. */
export function currentView(f: IssueFilters): SavedView | null {
  const key = (x: IssueFilters) => issueFiltersToSearch(x).toString();
  return SAVED_VIEWS.find((v) => key(applyView(f, v.id)) === key(f))?.id ?? null;
}

// ---- Split view links: the list's filters travel with the selected issue ----

function withSearch(path: string, search: URLSearchParams): string {
  const s = search.toString();
  return s ? `${path}?${s}` : path;
}

/** `/orgs/:org/issues/:issue?<filters>`: the issue, opened from a list with these filters.
 *  Only the parsed, validated filters are carried over, never other query parameters. */
export function issueHref(orgId: string, issueId: string, f: IssueFilters): string {
  return withSearch(`/orgs/${orgId}/issues/${encodeURIComponent(issueId)}`, issueFiltersToSearch(f));
}

/** `/orgs/:org/issues?<filters>`: back to the list (closing the pane, or the phone back link). */
export function issueListHref(orgId: string, f: IssueFilters): string {
  return withSearch(`/orgs/${orgId}/issues`, issueFiltersToSearch(f));
}
