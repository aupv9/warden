// Dev-only mock API for VITE_MOCK=1 (`npm run dev:mock`). It answers like the contract, with
// in-memory state, so the UI can be clicked through without the backend. Loaded by a dynamic
// import behind `import.meta.env.DEV`, so production builds never include it.
//
// Try: append ?mock_error=CODE to any page URL (e.g. VERSION_CONFLICT, RATE_LIMITED, NOT_FOUND)
// to make the next write fail with that code.
import { ACTIVE_STATUSES, DEFAULT_TOOLS, LICENSE_ACTIONS, LICENSE_CATEGORIES, METRICS_DAYS, NOTIFICATION_TYPES, ORG_ROLES, SCAN_RULE_TOOLS, SEVERITIES, TOOLS, WEBHOOK_EVENT_TYPES } from "../types";
import type {
  ApiToken,
  AssignRule,
  ComponentSummary,
  ComponentUsage,
  ComplianceStandard,
  CreateScanBody,
  CreateTokenBody,
  ExceptionRequest,
  Gate,
  Issue,
  IssueStatus,
  LicensePolicy,
  MetricsDays,
  NotificationPref,
  OrgRole,
  Project,
  ProjectComponent,
  ProjectTarget,
  RegistryCredential,
  RegistryError,
  RuleTest,
  Scan,
  ScanRule,
  ScanRuleTool,
  ScanRuleVersion,
  Severity,
  SeverityCounts,
  UpdatePolicyBody,
  Webhook,
  WebhookDelivery,
} from "../types";
import * as db from "./fixtures";
import { COMPLIANCE_STANDARDS, complianceOf, owaspOf, upgradesOf } from "./quality";
import { fakeTest, parseRule } from "./rules";
import { isOwaspId } from "../../lib/owasp";
import { IMPORT_TARGET_PREFIX, IMPORT_TOOL_RE } from "../../lib/imports";

const LATENCY = import.meta.env.MODE === "test" ? 0 : 250;
const PAGE = 50;

type Handler = (m: RegExpMatchArray, url: URL, body: unknown) => unknown;
class Fail {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly fields?: Record<string, string>,
    /** v0.6: other metadata, such as RULE_INVALID's problems. */
    readonly metadata?: Record<string, unknown>,
  ) {}
}

const NOT_FOUND = () => new Fail(404, "NOT_FOUND");

function envelope(status: number, data: unknown, error: unknown, extra: Record<string, string> = {}): Response {
  if (status === 204) return new Response(null, { status });
  return new Response(JSON.stringify({ data, error, meta: { request_id: `mock-${Math.random().toString(36).slice(2, 10)}` } }), {
    status,
    headers: { "Content-Type": "application/json", ...extra },
  });
}

function page<T extends { id: string }>(all: T[], url: URL) {
  const limit = Math.min(Number(url.searchParams.get("limit")) || PAGE, 200);
  const cursor = url.searchParams.get("cursor");
  const start = cursor ? Number(cursor) : 0;
  const items = all.slice(start, start + limit);
  return { items, next_cursor: start + limit < all.length ? String(start + limit) : null };
}

const ACTIVE: IssueStatus[] = ACTIVE_STATUSES;

function counts(list: Issue[]): SeverityCounts {
  const c: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const i of list) c[i.severity] += 1;
  return c;
}

function projectView(p: Project): Project {
  const open = db.issues.filter((i) => i.project_id === p.id && ACTIVE.includes(i.status));
  const last = db.scans.filter((s) => s.project_id === p.id).sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
  return {
    ...p,
    open_by_severity: counts(open),
    past_sla: open.filter((i) => i.past_sla).length,
    last_scan: last ? { id: last.id, status: last.status, created_at: last.created_at, finished_at: last.finished_at } : null,
  };
}

// The caller is a security lead: mirror issuestate + rbac for what they may do.
function issueView(i: Issue): Issue {
  const mine = i.assignee?.id === db.me.id;
  const t: IssueStatus[] = [];
  if (i.status === "open") t.push("assigned");
  if (i.status === "assigned") t.push("open", ...(mine ? (["in_progress"] as IssueStatus[]) : []));
  if (i.status === "reopened") t.push("assigned", ...(mine ? (["in_progress"] as IssueStatus[]) : []));
  if (i.status === "in_progress" && mine) t.push("fixed");
  if (i.status === "fixed") t.push("verified");
  if (i.status === "false_positive") t.push("open");
  return {
    ...i,
    owasp: owaspOf(i),
    allowed_transitions: t,
    can_assign: true,
    can_request_exception: ACTIVE.includes(i.status) && !i.pending_exception_id,
  };
}

/** Moves a started scan along: queued → running → each scanner finishes a few seconds apart. */
function advance(s: Scan): Scan {
  const startedAt = (s as Scan & { _t?: number })._t;
  if (startedAt === undefined || !["queued", "running"].includes(s.status)) return s;
  const elapsed = db.now() - startedAt;
  if (elapsed < 3000) return s;
  // v0.7 wave 2: a pulled image arrives (or the pull fails) when the worker picks the scan up.
  const pullError = (s as Scan & { _pull?: string })._pull;
  if (s.pulled && pullError) {
    s.status = "failed";
    s.error_code = pullError;
    s.started_at ??= new Date(startedAt + 3000).toISOString();
    s.finished_at = new Date().toISOString();
    s.tool_runs = [];
    return s;
  }
  if (s.pulled && s.file_size === 0) s.file_size = 143 * 1024 * 1024;
  s.status = "running";
  s.started_at ??= new Date(startedAt + 3000).toISOString();
  const runs = s.tool_runs ?? [];
  runs.forEach((r, idx) => {
    const doneAt = 3000 + (idx + 1) * 3500;
    if (elapsed >= doneAt) {
      r.status = r.tool === "trivy" && s.file_name.includes("timeout") ? "timeout" : "succeeded";
      r.findings_count = r.status === "succeeded" ? (idx * 3 + 1) % 7 : null;
      r.duration_ms = 3500;
    } else if (elapsed >= doneAt - 3500) r.status = "running";
  });
  if (runs.every((r) => r.status !== "queued" && r.status !== "running")) {
    s.status = runs.some((r) => r.status !== "succeeded") ? "partial" : "completed";
    s.finished_at = new Date().toISOString();
    s.stats = { new: 2, fixed: 1, reopened: 0, total: 12, merged: 0 };
    // v0.8: an import read its report. Name the file …invalid…, …toolarge… or …screenfail… to
    // see IMPORT_INVALID, IMPORT_TOO_LARGE (both rejected) or IMPORT_SCREEN_FAILED (failed).
    if (s.kind === "import" && s.import) {
      const code = s.file_name.includes("invalid")
        ? "IMPORT_INVALID"
        : s.file_name.includes("toolarge")
          ? "IMPORT_TOO_LARGE"
          : s.file_name.includes("screenfail")
            ? "IMPORT_SCREEN_FAILED"
            : null;
      if (code) {
        s.status = "failed";
        s.error_code = code;
        s.tool_runs = [];
        s.stats = { new: 0, fixed: 0, reopened: 0, total: 0, merged: 0 };
        return s;
      }
      const run = runs[0];
      if (run) run.tool_version = s.import.tool === "codeql" ? "2.23.1" : "1.0.0";
      s.import = { ...s.import, tool_version: run?.tool_version ?? null, results: 9, dropped: 1, screened: 1 };
      s.stats = { new: 3, fixed: 0, reopened: 0, total: 8, merged: 0 };
      if (run) run.findings_count = 8;
      return s;
    }
    // An SBOM when Trivy finished (the server stores it from the same Trivy run).
    if (runs.some((r) => r.tool === "trivy" && r.status === "succeeded")) {
      s.sbom = { components: s.kind === "image" ? 388 : 176, size: s.kind === "image" ? 1_190_442 : 342_118, formats: ["cyclonedx-json", "spdx-json"] };
    }
    // Name a file …traversal….zip, …multiple….tar or …invalid….tar to see a rejection.
    const reject = s.file_name.includes("traversal")
      ? "ZIP_PATH_TRAVERSAL"
      : s.kind === "image" && s.file_name.includes("multiple")
        ? "IMAGE_MULTIPLE"
        : s.kind === "image" && s.file_name.includes("invalid")
          ? "IMAGE_INVALID"
          : null;
    // v0.8 wave 2: what a finished scan of source code looked at.
    if (!reject && s.kind === "source") s.coverage = db.sourceCoverage(s.tools);
    if (reject) {
      s.status = "failed";
      s.error_code = reject;
      s.tool_runs = [];
      s.sbom = null;
    }
  }
  return s;
}

/** The contract's patterns for v0.3 inputs. */
const IMAGE_TARGET = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/;
const SPDX_ID = /^(LicenseRef-)?[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$/;

function validateLicensePolicy(body: unknown): LicensePolicy {
  const b = (body ?? {}) as Record<string, unknown>;
  const fields: Record<string, string> = {};
  for (const k of Object.keys(b)) if (!["categories", "deny", "allow"].includes(k)) fields[k] = "unknown field";
  const cats = b.categories as Record<string, unknown> | undefined;
  if (!cats || typeof cats !== "object") fields.categories = "required";
  else {
    for (const c of LICENSE_CATEGORIES) {
      if (!LICENSE_ACTIONS.includes(cats[c] as never)) fields[`categories.${c}`] = "must be allow, review or block";
    }
    for (const k of Object.keys(cats)) if (!LICENSE_CATEGORIES.includes(k as never)) fields[`categories.${k}`] = "unknown category";
  }
  const lists: Record<"deny" | "allow", string[]> = { deny: [], allow: [] };
  for (const list of ["deny", "allow"] as const) {
    const v = b[list];
    if (!Array.isArray(v)) {
      fields[list] = "required";
      continue;
    }
    if (v.length > 100) fields[list] = "at most 100 licenses";
    const seen = new Set<string>();
    v.forEach((id, i) => {
      if (typeof id !== "string" || !SPDX_ID.test(id)) fields[`${list}[${i}]`] = "must be an SPDX license id";
      else if (seen.has(id.toLowerCase())) fields[`${list}[${i}]`] = "duplicate license";
      else seen.add(id.toLowerCase());
    });
    lists[list] = v.filter((x): x is string => typeof x === "string");
  }
  const overlap = lists.allow.findIndex((a) => lists.deny.some((d) => d.toLowerCase() === a.toLowerCase()));
  if (overlap >= 0 && !fields[`allow[${overlap}]`]) fields[`allow[${overlap}]`] = "also in deny";
  if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
  const categories = Object.fromEntries(LICENSE_CATEGORIES.map((c) => [c, cats![c]])) as LicensePolicy["categories"];
  const enabled = lists.deny.length > 0 || LICENSE_CATEGORIES.some((c) => categories[c] !== "allow");
  return { enabled, categories, deny: lists.deny, allow: lists.allow };
}

function findIssue(id: string): Issue {
  const i = db.issues.find((x) => x.id === id);
  if (!i) throw NOT_FOUND();
  return i;
}

function findProject(id: string): Project {
  const p = db.projects.find((x) => x.id === id);
  if (!p) throw NOT_FOUND();
  return p;
}

/** v0.4: projects and issues belong to one org (Acme Labs has LAB); another org's look missing. */
function inOrg(orgId: string, projectId: string): boolean {
  return db.orgOfProject(projectId) === orgId;
}
function orgProject(orgId: string, id: string): Project {
  const p = findProject(id);
  if (!inOrg(orgId, p.id)) throw NOT_FOUND();
  return p;
}

// ---- v0.4: component inventory ----

/** Like ecosystem.MatchName on the server: PyPI names per PEP 503, everything else lowercase
 *  (case-insensitive prefix search). */
function matchName(eco: string, name: string): string {
  return eco === "PyPI" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name.toLowerCase();
}

/** Projects whose components the caller sees: org admins and security leads every project,
 *  members only their own; archived projects never. */
function visibleProjects(orgId: string): Project[] {
  const role = callerRole(orgId);
  return db.projects.filter((p) => inOrg(orgId, p.id) && !p.archived_at && (role !== "member" || p.my_role !== null));
}

function isMalicious(eco: string, name: string, version: string): boolean {
  return db.maliciousPackages.some((m) => m.ecosystem === eco && matchName(eco, m.name) === matchName(eco, name) && (m.versions === "all" || m.versions.includes(version)));
}

/** Active Trivy issues on this package version in these projects (and target, when given). */
function openIssuesFor(projectIds: Set<string>, name: string, version: string, target?: string): number {
  return db.issues.filter(
    (i) =>
      projectIds.has(i.project_id) &&
      ACTIVE.includes(i.status) &&
      i.tool === "trivy" &&
      i.package_name === name &&
      i.package_version === version &&
      (target === undefined || i.target === target),
  ).length;
}

const ECOSYSTEM = /^[A-Za-z0-9.+_-]{1,32}$/;

function inventoryFilter(url: URL): (r: db.InventoryRow) => boolean {
  const sp = url.searchParams;
  const q = sp.get("q") ?? "";
  const eco = sp.get("ecosystem");
  const version = sp.get("version");
  const fields: Record<string, string> = {};
  if (q.length > 128) fields.q = "at most 128 characters";
  if (eco !== null && !ECOSYSTEM.test(eco)) fields.ecosystem = "not an ecosystem name";
  if (version !== null && version.length > 128) fields.version = "at most 128 characters";
  if (sp.has("malicious") && !["true", "false"].includes(sp.get("malicious")!)) fields.malicious = "true or false";
  if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
  const malicious = sp.get("malicious") === "true";
  return (r) =>
    (!q || matchName(r.ecosystem, r.name).startsWith(matchName(eco ?? r.ecosystem, q))) &&
    (!eco || r.ecosystem === eco) &&
    (!version || r.version === version) &&
    (!malicious || isMalicious(r.ecosystem, r.name, r.version));
}

const byName = (a: { name: string; ecosystem: string; version: string }, b: { name: string; ecosystem: string; version: string }) =>
  a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.ecosystem.localeCompare(b.ecosystem) || a.version.localeCompare(b.version);

function listComponents(orgId: string, url: URL) {
  const pid = url.searchParams.get("project_id");
  const visible = visibleProjects(orgId).filter((p) => !pid || p.id === pid);
  const ids = new Set(visible.map((p) => p.id));
  const keep = inventoryFilter(url);
  const groups = new Map<string, db.InventoryRow[]>();
  for (const r of db.inventory) {
    if (!ids.has(r.project_id) || !keep(r)) continue;
    const k = `${r.ecosystem}\u0000${matchName(r.ecosystem, r.name)}\u0000${r.version}`;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  const items: (ComponentSummary & { id: string })[] = [...groups.entries()].map(([k, rs]) => {
    const r = rs[0]!;
    const projects = new Set(rs.map((x) => x.project_id));
    return {
      id: k,
      ecosystem: r.ecosystem,
      name: r.name,
      version: r.version,
      purl: r.purl,
      licenses: [...new Set(rs.flatMap((x) => x.licenses))],
      projects: projects.size,
      targets: new Set(rs.map((x) => `${x.project_id}\u0000${x.target}`)).size,
      open_issues: openIssuesFor(projects, r.name, r.version),
      malicious: isMalicious(r.ecosystem, r.name, r.version),
    };
  });
  const { items: pageItems, next_cursor } = page(items.sort(byName), url);
  return { items: pageItems.map(({ id: _id, ...c }) => c), next_cursor };
}

/** GET /components/ecosystems: distinct (name, version) pairs per ecosystem in the visible
 *  inventory, most first. */
function componentEcosystems(orgId: string) {
  const ids = new Set(visibleProjects(orgId).map((p) => p.id));
  const pairs = new Map<string, Set<string>>();
  for (const r of db.inventory) {
    if (!ids.has(r.project_id)) continue;
    const set = pairs.get(r.ecosystem) ?? new Set<string>();
    set.add(`${matchName(r.ecosystem, r.name)}\u0000${r.version}`);
    pairs.set(r.ecosystem, set);
  }
  const items = [...pairs.entries()].map(([ecosystem, s]) => ({ ecosystem, components: s.size }));
  return { items: items.sort((a, b) => b.components - a.components || a.ecosystem.localeCompare(b.ecosystem)) };
}

function componentUsage(orgId: string, url: URL) {
  const sp = url.searchParams;
  const eco = sp.get("ecosystem") ?? "";
  const name = sp.get("name") ?? "";
  const version = sp.get("version") ?? "";
  const fields: Record<string, string> = {};
  if (!ECOSYSTEM.test(eco)) fields.ecosystem = "required";
  if (name.length < 1 || name.length > 256) fields.name = "1 to 256 characters";
  if (version.length < 1 || version.length > 128) fields.version = "1 to 128 characters";
  if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
  const visible = new Map(visibleProjects(orgId).map((p) => [p.id, p]));
  const items: (ComponentUsage & { id: string })[] = db.inventory
    .filter((r) => visible.has(r.project_id) && r.ecosystem === eco && matchName(eco, r.name) === matchName(eco, name) && r.version === version)
    .map((r) => {
      const p = visible.get(r.project_id)!;
      const s = db.scans.find((x) => x.id === r.scan_id)!;
      return {
        id: `${r.project_id}${r.target}${r.path}`,
        project_id: p.id,
        project_key: p.key,
        project_name: p.name,
        target: r.target,
        path: r.path,
        scan_id: s.id,
        scanned_at: s.finished_at ?? s.created_at,
        first_seen: r.first_seen,
      };
    })
    .sort((a, b) => a.project_key.localeCompare(b.project_key) || a.target.localeCompare(b.target) || a.path.localeCompare(b.path));
  const { items: pageItems, next_cursor } = page(items, url);
  return { items: pageItems.map(({ id: _id, ...u }) => u), next_cursor };
}

function projectComponents(orgId: string, p: Project, url: URL) {
  const sp = url.searchParams;
  if (sp.has("target") && sp.get("target")!.length > 255) throw new Fail(422, "VALIDATION_FAILED", { target: "at most 255 characters" });
  const keep = inventoryFilter(url);
  const target = sp.get("target");
  const items: (ProjectComponent & { id: string })[] = db.inventory
    .filter((r) => r.project_id === p.id && keep(r) && (target === null || r.target === target))
    .map((r) => ({
      id: `${r.target}${r.path}${r.ecosystem}${r.name}${r.version}`,
      ecosystem: r.ecosystem,
      name: r.name,
      version: r.version,
      purl: r.purl,
      licenses: r.licenses,
      target: r.target,
      path: r.path,
      first_seen: r.first_seen,
      open_issues: openIssuesFor(new Set([p.id]), r.name, r.version, r.target),
      malicious: isMalicious(r.ecosystem, r.name, r.version),
    }))
    // Malicious first, then by name: the tab is per project, so the most urgent rows lead.
    .sort((a, b) => Number(b.malicious) - Number(a.malicious) || byName(a, b));
  void orgId;
  const { items: pageItems, next_cursor } = page(items, url);
  return { items: pageItems.map(({ id: _id, ...c }) => c), next_cursor };
}

// ---- v0.6 wave 1: the org's own scan rules ----

/** view_results: anyone in the org reads the rules. */
function rulesOf(orgId: string): ScanRule[] {
  if (callerRole(orgId) === "none") throw NOT_FOUND();
  return (db.scanRules[orgId] ??= []);
}

/** manage_rules: org admins and security leads. */
function requireRules(orgId: string): ScanRule[] {
  const role = callerRole(orgId);
  if (role !== "org_admin" && role !== "security_lead") throw new Fail(403, "FORBIDDEN");
  return rulesOf(orgId);
}

function findRule(orgId: string, id: string): ScanRule {
  const r = rulesOf(orgId).find((x) => x.id === id);
  if (!r) throw NOT_FOUND();
  return r;
}

function checkRuleFields(orgId: string, b: Record<string, unknown>, fields: Record<string, string>) {
  if ("name" in b && (typeof b.name !== "string" || b.name.trim().length < 1 || b.name.length > 200)) fields.name = "1 to 200 characters";
  if ("body" in b && (typeof b.body !== "string" || b.body.length < 1 || b.body.length > 65536)) fields.body = "1 to 65536 characters";
  if ("project_ids" in b && b.project_ids !== null) {
    const ids = b.project_ids;
    if (!Array.isArray(ids) || ids.length > 200) fields.project_ids = "at most 200 projects";
    else
      ids.forEach((id, i) => {
        if (typeof id !== "string" || !db.projects.some((p) => p.id === id && inOrg(orgId, p.id))) fields[`project_ids[${i}]`] = "not a project in this org";
      });
  }
}

function versionOf(r: ScanRule): ScanRuleVersion {
  return { version: r.version, body: r.body, sha256: r.sha256, name: r.name, enabled: r.enabled, project_ids: r.project_ids, created_by: r.updated_by, created_at: r.updated_at };
}

/** A test is queued for 1.5 s, runs until 4 s, then shows its outcome. */
function advanceRuleTest(t: db.MockRuleTest): db.MockRuleTest {
  if (t._t === undefined || t.state === "done" || t.state === "failed") return t;
  const elapsed = db.now() - t._t;
  if (elapsed >= 4000 && t._outcome) {
    t.state = t._outcome.error ? "failed" : "done";
    t.error = t._outcome.error;
    t.findings = t._outcome.findings;
    t.finished_at = new Date().toISOString();
  } else if (elapsed >= 1500) t.state = "running";
  return t;
}

function ruleTestView({ _t: _a, _outcome: _b, _by: _c, ...t }: db.MockRuleTest): RuleTest {
  return t;
}

/** The org rules a new scan of `p` runs: the enabled ones whose scope has the project. */
function orgRulesFor(p: Project, tools: Scan["tools"]): Scan["org_rules"] {
  return (db.scanRules[db.orgOfProject(p.id)] ?? [])
    .filter((r) => r.enabled && tools.includes(r.tool) && (r.project_ids === null || r.project_ids.includes(p.id)))
    .map((r) => ({ rule_id: r.rule_id, tool: r.tool, version: r.version, sha256: r.sha256, scan_rule_id: r.id }));
}

// ---- v0.4 wave 2: webhooks and Slack ----

/** manage_integrations: org admins and security leads. */
function requireIntegrations(orgId: string): Webhook[] {
  const role = callerRole(orgId);
  if (role !== "org_admin" && role !== "security_lead") throw new Fail(403, "FORBIDDEN");
  return (db.webhooks[orgId] ??= []);
}

function findWebhook(orgId: string, id: string): Webhook {
  const w = requireIntegrations(orgId).find((x) => x.id === id);
  if (!w) throw NOT_FOUND();
  return w;
}

const SLACK_PREFIX = "https://hooks.slack.com/services/";
/** Like the server's checks on a webhook URL: https, no user info, not a private or internal
 *  address (the mock can't resolve names; it refuses the obvious ones), Slack's prefix. */
function checkWebhookUrl(kind: Webhook["kind"], raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length < 1 || raw.length > 2048) return "must be a URL of at most 2048 characters";
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "must be an absolute URL";
  }
  if (u.protocol !== "https:") return "must use https";
  if (u.username || u.password) return "must not contain user info";
  if (/^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|\[|metadata\.)|\.internal$|\.local$/i.test(u.hostname)) {
    return "resolves to a private address";
  }
  if (kind === "slack" && !raw.startsWith(SLACK_PREFIX)) return `Slack URLs start with ${SLACK_PREFIX}`;
  return null;
}

function checkWebhookFields(orgId: string, b: Record<string, unknown>, fields: Record<string, string>, kind: Webhook["kind"]) {
  if ("name" in b && (typeof b.name !== "string" || b.name.trim().length < 1 || b.name.length > 80)) fields.name = "1 to 80 characters";
  if ("url" in b) {
    const bad = checkWebhookUrl(kind, b.url);
    if (bad) fields.url = bad;
  }
  if ("events" in b) {
    const ev = b.events;
    if (!Array.isArray(ev) || ev.length < 1) fields.events = "at least one event";
    else if (ev.some((e) => !WEBHOOK_EVENT_TYPES.includes(e as never))) fields.events = "unknown event type";
    else if (new Set(ev).size !== ev.length) fields.events = "duplicate event";
  }
  if ("project_ids" in b) {
    const ids = b.project_ids;
    if (!Array.isArray(ids) || ids.length > 100) fields.project_ids = "at most 100 projects";
    else
      ids.forEach((id, i) => {
        if (typeof id !== "string" || !db.projects.some((p) => p.id === id && inOrg(orgId, p.id))) fields[`project_ids[${i}]`] = "not a project in this org";
      });
  }
  if ("min_severity" in b && b.min_severity !== null && !SEVERITIES.includes(b.min_severity as never)) fields.min_severity = "unknown severity";
}

/** A plainly fake signing secret, built at runtime (CLAUDE.md: no secret-shaped fixtures). */
function mockSigningSecret(): string {
  return `whsec_${btoa(`mock-signing-secret-${Math.random().toString(36).slice(2, 10)}`)}`;
}

/** A test delivery is answered a few seconds after it was queued (the relay fails, like its log). */
function advanceDelivery(orgId: string, webhookId: string, d: WebhookDelivery): WebhookDelivery {
  const t = (d as WebhookDelivery & { _t?: number })._t;
  if (t === undefined || d.state !== "pending" || db.now() - t < 3000) return d;
  const w = db.webhooks[orgId]?.find((x) => x.id === webhookId);
  const fails = w?.name === "Ticket relay";
  const at = new Date().toISOString();
  Object.assign(d, {
    state: fails ? "failed" : "delivered",
    attempts: 1,
    status_code: fails ? 500 : 200,
    error: fails ? "http_status" : null,
    last_attempt_at: at,
    delivered_at: fails ? null : at,
  });
  if (w) w.last_delivery = { at, state: d.state, status_code: d.status_code };
  return d;
}

function projectTargets(p: Project): { items: ProjectTarget[] } {
  const targets = new Set<string>();
  for (const s of db.scans) if (s.project_id === p.id) targets.add(s.target);
  for (const i of db.issues) if (i.project_id === p.id) targets.add(i.target);
  const items = [...targets]
    .sort((a, b) => (a === "" ? -1 : b === "" ? 1 : a.localeCompare(b)))
    .map((target) => {
      const last = db.scans.filter((s) => s.project_id === p.id && s.target === target).sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
      return {
        target,
        kind: (target === "" ? "source" : target === "(history)" ? "history" : target.startsWith(IMPORT_TARGET_PREFIX) ? "import" : "image") as ProjectTarget["kind"],
        last_scan_at: last?.created_at ?? null,
        open_issues: db.issues.filter((i) => i.project_id === p.id && i.target === target && ACTIVE.includes(i.status)).length,
      };
    });
  return { items };
}

function memberUser(userId: string) {
  const m = db.orgMembers.find((x) => x.user.id === userId);
  if (!m) throw new Fail(422, "VALIDATION_FAILED", { user_id: "not an org member" });
  return m;
}

function audit(action: string, target_type: string, target_id: string, data: unknown) {
  db.audit.unshift({ id: db.nextAuditId(), actor: { id: db.me.id, email: db.me.email, display_name: db.me.name ?? db.me.email }, action, target_type, target_id, ip: "127.0.0.1", data, created_at: new Date().toISOString() });
}

function orgOf(id: string | undefined) {
  if (id === db.ORG_ID) return db.org;
  if (id === db.ORG2_ID) return db.org2;
  throw NOT_FOUND();
}

/** The caller's org role from /me (so `?mock_role=` applies to the API too). */
function callerRole(orgId: string): OrgRole | "none" {
  return db.me.orgs.find((o) => o.id === orgId)?.role ?? "none";
}

/** Lowercase DNS name with at least one dot; labels don't start or end with a hyphen. */
const DNS_NAME = /^(?=[a-z0-9.-]{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const meRef = () => ({ id: db.me.id, email: db.me.email, display_name: db.me.name ?? db.me.email });

/** `manage_project_members` for the caller: security lead in Acme Engineering, else project owner. */
function canManageProject(orgId: string, p: Project): boolean {
  return orgOf(orgId).my_role !== "member" || p.my_role === "owner";
}

function prefsView(): { items: NotificationPref[] } {
  return { items: NOTIFICATION_TYPES.map((type) => ({ type, email: db.notificationPrefs[type] ?? type !== "scan.finished" })) };
}

const GLOB_MAX = 200;

function validateRules(p: Project, items: AssignRule[]): void {
  if (!Array.isArray(items) || items.length > 50) throw new Fail(422, "VALIDATION_FAILED", { items: "at most 50 rules" });
  const members = db.projectMembers[p.id] ?? [];
  items.forEach((r, i) => {
    const m = r.match ?? {};
    if (!m.path_glob && !m.tool && !m.severity_at_least) throw new Fail(422, "VALIDATION_FAILED", { [`items[${i}].match`]: "needs at least one matcher" });
    if (m.path_glob && m.path_glob.length > GLOB_MAX) throw new Fail(422, "VALIDATION_FAILED", { [`items[${i}].match.path_glob`]: "at most 200 characters" });
    // v0.8: a rule may match external (any imported result) too.
    if (m.tool && m.tool !== "external" && !TOOLS.some((t) => t === m.tool)) throw new Fail(422, "VALIDATION_FAILED", { [`items[${i}].match.tool`]: "unknown tool" });
    if (!members.some((x) => x.user.id === r.assignee_id)) throw new Fail(422, "VALIDATION_FAILED", { [`items[${i}].assignee_id`]: "not a project member" });
  });
}

// ---- v0.7 wave 2: registry credentials and pulled images ----

/** The server's validTools: Warden's own scanners, each once, at least one. */
function validTools(v: unknown): boolean {
  return Array.isArray(v) && v.length > 0 && new Set(v).size === v.length && v.every((t) => TOOLS.some((x) => x === t));
}
const IMAGE_TOOLS: Scan["tools"] = ["trivy", "gitleaks"];
/** The contract's patterns (RegistryCredential.host, PullScanRequest.image_ref). */
const REGISTRY_HOST = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{1,5})?$/;
const PULL_REF = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+@sha256:[0-9a-f]{64}$/;
/** Test calls per credential, for the 10-an-hour limit. */
const registryTests: Record<string, number[]> = {};

/** manage_registries: org admins and security leads. */
function requireRegistries(orgId: string): RegistryCredential[] {
  const role = callerRole(orgId);
  if (role !== "org_admin" && role !== "security_lead") throw new Fail(403, "FORBIDDEN");
  return (db.registries[orgId] ??= []);
}

function findRegistry(orgId: string, id: string): RegistryCredential {
  const c = requireRegistries(orgId).find((x) => x.id === id);
  if (!c) throw NOT_FOUND();
  return c;
}

function checkRegistryFields(b: Record<string, unknown>, fields: Record<string, string>) {
  if ("host" in b) {
    const h = b.host;
    if (typeof h !== "string" || h.length > 253 || !REGISTRY_HOST.test(h)) fields.host = "must be a lower case host name with a dot, and an optional port";
    else if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(h)) fields.host = "must be a host name, not an IP address";
  }
  if ("username" in b && (typeof b.username !== "string" || b.username.length < 1 || b.username.length > 256)) fields.username = "1 to 256 characters";
  if ("password" in b && (typeof b.password !== "string" || b.password.length < 1 || b.password.length > 4096)) fields.password = "1 to 4096 characters";
}

/** What signing in to a host gives in the mock: the refused credentials stay refused, hosts in
 *  internal zones are blocked, `.invalid` doesn't answer. */
function registryOutcome(host: string, current: RegistryError | null): RegistryError | null {
  const name = host.replace(/:\d+$/, "");
  if (/\.(internal|local)$/.test(name)) return "blocked";
  if (name.endsWith(".invalid")) return "unreachable";
  return current === "unauthorized" ? "unauthorized" : null;
}

/** Why a pull fails in the mock, from words in the reference (try ghcr.io/acme/private-app,
 *  …/missing, …/huge, …/arm-only, …/flaky, or a host under .internal), or the host's credentials. */
function pullOutcome(orgId: string, ref: string): string | null {
  const host = ref.slice(0, ref.indexOf("/"));
  const repo = ref.slice(host.length + 1, ref.indexOf("@"));
  if (/\.(internal|local)(:\d+)?$/.test(host)) return "PULL_BLOCKED";
  const cred = db.registries[orgId]?.find((c) => c.host === host);
  if (repo.includes("private") || cred?.last_error === "unauthorized") return "PULL_UNAUTHORIZED";
  if (repo.includes("missing")) return "PULL_NOT_FOUND";
  if (repo.includes("huge")) return "PULL_TOO_LARGE";
  if (repo.includes("arm")) return "PULL_PLATFORM";
  if (repo.includes("flaky")) return "PULL_FAILED";
  return null;
}

const O = "/orgs/([^/]+)";
const routes: [string, RegExp, Handler][] = [
  // ---- v0.5: the UI's OIDC settings (public) ----
  [
    "GET",
    /^\/web-config$/,
    () => {
      if (db.mockFlags.webConfig === "unavailable") throw new Fail(500, "INTERNAL");
      if (db.mockFlags.webConfig === "invalid") return { ...db.webConfig, issuer: "http://id.acme.example/realms/warden" };
      return db.webConfig;
    },
  ],
  ["GET", /^\/me$/, () => db.me],
  // ---- v0.2 notifications (own data only) ----
  [
    "GET",
    /^\/me\/notifications$/,
    (_m, url) => {
      const unread = url.searchParams.get("unread") === "true";
      const list = [...db.notifications].filter((n) => !unread || !n.read_at).sort((a, b) => b.created_at.localeCompare(a.created_at));
      return page(list, url);
    },
  ],
  ["GET", /^\/me\/notifications\/unread-count$/, () => ({ count: db.notifications.filter((n) => !n.read_at).length })],
  [
    "POST",
    /^\/me\/notifications\/read$/,
    (_m, _u, body) => {
      const b = body as { ids?: string[]; all?: boolean };
      const at = new Date().toISOString();
      if (b.all === true) {
        for (const n of db.notifications) n.read_at ??= at;
      } else {
        if (!Array.isArray(b.ids) || b.ids.length < 1 || b.ids.length > 200) throw new Fail(422, "VALIDATION_FAILED", { ids: "1 to 200 ids" });
        for (const n of db.notifications) if (b.ids.includes(n.id)) n.read_at ??= at;
      }
      return [204, null];
    },
  ],
  ["GET", /^\/me\/notification-prefs$/, () => prefsView()],
  [
    "PUT",
    /^\/me\/notification-prefs$/,
    (_m, _u, body) => {
      const items = (body as { items: NotificationPref[] }).items;
      for (const it of items) {
        if (!NOTIFICATION_TYPES.includes(it.type)) throw new Fail(422, "VALIDATION_FAILED", { type: "unknown notification type" });
        db.notificationPrefs[it.type] = it.email;
      }
      return prefsView();
    },
  ],
  ["GET", new RegExp(`^${O}$`), (m) => orgOf(m[1])],
  [
    "PATCH",
    new RegExp(`^${O}$`),
    (m, _u, body) => {
      const o = orgOf(m[1]);
      if (o.my_role !== "security_lead") throw new Fail(403, "FORBIDDEN");
      const b = body as UpdatePolicyBody;
      const fields: Record<string, string> = {};
      for (const k of ["critical", "high", "medium", "low"] as const) {
        const v = b.sla_days?.[k];
        if (!Number.isInteger(v) || v < 1 || v > 365) fields[`sla_days.${k}`] = "1 to 365 days";
      }
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const from = o.sla_days;
      o.sla_days = { ...b.sla_days };
      audit("org.policy_changed", "org", o.id, { from, to: o.sla_days, recompute_open: !!b.recompute_open });
      return o;
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/metrics$`),
    (_m, url) => {
      const days = Number(url.searchParams.get("days") ?? 30);
      if (!METRICS_DAYS.includes(days as MetricsDays)) throw new Fail(422, "VALIDATION_FAILED", { days: "30, 90 or 180" });
      const pid = url.searchParams.get("project_id");
      if (pid) findProject(pid);
      return db.metrics(days as MetricsDays, pid);
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/issues/counts$`),
    (m, url) => {
      const pid = url.searchParams.get("project_id");
      const active = db.issues.filter(
        (i) => ACTIVE.includes(i.status) && inOrg(m[1]!, i.project_id) && (!pid || i.project_id === pid) && qualityFilter(url.searchParams)(i),
      );
      return {
        active: active.length,
        mine: active.filter((i) => i.assignee?.id === db.me.id).length,
        past_sla: active.filter((i) => i.past_sla).length,
        secrets: active.filter((i) => i.tool === "gitleaks").length,
        kev: active.filter((i) => i.kev).length,
        licenses: active.filter((i) => i.tool === "trivy" && i.rule_id.startsWith("license:")).length,
        malicious: active.filter((i) => i.tool === "trivy" && i.rule_id.startsWith("malicious:")).length,
      };
    },
  ],
  // ---- v0.8 wave 2: compliance, upgrades and the gate's completeness ----
  [
    "GET",
    new RegExp(`^${O}/compliance$`),
    (m, url) => {
      const standard = url.searchParams.get("standard");
      if (!standard || !COMPLIANCE_STANDARDS.includes(standard)) throw new Fail(422, "VALIDATION_FAILED", { standard: "owasp-2021, cwe-top25 or pci-dss-4" });
      const pid = url.searchParams.get("project_id");
      if (pid) orgProject(m[1]!, pid);
      return complianceOf(
        standard as ComplianceStandard,
        db.issues.filter((i) => ACTIVE.includes(i.status) && inOrg(m[1]!, i.project_id) && (!pid || i.project_id === pid)),
      );
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/projects/([^/]+)/upgrades$`),
    (m) => {
      const p = orgProject(m[1]!, m[2]!);
      return { items: upgradesOf(db.issues.filter((i) => i.project_id === p.id && ACTIVE.includes(i.status) && i.tool === "trivy" && kindOf(i.rule_id) === "vulnerability")) };
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/scans/([^/]+)/gate$`),
    (m, url) => {
      const s = db.scans.find((x) => x.id === m[2]);
      if (!s) throw NOT_FOUND();
      advance(s);
      const failOn = (url.searchParams.get("fail_on") ?? "high") as Severity;
      if (!SEVERITIES.includes(failOn) || failOn === "info") throw new Fail(422, "VALIDATION_FAILED", { fail_on: "critical, high, medium or low" });
      const failOnIncomplete = url.searchParams.get("fail_on_incomplete") ?? "true";
      if (!["true", "false"].includes(failOnIncomplete)) throw new Fail(422, "VALIDATION_FAILED", { fail_on_incomplete: "true or false" });
      const failOnKev = url.searchParams.get("fail_on_kev") === "true";
      const ignore = url.searchParams.getAll("ignore_context") as Gate["ignore_context"];
      if (ignore.some((c) => !["test", "vendored", "generated"].includes(c))) throw new Fail(422, "VALIDATION_FAILED", { ignore_context: "test, vendored or generated" });
      const found = db.issues.filter((i) => i.project_id === s.project_id && i.target === s.target && ACTIVE.includes(i.status));
      const active = found.filter((i) => !(ignore as string[]).includes(i.code_context));
      const blocking = active.filter((i) => SEVERITIES.indexOf(i.severity) <= SEVERITIES.indexOf(failOn) || (failOnKev && i.kev));
      const finished = !["pending_upload", "queued", "running"].includes(s.status);
      const incomplete = s.tools.filter((t) => s.tool_runs?.find((r) => r.tool === t)?.status !== "succeeded");
      const complete = incomplete.length === 0;
      const gate: Gate = {
        scan_id: s.id,
        status: s.status,
        finished,
        fail_on: failOn,
        pass: finished && ["completed", "partial"].includes(s.status) && blocking.length === 0 && (complete || failOnIncomplete === "false"),
        counts: counts(active),
        blocking: blocking.slice(0, 100).map(summary),
        fail_on_kev: failOnKev,
        kev: active.filter((i) => i.kev).length,
        blocking_new: [],
        complete,
        incomplete_tools: incomplete,
        fail_on_incomplete: failOnIncomplete === "true",
        ignore_context: [...new Set(ignore)],
        ignored: [...new Set(ignore)].map((c) => {
          const out = found.filter((i) => i.code_context === c);
          return { code_context: c, counts: counts(out), kev: out.filter((i) => i.kev).length };
        }),
      };
      return gate;
    },
  ],
  // ---- v0.3 license policy (any member reads, security lead writes) and vulnerability data ----
  [
    "GET",
    new RegExp(`^${O}/license-policy$`),
    (m) => {
      const p = db.licensePolicies[m[1]!];
      if (!p) throw NOT_FOUND();
      return p;
    },
  ],
  [
    "PUT",
    new RegExp(`^${O}/license-policy$`),
    (m, _u, body) => {
      const orgId = m[1]!;
      if (callerRole(orgId) !== "security_lead") throw new Fail(403, "FORBIDDEN");
      const next = validateLicensePolicy(body);
      const from = db.licensePolicies[orgId];
      db.licensePolicies[orgId] = next;
      if (JSON.stringify(from) !== JSON.stringify(next)) audit("org.license_policy_changed", "org", orgId, { from, to: next });
      return next;
    },
  ],
  ["GET", new RegExp(`^${O}/vuln-data$`), () => db.vulnData()],
  [
    "GET",
    new RegExp(`^${O}/scans/([^/]+)/sbom$`),
    (m, url) => {
      const format = url.searchParams.get("format") ?? "cyclonedx";
      if (format !== "cyclonedx" && format !== "spdx") throw new Fail(422, "VALIDATION_FAILED", { format: "cyclonedx or spdx" });
      const s = db.scans.find((x) => x.id === m[2]);
      const wire = format === "spdx" ? "spdx-json" : "cyclonedx-json";
      if (!s || !s.sbom || !s.sbom.formats.includes(wire)) throw NOT_FOUND();
      // The SPDX file is a little larger than the CycloneDX one for the same components.
      const size = format === "spdx" ? Math.round(s.sbom.size * 1.37) : s.sbom.size;
      return {
        // Never followed in mock mode (there is no object store); shaped like a presigned GET.
        url: `https://storage.mock.invalid/warden/sboms/${m[1]}/${s.id}.${format === "spdx" ? "spdx" : "cdx"}.json?X-Amz-Expires=300&X-Amz-Signature=mock`,
        expires_at: new Date(db.now() + 5 * 60_000).toISOString(),
        format: wire,
        size,
        sha256: db.fakeSha256(size),
        components: s.sbom.components,
      };
    },
  ],
  // ---- v0.4 component inventory ----
  ["GET", new RegExp(`^${O}/components$`), (m, url) => listComponents(m[1]!, url)],
  ["GET", new RegExp(`^${O}/components/usage$`), (m, url) => componentUsage(m[1]!, url)],
  ["GET", new RegExp(`^${O}/projects/([^/]+)/components$`), (m, url) => projectComponents(m[1]!, orgProject(m[1]!, m[2]!), url)],
  ["GET", new RegExp(`^${O}/projects/([^/]+)/targets$`), (m) => projectTargets(orgProject(m[1]!, m[2]!))],
  // v0.5 wave 2: every visible project's targets (the issue list's visibility), ?kind=.
  [
    "GET",
    new RegExp(`^${O}/targets$`),
    (m, url) => {
      const kind = url.searchParams.get("kind");
      if (kind !== null && !["source", "image", "history", "import"].includes(kind)) throw new Fail(422, "VALIDATION_FAILED", { kind: "source, image, history or import" });
      const items = [...visibleProjects(m[1]!)]
        .sort((a, b) => a.key.localeCompare(b.key))
        .flatMap((p) => projectTargets(p).items.map((t) => ({ project_id: p.id, project_key: p.key, project_name: p.name, ...t })))
        .filter((t) => !kind || t.kind === kind);
      return { items };
    },
  ],
  // v0.5 wave 2: the ecosystems in the visible inventory, most components first.
  ["GET", new RegExp(`^${O}/components/ecosystems$`), (m) => componentEcosystems(m[1]!)],
  // ---- v0.6 wave 1: the org's own scan rules ----
  [
    "GET",
    new RegExp(`^${O}/scan-rules$`),
    (m, url) => {
      const list = rulesOf(m[1]!);
      const tool = url.searchParams.get("tool");
      if (tool !== null && !SCAN_RULE_TOOLS.includes(tool as ScanRuleTool)) throw new Fail(422, "VALIDATION_FAILED", { tool: "opengrep or gitleaks" });
      return { items: list.filter((r) => !tool || r.tool === tool) };
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/scan-rules$`),
    (m, _u, body) => {
      const list = requireRules(m[1]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      for (const k of Object.keys(b)) if (!["tool", "name", "body", "enabled", "project_ids"].includes(k)) fields[k] = "unknown field";
      const tool = SCAN_RULE_TOOLS.includes(b.tool as ScanRuleTool) ? (b.tool as ScanRuleTool) : null;
      if (!tool) fields.tool = "opengrep or gitleaks";
      for (const k of ["name", "body"]) if (!(k in b)) fields[k] = "required";
      checkRuleFields(m[1]!, b, fields);
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const parsed = parseRule(tool!, b.body as string);
      if (parsed.problems.length) throw new Fail(422, "RULE_INVALID", undefined, { problems: parsed.problems });
      if (list.some((r) => r.tool === tool && r.key === parsed.key) || list.filter((r) => r.tool === tool).length >= 200) throw new Fail(409, "CONFLICT");
      const at = new Date().toISOString();
      const r: ScanRule = {
        id: db.uuid(),
        tool: tool!,
        key: parsed.key!,
        rule_id: `org.${parsed.key}`,
        name: (b.name as string).trim(),
        body: parsed.canonical!,
        sha256: db.mockBodySha(parsed.canonical!),
        version: 1,
        enabled: b.enabled !== false,
        severity: parsed.severity!,
        project_ids: (b.project_ids as string[] | null | undefined) ?? null,
        created_by: meRef(),
        updated_by: meRef(),
        created_at: at,
        updated_at: at,
      };
      list.unshift(r);
      db.scanRuleVersions[r.id] = [versionOf(r)];
      audit("scan_rule.created", "scan_rule", r.id, { tool: r.tool, key: r.key, sha256: r.sha256 });
      return [201, r];
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/scan-rules/validate$`),
    (m, _u, body) => {
      requireRules(m[1]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const tool = SCAN_RULE_TOOLS.includes(b.tool as ScanRuleTool) ? (b.tool as ScanRuleTool) : null;
      if (!tool || typeof b.body !== "string") throw new Fail(422, "VALIDATION_FAILED", { ...(tool ? {} : { tool: "opengrep or gitleaks" }), ...(typeof b.body === "string" ? {} : { body: "required" }) });
      const parsed = parseRule(tool, b.body);
      return { ok: parsed.problems.length === 0, key: parsed.key, severity: parsed.severity, body: parsed.canonical, problems: parsed.problems };
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/scan-rules/tests$`),
    (m, _u, body) => {
      requireRules(m[1]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      const tool = SCAN_RULE_TOOLS.includes(b.tool as ScanRuleTool) ? (b.tool as ScanRuleTool) : null;
      if (!tool) fields.tool = "opengrep or gitleaks";
      if (typeof b.body !== "string" || !b.body) fields.body = "required";
      if (typeof b.filename !== "string" || !/^[A-Za-z0-9._-]{1,255}$/.test(b.filename)) fields.filename = "letters, digits, '.', '_' and '-' only";
      if (typeof b.snippet !== "string") fields.snippet = "required";
      else if (new TextEncoder().encode(b.snippet).length > 65536) fields.snippet = "at most 64 KiB";
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const hourAgo = new Date(db.now() - 3_600_000).toISOString();
      if (Object.values(db.ruleTests).filter((t) => t._by === db.me.id && t.created_at >= hourAgo && t._t !== undefined).length >= 20) {
        throw new Fail(429, "RATE_LIMITED");
      }
      const parsed = parseRule(tool!, b.body as string);
      if (parsed.problems.length) throw new Fail(422, "RULE_INVALID", undefined, { problems: parsed.problems });
      // Like the server: the outcome is all that is kept; the snippet is dropped here.
      const outcome = fakeTest(parsed, b.filename as string, b.snippet as string);
      const t: db.MockRuleTest = { id: db.uuid(), state: "queued", findings: [], error: null, created_at: new Date().toISOString(), finished_at: null, _t: db.now(), _outcome: outcome, _by: db.me.id };
      db.ruleTests[t.id] = t;
      return [202, ruleTestView(t)];
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/scan-rules/tests/([^/]+)$`),
    (m) => {
      requireRules(m[1]!);
      const t = db.ruleTests[m[2]!];
      // Its creator only; anyone else gets the same 404 as for a missing test.
      if (!t || t._by !== db.me.id) throw NOT_FOUND();
      return ruleTestView(advanceRuleTest(t));
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/scan-rules/([^/]+)$`),
    (m) => {
      const r = findRule(m[1]!, m[2]!);
      const view = { ...r };
      // mock: "Unsafe YAML load" is changed by Huy right after someone first opens it.
      if (db.raceOnce.delete(r.id)) {
        r.project_ids = null;
        r.version += 1;
        r.updated_by = db.users.huy;
        r.updated_at = new Date().toISOString();
        db.scanRuleVersions[r.id]!.unshift(versionOf(r));
      }
      return view;
    },
  ],
  [
    "PATCH",
    new RegExp(`^${O}/scan-rules/([^/]+)$`),
    (m, _u, body) => {
      requireRules(m[1]!);
      const r = findRule(m[1]!, m[2]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      const keys = Object.keys(b).filter((k) => k !== "version");
      for (const k of keys) if (!["name", "body", "enabled", "project_ids"].includes(k)) fields[k] = "unknown field";
      if (typeof b.version !== "number") fields.version = "required";
      if (keys.length === 0) fields.body = "nothing to change";
      if ("enabled" in b && typeof b.enabled !== "boolean") fields.enabled = "true or false";
      checkRuleFields(m[1]!, b, fields);
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      if (b.version !== r.version) throw new Fail(409, "VERSION_CONFLICT");
      if (typeof b.body === "string") {
        const parsed = parseRule(r.tool, b.body);
        if (parsed.problems.length) throw new Fail(422, "RULE_INVALID", undefined, { problems: parsed.problems });
        if (parsed.key !== r.key && rulesOf(m[1]!).some((x) => x.tool === r.tool && x.key === parsed.key)) throw new Fail(409, "CONFLICT");
        r.key = parsed.key!;
        r.rule_id = `org.${parsed.key}`;
        r.body = parsed.canonical!;
        r.sha256 = db.mockBodySha(r.body);
        r.severity = parsed.severity!;
      }
      if (typeof b.name === "string") r.name = b.name.trim();
      if ("project_ids" in b) r.project_ids = (b.project_ids as string[] | null) ?? null;
      const toggled = typeof b.enabled === "boolean" && b.enabled !== r.enabled;
      if (typeof b.enabled === "boolean") r.enabled = b.enabled;
      r.version += 1;
      r.updated_by = meRef();
      r.updated_at = new Date().toISOString();
      db.scanRuleVersions[r.id]!.unshift(versionOf(r));
      audit(toggled && keys.length === 1 ? (r.enabled ? "scan_rule.enabled" : "scan_rule.disabled") : "scan_rule.updated", "scan_rule", r.id, { tool: r.tool, key: r.key, sha256: r.sha256 });
      return r;
    },
  ],
  [
    "DELETE",
    new RegExp(`^${O}/scan-rules/([^/]+)$`),
    (m, url) => {
      requireRules(m[1]!);
      const r = findRule(m[1]!, m[2]!);
      const version = Number(url.searchParams.get("version"));
      if (!Number.isInteger(version) || version < 1) throw new Fail(422, "VALIDATION_FAILED", { version: "required" });
      if (version !== r.version) throw new Fail(409, "VERSION_CONFLICT");
      const list = rulesOf(m[1]!);
      list.splice(list.indexOf(r), 1);
      // Its issues stay as they are; they only lose the rule's name and id.
      for (const i of db.issues) if (i.org_rule?.scan_rule_id === r.id) i.org_rule = { rule_id: i.org_rule.rule_id, name: null, scan_rule_id: null };
      audit("scan_rule.deleted", "scan_rule", r.id, { tool: r.tool, key: r.key, sha256: r.sha256 });
      return [204, null];
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/scan-rules/([^/]+)/versions$`),
    (m, url) => {
      const r = findRule(m[1]!, m[2]!);
      const all = db.scanRuleVersions[r.id] ?? [];
      const limit = Math.min(Number(url.searchParams.get("limit")) || PAGE, 200);
      const start = Number(url.searchParams.get("cursor") ?? 0) || 0;
      return { items: all.slice(start, start + limit), next_cursor: start + limit < all.length ? String(start + limit) : null };
    },
  ],
  // ---- v0.4 wave 2: webhooks and Slack (manage_integrations) ----
  ["GET", new RegExp(`^${O}/webhooks$`), (m) => ({ items: requireIntegrations(m[1]!), available: !db.mockFlags.integrationsUnavailable })],
  [
    "POST",
    new RegExp(`^${O}/webhooks$`),
    (m, _u, body) => {
      const list = requireIntegrations(m[1]!);
      const b = (body ?? {}) as Record<string, unknown>;
      if (db.mockFlags.integrationsUnavailable) throw new Fail(409, "SECRETS_KEY_MISSING");
      if (list.length >= 20) throw new Fail(409, "WEBHOOK_LIMIT");
      const fields: Record<string, string> = {};
      for (const k of Object.keys(b)) if (!["kind", "name", "url", "events", "project_ids", "min_severity"].includes(k)) fields[k] = "unknown field";
      const kind = b.kind === "slack" || b.kind === "generic" ? b.kind : null;
      if (!kind) fields.kind = "slack or generic";
      for (const k of ["name", "url", "events"]) if (!(k in b)) fields[k] = "required";
      checkWebhookFields(m[1]!, b, fields, kind ?? "generic");
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const url = new URL(b.url as string);
      const at = new Date().toISOString();
      const w: Webhook = {
        id: db.uuid(),
        kind: kind!,
        name: (b.name as string).trim(),
        url_hint: `${url.protocol}//${url.host}`,
        events: WEBHOOK_EVENT_TYPES.filter((e) => (b.events as string[]).includes(e)),
        project_ids: (b.project_ids as string[] | undefined) ?? [],
        min_severity: (b.min_severity as Webhook["min_severity"] | undefined) ?? null,
        enabled: true,
        disabled_reason: null,
        consecutive_failures: 0,
        last_delivery: null,
        created_by: meRef(),
        created_at: at,
        updated_at: at,
      };
      list.push(w);
      db.deliveries[w.id] = [];
      audit("webhook.created", "webhook", w.id, { name: w.name, kind: w.kind, url_hint: w.url_hint, events: w.events });
      return [201, { webhook: w, secret: w.kind === "generic" ? mockSigningSecret() : null }];
    },
  ],
  ["GET", new RegExp(`^${O}/webhooks/([^/]+)$`), (m) => findWebhook(m[1]!, m[2]!)],
  [
    "PATCH",
    new RegExp(`^${O}/webhooks/([^/]+)$`),
    (m, _u, body) => {
      const w = findWebhook(m[1]!, m[2]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      const keys = Object.keys(b);
      if (keys.length === 0) fields.body = "nothing to change";
      for (const k of keys) if (!["name", "url", "events", "project_ids", "min_severity", "enabled"].includes(k)) fields[k] = "unknown field";
      if ("enabled" in b && typeof b.enabled !== "boolean") fields.enabled = "true or false";
      checkWebhookFields(m[1]!, b, fields, w.kind);
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      if (typeof b.name === "string") w.name = b.name.trim();
      if (typeof b.url === "string") {
        const url = new URL(b.url);
        w.url_hint = `${url.protocol}//${url.host}`;
      }
      if (Array.isArray(b.events)) w.events = WEBHOOK_EVENT_TYPES.filter((e) => (b.events as string[]).includes(e));
      if (Array.isArray(b.project_ids)) w.project_ids = b.project_ids as string[];
      if ("min_severity" in b) w.min_severity = (b.min_severity as Webhook["min_severity"]) ?? null;
      if (b.enabled === true) {
        w.enabled = true;
        w.disabled_reason = null;
        w.consecutive_failures = 0;
      } else if (b.enabled === false) {
        w.enabled = false;
        w.disabled_reason = null;
      }
      w.updated_at = new Date().toISOString();
      audit("webhook.updated", "webhook", w.id, { name: w.name, fields: keys });
      return w;
    },
  ],
  [
    "DELETE",
    new RegExp(`^${O}/webhooks/([^/]+)$`),
    (m) => {
      const w = findWebhook(m[1]!, m[2]!);
      const list = db.webhooks[m[1]!]!;
      list.splice(list.indexOf(w), 1);
      delete db.deliveries[w.id];
      audit("webhook.deleted", "webhook", w.id, { name: w.name, kind: w.kind });
      return [204, null];
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/webhooks/([^/]+)/rotate-secret$`),
    (m) => {
      const w = findWebhook(m[1]!, m[2]!);
      if (w.kind !== "generic") throw new Fail(422, "VALIDATION_FAILED", { kind: "Slack webhooks have no signing secret" });
      audit("webhook.secret_rotated", "webhook", w.id, { name: w.name });
      return { secret: mockSigningSecret() };
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/webhooks/([^/]+)/test$`),
    (m) => {
      const w = findWebhook(m[1]!, m[2]!);
      const log = (db.deliveries[w.id] ??= []);
      const hourAgo = new Date(db.now() - 3_600_000).toISOString();
      if (log.filter((d) => d.type === "webhook.test" && d.created_at >= hourAgo).length >= 10) throw new Fail(429, "RATE_LIMITED");
      const d: WebhookDelivery = {
        id: db.uuid(),
        type: "webhook.test",
        state: "pending",
        attempts: 0,
        status_code: null,
        error: null,
        created_at: new Date().toISOString(),
        last_attempt_at: null,
        next_attempt_at: new Date().toISOString(),
        delivered_at: null,
      };
      (d as WebhookDelivery & { _t?: number })._t = db.now();
      log.unshift(d);
      return [202, d];
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/webhooks/([^/]+)/deliveries$`),
    (m, url) => {
      const w = findWebhook(m[1]!, m[2]!);
      const state = url.searchParams.get("state");
      // v0.5 wave 2: ?state=pending|delivered|failed.
      if (state !== null && !["pending", "delivered", "failed"].includes(state)) throw new Fail(422, "VALIDATION_FAILED", { state: "pending, delivered or failed" });
      const log = (db.deliveries[w.id] ?? []).map((d) => advanceDelivery(m[1]!, w.id, d)).filter((d) => !state || d.state === state);
      const { items, next_cursor } = page(log, url);
      return { items: items.map(({ _t: _omit, ...d }: WebhookDelivery & { _t?: number }) => d), next_cursor };
    },
  ],
  // ---- v0.7 wave 2: registry credentials (manage_registries). The password is checked and
  // dropped: the mock keeps none, and no answer contains one. ----
  ["GET", new RegExp(`^${O}/registries$`), (m) => ({ items: [...requireRegistries(m[1]!)].sort((a, b) => a.host.localeCompare(b.host)) })],
  [
    "POST",
    new RegExp(`^${O}/registries$`),
    (m, _u, body) => {
      const list = requireRegistries(m[1]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      for (const k of Object.keys(b)) if (!["host", "username", "password"].includes(k)) fields[k] = "unknown field";
      for (const k of ["host", "username", "password"]) if (!(k in b)) fields[k] = "required";
      checkRegistryFields(b, fields);
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      if (db.mockFlags.registries === "unavailable") throw new Fail(409, "SECRETS_KEY_MISSING");
      if (list.length >= 20 || list.some((c) => c.host === b.host)) throw new Fail(409, "CONFLICT");
      const at = new Date().toISOString();
      const c: RegistryCredential = {
        id: db.uuid(),
        host: b.host as string,
        username: b.username as string,
        created_by: meRef(),
        created_at: at,
        updated_at: at,
        last_used_at: null,
        last_error: null,
      };
      list.push(c);
      audit("registry.created", "registry", c.id, { host: c.host, username: c.username });
      return [201, c];
    },
  ],
  [
    "PATCH",
    new RegExp(`^${O}/registries/([^/]+)$`),
    (m, _u, body) => {
      const c = findRegistry(m[1]!, m[2]!);
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      const keys = Object.keys(b);
      if (keys.length === 0) fields.body = "nothing to change";
      for (const k of keys) if (!["username", "password"].includes(k)) fields[k] = "unknown field";
      checkRegistryFields(b, fields);
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      if (db.mockFlags.registries === "unavailable") throw new Fail(409, "SECRETS_KEY_MISSING");
      if (typeof b.username === "string") c.username = b.username;
      // New credentials: the last failure no longer says anything about them.
      c.last_error = null;
      c.updated_at = new Date().toISOString();
      audit("registry.updated", "registry", c.id, { host: c.host, username: c.username, fields: keys });
      return c;
    },
  ],
  [
    "DELETE",
    new RegExp(`^${O}/registries/([^/]+)$`),
    (m) => {
      const c = findRegistry(m[1]!, m[2]!);
      const list = db.registries[m[1]!]!;
      list.splice(list.indexOf(c), 1);
      audit("registry.deleted", "registry", c.id, { host: c.host, username: c.username });
      return [204, null];
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/registries/([^/]+)/test$`),
    (m) => {
      const c = findRegistry(m[1]!, m[2]!);
      const hourAgo = db.now() - 3_600_000;
      const calls = (registryTests[c.id] ?? []).filter((t) => t > hourAgo);
      if (calls.length >= 10) throw new Fail(429, "RATE_LIMITED");
      registryTests[c.id] = [...calls, db.now()];
      const error = registryOutcome(c.host, c.last_error);
      c.last_error = error;
      return { ok: error === null, error };
    },
  ],
  // ---- v0.2 API tokens ----
  [
    "GET",
    new RegExp(`^${O}/projects/([^/]+)/tokens$`),
    (m) => {
      const p = findProject(m[2]!);
      if (!canManageProject(m[1]!, p)) throw NOT_FOUND();
      return { items: [...(db.tokens[p.id] ?? [])].sort((a, b) => b.created_at.localeCompare(a.created_at)) };
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/projects/([^/]+)/tokens$`),
    (m, _u, body) => {
      const p = findProject(m[2]!);
      if (!canManageProject(m[1]!, p)) throw NOT_FOUND();
      // Creating also needs run_scan: the token scans as its creator.
      const role = orgOf(m[1]).my_role;
      if (role !== "security_lead" && p.my_role !== "owner" && p.my_role !== "developer") throw new Fail(403, "FORBIDDEN");
      const b = body as CreateTokenBody;
      const fields: Record<string, string> = {};
      const name = (b.name ?? "").trim();
      if (name.length < 1 || name.length > 80) fields.name = "1 to 80 characters";
      if (!Array.isArray(b.scopes) || b.scopes.length < 1 || b.scopes.some((x) => x !== "scan:write" && x !== "issues:read")) fields.scopes = "at least one of scan:write, issues:read";
      if (!Number.isInteger(b.expires_in_days) || b.expires_in_days < 1 || b.expires_in_days > 365) fields.expires_in_days = "1 to 365 days";
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const prefix = db.base32(8);
      const t: ApiToken = {
        id: db.uuid(),
        name,
        prefix,
        scopes: b.scopes,
        created_by: meRef(),
        created_at: new Date().toISOString(),
        expires_at: new Date(db.now() + b.expires_in_days * 86_400_000).toISOString(),
        last_used_at: null,
        revoked_at: null,
      };
      (db.tokens[p.id] ??= []).unshift(t);
      audit("token.created", "project", p.id, { project_key: p.key, name, prefix, scopes: b.scopes });
      // Like the server: the secret goes back once and is not kept (the mock keeps nothing).
      // Valid base32 of the right length, but plainly fake, so screenshots never show a
      // real-looking token.
      return [201, { token: t, secret: `wdn_${prefix}_${"mocksecret".repeat(6).slice(0, 52)}` }];
    },
  ],
  [
    "DELETE",
    new RegExp(`^${O}/projects/([^/]+)/tokens/([^/]+)$`),
    (m) => {
      const p = findProject(m[2]!);
      if (!canManageProject(m[1]!, p)) throw NOT_FOUND();
      const t = (db.tokens[p.id] ?? []).find((x) => x.id === m[3]);
      if (!t) throw NOT_FOUND();
      if (!t.revoked_at) {
        t.revoked_at = new Date().toISOString();
        audit("token.revoked", "project", p.id, { project_key: p.key, name: t.name, prefix: t.prefix, scopes: t.scopes });
      }
      return [204, null];
    },
  ],
  // ---- v0.2 auto-assign rules and archiving ----
  ["GET", new RegExp(`^${O}/projects/([^/]+)/assign-rules$`), (m) => ({ items: db.assignRules[findProject(m[2]!).id] ?? [] })],
  [
    "PUT",
    new RegExp(`^${O}/projects/([^/]+)/assign-rules$`),
    (m, _u, body) => {
      const p = findProject(m[2]!);
      if (!canManageProject(m[1]!, p)) throw new Fail(403, "FORBIDDEN");
      const items = (body as { items: AssignRule[] }).items;
      validateRules(p, items);
      db.assignRules[p.id] = items;
      return { items };
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/projects/([^/]+)/(archive|unarchive)$`),
    (m) => {
      const p = findProject(m[2]!);
      if (orgOf(m[1]).my_role === "member") throw new Fail(403, "FORBIDDEN");
      const archive = m[3] === "archive";
      if (archive && !p.archived_at) p.archived_at = new Date().toISOString();
      if (!archive) p.archived_at = null;
      audit(archive ? "project.archived" : "project.unarchived", "project", p.id, { project_key: p.key, name: p.name });
      return projectView(p);
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/summary$`),
    (m) => {
      const open = db.issues.filter((i) => ACTIVE.includes(i.status) && inOrg(m[1]!, i.project_id));
      return {
        open_issues: open.length,
        critical_high_open: open.filter((i) => i.severity === "critical" || i.severity === "high").length,
        past_sla: open.filter((i) => i.past_sla).length,
        exceptions_pending: db.exceptions.filter((e) => e.status === "pending").length,
      };
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/members$`),
    () => ({
      items: db.orgMembers.map((m) => ({
        ...m,
        projects: Object.entries(db.projectMembers).flatMap(([pid, list]) =>
          list.filter((x) => x.user.id === m.user.id).map((x) => ({ id: pid, key: findProject(pid).key, role: x.role })),
        ),
      })),
    }),
  ],
  // ---- Sign-in settings and policy (org admin, security lead read; org admin writes) ----
  [
    "GET",
    new RegExp(`^${O}/sign-in$`),
    (m) => {
      if (!["org_admin", "security_lead"].includes(callerRole(m[1]!))) throw new Fail(403, "FORBIDDEN");
      const s = db.signIn[m[1]!];
      if (!s) throw NOT_FOUND();
      return s;
    },
  ],
  [
    "PUT",
    new RegExp(`^${O}/sign-in-policy$`),
    (m, _u, body) => {
      const orgId = m[1]!;
      const role = callerRole(orgId);
      if (role !== "org_admin") throw new Fail(403, "FORBIDDEN");
      const current = db.signIn[orgId];
      if (!current) throw NOT_FOUND();
      const b = (body ?? {}) as { mfa_roles?: unknown; allowed_email_domains?: unknown };
      const fields: Record<string, string> = {};
      const extra = Object.keys(b).filter((k) => k !== "mfa_roles" && k !== "allowed_email_domains");
      for (const k of extra) fields[k] = "unknown field";
      const roles = b.mfa_roles;
      if (!Array.isArray(roles)) fields.mfa_roles = "required";
      else if (roles.some((r) => !ORG_ROLES.includes(r as OrgRole)) || new Set(roles).size !== roles.length) {
        fields.mfa_roles = "must be distinct values of org_admin, security_lead, member";
      }
      const domains = b.allowed_email_domains;
      if (!Array.isArray(domains)) fields.allowed_email_domains = "required";
      else if (domains.length > 20) fields.allowed_email_domains = "at most 20 domains";
      else {
        const seen = new Set<string>();
        domains.forEach((raw, i) => {
          const d = typeof raw === "string" ? raw.toLowerCase() : "";
          if (!DNS_NAME.test(d) || d.length > 253) fields[`allowed_email_domains[${i}]`] = "must be a DNS name such as example.com (no wildcard)";
          else if (seen.has(d)) fields[`allowed_email_domains[${i}]`] = "duplicate domain";
          seen.add(d);
        });
      }
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const policy = {
        mfa_roles: ORG_ROLES.filter((r) => (roles as OrgRole[]).includes(r)),
        allowed_email_domains: (domains as string[]).map((d) => d.toLowerCase()),
      };
      // Self-lockout guard. The server checks the caller's current sign-in; in the mock, a caller
      // whose role is already required got here with a second factor (else MFA_REQUIRED), so
      // only a role newly required, with me.mfa false, is refused. Or try ?mock_error=MFA_NOT_ENABLED.
      const next = new Set([...current.mfa.instance_roles, ...policy.mfa_roles]);
      if (next.has(role) && !current.mfa.effective_roles.includes(role) && !db.me.mfa) throw new Fail(409, "MFA_NOT_ENABLED");
      const from = current.policy;
      const updated = db.rebuildSignIn(orgId, policy);
      if (JSON.stringify(from) !== JSON.stringify(policy)) audit("org.sign_in_policy_changed", "org", orgId, { from, to: policy });
      return updated;
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/members$`),
    (match, _u, body) => {
      const b = body as { email: string; role: "member" };
      const allowed = db.signIn[match[1]!]?.policy.allowed_email_domains ?? [];
      const domain = b.email.slice(b.email.lastIndexOf("@") + 1).toLowerCase();
      if (allowed.length > 0 && !allowed.includes(domain)) {
        throw new Fail(422, "VALIDATION_FAILED", { email: `must be an address at one of: ${allowed.join(", ")}` });
      }
      if (!b.email.endsWith("@acme.example")) throw new Fail(404, "USER_NOT_FOUND");
      if (db.orgMembers.some((x) => x.user.email === b.email)) throw new Fail(409, "CONFLICT");
      const user = { id: db.uuid(), email: b.email, display_name: b.email.split("@")[0]!, is_active: true };
      const m = { user, role: b.role, mfa: null, projects: [] };
      db.orgMembers.push(m);
      audit("member.added", "user", user.id, { email: b.email, role: b.role });
      return [201, m];
    },
  ],
  [
    "PATCH",
    new RegExp(`^${O}/members/([^/]+)$`),
    (m, _u, body) => {
      const mem = memberUser(m[2]!);
      const role = (body as { role: typeof mem.role }).role;
      if (mem.role === "org_admin" && role !== "org_admin" && db.orgMembers.filter((x) => x.role === "org_admin").length === 1) throw new Fail(409, "CONFLICT");
      audit("member.role_changed", "user", mem.user.id, { member_name: mem.user.display_name, from: mem.role, to: role });
      mem.role = role;
      return mem;
    },
  ],
  [
    "DELETE",
    new RegExp(`^${O}/members/([^/]+)$`),
    (m) => {
      const mem = memberUser(m[2]!);
      if (mem.role === "org_admin" && db.orgMembers.filter((x) => x.role === "org_admin").length === 1) throw new Fail(409, "CONFLICT");
      db.orgMembers.splice(db.orgMembers.indexOf(mem), 1);
      for (const list of Object.values(db.projectMembers)) {
        const idx = list.findIndex((x) => x.user.id === mem.user.id);
        if (idx >= 0) list.splice(idx, 1);
      }
      return [204, null];
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/projects$`),
    (m, url) => ({
      items: db.projects.filter((p) => inOrg(m[1]!, p.id) && (!p.archived_at || url.searchParams.get("include_archived") === "true")).map(projectView),
    }),
  ],
  [
    "POST",
    new RegExp(`^${O}/projects$`),
    (_m, _u, body) => {
      const b = body as { key: string; name: string; description?: string; default_tools?: Project["default_tools"] };
      if (!/^[A-Z][A-Z0-9]{1,9}$/.test(b.key)) throw new Fail(422, "VALIDATION_FAILED", { key: "must match ^[A-Z][A-Z0-9]{1,9}$" });
      if (db.projects.some((p) => p.key === b.key)) throw new Fail(409, "CONFLICT");
      const p: Project = {
        id: db.uuid(),
        key: b.key,
        name: b.name,
        description: b.description ?? null,
        default_tools: b.default_tools ?? DEFAULT_TOOLS,
        my_role: null,
        open_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        past_sla: 0,
        last_scan: null,
        created_at: new Date().toISOString(),
        archived_at: null,
      };
      db.projects.push(p);
      db.projectOrg[p.id] = _m[1]!;
      db.projectMembers[p.id] = [];
      audit("project.created", "project", p.id, { project_key: p.key, name: p.name });
      return [201, projectView(p)];
    },
  ],
  ["GET", new RegExp(`^${O}/projects/([^/]+)$`), (m) => projectView(orgProject(m[1]!, m[2]!))],
  [
    "PATCH",
    new RegExp(`^${O}/projects/([^/]+)$`),
    (m, _u, body) => {
      const p = orgProject(m[1]!, m[2]!);
      if (p.archived_at) throw new Fail(409, "PROJECT_ARCHIVED");
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      for (const k of Object.keys(b)) if (k !== "default_tools") fields[k] = "unknown field";
      const tools = b.default_tools;
      if (!validTools(tools)) fields.default_tools = `must be a non-empty list of distinct tools: ${TOOLS.join(", ")}`;
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const before = p.default_tools;
      p.default_tools = tools as Project["default_tools"];
      // Like the server: the list it already has isn't a change.
      if (before.join() !== p.default_tools.join()) {
        audit("project.updated", "project", p.id, { key: p.key, default_tools: p.default_tools, previous_default_tools: before });
      }
      return projectView(p);
    },
  ],
  ["GET", new RegExp(`^${O}/projects/([^/]+)/members$`), (m) => ({ items: db.projectMembers[findProject(m[2]!).id] ?? [] })],
  [
    "PUT",
    new RegExp(`^${O}/projects/([^/]+)/members/([^/]+)$`),
    (m, _u, body) => {
      const p = findProject(m[2]!);
      const mem = memberUser(m[3]!);
      const role = (body as { role: "owner" | "developer" | "viewer" }).role;
      const list = (db.projectMembers[p.id] ??= []);
      const existing = list.find((x) => x.user.id === mem.user.id);
      const { is_active: _ignored, ...user } = mem.user;
      if (existing) existing.role = role;
      else list.push({ user, role });
      audit("project_member.set", "project", p.id, { project_key: p.key, member_name: user.display_name, role });
      return { user, role };
    },
  ],
  [
    "DELETE",
    new RegExp(`^${O}/projects/([^/]+)/members/([^/]+)$`),
    (m) => {
      const list = db.projectMembers[findProject(m[2]!).id] ?? [];
      const idx = list.findIndex((x) => x.user.id === m[3]);
      if (idx >= 0) list.splice(idx, 1);
      return [204, null];
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/projects/([^/]+)/scans$`),
    (m, url) => {
      const list = db.scans
        .filter((s) => s.project_id === findProject(m[2]!).id)
        .map(advance)
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .map(({ tool_runs: _omit, ...s }) => ({ ...s, id: s.id }));
      return page(list, url);
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/projects/([^/]+)/scans$`),
    (m, _u, body) => {
      const p = findProject(m[2]!);
      const b = body as CreateScanBody;
      if (p.archived_at) throw new Fail(409, "PROJECT_ARCHIVED");
      if (b.file_name.includes("ratelimit")) throw new Fail(429, "RATE_LIMITED");
      if (!/^[0-9a-f]{64}$/.test(b.sha256)) throw new Fail(422, "VALIDATION_FAILED", { sha256: "must be 64 hex characters" });
      const kind = b.kind ?? "source";
      const fields: Record<string, string> = {};
      // v0.8: imports have their own endpoint, and no scan chooses external.
      if (kind === "import") fields.kind = "imports use POST …/scans/import";
      if (b.tools?.some((t) => (t as string) === "external")) fields.tools = "external is never chosen";
      else if (b.tools && kind === "source" && !validTools(b.tools)) fields.tools = `must be a non-empty list of distinct tools: ${TOOLS.join(", ")}`;
      if (kind === "image") {
        if (!/\.tar$/i.test(b.file_name)) fields.file_name = "must be a .tar for an image scan";
        if (!b.target || b.target.length > 255 || !IMAGE_TARGET.test(b.target)) fields.target = "must be an image repository without tag, e.g. ghcr.io/acme/api";
        // v0.7 wave 2: Gitleaks reads the image's layers too.
        if (b.tools && b.tools.some((t) => t !== "trivy" && t !== "gitleaks")) fields.tools = "image scans run trivy and gitleaks only";
        if (b.image_ref && b.image_ref.length > 512) fields.image_ref = "at most 512 characters";
        if (b.file_size > db.me.limits.image_upload_max_mb * 1024 * 1024) fields.file_size = "larger than image_upload_max_mb";
      } else if (kind === "history") {
        // v0.4 wave 2: only the CLI makes these (the web UI can't build a git bundle).
        if (!/\.bundle$/i.test(b.file_name)) fields.file_name = "must be a .bundle for a history scan";
        if (b.target || b.image_ref) fields[b.target ? "target" : "image_ref"] = "only for image scans";
        if (b.tools && b.tools.some((t) => t !== "gitleaks")) fields.tools = "history scans run gitleaks only";
      } else {
        if (!/\.zip$/i.test(b.file_name)) fields.file_name = "must be a .zip for a source scan";
        if (b.target || b.image_ref) fields[b.target ? "target" : "image_ref"] = "only for image scans";
      }
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const tools =
        kind === "image"
          ? ((b.tools?.length ? IMAGE_TOOLS.filter((t) => b.tools!.some((x) => x === t)) : IMAGE_TOOLS) as Scan["tools"])
          : kind === "history"
            ? (["gitleaks"] as Scan["tools"])
            : (b.tools ?? p.default_tools);
      const scan: Scan = {
        id: db.uuid(),
        project_id: p.id,
        status: "pending_upload",
        file_name: b.file_name,
        file_size: b.file_size,
        tools,
        error_code: null,
        stats: { new: 0, fixed: 0, reopened: 0, total: 0, merged: 0 },
        created_by: { id: db.me.id, email: db.me.email, display_name: db.me.name ?? db.me.email },
        created_at: new Date().toISOString(),
        queued_at: null,
        started_at: null,
        finished_at: null,
        via_token: null,
        kind,
        target: kind === "image" ? b.target! : kind === "history" ? "(history)" : "",
        image_ref: kind === "image" ? (b.image_ref ?? null) : null,
        sbom: null,
        history: null,
        org_rules: kind === "image" ? [] : orgRulesFor(p, tools),
        pulled: false,
        import: null,
        coverage: null,
        tool_runs: tools.map((tool) => ({ tool, tool_version: "mock", status: "queued", findings_count: null, duration_ms: null, error: null })),
      };
      db.scans.unshift(scan);
      audit("scan.created", "scan", scan.id, { project_key: p.key, file_name: scan.file_name, file_size: scan.file_size });
      const type = kind === "image" ? "application/x-tar" : "application/zip";
      return [201, { scan, upload: { method: "PUT", url: "https://storage.mock.invalid/upload", headers: { "Content-Type": type }, expires_at: new Date(db.now() + 15 * 60_000).toISOString() } }];
    },
  ],
  // v0.8: another tool's report (SARIF or GitLab SAST), uploaded like a .zip, then started.
  [
    "POST",
    new RegExp(`^${O}/projects/([^/]+)/scans/import$`),
    (m, _u, body) => {
      const p = orgProject(m[1]!, m[2]!);
      if (p.archived_at) throw new Fail(409, "PROJECT_ARCHIVED");
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      for (const k of Object.keys(b)) if (!["tool", "format", "category", "file_name", "file_size", "sha256"].includes(k)) fields[k] = "unknown field";
      const tool = b.tool;
      if (typeof tool !== "string" || !IMPORT_TOOL_RE.test(tool)) fields.tool = "codeql, gitlab-sast, semgrep, snyk-code, sonarqube or external.<key>";
      const format = b.format ?? "sarif";
      if (format !== "sarif" && format !== "gitlab-sast") fields.format = "sarif or gitlab-sast";
      const category = b.category ?? "";
      if (typeof category !== "string" || !/^[A-Za-z0-9/:._=+-]{0,100}$/.test(category)) fields.category = "at most 100 letters, digits and / : . _ = + -";
      const name = b.file_name;
      if (typeof name !== "string" || name.length > 255 || !/^[^/\\]+\.(sarif|json)$/i.test(name)) fields.file_name = "must be a .sarif or .json file";
      const size = b.file_size;
      if (typeof size !== "number" || !Number.isInteger(size) || size < 1) fields.file_size = "must be at least 1";
      else if (size > 50 * 1024 * 1024) fields.file_size = "larger than import_max_mb";
      if (typeof b.sha256 !== "string" || !/^[0-9a-fA-F]{64}$/.test(b.sha256)) fields.sha256 = "must be 64 hex characters";
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      if ((name as string).includes("ratelimit")) throw new Fail(429, "RATE_LIMITED");
      const at = new Date().toISOString();
      const scan: Scan = {
        id: db.uuid(),
        project_id: p.id,
        status: "pending_upload",
        file_name: name as string,
        file_size: size as number,
        tools: ["external"],
        error_code: null,
        stats: { new: 0, fixed: 0, reopened: 0, total: 0, merged: 0 },
        created_by: meRef(),
        created_at: at,
        queued_at: null,
        started_at: null,
        finished_at: null,
        via_token: null,
        kind: "import",
        target: `${IMPORT_TARGET_PREFIX}${tool as string}${category ? ` ${category as string}` : ""}`,
        image_ref: null,
        sbom: null,
        history: null,
        org_rules: [],
        pulled: false,
        import: { tool: tool as string, category: category as string, format: format as "sarif" | "gitlab-sast", tool_version: null, results: null, dropped: null, screened: null },
        coverage: null,
        tool_runs: [{ tool: "external", tool_version: "", status: "queued", findings_count: null, duration_ms: null, error: null }],
      };
      db.scans.unshift(scan);
      audit("scan.created", "scan", scan.id, { project_key: p.key, file_name: scan.file_name, file_size: scan.file_size, import_tool: tool });
      return [201, { scan, upload: { method: "PUT", url: "https://storage.mock.invalid/upload", headers: { "Content-Type": "application/json" }, expires_at: new Date(db.now() + 15 * 60_000).toISOString() } }];
    },
  ],
  // v0.7 wave 2: an image the worker pulls by digest; nothing is uploaded, so it is queued at once.
  [
    "POST",
    new RegExp(`^${O}/projects/([^/]+)/scans/pull$`),
    (m, _u, body) => {
      const p = orgProject(m[1]!, m[2]!);
      if (p.archived_at) throw new Fail(409, "PROJECT_ARCHIVED");
      const b = (body ?? {}) as Record<string, unknown>;
      const fields: Record<string, string> = {};
      for (const k of Object.keys(b)) if (!["image_ref", "tools"].includes(k)) fields[k] = "unknown field";
      const ref = b.image_ref;
      if (typeof ref !== "string" || ref.length > 512 || !PULL_REF.test(ref)) fields.image_ref = "must be registry/repository@sha256:<digest>";
      if ("tools" in b) {
        const t = b.tools;
        if (!Array.isArray(t) || t.length < 1) fields.tools = "at least one tool";
        else if (t.some((x) => !IMAGE_TOOLS.includes(x as never))) fields.tools = "image scans run trivy and gitleaks only";
        else if (new Set(t).size !== t.length) fields.tools = "duplicate tool";
      }
      if (Object.keys(fields).length) throw new Fail(422, "VALIDATION_FAILED", fields);
      const imageRef = ref as string;
      const tools = IMAGE_TOOLS.filter((t) => !Array.isArray(b.tools) || (b.tools as string[]).includes(t));
      const target = imageRef.slice(0, imageRef.indexOf("@"));
      const at = new Date().toISOString();
      const scan: Scan = {
        id: db.uuid(),
        project_id: p.id,
        status: "queued",
        file_name: `${target.slice(target.lastIndexOf("/") + 1)}.tar`,
        file_size: 0,
        tools,
        error_code: null,
        stats: { new: 0, fixed: 0, reopened: 0, total: 0, merged: 0 },
        created_by: meRef(),
        created_at: at,
        queued_at: at,
        started_at: null,
        finished_at: null,
        via_token: null,
        kind: "image",
        target,
        image_ref: imageRef,
        sbom: null,
        history: null,
        org_rules: [],
        pulled: true,
        import: null,
        coverage: null,
        tool_runs: tools.map((tool) => ({ tool, tool_version: "mock", status: "queued", findings_count: null, duration_ms: null, error: null })),
      };
      const outcome = pullOutcome(m[1]!, imageRef);
      Object.assign(scan, { _t: db.now(), _pull: outcome ?? undefined });
      const cred = db.registries[m[1]!]?.find((c) => c.host === imageRef.slice(0, imageRef.indexOf("/")));
      if (cred) {
        cred.last_used_at = at;
        if (outcome === "PULL_UNAUTHORIZED") cred.last_error = "unauthorized";
        else if (outcome === "PULL_BLOCKED") cred.last_error = "blocked";
      }
      db.scans.unshift(scan);
      audit("scan.created", "scan", scan.id, { project_key: p.key, image_ref: imageRef, pulled: true });
      return [201, { ...scan, _t: undefined, _pull: undefined }];
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/scans/([^/]+)/start$`),
    (m) => {
      const s = db.scans.find((x) => x.id === m[2]);
      if (!s) throw NOT_FOUND();
      if (s.status === "pending_upload") {
        s.status = "queued";
        s.queued_at = new Date().toISOString();
        (s as Scan & { _t?: number })._t = db.now();
        audit("scan.started", "scan", s.id, { project_key: findProject(s.project_id).key, file_name: s.file_name });
      }
      return s;
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/scans/([^/]+)/cancel$`),
    (m) => {
      const s = db.scans.find((x) => x.id === m[2]);
      if (!s) throw NOT_FOUND();
      advance(s);
      if (!["pending_upload", "queued", "running"].includes(s.status)) throw new Fail(409, "CONFLICT");
      s.status = "cancelled";
      s.finished_at = new Date().toISOString();
      for (const r of s.tool_runs ?? []) if (r.status === "queued" || r.status === "running") r.status = "skipped";
      audit("scan.cancelled", "scan", s.id, { file_name: s.file_name });
      return s;
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/scans/([^/]+)$`),
    (m) => {
      const s = db.scans.find((x) => x.id === m[2]);
      if (!s) throw NOT_FOUND();
      return advance(s);
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/issues$`),
    (m, url) => {
      const { base, sorted } = queryIssues(m[1]!, url.searchParams);
      const { items, next_cursor } = page(sorted, url);
      return { items: items.map(({ id }) => summary(findIssue(id))), next_cursor, counts_by_severity: counts(base) };
    },
  ],
  // v0.5 wave 2: before /issues/{id}, which would take "export.csv" for an id.
  ["GET", new RegExp(`^${O}/issues/export\\.csv$`), (m, url) => exportCsv(m[1]!, url)],
  [
    "POST",
    new RegExp(`^${O}/issues/assign$`),
    (_m, _u, body) => {
      const b = body as { issue_ids: string[]; assignee_id: string };
      const user = memberUser(b.assignee_id).user;
      let updated = 0;
      let skipped = 0;
      for (const id of b.issue_ids) {
        const i = findIssue(id);
        // v0.5 wave 2: skipped, not refused: a status that can't be assigned, or a project the
        // assignee isn't a member of.
        const member = (db.projectMembers[i.project_id] ?? []).some((x) => x.user.id === user.id);
        if (!["open", "reopened", "assigned", "in_progress"].includes(i.status) || !member) {
          skipped += 1;
          continue;
        }
        if (i.status === "open" || i.status === "reopened") i.status = "assigned";
        i.assignee = { id: user.id, email: user.email, display_name: user.display_name };
        i.version += 1;
        updated += 1;
      }
      audit("issue.assigned", "issue", b.issue_ids[0]!, { count: updated, assignee_name: user.display_name });
      return { updated, skipped };
    },
  ],
  ["GET", new RegExp(`^${O}/issues/([^/]+)$`), (m) => issueView(findIssue(m[2]!))],
  [
    "POST",
    new RegExp(`^${O}/issues/([^/]+)/transitions$`),
    (m, _u, body) => {
      const i = findIssue(m[2]!);
      const b = body as { to: IssueStatus; version: number; assignee_id?: string; reason?: string };
      if (b.version !== i.version) throw new Fail(409, "VERSION_CONFLICT");
      if (!issueView(i).allowed_transitions.includes(b.to)) throw new Fail(422, "INVALID_TRANSITION");
      const from = i.status;
      if (b.to === "assigned") {
        if (!b.assignee_id) throw new Fail(422, "VALIDATION_FAILED", { assignee_id: "required" });
        const u = memberUser(b.assignee_id).user;
        i.assignee = { id: u.id, email: u.email, display_name: u.display_name };
      }
      if (b.to === "open" && from === "assigned") i.assignee = null;
      i.status = b.to;
      i.version += 1;
      i.updated_at = new Date().toISOString();
      db.events[i.id]!.unshift({ id: db.uuid(), type: "status_changed", actor: { id: db.me.id, email: db.me.email, display_name: db.me.name ?? "" }, from_value: from, to_value: b.to, note: b.reason ?? null, created_at: i.updated_at });
      audit("issue.transitioned", "issue", i.id, { issue_key: i.key, from, to: b.to, version: i.version });
      return issueView(i);
    },
  ],
  ["GET", new RegExp(`^${O}/issues/([^/]+)/events$`), (m) => ({ items: db.events[findIssue(m[2]!).id] ?? [] })],
  ["GET", new RegExp(`^${O}/issues/([^/]+)/comments$`), (m) => ({ items: db.comments[findIssue(m[2]!).id] ?? [] })],
  [
    "POST",
    new RegExp(`^${O}/issues/([^/]+)/comments$`),
    (m, _u, body) => {
      const i = findIssue(m[2]!);
      const text = (body as { body: string }).body;
      if (!text || text.length > 10000) throw new Fail(422, "VALIDATION_FAILED", { body: "1 to 10,000 characters" });
      const c = { id: db.uuid(), author: { id: db.me.id, email: db.me.email, display_name: db.me.name ?? "" }, body: text, created_at: new Date().toISOString(), edited_at: null };
      db.comments[i.id]!.push(c);
      db.events[i.id]!.unshift({ id: db.uuid(), type: "commented", actor: c.author, from_value: null, to_value: null, note: null, created_at: c.created_at });
      return [201, c];
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/issues/([^/]+)/exceptions$`),
    (m, _u, body) => {
      const i = findIssue(m[2]!);
      const b = body as { type: ExceptionRequest["type"]; reason: string; expires_at?: string };
      if (b.reason.length < 20) throw new Fail(422, "VALIDATION_FAILED", { reason: "at least 20 characters" });
      if (i.pending_exception_id) throw new Fail(409, "CONFLICT");
      if (!ACTIVE.includes(i.status)) throw new Fail(422, "INVALID_TRANSITION");
      const e: ExceptionRequest = {
        id: db.uuid(),
        issue: { id: i.id, key: i.key, title: i.title, severity: i.severity, status: i.status },
        type: b.type,
        reason: b.reason,
        status: "pending",
        requested_by: { id: db.me.id, email: db.me.email, display_name: db.me.name ?? "" },
        decided_by: null,
        decision_note: null,
        expires_at: b.expires_at ?? null,
        decided_at: null,
        created_at: new Date().toISOString(),
      };
      db.exceptions.unshift(e);
      i.pending_exception_id = e.id;
      db.events[i.id]!.unshift({ id: db.uuid(), type: "exception_requested", actor: e.requested_by, from_value: null, to_value: b.type, note: null, created_at: e.created_at });
      audit("exception.requested", "issue", i.id, { issue_key: i.key, type: b.type });
      return [201, e];
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/exceptions$`),
    (_m, url) => {
      const tab = url.searchParams.get("status") ?? "pending";
      const soon = db.now() + 14 * 86_400_000;
      const list =
        tab === "expiring"
          ? db.exceptions.filter((e) => e.status === "approved" && e.type === "risk_accepted" && e.expires_at && Date.parse(e.expires_at) <= soon)
          : db.exceptions.filter((e) => e.status === tab);
      return page(list, url);
    },
  ],
  [
    "POST",
    new RegExp(`^${O}/exceptions/([^/]+)/decision$`),
    (m, _u, body) => {
      const e = db.exceptions.find((x) => x.id === m[2]);
      if (!e) throw NOT_FOUND();
      const b = body as { decision: "approve" | "reject"; note?: string; expires_at?: string };
      if (e.requested_by.id === db.me.id) throw new Fail(403, "FORBIDDEN");
      if (e.status !== "pending") throw new Fail(409, "CONFLICT");
      if (b.decision === "reject" && !b.note) throw new Fail(422, "VALIDATION_FAILED", { note: "required to reject" });
      const i = findIssue(e.issue.id);
      e.status = b.decision === "approve" ? "approved" : "rejected";
      e.decided_by = { id: db.me.id, email: db.me.email, display_name: db.me.name ?? "" };
      e.decided_at = new Date().toISOString();
      e.decision_note = b.note ?? null;
      if (b.expires_at) e.expires_at = b.expires_at;
      i.pending_exception_id = null;
      if (e.status === "approved") {
        i.status = e.type;
        i.version += 1;
      }
      e.issue.status = i.status;
      audit("exception.decided", "exception", e.id, { issue_key: i.key, decision: b.decision, type: e.type, expires_at: e.expires_at });
      return e;
    },
  ],
  [
    "GET",
    new RegExp(`^${O}/audit-log$`),
    (_m, url) => {
      const sp = url.searchParams;
      const actor = sp.get("actor_id");
      const list = db.audit.filter(
        (a) =>
          (!sp.get("action") || a.action === sp.get("action")) &&
          (!actor || (actor === "system" ? a.actor === null : a.actor?.id === actor)) &&
          (!sp.get("from") || a.created_at >= sp.get("from")!) &&
          (!sp.get("to") || a.created_at < sp.get("to")!),
      );
      return page(list, url);
    },
  ],
  // v0.5 wave 2: view_audit_log, 10 per org per hour, recorded as audit.verified.
  // `?mock_audit=broken` finds a changed entry (one on the first page of the log).
  [
    "POST",
    new RegExp(`^${O}/audit-log/verify$`),
    (m) => {
      const orgId = m[1]!;
      const role = callerRole(orgId);
      if (role !== "org_admin" && role !== "security_lead") throw new Fail(403, "FORBIDDEN");
      const hourAgo = db.now() - 3_600_000;
      const runs = (verifyRuns[orgId] = (verifyRuns[orgId] ?? []).filter((t) => t > hourAgo));
      if (runs.length >= 10) throw new Fail(429, "RATE_LIMITED");
      runs.push(db.now());
      const bad = db.mockFlags.auditBroken ? (db.audit[Math.min(3, db.audit.length - 1)]?.id ?? null) : null;
      const result = { ok: bad === null, entries: db.audit.length, first_bad_id: bad, verified_at: new Date().toISOString() };
      audit("audit.verified", "org", orgId, { ok: result.ok, entries: result.entries, first_bad_id: result.first_bad_id });
      return result;
    },
  ],
];

const verifyRuns: Record<string, number[]> = {};

function sourceOf(i: Issue): "code" | "image" | "history" | "import" {
  if (i.target === "") return "code";
  if (i.target === "(history)") return "history";
  if (i.tool === "external") return "import";
  return "image";
}

/** v0.8 wave 2: confidence (repeatable, like severity), owasp, dependency and reachability, taken by
 *  the list, the export and the counts. An unknown value is a 422. */
function qualityFilter(sp: URLSearchParams): (i: Issue) => boolean {
  const confidence = sp.getAll("confidence");
  const contexts = sp.getAll("code_context");
  const [owasp, dependency, reachability] = [sp.get("owasp"), sp.get("dependency"), sp.get("reachability")];
  if (confidence.some((c) => !["high", "medium", "low"].includes(c))) throw new Fail(422, "VALIDATION_FAILED", { confidence: "high, medium or low" });
  if (contexts.some((c) => !["app", "test", "vendored", "generated"].includes(c))) throw new Fail(422, "VALIDATION_FAILED", { code_context: "app, test, vendored or generated" });
  if (owasp !== null && !isOwaspId(owasp)) throw new Fail(422, "VALIDATION_FAILED", { owasp: "an OWASP Top 10 2021 category id" });
  if (dependency !== null && !["direct", "indirect"].includes(dependency)) throw new Fail(422, "VALIDATION_FAILED", { dependency: "direct or indirect" });
  if (reachability !== null && !["imported", "not_imported"].includes(reachability)) throw new Fail(422, "VALIDATION_FAILED", { reachability: "imported or not_imported" });
  return (i) =>
    (confidence.length === 0 || (i.confidence !== null && confidence.includes(i.confidence))) &&
    (contexts.length === 0 || contexts.includes(i.code_context)) &&
    (owasp === null || owaspOf(i).includes(owasp)) &&
    (dependency === null || i.dependency === dependency) &&
    (reachability === null || i.reachability === reachability);
}

/** v0.8: within one due date or severity, the application's own code comes first. */
const appFirst = (a: Issue, b: Issue) => Number(a.code_context !== "app") - Number(b.code_context !== "app");

/** GET /issues and (v0.5 wave 2) GET /issues/export.csv: the same filters and order. */
function queryIssues(orgId: string, sp: URLSearchParams): { base: Issue[]; sorted: Issue[] } {
  const ext = sp.get("external_tool");
  if (ext !== null && !IMPORT_TOOL_RE.test(ext)) throw new Fail(422, "VALIDATION_FAILED", { external_tool: "not an import tool" });
  const source = sp.get("source");
  if (source !== null && !["code", "image", "history", "import"].includes(source)) throw new Fail(422, "VALIDATION_FAILED", { source: "code, image, history or import" });
  const statuses = sp.getAll("status");
  const want = statuses.length === 0 || statuses.includes("active") ? ACTIVE : (statuses as IssueStatus[]);
  const q = (sp.get("q") ?? "").toLowerCase();
  const quality = qualityFilter(sp);
  const base = db.issues.filter(
    (i) =>
      quality(i) &&
      want.includes(i.status) &&
      inOrg(orgId, i.project_id) &&
      (!sp.get("project_id") || i.project_id === sp.get("project_id")) &&
      (!sp.get("tool") || i.tool === sp.get("tool")) &&
      (sp.get("past_sla") !== "true" || i.past_sla) &&
      // v0.3
      (sp.get("kev") !== "true" || i.kev) &&
      (!sp.get("epss_min") || (i.epss ?? -1) >= Number(sp.get("epss_min"))) &&
      (!sp.get("kind") || (i.tool === "trivy" && kindOf(i.rule_id) === sp.get("kind"))) &&
      // v0.4 wave 2: history issues have the target "(history)"; v0.8 imported ones "(import) …".
      (!sp.get("source") || sourceOf(i) === sp.get("source")) &&
      (!sp.get("external_tool") || i.external_tool === sp.get("external_tool")) &&
      (!sp.get("target") || i.target === sp.get("target")) &&
      (!sp.get("assignee") ||
        (sp.get("assignee") === "me" ? i.assignee?.id === db.me.id : sp.get("assignee") === "none" ? !i.assignee : i.assignee?.id === sp.get("assignee"))) &&
      (!q || [i.title, i.rule_id, ...i.also_rules, i.file_path ?? "", i.key].some((s) => s.toLowerCase().includes(q))),
  );
  const sev = sp.getAll("severity");
  const filtered = sev.length ? base.filter((i) => sev.includes(i.severity)) : base;
  const sort = sp.get("sort") ?? "due_at";
  const sorted = [...filtered].sort((a, b) =>
    sort === "-epss"
      ? (b.epss ?? -1) - (a.epss ?? -1) || (a.due_at ?? "9").localeCompare(b.due_at ?? "9")
      : sort === "-severity"
      ? SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || appFirst(a, b)
      : sort === "-updated_at"
        ? b.updated_at.localeCompare(a.updated_at)
        : (a.due_at ?? "9").localeCompare(b.due_at ?? "9") || appFirst(a, b),
  );
  return { base, sorted };
}

const CSV_COLUMNS = ["key", "project", "title", "severity", "status", "tool", "rule_id", "file_path", "line", "target", "cve", "kev", "epss", "assignee", "due_at", "created_at", "updated_at", "confidence", "owasp", "code_context"];

/** A CSV cell as the server writes it: control characters (CR and LF included) become spaces, so
 *  every record is one line (v0.7's completeness check counts lines); a spreadsheet would read a
 *  cell starting with =, +, -, @ as a formula, so those get an apostrophe; then RFC 4180 quoting. */
function csvCell(v: string | number | boolean | string[] | null | undefined): string {
  let s = v === null || v === undefined ? "" : Array.isArray(v) ? v.join(" ") : String(v);
  s = s.replace(/[\u0000-\u001f\u007f]/g, " ");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** GET /issues/export.csv: the list's filters, fixed columns, an attachment, and (v0.7) the end
 *  line `#warden:end rows=<N>`. `?mock_export=` marks it truncated, makes it fail, or (v0.7)
 *  cuts it short: `cut` drops the end line and the last row, `miscount` ends with a wrong N
 *  (fixtures.ts mockFlags). */
function exportCsv(orgId: string, url: URL): Response {
  const flag = db.mockFlags.export;
  if (flag === "rate_limited") return envelope(429, null, { code: "RATE_LIMITED", message: "rate limited" }, { "Retry-After": "120" });
  const epss = url.searchParams.get("epss_min");
  if (flag === "invalid" || (epss !== null && !(Number(epss) >= 0 && Number(epss) <= 1))) {
    return envelope(422, null, { code: "VALIDATION_FAILED", message: "validation failed", metadata: { fields: { epss_min: "a number from 0 to 1" } } });
  }
  const { sorted } = queryIssues(orgId, url.searchParams);
  const rows = sorted.map((i) =>
    [
      i.key,
      findProject(i.project_id).key,
      i.title,
      i.severity,
      i.status,
      i.external_tool ? `external:${i.external_tool}` : i.tool,
      i.rule_id,
      i.file_path,
      i.start_line,
      i.target,
      i.cve,
      i.kev,
      i.epss,
      i.assignee?.email,
      i.due_at,
      // The mock's issues have no created_at; the first scan that found it stands in.
      i.first_seen_scan.created_at,
      i.updated_at,
      i.confidence,
      owaspOf(i),
      i.code_context,
    ]
      .map(csvCell)
      .join(","),
  );
  const org = orgOf(orgId);
  const slug = org.name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const headers: Record<string, string> = {
    "Content-Type": "text/csv; charset=utf-8",
    "Content-Disposition": `attachment; filename="warden-issues-${slug}-${new Date().toISOString().slice(0, 10)}.csv"`,
  };
  if (flag === "truncated") headers["X-Warden-Truncated"] = "true";
  const lines = [CSV_COLUMNS.join(","), ...rows, `#warden:end rows=${rows.length + (flag === "miscount" ? 1 : 0)}`];
  // A stream that broke after some rows: no end line, and the response just ends.
  if (flag === "cut") lines.splice(rows.length > 0 ? -2 : -1);
  return new Response([...lines, ""].join("\r\n"), { status: 200, headers });
}

/** v0.4: Trivy issues are license-policy issues, malicious packages or vulnerabilities. */
function kindOf(ruleId: string): "license" | "malicious" | "vulnerability" {
  return ruleId.startsWith("license:") ? "license" : ruleId.startsWith("malicious:") ? "malicious" : "vulnerability";
}

function summary(i: Issue) {
  const { description: _d, remediation: _r, snippet: _s, end_line: _e, cwe: _c, cve: _v, first_seen_scan: _f, last_seen_scan: _l, occurrences: _o, version: _ver, allowed_transitions: _a, can_assign: _ca, can_request_exception: _cr, pending_exception_id: _p, epss_percentile: _ep, kev_added: _ka, kev_ransomware: _kr, commit: _cm, org_rule: _or, image_layer: _il, data_flow: _df, dependency_path: _dp, owasp: _ow, duplicate_of: _du, ...rest } = i;
  return rest;
}

function nextForcedError(method: string): string | null {
  if (method === "GET") return null;
  const code = new URLSearchParams(window.location.search).get("mock_error");
  return code && /^[A-Z_]+$/.test(code) ? code : null;
}

const STATUS: Record<string, number> = { RULE_INVALID: 422, WEBHOOK_LIMIT: 409, SECRETS_KEY_MISSING: 409, MFA_NOT_ENABLED: 409, MFA_REQUIRED: 403, TOKEN_SCOPE: 403, PROJECT_ARCHIVED: 409, VERSION_CONFLICT: 409, CONFLICT: 409, FORBIDDEN: 403, NOT_FOUND: 404, RATE_LIMITED: 429, INVALID_TRANSITION: 422, VALIDATION_FAILED: 422, UNAUTHORIZED: 401 };

export const mockFetch: typeof fetch = async (input, init) => {
  await new Promise((r) => setTimeout(r, LATENCY));
  const url = new URL(String(input), window.location.origin);
  const path = url.pathname.replace(/^\/api\/v1/, "");
  const method = (init?.method ?? "GET").toUpperCase();
  const body = typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;

  const forced = nextForcedError(method);
  if (forced) return envelope(STATUS[forced] ?? 500, null, { code: forced, message: "forced by ?mock_error" }, forced === "RATE_LIMITED" ? { "Retry-After": "120" } : {});

  for (const [m, re, handler] of routes) {
    if (m !== method) continue;
    const match = path.match(re);
    if (!match) continue;
    if (match[1] && match[1] !== db.ORG_ID && match[1] !== db.ORG2_ID && match[1] !== db.ORG3_ID) return envelope(404, null, { code: "NOT_FOUND", message: "not found" });
    // v0.2 MFA rule: the caller is an org admin in Acme Security and signed in without MFA.
    if (match[1] === db.ORG3_ID) return envelope(403, null, { code: "MFA_REQUIRED", message: "Your role requires two-factor sign-in." });
    try {
      const out = handler(match, url, body);
      // A file (v0.5 wave 2: the CSV export) is answered as it is, not in the envelope.
      if (out instanceof Response) return out;
      if (Array.isArray(out) && out.length === 2 && typeof out[0] === "number") return envelope(out[0], out[1], null);
      return envelope(200, out, null);
    } catch (e) {
      if (e instanceof Fail) {
        return envelope(e.status, null, { code: e.code, message: e.code.toLowerCase(), ...(e.fields || e.metadata ? { metadata: { ...(e.fields ? { fields: e.fields } : {}), ...e.metadata } } : {}) }, e.status === 429 ? { "Retry-After": "300" } : {});
      }
      return envelope(500, null, { code: "INTERNAL", message: "mock error" });
    }
  }
  return envelope(404, null, { code: "NOT_FOUND", message: "no mock route" });
};
