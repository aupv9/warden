import { fieldErrors } from "../api/errors";
import { DAST_METHODS } from "../api/types";
import type {
  DastApprovalStatus,
  DastCredentialConfig,
  DastActor,
  DastActorLogin,
  DastCredentialError,
  DastCredentialKind,
  DastCredentialSecret,
  DastEnvironment,
  DastLimits,
  DastMethod,
  DastOrg,
  DastProfile,
  DastScenarioSummary,
  DastSummary,
  DastTarget,
  DastTargetConfig,
  DastTargetVersion,
  DastTruncated,
  DastVerifyError,
  DastWindow,
  GateProblem,
  IssueSummary,
  RelatedIssue,
  Scan,
  ScanStatus,
  ScenarioResult,
} from "../api/types";
import { utf8Length } from "./scanRules";
import { visibleText } from "./visibleText";

// v0.9: dynamic scans. Words, and the checks the forms make before the server makes them again
// (backend/internal/dast). Nothing here decides anything: a wrong answer costs a round trip.

export const PROFILE_LABELS: Record<DastProfile, string> = { passive: "Passive", api: "API", full: "Full", scenario: "Scenarios" };
export const PROFILE_TEXT: Record<DastProfile, string> = {
  passive: "Crawls the site and looks at the answers. Sends only GET, HEAD and OPTIONS.",
  api: "Attacks the operations of the API description.",
  full: "Crawls, then attacks everything it found.",
  scenario: "Runs the approved business scenarios.",
};
export const ENVIRONMENT_LABELS: Record<DastEnvironment, string> = { production: "Production", staging: "Staging", ephemeral: "Ephemeral" };
export const ENVIRONMENT_TEXT: Record<DastEnvironment, string> = {
  production: "Real users and data. Active scans need a scan window; scenarios never run here.",
  staging: "A copy for testing.",
  ephemeral: "Made for one test and thrown away, such as a preview.",
};
export const APPROVAL_STATUS_LABELS: Record<DastApprovalStatus, string> = {
  pending: "Pending",
  approved: "Approved",
  rejected: "Rejected",
  revoked: "Revoked",
  expired: "Expired",
};
export const CREDENTIAL_KIND_LABELS: Record<DastCredentialKind, string> = {
  bearer: "Bearer token",
  header: "Header",
  basic: "Basic (user name and password)",
  cookie: "Cookie",
  oauth2_client_credentials: "OAuth 2 client credentials",
  login: "Login form",
};

export const active = (p: DastProfile) => p !== "passive";
const READS: readonly string[] = ["GET", "HEAD", "OPTIONS"];
/** Methods that may change data on the target. Anything unknown counts as one. */
export const changesData = (method: string) => !READS.includes(method.toUpperCase());

/** The server's order; a method it doesn't know goes last. */
export function sortMethods(ms: readonly string[]): string[] {
  const at = (m: string) => {
    const i = (DAST_METHODS as string[]).indexOf(m);
    return i < 0 ? 99 : i;
  };
  return [...ms].sort((a, b) => at(a) - at(b));
}

// ---- Outcomes of a scan ----

export const TRUNCATED_TEXT: Record<DastTruncated, string> = {
  max_requests: "it reached the most requests the target allows",
  max_minutes: "it ran for as long as the target allows",
  window_closed: "the approved window closed",
  target_errors: "the target kept failing to answer",
  auth_lost: "the sign-in stopped working and couldn't be renewed",
};
export const AUTH_TEXT: Record<DastSummary["auth"], { label: string; tone: "neutral" | "success" | "danger" }> = {
  none: { label: "Not used", tone: "neutral" },
  ok: { label: "Signed in", tone: "success" },
  failed: { label: "Failed", tone: "danger" },
  lost: { label: "Lost during the scan", tone: "danger" },
};
/** Why the egress proxy refused a request (DastSummary.blocked). */
const BLOCKED_TEXT: Record<string, { label: string; text: string }> = {
  client: { label: "Not from a scanner", text: "Something other than this scan's own tools asked." },
  origin: { label: "Another host", text: "A link, redirect or script pointed outside the target." },
  scope: { label: "Out of scope", text: "The path is excluded or not included, or the method isn't allowed." },
  address: { label: "Blocked address", text: "The host resolved to an address this server doesn't scan." },
  budget: { label: "Over the limits", text: "The scan had used up its requests or its time." },
  request: { label: "Malformed", text: "The request couldn't be read in only one way, so it wasn't sent." },
};
export function blockedRows(blocked: DastSummary["blocked"]): { reason: string; label: string; text: string; count: number }[] {
  return Object.entries(blocked)
    .filter(([, n]) => typeof n === "number" && n > 0)
    .map(([reason, count]) => ({ reason, count, ...(BLOCKED_TEXT[reason] ?? { label: visibleText(reason, { max: 40 }), text: "" }) }))
    .sort((a, b) => b.count - a.count);
}

/** Three results, three looks. Inconclusive proves nothing, so it never reads as a success. */
export const SCENARIO_RESULTS: Record<ScenarioResult, { label: string; tone: "success" | "danger" | "warn"; text: string }> = {
  passed: { label: "Passed", tone: "success", text: "Every assertion held." },
  violated: { label: "Violated", tone: "danger", text: "An assertion failed: the rule doesn't hold." },
  inconclusive: { label: "Inconclusive", tone: "warn", text: "It didn't prove anything: a step before the assertions didn't go as expected." },
};
/** A result this build doesn't know isn't a success either. */
export function scenarioResult(r: string): (typeof SCENARIO_RESULTS)[ScenarioResult] {
  return Object.hasOwn(SCENARIO_RESULTS, r) ? SCENARIO_RESULTS[r as ScenarioResult] : SCENARIO_RESULTS.inconclusive;
}

export const GATE_PROBLEM_TEXT: Record<GateProblem, string> = {
  truncated: "The scan was cut short, so it can't pass the pipeline gate.",
  auth: "The scan wasn't signed in the whole time, so it can't pass the pipeline gate.",
  coverage: "The scan reached no endpoint, or fewer endpoints than the target asks for, so it can't pass the pipeline gate.",
  inconclusive: "A scenario proved nothing, so the scan can't pass the pipeline gate.",
  tools: "A tool didn't finish, or not everything it found was kept, so the scan can't pass the pipeline gate.",
};
/** What the gate will say of a finished scan, in the server's order of precedence. */
export function gateProblem(status: ScanStatus, s: DastSummary): GateProblem | null {
  if (s.truncated) return "truncated";
  if (s.auth === "failed" || s.auth === "lost") return "auth";
  if (s.endpoints < s.min_endpoints || (s.endpoints < 1 && s.scenarios.length === 0)) return "coverage";
  if (s.scenarios.some((x) => x.result !== "passed" && x.result !== "violated")) return "inconclusive";
  if (status === "partial") return "tools";
  return null;
}

export const VERIFY_ERROR_TEXT: Record<DastVerifyError, string> = {
  not_found: "Neither the DNS record nor the file was found. DNS changes can take a while to show up.",
  mismatch: "Something is published there, but not this target's value. Copy it again.",
  unreachable: "The host didn't answer.",
  blocked:
    "The host resolves to a private or internal address, which this server doesn't scan. Your operator can allow it with WARDEN_DAST__ALLOW_PRIVATE_CIDRS.",
};
export const CREDENTIAL_ERROR_TEXT: Record<DastCredentialError, string> = {
  auth_failed: "The target refused the sign-in, or the sign-in check didn't answer as expected.",
  auth_lost: "The session ended during a scan and couldn't be renewed.",
  unreachable: "The target didn't answer.",
  blocked: "The target resolves to an address this server doesn't scan.",
};

export const RELATED_TEXT: Record<RelatedIssue["reason"], string> = {
  cwe: "Same weakness",
  cwe_route: "Same weakness, in code that names this route",
};

// ---- Dynamic scans and issues ----

const TARGET_PREFIX = "(dast) ";
export const isDastIssue = (i: Pick<IssueSummary, "target">) => i.target.startsWith(TARGET_PREFIX);
export const isDastScan = (s: Pick<Scan, "kind">) => s.kind === "dast";
/** "shop-staging" of "(dast) shop-staging"; "" for any other target. */
export function dastTargetKey(target: string): string {
  return target.startsWith(TARGET_PREFIX) ? target.slice(TARGET_PREFIX.length) : "";
}
/** Keys for the issue list's "Dynamic target" filter; one from the URL stays listed. */
export function dastTargetChoices(rows: { kind: string; target: string }[] | undefined, current: string): string[] {
  const keys = new Set((rows ?? []).filter((r) => r.kind === "dast").map((r) => dastTargetKey(r.target)));
  if (current) keys.add(current);
  return [...keys].filter((k) => TARGET_KEY_RE.test(k)).sort();
}
/** "GET /users/{id}": from the target, so made visible. */
export function endpointText(method: string | null | undefined, path: string | null | undefined, max = 200): string {
  return [visibleText(method ?? "", { max: 16 }), visibleText(path ?? "", { max })].filter(Boolean).join(" ");
}

export const dastTargetsHref = (orgId: string, projectId: string) => `/orgs/${orgId}/projects/${projectId}/dynamic-targets`;
export const dastTargetHref = (orgId: string, projectId: string, targetId: string, tab = "") =>
  `${dastTargetsHref(orgId, projectId)}/${encodeURIComponent(targetId)}${tab ? `/${tab}` : ""}`;
export const dastOrgHref = (orgId: string) => `/orgs/${orgId}/dynamic-scans`;
export const scanHref = (orgId: string, projectId: string, scanId: string) => `/orgs/${orgId}/projects/${projectId}/scans?scan=${encodeURIComponent(scanId)}`;

// ---- Window ----

export const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const;
export const WEEKDAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"] as const;

/** "Every day", "Mon–Fri", "Mon, Wed" */
export function daysText(days: readonly number[]): string {
  const ds = [...new Set(days)].filter((d) => d >= 1 && d <= 7).sort((a, b) => a - b);
  if (ds.length === 7) return "Every day";
  const run = ds.length > 2 && ds.every((d, i) => i === 0 || d === ds[i - 1]! + 1);
  const name = (d: number) => WEEKDAYS[d - 1]!;
  return run ? `${name(ds[0]!)}–${name(ds.at(-1)!)}` : ds.map(name).join(", ");
}

export function windowText(w: DastWindow): string {
  const next = w.end < w.start ? " the next day" : "";
  return `${daysText(w.days)}, ${w.start} to ${w.end}${next} (${w.timezone})`;
}

const CLOCK_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
export const isClock = (s: string) => CLOCK_RE.test(s);

export function isTimezone(tz: string): boolean {
  if (!tz || tz === "Local" || /^[+-]/.test(tz)) return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

export function browserTimezone(): string {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return isTimezone(tz) ? tz : "UTC";
}

/** IANA names for the time zone select; `current` stays listed even if this browser lacks it. */
export function timezones(current: string): string[] {
  const all = new Set<string>(["UTC", ...Intl.supportedValuesOf("timeZone")]);
  if (current) all.add(current);
  return [...all].sort((a, b) => a.localeCompare(b));
}

export function validateWindow(w: DastWindow): Record<string, string> {
  const e: Record<string, string> = {};
  if (w.days.length === 0) e.days = "Choose at least one day.";
  if (!isClock(w.start)) e.start = "Enter a time such as 22:00.";
  if (!isClock(w.end)) e.end = "Enter a time such as 06:00.";
  else if (w.start === w.end) e.end = "The window needs to end at another time than it starts.";
  if (!isTimezone(w.timezone)) e.timezone = "Choose a time zone.";
  return e;
}

const minutes = (s: string) => Number(s.slice(0, 2)) * 60 + Number(s.slice(3, 5));

/** Whether the window is open, by its own time zone (dast.Window.Closes). */
export function windowOpen(w: DastWindow, now: Date = new Date()): boolean {
  if (Object.keys(validateWindow(w)).length > 0) return false;
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: w.timezone, weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(now);
  const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "";
  const day = (WEEKDAYS as readonly string[]).indexOf(get("weekday")) + 1;
  const m = Number(get("hour")) * 60 + Number(get("minute"));
  const [s, e] = [minutes(w.start), minutes(w.end)];
  const yesterday = day === 1 ? 7 : day - 1;
  if (w.days.includes(day) && m >= s && (e < s || m < e)) return true;
  return e < s && w.days.includes(yesterday) && m < e;
}

// ---- Paths and origins ----

/** dast.ValidPath: a path with exactly one spelling. */
export function validPath(p: string): boolean {
  if (!p.startsWith("/") || utf8Length(p) > 512 || /[?#\\;%\u0000-\u0020\u007f\ufffd]/.test(p)) return false;
  const segs = p.slice(1).split("/");
  // One trailing slash is fine; an empty segment anywhere else is "//".
  if (segs.at(-1) === "") segs.pop();
  return segs.every((s) => s !== "" && s !== "." && s !== "..");
}

const under = (p: string, prefix: string) => {
  const x = prefix.replace(/\/$/, "");
  return p === x || p.startsWith(`${x}/`);
};
export function inScope(c: Pick<DastTargetConfig, "include_paths" | "exclude_paths">, p: string): boolean {
  return c.include_paths.some((x) => under(p, x)) && !c.exclude_paths.some((x) => under(p.toLowerCase(), x.toLowerCase()));
}

const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const V4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/** dast.ParseBaseURL, in words: null when it is one plain origin. */
export function baseUrlProblem(raw: string): string | null {
  const s = raw.trim();
  if (!s) return "Enter the address, such as https://staging.example.com.";
  const m = /^(https?):\/\/(\[[0-9a-fA-F:.]+\]|[^/?#@:[\]\\\s]+)(?::(\d{1,5}))?(\/?)$/i.exec(s);
  if (!m || s.length > 512) return "Use http(s)://host or http(s)://host:port, with no path, query or user name. Paths go under Scope & limits.";
  const port = m[3];
  if (port !== undefined && (Number(port) < 1 || Number(port) > 65535)) return "The port must be from 1 to 65535.";
  const host = m[2]!.toLowerCase();
  if (host.startsWith("[")) return null;
  if (V4_RE.test(host)) return null;
  const last = host.slice(host.lastIndexOf(".") + 1);
  // "2130706433" and "0x7f.1" are addresses to some resolvers and names to others.
  if (host.length > 253 || !HOST_RE.test(host) || /^(?:\d+|0x[0-9a-f]+)$/.test(last))
    return "This isn't a host name Warden accepts. Write an international name in its xn-- form.";
  return null;
}

export const TARGET_KEY_RE = /^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/;
/** A key from the name, until the user writes their own. */
export function suggestKey(name: string): string {
  return name
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+/, "")
    .slice(0, 40)
    .replace(/-+$/, "");
}

export interface TargetForm {
  name: string;
  key: string;
  base_url: string;
  environment: DastEnvironment | "";
}
export function validateTargetForm(f: TargetForm): Record<string, string> {
  const e: Record<string, string> = {};
  if (!f.name.trim()) e.name = "Enter a name.";
  else if (f.name.trim().length > 100) e.name = "Use at most 100 characters.";
  if (!TARGET_KEY_RE.test(f.key)) e.key = "Use lowercase letters, digits and hyphens, at most 40, starting and ending with a letter or digit.";
  const url = baseUrlProblem(f.base_url);
  if (url) e.base_url = url;
  if (!f.environment) e.environment = "Choose what kind of system this is.";
  return e;
}

// ---- Scope and limits ----

export const API_SPEC_MAX_BYTES = 900 << 10;

export const DEFAULT_CONFIG: DastTargetConfig = {
  include_paths: ["/"],
  exclude_paths: [],
  methods: DAST_METHODS.filter((m) => m !== "DELETE"),
  seed_paths: [],
  max_rps: 10,
  max_connections: 4,
  max_requests: 20_000,
  max_minutes: 60,
  min_endpoints: 0,
  allow_invalid_tls: false,
  auth_check: null,
};

/** The editor's state: paths as text (one per line), numbers as typed. */
export interface ConfigForm {
  include: string;
  exclude: string;
  seed: string;
  methods: DastMethod[];
  max_rps: string;
  max_connections: string;
  max_requests: string;
  max_minutes: string;
  min_endpoints: string;
  allow_invalid_tls: boolean;
  authOn: boolean;
  authPath: string;
  authStatus: string;
  authBody: string;
}

export function configToForm(c: DastTargetConfig): ConfigForm {
  return {
    include: c.include_paths.join("\n"),
    exclude: c.exclude_paths.join("\n"),
    seed: c.seed_paths.join("\n"),
    methods: c.methods,
    max_rps: String(c.max_rps),
    max_connections: String(c.max_connections),
    max_requests: String(c.max_requests),
    max_minutes: String(c.max_minutes),
    min_endpoints: String(c.min_endpoints),
    allow_invalid_tls: c.allow_invalid_tls,
    authOn: c.auth_check !== null,
    authPath: c.auth_check?.path ?? "/",
    authStatus: String(c.auth_check?.status ?? 200),
    authBody: c.auth_check?.body_contains ?? "",
  };
}

export const pathLines = (s: string) =>
  s
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
const int = (s: string) => (/^\d{1,9}$/.test(s.trim()) ? Number(s.trim()) : NaN);

export function formToConfig(f: ConfigForm): DastTargetConfig {
  return {
    include_paths: pathLines(f.include),
    exclude_paths: pathLines(f.exclude),
    seed_paths: pathLines(f.seed),
    methods: DAST_METHODS.filter((m) => f.methods.includes(m)),
    max_rps: int(f.max_rps),
    max_connections: int(f.max_connections),
    max_requests: int(f.max_requests),
    max_minutes: int(f.max_minutes),
    min_endpoints: int(f.min_endpoints),
    allow_invalid_tls: f.allow_invalid_tls,
    auth_check: f.authOn ? { path: f.authPath.trim(), status: int(f.authStatus), body_contains: f.authBody } : null,
  };
}

/** Problems by the server's field names (dast.Config.Validate). `hasCredentials`: the server then
 *  needs the sign-in check, or it couldn't tell a signed-out scan from a clean one. */
export function validateConfig(c: DastTargetConfig, limits: DastLimits, hasCredentials: boolean): Record<string, string> {
  const e: Record<string, string> = {};
  const paths = (field: "include_paths" | "exclude_paths" | "seed_paths", least: number) => {
    const ps = c[field];
    if (ps.length < least) e[field] = "List at least one path. / means everything.";
    else if (ps.length > 100) e[field] = "List at most 100 paths.";
    else {
      const bad = ps.find((p) => !validPath(p));
      const twice = ps.find((p, i) => ps.indexOf(p) !== i);
      if (bad !== undefined) e[field] = `${visibleText(bad, { max: 80 })} isn't a plain path. Start with /, without a query, % escapes, spaces, // or dot segments.`;
      else if (twice !== undefined) e[field] = `${twice} is listed twice.`;
    }
  };
  paths("include_paths", 1);
  paths("exclude_paths", 0);
  paths("seed_paths", 0);
  if (c.methods.length === 0) e.methods = "Choose at least one method.";
  const limit = (field: "max_rps" | "max_connections" | "max_requests" | "max_minutes" | "min_endpoints", lo: number, hi: number) => {
    const v = c[field];
    if (!Number.isInteger(v) || v < lo || v > hi) e[field] = `Enter a whole number from ${lo} to ${hi.toLocaleString("en-US")}.`;
  };
  limit("max_rps", 1, limits.max_rps);
  limit("max_connections", 1, limits.max_connections);
  limit("max_requests", 1, limits.max_requests);
  limit("max_minutes", 1, limits.max_minutes);
  limit("min_endpoints", 0, 100_000);
  const outside = e.include_paths ? undefined : c.seed_paths.find((p) => validPath(p) && !inScope(c, p));
  if (outside !== undefined && !e.seed_paths) e.seed_paths = `${outside} isn't in scope, so a scan can't start there.`;
  const a = c.auth_check;
  if (!a) {
    if (hasCredentials) e.auth_check = "The target has credentials, so Warden needs a page that tells whether it is signed in.";
  } else if (!validPath(a.path)) e.auth_check = "The path must start with / and be written plainly.";
  else if (!Number.isInteger(a.status) || a.status < 200 || a.status > 299) e.auth_check = "The status must be from 200 to 299.";
  else if (utf8Length(a.body_contains) > 200) e.auth_check = "Use at most 200 characters of body text.";
  else if (!e.include_paths && !inScope(c, a.path)) e.auth_check = "The path must be in scope.";
  return e;
}

/** `wider`: a scan may do more than before, so an approver should look twice. */
export interface ConfigChange {
  text: string;
  wider: boolean;
}

type Versioned = Pick<DastTargetVersion, "config"> & Partial<Pick<DastTargetVersion, "environment" | "api_spec" | "actors">>;

/** What changed between two versions, in words. */
export function configChanges(from: Versioned, to: Versioned): ConfigChange[] {
  const out: ConfigChange[] = [];
  const [a, b] = [from.config, to.config];
  const add = (text: string, wider = false) => out.push({ text, wider });
  const lists = (label: string, x: readonly string[], y: readonly string[], widerWhenAdded: boolean, widerWhenRemoved: boolean) => {
    for (const p of y) if (!x.includes(p)) add(`${label}: ${p} added`, widerWhenAdded);
    for (const p of x) if (!y.includes(p)) add(`${label}: ${p} removed`, widerWhenRemoved);
  };
  // Less is asked for before a scan of anything but production.
  if (from.environment && to.environment && from.environment !== to.environment)
    add(`Environment: ${ENVIRONMENT_LABELS[from.environment]} → ${ENVIRONMENT_LABELS[to.environment]}`, from.environment === "production");
  lists("Included", a.include_paths, b.include_paths, true, false);
  lists("Excluded", a.exclude_paths, b.exclude_paths, false, true);
  lists("Methods", a.methods, b.methods, true, false);
  lists("Start paths", a.seed_paths, b.seed_paths, false, false);
  const num = (label: string, x: number, y: number) => {
    if (x !== y) add(`${label}: ${x.toLocaleString("en-US")} → ${y.toLocaleString("en-US")}`, y > x);
  };
  num("Requests per second", a.max_rps, b.max_rps);
  num("Connections", a.max_connections, b.max_connections);
  num("Requests in all", a.max_requests, b.max_requests);
  num("Minutes", a.max_minutes, b.max_minutes);
  if (a.min_endpoints !== b.min_endpoints) add(`Fewest endpoints: ${a.min_endpoints.toLocaleString("en-US")} → ${b.min_endpoints.toLocaleString("en-US")}`);
  if (a.allow_invalid_tls !== b.allow_invalid_tls) add(b.allow_invalid_tls ? "Invalid TLS certificates accepted" : "Invalid TLS certificates refused", b.allow_invalid_tls);
  const check = (c: DastTargetConfig) => (c.auth_check ? authCheckText(c.auth_check) : "none");
  if (check(a) !== check(b)) add(`Sign-in check: ${check(a)} → ${check(b)}`);
  if (from.api_spec !== undefined && to.api_spec !== undefined) {
    const spec = (s: DastTargetVersion["api_spec"] | undefined) => (s ? apiSpecText(s) : "none");
    if (spec(from.api_spec) !== spec(to.api_spec)) add(`API description: ${spec(from.api_spec)} → ${spec(to.api_spec)}`, (to.api_spec?.operations ?? 0) > (from.api_spec?.operations ?? 0));
    else if (from.api_spec?.sha256 !== to.api_spec?.sha256) add("API description: replaced by another with the same title and number of operations", true);
  }
  if (from.actors && to.actors) {
    lists("Signs in as", from.actors.map(actorText), to.actors.map(actorText), true, false);
    for (const y of to.actors) {
      const x = from.actors.find((o) => o.name === y.name);
      if (!x) continue;
      if (x.login && y.login && loginText(x.login) !== loginText(y.login)) add(`${y.name}: ${loginText(x.login)} → ${loginText(y.login)}`, true);
      if (x.secret_set_at !== y.secret_set_at) add(`${y.name}: new secret, perhaps of another account`, true);
    }
  }
  return out;
}

/** The name can't hold anything odd (the server takes a-z, 0-9 and "_"); the account can. It is
 *  called a user name, not "signs in as": only the target knows whose the secret is. */
export function actorText(a: DastActor): string {
  const as = a.identity === null ? "" : `, ${identityLabel(a.kind)} “${visibleText(a.identity, { max: 512 })}”`;
  return `${a.name}${as} (${CREDENTIAL_KIND_LABELS[a.kind] ?? a.kind}${a.is_default ? ", default" : ""})`;
}

export const identityLabel = (kind: DastCredentialKind) => (kind === "oauth2_client_credentials" ? "client ID" : "user name");
/** Kinds without a user name. */
const NAMELESS: readonly DastCredentialKind[] = ["header", "bearer", "cookie"];
/** Why an actor is shown without its user name. */
export function hiddenIdentity(a: Pick<DastActor, "kind" | "identity">): string | null {
  if (a.identity !== null) return null;
  return NAMELESS.includes(a.kind) ? "Warden can't tell whose value it is" : `${identityLabel(a.kind)} not shown`;
}

const LOGIN_VALUE: Record<DastActorLogin["fields"][number]["value"], string> = {
  username: "user name",
  password: "password",
  totp: "one-time code",
  csrf: "CSRF token",
  fixed: "a fixed value",
};
/** What a login sends, with names that whoever set it up chose. */
export function loginText(l: DastActorLogin): string {
  return `POST ${l.path} with ${l.fields.map((f) => `“${visibleText(f.name, { max: 128 })}” (${LOGIN_VALUE[f.value] ?? "a value"})`).join(", ")}`;
}

export function authCheckText(a: NonNullable<DastTargetConfig["auth_check"]>): string {
  return `GET ${a.path} answers ${a.status}${a.body_contains ? ` with “${visibleText(a.body_contains, { max: 200 })}” in the body` : ""}`;
}
/** The title comes from the uploaded description. */
export function apiSpecText(s: NonNullable<DastTargetVersion["api_spec"]>): string {
  return `${s.format === "graphql" ? "GraphQL" : "OpenAPI"} “${visibleText(s.title, { max: 120 })}”, ${s.operations.toLocaleString("en-US")} operation${s.operations === 1 ? "" : "s"}`;
}

// ---- Which profile can run ----

export interface ProfileContext {
  org: Pick<DastOrg, "enabled" | "paused">;
  target: Pick<DastTarget, "environment" | "verification" | "approval" | "api_spec" | "archived" | "last_scan">;
  projectArchived: boolean;
  canRun: boolean;
  /** undefined while loading: then nothing is said about scenarios. */
  scenarios: readonly Pick<DastScenarioSummary, "approved" | "enabled">[] | undefined;
  /** The current approval's window (null: any time). */
  window: DastWindow | null;
  now?: Date;
}

const RUNNING = ["pending_upload", "queued", "running"];

/** Why a profile can't run now, the first reason someone can do something about; null when it can.
 *  The server decides again (the same reasons as errors.ts MESSAGES). */
export function profileBlock(p: DastProfile, c: ProfileContext): string | null {
  const t = c.target;
  if (!c.org.enabled) return "Dynamic scanning is off on this server.";
  if (c.org.paused) return "Dynamic scans are paused for this org.";
  if (c.projectArchived) return "This project is archived.";
  if (t.archived) return "This target is archived.";
  if (!c.canRun) return "Your role can't run dynamic scans. Project owners, developers and security leads can.";
  if (p === "scenario" && t.environment === "production") return "Scenarios change business data, so they never run on production.";
  if (!t.verification.verified) return "The target isn't verified yet.";
  if (p === "api" && !t.api_spec) return "There is no API description. Add one under Scope & limits.";
  if (p === "scenario" && c.scenarios && !c.scenarios.some((s) => s.enabled && s.approved)) return "No scenario is turned on and approved.";
  if (active(p) && t.approval !== "approved") {
    if (t.approval === "pending") return "Waiting for a security lead to approve this version.";
    if (t.approval === "expired") return "The approval has expired. Request a new one.";
    return "This version needs an approval first.";
  }
  if (active(p) && c.window && !windowOpen(c.window, c.now)) return `Only in the approved window: ${windowText(c.window)}.`;
  if (t.last_scan && RUNNING.includes(t.last_scan.status)) return "A scan of this target is running.";
  return null;
}

/** The list's one-look state of a target. */
export function readiness(t: Pick<DastTarget, "verification" | "approval" | "archived">): { label: string; tone: "neutral" | "success" | "warn" | "danger" | "accent" } {
  if (t.archived) return { label: "Archived", tone: "neutral" };
  if (!t.verification.verified) return { label: "Not verified", tone: "warn" };
  if (t.approval === "approved") return { label: "Active scans approved", tone: "success" };
  if (t.approval === "pending") return { label: "Approval pending", tone: "accent" };
  if (t.approval === "expired") return { label: "Approval expired", tone: "warn" };
  return { label: "Passive scans only", tone: "neutral" };
}

export const REASON_MIN = 20;
export const NOTE_MAX = 2000;
export const APPROVAL_DAYS_MAX = 180;

export function validateApprovalForm(f: { reason: string; days: string; window: DastWindow | null }, env: DastEnvironment): Record<string, string> {
  const e: Record<string, string> = {};
  const n = f.reason.trim().length;
  if (n < REASON_MIN) e.reason = `Write at least ${REASON_MIN} characters, so the approver knows what this is for.`;
  else if (n > NOTE_MAX) e.reason = "Use at most 2,000 characters.";
  const d = int(f.days);
  if (!(d >= 1 && d <= APPROVAL_DAYS_MAX)) e.expires_in_days = `Enter 1 to ${APPROVAL_DAYS_MAX} days.`;
  if (f.window) Object.assign(e, validateWindow(f.window));
  else if (env === "production") e.window = "Production needs a scan window.";
  return e;
}

// ---- Credentials ----

/** The secret fields each kind needs; a login only those its fields use (secretFields). */
const SECRET_FIELDS: Record<DastCredentialKind, { name: keyof DastCredentialSecret; label: string; hint?: string }[]> = {
  bearer: [{ name: "value", label: "Token" }],
  header: [{ name: "value", label: "Header value" }],
  cookie: [{ name: "value", label: "Cookie value" }],
  basic: [
    { name: "username", label: "User name" },
    { name: "password", label: "Password" },
  ],
  oauth2_client_credentials: [
    { name: "client_id", label: "Client ID" },
    { name: "client_secret", label: "Client secret" },
  ],
  login: [
    { name: "username", label: "User name" },
    { name: "password", label: "Password" },
    { name: "totp_secret", label: "TOTP secret", hint: "Base32." },
  ],
};

export interface CredentialForm {
  actor: string;
  is_default: boolean;
  kind: DastCredentialKind;
  header_name: string;
  cookie_name: string;
  token_path: string;
  scope: string;
  loginPath: string;
  loginFormat: "form" | "json";
  /** Rows of name → template. */
  loginFields: { name: string; value: string }[];
  csrfPath: string;
  csrfField: string;
  tokenPointer: string;
}

export function credentialForm(c?: { actor: string; is_default: boolean; kind: DastCredentialKind; config: DastCredentialConfig }): CredentialForm {
  const l = c?.config.login;
  return {
    actor: c?.actor ?? "",
    is_default: c?.is_default ?? false,
    kind: c?.kind ?? "login",
    header_name: c?.config.header_name ?? "",
    cookie_name: c?.config.cookie_name ?? "",
    token_path: c?.config.token_path ?? "",
    scope: c?.config.scope ?? "",
    loginPath: l?.path ?? "/login",
    loginFormat: l?.format ?? "form",
    loginFields: l
      ? Object.entries(l.fields).map(([name, value]) => ({ name, value }))
      : [
          { name: "username", value: "{username}" },
          { name: "password", value: "{password}" },
        ],
    csrfPath: l?.csrf_path ?? "",
    csrfField: l?.csrf_field ?? "",
    tokenPointer: l?.token_pointer ?? "",
  };
}

/** Only what the kind uses: leftovers of another kind are never sent. */
export function credentialConfig(f: CredentialForm): DastCredentialConfig {
  switch (f.kind) {
    case "header":
      return { header_name: f.header_name.trim() };
    case "cookie":
      return { cookie_name: f.cookie_name.trim() };
    case "oauth2_client_credentials":
      return { token_path: f.token_path.trim(), ...(f.scope.trim() ? { scope: f.scope.trim() } : {}) };
    case "login":
      return {
        login: {
          path: f.loginPath.trim(),
          format: f.loginFormat,
          fields: Object.fromEntries(f.loginFields.filter((x) => x.name.trim()).map((x) => [x.name.trim(), x.value])),
          ...(f.csrfPath.trim() ? { csrf_path: f.csrfPath.trim() } : {}),
          ...(f.csrfField.trim() ? { csrf_field: f.csrfField.trim() } : {}),
          ...(f.tokenPointer.trim() ? { token_pointer: f.tokenPointer.trim() } : {}),
        },
      };
    default:
      return {};
  }
}

/** A login can name its user in a fixed field, so it has no user name of its own then. */
export function secretFields(f: Pick<CredentialForm, "kind" | "loginFields">) {
  const uses = (p: string) => f.loginFields.some((x) => x.value.includes(p));
  return SECRET_FIELDS[f.kind].filter((x) => f.kind !== "login" || x.name === "password" || uses(x.name === "username" ? "{username}" : "{totp}"));
}

export function credentialSecret(f: Pick<CredentialForm, "kind" | "loginFields">, values: DastCredentialSecret): DastCredentialSecret {
  const out: DastCredentialSecret = {};
  for (const { name } of secretFields(f)) if (values[name]) out[name] = values[name];
  return out;
}

const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/;

/** `needSecret`: a new credential, or one whose kind or settings changed (the server then wants the
 *  whole secret again, so a stored one can't be sent somewhere new). Messages never repeat a value. */
export function validateCredential(f: CredentialForm, secret: DastCredentialSecret, needSecret: boolean): Record<string, string> {
  const e: Record<string, string> = {};
  if (!/^[a-z][a-z0-9_]{0,31}$/.test(f.actor)) e.actor = "Use a lowercase letter, then lowercase letters, digits and underscores, at most 32.";
  else if (f.actor === "anonymous") e.actor = "anonymous is the actor without credentials. Choose another name.";
  if (f.kind === "header" && !TOKEN_RE.test(f.header_name.trim())) e.header_name = "Enter a header name, such as X-Api-Key.";
  if (f.kind === "cookie" && !TOKEN_RE.test(f.cookie_name.trim())) e.cookie_name = "Enter a cookie name, such as session.";
  if (f.kind === "oauth2_client_credentials" && !validPath(f.token_path.trim())) e.token_path = "Enter a path on the target, such as /oauth/token.";
  if (f.kind === "login") {
    if (!validPath(f.loginPath.trim())) e.login_path = "Enter a path on the target, such as /login.";
    const rows = f.loginFields.filter((x) => x.name.trim() || x.value);
    if (rows.length === 0) e.login_fields = "Add the fields the login sends.";
    else if (rows.some((x) => !x.name.trim())) e.login_fields = "Every field needs a name.";
    else if (new Set(rows.map((x) => x.name.trim())).size !== rows.length) e.login_fields = "A field is listed twice.";
    else if (!rows.some((x) => x.value.includes("{password}"))) e.login_fields = "One field must send {password}. Write the password itself only under Secret.";
    if (f.csrfPath.trim() && !validPath(f.csrfPath.trim())) e.csrf_path = "Enter a path on the target.";
    if (!!f.csrfPath.trim() !== !!f.csrfField.trim()) e.csrf_field = "Give both the page and the field, or neither.";
    if (f.tokenPointer.trim() && !f.tokenPointer.trim().startsWith("/")) e.token_pointer = "Enter a JSON pointer, such as /access_token.";
  }
  const fields = secretFields(f);
  if (needSecret || fields.some((x) => !!secret[x.name])) {
    for (const x of fields)
      if (!secret[x.name]) e[x.name] = x.name === "totp_secret" ? "A field uses {totp}, so enter the TOTP secret." : `Enter the ${x.label.toLowerCase().replace("id", "ID")}.`;
  }
  return e;
}

/** The server's fields by this form's names: config.login.path is login_path. */
export function dastFieldErrors(err: unknown): Record<string, string> {
  return Object.fromEntries(
    Object.entries(fieldErrors(err)).map(([k, v]) => [
      k
        .replace(/^config\./, "")
        .replace(/^login\.(?=csrf_|token_)/, "")
        .replace(/^login\./, "login_")
        .replace(/^auth_check\..*/, "auth_check"),
      v,
    ]),
  );
}

export const TEST_POLL_MAX_MS = 2 * 60_000;
/** A sign-in test is done once `last_used_at` or `last_error` moved, or the row was written again. */
export function signInTestDone(before: { last_used_at: string | null; last_error: string | null }, now: { last_used_at: string | null; last_error: string | null }): boolean {
  return before.last_used_at !== now.last_used_at || before.last_error !== now.last_error;
}

// ---- Scenarios ----

export const SCENARIO_KEY_PREFIX = "biz.";
export const SCENARIO_TEMPLATE = `# One rule of your business: steps that act, then assertions that must hold.
key: order-is-private
title: A customer can't read another customer's order
severity: high
cwe: [CWE-639]
actors: [alice, bob]
setup:
  - id: create
    as: alice
    request:
      method: POST
      path: /api/orders
      json: { item: 1, quantity: 1 }
    capture:
      order: /id
    require:
      status: [201]
steps:
  - id: read
    as: bob
    request:
      method: GET
      path: /api/orders/{order}
assert:
  - id: refused
    step: read
    status: [403, 404]
teardown:
  - as: alice
    request:
      method: DELETE
      path: /api/orders/{order}
`;
