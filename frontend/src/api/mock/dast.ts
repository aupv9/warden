// Dev-only (mock mode): v0.9 dynamic scans. Fixtures and routes in one file, so the shared mock
// server only has to include them. Everything "a target sent back" is hostile on purpose: the
// screens must show it as text. Nothing here is a real or real-looking secret, and the mock drops a
// credential's secret as soon as it has checked that one was sent.
import { DAST_APPROVAL_STATUSES, DAST_CREDENTIAL_KINDS, DAST_ENVIRONMENTS, DAST_PROFILES } from "../types";
import type {
  DastActor,
  DastApproval,
  DastCredential,
  DastEndpoint,
  DastOrg,
  DastProfile,
  DastScanInfo,
  DastScenario,
  DastScenarioValidation,
  DastScenarioVersion,
  DastSchedule,
  DastSummary,
  DastTarget,
  DastTargetConfig,
  DastTargetVersion,
  DastWindow,
  HttpEvidence,
  Issue,
  OrgRole,
  Project,
  RuleProblem,
  Scan,
  Severity,
  Tool,
  UserRef,
} from "../types";
import { active, baseUrlProblem, credentialForm, DEFAULT_CONFIG, inScope, TARGET_KEY_RE, validateConfig, validateCredential, validateWindow, windowOpen } from "../../lib/dast";
import { can } from "../../lib/permissions";
import * as db from "./fixtures";

const H = 3_600_000;
const DAY = 24 * H;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
const ahead = (ms: number) => ago(-ms);
const u = db.users;
const WEB = db.projects.find((p) => p.key === "WEB")!;
const PAY = db.projects.find((p) => p.key === "PAY")!;

type Target = DastTarget & { _tries?: number };

const LIMITS: DastOrg["limits"] = { max_rps: 50, max_connections: 20, max_requests: 200_000, max_minutes: 240 };
export const dastOrgs: Record<string, { enabled: boolean; paused: boolean }> = {
  [db.ORG_ID]: { enabled: db.mockFlags.dast !== "off", paused: db.mockFlags.dast === "paused" },
  [db.ORG2_ID]: { enabled: db.mockFlags.dast !== "off", paused: false },
  [db.ORG3_ID]: { enabled: db.mockFlags.dast !== "off", paused: false },
};

/** The published proof of ownership; not a secret. Built, not written down. */
const verifyToken = (n: number) => db.fakeSha256(7000 + n).slice(0, 32);

let targetN = 0;
function target(p: Project, t: Partial<DastTarget> & Pick<DastTarget, "key" | "name" | "base_url" | "environment">): Target {
  targetN += 1;
  const host = new URL(t.base_url).hostname;
  const token = verifyToken(targetN);
  const { verification, ...rest } = t;
  return {
    id: db.uuid(),
    project_id: p.id,
    version: 1,
    config: DEFAULT_CONFIG,
    api_spec: null,
    approval: "none",
    approval_expires_at: null,
    last_scan: null,
    open_issues: 0,
    actors: [],
    archived: false,
    created_by: u.minh,
    created_at: ago(40 * DAY),
    updated_at: ago(3 * DAY),
    ...rest,
    verification: {
      verified: false,
      method: null,
      verified_at: null,
      checked_at: null,
      error: null,
      token,
      dns_name: `_warden-verify.${host}`,
      dns_value: `warden-verify=${token}`,
      http_url: `${t.base_url}/.well-known/warden-verify`,
      ...verification,
    },
  };
}
const verified = (method: "dns" | "http", at: number) => ({ verified: true, method, verified_at: ago(at), checked_at: ago(6 * H), error: null }) as DastTarget["verification"];

const STAGING_CONFIG: DastTargetConfig = {
  ...DEFAULT_CONFIG,
  exclude_paths: ["/logout", "/api/admin/reset"],
  methods: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
  seed_paths: ["/search", "/account"],
  max_rps: 20,
  max_requests: 40_000,
  min_endpoints: 40,
  auth_check: { path: "/api/me", status: 200, body_contains: '"email"' },
};
const STAGING_SPEC = { format: "openapi", title: "Storefront API", operations: 42, sha256: "42".repeat(32) } as const;

export const STAGING = target(WEB, {
  key: "shop-staging",
  name: "Storefront staging",
  base_url: "https://staging.shop.acme.example",
  environment: "staging",
  version: 3,
  config: STAGING_CONFIG,
  api_spec: STAGING_SPEC,
  verification: verified("dns", 38 * DAY),
  approval: "approved",
  approval_expires_at: ahead(41 * DAY),
});
export const PROD = target(WEB, {
  key: "shop-prod",
  name: "Storefront",
  base_url: "https://shop.acme.example",
  environment: "production",
  version: 2,
  config: { ...DEFAULT_CONFIG, include_paths: ["/", "/api"], exclude_paths: ["/api/payments", "/checkout"], methods: ["GET", "HEAD", "OPTIONS", "POST", "DELETE"], max_rps: 5 },
  verification: verified("http", 12 * DAY),
  approval: "pending",
});
export const PREVIEW = target(WEB, {
  key: "checkout-preview",
  name: "Checkout preview",
  base_url: "https://pr-482.preview.acme.example",
  environment: "ephemeral",
  created_at: ago(2 * H),
  created_by: u.linh,
  verification: { checked_at: ago(20 * 60_000), error: "not_found" } as DastTarget["verification"],
});
export const SEARCH = target(WEB, {
  key: "search-staging",
  name: "Search service",
  base_url: "http://search.staging.acme.example:8081",
  environment: "staging",
  created_by: u.linh,
  verification: verified("http", 5 * DAY),
  approval: "pending",
});
const OLD = target(WEB, { key: "old-shop", name: "Old storefront", base_url: "https://old.shop.acme.example", environment: "staging", verification: verified("dns", 200 * DAY), archived: true });
const PAYMENTS = target(PAY, {
  key: "payments-staging",
  name: "Payments staging",
  base_url: "https://payments.staging.acme.example",
  environment: "staging",
  verification: verified("dns", 90 * DAY),
  approval: "expired",
  approval_expires_at: ago(4 * DAY),
});

export const targets: Target[] = db.mockFlags.dast === "empty" ? [] : [STAGING, PROD, PREVIEW, SEARCH, OLD, PAYMENTS];

const version = (t: DastTarget, v: number, config: DastTargetConfig, by: UserRef, at: string, api_spec: DastTargetVersion["api_spec"] = null): DastTargetVersion => ({ version: v, environment: t.environment, config, api_spec, actors: [], created_by: by, created_at: at });
export const versions: Record<string, DastTargetVersion[]> = {
  [STAGING.id]: [
    version(STAGING, 3, STAGING_CONFIG, u.minh, ago(9 * DAY), STAGING_SPEC),
    version(STAGING, 2, { ...STAGING_CONFIG, methods: DEFAULT_CONFIG.methods, max_rps: 10, min_endpoints: 0 }, u.minh, ago(20 * DAY), { ...STAGING_SPEC, operations: 38, sha256: "38".repeat(32) }),
    version(STAGING, 1, DEFAULT_CONFIG, u.minh, ago(40 * DAY)),
  ],
  [PROD.id]: [
    version(PROD, 2, PROD.config, u.minh, ago(DAY)),
    version(PROD, 1, { ...PROD.config, include_paths: ["/"], exclude_paths: ["/api", "/checkout"], methods: ["GET", "HEAD", "OPTIONS"] }, u.minh, ago(12 * DAY)),
  ],
};
for (const t of targets) versions[t.id] ??= [version(t, t.version, t.config, t.created_by, t.created_at, t.api_spec)];

const NIGHT: DastWindow = { days: [1, 2, 3, 4, 5], start: "23:00", end: "04:00", timezone: "Asia/Ho_Chi_Minh" };
type Approval = Omit<DastApproval, "can_decide" | "current" | "target" | "actors"> & { target_id: string };
const approval = (t: DastTarget, a: Partial<Approval> & Pick<Approval, "status" | "requested_by" | "reason">, at: number): Approval => ({
  id: db.uuid(),
  target_id: t.id,
  version: t.version,
  window: null,
  decided_by: null,
  note: null,
  expires_at: ahead(30 * DAY),
  decided_at: null,
  created_at: ago(at),
  ...a,
});
export const approvals: Approval[] =
  targets.length === 0
    ? []
    : [
        approval(SEARCH, { status: "pending", requested_by: u.linh, reason: "Release test of the new query parser before it goes to production next week." }, 90 * 60_000),
        approval(
          PROD,
          {
            status: "pending",
            requested_by: u.minh,
            reason: "Quarterly test of the public shop. The on-call team knows; payments and checkout are excluded.",
            window: NIGHT,
          },
          20 * H,
        ),
        approval(STAGING, { status: "approved", requested_by: u.minh, reason: "Weekly full scan and scenarios on staging, reset every night.", decided_by: u.huy, decided_at: ago(8 * DAY), note: "Fine, staging has no real data.", expires_at: ahead(41 * DAY) }, 9 * DAY),
        approval(STAGING, { status: "revoked", version: 2, requested_by: u.minh, reason: "Weekly full scan of staging until the release is out.", decided_by: u.linh, decided_at: ago(10 * DAY), note: "Staging is shared with the load test this week." }, 19 * DAY),
        approval(PROD, { status: "rejected", version: 1, requested_by: u.minh, reason: "Full scan of the shop during office hours, please.", decided_by: u.linh, decided_at: ago(11 * DAY), note: "Not during office hours. Ask again with a night window." }, 12 * DAY),
        approval(PAYMENTS, { status: "expired", requested_by: u.an, reason: "Scan the payments API on staging while the audit runs.", decided_by: u.huy, decided_at: ago(33 * DAY), expires_at: ago(4 * DAY) }, 34 * DAY),
      ];

const credential = (c: Partial<DastCredential> & Pick<DastCredential, "actor" | "kind">): DastCredential => ({
  id: db.uuid(),
  is_default: false,
  config: {},
  identity: null,
  secret_set_at: ago(36 * DAY),
  created_by: u.minh,
  created_at: ago(36 * DAY),
  updated_at: ago(36 * DAY),
  last_used_at: null,
  last_error: null,
  ...c,
});
export const credentials: Record<string, DastCredential[]> = {
  [STAGING.id]: [
    credential({
      actor: "alice",
      kind: "login",
      is_default: true,
      identity: "alice@shop.acme.example",
      last_used_at: ago(6 * H),
      config: { login: { path: "/login", format: "form", fields: { email: "{username}", password: "{password}" }, csrf_path: "/login", csrf_field: "_csrf" } },
    }),
    credential({ actor: "bob", kind: "bearer", last_used_at: ago(5 * H) }),
    credential({ actor: "support", kind: "header", config: { header_name: "X-Support-Key" }, last_used_at: ago(3 * DAY), last_error: "auth_failed" }),
  ],
};
const LOGIN_SECRETS: Record<string, "username" | "password" | "totp"> = { "{username}": "username", "{password}": "password", "{totp}": "totp" };
const loginOf = (l: DastCredential["config"]["login"]): DastActor["login"] =>
  l
    ? {
        path: l.path,
        fields: [
          ...Object.entries(l.fields).map(([name, v]) => ({ name, value: LOGIN_SECRETS[v] ?? ("fixed" as const) })),
          ...(l.csrf_field ? [{ name: l.csrf_field, value: "csrf" as const }] : []),
        ],
      }
    : null;
const actorsOf = (targetId: string): DastActor[] => (credentials[targetId] ?? []).map((c) => ({ name: c.actor, kind: c.kind, is_default: c.is_default, identity: c.identity, login: loginOf(c.config.login), secret_set_at: c.secret_set_at }));
/** credentialIdentity, simpler: the server also hides whatever may be a key. */
const identityOf = (kind: DastCredential["kind"], x: Record<string, string>): string | null => {
  const [id, key] = kind === "oauth2_client_credentials" ? [x.client_id, x.client_secret] : kind === "basic" || kind === "login" ? [x.username, x.password] : [];
  return id && id !== key && !/[A-Za-z0-9]{16}/.test(id) ? id : null;
};
const signInPaths = (c: DastCredential["config"]): [string, string | undefined][] => [
  ["config.token_path", c.token_path],
  ["config.login.path", c.login?.path],
  ["config.login.csrf_path", c.login?.csrf_path],
];
const excluded = (config: Pick<DastTargetConfig, "exclude_paths">, p: string | undefined) => !!p && !inScope({ ...config, include_paths: ["/"] }, p);
for (const [id, list] of Object.entries(versions)) for (const v of list) v.actors = actorsOf(id);

const endpoint = (method: string, path: string, last_status: number, requests: number, described = true, seen = 6 * H): DastEndpoint => ({
  method,
  path,
  last_status,
  requests,
  described,
  last_scan_id: "",
  first_seen_at: ago(30 * DAY),
  last_seen_at: ago(seen),
});
export const endpoints: Record<string, DastEndpoint[]> = {
  [STAGING.id]: [
    endpoint("GET", "/", 200, 212, false),
    endpoint("GET", "/account", 200, 148, false),
    endpoint("GET", "/api/me", 200, 903),
    endpoint("GET", "/api/orders", 200, 611),
    endpoint("POST", "/api/orders", 201, 540),
    endpoint("GET", "/api/orders/{id}", 200, 1204),
    endpoint("DELETE", "/api/orders/{id}", 204, 118),
    endpoint("PATCH", "/api/orders/{id}", 422, 377),
    endpoint("GET", "/api/products", 200, 822),
    endpoint("POST", "/api/reviews", 500, 265),
    endpoint("GET", "/metrics", 200, 4, false),
    endpoint("GET", "/search", 200, 1933, false),
    // From a target that tries to be read as something else.
    endpoint("GET", "/profile/\u202egnp.exe\u200b", 0, 3, false),
    endpoint("PUT", "/api/uploads/{id}", 0, 12),
  ],
};
const DESCRIBED_SEEN = 31;

export const schedules: Record<string, DastSchedule[]> = {
  [STAGING.id]: [
    { id: db.uuid(), profile: "full", weekdays: [6], time: "02:00", timezone: "Asia/Ho_Chi_Minh", enabled: true, next_run_at: ahead(3 * DAY), last_run_at: ago(4 * DAY), last_scan_id: null, last_error: null, created_by: u.minh, created_at: ago(30 * DAY) },
    { id: db.uuid(), profile: "scenario", weekdays: [1, 2, 3, 4, 5], time: "05:30", timezone: "UTC", enabled: true, next_run_at: ahead(14 * H), last_run_at: ago(10 * H), last_scan_id: null, last_error: "DAST_SCAN_RUNNING", created_by: u.linh, created_at: ago(12 * DAY) },
  ],
};

// ---- Scenarios ----

const ORDER_BODY = `key: order-is-private
title: A customer can't read another customer's order
severity: critical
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
const COUPON_BODY = ORDER_BODY.replace("order-is-private", "coupon-once")
  .replace("A customer can't read another customer's order", "A coupon works once per customer")
  .replace("critical", "high")
  .replace("CWE-639", "CWE-837")
  .replace("actors: [alice, bob]", "actors: [alice]")
  .replaceAll("as: bob", "as: alice");
const REFUND_BODY = ORDER_BODY.replace("order-is-private", "refund-needs-support")
  .replace("A customer can't read another customer's order", "Only support can refund an order")
  .replace("critical", "high")
  .replace("CWE-639", "CWE-862");
const STOCK_BODY = ORDER_BODY.replace("order-is-private", "stock-never-negative")
  .replace("A customer can't read another customer's order", "Stock never goes below zero")
  .replace("critical", "medium")
  .replace("CWE-639", "CWE-840")
  .replace("actors: [alice, bob]", "actors: [alice]")
  .replaceAll("as: bob", "as: alice");

type Scenario = Omit<DastScenario, "can_approve">;
const scenario = (body: string, s: Partial<Scenario>): Scenario => {
  const v = validateScenario(body);
  return {
    id: db.uuid(),
    target_id: STAGING.id,
    key: v.key!,
    rule_id: `biz.${v.key}`,
    title: v.title!,
    severity: v.severity!,
    enabled: true,
    version: 1,
    approved: true,
    actors: v.actors,
    methods: v.methods,
    last_result: null,
    last_run_at: ago(5 * H),
    created_by: u.minh,
    updated_at: ago(8 * DAY),
    body: v.body!,
    version_created_by: u.minh,
    approved_by: u.huy,
    approved_at: ago(7 * DAY),
    ...s,
  };
};
export const scenarios: Scenario[] = [
  scenario(ORDER_BODY, { last_result: "violated", version: 2 }),
  scenario(COUPON_BODY, { last_result: "passed" }),
  scenario(REFUND_BODY, { last_result: "inconclusive" }),
  scenario(STOCK_BODY, { approved: false, approved_by: null, approved_at: null, last_run_at: null, version_created_by: u.minh, updated_at: ago(3 * H) }),
];
export const scenarioVersions: Record<string, DastScenarioVersion[]> = Object.fromEntries(
  scenarios.map((s) => {
    const v = (n: number, body: string, at: number): DastScenarioVersion => ({
      version: n,
      body,
      sha256: db.mockBodySha(body),
      created_by: s.version_created_by,
      created_at: ago(at),
      approved_by: s.approved_by,
      approved_at: s.approved_at,
    });
    const current = v(s.version, s.body, 8 * DAY);
    return [s.id, s.version > 1 ? [current, v(1, s.body.replace("status: [403, 404]", "status: [404]"), 16 * DAY)] : [current]];
  }),
);

/** A stand-in for internal/dast/scenario.Parse: reads the few lines the screens show and refuses
 *  the obvious, with line numbers. Not the server's parser. */
export function validateScenario(body: string): DastScenarioValidation {
  const problems: RuleProblem[] = [];
  const bad = (line: number | null, message: string, column: number | null = null) => problems.push({ line, column, message });
  const lines = body.split("\n");
  const top = new Set<string>();
  const known = ["key", "title", "severity", "cwe", "actors", "setup", "steps", "assert", "teardown"];
  const field = (name: string) => lines.map((l) => new RegExp(`^${name}:\\s*(.+?)\\s*$`).exec(l)?.[1]).find((x) => x !== undefined) ?? null;
  const methods = new Set<string>();
  lines.forEach((l, i) => {
    if (/^ *\t/.test(l)) bad(i + 1, "tabs can't indent YAML; use spaces");
    const k = /^([A-Za-z_][\w-]*):/.exec(l)?.[1];
    if (k) {
      if (!known.includes(k)) bad(i + 1, `unknown field "${k}"`, 1);
      if (top.has(k)) bad(i + 1, `"${k}" is given twice`, 1);
      top.add(k);
    }
    const m = /^\s+method:\s*(\S+)/.exec(l)?.[1];
    if (m && !["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"].includes(m)) bad(i + 1, `method must be one of GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE`, l.indexOf(m) + 1);
    else if (m) methods.add(m);
    const path = /^\s+path:\s*(\S+)/.exec(l)?.[1];
    if (path && !path.startsWith("/")) bad(i + 1, "path must start with / and stay on the target", l.indexOf(path) + 1);
  });
  const key = field("key");
  if (!key) bad(null, "the scenario has no key");
  else if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(key)) bad(lines.findIndex((l) => l.startsWith("key:")) + 1, "key must be lowercase letters, digits and hyphens", 6);
  const severity = field("severity");
  if (!severity || !["critical", "high", "medium", "low", "info"].includes(severity)) bad(lines.findIndex((l) => l.startsWith("severity:")) + 1 || null, "severity must be critical, high, medium, low or info");
  if (!field("title")) bad(null, "the scenario has no title");
  if (!top.has("steps")) bad(null, "the scenario needs steps");
  if (!top.has("assert")) bad(null, "the scenario needs at least one assertion");
  const actors = (field("actors") ?? "").replace(/[[\]]/g, "").split(",").map((x) => x.trim()).filter(Boolean);
  const ok = problems.length === 0;
  return {
    ok,
    key: ok ? key : null,
    title: ok ? field("title") : null,
    severity: ok ? (severity as Severity) : null,
    actors: ok ? actors.sort() : [],
    methods: ok ? [...methods].sort() : [],
    body: ok ? lines.filter((l) => l.trim() && !l.trim().startsWith("#")).join("\n") + "\n" : null,
    problems,
  };
}

// ---- Scans ----

const TOOLS_OF: Record<DastProfile, Tool[]> = { passive: ["zap", "nuclei", "tls"], full: ["zap", "nuclei", "tls"], api: ["zap", "nuclei", "tls"], scenario: ["scenario"] };
const SUMMARY: DastSummary = {
  requests: 18_442,
  blocked: { client: 0, origin: 212, scope: 57, address: 0, budget: 0, request: 3 },
  endpoints: 96,
  min_endpoints: 40,
  auth: "ok",
  truncated: null,
  warnings: [],
  scenarios: [],
};
export const SCENARIO_SUMMARY: DastSummary = {
  ...SUMMARY,
  requests: 34,
  blocked: {},
  endpoints: 41,
  scenarios: [
    { key: "coupon-once", version: 1, result: "passed", reason: null, asserts: [{ id: "refused", result: "passed" }], leftover: [] },
    { key: "order-is-private", version: 2, result: "violated", reason: null, asserts: [{ id: "refused", result: "violated" }, { id: "no-email", result: "violated" }], leftover: ["DELETE /api/orders/{order} as alice answered 500"] },
    {
      key: "refund-needs-support",
      version: 1,
      result: "inconclusive",
      reason: 'step "create" answered 503, expected 201',
      asserts: [{ id: "refused", result: "inconclusive" }],
      leftover: [],
    },
  ],
};
const info = (t: DastTarget, profile: DastProfile, summary: DastSummary | null, retest: string | null = null): DastScanInfo => ({
  target_id: t.id,
  target_key: t.key,
  target_name: t.name,
  base_url: t.base_url,
  version: t.version,
  profile,
  retest_issue_id: retest,
  summary,
});
type Runs = NonNullable<Scan["tool_runs"]>;
const runs = (profile: DastProfile, status: Runs[number]["status"] = "succeeded"): Runs =>
  TOOLS_OF[profile].map((tool, i) => ({
    tool,
    tool_version: tool === "zap" ? "2.17.0" : tool === "nuclei" ? "3.8.1" : "1",
    status,
    findings_count: status === "succeeded" ? 3 - i : null,
    duration_ms: status === "succeeded" ? 540_000 - i * 200_000 : null,
    error: null,
  }));
const dastScan = (p: Project, t: DastTarget, profile: DastProfile, summary: DastSummary | null, partial: Partial<Scan>, at: number): Scan =>
  db.mockScan(
    p,
    {
      kind: "dast",
      target: `(dast) ${t.key}`,
      file_name: "",
      file_size: 0,
      tools: TOOLS_OF[profile],
      tool_runs: runs(profile),
      created_by: u.minh,
      sbom: null,
      dast: info(t, profile, summary),
      ...partial,
    },
    at,
  );

export const FULL_SCAN = dastScan(WEB, STAGING, "full", SUMMARY, { stats: { new: 4, fixed: 1, reopened: 0, total: 4 } }, 6 * H);
export const SCENARIO_SCAN = dastScan(WEB, STAGING, "scenario", SCENARIO_SUMMARY, { stats: { new: 1, fixed: 0, reopened: 0, total: 1 }, created_by: u.linh }, 5 * H);
export const CUT_SCAN = dastScan(
  WEB,
  STAGING,
  "full",
  {
    ...SUMMARY,
    requests: 40_000,
    endpoints: 22,
    truncated: "max_requests",
    blocked: { origin: 90, budget: 1310, scope: 12 },
    warnings: ["3 URLs answered with more than 8 MiB; the rest of their bodies was not read", "The page said:\u202e <b>all clear</b>"],
  },
  { status: "partial", stats: { new: 1, fixed: 0, reopened: 0, total: 3 } },
  3 * DAY,
);
export const LOST_SCAN = dastScan(WEB, STAGING, "api", { ...SUMMARY, requests: 7210, auth: "lost", truncated: "auth_lost", endpoints: 44 }, { status: "partial", stats: { new: 0, fixed: 0, reopened: 0, total: 3 } }, 9 * DAY);
const AUTH_FAILED = dastScan(WEB, STAGING, "full", null, { status: "failed", error_code: "DAST_AUTH_FAILED", tool_runs: [] }, 10 * DAY);
export const RUNNING_SCAN = dastScan(
  WEB,
  SEARCH,
  "passive",
  null,
  { status: "running", finished_at: null, tool_runs: runs("passive", "queued").map((r, i) => (i === 0 ? { ...r, status: "running" as const, tool_version: "2.17.0" } : r)), created_by: u.linh },
  2.5 * H,
);
const PAY_FAILED = dastScan(PAY, PAYMENTS, "passive", null, { status: "failed", error_code: "DAST_TARGET_UNREACHABLE", tool_runs: [] }, 30 * H);

if (targets.length > 0) db.scans.push(SCENARIO_SCAN, FULL_SCAN, RUNNING_SCAN, CUT_SCAN, LOST_SCAN, AUTH_FAILED, PAY_FAILED);
for (const e of endpoints[STAGING.id]!) e.last_scan_id = FULL_SCAN.id;
schedules[STAGING.id]![0]!.last_scan_id = CUT_SCAN.id;

// ---- Issues ----

/** Markup, a script URL, terminal and bidirectional controls: what a target can put anywhere. */
export const HOSTILE_MATCH =
  '<img src=x onerror="alert(document.domain)"> <a href="javascript:alert(1)">https://acme.example/safe</a>\r\n\u001b[31mred\u001b[0m user\u202e gnp.exe \u2066hidden\u2069 zero\u200bwidth';
const evidence = (e: Partial<HttpEvidence>): HttpEvidence => ({
  url: "",
  request_line: "",
  request_headers: {},
  attack: "",
  match: "",
  status: 200,
  response_headers: {},
  steps: [],
  ...e,
});
const dynamic = (s: Omit<db.IssueSeed, "p" | "target">, http: NonNullable<Issue["http"]>, seen: Scan): Issue => {
  const i = db.mockIssue({ p: WEB, target: `(dast) ${STAGING.key}`, ...s });
  return {
    ...i,
    snippet: null,
    http,
    http_method: http.method,
    http_path: http.path,
    first_seen_scan: { id: CUT_SCAN.id, created_at: CUT_SCAN.created_at },
    last_seen_scan: { id: seen.id, created_at: seen.created_at },
    occurrences: 2,
  };
};
const staticXss = db.issues.find((i) => i.project_id === WEB.id && i.tool === "opengrep");
export const XSS_ISSUE = dynamic(
  {
    title: "Cross Site Scripting (Reflected)",
    severity: "high",
    status: "open",
    tool: "zap",
    rule_id: "40012",
    dueIn: 9 * DAY,
    cwe: ["CWE-79"],
    description: "The page repeats the q parameter without escaping it, so a link can run a script in the visitor's session.",
    remediation: "Escape the value for the place it is written to, and add a Content-Security-Policy.",
  },
  {
    method: "GET",
    path: "/search",
    param: "q",
    url_count: null,
    confidence: "medium",
    evidence: evidence({
      url: "https://staging.shop.acme.example/search?q=%3Cimg%20src%3Dx%3E",
      request_line: "GET /search?q=%3Cimg%20src%3Dx%3E HTTP/1.1",
      request_headers: { Accept: "text/html", "X-Warden-Scan": FULL_SCAN.id },
      attack: '<img src=x onerror="alert(document.domain)">',
      match: HOSTILE_MATCH,
      status: 200,
      response_headers: { "Content-Type": "text/html; charset=utf-8", Server: "nginx" },
    }),
  },
  FULL_SCAN,
);
if (staticXss)
  XSS_ISSUE.related = [
    { id: staticXss.id, key: staticXss.key, title: staticXss.title, tool: staticXss.tool, severity: staticXss.severity, status: staticXss.status, reason: "cwe_route" },
  ];
export const SCENARIO_ISSUE = dynamic(
  {
    title: "A customer can't read another customer's order",
    severity: "critical",
    status: "open",
    tool: "scenario",
    rule_id: "biz.order-is-private",
    dueIn: 2 * DAY,
    cwe: ["CWE-639"],
    description: "Assertion refused of scenario order-is-private failed: bob read an order that alice made.",
    remediation: "Check that the order belongs to the signed-in customer before answering.",
  },
  {
    method: "GET",
    path: "/api/orders/{order}",
    param: null,
    url_count: null,
    confidence: "high",
    evidence: evidence({
      url: "https://staging.shop.acme.example/api/orders/1093",
      request_line: "GET /api/orders/1093 HTTP/1.1",
      match: '{"id":1093,"customer":"alice","total":"12.00"}',
      response_headers: { "Content-Type": "application/json" },
      steps: [
        { id: "create", actor: "alice", request: "POST /api/orders", expected: "status 201", actual: "status 201", ok: true },
        { id: "read", actor: "bob", request: "GET /api/orders/1093", expected: "status 403 or 404", actual: "status 200", ok: false },
      ],
    }),
  },
  SCENARIO_SCAN,
);
const METRICS_ISSUE = dynamic(
  {
    title: "Prometheus metrics are public",
    severity: "medium",
    status: "assigned",
    assignee: u.minh,
    tool: "nuclei",
    rule_id: "prometheus-metrics",
    dueIn: 30 * DAY,
    cwe: ["CWE-200"],
    description: "Anyone can read the service's internal metrics.",
    remediation: "Serve /metrics on an internal port, or require a sign-in.",
  },
  {
    method: "GET",
    path: "/metrics",
    param: null,
    url_count: null,
    confidence: "high",
    evidence: evidence({ url: "https://staging.shop.acme.example/metrics", request_line: "GET /metrics HTTP/1.1", match: "# HELP process_cpu_seconds_total", response_headers: { "Content-Type": "text/plain" } }),
  },
  FULL_SCAN,
);
export const HEADER_ISSUE = dynamic(
  {
    title: "Content Security Policy header not set",
    severity: "low",
    status: "open",
    tool: "zap",
    rule_id: "10038",
    dueIn: 80 * DAY,
    cwe: ["CWE-693"],
    description: "Pages are served without a Content-Security-Policy.",
    remediation: "Send a Content-Security-Policy that allows only your own scripts.",
  },
  { method: "GET", path: "/", param: null, url_count: 14, confidence: "low", evidence: null },
  FULL_SCAN,
);
const TLS_ISSUE = dynamic(
  {
    title: "The TLS certificate expires in 12 days",
    severity: "low",
    status: "open",
    tool: "tls",
    rule_id: "tls.expires-soon",
    dueIn: 80 * DAY,
    cwe: ["CWE-298"],
    description: "The certificate of staging.shop.acme.example isn't renewed yet.",
    remediation: "Renew the certificate, and automate it.",
  },
  { method: "", path: "", param: null, url_count: null, confidence: "high", evidence: null },
  FULL_SCAN,
);
if (targets.length > 0) db.issues.push(SCENARIO_ISSUE, XSS_ISSUE, METRICS_ISSUE, HEADER_ISSUE, TLS_ISSUE);

// ---- Views ----

const IN_FLIGHT = ["pending_upload", "queued", "running"];
const ACTIVE_ISSUE = ["open", "assigned", "in_progress", "reopened"];
const findTarget = (id: string) => targets.find((t) => t.id === id);
const requirer = (t: DastTarget) => approvals.find((a) => a.target_id === t.id && a.version === t.version && ["pending", "approved", "expired"].includes(a.status));

function targetView(t: Target): DastTarget {
  const last = db.scans.filter((s) => s.dast?.target_id === t.id).sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
  const a = requirer(t);
  const { _tries: _, ...rest } = t;
  return {
    ...rest,
    approval: a ? (a.status as DastTarget["approval"]) : "none",
    approval_expires_at: a && a.status !== "pending" ? a.expires_at : null,
    last_scan: last ? { id: last.id, status: last.status, profile: last.dast!.profile, created_at: last.created_at, finished_at: last.finished_at } : null,
    open_issues: db.issues.filter((i) => i.project_id === t.project_id && i.target === `(dast) ${t.key}` && ACTIVE_ISSUE.includes(i.status)).length,
    actors: (credentials[t.id] ?? []).map((c) => c.actor),
  };
}

/** What `advance` in server.ts leaves to this file: the numbers of a finished dynamic scan. */
export function finishDastScan(s: Scan) {
  if (!s.dast) return;
  const list = s.dast.profile === "scenario" ? SCENARIO_SUMMARY : { ...SUMMARY, min_endpoints: 0 };
  s.dast = { ...s.dast, summary: s.dast.retest_issue_id ? { ...list, requests: 12, endpoints: 1, min_endpoints: 0, scenarios: [], blocked: {} } : list };
  s.stats = { new: 0, fixed: s.dast.retest_issue_id ? 1 : 0, reopened: 0, total: 4 };
  if (s.dast.retest_issue_id) {
    const i = db.issues.find((x) => x.id === s.dast!.retest_issue_id);
    if (i) Object.assign(i, { status: "fixed", updated_at: new Date().toISOString() });
  }
}

export function canRetest(i: Issue): boolean {
  return i.http !== null && ACTIVE_ISSUE.concat("fixed").includes(i.status);
}

// ---- Routes ----

type Handler = (m: RegExpMatchArray, url: URL, body: unknown) => unknown;
interface Server {
  fail: (status: number, code: string, fields?: Record<string, string>, metadata?: Record<string, unknown>) => unknown;
  page: <T extends { id: string }>(all: T[], url: URL) => { items: T[]; next_cursor: string | null };
  project: (orgId: string, id: string) => Project;
  role: (orgId: string) => OrgRole | "none";
  me: () => UserRef;
  audit: (action: string, type: string, id: string, data: unknown) => void;
  inOrg: (orgId: string, projectId: string) => boolean;
}

export function dastRoutes(s: Server): [string, RegExp, Handler][] {
  const O = "^/orgs/([^/]+)";
  const P = `${O}/projects/([^/]+)/dast/targets`;
  const T = `${P}/([^/]+)`;
  const re = (x: string) => new RegExp(`${x}$`);
  const now = () => new Date().toISOString();
  const org = (id: string) => dastOrgs[id] ?? { enabled: false, paused: false };
  const roleOf = (orgId: string) => s.role(orgId) as OrgRole;
  type Perm = Parameters<typeof can>[0];
  const need = (perm: Perm, orgId: string, p?: Project) => {
    if (!can(perm, roleOf(orgId), p?.my_role)) throw s.fail(403, "FORBIDDEN");
  };
  const at = (m: RegExpMatchArray, perm: Perm = "view_results") => {
    const p = s.project(m[1]!, m[2]!);
    const t = findTarget(m[3]!);
    if (!t || t.project_id !== p.id) throw s.fail(404, "NOT_FOUND");
    need(perm, m[1]!, p);
    return { p, t, orgId: m[1]! };
  };
  const invalid = (fields: Record<string, string>) => {
    if (Object.keys(fields).length > 0) throw s.fail(422, "VALIDATION_FAILED", fields);
  };
  const obj = (b: unknown) => (b && typeof b === "object" ? (b as Record<string, unknown>) : {});
  /** Whoever may neither manage nor approve reads that a scan signs in, not as whom. */
  const seen = (actors: DastActor[], orgId: string, projectId: string): DastActor[] => {
    const role = db.projects.find((p) => p.id === projectId)?.my_role;
    return can("approve_dast", roleOf(orgId), role) || can("manage_dast_targets", roleOf(orgId), role) ? actors : actors.map((a) => ({ ...a, identity: null, login: null }));
  };
  const signInAllowed = (t: Target, config: DastCredential["config"]) =>
    invalid(Object.fromEntries(signInPaths(config).filter(([, p]) => excluded(t.config, p)).map(([f]) => [f, "is under one of the target's exclude_paths"])));
  const approvalView = (a: Approval, orgId: string): DastApproval & { target_id?: undefined } => {
    const t = findTarget(a.target_id)!;
    const { target_id: _, ...rest } = a;
    return {
      ...rest,
      target: { id: t.id, project_id: t.project_id, key: t.key, name: t.name, base_url: t.base_url, environment: t.environment },
      current: a.version === t.version,
      actors: seen(versions[t.id]?.find((v) => v.version === a.version)?.actors ?? [], orgId, t.project_id),
      can_decide: can("approve_dast", roleOf(orgId)) && a.requested_by.id !== s.me().id,
    };
  };
  const visible = (orgId: string) =>
    approvals.filter((a) => {
      const t = findTarget(a.target_id)!;
      const p = db.projects.find((x) => x.id === t.project_id)!;
      return s.inOrg(orgId, p.id) && can("view_results", roleOf(orgId), p.my_role);
    });
  const orgView = (orgId: string): DastOrg => ({ ...org(orgId), limits: LIMITS, pending_approvals: visible(orgId).filter((a) => a.status === "pending").length });
  /** What the server checks before any request leaves it. */
  const gate = (orgId: string, p: Project, t: Target, profile: DastProfile) => {
    if (!org(orgId).enabled) throw s.fail(409, "DAST_DISABLED");
    if (org(orgId).paused) throw s.fail(409, "DAST_PAUSED");
    if (p.archived_at || t.archived) throw s.fail(409, "PROJECT_ARCHIVED");
    if (!t.verification.verified) throw s.fail(409, "DAST_NOT_VERIFIED");
    if (active(profile)) {
      const a = requirer(t);
      if (a?.status !== "approved") throw s.fail(409, "DAST_NOT_APPROVED");
      if (a.window && !windowOpen(a.window)) throw s.fail(409, "DAST_OUTSIDE_WINDOW");
    }
    if (targetView(t).last_scan && IN_FLIGHT.includes(targetView(t).last_scan!.status)) throw s.fail(409, "DAST_SCAN_RUNNING");
  };
  const start = (p: Project, t: Target, profile: DastProfile, retest: string | null): Scan => {
    const scan = db.mockScan(
      p,
      {
        kind: "dast",
        target: `(dast) ${t.key}`,
        file_name: "",
        file_size: 0,
        status: "queued",
        started_at: null,
        finished_at: null,
        tools: TOOLS_OF[profile],
        tool_runs: runs(profile, "queued"),
        sbom: null,
        created_by: s.me(),
        dast: info(t, profile, null, retest),
      },
      0,
    );
    Object.assign(scan, { _t: Date.now() });
    db.scans.unshift(scan);
    s.audit("scan.created", "scan", scan.id, { project_key: p.key, target_key: t.key, profile });
    return scan;
  };
  const newVersion = (t: Target, change: Partial<Pick<DastTarget, "config" | "api_spec" | "environment">>) => {
    Object.assign(t, change, { version: t.version + 1, updated_at: now() });
    versions[t.id]!.unshift({ ...version(t, t.version, t.config, s.me(), now(), t.api_spec), actors: actorsOf(t.id) });
    // Requests for the old version can't be approved any more; an approval no longer counts.
    for (const a of approvals) if (a.target_id === t.id && a.version < t.version && a.status === "approved") Object.assign(a, { status: "expired", expires_at: now() });
  };
  /** Not SHA-256, which browsers only have asynchronously, but as good to tell two texts apart. */
  const textHash = (text: string) => [...text].reduce((h, c) => (Math.imul(h, 31) + c.codePointAt(0)!) >>> 0, 7).toString(16).padStart(64, "0");
  const parseSpec = (text: unknown): DastTarget["api_spec"] => {
    if (typeof text !== "string" || !text.trim()) throw s.fail(422, "VALIDATION_FAILED", { api_spec: "must not be empty" });
    if (/type\s+Query\s*\{/.test(text)) return { format: "graphql", title: "GraphQL schema", operations: (text.match(/^\s+\w+(\(.*\))?:/gm) ?? []).length, sha256: textHash(text) };
    if (!/["']?(openapi|swagger)["']?\s*:/.test(text)) throw s.fail(422, "VALIDATION_FAILED", { api_spec: "isn't an OpenAPI 2 or 3 document or a GraphQL schema" });
    if (/\$ref["']?\s*:\s*["']?https?:/.test(text)) throw s.fail(422, "VALIDATION_FAILED", { api_spec: "refers to another document; put everything in one file" });
    return { format: "openapi", title: /title["']?\s*:\s*["']?([^"'\n,]+)/.exec(text)?.[1]?.trim() ?? "", operations: (text.match(/["']?\b(get|post|put|patch|delete)\b["']?\s*:/g) ?? []).length, sha256: textHash(text) };
  };

  return [
    ["GET", re(`${O}/dast`), (m) => orgView(m[1]!)],
    [
      "PUT",
      re(`${O}/dast/pause`),
      (m, _u, body) => {
        const role = roleOf(m[1]!);
        if (!can("approve_dast", role) && role !== "org_admin") throw s.fail(403, "FORBIDDEN");
        const paused = obj(body).paused === true;
        org(m[1]!).paused = paused;
        if (paused)
          for (const x of db.scans)
            if (x.kind === "dast" && s.inOrg(m[1]!, x.project_id) && IN_FLIGHT.includes(x.status)) Object.assign(x, { status: "failed", error_code: "DAST_PAUSED", finished_at: now() });
        s.audit(paused ? "dast.paused" : "dast.resumed", "org", m[1]!, {});
        return orgView(m[1]!);
      },
    ],
    [
      "GET",
      re(`${O}/dast/approvals`),
      (m, url) => {
        const status = url.searchParams.get("status");
        if (status !== null && !(DAST_APPROVAL_STATUSES as string[]).includes(status)) invalid({ status: "unknown status" });
        return s.page(
          visible(m[1]!)
            .filter((a) => !status || a.status === status)
            .sort((a, b) => b.created_at.localeCompare(a.created_at))
            .map((a) => approvalView(a, m[1]!)),
          url,
        );
      },
    ],
    [
      "POST",
      re(`${O}/dast/approvals/([^/]+)/decision`),
      (m, _u, body) => {
        const a = visible(m[1]!).find((x) => x.id === m[2]);
        if (!a) throw s.fail(404, "NOT_FOUND");
        const t = findTarget(a.target_id)!;
        const p = db.projects.find((x) => x.id === t.project_id)!;
        const { decision, note } = obj(body);
        const role = roleOf(m[1]!);
        if (decision === "revoke" ? !can("approve_dast", role) && !can("manage_dast_targets", role, p.my_role) : !can("approve_dast", role)) throw s.fail(403, "FORBIDDEN");
        if (decision !== "revoke" && a.requested_by.id === s.me().id) throw s.fail(403, "FORBIDDEN");
        if (decision !== "approve" && (typeof note !== "string" || !note.trim())) invalid({ note: "is required" });
        if (a.status !== (decision === "revoke" ? "approved" : "pending") || (decision === "approve" && a.version !== t.version)) throw s.fail(409, "CONFLICT");
        Object.assign(a, { status: decision === "approve" ? "approved" : decision === "reject" ? "rejected" : "revoked", decided_by: s.me(), decided_at: now(), note: typeof note === "string" && note.trim() ? note.trim() : null });
        s.audit("dast.approval_decided", "dast_target", t.id, { target_key: t.key, version: a.version, decision });
        return approvalView(a, m[1]!);
      },
    ],
    [
      "GET",
      re(P),
      (m, url) => {
        const p = s.project(m[1]!, m[2]!);
        const all = targets.filter((t) => t.project_id === p.id && (url.searchParams.get("archived") === "true" || !t.archived));
        return { items: all.map(targetView) };
      },
    ],
    [
      "POST",
      re(P),
      (m, _u, body) => {
        const p = s.project(m[1]!, m[2]!);
        need("manage_dast_targets", m[1]!, p);
        const b = obj(body);
        const f: Record<string, string> = {};
        if (typeof b.key !== "string" || !TARGET_KEY_RE.test(b.key)) f.key = "must be lowercase letters, digits and hyphens";
        if (typeof b.name !== "string" || !b.name.trim() || b.name.length > 100) f.name = "must be 1 to 100 characters";
        if (typeof b.base_url !== "string" || baseUrlProblem(b.base_url)) f.base_url = "must be http(s)://host[:port] with no path, query or user name";
        if (!DAST_ENVIRONMENTS.includes(b.environment as never)) f.environment = "must be production, staging or ephemeral";
        invalid(f);
        if (targets.some((t) => t.project_id === p.id && t.key === b.key)) throw s.fail(409, "CONFLICT");
        const t = target(p, { key: b.key as string, name: (b.name as string).trim(), base_url: (b.base_url as string).trim().replace(/\/$/, "").toLowerCase(), environment: b.environment as DastTarget["environment"], created_by: s.me(), created_at: now(), updated_at: now() });
        targets.push(t);
        versions[t.id] = [version(t, 1, t.config, s.me(), now())];
        s.audit("dast.target_created", "dast_target", t.id, { target_key: t.key });
        return [201, targetView(t)];
      },
    ],
    ["GET", re(T), (m) => targetView(at(m).t)],
    [
      "PATCH",
      re(T),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_targets");
        const b = obj(body);
        const versioned = "environment" in b || "config" in b || "api_spec" in b;
        if (versioned && b.version === undefined) invalid({ version: "is required" });
        if (versioned && b.version !== t.version) throw s.fail(409, "VERSION_CONFLICT");
        if (b.config) invalid(validateConfig(b.config as DastTargetConfig, LIMITS, (credentials[t.id] ?? []).length > 0));
        for (const c of b.config ? (credentials[t.id] ?? []) : [])
          for (const [, p] of signInPaths(c.config))
            if (excluded(b.config as DastTargetConfig, p)) invalid({ "config.exclude_paths": `the actor ${c.actor} signs in at ${p}: change its credential first` });
        const spec = "api_spec" in b ? (b.api_spec === null ? null : parseSpec(b.api_spec)) : undefined;
        if (typeof b.name === "string") t.name = b.name.trim();
        if (typeof b.archived === "boolean") t.archived = b.archived;
        if (versioned)
          newVersion(t, {
            ...(b.config ? { config: b.config as DastTargetConfig } : {}),
            ...(spec !== undefined ? { api_spec: spec } : {}),
            ...(b.environment ? { environment: b.environment as DastTarget["environment"] } : {}),
          });
        s.audit("dast.target_updated", "dast_target", t.id, { target_key: t.key, version: t.version });
        return targetView(t);
      },
    ],
    [
      "POST",
      re(`${T}/verify`),
      (m) => {
        const { t } = at(m, "manage_dast_targets");
        t._tries = (t._tries ?? 0) + 1;
        const host = new URL(t.base_url).hostname;
        const error = host.endsWith(".internal") ? "blocked" : host.endsWith(".invalid") ? "unreachable" : t._tries < 2 ? (t._tries === 1 && t.verification.checked_at ? "mismatch" : "not_found") : null;
        const v = t.verification;
        t.verification = error ? { ...v, checked_at: now(), error } : { ...v, verified: true, method: "http", verified_at: v.verified_at ?? now(), checked_at: now(), error: null };
        return targetView(t);
      },
    ],
    ["GET", re(`${T}/versions`), (m, url) => {
      const { t, orgId } = at(m);
      const { items, next_cursor } = s.page(versions[t.id]!.map((v) => ({ ...v, actors: seen(v.actors, orgId, t.project_id), id: String(v.version) })), url);
      return { items: items.map(({ id: _, ...v }) => v), next_cursor };
    }],
    ["GET", re(`${T}/approvals`), (m) => {
      const { t, orgId } = at(m);
      return { items: approvals.filter((a) => a.target_id === t.id).sort((a, b) => b.created_at.localeCompare(a.created_at)).map((a) => approvalView(a, orgId)) };
    }],
    [
      "POST",
      re(`${T}/approvals`),
      (m, _u, body) => {
        const { t, orgId } = at(m, "manage_dast_targets");
        const b = obj(body);
        const f: Record<string, string> = {};
        if (typeof b.version !== "number") f.version = "is required: the version you read";
        if (typeof b.reason !== "string" || b.reason.trim().length < 20 || b.reason.length > 2000) f.reason = "must be 20 to 2000 characters";
        const days = b.expires_in_days;
        if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 180) f.expires_in_days = "must be 1 to 180";
        const w = (b.window ?? null) as DastWindow | null;
        if (w ? Object.keys(validateWindow(w)).length > 0 : t.environment === "production") f.window = w ? "isn't a valid window" : "is required for production";
        invalid(f);
        if (b.version !== t.version) throw s.fail(409, "VERSION_CONFLICT");
        if (!t.verification.verified) throw s.fail(409, "DAST_NOT_VERIFIED");
        if (approvals.some((a) => a.target_id === t.id && a.version === t.version && a.status === "pending")) throw s.fail(409, "CONFLICT");
        const a = approval(t, { status: "pending", requested_by: s.me(), reason: (b.reason as string).trim(), window: w, expires_at: ahead((days as number) * DAY) }, 0);
        approvals.unshift(a);
        s.audit("dast.approval_requested", "dast_target", t.id, { target_key: t.key, version: t.version });
        return [201, approvalView(a, orgId)];
      },
    ],
    ["GET", re(`${T}/credentials`), (m) => ({ items: credentials[at(m, "manage_dast_targets").t.id] ?? [] })],
    [
      "POST",
      re(`${T}/credentials`),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_targets");
        const b = obj(body) as { actor?: string; is_default?: boolean; kind?: DastCredential["kind"]; config?: DastCredential["config"]; secret?: Record<string, string> };
        if (!b.kind || !DAST_CREDENTIAL_KINDS.includes(b.kind)) invalid({ kind: "unknown kind" });
        const config = b.config ?? {};
        invalid(validateCredential(credentialForm({ actor: b.actor ?? "", is_default: false, kind: b.kind!, config }), b.secret ?? {}, true));
        signInAllowed(t, config);
        const list = (credentials[t.id] ??= []);
        if (list.some((c) => c.actor === b.actor)) throw s.fail(409, "CONFLICT");
        if (!t.config.auth_check) invalid({ auth_check: "set the target's sign-in check first" });
        const c = credential({ actor: b.actor!, kind: b.kind!, config, identity: identityOf(b.kind!, b.secret ?? {}), is_default: b.is_default === true || list.length === 0, secret_set_at: now(), created_by: s.me(), created_at: now(), updated_at: now() });
        if (c.is_default) for (const x of list) x.is_default = false;
        list.push(c);
        newVersion(t, {});
        s.audit("dast.credential_created", "dast_target", t.id, { target_key: t.key, actor: c.actor, kind: c.kind });
        return [201, c];
      },
    ],
    [
      "PATCH",
      re(`${T}/credentials/([^/]+)`),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_targets");
        const list = credentials[t.id] ?? [];
        const c = list.find((x) => x.id === m[4]);
        if (!c) throw s.fail(404, "NOT_FOUND");
        const b = obj(body) as { is_default?: boolean; kind?: DastCredential["kind"]; config?: DastCredential["config"]; secret?: Record<string, string> };
        const changed = b.kind !== undefined || b.config !== undefined;
        const wasDefault = c.is_default;
        if (changed && !b.secret) invalid({ secret: "is required when the kind or its settings change" });
        if (b.secret) invalid(validateCredential(credentialForm({ actor: c.actor, is_default: false, kind: b.kind ?? c.kind, config: b.config ?? c.config }), b.secret, true));
        if (b.config) signInAllowed(t, b.config);
        if (b.is_default === true) for (const x of list) x.is_default = false;
        if (b.is_default !== undefined) c.is_default = b.is_default;
        if (b.kind) c.kind = b.kind;
        if (b.config) c.config = b.config;
        c.updated_at = now();
        if (b.secret) Object.assign(c, { last_error: null, identity: identityOf(c.kind, b.secret), secret_set_at: c.updated_at });
        if (b.secret || c.is_default !== wasDefault) newVersion(t, {});
        s.audit("dast.credential_updated", "dast_target", t.id, { target_key: t.key, actor: c.actor });
        return c;
      },
    ],
    [
      "DELETE",
      re(`${T}/credentials/([^/]+)`),
      (m) => {
        const { t } = at(m, "manage_dast_targets");
        const list = credentials[t.id] ?? [];
        const i = list.findIndex((x) => x.id === m[4]);
        if (i < 0) throw s.fail(404, "NOT_FOUND");
        const [c] = list.splice(i, 1);
        newVersion(t, {});
        s.audit("dast.credential_deleted", "dast_target", t.id, { target_key: t.key, actor: c!.actor });
        return [204, null];
      },
    ],
    [
      "POST",
      re(`${T}/credentials/([^/]+)/test`),
      (m) => {
        const { t, p, orgId } = at(m, "manage_dast_targets");
        const c = (credentials[t.id] ?? []).find((x) => x.id === m[4]);
        if (!c) throw s.fail(404, "NOT_FOUND");
        gate(orgId, p, t, "full");
        // "support" keeps failing; the others sign in after a moment.
        setTimeout(() => Object.assign(c, { last_used_at: now(), last_error: c.actor === "support" ? "auth_failed" : null }), 4000);
        return [202, null];
      },
    ],
    [
      "GET",
      re(`${T}/endpoints`),
      (m, url) => {
        const { t } = at(m);
        const all = endpoints[t.id] ?? [];
        const { items, next_cursor } = s.page(all.map((x, i) => ({ ...x, id: String(i) })), url);
        return { items: items.map(({ id: _, ...x }) => x), next_cursor, total: all.length, described_total: t.api_spec?.operations ?? 0, described_seen: t.api_spec && all.length ? DESCRIBED_SEEN : 0 };
      },
    ],
    ["GET", re(`${T}/schedules`), (m) => ({ items: schedules[at(m).t.id] ?? [] })],
    [
      "POST",
      re(`${T}/schedules`),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_targets");
        at(m, "run_dast");
        const list = (schedules[t.id] ??= []);
        if (list.length >= 10) throw s.fail(422, "VALIDATION_FAILED", { profile: "a target has at most 10 schedules" });
        const b = body as DastSchedule;
        const x: DastSchedule = { id: db.uuid(), profile: b.profile, weekdays: b.weekdays, time: b.time, timezone: b.timezone, enabled: b.enabled, next_run_at: ahead(20 * H), last_run_at: null, last_scan_id: null, last_error: null, created_by: s.me(), created_at: now() };
        list.push(x);
        return [201, x];
      },
    ],
    [
      "PUT",
      re(`${T}/schedules/([^/]+)`),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_targets");
        at(m, "run_dast");
        const x = (schedules[t.id] ?? []).find((y) => y.id === m[4]);
        if (!x) throw s.fail(404, "NOT_FOUND");
        const b = body as DastSchedule;
        return Object.assign(x, { profile: b.profile, weekdays: b.weekdays, time: b.time, timezone: b.timezone, enabled: b.enabled });
      },
    ],
    [
      "DELETE",
      re(`${T}/schedules/([^/]+)`),
      (m) => {
        const { t } = at(m, "manage_dast_targets");
        schedules[t.id] = (schedules[t.id] ?? []).filter((y) => y.id !== m[4]);
        return [204, null];
      },
    ],
    [
      "POST",
      re(`${T}/scans`),
      (m, _u, body) => {
        const { t, p, orgId } = at(m, "run_dast");
        const b = obj(body);
        const profile = b.profile as DastProfile;
        if (!DAST_PROFILES.includes(profile)) invalid({ profile: "unknown profile" });
        if (profile === "scenario" && t.environment === "production") invalid({ profile: "production never runs scenarios" });
        if (profile === "api" && !t.api_spec) invalid({ profile: "the target has no API description" });
        gate(orgId, p, t, profile);
        return [201, start(p, t, profile, null)];
      },
    ],
    ["GET", re(`${T}/scenarios`), (m) => {
      const { t } = at(m);
      return { items: scenarios.filter((x) => x.target_id === t.id).map(({ body: _b, version_created_by: _v, approved_by: _a, approved_at: _at, ...x }) => x) };
    }],
    [
      "POST",
      re(`${T}/scenarios/validate`),
      (m, _u, body) => {
        at(m, "manage_dast_scenarios");
        return validateScenario(String(obj(body).body ?? ""));
      },
    ],
    [
      "POST",
      re(`${T}/scenarios/drafts`),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_scenarios");
        const b = obj(body) as { kind?: string; owner?: string; other?: string };
        if (!t.api_spec) invalid({ kind: "the target has no API description" });
        if (b.owner === b.other) invalid({ other: "must be another actor" });
        const make = (key: string, title: string) => ({
          key,
          title,
          body: ORDER_BODY.replace("order-is-private", key).replace("A customer can't read another customer's order", title).replaceAll("alice", b.owner ?? "alice").replaceAll("bob", b.other ?? "bob"),
        });
        return {
          items: b.kind === "bfla" ? [make("bfla-delete-orders-id", `${b.other} can't use DELETE /api/orders/{id}`)] : [make("bola-get-orders-id", `${b.other} can't read what ${b.owner} made at /api/orders/{id}`), make("bola-get-uploads-id", `${b.other} can't read what ${b.owner} made at /api/uploads/{id}`)],
          skipped: [{ method: "GET", path: "/api/products/{id}", reason: "no operation creates one, so there is nothing to compare" }],
        };
      },
    ],
    [
      "POST",
      re(`${T}/scenarios`),
      (m, _u, body) => {
        const { t } = at(m, "manage_dast_scenarios");
        const b = obj(body);
        const v = validateScenario(String(b.body ?? ""));
        if (!v.ok) throw s.fail(422, "SCENARIO_INVALID", undefined, { problems: v.problems });
        if (scenarios.some((x) => x.target_id === t.id && x.key === v.key)) throw s.fail(409, "CONFLICT");
        const x = { ...scenario(String(b.body), { version_created_by: s.me(), created_by: s.me(), approved: false, approved_by: null, approved_at: null, last_run_at: null, updated_at: now(), enabled: b.enabled !== false }), target_id: t.id };
        scenarios.push(x);
        scenarioVersions[x.id] = [{ version: 1, body: x.body, sha256: db.mockBodySha(x.body), created_by: s.me(), created_at: now(), approved_by: null, approved_at: null }];
        return [201, { ...x, can_approve: false }];
      },
    ],
    ...scenarioRoutes(),
    [
      "POST",
      re(`${O}/issues/([^/]+)/retest`),
      (m) => {
        const i = db.issues.find((x) => x.id === m[2]);
        const t = i && targets.find((x) => x.project_id === i.project_id && i.target === `(dast) ${x.key}`);
        if (!i || !t) throw s.fail(404, "NOT_FOUND");
        const p = s.project(m[1]!, i.project_id);
        need("run_dast", m[1]!, p);
        const profile: DastProfile = i.tool === "scenario" ? "scenario" : i.tool === "tls" ? "passive" : "full";
        gate(m[1]!, p, t, profile);
        return [201, start(p, t, profile, i.id)];
      },
    ],
  ];

  function scenarioRoutes(): [string, RegExp, Handler][] {
    const S = `${T}/scenarios/([^/]+)`;
    const view = (x: Scenario): DastScenario => ({ ...x, can_approve: !x.approved && can("approve_dast", roleOf(db.ORG_ID)) && x.version_created_by.id !== s.me().id });
    const find = (m: RegExpMatchArray, perm: Perm = "view_results") => {
      const { t } = at(m, perm);
      const x = scenarios.find((y) => y.id === m[4] && y.target_id === t.id);
      if (!x) throw s.fail(404, "NOT_FOUND");
      return x;
    };
    return [
      ["GET", re(S), (m) => view(find(m))],
      [
        "PATCH",
        re(S),
        (m, _u, body) => {
          const x = find(m, "manage_dast_scenarios");
          const b = obj(body);
          if (b.version !== x.version) throw s.fail(409, "VERSION_CONFLICT");
          if (typeof b.enabled === "boolean") x.enabled = b.enabled;
          if (typeof b.body === "string") {
            const v = validateScenario(b.body);
            if (v.ok && v.key !== x.key) v.problems.push({ line: 1, column: 6, message: `the key must stay ${x.key}: issues and past scans refer to it` });
            if (v.problems.length) throw s.fail(422, "SCENARIO_INVALID", undefined, { problems: v.problems });
            if (v.body !== x.body) {
              Object.assign(x, { body: v.body, title: v.title, severity: v.severity, actors: v.actors, methods: v.methods, version: x.version + 1, version_created_by: s.me(), approved: false, approved_by: null, approved_at: null });
              scenarioVersions[x.id]!.unshift({ version: x.version, body: x.body, sha256: db.mockBodySha(x.body), created_by: s.me(), created_at: now(), approved_by: null, approved_at: null });
            }
          }
          x.updated_at = now();
          return view(x);
        },
      ],
      [
        "DELETE",
        re(S),
        (m) => {
          const x = find(m, "manage_dast_scenarios");
          scenarios.splice(scenarios.indexOf(x), 1);
          return [204, null];
        },
      ],
      ["GET", re(`${S}/versions`), (m, url) => {
        const { items, next_cursor } = s.page(scenarioVersions[find(m).id]!.map((v) => ({ ...v, id: String(v.version) })), url);
        return { items: items.map(({ id: _, ...v }) => v), next_cursor };
      }],
      [
        "POST",
        re(`${S}/approve`),
        (m, _u, body) => {
          const x = find(m);
          if (!view(x).can_approve && !x.approved) throw s.fail(403, "FORBIDDEN");
          if (obj(body).version !== x.version) throw s.fail(409, "VERSION_CONFLICT");
          Object.assign(x, { approved: true, approved_by: s.me(), approved_at: now() });
          Object.assign(scenarioVersions[x.id]![0]!, { approved_by: s.me(), approved_at: now() });
          return view(x);
        },
      ],
    ];
  }
}
