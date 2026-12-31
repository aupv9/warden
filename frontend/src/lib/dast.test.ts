import { describe, expect, it } from "vitest";
import { ApiError } from "../api/client";
import type { DastActor, DastCredentialKind, DastSummary, DastTarget, DastWindow } from "../api/types";
import {
  AUTH_TEXT,
  baseUrlProblem,
  blockedRows,
  configChanges,
  configToForm,
  credentialConfig,
  credentialForm,
  credentialSecret,
  dastFieldErrors,
  dastTargetChoices,
  dastTargetKey,
  daysText,
  DEFAULT_CONFIG,
  endpointText,
  formToConfig,
  gateProblem,
  inScope,
  profileBlock,
  type ProfileContext,
  readiness,
  scenarioResult,
  secretFields,
  signInTestDone,
  suggestKey,
  TARGET_KEY_RE,
  validateApprovalForm,
  validateConfig,
  validateCredential,
  validateTargetForm,
  validateWindow,
  validPath,
  windowOpen,
  windowText,
} from "./dast";

const night: DastWindow = { days: [5], start: "22:00", end: "06:00", timezone: "UTC" };
const limits = { max_rps: 50, max_connections: 20, max_requests: 200_000, max_minutes: 240 };
const summary = (s: Partial<DastSummary> = {}): DastSummary =>
  ({ requests: 10, blocked: {}, endpoints: 5, min_endpoints: 0, auth: "ok", truncated: null, warnings: [], scenarios: [], leftovers: [], ...s }) as DastSummary;

describe("addresses and paths", () => {
  it("accepts one plain origin", () => {
    for (const s of ["https://staging.example.com", "http://app.example.com:8081", "https://10.0.0.4", "https://[2001:db8::1]:8443/", "https://xn--bcher-kva.example"])
      expect(baseUrlProblem(s), s).toBeNull();
  });
  it("refuses what two parsers could read as two hosts", () => {
    for (const s of [
      "",
      "staging.example.com",
      "ftp://a.example",
      "javascript:alert(1)",
      "https://user@a.example",
      "https://a.example@evil.example",
      "https://a.example/path",
      "https://a.example?x",
      "https://a.example#x",
      "https://a.example\\@evil.example",
      "https://2130706433",
      "https://0x7f.1",
      "https://127.1",
      "https://a.example:0",
      "https://a.example:70000",
      "https://bücher.example",
      "https://a..example",
      "https://a.example.",
      "https://a b.example",
    ])
      expect(baseUrlProblem(s), s).not.toBeNull();
  });
  it("a path has exactly one spelling", () => {
    for (const p of ["/", "/api", "/api/", "/a.b/c_d"]) expect(validPath(p), p).toBe(true);
    for (const p of ["", "api", "//evil.example", "/a//b", "/a/../b", "/a/.", "/a%2fb", "/a\\b", "/a?x", "/a#x", "/a;b", "/a b", "/a\nb", `/${"a".repeat(600)}`]) expect(validPath(p), p).toBe(false);
  });
  it("scope covers whole segments, and exclusion wins whatever the case", () => {
    const c = { include_paths: ["/api"], exclude_paths: ["/api/admin"] };
    expect(inScope(c, "/api/orders")).toBe(true);
    expect(inScope(c, "/apix")).toBe(false);
    expect(inScope(c, "/api/ADMIN/reset")).toBe(false);
    expect(inScope(c, "/api/administrators")).toBe(true);
  });
  it("keys: suggested ones always pass the contract's pattern", () => {
    expect(suggestKey("Cửa hàng – Staging!")).toMatch(TARGET_KEY_RE);
    expect(suggestKey(`${"a".repeat(39)} b`)).toMatch(TARGET_KEY_RE);
    expect(validateTargetForm({ name: "", key: "A b", base_url: "", environment: "" })).toMatchObject({
      name: expect.any(String),
      key: expect.any(String),
      base_url: expect.any(String),
      environment: expect.any(String),
    });
  });
  it("only well-formed target keys become choices", () => {
    expect(dastTargetKey("(dast) shop")).toBe("shop");
    expect(dastTargetKey("ghcr.io/acme/api")).toBe("");
    expect(
      dastTargetChoices(
        [
          { kind: "dast", target: "(dast) shop" },
          { kind: "dast", target: "(dast) <img>" },
          { kind: "image", target: "x" },
        ],
        "../x",
      ),
    ).toEqual(["shop"]);
  });
  it("an endpoint's path is made visible", () => {
    expect(endpointText("GET", "/a\u202eb")).toBe("GET /a⟨U+202E⟩b");
    expect(endpointText(null, null)).toBe("");
  });
});

describe("scan windows", () => {
  it("in words", () => {
    expect(daysText([1, 2, 3, 4, 5])).toBe("Mon–Fri");
    expect(daysText([7, 6])).toBe("Sat, Sun");
    expect(windowText(night)).toBe("Fri, 22:00 to 06:00 the next day (UTC)");
  });
  it("one past midnight belongs to the day it started", () => {
    expect(windowOpen(night, new Date("2026-12-04T22:00:00Z"))).toBe(true); // Friday
    expect(windowOpen(night, new Date("2026-12-05T05:59:00Z"))).toBe(true);
    expect(windowOpen(night, new Date("2026-12-05T06:00:00Z"))).toBe(false);
    expect(windowOpen(night, new Date("2026-12-04T05:00:00Z"))).toBe(false);
    expect(windowOpen({ ...night, timezone: "Asia/Ho_Chi_Minh" }, new Date("2026-12-04T15:30:00Z"))).toBe(true);
  });
  it("a broken window is closed, never open", () => {
    expect(windowOpen({ ...night, timezone: "Mars/Olympus" })).toBe(false);
    expect(Object.keys(validateWindow({ days: [], start: "9", end: "9", timezone: "Local" })).sort()).toEqual(["days", "end", "start", "timezone"]);
  });
  it("production can't be asked for without one", () => {
    const f = { reason: "Quarterly test, on-call knows", days: "30", window: null };
    expect(validateApprovalForm(f, "production")).toHaveProperty("window");
    expect(validateApprovalForm(f, "staging")).toEqual({});
    expect(validateApprovalForm({ ...f, reason: "short", days: "181" }, "staging")).toMatchObject({ reason: expect.any(String), expires_in_days: expect.any(String) });
  });
});

describe("scope editor", () => {
  it("the form round-trips a config", () => {
    const c = { ...DEFAULT_CONFIG, include_paths: ["/api", "/shop"], auth_check: { path: "/api/me", status: 200, body_contains: "alice" } };
    expect(formToConfig(configToForm(c))).toEqual(c);
    expect(validateConfig(c, limits, true)).toEqual({});
  });
  it("the server's ceilings hold", () => {
    expect(validateConfig({ ...DEFAULT_CONFIG, max_rps: 51, max_minutes: 0 }, limits, false)).toMatchObject({ max_rps: expect.any(String), max_minutes: expect.any(String) });
    expect(validateConfig({ ...DEFAULT_CONFIG, include_paths: [] }, limits, false)).toHaveProperty("include_paths");
  });
  it("marks every change that allows more", () => {
    const to = { ...DEFAULT_CONFIG, include_paths: ["/api"], exclude_paths: [], methods: [...DEFAULT_CONFIG.methods, "DELETE" as const], max_rps: 20, max_minutes: 30, allow_invalid_tls: true };
    const by = Object.fromEntries(configChanges({ config: { ...DEFAULT_CONFIG, exclude_paths: ["/logout"] } }, { config: to }).map((c) => [c.text, c.wider]));
    expect(by).toEqual({
      "Included: /api added": true,
      "Included: / removed": false,
      "Excluded: /logout removed": true,
      "Methods: DELETE added": true,
      "Requests per second: 10 → 20": true,
      "Minutes: 60 → 30": false,
      "Invalid TLS certificates accepted": true,
    });
    expect(configChanges({ config: to }, { config: to })).toEqual([]);
    // A description with other operations, whose title and count are the same.
    const spec = (sha256: string) => ({ config: to, api_spec: { format: "openapi" as const, title: "Shop", operations: 2, sha256 } });
    expect(configChanges(spec("a"), spec("a"))).toEqual([]);
    expect(configChanges(spec("a"), spec("b"))).toEqual([{ text: "API description: replaced by another with the same title and number of operations", wider: true }]);
    expect(configChanges({ config: to, environment: "production" }, { config: to, environment: "staging" })).toEqual([{ text: "Environment: Production → Staging", wider: true }]);
    // Another identity reaches other data: a changed kind counts as one.
    const who = (kind: "login" | "bearer") => [{ name: "alice", kind, is_default: true, identity: null, login: null, secret_set_at: "" }];
    expect(configChanges({ config: to, actors: who("login") }, { config: to, actors: who("bearer") }).map((c) => c.wider)).toEqual([true, false]);
  });
  it("another account shows, written out, and so does a new secret or another login", () => {
    const v = (identity: string | null, more: Partial<DastActor> = {}) => ({ config: DEFAULT_CONFIG, actors: [{ name: "bob", kind: "basic" as const, is_default: false, identity, login: null, secret_set_at: "1", ...more }] });
    expect(configChanges(v("bob"), v("root\u202e"))).toEqual([
      { text: "Signs in as: bob, user name “root⟨U+202E⟩” (Basic (user name and password)) added", wider: true },
      { text: "Signs in as: bob, user name “bob” (Basic (user name and password)) removed", wider: false },
    ]);
    // Names that differ only at the end, as far as the server takes them.
    expect(configChanges(v("a".repeat(511) + "x"), v("a".repeat(511) + "y"))).toHaveLength(2);
    expect(configChanges(v("bob"), v("bob"))).toEqual([]);
    expect(configChanges(v("bob"), v("bob", { secret_set_at: "2" }))).toEqual([{ text: "bob: new secret, perhaps of another account", wider: true }]);
    const login = (name: string, value: "username" | "fixed") => ({ login: { path: "/login", fields: [{ name, value }] } });
    expect(configChanges(v("bob", login("user", "username")), v("bob", login("user\u202e", "fixed")))).toEqual([
      { text: "bob: POST /login with “user” (user name) → POST /login with “user⟨U+202E⟩” (a fixed value)", wider: true },
    ]);
  });
});

describe("which profile can run", () => {
  const target = (t: Partial<DastTarget> = {}) =>
    ({ environment: "staging", verification: { verified: true }, approval: "approved", api_spec: null, archived: false, last_scan: null, ...t }) as DastTarget;
  const ctx = (c: Partial<ProfileContext> = {}): ProfileContext => ({
    org: { enabled: true, paused: false },
    target: target(),
    projectArchived: false,
    canRun: true,
    scenarios: [{ approved: true, enabled: true }],
    window: null,
    ...c,
  });
  it("each reason, in the order someone can act on", () => {
    expect(profileBlock("full", ctx())).toBeNull();
    expect(profileBlock("passive", ctx({ org: { enabled: false, paused: true } }))).toMatch(/off on this server/);
    expect(profileBlock("passive", ctx({ org: { enabled: true, paused: true } }))).toMatch(/paused/);
    expect(profileBlock("passive", ctx({ canRun: false }))).toMatch(/role/);
    expect(profileBlock("passive", ctx({ target: target({ verification: { verified: false } as DastTarget["verification"] }) }))).toMatch(/verified/);
    expect(profileBlock("api", ctx())).toMatch(/API description/);
    expect(profileBlock("scenario", ctx({ target: target({ environment: "production" }) }))).toMatch(/never run on production/);
    expect(profileBlock("scenario", ctx({ scenarios: [{ approved: false, enabled: true }] }))).toMatch(/approved/);
  });
  it("without an approval only Passive runs", () => {
    for (const approval of ["none", "pending", "expired"] as DastTarget["approval"][]) {
      expect(profileBlock("passive", ctx({ target: target({ approval }) }))).toBeNull();
      expect(profileBlock("full", ctx({ target: target({ approval }) })), approval).not.toBeNull();
    }
  });
  it("the window holds back active profiles only", () => {
    const c = ctx({ window: night, now: new Date("2026-12-02T12:00:00Z") });
    expect(profileBlock("full", c)).toContain("Fri, 22:00 to 06:00");
    expect(profileBlock("passive", c)).toBeNull();
  });
  it("the list's state names what is missing first", () => {
    expect(readiness(target({ verification: { verified: false } as DastTarget["verification"] })).label).toBe("Not verified");
    expect(readiness(target({ approval: "none" as DastTarget["approval"] })).label).toBe("Passive scans only");
  });
});

describe("results", () => {
  it("inconclusive and results this build doesn't know are never a success", () => {
    expect(scenarioResult("passed").tone).toBe("success");
    expect(scenarioResult("violated").tone).toBe("danger");
    for (const r of ["inconclusive", "", "skipped", "constructor", "__proto__"]) expect(scenarioResult(r).tone, r).toBe("warn");
  });
  it("the gate's problem, in the server's order", () => {
    const inconclusive = [{ result: "passed" }, { result: "inconclusive" }] as DastSummary["scenarios"];
    expect(gateProblem("completed", summary())).toBeNull();
    expect(gateProblem("completed", summary({ scenarios: inconclusive }))).toBe("inconclusive");
    expect(gateProblem("completed", summary({ scenarios: inconclusive, min_endpoints: 6 }))).toBe("coverage");
    expect(gateProblem("completed", summary({ endpoints: 0 }))).toBe("coverage");
    expect(gateProblem("completed", summary({ endpoints: 0, scenarios: [{ result: "passed" }] as DastSummary["scenarios"] }))).toBeNull();
    expect(gateProblem("completed", summary({ auth: "lost", min_endpoints: 6 }))).toBe("auth");
    expect(gateProblem("completed", summary({ auth: "lost", truncated: "max_requests" }))).toBe("truncated");
    expect(gateProblem("partial", summary({ scenarios: inconclusive }))).toBe("inconclusive");
    // A tool that failed left nothing else in the summary.
    expect(gateProblem("partial", summary())).toBe("tools");
    expect(AUTH_TEXT.lost.tone).toBe("danger");
  });
  it("refused requests by reason; a reason from a newer server is still listed", () => {
    const rows = blockedRows({ scope: 2, origin: 9, budget: 0, "new\u202e": 1 } as DastSummary["blocked"]);
    expect(rows.map((r) => [r.label, r.count])).toEqual([
      ["Another host", 9],
      ["Out of scope", 2],
      ["new⟨U+202E⟩", 1],
    ]);
  });
});

describe("credentials", () => {
  // Built at test time (CLAUDE.md).
  const pw = Array.from({ length: 18 }, (_, i) => String.fromCharCode(97 + ((i * 7) % 26))).join("");
  it("sends only what the kind uses", () => {
    const f = { ...credentialForm(), actor: "alice", header_name: "X-Key" };
    expect(credentialConfig({ ...f, kind: "bearer" })).toEqual({});
    expect(credentialConfig({ ...f, kind: "header" })).toEqual({ header_name: "X-Key" });
    expect(Object.keys(credentialSecret({ ...f, kind: "bearer" }, { value: pw, username: "alice", password: pw }))).toEqual(["value"]);
  });
  it("a login whose user is a fixed field needs no user name, and sends none", () => {
    const f = { ...credentialForm(), actor: "clerk", loginFields: [{ name: "user", value: "clerk" }, { name: "pw", value: "{password}" }] };
    expect(secretFields(f).map((x) => x.name)).toEqual(["password"]);
    expect(validateCredential(f, { password: pw }, true)).toEqual({});
    expect(credentialSecret(f, { username: "left over", password: pw })).toEqual({ password: pw });
    const totp = { ...f, loginFields: [...f.loginFields, { name: "otp", value: "{totp}" }] };
    expect(Object.keys(validateCredential(totp, { password: pw }, true))).toEqual(["totp_secret"]);
  });
  it("the server's field names reach this form's fields", () => {
    const fields = { "config.login.path": "a", "config.login.csrf_path": "b", "config.token_path": "c", "config.exclude_paths": "d", "config.login.fields": "e", "secret.password": "f", "config.auth_check.path": "g", "config.login.token_pointer": "h" };
    const err = new ApiError(422, { code: "VALIDATION_FAILED", message: "", metadata: { fields } });
    expect(dastFieldErrors(err)).toEqual({ login_path: "a", csrf_path: "b", token_path: "c", exclude_paths: "d", login_fields: "e", "secret.password": "f", auth_check: "g", token_pointer: "h" });
  });
  it("a changed credential needs the whole secret again; messages never repeat a value", () => {
    const f = { ...credentialForm(), actor: "alice" };
    expect(validateCredential(f, {}, false)).toEqual({});
    expect(Object.keys(validateCredential(f, {}, true)).sort()).toEqual(["password", "username"]);
    expect(Object.keys(validateCredential(f, { password: pw }, false))).toEqual(["username"]);
    const bad = validateCredential({ ...f, actor: pw.toUpperCase(), loginFields: [{ name: "password", value: pw }] }, { username: "alice", password: pw }, true);
    expect(bad).toHaveProperty("login_fields");
    expect(JSON.stringify(bad)).not.toContain(pw);
  });
  it("anonymous is reserved", () => {
    expect(validateCredential({ ...credentialForm(), actor: "anonymous" }, {}, false)).toHaveProperty("actor");
  });
  it("a sign-in test ends when the row moved", () => {
    const before = { last_used_at: null, last_error: "auth_failed" };
    expect(signInTestDone(before, before)).toBe(false);
    expect(signInTestDone(before, { last_used_at: null, last_error: null })).toBe(true);
  });
});
