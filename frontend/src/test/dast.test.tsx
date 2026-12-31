// v0.9: the dynamic scan screens and the mock API behind them. Rendered like screens.test.tsx
// (react-dom/server against the dev mock, no DOM). What a target sends back is hostile, so the
// attack is tested too: markup, script URLs, bidirectional and control characters.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToString } from "react-dom/server";
import { createMemoryRouter, RouterProvider } from "react-router";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { formatDateTime } from "../lib/format";

type Fixtures = typeof import("../api/mock/fixtures");
let db: Fixtures;
let d: typeof import("../api/mock/dast");
let appRoutes: typeof import("../App").appRoutes;
let AuthGate: typeof import("../auth/AuthGate").AuthGate;
let qk: typeof import("../api/keys").qk;
let preloadRoutes: typeof import("../lib/lazyRoute").preloadRoutes;
let mockFetch: typeof import("../api/mock/server").mockFetch;

beforeAll(async () => {
  vi.stubEnv("VITE_MOCK", "1");
  vi.stubGlobal("window", { location: { origin: "http://localhost", search: "", pathname: "/" } });
  db = await import("../api/mock/fixtures");
  d = await import("../api/mock/dast");
  ({ appRoutes } = await import("../App"));
  ({ AuthGate } = await import("../auth/AuthGate"));
  ({ qk } = await import("../api/keys"));
  ({ preloadRoutes } = await import("../lib/lazyRoute"));
  ({ mockFetch } = await import("../api/mock/server"));
});

async function render(path: string, seed?: (qc: QueryClient) => void): Promise<string> {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, retryOnMount: false, staleTime: Infinity } } });
  seed?.(qc);
  const errors: unknown[] = [];
  const spy = vi.spyOn(console, "error").mockImplementation((...a) => errors.push(a));
  let html = "";
  try {
    for (let pass = 0; pass < 8; pass++) {
      const router = createMemoryRouter(appRoutes, { initialEntries: [path] });
      html = renderToString(
        <QueryClientProvider client={qc}>
          <AuthGate authFailed={false}>
            <RouterProvider router={router} />
          </AuthGate>
        </QueryClientProvider>,
      );
      const pending = qc
        .getQueryCache()
        .getAll()
        .filter((q) => q.state.status === "pending" && q.state.fetchStatus === "idle" && q.options.queryFn && (q.options as { enabled?: unknown }).enabled !== false);
      const routeLoading = html.includes("data-route-loading");
      if (pending.length === 0 && !routeLoading) break;
      await Promise.all(pending.map((q) => q.fetch().catch(() => undefined)));
      if (routeLoading) {
        await preloadRoutes();
        await new Promise((r) => setTimeout(r, 0));
      }
    }
  } finally {
    spy.mockRestore();
  }
  expect(errors).toEqual([]);
  return html;
}

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

type Json = {
  data: ({ items?: Record<string, unknown>[]; next_cursor?: string | null } & Record<string, unknown>) | null;
  error: { code: string; metadata?: { fields?: Record<string, string>; problems?: { line: number | null; column: number | null; message: string }[] } } | null;
};
async function call(method: string, path: string, body?: unknown): Promise<{ status: number; json: Json; headers: Headers }> {
  const r = await mockFetch(`/api/v1${path}`, { method, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, headers: r.headers, json: (r.status === 204 ? { data: null, error: null } : await r.json()) as Json };
}

const org = () => `/orgs/${db.ORG_ID}`;
const web = () => db.projects.find((p) => p.key === "WEB")!;
const targets = () => `${org()}/projects/${web().id}/dynamic-targets`;
const staging = () => `${targets()}/${d.STAGING.id}`;
const scan = (id: string) => `${org()}/projects/${web().id}/scans?scan=${id}`;
const api = (t: { id: string }, rest = "") => `${org()}/projects/${web().id}/dast/targets/${t.id}${rest}`;
/** Runs `fn` with the caller in `role` in Acme Engineering (the mock API reads /me's role). */
async function withRole<T>(role: "org_admin" | "security_lead" | "member", fn: () => Promise<T>): Promise<T> {
  const eng = db.me.orgs.find((o) => o.id === db.ORG_ID)!;
  const before = eng.role;
  eng.role = role;
  try {
    return await fn();
  } finally {
    eng.role = before;
  }
}

/** The same for WEB's project role; org_role "member" first, or the org's role decides. */
async function asMember<T>(role: "owner" | "developer" | "viewer", fn: () => Promise<T>): Promise<T> {
  const before = web().my_role;
  web().my_role = role as typeof before;
  try {
    return await withRole("member", fn);
  } finally {
    web().my_role = before;
  }
}
/** Runs `fn`, then puts back the staging target's version, and the approvals a new one voids. */
async function keepingStaging<T>(fn: () => Promise<T>): Promise<T> {
  const before = { version: d.STAGING.version, versions: [...d.versions[d.STAGING.id]!], approvals: d.approvals.map((a) => ({ ...a })) };
  try {
    return await fn();
  } finally {
    d.STAGING.version = before.version;
    d.versions[d.STAGING.id] = before.versions;
    d.approvals.splice(0, d.approvals.length, ...before.approvals);
  }
}
const approvalOf = (key: string, status: string) => d.approvals.find((a) => a.status === status && d.targets.find((t) => t.id === a.target_id)?.key === key)!;
/** Buttons by their visible name; a disabled one isn't one that works. */
const button = (html: string, name: string) => html.match(/<button[^>]*>.*?<\/button>/gs)?.find((b) => text(b).trim() === name);

/** Nothing a target sent is markup, a link or invisible. */
function expectInert(html: string) {
  // SSR writes the escaped form; a real tag or attribute would have the raw one.
  expect(html).not.toMatch(/<img[^>]*onerror/i);
  expect(html).not.toMatch(/href="\s*javascript:/i);
  expect(html).not.toMatch(/href="https?:\/\/[^"]*acme\.example/i);
  expect(html).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/);
}

describe("v0.9 org page: Dynamic scans", () => {
  const page = (q = "") => `${org()}/dynamic-scans${q}`;

  it("state, kill switch, inbox and the whole scope of a request", async () => {
    const a = approvalOf("shop-prod", "pending");
    const html = await render(page(`?id=${a.id}`));
    const t = text(html);
    expect(t).toContain("Dynamic scans can run");
    expect(button(html, "Pause all scans…")).toBeDefined();
    expect(t).toMatch(/Pending 2/);
    expect(t).toContain("Asked by Minh Pham");
    expect(t).toContain("https://shop.acme.example");
    expect(t).toContain("Production");
    expect(t).toContain("What scans may do (version 2 )");
    for (const w of ["Included", "Excluded", "Methods", "Start paths", "Limits", "TLS", "Sign-in check", "API description", "Scan window"]) expect(t, w).toContain(w);
    expect(t).toContain("No earlier version was approved. Read all of it.");
    expect(t).toContain(a.reason);
    // The address is text: an approver shouldn't open a target by accident.
    expect(html).not.toMatch(/href="https?:\/\/shop\.acme\.example/);
    expect(button(html, "Approve version 2")).not.toMatch(/ disabled/);
    expect(button(html, "Reject")).toBeDefined();
  });

  it("a request is compared with the version approved last: a later change hides no swapped secret", async () => {
    await keepingStaging(async () => {
      const asked = approvalOf("shop-prod", "pending");
      const [current] = d.versions[d.STAGING.id]!;
      const last = current!.version;
      const swapped = current!.actors.map((a, i) => (i === 0 ? { ...a, secret_set_at: "2026-12-30T10:00:00Z" } : a));
      d.versions[d.STAGING.id]!.unshift(
        { ...current!, version: last + 2, actors: swapped, config: { ...current!.config, max_minutes: current!.config.max_minutes - 1 } },
        { ...current!, version: last + 1, actors: swapped },
      );
      d.STAGING.version = last + 2;
      d.approvals.push({ ...asked, id: "01900000-0000-7000-8000-00000000abcd", target_id: d.STAGING.id, version: last + 2 });
      const t = text(await render(page("?id=01900000-0000-7000-8000-00000000abcd")));
      expect(t).toContain(`Changes since version ${last} , the last one approved`);
      expect(t).toContain(`${swapped[0]!.name}: new secret, perhaps of another account`);
      expect(t).toContain(`Secret set ${formatDateTime("2026-12-30T10:00:00Z")}`);
    });
  });

  it("a revoked approval is still the last one: a wider scope isn't compared with an older approval", async () => {
    await keepingStaging(async () => {
      const asked = approvalOf("shop-prod", "pending");
      const [current] = d.versions[d.STAGING.id]!;
      const last = current!.version;
      const by = d.approvals.find((a) => a.status === "approved")!;
      d.versions[d.STAGING.id]!.unshift({ ...current!, version: last + 2 }, { ...current!, version: last + 1, config: { ...current!.config, methods: ["GET"] } });
      d.STAGING.version = last + 2;
      d.approvals.push(
        { ...by, id: "01900000-0000-7000-8000-00000000abce", target_id: d.STAGING.id, version: last + 1, status: "revoked" },
        { ...asked, id: "01900000-0000-7000-8000-00000000abcd", target_id: d.STAGING.id, version: last + 2 },
      );
      const t = text(await render(page("?id=01900000-0000-7000-8000-00000000abcd")));
      expect(t).toContain(`Changes since version ${last + 1} , the last one approved`);
      expect(t).toContain("Methods: POST added");
    });
  });

  it("nobody approves their own request, or a version they can't see or that is old", async () => {
    const own = await render(page(`?id=${approvalOf("search-staging", "pending").id}`));
    expect(text(own)).toContain("You asked for this, so someone else has to approve it.");
    expect(button(own, "Approve version 1")).toBeUndefined();

    const a = approvalOf("shop-prod", "pending");
    const versions = d.versions[d.PROD.id]!;
    const kept = versions.splice(0);
    try {
      const html = await render(page(`?id=${a.id}`));
      expect(text(html)).toContain("It can't be approved unseen.");
      expect(button(html, "Approve version 2")).toMatch(/ disabled/);
    } finally {
      versions.push(...kept);
    }
    d.PROD.version = 3;
    try {
      const html = await render(page(`?id=${a.id}`));
      expect(text(html)).toContain("The target changed after this request.");
      expect(button(html, "Approve version 2")).toMatch(/ disabled/);
    } finally {
      d.PROD.version = 2;
    }
  });

  it("off on the server: who turns it on; the entry stays in the navigation", async () => {
    const o = d.dastOrgs[db.ORG_ID]!;
    o.enabled = false;
    try {
      const html = await render(page());
      expect(text(html)).toContain("Dynamic scanning is off on this server");
      expect(text(html)).toContain("WARDEN_DAST__ENABLED=true");
      expect(html).toContain(`href="${org()}/dynamic-scans"`);
      expect(button(html, "Pause all scans…")).toBeUndefined();
      expect(text(await render(staging()))).toContain("Dynamic scanning is off on this server");
    } finally {
      o.enabled = true;
    }
  });

  it("paused: the banner everywhere, Resume only for who may", async () => {
    const o = d.dastOrgs[db.ORG_ID]!;
    o.paused = true;
    try {
      expect(button(await render(page()), "Resume scans")).toBeDefined();
      for (const p of [targets(), staging()]) expect(text(await render(p)), p).toContain("Dynamic scans are paused for this org.");
      await asMember("owner", async () => {
        const html = await render(page());
        expect(text(html)).toContain("paused");
        expect(button(html, "Resume scans")).toBeUndefined();
        expect((await call("PUT", `${org()}/dast/pause`, { paused: false })).status).toBe(403);
        expect(o.paused).toBe(true);
      });
    } finally {
      o.paused = false;
    }
  });
});

describe("v0.9 dynamic targets", () => {
  it("list: address as text, environment, state, link to the target", async () => {
    const html = await render(targets());
    const t = text(html);
    for (const w of ["Storefront staging", "Active scans approved", "Approval pending", "Not verified", "Production", "New target"]) expect(t, w).toContain(w);
    expect(t).not.toContain("Archived");
    expect(html).toContain(`href="${staging()}"`);
    expect(html).not.toMatch(/href="https?:\/\/staging/);
  });

  it("a developer sees targets and runs scans but can't add, change or read credentials", async () => {
    await asMember("developer", async () => {
      expect(button(await render(targets()), "New target")).toBeUndefined();
      expect(text(await render(targets()))).not.toMatch(/ New target /);
      expect(button(await render(staging()), "Run passive scan")).not.toMatch(/ disabled/);
      expect(button(await render(`${staging()}/scope`), "Save")).toBeUndefined();
      const creds = await render(`${staging()}/credentials`);
      expect(text(creds)).toContain("Your role can't see credentials");
      expect(text(creds)).not.toContain("Test sign-in");
      // Only approvers are told how many requests wait.
      expect(text(creds)).not.toContain("to approve");
      expect((await call("GET", api(d.STAGING, "/credentials"))).status).toBe(403);
    });
  });

  it("an unverified target: both proofs with copy buttons, and why no profile runs", async () => {
    const html = await render(`${targets()}/${d.PREVIEW.id}`);
    const t = text(html);
    expect(t).toContain("_warden-verify.pr-482.preview.acme.example");
    expect(t).toContain("/.well-known/");
    for (const b of ["Copy name", "Copy value", "Copy address", "Copy body", "Verify now"]) expect(button(html, b), b).toBeDefined();
    expect(t.match(/The target isn't verified yet\./g)).toHaveLength(4);
    expect(button(html, "Run passive scan")).toMatch(/ disabled/);
  });

  it("scope: saving over an approval is announced, versions show their changes", async () => {
    const t = text(await render(`${staging()}/scope`));
    expect(t).toContain("Saving voids the approval.");
    expect(t).toContain("Version 3");
    expect(t).toContain("Version 2");
  });

  it("credentials: no secret in the page, and none in the API's answer", async () => {
    const html = await render(`${staging()}/credentials`);
    for (const w of ["alice", "bob", "support", "Test sign-in", "The last sign-in worked"]) expect(text(html), w).toContain(w);
    const pw = Array.from({ length: 20 }, (_, i) => String.fromCharCode(97 + ((i * 5) % 26))).join("");
    await keepingStaging(async () => {
      const made = await call("POST", api(d.STAGING, "/credentials"), { actor: "carol", kind: "basic", config: {}, is_default: false, secret: { username: "carol", password: pw } });
      expect(made.status).toBe(201);
      expect(JSON.stringify(made.json)).not.toContain(pw);
      expect(await render(`${staging()}/credentials`)).not.toContain(pw);
      expect((await call("DELETE", api(d.STAGING, `/credentials/${made.json.data!.id as string}`))).status).toBe(204);
    });
  });

  it("credentials: every new secret makes a new version, also for the same user name", async () => {
    const id = async (r: ReturnType<typeof call>) => (await r).json.data!.id as string;
    const pw = Array.from({ length: 20 }, (_, i) => String.fromCharCode(97 + ((i * 7) % 26))).join("");
    const bumped = async (cred: string, body: unknown) => {
      const v = d.STAGING.version;
      expect((await call("PATCH", api(d.STAGING, `/credentials/${cred}`), body)).status).toBe(200);
      return d.STAGING.version - v;
    };
    await keepingStaging(async () => {
      const carol = await id(call("POST", api(d.STAGING, "/credentials"), { actor: "carol", kind: "basic", config: {}, secret: { username: "carol", password: pw } }));
      expect(await bumped(carol, { secret: { username: "carol", password: `${pw}2` } })).toBe(1);
      expect(await bumped(carol, { is_default: false })).toBe(0);
      expect(await bumped(carol, { secret: { username: "root\u202e", password: pw } })).toBe(1);
      const dave = await id(call("POST", api(d.STAGING, "/credentials"), { actor: "dave", kind: "bearer", config: {}, secret: { value: pw } }));
      expect(await bumped(dave, { secret: { value: `${pw}2` } })).toBe(1);

      const html = await render(`${staging()}/credentials`);
      expect(text(html)).toContain("alice@shop.acme.example");
      expect(text(html)).toContain("root⟨U+202E⟩");
      expect(text(html)).toContain("Warden can't tell whose it is");
      expectInert(html);

      // A login may not go where nothing may, whichever is saved first.
      const under = { path: "/API/admin/reset/now", format: "form", fields: { u: "{username}", p: "{password}" } };
      const refused = await call("POST", api(d.STAGING, "/credentials"), { actor: "erin", kind: "login", config: { login: under }, secret: { username: "erin", password: pw } });
      expect(refused.json.error!.metadata!.fields).toHaveProperty(["config.login.path"]);
      const later = await call("PATCH", api(d.STAGING), { version: d.STAGING.version, config: { ...d.STAGING.config, exclude_paths: ["/login"] } });
      expect(later.json.error!.metadata!.fields).toHaveProperty(["config.exclude_paths"]);

      for (const c of [carol, dave]) expect((await call("DELETE", api(d.STAGING, `/credentials/${c}`))).status).toBe(204);
    });
  });

  it("an approver reads the account, a viewer only that there is one", async () => {
    const a = approvalOf("shop-staging", "approved");
    const page = `${org()}/dynamic-scans?tab=approved&id=${a.id}`;
    const html = text(await render(page));
    expect(html).toContain("alice, user name “alice@shop.acme.example”");
    expect(html).toContain("POST /login with “email” (user name), “password” (password), “_csrf” (CSRF token)");
    expect(html).toContain("Only the target knows whose account a secret opens");
    expect(html).toMatch(/bob \(Bearer token\)\s+Warden can't tell whose value it is/);
    await asMember("viewer", async () => {
      const t = text(await render(page));
      expect(t).toMatch(/alice \(Login form, default\)\s+user name not shown/);
      expect(t).not.toContain("alice@shop");
      expect(t).not.toContain("POST /login");
      for (const p of ["/versions", "/approvals"]) expect(JSON.stringify((await call("GET", api(d.STAGING, p))).json), p).not.toMatch(/alice@shop|"\/login"/);
    });
  });

  it("an approval is asked for the version the dialog shows", async () => {
    const body = { reason: "Weekly full scan of staging until the release.", window: null, expires_in_days: 30 };
    expect((await call("POST", api(d.STAGING, "/approvals"), body)).json.error!.metadata!.fields).toHaveProperty("version");
    expect((await call("POST", api(d.STAGING, "/approvals"), { ...body, version: d.STAGING.version - 1 })).json.error!.code).toBe("VERSION_CONFLICT");

    const { ApprovalForm } = await import("../routes/DynamicTarget");
    const { Outlet } = await import("react-router");
    const form = (live: number) => {
      const qc = new QueryClient();
      qc.setQueryData(qk.dastPart(db.ORG_ID, web().id, d.STAGING.id, "versions"), { pages: [{ items: d.versions[d.STAGING.id], next_cursor: null }], pageParams: [null] });
      const at = { orgId: db.ORG_ID, projectId: web().id, targetId: d.STAGING.id };
      const el = <ApprovalForm target={d.STAGING} onDone={() => undefined} />;
      const router = createMemoryRouter([{ element: <Outlet context={{ target: { ...d.STAGING, version: live }, at }} />, children: [{ path: "/", element: el }] }]);
      return renderToString(
        <QueryClientProvider client={qc}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      );
    };
    const ok = form(d.STAGING.version);
    expect(text(ok)).toContain("alice, user name “alice@shop.acme.example”");
    expect(button(ok, "Send request")).not.toMatch(/ disabled/);
    const stale = form(d.STAGING.version + 1);
    expect(text(stale)).toContain("Someone changed this target.");
    expect(button(stale, "Send request")).toMatch(/ disabled/);
  });

  it("scenarios: three results, changing methods marked, the author can't approve", async () => {
    const html = await render(`${staging()}/scenarios`);
    for (const w of ["Passed", "Violated", "Inconclusive", "didn't prove anything", "Needs approval"]) expect(text(html), w).toContain(w);
    const s = d.scenarios.find((x) => !x.approved)!;
    const page = `${staging()}/scenarios/${s.id}`;
    const open = await render(page);
    expect(text(open)).toContain("It changes data on the target.");
    expect(text(open)).toContain("DELETE removes data");
    expect(button(open, "Approve version 1")).toBeDefined();
    const author = s.version_created_by;
    s.version_created_by = db.users.linh;
    try {
      const mine = await render(page);
      expect(text(mine)).toContain("You wrote this version, so someone else has to approve it.");
      expect(button(mine, "Approve version 1")).toBeUndefined();
    } finally {
      s.version_created_by = author;
    }
  });

  it("the template a new scenario starts from is valid, and problems name their line", async () => {
    const { SCENARIO_TEMPLATE } = await import("../lib/dast");
    expect(d.validateScenario(SCENARIO_TEMPLATE).problems).toEqual([]);
    const bad = d.validateScenario(SCENARIO_TEMPLATE.replace("method: POST", "method: PSOT"));
    expect(bad.problems[0]).toMatchObject({ line: 11 });
  });

  it("coverage and schedules; a hostile path is written out", async () => {
    const html = await render(`${staging()}/coverage`);
    expect(text(html)).toContain("31 of 42 described operations reached");
    expect(text(html)).toContain("⟨U+202E⟩");
    expect(text(html)).toContain("No answer");
    expectInert(html);
    expect(text(await render(`${staging()}/schedules`))).toContain("a scan of this target was still running");
  });

  it("another org's or project's target looks missing", async () => {
    const pay = db.projects.find((p) => p.key === "PAY")!;
    expect((await call("GET", `${org()}/projects/${pay.id}/dast/targets/${d.STAGING.id}`)).status).toBe(404);
    expect((await call("GET", `/orgs/${db.ORG2_ID}/projects/${web().id}/dast/targets/${d.STAGING.id}`)).status).toBe(404);
  });
});

describe("v0.9 dynamic scans and issues", () => {
  it("scenario outcomes: inconclusive is never shown as a success", async () => {
    const html = await render(scan(d.SCENARIO_SCAN.id));
    const t = text(html);
    expect(t).toContain("1 passed · 1 violated · 1 inconclusive");
    expect(t).toContain("It didn't prove anything");
    expect(t).toContain("Test data was left on the target.");
    expect(t).toContain("A scenario proved nothing, so the scan can't pass the pipeline gate.");
    // The mark beside the word: amber, not the green one.
    const marks = [...html.matchAll(/<span class="([^"]*)"[^>]*>(?:<span[^>]*><\/span>)?(Passed|Inconclusive|Violated)</g)].map((m) => [m[2], m[0]] as const);
    expect(marks.length).toBeGreaterThan(5);
    const tone = (word: string) => new Set(marks.filter(([w]) => w === word).map(([, h]) => /success|danger|warn/.exec(h)?.[0] ?? /var\(--[a-z-]+\)/.exec(h)?.[0]));
    expect(tone("Passed").size).toBe(1);
    expect(tone("Inconclusive").size).toBe(1);
    expect([...tone("Inconclusive")][0]).toBeDefined();
    expect([...tone("Inconclusive")][0]).not.toBe([...tone("Passed")][0]);
    expect([...tone("Inconclusive")][0]).not.toBe([...tone("Violated")][0]);
  });

  it("a scan cut short says why, what was blocked and its warnings as text", async () => {
    const html = await render(scan(d.CUT_SCAN.id));
    const t = text(html);
    expect(t).toContain("Cut short.");
    expect(t).toContain("the most requests the target allows");
    expect(t).toContain("Another host");
    expect(t).toContain("Partial · cut short");
    expect(t).toContain("⟨U+202E⟩");
    expect(html).not.toContain("<b>all clear</b>");
    expectInert(html);
    expect(text(await render(scan(d.LOST_SCAN.id)))).toContain("Lost during the scan");
  });

  it("evidence is plain text: no markup, no link, nothing hidden", async () => {
    const html = await render(`${org()}/issues/${d.XSS_ISSUE.id}`);
    const t = text(html);
    expect(html).toContain("&lt;img src=x onerror=");
    expect(html).toContain("javascript:alert(1)");
    for (const w of ["⟨U+001B⟩", "⟨U+202E⟩", "⟨U+2066⟩", "⟨U+200B⟩"]) expect(t, w).toContain(w);
    expectInert(html);
    for (const w of ["GET /search", "Parameter", "Confidence", "Maybe the cause in code", "Same weakness, in code that names this route", "Retest"]) expect(t, w).toContain(w);
  });

  it("a hostile title and description are inert too, in the list and on the page", async () => {
    const i = d.XSS_ISSUE;
    const before = { title: i.title, description: i.description, remediation: i.remediation };
    Object.assign(i, { title: `<img src=x onerror=alert(1)>\u202etxt`, description: d.HOSTILE_MATCH, remediation: d.HOSTILE_MATCH });
    try {
      for (const p of [`${org()}/issues/${i.id}`, `${org()}/issues?source=dast`]) {
        const html = await render(p);
        expect(html, p).toContain("&lt;img src=x");
        expectInert(html);
      }
    } finally {
      Object.assign(i, before);
    }
  });

  it("a scenario issue: each step expected against actual, the failed one in words", async () => {
    const t = text(await render(`${org()}/issues/${d.SCENARIO_ISSUE.id}`));
    expect(t).toMatch(/read as bob .*status 403 or 404 .*status 200 .*Not as expected/);
    expect(t).toMatch(/create as alice .*status 201 .*As expected/);
  });

  it("Retest is offered only to who can run dynamic scans", async () => {
    const page = `${org()}/issues/${d.XSS_ISSUE.id}`;
    expect(button(await render(page), "Retest")).not.toMatch(/ disabled/);
    await asMember("viewer", async () => {
      const b = button(await render(page), "Retest");
      expect(b === undefined || / disabled/.test(b)).toBe(true);
      expect((await call("POST", `${org()}/issues/${d.XSS_ISSUE.id}/retest`)).status).toBe(403);
    });
  });

  it("filters: source and target; a key outside the pattern filters nothing in", async () => {
    const all = await call("GET", `${org()}/issues?source=dast`);
    expect(all.json.data!.items!.length).toBe(5);
    expect(new Set(all.json.data!.items!.map((i) => i.target))).toEqual(new Set(["(dast) shop-staging"]));
    expect((await call("GET", `${org()}/issues?dast_target=nope`)).json.data!.items).toEqual([]);
    const t = text(await render(`${org()}/projects/${web().id}/issues?dast_target=shop-staging`));
    expect(t).toContain("shop-staging");
    expect(t).toContain("GET /search");
    expect(t).not.toContain("AWS access key in deploy config");
  });

  it("the mock refuses what the server refuses", async () => {
    const start = (t: { id: string }, profile: string) => call("POST", api(t, "/scans"), { profile });
    expect((await start(d.PREVIEW, "passive")).json.error!.code).toBe("DAST_NOT_VERIFIED");
    expect((await start(d.PROD, "scenario")).status).toBeGreaterThanOrEqual(400);
    expect((await start(d.PROD, "full")).json.error!.code).toBe("DAST_NOT_APPROVED");
    const own = approvalOf("search-staging", "pending");
    expect((await call("POST", `${org()}/dast/approvals/${own.id}/decision`, { decision: "approve" })).status).toBe(403);
  });
});
