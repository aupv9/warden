// v0.8 wave 2: scan coverage, finding quality, dependency context, compliance and upgrades, with
// the mock API behind them. Rendered like screens.test.tsx (react-dom/server against the dev mock, no DOM): each pass
// fetches the queries the screen created, until nothing is pending.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToString } from "react-dom/server";
import { createMemoryRouter, RouterProvider } from "react-router";
import { beforeAll, describe, expect, it, vi } from "vitest";

import type { Compliance, Gate, IssueSummary, Scan, Upgrade } from "../api/types";

type Fixtures = typeof import("../api/mock/fixtures");
let db: Fixtures;
let appRoutes: typeof import("../App").appRoutes;
let AuthGate: typeof import("../auth/AuthGate").AuthGate;
let qk: typeof import("../api/keys").qk;
let preloadRoutes: typeof import("../lib/lazyRoute").preloadRoutes;
let mockFetch: typeof import("../api/mock/server").mockFetch;

beforeAll(async () => {
  vi.stubEnv("VITE_MOCK", "1");
  vi.stubGlobal("window", { location: { origin: "http://localhost", search: "", pathname: "/" } });
  db = await import("../api/mock/fixtures");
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
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

type Json<T> = { data: T | null; error: { code: string } | null };
async function get<T>(path: string): Promise<{ status: number; data: T }> {
  const res = await mockFetch(`http://localhost/api/v1/orgs/${db.ORG_ID}${path}`, { method: "GET" });
  return { status: res.status, data: ((await res.json()) as Json<T>).data as T };
}

const org = () => `/orgs/${db.ORG_ID}`;
/** Markup, a direction override and one very long word, as a hostile repository would name things. */
const HOSTILE = `<img src=x onerror=alert(1)>\u202Egpj.exe${"a".repeat(300)}`;
const SAFE = "&lt;img src=x onerror=alert(1)&gt;\uFFFDgpj.exe";
function expectSafe(html: string) {
  expect(html).toContain(SAFE);
  expect(html).not.toContain("<img src=x");
  expect(html).not.toContain("\u202E");
  expect(html).not.toMatch(/href="[^"]*onerror/);
}

const scanPage = (s: Scan, seed?: (qc: QueryClient) => void) => render(`${org()}/projects/${s.project_id}/scans?scan=${s.id}`, seed);
/** The scan panel only: the history below has other scans. */
const panel = (html: string) => {
  const t = text(html);
  return t.slice(t.indexOf("Scan finished"), t.indexOf("Scan history"));
};

describe("scan page: coverage", () => {
  it("languages without rules, what was left out by reason, and rule errors", async () => {
    const t = panel(await scanPage(db.GAPS_SCAN));
    for (const s of [
      "Completed · coverage gaps",
      "7 gaps",
      "1,318 files scanned",
      "No SAST rules for Dart , Lua .",
      "no findings doesn't mean it is safe",
      "1 rule didn't load.",
      "Only partly analyzed · 7 files (Opengrep), 1 file (Checkov), 2 files (Joern)",
      "Language Files SAST rules Followed by Joern",
      "Python 97 163 95",
      "Go 288 131 not read",
      "a path that passes through a file it couldn't fully read can be missed",
      "Ran out of time",
      "Too large for the scanner",
      "No lockfile · 1 manifest (Trivy)",
      "Left out on purpose Dependency and build folders · 18,420 files",
      "web/src/legacy/cart.jsx",
      "Show all 10 languages",
    ])
      expect(t).toContain(s);
    // A finished scan with gaps never says plain "Completed".
    expect(t).not.toMatch(/Completed(?! · coverage gaps)/);
  });

  it("an incomplete scan names the scanner and the gate, and nothing in the panel's status is green", async () => {
    const html = await scanPage(db.PARTIAL_SCAN);
    const t = panel(html);
    expect(t).toContain("This scan is incomplete: Trivy timed out.");
    expect(t).toContain("--allow-incomplete");
    expect(t).toContain("Coverage Incomplete");
    expect(t).not.toContain("No gaps found");
    expect(t).not.toContain("Completed");
  });

  it("a scan the server calls completed is still incomplete when a scanner didn't succeed", async () => {
    const s: Scan = { ...db.CLEAN_SCAN, tool_runs: db.CLEAN_SCAN.tool_runs!.map((r, i) => (i === 0 ? { ...r, status: "skipped" as const } : r)) };
    const t = panel(await scanPage(s, (qc) => qc.setQueryData(qk.scan(db.ORG_ID, s.id), s)));
    expect(t).toContain("Coverage Incomplete");
    expect(t).toContain("was skipped");
    expect(t).not.toContain("Completed");
  });

  it("without gaps it says so; without coverage it says that", async () => {
    expect(panel(await scanPage(db.CLEAN_SCAN))).toContain("Coverage No gaps found");
    const t = panel(await scanPage(db.NO_COVERAGE_SCAN));
    expect(t).toContain("Coverage Not recorded");
    expect(t).toContain("This scan recorded no coverage");
  });

  it("paths, languages and scanner names from a scan are text", async () => {
    const s: Scan = {
      ...db.CLEAN_SCAN,
      coverage: {
        files: 1,
        languages: [{ name: HOSTILE, files: 1, rules: 0 }],
        rule_errors: 0,
        skipped: [
          { tool: "opengrep", reason: "parse_error", count: 1, examples: [HOSTILE] },
          { tool: "opengrep", reason: "somethingNew" as never, count: 1, examples: [] },
        ],
      },
    };
    const html = await scanPage(s, (qc) => qc.setQueryData(qk.scan(db.ORG_ID, s.id), s));
    expectSafe(html);
    expect(text(html)).toContain("Left out for another reason");
  });
});

describe("issue page: confidence, data flow, OWASP and dependency", () => {
  it("source to sink in order, confidence, and the OWASP link", async () => {
    const i = db.issues.find((x) => x.rule_id === "go.lang.security.sqli")!;
    const html = await render(`${org()}/issues/${i.id}`);
    const t = text(html);
    // Each file once, then its steps.
    expect(t).toMatch(/internal\/http\/ orders\.go Source line 41 Step line 44 internal\/order\/ service\.go Step line 112 internal\/order\/ repo\.go Sink line 88/);
    expect(t).toContain("4 locations in 3 files");
    expect(t).toContain("Confidence High");
    expect(html).toContain(`href="${org()}/issues?owasp=A03%3A2021"`);
    expect(html).toContain('aria-label="About confidence"');
  });

  it("a long path opens folded", async () => {
    const t = text(await render(`${org()}/issues/${db.LONG_FLOW_ISSUE.id}`));
    expect(t).toContain("14 locations in 14 files");
    expect(t).toContain("Show 9 more steps in 9 files");
    expect(t).not.toContain("stage_6.js");
  });

  it("Joern: a flow through several files, and one of 50 steps", async () => {
    const t = text(await render(`${org()}/issues/${db.CROSS_FILE_ISSUE.id}`));
    expect(t).toContain("Scanner Joern Rule wdn.flow.python.sql-injection");
    expect(t).toContain("6 locations in 3 files");
    expect(t).toMatch(/report_controller\.py Source line 31 Step line 34 api\/reports\/ service\.py Step line 18 Step line 27 api\/reports\/ repository\.py Step line 58 Sink line 63/);
    expect(db.MAX_FLOW_ISSUE.data_flow).toHaveLength(50);
    const long = text(await render(`${org()}/issues/${db.MAX_FLOW_ISSUE.id}`));
    expect(long).toContain("50 locations in 5 files");
    // Every file shows with the step that enters it; coming back to one is said.
    expect(long).toMatch(/options\.py Step line 9 Show 15 more steps in this file Step line 57 .*service\.py .* Back in api\/exports\/ options\.py Step line 88 Step line 91 .*quoting\.py .*runner\.py .* Sink line 141/);
  });

  it("an indirect, not imported package: the chain, and that it only ranks", async () => {
    const html = await render(`${org()}/issues/${db.INDIRECT_ISSUE.id}`);
    const t = text(html);
    expect(t).toContain("Used as Indirect");
    expect(t).toContain("Reachability Not imported in code");
    expect(t).toContain("This isn't a proof that nothing loads it.");
    expect(t).toMatch(/Brought in through\s+@acme\/pdf-render@0\.9\.4\s+archiver-utils@2\.1\.0\s+lodash@4\.17\.15/);
    expect(t).toContain("It doesn't change the severity or the SLA.");
    expect(html).toContain('aria-label="About reachability"');
  });

  it("nothing known: no empty cards", async () => {
    const i = db.issues.find((x) => x.tool === "gitleaks")!;
    const t = text(await render(`${org()}/issues/${i.id}`));
    expect(t).not.toContain("Data flow");
    expect(t).not.toContain("Brought in through");
    expect(t).not.toContain("Confidence");
  });

  it("hostile paths, packages and categories are text, never links", async () => {
    const i = { ...db.INDIRECT_ISSUE, owasp: [HOSTILE], dependency_path: [HOSTILE, "lodash"], data_flow: [{ kind: "source" as const, file_path: HOSTILE, line: 0 }, { kind: "sink" as const, file_path: `src/${HOSTILE}`, line: 3 }] };
    const html = await render(`${org()}/issues/${i.id}`, (qc) => qc.setQueryData(qk.issue(db.ORG_ID, i.id), i));
    expectSafe(html);
    expect(html).not.toContain("owasp=%3C");
    expect(text(html)).toContain("line not known");
  });
});

describe("issue list: the four filters", () => {
  it("chips, narrowed counts and a compact tag", async () => {
    const t = text(await render(`${org()}/issues?dependency=indirect&reachability=not_imported`));
    expect(t).toContain("Dependency is Indirect");
    expect(t).toContain("Not imported in code");
    expect(t).toContain("Indirect · not imported");
    expect(t).toMatch(/Active\s+, 2 issues/);
    expect(t).toContain("2 issues match");
  });

  it("the mock takes them on the list, the counts and the export, and refuses other values", async () => {
    type List = { items: IssueSummary[] };
    const list = await get<List>("/issues?owasp=A03:2021&limit=100");
    expect(list.data.items.length).toBeGreaterThan(0);
    // The summary doesn't carry the detail fields.
    expect(Object.keys(list.data.items[0]!)).not.toEqual(expect.arrayContaining(["owasp"]));
    const n = async (q: string) => (await get<{ active: number }>(`/issues/counts?${q}`)).data.active;
    expect(await n("owasp=A03:2021")).toBe(list.data.items.length);
    expect(await n("confidence=high&confidence=low")).toBe((await n("confidence=high")) + (await n("confidence=low")));
    for (const q of ["confidence=sure", "owasp=A03", "dependency=x", "reachability=true"])
      for (const p of ["/issues", "/issues/counts"]) expect((await get(`${p}?${q}`)).status).toBe(422);
  });
});

describe("compliance", () => {
  it("OWASP: every category, linked to the filtered list, unmapped shown", async () => {
    const html = await render(`${org()}/compliance`);
    const t = text(html);
    expect(t).toContain("OWASP Top 10 2021");
    for (const id of ["A01", "A10"]) expect(html).toContain(`href="${org()}/issues?owasp=${id}%3A2021"`);
    expect(t).toContain("Not mapped to any category");
    expect(t).toContain("counted in any category above");
    expect(t).toContain("not that you comply");
  });

  it("a category's count is the number of issues its link opens", async () => {
    const c = (await get<Compliance>("/compliance?standard=owasp-2021")).data;
    for (const cat of c.categories) {
      const sum = Object.values(cat.open).reduce((a, b) => a + b, 0);
      expect((await get<{ active: number }>(`/issues/counts?owasp=${cat.id}`)).data.active).toBe(sum);
    }
  });

  it("other standards have no links and say why; the project stays in OWASP links", async () => {
    const pci = await render(`${org()}/compliance?standard=pci-dss-4`);
    expect(text(pci)).toContain("The issue list has no filter for this standard");
    expect(text(pci)).toContain("Warden's reading");
    expect(pci).not.toContain("issues?owasp=");
    const p = db.projects[0]!.id;
    expect(await render(`${org()}/compliance?project=${p}`)).toMatch(new RegExp(`issues\\?project=${p}&amp;owasp=|issues\\?owasp=[^"]*&amp;project=${p}`));
  });

  it("the mock refuses an unknown standard and a project of another org", async () => {
    expect((await get("/compliance?standard=iso")).status).toBe(422);
    expect((await get("/compliance")).status).toBe(422);
    expect((await get(`/compliance?standard=owasp-2021&project_id=${crypto.randomUUID()}`)).status).toBe(404);
  });
});

describe("upgrades", () => {
  const page = (seed?: (qc: QueryClient) => void) => render(`${org()}/projects/${db.projects[1]!.id}/upgrades`, seed);

  it("current and recommended version, use, KEV, and what a missing recommendation means", async () => {
    const t = text(await page());
    expect(t).toMatch(/golang\.org\/x\/net\s+KEV/);
    expect(t).toMatch(/1\.12\.2\s+→\s+to\s+1\.13\.0/);
    expect(t).toContain("3 issues");
    // The recommended version needn't fix every issue, so nothing says that it does.
    expect(t).not.toMatch(/Fixes \d/);
    expect(t).toMatch(/Through\s+@acme\/pdf-render@0\.9\.4/);
    expect(t).toContain("No version to recommend means");
    expect(t).toMatch(/3 packages with a version to upgrade to\s*, 1\s+without/);
  });

  it("names from lockfiles are text; an empty list explains itself", async () => {
    const pid = db.projects[1]!.id;
    const row: Upgrade = {
      package_name: HOSTILE,
      package_version: HOSTILE,
      file_path: HOSTILE,
      target: HOSTILE,
      dependency: "indirect",
      reachability: null,
      recommended_version: HOSTILE,
      dependency_path: [HOSTILE, HOSTILE],
      kev: false,
      open: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      issue_ids: [],
    };
    expectSafe(await page((qc) => qc.setQueryData(qk.upgrades(db.ORG_ID, pid), { items: [row] })));
    expect(text(await page((qc) => qc.setQueryData(qk.upgrades(db.ORG_ID, pid), { items: [] })))).toContain("No packages to upgrade");
  });
});

describe("the CI gate", () => {
  it("fails on an incomplete scan unless told otherwise", async () => {
    const id = db.PARTIAL_SCAN.id;
    const strict = (await get<Gate>(`/scans/${id}/gate?fail_on=critical`)).data;
    expect(strict).toMatchObject({ pass: false, complete: false, incomplete_tools: ["trivy"], fail_on_incomplete: true });
    const allowed = (await get<Gate>(`/scans/${id}/gate?fail_on=critical&fail_on_incomplete=false`)).data;
    expect(allowed.fail_on_incomplete).toBe(false);
    expect(allowed.pass).toBe(allowed.blocking.length === 0);
  });

  it("CI setup explains --allow-incomplete and leaves the snippets strict", async () => {
    const html = await render(`${org()}/projects/${db.projects[0]!.id}/settings`);
    expect(text(html)).toContain("--allow-incomplete");
    for (const pre of html.match(/<pre[\s\S]*?<\/pre>/g) ?? []) expect(pre).not.toContain("--allow-incomplete");
  });
});

describe("one flaw is one issue, and whose code it is in", () => {
  it("the issue page names the other rules, the kind of code and the history line", async () => {
    const html = text(await render(`/orgs/${db.ORG_ID}/issues/${db.MERGED_ISSUE.id}`));
    expect(html).toContain("Also found by go.lang.security.audit.database.string-formatted-query go.lang.security.injection.tainted-sql-string");
    expect(html).toContain("fixed when a scan runs all of these rules and none finds it any more");
    expect(html).toContain("Same flaw also found by go.lang.security.audit.database.string-formatted-query, go.lang.security.injection.tainted-sql-string");
    expect(html).toContain("Application code");
    expect(html).not.toContain("Closed as a duplicate");
  });

  it("a duplicate links to the issue that goes on", async () => {
    const html = await render(`/orgs/${db.ORG_ID}/issues/${db.DUPLICATE_ISSUE.id}`);
    expect(text(html)).toContain(`Closed as a duplicate. ${db.MERGED_ISSUE.key} is about the same flaw`);
    expect(html).toContain(`href="/orgs/${db.ORG_ID}/issues/${db.MERGED_ISSUE.id}"`);
  });

  it("the list tags code that isn't the application's and filters by it", async () => {
    const all = text(await render(`/orgs/${db.ORG_ID}/issues`));
    expect(all).toContain("Command built from a function argument Test code");
    expect(all).not.toContain("Application code");
    const some = text(await render(`/orgs/${db.ORG_ID}/issues?code_context=test&code_context=vendored`));
    expect(some).toContain("Code is test, vendored");
    for (const w of [db.TEST_CODE_ISSUE.key, "HTML set from a variable Vendored code"]) expect(some).toContain(w);
    expect(some).not.toContain(db.MERGED_ISSUE.key);
    const { data } = await get<{ active: number }>(`/issues/counts?code_context=test`);
    expect(data.active).toBe(1);
    expect((await get(`/issues?code_context=docs`)).status).toBe(422);
  });

  it("searching for a merged rule finds the issue", async () => {
    const { data } = await get<{ items: IssueSummary[] }>(`/issues?q=go.lang.security.injection.tainted-sql-string`);
    expect(data.items.map((i) => i.key)).toEqual([db.MERGED_ISSUE.key]);
  });

  it("the scan panel says which files got a shorter analysis and what was merged", async () => {
    const html = text(await render(`/orgs/${db.ORG_ID}/projects/${db.GAPS_SCAN.project_id}/scans?scan=${db.GAPS_SCAN.id}`));
    expect(html).toContain("Shorter analysis");
    expect(html).toContain("1 duplicate closed, the same flaw as another issue");
  });

  it("the gate says what it was asked to leave out", async () => {
    const path = `/scans/${db.GAPS_SCAN.id}/gate?fail_on=high`;
    const strict = (await get<Gate>(path)).data;
    const loose = (await get<Gate>(`${path}&ignore_context=test`)).data;
    expect(strict.ignored).toEqual([]);
    expect(loose.ignored.map((i) => [i.code_context, i.counts.high])).toEqual([["test", 1]]);
    expect(strict.counts.high - loose.counts.high).toBe(1);
    expect((await get(`${path}&ignore_context=app`)).status).toBe(422);
  });
});
