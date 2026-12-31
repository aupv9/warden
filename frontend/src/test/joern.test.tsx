// The optional fifth scanner: where it can be chosen, and what the pages say about it. Rendered like
// scanRules.test.tsx.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToString } from "react-dom/server";
import { createMemoryRouter, RouterProvider } from "react-router";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { OrgRole, Project } from "../api/types";
import { DEFAULT_TOOLS, TOOLS } from "../api/types";
import { auditTargetSummary } from "../lib/auditSummary";
import { JOERN_NOTE, JOERN_ON_NOTE, switchedOffText } from "../lib/format";
import { onlyScanners } from "../lib/imports";
import { parseIssueFilters } from "../lib/issueFilters";
import { ToolChecks } from "../components/ToolChecks";

let db: typeof import("../api/mock/fixtures");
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
  let html = "";
  for (let pass = 0; pass < 8; pass++) {
    html = renderToString(
      <QueryClientProvider client={qc}>
        <AuthGate authFailed={false}>
          <RouterProvider router={createMemoryRouter(appRoutes, { initialEntries: [path] })} />
        </AuthGate>
      </QueryClientProvider>,
    );
    const pending = qc
      .getQueryCache()
      .getAll()
      .filter((q) => q.state.status === "pending" && q.state.fetchStatus === "idle" && q.options.queryFn && (q.options as { enabled?: unknown }).enabled !== false);
    if (pending.length === 0 && !html.includes("data-route-loading")) break;
    await Promise.all(pending.map((q) => q.fetch().catch(() => undefined)));
    await preloadRoutes();
    await new Promise((r) => setTimeout(r, 0));
  }
  return html;
}
const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
const asRole = (role: OrgRole) => ({ ...db.me, orgs: db.me.orgs.map((o) => ({ ...o, role })) });
const checked = (html: string, name: string) => new RegExp(`<input type="checkbox"[^>]*checked=""[^>]*/?><span><strong>${name}<`).test(html);

async function call(method: string, path: string, body?: unknown) {
  const res = await mockFetch(`http://localhost/api/v1/orgs/${db.ORG_ID}${path}`, { method, body: body === undefined ? undefined : JSON.stringify(body) });
  const json = (await res.json()) as { data: Project | null; error: { code: string; metadata?: { fields?: Record<string, string> } } | null };
  return { status: res.status, data: json.data, error: json.error };
}

describe("choosing scanners", () => {
  it("Joern is offered but never on by itself", () => {
    expect(TOOLS).toContain("joern");
    expect(DEFAULT_TOOLS).toEqual(["gitleaks", "opengrep", "trivy", "checkov"]);
    expect(onlyScanners(["joern", "gitleaks", "external"])).toEqual(["gitleaks", "joern"]);
    expect(parseIssueFilters(new URLSearchParams("tool=joern")).tool).toBe("joern");
    const off = renderToString(<ToolChecks tools={DEFAULT_TOOLS} setTools={() => {}} legend="Scanners" />);
    expect(checked(off, "Opengrep")).toBe(true);
    expect(checked(off, "Joern")).toBe(false);
    expect(text(off)).toContain(JOERN_NOTE);
    expect(text(off)).not.toContain(JOERN_ON_NOTE);
    const on = renderToString(<ToolChecks tools={["joern"]} setTools={() => {}} legend="Scanners" />);
    expect(checked(on, "Joern")).toBe(true);
    expect(text(on)).toContain(JOERN_ON_NOTE);
    const image = renderToString(<ToolChecks tools={["trivy"]} choices={["trivy", "gitleaks"]} setTools={() => {}} legend="Scanners" />);
    expect(image).not.toContain("Joern");
  });

  it("New scan starts from the project's defaults", async () => {
    const p = db.projects.find((x) => x.key === "WEB")!;
    const html = await render(`/orgs/${db.ORG_ID}/projects/${p.id}/scans`);
    expect(checked(html, "Checkov")).toBe(true);
    expect(html).toContain("<strong>Joern</strong>");
    expect(checked(html, "Joern")).toBe(false);
  });

  it("the settings change them for org admins and security leads; others, and an archived project, only read", async () => {
    const p = db.projects.find((x) => x.key === "WEB")!;
    const url = `/orgs/${db.ORG_ID}/projects/${p.id}/settings`;
    for (const role of ["org_admin", "security_lead"] as const) {
      expect(await render(url, (qc) => qc.setQueryData(qk.me, asRole(role)))).toContain("Save scanners");
    }
    // A project owner too: dropping a scanner weakens every scan.
    const owner = await render(url, (qc) => {
      qc.setQueryData(qk.me, asRole("member"));
      qc.setQueryData(qk.project(db.ORG_ID, p.id), { ...p, my_role: "owner" });
    });
    expect(owner).not.toContain("Save scanners");
    expect(text(owner)).toContain("Default scanners Gitleaks, Opengrep, Trivy, Checkov · org admins and security leads can change them");
    const archived = await render(url, (qc) => qc.setQueryData(qk.project(db.ORG_ID, p.id), { ...p, archived_at: "2026-12-01T00:00:00Z" }));
    expect(archived).not.toContain("Save scanners");
  });

  it("says what switching a scanner off does to its issues", () => {
    expect(switchedOffText(["checkov"])).toBe("You are switching Checkov off: its open issues stay open and are no longer checked.");
    expect(switchedOffText(["trivy", "checkov", "joern"])).toBe("You are switching Trivy, Checkov and Joern off: their open issues stay open and are no longer checked.");
  });

  it("the mock server takes the list like the real one", async () => {
    const p = db.projects.find((x) => x.key === "PAY")!;
    const before = p.default_tools;
    const path = `/projects/${p.id}`;
    try {
      for (const bad of [undefined, [], ["external"], ["gitleaks", "gitleaks"], ["nope"], "gitleaks", null]) {
        const r = await call("PATCH", path, { default_tools: bad });
        expect([r.status, Object.keys(r.error?.metadata?.fields ?? {})]).toEqual([422, ["default_tools"]]);
      }
      expect(p.default_tools).toEqual(before);
      const ok = await call("PATCH", path, { default_tools: [...DEFAULT_TOOLS, "joern"] });
      expect([ok.status, ok.data?.default_tools]).toEqual([200, [...DEFAULT_TOOLS, "joern"]]);
    } finally {
      p.default_tools = before;
    }
  });

  it("the audit log names the scanners", () => {
    const e = { action: "project.updated", target_type: "project", target_id: "p1", data: { key: "WEB", default_tools: ["gitleaks", "joern", "constructor"], previous_default_tools: ["gitleaks"] } };
    expect(auditTargetSummary(e)).toBe("WEB default scanners: Gitleaks, Joern, constructor");
    expect(auditTargetSummary({ ...e, data: { default_tools: 3 } })).toBe("project p1");
  });
});
