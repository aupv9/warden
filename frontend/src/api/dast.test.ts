// A dynamic target's credential (password, token, TOTP secret) is typed once and never read back.
// Same rules and same checks as registry passwords (registries.test.ts): it goes out once, in the
// body, and stays in no query or mutation cache, URL, query key, storage or console line.
import { MutationObserver, QueryClient } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createCredentialMutation, updateCredentialMutation } from "./hooks/dast";
import { qk } from "./keys";
import type { DastCredential } from "./types";

const at = { orgId: "00000000-0000-4000-8000-000000000001", projectId: "00000000-0000-4000-8000-0000000000a1", targetId: "00000000-0000-4000-8000-0000000000d1" };
const URL_ = `/api/v1/orgs/${at.orgId}/projects/${at.projectId}/dast/targets/${at.targetId}/credentials`;
const CRED = "00000000-0000-4000-8000-0000000000c1";
// Built at test time, never committed as literals (CLAUDE.md).
const made = (n: number, k: number, abc: string) => Array.from({ length: n }, (_, i) => abc[(i * k + 3) % abc.length]).join("");
const PASSWORD = made(24, 7, "abcdefghijkmnpqrstuvwxyz23456789");
const TOTP = made(32, 11, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");

const cred: DastCredential = {
  id: CRED,
  actor: "alice",
  is_default: true,
  kind: "login",
  config: { login: { path: "/login", format: "form", fields: { username: "{username}", password: "{password}" } } },
  identity: "alice",
  secret_set_at: "2026-12-01T10:00:00Z",
  created_by: { id: "u1", email: "linh@acme.example", display_name: "Linh Tran" },
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
  last_used_at: null,
  last_error: null,
};

const dump = (qc: QueryClient) =>
  JSON.stringify({
    queries: qc.getQueryCache().getAll().map((q) => ({ key: q.queryKey, state: q.state })),
    mutations: qc.getMutationCache().getAll().map((m) => ({ state: m.state, options: { ...m.options, mutationFn: undefined } })),
  });

describe("credential secrets", () => {
  const sent: { url: string; method: string; body: string }[] = [];
  const logged: unknown[][] = [];
  const setItem = vi.fn();
  let status = 201;

  beforeEach(() => {
    vi.stubGlobal("localStorage", { setItem, getItem: () => null, removeItem: vi.fn() });
    vi.stubGlobal("sessionStorage", { setItem, getItem: () => null, removeItem: vi.fn() });
    for (const m of ["log", "info", "warn", "error", "debug"] as const) vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void logged.push(a));
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        sent.push({ url, method: String(init.method), body: String(init.body) });
        const body = status >= 400 ? { data: null, error: { code: "SECRETS_KEY_MISSING", message: "no key" }, meta: { request_id: "r1" } } : { data: cred, error: null, meta: { request_id: "r1" } };
        return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
      }),
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    sent.length = 0;
    logged.length = 0;
    setItem.mockClear();
    status = 201;
  });

  const nowhere = (qc: QueryClient) => {
    for (const s of [PASSWORD, TOTP]) {
      expect(dump(qc)).not.toContain(s);
      expect(JSON.stringify(logged)).not.toContain(s);
      expect(sent.map((x) => x.url).join()).not.toContain(s);
    }
    expect(qc.getMutationCache().getAll()[0]!.state.variables).toBeUndefined();
    expect(setItem).not.toHaveBeenCalled();
  };
  const body = () => ({ actor: "alice", is_default: true, kind: cred.kind, config: cred.config, secret: { username: "alice", password: PASSWORD, totp_secret: TOTP } });

  it("create: in the body once, and nowhere else", async () => {
    const qc = new QueryClient();
    qc.setQueryData(qk.dastPart(at.orgId, at.projectId, at.targetId, "credentials"), { items: [] });
    await new MutationObserver(qc, createCredentialMutation(qc, at, body)).mutate();
    expect(sent).toEqual([{ url: URL_, method: "POST", body: JSON.stringify(body()) }]);
    nowhere(qc);
  });

  it("a refused create: the error holds no secret either", async () => {
    status = 409;
    const qc = new QueryClient();
    const o = new MutationObserver(qc, createCredentialMutation(qc, at, body));
    await expect(o.mutate()).rejects.toMatchObject({ code: "SECRETS_KEY_MISSING" });
    expect(JSON.stringify(o.getCurrentResult().error)).not.toContain(PASSWORD);
    nowhere(qc);
  });

  it("change: the same", async () => {
    status = 200;
    const qc = new QueryClient();
    await new MutationObserver(qc, updateCredentialMutation(qc, at, CRED, () => ({ secret: body().secret }))).mutate();
    expect(sent[0]).toMatchObject({ url: `${URL_}/${CRED}`, method: "PATCH" });
    expect(sent[0]!.body).toContain(PASSWORD);
    nowhere(qc);
  });
});
