import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../client";
import { ruleProblems } from "../errors";
import { qk } from "../keys";
import { useCursorList } from "../paging";
import type {
  CreateDastApprovalBody,
  CreateDastCredentialBody,
  CreateDastScanBody,
  CreateDastScenarioBody,
  CreateDastTargetBody,
  DastApproval,
  DastApprovalStatus,
  DastCoverage,
  DastCredential,
  DastDecisionBody,
  DastOrg,
  DastScenario,
  DastScenarioDrafts,
  DastScenarioDraftsBody,
  DastScenarioSummary,
  DastScenarioValidation,
  DastScenarioVersion,
  DastSchedule,
  DastScheduleBody,
  DastTarget,
  DastTargetVersion,
  ItemList,
  Page,
  Scan,
  UpdateDastCredentialBody,
  UpdateDastScenarioBody,
  UpdateDastTargetBody,
} from "../types";
import { signInTestDone, TEST_POLL_MAX_MS } from "../../lib/dast";
import { CHECK_DEBOUNCE_MS, RULE_BODY_MAX_BYTES, utf8Length } from "../../lib/scanRules";

// v0.9: dynamic scans. Every write is refused by the server for the wrong role; the screens hide
// or disable it first. Errors are shown where the problem is, so most mutations set inlineErrors.

const e = encodeURIComponent;
const dastPath = (org: string) => `/orgs/${e(org)}/dast`;
const targetsPath = (org: string, project: string) => `/orgs/${e(org)}/projects/${e(project)}/dast/targets`;
const targetPath = (org: string, project: string, target: string) => `${targetsPath(org, project)}/${e(target)}`;
const INLINE = { inlineErrors: true };

/** Where a target lives; every target hook takes it. */
export interface TargetRef {
  orgId: string;
  projectId: string;
  targetId: string;
}
const at = (r: TargetRef) => targetPath(r.orgId, r.projectId, r.targetId);

// ---- Org ----

export function useDastOrg(orgId: string, enabled = true) {
  return useQuery({ queryKey: qk.dastOrg(orgId), queryFn: ({ signal }) => api<DastOrg>(dastPath(orgId), { signal }), enabled });
}

/** The kill switch. A pause ends running scans, so whatever shows one is read again. */
export function useSetDastPaused(orgId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (paused: boolean) => api<DastOrg>(`${dastPath(orgId)}/pause`, { method: "PUT", body: { paused } }),
    meta: INLINE,
    onSuccess: (o) => {
      qc.setQueryData(qk.dastOrg(orgId), o);
      return Promise.all([qc.invalidateQueries({ queryKey: qk.dast(orgId) }), qc.invalidateQueries({ queryKey: qk.scanAll(orgId) })]);
    },
  });
}

export function useDastApprovals(orgId: string, status: DastApprovalStatus, enabled = true) {
  return useCursorList<Page<DastApproval>>(qk.dastApprovals(orgId, status), `${dastPath(orgId)}/approvals`, { status, limit: 50 }, { enabled });
}

export function useDecideDastApproval(orgId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: DastDecisionBody }) => api<DastApproval>(`${dastPath(orgId)}/approvals/${e(id)}/decision`, { method: "POST", body }),
    meta: INLINE,
    // Also after a refusal: someone else decided, or the target has a newer version.
    onSettled: () => qc.invalidateQueries({ queryKey: qk.dast(orgId) }),
  });
}

// ---- Targets ----

export function useDastTargets(orgId: string, projectId: string, archived = false) {
  return useQuery({
    queryKey: qk.dastTargetList(orgId, projectId, archived),
    queryFn: ({ signal }) => api<ItemList<DastTarget>>(targetsPath(orgId, projectId), { query: { archived: archived ? "true" : undefined }, signal }),
    select: (d) => d.items,
  });
}

/** Polls while a scan of the target runs, so the run cards open again when it ends. */
export function useDastTarget(r: TargetRef) {
  return useQuery({
    queryKey: qk.dastTarget(r.orgId, r.projectId, r.targetId),
    queryFn: ({ signal }) => api<DastTarget>(at(r), { signal }),
    refetchInterval: (q) => (q.state.data?.last_scan && ["queued", "running"].includes(q.state.data.last_scan.status) ? 5000 : false),
  });
}

function storeTarget(qc: QueryClient, orgId: string, t: DastTarget) {
  qc.setQueryData(qk.dastTarget(orgId, t.project_id, t.id), t);
  return qc.invalidateQueries({ queryKey: qk.dastTargets(orgId, t.project_id) });
}

export function useCreateDastTarget(orgId: string, projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateDastTargetBody) => api<DastTarget>(targetsPath(orgId, projectId), { method: "POST", body }),
    meta: INLINE,
    onSuccess: (t) => storeTarget(qc, orgId, t),
  });
}

export function useUpdateDastTarget(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateDastTargetBody) => api<DastTarget>(at(r), { method: "PATCH", body }),
    meta: INLINE,
    onSuccess: (t) => {
      // A new version voids approvals, pending ones too.
      void qc.invalidateQueries({ queryKey: qk.dastApprovalLists(r.orgId) });
      void qc.invalidateQueries({ queryKey: qk.dastOrg(r.orgId) });
      return storeTarget(qc, r.orgId, t);
    },
  });
}

export function useVerifyDastTarget(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<DastTarget>(`${at(r)}/verify`, { method: "POST" }),
    meta: INLINE,
    onSuccess: (t) => storeTarget(qc, r.orgId, t),
  });
}

export function useDastTargetVersions(r: TargetRef, enabled = true) {
  return useCursorList<Page<DastTargetVersion>>(qk.dastPart(r.orgId, r.projectId, r.targetId, "versions"), `${at(r)}/versions`, { limit: 50 }, { enabled });
}

export function useDastTargetApprovals(r: TargetRef) {
  return useQuery({
    queryKey: qk.dastPart(r.orgId, r.projectId, r.targetId, "approvals"),
    queryFn: ({ signal }) => api<ItemList<DastApproval>>(`${at(r)}/approvals`, { signal }),
    select: (d) => d.items,
  });
}

export function useRequestDastApproval(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateDastApprovalBody) => api<DastApproval>(`${at(r)}/approvals`, { method: "POST", body }),
    meta: INLINE,
    onSuccess: () => qc.invalidateQueries({ queryKey: qk.dast(r.orgId) }),
    // A refusal (VERSION_CONFLICT) means the page's idea of the target is old.
    onError: () => qc.invalidateQueries({ queryKey: qk.dastTarget(r.orgId, r.projectId, r.targetId) }),
  });
}

function afterScan(qc: QueryClient, orgId: string, scan: Scan) {
  qc.setQueryData(qk.scan(orgId, scan.id), scan);
  return Promise.all([
    qc.invalidateQueries({ queryKey: qk.scans(orgId, scan.project_id) }),
    qc.invalidateQueries({ queryKey: qk.dastTargets(orgId, scan.project_id) }),
    qc.invalidateQueries({ queryKey: qk.projects(orgId), exact: true }),
  ]);
}

export function useStartDastScan(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateDastScanBody) => api<Scan>(`${at(r)}/scans`, { method: "POST", body }),
    meta: INLINE,
    onSuccess: (s) => afterScan(qc, r.orgId, s),
    // A refusal means the page's idea of the target is old.
    onError: () => qc.invalidateQueries({ queryKey: qk.dastTargets(r.orgId, r.projectId) }),
  });
}

export function useRetestIssue(orgId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (issueId: string) => api<Scan>(`/orgs/${e(orgId)}/issues/${e(issueId)}/retest`, { method: "POST" }),
    meta: INLINE,
    onSuccess: (s) => afterScan(qc, orgId, s),
  });
}

// ---- Credentials ----

const credentialsKey = (r: TargetRef) => qk.dastPart(r.orgId, r.projectId, r.targetId, "credentials");

function afterCredentials(qc: QueryClient, r: TargetRef) {
  return Promise.all([
    qc.invalidateQueries({ queryKey: credentialsKey(r) }),
    // The target lists its actors, and changing one, or whom it signs in as, makes a new version,
    // which no approval covers.
    qc.invalidateQueries({ queryKey: qk.dastTarget(r.orgId, r.projectId, r.targetId) }),
  ]);
}

/** Options for the create mutation. The body holds a password or token: TanStack Query keeps
 *  mutation variables in its MutationCache, so the body is read through a closure instead (like
 *  hooks/registries.ts). dast.test.ts checks it. */
export function createCredentialMutation(qc: QueryClient, r: TargetRef, body: () => CreateDastCredentialBody) {
  return {
    mutationFn: () => api<DastCredential>(`${at(r)}/credentials`, { method: "POST", body: body() }),
    meta: INLINE,
    onSuccess: () => afterCredentials(qc, r),
  };
}
export function useCreateDastCredential(r: TargetRef, body: () => CreateDastCredentialBody) {
  const qc = useQueryClient();
  return useMutation(createCredentialMutation(qc, r, body));
}

export function updateCredentialMutation(qc: QueryClient, r: TargetRef, id: string, body: () => UpdateDastCredentialBody) {
  return {
    mutationFn: () => api<DastCredential>(`${at(r)}/credentials/${e(id)}`, { method: "PATCH", body: body() }),
    meta: INLINE,
    onSuccess: () => afterCredentials(qc, r),
  };
}
export function useUpdateDastCredential(r: TargetRef, id: string, body: () => UpdateDastCredentialBody) {
  const qc = useQueryClient();
  return useMutation(updateCredentialMutation(qc, r, id, body));
}

export function useDeleteDastCredential(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<void>(`${at(r)}/credentials/${e(id)}`, { method: "DELETE" }),
    meta: INLINE,
    onSuccess: () => afterCredentials(qc, r),
  });
}

export function useDastCredentials(r: TargetRef, enabled: boolean, poll = false) {
  return useQuery({
    queryKey: credentialsKey(r),
    queryFn: ({ signal }) => api<ItemList<DastCredential>>(`${at(r)}/credentials`, { signal }),
    select: (d) => d.items,
    enabled,
    refetchInterval: poll ? 2000 : false,
  });
}

export type SignInTest = { state: "running"; since: number; before: DastCredential } | { state: "done" } | { state: "slow" };

/** "Test sign-in": queues the test, then the credential list is polled until `last_used_at` or
 *  `last_error` of that credential moved (the API has no test object), for at most two minutes. */
export function useSignInTests(r: TargetRef) {
  const [tests, setTests] = useState<Record<string, SignInTest>>({});
  const start = useMutation({
    mutationFn: (c: DastCredential) => api<void>(`${at(r)}/credentials/${e(c.id)}/test`, { method: "POST" }),
    meta: INLINE,
    onSuccess: (_d, c) => setTests((t) => ({ ...t, [c.id]: { state: "running", since: Date.now(), before: c } })),
  });
  const running = Object.values(tests).some((t) => t.state === "running");
  /** Called with each fresh list. */
  const settle = useCallback((list: DastCredential[]) => {
    setTests((prev) => {
      let next = prev;
      for (const [id, t] of Object.entries(prev)) {
        if (t.state !== "running") continue;
        const c = list.find((x) => x.id === id);
        if (!c || signInTestDone(t.before, c)) next = { ...next, [id]: { state: "done" } };
        else if (Date.now() - t.since > TEST_POLL_MAX_MS) next = { ...next, [id]: { state: "slow" } };
      }
      return next;
    });
  }, []);
  return { tests, running, start, settle };
}

// ---- Coverage ----

export function useDastEndpoints(r: TargetRef) {
  return useCursorList<DastCoverage>(qk.dastPart(r.orgId, r.projectId, r.targetId, "endpoints"), `${at(r)}/endpoints`, { limit: 100 });
}

// ---- Schedules ----

const schedulesKey = (r: TargetRef) => qk.dastPart(r.orgId, r.projectId, r.targetId, "schedules");

export function useDastSchedules(r: TargetRef) {
  return useQuery({
    queryKey: schedulesKey(r),
    queryFn: ({ signal }) => api<ItemList<DastSchedule>>(`${at(r)}/schedules`, { signal }),
    select: (d) => d.items,
  });
}

/** POST a new one, or PUT the whole schedule. */
export function useSaveDastSchedule(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string | null; body: DastScheduleBody }) =>
      id ? api<DastSchedule>(`${at(r)}/schedules/${e(id)}`, { method: "PUT", body }) : api<DastSchedule>(`${at(r)}/schedules`, { method: "POST", body }),
    meta: INLINE,
    onSuccess: () => qc.invalidateQueries({ queryKey: schedulesKey(r) }),
  });
}

export function useDeleteDastSchedule(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<void>(`${at(r)}/schedules/${e(id)}`, { method: "DELETE" }),
    meta: INLINE,
    onSuccess: () => qc.invalidateQueries({ queryKey: schedulesKey(r) }),
  });
}

// ---- Scenarios ----

const scenariosKey = (r: TargetRef) => qk.dastPart(r.orgId, r.projectId, r.targetId, "scenarios");

export function useDastScenarios(r: TargetRef) {
  return useQuery({
    queryKey: scenariosKey(r),
    queryFn: ({ signal }) => api<ItemList<DastScenarioSummary>>(`${at(r)}/scenarios`, { signal }),
    select: (d) => d.items,
  });
}

export function useDastScenario(r: TargetRef, id: string | undefined) {
  return useQuery({
    queryKey: qk.dastScenario(r.orgId, r.projectId, r.targetId, id ?? ""),
    queryFn: ({ signal }) => api<DastScenario>(`${at(r)}/scenarios/${e(id ?? "")}`, { signal }),
    enabled: !!id,
  });
}

export function useDastScenarioVersions(r: TargetRef, id: string) {
  return useCursorList<Page<DastScenarioVersion>>(qk.dastScenarioVersions(r.orgId, r.projectId, r.targetId, id), `${at(r)}/scenarios/${e(id)}/versions`, { limit: 50 });
}

function afterScenario(qc: QueryClient, r: TargetRef, s: DastScenario) {
  qc.setQueryData(qk.dastScenario(r.orgId, r.projectId, r.targetId, s.id), s);
  return Promise.all([
    qc.invalidateQueries({ queryKey: scenariosKey(r), exact: true }),
    qc.invalidateQueries({ queryKey: qk.dastScenarioVersions(r.orgId, r.projectId, r.targetId, s.id) }),
  ]);
}

export function useCreateDastScenario(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateDastScenarioBody) => api<DastScenario>(`${at(r)}/scenarios`, { method: "POST", body }),
    meta: INLINE,
    onSuccess: (s) => afterScenario(qc, r, s),
  });
}

export function useUpdateDastScenario(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: UpdateDastScenarioBody }) => api<DastScenario>(`${at(r)}/scenarios/${e(id)}`, { method: "PATCH", body }),
    meta: INLINE,
    onSuccess: (s) => afterScenario(qc, r, s),
  });
}

/** With the version that was read, so nobody approves text they haven't seen. */
export function useApproveDastScenario(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, version }: { id: string; version: number }) => api<DastScenario>(`${at(r)}/scenarios/${e(id)}/approve`, { method: "POST", body: { version } }),
    meta: INLINE,
    onSuccess: (s) => afterScenario(qc, r, s),
  });
}

export function useDeleteDastScenario(r: TargetRef) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<void>(`${at(r)}/scenarios/${e(id)}`, { method: "DELETE" }),
    meta: INLINE,
    onSuccess: (_d, id) => {
      qc.removeQueries({ queryKey: qk.dastScenario(r.orgId, r.projectId, r.targetId, id) });
      return qc.invalidateQueries({ queryKey: scenariosKey(r), exact: true });
    },
  });
}

export function useDraftDastScenarios(r: TargetRef) {
  return useMutation({
    mutationFn: (body: DastScenarioDraftsBody) => api<DastScenarioDrafts>(`${at(r)}/scenarios/drafts`, { method: "POST", body }),
    meta: INLINE,
  });
}

export type ScenarioCheck =
  | { status: "idle" }
  | { status: "checking"; body: string; result?: DastScenarioValidation }
  | { status: "done"; body: string; result: DastScenarioValidation }
  | { status: "error"; body: string; error: unknown };

/** The live check of the scenario editor, like useRuleCheck: a moment after typing stops and
 *  before a save; an older answer never replaces a newer one; not cached anywhere. */
export function useScenarioCheck(r: TargetRef, body: string, enabled: boolean) {
  const [check, setCheck] = useState<ScenarioCheck>({ status: "idle" });
  const ctrl = useRef<AbortController | null>(null);
  const last = useRef<ScenarioCheck>(check);
  last.current = check;
  const path = `${at(r)}/scenarios/validate`;

  const run = useCallback(
    async (text: string): Promise<DastScenarioValidation | null> => {
      ctrl.current?.abort();
      const c = new AbortController();
      ctrl.current = c;
      setCheck((prev) => ({ status: "checking", body: text, result: prev.status === "done" ? prev.result : undefined }));
      try {
        const result = await api<DastScenarioValidation>(path, { method: "POST", body: { body: text }, signal: c.signal });
        if (c.signal.aborted) return null;
        setCheck({ status: "done", body: text, result });
        return result;
      } catch (error) {
        if (c.signal.aborted) return null;
        const problems = ruleProblems(error);
        if (problems.length) {
          const result: DastScenarioValidation = { ok: false, key: null, title: null, severity: null, actors: [], methods: [], body: null, problems };
          setCheck({ status: "done", body: text, result });
          return result;
        }
        setCheck({ status: "error", body: text, error });
        return null;
      }
    },
    [path],
  );

  useEffect(() => {
    if (!enabled) return;
    if (!body.trim() || utf8Length(body) > RULE_BODY_MAX_BYTES) {
      ctrl.current?.abort();
      setCheck({ status: "idle" });
      return;
    }
    const cur = last.current;
    if (cur.status !== "idle" && cur.body === body) return;
    const t = setTimeout(() => void run(body), CHECK_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [body, enabled, run]);

  useEffect(() => () => ctrl.current?.abort(), []);

  return { check, checkNow: run };
}
