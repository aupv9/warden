import { useMemo, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import {
  useApproveDastScenario,
  useCreateDastScenario,
  useDastScenario,
  useDastScenarios,
  useDastScenarioVersions,
  useDeleteDastScenario,
  useDraftDastScenarios,
  useScenarioCheck,
  useUpdateDastScenario,
} from "../api/hooks/dast";
import type { ScenarioCheck } from "../api/hooks/dast";
import { isApiError } from "../api/client";
import { errorMessage, isNotFound, ruleProblems } from "../api/errors";
import { flattenPages } from "../api/paging";
import type { DastScenario, DastScenarioDrafts, DastScenarioSummary, RuleProblem } from "../api/types";
import { DotMark, Pill, SeverityMark } from "../components/Badges";
import { Button, ButtonLink } from "../components/Button";
import { Card } from "../components/Card";
import { MethodTags, ScenarioResultMark, TargetText } from "../components/Dast";
import { Dialog } from "../components/Dialog";
import { Select, TextField } from "../components/Field";
import { AlertIcon, BackIcon, CheckIcon, LockIcon, PlusIcon, RefreshIcon, TrashIcon } from "../components/Icons";
import { ActionError, Banner, EmptyState, ErrorState, ForbiddenState, NotFoundState, SkeletonBlock, SkeletonRows } from "../components/States";
import { useOrgCtx } from "../layout/OrgLayout";
import { changesData, dastTargetHref, SCENARIO_KEY_PREFIX, SCENARIO_TEMPLATE, scenarioResult, sortMethods } from "../lib/dast";
import { formatDateTime, relativeTime, userName } from "../lib/format";
import { diffStats, lineDiff, RULE_BODY_MAX_BYTES, utf8Length } from "../lib/scanRules";
import { showToast } from "../lib/toast";
import { visibleText } from "../lib/visibleText";
import { useTargetCtx } from "./DynamicTarget";
import { CodeView, DiffView, RuleBodyField } from "./ScanRule";

// v0.9: business scenarios of a target (DESIGN.md "Scenarios"): the list, drafts, and the editor,
// which is the Scan rules editor with the scenario check. A version runs only after someone other
// than its author approved it, so the approval shows what it may change before the button.

export function TargetScenarios() {
  const { orgId } = useOrgCtx();
  const { target: t, at, canManageScenarios: manage } = useTargetCtx();
  const list = useDastScenarios(at);
  const [drafting, setDrafting] = useState(false);
  const base = dastTargetHref(orgId, at.projectId, t.id, "scenarios");
  const actions = manage ? (
    <>
      <Button onClick={() => setDrafting(true)}>Draft from the API…</Button>
      <ButtonLink to={`${base}/new`} variant="primary">
        <PlusIcon /> New scenario
      </ButtonLink>
    </>
  ) : undefined;
  const items = list.data ?? [];
  return (
    <div className="stack target-tab" style={{ gap: 16 }}>
      <p className="comp-intro muted">
        Rules of your business that no scanner can guess, such as “a customer can't read another customer's order”. Actors do the steps, then the
        assertions say what must hold.
      </p>
      {t.environment === "production" && (
        <Banner tone="info" title="Scenarios never run on production.">
          They change business data. Write them here if you like, and run them on a staging target.
        </Banner>
      )}
      <Card title="Scenarios" titleId="scen-h" flush actions={items.length > 0 ? actions : undefined}>
        {list.isPending ? (
          <SkeletonRows label="scenarios" rows={4} />
        ) : list.isError ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} what="the scenarios" />
        ) : items.length === 0 ? (
          <EmptyState title="No scenarios yet" action={actions ? <div className="row">{actions}</div> : undefined}>
            {manage ? "Write one, or let Warden draft access checks from the API description and two actors." : "Security leads and project owners can write them."}
          </EmptyState>
        ) : (
          <ul className="hook-list">
            {items.map((s) => (
              <ScenarioRow key={s.id} scenario={s} href={`${base}/${encodeURIComponent(s.id)}`} />
            ))}
          </ul>
        )}
      </Card>
      {!manage && items.length > 0 && <p className="small muted">Security leads and project owners can change scenarios.</p>}
      <Dialog open={drafting} onClose={() => setDrafting(false)} title="Draft access checks" className="dialog dialog-wide">
        {drafting && <DraftsDialog base={base} />}
      </Dialog>
    </div>
  );
}

function ScenarioRow({ scenario: s, href }: { scenario: DastScenarioSummary; href: string }) {
  return (
    <li className="hook-row">
      <div className="hook-main">
        <span className="hook-title">
          <Link to={href} className="row-link">
            {s.title}
          </Link>
          {!s.enabled && <Pill>Off</Pill>}
        </span>
        <span className="small muted hook-meta">
          <SeverityMark severity={s.severity} /> · <span className="mono">{s.rule_id}</span> · {s.actors.join(", ") || "anonymous"} · version {s.version}
        </span>
        <span className="row small">
          <MethodTags methods={s.methods} />
        </span>
      </div>
      <div className="scenario-state small">
        {s.approved ? <DotMark tone="success">Approved</DotMark> : <DotMark tone="warn">Needs approval</DotMark>}
        {s.last_result ? (
          <span className="stack" style={{ gap: 2 }}>
            <ScenarioResultMark result={s.last_result} />
            <span className="muted">
              {s.last_result === "inconclusive" ? "didn't prove anything, " : ""}
              {s.last_run_at ? relativeTime(s.last_run_at) : ""}
            </span>
          </span>
        ) : (
          <span className="muted">Never run</span>
        )}
      </div>
    </li>
  );
}

// ---- Drafts ----

function DraftsDialog({ base }: { base: string }) {
  const { orgId } = useOrgCtx();
  const { target: t, at } = useTargetCtx();
  const navigate = useNavigate();
  const draft = useDraftDastScenarios(at);
  const [kind, setKind] = useState<"bola" | "bfla">("bola");
  const [owner, setOwner] = useState(t.actors[0] ?? "");
  const [other, setOther] = useState(t.actors[1] ?? "");
  const missing = !t.api_spec ? (
    <>
      Drafts come from the API description. <Link to={dastTargetHref(orgId, at.projectId, t.id, "scope")}>Add one</Link>
    </>
  ) : t.actors.length < 2 ? (
    <>
      Drafts compare two signed-in users. <Link to={dastTargetHref(orgId, at.projectId, t.id, "credentials")}>Add a second credential</Link>
    </>
  ) : null;
  if (missing) return <p className="notice">{missing}</p>;
  const same = owner === other;
  const actors = t.actors.map((a) => ({ value: a, label: a }));
  return (
    <form
      className="form-grid"
      onSubmit={(e) => {
        e.preventDefault();
        if (!same) draft.mutate({ kind, owner, other });
      }}
    >
      <fieldset>
        <legend>What to check</legend>
        <div className="choices">
          <label className="choice-card">
            <input type="radio" name="draft-kind" checked={kind === "bola"} onChange={() => setKind("bola")} />
            <span>
              <strong>Someone else's objects (BOLA)</strong>
              <span className="desc">What one user made, another one must not read.</span>
            </span>
          </label>
          <label className="choice-card">
            <input type="radio" name="draft-kind" checked={kind === "bfla"} onChange={() => setKind("bfla")} />
            <span>
              <strong>Someone else's functions (BFLA)</strong>
              <span className="desc">Operations a user must not be able to use.</span>
            </span>
          </label>
        </div>
      </fieldset>
      <div className="form-row">
        <Select label={kind === "bola" ? "Who makes the object" : "Who may use it"} value={owner} onChange={(e) => setOwner(e.target.value)} options={actors} />
        <Select label="Who must not" value={other} onChange={(e) => setOther(e.target.value)} options={actors} error={same ? "Choose two different actors." : undefined} />
      </div>
      <ActionError error={draft.error} />
      <div className="dialog-actions">
        <Button type="submit" variant="primary" busy={draft.isPending} disabled={same}>
          Make drafts
        </Button>
      </div>
      {draft.data && <DraftList drafts={draft.data} onOpen={(body) => void navigate(`${base}/new`, { state: { draft: body } })} />}
    </form>
  );
}

function DraftList({ drafts, onOpen }: { drafts: DastScenarioDrafts; onOpen: (body: string) => void }) {
  return (
    <div className="stack" style={{ gap: 10 }} role="status">
      <strong>{drafts.items.length === 1 ? "1 draft" : `${drafts.items.length} drafts`}</strong>
      {drafts.items.length > 0 && (
        <>
          <p className="small muted">Nothing is stored yet. Open one, check the paths and values, then save it.</p>
          <ul className="hook-list draft-list">
            {drafts.items.map((d) => (
              <li key={d.key} className="hook-row">
                <span className="hook-main">
                  <TargetText>{d.title}</TargetText>
                  <span className="mono small muted">
                    <TargetText>{d.key}</TargetText>
                  </span>
                </span>
                <Button size="sm" onClick={() => onOpen(d.body)}>
                  Open in the editor
                </Button>
              </li>
            ))}
          </ul>
        </>
      )}
      {drafts.skipped.length > 0 && (
        <details>
          <summary>
            {drafts.skipped.length} operation{drafts.skipped.length === 1 ? "" : "s"} skipped
          </summary>
          <ul className="plain-list small">
            {drafts.skipped.map((x, i) => (
              <li key={i}>
                <span className="mono">
                  <TargetText>{`${x.method} ${x.path}`}</TargetText>
                </span>
                : <TargetText>{x.reason}</TargetText>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

// ---- One scenario ----

export function TargetScenario() {
  const { orgId } = useOrgCtx();
  const { target: t, at, canManageScenarios: manage } = useTargetCtx();
  const { scenarioId } = useParams();
  const { state } = useLocation();
  const isNew = scenarioId === undefined;
  const scenario = useDastScenario(at, scenarioId);
  const base = dastTargetHref(orgId, at.projectId, t.id, "scenarios");
  const back = (
    <Link to={base} className="back-link">
      <BackIcon size={14} /> Scenarios
    </Link>
  );
  if (isNew) {
    if (!manage) return <ForbiddenState backTo={base} />;
    const draft = (state as { draft?: unknown } | null)?.draft;
    return (
      <div className="stack target-tab" style={{ gap: 16 }}>
        {back}
        <ScenarioEditor scenario={null} initial={typeof draft === "string" ? draft : SCENARIO_TEMPLATE} base={base} />
      </div>
    );
  }
  if (scenario.isPending) return <SkeletonBlock label="scenario" lines={8} />;
  if (scenario.isError)
    return isNotFound(scenario.error) ? (
      <NotFoundState backTo={base} backLabel="Back to scenarios" />
    ) : (
      <ErrorState error={scenario.error} onRetry={() => void scenario.refetch()} what="this scenario" />
    );
  const s = scenario.data;
  return (
    <div className="stack target-tab" style={{ gap: 16 }}>
      {back}
      <div className="stack" style={{ gap: 4 }}>
        <h3 className="scenario-title">{s.title}</h3>
        <p className="rule-meta small">
          <SeverityMark severity={s.severity} /> · <span className="mono">{s.rule_id}</span> · version {s.version} by {userName(s.version_created_by)},{" "}
          {relativeTime(s.updated_at)}
        </p>
      </div>
      <ScenarioApproval key={`a${s.version}`} scenario={s} />
      {s.last_result && (
        <Card title="Last result" titleId="last-h" actions={<ScenarioResultMark result={s.last_result} />}>
          <p>
            {scenarioResult(s.last_result).text} <span className="muted">Run {s.last_run_at ? formatDateTime(s.last_run_at) : "at an unknown time"}; the scan has the details.</span>
          </p>
        </Card>
      )}
      {manage ? (
        <ScenarioEditor key={`${s.id}:${s.version}`} scenario={s} initial={s.body} base={base} onReload={() => scenario.refetch()} />
      ) : (
        <Card title="Scenario" titleId="body-h">
          <div className="stack" style={{ gap: 12 }}>
            <CodeView text={visibleText(s.body, { multiline: true, max: RULE_BODY_MAX_BYTES })} label={`${s.title}, as Warden stores it`} />
            <p className="note">
              <LockIcon size={14} />
              <span>Security leads and project owners can change scenarios.</span>
            </p>
          </div>
        </Card>
      )}
      <ScenarioVersions scenario={s} />
      {manage && <DeleteScenario scenario={s} base={base} />}
    </div>
  );
}

export function ScenarioApproval({ scenario: s }: { scenario: DastScenario }) {
  const { me } = useOrgCtx();
  const { at } = useTargetCtx();
  const approve = useApproveDastScenario(at);
  const changing = sortMethods(s.methods.filter(changesData));
  if (s.approved)
    return (
      <Card title="Approval" titleId="sa-h" actions={<DotMark tone="success">Approved</DotMark>}>
        <p>
          Version {s.version} runs in scenario scans. {s.approved_by && `Approved by ${userName(s.approved_by)}, ${formatDateTime(s.approved_at)}.`} Any
          change to it needs a new approval.
        </p>
      </Card>
    );
  return (
    <Card title="Approval" titleId="sa-h" actions={<DotMark tone="warn">Needs approval</DotMark>}>
      <div className="stack" style={{ gap: 12 }}>
        <p>Version {s.version} doesn't run until a security lead other than its author approved it. Read the steps below first.</p>
        <dl className="kv kv-wide">
          <dt>Acts as</dt>
          <dd>{s.actors.join(", ") || "Nobody signed in"}</dd>
          <dt>Sends</dt>
          <dd>
            <MethodTags methods={s.methods} />
          </dd>
        </dl>
        {changing.length > 0 && (
          <Banner tone="warning" title="It changes data on the target.">
            It sends {changing.join(", ")}.{changing.includes("DELETE") && " DELETE removes data; check that it only removes what the scenario made."}
          </Banner>
        )}
        <ActionError error={approve.error} overrides={{ VERSION_CONFLICT: "The scenario has a newer version than the one shown. Reload the page and read that one." }} />
        {s.can_approve ? (
          <div>
            <Button
              variant="primary"
              busy={approve.isPending}
              onClick={() => approve.mutate({ id: s.id, version: s.version }, { onSuccess: () => showToast({ tone: "success", message: `“${s.title}” version ${s.version} approved.` }) })}
            >
              Approve version {s.version}
            </Button>
          </div>
        ) : (
          <p className="notice">{s.version_created_by.id === me.id ? "You wrote this version, so someone else has to approve it." : "Waiting for a security lead to approve it."}</p>
        )}
      </div>
    </Card>
  );
}

function ScenarioEditor({ scenario: s, initial, base, onReload }: { scenario: DastScenario | null; initial: string; base: string; onReload?: () => Promise<unknown> }) {
  const { at } = useTargetCtx();
  const navigate = useNavigate();
  const [body, setBody] = useState(initial);
  const [enabled, setEnabled] = useState(s?.enabled ?? true);
  const [error, setError] = useState<string>();
  const [conflict, setConflict] = useState(false);
  const [saved, setSaved] = useState<{ body: string; problems: RuleProblem[] } | null>(null);
  const [checking, setChecking] = useState(false);
  const create = useCreateDastScenario(at);
  const update = useUpdateDastScenario(at);
  const mutation = s ? update : create;
  const { check, checkNow } = useScenarioCheck(at, body, true);
  const ref = useRef<HTMLTextAreaElement>(null);
  const understood = check.status === "done" && check.body === body ? check.result : null;
  // Problems of the last save win while the text is unchanged; else the check's.
  const problems = saved && saved.body === body ? saved.problems : (understood?.problems ?? []);
  const bodyChanged = s === null || body !== s.body;
  const dirty = bodyChanged || enabled !== s?.enabled;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (conflict || !dirty) return;
    const problem = !body.trim() ? "Write the scenario." : utf8Length(body) > RULE_BODY_MAX_BYTES ? "Use at most 64 KiB." : undefined;
    setError(problem);
    if (problem) return ref.current?.focus();
    if (bodyChanged) {
      setChecking(true);
      const r = await checkNow(body);
      setChecking(false);
      if (r && !r.ok) return ref.current?.focus();
    }
    const onError = (err: unknown) => {
      if (isApiError(err, "VERSION_CONFLICT")) setConflict(true);
      const p = ruleProblems(err);
      if (p.length > 0) {
        setSaved({ body, problems: p });
        ref.current?.focus();
      }
    };
    if (s)
      update.mutate(
        { id: s.id, body: { version: s.version, ...(bodyChanged ? { body } : {}), ...(enabled !== s.enabled ? { enabled } : {}) } },
        {
          onSuccess: (r) => showToast({ tone: "success", message: r.version !== s.version ? `Saved as version ${r.version}. It runs once someone else approved it.` : `“${r.title}” saved.` }),
          onError,
        },
      );
    else
      create.mutate(
        { body, enabled },
        {
          onSuccess: (r) => {
            showToast({ tone: "success", message: `“${r.title}” added. It runs once someone else approved it.` });
            void navigate(`${base}/${encodeURIComponent(r.id)}`, { replace: true });
          },
          onError,
        },
      );
  };

  return (
    <form className="stack rule-form" onSubmit={(e) => void submit(e)} noValidate>
      {conflict && (
        <div className="banner banner-warning" role="alert">
          <RefreshIcon />
          <div className="stack" style={{ gap: 10 }}>
            <span>
              <strong>Someone changed this scenario while you had it open.</strong> Your change wasn't saved. Copy your text, then reload to see the latest version.
            </span>
            <div>
              <Button variant="primary" onClick={() => void onReload?.()}>
                Reload scenario
              </Button>
            </div>
          </div>
        </div>
      )}
      <Card title={s ? "Scenario" : "New scenario"} titleId="body-h">
        <div className="scenario-editor">
          <div className="form-grid">
            <RuleBodyField
              label="Scenario (YAML)"
              hint={s ? `The key stays ${s.key}: issues and past scans refer to it.` : "The key becomes part of the issue's rule and can't change later."}
              problemsLabel="Problems in the scenario"
              value={body}
              onChange={setBody}
              problems={problems}
              error={error}
              textareaRef={ref}
            />
            <CheckLine check={check} body={body} problems={problems} />
            {understood?.ok && understood.body !== null && (
              <details className="rule-canonical">
                <summary>Warden will store</summary>
                <p className="small muted">Warden stores and runs the scenario as it understood it: comments and formatting aren't kept.</p>
                <CodeView text={understood.body} label="The scenario as Warden will store it" />
              </details>
            )}
          </div>
          <Understood check={check} body={body} />
        </div>
      </Card>
      <ActionError
        error={conflict || (saved && saved.body === body) ? null : mutation.error}
        overrides={{ CONFLICT: "This target already has a scenario with this key, or the most scenarios Warden allows (200)." }}
      />
      <div className="rule-actions">
        <label className="switch rule-enabled">
          <input type="checkbox" role="switch" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          <span className="switch-track" aria-hidden="true" />
          <span className="switch-label">Run it in scenario scans</span>
        </label>
        <span className="grow" />
        {s && dirty && (
          <Button
            disabled={mutation.isPending}
            onClick={() => {
              setBody(s.body);
              setEnabled(s.enabled);
            }}
          >
            Discard changes
          </Button>
        )}
        <Button type="submit" variant="primary" busy={mutation.isPending || checking} disabled={!dirty || conflict}>
          {!s ? "Add scenario" : bodyChanged && s.approved ? "Save and void its approval" : "Save scenario"}
        </Button>
      </div>
    </form>
  );
}

function CheckLine({ check, body, problems }: { check: ScenarioCheck; body: string; problems: RuleProblem[] }) {
  if (!body.trim() || utf8Length(body) > RULE_BODY_MAX_BYTES) return null;
  const fresh = check.status !== "idle" && check.status !== "checking" && check.body === body;
  return (
    <p className="small rule-check" role="status" aria-live="polite">
      {!fresh ? (
        <span className="muted">Checking…</span>
      ) : check.status === "error" ? (
        <span className="warn-text">Couldn't check the scenario: {errorMessage(check.error)} Warden checks it again when you save.</span>
      ) : problems.length === 0 ? (
        <span className="ok-text">
          <CheckIcon size={14} /> Warden understands this scenario. That doesn't mean it proves what you want; run it to see.
        </span>
      ) : (
        <span className="danger-text">
          <AlertIcon size={14} /> {problems.length === 1 ? "1 problem" : `${problems.length} problems`}. The scenario can't be saved until {problems.length === 1 ? "it's" : "they're"} fixed.
        </span>
      )}
    </p>
  );
}

/** What the server read out of the text, beside it. While typing, the last answer stays. */
function Understood({ check, body }: { check: ScenarioCheck; body: string }) {
  const { target: t } = useTargetCtx();
  const r = check.status === "done" ? check.result : check.status === "checking" ? check.result : undefined;
  const stale = check.status !== "done" || check.body !== body;
  const unknown = r?.actors.filter((a) => a !== "anonymous" && !t.actors.includes(a)) ?? [];
  return (
    <aside className={stale ? "understood is-stale" : "understood"} aria-label="What Warden understood">
      <h3>What Warden understood</h3>
      {!r?.ok ? (
        <p className="small muted">{r ? "Fix the problems to see it." : "Checking…"}</p>
      ) : (
        <dl className="kv">
          <dt>Key</dt>
          <dd className="mono">
            {SCENARIO_KEY_PREFIX}
            {r.key}
          </dd>
          <dt>Title</dt>
          <dd>{r.title}</dd>
          <dt>Severity</dt>
          <dd>{r.severity && <SeverityMark severity={r.severity} />}</dd>
          <dt>Actors</dt>
          <dd>
            {r.actors.join(", ") || "Nobody signed in"}
            {unknown.length > 0 && <div className="warn-text small">No credential for {unknown.join(", ")} yet.</div>}
          </dd>
          <dt>Sends</dt>
          <dd>
            <MethodTags methods={r.methods} />
            {r.methods.some(changesData) && <div className="small muted">Changes data on the target.</div>}
          </dd>
        </dl>
      )}
    </aside>
  );
}

function ScenarioVersions({ scenario: s }: { scenario: DastScenario }) {
  const { at } = useTargetCtx();
  const versions = useDastScenarioVersions(at, s.id);
  const items = flattenPages(versions.data?.pages);
  const [from, setFrom] = useState<number | null>(null);
  const [to, setTo] = useState<number | null>(null);
  const toV = items.find((v) => v.version === to) ?? items[0];
  const fromV = items.find((v) => v.version === from) ?? items[1] ?? items[0];
  const diff = useMemo(() => (fromV && toV ? lineDiff(fromV.body, toV.body) : []), [fromV, toV]);
  const stats = diffStats(diff);
  if (versions.isPending) return <SkeletonBlock label="versions" lines={3} />;
  if (versions.isError) return <ErrorState error={versions.error} onRetry={() => void versions.refetch()} what="the versions" />;
  const options = items.map((v) => ({ value: String(v.version), label: `Version ${v.version} · ${formatDateTime(v.created_at)}` }));
  return (
    <Card title="Versions" titleId="sv-h" flush>
      <ol className="rule-versions" aria-labelledby="sv-h">
        {items.map((v) => (
          <li key={v.version} className="rule-version">
            <div className="rule-version-head">
              <strong>Version {v.version}</strong>
              {v.version === s.version && <Pill tone="success">Current</Pill>}
              <span className="muted small">
                {userName(v.created_by)} · {relativeTime(v.created_at)}
              </span>
            </div>
            <span className="small muted">
              {v.approved_by ? `Approved by ${userName(v.approved_by)}, ${formatDateTime(v.approved_at)}` : "Not approved"} · <span className="mono">{v.sha256.slice(0, 12)}</span>
            </span>
          </li>
        ))}
      </ol>
      {versions.hasNextPage && (
        <div className="list-more">
          <Button size="sm" busy={versions.isFetchingNextPage} onClick={() => void versions.fetchNextPage()}>
            Load older versions
          </Button>
        </div>
      )}
      {items.length > 1 && fromV && toV && (
        <div className="stack version-compare" style={{ gap: 12 }}>
          <div className="row rule-compare-pick">
            <Select label="From" value={String(fromV.version)} onChange={(e) => setFrom(Number(e.target.value))} options={options} />
            <Select label="To" value={String(toV.version)} onChange={(e) => setTo(Number(e.target.value))} options={options} />
          </div>
          <p className="small" role="status">
            {fromV.version === toV.version
              ? "The same version on both sides."
              : `${stats.added} line${stats.added === 1 ? "" : "s"} added, ${stats.removed} removed from version ${fromV.version} to version ${toV.version}.`}
          </p>
          {stats.added + stats.removed > 0 && <DiffView diff={diff} label={`Changes from version ${fromV.version} to version ${toV.version}`} />}
        </div>
      )}
    </Card>
  );
}

function DeleteScenario({ scenario: s, base }: { scenario: DastScenario; base: string }) {
  const { at } = useTargetCtx();
  const navigate = useNavigate();
  const del = useDeleteDastScenario(at);
  const [asking, setAsking] = useState(false);
  const [typed, setTyped] = useState("");
  const ok = typed.trim() === s.key;
  return (
    <Card title="Delete this scenario" titleId="sd-h" className="danger-zone">
      <div className="stack" style={{ gap: 10 }}>
        <p className="small text-2">Scans stop running it. Its issues stay open until someone closes them. To stop it for a while, turn it off instead.</p>
        <div>
          <Button variant="danger" onClick={() => setAsking(true)}>
            <TrashIcon /> Delete scenario…
          </Button>
        </div>
      </div>
      <Dialog open={asking} onClose={() => setAsking(false)} title={`Delete “${s.title}”?`}>
        {asking && (
          <form
            className="form-grid"
            onSubmit={(e) => {
              e.preventDefault();
              if (!ok) return;
              del.mutate(s.id, {
                onSuccess: () => {
                  showToast({ tone: "success", message: `“${s.title}” deleted. Its issues stay open.` });
                  void navigate(base);
                },
              });
            }}
          >
            <TextField
              label={
                <>
                  Type <span className="mono">{s.key}</span> to confirm
                </>
              }
              className="mono"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              data-autofocus
            />
            <ActionError error={del.error} />
            <div className="dialog-actions">
              <Button onClick={() => setAsking(false)} disabled={del.isPending}>
                Cancel
              </Button>
              <Button type="submit" variant="danger" busy={del.isPending} disabled={!ok}>
                Delete scenario
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </Card>
  );
}
