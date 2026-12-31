import { Suspense, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, NavLink, Outlet, useNavigate, useOutletContext, useParams } from "react-router";
import { useDastOrg, useDastScenarios, useDastTarget, useDastTargetApprovals, useDastTargetVersions, useRequestDastApproval, useStartDastScan, useUpdateDastTarget, useVerifyDastTarget } from "../api/hooks/dast";
import type { TargetRef } from "../api/hooks/dast";
import { useScans } from "../api/hooks/scans";
import { isApiError } from "../api/client";
import { fieldErrors, isNotFound } from "../api/errors";
import { flattenPages } from "../api/paging";
import { DAST_ENVIRONMENTS, DAST_PROFILES } from "../api/types";
import type { DastApproval, DastEnvironment, DastOrg, DastProfile, DastTarget, DastWindow } from "../api/types";
import { DotMark, Pill, ScanStatusMark } from "../components/Badges";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { CopyButton } from "../components/CopyButton";
import { Actors, CopyLine, DastStateBanner, EnvironmentTag, TargetText, WindowFields } from "../components/Dast";
import { Dialog } from "../components/Dialog";
import { focusFirstInvalid, Select, TextArea, TextField } from "../components/Field";
import { AlertIcon, BackIcon, CheckIcon, LockIcon } from "../components/Icons";
import { Segmented } from "../components/PageHeader";
import { ActionError, Banner, ErrorState, NotFoundState, RouteFallback, SkeletonBlock } from "../components/States";
import { useOrgCtx } from "../layout/OrgLayout";
import {
  active,
  APPROVAL_DAYS_MAX,
  browserTimezone,
  dastOrgHref,
  dastTargetHref,
  dastTargetsHref,
  ENVIRONMENT_LABELS,
  ENVIRONMENT_TEXT,
  NOTE_MAX,
  PROFILE_LABELS,
  PROFILE_TEXT,
  profileBlock,
  scanHref,
  validateApprovalForm,
  VERIFY_ERROR_TEXT,
  windowOpen,
  windowText,
} from "../lib/dast";
import { formatDate, formatDateTime, relativeTime, userName } from "../lib/format";
import { can } from "../lib/permissions";
import { showToast } from "../lib/toast";
import { usePageTitle } from "../lib/usePageTitle";
import { Decision } from "./DynamicScans";
import { useProjectCtx } from "./projectCtx";

// v0.9: one dynamic target (DESIGN.md "Target page"): the frame with its tabs, and Overview.

export interface TargetCtx {
  target: DastTarget;
  at: TargetRef;
  dast: DastOrg | undefined;
  /** manage_dast_targets, on a project and a target that aren't archived. */
  manage: boolean;
  canManageScenarios: boolean;
  /** Who saves a schedule starts its scans: that takes run_dast too. Deleting one doesn't. */
  canSchedule: boolean;
}
export const useTargetCtx = () => useOutletContext<TargetCtx>();

const TABS = [
  ["", "Overview"],
  ["scope", "Scope & limits"],
  ["credentials", "Credentials"],
  ["scenarios", "Scenarios"],
  ["coverage", "Coverage"],
  ["schedules", "Schedules"],
] as const;

export function DynamicTargetLayout() {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  const { targetId = "" } = useParams();
  const at: TargetRef = { orgId, projectId: project.id, targetId };
  const target = useDastTarget(at);
  const dast = useDastOrg(orgId);
  usePageTitle(target.data ? `${target.data.name} · ${project.name}` : "Dynamic target");
  const back = (
    <Link to={dastTargetsHref(orgId, project.id)} className="back-link">
      <BackIcon size={14} /> Dynamic targets
    </Link>
  );

  if (target.isPending)
    return (
      <div className="page-body target-page">
        {back}
        <SkeletonBlock label="dynamic target" lines={6} />
      </div>
    );
  if (target.isError)
    return (
      <div className="page-body target-page">
        {isNotFound(target.error) ? (
          <NotFoundState backTo={dastTargetsHref(orgId, project.id)} backLabel="Back to dynamic targets" />
        ) : (
          <ErrorState error={target.error} onRetry={() => void target.refetch()} what="this target" />
        )}
      </div>
    );

  const t = target.data;
  const open = !project.archived_at && !t.archived;
  const ctx: TargetCtx = {
    target: t,
    at,
    dast: dast.data,
    manage: can("manage_dast_targets", org.role, project.my_role) && open,
    canManageScenarios: can("manage_dast_scenarios", org.role, project.my_role) && open,
    canSchedule: can("manage_dast_targets", org.role, project.my_role) && can("run_dast", org.role, project.my_role) && open,
  };
  return (
    <div className="page-body target-page">
      {back}
      <header className="target-head">
        <div className="row">
          <h2>{t.name}</h2>
          <EnvironmentTag environment={t.environment} />
          {t.archived && <Pill>Archived</Pill>}
        </div>
        <div className="row target-url">
          <span className="mono">
            <TargetText>{t.base_url}</TargetText>
          </span>
          <CopyButton text={t.base_url} />
          <span className="muted small">
            key <span className="mono">{t.key}</span> · version {t.version}
          </span>
        </div>
      </header>
      <DastStateBanner org={dast.data} />
      <Segmented label="Target pages">
        {TABS.map(([tab, label]) => (
          <NavLink key={tab} to={dastTargetHref(orgId, project.id, t.id, tab)} end={tab === ""}>
            {label}
          </NavLink>
        ))}
      </Segmented>
      <Suspense fallback={<RouteFallback />}>
        <Outlet context={ctx} />
      </Suspense>
    </div>
  );
}

// ---- Overview ----

export function TargetOverview() {
  const { target: t, at } = useTargetCtx();
  const approvals = useDastTargetApprovals(at);
  const mine = approvals.data?.filter((a) => a.current && a.version === t.version) ?? [];
  // The one the target's state speaks of; else the newest, which says why there is none.
  const current = mine.find((a) => a.status === t.approval) ?? mine[0];
  return (
    <div className="target-overview">
      <div className="stack" style={{ gap: 16 }}>
        <RunCard window={mine.find((a) => a.status === "approved")?.window ?? null} />
        <RecentScans />
        <DetailsForm key={t.version} />
      </div>
      <div className="stack" style={{ gap: 16 }}>
        <OwnershipCard />
        <ApprovalCard current={current} loading={approvals.isPending} error={approvals.error} />
      </div>
    </div>
  );
}

function OwnershipCard() {
  const { target: t, at, manage } = useTargetCtx();
  const verify = useVerifyDastTarget(at);
  const v = t.verification;
  const check = () =>
    verify.mutate(undefined, {
      onSuccess: (r) => {
        if (r.verification.verified) showToast({ tone: "success", message: `Verified. ${r.name} can be scanned passively now.` });
      },
    });
  return (
    <Card title="Ownership" titleId="own-h" actions={v.verified ? <DotMark tone="success">Verified</DotMark> : <DotMark tone="warn">Not verified</DotMark>}>
      <div className="stack" style={{ gap: 12 }}>
        {v.verified ? (
          <p>
            By {v.method === "dns" ? "DNS record" : "file"}, {formatDate(v.verified_at)}. Warden checks again before every scan, so keep it published.
          </p>
        ) : (
          <p>Prove that you control this host. Until then no scan runs. Do one of these, then verify.</p>
        )}
        {v.error && (
          <Banner tone="warning" title={v.verified ? "The last check failed." : "Not verified."}>
            {VERIFY_ERROR_TEXT[v.error] ?? "The check failed."}
            {v.checked_at && <span> Checked {relativeTime(v.checked_at)}.</span>}
          </Banner>
        )}
        {v.verified ? (
          <details>
            <summary>What has to stay published</summary>
            <Instructions target={t} />
          </details>
        ) : (
          <Instructions target={t} />
        )}
        <ActionError error={verify.error} />
        {manage ? (
          <div className="row">
            <Button variant={v.verified ? "ghost" : "primary"} busy={verify.isPending} onClick={check}>
              {verify.isPending ? "Checking…" : v.verified ? "Check again" : "Verify now"}
            </Button>
            <span className="small muted">Up to 20 checks an hour.</span>
          </div>
        ) : (
          !v.verified && <p className="small muted">Project owners, security leads and org admins can verify it.</p>
        )}
      </div>
    </Card>
  );
}

function Instructions({ target: t }: { target: DastTarget }) {
  const v = t.verification;
  return (
    <div className="verify-ways">
      <section aria-labelledby="way-dns">
        <h3 id="way-dns">DNS: add a TXT record</h3>
        <CopyLine label="Name">
          <div className="cmd">
            <code className="cmd-text">{v.dns_name}</code>
            <CopyButton text={v.dns_name} label="Copy name" />
          </div>
        </CopyLine>
        <CopyLine label="Value">
          <div className="cmd">
            <code className="cmd-text">{v.dns_value}</code>
            <CopyButton text={v.dns_value} label="Copy value" />
          </div>
        </CopyLine>
      </section>
      <section aria-labelledby="way-file">
        <h3 id="way-file">Or a file: serve this text</h3>
        <CopyLine label="At">
          <div className="cmd">
            <code className="cmd-text">{v.http_url}</code>
            <CopyButton text={v.http_url} label="Copy address" />
          </div>
        </CopyLine>
        <CopyLine label="The whole body">
          <div className="cmd">
            <code className="cmd-text">{v.token}</code>
            <CopyButton text={v.token} label="Copy body" />
          </div>
        </CopyLine>
      </section>
    </div>
  );
}

function ApprovalCard({ current, loading, error }: { current: DastApproval | undefined; loading: boolean; error: unknown }) {
  const { target: t, manage } = useTargetCtx();
  const { orgId } = useOrgCtx();
  // The version the dialog shows is the one it asks for, whatever happens to the target meanwhile.
  const [asking, setAsking] = useState<DastTarget | null>(null);
  const mark = {
    none: <DotMark tone="neutral">Not requested</DotMark>,
    pending: <DotMark tone="accent">Pending</DotMark>,
    approved: <DotMark tone="success">Approved</DotMark>,
    expired: <DotMark tone="warn">Expired</DotMark>,
  }[t.approval];
  const canAsk = manage && t.verification.verified && t.approval !== "pending";
  const request = current && (current.status === "pending" || current.status === "approved") ? current : null;
  const closed = current?.status === "approved" && current.window && !windowOpen(current.window);
  return (
    <Card title="Approval for active scans" titleId="approval-h" actions={mark}>
      <div className="stack" style={{ gap: 12 }}>
        {loading ? (
          <SkeletonBlock label="the approval" lines={3} />
        ) : error ? (
          <ActionError error={error} always />
        ) : (
          <>
            <p>
              {t.approval === "approved"
                ? `Active scans of version ${t.version} may run until ${formatDate(t.approval_expires_at)}.`
                : t.approval === "pending"
                  ? `Version ${t.version} waits for a security lead. The person who asked can't approve it.`
                  : t.approval === "expired"
                    ? `The approval of version ${t.version} ended ${formatDate(t.approval_expires_at)}.`
                    : `No one approved version ${t.version}. Passive scans run without an approval.`}
            </p>
            {current && (
              <dl className="kv kv-wide">
                <dt>Asked by</dt>
                <dd>
                  {userName(current.requested_by)}, {relativeTime(current.created_at)}
                </dd>
                <dt>Reason</dt>
                <dd className="prose">{current.reason}</dd>
                <dt>Scan window</dt>
                <dd>
                  {current.window ? windowText(current.window) : "Any time"}
                  {current.window && current.status === "approved" && (
                    <>
                      {" "}
                      <Pill tone={closed ? "default" : "success"}>{closed ? "Closed now" : "Open now"}</Pill>
                    </>
                  )}
                </dd>
              </dl>
            )}
            {current && current.status !== "pending" && <Decision approval={current} />}
          </>
        )}
        {(canAsk || request) && (
          <div className="row">
          {canAsk && (
            <Button variant={t.approval === "approved" ? "ghost" : "primary"} onClick={() => setAsking(t)}>
              {t.approval === "approved" ? "Request again…" : "Request approval…"}
            </Button>
          )}
          {request && (
            <Link to={`${dastOrgHref(orgId)}?${new URLSearchParams({ tab: request.status, id: request.id })}`}>
              {request.status === "pending" ? "Open the request" : "Open or revoke it"}
            </Link>
          )}
          </div>
        )}
        {manage && !t.verification.verified && <p className="small muted">Verify the target first; then you can ask for an approval.</p>}
      </div>
      <Dialog
        open={asking !== null}
        onClose={() => setAsking(null)}
        title={asking ? `Request approval of version ${asking.version}` : ""}
        description="A security lead other than you reads the whole scope and decides. Changing the scope, or whom the scans sign in as, needs a new approval."
      >
        {asking && <ApprovalForm target={asking} onDone={() => setAsking(null)} />}
      </Dialog>
    </Card>
  );
}

export function ApprovalForm({ target: t, onDone }: { target: DastTarget; onDone: () => void }) {
  const { target: live, at } = useTargetCtx();
  const request = useRequestDastApproval(at);
  const versions = useDastTargetVersions(at);
  const version = flattenPages(versions.data?.pages).find((v) => v.version === t.version);
  const conflict = live.version !== t.version || isApiError(request.error, "VERSION_CONFLICT");
  const production = t.environment === "production";
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("30");
  const [win, setWin] = useState<DastWindow>({ days: [1, 2, 3, 4, 5], start: "22:00", end: "05:00", timezone: browserTimezone() });
  const [windowed, setWindowed] = useState(production);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLFormElement>(null);
  const shown = { ...fieldErrors(request.error), ...errors };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (conflict) return;
    const w = windowed ? win : null;
    const v = validateApprovalForm({ reason, days, window: w }, t.environment);
    setErrors(v);
    if (Object.keys(v).length > 0) return focusFirstInvalid(ref.current);
    request.mutate(
      { version: t.version, reason: reason.trim(), window: w, expires_in_days: Number(days) },
      {
        onSuccess: () => {
          showToast({ tone: "success", message: "Request sent. A security lead can approve it now." });
          onDone();
        },
        onError: () => focusFirstInvalid(ref.current),
      },
    );
  };
  return (
    <form ref={ref} className="form-grid" onSubmit={submit} noValidate>
      {conflict && (
        <Banner tone="warning" title="Someone changed this target.">
          It isn't at version {t.version} any more, so nothing was sent. Close this, read the current version, then ask again.
        </Banner>
      )}
      <dl className="kv kv-wide">
        <dt>Signs in as</dt>
        <dd>{version ? <Actors actors={version.actors} /> : t.actors.join(", ") || "Nobody: signed-out pages only"}</dd>
      </dl>
      <TextArea
        label="Reason"
        rows={3}
        value={reason}
        maxLength={NOTE_MAX}
        onChange={(e) => setReason(e.target.value)}
        error={shown.reason}
        hint="What is tested and why, and who knows about it. At least 20 characters."
      />
      <TextField
        label="Valid for (days)"
        type="number"
        min={1}
        max={APPROVAL_DAYS_MAX}
        value={days}
        onChange={(e) => setDays(e.target.value)}
        error={shown.expires_in_days}
        hint={`1 to ${APPROVAL_DAYS_MAX}. After that, ask again.`}
      />
      <label className="check-row">
        <input type="checkbox" className="check" checked={windowed} disabled={production} onChange={(e) => setWindowed(e.target.checked)} />
        <span>
          <strong>Only in a scan window</strong>
          <span className="desc">{production ? "Production always needs one. A scan that is still running when it closes is cut short." : "Active scans start and run only then."}</span>
        </span>
      </label>
      {windowed && <WindowFields value={win} onChange={setWin} errors={shown} />}
      {shown.window && (
        <p className="field-error">
          <AlertIcon size={14} /> {shown.window}
        </p>
      )}
      <ActionError error={isApiError(request.error, "VERSION_CONFLICT") ? null : request.error} overrides={{ CONFLICT: "This version already has a request waiting." }} />
      <div className="dialog-actions">
        <Button onClick={onDone} disabled={request.isPending}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" busy={request.isPending} disabled={conflict}>
          Send request
        </Button>
      </div>
    </form>
  );
}

// ---- Run ----

const RUN_LABELS: Record<DastProfile, string> = { passive: "Run passive scan", api: "Run API scan", full: "Run full scan", scenario: "Run scenarios" };

function RunCard({ window: win }: { window: DastWindow | null }) {
  const { target: t, at, dast } = useTargetCtx();
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  const navigate = useNavigate();
  const scenarios = useDastScenarios(at);
  const start = useStartDastScan(at);
  const [profile, setProfile] = useState<DastProfile>("passive");
  const [only, setOnly] = useState<string[] | null>(null);
  const ready = scenarios.data?.filter((s) => s.enabled && s.approved) ?? [];
  const block = (p: DastProfile) =>
    dast
      ? profileBlock(p, {
          org: dast,
          target: t,
          projectArchived: !!project.archived_at,
          canRun: can("run_dast", org.role, project.my_role),
          scenarios: scenarios.data,
          window: win,
        })
      : "Loading…";
  const running = t.last_scan && ["pending_upload", "queued", "running"].includes(t.last_scan.status) ? t.last_scan : null;
  const chosen = block(profile);
  // Keys of scenarios that are still ready: one may have been turned off meanwhile.
  const keys = only?.filter((k) => ready.some((s) => s.key === k));

  const run = () =>
    start.mutate(
      { profile, ...(profile === "scenario" && keys ? { scenario_keys: keys } : {}) },
      {
        onSuccess: (s) => {
          showToast({ tone: "success", message: `${PROFILE_LABELS[profile]} scan of ${t.name} queued.` });
          void navigate(scanHref(orgId, project.id, s.id));
        },
      },
    );

  return (
    <Card title="Run a scan" titleId="run-h">
      <div className="stack" style={{ gap: 12 }}>
        <fieldset>
          <legend className="visually-hidden">What to run</legend>
          <div className="profile-grid">
            {DAST_PROFILES.map((p) => {
              const why = block(p);
              return (
                <label key={p} className={why ? "choice-card is-blocked" : "choice-card"}>
                  <input type="radio" name="profile" checked={profile === p} disabled={!!why} aria-describedby={`p-${p}`} onChange={() => setProfile(p)} />
                  <span>
                    <strong>{PROFILE_LABELS[p]}</strong>
                    <span className="desc" id={`p-${p}`}>
                      {PROFILE_TEXT[p]}
                      {active(p) && " Changes data on the target."}
                      {why && (
                        <span className="why">
                          <LockIcon size={13} /> {why}
                        </span>
                      )}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>
        {profile === "scenario" && !chosen && ready.length > 1 && (
          <fieldset>
            <legend>Scenarios</legend>
            <div className="checks-grid">
              {ready.map((s) => (
                <label key={s.id} className="check-row">
                  <input
                    type="checkbox"
                    className="check"
                    checked={!keys || keys.includes(s.key)}
                    onChange={(e) => {
                      const now = keys ?? ready.map((x) => x.key);
                      const next = e.target.checked ? [...now, s.key] : now.filter((k) => k !== s.key);
                      setOnly(next.length === ready.length ? null : next);
                    }}
                  />
                  <span>{s.title}</span>
                </label>
              ))}
            </div>
          </fieldset>
        )}
        <ActionError error={start.error} />
        <div className="row">
          <Button variant="primary" busy={start.isPending} disabled={!!chosen || (profile === "scenario" && keys?.length === 0)} onClick={run}>
            {RUN_LABELS[profile]}
          </Button>
          {running && <Link to={scanHref(orgId, project.id, running.id)}>Watch the running scan</Link>}
        </div>
      </div>
    </Card>
  );
}

function RecentScans() {
  const { target: t } = useTargetCtx();
  const { orgId } = useOrgCtx();
  const project = useProjectCtx();
  const scans = useScans(orgId, project.id);
  // The API has no filter by target, so this looks at the project's newest scans only.
  const mine = flattenPages(scans.data?.pages)
    .filter((s) => s.dast?.target_id === t.id)
    .slice(0, 5);
  if (mine.length === 0) return null;
  return (
    <Card title="Recent scans" titleId="recent-h" flush actions={<Link to={`/orgs/${orgId}/projects/${project.id}/scans`}>All scans</Link>}>
      <ul className="hook-list">
        {mine.map((s) => (
          <li key={s.id} className="hook-row">
            <span className="hook-main">
              <Link to={scanHref(orgId, project.id, s.id)}>
                {PROFILE_LABELS[s.dast!.profile]}
                {s.dast!.retest_issue_id ? " retest" : ""}, {formatDateTime(s.created_at)}
              </Link>
              <span className="small muted">
                version {s.dast!.version} · by {userName(s.created_by)}
              </span>
            </span>
            <ScanStatusMark status={s.status} />
          </li>
        ))}
      </ul>
    </Card>
  );
}

// ---- Details ----

function DetailsForm() {
  const { target: t, at, manage } = useTargetCtx();
  const { org } = useOrgCtx();
  const project = useProjectCtx();
  const update = useUpdateDastTarget(at);
  const [name, setName] = useState(t.name);
  const [env, setEnv] = useState<DastEnvironment>(t.environment);
  const [archiving, setArchiving] = useState(false);
  const mayArchive = can("manage_dast_targets", org.role, project.my_role) && !project.archived_at;
  if (!mayArchive) return null;
  const errors = fieldErrors(update.error);
  const envChanged = env !== t.environment;
  const voids = envChanged && (t.approval === "approved" || t.approval === "pending");
  const dirty = envChanged || name.trim() !== t.name;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !dirty) return;
    update.mutate(
      { ...(name.trim() !== t.name ? { name: name.trim() } : {}), ...(envChanged ? { environment: env, version: t.version } : {}) },
      { onSuccess: (r) => showToast({ tone: "success", message: `${r.name} saved.` }) },
    );
  };

  if (t.archived)
    return (
      <Card title="Archived" titleId="details-h">
        <div className="stack" style={{ gap: 10 }}>
          <p>No scan and no schedule of this target runs. Its issues and scans stay.</p>
          <ActionError error={update.error} />
          <div>
            <Button busy={update.isPending} onClick={() => update.mutate({ archived: false }, { onSuccess: () => showToast({ tone: "success", message: `${t.name} is back.` }) })}>
              Unarchive target
            </Button>
          </div>
        </div>
      </Card>
    );

  return (
    <Card title="Details" titleId="details-h">
      <form className="form-grid" onSubmit={submit} noValidate>
        <div className="form-row">
          <TextField label="Name" value={name} maxLength={100} disabled={!manage} onChange={(e) => setName(e.target.value)} error={name.trim() ? errors.name : "Enter a name."} />
          <Select
            label="Environment"
            value={env}
            disabled={!manage}
            onChange={(e) => setEnv(e.target.value as DastEnvironment)}
            options={DAST_ENVIRONMENTS.map((x) => ({ value: x, label: ENVIRONMENT_LABELS[x] }))}
            hint={ENVIRONMENT_TEXT[env]}
            error={errors.environment}
          />
        </div>
        {voids && (
          <Banner tone="warning" title="Saving voids the approval.">
            Another environment is a new version, which needs a new approval for active scans.
          </Banner>
        )}
        <ActionError error={update.error} overrides={{ VERSION_CONFLICT: "Someone changed this target. Reload the page to see it, then make your change again." }} />
        <div className="row">
          <Button type="submit" busy={update.isPending && !archiving} disabled={!dirty || !name.trim()}>
            {voids ? "Save and void the approval" : "Save"}
          </Button>
          <span className="grow" />
          <Button onClick={() => setArchiving(true)}>Archive target…</Button>
        </div>
      </form>
      <Dialog open={archiving} onClose={() => setArchiving(false)} title={`Archive “${t.name}”?`}>
        {archiving && (
          <div className="form-grid">
            <p>No scan and no schedule of this target runs any more. Its issues and scans stay, and it can be unarchived.</p>
            <ActionError error={update.error} />
            <div className="dialog-actions">
              <Button onClick={() => setArchiving(false)}>Cancel</Button>
              <Button
                variant="danger"
                busy={update.isPending}
                onClick={() =>
                  update.mutate(
                    { archived: true },
                    {
                      onSuccess: () => {
                        setArchiving(false);
                        showToast({ tone: "success", message: `${t.name} archived.` });
                      },
                    },
                  )
                }
              >
                Archive target
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </Card>
  );
}

/** Said above every Save that makes a new version. */
export function VoidsNote({ target: t }: { target: DastTarget }) {
  return t.approval === "approved" || t.approval === "pending" ? (
    <Banner tone="warning" title="Saving voids the approval.">
      Version {t.version} is {t.approval === "approved" ? "approved" : "waiting for an approval"}. Any change here makes a new version, and active scans stop until a security lead approves that one.
    </Banner>
  ) : (
    <p className="note">
      <CheckIcon size={14} />
      <span>Version {t.version} isn't approved, so saving doesn't void anything.</span>
    </p>
  );
}
