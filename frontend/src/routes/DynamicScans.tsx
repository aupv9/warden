import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { useDastApprovals, useDastOrg, useDastTargetApprovals, useDastTargetVersions, useDecideDastApproval, useSetDastPaused } from "../api/hooks/dast";
import { useProjects } from "../api/hooks/projects";
import { flattenPages } from "../api/paging";
import { DAST_APPROVAL_STATUSES } from "../api/types";
import type { DastApproval, DastApprovalStatus, DastDecisionBody, DastOrg } from "../api/types";
import { DotMark, Pill } from "../components/Badges";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { CopyButton } from "../components/CopyButton";
import { canPauseDast, ChangeList, EnvironmentTag, ScopeFacts, TargetText } from "../components/Dast";
import { Dialog } from "../components/Dialog";
import { focusFirstInvalid, TextArea } from "../components/Field";
import { CheckIcon, LockIcon } from "../components/Icons";
import { PageHeader, Segmented } from "../components/PageHeader";
import { ActionError, Banner, EmptyState, ErrorState, SkeletonBlock, SkeletonRows } from "../components/States";
import { LoadMore } from "../components/Table";
import { useOrgCtx } from "../layout/OrgLayout";
import { APPROVAL_STATUS_LABELS, configChanges, dastTargetHref, NOTE_MAX, windowText } from "../lib/dast";
import { age, daysUntil, formatDate, formatDateTime, relativeTime, userName } from "../lib/format";
import { can } from "../lib/permissions";
import { showToast } from "../lib/toast";
import { usePageTitle } from "../lib/usePageTitle";

// v0.9: the org's dynamic scans (DESIGN.md "Dynamic scans (org)"): whether they can run at all, the
// kill switch, and the approvals inbox. An approver sees the whole scope of the version that was
// asked for, never a summary, and can't approve one that didn't load.

export function parseApprovalTab(v: string | null): DastApprovalStatus {
  return (DAST_APPROVAL_STATUSES as string[]).includes(v ?? "") ? (v as DastApprovalStatus) : "pending";
}

export function DynamicScansPage() {
  usePageTitle("Dynamic scans");
  const { orgId, org } = useOrgCtx();
  const dast = useDastOrg(orgId);
  const [params, setParams] = useSearchParams();
  const tab = parseApprovalTab(params.get("tab"));
  const projects = useProjects(orgId);
  const list = useDastApprovals(orgId, tab);
  const items = flattenPages(list.data?.pages);
  const selected = items.find((a) => a.id === params.get("id")) ?? items[0];
  const approver = can("approve_dast", org.role);
  const projectKey = (id: string) => projects.data?.find((p) => p.id === id)?.key ?? "";

  const go = (next: { tab?: DastApprovalStatus; id?: string | null }) =>
    setParams(
      (prev) => {
        const sp = new URLSearchParams(prev);
        if (next.tab) {
          sp.set("tab", next.tab);
          sp.delete("id");
        }
        if (next.id) sp.set("id", next.id);
        else if (next.id === null) sp.delete("id");
        return sp;
      },
      { replace: !next.tab },
    );

  return (
    <div className="page">
      <PageHeader title="Dynamic scans">
        <Segmented label="Approval status" as="tablist">
          {DAST_APPROVAL_STATUSES.map((t) => (
            <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => go({ tab: t })}>
              {APPROVAL_STATUS_LABELS[t]}
              {t === "pending" && (dast.data?.pending_approvals ?? 0) > 0 && <span className="seg-count num">{dast.data?.pending_approvals}</span>}
            </button>
          ))}
        </Segmented>
      </PageHeader>

      <div className="page-body dast-org">
        {dast.isPending ? (
          <SkeletonBlock label="dynamic scans" lines={2} />
        ) : dast.isError ? (
          <ErrorState error={dast.error} onRetry={() => void dast.refetch()} what="dynamic scans" />
        ) : (
          <StateCard dast={dast.data} />
        )}
      </div>

      <div className="review-split review-split-below" role="tabpanel" aria-label={`${APPROVAL_STATUS_LABELS[tab]} approvals`}>
        <section className="review-queue" aria-label="Approval requests">
          <p className="queue-intro">
            Active scans attack a target, so a security lead approves each version of its scope first.
            {!approver && " You see the requests of your projects."}
          </p>
          {list.isPending ? (
            <SkeletonRows label="approval requests" />
          ) : list.isError ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} what="approval requests" />
          ) : items.length === 0 ? (
            <EmptyTab tab={tab} approver={approver} />
          ) : (
            <>
              <ul className="queue-list">
                {items.map((a) => {
                  const on = a.id === selected?.id;
                  return (
                    <li key={a.id} className={on ? "queue-row is-open" : "queue-row"}>
                      <button type="button" className="queue-item" onClick={() => go({ id: a.id })} aria-current={on ? "true" : undefined}>
                        <span className="q-line">
                          <span className="key">{projectKey(a.target.project_id)}</span>
                          <EnvironmentTag environment={a.target.environment} />
                          <span className="q-due muted">
                            {tab === "pending" ? `waiting ${age(a.created_at)}` : tab === "expired" ? `ended ${relativeTime(a.expires_at)}` : `decided ${relativeTime(a.decided_at)}`}
                          </span>
                        </span>
                        <span className="q-title">{a.target.name}</span>
                        <span className="q-meta">
                          <span>
                            Version {a.version} · asked by {userName(a.requested_by)}
                          </span>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
              {list.hasNextPage && <LoadMore hasNext loading={list.isFetchingNextPage} onLoad={() => void list.fetchNextPage()} shown={items.length} noun="requests" />}
            </>
          )}
        </section>
        <div className="review-pane">
          {selected && <ApprovalPanel key={selected.id} approval={selected} projectKey={projectKey(selected.target.project_id)} onDecided={() => go({ id: null })} />}
        </div>
      </div>
    </div>
  );
}

function EmptyTab({ tab, approver }: { tab: DastApprovalStatus; approver: boolean }) {
  if (tab === "pending")
    return (
      <EmptyState icon={<CheckIcon size={20} />} title="Nothing to approve">
        {approver ? "Requests to run active scans show up here." : "Your projects have no request waiting."}
      </EmptyState>
    );
  const text: Record<Exclude<DastApprovalStatus, "pending">, string> = {
    approved: "Scopes that active scans may use now are listed here.",
    rejected: "Rejected requests are listed here with the note.",
    revoked: "Approvals that someone took back are listed here with the note.",
    expired: "Approvals that ran out, or whose target changed, are listed here.",
  };
  return <EmptyState title={`No ${APPROVAL_STATUS_LABELS[tab].toLowerCase()} requests`}>{text[tab]}</EmptyState>;
}

// ---- State and kill switch ----

function StateCard({ dast }: { dast: DastOrg }) {
  const { orgId, org } = useOrgCtx();
  const pause = useSetDastPaused(orgId);
  const [asking, setAsking] = useState(false);
  const mayPause = canPauseDast(org.role);

  if (!dast.enabled)
    return (
      <Card>
        <EmptyState icon={<LockIcon size={20} />} title="Dynamic scanning is off on this server">
          Whoever runs this Warden server turns it on with <code>WARDEN_DAST__ENABLED=true</code>; there is no switch in the app. Until then
          no target gets any request. Targets, scopes and scenarios can be prepared, and approved below.
        </EmptyState>
      </Card>
    );

  const limits = (
    <p className="small muted">
      This server allows at most {dast.limits.max_rps.toLocaleString("en-US")} requests per second, {dast.limits.max_connections.toLocaleString("en-US")} connections,{" "}
      {dast.limits.max_requests.toLocaleString("en-US")} requests and {dast.limits.max_minutes.toLocaleString("en-US")} minutes per scan.
    </p>
  );

  if (dast.paused)
    return (
      <>
        <Banner
          tone="warning"
          title="Dynamic scans are paused for this org."
          action={
            mayPause ? (
              <div>
                <Button
                  variant="primary"
                  busy={pause.isPending}
                  onClick={() => pause.mutate(false, { onSuccess: () => showToast({ tone: "success", message: "Dynamic scans can run again. Nothing was started." }) })}
                >
                  Resume scans
                </Button>
              </div>
            ) : undefined
          }
        >
          None is running and none starts.{!mayPause && " A security lead or an org admin can resume them."}
        </Banner>
        <ActionError error={pause.error} />
        {limits}
      </>
    );

  return (
    <>
      <Card
        title="Dynamic scans can run"
        titleId="dast-state-h"
        actions={
          mayPause ? (
            <Button variant="danger" onClick={() => setAsking(true)}>
              Pause all scans…
            </Button>
          ) : undefined
        }
      >
        <div className="stack" style={{ gap: 4 }}>
          <p>Verified targets can be scanned. Active scans also need an approval of the target's current version.</p>
          {limits}
          {!mayPause && <p className="small muted">A security lead or an org admin can pause every scan of this org at once.</p>}
        </div>
      </Card>
      <Dialog open={asking} onClose={() => setAsking(false)} title="Pause all dynamic scans?">
        {asking && (
          <div className="form-grid">
            <p>
              Running dynamic scans stop within seconds and none starts until someone resumes. Results found so far are kept; a stopped scan
              fixes no issue.
            </p>
            <ActionError error={pause.error} />
            <div className="dialog-actions">
              <Button onClick={() => setAsking(false)} disabled={pause.isPending}>
                Cancel
              </Button>
              <Button
                variant="danger"
                busy={pause.isPending}
                onClick={() =>
                  pause.mutate(true, {
                    onSuccess: () => {
                      setAsking(false);
                      showToast({ tone: "success", message: "Dynamic scans are paused." });
                    },
                  })
                }
              >
                Pause all scans
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}

// ---- One request ----

/** Only what was approved can be revoked. Without those, a manager could revoke the approval of a
 *  narrow scope to have a wide one compared with an older approval, and shown as unchanged. */
const approvedOnce = (r: DastApproval) => r.status === "revoked" || (r.decided_by !== null && (r.status === "approved" || r.status === "expired"));

export function ApprovalPanel({ approval: a, projectKey, onDecided }: { approval: DastApproval; projectKey: string; onDecided: () => void }) {
  const { orgId, org, me } = useOrgCtx();
  const projects = useProjects(orgId);
  const project = projects.data?.find((p) => p.id === a.target.project_id);
  const decide = useDecideDastApproval(orgId);
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string>();
  const target = { orgId, projectId: a.target.project_id, targetId: a.target.id };
  const versions = useDastTargetVersions(target);
  const requests = useDastTargetApprovals(target);
  const all = flattenPages(versions.data?.pages);
  const version = all.find((v) => v.version === a.version);
  // Compared with what a security lead last agreed to, not with the version just before:
  // a harmless change made after a swapped secret would hide the swap.
  const agreed = Math.max(0, ...(requests.data ?? []).filter((r) => r.id !== a.id && r.version <= a.version && approvedOnce(r)).map((r) => r.version));
  const before = all.find((v) => v.version === agreed);
  const changes = useMemo(() => (version && before ? configChanges(before, version) : null), [version, before]);

  const own = a.requested_by.id === me.id;
  const pending = a.status === "pending";
  const mayRevoke = a.status === "approved" && (can("approve_dast", org.role) || can("manage_dast_targets", org.role, project?.my_role));
  const deciding = (d: DastDecisionBody["decision"]) => decide.isPending && decide.variables?.body.decision === d;

  function submit(decision: DastDecisionBody["decision"], form: HTMLFormElement | null) {
    const text = note.trim();
    const missing = decision !== "approve" && !text;
    setNoteError(
      missing ? `A note is required to ${decision}, so the requester knows why.` : text.length > NOTE_MAX ? `Use at most ${NOTE_MAX.toLocaleString("en-US")} characters.` : undefined,
    );
    if (missing || text.length > NOTE_MAX) return focusFirstInvalid(form);
    decide.mutate(
      { id: a.id, body: { decision, ...(text ? { note: text } : {}) } },
      {
        onSuccess: () => {
          showToast({
            tone: "success",
            message:
              decision === "approve"
                ? `${a.target.name} version ${a.version} approved until ${formatDate(a.expires_at)}.`
                : decision === "reject"
                  ? `Request for ${a.target.name} rejected.`
                  : `Approval of ${a.target.name} revoked. Scans that need it stop.`,
          });
          onDecided();
        },
      },
    );
  }

  return (
    <Card as="aside" title={pending ? `Review ${a.target.name}` : a.target.name} titleId="dast-review-h">
      <form
        className="form-grid"
        noValidate
        onSubmit={(e: FormEvent<HTMLFormElement>) => {
          e.preventDefault();
          // Enter in the note never approves: only the button does.
        }}
      >
        <p className="muted">
          Asked by {userName(a.requested_by)}, <span title={formatDateTime(a.created_at)}>{relativeTime(a.created_at)}</span> ·{" "}
          <Link to={dastTargetHref(orgId, a.target.project_id, a.target.id)}>Open target</Link>
        </p>
        <dl className="kv kv-wide">
          <dt>Project</dt>
          <dd>{project ? `${project.name} (${project.key})` : projectKey || "–"}</dd>
          <dt>Address</dt>
          <dd className="row">
            {/* Text, not a link: nobody should open a target by accident. */}
            <strong className="mono">
              <TargetText>{a.target.base_url}</TargetText>
            </strong>
            <CopyButton text={a.target.base_url} />
          </dd>
          <dt>Environment</dt>
          <dd>
            <EnvironmentTag environment={a.target.environment} />
          </dd>
          <dt>Allows</dt>
          <dd>Active scans (API, Full{a.target.environment === "production" ? "" : ", Scenarios"}) of version {a.version}</dd>
          <dt>Until</dt>
          <dd>
            {formatDateTime(a.expires_at)}
            {(pending || a.status === "approved") && <span className="muted"> ({daysUntil(a.expires_at)} days)</span>}
          </dd>
          <dt>Scan window</dt>
          <dd>{a.window ? windowText(a.window) : <span className={a.target.environment === "production" ? "warn-text" : undefined}>Any time</span>}</dd>
        </dl>
        <div className="field">
          <span>Reason</span>
          <div className="quote">{a.reason}</div>
        </div>

        <section className="stack scope-block" aria-labelledby="scope-facts-h">
          <h3 id="scope-facts-h">What scans may do (version {a.version})</h3>
          {versions.isPending ? (
            <SkeletonBlock label="the requested scope" lines={5} />
          ) : version ? (
            <>
              <ScopeFacts config={version.config} spec={version.api_spec} actors={version.actors} />
              {before && changes ? (
                <div className="stack" style={{ gap: 6 }}>
                  <h4>Changes since version {before.version}, the last one approved</h4>
                  <ChangeList changes={changes} label={`Changes from version ${before.version} to ${version.version}`} />
                </div>
              ) : requests.isPending ? null : (
                <p className="small muted">
                  {requests.isError
                    ? "Earlier approvals couldn't be loaded, so there is nothing to compare with. Read all of it."
                    : agreed > 0
                      ? `Version ${agreed} was the last one approved, too many versions ago to compare. Read all of it.`
                      : "No earlier version was approved. Read all of it."}
                </p>
              )}
            </>
          ) : (
            <Banner tone="error" title="The scope couldn't be loaded.">
              {pending ? "It can't be approved unseen. " : ""}
              <button type="button" className="btn-link" onClick={() => void versions.refetch()}>
                Try again
              </button>
            </Banner>
          )}
        </section>

        {!pending && <Decision approval={a} />}

        {pending && !a.current && (
          <p className="notice">The target changed after this request. It can't be approved any more; reject it or wait for a new request.</p>
        )}

        {pending && a.can_decide ? (
          <>
            <TextArea label="Decision note" placeholder="Required when rejecting" value={note} onChange={(e) => setNote(e.target.value)} maxLength={NOTE_MAX} error={noteError} />
            <ActionError error={decide.error} overrides={{ CONFLICT: "This request was already decided, or the target changed. The list is up to date now." }} />
            <div className="dialog-actions">
              <Button busy={deciding("reject")} disabled={decide.isPending} onClick={(e) => submit("reject", e.currentTarget.form)}>
                Reject
              </Button>
              <Button variant="primary" busy={deciding("approve")} disabled={!version || !a.current || decide.isPending} onClick={(e) => submit("approve", e.currentTarget.form)}>
                Approve version {a.version}
              </Button>
            </div>
          </>
        ) : pending ? (
          <p className="notice">{own ? "You asked for this, so someone else has to approve it." : "Waiting for a security lead to decide."}</p>
        ) : mayRevoke ? (
          <>
            <TextArea label="Why it is revoked" value={note} onChange={(e) => setNote(e.target.value)} maxLength={NOTE_MAX} error={noteError} hint="Scans that need this approval stop." />
            <ActionError error={decide.error} overrides={{ CONFLICT: "This approval isn't in force any more. The list is up to date now." }} />
            <div className="dialog-actions">
              <Button variant="danger" busy={deciding("revoke")} onClick={(e) => submit("revoke", e.currentTarget.form)}>
                Revoke approval
              </Button>
            </div>
          </>
        ) : null}
        <p className="faint small panel-foot">You can't approve your own request. Every decision is written to the audit log.</p>
      </form>
    </Card>
  );
}

/** Who decided what, with the note. Also on the target's page. */
export function Decision({ approval: a }: { approval: DastApproval }) {
  const tone = a.status === "approved" ? "success" : a.status === "expired" ? "neutral" : "danger";
  return (
    <dl className="kv kv-wide">
      <dt>Decision</dt>
      <dd>
        <DotMark tone={tone}>{APPROVAL_STATUS_LABELS[a.status]}</DotMark>
        {a.status === "approved" && !a.current && (
          <>
            {" "}
            <Pill>Not the current version</Pill>
          </>
        )}
      </dd>
      {a.decided_by && (
        <>
          <dt>By</dt>
          <dd>
            {userName(a.decided_by)}, {formatDateTime(a.decided_at)}
          </dd>
        </>
      )}
      {a.note && (
        <>
          <dt>Note</dt>
          <dd className="prose">{a.note}</dd>
        </>
      )}
    </dl>
  );
}
