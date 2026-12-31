import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router";
import { useDastEndpoints, useDastScenarios, useDastSchedules, useDastTargetApprovals, useDeleteDastSchedule, useSaveDastSchedule } from "../api/hooks/dast";
import { ApiError } from "../api/client";
import { errorMessage, fieldErrors } from "../api/errors";
import { flattenPages } from "../api/paging";
import { DAST_PROFILES } from "../api/types";
import type { DastEndpoint, DastProfile, DastSchedule, DastScheduleBody } from "../api/types";
import { DotMark, Pill } from "../components/Badges";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { MethodTags, TargetText, TimezoneSelect, WeekdayPicker } from "../components/Dast";
import { Dialog } from "../components/Dialog";
import { focusFirstInvalid, Select, TextField } from "../components/Field";
import { AlertIcon, PlusIcon } from "../components/Icons";
import { ActionError, Banner, EmptyState, ErrorState, SkeletonRows } from "../components/States";
import { LoadMore, Table } from "../components/Table";
import { useOrgCtx } from "../layout/OrgLayout";
import { active, browserTimezone, daysText, isClock, isTimezone, PROFILE_LABELS, profileBlock, scanHref } from "../lib/dast";
import { formatDateTime, relativeTime } from "../lib/format";
import { showToast } from "../lib/toast";
import { useTargetCtx } from "./DynamicTarget";

// v0.9: Coverage and Schedules of a dynamic target (DESIGN.md).

export function TargetCoverage() {
  const { target: t, at } = useTargetCtx();
  const { orgId } = useOrgCtx();
  const list = useDastEndpoints(at);
  const first = list.data?.pages[0];
  const items = flattenPages(list.data?.pages);
  const n = (x: number) => x.toLocaleString("en-US");
  const missed = first ? first.described_total - first.described_seen : 0;
  return (
    <div className="stack target-tab" style={{ gap: 16 }}>
      <p className="comp-intro muted">What scans really reached. A scan that never saw an endpoint says nothing about it.</p>
      {first && t.api_spec && (
        <Card title="API description" titleId="cov-h">
          <div className="stack" style={{ gap: 8 }}>
            <p>
              <strong>{n(first.described_seen)}</strong> of <strong>{n(first.described_total)}</strong> described operations reached
            </p>
            <div className="progress" role="img" aria-label={`${first.described_seen} of ${first.described_total} described operations reached`}>
              <div style={{ width: `${first.described_total > 0 ? Math.min(100, (first.described_seen / first.described_total) * 100) : 0}%` }} />
            </div>
            <p className="small muted">
              {missed > 0
                ? `No scan reached the other ${n(missed)}. They may need another actor, another method in the scope, or data that wasn't there.`
                : "Scans reached every described operation."}
            </p>
          </div>
        </Card>
      )}
      <Card title={first ? `Endpoints reached (${n(first.total)})` : "Endpoints reached"} titleId="ep-h" flush>
        {list.isPending ? (
          <SkeletonRows label="endpoints" />
        ) : list.isError ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} what="the endpoints" />
        ) : items.length === 0 ? (
          <EmptyState title="No endpoints yet">Endpoints show up here after the first scan.</EmptyState>
        ) : (
          <>
            <Table
              caption="Endpoints that scans reached"
              head={
                <tr>
                  <th>Endpoint</th>
                  <th>Last answer</th>
                  <th className="num">Requests</th>
                  <th>API description</th>
                  <th>Last seen</th>
                </tr>
              }
            >
              {items.map((x) => (
                <EndpointRow key={`${x.method} ${x.path}`} endpoint={x} hasSpec={!!t.api_spec} href={scanHref(orgId, at.projectId, x.last_scan_id)} />
              ))}
            </Table>
            <LoadMore hasNext={!!list.hasNextPage} loading={list.isFetchingNextPage} onLoad={() => void list.fetchNextPage()} shown={items.length} noun="endpoints" />
          </>
        )}
      </Card>
    </div>
  );
}

/** Method and path come from the target: text only. */
function EndpointRow({ endpoint: x, hasSpec, href }: { endpoint: DastEndpoint; hasSpec: boolean; href: string }) {
  return (
    <tr>
      <td>
        <span className="row endpoint">
          <MethodTags methods={[x.method]} />
          <span className="mono">
            <TargetText max={300}>{x.path}</TargetText>
          </span>
        </span>
      </td>
      <td data-label="Last answer">{x.last_status === 0 ? <span className="warn-text">No answer</span> : <span className={x.last_status >= 500 ? "warn-text num" : "num"}>{x.last_status}</span>}</td>
      <td data-label="Requests" className="num">
        {x.requests.toLocaleString("en-US")}
      </td>
      <td data-label="API description">{x.described ? "Described" : hasSpec ? <Pill tone="warn">Not described</Pill> : <span className="muted">–</span>}</td>
      <td data-label="Last seen">
        <Link to={href} title={formatDateTime(x.last_seen_at)}>
          {relativeTime(x.last_seen_at)}
        </Link>
      </td>
    </tr>
  );
}

// ---- Schedules ----

const MAX_SCHEDULES = 10;

/** The reason is an API error code, so it reads like the refusal of a scan. */
const skipText = (code: string) =>
  errorMessage(new ApiError(409, { code, message: "" }), { DAST_SCAN_RUNNING: "a scan of this target was still running." });

export function TargetSchedules() {
  const { orgId } = useOrgCtx();
  const { at, manage, canSchedule } = useTargetCtx();
  const list = useDastSchedules(at);
  const save = useSaveDastSchedule(at);
  const [editing, setEditing] = useState<{ schedule: DastSchedule | null } | null>(null);
  const [removing, setRemoving] = useState<DastSchedule | null>(null);
  const items = list.data ?? [];
  const add =
    canSchedule && items.length < MAX_SCHEDULES ? (
      <Button variant="primary" onClick={() => setEditing({ schedule: null })}>
        <PlusIcon /> Add schedule
      </Button>
    ) : undefined;
  const title = (s: DastSchedule) => `${PROFILE_LABELS[s.profile]}, ${daysText(s.weekdays)} at ${s.time}`;
  return (
    <div className="stack target-tab" style={{ gap: 16 }}>
      <p className="comp-intro muted">Scans that start by themselves. One that can't run at its time is skipped, not queued: the reason shows here.</p>
      <Card title="Schedules" titleId="sch-h" flush actions={items.length > 0 ? add : undefined}>
        {list.isPending ? (
          <SkeletonRows label="schedules" rows={3} />
        ) : list.isError ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} what="the schedules" />
        ) : items.length === 0 ? (
          <EmptyState title="No schedules" action={add}>
            {canSchedule ? "A nightly passive scan is a good start." : "Project owners and security leads can add one."}
          </EmptyState>
        ) : (
          <ul className="hook-list">
            {items.map((s) => (
              <li key={s.id} className="hook-row">
                <div className="hook-main">
                  <span className="hook-title">
                    <strong>{title(s)}</strong>
                    <span className="small muted">{s.timezone.replaceAll("_", " ")}</span>
                    {!s.enabled && <Pill>Off</Pill>}
                  </span>
                  <span className="small muted hook-meta">
                    {s.enabled ? `Next ${formatDateTime(s.next_run_at)}` : "Doesn't run"} ·{" "}
                    {s.last_run_at ? s.last_scan_id && !s.last_error ? <Link to={scanHref(orgId, at.projectId, s.last_scan_id)}>last {relativeTime(s.last_run_at)}</Link> : `last ${relativeTime(s.last_run_at)}` : "never ran"}
                  </span>
                  {s.last_error && (
                    <span className="small warn-text">
                      <AlertIcon size={13} /> Skipped last time: {skipText(s.last_error)}
                    </span>
                  )}
                </div>
                {manage && (
                  <div className="hook-actions">
                    <label className="switch">
                      <input
                        type="checkbox"
                        role="switch"
                        checked={s.enabled}
                        disabled={!canSchedule || save.isPending}
                        aria-label={`Run ${title(s)}`}
                        onChange={(e) =>
                          save.mutate({ id: s.id, body: { profile: s.profile, weekdays: s.weekdays, time: s.time, timezone: s.timezone, enabled: e.target.checked } })
                        }
                      />
                      <span className="switch-track" aria-hidden="true" />
                    </label>
                    {canSchedule && (
                      <Button size="sm" onClick={() => setEditing({ schedule: s })} aria-label={`Change ${title(s)}`}>
                        Change…
                      </Button>
                    )}
                    <Button size="sm" onClick={() => setRemoving(s)} aria-label={`Delete ${title(s)}`}>
                      Delete…
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {editing === null && <ActionError error={save.error} />}
      {items.length >= MAX_SCHEDULES && canSchedule && <p className="small muted">A target has at most {MAX_SCHEDULES} schedules.</p>}
      <Dialog open={editing !== null} onClose={() => setEditing(null)} title={editing?.schedule ? "Change schedule" : "Add schedule"}>
        {editing && <ScheduleForm schedule={editing.schedule} onDone={() => setEditing(null)} />}
      </Dialog>
      <Dialog open={removing !== null} onClose={() => setRemoving(null)} title="Delete this schedule?">
        {removing && <DeleteSchedule schedule={removing} title={title(removing)} onDone={() => setRemoving(null)} />}
      </Dialog>
    </div>
  );
}

function DeleteSchedule({ schedule, title, onDone }: { schedule: DastSchedule; title: string; onDone: () => void }) {
  const { at } = useTargetCtx();
  const del = useDeleteDastSchedule(at);
  return (
    <div className="form-grid">
      <p>{title} doesn't run any more. Its past scans stay.</p>
      <ActionError error={del.error} />
      <div className="dialog-actions">
        <Button onClick={onDone} disabled={del.isPending}>
          Cancel
        </Button>
        <Button variant="danger" busy={del.isPending} onClick={() => del.mutate(schedule.id, { onSuccess: onDone })}>
          Delete schedule
        </Button>
      </div>
    </div>
  );
}

export function validateSchedule(b: DastScheduleBody): Record<string, string> {
  const e: Record<string, string> = {};
  if (b.weekdays.length === 0) e.weekdays = "Choose at least one day.";
  if (!isClock(b.time)) e.time = "Enter a time such as 02:30.";
  if (!isTimezone(b.timezone)) e.timezone = "Choose a time zone.";
  return e;
}

function ScheduleForm({ schedule: s, onDone }: { schedule: DastSchedule | null; onDone: () => void }) {
  const { target: t, at, dast } = useTargetCtx();
  const save = useSaveDastSchedule(at);
  const scenarios = useDastScenarios(at);
  const approvals = useDastTargetApprovals(at);
  const [body, setBody] = useState<DastScheduleBody>(() =>
    s
      ? { profile: s.profile, weekdays: s.weekdays, time: s.time, timezone: s.timezone, enabled: s.enabled }
      : { profile: "passive", weekdays: [1, 2, 3, 4, 5], time: "02:30", timezone: browserTimezone(), enabled: true },
  );
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLFormElement>(null);
  const set = (p: Partial<DastScheduleBody>) => setBody((b) => ({ ...b, ...p }));
  const shown = { ...fieldErrors(save.error), ...errors };
  // Whether it could run now, leaving out what changes by itself (a running scan, the window).
  const block =
    dast && profileBlock(body.profile, { org: dast, target: { ...t, last_scan: null }, projectArchived: false, canRun: true, scenarios: scenarios.data, window: null });
  const win = active(body.profile) ? approvals.data?.find((a) => a.current && a.status === "approved")?.window : null;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = validateSchedule(body);
    setErrors(v);
    if (Object.keys(v).length > 0) return focusFirstInvalid(ref.current);
    save.mutate(
      { id: s?.id ?? null, body },
      {
        onSuccess: () => {
          showToast({ tone: "success", message: s ? "Schedule saved." : "Schedule added." });
          onDone();
        },
        onError: () => focusFirstInvalid(ref.current),
      },
    );
  };
  return (
    <form ref={ref} className="form-grid" onSubmit={submit} noValidate>
      <Select
        label="What to run"
        value={body.profile}
        onChange={(e) => set({ profile: e.target.value as DastProfile })}
        options={DAST_PROFILES.map((p) => ({ value: p, label: PROFILE_LABELS[p] }))}
        error={shown.profile}
      />
      {block && (
        <Banner tone="warning" title="It would be skipped now.">
          {block}
        </Banner>
      )}
      <WeekdayPicker legend="Days" days={body.weekdays} onChange={(weekdays) => set({ weekdays })} error={shown.weekdays} />
      <div className="form-row">
        <TextField label="At" type="time" value={body.time} onChange={(e) => set({ time: e.target.value })} error={shown.time} />
        <TimezoneSelect value={body.timezone} onChange={(timezone) => set({ timezone })} error={shown.timezone} />
      </div>
      {win && (
        <p className="note">
          <span>
            Choose a time inside the approved window: {daysText(win.days)}, {win.start} to {win.end} ({win.timezone}).
          </span>
        </p>
      )}
      <label className="check-row">
        <input type="checkbox" className="check" checked={body.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
        <span>
          <strong>On</strong>
        </span>
      </label>
      <ActionError error={save.error} />
      <div className="dialog-actions">
        <Button onClick={onDone} disabled={save.isPending}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" busy={save.isPending}>
          {s ? "Save schedule" : "Add schedule"}
        </Button>
      </div>
    </form>
  );
}
