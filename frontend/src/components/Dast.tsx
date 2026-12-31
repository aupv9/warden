import { useId, useMemo } from "react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import type { DastActor, DastApiSpec, DastEnvironment, DastOrg, DastTargetConfig, DastWindow, ScenarioResult } from "../api/types";
import { formatDateTime } from "../lib/format";
import { can } from "../lib/permissions";
import {
  actorText,
  apiSpecText,
  authCheckText,
  changesData,
  dastOrgHref,
  hiddenIdentity,
  loginText,
  ENVIRONMENT_LABELS,
  scenarioResult,
  sortMethods,
  timezones,
  WEEKDAY_NAMES,
  WEEKDAYS,
  windowText,
} from "../lib/dast";
import type { ConfigChange } from "../lib/dast";
import { visibleText } from "../lib/visibleText";
import { useOrgCtx } from "../layout/OrgLayout";
import { DotMark, Pill } from "./Badges";
import { Select, TextField } from "./Field";
import { AlertIcon } from "./Icons";
import { Banner } from "./States";

// v0.9: pieces the dynamic scan screens share.

/** Text from a scanned application (or its API description): escaped by React, control and
 *  bidirectional characters written out, and isolated so it can't reorder its surroundings. */
export function TargetText({ children, max, className }: { children: string | null | undefined; max?: number; className?: string }) {
  return (
    <bdi dir="ltr" className={className ? `target-text ${className}` : "target-text"}>
      {visibleText(children, { max })}
    </bdi>
  );
}

/** The same as a block that keeps its line breaks. Focusable, because it scrolls. */
export function TargetBlock({ text, label, max = 4000 }: { text: string; label: string; max?: number }) {
  return (
    <pre className="code target-code" dir="ltr" tabIndex={0} aria-label={label}>
      {visibleText(text, { multiline: true, max })}
    </pre>
  );
}

export function EnvironmentTag({ environment }: { environment: DastEnvironment }) {
  return <Pill tone={environment === "production" ? "danger" : "default"}>{ENVIRONMENT_LABELS[environment] ?? environment}</Pill>;
}

/** Three results with three looks. Inconclusive is amber and says so: it isn't a success. */
export function ScenarioResultMark({ result }: { result: ScenarioResult }) {
  const r = scenarioResult(result);
  return <DotMark tone={r.tone}>{r.label}</DotMark>;
}

/** Methods, with those that change data marked in words. */
export function MethodTags({ methods }: { methods: readonly string[] }) {
  if (methods.length === 0) return <span className="muted">None</span>;
  return (
    <span className="tag-row">
      {sortMethods(methods).map((m) => (
        <span
          key={m}
          className={m === "DELETE" ? "tag tag-danger mono" : changesData(m) ? "tag tag-warn mono" : "tag mono"}
          title={changesData(m) ? "Changes data on the target" : undefined}
        >
          {visibleText(m, { max: 16 })}
          {changesData(m) && <span className="visually-hidden"> (changes data)</span>}
        </span>
      ))}
    </span>
  );
}

function Paths({ paths, none }: { paths: readonly string[]; none: string }) {
  if (paths.length === 0) return <span className="muted">{none}</span>;
  return (
    <ul className="path-list mono">
      {paths.map((p) => (
        <li key={p}>
          <TargetText>{p}</TargetText>
        </li>
      ))}
    </ul>
  );
}

/** Whom a version's scans sign in as: the user name where Warden can show it, and what a login sends. */
export function Actors({ actors }: { actors: readonly DastActor[] }) {
  if (actors.length === 0) return <>Nobody: signed-out pages only</>;
  return (
    <div className="stack" style={{ gap: 4 }}>
      <ul className="path-list">
        {actors.map((a) => (
          <li key={a.name}>
            <TargetText max={5000}>{actorText(a)}</TargetText>
            {hiddenIdentity(a) && <span className="small muted"> {hiddenIdentity(a)}</span>}
            <span className="small muted"> Secret set {formatDateTime(a.secret_set_at)}</span>
            {a.login && (
              <div className="small muted">
                <TargetText max={5000}>{loginText(a.login)}</TargetText>
              </div>
            )}
          </li>
        ))}
      </ul>
      <span className="small muted">
        Only the target knows whose account a secret opens
        {actors.some((a) => a.login?.fields.some((f) => f.value === "fixed")) && "; a fixed value in a login can name one too"}.
      </span>
    </div>
  );
}

const n = (x: number) => x.toLocaleString("en-US");

/** Everything one version lets a scan do. An approver decides on this, so nothing is left out. */
export function ScopeFacts({ config: c, spec, actors }: { config: DastTargetConfig; spec: DastApiSpec | null; actors?: DastActor[] }) {
  const changing = c.methods.filter(changesData);
  return (
    <dl className="kv kv-wide">
      <dt>Included</dt>
      <dd>
        <Paths paths={c.include_paths} none="Nothing" />
      </dd>
      <dt>Excluded</dt>
      <dd>
        <Paths paths={c.exclude_paths} none="Nothing" />
      </dd>
      <dt>Methods</dt>
      <dd className="stack" style={{ gap: 4 }}>
        <MethodTags methods={c.methods} />
        {changing.length > 0 && (
          <span className="small muted">
            {sortMethods(changing).join(", ")} can change data on the target{changing.includes("DELETE") ? "; DELETE can remove it" : ""}. Only active scans send them.
          </span>
        )}
      </dd>
      <dt>Start paths</dt>
      <dd>
        <Paths paths={c.seed_paths} none="The included paths" />
      </dd>
      <dt>Limits</dt>
      <dd>
        {n(c.max_rps)} requests per second, {n(c.max_connections)} connections, {n(c.max_requests)} requests and {n(c.max_minutes)} minutes per scan
      </dd>
      <dt>Endpoints</dt>
      <dd>{c.min_endpoints > 0 ? `At least ${n(c.min_endpoints)}, or the scan doesn't pass the gate` : "No minimum"}</dd>
      <dt>TLS</dt>
      <dd>{c.allow_invalid_tls ? <span className="warn-text">Invalid certificates are accepted</span> : "Needs a valid certificate"}</dd>
      <dt>Sign-in check</dt>
      <dd>{c.auth_check ? <TargetText>{authCheckText(c.auth_check)}</TargetText> : "None"}</dd>
      <dt>API description</dt>
      <dd>{spec ? <TargetText>{apiSpecText(spec)}</TargetText> : "None"}</dd>
      {actors && (
        <>
          <dt>Signs in as</dt>
          <dd>
            <Actors actors={actors} />
          </dd>
        </>
      )}
    </dl>
  );
}

/** A diff in words. Changes that let a scan do more are marked. */
export function ChangeList({ changes, label }: { changes: ConfigChange[]; label: string }) {
  if (changes.length === 0) return <p className="small muted">No change to the scope or the limits.</p>;
  return (
    <ul className="change-list" aria-label={label}>
      {changes.map((c) => (
        <li key={c.text}>
          <TargetText max={700}>{c.text}</TargetText>
          {c.wider && <Pill tone="warn">Allows more</Pill>}
        </li>
      ))}
    </ul>
  );
}

/** Off or paused, above whatever would start a scan. */
export function DastStateBanner({ org }: { org: DastOrg | undefined }) {
  const { orgId } = useOrgCtx();
  if (!org) return null;
  if (!org.enabled)
    return (
      <Banner tone="info" title="Dynamic scanning is off on this server.">
        No target gets any request. <Link to={dastOrgHref(orgId)}>Who turns it on</Link>
      </Banner>
    );
  if (org.paused)
    return (
      <Banner tone="warning" title="Dynamic scans are paused for this org.">
        None is running and none starts. <Link to={dastOrgHref(orgId)}>Open Dynamic scans</Link>
      </Banner>
    );
  return null;
}

/** Pausing and resuming: approve_dast, or an org admin. */
export function canPauseDast(role: Parameters<typeof can>[1]): boolean {
  return can("approve_dast", role) || role === "org_admin";
}

/** Weekdays, times and time zone: the scan window and, with one time, a schedule. */
export function WeekdayPicker({ days, onChange, error, legend }: { days: number[]; onChange: (d: number[]) => void; error?: string; legend: string }) {
  const id = useId();
  return (
    <fieldset className="field" aria-describedby={error ? `${id}-e` : undefined}>
      <legend>{legend}</legend>
      <div className="weekdays">
        {WEEKDAYS.map((label, i) => {
          const d = i + 1;
          return (
            <label key={d} className="weekday">
              <input
                type="checkbox"
                checked={days.includes(d)}
                aria-invalid={error ? true : undefined}
                aria-label={WEEKDAY_NAMES[i]}
                onChange={(e) => onChange(e.target.checked ? [...days, d].sort((a, b) => a - b) : days.filter((x) => x !== d))}
              />
              <span aria-hidden="true">{label}</span>
            </label>
          );
        })}
      </div>
      {error && (
        <span id={`${id}-e`} className="error">
          <AlertIcon size={14} /> {error}
        </span>
      )}
    </fieldset>
  );
}

export function TimezoneSelect({ value, onChange, error }: { value: string; onChange: (tz: string) => void; error?: string }) {
  const options = useMemo(() => timezones(value).map((tz) => ({ value: tz, label: tz.replaceAll("_", " ") })), [value]);
  return <Select label="Time zone" value={value} onChange={(e) => onChange(e.target.value)} options={options} error={error} />;
}

export function WindowFields({ value: w, onChange, errors }: { value: DastWindow; onChange: (w: DastWindow) => void; errors: Record<string, string> }) {
  const complete = w.days.length > 0 && w.start && w.end && w.start !== w.end;
  return (
    <div className="window-fields">
      <WeekdayPicker legend="Starts on" days={w.days} onChange={(days) => onChange({ ...w, days })} error={errors.days} />
      <div className="form-row">
        <TextField label="From" type="time" value={w.start} onChange={(e) => onChange({ ...w, start: e.target.value })} error={errors.start} />
        <TextField label="To" type="time" value={w.end} onChange={(e) => onChange({ ...w, end: e.target.value })} error={errors.end} />
        <TimezoneSelect value={w.timezone} onChange={(timezone) => onChange({ ...w, timezone })} error={errors.timezone} />
      </div>
      <p className="small muted" role="status">
        {complete ? windowText(w) : "A time earlier than “From” is on the next day."}
      </p>
    </div>
  );
}

/** Label, value and a Copy button for something to publish or paste. */
export function CopyLine({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="copy-line">
      <span className="small muted">{label}</span>
      {children}
    </div>
  );
}
