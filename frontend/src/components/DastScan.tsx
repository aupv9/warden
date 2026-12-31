import { Link } from "react-router";
import { useDastScenarios } from "../api/hooks/dast";
import { useIssue } from "../api/hooks/issues";
import type { DastScanInfo, DastSummary, Scan } from "../api/types";
import { useOrgCtx } from "../layout/OrgLayout";
import { AUTH_TEXT, blockedRows, dastTargetHref, GATE_PROBLEM_TEXT, gateProblem, PROFILE_LABELS, scenarioResult, TRUNCATED_TEXT } from "../lib/dast";
import { durationBetween, formatDuration } from "../lib/format";
import { DotMark, Pill } from "./Badges";
import { ScenarioResultMark, TargetText } from "./Dast";
import { Banner } from "./States";

// v0.9: what the scan panel and the scan history say of a dynamic scan (DESIGN.md "Scans tab and
// the scan panel"). Warnings, reasons and leftovers quote the target: text only.

/** Target and profile, where other scans show a file. */
export function DastLine({ dast }: { dast: DastScanInfo }) {
  return (
    <span className="scan-image">
      <Pill>Dynamic</Pill>
      <span>
        {dast.target_name} · {PROFILE_LABELS[dast.profile]}
        {dast.retest_issue_id && " retest"}
      </span>
    </span>
  );
}

export function DastScanDetails({ scan: s, dast }: { scan: Scan; dast: DastScanInfo }) {
  const { orgId } = useOrgCtx();
  const running = s.status === "queued" || s.status === "running";
  return (
    <div className="stack scan-dast" style={{ gap: 14 }}>
      <dl className="kv">
        <dt>Target</dt>
        <dd>
          <Link to={dastTargetHref(orgId, s.project_id, dast.target_id)}>{dast.target_name}</Link>{" "}
          <span className="mono small muted">
            <TargetText>{dast.base_url}</TargetText>
          </span>
        </dd>
        <dt>Profile</dt>
        <dd>
          {PROFILE_LABELS[dast.profile]}, version {dast.version}
        </dd>
        {dast.retest_issue_id && <RetestOf id={dast.retest_issue_id} />}
        {s.status === "running" && (
          <>
            <dt>Running for</dt>
            <dd>{formatDuration(durationBetween(s.started_at, new Date().toISOString()))}</dd>
          </>
        )}
      </dl>
      {running && <p className="small muted">Requests and blocked counts show when the scan ends.</p>}
      {dast.summary && <Outcome scan={s} dast={dast} summary={dast.summary} />}
    </div>
  );
}

function RetestOf({ id }: { id: string }) {
  const { orgId } = useOrgCtx();
  const issue = useIssue(orgId, id);
  return (
    <>
      <dt>Retest of</dt>
      <dd>
        <Link to={`/orgs/${orgId}/issues/${encodeURIComponent(id)}`}>{issue.data?.key ?? "the issue"}</Link>
        <span className="muted"> · only that rule, on that endpoint</span>
      </dd>
    </>
  );
}

const n = (x: number) => x.toLocaleString("en-US");

function Outcome({ scan, dast, summary: s }: { scan: Scan; dast: DastScanInfo; summary: DastSummary }) {
  const auth = AUTH_TEXT[s.auth] ?? AUTH_TEXT.failed;
  const blocked = blockedRows(s.blocked);
  const few = s.endpoints < s.min_endpoints;
  // A retest looks at one issue; the gate isn't its business.
  const problem = dast.retest_issue_id ? null : gateProblem(scan.status, s);
  return (
    <>
      {s.truncated && (
        <Banner tone="warning" title="Cut short.">
          The scan ended early because {TRUNCATED_TEXT[s.truncated] ?? "it was stopped"}. A scan that was cut short fixes no issue and doesn't pass the gate.
        </Banner>
      )}
      <dl className="kv">
        <dt>Requests</dt>
        <dd>
          <strong className="num">{n(s.requests)}</strong> sent
        </dd>
        <dt>Endpoints</dt>
        <dd>
          <strong className="num">{n(s.endpoints)}</strong> reached
          {s.min_endpoints > 0 && <span className={few ? "warn-text" : "muted"}> (at least {n(s.min_endpoints)} asked for)</span>}
        </dd>
        <dt>Sign-in</dt>
        <dd>
          <DotMark tone={auth.tone}>{auth.label}</DotMark>
        </dd>
        <dt>Blocked</dt>
        <dd>
          {blocked.length === 0 ? (
            <span className="muted">None</span>
          ) : (
            <ul className="blocked-list">
              {blocked.map((b) => (
                <li key={b.reason}>
                  <strong className="num">{n(b.count)}</strong> {b.label}
                  {b.text && <span className="muted small"> {b.text}</span>}
                </li>
              ))}
            </ul>
          )}
        </dd>
      </dl>
      {s.warnings.length > 0 && (
        <section aria-label="Warnings">
          <h3>Warnings</h3>
          <ul className="plain-list small">
            {s.warnings.slice(0, 50).map((w, i) => (
              <li key={i}>
                <TargetText max={400}>{w}</TargetText>
              </li>
            ))}
          </ul>
        </section>
      )}
      {(s.scenarios.length > 0 || dast.profile === "scenario") && <Outcomes scan={scan} dast={dast} summary={s} />}
      {problem && problem !== "truncated" && (
        <Banner tone="warning" title="The pipeline gate fails.">
          {GATE_PROBLEM_TEXT[problem]}
        </Banner>
      )}
    </>
  );
}

function Outcomes({ scan, dast, summary: s }: { scan: Scan; dast: DastScanInfo; summary: DastSummary }) {
  const { orgId } = useOrgCtx();
  // Titles are nicer than keys; a deleted scenario keeps its key.
  const list = useDastScenarios({ orgId, projectId: scan.project_id, targetId: dast.target_id });
  const count = (r: string) => s.scenarios.filter((x) => scenarioResult(x.result) === scenarioResult(r)).length;
  const left = s.scenarios.flatMap((x) => x.leftover.map((text) => ({ key: x.key, text })));
  if (s.scenarios.length === 0) return <p className="warn-text">No scenario ran, so this scan proves nothing about your rules.</p>;
  return (
    <section aria-label="Scenarios" className="stack" style={{ gap: 10 }}>
      <div className="row-between">
        <h3>Scenarios</h3>
        <span className="small muted">
          {count("passed")} passed · {count("violated")} violated · {count("inconclusive")} inconclusive
        </span>
      </div>
      <ul className="outcome-list">
        {s.scenarios.map((x) => {
          const r = scenarioResult(x.result);
          const known = list.data?.find((y) => y.key === x.key);
          return (
            <li key={x.key} className={`outcome outcome-${r.tone}`}>
              <div className="row-between">
                <strong>{known ? <Link to={dastTargetHref(orgId, scan.project_id, dast.target_id, `scenarios/${encodeURIComponent(known.id)}`)}>{known.title}</Link> : x.key}</strong>
                <ScenarioResultMark result={x.result} />
              </div>
              <span className="small muted">
                <span className="mono">{x.key}</span> version {x.version}. {r.text}
              </span>
              {x.reason && (
                <span className="small">
                  Why: <TargetText max={400}>{x.reason}</TargetText>
                </span>
              )}
              {x.asserts.length > 0 && (
                <ul className="asserts small">
                  {x.asserts.map((a) => (
                    <li key={a.id}>
                      <span className="mono">
                        <TargetText max={80}>{a.id}</TargetText>
                      </span>{" "}
                      <ScenarioResultMark result={a.result} />
                    </li>
                  ))}
                </ul>
              )}
            </li>
          );
        })}
      </ul>
      {left.length > 0 && (
        <Banner tone="warning" title="Test data was left on the target.">
          These clean-up steps failed. Remove it by hand.
          <ul className="plain-list small">
            {left.map((x, i) => (
              <li key={i}>
                <span className="mono">{x.key}</span>: <TargetText max={300}>{x.text}</TargetText>
              </li>
            ))}
          </ul>
        </Banner>
      )}
    </section>
  );
}
