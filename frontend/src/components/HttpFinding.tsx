import { Link } from "react-router";
import { useRetestIssue } from "../api/hooks/dast";
import type { HttpEvidence, HttpLocation, Issue, IssueSummary, OrgRole } from "../api/types";
import { useProject } from "../api/hooks/projects";
import { useOrgCtx } from "../layout/OrgLayout";
import { dastTargetKey, endpointText, isDastIssue, RELATED_TEXT, scanHref } from "../lib/dast";
import { TOOL_LABELS } from "../lib/format";
import { can } from "../lib/permissions";
import { showToast } from "../lib/toast";
import { visibleText } from "../lib/visibleText";
import { DotMark, Pill, SeverityMark, StatusMark } from "./Badges";
import { Button } from "./Button";
import { Card } from "./Card";
import { TargetBlock, TargetText } from "./Dast";
import { RefreshIcon } from "./Icons";
import { ActionError } from "./States";
import { Table } from "./Table";

// v0.9: an issue a dynamic scan found (DESIGN.md "Issue list and issue page").
//
// Security: every string in `issue.http` was chosen by the scanned application. It is shown through
// TargetText / TargetBlock only: React text with control and bidirectional characters written
// out. Never HTML, never an href, never auto-linked.

/** "Dynamic", beside the title. */
export function DastTag() {
  return (
    <span className="tag dast-tag" title="Found by a dynamic scan of a running application">
      Dynamic
    </span>
  );
}

const CONFIDENCE: Record<HttpLocation["confidence"], { label: string; text: string }> = {
  high: { label: "High", text: "Confirmed by how the application answered." },
  medium: { label: "Medium", text: "Likely, not proven. Check it by hand." },
  low: { label: "Low", text: "A hint. It never fails the pipeline gate." },
};
const LIST_MAX = 50;

export function HttpFindingCards({ issue }: { issue: Issue }) {
  if (!isDastIssue(issue)) return null;
  const h = issue.http;
  return (
    <>
      <Card title="Where" titleId={`where-${issue.id}`}>
        {h && (h.method || h.path) ? (
          <dl className="kv">
            <dt>Request</dt>
            <dd className="mono">
              <TargetText max={600}>{`${h.method} ${h.path}`.trim()}</TargetText>
            </dd>
            {h.param && (
              <>
                <dt>Parameter</dt>
                <dd className="mono">
                  <TargetText>{h.param}</TargetText>
                </dd>
              </>
            )}
            {h.url_count !== null && (
              <>
                <dt>Seen on</dt>
                <dd>
                  {h.url_count.toLocaleString("en-US")} page{h.url_count === 1 ? "" : "s"}
                </dd>
              </>
            )}
            <Confidence http={h} />
          </dl>
        ) : (
          <dl className="kv">
            <dt>Where</dt>
            <dd>The whole target, not one page</dd>
            {h && <Confidence http={h} />}
          </dl>
        )}
      </Card>
      {h?.evidence && h.evidence.steps.length > 0 && <StepsCard id={issue.id} evidence={h.evidence} />}
      {h?.evidence && <EvidenceCard id={issue.id} evidence={h.evidence} />}
      <RelatedCard issue={issue} />
    </>
  );
}

function Confidence({ http: h }: { http: HttpLocation }) {
  const c = CONFIDENCE[h.confidence] ?? CONFIDENCE.low;
  return (
    <>
      <dt>Confidence</dt>
      <dd>
        <strong>{c.label}.</strong> <span className="muted">{c.text}</span>
      </dd>
    </>
  );
}

/** A scenario's steps: which one didn't answer as expected, in words. */
function StepsCard({ id, evidence: ev }: { id: string; evidence: HttpEvidence }) {
  return (
    <Card title="Steps" titleId={`steps-${id}`} flush>
      <Table
        caption="Scenario steps, expected and actual"
        head={
          <tr>
            <th>Step</th>
            <th>Request</th>
            <th>Expected</th>
            <th>Actual</th>
            <th>Result</th>
          </tr>
        }
      >
        {ev.steps.slice(0, LIST_MAX).map((s, i) => (
          <tr key={i} className={s.ok ? undefined : "step-failed"}>
            <td>
              <strong>
                <TargetText max={80}>{s.id}</TargetText>
              </strong>{" "}
              <span className="muted small">
                as <TargetText max={80}>{s.actor || "anonymous"}</TargetText>
              </span>
            </td>
            <td data-label="Request" className="mono small">
              <TargetText max={300}>{s.request}</TargetText>
            </td>
            <td data-label="Expected">
              <TargetText max={300}>{s.expected}</TargetText>
            </td>
            <td data-label="Actual">
              <TargetText max={300}>{s.actual}</TargetText>
            </td>
            <td data-label="Result">{s.ok ? <DotMark tone="neutral">As expected</DotMark> : <DotMark tone="danger">Not as expected</DotMark>}</td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

const headerText = (h: HttpEvidence["request_headers"]) =>
  Object.entries(h)
    .slice(0, LIST_MAX)
    // One line each: a line break inside a value is written out, or it could pass for a header.
    .map(([k, v]) => `${visibleText(k, { max: 100 })}: ${visibleText(v, { max: 500 })}`)
    .join("\n");

function EvidenceCard({ id, evidence: ev }: { id: string; evidence: HttpEvidence }) {
  const request = [visibleText(ev.request_line || ev.url, { max: 1000 }), headerText(ev.request_headers)].filter(Boolean).join("\n");
  const response = [ev.status ? `Status ${ev.status}` : "", headerText(ev.response_headers)].filter(Boolean).join("\n");
  return (
    <Card title="Evidence" titleId={`evidence-${id}`}>
      <div className="stack" style={{ gap: 12 }}>
        <p className="note">
          <span>This comes from the scanned application. Warden shows it as text; don't follow links in it. ⟨U+202E⟩ stands for a character you couldn't see.</span>
        </p>
        {ev.url && (
          <div className="evidence-part">
            <h3>Address</h3>
            <p className="mono small">
              <TargetText max={1000}>{ev.url}</TargetText>
            </p>
          </div>
        )}
        {ev.attack && (
          <div className="evidence-part">
            <h3>What the scan sent</h3>
            <TargetBlock text={ev.attack} label="What the scan sent" />
          </div>
        )}
        {ev.match && (
          <div className="evidence-part">
            <h3>What gave it away</h3>
            <TargetBlock text={ev.match} label="The matched part of the answer" />
          </div>
        )}
        {(request || response) && (
          <details>
            <summary>Request and answer</summary>
            <div className="stack" style={{ gap: 12 }}>
              {request && <TargetBlock text={request} label="Request" max={20_000} />}
              {response && <TargetBlock text={response} label="Answer" max={20_000} />}
            </div>
          </details>
        )}
      </div>
    </Card>
  );
}

function RelatedCard({ issue }: { issue: Issue }) {
  const { orgId } = useOrgCtx();
  if (issue.related.length === 0) return null;
  return (
    <Card title="Maybe the cause in code" titleId={`related-${issue.id}`} flush>
      <p className="related-intro small muted">Suggestions: issues that Warden found in the source of this project. They may have nothing to do with it.</p>
      <ul className="hook-list">
        {issue.related.map((r) => (
          <li key={r.id} className="hook-row">
            <span className="hook-main">
              <Link to={`/orgs/${orgId}/issues/${encodeURIComponent(r.id)}`}>
                <span className="mono small">{r.key}</span> {visibleText(r.title)}
              </Link>
              <span className="small muted">
                {RELATED_TEXT[r.reason] ?? RELATED_TEXT.cwe} · {TOOL_LABELS[r.tool]}
              </span>
            </span>
            <span className="row small">
              <SeverityMark severity={r.severity} />
              <StatusMark status={r.status} />
            </span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** Retest: only this rule, on this endpoint. The server says whether it would accept one. */
export function RetestAction({ issue }: { issue: Issue }) {
  const { orgId, org } = useOrgCtx();
  const project = useProject(orgId, issue.project_id);
  const retest = useRetestIssue(orgId);
  if (!isDastIssue(issue)) return null;
  const role: OrgRole = org.role;
  const allowed = can("run_dast", role, project.data?.my_role);
  const why = !allowed ? "Project owners, developers and security leads can retest." : !issue.can_retest ? "It can't be retested in its current state, or its target isn't ready for a scan." : null;
  return (
    <div className="retest">
      <Button
        busy={retest.isPending}
        disabled={why !== null}
        aria-describedby={why ? `retest-${issue.id}` : undefined}
        onClick={() => retest.mutate(issue.id, { onSuccess: () => showToast({ tone: "success", message: `Retest of ${issue.key} queued. The issue changes when it ends.` }) })}
      >
        <RefreshIcon size={14} /> Retest
      </Button>
      {why && (
        <span id={`retest-${issue.id}`} className="small muted">
          {why}
        </span>
      )}
      {retest.data && (
        <span role="status" className="small">
          Retest queued. <Link to={scanHref(orgId, issue.project_id, retest.data.id)}>Open the scan</Link>
        </span>
      )}
      <ActionError error={retest.error} />
    </div>
  );
}

/** The issue list's place of a dynamic finding. */
export function dastWhere(i: IssueSummary): string {
  return endpointText(i.http_method, i.http_path) || `Target ${dastTargetKey(i.target)}`;
}
