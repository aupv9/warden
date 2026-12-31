import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Link, useSearchParams } from "react-router";
import { BAD_DOWNLOAD_URL, IN_PROGRESS, SBOM_GONE, useCancelScan, useScan, useScans, useSbomDownload } from "../api/hooks/scans";
import { useScanRules } from "../api/hooks/scanRules";
import { flattenPages } from "../api/paging";
import type { Limits, SbomFormat, SbomFormatParam, Scan, UploadKind } from "../api/types";
import { DastLine, DastScanDetails } from "../components/DastScan";
import { DotMark, Pill, ScanStatusMark, ToolStatusMark } from "../components/Badges";
import { Button, ButtonLink } from "../components/Button";
import { Card } from "../components/Card";
import { DownloadIcon, UploadIcon } from "../components/Icons";
import { LoadMore, Table } from "../components/Table";
import { ActionError, EmptyState, ErrorState, SkeletonBlock, SkeletonRows } from "../components/States";
import { useOrgCtx } from "../layout/OrgLayout";
import {
  durationBetween,
  formatBytes,
  formatDateTime,
  formatDuration,
  relativeTime,
  TOOL_LABELS,
  userName,
} from "../lib/format";
import { dastTargetHref } from "../lib/dast";
import { isDastKey } from "../lib/issueFilters";
import { commitsText, HISTORY_TARGET } from "../lib/history";
import { IMPORT_FORMAT_LABELS, importCountsText, importSourceText, isImportTool, scanToolLabel } from "../lib/imports";
import { isImageTarget } from "../lib/intel";
import { pulledFromText } from "../lib/registries";
import { isPullFailure, isRejected, scanErrorMessages } from "../lib/scanErrors";
import { can } from "../lib/permissions";
import { ranRules, SCAN_RULE_TOOL_LABELS } from "../lib/scanRules";
import { showToast } from "../lib/toast";
import { NewScan, useLimits } from "./NewScan";
import type { NewScanMode } from "./NewScan";
import { useProjectCtx } from "./projectCtx";

export function ProjectScansTab() {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  const [params, setParams] = useSearchParams();
  const scans = useScans(orgId, project.id);
  const history = flattenPages(scans.data?.pages);
  const archived = !!project.archived_at;
  // An archived project takes no new scans (the API answers 409 PROJECT_ARCHIVED).
  const canRun = can("run_scan", org.role, project.my_role) && !archived;
  const picker = useRef<HTMLInputElement>(null);
  // ?new=image or ?new=pull opens the New scan card on that kind (a link can point at it).
  const [kind, setKind] = useState<NewScanMode>(() => {
    const k = params.get("new");
    return k === "image" || k === "pull" ? k : "source";
  });
  // v0.7 wave 2: "Pull again" from a failed pulled scan fills Image from a registry with its reference.
  const [pullSeed, setPullSeed] = useState<{ ref: string; n: number } | null>(null);
  const pullAgain = canRun
    ? (ref: string) => {
        setKind("pull");
        setPullSeed((prev) => ({ ref, n: (prev?.n ?? 0) + 1 }));
      }
    : undefined;

  // The right-hand card shows the scan named in ?scan=, else the newest one still in progress.
  const selectedId =
    params.get("scan") ?? history.find((s) => IN_PROGRESS.includes(s.status) || s.status === "pending_upload")?.id;
  const select = (id: string | null) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (id) next.set("scan", id);
        else next.delete("scan");
        return next;
      },
      { replace: true },
    );
  // "Upload a new …" from a rejected scan reopens the picker for the same kind of file. The
  // switch renders first (flushSync) so the picker's `accept` already matches.
  const openPicker = canRun
    ? (k: UploadKind = "source") => {
        if (k !== kind) flushSync(() => setKind(k));
        picker.current?.click();
      }
    : undefined;

  return (
    <div className="page-body">
      <div className="grid grid-2">
        {canRun ? (
          <NewScan pickerRef={picker} kind={kind} setKind={setKind} pullSeed={pullSeed} onStarted={(scan) => select(scan.id)} />
        ) : archived ? (
          <Card title="New scan" titleId="new-scan-h">
            <div className="dropzone is-disabled" aria-hidden="true">
              <UploadIcon size={22} />
              <span>Uploads are turned off</span>
            </div>
            <p className="muted" style={{ marginTop: 12 }}>
              This project is archived, so it doesn't take new scans. Its issues and scan history stay readable.
              {can("create_archive_project", org.role) && (
                <>
                  {" "}
                  <Link to={`/orgs/${orgId}/projects/${project.id}/settings#archive`}>Unarchive it in Settings</Link> to scan
                  again.
                </>
              )}
            </p>
          </Card>
        ) : (
          <Card title="New scan" titleId="new-scan-h">
            <p className="muted">
              Only project owners, developers and security leads can run scans. Ask a project owner for the developer
              role if you need to upload code.
            </p>
          </Card>
        )}
        <ScanPanel scanId={selectedId} canRun={canRun} onUploadNew={openPicker} onPullAgain={pullAgain} onClear={() => select(null)} />
      </div>

      <Card title="Scan history" titleId="history-h" flush>
        {scans.isPending ? (
          <SkeletonRows label="scan history" />
        ) : scans.isError ? (
          <ErrorState error={scans.error} onRetry={() => void scans.refetch()} what="the scan history" />
        ) : history.length === 0 ? (
          <NoScansYet onUpload={openPicker ? () => openPicker("source") : undefined} />
        ) : (
          <>
            <Table
              caption="Scan history"
              head={
                <tr>
                  <th>Started</th>
                  <th>File</th>
                  <th>By</th>
                  <th>Status</th>
                  <th className="num">New</th>
                  <th className="num">Fixed</th>
                  <th className="num">Reopened</th>
                  <th className="num">Duration</th>
                </tr>
              }
            >
              {history.map((s) => (
                <HistoryRow key={s.id} scan={s} selected={s.id === selectedId} onSelect={() => select(s.id)} />
              ))}
            </Table>
            <LoadMore
              hasNext={!!scans.hasNextPage}
              loading={scans.isFetchingNextPage}
              onLoad={() => void scans.fetchNextPage()}
              shown={history.length}
              noun="scans"
              label="Load older scans"
            />
          </>
        )}
      </Card>
    </div>
  );
}

/** Shared with the project's Issues tab. Viewers see the text without the button. */
export function NoScansYet({ onUpload, uploadTo }: { onUpload?: () => void; uploadTo?: string }) {
  return (
    <EmptyState
      icon={<UploadIcon size={18} />}
      title="No scans yet"
      action={
        onUpload ? (
          <Button variant="primary" onClick={onUpload}>
            Upload a .zip
          </Button>
        ) : uploadTo ? (
          <ButtonLink variant="primary" to={uploadTo}>
            Upload a .zip
          </ButtonLink>
        ) : undefined
      }
    >
      Upload a .zip of the source to run the first scan. Issues appear here when it finishes.
    </EmptyState>
  );
}

function historyStatus(s: Scan, limits: Limits): { pill: React.ReactNode; note?: string } {
  if (isRejected(s)) return { pill: <DotMark tone="danger">Rejected</DotMark>, note: scanErrorMessages(s.error_code!, limits).short };
  if (s.status === "failed")
    return { pill: <DotMark tone="danger">Failed</DotMark>, note: s.error_code ? scanErrorMessages(s.error_code, limits).short : undefined };
  if (s.status === "queued") return { pill: <ScanStatusMark status="queued">Queued · waiting for a worker</ScanStatusMark> };
  if (s.status === "partial" && s.dast?.summary?.truncated) return { pill: <ScanStatusMark status="partial">Partial · cut short</ScanStatusMark> };
  if (s.status === "partial") return { pill: <ScanStatusMark status="partial">Partial · a scanner failed</ScanStatusMark> };
  return { pill: <ScanStatusMark status={s.status} /> };
}

/** v0.3: an image scan's kind and the image it scanned (the reference given at upload, else the
 *  repository its issues are tracked under). Text from the uploader, shown as text. */
function ImageLine({ scan: s, pulledFrom = true }: { scan: Scan; pulledFrom?: boolean }) {
  return (
    <span className="scan-image">
      <Pill>Image</Pill>
      <span className="mono pull-ref" title={s.image_ref && s.image_ref !== s.target ? `Issues tracked under ${s.target}` : undefined}>
        {s.image_ref || s.target}
      </span>
      {/* v0.7 wave 2: the worker pulled it (by digest) instead of an upload. */}
      {s.pulled && pulledFrom && <span className="muted pulled-from">{pulledFromText(s)}</span>}
    </span>
  );
}

/** v0.8: an import scan (another tool's report, from `warden import` in CI): the tool and its
 *  category. Both come from the uploader, shown as text. */
function ImportLine({ scan: s }: { scan: Scan }) {
  return (
    <span className="scan-image">
      <Pill>Imported</Pill>
      {s.import && <span className="import-source">{importSourceText(s.import)}</span>}
    </span>
  );
}

/** v0.8: what an import read: the format and the tool's version, then (once processed) results
 *  read, dropped and screened, each said in words. */
function ImportDetails({ imp }: { imp: NonNullable<Scan["import"]> }) {
  const counts = importCountsText(imp);
  return (
    <div className="stack small">
      <div className="scan-image-line">
        <span className="scan-image">
          <Pill>Imported</Pill>
          <span className="import-source">{importSourceText(imp)}</span>
        </span>
        <span className="muted">
          {IMPORT_FORMAT_LABELS[imp.format] ?? imp.format}
          {imp.tool_version && (
            <>
              {" · version "}
              <span className="mono">{imp.tool_version}</span>
            </>
          )}
        </span>
      </div>
      {counts && (
        <>
          <ul className="import-counts" aria-label="What the import read">
            <li>{counts.results}</li>
            <li>{counts.dropped}</li>
            <li>{counts.screened}</li>
          </ul>
          <p className="faint import-note">
            Dropped: results Warden refused (a path outside the source root, or over a limit). Screened: strings left out
            because they looked like secrets; Gitleaks checked every text and path from the report before anything was stored.
          </p>
        </>
      )}
      <span className="muted">An import fixes only issues of its own tool and category, never those Warden's scanners found.</span>
    </div>
  );
}

/** v0.4 wave 2: a history scan (a git bundle from `warden scan --history`) and how many commits
 *  Gitleaks read. */
function HistoryLine({ scan: s }: { scan: Scan }) {
  return (
    <span className="scan-image">
      <Pill>Git history</Pill>
      {s.history && <span className="muted history-commits">{commitsText(s.history.commits)}</span>}
    </span>
  );
}

function HistoryRow({ scan: s, selected, onSelect }: { scan: Scan; selected: boolean; onSelect: () => void }) {
  const limits = useLimits();
  const finished = s.status === "completed" || s.status === "partial";
  const dash = <span className="muted">–</span>;
  const status = historyStatus(s, limits);
  const duration = durationBetween(s.started_at ?? s.queued_at ?? s.created_at, s.finished_at);
  return (
    <tr className={selected ? "selected" : undefined}>
      <td className="nowrap">
        <button type="button" className="row-button" onClick={onSelect} aria-pressed={selected}>
          {formatDateTime(s.created_at)}
        </button>
      </td>
      <td data-label="File" className="mono" style={{ fontSize: 13, wordBreak: "break-all" }}>
        {/* A pulled image has no file of its own: its reference (below) says what was scanned. */}
        {!s.pulled && s.file_name}
        {s.kind === "image" && <ImageLine scan={s} />}
        {s.kind === "history" && <HistoryLine scan={s} />}
        {s.kind === "import" && <ImportLine scan={s} />}
        {s.dast && <DastLine dast={s.dast} />}
      </td>
      <td data-label="By">
        <span className="nowrap">{userName(s.created_by)}</span>
        {s.via_token && (
          <span className="via-token" title={`API token wdn_${s.via_token.prefix}_…`}>
            via token {s.via_token.name}
          </span>
        )}
      </td>
      <td data-label="Status">
        <span className="row" style={{ display: "inline-flex" }}>
          {status.pill}
          {status.note && (
            <span className="muted" style={{ fontSize: 13 }}>
              {status.note}
            </span>
          )}
        </span>
      </td>
      <td data-label="New" className="num">
        {finished ? <strong>{s.stats.new}</strong> : dash}
      </td>
      <td data-label="Fixed" className="num">
        {finished ? s.stats.fixed : dash}
      </td>
      <td data-label="Reopened" className="num">
        {finished ? s.stats.reopened : dash}
      </td>
      <td data-label="Duration" className="num nowrap">
        {formatDuration(duration)}
      </td>
    </tr>
  );
}

function ScanPanel({
  scanId,
  canRun,
  onUploadNew,
  onPullAgain,
  onClear,
}: {
  scanId: string | undefined;
  canRun: boolean;
  onUploadNew?: (kind: UploadKind) => void;
  /** v0.7 wave 2: fill Image from a registry with this reference. */
  onPullAgain?: (ref: string) => void;
  onClear: () => void;
}) {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  const limits = useLimits();
  const scan = useScan(orgId, scanId);
  const cancel = useCancelScan(orgId);

  if (!scanId) {
    return (
      <Card title="Scan progress" titleId="panel-h">
        <p className="muted">No scan is running. Start one, or pick a scan in the history to see each scanner.</p>
      </Card>
    );
  }
  if (scan.isPending) {
    return (
      <Card title="Scan" titleId="panel-h">
        <SkeletonBlock label="scan" />
      </Card>
    );
  }
  if (scan.isError) {
    return (
      <Card title="Scan" titleId="panel-h">
        <ErrorState error={scan.error} onRetry={() => void scan.refetch()} what="this scan" />
      </Card>
    );
  }

  const s = scan.data;
  const runs = s.tool_runs ?? [];
  const done = runs.filter((r) => r.status !== "queued" && r.status !== "running").length;
  const total = runs.length || s.tools.length;
  const inProgress = IN_PROGRESS.includes(s.status) || s.status === "pending_upload";
  const rejected = isRejected(s);
  const failedTool = runs.find((r) => r.status === "failed" || r.status === "timeout");
  const errorText = s.error_code ? scanErrorMessages(s.error_code, limits) : undefined;
  const duration = durationBetween(s.started_at ?? s.queued_at ?? s.created_at, s.finished_at);
  // An image scan's issues are its target's: "View issues" opens them filtered to that image;
  // a history scan's are under Git history (?source=history).
  const issuesLink = `/orgs/${orgId}/projects/${project.id}/issues${
    s.kind === "image" && isImageTarget(s.target)
      ? `?${new URLSearchParams({ target: s.target })}`
      : s.kind === "history"
        ? `?${new URLSearchParams({ source: "history" })}`
        : s.kind === "import"
          ? // v0.8: the imported tool's issues (all its categories; the tag on each says which tool).
            `?${new URLSearchParams(s.import && isImportTool(s.import.tool) ? { source: "import", external_tool: s.import.tool } : { source: "import" })}`
          : s.dast && isDastKey(s.dast.target_key)
            ? `?${new URLSearchParams({ dast_target: s.dast.target_key })}`
            : ""
  }`;
  const history = s.kind === "history";
  const imported = s.kind === "import";

  const dynamic = s.kind === "dast";

  const pullFailed = isPullFailure(s);
  const title = pullFailed
    ? "Pull failed"
    : rejected
    ? s.kind === "image"
      ? "Image rejected"
      : history
        ? "Bundle rejected"
        : imported
          ? "Report rejected"
          : "Archive rejected"
    : s.status === "cancelled"
      ? imported
        ? "Import cancelled"
        : "Scan cancelled"
      : s.status === "failed"
        ? imported
          ? "Import failed"
          : "Scan failed"
        : inProgress
          ? "Scan in progress"
          : "Scan finished";

  const pill = rejected ? (
    <DotMark tone="danger">Rejected</DotMark>
  ) : s.status === "running" ? (
    <ScanStatusMark status="running">{`Running · ${done} of ${total} done`}</ScanStatusMark>
  ) : s.status === "queued" ? (
    <ScanStatusMark status="queued">Queued · waiting for a worker</ScanStatusMark>
  ) : s.status === "partial" && s.dast?.summary?.truncated ? (
    <ScanStatusMark status="partial">Partial · cut short</ScanStatusMark>
  ) : s.status === "partial" && failedTool ? (
    <ScanStatusMark status="partial">
      {`Partial · ${scanToolLabel(s, failedTool.tool)} ${failedTool.status === "timeout" ? "timed out" : "failed"}`}
    </ScanStatusMark>
  ) : (
    <ScanStatusMark status={s.status} />
  );

  return (
    <Card
      title={title}
      titleId="panel-h"
      actions={<span aria-live="polite">{pill}</span>}
    >
      <div className="stack" style={{ gap: 14 }}>
        <p className="muted" style={{ fontSize: 13 }}>
          {s.pulled ? (
            <>
              {pulledFromText(s)}
              {s.file_size > 0 && <> · {formatBytes(s.file_size)}</>}
            </>
          ) : dynamic ? (
            "Dynamic scan"
          ) : (
            <>
              <span className="mono">{s.file_name}</span> · {formatBytes(s.file_size)}
            </>
          )}
          {s.status === "cancelled"
            ? ` · cancelled ${formatDateTime(s.finished_at)}${duration !== null ? `, after ${formatDuration(duration)}` : ""}`
            : inProgress
              ? ` · started ${relativeTime(s.started_at ?? s.created_at)} by ${userName(s.created_by)}`
              : ` · ${formatDuration(duration)} · by ${userName(s.created_by)}`}
        </p>
        {history && (
          <div className="scan-image-line small">
            <span className="scan-image">
              <Pill>Git history</Pill>
              {s.history && <span>{commitsText(s.history.commits)} scanned</span>}
            </span>
            {s.target === HISTORY_TARGET && <span className="muted">Issues tracked under Git history</span>}
            {s.history?.truncated && (
              <p className="warn-text history-truncated">
                Only the newest {commitsText(s.history.commits)} were scanned (the server's limit).
              </p>
            )}
          </div>
        )}
        {imported && s.import && <ImportDetails imp={s.import} />}
        {s.dast && <DastScanDetails scan={s} dast={s.dast} />}
        {s.kind === "image" && (
          <p className="scan-image-line small">
            <ImageLine scan={s} pulledFrom={false} />
            {s.target && s.image_ref && s.image_ref !== s.target && (
              <span className="muted">
                Issues tracked under <span className="mono">{s.target}</span>
              </span>
            )}
          </p>
        )}
        {s.status === "running" && (
          <div className="progress" role="progressbar" aria-label="Scanners finished" aria-valuemin={0} aria-valuemax={total} aria-valuenow={done}>
            <div style={{ width: `${total ? (done / total) * 100 : 0}%` }} />
          </div>
        )}
        {errorText && (s.status === "failed" || s.status === "cancelled") && (
          <div className="banner banner-error" role="status">
            <div className="stack" style={{ gap: 6 }}>
              <strong>{errorText.full.split(". ")[0]}.</strong>
              {errorText.full.split(". ").length > 1 && <span>{errorText.full.split(". ").slice(1).join(". ")}</span>}
              <span className="mono" style={{ fontSize: 12 }}>
                {s.error_code}
              </span>
            </div>
          </div>
        )}
        {runs.length > 0 && !rejected && (
          <Table
            caption={imported ? "Imported tool" : "Scanners"}
            stack={false}
            head={
              <tr>
                <th>{imported ? "Tool" : "Scanner"}</th>
                <th>Status</th>
                <th className="num">Findings</th>
                <th className="num">Time</th>
              </tr>
            }
          >
            {runs.map((r) => (
              <tr key={r.tool}>
                <td>
                  {/* v0.8: an import's run names the imported tool, not "external". */}
                  <strong>{scanToolLabel(s, r.tool)}</strong>{" "}
                  {r.tool_version && (
                    <span className="mono muted" style={{ fontSize: 12 }}>
                      {r.tool_version}
                    </span>
                  )}
                  {r.error && (
                    <div className="muted" style={{ fontSize: 12 }}>
                      {r.error}
                    </div>
                  )}
                </td>
                <td>
                  <ToolStatusMark status={r.status} />
                </td>
                <td className="num">{r.findings_count ?? "–"}</td>
                <td className="num nowrap">{formatDuration(r.duration_ms)}</td>
              </tr>
            ))}
          </Table>
        )}
        {(s.status === "completed" || s.status === "partial") && (
          <p>
            <strong>{s.stats.new}</strong> new · {s.stats.fixed} fixed · {s.stats.reopened} reopened · {s.stats.total}{" "}
            findings in total
          </p>
        )}
        {s.org_rules.length > 0 && !rejected && <OrgRulesRan scan={s} />}
        {s.sbom && (s.status === "completed" || s.status === "partial") && <SbomRow scan={s} sbom={s.sbom} />}
        {(rejected || pullFailed) && <p className="muted">Nothing was scanned and no issues changed.</p>}
        {history && (rejected || s.status === "failed" || s.status === "cancelled") && (
          <p className="muted small">History scans run from CI with warden scan --history; run the job again once it is fixed.</p>
        )}
        {imported && (rejected || s.status === "failed" || s.status === "cancelled") && (
          <p className="muted small">Imports run from CI with warden import; run the job again once it is fixed.</p>
        )}
        {s.status === "cancelled" && <p className="muted">A cancelled scan doesn't change any issue.</p>}
        <ActionError error={cancel.error} overrides={{ CONFLICT: "This scan already finished." }} />
        <div className="row" style={{ justifyContent: "flex-end" }}>
          {!inProgress && (
            <button type="button" className="btn-link" onClick={onClear}>
              Close
            </button>
          )}
          {inProgress && (dynamic ? can("run_dast", org.role, project.my_role) : canRun) && (
            <Button onClick={() => cancel.mutate(s.id)} busy={cancel.isPending}>
              Cancel scan
            </Button>
          )}
          {s.dast && !inProgress && (
            <ButtonLink to={dastTargetHref(orgId, project.id, s.dast.target_id)}>Open target</ButtonLink>
          )}
          {(s.status === "completed" || s.status === "partial") && (
            <ButtonLink variant="primary" to={issuesLink}>
              View issues
            </ButtonLink>
          )}
          {(rejected || s.status === "cancelled" || s.status === "failed") && s.pulled && onPullAgain && s.image_ref && (
            <Button variant="primary" onClick={() => onPullAgain(s.image_ref!)}>
              Pull again
            </Button>
          )}
          {(rejected || s.status === "cancelled" || s.status === "failed") && onUploadNew && s.kind !== "history" && !imported && !dynamic && !s.pulled && (
            <Button variant="primary" onClick={() => onUploadNew(s.kind as UploadKind)}>
              {s.kind === "image" ? "Upload a new .tar" : "Upload a new .zip"}
            </Button>
          )}
        </div>
      </div>
    </Card>
  );
}

/** v0.6: the org's own rules this scan ran, at the version it ran. A rule that still exists links
 *  to its page (by id); a deleted one is its rule id as text. v0.7: the rule that ran is found by
 *  `scan_rule_id`, so one deleted and added again with the same key reads as deleted (scans
 *  from before v0.7 fall back to scanner and rule id; see ranRules). Only these rules' issues
 *  can be fixed by this scan. */
function OrgRulesRan({ scan: s }: { scan: Scan }) {
  const { orgId } = useOrgCtx();
  const rules = useScanRules(orgId);
  const ran = ranRules(s.org_rules, rules.data?.items);
  return (
    <div className="scan-org-rules small">
      <strong>
        Org rules · {s.org_rules.length}
      </strong>
      <ul aria-label="Org rules this scan ran">
        {ran.map(({ ref, rule }) => (
          <li key={`${ref.tool}:${ref.rule_id}`}>
            {rule ? (
              <Link to={`/orgs/${orgId}/settings/scan-rules/${rule.id}`}>{rule.name}</Link>
            ) : (
              <span className="muted">{rules.data ? "Deleted rule" : "Rule"}</span>
            )}{" "}
            <span className="mono faint">{ref.rule_id}</span>
            <span className="muted">
              {" "}
              · {SCAN_RULE_TOOL_LABELS[ref.tool] ?? ref.tool} · version {ref.version}
              {rule && rule.version !== ref.version && ` (now ${rule.version})`}
            </span>
          </li>
        ))}
      </ul>
      <span className="faint">Issues from an org rule are fixed only by scans that run it.</span>
    </div>
  );
}

const SBOM_FORMATS: { format: SbomFormat; param: SbomFormatParam; label: string; ext: string }[] = [
  { format: "cyclonedx-json", param: "cyclonedx", label: "CycloneDX", ext: "cdx.json" },
  { format: "spdx-json", param: "spdx", label: "SPDX", ext: "spdx.json" },
];

/** v0.3: the scan's SBOM; v0.4: one button per file the scan has (CycloneDX, SPDX). Each click
 *  asks for a fresh 5-minute link and hands it to the browser as a download; the page never
 *  opens or shows the file. */
function SbomRow({ scan: s, sbom: meta }: { scan: Scan; sbom: NonNullable<Scan["sbom"]> }) {
  const { orgId } = useOrgCtx();
  const project = useProjectCtx();
  const cdx = useSbomDownload(orgId);
  const spdx = useSbomDownload(orgId);
  const downloads = { "cyclonedx-json": cdx, "spdx-json": spdx };
  // A server older than v0.4 sends no `formats`: it only ever stored CycloneDX.
  const have = meta.formats?.length ? meta.formats : (["cyclonedx-json"] as SbomFormat[]);
  const formats = SBOM_FORMATS.filter((f) => have.includes(f.format));
  const [last, setLast] = useState<SbomFormat | null>(null);
  const lastDownload = last ? downloads[last] : null;
  const what = `${meta.components.toLocaleString("en-US")} component${meta.components === 1 ? "" : "s"}`;
  return (
    <div className="sbom-box">
      <div className="sbom-row">
        <div className="sbom-text">
          <strong>Software bill of materials</strong>
          <span className="muted small">
            {`${formats.map((f) => f.label).join(" and ")} JSON · ${what} · ${formatBytes(meta.size)}${formats.length > 1 ? " (CycloneDX)" : ""}`}
          </span>
        </div>
        <div className="sbom-actions">
          {formats.map((f) => {
            const d = downloads[f.format];
            return (
              <Button
                key={f.format}
                size="sm"
                busy={d.isPending}
                onClick={() => {
                  setLast(f.format);
                  d.mutate(
                    { scanId: s.id, fileName: `${project.key.toLowerCase()}-${s.id.slice(0, 8)}.${f.ext}`, format: f.param },
                    { onSuccess: (m) => showToast({ tone: "success", message: `SBOM download started (${f.label}, ${what}, ${formatBytes(m.size)}).` }) },
                  );
                }}
              >
                <DownloadIcon /> {`Download SBOM (${f.label})`}
              </Button>
            );
          })}
        </div>
      </div>
      {lastDownload?.data && (
        <p className="faint small sbom-sum">
          {lastDownload.data.format === "spdx-json" ? "SPDX" : "CycloneDX"} SHA-256 <span className="mono">{lastDownload.data.sha256}</span>
        </p>
      )}
      <ActionError
        error={lastDownload?.error}
        overrides={{
          [SBOM_GONE]:
            last === "spdx-json"
              ? "This scan's SPDX file is no longer available. SBOMs are kept for a limited time; run a new scan to get one."
              : "This scan's SBOM is no longer available. SBOMs are kept for a limited time; run a new scan to get one.",
          [BAD_DOWNLOAD_URL]: "The server sent a download link Warden doesn't follow. Tell your operator.",
        }}
      />
    </div>
  );
}
