import { useQueries } from "@tanstack/react-query";
import { useId, useState } from "react";
import { Link } from "react-router";
import { api } from "../api/client";
import { useUpgrades } from "../api/hooks/compliance";
import { qk } from "../api/keys";
import { SEVERITIES } from "../api/types";
import type { Issue, Upgrade } from "../api/types";
import { SeverityMark } from "../components/Badges";
import { ButtonLink } from "../components/Button";
import { Card } from "../components/Card";
import { ChevronIcon, ChevronRightIcon } from "../components/Icons";
import { InfoTip } from "../components/InfoTip";
import { PathText } from "../components/PathText";
import { EmptyState, ErrorState, Skeleton, SkeletonRows } from "../components/States";
import { Table } from "../components/Table";
import { useOrgCtx } from "../layout/OrgLayout";
import { targetLabel } from "../lib/components";
import { total } from "../lib/compliance";
import { KEV_LABEL } from "../lib/intel";
import { can } from "../lib/permissions";
import { DEPENDENCY_LABELS, REACHABILITIES, REACHABILITY_LABELS, REACHABILITY_MEANING, REACHABILITY_RANKS } from "../lib/quality";
import { plural, visibleText } from "../lib/text";
import { useProjectCtx } from "./projectCtx";

/** The server's limits (contract). */
const MAX_ROWS = 200;
const MAX_IDS = 50;
/** Issues loaded per opened row: the endpoint gives ids only, so each one is a request. */
const PAGE = 10;

/** v0.8 wave 2, /orgs/:org/projects/:project/upgrades: which version each vulnerable package
 *  should move to, most severe first. */
export function ProjectUpgradesTab() {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  const list = useUpgrades(orgId, project.id);
  const items = list.data ?? [];
  const canScan = can("run_scan", org.role, project.my_role) && !project.archived_at;
  const fixable = items.filter((u) => u.recommended_version !== null);
  const without = items.length - fixable.length;

  if (list.isPending || list.isError || items.length === 0) {
    return (
      <div className="page-body">
        <Card flush aria-label="Upgrades">
          {list.isPending ? (
            <SkeletonRows label="upgrades" />
          ) : list.isError ? (
            <ErrorState error={list.error} onRetry={() => void list.refetch()} what="upgrades" />
          ) : (
            <EmptyState
              title="No packages to upgrade"
              action={canScan ? <ButtonLink to={`/orgs/${orgId}/projects/${project.id}/scans`}>Go to Scans</ButtonLink> : undefined}
            >
              No active issue in this project is about a vulnerable package. Packages come from the latest scans where Trivy ran.
            </EmptyState>
          )}
        </Card>
      </div>
    );
  }

  return (
    <div className="page-body">
      <p className="faint small comp-intro">
        <span className="with-tip">
          <span>
            {fixable.length > 0 ? `${plural(fixable.length, "package")} with a version to upgrade to` : "No package has a version to upgrade to"}
            {without > 0 && `, ${without.toLocaleString("en-US")} without`}. Most severe first.
          </span>
          <InfoTip about="this list">
            <p>
              <strong>Recommended.</strong> The lowest version that fixes every open issue of the package that has a fix. An issue without a fix stays open; open the
              row to see which. Read the release notes first: Warden doesn't check whether your code works with it.
            </p>
            {REACHABILITIES.map((r) => (
              <p key={r}>
                <strong>{REACHABILITY_LABELS[r]}.</strong> {REACHABILITY_MEANING[r]}
              </p>
            ))}
            <p>{REACHABILITY_RANKS}</p>
          </InfoTip>
        </span>
      </p>
      {without > 0 && (
        <p className="muted small comp-intro">
          <strong>No version to recommend</strong> means none of the package's open issues has a fixed version yet, or the versions can't be compared safely. Warden doesn't guess. Look in the issues for a workaround, replace the package, or request an exception.
        </p>
      )}
      <Card flush aria-label="Upgrades">
        <Table
          caption={`Upgrades for ${project.name}`}
          head={
            <tr>
              <th scope="col">Package</th>
              <th scope="col">Upgrade</th>
              <th scope="col">Used as</th>
              <th scope="col">Open issues</th>
            </tr>
          }
        >
          {items.map((u) => (
            <UpgradeRow key={[u.target, u.file_path, u.package_name, u.package_version].join("\u0000")} orgId={orgId} u={u} />
          ))}
        </Table>
        {items.length >= MAX_ROWS && (
          <div className="table-foot">
            <span>Showing the {MAX_ROWS} most severe packages. Upgrade these first; the rest follow.</span>
          </div>
        )}
      </Card>
    </div>
  );
}

function UpgradeRow({ orgId, u }: { orgId: string; u: Upgrade }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const n = total(u.open);
  const issues = plural(n, "issue");
  const fixes = u.recommended_version !== null;
  // An indirect package is upgraded through the dependency the project asks for.
  const via = u.dependency === "indirect" && (u.dependency_path?.length ?? 0) > 1 ? u.dependency_path![0]! : null;
  return (
    <>
      <tr>
        <td className="comp-cell">
          <span className="comp-name-line">
            <span className="comp-name">
              <PathText>{u.package_name}</PathText>
            </span>
            {u.kev && (
              <span className="tag tag-danger kev-tag" title={KEV_LABEL}>
                <span aria-hidden="true">KEV</span>
                <span className="visually-hidden">{KEV_LABEL}</span>
              </span>
            )}
          </span>
          <span className="comp-where faint small upgrade-where">
            <span>
              {u.target && <PathText>{targetLabel(u.target)}</PathText>}
              {u.target && u.file_path && " · "}
              {u.file_path && <PathText>{u.file_path}</PathText>}
            </span>
          </span>
        </td>
        <td data-label="Upgrade">
          {fixes ? (
            <span className="upgrade-versions">
              <PathText>{u.package_version}</PathText>
              <span aria-hidden="true">→</span>
              <span className="visually-hidden"> to </span>
              <strong>
                <PathText>{u.recommended_version!}</PathText>
              </strong>
            </span>
          ) : (
            <span className="upgrade-none">
              <PathText>{u.package_version}</PathText>
              <span className="muted small">No version to recommend</span>
            </span>
          )}
        </td>
        <td data-label="Used as">
          <span className="upgrade-used">
            <span>{u.dependency ? DEPENDENCY_LABELS[u.dependency] : <span className="faint">Unknown</span>}</span>
            {u.reachability && <span className="muted small">{REACHABILITY_LABELS[u.reachability]}</span>}
            {via && (
              <span className="muted small">
                Through <PathText>{via}</PathText>
              </span>
            )}
          </span>
        </td>
        <td data-label="Open issues">
          <button type="button" className="upgrade-toggle" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen(!open)}>
            {open ? <ChevronIcon /> : <ChevronRightIcon />}
            <span>{issues}</span>
            <span className="visually-hidden"> in {visibleText(u.package_name)}. Show them</span>
          </button>
          <span className="upgrade-sevs">
            {SEVERITIES.filter((s) => u.open[s] > 0).map((s) => (
              <SeverityMark key={s} severity={s} count={u.open[s]} quiet />
            ))}
          </span>
        </td>
      </tr>
      {open && (
        <tr className="expand-row" id={id}>
          <td colSpan={4}>
            <UpgradeIssues orgId={orgId} ids={u.issue_ids} count={n} upgradable={fixes} />
          </td>
        </tr>
      )}
    </>
  );
}

/** The package's issues, loaded when the row is opened: the list has only their ids. */
function UpgradeIssues({ orgId, ids, count, upgradable }: { orgId: string; ids: string[]; count: number; upgradable: boolean }) {
  const [shown, setShown] = useState(PAGE);
  const page = ids.slice(0, shown);
  const queries = useQueries({
    queries: page.map((id) => ({
      queryKey: qk.issue(orgId, id),
      queryFn: ({ signal }: { signal: AbortSignal }) => api<Issue>(`/orgs/${encodeURIComponent(orgId)}/issues/${encodeURIComponent(id)}`, { signal }),
    })),
  });
  const rest = ids.length - page.length;
  return (
    <div className="stack" style={{ gap: 8 }}>
      <ul className="upgrade-issues" aria-label="Issues of this package">
        {page.map((id, i) => {
          const q = queries[i]!;
          return (
            <li key={id}>
              {q.data ? (
                <>
                  <SeverityMark severity={q.data.severity} />
                  <span className="mono faint">{q.data.key}</span>
                  <Link to={`/orgs/${orgId}/issues/${encodeURIComponent(id)}`}>{q.data.title}</Link>
                  {upgradable && !q.data.fixed_version && <span className="warn-text small">No fix yet: stays open after this upgrade</span>}
                </>
              ) : q.isError ? (
                <Link to={`/orgs/${orgId}/issues/${encodeURIComponent(id)}`}>Open this issue</Link>
              ) : (
                <Skeleton width="60%" />
              )}
            </li>
          );
        })}
      </ul>
      {rest > 0 && (
        <div>
          <button type="button" className="btn-link" onClick={() => setShown(shown + PAGE)}>
            Show {Math.min(PAGE, rest)} more
          </button>
        </div>
      )}
      {rest <= 0 && count > ids.length && ids.length >= MAX_IDS && (
        <p className="faint small">Only the first {MAX_IDS} are listed here. The others are on the project's Issues tab.</p>
      )}
    </div>
  );
}
