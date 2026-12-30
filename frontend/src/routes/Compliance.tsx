import { Link, useSearchParams } from "react-router";
import { useCompliance } from "../api/hooks/compliance";
import { useProjects } from "../api/hooks/projects";
import { SEVERITIES } from "../api/types";
import type { Compliance, SeverityCounts } from "../api/types";
import { Card } from "../components/Card";
import { Select } from "../components/Field";
import { SeverityMark } from "../components/Badges";
import { PageHeader, Segmented } from "../components/PageHeader";
import { ErrorState, SkeletonRows } from "../components/States";
import { Table } from "../components/Table";
import { useOrgCtx } from "../layout/OrgLayout";
import { categoryHref, parseProjectParam, parseStandard, STANDARDS, total } from "../lib/compliance";
import { SEVERITY_LABELS } from "../lib/format";
import { plural } from "../lib/text";
import { usePageTitle } from "../lib/usePageTitle";

/** v0.8 wave 2, /orgs/:org/compliance: active issues per category of a standard, for every project
 *  the caller can see or one of them. */
export function CompliancePage() {
  usePageTitle("Compliance");
  const { orgId } = useOrgCtx();
  const [params, setParams] = useSearchParams();
  const standard = parseStandard(params.get("standard"));
  const projectId = parseProjectParam(params.get("project"));
  const projects = useProjects(orgId);
  const data = useCompliance(orgId, standard, projectId || undefined);
  const set = (key: string, value: string | null) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value) next.set(key, value);
        else next.delete(key);
        return next;
      },
      { replace: true },
    );
  const scope = projects.data?.find((p) => p.id === projectId)?.name ?? (projectId ? "one project" : "all projects you can see");

  return (
    <div className="page">
      <PageHeader title="Compliance" />
      <div className="page-body">
        <div className="filter-row" role="group" aria-label="Compliance filters">
          <Segmented label="Standard" as="group">
            {STANDARDS.map((s) => (
              <button
                key={s.id}
                type="button"
                aria-pressed={standard === s.id}
                className={standard === s.id ? "active" : undefined}
                onClick={() => set("standard", s.id === "owasp-2021" ? null : s.id)}
              >
                {s.label}
              </button>
            ))}
          </Segmented>
          <Select
            dense
            aria-label="Project"
            value={projectId}
            onChange={(e) => set("project", e.target.value || null)}
            options={[{ value: "", label: "All projects" }, ...(projects.data ?? []).map((p) => ({ value: p.id, label: `${p.key} · ${p.name}` }))]}
          />
        </div>
        <p className="faint small comp-intro">
          Active issues in {scope}, sorted into the standard's categories by their CWE and what found them. A category with no open issues means Warden found none that map to it, not
          that you comply: a scan can't check most of what a standard asks for.
        </p>
        {data.isPending ? (
          <Card flush>
            <SkeletonRows label="compliance" />
          </Card>
        ) : data.isError ? (
          <Card flush>
            <ErrorState error={data.error} onRetry={() => void data.refetch()} what="compliance" />
          </Card>
        ) : (
          <Categories orgId={orgId} data={data.data} project={projectId} />
        )}
      </div>
    </div>
  );
}

function Counts({ open }: { open: SeverityCounts }) {
  const sum = total(open);
  return (
    <>
      {SEVERITIES.map((s) => (
        <td key={s} data-label={SEVERITY_LABELS[s]} className={open[s] === 0 ? "num zero" : "num"}>
          {open[s] === 0 ? <span className="faint">0</span> : open[s].toLocaleString("en-US")}
        </td>
      ))}
      <td data-label="Open" className="num">
        {sum === 0 ? <span className="faint">0</span> : <strong>{sum.toLocaleString("en-US")}</strong>}
      </td>
    </>
  );
}

function Categories({ orgId, data, project }: { orgId: string; data: Compliance; project: string }) {
  const unmapped = total(data.unmapped);
  const linked = data.categories.some((c) => categoryHref(orgId, data.standard, c.id, project));
  const name = `${data.name} ${data.version}`.trim();
  return (
    <>
      <Card flush title={name} titleId="compliance-h" className="compliance-card">
        <Table
          caption={`${name}: open issues per category and severity`}
          head={
            <tr>
              <th scope="col">Category</th>
              {SEVERITIES.map((s) => (
                <th key={s} scope="col" className="num">
                  <SeverityMark severity={s} quiet />
                </th>
              ))}
              <th scope="col" className="num">
                Open
              </th>
            </tr>
          }
        >
          {data.categories.map((c) => {
            const href = categoryHref(orgId, data.standard, c.id, project);
            const label = (
              <>
                <span className="mono faint compliance-id">{c.id}</span> <span>{c.name}</span>
              </>
            );
            return (
              <tr key={c.id}>
                <th scope="row" className="row-head">
                  {href ? (
                    <Link to={href} className="row-link">
                      {label}
                    </Link>
                  ) : (
                    label
                  )}
                </th>
                <Counts open={c.open} />
              </tr>
            );
          })}
          <tr className="unmapped-row">
            <th scope="row" className="row-head">
              Not mapped to any category
            </th>
            <Counts open={data.unmapped} />
          </tr>
        </Table>
      </Card>
      <div className="stack compliance-notes" style={{ gap: 6 }}>
        {unmapped > 0 && (
          <p className="small">
            <strong>
              {plural(unmapped, "active issue")} {unmapped === 1 ? "isn't" : "aren't"} counted in any category above.
            </strong>{" "}
            <span className="muted">
              {unmapped === 1 ? "It has" : "They have"} no CWE, or one this standard doesn't list. {unmapped === 1 ? "It still needs" : "They still need"} fixing.
            </span>
          </p>
        )}
        <p className="faint small">
          An issue can count in more than one category, so the rows don't add up to the number of issues.
          {data.standard === "pci-dss-4" &&
            " PCI DSS names no CWEs: which ones belong to a class of requirement 6.2.4 is Warden's reading, and its last class counts every Critical and High issue."}
          {!linked && " The issue list has no filter for this standard, so these rows don't link to it."}
        </p>
      </div>
    </>
  );
}
