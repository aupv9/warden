import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { useCreateDastTarget, useDastOrg, useDastTargets } from "../api/hooks/dast";
import { fieldErrors } from "../api/errors";
import { DAST_ENVIRONMENTS } from "../api/types";
import type { DastTarget } from "../api/types";
import { DotMark, ScanStatusMark } from "../components/Badges";
import { Button, ButtonLink } from "../components/Button";
import { Card } from "../components/Card";
import { DastStateBanner, EnvironmentTag, TargetText } from "../components/Dast";
import { focusFirstInvalid, TextField } from "../components/Field";
import { AlertIcon, BackIcon, PlusIcon } from "../components/Icons";
import { ActionError, EmptyState, ErrorState, ForbiddenState, SkeletonRows } from "../components/States";
import { Table } from "../components/Table";
import { useOrgCtx } from "../layout/OrgLayout";
import { dastTargetHref, dastTargetsHref, ENVIRONMENT_LABELS, ENVIRONMENT_TEXT, PROFILE_LABELS, readiness, scanHref, suggestKey, TARGET_KEY_RE, validateTargetForm } from "../lib/dast";
import type { TargetForm } from "../lib/dast";
import { relativeTime } from "../lib/format";
import { can } from "../lib/permissions";
import { showToast } from "../lib/toast";
import { usePageTitle } from "../lib/usePageTitle";
import { useProjectCtx } from "./projectCtx";

// v0.9: a project's dynamic targets (DESIGN.md "Dynamic targets (project)"). The base URL is text
// everywhere, never a link.

export function DynamicTargetsTab() {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  usePageTitle(`Dynamic targets · ${project.name}`);
  const [archived, setArchived] = useState(false);
  const dast = useDastOrg(orgId);
  const targets = useDastTargets(orgId, project.id, archived);
  const manage = can("manage_dast_targets", org.role, project.my_role) && !project.archived_at;
  const add = manage ? (
    <ButtonLink to={`${dastTargetsHref(orgId, project.id)}/new`} variant="primary">
      <PlusIcon /> New target
    </ButtonLink>
  ) : undefined;

  return (
    <div className="page-body">
      <DastStateBanner org={dast.data} />
      <div className="row-between tab-intro">
        <p className="comp-intro muted">
          Running applications this project owns, tested from the outside. A target gets its first request after you prove that you control its
          host, and an attack only after a security lead approved the scope.
        </p>
        {add}
      </div>
      <Card
        title="Targets"
        titleId="targets-h"
        flush
        actions={
          <label className="check-row small">
            <input type="checkbox" className="check" checked={archived} onChange={(e) => setArchived(e.target.checked)} />
            <span>Show archived</span>
          </label>
        }
      >
        {targets.isPending ? (
          <SkeletonRows label="dynamic targets" />
        ) : targets.isError ? (
          <ErrorState error={targets.error} onRetry={() => void targets.refetch()} what="the dynamic targets" />
        ) : targets.data.length === 0 ? (
          <EmptyState title="No dynamic targets yet" action={add}>
            {manage
              ? "Add the address of a staging or preview system to scan it from the outside."
              : project.archived_at
                ? "This project is archived, so none can be added."
                : "Project owners, security leads and org admins can add one."}
          </EmptyState>
        ) : (
          <Table
            caption="Dynamic targets"
            head={
              <tr>
                <th>Target</th>
                <th>Environment</th>
                <th>State</th>
                <th className="num">Open issues</th>
                <th>Last scan</th>
              </tr>
            }
          >
            {targets.data.map((t) => (
              <TargetRow key={t.id} target={t} />
            ))}
          </Table>
        )}
      </Card>
      {!manage && !project.archived_at && (targets.data?.length ?? 0) > 0 && (
        <p className="small muted">Project owners, security leads and org admins can add and change targets.</p>
      )}
    </div>
  );
}

function TargetRow({ target: t }: { target: DastTarget }) {
  const { orgId } = useOrgCtx();
  const ready = readiness(t);
  return (
    <tr>
      <td>
        <div className="stack" style={{ gap: 2 }}>
          <Link className="row-link" to={dastTargetHref(orgId, t.project_id, t.id)}>
            {t.name}
          </Link>
          <span className="mono small muted">
            <TargetText>{t.base_url}</TargetText>
          </span>
        </div>
      </td>
      <td data-label="Environment">
        <EnvironmentTag environment={t.environment} />
      </td>
      <td data-label="State">
        <DotMark tone={ready.tone}>{ready.label}</DotMark>
      </td>
      <td data-label="Open issues" className="num">
        {/* Only a key of the contract's form goes into a link. */}
        {t.open_issues > 0 && TARGET_KEY_RE.test(t.key) ? (
          <Link to={`/orgs/${orgId}/projects/${t.project_id}/issues?${new URLSearchParams({ dast_target: t.key })}`}>{t.open_issues}</Link>
        ) : (
          t.open_issues
        )}
      </td>
      <td data-label="Last scan">
        {t.last_scan ? (
          <span className="row">
            <Link to={scanHref(orgId, t.project_id, t.last_scan.id)}>
              {PROFILE_LABELS[t.last_scan.profile]} {relativeTime(t.last_scan.created_at)}
            </Link>
            <ScanStatusMark status={t.last_scan.status} />
          </span>
        ) : (
          <span className="muted">Never</span>
        )}
      </td>
    </tr>
  );
}

export function NewDynamicTarget() {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  usePageTitle("New dynamic target");
  const navigate = useNavigate();
  const create = useCreateDastTarget(orgId, project.id);
  const [form, setForm] = useState<TargetForm>({ name: "", key: "", base_url: "", environment: "" });
  const [keyEdited, setKeyEdited] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLFormElement>(null);
  const shown = { ...fieldErrors(create.error), ...errors };
  const set = (p: Partial<TargetForm>) => setForm((f) => ({ ...f, ...p }));

  if (!can("manage_dast_targets", org.role, project.my_role) || project.archived_at)
    return (
      <div className="page-body">
        <ForbiddenState orgName={org.name} backTo={dastTargetsHref(orgId, project.id)} />
      </div>
    );

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = validateTargetForm(form);
    setErrors(v);
    if (Object.keys(v).length > 0 || !form.environment) return focusFirstInvalid(ref.current);
    create.mutate(
      { name: form.name.trim(), key: form.key, base_url: form.base_url.trim().replace(/\/$/, ""), environment: form.environment },
      {
        onSuccess: (t) => {
          showToast({ tone: "success", message: `${t.name} added. Prove that you control its host next.` });
          void navigate(dastTargetHref(orgId, project.id, t.id));
        },
        onError: () => focusFirstInvalid(ref.current),
      },
    );
  };

  return (
    <div className="page-body rule-page">
      <Link to={dastTargetsHref(orgId, project.id)} className="back-link">
        <BackIcon size={14} /> Dynamic targets
      </Link>
      <Card title="New dynamic target" titleId="new-target-h">
        <form ref={ref} className="form-grid" onSubmit={submit} noValidate>
          <TextField
            label="Name"
            value={form.name}
            maxLength={100}
            autoComplete="off"
            onChange={(e) => set({ name: e.target.value, ...(keyEdited ? {} : { key: suggestKey(e.target.value) }) })}
            error={shown.name}
            placeholder="Storefront staging"
          />
          <TextField
            label="Key"
            value={form.key}
            className="mono"
            maxLength={40}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            onChange={(e) => {
              setKeyEdited(true);
              set({ key: e.target.value });
            }}
            error={shown.key}
            hint="In CI and in issue filters. It can't change later."
          />
          <TextField
            label="Address"
            value={form.base_url}
            className="mono"
            inputMode="url"
            maxLength={512}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="https://staging.example.com"
            onChange={(e) => set({ base_url: e.target.value })}
            error={shown.base_url}
            hint="Scheme, host and port only. Scans never leave this address, and it can't change later."
          />
          <fieldset className="field" aria-describedby={shown.environment ? "env-e" : undefined}>
            <legend>Environment</legend>
            <div className="choices">
              {DAST_ENVIRONMENTS.map((x) => (
                <label key={x} className="choice-card">
                  <input
                    type="radio"
                    name="environment"
                    checked={form.environment === x}
                    aria-invalid={shown.environment ? true : undefined}
                    onChange={() => set({ environment: x })}
                  />
                  <span>
                    <strong>{ENVIRONMENT_LABELS[x]}</strong>
                    <span className="desc">{ENVIRONMENT_TEXT[x]}</span>
                  </span>
                </label>
              ))}
            </div>
            {shown.environment && (
              <span id="env-e" className="error">
                <AlertIcon size={14} /> {shown.environment}
              </span>
            )}
          </fieldset>
          <p className="note">
            <span>Warden sends nothing to this address until you prove that you control the host. The scope starts with safe defaults you can change.</span>
          </p>
          <ActionError error={create.error} overrides={{ CONFLICT: "This project already has a target with this key. Choose another key." }} />
          <div className="dialog-actions">
            <ButtonLink to={dastTargetsHref(orgId, project.id)}>Cancel</ButtonLink>
            <Button type="submit" variant="primary" busy={create.isPending}>
              Add target
            </Button>
          </div>
        </form>
      </Card>
    </div>
  );
}
