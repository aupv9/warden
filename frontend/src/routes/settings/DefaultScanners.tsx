import { useState } from "react";
import type { FormEvent } from "react";
import { fieldErrors } from "../../api/errors";
import { useUpdateProject } from "../../api/hooks/projects";
import type { Project } from "../../api/types";
import { Button } from "../../components/Button";
import { Card } from "../../components/Card";
import { ActionError } from "../../components/States";
import { ToolChecks } from "../../components/ToolChecks";
import { useOrgCtx } from "../../layout/OrgLayout";
import { switchedOffText } from "../../lib/format";
import { onlyScanners } from "../../lib/imports";
import { showToast } from "../../lib/toast";

/** The project's default scanners, for org admins and security leads: dropping a scanner weakens
 *  every scan, so project owners only read them (under General). */
export function DefaultScannersCard({ project: p }: { project: Project }) {
  const { orgId } = useOrgCtx();
  const update = useUpdateProject(orgId, p.id);
  const saved = onlyScanners(p.default_tools);
  const [draft, setDraft] = useState(saved);
  const removed = saved.filter((t) => !draft.includes(t));
  const changed = draft.join() !== saved.join();
  const server = fieldErrors(update.error);

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!changed || draft.length === 0) return;
    update.mutate(
      { default_tools: draft },
      {
        onSuccess: (r) => {
          setDraft(onlyScanners(r.default_tools));
          showToast({ tone: "success", message: `Default scanners of ${r.key} saved. New scans use them.` });
        },
      },
    );
  }

  return (
    <Card title="Default scanners" titleId="scanners-h" id="scanners">
      <form className="form-grid" onSubmit={submit} noValidate>
        <ToolChecks
          tools={draft}
          setTools={setDraft}
          disabled={update.isPending}
          legend={<span className="muted">What scans of source code run, here and in CI, unless a scan chooses its own.</span>}
          error={draft.length === 0 ? "Choose at least one scanner." : server.default_tools}
        />
        {/* Always in the page, so that a screen reader hears the warning when it appears. */}
        <div role="status">{removed.length > 0 && <p className="warn-text small">{switchedOffText(removed)}</p>}</div>
        <ActionError error={server.default_tools ? null : update.error} />
        <div className="row">
          <Button type="submit" variant="primary" busy={update.isPending} disabled={!changed || draft.length === 0}>
            Save scanners
          </Button>
          {changed && !update.isPending && <Button onClick={() => setDraft(saved)}>Undo changes</Button>}
        </div>
      </form>
    </Card>
  );
}
