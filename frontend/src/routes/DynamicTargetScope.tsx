import { useMemo, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { useDastCredentials, useDastTargetVersions, useUpdateDastTarget } from "../api/hooks/dast";
import { isApiError } from "../api/client";
import { fieldErrors } from "../api/errors";
import { flattenPages } from "../api/paging";
import { DAST_METHODS } from "../api/types";
import type { DastLimits } from "../api/types";
import { Pill } from "../components/Badges";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ChangeList, ScopeFacts, TargetText } from "../components/Dast";
import { focusFirstInvalid, TextArea, TextField } from "../components/Field";
import { AlertIcon, LockIcon, RefreshIcon } from "../components/Icons";
import { ActionError, ErrorState, SkeletonBlock } from "../components/States";
import { API_SPEC_MAX_BYTES, apiSpecText, changesData, configChanges, configToForm, formToConfig, validateConfig } from "../lib/dast";
import type { ConfigForm } from "../lib/dast";
import { formatBytes, formatDateTime, relativeTime, userName } from "../lib/format";
import { utf8Length } from "../lib/scanRules";
import { showToast } from "../lib/toast";
import { useTargetCtx, VoidsNote } from "./DynamicTarget";

// v0.9: what a scan of the target may do (DESIGN.md "Scope & limits"). Every save makes a new
// version and voids the approval, so the page says so and lists the change before it is saved.

export function TargetScope() {
  const { target: t, manage, dast } = useTargetCtx();
  // The version the form started from. A newer one must not replace what the user typed: saving
  // then answers VERSION_CONFLICT and the banner offers the reload.
  const [base, setBase] = useState(t);
  return (
    <div className="stack target-tab" style={{ gap: 16 }}>
      {!manage ? (
        <Card title={`Scope and limits (version ${t.version})`} titleId="scope-h">
          <div className="stack" style={{ gap: 12 }}>
            <ScopeFacts config={t.config} spec={t.api_spec} />
            <p className="note">
              <LockIcon size={14} />
              <span>{t.archived ? "An archived target can't be changed." : "Project owners, security leads and org admins can change it."}</span>
            </p>
          </div>
        </Card>
      ) : dast ? (
        <ScopeForm key={base.version} base={base} limits={dast.limits} onReload={() => setBase(t)} onSaved={setBase} />
      ) : (
        <SkeletonBlock label="the scope" lines={8} />
      )}
      <Versions />
    </div>
  );
}

function ScopeForm({
  base,
  limits,
  onReload,
  onSaved,
}: {
  base: ReturnType<typeof useTargetCtx>["target"];
  limits: DastLimits;
  onReload: () => void;
  onSaved: (t: ReturnType<typeof useTargetCtx>["target"]) => void;
}) {
  const { target: live, at } = useTargetCtx();
  const update = useUpdateDastTarget(at);
  const credentials = useDastCredentials(at, true);
  const [form, setForm] = useState<ConfigForm>(() => configToForm(base.config));
  // undefined: keep; null: remove; text: replace.
  const [spec, setSpec] = useState<string | null | undefined>(undefined);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLFormElement>(null);
  const set = (p: Partial<ConfigForm>) => setForm((f) => ({ ...f, ...p }));
  const config = useMemo(() => formToConfig(form), [form]);
  const valid = Object.values(config).every((v) => typeof v !== "number" || Number.isFinite(v));
  const changes = useMemo(() => (valid ? configChanges({ config: base.config }, { config }) : []), [base, config, valid]);
  const specChanged = spec !== undefined && !(spec === null && base.api_spec === null);
  const dirty = changes.length > 0 || specChanged || !valid;
  // Not while an own save is being taken over: the target is newer than the form for a moment.
  const conflict = (live.version !== base.version && !update.isPending && !update.isSuccess) || isApiError(update.error, "VERSION_CONFLICT");
  const voids = live.approval === "approved" || live.approval === "pending";
  const shown = { ...fieldErrors(update.error), ...errors };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!dirty || conflict) return;
    const v = validateConfig(config, limits, (credentials.data?.length ?? base.actors.length) > 0);
    if (typeof spec === "string") {
      if (!spec.trim()) v.api_spec = "Paste the description, or keep the current one.";
      else if (utf8Length(spec) > API_SPEC_MAX_BYTES) v.api_spec = `This is ${formatBytes(utf8Length(spec))}. The limit is ${formatBytes(API_SPEC_MAX_BYTES)}.`;
    }
    setErrors(v);
    if (Object.keys(v).length > 0) return focusFirstInvalid(ref.current);
    update.mutate(
      { version: base.version, ...(changes.length > 0 ? { config } : {}), ...(specChanged ? { api_spec: spec } : {}) },
      {
        onSuccess: (t) => {
          showToast({ tone: "success", message: `Saved as version ${t.version}.${voids ? " Active scans need a new approval." : ""}` });
          onSaved(t);
        },
        onError: () => focusFirstInvalid(ref.current),
      },
    );
  };

  const num = (field: "max_rps" | "max_connections" | "max_requests" | "max_minutes" | "min_endpoints", label: string, hint: string) => (
    <TextField label={label} type="number" min={field === "min_endpoints" ? 0 : 1} value={form[field]} onChange={(e) => set({ [field]: e.target.value })} error={shown[field]} hint={hint} />
  );
  const upTo = (n: number) => `Up to ${n.toLocaleString("en-US")} on this server.`;

  return (
    <form ref={ref} className="stack" style={{ gap: 16 }} onSubmit={submit} noValidate>
      {conflict && (
        <div className="banner banner-warning" role="alert">
          <RefreshIcon />
          <div className="stack" style={{ gap: 10 }}>
            <span>
              <strong>Someone changed this target.</strong> Reload to see it; your changes stay in the form until you do.
            </span>
            <div>
              <Button variant="primary" onClick={onReload} disabled={live.version === base.version}>
                Reload version {live.version}
              </Button>
            </div>
          </div>
        </div>
      )}
      <Card title="Scope" titleId="scope-h">
        <div className="form-grid">
          <div className="form-row">
            <TextArea
              label="Included paths"
              rows={4}
              className="textarea mono"
              spellCheck={false}
              value={form.include}
              onChange={(e) => set({ include: e.target.value })}
              error={shown.include_paths}
              hint="One per line. Each covers everything below it; / is the whole site."
            />
            <TextArea
              label="Excluded paths"
              rows={4}
              className="textarea mono"
              spellCheck={false}
              value={form.exclude}
              onChange={(e) => set({ exclude: e.target.value })}
              error={shown.exclude_paths}
              hint="Never requested, whatever is included, such as /logout or /checkout."
            />
            <TextArea
              label="Start paths"
              rows={4}
              className="textarea mono"
              spellCheck={false}
              value={form.seed}
              onChange={(e) => set({ seed: e.target.value })}
              error={shown.seed_paths}
              hint="Pages no link leads to. Optional."
            />
          </div>
          <fieldset className="field" aria-describedby={shown.methods ? "methods-e" : "methods-h"}>
            <legend>Methods</legend>
            <div className="method-picks">
              {DAST_METHODS.map((m) => (
                <label key={m} className="check-row">
                  <input
                    type="checkbox"
                    className="check"
                    checked={form.methods.includes(m)}
                    aria-invalid={shown.methods ? true : undefined}
                    onChange={(e) => set({ methods: e.target.checked ? [...form.methods, m] : form.methods.filter((x) => x !== m) })}
                  />
                  <span>
                    <span className="mono">{m}</span>
                    {changesData(m) && <span className={m === "DELETE" ? "desc danger-text" : "desc"}>{m === "DELETE" ? "Removes data" : "Changes data"}</span>}
                  </span>
                </label>
              ))}
            </div>
            <span id="methods-h" className="hint">
              Passive scans send only GET, HEAD and OPTIONS, whatever is chosen here.
            </span>
            {shown.methods && (
              <span id="methods-e" className="error">
                <AlertIcon size={14} /> {shown.methods}
              </span>
            )}
          </fieldset>
        </div>
      </Card>

      <Card title="Limits per scan" titleId="limits-h">
        <div className="form-grid">
          <div className="form-row">
            {num("max_rps", "Requests per second", upTo(limits.max_rps))}
            {num("max_connections", "Connections", upTo(limits.max_connections))}
            {num("max_requests", "Requests", upTo(limits.max_requests))}
            {num("max_minutes", "Minutes", upTo(limits.max_minutes))}
            {num("min_endpoints", "Fewest endpoints", "Reaching fewer fails the gate. Reaching none always does.")}
          </div>
          <label className="check-row">
            <input type="checkbox" className="check" checked={form.allow_invalid_tls} onChange={(e) => set({ allow_invalid_tls: e.target.checked })} />
            <span>
              <strong>Accept an invalid TLS certificate</strong>
              <span className="desc">For a test system with a self-signed certificate. Someone between Warden and the target could then read the credentials.</span>
            </span>
          </label>
        </div>
      </Card>

      <Card title="Sign-in check" titleId="auth-h">
        <div className="form-grid">
          <label className="check-row">
            <input type="checkbox" className="check" checked={form.authOn} onChange={(e) => set({ authOn: e.target.checked })} />
            <span>
              <strong>Check that the scan is signed in</strong>
              <span className="desc">
                Warden asks for this page now and then. Without it a scan that was signed out would look clean, so targets with credentials need one.
              </span>
            </span>
          </label>
          {form.authOn && (
            <div className="form-row">
              <TextField label="Path" className="mono" value={form.authPath} onChange={(e) => set({ authPath: e.target.value })} hint="Answers only when signed in, such as /api/me." />
              <TextField label="Status" type="number" min={200} max={299} value={form.authStatus} onChange={(e) => set({ authStatus: e.target.value })} />
              <TextField label="Text in the body" value={form.authBody} maxLength={200} onChange={(e) => set({ authBody: e.target.value })} hint="Optional. For pages that answer 200 either way." />
            </div>
          )}
          {shown.auth_check && (
            <p className="field-error" role="alert">
              <AlertIcon size={14} /> {shown.auth_check}
            </p>
          )}
        </div>
      </Card>

      <SpecCard base={base} spec={spec} setSpec={setSpec} error={shown.api_spec} />

      <Card title="Save" titleId="save-h">
        <div className="stack" style={{ gap: 12 }}>
          {!dirty ? (
            <p className="muted">Nothing changed yet.</p>
          ) : (
            <>
              {changes.length > 0 && <ChangeList changes={changes} label="Changes that will be saved" />}
              {specChanged && <p className="small">{spec === null ? "The API description is removed." : "The API description is replaced."}</p>}
            </>
          )}
          {(dirty || voids) && <VoidsNote target={live} />}
          <ActionError error={isApiError(update.error, "VERSION_CONFLICT") ? null : update.error} />
          <div className="row">
            <Button type="submit" variant="primary" busy={update.isPending} disabled={!dirty || conflict}>
              {dirty && voids ? "Save and void the approval" : "Save as a new version"}
            </Button>
            {dirty && (
              <Button
                disabled={update.isPending}
                onClick={() => {
                  setForm(configToForm(base.config));
                  setSpec(undefined);
                  setErrors({});
                }}
              >
                Discard changes
              </Button>
            )}
          </div>
        </div>
      </Card>
    </form>
  );
}

/** The description is text: a chosen file is read here, shown, and sent only on Save. */
function SpecCard({ base, spec, setSpec, error }: { base: ReturnType<typeof useTargetCtx>["target"]; spec: string | null | undefined; setSpec: (s: string | null | undefined) => void; error?: string }) {
  const file = useRef<HTMLInputElement>(null);
  const [fileError, setFileError] = useState<string>();
  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    // Before reading: a huge file would only freeze the tab.
    if (f.size > API_SPEC_MAX_BYTES) return setFileError(`${f.name} is ${formatBytes(f.size)}. The limit is ${formatBytes(API_SPEC_MAX_BYTES)}.`);
    try {
      setSpec(new TextDecoder("utf-8", { fatal: true }).decode(await f.arrayBuffer()));
      setFileError(undefined);
    } catch {
      setFileError(`${f.name} isn't UTF-8 text.`);
    }
  };
  const removed = spec === null;
  return (
    <Card title="API description" titleId="spec-h">
      <div className="form-grid">
        <p>
          {base.api_spec ? (
            <>
              <TargetText max={300}>{apiSpecText(base.api_spec)}</TargetText>
              {removed && <strong> · will be removed</strong>}
            </>
          ) : (
            "None. API scans and scenario drafts need one: OpenAPI 2 or 3 (JSON or YAML), or a GraphQL schema."
          )}
        </p>
        <input ref={file} type="file" hidden accept=".json,.yaml,.yml,.graphql,.gql,.txt" onChange={(e) => void pick(e)} />
        <div className="row">
          <Button onClick={() => file.current?.click()}>Choose a file…</Button>
          {typeof spec !== "string" && <Button onClick={() => setSpec("")}>Paste text</Button>}
          {base.api_spec && spec === undefined && <Button onClick={() => setSpec(null)}>Remove</Button>}
          {spec !== undefined && (
            <Button
              onClick={() => {
                setSpec(undefined);
                setFileError(undefined);
              }}
            >
              {base.api_spec ? "Keep the current one" : "Cancel"}
            </Button>
          )}
        </div>
        {typeof spec === "string" && (
          <TextArea
            label="Description text"
            rows={10}
            className="textarea mono"
            wrap="off"
            spellCheck={false}
            value={spec}
            onChange={(e) => setSpec(e.target.value)}
            error={error}
            hint={`${formatBytes(utf8Length(spec))} of ${formatBytes(API_SPEC_MAX_BYTES)}. Warden checks it when you save. It must be one file: links to other documents aren't followed.`}
          />
        )}
        {fileError && (
          <p className="field-error" role="alert">
            <AlertIcon size={14} /> {fileError}
          </p>
        )}
      </div>
    </Card>
  );
}

function Versions() {
  const { target: t, at } = useTargetCtx();
  const versions = useDastTargetVersions(at);
  const items = flattenPages(versions.data?.pages);
  return (
    <Card title="Versions" titleId="versions-h" flush>
      {versions.isPending ? (
        <SkeletonBlock label="versions" lines={3} />
      ) : versions.isError ? (
        <ErrorState error={versions.error} onRetry={() => void versions.refetch()} what="the versions" />
      ) : (
        <>
          <ol className="rule-versions" aria-labelledby="versions-h">
            {items.map((v, i) => {
              const prev = items[i + 1];
              return (
                <li key={v.version} className="rule-version">
                  <div className="rule-version-head">
                    <strong>Version {v.version}</strong>
                    {v.version === t.version && <Pill tone="success">Current</Pill>}
                    <span className="muted small">
                      {userName(v.created_by)} · <span title={formatDateTime(v.created_at)}>{relativeTime(v.created_at)}</span>
                    </span>
                  </div>
                  {prev ? (
                    <ChangeList changes={configChanges(prev, v)} label={`Changes in version ${v.version}`} />
                  ) : (
                    <span className="small muted">{versions.hasNextPage ? "Older versions not loaded" : "First version"}</span>
                  )}
                  <details>
                    <summary>Everything this version allows</summary>
                    <ScopeFacts config={v.config} spec={v.api_spec} actors={v.actors} />
                  </details>
                </li>
              );
            })}
          </ol>
          {versions.hasNextPage && (
            <div className="list-more">
              <Button size="sm" busy={versions.isFetchingNextPage} onClick={() => void versions.fetchNextPage()}>
                {versions.isFetchingNextPage ? "Loading…" : "Load older versions"}
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
