import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router";
import { useCreateDastCredential, useDastCredentials, useDeleteDastCredential, useSignInTests, useUpdateDastCredential } from "../api/hooks/dast";
import type { SignInTest } from "../api/hooks/dast";
import { DAST_CREDENTIAL_KINDS } from "../api/types";
import type { DastCredential, DastCredentialKind, DastCredentialSecret } from "../api/types";
import { DotMark, Pill } from "../components/Badges";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { TargetText } from "../components/Dast";
import { Dialog } from "../components/Dialog";
import { focusFirstInvalid, Select, TextField } from "../components/Field";
import { AlertIcon, KeyIcon, LockIcon, PlusIcon, TrashIcon } from "../components/Icons";
import { ActionError, Banner, EmptyState, ErrorState, SkeletonRows } from "../components/States";
import { useOrgCtx } from "../layout/OrgLayout";
import { CREDENTIAL_ERROR_TEXT, CREDENTIAL_KIND_LABELS, credentialConfig, credentialForm, credentialSecret, credentialVoids, dastFieldErrors, dastTargetHref, SECRET_FIELDS, validateCredential } from "../lib/dast";
import type { CredentialForm } from "../lib/dast";
import { formatDateTime, relativeTime, userName } from "../lib/format";
import { can } from "../lib/permissions";
import { showToast } from "../lib/toast";
import { useTargetCtx } from "./DynamicTarget";
import { useProjectCtx } from "./projectCtx";

// v0.9: the users a scan can sign in as (DESIGN.md "Credentials"). Secrets are write-only: they
// live in the form's state, reach the request through a closure (hooks/dast.ts) and are dropped
// when the dialog closes. Nothing here puts one into a cache, a URL, storage or a message.

const MAX = 20;
/** The part of a kind's secret that names the account. */
const NAMED: Partial<Record<DastCredentialKind, string>> = { basic: "user name", login: "user name", oauth2_client_credentials: "client ID" };

export function TargetCredentials() {
  const { orgId, org } = useOrgCtx();
  const project = useProjectCtx();
  const { target: t, at, manage } = useTargetCtx();
  const mayRead = can("manage_dast_targets", org.role, project.my_role);
  const tests = useSignInTests(at);
  const list = useDastCredentials(at, mayRead, tests.running);
  const [dialog, setDialog] = useState<{ edit: DastCredential | null } | { remove: DastCredential } | null>(null);
  const { settle } = tests;
  useEffect(() => {
    if (list.data) settle(list.data);
  }, [list.data, list.dataUpdatedAt, settle]);

  if (!mayRead)
    return (
      <Card title="Credentials" titleId="cred-h">
        <EmptyState icon={<LockIcon size={18} />} title="Your role can't see credentials">
          {t.actors.length > 0 ? `Scans can act as ${t.actors.join(", ")}. ` : "This target has none. "}
          Project owners, security leads and org admins can manage them.
        </EmptyState>
      </Card>
    );

  const items = list.data ?? [];
  const needsCheck = t.config.auth_check === null;
  const add =
    manage && items.length < MAX ? (
      <Button variant="primary" onClick={() => setDialog({ edit: null })}>
        <PlusIcon /> Add credential
      </Button>
    ) : undefined;
  return (
    <div className="stack target-tab" style={{ gap: 16 }}>
      <p className="comp-intro muted">
        Users a scan can act as, called actors. Warden's proxy signs in and adds the session to each request, so the scanners never see a password or a
        token. Use test accounts made for this. Adding or deleting an actor, or changing how or as whom it signs in, makes a new version of the target: a
        running scan stops, and active scans need a new approval. A new password or client secret for the same user name or client ID doesn't. A new
        token, header or cookie value always does: Warden can't tell whose it is.
      </p>
      {needsCheck && manage && (
        <Banner tone="warning" title="Set the sign-in check first.">
          A target with credentials needs a page that tells whether a scan is signed in.{" "}
          <Link to={dastTargetHref(orgId, project.id, t.id, "scope")}>Open Scope &amp; limits</Link>
        </Banner>
      )}
      <Card title="Credentials" titleId="cred-h" flush actions={items.length > 0 ? add : undefined}>
        {list.isPending ? (
          <SkeletonRows label="credentials" rows={3} />
        ) : list.isError ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} what="the credentials" />
        ) : items.length === 0 ? (
          <EmptyState icon={<KeyIcon size={18} />} title="No credentials" action={add}>
            Scans run signed out and reach only public pages. Scenarios that compare two users need two actors.
          </EmptyState>
        ) : (
          <ul className="hook-list">
            {items.map((c) => (
              <CredentialRow
                key={c.id}
                credential={c}
                test={tests.tests[c.id]}
                testError={tests.start.variables?.id === c.id ? tests.start.error : null}
                testing={tests.start.isPending && tests.start.variables?.id === c.id}
                onTest={manage ? () => tests.start.mutate(c) : undefined}
                onEdit={manage ? () => setDialog({ edit: c }) : undefined}
                onRemove={manage ? () => setDialog({ remove: c }) : undefined}
              />
            ))}
          </ul>
        )}
      </Card>
      {manage && items.length >= MAX && <p className="small muted">A target has at most {MAX} credentials.</p>}
      <Dialog
        open={dialog !== null && "edit" in dialog}
        onClose={() => setDialog(null)}
        title={dialog && "edit" in dialog && dialog.edit ? `Change ${dialog.edit.actor}` : "Add credential"}
        className="dialog dialog-wide"
      >
        {dialog && "edit" in dialog && <CredentialDialog credential={dialog.edit} first={items.length === 0} onDone={() => setDialog(null)} />}
      </Dialog>
      <Dialog open={dialog !== null && "remove" in dialog} onClose={() => setDialog(null)} title={dialog && "remove" in dialog ? `Delete ${dialog.remove.actor}?` : ""}>
        {dialog && "remove" in dialog && <DeleteCredential credential={dialog.remove} onDone={() => setDialog(null)} />}
      </Dialog>
    </div>
  );
}

function kindDetail(c: DastCredential): string {
  switch (c.kind) {
    case "header":
      return c.config.header_name ?? "";
    case "cookie":
      return c.config.cookie_name ?? "";
    case "oauth2_client_credentials":
      return c.config.token_path ?? "";
    case "login":
      return c.config.login ? `POST ${c.config.login.path}` : "";
    default:
      return "";
  }
}

export function CredentialRow({
  credential: c,
  test,
  testing,
  testError,
  onTest,
  onEdit,
  onRemove,
}: {
  credential: DastCredential;
  test: SignInTest | undefined;
  testing: boolean;
  testError: unknown;
  onTest?: () => void;
  onEdit?: () => void;
  onRemove?: () => void;
}) {
  const busy = testing || test?.state === "running";
  return (
    <li className="hook-row">
      <div className="hook-main">
        <span className="hook-title">
          <strong className="mono">{c.actor}</strong>
          {c.is_default && <Pill>Default</Pill>}
          <span className="small muted">
            {CREDENTIAL_KIND_LABELS[c.kind]}
            {c.identity !== null && (
              <>
                {" as "}
                <TargetText max={5000}>{c.identity}</TargetText>
              </>
            )}
            {kindDetail(c) && (
              <>
                {" · "}
                <span className="mono">
                  <TargetText>{kindDetail(c)}</TargetText>
                </span>
              </>
            )}
          </span>
        </span>
        <span className="small muted hook-meta">
          {c.last_used_at ? (
            <span title={formatDateTime(c.last_used_at)}>Last used {relativeTime(c.last_used_at)}</span>
          ) : (
            "Never used"
          )}{" "}
          · added by {userName(c.created_by)}
        </span>
        <span className="small" role="status">
          {busy ? (
            <DotMark tone="accent" pulse>
              Signing in…
            </DotMark>
          ) : test?.state === "slow" ? (
            <span className="muted">Still running; the result shows here when it is done.</span>
          ) : c.last_error ? (
            <span className="danger-text">
              <AlertIcon size={13} /> {CREDENTIAL_ERROR_TEXT[c.last_error] ?? "The last sign-in failed."}
            </span>
          ) : test?.state === "done" ? (
            <DotMark tone="success">The sign-in works</DotMark>
          ) : c.last_used_at ? (
            <DotMark tone="success">The last sign-in worked</DotMark>
          ) : null}
        </span>
        <ActionError error={testError} />
      </div>
      <div className="hook-actions">
        {onTest && (
          <Button size="sm" busy={busy} onClick={onTest}>
            Test sign-in
          </Button>
        )}
        {onEdit && (
          <Button size="sm" onClick={onEdit}>
            Change…
          </Button>
        )}
        {onRemove && (
          <Button size="sm" onClick={onRemove} aria-label={`Delete ${c.actor}`}>
            <TrashIcon />
          </Button>
        )}
      </div>
    </li>
  );
}

export function CredentialDialog({ credential: c, first, onDone }: { credential: DastCredential | null; first: boolean; onDone: () => void }) {
  const { at, target: t } = useTargetCtx();
  const [form, setForm] = useState<CredentialForm>(() => credentialForm(c ?? undefined));
  const [secret, setSecret] = useState<DastCredentialSecret>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const ref = useRef<HTMLFormElement>(null);
  const set = (p: Partial<CredentialForm>) => setForm((f) => ({ ...f, ...p }));
  // The secret of one kind means nothing to another.
  const setKind = (kind: DastCredentialKind) => {
    set({ kind });
    setSecret({});
  };

  const config = credentialConfig(form);
  const moved = c !== null && (form.kind !== c.kind || JSON.stringify(config) !== JSON.stringify(credentialConfig(credentialForm(c))));
  const needSecret = c === null || moved;
  const typed = SECRET_FIELDS[form.kind].some((x) => !!secret[x.name]);
  const voids = (t.approval === "approved" || t.approval === "pending") && (c === null || credentialVoids(c, form, secret, moved));

  const create = useCreateDastCredential(at, () => ({
    actor: form.actor.trim(),
    is_default: form.is_default || first,
    kind: form.kind,
    config,
    secret: credentialSecret(form.kind, secret),
  }));
  const update = useUpdateDastCredential(at, c?.id ?? "", () => ({
    ...(form.is_default !== c?.is_default ? { is_default: form.is_default } : {}),
    ...(moved ? { kind: form.kind, config } : {}),
    ...(typed ? { secret: credentialSecret(form.kind, secret) } : {}),
  }));
  const mutation = c ? update : create;
  const shown = { ...dastFieldErrors(mutation.error), ...errors };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const v = validateCredential(form, secret, needSecret);
    setErrors(v);
    if (Object.keys(v).length > 0) return focusFirstInvalid(ref.current);
    mutation.mutate(undefined, {
      onSuccess: () => {
        setSecret({});
        showToast({ tone: "success", message: c ? `${form.actor} saved.` : `${form.actor} added. Test the sign-in before you scan.` });
        onDone();
      },
      onError: () => focusFirstInvalid(ref.current),
    });
  };

  return (
    <form ref={ref} className="form-grid" onSubmit={submit} noValidate autoComplete="off">
      <div className="form-row">
        <TextField
          label="Actor"
          className="mono"
          value={form.actor}
          disabled={c !== null}
          maxLength={32}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          onChange={(e) => set({ actor: e.target.value })}
          error={shown.actor}
          hint="The name scenarios use, such as alice or admin."
        />
        <Select label="Kind" value={form.kind} onChange={(e) => setKind(e.target.value as DastCredentialKind)} options={DAST_CREDENTIAL_KINDS.map((k) => ({ value: k, label: CREDENTIAL_KIND_LABELS[k] }))} error={shown.kind} />
      </div>
      {form.kind === "header" && <TextField label="Header name" className="mono" value={form.header_name} onChange={(e) => set({ header_name: e.target.value })} error={shown.header_name} placeholder="X-Api-Key" autoComplete="off" />}
      {form.kind === "cookie" && <TextField label="Cookie name" className="mono" value={form.cookie_name} onChange={(e) => set({ cookie_name: e.target.value })} error={shown.cookie_name} placeholder="session" autoComplete="off" />}
      {form.kind === "oauth2_client_credentials" && (
        <div className="form-row">
          <TextField label="Token path" className="mono" value={form.token_path} onChange={(e) => set({ token_path: e.target.value })} error={shown.token_path} placeholder="/oauth/token" autoComplete="off" hint="On the target itself." />
          <TextField label="Scope" value={form.scope} onChange={(e) => set({ scope: e.target.value })} error={shown.scope} autoComplete="off" hint="Optional." />
        </div>
      )}
      {form.kind === "login" && <LoginFields form={form} set={set} errors={shown} />}
      <fieldset className="secret-fields">
        <legend>Secret</legend>
        <p className="note">
          <LockIcon size={14} />
          <span>
            Stored encrypted. Never shown again.
            {c && !needSecret && " Leave it empty to keep the current one."}
            {c && needSecret && " The kind or its settings changed, so enter the whole secret again."}
            {NAMED[form.kind]
              ? ` Except the ${NAMED[form.kind]}: whoever manages this project's targets or approves its scans can read it. Another one voids the approval; a new ${form.kind === "oauth2_client_credentials" ? "client secret" : "password"} doesn't.`
              : " Every new value voids the approval, because Warden can't tell whose it is."}
          </span>
        </p>
        <div className="form-row">
          {SECRET_FIELDS[form.kind].map((x) => (
            <TextField
              key={`${form.kind}.${x.name}`}
              label={x.optional ? `${x.label} (optional)` : x.label}
              type="password"
              // "new-password" keeps password managers from filling or offering to save it.
              autoComplete="new-password"
              value={secret[x.name] ?? ""}
              onChange={(e) => setSecret((s) => ({ ...s, [x.name]: e.target.value }))}
              error={shown[x.name] ?? shown[`secret.${x.name}`]}
              hint={x.hint}
            />
          ))}
        </div>
        {shown.secret && (
          <p className="field-error">
            <AlertIcon size={14} /> {shown.secret}
          </p>
        )}
      </fieldset>
      <label className="check-row">
        <input type="checkbox" className="check" checked={form.is_default || first} disabled={first || c?.is_default} onChange={(e) => set({ is_default: e.target.checked })} />
        <span>
          <strong>Default actor</strong>
          <span className="desc">Passive, API and Full scans act as this user. Making one the default takes it from the other.</span>
        </span>
      </label>
      {voids && (
        <p className="notice" role="status">
          Saving makes a new version of the target: a running scan stops, and active scans need a new approval.
        </p>
      )}
      {shown.auth_check && (
        <p className="field-error" role="alert">
          <AlertIcon size={14} /> {shown.auth_check}
        </p>
      )}
      <ActionError
        error={mutation.error}
        overrides={{ CONFLICT: "This target already has an actor with this name.", SECRETS_KEY_MISSING: "This server has no key to encrypt secrets with, so it can't store one. Your operator sets WARDEN_SECRETS__KEY." }}
      />
      <div className="dialog-actions">
        <Button onClick={onDone} disabled={mutation.isPending}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" busy={mutation.isPending}>
          {c ? "Save" : "Add credential"}
        </Button>
      </div>
    </form>
  );
}

function LoginFields({ form, set, errors }: { form: CredentialForm; set: (p: Partial<CredentialForm>) => void; errors: Record<string, string> }) {
  const row = (i: number, p: Partial<{ name: string; value: string }>) => set({ loginFields: form.loginFields.map((x, j) => (j === i ? { ...x, ...p } : x)) });
  return (
    <>
      <div className="form-row">
        <TextField label="Sign-in path" className="mono" value={form.loginPath} onChange={(e) => set({ loginPath: e.target.value })} error={errors.login_path} hint="Warden posts here." autoComplete="off" />
        <Select
          label="Sent as"
          value={form.loginFormat}
          onChange={(e) => set({ loginFormat: e.target.value as CredentialForm["loginFormat"] })}
          options={[
            { value: "form", label: "Form" },
            { value: "json", label: "JSON" },
          ]}
        />
      </div>
      <fieldset aria-describedby="login-fields-h">
        <legend>Fields</legend>
        <div className="stack" style={{ gap: 8 }}>
          {form.loginFields.map((x, i) => (
            <div key={i} className="login-field">
              <input className="input mono" aria-label={`Field ${i + 1} name`} value={x.name} onChange={(e) => row(i, { name: e.target.value })} aria-invalid={errors.login_fields ? true : undefined} autoComplete="off" />
              <input className="input mono" aria-label={`Field ${i + 1} value`} value={x.value} onChange={(e) => row(i, { value: e.target.value })} autoComplete="off" />
              <Button size="sm" aria-label={`Remove field ${i + 1}`} onClick={() => set({ loginFields: form.loginFields.filter((_, j) => j !== i) })}>
                <TrashIcon />
              </Button>
            </div>
          ))}
          <div>
            <Button size="sm" onClick={() => set({ loginFields: [...form.loginFields, { name: "", value: "" }] })}>
              <PlusIcon /> Add field
            </Button>
          </div>
          <span id="login-fields-h" className="hint">
            Name and value. Write <code>{"{username}"}</code>, <code>{"{password}"}</code> and <code>{"{totp}"}</code> where the secret goes: these values are not secret and others can read them.
          </span>
          {errors.login_fields && (
            <span className="field-error">
              <AlertIcon size={14} /> {errors.login_fields}
            </span>
          )}
        </div>
      </fieldset>
      <details open={!!form.csrfPath || !!form.tokenPointer || undefined}>
        <summary>CSRF token and JSON answers</summary>
        <div className="form-row">
          <TextField label="CSRF page" className="mono" value={form.csrfPath} onChange={(e) => set({ csrfPath: e.target.value })} error={errors.csrf_path} hint="Read before signing in." autoComplete="off" />
          <TextField label="CSRF field" className="mono" value={form.csrfField} onChange={(e) => set({ csrfField: e.target.value })} error={errors.csrf_field} hint="The hidden input's name." autoComplete="off" />
          <TextField label="Token in the answer" className="mono" value={form.tokenPointer} onChange={(e) => set({ tokenPointer: e.target.value })} error={errors.token_pointer} hint="JSON pointer, such as /access_token. Empty: cookies." autoComplete="off" />
        </div>
      </details>
    </>
  );
}

function DeleteCredential({ credential: c, onDone }: { credential: DastCredential; onDone: () => void }) {
  const { at } = useTargetCtx();
  const del = useDeleteDastCredential(at);
  return (
    <div className="form-grid">
      <p>
        Warden forgets the secret of <strong className="mono">{c.actor}</strong>. Scenarios that act as it can't run until there is one with this name again.
        {c.is_default && " It is the default, so other scans run signed out until another one is."}
      </p>
      <ActionError error={del.error} />
      <div className="dialog-actions">
        <Button onClick={onDone} disabled={del.isPending}>
          Cancel
        </Button>
        <Button
          variant="danger"
          busy={del.isPending}
          onClick={() =>
            del.mutate(c.id, {
              onSuccess: () => {
                showToast({ tone: "success", message: `${c.actor} deleted.` });
                onDone();
              },
            })
          }
        >
          Delete credential
        </Button>
      </div>
    </div>
  );
}
