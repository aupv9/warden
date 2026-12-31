# Warden

**Self-hosted security scanning for source code uploads.** Developers upload a `.zip` (or a
container image saved with `docker save`); Warden runs [Gitleaks](https://github.com/gitleaks/gitleaks),
[Opengrep](https://github.com/opengrep/opengrep), [Trivy](https://github.com/aquasecurity/trivy) and
[Checkov](https://github.com/bridgecrewio/checkov), and [Joern](https://github.com/joernio/joern) if you
turn it on, in throw-away sandboxes and turns every finding into a tracked issue with an owner, an SLA and an audit trail. Each scan also yields CycloneDX and SPDX
SBOMs and updates an org-wide component inventory; packages listed as malicious by OSV become
Critical issues, an org can turn licenses it doesn't accept into issues, and dependency issues are
ranked by CISA KEV and FIRST EPSS.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8.svg)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)

> [!WARNING]
> Warden is alpha software. Uploads, scans, the issue workflow, exceptions, members and the
> audit log are implemented, but the API and data model may still change between releases.
> Don't run it in production yet.

## Why Warden

A security scanner runs untrusted code against untrusted input. Warden is built around
that threat model instead of bolting it on:

- **Hostile archives are expected.** Uploads are validated before anything touches them:
  zip-slip, zip bombs (ratio and total size, counted on real bytes, not headers), symlinks,
  encrypted entries, duplicate entries and absurd paths are all rejected or neutralized.
- **Scanners can't escape or phone home.** Each scanner runs in its own container under
  gVisor (`runsc`) with no network, a read-only root filesystem, a non-root user, no Linux
  capabilities, `no-new-privileges` and pids/CPU/memory limits. Images are pinned by digest.
- **Uploads can't silence their own scan.** Scanner configs are explicit; config, ignore and
  baseline files in the upload, `nosemgrep` and `gitleaks:allow` comments have no effect, and what is
  left out of a scan is counted and shown.
- **Secrets never leave the sandbox.** Gitleaks is the only secret scanner. Its output is
  redacted inside the sandbox: every detected secret is masked everywhere in the report and
  replaced by an HMAC with a per-organization key, so findings stay deduplicated without
  storing the secret.
- **Tenants are isolated in the database.** Every business table has an `org_id` under
  forced row-level security that fails closed. The application role can't bypass RLS,
  change the schema, or rewrite the audit log.
- **Uploaded source is short-lived.** The extracted source and the uploaded object are
  deleted on every exit path of a scan. Image tarballs are validated without being unpacked,
  and Warden pulls from a registry only by digest, through the same address guard as webhooks,
  and keeps registry credentials only encrypted.

## How it works

```
 upload.zip ─▶ object storage ─▶ worker (River job, queue "scan")
 (image.tar)                        │
                                    ├─ verify SHA-256, validate + extract (zipcheck)
                                    │    image scans: validate the tarball (imagecheck), no extraction
                                    ├─ run scanners in parallel, one sandbox each
                                    │    gitleaks ─▶ warden-redact (inside the sandbox)
                                    │    opengrep · checkov · joern (optional)
                                    │    trivy ─▶ one JSON report ─▶ SARIF + CycloneDX and SPDX SBOMs
                                    ├─ parse SARIF and Trivy JSON (treated as hostile input)
                                    ├─ license policy ─▶ license findings
                                    ├─ OSV malicious-package advisories ─▶ Critical findings
                                    ├─ fingerprint findings ─▶ issues (dedupe, auto-fix, reopen)
                                    ├─ replace the project's component inventory for this target
                                    ├─ store the SBOMs (object storage, scan.sbom_retention)
                                    └─ delete source + uploaded object
```

Findings keep their identity when code moves: fingerprints hash the tool, rule, file and
the whitespace-normalized flagged lines, plus the finding's order within the file.

**One flaw is one issue.** When several Opengrep rules match the same place in a file and name the
same kind of weakness (for example three rules for a shell command built from user input), Warden
keeps one issue. It has the highest severity of all, keeps a data flow if one of them has one, and
lists the other rules in `also_rules`. Warden's own rule names it when there is one. It is fixed only
when every rule in it ran and none finds the flaw any more. Two different weaknesses on one line stay
two issues. What Opengrep and Joern both report is one issue too, named by Opengrep's rule. Rules of your
org, imports, other scanners, and rules without a CWE are never merged. Nor
are weaknesses that one place can have twice, such as missing cookie flags. A false positive or an
accepted risk covers the rules that the issue named when it was decided: if another rule later finds
something at the same place, it opens its own issue, since nobody has reviewed that yet.

Severities come from each scanner, except Checkov's: open-source Checkov reports none, so Warden
ships a table for the checks of the pinned Checkov release
(`backend/internal/domain/severity/checkov_severity.json`); a check missing from it is Medium.
Opengrep findings take theirs from the rule's `security-severity`, in CVSS bands (≥ 9 Critical, ≥ 7
High, ≥ 4 Medium, else Low), else from its level (`ERROR` High, `WARNING` Medium, `INFO` Low). A
rule of low confidence is at most Medium, so it can't fail the default gate.

**SAST rules.** `make mirror` builds them with `warden-rulepack`: the security rules of
[opengrep-rules](https://github.com/opengrep/opengrep-rules) at the commit pinned in
`scanners/images.lock.json`, for every language Opengrep has some for (Java, Kotlin, Scala, C#,
PHP, Ruby, Go, Python, JavaScript, TypeScript, Rust, Swift, C, Solidity, Apex, …), plus Warden's
own (`rules/pack`). Left out: rules that find secrets (Gitleaks' job), rules that Checkov has a check
for, and two that only repeat or flood; `backend/internal/rulepack/policy.go` lists them with the
reason. Each rule gets a `security-severity` from its impact, likelihood and confidence, unless it
states one. Rule ids are upstream's paths (`java.lang.security.…`); Warden's start with `wdn.`.
How much the rules find and what they flag wrongly is measured: [benchmarks/README.md](benchmarks/README.md).

Warden's own rules (175, MIT) cover Java, Kotlin, C#, PHP, Go, Python, JavaScript/TypeScript, Ruby and
GitHub Actions workflows.
They follow data from the web framework's request to SQL, commands, files, URLs, redirects, HTML,
templates, deserializers, LDAP and XPath, also through functions of the same file, and find
switched-off TLS checks, unverified JWTs, fast password hashes and predictable tokens. Java and Python have the
most: the requests of nearly 20 web frameworks each (servlets, Spring, JAX-RS, Struts, Vert.x, …; Flask, Django,
FastAPI, aiohttp, Tornado, …), WebSocket messages and uploads. Checks that exist but don't hold are found for Java,
and some for Python, at most Medium: a path compared before it is normalized or without a separator at the end,
"../" removed once, a host compared without a boundary, half of an XML parser's protections. Any other check
is recognised by its name (`isAllowedHost`, not `isValidUrl`) and isn't read: one that is
wrong hides a finding. Not followed: data that crosses files, and in Python a value given by position to a method
of the same class. Upstream rules that were mostly wrong on mature projects run with low
confidence; `backend/internal/rulepack/precision_*.go` has the evidence. Expect to
triage: on 16 mature open-source projects that the rules weren't tuned on, 5 of the 51 High findings in
application code were right.

Detection is also measured on real CVEs. The numbers to go by are those of CVEs that nobody has used to improve
the rules, picked at random: the Opengrep scan finds 11 of 60 in Java and 10 of 60 in Python, about one in six, and
only 5 and 3 of them at High or above, where the default gate stops. On other people's data sets, whose misses
decided what was built, it finds 24 of 113 Java CVEs (CWE-Bench-Java; CodeQL is published with 27 of 120) and 59
of 108 Python CVEs (PySASTBench). Most misses there are checks that are themselves wrong and data that crosses
files, which Warden's analysis doesn't follow.

**What a scan covered.** A source scan records the files it scanned, the languages with the number
of SAST rules that ran for each, what was left out and why, and rules that didn't load, so that "no
findings" can be told from "not looked at". A scan in which a scanner didn't finish doesn't pass
the gate.

Left out, and counted as `excluded_dir`: `.git`, `node_modules`, `.venv` and `.terraform` at any depth;
`vendor` with Go's `modules.txt`, Composer's `installed.json` or Bundler's `vendor/bundle` next to the
matching manifest; `venv` and `env` with a `pyvenv.cfg`; and bundles and compiled code (`.js`, `.css`,
`.html`, `.class`, `.jar`, …) in a `dist` or `build` directory next to a build manifest. Any other
directory with one of these names is scanned, and so are tests. Archives inside the upload are kept
but not opened (`nested_archive`). Opengrep reads files up to 5 MB; a rule gets 10 seconds per file,
and after 20 rules timed out on a file the file's remaining rules don't run.

Code that is minified or bundled (most of a file over 20 KB is in lines longer than 1,000 characters,
whatever its name) or larger than 400 KB gets a lighter analysis after everything else: every rule
runs, for up to 5 seconds, but data isn't followed from one function into another. So does a file
that keeps Opengrep from finishing. These files are counted as `limited`. They don't fail the scan,
and issues in them are never auto-fixed by it.

**Sizing.** A source scan's scanners may use up to 3.75 CPUs and 8.5 GiB together (Opengrep 2 CPUs and
4 GiB). On a Docker host these are limits, not reservations: size `WARDEN_SCAN__SLOTS_PER_NODE` to the
host's memory. The Helm chart's default sandbox quota fits 7 concurrent source scans; a values file
with its own `sandbox.resourceQuota` needs about 4.25 CPUs and 8.75 GiB for each.
Opengrep runs in batches of files, two at a time. A batch that takes too long is stopped and its files
are tried again in smaller groups, so a slow file costs only itself. Opengrep's 25-minute limit is
fixed, and `WARDEN_SCAN__TIMEOUT` (30m) bounds the whole scan. Files it doesn't get to in that time
are counted as `timeout`: the scan is then partial, keeps the results of all other files, and doesn't
pass the gate. Most projects take a few minutes; Ghost (10,190 files) took 18 on a busy machine with
Docker's default runtime. gVisor is slower.

**Limits of the analysis.** Opengrep follows data through the functions of one file, not from file to
file; Joern does that for three languages (next section). Trivy runs offline and never runs your build: see "Maven and Gradle" below.

### Data flow across files (Joern, optional)

Joern follows request data from file to file: from where a request comes in, through the functions it is
passed to, to where it is used in a query, a command or a similar place. It reads **Java, Kotlin and Python**
only. It is off by default, for existing and new projects. To use it:

1. Update every worker to this version first: an older one fails a scan that asks for Joern.
2. Build its image and write it to the worker's settings: `scripts/scanner-images.sh --with-joern
   deploy/compose/.env` sets `WARDEN_SCAN__IMAGES__JOERN`. On Kubernetes, push the image to your registry,
   set `scannerImages.joern` to it, pinned by digest, and raise `sandbox.resourceQuota`: each scan with
   Joern takes one Pod, 2.1 CPUs and 4.1 GiB more.
3. Choose it: under Project settings, Default scanners (org admins and security leads), when creating a
   project, for one scan under New scan, or in CI with
   `warden scan --tools gitleaks,opengrep,trivy,checkov,joern`.

Without an image, a scan that asks for Joern ends partial, and the CI gate reports it as incomplete unless
`--allow-incomplete` is set. Other scans aren't affected.

**What it looks for.** 42 rules (`rules/flow`): 16 for Java, 10 for Kotlin, 16 for Python. They cover SQL, NoSQL,
LDAP and XPath injection, commands, code and templates, file paths and archive entries, SSRF, open redirects,
reflected XSS, deserialization and XXE; not every language has each. 23 of them are held at Medium or below: no
project we read had a finding of theirs, so only their fixtures show that they work.

**What it adds is little, so far.** On 59 real CVEs in Java and Python, picked at random from the benchmark's sets, Opengrep
alone finds 25 and both together 26, and 14 instead of 11 of the fixed versions are still flagged. On the OWASP Benchmark, recall goes from 47% to
56% in Python and stays at 92% in Java, while false positives rise from 23% to 30% and 33%. It does find flaws whose
data crosses files (all 6 of Warden's own small cases; Opengrep finds 3), but none in that sample of CVEs. Turn it on when a missed
flaw costs you more than triage and scan time: [benchmarks/README.md](benchmarks/README.md#joern).

**What it costs.** Up to 2 CPUs and 4 GiB per scan, and at most 15 minutes. With Docker's default runtime, projects
of a few hundred to 1,600 files took 1 to 4 minutes, and an Android app with 2,707 Kotlin files 6. Large projects
run out of time or memory: 25 of the benchmark's 67 scans were incomplete. The scan then ends partial, says which files are
missing, and doesn't pass the gate unless incomplete scans are allowed.

**What it doesn't follow.** Data from one language to another; a source and a dangerous call more than four calls apart;
reflection, dependency injection by name, templates, SQL and configuration files; data that is stored and read
back later. It builds nothing and downloads no dependencies: what a library does with its arguments comes from
the rules or Joern's own table, and for an unknown one the result is assumed to hold them. Of an
interface's implementations it knows those in the upload.

**What it couldn't read.** A file over 1 MB, or nested more than 1,000 levels deep, isn't read, and one
that takes longer than a tenth of the time is left out. When all files together need too much time or memory, half of them
are tried: the project's own code first, then tests, then vendored code. The scan's coverage lists what was left out.
A flow can be lost in any file on its way, so **one unread file keeps all of that language's Joern issues open**: only a
scan that read them all, with the rule finished, fixes them.

**Where a flow shows.** The issue page lists the files the data passes, in order. A PR/MR comment names
the file the data comes from when it isn't the one the finding is in.

**Turning a scanner off.** When you take a scanner out of a project's defaults, its open issues stay open,
also those it shares with another scanner, and nothing marks them as fixed until it runs again. The gate of a scan
without Joern doesn't count issues that only Joern reports.

## Quick start

Requirements: Go 1.27, Docker (Colima works on macOS), Node.js 22, `jq`, `openssl`.

```bash
make setup      # Go modules + frontend deps (npm ci, scripts disabled)
make up         # writes .env with random secrets; starts Postgres, S3 (SeaweedFS), Keycloak, Mailpit;
                # creates the upload bucket (browser uploads allowed from http://localhost:5173 only)
make migrate    # schema as the owner role; the app connects as warden_app (RLS enforced)
make api        # http://127.0.0.1:8010   (Keycloak http://localhost:8180, Mailpit http://localhost:8025)
make worker
make web        # http://localhost:5173
```

Sign in to the web UI once (that creates your Warden user), then create an organization
with yourself as its first admin. Organizations are created by an operator; there is no
API for it:

```bash
set -a; source .env; set +a
go -C backend run ./cmd/warden-admin org create --name "Acme" --admin you@example.com
```

`warden-admin` connects with the runtime role (`WARDEN_DATABASE__DSN`), like the API. It is in
the release image too: with the production Compose, `docker compose -f docker-compose.prod.yml
run --rm --entrypoint /usr/local/bin/warden-admin api org create …`.
`warden-admin audit verify --org <org id>` checks an organization's audit-log hash chain.
`warden-admin secrets rotate` re-encrypts every webhook URL and secret, and every registry
password, under the current
`WARDEN_SECRETS__KEY` (see "Webhooks and Slack").
`warden-admin org set-role --org <org id> --email them@example.com --role org_admin` is the
break-glass path when nobody who manages members can sign in (for example, an admin lost
their second factor); it keeps at least one `org_admin` and is audited as `member.role_changed`
with `via: warden-admin`. `warden-admin org add-member --org <org id> --email … --role …` adds
someone who has signed in once (it honours the org's allowed email domains). Moving people to
another identity provider is `warden-admin user relink` (see "Sign-in and identity providers").

On macOS there is no gVisor, so local scans fall back to `runc` with a warning.
CI and production must use `runsc`.

## Running in production

The release image `ghcr.io/aupv9/warden` holds `warden-api` (with the web UI bundled),
`warden-worker`, `warden-migrate` and a pinned static `docker` CLI for the worker. A Docker
Compose deployment is in [`deploy/compose/`](deploy/compose/); its header comment is the
reference, this is the outline:

```bash
cd deploy/compose
../../scripts/gen-secrets.sh                 # .env from .env.example: random secrets, mode 600, nothing printed
$EDITOR .env                                 # domains, image digest, identity provider, mail
../../scripts/scanner-images.sh .env         # scanner image digests, on the host that runs the worker
docker compose -f docker-compose.prod.yml --profile mirror run --rm mirror      # offline scanner data
docker compose -f docker-compose.prod.yml --profile core --profile s3 --profile scanner up -d
```

| Profile | Services |
|---|---|
| `core` | Postgres, `migrate` (one-shot; the others wait for it), `api` (web UI and API), Caddy (TLS with automatic certificates, HSTS) |
| `s3` | SeaweedFS and a one-shot bucket init. Leave it out to use another S3 store (delete `sites/s3.caddy`; the bucket needs CORS `PUT` from the web UI's origin) |
| `scanner` | the worker |
| `mirror` | one-shot `scripts/sync-mirror.sh`; run it daily (`systemd/warden-mirror.timer`) |

- **The worker is root on its host.** It holds the Docker socket to start scanner containers.
  Uploaded code is read only by scanners under gVisor with no network, and Warden never runs
  it, but a flaw in the worker or in gVisor reaches the whole host. Run `scanner` and `mirror`
  on a dedicated scan VM when you can (`docker-compose.split.yml`), with `core` and `s3`
  elsewhere. That host needs `runsc` registered with its Docker daemon. The API never gets
  the socket.
- **Same paths on host and container.** The worker passes its scratch and mirror directories
  to `docker run -v`, which the daemon resolves on the host, so they are mounted at the same
  absolute path on both sides (`WARDEN_SCRATCH_DIR`, `WARDEN_MIRROR_DIR`, owned by 65532).
- **Stopping the worker** waits for running scans (`stop_grace_period: 45m`): a scan always
  deletes its source, so don't shorten it below `WARDEN_SCAN__TIMEOUT` + 10 minutes.
- **The web UI** reads its sign-in settings at run time from `GET /api/v1/web-config`
  (`WARDEN_WEB__…`), so one image serves any identity provider. HTML is served with its own
  Content Security Policy, built from the origins in the provider's discovery document;
  API responses keep `default-src 'none'`. Silent token renewal needs the provider to issue
  refresh tokens to the web client (Keycloak does by default; Authentik needs
  `offline_access`): the UI can't be framed, so the iframe fallback doesn't work.
- **Presigned uploads** go to `WARDEN_STORAGE__PUBLIC_ENDPOINT` (the store's public name);
  the API and worker use `WARDEN_STORAGE__ENDPOINT`. A proxy in front of the store must pass
  the `Host` header through unchanged, or signatures don't match.

**Production guardrails.** With `WARDEN_APP__ENV=prod` no binary starts with a secret still
holding a placeholder (`CHANGE_ME…` or `__NAME__`), and the API and worker also refuse `runc`
as the sandbox runtime and an `http` issuer, public base URL or public storage endpoint (the
internal storage endpoint may be `http` only to a host name without a dot, such as a Compose
service). The worker also refuses a scanner without an image, checks that Docker has the runtime, pulls
missing pinned images, and removes containers and scratch directories left by scans that are
no longer running.

**On Kubernetes** ([`deploy/helm/warden`](deploy/helm/warden)), set
`WARDEN_SCAN__SANDBOX_BACKEND=kubernetes`: the worker holds no Docker socket and runs every
scanner as its own gVisor Pod in a sandbox namespace (`WARDEN_SCAN__KUBE__NAMESPACE`, default
`warden-sandbox`), where its Role allows only creating, watching, exec-ing into and deleting
Pods. Prerequisites the chart doesn't install: a RuntimeClass with gVisor's handler (`runsc`, or
`gvisor` on GKE Sandbox) on the scan nodes, a CNI that enforces NetworkPolicy, shared storage
(RWX/ROX, writable by uid 65532) for the mirror, and scanner images pushed to a registry by
digest (pre-pull them: pull time counts against each Pod's deadline).
- *Scanner Pods*: RuntimeClass, no service-account token, no service links, DNS to 127.0.0.1,
  user 65532, read-only root, no capabilities or privilege escalation, RuntimeDefault seccomp,
  requests equal to limits (ephemeral storage too), a deadline from the scanner's timeout; the
  namespace is Pod Security `restricted` with a default-deny NetworkPolicy and a quota.
- *No shared volumes and no network*: the source, the Gitleaks key and the scanner's org rules
  go in, and the reports come back, through `warden-sandbox-io` over the exec API (TLS through
  the API server and kubelet), checked like hostile archives both ways; the mirror is a
  read-only claim (`WARDEN_SCAN__KUBE__MIRROR_PVC`, one directory per scanner). A scanner starts
  only once its Pod demonstrably can't reach the Internet, the API server or cluster DNS.
- *At startup* the worker checks the RuntimeClass's handler and runs a canary Pod: in prod it
  refuses to start if the canary reaches the network or isn't on gVisor. Prod also requires
  `WARDEN_SCAN__KUBE__RUNTIME_CLASS`, `__MIRROR_PVC` and a digest-pinned `__IO_IMAGE` (the
  warden image), and refuses `__KUBECONFIG` (in-cluster credentials only).
- The chart takes every secret from an existing Secret (`existingSecret`; NOTES list the keys),
  mounts in each Pod only the keys it needs, runs migrations as a pre-install/pre-upgrade hook,
  and refreshes the mirror with a CronJob (no Docker). `helm install … -f values.yaml` with
  image digests is the whole install; `values-prod-example.yaml` is a starting point. Each
  release ships the chart (`warden-X.Y.Z.tgz`, in the checksums and the attestation).
- *Network*: the worker reaches the API server only, at the addresses `helm install`/`upgrade`
  looks up (`default/kubernetes`), or at `networkPolicy.egress.kubeAPI.cidrs` when you set them
  (required for `helm template` and GitOps; run the upgrade again if they change). Object
  storage at a private address goes in `networkPolicy.egress.storage.to`; by default only
  public addresses are allowed there.
- *Sandbox namespace*: one you create yourself must carry Pod Security `enforce=restricted`;
  when the chart can't read it, set `sandbox.podSecurityConfirmed: true` to say you own the
  label. Scanner Pods' `/tmp` is executable (Kubernetes can't mount an emptyDir `noexec`);
  gVisor confines what runs there.

**Schema version.** The API and worker refuse to start on a database migrated by a newer
Warden. On an older schema the API reports not ready and the worker takes no jobs until
`warden-migrate` has run; `warden-migrate status` prints both versions.

**Health and metrics.** The API serves `/healthz` and `/readyz` (database, schema) on its
port. `WARDEN_ADMIN__ADDR` opens an internal listener (keep it off the public network) with
Prometheus `/metrics` on both binaries, and `/healthz` and `/readyz` (database, storage,
schema, and the sandbox: Docker and the runtime, or the Kubernetes API and the RuntimeClass) on the worker; `warden-worker -healthcheck` probes it.
Metrics have no org, project or user labels:

| Metric | Labels |
|---|---|
| `warden_scans_total`, `warden_scan_duration_seconds` | `status`, `kind` / `kind` |
| `warden_scan_queue_depth` (worker) | |
| `warden_tool_runs_total` | `tool`, `status` |
| `warden_webhook_deliveries_total` | `status` (`delivered`, `retrying`, `failed`) |
| `warden_notifications_sent_total` | `channel` (`in_app`, `email`, `webhook`) |
| `warden_intel_feed_age_seconds` (worker) | `source`; grows when the mirror stops being refreshed |

**Backups.** Everything that matters is in Postgres; uploads are short-lived and SBOMs come
back with the next scan. `scripts/backup.sh --container warden-postgres-1 DIR` writes a
`pg_dump` (custom format) and a manifest with its SHA-256 and schema version, mode 600 in a
directory of mode 700 (the role must bypass RLS, such as the Compose owner, or the dump fails
rather than coming out partial). Keep `.env` apart from the dumps: `WARDEN_SCAN__HMAC_KEY`
(lose it and every secret's fingerprint changes), `WARDEN_SECRETS__KEY` (lose it and webhooks
must be recreated), the role passwords and the OIDC settings are not in the database.
`scripts/restore.sh` restores into an empty database only (start just `postgres` on a fresh
volume), checks the manifest first, and the next `migrate` restores the app role's grants.
`make backup-drill` rehearses it end to end with throwaway databases: backup, restore,
`warden-migrate status`, `warden-admin audit verify`, equal row counts, grants and RLS.

**Upgrading.** Take a backup, stop the worker (it finishes running scans), run `migrate`,
then start the API and worker with the new image. To roll back, restore the pre-upgrade dump
into a fresh database and run the previous image: there are no down migrations in production,
and migrations within a minor version only add.

**Retention.** In-app notifications are deleted by `prune_notifications` once read and older
than `WARDEN_NOTIFY__READ_RETENTION` (90 days), or unread and older than
`WARDEN_NOTIFY__UNREAD_RETENTION` (365 days), with the outbox events nothing refers to any more.
The app role can't delete them itself: the job goes through a `SECURITY DEFINER` function that
refuses anything younger than a day. River keeps finished jobs 7 days and discarded ones 30.
Scans, issues and the audit log are never deleted.

## Configuration

Settings come from defaults, then an optional `config.yaml` (path in `WARDEN_CONFIG_FILE`),
then environment variables. Variables use the `WARDEN_` prefix and `__` for nesting. Any
secret can be given as `file:/path`, for Docker and Kubernetes secrets.

| Variable | Default | |
|---|---|---|
| `WARDEN_APP__ENV` | `local` | `prod` turns on the production guardrails (see "Running in production") |
| `WARDEN_SERVER__HOST` / `WARDEN_SERVER__PORT` | `127.0.0.1` / `8010` | API listen address |
| `WARDEN_ADMIN__ADDR` | | Internal listener for `/metrics` (and the worker's `/healthz`, `/readyz`), e.g. `127.0.0.1:9091`; empty turns it off. Never publish it |
| `WARDEN_DATABASE__DSN` | | Runtime connection, as `warden_app` |
| `WARDEN_MIGRATE__DSN` | | Schema owner; used only by `warden-migrate` |
| `WARDEN_OIDC__ISSUER` / `WARDEN_OIDC__AUDIENCE` | Keycloak realm / `warden-api` | Any OIDC provider; the access token's `iss` and `aud` must match exactly. Keys come from the issuer's `/.well-known/openid-configuration` (see "Sign-in and identity providers") |
| `WARDEN_OIDC__JWKS_URL` | | Pin the signing-key URL instead of discovering it |
| `WARDEN_OIDC__ALGORITHMS` | `RS256` | Accepted token signatures: `RS256` and/or `ES256` (anything else is refused at startup) |
| `WARDEN_OIDC__MFA_AMR` / `WARDEN_OIDC__MFA_ACR` | `otp,mfa,hwk,webauthn` / | A token proves a second factor when its `amr` claim holds one of these, or its `acr` equals one of these (for providers that use `acr`) |
| `WARDEN_OIDC__REQUIRE_MFA_ROLES` | `org_admin,security_lead` | Org roles that must sign in with a second factor (the token's `amr` claim: `otp`, `mfa`, `hwk` or `webauthn`); otherwise every request under the org is `403 MFA_REQUIRED`. Comma-separated (a YAML list in `config.yaml`); empty disables the rule, as `.env.example` does for the dev realm. Orgs can add roles, not remove these. API tokens are exempt |
| `WARDEN_WEB__OIDC_CLIENT_ID` / `WARDEN_WEB__OIDC_SCOPE` | `warden-web` / `openid profile email` | Public client the web UI signs in with (authorization code + PKCE), served at `GET /api/v1/web-config` |
| `WARDEN_WEB__OIDC_AUDIENCE` | | Sent as the `audience` sign-in parameter when set (Auth0) |
| `WARDEN_OIDC__CONSOLE_URL` | | Optional link to the identity provider's admin console, shown to org admins on the Sign-in settings page (http or https; never fetched) |
| `WARDEN_SCAN__SANDBOX_RUNTIME` | `runsc` | `runsc` (gVisor) or `runc` for local development (Docker backend) |
| `WARDEN_SCAN__SANDBOX_BACKEND` | `docker` | `docker` (the worker holds the host's Docker socket) or `kubernetes` (one gVisor Pod per scanner; see "On Kubernetes") |
| `WARDEN_SCAN__KUBE__NAMESPACE` / `__RUNTIME_CLASS` | `warden-sandbox` / `gvisor` | Where scanner Pods run, and the RuntimeClass they use (handler `runsc` or `gvisor`) |
| `WARDEN_SCAN__KUBE__MIRROR_PVC` / `__IO_IMAGE` | | The mirror's claim in the sandbox namespace; the image carrying `warden-sandbox-io` (the warden image, by digest) |
| `WARDEN_SCAN__KUBE__KUBECONFIG` | | Development only (refused in prod); empty means in-cluster credentials |
| `WARDEN_SCAN__IMAGES` | | Scanner images; must be pinned by `@sha256` digest |
| `WARDEN_SCAN__IMAGES__JOERN` | | Image of the optional Joern scanner, by digest or local image ID; empty: scans that ask for Joern end partial |
| `WARDEN_SCAN__HMAC_KEY` | | Master key for secret fingerprints, at least 32 bytes (`openssl rand -hex 32`). Each organization gets its own key derived from it, so changing it changes every secret's fingerprint |
| `WARDEN_SCAN__TIMEOUT` / `WARDEN_SCAN__SLOTS_PER_NODE` | `30m` / `7` | Per-scan timeout, concurrent scans per worker |
| `WARDEN_SCAN__UPLOAD_MAX_MB` | `200` | Largest source upload; the presigned URL pins the exact size and the worker refuses larger objects |
| `WARDEN_SCAN__UNZIP_MAX_MB` / `WARDEN_SCAN__UNZIP_MAX_FILES` | `1024` / `100000` | Unpacked size and file count a source archive may have |
| `WARDEN_SCAN__IMAGE_UPLOAD_MAX_MB` | `2048` | Largest `docker save` tarball for image scans |
| `WARDEN_SCAN__IMPORT_MAX_MB` | `50` | Largest imported SARIF file or GitLab SAST report (`warden import`) |
| `WARDEN_SCAN__PULL_MAX_MB` / `WARDEN_SCAN__PULL_PLATFORM` | `2048` / `linux/amd64` | Largest image the worker pulls from a registry (manifests and layers as sent, checked before any layer is fetched); the platform picked from a multi-platform image (`os/arch[/variant]`) |
| `WARDEN_REGISTRY__ALLOW_HOSTS` | | Registry hosts (exact names or IPs, no port) that pulls may reach over `http`, at private addresses, or without a dot in the name, e.g. an internal registry. In prod it may not name localhost, a loopback, link-local (cloud metadata) or unspecified address |
| `WARDEN_SCAN__HISTORY_UPLOAD_MAX_MB` / `WARDEN_SCAN__HISTORY_MAX_COMMITS` | `1024` / `50000` | Largest git bundle for history scans; commits Gitleaks reads (the newest are kept and the scan is marked truncated). The sandbox's `/tmp` and memory grow with the bundle limit (about 1.25 × the limit + 256 MiB of `/tmp`, and that + 1.5 GiB of memory) |
| `WARDEN_SCAN__SBOM_RETENTION` | `8760h` | How long a scan's SBOM is kept before the purge job deletes it (at least `1h`) |
| `WARDEN_SCAN__SCRATCH_DIR` / `WARDEN_SCAN__MIRROR_DIR` | `/scratch` / `/mirror` | Worker's per-scan working directory; offline scanner data (`make mirror`) |
| `WARDEN_SCAN__SOURCE_RETENTION` | `1h` | Uploaded objects still present after this are deleted by a sweep (normally a scan deletes its own upload when it ends). Uploads never started within 1 hour are cancelled (`UPLOAD_ABANDONED`) |
| `WARDEN_SCAN__AUTOCLOSE_GUARD_RATIO` | `0.5` | A scan that would auto-fix 5 or more issues may fix at most this fraction of the project's active issues; above it nothing is closed and the scan is flagged `needs_confirmation`. Fewer than 5 are always fixed |
| `WARDEN_STORAGE__ENDPOINT` / `WARDEN_STORAGE__BUCKET` | `http://localhost:8333` / `warden-uploads` | S3-compatible store. Any non-AWS endpoint uses path-style URLs; for AWS use `https://s3.<region>.amazonaws.com` (the region is read from it). The bucket must exist and allow CORS `PUT` from the web UI's origin |
| `WARDEN_STORAGE__PUBLIC_ENDPOINT` | | The store's address as browsers and the CLI reach it; only presigned URLs use it. Empty: `WARDEN_STORAGE__ENDPOINT` |
| `WARDEN_STORAGE__ACCESS_KEY` / `WARDEN_STORAGE__SECRET_KEY` | | Needs object read, write and delete on the bucket only |
| `WARDEN_SMTP__HOST` / `WARDEN_SMTP__PORT` | `localhost` / `1025` | Mail relay for notification email (Mailpit in development). STARTTLS is required unless the host is `localhost` or a loopback address |
| `WARDEN_SMTP__FROM` | `warden@localhost` | Sender address |
| `WARDEN_SMTP__USERNAME` / `WARDEN_SMTP__PASSWORD` | | Optional `AUTH PLAIN`; credentials are only ever sent over TLS (or to a loopback host) |
| `WARDEN_SMTP__IMPLICIT_TLS` | `false` | TLS from the first byte (port 465) instead of STARTTLS |
| `WARDEN_SMTP__PUBLIC_BASE_URL` | `http://localhost:5173` | Web UI address; links in emails are built from it |
| `WARDEN_SMTP__DIGEST_HOUR` | `8` | UTC hour of the daily SLA digest |
| `WARDEN_SECRETS__KEY` | | Encrypts webhook URLs and signing secrets, and registry passwords: `<key id>:<base64 of 32 bytes>`, key id `[a-z0-9_-]{1,32}` (e.g. `k1:$(openssl rand -base64 32)`). Without it webhooks and registry credentials are unavailable |
| `WARDEN_SECRETS__OLD_KEYS` | | Comma-separated older keys, used only to decrypt (see "Webhooks and Slack") |
| `WARDEN_WEBHOOK__ALLOW_HOSTS` | | Development only: exact host names or IPs (no scheme or port) that webhooks may reach over `http` and at private addresses. The worker logs a warning when it is set |
| `WARDEN_WEBHOOK__FAILURE_LIMIT` | `10` | Failed deliveries in a row before a webhook is turned off (1–1000) |
| `WARDEN_NOTIFY__READ_RETENTION` / `WARDEN_NOTIFY__UNREAD_RETENTION` | `2160h` / `8760h` | How long read and unread in-app notifications are kept (at least `24h`) |
| `WARDEN_LOG__LEVEL` / `WARDEN_LOG__FORMAT` | `info` / `json` | |
| `WARDEN_OTEL__ENABLED` | `false` | OpenTelemetry traces and metrics |

See [`.env.example`](.env.example) for a complete local setup and
[`backend/internal/config`](backend/internal/config/config.go) for every option.

## Sign-in and identity providers

Warden never handles passwords: the web UI signs people in with OIDC (authorization code +
PKCE) at an identity provider, and the API accepts that provider's access tokens.

**More sign-in methods (Keycloak).** Everything on the sign-in page is Keycloak
configuration, not Warden code: social logins and corporate SSO under *Identity providers*
(OIDC or SAML: Google, GitHub, Microsoft Entra ID, Okta, ADFS…), LDAP / Active Directory under
*User federation*, passkeys and OTP under *Authentication*. For the dev realm,
`make idp` adds "Sign in with GitHub / Google" from `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET`
and `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` (optionally `GOOGLE_HOSTED_DOMAIN` to allow one
Workspace domain) in `.env`; register `http://localhost:8180/realms/warden/broker/<github|google>/endpoint`
as the callback at the provider. Only providers that verify email addresses should be marked
"trust email": Warden rejects tokens with `email_verified: false` and never merges two
accounts that share an address.

**Another identity provider instead of Keycloak.** Any provider that issues JWT access tokens
for an API works:

| Provider | API side (`WARDEN_OIDC__…`) | Web UI (`WARDEN_WEB__OIDC_…`) |
|---|---|---|
| Okta | `ISSUER=https://<org>.okta.com/oauth2/default`, `AUDIENCE=` the authorization server's audience | `CLIENT_ID` of a SPA app |
| Microsoft Entra ID | `ISSUER=https://login.microsoftonline.com/<tenant>/v2.0`, `AUDIENCE=` the API's application ID; "Expose an API" with a scope | `SCOPE="openid profile email api://<api-app>/access"` |
| Auth0 | `ISSUER=https://<tenant>.auth0.com/` (trailing slash), `AUDIENCE=` the API identifier | `AUDIENCE=` the same identifier |
| Authentik, Zitadel, Keycloak elsewhere | issuer of the application/realm | client ID of a public SPA client |

Google and GitHub can't be used directly: they don't issue JWT access tokens for your own
API, so put them behind a broker (Keycloak, Auth0, Dex). The token must carry `sub`, `email`,
`iss`, `aud`, `exp`, `iat` and a `kid`. If the provider signs with ES256, set
`WARDEN_OIDC__ALGORITHMS=RS256,ES256`. If it reports a second factor in `acr` rather than
`amr` (for example Okta's `urn:okta:loa:2fa:any`), set `WARDEN_OIDC__MFA_ACR`, or the
two-factor rule will block org admins and security leads.

**What org admins see and control.** *Settings → Sign-in* in the web UI shows org admins
and security leads how Warden trusts the identity provider: issuer, audience, algorithms,
where the keys come from and whether the last fetch worked, which `amr`/`acr` values count as
a second factor, and a link to the provider's console (`WARDEN_OIDC__CONSOLE_URL`). None of
that can be changed from the UI: the issuer is the root of trust for every org on the
server, so switching providers stays an operator setting. What an org admin can change is the
org's sign-in policy, which only tightens the server's rules:

- **Two-factor roles**: require a second factor for more roles (for example every member)
  on top of `WARDEN_OIDC__REQUIRE_MFA_ROLES`. An admin who signed in without one can't
  require it for their own role (`409 MFA_NOT_ENABLED`), so the rule can't lock them out.
- **Allowed email domains**: up to 20 domains; adding a member at any other address is
  refused. Existing members stay. Subdomains must be listed themselves.

**Moving to another identity provider.** Warden links an account to the provider's `sub`
claim, and a new provider gives everyone a new one. A sign-in whose email belongs to an
existing account with a different subject is refused (Warden never merges accounts by
email; the warning in the API log names the new `sub`). To move accounts over:

```bash
# the account's subject at the new provider, if you know it
warden-admin user relink --email them@example.com --sub 00u1abcd2EFGH3ijk4x7
# or: the next sign-in with this email, verified by the new provider, takes over the account
warden-admin user relink --email them@example.com --next-sign-in --within 24h
```

The window (`--within`, at most 7 days) closes after the first sign-in that uses it, and it
needs `email_verified: true` in the token. Both are audited (`user.relink_allowed`,
`user.relinked`) in every org the person belongs to. People who have never signed in need
nothing: they are created on first sign-in.

**Authentik** (tested with 2026.8): create an OAuth2/OpenID provider of client type *public*
with grant types `authorization_code` and `refresh_token` (they start empty), a redirect URI
of the web UI's origin with a trailing `/`, and a signing key (otherwise tokens are HS256,
which Warden refuses). Its default `email` scope mapping sends `email_verified: false`, which
Warden rejects; add a mapping that returns `true` only if your enrollment really verifies
addresses. The issuer is `https://<host>/application/o/<slug>/` with the trailing slash, the
audience is the client ID, and the web UI needs `WARDEN_WEB__OIDC_SCOPE="openid profile email
offline_access"` for refresh tokens. Upstream logins (Google, Okta, …) are *Sources* in
Authentik, shown on its sign-in page once added to the identification stage.

## API

REST under `/api/v1`, authenticated with OIDC bearer tokens (Keycloak access tokens, RS256)
or, for CI, with project API tokens (see below).
The OpenAPI 3.1 document is served unauthenticated at `/api/v1/openapi.json`; health
endpoints are `/healthz`, `/readyz` and `/info`. Every response is an envelope:

```json
{ "data": { "id": "…", "sub": "…", "email": "dev@example.com", "name": null, "mfa": true, "orgs": [], "limits": { … } },
  "error": null,
  "meta": { "request_id": "…" } }
```

| | |
|---|---|
| `GET /me` | Your profile, orgs and server limits. The first call creates your Warden user. |
| `/me/notifications`, `/me/notification-prefs` | Your notifications (all orgs) and email preferences |
| `/orgs/{org_id}`, `/summary`, `/metrics` | Organization and SLA policy, dashboard counts, trend metrics |
| `/orgs/{org_id}/members` | Org members and roles (`org_admin`, `security_lead`, `member`) |
| `/orgs/{org_id}/projects` | Projects, their members (`owner`, `developer`, `viewer`), scans, auto-assign rules, archiving |
| `/orgs/{org_id}/projects/{id}/tokens` | API tokens for CI: list, create (the secret is shown once), revoke |
| `/orgs/{org_id}/projects/{id}/components`, `/targets` | The project's current components (malicious ones first), and its source and image targets |
| `/orgs/{org_id}/projects/{id}/upgrades` | Vulnerable packages, most severe first, each with one recommended version (API tokens: `issues:read`) |
| `/orgs/{org_id}/targets` | Every visible project's targets (for the org-wide Image filter) |
| `/orgs/{org_id}/scans/{id}` | Scan status, `start`, `cancel`, the CI `gate`, and the `sbom` download link |
| `/orgs/{org_id}/components`, `/components/usage`, `/components/ecosystems` | Search the component inventory, where a component is used, and which ecosystems it holds |
| `/orgs/{org_id}/license-policy` | The org's license policy (any member reads it, security leads change it) |
| `/orgs/{org_id}/vuln-data` | How fresh the Trivy DB, CISA KEV, FIRST EPSS and OSV malicious-package data are |
| `/orgs/{org_id}/issues` | Issues: filters, counts, transitions, bulk assignment (with a skipped count), comments, history, and `export.csv` |
| `/orgs/{org_id}/compliance` | Active issues per category of OWASP Top 10 2021, CWE Top 25 or PCI DSS 4 |
| `/orgs/{org_id}/exceptions` | False-positive and risk-acceptance requests and decisions |
| `/orgs/{org_id}/webhooks` | Webhooks and Slack channels (org admins, security leads): create (a generic webhook's signing secret is shown once), change, `rotate-secret`, `test`, `deliveries` |
| `/orgs/{org_id}/scan-rules` | The org's own Opengrep and Gitleaks rules: list, add, change, delete, versions, `validate`, and `tests` on a snippet (org admins, security leads; members see the rules for their projects) |
| `/orgs/{org_id}/audit-log` | Hash-chained audit log, and `POST …/verify` to check the chain |

How it behaves:

- **Uploads bypass the API.** `POST …/projects/{id}/scans` returns a presigned `PUT` URL
  (15 minutes, pinned size and SHA-256); the browser uploads the `.zip` (or, with
  `kind: image` and a `target`, the `.tar`; with `kind: history`, the CLI's `.bundle`) to object storage and
  then calls `POST …/scans/{id}/start`, which checks the object and queues the scan. Scan
  creation is limited per user per hour (`WARDEN_SCAN__RATE_LIMIT_PER_HOUR`, default 10;
  `429` with `Retry-After`).
- **Tenancy.** Anything under `/orgs/{org_id}` requires membership; non-members get `404`, as
  do projects, scans and issues the caller can't see. Each request's database work runs with
  `app.org_id` set, so row-level security backs up the permission checks.
- **Permissions** follow the matrix in [`internal/domain/rbac`](backend/internal/domain/rbac/rbac.go)
  (`403 FORBIDDEN` when a member lacks one). Developers may change only issues assigned to them.
- **Issue workflow.** Status changes follow [`internal/domain/issuestate`](backend/internal/domain/issuestate/issuestate.go)
  and carry the issue's `version` (`409 VERSION_CONFLICT` if stale). `false_positive` and
  `risk_accepted` are reached only through an approved exception; a requester can't decide
  their own request, and risk acceptances expire within 180 days.
- **Audit.** Every write appends an audit entry in the same transaction. Entries are
  hash-chained per organization and the application role can't update or delete them.
- **Two-factor sign-in.** Roles listed in `WARDEN_OIDC__REQUIRE_MFA_ROLES` (by default
  `org_admin` and `security_lead`), plus roles an org adds in its sign-in policy, get
  `403 MFA_REQUIRED` under `/orgs/{org_id}` unless their access token shows a second factor.
  `GET /me` lists those orgs in `mfa_required_orgs`, so the UI can explain before calling.
- **Sign-in settings.** `GET /orgs/{org_id}/sign-in` (org admins, security leads) returns the
  server's provider settings, the signing-key cache (`ok` / `error` with a category only /
  `not_loaded`; it never triggers a fetch) and the org's policy. `PUT /orgs/{org_id}/sign-in-policy`
  (org admins) sets `mfa_roles` and `allowed_email_domains`; audited as
  `org.sign_in_policy_changed`. API tokens can call neither.
- **API tokens** (`wdn_<prefix>_<secret>`) are machine credentials for CI. A project owner or a
  security lead creates one for one project, with scopes `scan:write` and/or `issues:read` and
  an expiry of 1 to 365 days; the creator also needs `run_scan` there, because a token acts as
  its creator. The secret is returned once; Warden stores only its SHA-256. A token can only
  create, start, cancel and read scans and read the gate (`scan:write`), and list and read
  issues and the project's components and targets (`issues:read`), in its own project: any other route is `403 TOKEN_SCOPE`, another
  project or org is `404`. Every request re-checks that the creator is still an active member
  who may run scans in the project. A bad, expired or revoked token gets the same `401` as a
  bad access token. Each token is limited to 60 requests per minute (`429` with `Retry-After`,
  counted per API instance). Tokens are exempt from the two-factor rule (creating one as an
  admin or security lead needs it). Creation and revocation are audited (`token.created`,
  `token.revoked`), scans record the token in `via_token`, and every write made with a token
  carries `via_token` in its audit entry.
- **Scan gate.** `GET …/scans/{id}/gate?fail_on=critical|high|medium|low` (default `high`)
  returns `pass`, the severity `counts` of the active issues seen in that scan and up to 100
  `blocking` issues at or above `fail_on`. `false_positive` and `risk_accepted` issues never
  block; a scan that hasn't finished, failed or was cancelled never passes. With
  `fail_on_kev=true`, an active issue with a CVE in CISA KEV blocks whatever its severity.
  `blocking_new` lists the blocking issues this scan created or reopened (the rest were
  already open). A scan that lost a scanner (failed, timed out or left no result) doesn't pass
  either: `complete` is false and `incomplete_tools` names them. `fail_on_incomplete=false`
  ignores that. `ignore_context=test|vendored|generated` (repeatable) leaves the issues in that code
  out of the gate, secrets and known exploited vulnerabilities included; `ignored` says how many of
  each severity were left out. By default every issue counts, because whoever can change the code
  can also move it into a test folder.
- **Coverage.** A finished source scan has `coverage`: `files` kept for the scanners; `skipped` per
  tool and reason, with a count and a few examples (left out by the upload check; too large for
  Opengrep; only partly parsed; a rule gave up on the file; `limited`, a shorter analysis of minified,
  bundled, very large or very slow code; a dependency manifest Trivy can't
  resolve offline); `languages` with their source files and the number of Opengrep rules that ran, where 0
  means nothing analyzed that code (also when Opengrep wasn't selected or failed) and a name ending
  in `(not scanned)` is code Opengrep doesn't pick up; and `rule_errors`. Image, history and import
  scans have none (`null`). Coverage itself doesn't change the gate. Not reported: conda
  `environment.yml`, and a `go.mod` for Go before 1.17 without `go.sum`.
- **Finding context.** Issues of Opengrep rules carry the rule's `confidence` (high, medium, low), and
  taint findings a `data_flow` from source to sink: files and lines only, never code, at most 50
  steps. An issue's `owasp` lists its OWASP Top 10 2021 categories. The issue list, its counts and the
  CSV export filter by `confidence` (repeatable), `owasp`, `dependency` and `reachability`.
- **Code context.** An issue's `code_context` says whose code it is in: `app`, `test`, `vendored` or
  `generated` (minified files too). Warden judges by the path and the first 64 KiB of the file, and
  says `app` when it isn't sure. It is a label: it never changes severity, status or SLA, and never
  hides or closes an issue. The list, its counts and the CSV export filter by `code_context`
  (repeatable) and include everything by default. Within one due date, or one severity with
  `sort=-severity`, `app` comes first. An issue that no scan has seen since the upgrade counts as `app`.
- **Compliance.** `GET …/compliance?standard=owasp-2021|cwe-top25|pci-dss-4&project_id=` counts
  the active issues per category, with the issue list's visibility; a project you can't see is a
  `404`. Issues are mapped by CWE when read. The OWASP Top 10 2021 and CWE Top 25 (2026) lists are the
  publishers' own; those for PCI DSS 4.0.1 requirement 6.2.4 are Warden's, an aid for a review and
  not an assessment. An issue counts once in every category it maps to, so categories can add up to
  more than the issues there are; `unmapped` counts those in none. Tools that name no CWE imply one:
  Gitleaks CWE-798, Trivy vulnerabilities and malicious packages CWE-1035, Checkov CWE-16. Sources:
  `backend/internal/domain/compliance/standards.json`. Not for API tokens.
- **SBOM download.** `GET …/scans/{id}/sbom?format=cyclonedx|spdx` (default `cyclonedx`)
  returns a presigned `GET` URL valid for 5 minutes, served as an attachment
  (`application/vnd.cyclonedx+json` or `application/spdx+json`), with its size and SHA-256. It
  needs view access to the project (API tokens: `scan:write` or `issues:read`); `404` when
  the scan has no SBOM in that format or it expired. `Scan.sbom.formats` lists what exists.
- **Errors** carry a stable `error.code`: `UNAUTHORIZED`, `FORBIDDEN`, `MFA_REQUIRED`,
  `MFA_NOT_ENABLED`, `TOKEN_SCOPE`, `NOT_FOUND`, `VALIDATION_FAILED` (with `metadata.fields`), `CONFLICT`,
  `VERSION_CONFLICT`, `INVALID_TRANSITION`, `USER_NOT_FOUND`, `UPLOAD_MISMATCH`,
  `RATE_LIMITED`, `PROJECT_ARCHIVED`, `WEBHOOK_LIMIT`, `SECRETS_KEY_MISSING`. Unknown JSON fields are
  rejected; internal errors are logged and returned as a generic `500`.
- **CSV export.** `GET …/issues/export.csv` takes the issue list's filters and visibility and
  returns fixed columns (key, project, title, severity, status, tool, rule, path, line, target,
  CVE, KEV, EPSS, assignee, dates, confidence, OWASP categories, code context): never descriptions, snippets or comments. At most 50,000
  rows (`X-Warden-Truncated: true` when cut), 30 exports per user per hour, audited as
  `issues.exported` with the filters and row count; not for API tokens. Text from scanned code
  is defused for spreadsheets: a cell whose first visible character is `=`, `+`, `-` or `@`
  (or a full-width form) gets a leading `'`; control and line-break characters become spaces,
  and bidi controls are dropped. A complete export ends with the line `#warden:end rows=<N>`
  (N data rows): a file without it, or with another count, was cut off, and the web UI refuses
  to save it.
- **Audit verification.** `POST …/audit-log/verify` (org admins, security leads; 10 per org per
  hour) recomputes the org's hash chain like `warden-admin audit verify` and returns
  `{ok, entries, first_bad_id, verified_at}`; the check is recorded as `audit.verified`.
- Lists take `?limit=` (default 50, max 200) and an opaque `?cursor=`, and return
  `{ "items": [...], "next_cursor": … }`.
- **Policy and automation.** Security leads set the SLA days per severity
  (`PATCH /orgs/{org_id}`, optionally re-dating open issues). Project owners define ordered
  auto-assign rules (path glob, tool, minimum severity → a project member); the first
  matching rule assigns each *new* issue when a scan is processed. An archived project
  keeps its issues readable but accepts no scans (`409 PROJECT_ARCHIVED`).

## Notifications

Changes that someone should hear about write an event to an outbox table in the same
transaction as the change itself: an issue assigned to you, an issue reopened (its
assignee, else the project owners), an exception requested (security leads) or decided
(the requester), a scan finished (whoever started it), and a daily SLA digest of your
issues that are overdue or due within three days. The worker's `dispatch_notifications`
job (every minute, and right after each event) turns events into in-app notifications,
re-checking that every recipient is still an active member who can see the object, and
sends email to those whose preference allows it (on by default, except `scan.finished`).
Delivery is idempotent per event and recipient; a failing address is retried with backoff
without holding up anyone else's mail.

Emails contain only the organization, project key, issue key, title, severity, status,
the actor's name and a link to the web UI. They never include snippets, descriptions,
file contents, comments or secrets; titles are HTML-escaped, and header values with line
breaks are refused.

### Webhooks and Slack

Org admins and security leads can send events to a Slack channel (an Incoming Webhook URL) or
to any HTTPS endpoint (Organization → Integrations, or `/orgs/{org_id}/webhooks`), at most 20
per org. Each webhook picks its events (`scan.finished`, `issue.assigned`, `issue.reopened`,
`exception.requested`, `exception.decided`, `component.malicious`), optionally some projects,
and a minimum severity for issue and malicious-package events. The dispatcher queues one
delivery per event and webhook in the same transaction as the notifications, and the worker's
`send_webhooks` job sends them.

- **What is sent.** The same fields an email may show: org, project key and name, scan kind,
  target, status and counts, issue key, title, severity, status, tool, rule and target,
  exception type and decision, the actor's display name, and links. Never code, descriptions,
  file paths, comments, email addresses or secrets. Slack gets a short message with `&`, `<` and
  `>` escaped, so a title can't mention people, broadcast or add a link.
- **Signing.** A generic webhook gets a `whsec_…` secret, shown once (and again only by
  rotating it). Requests carry the [Standard Webhooks](https://www.standardwebhooks.com/)
  headers `webhook-id` (the delivery id, the same on every retry), `webhook-timestamp` and
  `webhook-signature: v1,<base64 HMAC-SHA256 of "id.timestamp.body">`:

  ```python
  key = base64.b64decode(secret.removeprefix("whsec_"))
  expected = "v1," + base64.b64encode(hmac.new(key, f"{msg_id}.{ts}.".encode() + body, hashlib.sha256).digest()).decode()
  ```

  Compare in constant time, reject timestamps more than 5 minutes off and dedupe on
  `webhook-id`; any Standard Webhooks library does this. The body is the `WebhookEvent` schema
  of the OpenAPI document.
- **Where it may send.** `https` only, no credentials in the URL, and never to loopback,
  private, link-local, cloud-metadata, CGNAT, unique-local, multicast, reserved or documentation
  addresses (also in IPv4-mapped, NAT64 and 6to4 form). This is checked when a webhook is saved
  and again on every connection, against the address actually dialled, so DNS rebinding doesn't
  help. Proxies from the environment are ignored, redirects are never followed (a `3xx` is a
  failure), TLS 1.2 or later, 10-second timeout; response bodies are read up to 64 KiB and
  discarded. `WARDEN_WEBHOOK__ALLOW_HOSTS` lifts the address and `https` rules for named hosts,
  for development only.
- **Retries.** Timeouts, DNS, connection and TLS errors, `429` and `5xx` are retried after
  1 min, 5 min, 30 min, 2 h, 6 h and 12 h; other `4xx` and redirects fail at once. `410 Gone`, or
  `WARDEN_WEBHOOK__FAILURE_LIMIT` failed deliveries in a row, turns the webhook off and notifies
  org admins and security leads ("Webhook turned off", `webhook.disabled`, email on by default).
  Turning it on again resets the count. "Send test" (10 per hour) is sent once, even to a webhook
  that is off. The delivery log keeps 30 days.
- **Encryption.** The URL (for Slack it is the credential) and the signing secret are needed in
  clear to send, so unlike API tokens they are stored AES-256-GCM-encrypted under
  `WARDEN_SECRETS__KEY`, bound to their org, webhook and column. The API returns only the URL's
  scheme and host. To rotate the key: set the new one as `WARDEN_SECRETS__KEY`, move the old one
  to `WARDEN_SECRETS__OLD_KEYS`, restart, run `warden-admin secrets rotate`, then drop the old
  key. Creating, changing, rotating, deleting and turning off webhooks is audited (never the URL
  or secret).

## Secrets in git history

A secret deleted from the code is still in the repository's history, and anyone with a clone
has it. `warden scan --history` (see "CI integration") scans every commit for secrets:

- The CLI uploads a `git bundle` of the repository (`git bundle create --all`), never a `.git`
  directory, so it needs the full history (`fetch-depth: 0` on GitHub, `GIT_DEPTH: 0` on GitLab,
  or `git fetch --unshallow`). Only Gitleaks runs.
- Warden checks the bundle before any scanner sees it (`bundlecheck`: header, capabilities,
  ref names and count, pack framing and checksum; it is never unpacked by Warden). git reads it
  only inside the Gitleaks sandbox, fetched into a fresh bare repository with no system or global
  config, hooks off and `fsck` on; nothing in the bundle can configure git or the scan. Gitleaks
  reads at most `WARDEN_SCAN__HISTORY_MAX_COMMITS` (the newest; the scan says when it was cut
  short) and gets 25 minutes, within `WARDEN_SCAN__TIMEOUT`.
- Rejections are scan errors `BUNDLE_INVALID`, `BUNDLE_INCOMPLETE` (a shallow clone, or a bundle
  with prerequisites or a filter) and `BUNDLE_TOO_LARGE` (over
  `WARDEN_SCAN__HISTORY_UPLOAD_MAX_MB`, or more than 10,000 refs).
- Only a secret's commit sha and date leave the sandbox: author, email and commit message are
  dropped by `warden-redact`, like the secret itself.
- There is one issue per rule and secret, however many commits added it, under the target
  `(history)` (filter `source=history`). It shows the oldest commit that added the secret and
  how many did. Source scans and history scans never fix each other's issues; a history issue
  is fixed only when a later history scan no longer finds the secret in any commit (history
  rewritten or the branch deleted). Either way the secret must be rotated.
- Gitleaks reads `git log -p`: the date may be the author date, and changes made only in merge
  commits aren't scanned. Very old repositories with malformed objects may fail `fsck`
  (`BUNDLE_INVALID`).

## Your own scan rules

Org admins and security leads can add Opengrep (SAST) and Gitleaks (secret) rules for their
organization under *Settings → Scan rules* or `/orgs/{org_id}/scan-rules`. They run next to the
built-in rules in every scan of the org, or only in the projects a rule names. Uploaded code
still can't configure its scan: rules come only from the API, never from the repository.

**Rules only add findings.** A body is parsed into a fixed subset and rendered again before any
scanner sees it; everything that could silence or redirect a scan is refused:
- *Opengrep*: YAML with one rule, with `id`, `message`, `severity` (`ERROR`/`WARNING`/`INFO` →
  High/Medium/Low), `languages`, the pattern operators (`pattern`, `patterns`, `pattern-either`,
  `pattern-not`, `pattern-inside`, `pattern-not-inside`, `pattern-regex`, `pattern-not-regex`,
  `metavariable-regex`, `metavariable-pattern`, `focus-metavariable`), taint mode and short
  `metadata`. No `fix`, `paths`, `options`, includes or excludes, YAML anchors, aliases, merge
  keys or tags, and no `security-severity` metadata. The `message` can't contain `$`: Opengrep
  would fill metavariables with the matched code, and only Gitleaks output is redacted. For the
  same reason an org Opengrep finding's title and description come from the rule's own text,
  and no source snippet is kept for it (file and line only). `metadata.confidence` (`HIGH`,
  `MEDIUM`, `LOW`) becomes the issue's confidence; it never changes the severity you gave the rule.
- *Gitleaks*: TOML with one `[[rules]]`: `id`, `description`, `regex`, `secretGroup`, `entropy`,
  `keywords` (lower case: Gitleaks lowercases text before matching them), `path`, `tags`. No
  allowlists, `[extend]` or `useDefault`. Findings are High and go through the same in-sandbox
  redaction as built-in ones, except that a secret an org rule found is masked whole (`****`,
  no visible prefix: rules choosing shifted `secretGroup`s could otherwise show different parts
  of one key); Gitleaks' default allowlist (lock files, `node_modules`, placeholders) applies to
  them too.
- Every regular expression must compile with Go's RE2 and stay short; Opengrep's (PCRE) also
  may not nest repetition such as `(a+)*`, and no rule may match empty text.

Findings carry `org.<key>` (the id from the body), so an org rule can't collide with a built-in
one. A scan records the org rules it ran (`Scan.org_rules`), and an `org.*` issue is fixed
automatically only by a scan that ran that rule and saw it loaded: disabling, deleting or
narrowing a rule never closes its issues. Every change keeps a version (append-only), audited
without the body. *Test on a snippet* runs a draft rule alone in the sandbox (20 per person per
hour); the snippet is deleted when the run ends and Gitleaks matches are reported by line only.
Limits: 200 rules per scanner, 64 KiB per rule and 1 MiB per org.

## Images, SBOMs, components, licenses and exploit data

**Container images.** An image scan takes the tarball from `docker save` (Docker and OCI
layouts), at most `WARDEN_SCAN__IMAGE_UPLOAD_MAX_MB`. Warden checks it before Trivy sees it
(`imagecheck`: one image, at most 4096 entries and 256 layers, only files and directories, every
referenced blob present, safe names; the worker never unpacks it) and runs Trivy and Gitleaks,
each in its own sandbox. Rejections are scan errors `IMAGE_INVALID`, `IMAGE_TOO_LARGE` and
`IMAGE_MULTIPLE`. Issues are tracked per `target` (the image repository): an image scan only
auto-fixes issues of the same target, never source-code issues or another image's.

**Secrets in image layers.** Inside the Gitleaks sandbox, `warden-layers` unpacks each layer in
turn (regular files only, no links or devices, bytes and entries capped at four times the image
limit) and Gitleaks reads it; the findings go through `warden-redact` like any other. A secret is
reported once per image, at the lowest layer that holds it (`Issue.image_layer`: the layer's
digest, its index and how many layers hold it), also when a later layer deletes the file: it is
still in the image for anyone who pulls it. Rotate the secret; rebuilding without it is not
enough while the old image exists. The issue's fingerprint doesn't include the digest, so a
rebuilt image that still holds the secret keeps its issue.

**Pulling from a registry.** `POST …/projects/{id}/scans/pull` (or *New scan → Image from a
registry*) scans an image the worker pulls itself, by digest only (`repo@sha256:…`, never a
tag), at most `WARDEN_SCAN__PULL_MAX_MB`, picking `WARDEN_SCAN__PULL_PLATFORM` from a
multi-platform list. Every blob and the manifest are checked against their digests; every
connection, including redirects to a CDN and token realms, refuses internal addresses, no proxy is
used, and credentials go only to the registry's host (Basic) or to a token realm on the same site
(same host or registrable domain, e.g. `auth.docker.io` for Docker Hub); a realm on another site
ends the scan with `PULL_BLOCKED` and never gets them. Warden never runs the image, and checks it
with `imagecheck` like an upload. A registry at a private address, over `http` or with a
single-label name needs `WARDEN_REGISTRY__ALLOW_HOSTS`; with Helm, pulls and the credential test
reach public addresses on 443 (`networkPolicy.egress.registries`). Org admins and security leads keep one credential per registry host under
*Settings → Registries* (`/orgs/{org_id}/registries`): the password is write-only and stored
encrypted under `WARDEN_SECRETS__KEY`. Failures end the scan with `PULL_UNAUTHORIZED`,
`PULL_NOT_FOUND`, `PULL_TOO_LARGE`, `PULL_BLOCKED`, `PULL_PLATFORM` or `PULL_FAILED`.

**SBOM.** Trivy writes one JSON report per scan; Warden converts it to SARIF for findings, to a
CycloneDX SBOM (spec 1.7) named after the project key with a `warden:scan_id` property, and to an
SPDX 2.3 JSON SBOM named after the project key (`documentNamespace` `urn:uuid:<scan id>`, the
scan id in `creationInfo.comment`). Both are kept in object storage for
`WARDEN_SCAN__SBOM_RETENTION`. Development dependencies are left out, as Trivy does by default.
A missing or invalid SBOM never fails the scan.

**Component inventory.** Every package Trivy reports (except the scanned project itself) is
recorded per project and target (source code, or each image repository): the latest completed
or partial scan where Trivy succeeded replaces that target's rows, keeping when each component
was first seen; a scan where Trivy failed leaves them. `GET /orgs/{org_id}/components` answers
"which projects use xz 5.6.0?" (a name prefix, also matched after `:` or `/` so `log4j-core` and
`logrus` find Maven and Go names; ecosystem, exact version, project, malicious only; names compare
case-insensitively, PyPI names per PEP 503), with the number of projects, open
issues and whether an advisory lists it; `…/components/usage` lists where one is used. Org
admins and security leads see every project, other members only theirs; archived projects are
left out. Ecosystems use OSV's names (npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet,
Packagist); OS packages keep Trivy's type (`alpine`, `debian`…).

**Malicious packages.** `make mirror` also downloads OSV's `all.zip` for each of those eight
ecosystems (`WARDEN_OSV_ECOSYSTEMS` narrows the list, `WARDEN_OSV_URL` changes the source). The
worker reads only the OpenSSF `MAL-` advisories in them, in place (nothing is extracted; sizes,
counts and every field are capped) and keeps the previous data if a file is bad. A scanned
package whose ecosystem, name and version match becomes a **Critical** Trivy issue
(`malicious:<id>`, so the default gate fails), and security leads and the project's owners are
notified (`component.malicious`). When new advisories arrive, the `match_malicious` job checks
the inventory and creates or reopens those issues without waiting for a scan; the next scan
auto-fixes them if the package is gone. Advisories that list explicit versions, or all
versions, are supported; other range forms are skipped and counted in the Vulnerability data
card. Advisories never close, hide or downgrade an issue.

**License policy.** Off until a security lead sets it (Org settings, or
`PUT /orgs/{org_id}/license-policy`). Each Trivy license category (forbidden, restricted,
reciprocal, notice, permissive, unencumbered, unknown) is *allow*, *review* (a Medium issue) or
*block* (a High issue, which fails the default gate); a Deny list of SPDX ids always blocks and an
Allow list never reports (Allow wins, ids compare without case). Expressions follow SPDX: with `OR`
one acceptable alternative is enough, with `AND` any blocked id blocks, `WITH` exceptions count as
the base license; anything else is `LicenseRef-unknown` in Trivy's category. License data comes
from the lockfile: npm `package-lock.json`, Cargo and images carry it, `go.mod` and
`requirements.txt` don't. Changes apply from the next scan (license issues that no longer match
are auto-fixed) and are audited as `org.license_policy_changed`.

**Exploit data.** `make mirror` also downloads the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
catalog and the [FIRST EPSS](https://www.first.org/epss/) scores into the mirror
(`scripts/sync-mirror.sh intel` refreshes only these and the OSV feeds; `WARDEN_KEV_URL` and `WARDEN_EPSS_URL`
override the sources, `WARDEN_KEV_FALLBACK_URL` the copy tried when cisa.gov fails, and
`WARDEN_MIRROR_SKIP_TRIVY=1` skips the Trivy DB step when something else fetches it, as the
Helm chart's CronJob does). The worker's `load_vuln_intel` job loads them hourly when they change,
after strict checks (sizes, gzip bomb, every row), and keeps the previous data if a file is bad.
Issues then show whether a CVE is known exploited and its EPSS score; the issue list filters
(`kev`, `epss_min`) and sorts (`-epss`) on them, and the gate can fail on KEV. They only rank
issues: they never change severity, status or the SLA, and never hide an issue. KEV matches the
CVE ids Trivy reports, so an alias Trivy doesn't use (for example CVE-2023-44487, which Trivy
reports for `golang.org/x/net` as CVE-2023-39325) isn't flagged. Run the sync daily (cron, or a
Kubernetes CronJob writing to the mirror volume); Org settings warns when a feed is more than 7
days old. Loading uses a temporary table, so the database must keep the default `TEMPORARY`
privilege for `warden_app` (the component inventory uses one too).

**What to upgrade first.** For a vulnerable package an issue says whether the project asks for it
itself (`dependency`: `direct` or `indirect`), the shortest chain that brings it in
(`dependency_path`, e.g. `express@4.16.0 → qs@6.5.1`), and whether the project's own code imports it
(`reachability`). These only rank: they never change severity, status, SLA or the gate, and never
hide an issue.

| Lockfile | Direct or indirect | Chain | Imported |
|---|---|---|---|
| `package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock` | yes | yes | yes |
| `yarn.lock` | yes | yes | yes, but never `not_imported` |
| `go.mod` | yes | direct only | yes, but never `not_imported` |
| `Gemfile.lock`, `composer.lock`, `Cargo.lock`, `packages.lock.json` | yes | yes | no |
| `pom.xml` | direct only | direct only | no |
| `Pipfile.lock`, `requirements.txt` | no | no | yes, but never `not_imported` |
| `gradle.lockfile` | no | no | no |

`imported` means that a file next to or below the lockfile imports the package, not that the
vulnerable function is called. `not_imported` is said rarely: only for a direct package that no
other package needs, when every source file was read, nothing computes what it imports, and nothing
(scripts, configuration, Dockerfiles) names the package. Anything else is left empty: unknown. An
indirect package that the code doesn't import is unknown, because its parent may use it.

`GET …/projects/{id}/upgrades` groups a project's open vulnerabilities by package and recommends
the lowest version that fixes all of those that have a fix, within the same major version when one
exists. It is null when Warden isn't sure, and never a version that OSV lists as malicious. For an
indirect package, `dependency_path[0]` is the dependency to upgrade.

**Maven and Gradle.** The scan runs offline and never runs your build, so from a `pom.xml` Trivy sees
only the packages it lists with a version it can resolve: no transitive packages, and none whose
version comes from a parent POM (Spring Boot's). For one Spring Boot 2.5 project that was 10 of 149
vulnerabilities; the scan's coverage names such manifests. Commit a `gradle.lockfile`
(`gradle dependencies --write-locks`), which lists everything, or scan the built image as well.

## CI integration

The `warden` CLI scans a git checkout from a pipeline and fails the build on blocking issues.
It zips the tracked and untracked-but-not-ignored files (no symlinks), uploads the archive,
starts the scan, waits for it and applies the scan gate:

```bash
export WARDEN_TOKEN=wdn_...   # a project API token with scope scan:write
warden scan --url https://warden.example.com --org <org id> --project <project id> \
  [--dir .] [--tools gitleaks,opengrep] [--fail-on high] [--fail-on-kev] [--allow-incomplete] \
  [--ignore-context test,vendored,generated] [--timeout 30m] [--sbom-out bom.cdx.json [--sbom-format cyclonedx|spdx]]

# a container image instead of the checkout (Trivy only):
warden scan --url … --org … --project … --image ghcr.io/acme/api:1.4.2
warden scan --url … --org … --project … --image-tar api.tar --target ghcr.io/acme/api

# every commit of the repository, for secrets (Gitleaks only; needs the full history):
warden scan --url … --org … --project … --history

# also comment on the pull/merge request, and on its changed lines:
warden scan --url … --org … --project … --comment auto --comment-inline
```

`--history` can't be combined with `--image`, `--image-tar` or `--sbom-out`, and fails early
on a shallow clone. Run it where the full history is checked out, for example nightly on the
default branch (see "Secrets in git history").

`--comment auto|github|gitlab|off` (default `off`) posts one summary on the pull or merge
request and updates it on later runs: passed or failed, counts per severity, and up to 20
blocking issues (new ones marked, with severity, key, title, rule, location and a link to
Warden), never code, descriptions or secrets. Source, image and history scans each keep their
own comment. Text from scanned code is escaped and @mentions, references and links in it are
broken. `auto` uses `GITHUB_ACTIONS` or `GITLAB_CI`. On GitHub it needs `GITHUB_TOKEN` with
`pull-requests: write` and a `pull_request` event (`GITHUB_API_URL` for GitHub Enterprise
Server); on GitLab, a merge request pipeline and a project access token with the `api` scope in
`WARDEN_GITLAB_TOKEN` (`CI_JOB_TOKEN` can't write notes). The CLI only updates a comment its own
token posted, sends the token only to the CI's own `https` API, never to Warden, and never prints
it. A comment that can't be posted is a warning and never changes the exit code. A GitHub App
installation token can't tell which comment is its own, so it posts a new one each run. The
summary also says when a scanner didn't finish and which languages in the upload have no code
analysis rules, so "passed" can't be mistaken for "everything was checked".

`--comment-inline` (off by default, needs `--comment`, source scans only) also comments on the
lines the pull or merge request adds, for new blocking issues: severity, key, title, rule and a
link, never code, descriptions or secrets. At most 10 per run; issues on other lines stay in the
summary. A comment is posted only when the issue's line is in the forge's diff and the scanned file
has the same text there. On GitHub, `actions/checkout` checks out a merge with the target branch by
default, so line numbers can differ when the target branch moved: use
`ref: ${{ github.event.pull_request.head.sha }}` to scan the head itself. Rerunning never posts an
issue twice. Once an issue no longer blocks (only a complete scan with the same tools, gate and
directory can tell), its comment says so and, on GitLab, its thread is resolved. `--dir` may be a
subdirectory of the repository (not a submodule). GitLab 15.7 or later. A finding is new only in
the scan that first finds it: if branch pushes are scanned as well, the pull request's scan may no
longer see it as new, and it is in the summary only.

`--image` runs `docker save` and tracks issues under the repository without its tag
(`alpine` becomes `docker.io/library/alpine`). `--sbom-out` writes the scan's SBOM (CycloneDX,
or SPDX with `--sbom-format spdx`) after checking its SHA-256 (exit `2` if the scan has none).

It prints how many files were scanned, what was left out and why, the languages without rules, the
tools that didn't finish, and the blocking issues (key, severity, title, file:line, link). It exits
`0` when the gate passes, `1` when it fails and `2` on any error (authentication, network, a failed
or timed-out scan). A scan that a scanner didn't finish fails the gate even with no blocking issue;
`--allow-incomplete` accepts it. With a server older than the CLI, which can't report this, the CLI
applies the same rule to scans that ended `partial`.
`--ignore-context` takes test, vendored or generated code out of the gate; the output and the pull
request comment say what was left out, with counts. A server that doesn't know it counts everything,
and the CLI warns. The token is read only from `$WARDEN_TOKEN` and never printed; only `https://`
servers are accepted (plain `http://` only for `localhost`). Create the token under the
project's settings in the web UI (or `POST /orgs/{org_id}/projects/{id}/tokens`) and store it
as a secret CI variable. The `warden` binary ships in the release archives
(`go install github.com/aupv9/warden/backend/cmd/warden@<tag>` also works).

### GitHub Actions

```yaml
name: Warden
on:
  push:
    branches: [main]
  pull_request:          # pull requests from forks get no secrets, so no scan
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-24.04
    env:
      WARDEN_VERSION: v0.2.0
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: { persist-credentials: false }
      - name: Install the Warden CLI (checksum and provenance verified)
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          a="warden_${WARDEN_VERSION}_linux_amd64"
          gh release download "$WARDEN_VERSION" -R aupv9/warden -D "$RUNNER_TEMP" -p "$a.tar.gz" -p "warden_${WARDEN_VERSION}_checksums.txt"
          cd "$RUNNER_TEMP"
          sha256sum -c --ignore-missing "warden_${WARDEN_VERSION}_checksums.txt"
          gh attestation verify "$a.tar.gz" -R aupv9/warden
          tar -xzf "$a.tar.gz" --strip-components=1 "$a/warden"
      - name: Scan
        env:
          WARDEN_TOKEN: ${{ secrets.WARDEN_TOKEN }}
        run: |
          "$RUNNER_TEMP/warden" scan --url https://warden.example.com \
            --org 00000000-0000-0000-0000-000000000000 --project 00000000-0000-0000-0000-000000000000 --fail-on high
```

### GitLab CI

Add `WARDEN_TOKEN` under Settings → CI/CD → Variables as a masked, protected variable.

```yaml
warden:
  stage: test
  image: alpine:3.22          # pin by digest
  variables:
    WARDEN_VERSION: v0.2.0
    WARDEN_URL: https://warden.example.com
    WARDEN_ORG: 00000000-0000-0000-0000-000000000000
    WARDEN_PROJECT: 00000000-0000-0000-0000-000000000000
  script:
    - apk add --no-cache git curl
    - git config --global --add safe.directory "$CI_PROJECT_DIR"
    - a="warden_${WARDEN_VERSION}_linux_amd64"
    - base="https://github.com/aupv9/warden/releases/download/${WARDEN_VERSION}"
    - curl -fsSLO "$base/$a.tar.gz" && curl -fsSLO "$base/warden_${WARDEN_VERSION}_checksums.txt"
    - grep " $a.tar.gz\$" "warden_${WARDEN_VERSION}_checksums.txt" | sha256sum -c -
    - tar -xzf "$a.tar.gz" --strip-components=1 "$a/warden"
    - ./warden scan --url "$WARDEN_URL" --org "$WARDEN_ORG" --project "$WARDEN_PROJECT" --fail-on high
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
```

Protected variables are only exposed on protected branches and tags, hence the rule.

### Comments and history scans in CI

For the pull request comment on GitHub, give the job `permissions: { contents: read,
pull-requests: write }`, add `GITHUB_TOKEN: ${{ github.token }}` to the Scan step's `env` and
`--comment auto` to its command (and `--comment-inline` for comments on the changed lines; the same
permission is enough). Pull requests from forks get a read-only token (and no
secrets), so they aren't scanned. On GitLab, store a project access token with the `api` scope
(Reporter or higher) as the masked variable `WARDEN_GITLAB_TOKEN`, add `--comment auto`, and
run the job in merge request pipelines (`$CI_PIPELINE_SOURCE == "merge_request_event"`; with
protected variables, only MRs targeting protected branches get them). To resolve the threads of
`--comment-inline`, the token needs the Developer role; with Reporter only their text is updated.

For history scans, add a scheduled job on the default branch with the full history:
`actions/checkout` with `fetch-depth: 0` and a `schedule:` trigger on GitHub, or a pipeline
schedule with `GIT_DEPTH: 0` on GitLab, running `warden scan … --history`. The web UI's CI setup
card (Project settings) builds both snippets for a project.

### Importing other tools' results

`warden import` brings another tool's findings into Warden, where they get owners, SLAs,
exceptions, the audit log and the gate like Warden's own:

```bash
warden import --url … --org … --project … --tool codeql [--category /language:python/] \
  [--fail-on high] [--allow-incomplete] [--comment auto] python.sarif
warden import --url … --org … --project … --tool gitlab-sast --format gitlab-sast gl-sast-report.json
```

- **Input:** a SARIF 2.1.0 file, or a GitLab SAST report (schema 15.x), at most
  `WARDEN_SCAN__IMPORT_MAX_MB`. `POST …/projects/{id}/scans/import` creates the scan, followed by
  the usual upload and `…/start`.
- **`--tool`:** `codeql`, `gitlab-sast`, `semgrep`, `snyk-code`, `sonarqube`, or
  `external.<key>` for any other tool. It can never name one of Warden's scanners.
- **Where issues are tracked:** imported issues have tool `external` and `external_tool` set, under
  the target `(import) <tool>[ <category>]`. An import auto-fixes only the issues of its own tool
  and category, with the usual guard ratio. Warden's own scans never fix an imported issue, and an
  import never touches theirs.
- **`--category`:** separates runs of one tool, like GitHub's category (CodeQL analyzes one
  language per run). Without it, the CLI takes the SARIF's `runs[0].automationDetails.id` up to
  its last `/`.
- **What is read and kept:** the worker parses the file as hostile input and never runs or
  unpacks anything in it. It reads at most 10 runs, 50,000 results and 5,000 rules; more is
  `IMPORT_TOO_LARGE`, and a malformed file is `IMPORT_INVALID`. It keeps rule ids, titles,
  messages, plain-text rule descriptions and help, CWEs, paths, lines, severities and partial
  fingerprints. Snippets, code flows, related locations, fixes, attachments and markdown are
  dropped, and control and bidi characters are removed.
- **Paths:** paths must be relative to the source root, or under the run's `%SRCROOT%`;
  otherwise the result is dropped.
- **Secret screening:** every kept string is screened by Gitleaks in the sandbox, with the org's
  Gitleaks rules too, before anything is stored. A matched string is dropped; a matched path or
  rule id drops its result. The scan shows how many strings were screened out and how many results
  were dropped. If Gitleaks can't run, the scan fails with `IMPORT_SCREEN_FAILED` and nothing is
  stored.
- **Severity:** from `security-severity` (≥ 9 Critical, ≥ 7 High, ≥ 4 Medium, else Low), else
  the level (error High, warning Medium, note Low). GitLab's Info and Unknown are Low.
- **Identity:** an issue keeps its identity through code moves when the tool writes partial
  fingerprints, as CodeQL and GitLab do. Without them, the identity is the rule, the path and the
  message.
- **In CI:** in GitHub Actions, run it after `github/codeql-action/analyze` (with `output:`), once
  per language's `.sarif`. In GitLab CI, run it after the SAST template's job, on
  `gl-sast-report.json`. The web UI's CI setup card builds both snippets.

## Development

| Command | |
|---|---|
| `make test` | Unit tests with the race detector |
| `make test-int` | Integration tests against a real Postgres (testcontainers): RLS, grants, River |
| `make lint` | gofmt, go vet, staticcheck, tsc |
| `make vulncheck` | govulncheck over dependencies and the Go toolchain |
| `make build` | Static binaries in `backend/bin` |
| `make build-webui` | `warden-api` with the web UI bundled (`-tags webui`; `make web-dist` builds the UI) |
| `make image` / `make image-smoke` | The container image `warden:dev`, and a smoke test of it: the UI and its CSP, `web-config`, the `docker` CLI |
| `make fuzz` | Every fuzz target of the hostile-input parsers for `FUZZTIME` each (default `30s`); CI runs it on every pull request |
| `make test-rules` | Warden's own SAST rules on their fixtures, with the pinned Opengrep |
| `make test-flow` | The flow engine's tests and its rules on their fixtures (Java 21; the jars come from Maven Central once, checked by SHA-256, into `.cache/joern`) |
| `make flow-image` | The Joern image `warden/joern:local`, tried under the sandbox's limits |
| `make bench` | Detection quality: recall and false positives on known answers, against `benchmarks/thresholds.json` (Docker) |
| `make backup-drill` | Backup and restore rehearsal with throwaway Postgres containers (Docker only) |
| `make e2e` | End-to-end smoke test against the running dev stack (`make up`, `migrate`, `api`, `worker`, `mirror`); creates a new org each run |

Code that handles hostile input (`zipcheck`, `imagecheck`, `sarif`, `trivyjson`, `sbom`,
`redact`, `intel`, `ecosystem`, `reach`, `rulepack`, the flow engine) has tests for the attacks, not just the happy path. Test fixtures never contain real-looking secrets; they are built
at test time.

### Detection quality

`make bench` measures recall and false positives of the Opengrep rules on OWASP BenchmarkJava, OWASP
BenchmarkPython and Warden's own corpus (C#, Go, Java, JavaScript/TypeScript, Kotlin, PHP, Python,
Ruby), with the command and sandbox settings of a real scan. CI fails when a result is worse than
`benchmarks/thresholds.json`. Results, method and limits: [benchmarks/README.md](benchmarks/README.md).

### Self-scan

Warden scans itself with its own pipeline before every release:

```bash
make mirror             # Trivy DB, pinned Opengrep rules, CISA KEV, FIRST EPSS, OSV (the only step that needs the Internet)
make selfscan           # fails on any Critical finding
make selfscan-release   # fails on any Critical or un-baselined High
```

The self-scan also runs the guardrails in `rules/guardrails`, and fails when any Opengrep rule
doesn't load. It needs a mirror built by this version (`make mirror`).

Accepted findings live in [`.warden/baseline.json`](.warden/baseline.json); each entry needs a
reason of at least 20 characters and expires within 180 days. To push any archive through
the pipeline locally: `go -C backend run ./cmd/selfscan -root .. -zip some.zip`, or a git bundle
through the history pipeline: `… -bundle repo.bundle [-max-commits N]`.

## Project layout

```
backend/                 Go module
  cmd/                   warden-api, warden-worker, warden-migrate, warden-admin,
                         warden-redact, warden-sarif-gate, warden-rulepack, warden-bench, selfscan,
                         warden (CI client)
  internal/api/          REST API (gin), OpenAPI document
  internal/service/      business rules: permissions, issue workflow, exceptions, scans
  internal/store/        Postgres repositories, hash-chained audit log
  internal/auth/         OIDC access-token and JWKS verification
  internal/domain/       fingerprints, severity mapping, issue state machine, permission matrix,
                         license policy, ecosystem names and version order, compliance mappings,
                         upgrade advice
  internal/scan/         zipcheck, imagecheck, bundlecheck, sandbox, SARIF and Trivy JSON parsers, SBOM,
                         redactor, orchestrator, result processor (findings → issues), release gate,
                         reachability (which packages the code imports)
  internal/rulepack/     builds the mirror's Opengrep rules and their manifest
  internal/intel/        CISA KEV, FIRST EPSS and OSV malicious-package parsers
  internal/storage/      S3-compatible client (presigned uploads and downloads, put, delete)
  internal/notify/       notification dispatch (outbox → notifications), email rendering, SMTP
  internal/webhook/      webhook and Slack delivery: URL checks, SSRF-safe client, payloads, signing
  internal/secretbox/    AES-256-GCM keyring for webhook URLs and secrets
  internal/auditlog/     the audit log's hash chain (API and worker)
  internal/pack/         zips a git working tree like an upload (selfscan, warden CLI)
  internal/worker/       background jobs (River): scans, source and SBOM purge, risk-acceptance
                         expiry, notifications, SLA digest, exploit-data loading, malicious-package match,
                         webhook delivery and pruning
  internal/migrations/   SQL migrations (goose), River tables, role grants, schema version
  internal/metrics/      Prometheus metrics and the admin listener
  internal/webui/        the web UI embedded in warden-api (-tags webui), with its CSP
  internal/app/          wiring shared by the binaries: logging, health, schema gate
frontend/                React + TypeScript + Vite, OIDC (PKCE); design spec in DESIGN.md
scanners/                sandbox images and pinned digests; joern/: the flow engine (Scala, on Joern's libraries)
rules/                   pack/: Warden's own SAST rules (wdn/) and their fixtures (tests/), shipped in the
                         mirror; flow/: the rules in the Joern image; guardrails/: rules about
                         Warden's own code, self-scan only
benchmarks/              detection benchmark: corpus, thresholds, results
deploy/                  Keycloak realm, Postgres role bootstrap; compose/: production Compose, Caddy, mirror timer;
                         helm/: the Helm chart and its checks
scripts/                 mirror sync, env and secret generators, image and compose smoke tests
```

Warden is built on [common-go](https://github.com/aupv9/common-go) (configuration,
logging, OpenTelemetry, health checks, the HTTP server and the response envelope), with
[pgx](https://github.com/jackc/pgx), [goose](https://github.com/pressly/goose) and
[River](https://github.com/riverqueue/river) for Postgres, migrations and jobs.

## Releases

Tags `vMAJOR.MINOR.PATCH` on `main` publish a [GitHub release](https://github.com/aupv9/warden/releases)
after the full CI suite and the release self-scan gate pass: static Linux binaries
(`warden-api`, `warden-worker`, `warden-migrate`, `warden-admin` and the `warden` CI client; amd64 and arm64) with SPDX SBOMs and
checksums, and the image `ghcr.io/aupv9/warden` (amd64 and arm64; the web UI is bundled in
the image's `warden-api`, not in the binary tarballs). The version is stamped
into the binaries and served at `/info`.

### Verifying a release

Every artifact and the image carry a Sigstore build-provenance attestation that ties them
to this repository's release workflow. Verify before running:

```bash
sha256sum -c --ignore-missing warden_v0.1.0_checksums.txt
gh attestation verify warden_v0.1.0_linux_amd64.tar.gz -R aupv9/warden
gh attestation verify oci://ghcr.io/aupv9/warden@sha256:<digest> -R aupv9/warden
```

Pull the image by the digest from the release notes, not by tag.

## Security invariants

Changes that weaken one of these need an explicit discussion in the pull request:

- Merging never hides a finding: one joins only an open issue, or a decided one that already named
  its rule. `code_context` never changes severity, status or SLA, and the gate ignores a context only
  when its caller asks, and says so.
- A scan that couldn't look at a file says so: files without any analysis make it partial, and the
  gate doesn't pass.
- Archives are only ever extracted by `zipcheck.Extract`; the one other tar reader is
  `sandboxio`, which moves a scan's input into and reports out of a scanner Pod (Kubernetes
  backend) with the same refusals. Image tarballs are checked by
  `imagecheck` and never extracted by the worker; Trivy reads them, and `warden-layers`
  (`layerscan`) unpacks their layers for Gitleaks, only inside the sandbox, with the same
  refusals and caps.
- A history upload is a git bundle checked by `bundlecheck` without unpacking; git reads it only
  in the Gitleaks sandbox, fetched into a fresh bare repository with no system or global config,
  no hooks and `fsck` on. The scan mode and commit limit come from the sandbox, never the upload.
  Only a secret's commit sha and date leave the sandbox; author, email and commit message are
  dropped there. Source and history scans never fix each other's issues.
- Everything a scanner writes (SARIF, Trivy JSON, the SBOM) is hostile input: size-capped and
  parsed into typed values. SBOMs are only served as attachments through 5-minute links.
- CISA KEV and EPSS only rank issues; they never change severity or status or hide an issue.
  Confidence, dependency context and reachability only rank too: `not_imported` is never said when a
  file was skipped, too big or unreadable, or the code imports dynamically.
  OSV malicious-package advisories may create or reopen Critical issues for scanned or
  inventoried packages; no feed ever closes, hides or downgrades an issue.
- An upgrade recommendation is never a version that OSV lists as malicious.
- `scan/reach` reads the upload in the worker through an `os.Root`: regular files only, no link
  followed, nothing executed, with caps on files, bytes and time.
- An issue is auto-fixed only by a scan that looked for it: its Opengrep rule was loaded, and Opengrep
  didn't drop the file or give up on it. Removing a rule from the mirror never closes its issues
  (except those of Warden's own retired guardrails).
- A finding's data flow holds file and line only, and of Opengrep's notifications only the file, rule
  id and kind are kept: both quote matched code, which nothing outside Gitleaks' sandbox redacts.
- The flow engine never runs, loads or resolves anything from the upload: it lists the files itself (no
  links) and starts one JVM per language in the same sandbox. No text of the upload is in its report or
  log. Whatever the upload makes a language's process do, the report names what is missing.
- Joern's report is checked against the upload: a path that isn't one of its files, a rule the report doesn't list
  or an impossible count makes the whole run failed. Its issues are fixed only by a scan in which the rule
  finished and every file of the language was read.
- The rules about Warden's own code (`rules/guardrails`) run only in the self-scan; the mirror that
  customers' scans use never holds them. No built-in Opengrep rule that matches a credential's value
  ships.
- Scanner containers run with `runsc`, `--network=none`, a read-only rootfs, a non-root
  user and `--cap-drop=ALL`, with no Docker socket. Images are pinned by digest. Only the
  worker (and the mirror job) holds the Docker socket; the API never does. `app.env=prod`
  refuses `runc`, plain-http sign-in and public URLs, and placeholder secrets.
- On Kubernetes the worker has no Docker socket and no rights outside the sandbox namespace
  (Pods and `pods/exec` there; `get` on its one RuntimeClass); scanner Pods have no
  service-account token, no network (checked by a canary at startup and before each scanner
  runs) and run under gVisor; input and reports cross only through `warden-sandbox-io`, which
  refuses links, escapes and oversized streams.
- The admin listener (`/metrics`, worker health) is internal only, and metrics carry no
  org, project or user labels.
- Scans, issues and the audit log are never deleted. The app role can't delete notifications or
  outbox events; old ones go only through `warden_prune_notifications()`, which works in one org
  and refuses anything younger than a day.
- The CSV export holds no descriptions, snippets or comments, defuses spreadsheet formulas in
  text from scanned code, and is audited; API tokens can't use it.
- Gitleaks is the only secret scanner, and raw secrets never leave its sandbox, in any form a
  reader could decode back (percent-encoding, path normalization).
- Uploaded code can't configure or silence its own scan. Config, ignore and baseline files in it
  (`.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `.gitignore`, `.checkov.yaml`,
  `.checkov.baseline`, `trivy.yaml`, `.trivyignore`) have no effect, nor do `nosemgrep` and
  `gitleaks:allow` comments; a finding with a `checkov:skip` comment is still reported. Every file the
  upload check doesn't hand to the scanners is counted in the scan's coverage. An org's own rules come only from the API, are
  re-rendered from a parsed subset that can only add findings (no allowlists, ignores, paths or
  fixes), carry `org.` ids, and never auto-fix issues of a rule that didn't run. Their versions
  are append-only, rules are only soft-deleted, and rule-test snippets never reach job arguments
  or logs and are deleted after the run.
- Every business table has `org_id` under forced RLS. The app role has no `BYPASSRLS` and
  can't update or delete the audit log. Only `warden-migrate` connects as the schema owner.
- Permissions are checked in the service layer (`internal/domain/rbac`); RLS is the second
  line of defence.
- Authentication errors are generic; the reason is logged, never returned.
- Webhook URLs and signing secrets are stored only AES-256-GCM-encrypted under `secrets.key`,
  bound to their org, row and column; the API returns the URL's scheme and host only, and the
  secret once. Webhooks are sent by one client that refuses internal addresses at dial time,
  ignores proxies and never follows redirects, and their bodies are built from the same
  allow-listed columns as emails.
- The CLI sends a CI token only to the CI's own `https` API, never to Warden. Text from scanned
  code is escaped in pull/merge request comments, with mentions and links broken. Inline comments
  follow the same rules. The forge's diff is parsed as hostile text, and a patch that doesn't add up
  gives no comment; files are read only to compare a line, never outside the scanned directory, and
  their text is never sent.
- An imported report is parsed as hostile input, never executed or unpacked, and nothing from it
  is stored unless Gitleaks screened it in the sandbox; screening fails closed. Imported issues
  are always tool `external`: an import never creates, reopens or fixes an issue of a Warden
  scanner, and no Warden scan fixes an imported one.
- Images are pulled only by digest, by one client that refuses internal addresses at dial time
  and on every redirect and token realm, uses no proxy, and checks every manifest and blob
  against its digest within `scan.pull_max_mb`; a pulled image is never run, and only
  `imagecheck` and the sandbox read it. Registry passwords are stored only
  AES-256-GCM-encrypted under `secrets.key`, bound to their org, row and column; they are sent
  only to the registry's host or a token realm on the same site, never to a redirect target,
  never returned by the API and never logged.
- The identity provider (issuer, audience, keys) is server configuration only; no API or
  org setting can change it. An org's sign-in policy can only add requirements. Accounts are
  never linked by email: only `warden-admin user relink` moves one to a new subject.
- API tokens: only a SHA-256 of the secret is stored and the secret is shown once. Tokens
  are looked up across orgs only through the `warden_lookup_token` SECURITY DEFINER function
  (exact prefix, one row); everything after that runs under the token's org. What a token may
  call is one allow-list (`internal/api/tokens.go`), default deny. Credentials never appear
  in logs.

## Contributing

Issues and pull requests are welcome. Please run `make lint test` before opening a pull
request, and `make test-int` when touching the database. For changes to scanners, flags or
images, run a sample archive through the real pipeline and check that no raw secret appears
in any SARIF report.

Merge only when CI is green. Branch protection on `main` requires these status checks, the
jobs of [`ci.yml`](.github/workflows/ci.yml): `lint`, `vulncheck`, `test`, `fuzz`,
`integration`, `frontend`, `image`, `helm`, `helm-cluster`, `selfscan` and `kube`; a job added to `ci.yml`
joins the list. [`nightly.yml`](.github/workflows/nightly.yml) fuzzes every target for 10
minutes and runs `scripts/upgrade-test.sh` (the last baseline release, upgraded on Compose to
an image built from `main`: data, audit chain, API and the schema gate); a failure opens an
issue titled `Nightly fuzz: <target>` or `Nightly upgrade test`.

## Reporting a vulnerability

Please don't open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/aupv9/warden/security/advisories/new).

## License

[MIT](LICENSE)
