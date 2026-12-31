# Changelog

All notable changes to Warden are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

After upgrading, run `make mirror` (or the mirror job) once: the rules are built differently. The
Compose and Helm mirror images must be rebuilt from this release.

### Added

- SAST rules for every language Opengrep has security rules for: 24 instead of 8 rule directories
  (Java, C#, PHP, Ruby, Kotlin, Scala, Rust, Swift, C, … had none). `warden-rulepack` builds them,
  with Warden's own pack (`rules/pack`), into the mirror and writes `opengrep/manifest.json`.
- 175 SAST rules of Warden's own for Java, Kotlin, C#, PHP, Go, Python, JavaScript/TypeScript, Ruby and
  GitHub Actions (text that anybody can write, pasted into a workflow's script)
  (ids `wdn.<lang>.<rule>`). `make test-rules` runs each on vulnerable and safe code with the pinned
  Opengrep; CI runs it too.
- Source scans record what they covered: files, languages with their rule counts, what was left
  out and why. The CLI, the pull request summary and the web UI show it.
- Gate: `fail_on_incomplete`, `complete`, `incomplete_tools`; `--allow-incomplete` for `warden scan`
  and `warden import`.
- `warden scan --comment-inline`: comments on the pull or merge request's changed lines for new
  blocking issues.
- Issues have a `confidence` (Opengrep rules that state one) and, for taint findings, a `data_flow`
  from source to sink: files and lines only.
- Compliance report for OWASP Top 10 2021, CWE Top 25 (2026) and PCI DSS 4 requirement 6.2.4, in the
  API and the web UI; `owasp` on issues.
- Vulnerable packages say whether they are a direct dependency, which chain brings them in, and
  whether the project's code imports them (Go, npm, PyPI). They only rank.
- `GET …/projects/{id}/upgrades` and the project's Upgrades tab: open vulnerabilities grouped by
  package, with the lowest version that fixes them all, never one that OSV lists as malicious.
- Filters `confidence`, `owasp`, `dependency` and `reachability` for issues, their counts and the CSV
  export, which has two new last columns: `confidence` and `owasp`.
- Detection benchmark: `make bench` scores the Opengrep rules per language and bug class on the
  OWASP Benchmark for Java and Python (fetched at a pinned commit, not redistributed) and on Warden's
  own corpus in eight languages. The CI job `bench` fails when recall drops or false positives rise.
- `code_context` on issues (`app`, `test`, `vendored`, `generated`), with a filter in the list, the
  counts, the CSV export (new last column) and the web UI. It only labels and ranks.
- Gate: `ignore_context` and `ignored`; `--ignore-context` for `warden scan` and `warden import`.
  Off by default.
- Issues have `also_rules` and `duplicate_of`, scans have `stats.merged`, and the history has the event
  `merged`.
- `warden-bench` measures real vulnerabilities (`-mode cve`: CWE-Bench-Java and PySASTBench) and the
  precision of High findings in mature projects (`-mode realworld`). Both run nightly.
- Java and Python taint rules know the requests of nearly 20 web frameworks each, more dangerous calls and more ways
  that data moves inside a file. New: `wdn.java.jndi-injection` (High). Projects can get new High findings.
- 19 Java and 2 Python rules for security checks that exist but can be got around, and 4 more Python rules
  (`argument-injection`, `xxe`, `archive-entry-path`, `sql-value-in-quotes`), all at most Medium.
- Detection benchmark: two more sets of real CVEs, 60 in Java and 60 in Python, picked at random from OSV by
  rules that were committed first, and never used to improve the rules. `scripts/bench.sh cve` measures them;
  `scripts/bench.sh fresh` builds the list again. `realworld -parallel N` scans several projects at a time.
- Joern, an optional fifth scanner that follows request data from file to file in Java, Kotlin and Python, with
  42 rules of Warden's own (`rules/flow`, ids `wdn.flow.<language>.<rule>`) and its own engine on Joern's libraries
  (`scanners/joern`). Off by default; it needs its image (`WARDEN_SCAN__IMAGES__JOERN`, Helm `scannerImages.joern`)
  and up to 2 CPUs and 4 GiB more per scan. What Opengrep and Joern both report is one issue. **Update the workers
  before anybody chooses it**: an older worker fails such a scan ("unknown tool"). No migration is needed.
- `PATCH /orgs/{org_id}/projects/{project_id}` and the project settings change an existing project's default
  scanners (org admin, security lead; audited as `project.updated`).
- `flow_from` on issues: where the data flow starts, when that is another file; PR/MR comments name it. `flow_files`
  in a scan's coverage: how many files Joern followed data through, by language.
- CI and `selfscan` fail when an Opengrep rule doesn't load. `scripts/sync-mirror.sh rules` syncs only
  the Opengrep rules and the Gitleaks config.

### Changed

- **One flaw is one issue.** Findings of several Opengrep rules at the same place with the same kind
  of weakness are one issue. The first scan after the upgrade closes the open duplicates of earlier
  releases: they become Fixed, with `duplicate_of` and a history line that names the issue that goes
  on (the one in progress, assigned or commented on, if there is one; it takes the earliest due
  date). Issues marked false positive or risk accepted stay as they are. An issue's severity can rise
  when a stricter rule joins it; it then counts in `blocking_new`. `stats.total` and an Opengrep run's
  `findings_count` count flaws, no longer every rule's match.
- The issue page groups a data flow by file and shows where it moves to another one.
- Helm: `extraEnv` refuses `WARDEN_SCAN__IMAGES__*`. An installation that set a scanner image that way must move
  it to `scannerImages`.
- A dangerous call inside a call that cleans its result is no longer skipped by Warden's own rules, such as
  `int(db.execute("..." + x))`, `parseInt(execSync(x))` or `open(path).read()`.
- Java and Python: a check that doesn't hold no longer silences a path, redirect or request finding: `startsWith()`
  before the path is normalized or for a fixed text like "/", "../" removed once, a pattern without an end.
- The Opengrep scan of Java and Python takes longer: with one core, 191 s instead of 123 s on a project with 1,522
  Java files, and about 12% more on a large Python project.
- Nightly: real CVEs and the labelled projects run as two jobs, and the projects two at a time.
- Upstream rules that were mostly wrong on mature projects run with low confidence, so at most Medium,
  and don't fail the default gate. The evidence for each is in `backend/internal/rulepack/precision_*.go`.
- Opengrep scans in batches. A file it gets stuck on (a minified library, say) no longer costs the
  scan all its Opengrep results. Minified, bundled and very large code gets a lighter analysis, last,
  and is counted in the scan's coverage as `limited`.
- After 3 to 19 rules timed out on a file, only the issues of those rules are kept open. Before, all of
  the file's were, although its other rules had run.
- **The gate fails a scan in which a scanner didn't finish**, even with no blocking issue, and
  `warden scan` and `warden import` then exit 1 (also against older servers). Pass
  `--allow-incomplete`, or `fail_on_incomplete=false` in the API, for the earlier behaviour.
- **Opengrep severities**: `security-severity` counts in every CVSS band, not only from 9.0, the mirror
  computes one from each rule's impact, likelihood and confidence, and a rule of low confidence is at
  most Medium. Taint rules for injection that upstream rates `ERROR`, with high or medium confidence, stay at least
  High. Existing issues take the new severity at their next scan (event `severity_changed`), which
  can change what a gate reports.
- Opengrep analyzes test directories, minified files and files up to 5 MB (was: its built-in ignore list
  and 1 MB), and follows data through the functions of a file. Expect new findings, also in tests.
- The upload check decides on directories by evidence, not by name alone: source in a package called
  `build`, `dist` or `vendor` is scanned. Checkov also scans hidden directories.
- Opengrep runs with 2 CPUs, 4 GB, a 25-minute timeout and 1 GB of `/tmp` (was 1 CPU, 2 GB, 15 minutes,
  256 MB). The Helm chart's sandbox ResourceQuota grows to match (32 CPU and 72 GiB requested). Raise
  your own quota if you set one.
- One Opengrep match is one issue. A flaw that several inputs reach was reported once per input; the
  extra issues are fixed by the next scan.
- The mirror's Opengrep rules are one file per language, not one per rule, so a scan starts minutes
  sooner. Findings and ids are the same.
- Opengrep rules that repeat a Checkov check (Kubernetes, Dockerfile) or find hardcoded secrets are
  gone. Their open issues are **not** closed automatically, since nothing looks for them any more: close them
  by hand.

### Fixed

- A malicious-package advisory for Go whose version list held only "v" was stored as an empty version, which
  matched components without a version. Found by fuzzing.
- When Opengrep's engine was killed (out of memory, say), the scan counted as complete with no findings,
  and could pass the gate. Its files are now tried again, and the scan is partial if that fails too.
- Issues were auto-fixed when their rule was removed from the rule mirror, or when Opengrep timed out
  on or skipped their file.
- Warden's internal guardrails ran on every customer's code: any Go project calling `gzip.NewReader`
  got a Critical "Use zipcheck.Extract". Those issues (`warden.*`) are fixed by the next scan. Two of
  the guardrails never loaded.
- Scripts without an extension (`#!/usr/bin/env python3`) were never analyzed by Opengrep.
- Web UI: on phones the severity chips on the issue list widened the page instead of scrolling.

### Security

- An upload could suppress its own findings: `gitleaks:allow` comments and a `.gitleaksignore` at its top
  hid secrets, a `.checkov.yaml` could switch Checkov off, and a `.semgrepignore` or a directory name
  could keep code from Opengrep.
- Dependencies: `golang.org/x/net` (CVE-2026-78661, CVE-2026-97044), `klauspost/compress`
  (CVE-2026-116591), `react-router` (CVE-2026-139995, CVE-2026-139996) and, for development only,
  `vite` (GHSA-p4f5-76q4-ffq7).

## [0.7.0-alpha.1] - 2026-11-04

### Added

- Import another tool's results: a SARIF 2.1.0 file (CodeQL, Semgrep, Snyk Code, SonarQube, …)
  or a GitLab SAST report, through `POST …/scans/import` and `warden import`. The file is parsed
  as hostile input, and every kept string is screened by Gitleaks in the sandbox before anything
  is stored. Imported issues have tool `external` and `external_tool`, and are tracked per tool
  and category (`--category`, like GitHub's). They get SLA, exceptions, auto-assign and the gate,
  and can be filtered with `source=import` or `external_tool`. The CSV tool cell reads
  `external:<tool>`. The web UI shows imports and the CI setup card has CodeQL and GitLab SAST
  snippets. New setting: `WARDEN_SCAN__IMPORT_MAX_MB`.
- Nightly workflow: every fuzz target for 10 minutes (an issue per failing target, with links
  only) and an upgrade test; `scripts/upgrade-test.sh` upgrades a production Compose from
  v0.5.0-alpha.1 and checks data, the audit chain and the schema gate.
- CI job `helm-cluster`: the chart installed on kind with an enforcing NetworkPolicy plugin.
- `warden-admin` in the image and the release archives.
- Each release ships the Helm chart (`warden-X.Y.Z.tgz`, in the checksums and attestation).
- A complete issues export ends with `#warden:end rows=<N>`; the web UI saves only a complete
  file and says so otherwise.
- `ScanRuleRef.scan_rule_id`: a scan links to the org rule that ran even after its key was
  deleted and re-added.
- `WARDEN_MIRROR_SKIP_TRIVY=1` for `sync-mirror.sh`; the chart's docker shim is gone.
- Org registries (`/orgs/{org}/registries`, permission `manage_registries`: org admins and
  security leads): credentials sealed with `secrets.key`, checked with "Test", re-encrypted by
  `warden-admin secrets rotate`.
- Image scans pulled from a registry (`POST …/scans/pull`, the web UI's "Image from a
  registry"): by digest only, through the outbound-address guard, size-limited
  (`WARDEN_SCAN__PULL_MAX_MB`, `WARDEN_SCAN__PULL_PLATFORM`); the image is never run. Private
  or single-label registry hosts need `WARDEN_REGISTRY__ALLOW_HOSTS`.
- Secrets in image layers: Gitleaks scans each layer of an image inside the sandbox
  (unpacked there under zipcheck's limits); an issue names the layer (`Issue.image_layer`).
- Checkov severities from a per-check table (1,316 checks) instead of Medium for all.

### Changed

- Helm: the worker reaches the Kubernetes API server only (looked up at install/upgrade, or
  `networkPolicy.egress.kubeAPI.cidrs`; `kubeAPI.to` is removed), and object storage on
  public addresses unless listed. A sandbox namespace the chart can't read needs
  `sandbox.podSecurityConfirmed: true` instead of being trusted silently.
- Image scans run Trivy and Gitleaks by default.
- Helm: the worker (pulls) and the API ("Test") reach registries on public addresses, port 443.

### Fixed

- The pull/merge request comment of a history scan used the source scan's marker, so the next
  source scan overwrote it.
- Gitleaks redaction also masks percent-encoded and path-normalized forms of a secret: a file
  named with an encoded secret (`%41KIA…`) no longer rebuilds it in the issue's path.

## [0.6.0-alpha.3] - 2026-11-03

Tagged, but its release run stopped at a flaky unit test (`TestCLINetworkGate`, fixed in
v0.7); nothing was published for this tag. Its change ships in the next release.

### Changed

- Checkov runs with 1 CPU, 3 GB and a 15-minute timeout (was 0.25 CPU, 2 GB, 10 minutes): on
  Warden's own repository it was killed for memory under gVisor, or took 535 s of 600. The Helm
  chart's sandbox ResourceQuota grows to match (24 CPU, 64 GiB requested).

## [0.6.0-alpha.2] - 2026-11-03

### Added

- A Kubernetes sandbox backend (`WARDEN_SCAN__SANDBOX_BACKEND=kubernetes`, `WARDEN_SCAN__KUBE__*`):
  each scanner runs as a hardened gVisor Pod in a sandbox namespace, with no service-account
  token and no network (a startup canary and a per-Pod gate check it); source and reports move
  only through `warden-sandbox-io` over the exec API (checked like hostile archives, fuzzed);
  the worker needs no Docker socket and only a Role in that namespace. Readiness check
  `sandbox` replaces `docker`.
- Helm chart `deploy/helm/warden`: API, migrate hook, worker, sandbox namespace (Pod Security
  restricted, default-deny NetworkPolicy, quota), minimal RBAC, secrets from an existing Secret
  mounted per Pod, mirror claims and CronJob without Docker, optional ServiceMonitor, a strict
  values schema; CI jobs `helm` (lint, kubeconform, security properties) and `kube` (kind with
  gVisor).

### Fixed

- An Opengrep result whose rule id was only Warden's rules-directory prefix (`data.rules.`)
  became a finding with no rule id and no title (found by `FuzzParse` during the
  v0.5.0-alpha.2 release, whose run stopped there; nothing was published for that tag).
- An SPDX SBOM with a key that differs from `documentNamespace`, `name`, `creationInfo` or
  `comment` only in case (`docUmentNamespace`) kept it next to the value Warden stamped, so a
  reader that matches keys without case could take the forged one; such keys are now removed
  (found by `FuzzStampSPDX`).

## [0.6.0-alpha.1] - 2026-11-03

### Added

- An organization's own scan rules (`/orgs/{org_id}/scan-rules`, *Settings → Scan rules*):
  Opengrep and Gitleaks rules parsed into a subset that can only add findings and rendered again
  before a scanner sees them (`internal/rules`, fuzzed), per org or per project, versioned
  (append-only), audited without their bodies, closed to API tokens. Findings and issues carry
  `org.<key>`; scans record the org rules they ran (`Scan.org_rules`) and only those can fix
  their issues. `Issue.org_rule`, an Org rule tag and card. Rule check (`validate`) and *Test on a
  snippet* (job `test_rules`, the draft rule alone in the sandbox, snippet deleted afterwards).
  Error code `RULE_INVALID`; permission `manage_rules` (org admins, security leads); migration
  00014. Org rules can't carry a secret out of the sandbox: Opengrep messages can't use
  metavariables, an org Opengrep finding takes its title from the rule and keeps no source
  snippet, and secrets org Gitleaks rules find are masked whole.

## [0.5.0-alpha.2] - 2026-11-02

### Added

- `GET …/issues/export.csv`: the issue list as CSV with its filters and visibility, fixed
  columns without descriptions or snippets, at most 50,000 rows, 30 per user per hour, audited
  (`issues.exported`), spreadsheet formulas defused; an Export CSV button on the issue list.
- `POST …/audit-log/verify` and a Verify chain button on the audit log (10 per org per hour,
  audited as `audit.verified`).
- `GET /orgs/{org}/targets` (the issue list's Image filter without a project in scope) and
  `GET …/components/ecosystems` (the inventory's ecosystem filter, with counts).
- Webhook delivery log filter `?state=pending|delivered|failed`.
- Backups: `scripts/backup.sh`, `scripts/restore.sh` (empty databases only, manifest checked)
  and `make backup-drill`; README sections on backups, upgrading and rollback.
- Job `prune_notifications` (`WARDEN_NOTIFY__READ_RETENTION`, 90 days;
  `WARDEN_NOTIFY__UNREAD_RETENTION`, 365 days), through the `SECURITY DEFINER` function
  `warden_prune_notifications()` (migration 00013); the app role still can't delete them.

### Changed

- `POST …/issues/assign` returns `skipped` next to `updated`.
- `POST …/webhooks` answers `409 WEBHOOK_LIMIT` or `409 SECRETS_KEY_MISSING` instead of
  `CONFLICT`; updating or rotating a webhook without `secrets.key` is `SECRETS_KEY_MISSING`.
- A project's component list puts malicious components first; cursors from earlier versions
  are refused (`422`).
- River keeps completed and cancelled jobs 7 days and discarded ones 30 days.
- Fuzz targets for every hostile-input parser (26, each asserting a property), `make fuzz`
  and a CI job `fuzz` (30 s per target on every pull request).

### Fixed

- Gitleaks output whose secret matched a SARIF key (`runs`, `results`, `ruleId`) was masked
  into a document with no results, so the secret went unreported; such a document now fails
  the scanner visibly.
- A CycloneDX property with a repeated key (`{"name":"warden:scan_id","name":"x"}`) passed the
  check on Warden's own properties and was kept as written; properties are now re-encoded from
  what was checked, and `warden:` is matched in any case.
- Archive entries with a path component over 255 bytes, a path too long for the file system, or
  a name it can't store made extraction fail with an internal error instead of rejecting the
  upload (`ZIP_PATH_TRAVERSAL`).

## [0.5.0-alpha.1] - 2026-11-02

### Added

- Production deployment with Docker Compose (`deploy/compose/`): profiles `core` (Postgres,
  migrate, API with the web UI, Caddy with automatic TLS), `s3` (SeaweedFS), `scanner` (the
  worker on `runsc`, ideally on a dedicated scan VM) and `mirror` (daily sync, systemd timer);
  `scripts/gen-secrets.sh` and `scripts/scanner-images.sh`.
- The release image bundles the web UI in `warden-api` (`-tags webui`, served with its own
  Content Security Policy built from the identity provider's discovery document) and a pinned
  static `docker` CLI for the worker.
- `GET /api/v1/web-config`: the web UI reads its OIDC client settings at run time
  (`WARDEN_WEB__OIDC_CLIENT_ID`, `__OIDC_SCOPE`, `__OIDC_AUDIENCE`) and shows "Can't reach the
  server's sign-in settings" if it can't.
- `WARDEN_STORAGE__PUBLIC_ENDPOINT`: presigned URLs for the store's public name while the API and
  worker use the internal endpoint.
- `WARDEN_APP__ENV=prod` refuses `runc`, plain-http sign-in and public URLs, and placeholder
  secrets; the worker also refuses scanners without an image, checks Docker for the runtime,
  pulls missing pinned images and removes containers and scratch directories of scans that are
  no longer running (scanner containers are labelled `warden.scan`).
- Schema gate: the API and worker refuse a database migrated by a newer Warden; on an older one
  the API isn't ready and the worker takes no jobs until `warden-migrate` runs.
  `warden-migrate status`.
- Prometheus metrics on an internal listener (`WARDEN_ADMIN__ADDR`), with the worker's
  `/healthz` and `/readyz` and `warden-worker -healthcheck`: scans, scan duration, queue depth,
  tool runs, webhook deliveries, notifications sent and feed age, with no org or project labels.
- `make build-webui`, `make image`, `make image-smoke`; CI smoke-tests the image and the
  production compose on gVisor.

### Changed

- The web UI no longer takes `VITE_OIDC_*` at build time (and no longer falls back to a
  localhost Keycloak); set `WARDEN_WEB__OIDC_*` on the API instead. Fonts are no longer inlined
  as `data:` URLs.
- Redis is gone from the dev stack and `.env.example` (nothing used it).
- `sync-mirror.sh` falls back to CISA's `cisagov/kev-data` copy on GitHub when the KEV feed at
  cisa.gov fails (`WARDEN_KEV_FALLBACK_URL`).
- `warden_app` may read `goose_db_version` (for the schema gate).

### Fixed

- The arm64 release image contained amd64 binaries (`ARG TARGETARCH=amd64` overrode
  BuildKit's value).

## [0.4.0-alpha.2] - 2026-11-02

### Added

- Secrets in git history: `warden scan --history` uploads a `git bundle` (checked by
  `bundlecheck` without being unpacked, read by git only inside the Gitleaks sandbox) and scans
  every commit with Gitleaks. One issue per rule and secret under the target `(history)`, with
  the oldest commit that added it; author, email and commit message never leave the sandbox.
  Issue filter `source=history`, scan errors `BUNDLE_*`, `WARDEN_SCAN__HISTORY_UPLOAD_MAX_MB`
  and `__HISTORY_MAX_COMMITS`, and `selfscan -bundle`.
- Webhooks and Slack (Organization → Integrations, `/orgs/{org_id}/webhooks`, org admins and
  security leads): signed generic webhooks (Standard Webhooks) and Slack Incoming Webhooks for
  scan, issue, exception and malicious-package events, with project and severity filters, a
  test button and a 30-day delivery log. URLs and secrets are encrypted under
  `WARDEN_SECRETS__KEY` (`warden-admin secrets rotate`); delivery refuses internal addresses,
  proxies and redirects; failing webhooks are turned off after `WARDEN_WEBHOOK__FAILURE_LIMIT`
  failures (or `410`) with a "Webhook turned off" notification.
- `warden scan --comment auto|github|gitlab`: one summary comment on the pull or merge request,
  updated on every run, with hostile text escaped; the CI token goes only to the CI's API.
  `Gate.blocking_new` marks the blocking issues a scan created or reopened.
- Web UI: history issues ("Found in git history"), the Integrations page, and CI setup switches
  for PR/MR comments and nightly history scans.

## [0.4.0-alpha.1] - 2026-11-02

### Added

- Org-wide component inventory: every package of each project's current scan per target,
  searchable by name, ecosystem and version ("which projects use xz 5.6.0?") with where each
  one is used, plus a Components tab per project and `GET …/projects/{id}/targets`.
- Malicious-package detection from OSV `MAL-` advisories (mirrored per ecosystem by
  `make mirror`): a matching package is a Critical issue with a `component.malicious`
  notification, at scan time and, for packages already in the inventory, as soon as a new
  advisory is loaded. Issue filter `kind=malicious`, a "Malicious" view and an Overview banner.
- SPDX 2.3 JSON SBOM next to the CycloneDX one (`GET …/sbom?format=spdx`,
  `warden scan --sbom-format spdx`).
- `license_category` on license-policy issues (existing issues are backfilled).
- `make e2e`: an end-to-end smoke test against the running dev stack.

## [0.3.0-alpha.1] - 2026-10-28

The first published release of everything merged since 0.1.0-alpha.1, including the v0.2
work (CI integration, notifications, two-factor sign-in, SLA policy and metrics), which was
never tagged on its own.

### Added

- CI integration: project API tokens (`wdn_…`, one project, scopes `scan:write` /
  `issues:read`, 1–365 day expiry, stored as a SHA-256 hash, shown once, revocable, rate
  limited), a scan gate endpoint, and the `warden scan` CLI that uploads a git checkout,
  waits for the scan and exits non-zero on blocking issues. README has GitHub Actions and
  GitLab CI examples that install a checksum- and provenance-verified CLI release.
- Two-factor sign-in required for org admins and security leads (configurable with
  `WARDEN_OIDC__REQUIRE_MFA_ROLES`); `warden-admin org set-role` as a break-glass.
- Notifications: in-app (bell) and email for assignments, reopened issues, exception requests
  and decisions, finished scans and a daily SLA digest; per-user preferences. Emails never
  contain snippets, descriptions or secrets.
- Org SLA policy, project auto-assign rules (path glob, scanner, severity) and archiving.
- Overview page with metrics: open issues by severity over time, new vs fixed, time to fix,
  SLA compliance; counts on every saved view.
- Route-level code splitting in the web UI (entry chunk 586 kB → 70 kB).
- Sign-in settings for org admins and security leads: a read-only view of how Warden trusts
  the identity provider (issuer, audience, algorithms, signing-key status, second-factor
  claims, optional console link from `WARDEN_OIDC__CONSOLE_URL`), and an org sign-in policy
  that can only tighten the server's rules: require a second factor for more roles, and limit
  new members to allowed email domains. An admin can't require a second factor for their own
  role without having one (`409 MFA_NOT_ENABLED`).
- `warden-admin org add-member` and `warden-admin user relink` (`--sub`, or `--next-sign-in`
  within a window of up to 7 days) for moving accounts to another identity provider. Accounts
  are still never linked by email automatically.
- Container image scans: upload a `docker save` tarball (or `warden scan --image REF`); it is
  validated without being unpacked and scanned by Trivy only. Issues are tracked per image
  repository, so image and source scans never auto-fix each other's issues.
- A CycloneDX SBOM for every scan that runs Trivy, downloadable from the scan (5-minute
  link) or with `warden scan --sbom-out`; kept for `WARDEN_SCAN__SBOM_RETENTION` (1 year).
- Org license policy (off by default): per Trivy license category allow / review (Medium) /
  block (High), plus Deny and Allow lists of SPDX ids.
- CISA KEV and FIRST EPSS from the mirror (`make mirror`), loaded hourly by the worker:
  KEV and EPSS on issues, filters and a sort in the issue list, "Exploited (KEV)" and
  "Licenses" views, `fail_on_kev` on the gate (`warden scan --fail-on-kev`), and a
  "Vulnerability data" card that shows how fresh the feeds are.
- Web UI redesign: a quiet light theme (Inter, indigo accent, severity marks), issue triage
  with saved views, filter chips, issues grouped by severity and a split view (list beside
  the open issue), keyboard shortcuts (J/K, Enter, Esc, A, X, /) and a ⌘K command palette.
- Dark theme: follows the OS by default, with a System / Light / Dark switch in the sidebar.

### Changed

- CI blocks un-baselined High self-scan findings on every pull request, not only on tags.
- Trivy writes one JSON report; the SARIF and the SBOM are converted from it. Vulnerability
  fingerprints are unchanged.

### Fixed

- `WARDEN_SCAN__UNZIP_MAX_MB` and `WARDEN_SCAN__UNZIP_MAX_FILES` were ignored (the worker
  always used 1 GB and 100,000 files), and source archives were capped at 200 MB whatever
  `WARDEN_SCAN__UPLOAD_MAX_MB` said.
- The auto-close guard applies only when a scan would fix 5 or more issues, so a small
  project fixing its only finding gets it closed.

## [0.1.0-alpha.1] - 2026-10-26

Tagged, but the release workflow failed, so no binaries or image were published for it.

### Added

- REST API for the first usable release (OpenAPI 3.1 at `/api/v1/openapi.json`):
  - sign-in provisions the user; orgs are created by an operator with
    `warden-admin org create`
  - org and project members with role-based permissions; objects outside your reach
    return 404
  - scans uploaded straight to object storage through a presigned URL that pins the size
    and SHA-256; per-user hourly limit
  - issues: filters, the status workflow with optimistic locking, bulk assign, comments,
    history
  - exceptions (false positive, accepted risk up to 180 days) decided by a security lead,
    never by the requester
  - append-only audit log, hash-chained per org; `warden-admin audit verify` checks it
- Scan worker runs the full pipeline: download, verify, extract, sandboxed scanners,
  findings turned into issues (dedupe by fingerprint, automatic fixed and reopened, a guard
  against mass auto-close), source deleted on every path. Periodic jobs purge old sources
  and abandoned uploads, and reopen expired accepted risks.
- Web UI for all core screens: projects, upload and scans (in-browser SHA-256 with
  progress), issue list and detail, exceptions, members and roles, audit log; loading,
  empty and error states; phone layout.
- The frontend's API types are checked against the backend's OpenAPI document in CI.
- UI/UX design for the first usable release ([`frontend/DESIGN.md`](frontend/DESIGN.md)):
  - core flows (scan, triage, fix, exception, access)
  - wireframes for six screens, with images in `frontend/design/`: projects, upload and
    scans, issue list, issue detail, exceptions, members and roles
  - security rules for the UI
  - a visual system of its own
  - audit log, states, upload flow, dialogs and phone layout (images 07–14)

[Unreleased]: https://github.com/aupv9/warden/compare/v0.7.0-alpha.1...HEAD
[0.7.0-alpha.1]: https://github.com/aupv9/warden/compare/v0.6.0-alpha.3...v0.7.0-alpha.1
[0.6.0-alpha.3]: https://github.com/aupv9/warden/compare/v0.6.0-alpha.2...v0.6.0-alpha.3
[0.6.0-alpha.2]: https://github.com/aupv9/warden/compare/v0.6.0-alpha.1...v0.6.0-alpha.2
[0.6.0-alpha.1]: https://github.com/aupv9/warden/compare/v0.5.0-alpha.2...v0.6.0-alpha.1
[0.5.0-alpha.2]: https://github.com/aupv9/warden/compare/v0.5.0-alpha.1...v0.5.0-alpha.2
[0.5.0-alpha.1]: https://github.com/aupv9/warden/compare/v0.4.0-alpha.2...v0.5.0-alpha.1
[0.4.0-alpha.2]: https://github.com/aupv9/warden/compare/v0.4.0-alpha.1...v0.4.0-alpha.2
[0.4.0-alpha.1]: https://github.com/aupv9/warden/compare/v0.3.0-alpha.1...v0.4.0-alpha.1
[0.3.0-alpha.1]: https://github.com/aupv9/warden/compare/v0.1.0-alpha.1...v0.3.0-alpha.1
[0.1.0-alpha.1]: https://github.com/aupv9/warden/releases/tag/v0.1.0-alpha.1
