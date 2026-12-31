# Warden — notes for Claude

Self-hosted security scanning service, open source (MIT). README.md is the user-facing
documentation; keep it accurate when behaviour or configuration changes. There is no
separate backend design doc: record the reason for a non-obvious choice in a code comment.
The web UI's target (flows, screens, visual tokens) is `frontend/DESIGN.md`. Notable changes
go under `[Unreleased]` in `CHANGELOG.md`.

## Commands
- `make test` (unit, race detector), `make test-int` (Postgres + River via testcontainers-go,
  build tag `integration`; on Colima the Makefile sets DOCKER_HOST from the docker context
  and `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock`)
- `make lint` (gofmt, go vet incl. integration tag, staticcheck, tsc), `make vulncheck` (govulncheck)
- `make image-smoke` (image: UI + CSP, web-config, docker CLI) and `scripts/compose-smoke.sh`
  (production compose, app.env=prod behind Caddy's internal CA; CI adds the worker on runsc).
- `make e2e` (`scripts/e2e.sh`): smoke test against the running local stack; not in CI. Creates a new org,
  Keycloak user/client secrets stay in `.cache/e2e` (mode 600).
- `make selfscan` / `make selfscan-release` (needs `make mirror` once; needs `jq`). CI runs the
  release gate (`-fail-on high`) on every PR and push: fix or baseline a High before merging.
- Backend is a Go module in `backend/` (module `github.com/aupv9/warden/backend`, Go 1.27.5 set by the
  `go` line: setup-go in CI reads that line, not `toolchain`). staticcheck/govulncheck are pinned as `tool` deps: `go -C backend tool ...`.
- Built on github.com/aupv9/common-go (config, logger, observability, health, httpserver, response,
  errors). Don't use its `auth` JWKS verifier, `database.Module` or `foundation.Core`: Warden's
  own replacements are stricter (see comments in `internal/auth`, `internal/db`, `internal/app`).
- Release: push a tag `vX.Y.Z[-pre]` on main; `.github/workflows/release.yml` reruns ci.yml,
  then publishes binaries, SBOMs, checksums and `ghcr.io/aupv9/warden`, all with provenance attestations.
  Version is stamped via `-X github.com/aupv9/common-go/health.Version` (Makefile, Dockerfile, release.yml).
- Auth is plain OIDC: keys from the issuer's discovery document (or `oidc.jwks_url`), RS256/ES256,
  MFA from `amr`/`acr` per `oidc.mfa_*`. Don't add provider-specific paths; Keycloak is only the dev default.
  The provider is server config only; an org's sign-in policy (`internal/service/signin.go`) may only
  tighten it. Never link accounts by email: `warden-admin user relink` is the only way to move a subject.
- CISA KEV / FIRST EPSS (`internal/intel`, job `load_vuln_intel`) only rank issues: never let them change
  severity, status or SLA, or hide an issue. OSV malicious-package advisories (`intel/osv.go`) are the
  exception that adds: a match is a Critical issue, and `results.Inject` (job `match_malicious`) may only
  create or reopen, never fix. Inject must build the same fingerprint a scan would.
- Component inventory (`component` table) is replaced per (project, target) inside the results
  transaction; names compare via `domain/ecosystem` (Go `MatchName`/`MatchVersion`, SQL `*SQL` twins, kept
  in agreement by an integration test). Image-scan issues are scoped by `issue.target`; auto-fix
  must stay per target.
- Config: env prefix `WARDEN_`, `__` for nesting (e.g. `WARDEN_SCAN__TIMEOUT`). `app.env=prod`
  guardrails live in `config/prod.go` (worker-only ones in `worker.NewEnv` / preflight); a new
  secret setting joins the placeholder check, a new public URL the https check.
- The web UI ships inside `warden-api` (`-tags webui`, `internal/webui`); its OIDC settings come
  from `GET /web-config` at run time, never from build-time env. HTML CSP sources are origins.
- Metrics (`internal/metrics`) never carry org, project, user or other unbounded labels.
- Sandbox backends: `docker` (sandbox.Run) and `kubernetes` (`sandbox/kube`) implement the same
  worker.Sandbox; a new ToolSpec field must work in both (PodSpec golden test). Scanner Pods keep
  every hardening field; the worker's Role stays Pods + pods/exec in the sandbox namespace.
  Anything crossing `warden-sandbox-io` is hostile. Chart changes: `deploy/helm/test/run.sh`.
- Dynamic scans (`internal/dast`, job `run_dast`, queue `dast`): scanners get no upload or source and reach only
  the scan's `warden-egress`, which decides every request again; never rely on a scanner's own scope settings.
  Scanners never see a credential: it is the proxy's, and what they output passes Gitleaks before it is stored.
  API and worker both check verification, approval, window and pause. Auto-fix only through `dast.Proof.Fixed`;
  a scan that didn't look must fail `dast.GateProblem`. A target change makes a new version, which voids the
  approval. New ZAP rules go in `zap/rules.json` (on, or off with a reason), Nuclei templates through
  `nuclei/selecttemplates`. Scenarios are data like org rules: no scripts, regexes or loops.
  Verify with `make dast-e2e` (gVisor, Docker 28+, mirror; CI job `dast`).
- Org scan rules (`internal/rules`): only ever accept a subset that adds findings (never allowlists,
  ignores, paths, fixes); a scanner only sees what `rules.Render` produced from parsed rules; ids are
  `org.<key>`; an `org.*` issue is auto-fixed only by a scan whose `org_rules` lists that rule.
  Opengrep prefixes ids with the config's directory (`rules.org.<key>`), which the SARIF parser maps.

## Rules
- This is a security product, and its own security beats features. Keep the invariants in
  README "Security invariants".
- Hostile-input code (`zipcheck`, `imagecheck`, `bundlecheck`, `sarif`, `trivyjson`, `sbom`, `redact`,
  `intel`, everything a target or DAST tool sends to `dast/*`, `webhook` URL checks, the CLI's PR/MR comment text, the CSV export's cells) must have tests for
  the attack, not just the happy path, and a fuzz target that asserts a property (not only "no panic");
  `make fuzz` / CI job `fuzz`. Commit a crasher from `testdata/fuzz/` with its fix. Only `zipcheck` extracts archives (and `sandboxio`, the Kubernetes sandbox's tar streams, under the same rules); `imagecheck` validates `docker save` tarballs and
  `bundlecheck` git bundles without unpacking them (Trivy / git read them in the sandbox).
- New scanner flags or images: verify against real scanner output with
  `go -C backend run ./cmd/selfscan -root .. -zip <sample.zip>`, and check that no raw secret
  appears in any SARIF. Pin new images by digest to a release ≥ 2 weeks old.
- Never commit real-looking secrets as fixtures; build them at test time (see `backend/internal/scan/scantest`).
- Migrations run as `warden_owner`; runtime uses `warden_app`. Don't grant BYPASSRLS to the app.
  The schema gate stops an older binary on a newer database, so a migration must stay
  compatible with the previous minor's binaries (add, don't rename or drop what they read).
  New tables get app grants from `internal/migrations/grants.sql`, which runs after every migrate.
- Exception to the 2-week rule: Go 1.27.3 (released 2026-10-19) was adopted on 2026-10-26 at the
  owner's request, to fix GO-2026-6809 (crypto/x509).
- New Go deps: pick a release ≥ 2 weeks old and check `make vulncheck` and the self-scan's Trivy output.
- Local ports 8000 and 8080 are taken on the dev machine. API is on 8010, Keycloak on 8180.
