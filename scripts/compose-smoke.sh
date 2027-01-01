#!/usr/bin/env bash
# Starts deploy/compose/docker-compose.prod.yml (profiles core and s3, plus
# scanner with SMOKE_SCANNER=1) with app.env=prod, behind Caddy using its
# internal CA, and checks it end to end through TLS: /readyz, the web UI with
# HSTS and its CSP, /api/v1/web-config, and the object store's public name.
# Then tears everything down, volumes included.
#
# Usage: compose-smoke.sh IMAGE   (needs docker compose, curl, jq, openssl)
# SMOKE_SCANNER=1 also runs the worker: the Docker daemon needs runsc, and
# SMOKE_SCRATCH / SMOKE_MIRROR must be directories owned by 65532.
# SMOKE_DAST=1 on top of it turns dynamic scans on and runs worker-dast, whose
# preflight starts a proxy and a scanner on gVisor and checks their networks.
set -euo pipefail
IMAGE="${1:?usage: $0 IMAGE}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export SMOKE_DIR; SMOKE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/warden-smoke.XXXXXX")"
HTTPS_PORT="${SMOKE_HTTPS_PORT:-18443}"
DOMAIN=warden.localhost S3_DOMAIN=s3.warden.localhost
project="warden-smoke-$$"
compose() {
  docker compose -p "$project" --env-file "$SMOKE_DIR/.env" -f "$ROOT/deploy/compose/docker-compose.prod.yml" \
    -f "$ROOT/deploy/compose/test/docker-compose.smoke.yml" "${profiles[@]}" "$@"
}
profiles=(--profile core --profile s3)
[ "${SMOKE_SCANNER:-}" = 1 ] && profiles+=(--profile scanner)
[ "${SMOKE_DAST:-}" = 1 ] && profiles+=(--profile dast)
cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    compose ps -a || true
    # Restarts, OOM kills and exit codes say more than the last log lines.
    for c in $(compose ps -aq 2>/dev/null); do
      docker inspect -f '{{.Name}} restarts={{.RestartCount}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}} started={{.State.StartedAt}} health={{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c" || true
    done
    compose logs --tail 40 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$SMOKE_DIR"
  exit "$status"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

cp "$ROOT/deploy/compose/.env.example" "$SMOKE_DIR/.env.example"
"$ROOT/scripts/gen-secrets.sh" "$SMOKE_DIR" >/dev/null
set_env() { # set_env KEY VALUE: replace or append, keeping mode 600
  local tmp; tmp="$(mktemp "$SMOKE_DIR/.env.XXXXXX")"
  grep -v "^$1=" "$SMOKE_DIR/.env" > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  mv -f "$tmp" "$SMOKE_DIR/.env"
}
set_env WARDEN_IMAGE "$IMAGE"
set_env WARDEN_DOMAIN "$DOMAIN"
set_env WARDEN_S3_DOMAIN "$S3_DOMAIN"
set_env ACME_EMAIL "smoke@example.com"
# Never contacted during the smoke test; https because prod requires it.
set_env WARDEN_OIDC__ISSUER "https://sso.smoke.example/realms/warden"
set_env WARDEN_SMTP__HOST "smtp.smoke.example"
set_env HTTP_BIND "127.0.0.1:${SMOKE_HTTP_PORT:-18080}"
set_env HTTPS_BIND "127.0.0.1:$HTTPS_PORT"
if [ "${SMOKE_SCANNER:-}" = 1 ]; then
  set_env WARDEN_SCRATCH_DIR "${SMOKE_SCRATCH:?}"
  set_env WARDEN_MIRROR_DIR "${SMOKE_MIRROR:?}"
  set_env DOCKER_GID "$(stat -c %g /var/run/docker.sock)"
  # The real scanner images, as an operator prepares them: in prod the
  # worker's preflight refuses to start without every image present.
  "$ROOT/scripts/scanner-images.sh" "$SMOKE_DIR/.env" >/dev/null
fi
if [ "${SMOKE_DAST:-}" = 1 ]; then
  set_env WARDEN_DAST__ENABLED true
  # Where the host's own resolver is on its loopback, as on GitHub's runners,
  # the worker finds none for its proxies. Nothing is scanned here, so none is asked.
  set_env WARDEN_DAST__RESOLVERS 192.0.2.53:53
  "$ROOT/scripts/scanner-images.sh" --dast "$SMOKE_DIR/.env" >/dev/null
  # By default the warden image itself, which in production has a digest; one
  # that was just built only has an id.
  set_env WARDEN_DAST__IMAGES__EGRESS "$(docker image inspect -f '{{.Id}}' "$IMAGE")"
fi

echo "==> compose up (${profiles[*]})"
compose up -d --wait --wait-timeout 300

curl_tls() { curl -sS --cacert "$SMOKE_DIR/root.crt" --resolve "$1:$HTTPS_PORT:127.0.0.1" "${@:2}"; }
# Caddy makes its CA a moment after it starts.
for _ in $(seq 30); do
  compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$SMOKE_DIR/root.crt" 2>/dev/null && break
  sleep 1
done

echo "==> https://$DOMAIN/readyz"
ok=""
for _ in $(seq 30); do
  if [ "$(curl_tls "$DOMAIN" -o /dev/null -w '%{http_code}' "https://$DOMAIN:$HTTPS_PORT/readyz")" = 200 ]; then ok=1; break; fi
  sleep 2
done
[ -n "$ok" ] || fail "/readyz: $(curl_tls "$DOMAIN" "https://$DOMAIN:$HTTPS_PORT/readyz" || true)"

echo "==> web UI through Caddy"
curl_tls "$DOMAIN" -fsS -D "$SMOKE_DIR/h" -o "$SMOKE_DIR/index.html" "https://$DOMAIN:$HTTPS_PORT/"
grep -q '<div id="root"></div>' "$SMOKE_DIR/index.html" || fail "index.html"
grep -qi '^strict-transport-security: max-age=31536000' "$SMOKE_DIR/h" || fail "no HSTS"
grep -qi "^content-security-policy: .*connect-src 'self' https://sso.smoke.example https://$S3_DOMAIN;" "$SMOKE_DIR/h" \
  || fail "UI CSP: $(grep -i '^content-security-policy' "$SMOKE_DIR/h")"

echo "==> /api/v1/web-config"
curl_tls "$DOMAIN" -fsS "https://$DOMAIN:$HTTPS_PORT/api/v1/web-config" \
  | jq -e '.data.issuer == "https://sso.smoke.example/realms/warden" and .data.client_id == "warden-web"' >/dev/null || fail "web-config"

echo "==> object store at https://$S3_DOMAIN (anonymous request refused by SeaweedFS)"
code="$(curl_tls "$S3_DOMAIN" -o /dev/null -w '%{http_code}' "https://$S3_DOMAIN:$HTTPS_PORT/warden-uploads/x")"
[[ "$code" =~ ^4[0-9][0-9]$ ]] || fail "s3: $code"

if [ "${SMOKE_SCANNER:-}" = 1 ]; then
  echo "==> worker healthy, docker CLI reaches the daemon"
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$(compose ps -q worker)")" = healthy ] || fail "worker not healthy"
  compose exec -T worker docker info -f '{{json .Runtimes}}' | grep '"runsc"' >/dev/null || fail "worker: no runsc"
fi
if [ "${SMOKE_DAST:-}" = 1 ]; then
  echo "==> worker-dast healthy, on its own queue"
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$(compose ps -q worker-dast)")" = healthy ] || fail "worker-dast not healthy"
fi
echo "compose smoke OK"
