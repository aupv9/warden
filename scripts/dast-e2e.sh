#!/usr/bin/env bash
# Dynamic scans end to end: the real worker code, egress proxy, ZAP and Nuclei
# on gVisor, against the deliberately vulnerable shop of internal/dast/dasttest,
# all in containers on this host. Checks recall, that nothing leaves the
# target's origin, that no credential is stored or logged, that two runs agree,
# that repaired issues are closed, and how fast the kill switch works.
#
#   scripts/dast-e2e.sh [go test -run pattern]
#
# Needs Docker 28+ with runsc, `make mirror` (or MIRROR), and jq. Images that
# WARDEN_DAST__IMAGES__* and WARDEN_SCAN__IMAGES__GITLEAKS name are used as is;
# without them scanner-images.sh builds and pulls all of them. About 8 minutes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export WARDEN_SCAN__MIRROR_DIR="${MIRROR:-$ROOT/.cache/mirror}"
[ -d "$WARDEN_SCAN__MIRROR_DIR/nuclei/active" ] || { echo "dast-e2e: no Nuclei templates in $WARDEN_SCAN__MIRROR_DIR; run make mirror" >&2; exit 1; }
docker info -f '{{json .Runtimes}}' | grep '"runsc"' >/dev/null || { echo "dast-e2e: Docker has no runsc runtime" >&2; exit 1; }
if [ -z "${WARDEN_DAST__IMAGES__ZAP:-}" ] || [ -z "${WARDEN_DAST__IMAGES__NUCLEI:-}" ]; then
  images="$("$ROOT/scripts/scanner-images.sh" --dast)"
  while IFS='=' read -r k v; do export "$k=$v"; done <<<"$images"
fi
if [ -z "${WARDEN_SCAN__IMAGES__GITLEAKS:-}" ]; then
  images="$("$ROOT/scripts/scanner-images.sh")"
  while IFS='=' read -r k v; do export "$k=$v"; done <<<"$images"
fi
exec go -C "$ROOT/backend" test -tags integration,dast -count=1 -timeout 40m -v -run "${1:-^TestDASTEndToEnd}" ./internal/worker
