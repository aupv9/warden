#!/usr/bin/env bash
# Runs a flow-analysis image (scanners/joern/Dockerfile) as the worker's sandbox does: no network, read-only root,
# no capabilities, /tmp without exec, 2 CPUs and 4 GB.
#   scripts/flow-image-smoke.sh IMAGE
# The upload is the engine's own Java, Kotlin and Python test projects plus a file name that isn't ASCII; the image's
# rules must find something in each language and the run must be complete. Needs docker and jq.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${1:?usage: flow-image-smoke.sh IMAGE}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src" "$tmp/out"
chmod 755 "$tmp" "$tmp/src"; chmod 777 "$tmp/out"
while read -r f; do
  to="$tmp/src/$(dirname "$f")/ü-$(basename "${f%.txt}")"
  mkdir -p "$(dirname "$to")"
  cp "$ROOT/rules/flow/tests/$f" "$to"
done < <(cd "$ROOT/rules/flow/tests" && find . -type f -name '*.txt')

docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 \
  --cpus 2 --memory 4g --memory-swap 4g --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777 \
  -v "$tmp/src:/src:ro" -v "$tmp/out:/out" "$IMAGE" java @/opt/warden/flow.args 600 /src /out/result.sarif

jq -e '.runs[0] as $r | $r.properties.warden as $w | {languages: $w.languages, results: ($r.results | length)},
  ($w.languages | length == 3 and all(.complete and .analyzed == .files)) and
  (["java", "kotlin", "python"] | all(. as $l | $r.results | any(.ruleId | startswith("wdn.flow.\($l)."))))' "$tmp/out/result.sarif"
