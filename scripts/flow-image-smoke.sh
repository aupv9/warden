#!/usr/bin/env bash
# Runs a flow-analysis image (scanners/joern/Dockerfile) as the worker's sandbox does: no network, read-only root,
# no capabilities, /tmp without exec, 2 CPUs and 4 GB.
#   scripts/flow-image-smoke.sh IMAGE
# The upload is the rules' own fixtures (rules/flow/tests) under names that aren't ASCII; the image's
# rules must find something in each language, in a file with such a name, and the run must be complete.
# Python files keep their names, because their imports name them: the folder of the case is renamed
# instead, and one flow within a single file is added under such a name. Needs docker and jq.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${1:?usage: flow-image-smoke.sh IMAGE}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src" "$tmp/out"
chmod 755 "$tmp" "$tmp/src"; chmod 777 "$tmp/out"
while read -r f; do
  f="${f#./}"
  case "$f" in
    python/*) to="$tmp/src/python/ü-${f#python/}"; to="${to%.txt}" ;;
    *) to="$tmp/src/$(dirname "$f")/ü-$(basename "${f%.txt}")" ;;
  esac
  mkdir -p "$(dirname "$to")"
  cp "$ROOT/rules/flow/tests/$f" "$to"
done < <(cd "$ROOT/rules/flow/tests" && find . -type f -name '*.txt')
cat > "$tmp/src/python/ü-ping.py" <<'PY'
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    os.system("ping -c 1 " + host)
    return "ok"
PY

docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 \
  --cpus 2 --memory 4g --memory-swap 4g --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777 \
  -v "$tmp/src:/src:ro" -v "$tmp/out:/out" "$IMAGE" java @/opt/warden/flow.args 600 /src /out/result.sarif

jq -e '.runs[0] as $r | $r.properties.warden as $w | {languages: $w.languages, results: ($r.results | length)},
  ($w.languages | length == 3 and all(.complete and .analyzed == .files)) and
  (["java", "kotlin", "python"] | all(. as $l | $r.results | any(.ruleId | startswith("wdn.flow.\($l)."))) and
  ($r.results | any(.locations[0].physicalLocation.artifactLocation.uri | endswith("%C3%BC-ping.py") or endswith("ü-ping.py"))))' "$tmp/out/result.sarif"
