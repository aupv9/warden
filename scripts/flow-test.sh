#!/usr/bin/env bash
# Tests the flow rules (rules/flow/<language>.json) on the small projects in rules/flow/tests/<language>/:
#   scripts/flow-test.sh [java|kotlin|python]
# CASE=<regex> runs only the cases whose directory name matches. FLOW_JARS=<dir> uses the jars there and
# downloads nothing (scripts/flow-build.sh).
#   scripts/flow-test.sh engine      the engine's own tests instead: scanners/joern/test
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cp="$("$ROOT/scripts/flow-build.sh")"
run() { LC_ALL=C.UTF-8 java "-Xmx${FLOW_HEAP:-2g}" -Xss64m -cp "$cp" "$@" 2> >(grep -v '^Picked up ' >&2); }
status=0
if [ "${1:-}" = engine ]; then
  for l in java kotlin python; do
    run warden.flow.RuleTest "$ROOT/scanners/joern/test/rules" "$ROOT/scanners/joern/test/projects" "$l" || status=1
  done
  run warden.flow.EngineTest "$ROOT/scanners/joern/test/rules" || status=1
  exit "$status"
fi
langs=("$@"); [ $# -gt 0 ] || langs=(java kotlin python)
for l in "${langs[@]}"; do
  run warden.flow.RuleTest "$ROOT/rules/flow" "$ROOT/rules/flow/tests" "$l" || status=1
done
exit "$status"
