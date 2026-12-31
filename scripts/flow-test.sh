#!/usr/bin/env bash
# Tests the flow rules (rules/flow/<language>.json) on the small projects in rules/flow/tests/<language>/:
#   scripts/flow-test.sh [java|kotlin|python]
# CASE=<regex> runs only the cases whose directory name matches. FLOW_JARS=<dir> uses the jars there and
# downloads nothing (scripts/flow-build.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
langs=("$@"); [ $# -gt 0 ] || langs=(java kotlin python)
cp="$("$ROOT/scripts/flow-build.sh")"
status=0
for l in "${langs[@]}"; do
  java "-Xmx${FLOW_HEAP:-2g}" -Xss16m -Dorg.slf4j.simpleLogger.defaultLogLevel=error -cp "$cp" \
    warden.flow.RuleTest "$ROOT/rules/flow" "$ROOT/rules/flow/tests" "$l" 2> >(grep -v '^Picked up ' >&2) || status=1
done
exit "$status"
