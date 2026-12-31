#!/usr/bin/env bash
# Compiles the flow engine (scanners/joern) and its tests on the host, and prints their class path.
# The jars of scanners/joern/jars.lock come from Maven Central into .cache/joern/lib, or from the
# directory $FLOW_JARS (offline); either way each is checked against its SHA-256. Needs Java 21.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/scanners/joern/jars.lock"
JARS="${FLOW_JARS:-$ROOT/.cache/joern/lib}"
OUT="$ROOT/.cache/joern"
mkdir -p "$OUT"

sums=(); cp=""
while read -r sum path _; do
  [[ "$sum" == [0-9a-f]* ]] || continue
  jar="$JARS/$(basename "$path")"
  if [ -z "${FLOW_JARS:-}" ] && [ ! -f "$jar" ]; then
    mkdir -p "$JARS"
    echo "fetching $path" >&2
    curl -fsSL --proto '=https' --retry 8 --retry-delay 20 --max-time 600 -o "$jar.part" "https://repo1.maven.org/maven2/$path"
    mv -f "$jar.part" "$jar"
  fi
  sums+=("$sum  $jar"); cp="$cp:$jar"
done < "$LOCK"
printf '%s\n' "${sums[@]}" | sha256sum -c --quiet - >&2

src=("$ROOT"/scanners/joern/src/*.scala "$ROOT"/scanners/joern/test/*.scala)
key="$(cat "$LOCK" "${src[@]}" | sha256sum | cut -c1-16)"
if [ ! -d "$OUT/classes-$key" ]; then
  tmp="$(mktemp -d "$OUT/tmp.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  java -Xmx2g -cp "$cp" dotty.tools.dotc.Main -color:never -classpath "$cp" -d "$tmp" "${src[@]}" 2> >(grep -v '^Picked up ' >&2) >&2
  cp -R "$ROOT/scanners/joern/resources/." "$tmp"
  chmod 755 "$tmp" # mktemp's 700 would keep a container's user out
  mv -T "$tmp" "$OUT/classes-$key" 2>/dev/null || true # another run was faster
fi
echo "$OUT/classes-$key$cp"
