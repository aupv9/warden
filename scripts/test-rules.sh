#!/usr/bin/env bash
set -euo pipefail

# Test Warden's own Opengrep rules (rules/pack/wdn) on the fixtures in
# rules/pack/tests with the Opengrep that scanners/opengrep/Dockerfile pins.
# The binary is downloaded once into .cache/bin and checked against the pinned
# SHA-256; OPENGREP=/path/to/opengrep uses another one.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOCKERFILE="$ROOT/scanners/opengrep/Dockerfile"
arg() { sed -n "s/^ARG $1=//p" "$DOCKERFILE"; }

if [ -z "${OPENGREP:-}" ]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) asset=opengrep_manylinux_x86 sum="$(arg OPENGREP_SHA256_amd64)" ;;
    Linux-aarch64) asset=opengrep_manylinux_aarch64 sum="$(arg OPENGREP_SHA256_arm64)" ;;
    *) echo "no pinned Opengrep binary for this machine: set OPENGREP=/path/to/opengrep" >&2; exit 2 ;;
  esac
  version="$(arg OPENGREP_VERSION)"
  [ -n "$version" ] && [ -n "$sum" ] || { echo "no pinned Opengrep in $DOCKERFILE" >&2; exit 2; }
  OPENGREP="$ROOT/.cache/bin/opengrep-$version"
  if ! echo "$sum  $OPENGREP" | sha256sum -c --status 2>/dev/null; then
    mkdir -p "$ROOT/.cache/bin"
    part="$(mktemp "$OPENGREP.XXXXXX")"; trap 'rm -f "$part"' EXIT
    curl -fsSL --proto '=https' --retry 3 --max-time 300 -o "$part" \
      "https://github.com/opengrep/opengrep/releases/download/$version/$asset"
    echo "$sum  $part" | sha256sum -c --quiet -
    chmod 0555 "$part" && mv -f "$part" "$OPENGREP"
  fi
fi

WARDEN_OPENGREP="$OPENGREP" go -C "$ROOT/backend" test -count=1 -run "${RUN:-.}" ./internal/rulepack/packtest/
