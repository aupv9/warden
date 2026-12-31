#!/usr/bin/env bash
# Detection quality (benchmarks/README.md): fetches the OWASP corpora at their
# pinned commits and the pinned rules, then runs warden-bench, which fails when
# a result is worse than benchmarks/thresholds.json.
#
#   scripts/bench.sh [warden-bench flags]     e.g. -update, -corpus warden
#   scripts/bench.sh cve [flags]              real CVEs, benchmarks/cve.json
#   scripts/bench.sh realworld [flags]        read findings in mature projects,
#                                             benchmarks/realworld/labels-*.json
#   scripts/bench.sh fresh                    pick benchmarks/cve-fresh.json again from
#                                             OSV's dumps (OSV=DIR: dumps you have)
#   scripts/bench.sh [cve] -tools opengrep,joern …   Joern too (README "Joern")
#   scripts/bench.sh cve -tools joern …       only make Joern's scans, to be scored later
#   scripts/bench.sh fetch                    only fill .cache/bench/corpora
#
# MIRROR=DIR measures the rules of that mirror instead of syncing them into
# .cache/bench/mirror. The corpora are GPL: they stay in .cache, never in git.
# So do the CVE data sets, whose projects warden-bench fetches itself, as data:
# it takes files out of git without a checkout and never builds anything.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORPORA="$ROOT/benchmarks/corpora.json"
MODE=cases
case "${1:-}" in
  cve) MODE=cve CORPORA="$ROOT/benchmarks/cve.json"; shift ;;
  fresh) MODE=cve-select CORPORA="$ROOT/benchmarks/cve.json"; shift ;;
  realworld) MODE=realworld CORPORA=; shift ;;
esac
CACHE="$ROOT/.cache/bench"

fetch() { # name repo commit
  local dir="$CACHE/corpora/$1-$3" part
  # git names a commit by the hash of its content, so HEAD at the pinned commit
  # and a clean tree are the integrity check, for a cached copy too.
  verify() {
    [ "$(git -C "$1" rev-parse HEAD 2>/dev/null)" = "$2" ] &&
      git -C "$1" fsck --no-dangling --no-progress >/dev/null 2>&1 &&
      [ -z "$(git -C "$1" status --porcelain)" ]
  }
  if [ -d "$dir" ]; then
    verify "$dir" "$3" && return
    echo "==> $1: the cached copy is not commit $3; fetching it again" >&2
    rm -rf "$dir"
  fi
  echo "==> $1 @ ${3:0:12}" >&2
  mkdir -p "$CACHE/corpora"
  part="$(mktemp -d "$CACHE/corpora/.fetch-XXXXXX")"
  git -C "$part" init -q
  git -C "$part" -c fetch.fsckObjects=true -c protocol.allow=never -c protocol.https.allow=always \
    fetch -q --depth 1 --no-tags "$2" "$3"
  git -C "$part" -c advice.detachedHead=false checkout -q --detach "$3"
  verify "$part" "$3" || { echo "ERROR: $1: got something other than commit $3" >&2; rm -rf "$part"; exit 1; }
  mv "$part" "$dir"
}

[ -z "$CORPORA" ] || while IFS=$'\t' read -r name repo commit; do
  [[ "$name" =~ ^[a-z0-9-]+$ && "$commit" =~ ^[0-9a-f]{40}$ ]] ||
    { echo "ERROR: $CORPORA: $name needs a full commit id" >&2; exit 1; }
  fetch "$name" "$repo" "$commit"
done < <(jq -er 'to_entries[] | select(.value.repo) | [.key, .value.repo, .value.commit] | @tsv' "$CORPORA")
[ "${1:-}" != fetch ] || exit 0

if [ "$MODE" = cve-select ]; then
  if [ -z "${OSV:-}" ]; then
    OSV="$CACHE/osv"
    mkdir -p "$OSV"
    for eco in Maven PyPI; do
      curl -fsS --proto '=https' --max-time 900 --max-filesize 1000000000 -o "$OSV/$eco.zip" \
        "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip"
    done
  fi
  exec go -C "$ROOT/backend" run ./cmd/warden-bench -mode "$MODE" -root "$ROOT" -osv "$(cd "$OSV" && pwd)" "$@"
fi

# Joern's rules are in its image: its scans alone need no mirror.
if [[ " $* " =~ \ -tools[\ =]joern\  ]]; then
  exec go -C "$ROOT/backend" run ./cmd/warden-bench -mode "$MODE" -root "$ROOT" "$@"
fi

if [ -z "${MIRROR:-}" ]; then
  MIRROR="$CACHE/mirror"
  MIRROR="$MIRROR" "$ROOT/scripts/sync-mirror.sh" rules
fi
MIRROR="$(cd "$MIRROR" && pwd)"
exec go -C "$ROOT/backend" run ./cmd/warden-bench -mode "$MODE" -root "$ROOT" -mirror "$MIRROR" "$@"
