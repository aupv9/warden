#!/usr/bin/env bash
set -euo pipefail

# Usage: sync-mirror.sh [intel|rules]   ("intel" refreshes only the KEV/EPSS/OSV
# feeds; "rules" only the Opengrep rules and the Gitleaks config, for scripts/bench.sh)
# WARDEN_MIRROR_SKIP_TRIVY=1 skips the Trivy DB (the one step that needs
# Docker), for a caller that fetches it itself: the Helm chart's mirror
# CronJob runs the pinned Trivy image as an init container for it.
# The Opengrep rules are built by warden-rulepack: WARDEN_RULEPACK (a path) if
# set, else from this checkout's source when Go is installed (make mirror, CI),
# else the one on PATH (the mirror images: deploy/compose/mirror, deploy/helm/mirror).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MIRROR="${MIRROR:-$ROOT/.cache/mirror}"
LOCK="$ROOT/scanners/images.lock.json"
lock() { jq -er ".$1" "$LOCK"; }
ONLY="${1:-}"
case "$ONLY" in ""|intel|rules) ;; *) echo "usage: $0 [intel|rules]" >&2; exit 2 ;; esac
SKIP_TRIVY="${WARDEN_MIRROR_SKIP_TRIVY:-0}"
[ "$ONLY" != rules ] || SKIP_TRIVY=1
case "$SKIP_TRIVY" in 0|1) ;; *) echo "WARDEN_MIRROR_SKIP_TRIVY must be 0 or 1" >&2; exit 2 ;; esac

KEV_URL="${WARDEN_KEV_URL:-https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}"
# CISA's own mirror of the same catalog on GitHub, tried when the primary
# fails (cisa.gov answers some networks with 403). Same checks and size cap;
# sources.json records which URL the file came from.
KEV_FALLBACK_URL="${WARDEN_KEV_FALLBACK_URL:-https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json}"
# FIRST publishes EPSS through Empirical Security (epss.cyentia.com redirects here).
EPSS_URL="${WARDEN_EPSS_URL:-https://epss.empiricalsecurity.com/epss_scores-current.csv.gz}"
# OSV publishes one all.zip per ecosystem; the worker loads its MAL- (malicious
# package) advisories. The names must be OSV's (and Warden's, domain/ecosystem).
OSV_URL="${WARDEN_OSV_URL:-https://osv-vulnerabilities.storage.googleapis.com}"
OSV_ECOSYSTEMS="${WARDEN_OSV_ECOSYSTEMS:-npm PyPI Go Maven crates.io RubyGems NuGet Packagist}"

rulepack() {
  if [ -n "${WARDEN_RULEPACK:-}" ]; then "$WARDEN_RULEPACK" "$@"
  elif [ -f "$ROOT/backend/go.mod" ] && command -v go >/dev/null; then go -C "$ROOT/backend" run ./cmd/warden-rulepack "$@"
  elif command -v warden-rulepack >/dev/null; then warden-rulepack "$@"
  else
    echo "sync-mirror.sh needs warden-rulepack to build the Opengrep rules: install Go, put the binary of this Warden release on PATH, or set WARDEN_RULEPACK" >&2
    return 1
  fi
}

mkdir -p "$MIRROR"/{trivy,opengrep,gitleaks,checkov,intel,intel/osv}
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

if [ "$ONLY" != intel ]; then
RULES_REPO="$(lock opengrep.rules.repo)"
RULES_COMMIT="$(lock opengrep.rules.commit)"

if [ "$SKIP_TRIVY" = 1 ]; then
  echo "==> Trivy DB: skipped"
else
  echo "==> Trivy DB"
  TRIVY_IMAGE="$(lock trivy.upstream)"
  # Run as the caller so the DB isn't root-owned on Linux (the chmod below would fail).
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$MIRROR/trivy:/data" "$TRIVY_IMAGE" \
    --cache-dir /data image --download-db-only --no-progress
fi

echo "==> opengrep-rules @ ${RULES_COMMIT:0:12}"
mkdir "$tmp/rules"
curl -fsSL "${RULES_REPO}/archive/${RULES_COMMIT}.tar.gz" | tar -xz --strip-components=1 -C "$tmp/rules"
# Selects upstream's security rules, adds Warden's own (rules/pack) and replaces
# opengrep/rules and manifest.json in one step: a failure keeps the previous ones.
rulepack -upstream "$tmp/rules" -pack "$ROOT/rules/pack" -out "$(cd "$MIRROR/opengrep" && pwd)"

echo "==> gitleaks config"
cp "$ROOT/scanners/gitleaks/gitleaks.toml" "$MIRROR/gitleaks/gitleaks.toml"
fi
if [ "$ONLY" = rules ]; then
  chmod -R a+rX "$MIRROR"
  echo "rules ready at $MIRROR"
  exit 0
fi

# Exploit intelligence, loaded by the worker's load_vuln_intel job. Each feed is
# downloaded next to its final name, given a quick sanity check, then moved into
# place, so a failed download keeps the previous file. The worker validates
# everything again (backend/internal/intel); this check only catches an error
# page or a truncated download early.
echo "==> CISA KEV + FIRST EPSS + OSV malicious packages"
INTEL="$MIRROR/intel"
[ -f "$INTEL/sources.json" ] || echo '[]' > "$INTEL/sources.json"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
kev_ok() { jq -e '(.vulnerabilities | type == "array" and length > 0) and (.dateReleased | type == "string")' "$1" >/dev/null; }
epss_ok() { gzip -t "$1" && [ "$(gzip -dc "$1" | sed -n '2{p;q;}')" = "cve,epss,percentile" ]; }
# A zip starts with a local file header (PK\3\4); the worker reads the archive
# with its own caps (backend/internal/intel/osv.go) and never extracts it.
zip_ok() { [ "$(head -c 4 "$1" | od -An -tx1 | tr -d ' \n')" = "504b0304" ]; }
intel_failed=""
# fetch NAME URL FILE MAX_BYTES CHECK [MAX_SECONDS]: returns 1 (and keeps the
# previous file) when the download or the check fails.
fetch() {
  local name="$1" url="$2" file="$INTEL/$3" max="$4" check="$5" secs="${6:-600}" part sum
  part="$(mktemp "$file.XXXXXX")"
  if curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time "$secs" --max-filesize "$max" -o "$part" "$url" \
     && "$check" "$part"; then
    sum="$(sha256 "$part")"
    chmod 644 "$part" && mv -f "$part" "$file"
    jq --arg n "$name" --arg u "$url" --arg t "$(date -u +%FT%TZ)" --arg s "$sum" \
      '[.[] | select(.name != $n)] + [{name: $n, url: $u, fetched_at: $t, sha256: $s}] | sort_by(.name)' \
      "$INTEL/sources.json" > "$tmp/sources.json" && mv -f "$tmp/sources.json" "$INTEL/sources.json"
    echo "    $name: $3 sha256 ${sum:0:16} from $url"
  else
    rm -f "$part"
    echo "ERROR: $name: download from $url failed or isn't a valid feed; kept the previous $3" >&2
    return 1
  fi
}
# Size caps match the worker's (internal/intel).
if ! fetch kev "$KEV_URL" kev.json $((20 << 20)) kev_ok; then
  if [ -n "$KEV_FALLBACK_URL" ] && [ "$KEV_FALLBACK_URL" != "$KEV_URL" ]; then
    echo "    kev: trying the fallback $KEV_FALLBACK_URL" >&2
    fetch kev "$KEV_FALLBACK_URL" kev.json $((20 << 20)) kev_ok || intel_failed="$intel_failed kev"
  else
    intel_failed="$intel_failed kev"
  fi
fi
fetch epss "$EPSS_URL" epss.csv.gz $((30 << 20)) epss_ok || intel_failed="$intel_failed epss"
for eco in $OSV_ECOSYSTEMS; do
  case "$eco" in
    npm) max=$((512 << 20)) ;;
    PyPI|Go|Maven|crates.io|RubyGems|NuGet|Packagist) max=$((128 << 20)) ;;
    *) echo "ERROR: WARDEN_OSV_ECOSYSTEMS: unknown ecosystem '$eco'" >&2; intel_failed="$intel_failed osv_mal:?"; continue ;;
  esac
  fetch "osv_mal:$eco" "$OSV_URL/$eco/all.zip" "osv/$eco.zip" "$max" zip_ok 1800 || intel_failed="$intel_failed osv_mal:$eco"
done

chmod -R a+rX "$MIRROR"
if [ -n "$intel_failed" ]; then
  echo "mirror at $MIRROR is ready except for:$intel_failed" >&2
  exit 1
fi
echo "mirror ready at $MIRROR"
