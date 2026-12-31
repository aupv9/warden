#!/usr/bin/env bash
set -euo pipefail

# Usage: sync-mirror.sh [intel]   ("intel" refreshes only the KEV/EPSS/OSV feeds)
# WARDEN_MIRROR_SKIP_TRIVY=1 skips the Trivy DB (the one step that needs
# Docker), for a caller that fetches it itself: the Helm chart's mirror
# CronJob runs the pinned Trivy image as an init container for it.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MIRROR="${MIRROR:-$ROOT/.cache/mirror}"
LOCK="$ROOT/scanners/images.lock.json"
lock() { jq -er ".$1" "$LOCK"; }
ONLY="${1:-}"
case "$ONLY" in ""|intel) ;; *) echo "usage: $0 [intel]" >&2; exit 2 ;; esac
SKIP_TRIVY="${WARDEN_MIRROR_SKIP_TRIVY:-0}"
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

mkdir -p "$MIRROR"/{trivy,opengrep,gitleaks,checkov,nuclei,intel,intel/osv}
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
sha256_check() { if command -v sha256sum >/dev/null; then sha256sum -c "$1"; else shasum -a 256 -c "$1"; fi; }

if [ -z "$ONLY" ]; then
RULES_REPO="$(lock opengrep.rules.repo)"
RULES_COMMIT="$(lock opengrep.rules.commit)"

if [ "$SKIP_TRIVY" = 1 ]; then
  echo "==> Trivy DB: skipped (WARDEN_MIRROR_SKIP_TRIVY=1)"
else
  echo "==> Trivy DB"
  TRIVY_IMAGE="$(lock trivy.upstream)"
  # Run as the caller so the DB isn't root-owned on Linux (the chmod below would fail).
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$MIRROR/trivy:/data" "$TRIVY_IMAGE" \
    --cache-dir /data image --download-db-only --no-progress
fi

echo "==> opengrep-rules @ ${RULES_COMMIT:0:12}"
curl -fsSL "${RULES_REPO}/archive/${RULES_COMMIT}.tar.gz" | tar -xz -C "$tmp"
src="$(find "$tmp" -mindepth 1 -maxdepth 1 -type d | head -1)"
rm -rf "$MIRROR/opengrep/rules" && mkdir -p "$MIRROR/opengrep/rules"
for lang in python go javascript typescript dockerfile yaml generic bash; do
  [ -d "$src/$lang" ] || continue
  (cd "$src" && find "$lang" -type f \( -name '*.yaml' -o -name '*.yml' \) \
     -path '*/security/*' ! -path '*secret*' ! -name '*.test.yaml' ! -name '*.test.yml' ! -path '*/fixtures/*' -print0 \
   | xargs -0 -I{} sh -c 'mkdir -p "$1/$(dirname "$2")" && cp "$2" "$1/$2"' _ "$MIRROR/opengrep/rules" {})
done
cp "$ROOT"/rules/opengrep/*.yml "$MIRROR/opengrep/rules/"

echo "==> gitleaks config"
cp "$ROOT/scanners/gitleaks/gitleaks.toml" "$MIRROR/gitleaks/gitleaks.toml"

# Only the templates on the two lists, each with its checksum (made and
# explained by backend/internal/dast/nuclei/selecttemplates). A template's name
# is its id, so they fit in one directory each.
TEMPLATES_REPO="$(lock nuclei.templates.repo)"
TEMPLATES_COMMIT="$(lock nuclei.templates.commit)"
echo "==> nuclei-templates @ ${TEMPLATES_COMMIT:0:12}"
mkdir "$tmp/nuclei"
curl -fsSL "${TEMPLATES_REPO}/archive/${TEMPLATES_COMMIT}.tar.gz" | tar -xz -C "$tmp/nuclei" --strip-components=1
for list in passive active; do
  (cd "$tmp/nuclei" && sha256_check "$ROOT/scanners/nuclei/$list.sha256" >"$tmp/check") || {
    grep -v ': OK$' "$tmp/check" | head -5 >&2 || true
    echo "ERROR: nuclei-templates don't match scanners/nuclei/$list.sha256" >&2; exit 1; }
  rm -rf "$MIRROR/nuclei/$list.new" && mkdir "$MIRROR/nuclei/$list.new"
  (cd "$tmp/nuclei" && cut -c67- "$ROOT/scanners/nuclei/$list.sha256" | tr '\n' '\0' | xargs -0 sh -c 'd="$1"; shift; cp "$@" "$d"' _ "$MIRROR/nuclei/$list.new")
  chmod -R a+rX "$MIRROR/nuclei/$list.new"
  rm -rf "${MIRROR:?}/nuclei/$list" && mv "$MIRROR/nuclei/$list.new" "$MIRROR/nuclei/$list"
done
fi

# Exploit intelligence, loaded by the worker's load_vuln_intel job. Each feed is
# downloaded next to its final name, given a quick sanity check, then moved into
# place, so a failed download keeps the previous file. The worker validates
# everything again (backend/internal/intel); this check only catches an error
# page or a truncated download early.
echo "==> CISA KEV + FIRST EPSS + OSV malicious packages"
INTEL="$MIRROR/intel"
[ -f "$INTEL/sources.json" ] || echo '[]' > "$INTEL/sources.json"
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
