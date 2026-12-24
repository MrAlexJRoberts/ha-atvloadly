#!/usr/bin/env bash
# Usage: scripts/scan-image.sh <image-ref> <platform> <arch> <out-dir>
#
# Scans a local image with Trivy and writes the report, SBOM and summary to
# <out-dir>. Always exits 0: the release gate (trivy_report.py gate) decides, and
# fails if the scan had a problem. UPSTREAM_REF takes the upstream pin from another
# git ref.
set -uo pipefail

REF="${1:?usage: scan-image.sh <image-ref> <platform> <arch> <out-dir>}"
PLATFORM="${2:?}"
ARCH="${3:?}"
OUT="${4:?}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${TRIVY_CACHE_DIR:-${RUNNER_TEMP:-/tmp}/trivy-cache}"
mkdir -p "$OUT"
ERRORS="$OUT/errors-$ARCH.txt"
LOG="$OUT/trivy-$ARCH.log"
: > "$ERRORS"

problem() { printf '%s\n' "$*" >> "$ERRORS"; }
last_lines() { tail -n 3 "$LOG" 2>/dev/null | tr '\n' ' '; }

pin_args=()
[[ -z "${UPSTREAM_REF:-}" ]] || pin_args=(--ref "$UPSTREAM_REF")
read -r UPSTREAM_TAG UPSTREAM_DIGEST < <(python3 -I "$ROOT/scripts/repo_tool.py" current-upstream "${pin_args[@]}") \
  || { echo "cannot read the pinned upstream image" >&2; exit 2; }

if ! trivy image --quiet --timeout 15m --cache-dir "$CACHE" --scanners vuln --format json \
     --output "$OUT/vulnerabilities-$ARCH.json" "$REF" > "$LOG" 2>&1; then
  problem "vulnerability scan failed: $(last_lines)"
  rm -f "$OUT/vulnerabilities-$ARCH.json"
fi
if ! trivy image --quiet --timeout 15m --cache-dir "$CACHE" --format cyclonedx \
     --output "$OUT/sbom-$ARCH.cdx.json" "$REF" >> "$LOG" 2>&1; then
  problem "SBOM generation failed: $(last_lines)"
  rm -f "$OUT/sbom-$ARCH.cdx.json"
fi
if ! docker buildx imagetools inspect "ghcr.io/bitxeno/atvloadly@$UPSTREAM_DIGEST" --format '{{json .Image}}' \
     > "$OUT/upstream-image-$ARCH.json" 2>> "$LOG"; then
  problem "could not read the upstream image's layers, so findings are not split by origin"
  rm -f "$OUT/upstream-image-$ARCH.json"
fi

# A finding in a package this build updated only counts as inherited if upstream's
# version had it too.
UPSTREAM_IMAGE="ghcr.io/bitxeno/atvloadly@$UPSTREAM_DIGEST"
UPSTREAM_REPORT="$OUT/upstream-vulnerabilities-$ARCH.json"
if ! trivy image --quiet --timeout 15m --cache-dir "$CACHE" --scanners vuln --platform "$PLATFORM" --format json \
     --output "$UPSTREAM_REPORT" "$UPSTREAM_IMAGE" >> "$LOG" 2>&1; then
  problem "the scan of upstream's own image failed: $(last_lines)"
  rm -f "$UPSTREAM_REPORT"
fi

# Images before 0.7.1 have no list.
PACKAGES="$OUT/upstream-packages-$ARCH.tsv"
KEPT="$OUT/kept-back-$ARCH.tsv"
HELD="$OUT/held-packages-$ARCH.tsv"
rm -f "$PACKAGES" "$KEPT" "$HELD"
if cid="$(docker create "$REF" 2>> "$LOG")"; then
  docker cp "$cid:/usr/local/share/atvloadly/upstream-packages.tsv" "$PACKAGES" >> "$LOG" 2>&1 \
    || echo "No upstream package list in the image; OS packages are placed by layer." >> "$LOG"
  docker cp "$cid:/usr/local/share/atvloadly/kept-back.tsv" "$KEPT" >> "$LOG" 2>&1 \
    || echo "No list of kept-back packages in the image." >> "$LOG"
  docker cp "$cid:/usr/local/share/atvloadly/held-packages.tsv" "$HELD" >> "$LOG" 2>&1 \
    || echo "No list of held packages in the image." >> "$LOG"
  docker rm "$cid" > /dev/null 2>&1 || true
else
  problem "could not read the image's files to find upstream's package list: $(last_lines)"
fi

status=0
python3 -I "$ROOT/scripts/trivy_report.py" summary \
  --report "$OUT/vulnerabilities-$ARCH.json" --sbom "$OUT/sbom-$ARCH.cdx.json" \
  --upstream-config "$OUT/upstream-image-$ARCH.json" --upstream-packages "$PACKAGES" \
  --upstream-report "$UPSTREAM_REPORT" --upstream-image "$UPSTREAM_IMAGE" --kept-back "$KEPT" --held "$HELD" \
  --platform "$PLATFORM" --arch "$ARCH" --image "$REF" --upstream-tag "$UPSTREAM_TAG" \
  --errors "$ERRORS" --markdown "$OUT/scan-$ARCH.md" --counts "$OUT/scan-$ARCH.json" \
  || { echo "::error title=Vulnerability scan ($ARCH)::could not write the scan summary"; status=1; }
if [[ -n "${GITHUB_STEP_SUMMARY:-}" && -f "$OUT/scan-$ARCH.md" ]]; then
  cat "$OUT/scan-$ARCH.md" >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"
