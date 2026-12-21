#!/usr/bin/env bash
# Scan the app image with Trivy, report only.
#
# Usage: scripts/scan-image.sh <image-ref> <platform> <arch> <out-dir>
#
# The image must be in the local Docker daemon (CI loads or pulls it first).
# Needs trivy, docker buildx and python3. Writes to <out-dir>:
#   vulnerabilities-<arch>.json   Trivy's full report
#   sbom-<arch>.cdx.json          CycloneDX SBOM of the image
#   upstream-image-<arch>.json    the pinned upstream image's config (its layers)
#   scan-<arch>.md                the summary, also added to the CI run summary
#   scan-<arch>.json              counts, for the release notes
#
# This script reports, and exits 0 whatever it finds; the release gate
# (trivy_report.py gate on scan-<arch>.json) decides. A scanner problem (for
# example the vulnerability database could not be downloaded), or a report
# or SBOM that is incomplete or of another image, is reported as an error
# annotation and in the summary, and the gate fails on it. It exits 1 only if
# the summary itself cannot be written.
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

read -r UPSTREAM_TAG UPSTREAM_DIGEST < <(python3 -I "$ROOT/scripts/repo_tool.py" current-upstream) \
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

status=0
python3 -I "$ROOT/scripts/trivy_report.py" summary \
  --report "$OUT/vulnerabilities-$ARCH.json" --sbom "$OUT/sbom-$ARCH.cdx.json" \
  --upstream-config "$OUT/upstream-image-$ARCH.json" \
  --platform "$PLATFORM" --arch "$ARCH" --image "$REF" --upstream-tag "$UPSTREAM_TAG" \
  --errors "$ERRORS" --markdown "$OUT/scan-$ARCH.md" --counts "$OUT/scan-$ARCH.json" \
  || { echo "::error title=Vulnerability scan ($ARCH)::could not write the scan summary"; status=1; }
if [[ -n "${GITHUB_STEP_SUMMARY:-}" && -f "$OUT/scan-$ARCH.md" ]]; then
  cat "$OUT/scan-$ARCH.md" >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"
