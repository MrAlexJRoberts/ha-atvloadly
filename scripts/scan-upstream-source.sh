#!/usr/bin/env bash
# Usage: scripts/scan-upstream-source.sh <out-dir>
#
# Runs npm audit and govulncheck on the pinned upstream source. Findings never fail
# it, an incomplete scan does. UPSTREAM_REF takes the pin from another git ref.
set -uo pipefail

OUT="${1:?usage: scan-upstream-source.sh <out-dir>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GOVULNCHECK_VERSION=v1.11.0
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ERRORS="$OUT/errors.txt"
LOG="$OUT/scan.log"
: > "$ERRORS"
problem() { printf '%s\n' "$*" >> "$ERRORS"; }
last_lines() { tail -n 3 "$LOG" 2>/dev/null | tr '\n' ' '; }

pin_args=()
[[ -z "${UPSTREAM_REF:-}" ]] || pin_args=(--ref "$UPSTREAM_REF")
read -r TAG DIGEST < <(python3 -I "$ROOT/scripts/repo_tool.py" current-upstream "${pin_args[@]}") \
  || { echo "cannot read the pinned upstream image" >&2; exit 2; }
# Nothing from upstream is run: npm audit only reads the lockfile, and cgo is off.
SRC="$OUT/src"
rm -rf "$SRC"
COMMIT=''
if git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$TAG" https://github.com/bitxeno/atvloadly.git "$SRC" > "$LOG" 2>&1; then
  COMMIT="$(git -C "$SRC" rev-parse HEAD)"
  # npm audit exits 1 when it finds anything.
  for variant in all prod; do
    file="$OUT/npm-audit.json"; extra=()
    [[ "$variant" == prod ]] && { file="$OUT/npm-audit-prod.json"; extra=(--omit=dev); }
    (cd "$SRC/web/static" && npm audit --json --package-lock-only "${extra[@]}") > "$file" 2>> "$LOG"
    python3 -I -c 'import json, sys; json.load(open(sys.argv[1]))["auditReportVersion"]' "$file" 2>/dev/null \
      || { problem "npm audit ($variant) failed: $(last_lines)"; rm -f "$file"; }
  done
  if GOBIN="$OUT/bin" go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION" >> "$LOG" 2>&1; then
    if ! (cd "$SRC" && CGO_ENABLED=0 "$OUT/bin/govulncheck" -format json ./...) > "$OUT/govulncheck.json" 2>> "$LOG"; then
      problem "govulncheck failed: $(last_lines)"
      rm -f "$OUT/govulncheck.json"
    fi
  else
    problem "could not install govulncheck $GOVULNCHECK_VERSION: $(last_lines)"
  fi
else
  problem "could not fetch upstream atvloadly $TAG: $(last_lines)"
fi

if ! docker buildx imagetools inspect "ghcr.io/bitxeno/atvloadly@$DIGEST" --format '{{json .Image}}' \
     > "$OUT/upstream-image.json" 2> "$OUT/inspect.err"; then
  problem "could not read the pinned image's config: $(tail -n 2 "$OUT/inspect.err" | tr '\n' ' ')"
  rm -f "$OUT/upstream-image.json"
fi
python3 -I -c '
import json, sys
print(json.dumps({"npm": sys.argv[1], "govulncheck": sys.argv[2], "go": sys.argv[3]}))' \
  "$(npm --version 2>/dev/null)" "$GOVULNCHECK_VERSION" "$(go env GOVERSION 2>/dev/null)" > "$OUT/tools.json"

status=0
python3 -I "$ROOT/scripts/upstream_source.py" summary --tag "$TAG" --commit "$COMMIT" \
  --image "ghcr.io/bitxeno/atvloadly@$DIGEST" --image-config "$OUT/upstream-image.json" --tools "$OUT/tools.json" \
  --npm "$OUT/npm-audit.json" --npm-prod "$OUT/npm-audit-prod.json" --govulncheck "$OUT/govulncheck.json" \
  --lockfile "$SRC/web/static/package-lock.json" \
  --errors "$ERRORS" --markdown "$OUT/upstream-source.md" --counts "$OUT/upstream-source.json" \
  || { echo "::error title=Upstream source scan::could not write the summary"; status=1; }
if [[ -n "${GITHUB_STEP_SUMMARY:-}" && -f "$OUT/upstream-source.md" ]]; then
  cat "$OUT/upstream-source.md" >> "$GITHUB_STEP_SUMMARY"
fi
python3 -I -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1])).get("complete") is True else 1)' \
  "$OUT/upstream-source.json" 2>/dev/null || status=1
rm -rf "${SRC:?}" "${OUT:?}/bin" "$OUT/inspect.err"
exit "$status"
