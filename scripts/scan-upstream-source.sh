#!/usr/bin/env bash
# Report the dependency vulnerabilities of the pinned upstream atvloadly
# source: npm audit of the web frontend's lockfile, and govulncheck of the Go
# code. Upstream's findings never fail this. Incomplete coverage does: the
# summary is still written, saying what is missing, and the script exits 1 so
# the CI job shows it. (Publish does not wait for this job; see publish.yml.)
#
# Usage: scripts/scan-upstream-source.sh <out-dir>
#
# Scans the upstream tag pinned in atvloadly/Dockerfile or, with UPSTREAM_REF
# set to a git ref (a release tag), the one pinned there.
#
# Needs git, npm, Go (at least the version in upstream's go.mod) and python3;
# installs govulncheck into <out-dir>/bin. Writes to <out-dir>:
#   npm-audit.json, npm-audit-prod.json   npm's reports (all; without dev)
#   govulncheck.json                      govulncheck's JSON output
#   upstream-image.json                   the pinned image's config (its labels)
#   tools.json                            npm, govulncheck and Go versions
#   upstream-source.md                    the summary, also added to the run summary
#   upstream-source.json                  counts, for the release notes
# A problem running a scan is reported, never shown as a clean result.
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
# Upstream's source is data here: nothing from it is run. npm audit only
# reads the lockfile; govulncheck loads the Go packages without building
# them, with cgo off so no C toolchain runs either.
SRC="$OUT/src"
rm -rf "$SRC"
COMMIT=''
if git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$TAG" https://github.com/bitxeno/atvloadly.git "$SRC" > "$LOG" 2>&1; then
  COMMIT="$(git -C "$SRC" rev-parse HEAD)"
  # npm audit exits 1 when it finds anything; whether its JSON is usable is
  # what tells a result from a failure.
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

# What the pinned image's labels claim about the commit it was built from,
# per platform; upstream_source.py compares them with the scanned commit.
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
