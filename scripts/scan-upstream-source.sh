#!/usr/bin/env bash
# Report the dependency vulnerabilities of the pinned upstream atvloadly
# source: npm audit of the web frontend's lockfile, and govulncheck of the Go
# code. Report only: upstream's findings never fail this.
#
# Usage: scripts/scan-upstream-source.sh <out-dir>
#
# Needs git, npm, Go (at least the version in upstream's go.mod) and python3;
# installs govulncheck into <out-dir>/bin. Writes to <out-dir>:
#   npm-audit.json, npm-audit-prod.json   npm's reports (all; without dev)
#   govulncheck.json                      govulncheck's JSON output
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

read -r TAG DIGEST < <(python3 -I "$ROOT/scripts/repo_tool.py" current-upstream) \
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

# Whether the pinned image says which commit it was built from. Upstream
# images may carry no such label; that is reported, not taken as a match.
REVISION=''
if config="$(docker buildx imagetools inspect "ghcr.io/bitxeno/atvloadly@$DIGEST" --format '{{json .Image}}' 2> "$OUT/inspect.err")"; then
  REVISION="$(python3 -I -c '
import json, sys
doc = json.loads(sys.argv[1])
images = [doc] if "config" in doc else list(doc.values())
labels = {}
for image in images:
    labels.update((image.get("config") or {}).get("Labels") or {})
print(labels.get("org.opencontainers.image.revision", ""))' "$config" 2>> "$LOG")" \
    || problem "could not read the pinned image's labels"
else
  problem "could not read the pinned image's labels: $(tail -n 2 "$OUT/inspect.err" | tr '\n' ' ')"
  REVISION='?'
fi

python3 -I "$ROOT/scripts/upstream_source.py" summary --tag "$TAG" --commit "$COMMIT" --image-revision "$REVISION" \
  --npm "$OUT/npm-audit.json" --npm-prod "$OUT/npm-audit-prod.json" --govulncheck "$OUT/govulncheck.json" \
  --errors "$ERRORS" --markdown "$OUT/upstream-source.md" --counts "$OUT/upstream-source.json" \
  || echo "::error title=Upstream source scan::could not write the summary"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" && -f "$OUT/upstream-source.md" ]]; then
  cat "$OUT/upstream-source.md" >> "$GITHUB_STEP_SUMMARY"
fi
rm -rf "${SRC:?}" "${OUT:?}/bin" "$OUT/inspect.err"
exit 0
