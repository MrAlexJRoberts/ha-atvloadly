#!/usr/bin/env bash
# Build a tarball of the app for /addons/local on a Home Assistant host.
#
# Usage: scripts/package-local.sh [output-dir]
#
# The packaged config.yaml has no image: line, so the Supervisor builds the
# image on the device instead of pulling it. The slug stays "atvloadly", so an
# existing local install (local_atvloadly) updates in place and keeps its data.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/dist}"
VERSION="$(python3 -I "$ROOT/scripts/repo_tool.py" version)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$OUT"
cp -a "$ROOT/atvloadly" "$WORK/atvloadly"
find "$WORK/atvloadly" -name __pycache__ -type d -prune -exec rm -rf {} +
# Local builds: drop the prebuilt image so the Supervisor builds from the Dockerfile.
grep -q '^image: ' "$WORK/atvloadly/config.yaml" || { echo "config.yaml has no image: line" >&2; exit 1; }
sed -i '/^image: /d' "$WORK/atvloadly/config.yaml"
if grep -q '^image: ' "$WORK/atvloadly/config.yaml"; then echo "image: line not removed" >&2; exit 1; fi

TARBALL="$OUT/Apple-TV-App-Manager-v${VERSION}-local.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00:00Z' \
    -C "$WORK" -czf "$TARBALL" atvloadly
echo "$TARBALL"
sha256sum "$TARBALL"
