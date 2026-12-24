#!/usr/bin/env bash
# Usage: scripts/package-local.sh [output-dir]
#
# Builds a tarball for the local apps folder, without the image: line so that Home
# Assistant builds it on the device.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 -I "$ROOT/scripts/repo_tool.py" package-local "${1:-$ROOT/dist}"
