#!/usr/bin/env bash
# Build a tarball of the app for /addons/local on a Home Assistant host.
#
# Usage: scripts/package-local.sh [output-dir]
#
# The packaged config.yaml has no image: line, so the Supervisor builds the
# image on the device instead of pulling it. The slug stays "atvloadly", so an
# existing local install (local_atvloadly) updates in place and keeps its data.
# The work is done in Python so it runs the same on Linux and macOS, and the
# tarball is reproducible: same files, same bytes. Prints "<sha256>  <path>".
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 -I "$ROOT/scripts/repo_tool.py" package-local "${1:-$ROOT/dist}"
