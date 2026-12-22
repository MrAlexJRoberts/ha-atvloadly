#!/usr/bin/env bash
# Restrict the app's secrets under the data folder to root, at every start.
#
# Usage: harden-data.sh [data-folder]   (default /data; the unit tests pass
#                                        a scratch folder)
#
# Only the known upstream credentials, SQLite files, signing keys, Apple
# account sessions and pairing records are touched. IPA and app storage are
# not walked, and files owned by other service accounts are left alone.
#
# chown and chmod, run as root, follow symlinks. So no sensitive path, and no
# folder between the data folder and it, may be a symlink: a link anywhere on
# the way would send them to another file. Every path is checked before
# anything below it is changed, and a link stops the app.
set -euo pipefail

ROOT="${1:-/data}"
log() { printf '[atvloadly-haos] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

[[ ! -L "$ROOT" ]] || fail 'Persistent data directory must not be a symlink'
[[ -d "$ROOT" ]] || fail "Persistent data directory is not a folder: $ROOT"

# Each folder from just below $ROOT down to the path's parent must be a real
# folder, if it exists.
check_parents() {
  local rel="${1#"$ROOT"/}" dir="$ROOT" part
  local -a parts
  [[ "$rel" != "$1" ]] || fail "Not under $ROOT: $1"
  IFS=/ read -r -a parts <<< "${rel%/*}"
  [[ "$rel" == */* ]] || return 0
  for part in "${parts[@]}"; do
    dir="$dir/$part"
    [[ ! -L "$dir" ]] || fail "A folder above a sensitive path must not be a symlink: $dir"
    [[ -e "$dir" ]] || return 0
    [[ -d "$dir" ]] || fail "Not a folder, above a sensitive path: $dir"
  done
}
harden_file() {
  local path="$1"
  check_parents "$path"
  [[ ! -L "$path" ]] || fail "Sensitive file must not be a symlink: $path"
  [[ ! -e "$path" ]] || { [[ -f "$path" ]] || fail "Sensitive path is not regular: $path"; chown root:root "$path"; chmod 0600 "$path"; }
}
harden_dir() {
  local dir="$1"
  check_parents "$dir"
  [[ ! -L "$dir" ]] || fail "Sensitive directory must not be a symlink: $dir"
  [[ ! -e "$dir" ]] || { [[ -d "$dir" ]] || fail "Sensitive path is not directory: $dir"; chown root:root "$dir"; chmod 0700 "$dir"; }
}

chown root:root "$ROOT"
chmod 0700 "$ROOT"
# The PlumeImpactor folder first: it holds plumesign's Apple account sessions
# and the pairing records, so it must be checked before anything in it. It is
# closed, but not walked: it also holds the signing libraries.
harden_dir "$ROOT/PlumeImpactor"
for sensitive in app.db app.db-wal app.db-shm settings.json config.yaml machine-id PlumeImpactor/accounts.json; do
  harden_file "$ROOT/$sensitive"
done
# atvloadly's signing keys.
for keydir in keys signing certs certificates; do
  keydir="$ROOT/$keydir"
  harden_dir "$keydir"
  if [[ -d "$keydir" ]]; then
    # Symlinked key paths are not accepted, including nested entries.
    if find "$keydir" -mindepth 1 -type l -print -quit | grep -q .; then
      fail "Symlink present in protected signing directory: $keydir"
    fi
    # Deliberately only top-level files; never follow links or change user IPAs.
    while IFS= read -r -d '' keyfile; do harden_file "$keyfile"; done \
      < <(find "$keydir" -maxdepth 1 -type f -print0)
  fi
done
# The device pairing records: the same, except that a link inside is left
# alone and logged rather than stopping the app, since these folders aren't
# ours. find doesn't follow links, so only regular files are changed.
for recorddir in PlumeImpactor/pairing_files lockdown; do
  recorddir="$ROOT/$recorddir"
  harden_dir "$recorddir"
  [[ -d "$recorddir" ]] || continue
  if find "$recorddir" -mindepth 1 -type l -print -quit | grep -q .; then
    log "Leaving the symlink(s) in $recorddir alone; only regular files are restricted"
  fi
  while IFS= read -r -d '' recordfile; do harden_file "$recordfile"; done \
    < <(find "$recorddir" -maxdepth 1 -type f -print0)
done
