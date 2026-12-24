#!/usr/bin/env bash
# Usage: harden-data.sh [data-folder]
#
# Sets who owns what under /data, before any service starts:
#   root       options.json, config.yaml, machine-id
#   usbmux     lockdown (atvloadly is in its group)
#   atvloadly  everything else
#
# It runs as root on files the services can change, so it stops at a symlink on
# the way to anything sensitive instead of following it.
set -euo pipefail

ROOT="${1:-/data}"
log() { printf '[atvloadly-haos] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

[[ ! -L "$ROOT" ]] || fail 'Persistent data directory must not be a symlink'
[[ -d "$ROOT" ]] || fail "Persistent data directory is not a folder: $ROOT"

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
harden_file() {  # harden_file <path> <owner:group> <mode>
  local path="$1"
  check_parents "$path"
  [[ ! -L "$path" ]] || fail "Sensitive file must not be a symlink: $path"
  [[ ! -e "$path" ]] || { [[ -f "$path" ]] || fail "Sensitive path is not regular: $path"; chown "$2" "$path"; chmod "$3" "$path"; }
}
harden_dir() {  # harden_dir <path> <owner:group> <mode>
  local dir="$1"
  check_parents "$dir"
  [[ ! -L "$dir" ]] || fail "Sensitive directory must not be a symlink: $dir"
  [[ ! -e "$dir" ]] || { [[ -d "$dir" ]] || fail "Sensitive path is not directory: $dir"; chown "$2" "$dir"; chmod "$3" "$dir"; }
}
ATV=atvloadly:atvloadly
MUX=usbmux:usbmux

chown root:atvloadly "$ROOT"
chmod 1771 "$ROOT"
# First, as it holds the account sessions and pairing records.
harden_dir "$ROOT/PlumeImpactor" "$ATV" 0700
for sensitive in app.db app.db-wal app.db-shm settings.json PlumeImpactor/accounts.json; do
  harden_file "$ROOT/$sensitive" "$ATV" 0600
done
for keydir in keys signing certs certificates; do
  keydir="$ROOT/$keydir"
  harden_dir "$keydir" "$ATV" 0700
  if [[ -d "$keydir" ]]; then
    if find "$keydir" -mindepth 1 -type l -print -quit | grep -q .; then
      fail "Symlink present in protected signing directory: $keydir"
    fi
    while IFS= read -r -d '' keyfile; do harden_file "$keyfile" "$ATV" 0600; done \
      < <(find "$keydir" -maxdepth 1 -type f -print0)
  fi
done
# A link inside one of these is logged and left alone.
harden_records() {  # harden_records <folder> <owner:group> <folder mode> <file mode>
  local dir="$ROOT/$1" recordfile
  harden_dir "$dir" "$2" "$3"
  [[ -d "$dir" ]] || return 0
  if find "$dir" -mindepth 1 -type l -print -quit | grep -q .; then
    log "Leaving the symlink(s) in $dir alone; only regular files are restricted"
  fi
  while IFS= read -r -d '' recordfile; do harden_file "$recordfile" "$2" "$4"; done \
    < <(find "$dir" -maxdepth 1 -type f -print0)
}
harden_records PlumeImpactor/pairing_files "$ATV" 0700 0600
[[ -e "$ROOT/lockdown" || -L "$ROOT/lockdown" ]] || mkdir -m 0770 "$ROOT/lockdown"
harden_records lockdown "$MUX" 0770 0640

# Files are still root's after a restore, or an update from before 0.7.2.
find -P "$ROOT" -xdev -mindepth 1 \
  \( -path "$ROOT/lockdown" -o -path "$ROOT/options.json" -o -path "$ROOT/config.yaml" -o -path "$ROOT/machine-id" \) -prune -o \
  \( ! -user atvloadly -o ! -group atvloadly \) -exec chown -h "$ATV" {} +
find -P "$ROOT" -xdev -mindepth 1 -maxdepth 1 ! -type l ! -path "$ROOT/lockdown" -perm /077 -exec chmod go-rwx {} +

# Last, because the pass above follows a hard link to one of these.
for private in options.json config.yaml machine-id; do
  harden_file "$ROOT/$private" root:root 0600
done
