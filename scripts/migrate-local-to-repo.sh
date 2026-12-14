#!/usr/bin/env bash
# Copy the data of a local install (local_atvloadly) to the repository
# install of the app, so pairing records, Apple account sessions, signing
# material and installed-app records carry over.
#
# Run it on the Home Assistant host from the Advanced SSH & Web Terminal app
# with Protection mode off (it needs Docker).
#
# Usage:
#   migrate-local-to-repo.sh --to <slug> [--from local_atvloadly] [--apply]
#
# Without --apply it only prints what it would do. With --apply it:
#   - requires both apps to be stopped;
#   - archives the source and the target data to /share/atvloadly-migration/;
#   - copies the source data into the target, keeping owners, modes and times.
# The source is never changed or removed. Files that exist only in the target
# are kept; files present in both are overwritten from the source (both sides
# are archived first). options.json is not copied: the Supervisor writes it
# from the target app's own configuration.
set -euo pipefail

FROM=local_atvloadly
TO=""
APPLY=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from) FROM="$2"; shift 2 ;;
    --to) TO="$2"; shift 2 ;;
    --apply) APPLY=true; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

slug_re='^[a-z0-9_]+$'
[[ -n "$TO" ]] || { echo "--to <slug> is required (the repository install's slug, e.g. d37c76ea_atvloadly)" >&2; exit 2; }
[[ "$FROM" =~ $slug_re && "$TO" =~ $slug_re ]] || { echo "slugs may only contain a-z, 0-9 and _" >&2; exit 2; }
[[ "$FROM" != "$TO" ]] || { echo "--from and --to must differ" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker not found: run this from the SSH app with Protection mode off" >&2; exit 1; }

# Capture the list first: with pipefail, "docker ps | grep -q" can fail on
# SIGPIPE even when the name matched, which would hide a running app.
RUNNING="$(docker ps --format '{{.Names}}')"
for slug in "$FROM" "$TO"; do
  for name in "app_$slug" "addon_$slug"; do
    if grep -qx -- "$name" <<<"$RUNNING"; then
      echo "Stop the app first: $name is running" >&2
      exit 1
    fi
  done
done

# The Supervisor's own image is always present and has Python.
HELPER="$(docker inspect hassio_supervisor --format '{{.Config.Image}}')"

docker run --rm -i \
  -v /mnt/data/supervisor:/sv \
  -e FROM="$FROM" -e TO="$TO" -e APPLY="$APPLY" -e STAMP="$(date +%Y%m%d-%H%M%S)" \
  --entrypoint python3 "$HELPER" - <<'IN_HELPER'
import os, shutil, sys, tarfile

src_slug, dst_slug = os.environ["FROM"], os.environ["TO"]
apply, stamp = os.environ["APPLY"] == "true", os.environ["STAMP"]
base = next((b for b in ("/sv/apps/data", "/sv/addons/data") if os.path.isdir(b)), None)
if base is None:
    sys.exit("Supervisor app data directory not found under /mnt/data/supervisor")
src, dst = os.path.join(base, src_slug), os.path.join(base, dst_slug)
out = "/sv/share/atvloadly-migration"
if not os.path.isdir(src) or not os.listdir(src):
    sys.exit(f"source data not found or empty: {src}")
if not os.path.isdir(dst):
    sys.exit(f"target data not found: {dst} (install the repository app first; it does not need to be started)")

files = sum(len(f) for _, _, f in os.walk(src))
print(f"Data directory: {base}")
print(f"Copy from:      {src} ({files} files)")
print(f"Copy to:        {dst}")
print(f"Archives:       /share/atvloadly-migration/{src_slug}-{stamp}.tar.gz and {dst_slug}-{stamp}.tar.gz")
if not apply:
    print("Dry run. Re-run with --apply to archive both and copy.")
    sys.exit(0)

os.makedirs(out, exist_ok=True)
for slug in (src_slug, dst_slug):
    with tarfile.open(os.path.join(out, f"{slug}-{stamp}.tar.gz"), "w:gz") as tar:
        tar.add(os.path.join(base, slug), arcname=slug)

def copy_owner(from_path, to_path):
    st = os.lstat(from_path)
    os.lchown(to_path, st.st_uid, st.st_gid)

for root, dirs, names in os.walk(src):
    rel = os.path.relpath(root, src)
    target_dir = dst if rel == "." else os.path.join(dst, rel)
    os.makedirs(target_dir, exist_ok=True)
    shutil.copystat(root, target_dir)
    copy_owner(root, target_dir)
    for name in names:
        if rel == "." and name == "options.json":
            continue
        s, d = os.path.join(root, name), os.path.join(target_dir, name)
        if os.path.islink(s):
            if os.path.lexists(d):
                os.unlink(d)  # replace a link or file of the same name with the source's link
            os.symlink(os.readlink(s), d)
        else:
            shutil.copy2(s, d)
        copy_owner(s, d)
    for name in list(dirs):
        s = os.path.join(root, name)
        if os.path.islink(s):
            d = os.path.join(target_dir, name)
            if not os.path.lexists(d):
                os.symlink(os.readlink(s), d)
            dirs.remove(name)
print("Copied. Start the repository app and check it before removing the local app.")
IN_HELPER
