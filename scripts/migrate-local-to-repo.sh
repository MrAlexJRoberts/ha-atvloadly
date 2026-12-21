#!/usr/bin/env bash
# Move the data of a local install (local_atvloadly) to the repository install
# of the app, so pairing records, Apple account sessions, signing identities
# and installed-app records carry over.
#
# Run it on the Home Assistant host from the Advanced SSH & Web Terminal app
# with Protection mode off (it needs Docker). Stop both apps first.
#
# Usage:
#   migrate-local-to-repo.sh --to <slug> [--from local_atvloadly] [--apply]
#   migrate-local-to-repo.sh --to <slug> --rollback <time>
#   migrate-local-to-repo.sh --to <slug> --remove-old <time>
#
# Without --apply it only checks and prints what it would do. With --apply it:
#   - archives the source data to /share/atvloadly-migration/ (folder 0700,
#     archive 0600: it holds Apple account sessions and signing keys);
#   - copies the source data into a new staging folder next to the target and
#     checks the copy (every file's SHA-256, and SQLite's quick_check on the
#     database);
#   - checks again that both apps are still stopped;
#   - keeps the target's own options.json (its configuration);
#   - swaps the staging folder in, keeping the old target folder as
#     <slug>.pre-migration-<time> for rollback.
# The source is never changed. The target's other files are replaced, not
# merged, so no stale database or WAL file from the target survives. Folders
# atvloadly rebuilds on every start are not copied.
#
# One run at a time: a single helper process holds a lock on the Supervisor's
# app data from its first check to the end of the swap (or of a rollback or
# removal), and any other run is refused meanwhile. The lock only excludes
# other runs of this script. It cannot stop the Supervisor itself starting
# an app, for example for a scheduled backup, so keep both apps stopped until
# the script has finished; it checks once more just before the swap.
#
# --rollback <time> puts the pre-migration folder of that run back (the
# migrated data is kept as <slug>.migrated-<time>), including after a run
# that stopped halfway through the swap and left no target folder.
# --remove-old <time> deletes the folders that run kept once you no longer
# need them, and refuses while the target folder is missing. <time> is the
# YYYYMMDD-HHMMSS the migration printed.
set -euo pipefail

FROM=local_atvloadly
TO=""
APPLY=false
ACTION=migrate
STAMP="$(date +%Y%m%d-%H%M%S)"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from) FROM="${2:?--from needs a slug}"; shift 2 ;;
    --to) TO="${2:?--to needs a slug}"; shift 2 ;;
    --apply) APPLY=true; shift ;;
    --rollback|--remove-old) ACTION="${1#--}"; STAMP="${2:?$1 needs the time the migration printed}"; shift 2 ;;
    -h|--help) sed -n '2,35p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

slug_re='^[a-z0-9_]+$'
[[ -n "$TO" ]] || { echo "--to <slug> is required (the repository install's slug, e.g. d37c76ea_atvloadly)" >&2; exit 2; }
[[ "$FROM" =~ $slug_re && "$TO" =~ $slug_re ]] || { echo "slugs may only contain a-z, 0-9 and _" >&2; exit 2; }
[[ "$FROM" != "$TO" ]] || { echo "--from and --to must differ" >&2; exit 2; }
[[ "$STAMP" =~ ^[0-9]{8}-[0-9]{6}$ ]] || { echo "the time must look like 20261217-101500" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker not found: run this from the SSH app with Protection mode off" >&2; exit 1; }

# Capture the list first: with pipefail, "docker ps | grep -q" can fail on
# SIGPIPE even when the name matched, which would hide a running app. The
# callers use this in a condition, where set -e does not apply, so a failed
# docker ps must be checked here: an empty list from a failed command would
# otherwise read as "both apps stopped".
apps_stopped() {
  local running slug name
  if ! running="$(docker ps --format '{{.Names}}')"; then
    echo "Cannot list the running apps (docker ps failed), so cannot confirm both apps are stopped" >&2
    return 1
  fi
  for slug in "$FROM" "$TO"; do
    for name in "app_$slug" "addon_$slug"; do
      if grep -qx -- "$name" <<<"$running"; then
        echo "Stop the app first: $name is running" >&2
        return 1
      fi
    done
  done
}
apps_stopped || exit 1

# The Supervisor's own image is always present and has Python.
HELPER="$(docker inspect hassio_supervisor --format '{{.Config.Image}}')"

# The helper's code goes on its command line, so its standard input is free
# for the one question it asks during --apply (see below).
HELPER_CODE="$(cat <<'IN_HELPER'
"""Migration helper. Runs as root in the Supervisor image, with the
Supervisor's data folder at SV_ROOT (default /sv)."""
import fcntl
import hashlib
import os
import shutil
import stat
import sys
import tarfile
import tempfile

# The folders the app's backup_exclude leaves out: atvloadly's entrypoint
# rebuilds them on every start, or they only hold work in progress.
REBUILT = {'tmp', 'PlumeImpactor/lib', 'PlumeImpactor/backups/.staging', 'DeveloperDiskImages'}
SQLITE_HEADER = b'SQLite format 3\x00'


class Refused(Exception):
    """The migration cannot go ahead; nothing has been changed."""


def real_dir(path, what):
    """Fail unless path is a directory itself, not a symlink to one."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise Refused(f'{what} not found: {path}')
    if not stat.S_ISDIR(st.st_mode):
        raise Refused(f'{what} is not a plain directory: {path}')
    return st


def escapes(rel, target):
    """True if a relative symlink at rel would point outside the data."""
    resolved = os.path.normpath(os.path.join(os.path.dirname(rel), target))
    return resolved == '..' or resolved.startswith('../')


def scan(src):
    """List what to copy, without following links.

    Returns (entries, skipped, problems). entries are (rel, kind, lstat,
    link target) in copy order, parents first."""
    entries, skipped, problems = [], [], []

    def walk(rel):
        with os.scandir(os.path.join(src, rel) if rel else src) as it:
            for e in sorted(it, key=lambda e: e.name):
                r = f'{rel}/{e.name}' if rel else e.name
                if r == 'options.json':
                    continue  # the target keeps its own configuration
                st = e.stat(follow_symlinks=False)
                if r in REBUILT:
                    skipped.append(f'{r} (rebuilt on start)')
                elif stat.S_ISDIR(st.st_mode):
                    entries.append((r, 'dir', st, None))
                    walk(r)
                elif stat.S_ISREG(st.st_mode):
                    entries.append((r, 'file', st, None))
                elif stat.S_ISLNK(st.st_mode):
                    target = os.readlink(e.path)
                    if os.path.isabs(target) or escapes(r, target):
                        problems.append(f'{r}: symlink to {target} points outside the app data')
                    else:
                        entries.append((r, 'link', st, target))
                elif stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                    skipped.append(f'{r} (socket or FIFO)')
                else:
                    problems.append(f'{r}: device or other special file')

    walk('')
    return entries, skipped, problems


def copy_file(s, d):
    """Copy one regular file; never follows a link at either end. Returns the
    SHA-256 of what was read."""
    digest = hashlib.sha256()
    fi = os.open(s, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fo = os.open(d, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fi, 'rb', closefd=False) as r, os.fdopen(fo, 'wb', closefd=False) as w:
                while chunk := r.read(1 << 20):
                    digest.update(chunk)
                    w.write(chunk)
                w.flush()
                os.fsync(fo)
        finally:
            os.close(fo)
    finally:
        os.close(fi)
    return digest.hexdigest()


def sha256_of(path):
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def copy_tree(src, staging, entries):
    """Copy the entries; returns each file's SHA-256 as read from the source."""
    digests = {}
    for rel, kind, st, target in entries:
        d = os.path.join(staging, rel)
        if kind == 'dir':
            os.mkdir(d, 0o700)
        elif kind == 'link':
            os.symlink(target, d)
        else:
            digests[rel] = copy_file(os.path.join(src, rel), d)
        os.chown(d, st.st_uid, st.st_gid, follow_symlinks=False)
        if kind == 'file':
            os.chmod(d, stat.S_IMODE(st.st_mode))
    # Directory modes and all times last, deepest first, so writing into a
    # directory does not change its time and read-only modes do not get in the way.
    for rel, kind, st, _ in reversed(entries):
        d = os.path.join(staging, rel)
        if kind == 'dir':
            os.chmod(d, stat.S_IMODE(st.st_mode))
        os.utime(d, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
    return digests


def check_database(staging):
    """SQLite's quick_check on a throwaway copy of app.db and its WAL, so
    the WAL is applied as atvloadly would apply it while the staged files stay
    exactly as copied. Skipped, with a note, if Python has no sqlite3."""
    db = os.path.join(staging, 'app.db')
    if not os.path.lexists(db) or os.path.getsize(db) == 0:
        return
    with open(db, 'rb') as f:
        if f.read(16) != SQLITE_HEADER:
            raise Refused('app.db in the source is not an SQLite database')
    try:
        import sqlite3
    except ImportError:
        print('Not checked:    app.db integrity (this Python has no sqlite3 module)')
        return
    with tempfile.TemporaryDirectory(prefix='atvloadly-dbcheck-') as tmp:
        for name in ('app.db', 'app.db-wal'):  # SQLite rebuilds -shm itself
            if os.path.lexists(os.path.join(staging, name)):
                copy_file(os.path.join(staging, name), os.path.join(tmp, name))
        try:
            con = sqlite3.connect(os.path.join(tmp, 'app.db'))
            try:
                result = [row[0] for row in con.execute('PRAGMA quick_check')]
            finally:
                con.close()
        except sqlite3.DatabaseError as err:
            raise Refused(f'app.db failed its integrity check: {err}')
    if result != ['ok']:
        raise Refused(f'app.db failed its integrity check: {"; ".join(map(str, result[:5]))}')
    print('Checked:        app.db passes SQLite quick_check')


def verify(staging, entries, digests):
    for rel, kind, st, target in entries:
        d = os.path.join(staging, rel)
        got = os.lstat(d)
        if kind == 'file' and (not stat.S_ISREG(got.st_mode) or got.st_size != st.st_size
                               or sha256_of(d) != digests.get(rel)):
            raise Refused(f'copy check failed for {rel}')
        if kind == 'link' and os.readlink(d) != target:
            raise Refused(f'copy check failed for {rel}')
    check_database(staging)


def archive(src, src_slug, out, stamp):
    """Archive the source, readable by root only."""
    os.makedirs(out, mode=0o700, exist_ok=True)
    if not stat.S_ISDIR(os.lstat(out).st_mode):
        raise Refused(f'{out} is not a plain directory')
    os.chmod(out, 0o700)
    path = os.path.join(out, f'{src_slug}-{stamp}.tar.gz')
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise Refused(f'an archive for the time {stamp} already exists; wait a second and run again')
    skip = {f'{src_slug}/{r}' for r in REBUILT}

    def keep(info):
        return None if info.name in skip else info

    with os.fdopen(fd, 'wb') as raw, tarfile.open(fileobj=raw, mode='w:gz') as tar:
        tar.add(src, arcname=src_slug, filter=keep)
    return path


def lock(base):
    """Hold an exclusive lock on the app data folder for this run. The lock
    goes with the process, so a killed run never leaves it held."""
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Refused('another run of this script is working on the app data; wait for it to finish')
    return fd


def rollback(dst, stamp, show):
    old, moved = f'{dst}.pre-migration-{stamp}', f'{dst}.migrated-{stamp}'
    base, slug = os.path.dirname(dst), os.path.basename(dst)
    if not os.path.lexists(dst):
        # A run stopped between the two renames of its swap (or of a
        # rollback): the target folder is gone, so there is nothing to set
        # aside. Put that run's pre-migration folder back as it is.
        if not os.path.lexists(old):
            others = sorted(n for n in os.listdir(base) if n.startswith(f'{slug}.pre-migration-'))
            hint = f'; found {", ".join(others)}: use its time' if others else ''
            raise Refused(f'{show(dst)} is missing and there is no {os.path.basename(old)}{hint}')
        real_dir(old, 'pre-migration folder of that run')
        os.rename(old, dst)
        print(f'Rolled back: {show(dst)} holds the data from before the migration again.')
        print('There was no target folder (the run stopped during its swap), so nothing to keep from it.')
        staging = f'{dst}.migrating-{stamp}'
        if os.path.lexists(staging):
            print(f'The unfinished copy {show(staging)} is removed by the next migration run; '
                  'the source and the archive are untouched.')
        if os.path.lexists(moved):
            print(f'The migrated data is kept in {show(moved)}.')
        return 0
    real_dir(dst, 'target data')
    real_dir(old, 'pre-migration folder of that run')
    if os.path.lexists(moved):
        raise Refused(f'{show(moved)} already exists')
    os.rename(dst, moved)
    try:
        os.rename(old, dst)
    except BaseException:
        os.rename(moved, dst)
        raise
    print(f'Rolled back: {show(dst)} holds the data from before the migration again.')
    print(f'The migrated data is kept in {show(moved)}.')
    return 0


def remove_old(dst, stamp, show):
    if not os.path.lexists(dst):
        raise Refused(f'{show(dst)} is missing, so the folders kept by that run may hold the only copy of '
                      f'its data. Put it back with --rollback {stamp} first.')
    real_dir(dst, 'target data')
    removed = 0
    for kept in (f'{dst}.pre-migration-{stamp}', f'{dst}.migrated-{stamp}'):
        if os.path.lexists(kept):
            real_dir(kept, 'kept folder')
            shutil.rmtree(kept)
            print(f'Removed {show(kept)}')
            removed += 1
    if not removed:
        raise Refused(f'no folders kept by the run at {stamp}')
    return 0


def stdin_answer():
    """The script's answer to READY-TO-SWAP: one line on standard input.
    End of input (the script stopped) counts as no."""
    return sys.stdin.readline().strip()


def main(env=os.environ, answer=stdin_answer):
    os.umask(0o077)
    root = env.get('SV_ROOT', '/sv')
    src_slug, dst_slug = env['FROM'], env['TO']
    apply, stamp, action = env['APPLY'] == 'true', env['STAMP'], env.get('ACTION', 'migrate')
    base = next((b for b in (f'{root}/apps/data', f'{root}/addons/data') if os.path.isdir(b)), None)
    if base is None:
        raise Refused(f'Supervisor app data directory not found under {root}')
    real_dir(base, 'Supervisor app data directory')

    def show(path):
        """The path as it is on the host, for messages."""
        return '/mnt/data/supervisor' + path[len(root):] if path.startswith(root) else path

    src, dst = os.path.join(base, src_slug), os.path.join(base, dst_slug)
    # Held until this process ends: from the first check to the end of the
    # swap, so no other run can touch these folders in between.
    held = lock(base)
    try:
        if action == 'rollback':
            return rollback(dst, stamp, show)
        if action == 'remove-old':
            return remove_old(dst, stamp, show)
        if action != 'migrate':
            raise Refused(f'unknown action {action!r}')
        staging = prepare(src, dst, src_slug, dst_slug, root, base, stamp, apply, show)
        if staging is None:
            return 0  # dry run
        print('READY-TO-SWAP', flush=True)
        reply = answer()
        if reply != 'SWAP':
            shutil.rmtree(staging, ignore_errors=True)
            print('Stopped before the swap: nothing in the target was changed, and the copy was removed.')
            return 1
        return swap(dst, stamp, show)
    finally:
        os.close(held)


def prepare(src, dst, src_slug, dst_slug, root, base, stamp, apply, show):
    """Check, and with --apply archive and copy into the staging folder.
    Returns the staging folder, or None after a dry run."""
    staging = f'{dst}.migrating-{stamp}'
    old = f'{dst}.pre-migration-{stamp}'
    out = os.path.join(root, 'share', 'atvloadly-migration')

    # Leftovers of an interrupted run are this script's own staging folders.
    # A run that is still going holds the lock, which this one now has, so
    # any staging folder here belongs to a run that has stopped.
    for name in sorted(os.listdir(base)):
        if name.startswith(f'{dst_slug}.migrating-'):
            print(f'Removing the staging folder of an interrupted run: {name}')
            if apply:
                shutil.rmtree(os.path.join(base, name))
    if not os.path.lexists(dst) and any(n.startswith(f'{dst_slug}.pre-migration-') for n in os.listdir(base)):
        raise Refused(f'{show(dst)} is missing but a {dst_slug}.pre-migration-* folder exists: a previous '
                      'run stopped during the swap. Put it back with --rollback <its time>.')

    real_dir(src, 'source data')
    real_dir(dst, 'target data (install the repository app first; it does not need to be started)')
    if os.path.lexists(old) or os.path.lexists(f'{dst}.migrated-{stamp}'):
        raise Refused(f'folders kept by a run at the time {stamp} already exist; wait a second and run again')
    if not os.listdir(src):
        raise Refused(f'source data is empty: {src}')

    entries, skipped, problems = scan(src)
    files = [e for e in entries if e[1] == 'file']
    size = sum(e[2].st_size for e in files)
    print(f'Copy from:      {show(src)} ({len(files)} files, {size / 1e6:.1f} MB)')
    print(f'Replace:        {show(dst)} (its options.json is kept; the old folder stays as {os.path.basename(old)})')
    print(f'Archive:        /share/atvloadly-migration/{src_slug}-{stamp}.tar.gz (root only)')
    for s in skipped:
        print(f'Not copied:     {s}')
    if problems:
        raise Refused('the source holds entries that cannot be copied safely:\n  ' + '\n  '.join(problems))
    # The copy goes next to the target and the archive into /share; often the
    # same filesystem. The archive is compressed, but allow for its full size.
    share = os.path.join(root, 'share')
    need = {}
    for where in (base, share):
        dev = os.stat(where).st_dev
        need[dev] = (where, need.get(dev, (where, 0))[1] + size * 1.1)
    for where, needed in need.values():
        free = shutil.disk_usage(where).free
        if free < needed:
            raise Refused(f'not enough free space in {show(where)}: the archive and copy need up to '
                          f'{needed / 1e6:.1f} MB, {free / 1e6:.1f} MB free')
    if not apply:
        print('Dry run: nothing changed. Re-run with --apply to archive, copy and swap.')
        return None

    print(f'Archived:       {show(archive(src, src_slug, out, stamp)).replace("/mnt/data/supervisor/share", "/share")}')
    os.mkdir(staging, 0o700)
    try:
        digests = copy_tree(src, staging, entries)
        verify(staging, entries, digests)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        print('Stopped before changing the target: nothing was changed.', file=sys.stderr)
        raise
    print(f'Copied:         {show(staging)} ({len(files)} files, every one checked against the source)')
    return staging


def swap(dst, stamp, show):
    """Swap the checked copy of this run in, keeping the target's options.json
    and the old target folder for rollback. Called with the lock held."""
    staging, old = f'{dst}.migrating-{stamp}', f'{dst}.pre-migration-{stamp}'
    real_dir(staging, 'checked copy of that run')
    dst_st = real_dir(dst, 'target data')
    if os.path.lexists(old):
        raise Refused(f'{show(old)} already exists')
    try:
        options = os.path.join(dst, 'options.json')
        if os.path.lexists(options):
            st = os.lstat(options)
            if not stat.S_ISREG(st.st_mode):
                raise Refused(f'{options} is not a regular file')
            copy_file(options, os.path.join(staging, 'options.json'))
            os.chown(os.path.join(staging, 'options.json'), st.st_uid, st.st_gid)
            os.chmod(os.path.join(staging, 'options.json'), stat.S_IMODE(st.st_mode))
        os.chown(staging, dst_st.st_uid, dst_st.st_gid)
        os.chmod(staging, stat.S_IMODE(dst_st.st_mode))
        os.rename(dst, old)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        print('Stopped before changing the target: nothing was changed.', file=sys.stderr)
        raise
    try:
        os.rename(staging, dst)
    except BaseException:
        os.rename(old, dst)
        shutil.rmtree(staging, ignore_errors=True)
        print('Swap failed: the target was put back unchanged.', file=sys.stderr)
        raise
    dst_slug = os.path.basename(dst)
    script = 'migrate-local-to-repo.sh'
    print(f'Done (migration time {stamp}). The old target data is kept in {show(old)}.')
    print('Start the repository app and check your devices and apps before removing the local app.')
    print(f'To roll back, stop the app and run: {script} --to {dst_slug} --rollback {stamp}')
    print(f'Once you are happy: {script} --to {dst_slug} --remove-old {stamp}')
    print('Delete the archive in /share/atvloadly-migration/ once you no longer need it.')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Refused as err:
        sys.exit(f'Refused: {err}')
IN_HELPER
)"

helper() {  # helper: runs the helper with this run's settings
  docker run --rm -i \
    -v /mnt/data/supervisor:/sv \
    -e FROM="$FROM" -e TO="$TO" -e APPLY="$APPLY" -e ACTION="$ACTION" -e STAMP="$STAMP" \
    --entrypoint python3 "$HELPER" -I -c "$HELPER_CODE"
}

if [[ "$ACTION" != migrate || "$APPLY" != true ]]; then
  helper < /dev/null
  exit
fi

# --apply: the helper archives and copies, prints READY-TO-SWAP and waits,
# still holding its lock. The copy can take a while, so check here that
# neither app was started meanwhile, then answer SWAP or ABORT. If this
# script stops before answering, the helper reads end of input, aborts and
# removes its copy, and nothing in the target changes.
PIPES="$(mktemp -d)"
trap 'rm -rf "$PIPES"' EXIT
mkfifo "$PIPES/answer" "$PIPES/output"
helper < "$PIPES/answer" > "$PIPES/output" 2>&1 &
helper_pid=$!
exec 7> "$PIPES/answer" 8< "$PIPES/output"
asked=false
while IFS= read -r line <&8; do
  if [[ "$line" == READY-TO-SWAP ]]; then
    asked=true
    break
  fi
  printf '%s\n' "$line"
done
if [[ "$asked" == true ]]; then
  if apps_stopped; then
    printf 'SWAP\n' >&7
  else
    printf 'ABORT\n' >&7
    echo "Could not confirm both apps are still stopped (see above). Nothing in the target was changed. Run the migration again once both apps are stopped." >&2
  fi
fi
exec 7>&-
cat <&8
exec 8<&-
wait "$helper_pid"
