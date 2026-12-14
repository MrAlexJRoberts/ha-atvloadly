#!/bin/sh
# Derive the wrapper's entrypoint from the upstream image's /entrypoint.sh.
#
# Usage: patch-upstream-entrypoint.sh <upstream entrypoint> <output>
#
# The upstream entrypoint prepares /data (pairing records, signing libraries,
# developer disk images) and starts usbmuxd before running the server. The
# wrapper keeps all of that and changes two things:
#   1. the server reads the restrictive runtime config written by run-haos.sh
#      (/run/atvloadly-secure-config.yaml, which forces a loopback listener)
#      instead of the persisted /data/config.yaml;
#   2. the server is exec'd, so it is the process the wrapper supervises.
# Both upstream forms are accepted: the server line with or without exec.
# Anything else fails the image build, because a changed config path could
# bypass the loopback restriction.
set -eu

src=$1
dst=$2
server_line='^(exec )?/usr/bin/atvloadly server .* -c /data/config\.yaml'

fail() {
    echo "patch-upstream-entrypoint: $*" >&2
    exit 1
}

[ -f "$src" ] || fail "upstream entrypoint not found: $src"
[ "$(grep -Ec "$server_line" "$src")" -eq 1 ] \
    || fail "expected exactly one '/usr/bin/atvloadly server ... -c /data/config.yaml' line in $src"

sed -e 's# -c /data/config\.yaml# -c /run/atvloadly-secure-config.yaml#g' \
    -e 's#^/usr/bin/atvloadly server #exec /usr/bin/atvloadly server #' \
    "$src" > "$dst"
chmod 0755 "$dst"

grep -Eq '^exec /usr/bin/atvloadly server .* -c /run/atvloadly-secure-config\.yaml' "$dst" \
    || fail "server line was not rewritten to exec with the runtime config"
! grep -Fq ' -c /data/config.yaml' "$dst" \
    || fail "a reference to -c /data/config.yaml remains"
sh -n "$dst" || fail "rewritten entrypoint has a syntax error"
