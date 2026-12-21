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
# Accepted upstream forms: the server line with or without exec, reading
# either -c /data/config.yaml or, from atvloadly v0.9.3,
# -c "${CONFIG_FILE:-/data/config.yaml}". The CONFIG_FILE form is rewritten to
# the fixed runtime path too, so no environment variable can pick the config.
# Anything else fails the image build, because a changed config path could
# bypass the loopback restriction.
set -eu

src=$1
dst=$2
server_line='^(exec )?/usr/bin/atvloadly server .* -c (/data/config\.yaml|"\$\{CONFIG_FILE:-/data/config\.yaml\}")'

fail() {
    echo "patch-upstream-entrypoint: $*" >&2
    exit 1
}

[ -f "$src" ] || fail "upstream entrypoint not found: $src"
[ "$(grep -Ec "$server_line" "$src")" -eq 1 ] \
    || fail "expected exactly one '/usr/bin/atvloadly server ... -c /data/config.yaml' or '-c \"\${CONFIG_FILE:-/data/config.yaml}\"' line in $src"

# The ${CONFIG_FILE:-...} below is upstream's text, matched literally.
# shellcheck disable=SC2016
sed -e 's# -c "\${CONFIG_FILE:-/data/config\.yaml}"# -c /run/atvloadly-secure-config.yaml#' \
    -e 's# -c /data/config\.yaml# -c /run/atvloadly-secure-config.yaml#g' \
    -e 's#^/usr/bin/atvloadly server #exec /usr/bin/atvloadly server #' \
    "$src" > "$dst"
chmod 0755 "$dst"

grep -Eq '^exec /usr/bin/atvloadly server .* -c /run/atvloadly-secure-config\.yaml' "$dst" \
    || fail "server line was not rewritten to exec with the runtime config"
! grep -Fq ' -c /data/config.yaml' "$dst" \
    || fail "a reference to -c /data/config.yaml remains"
! grep -E '^exec /usr/bin/atvloadly server ' "$dst" | grep -Fq 'CONFIG_FILE' \
    || fail "the server line still reads CONFIG_FILE"
! grep -E '^exec /usr/bin/atvloadly server ' "$dst" | grep -Eq -- '--listen-addr|LISTEN_ADDR' \
    || fail "the server line sets its own listen address, which would override the loopback config"
sh -n "$dst" || fail "rewritten entrypoint has a syntax error"
