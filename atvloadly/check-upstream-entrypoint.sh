#!/bin/sh
# Usage: check-upstream-entrypoint.sh <upstream entrypoint>
#
# Fails the build if upstream's container no longer starts the way run-haos.sh
# relies on.
set -eu

src=${1:?usage: check-upstream-entrypoint.sh <upstream entrypoint>}
# shellcheck disable=SC2016
config_arg='-c "${CONFIG_FILE:-/data/config.yaml}"'

fail() {
    echo "check-upstream-entrypoint: $src: $*" >&2
    exit 1
}

[ -f "$src" ] || fail "not found"
sh -n "$src" || fail "syntax error"

servers=$(grep -Ec '^[[:space:]]*(exec[[:space:]]+)?/usr/bin/atvloadly[[:space:]]+server([[:space:]]|$)' "$src" || true)
[ "$servers" -eq 1 ] || fail "expected exactly one '/usr/bin/atvloadly server' line, found $servers"
line=$(grep -E '^[[:space:]]*(exec[[:space:]]+)?/usr/bin/atvloadly[[:space:]]+server([[:space:]]|$)' "$src")

printf '%s\n' "$line" | grep -Eq '^exec /usr/bin/atvloadly server ' \
    || fail "the server is not started with exec"
printf '%s\n' "$line" | grep -Fq -- " $config_arg" \
    || fail "the server line does not take its config from $config_arg"
[ "$(printf '%s\n' "$line" | grep -Fo -- ' -c ' | wc -l)" -eq 1 ] \
    || fail "the server line passes more than one config"
! printf '%s\n' "$line" | grep -Eq -- '--listen-addr|--config|--debug|--verbose|(^| )-vvv?( |$)|--zeroconf' \
    || fail "the server line passes its own listen address, config, debug or verbose flag"

# A trailing comment counts as a use, which is the safe way to be wrong.
others=$(grep -Fv -- "$config_arg" "$src" | grep -Ev '^[[:space:]]*#' | grep -En 'CONFIG_FILE|LISTEN_ADDR|MCP_ENABLED|MCP_TOKEN' || true)
[ -z "$others" ] || fail "sets or reads CONFIG_FILE, LISTEN_ADDR, MCP_ENABLED or MCP_TOKEN outside the server line: $others"
[ "$(printf '%s\n' "$line" | grep -Eo 'CONFIG_FILE|LISTEN_ADDR|MCP_ENABLED|MCP_TOKEN' | wc -l)" -eq 1 ] \
    || fail "the server line uses CONFIG_FILE, LISTEN_ADDR, MCP_ENABLED or MCP_TOKEN other than in $config_arg"
