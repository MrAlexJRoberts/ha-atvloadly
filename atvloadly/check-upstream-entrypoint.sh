#!/bin/sh
# Check that the upstream image's /entrypoint.sh still has the contract the
# wrapper relies on, and fail the image build if it does not.
#
# Usage: check-upstream-entrypoint.sh <upstream entrypoint>
#
# The wrapper runs upstream's entrypoint unchanged, so upstream's own setup
# (pairing records, usbmuxd, signing libraries, developer disk images) keeps
# working as upstream ships it. It starts it with CONFIG_FILE pointing at the
# runtime config that run-haos.sh writes (listen_addr unix:<private socket>)
# and LISTEN_ADDR set to the same socket. That only holds if the entrypoint:
#   - has exactly one server line, and it is exec'd, so the server is the
#     process the wrapper supervises;
#   - takes the config from -c "${CONFIG_FILE:-/data/config.yaml}"
#     (atvloadly v0.9.3 and later);
#   - passes no listen address, debug or verbose flag of its own (debug
#     output can include the configuration);
#   - does not set or unset CONFIG_FILE, LISTEN_ADDR, MCP_ENABLED or
#     MCP_TOKEN anywhere, which could swap in another config or listener.
# Anything else fails the build. run-haos.sh checks the running server's
# command line and listeners again at startup.
set -eu

src=${1:?usage: check-upstream-entrypoint.sh <upstream entrypoint>}
# The ${CONFIG_FILE:-...} below is upstream's text, matched literally.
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

# Every mention of these variables other than the one in the server line.
# Whole-line comments are skipped; anything else, even a trailing comment,
# fails the build, which is the safe way to be wrong.
others=$(grep -Fv -- "$config_arg" "$src" | grep -Ev '^[[:space:]]*#' | grep -En 'CONFIG_FILE|LISTEN_ADDR|MCP_ENABLED|MCP_TOKEN' || true)
[ -z "$others" ] || fail "sets or reads CONFIG_FILE, LISTEN_ADDR, MCP_ENABLED or MCP_TOKEN outside the server line: $others"
[ "$(printf '%s\n' "$line" | grep -Eo 'CONFIG_FILE|LISTEN_ADDR|MCP_ENABLED|MCP_TOKEN' | wc -l)" -eq 1 ] \
    || fail "the server line uses CONFIG_FILE, LISTEN_ADDR, MCP_ENABLED or MCP_TOKEN other than in $config_arg"
