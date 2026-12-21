#!/usr/bin/env bash
# Quiet, read-only periodic service liveness check.
# Deliberately no HTTP request: a deliberate forbidden Nginx request emits an
# ERROR on each Docker/watchdog cycle. It connects to each listener without
# sending anything: D-Bus, Avahi, atvloadly's private Unix socket, the Ingress
# proxy and, when MCP is on, the MCP listener.
#
# The start script makes the HTTP check itself, every few minutes, counts its
# failures and stops the app after three in a row. This check does not count
# them again. Unless --sockets-only is given (the start script's own
# 15-second checks), it reads the record the start script keeps and fails
# only when that record is missing, malformed or overdue, which means the
# start script's supervision has stopped.
# On failure it prints which component failed, on stderr, and exits 1.
set -euo pipefail
problem() { printf '%s\n' "$*" >&2; exit 1; }
SOCKETS_ONLY=false
[[ "${1:-}" != --sockets-only ]] || SOCKETS_ONLY=true
BACKEND_SOCKET=/run/atvloadly-backend/atvloadly.sock
# Use the values run-haos.sh actually applied at startup, not options.json,
# which can be changed in the UI before the app is restarted.
INGRESS_HOST="$(cat /run/atvloadly-ingress-host 2>/dev/null)" || problem 'runtime state missing (/run/atvloadly-ingress-host)'
[[ "$INGRESS_HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || problem "invalid Ingress address in runtime state: $INGRESS_HOST"
MCP_PORT=''
if [[ -e /run/atvloadly-mcp-port ]]; then
  MCP_PORT="$(cat /run/atvloadly-mcp-port)"
  if ! [[ "$MCP_PORT" =~ ^[0-9]+$ ]] || (( MCP_PORT < 1024 || MCP_PORT > 65535 || MCP_PORT == 18099 )); then
    problem "invalid MCP port in runtime state: $MCP_PORT"
  fi
fi
[[ -f /run/atvloadly-secure-config.yaml ]] || problem 'runtime config missing (/run/atvloadly-secure-config.yaml)'
if [[ "$SOCKETS_ONLY" == false ]]; then
  record="$(cat /run/atvloadly-http-health 2>/dev/null)" || problem 'atvloadly HTTP check record missing (/run/atvloadly-http-health)'
  # <written, epoch s> <overdue after, epoch s> <state>: <detail>
  [[ "$record" =~ ^([0-9]+)\ ([0-9]+)\ (.*)$ ]] || problem "atvloadly HTTP check record malformed: $record"
  (( EPOCHSECONDS <= BASH_REMATCH[2] )) \
    || problem "atvloadly HTTP check record overdue by $(( EPOCHSECONDS - BASH_REMATCH[2] ))s (last: ${BASH_REMATCH[3]})"
fi
python3 -I - "$BACKEND_SOCKET" "$INGRESS_HOST" "$MCP_PORT" <<'PY_SOCKETS'
import socket
import sys
import time

backend_socket, ingress_host, mcp_port = sys.argv[1], sys.argv[2], sys.argv[3]
# One deadline for all of them, inside Docker's 8 s health check timeout
# (Dockerfile HEALTHCHECK --timeout=8s), leaving time for Python to start.
DEADLINE = time.monotonic() + 6.0
failed = []


def probe(name, family, address, shown):
    left = DEADLINE - time.monotonic()
    if left <= 0.05:
        failed.append(f'{name} {shown}: not checked, the 6 s limit was used up by the checks before it')
        return
    try:
        with socket.socket(family, socket.SOCK_STREAM) as conn:
            conn.settimeout(min(2.0, left))
            conn.connect(address)
    except OSError as err:
        failed.append(f'{name} {shown}: {err.strerror or err or "timed out"}')


# Unix sockets need a working listener, not just a directory entry. Connect
# without sending anything: routine probes must not pollute logs.
for name, path in (('D-Bus', '/run/dbus/system_bus_socket'), ('Avahi', '/run/avahi-daemon/socket'),
                   ('atvloadly backend', backend_socket)):
    probe(f'{name} socket', socket.AF_UNIX, path, path)
probe('Ingress proxy', socket.AF_INET, (ingress_host, 18099), f'{ingress_host}:18099')
if mcp_port:
    probe('MCP listener', socket.AF_INET, ('127.0.0.1', int(mcp_port)), f'127.0.0.1:{mcp_port}')

if failed:
    print('; '.join(failed), file=sys.stderr)
    sys.exit(1)
PY_SOCKETS
