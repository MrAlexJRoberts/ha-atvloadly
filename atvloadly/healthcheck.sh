#!/usr/bin/env bash
# Quiet, read-only periodic service liveness check.
# Startup and explicit security regression retain HTTP API/ACL verification.
# Deliberately no HTTP request: atvloadly logs every GET, and a deliberate
# forbidden Nginx request emits an ERROR on each Docker/watchdog cycle.
set -euo pipefail
# Use the values run-haos.sh actually applied at startup, not options.json,
# which can be changed in the UI before the app is restarted.
PORT="$(cat /run/atvloadly-backend-port 2>/dev/null)" || exit 1
INGRESS_HOST="$(cat /run/atvloadly-ingress-host 2>/dev/null)" || exit 1
[[ "$PORT" =~ ^[0-9]+$ ]] || exit 1
(( PORT >= 1024 && PORT <= 65535 && PORT != 18099 )) || exit 1
[[ "$INGRESS_HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || exit 1
[[ -f /run/atvloadly-secure-config.yaml ]] || exit 1
python3 - "$PORT" "$INGRESS_HOST" <<'PY_SOCKETS'
import socket
import sys

backend_port = int(sys.argv[1])
ingress_host = sys.argv[2]

# D-Bus and Avahi need functioning sockets, not just directory entries.
for path in ('/run/dbus/system_bus_socket', '/run/avahi-daemon/socket'):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        conn.connect(path)

# Confirm the backend HTTP listener and Ingress Nginx listener are accepting
# connections. Do not send a request: routine probes must not pollute logs.
for host, port in (('127.0.0.1', backend_port), (ingress_host, 18099)):
    with socket.create_connection((host, port), timeout=2):
        pass
PY_SOCKETS
