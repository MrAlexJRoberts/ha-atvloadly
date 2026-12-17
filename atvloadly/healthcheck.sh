#!/usr/bin/env bash
# Quiet, read-only periodic service liveness check.
# Deliberately no HTTP request: atvloadly logs every request, and a deliberate
# forbidden Nginx request emits an ERROR on each Docker/watchdog cycle. The
# start script makes the HTTP check itself, every few minutes, and records
# the result; this check reads that record unless --sockets-only is given
# (the start script's own 15-second checks, which count HTTP failures
# separately).
# On failure it prints which component failed, on stderr, and exits 1.
set -euo pipefail
problem() { printf '%s\n' "$*" >&2; exit 1; }
SOCKETS_ONLY=false
[[ "${1:-}" != --sockets-only ]] || SOCKETS_ONLY=true
# Use the values run-haos.sh actually applied at startup, not options.json,
# which can be changed in the UI before the app is restarted.
PORT="$(cat /run/atvloadly-backend-port 2>/dev/null)" || problem 'runtime state missing (/run/atvloadly-backend-port)'
INGRESS_HOST="$(cat /run/atvloadly-ingress-host 2>/dev/null)" || problem 'runtime state missing (/run/atvloadly-ingress-host)'
[[ "$PORT" =~ ^[0-9]+$ ]] || problem "invalid backend port in runtime state: $PORT"
(( PORT >= 1024 && PORT <= 65535 && PORT != 18099 )) || problem "invalid backend port in runtime state: $PORT"
[[ "$INGRESS_HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || problem "invalid Ingress address in runtime state: $INGRESS_HOST"
[[ -f /run/atvloadly-secure-config.yaml ]] || problem 'runtime config missing (/run/atvloadly-secure-config.yaml)'
if [[ "$SOCKETS_ONLY" == false ]] && state="$(cat /run/atvloadly-http-health 2>/dev/null)" && [[ "$state" == failing* ]]; then
  problem "atvloadly HTTP check $state"
fi
python3 - "$PORT" "$INGRESS_HOST" <<'PY_SOCKETS'
import socket
import sys

backend_port = int(sys.argv[1])
ingress_host = sys.argv[2]
failed = []

# D-Bus and Avahi need functioning sockets, not just directory entries.
for name, path in (('D-Bus', '/run/dbus/system_bus_socket'), ('Avahi', '/run/avahi-daemon/socket')):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(2)
            conn.connect(path)
    except OSError as err:
        failed.append(f'{name} socket {path}: {err.strerror or err}')

# Confirm the backend HTTP listener and Ingress Nginx listener are accepting
# connections. Do not send a request: routine probes must not pollute logs.
for name, host, port in (('atvloadly backend', '127.0.0.1', backend_port),
                         ('Ingress proxy', ingress_host, 18099)):
    try:
        with socket.create_connection((host, port), timeout=2):
            pass
    except OSError as err:
        failed.append(f'{name} {host}:{port}: {err.strerror or err}')

if failed:
    print('; '.join(failed), file=sys.stderr)
    sys.exit(1)
PY_SOCKETS
