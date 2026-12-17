#!/usr/bin/env bash
# SC2015: pass/fail always succeed, so "test && pass || fail" is a safe if/else.
# SC2329: cleanup runs from the EXIT trap.
# shellcheck disable=SC2015,SC2329
# Integration test: run the built app image the way Home Assistant does, as
# far as Docker allows without a Supervisor, and check it from the outside.
#
# Usage: tests/integration/run-integration.sh <image>
#
# Needs Docker 28 or later. Creates a network laid out like Home Assistant's
# hassio network (172.30.32.0/23) and starts the app at 172.30.32.10 on an
# interface named hassio, the way the app finds the bridge on a real host, with
# an options.json. Checks run from a client container at the Supervisor's
# address 172.30.32.2 (and one at 172.30.32.3, which must be refused). The
# client is the app image itself, so nothing else is pulled.
#
# Before that, a start without a hassio interface must fail. A second start on
# the same data turns MCP on with a token and checks that it needs the token
# and stays off the Ingress path.
set -euo pipefail

IMAGE="${1:?usage: run-integration.sh <image>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NET="atv-it-$$"
APP="atv-it-app-$$"
APP_IP=172.30.32.10
INGRESS_PATH=/api/hassio_ingress/CItoken
MCP_TOKEN=ci-token-0123456789abcdef
DATA="$(mktemp -d)"
FAILED=0

log() { printf '\n== %s\n' "$*"; }
# Capture the log before searching it: with pipefail, "docker logs | grep -q"
# can fail on SIGPIPE even when the pattern matched.
app_log_has() { local text; text="$(docker logs "$APP" 2>&1)"; grep -q -- "$1" <<<"$text"; }
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILED=1; }

cleanup() {
  if [[ "$FAILED" != 0 ]]; then
    log "App log (last 200 lines)"
    docker logs --tail 200 "$APP" 2>&1 || true
  fi
  docker rm -f "$APP" "$APP-nobridge" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  # The app runs as root and locks down /data, so hand it back before removing.
  docker run --rm -v "$DATA:/data" --entrypoint chown "$IMAGE" -R "$(id -u):$(id -g)" /data >/dev/null 2>&1 || true
  rm -rf "$DATA" 2>/dev/null || true
}
trap cleanup EXIT

client() {  # client <ip> <python args...>
  local ip="$1"; shift
  docker run --rm --network "$NET" --ip "$ip" \
    -v "$HERE:/checks:ro" --entrypoint python3 "$IMAGE" -I "$@"
}

log "Network and options"
docker network create --subnet 172.30.32.0/23 --gateway 172.30.32.1 "$NET" >/dev/null
cat > "$DATA/options.json" <<'JSON'
{
  "network_interface": "auto",
  "service_port": 5533,
  "avahi_ipv4": true,
  "avahi_ipv6": false,
  "avahi_publish_addresses": false,
  "avahi_debug": false,
  "suppress_avahi_invalid_interface_logs": true,
  "avahi_startup_wait_seconds": 15,
  "mcp_enabled": false,
  "mcp_token": ""
}
JSON

# Like the Supervisor, start a new container each time, on the same data. The
# app's interface is named hassio, as the bridge is on a Home Assistant host.
start_app() {
  docker run -d --name "$APP" -v "$DATA:/data" \
    --network "name=$NET,ip=$APP_IP,driver-opt=com.docker.network.endpoint.ifname=hassio" "$IMAGE" >/dev/null
  local ready=false running
  for _ in $(seq 1 120); do
    running="$(docker ps --format '{{.Names}}')"
    if ! grep -qx -- "$APP" <<<"$running"; then
      fail "app container exited during startup"
      exit 1
    fi
    if app_log_has 'READY: upstream API, protected proxy and discovery sockets healthy'; then
      ready=true
      break
    fi
    sleep 2
  done
  if [[ "$ready" == true ]]; then pass "app reached READY"; else fail "app did not reach READY within 240 s"; exit 1; fi
}

stop_app() {
  local start elapsed code
  start=$(date +%s)
  docker stop -t 30 "$APP" >/dev/null
  elapsed=$(( $(date +%s) - start ))
  code="$(docker inspect --format '{{.State.ExitCode}}' "$APP")"
  if (( elapsed < 20 )); then pass "docker stop finished in ${elapsed}s"; else fail "docker stop took ${elapsed}s"; fi
  app_log_has 'Shutdown completed after Supervisor stop request' \
    && pass "clean shutdown logged (exit code $code)" || fail "no clean shutdown message (exit code $code)"
}

# Result of an MCP initialize request to the backend, from inside the app (the
# backend only listens on the app's loopback): "initialized", an HTTP status,
# or why a 200 response was not a valid initialize result. See mcp_check.py.
mcp_probe() {  # mcp_probe [token]
  docker exec -i -e TOKEN="${1:-}" "$APP" python3 -I - < "$HERE/mcp_check.py"
}

log "Fail closed without the hassio bridge"
# An ordinary interface (eth0) only: the app must refuse to start rather than
# listen on every interface.
docker run -d --name "$APP-nobridge" --network "$NET" --ip 172.30.32.11 -v "$DATA:/data" "$IMAGE" >/dev/null
for _ in $(seq 1 60); do
  [[ "$(docker inspect --format '{{.State.Running}}' "$APP-nobridge")" == false ]] && break
  sleep 1
done
nobridge_log="$(docker logs "$APP-nobridge" 2>&1)"
nobridge_code="$(docker inspect --format '{{.State.Running}} {{.State.ExitCode}}' "$APP-nobridge")"
docker rm -f "$APP-nobridge" >/dev/null
if [[ "$nobridge_code" == "false "[1-9]* ]] && grep -q 'No IPv4 address on the hassio bridge' <<<"$nobridge_log" \
   && ! grep -q 'Starting Ingress proxy' <<<"$nobridge_log"; then
  pass "without a hassio bridge the app refuses to start (running/exit: $nobridge_code)"
else
  fail "without a hassio bridge (running/exit: $nobridge_code)"
  printf '%s\n' "$nobridge_log" | tail -20
fi

log "Start $IMAGE"
start_app

log "Startup decisions"
app_log_has "Starting Ingress proxy on $APP_IP:18099 " \
  && pass "Ingress proxy bound to the hassio address $APP_IP" || fail "Ingress proxy not bound to the hassio address"
docker exec "$APP" python3 -I -c '
import socket, sys
try:
    socket.create_connection(("127.0.0.1", 18099), timeout=3).close()
except OSError:
    sys.exit(0)
sys.exit(1)
' && pass "Ingress proxy is not listening on other addresses (loopback refused)" || fail "Ingress proxy also listens on loopback"
app_log_has 'network_interface auto: using default-route interface' \
  && pass "network_interface auto resolved an interface" || fail "network_interface auto did not resolve"
docker exec "$APP" python3 -I -c '
import yaml, sys
cfg = yaml.safe_load(open("/run/atvloadly-secure-config.yaml"))
assert cfg["server"]["listen_addr"] == "127.0.0.1", cfg["server"]
assert cfg["mcp"]["enabled"] is False, cfg.get("mcp")
' && pass "runtime config forces loopback and mcp.enabled false" || fail "runtime config"
docker exec "$APP" sh -c 'grep -q "^exec /usr/bin/atvloadly server .* -c /run/atvloadly-secure-config.yaml" /entrypoint-haos-secure.sh' \
  && pass "patched entrypoint execs the server with the runtime config" || fail "patched entrypoint"
health="$(docker exec "$APP" python3 -I /usr/local/share/atvloadly/http-health.py 5533 2>&1)" && rc=0 || rc=$?
[[ "$rc" == 0 && "$health" == healthy ]] && pass "HTTP check: upstream /healthcheck answers healthy" \
  || fail "HTTP check: exit $rc, $health (has upstream's /healthcheck changed?)"
status="$(mcp_probe)" || status=error
[[ "$status" == 404 ]] && pass "MCP off: backend returns 404 for /mcp" || fail "MCP off: backend returned $status for /mcp"
! app_log_has 'MCP endpoint enabled' && pass "MCP off: upstream did not start the MCP endpoint" || fail "MCP off: upstream started the MCP endpoint"

log "Ingress proxy, as the Supervisor (172.30.32.2)"
if client 172.30.32.2 /checks/ingress_check.py --base "http://$APP_IP:18099" --ingress-path "$INGRESS_PATH"; then
  pass "Ingress checks"
else
  fail "Ingress checks"
fi

log "Access control"
if client 172.30.32.3 /checks/ingress_check.py --base "http://$APP_IP:18099" --expect-denied; then
  pass "non-Supervisor address refused"
else
  fail "non-Supervisor address was not refused"
fi
if client 172.30.32.2 -c "
import socket, sys
try:
    socket.create_connection(('$APP_IP', 5533), timeout=5).close()
except OSError:
    sys.exit(0)
sys.exit(1)
"; then
  pass "backend port 5533 is not reachable from the network"
else
  fail "backend port 5533 is reachable from the network"
fi

log "Health"
health=""
for _ in $(seq 1 30); do
  health="$(docker inspect --format '{{.State.Health.Status}}' "$APP")"
  [[ "$health" == healthy ]] && break
  sleep 5
done
[[ "$health" == healthy ]] && pass "Docker health check: healthy" || fail "Docker health check: $health"

log "Shutdown"
stop_app

log "MCP with a token (second start, on the same data)"
docker rm -f "$APP" >/dev/null
docker run --rm -v "$DATA:/data" --entrypoint python3 "$IMAGE" -I -c '
import json, sys
path = "/data/options.json"
with open(path) as f:
    options = json.load(f)
options.update(mcp_enabled=True, mcp_token=sys.argv[1])
with open(path, "w") as f:
    json.dump(options, f, indent=2)
' "$MCP_TOKEN"
start_app
docker exec -e TOKEN="$MCP_TOKEN" "$APP" python3 -I -c '
import os, yaml
cfg = yaml.safe_load(open("/run/atvloadly-secure-config.yaml"))
assert cfg["server"]["listen_addr"] == "127.0.0.1", cfg["server"]
assert cfg["mcp"]["enabled"] is True and cfg["mcp"]["token"] == os.environ["TOKEN"], "mcp settings"
' && pass "runtime config enables MCP with the token, still on loopback" || fail "runtime config with MCP token"
app_log_has 'MCP endpoint enabled' && pass "upstream started the MCP endpoint" || fail "upstream did not start the MCP endpoint"
! app_log_has "$MCP_TOKEN" && pass "token does not appear in the log" || fail "token appears in the log"
# No process's command line or environment carries the token (this check's own
# process reads it from stdin and is skipped).
docker exec -i "$APP" python3 -I -c '
import os, sys
token = sys.stdin.read().strip().encode()
for pid in filter(str.isdigit, os.listdir("/proc")):
    if int(pid) == os.getpid():
        continue
    for name in ("cmdline", "environ"):
        try:
            with open(f"/proc/{pid}/{name}", "rb") as f:
                assert token not in f.read(), f"token in /proc/{pid}/{name}"
        except OSError:
            pass
' <<<"$MCP_TOKEN" && pass "token is not in any process command line or environment" || fail "token found in a process command line or environment"
status="$(mcp_probe)" || status=error
[[ "$status" == 401 ]] && pass "MCP without a token: 401" || fail "MCP without a token: $status"
status="$(mcp_probe wrong-token-0123456789)" || status=error
[[ "$status" == 401 ]] && pass "MCP with a wrong token: 401" || fail "MCP with a wrong token: $status"
status="$(mcp_probe "$MCP_TOKEN")" || status=error
[[ "$status" == initialized ]] && pass "MCP with the token: initialize returns atvloadly's server info" || fail "MCP with the token: $status"
if client 172.30.32.2 /checks/ingress_check.py --base "http://$APP_IP:18099" --ingress-path "$INGRESS_PATH"; then
  pass "Ingress checks with MCP on (/mcp still blocked)"
else
  fail "Ingress checks with MCP on"
fi

log "A service that dies stops the app"
start=$(date +%s)
docker exec "$APP" sh -c 'kill "$(cat /run/avahi-daemon/pid)"'
for _ in $(seq 1 40); do
  [[ "$(docker inspect --format '{{.State.Running}}' "$APP")" == false ]] && break
  sleep 1
done
elapsed=$(( $(date +%s) - start ))
code="$(docker inspect --format '{{.State.Running}} {{.State.ExitCode}}' "$APP")"
if [[ "$code" == "false "[1-9]* ]] && app_log_has 'ERROR: Avahi exited unexpectedly'; then
  pass "killing Avahi stopped the app within ${elapsed}s and named it (running/exit: $code)"
else
  fail "after killing Avahi (running/exit: $code, ${elapsed}s)"
fi

if [[ "$FAILED" == 0 ]]; then
  log "All integration checks passed"
else
  log "Integration checks failed"
fi
exit "$FAILED"
