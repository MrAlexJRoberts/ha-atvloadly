#!/usr/bin/env bash
# SC2015: pass/fail always succeed, so "test && pass || fail" is a safe if/else.
# SC2329: cleanup runs from the EXIT trap.
# shellcheck disable=SC2015,SC2329
# Integration test: run the built app image the way Home Assistant does, as
# far as Docker allows without a Supervisor, and check it from the outside.
#
# Usage: tests/integration/run-integration.sh <image>
#
# Needs Docker. Creates a network laid out like Home Assistant's hassio
# network (172.30.32.0/23), starts the app at 172.30.32.10 with an
# options.json, and runs checks from a client container at the Supervisor's
# address 172.30.32.2 (and one at 172.30.32.3, which must be refused). The
# client is the app image itself, so nothing else is pulled.
set -euo pipefail

IMAGE="${1:?usage: run-integration.sh <image>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NET="atv-it-$$"
APP="atv-it-app-$$"
APP_IP=172.30.32.10
INGRESS_PATH=/api/hassio_ingress/CItoken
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
  docker rm -f "$APP" >/dev/null 2>&1 || true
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
  "mcp_enabled": false
}
JSON

log "Start $IMAGE"
docker run -d --name "$APP" --network "$NET" --ip "$APP_IP" -v "$DATA:/data" "$IMAGE" >/dev/null

ready=false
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

log "Startup decisions"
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
start=$(date +%s)
docker stop -t 30 "$APP" >/dev/null
elapsed=$(( $(date +%s) - start ))
code="$(docker inspect --format '{{.State.ExitCode}}' "$APP")"
if (( elapsed < 20 )); then pass "docker stop finished in ${elapsed}s"; else fail "docker stop took ${elapsed}s"; fi
app_log_has 'Shutdown completed after Supervisor stop request' \
  && pass "clean shutdown logged (exit code $code)" || fail "no clean shutdown message (exit code $code)"

if [[ "$FAILED" == 0 ]]; then
  log "All integration checks passed"
else
  log "Integration checks failed"
fi
exit "$FAILED"
