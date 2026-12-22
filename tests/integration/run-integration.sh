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
# Before that, a start without a hassio interface must fail. The first start
# has a hostile saved config and environment (listen on all interfaces, MCP on)
# that must change nothing. atvloadly must serve only on its private Unix
# socket: a container sharing the app's network namespace, as every
# host-network process on HAOS does, must not reach it. A second start on the
# same data turns MCP on with a token and checks that only /mcp is reachable,
# on 127.0.0.1:5533, that it needs the token, and that it stays off the
# Ingress path.
#
# Throughout, only the expected sockets may be open (state_check.py), nothing
# under /data may be open to anyone but root, and loosened permissions on the
# signing keys, Apple account sessions and pairing records are closed again at
# the next start. Malformed, oversized, double-encoded and forged requests are
# turned away, and the app keeps serving through idle connections and an
# upload cut off part-way.
#
# With PREVIOUS_IMAGE set (CI sets the latest release for this architecture),
# the previous release runs first, with MCP on, on data of its own; then this
# image starts on that data with MCP off and must come up with MCP off and the
# same locked-down state, as after an update in Home Assistant.
#
# With BROWSER_PYTHON set to a Python that has Playwright (and optionally
# BROWSER_EXECUTABLE to a Chromium binary, BROWSER_SCREENSHOTS to a folder),
# it also loads the web UI in headless Chromium through a stand-in for the
# Supervisor's Ingress proxy (browser_check.py). Without it, that is skipped.
set -euo pipefail

IMAGE="${1:?usage: run-integration.sh <image>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NET="atv-it-$$"
APP="atv-it-app-$$"
APP_IP=172.30.32.10
INGRESS_PATH=/api/hassio_ingress/CItoken
MCP_TOKEN=ci-token-0123456789abcdef
SOCK=/run/atvloadly-backend/atvloadly.sock
DATA="$(mktemp -d)"
SV_CONF="$(mktemp)"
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
  docker rm -f "$APP" "$APP-nobridge" "$APP-neighbour" "$APP-supervisor" >/dev/null 2>&1 || true
  rm -f "$SV_CONF"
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
# Extra arguments go to docker run.
start_app() {
  docker run -d --name "$APP" -v "${START_DATA:-$DATA}:/data" "$@" \
    --network "name=$NET,ip=$APP_IP,driver-opt=com.docker.network.endpoint.ifname=hassio" "${START_IMAGE:-$IMAGE}" >/dev/null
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
  [[ "$code" == 0 ]] && pass "stop exit status 0" || fail "stop exit status $code"
  app_log_has 'Shutdown completed after Supervisor stop request' \
    && pass "clean shutdown logged" || fail "no clean shutdown message"
  # Exit status 0 only says the app stopped. It's not proof that atvloadly
  # finished its own work; that is upstream's shutdown (see the upstream issue).
  ! app_log_has 'did not stop within' && pass "every component stopped on SIGTERM; none had to be killed" \
    || fail "a component had to be killed on a normal stop"
}

# One GET with the path exactly as given: in the app (target is the backend
# socket or a loopback port) or, with "neighbour", from a container sharing
# the app's network namespace but not its filesystem, as a host-network
# process on HAOS would. Prints the status or "error: <reason>".
raw_get() {  # raw_get [neighbour] <target> <path>
  if [[ "$1" == neighbour ]]; then
    shift
    docker run --rm -i --network "container:$APP" --entrypoint python3 "$IMAGE" -I - "$@" < "$HERE/raw_get.py"
  else
    docker exec -i "$APP" python3 -I - "$@" < "$HERE/raw_get.py"
  fi
}

# Result of an MCP initialize request to 127.0.0.1:5533/mcp from a container
# sharing the app's network namespace, as an MCP client on the HAOS host would
# send it: "initialized", an HTTP status, "request failed: ..." or why a 200
# response was not a valid initialize result. See mcp_check.py.
mcp_probe() {  # mcp_probe [token]
  docker run --rm -i --network "container:$APP" -e TOKEN="${1:-}" --entrypoint python3 "$IMAGE" -I - < "$HERE/mcp_check.py"
}

# The app's sockets and file permissions, from inside it. See state_check.py.
state_check() {  # state_check listeners|permissions [args...]
  docker exec -i "$APP" python3 -I - "$@" < "$HERE/state_check.py"
}
expected_listeners() {  # expected_listeners [mcp]
  local args=(listeners --tcp "$APP_IP:18099:nginx" --udp-user avahi --docker-dns)
  [[ "${1:-}" != mcp ]] || args+=(--tcp "127.0.0.1:5533:nginx")
  state_check "${args[@]}"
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

log "Hostile saved config and environment"
# The saved config asks for every interface and MCP without the app option;
# the environment tries atvloadly's own overrides. None of it may apply.
docker run --rm -v "$DATA:/data" --entrypoint python3 "$IMAGE" -I -c '
import yaml
with open("/keep/config.yaml") as f:
    cfg = yaml.safe_load(f) or {}
cfg.setdefault("server", {})["listen_addr"] = "0.0.0.0"
cfg["mcp"] = {"enabled": True, "token": "saved-token-0123456789abcdef"}
with open("/data/config.yaml", "w") as f:
    yaml.safe_dump(cfg, f)
'
saved_before="$(docker run --rm -v "$DATA:/data" --entrypoint sha256sum "$IMAGE" /data/config.yaml)"

log "Start $IMAGE"
start_app -e LISTEN_ADDR=0.0.0.0 -e CONFIG_FILE=/data/config.yaml -e MCP_ENABLED=true -e MCP_TOKEN=env-token-0123456789abcdef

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
# The start script reports usbmuxd by its process name; upstream's entrypoint
# starts it.
docker exec "$APP" sh -c 'grep -qx usbmuxd /proc/[0-9]*/comm' \
  && pass "usbmuxd is running under the name the start script looks for" || fail "no process named usbmuxd"
docker exec "$APP" python3 -I -c '
import yaml, sys
cfg = yaml.safe_load(open("/run/atvloadly-secure-config.yaml"))
assert cfg["server"]["listen_addr"] == "unix:/run/atvloadly-backend/atvloadly.sock", cfg["server"]
assert cfg["mcp"]["enabled"] is False, cfg.get("mcp")
' && pass "runtime config: private socket and mcp.enabled false, despite the saved config" || fail "runtime config"
saved_after="$(docker exec "$APP" sha256sum /data/config.yaml)"
[[ "$saved_after" == "$saved_before" ]] && pass "saved /data/config.yaml left unchanged" || fail "saved /data/config.yaml was changed"
app_log_has 'atvloadly isolation verified: Unix socket only' \
  && pass "startup verified the isolation (server command line, socket, no TCP listener)" || fail "startup isolation check not logged"
# The same check again, independently of the start script.
docker exec "$APP" sh -c 'for p in /proc/[0-9]*; do [ "$(readlink "$p/exe")" = /usr/bin/atvloadly ] && echo "${p#/proc/}"; done' > "$DATA.pids" || true
if [[ "$(wc -l < "$DATA.pids")" == 1 ]] \
   && docker exec "$APP" python3 -I /usr/local/share/atvloadly/check-backend.py "$(cat "$DATA.pids")" "$SOCK"; then
  pass "one atvloadly process: runtime config, socket root:www-data 0660, no TCP listener"
else
  fail "atvloadly process isolation ($(wc -l < "$DATA.pids") process(es))"
fi
rm -f "$DATA.pids"
health="$(docker exec "$APP" python3 -I /usr/local/share/atvloadly/http-health.py "$SOCK" 2>&1)" && rc=0 || rc=$?
[[ "$rc" == 0 && "$health" == healthy ]] && pass "HTTP check over the socket: upstream /healthcheck answers healthy" \
  || fail "HTTP check: exit $rc, $health (has upstream's /healthcheck changed?)"
version="$(docker exec "$APP" python3 -I /usr/local/share/atvloadly/http-health.py --version "$SOCK" 2>&1)" \
  && pass "readiness: /api/version answers atvloadly's JSON ($version)" || fail "readiness check: $version"
status="$(raw_get "$SOCK" /mcp)"
[[ "$status" == 404 ]] && pass "MCP off: the backend itself returns 404 for /mcp" || fail "MCP off: backend returned $status for /mcp"
status="$(mcp_probe)"
[[ "$status" == "request failed: "* ]] && pass "MCP off: nothing listens on 127.0.0.1:5533 ($status)" || fail "MCP off: 127.0.0.1:5533 answered $status"
! app_log_has 'MCP endpoint enabled' && pass "MCP off: upstream did not start the MCP endpoint" || fail "MCP off: upstream started the MCP endpoint"

log "Isolation from the host network"
# A container sharing the app's network namespace, but not its filesystem,
# stands in for Home Assistant Core and other host-network processes.
for target in 127.0.0.1:5533 "$APP_IP:5533" "$SOCK"; do
  status="$(raw_get neighbour "$target" /api/version)"
  [[ "$status" == error:* ]] && pass "host-network neighbour cannot reach the backend at $target ($status)" \
    || fail "host-network neighbour reached $target: $status"
done
expected_listeners && pass "only the Ingress proxy listens on TCP, only Avahi on UDP, and no abstract Unix sockets" \
  || fail "unexpected sockets in the app's network namespace (see above)"

log "File permissions"
state_check permissions && pass "everything under /data is root-only; runtime secrets locked down" \
  || fail "file permissions (see above)"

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

log "Web UI in a browser, at an Ingress path"
if [[ -n "${BROWSER_PYTHON:-}" ]]; then
  # The Supervisor serves an app's Ingress at /api/hassio_ingress/<token>/,
  # strips that path, adds X-Ingress-Path and connects from 172.30.32.2. This
  # stand-in, Nginx from the app image itself, does the same for that one path
  # and answers 404 for anything else.
  cat > "$SV_CONF" <<NGINX
user www-data;
worker_processes 1;
pid /tmp/sv.pid;
error_log /dev/stderr warn;
events { worker_connections 256; }
http {
    access_log off;
    client_body_temp_path /tmp/sv-body;
    proxy_temp_path /tmp/sv-proxy;
    map \$http_upgrade \$sv_connection { default upgrade; '' close; }
    server {
        listen 8099;
        client_max_body_size 64m;
        location $INGRESS_PATH/ {
            proxy_pass http://$APP_IP:18099/;
            proxy_http_version 1.1;
            proxy_set_header X-Ingress-Path $INGRESS_PATH;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \$sv_connection;
            proxy_request_buffering off;
            proxy_buffering off;
        }
        location / { return 404; }
    }
}
NGINX
  chmod 0644 "$SV_CONF"
  docker run -d --name "$APP-supervisor" --network "$NET" --ip 172.30.32.2 -v "$SV_CONF:/etc/sv.conf:ro" \
    --entrypoint nginx "$IMAGE" -c /etc/sv.conf -g 'daemon off;' >/dev/null
  for _ in $(seq 1 50); do (exec 3<>/dev/tcp/172.30.32.2/8099) 2>/dev/null && break; sleep 0.2; done
  browser_args=(--url "http://172.30.32.2:8099$INGRESS_PATH/")
  [[ -z "${BROWSER_EXECUTABLE:-}" ]] || browser_args+=(--executable "$BROWSER_EXECUTABLE")
  [[ -z "${BROWSER_SCREENSHOTS:-}" ]] || browser_args+=(--screenshots "$BROWSER_SCREENSHOTS")
  if "$BROWSER_PYTHON" -I "$HERE/browser_check.py" "${browser_args[@]}"; then
    pass "web UI in a browser at the Ingress path"
  else
    fail "web UI in a browser at the Ingress path"
    docker logs --tail 20 "$APP-supervisor" 2>&1 || true
  fi
  docker rm -f "$APP-supervisor" >/dev/null
else
  echo "SKIP  browser check (set BROWSER_PYTHON to a Python with Playwright)"
fi

log "Load and interruptions, as the Supervisor"
if client 172.30.32.2 /checks/ingress_check.py --base "http://$APP_IP:18099" --ingress-path "$INGRESS_PATH" --stress; then
  pass "idle connections and a cut-off upload"
else
  fail "idle connections and a cut-off upload"
fi
[[ "$(docker inspect --format '{{.State.Running}}' "$APP")" == true ]] && pass "the app is still running" \
  || fail "the app stopped during the load checks"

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
# Loosen what the start script must close again: the saved config, the signing
# keys, plumesign's Apple account sessions and the pairing records, as a
# restored backup or a hand edit might leave them.
docker run --rm -v "$DATA:/data" --entrypoint sh "$IMAGE" -c '
set -e
mkdir -p /data/keys /data/PlumeImpactor/pairing_files /data/lockdown
echo "{}" > /data/PlumeImpactor/accounts.json
echo test > /data/keys/signing-identity.key
echo test > /data/PlumeImpactor/pairing_files/device.plist
echo test > /data/lockdown/device.plist
chmod 0644 /data/config.yaml /data/PlumeImpactor/accounts.json /data/keys/signing-identity.key \
  /data/PlumeImpactor/pairing_files/device.plist /data/lockdown/device.plist
chmod 0755 /data/keys /data/PlumeImpactor /data/PlumeImpactor/pairing_files /data/lockdown
'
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
assert cfg["server"]["listen_addr"] == "unix:/run/atvloadly-backend/atvloadly.sock", cfg["server"]
assert cfg["mcp"]["enabled"] is True and cfg["mcp"]["token"] == os.environ["TOKEN"], "mcp settings"
' && pass "runtime config enables MCP with the token, still on the private socket" || fail "runtime config with MCP token"
app_log_has 'atvloadly isolation verified: Unix socket only' \
  && pass "startup verified the isolation with MCP on" || fail "startup isolation check not logged with MCP on"
app_log_has 'MCP endpoint enabled' && pass "upstream started the MCP endpoint" || fail "upstream did not start the MCP endpoint"
expected_listeners mcp && pass "with MCP on, the only new socket is the MCP listener on loopback" \
  || fail "unexpected sockets with MCP on (see above)"
state_check permissions && pass "loosened keys, account sessions and pairing records were closed again at start" \
  || fail "file permissions after a restart (see above)"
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
# The MCP port passes /mcp and nothing else, whatever the spelling.
for p in /api/version /api/accounts /healthcheck / /MCP /mcp/ /mcp/x //mcp /m%63p /x/../mcp /mcp/../api/version /mcp/%2e%2e/api/version; do
  status="$(raw_get neighbour 127.0.0.1:5533 "$p")"
  [[ "$status" == 404 ]] && pass "MCP port: $p -> 404" || fail "MCP port: $p -> $status"
done
status="$(raw_get neighbour "$APP_IP:5533" /mcp)"
[[ "$status" == error:* ]] && pass "MCP port is on loopback only ($APP_IP:5533: $status)" || fail "MCP port reachable on $APP_IP: $status"
if client 172.30.32.2 /checks/ingress_check.py --base "http://$APP_IP:18099" --ingress-path "$INGRESS_PATH"; then
  pass "Ingress checks with MCP on (/mcp still blocked)"
else
  fail "Ingress checks with MCP on"
fi

log "A component that ignores SIGTERM is killed, within the stop timeout"
# Freeze Nginx's master so it cannot act on SIGTERM. The start script waits
# 20 s for it, kills it, logs which component it was, and still ends well
# before docker stop (here 45 s; the Supervisor allows the config's 60 s).
docker exec "$APP" sh -c 'kill -STOP "$(cat /run/nginx-atvloadly.pid)"'
start=$(date +%s)
docker stop -t 45 "$APP" >/dev/null
elapsed=$(( $(date +%s) - start ))
code="$(docker inspect --format '{{.State.ExitCode}}' "$APP")"
if app_log_has 'Ingress proxy (Nginx) did not stop within 20s of SIGTERM; killing it' \
   && (( elapsed >= 18 && elapsed < 40 )) && [[ "$code" != 137 ]]; then
  pass "frozen Nginx was killed and named after ${elapsed}s; the app ended by itself (exit $code)"
else
  fail "forced stop: ${elapsed}s, exit $code"
fi
docker rm -f "$APP" >/dev/null
start_app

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

if [[ -n "${PREVIOUS_IMAGE:-}" ]]; then
  log "Update from the previous release ($PREVIOUS_IMAGE)"
  docker rm -f "$APP" >/dev/null 2>&1 || true
  UPGRADE_DATA="$(mktemp -d)"
  # Read in a container, not from here: the app has closed $DATA to all but
  # root by now, and CI doesn't run this script as root.
  docker run --rm -v "$DATA:/from:ro" -v "$UPGRADE_DATA:/data" --entrypoint python3 "$IMAGE" -I -c '
import json, sys
with open("/from/options.json") as f:
    options = json.load(f)
options.update(mcp_enabled=True, mcp_token=sys.argv[1])
with open("/data/options.json", "w") as f:
    json.dump(options, f, indent=2)
' "$MCP_TOKEN"
  if docker image inspect "$PREVIOUS_IMAGE" >/dev/null 2>&1 || docker pull -q "$PREVIOUS_IMAGE" >/dev/null; then
    START_DATA="$UPGRADE_DATA" START_IMAGE="$PREVIOUS_IMAGE" start_app
    docker stop -t 30 "$APP" >/dev/null && docker rm -f "$APP" >/dev/null
    docker run --rm -v "$UPGRADE_DATA:/data" --entrypoint python3 "$IMAGE" -I -c '
import json
path = "/data/options.json"
options = json.load(open(path))
options.update(mcp_enabled=False)
json.dump(options, open(path, "w"), indent=2)
'
    START_DATA="$UPGRADE_DATA" start_app
    docker exec "$APP" python3 -I -c '
import yaml
cfg = yaml.safe_load(open("/run/atvloadly-secure-config.yaml"))
assert cfg["server"]["listen_addr"] == "unix:/run/atvloadly-backend/atvloadly.sock", cfg["server"]
assert cfg["mcp"]["enabled"] is False, cfg.get("mcp")
' && pass "after the update: private socket, and MCP off as the options now say" || fail "runtime config after the update"
    expected_listeners && pass "after the update: no MCP listener left behind" || fail "sockets after the update (see above)"
    state_check permissions && pass "after the update: data still root-only" || fail "permissions after the update (see above)"
  else
    fail "could not pull $PREVIOUS_IMAGE (and it isn't a local image)"
  fi
  docker rm -f "$APP" >/dev/null 2>&1 || true
  docker run --rm -v "$UPGRADE_DATA:/data" --entrypoint chown "$IMAGE" -R "$(id -u):$(id -g)" /data >/dev/null 2>&1 || true
  rm -rf "$UPGRADE_DATA" 2>/dev/null || true
else
  echo "SKIP  update from the previous release (set PREVIOUS_IMAGE)"
fi

if [[ "$FAILED" == 0 ]]; then
  log "All integration checks passed"
else
  log "Integration checks failed"
fi
exit "$FAILED"
