#!/usr/bin/env bash
# SC2015: pass/fail always succeed, so "test && pass || fail" is a safe if/else.
# SC2329: cleanup runs from the EXIT trap.
# shellcheck disable=SC2015,SC2329
# Runs the image the way Home Assistant does and checks it from outside.
#
# Usage: tests/integration/run-integration.sh <image>   (Docker 28 or later)
#
#   APPARMOR_PROFILE       run under this loaded profile, named *_atvloadly, and
#                          fail if it refused anything the app did
#   REQUIRE_CONFINEMENT=1  fail instead of skipping when confinement_check.py
#                          can't run (it needs root and a C compiler)
#   PREVIOUS_IMAGE         also update from this release and go back to it
#   PERFORMANCE            also measure this image, and PREVIOUS_IMAGE the same way,
#                          and write a table and JSON files to this folder
#   BROWSER_PYTHON         also load the web UI, with this Python's Playwright
#                          (BROWSER_EXECUTABLE, BROWSER_SCREENSHOTS)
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
WORK="$(mktemp -d)"
FAILED=0
# The Supervisor runs apps with seccomp off.
SUPERVISOR_OPTS=(--security-opt seccomp=unconfined)
[[ -z "${APPARMOR_PROFILE:-}" ]] || SUPERVISOR_OPTS+=(--security-opt "apparmor=$APPARMOR_PROFILE")
HOST_ROOT=()
[[ "$(id -u)" == 0 ]] || HOST_ROOT=(sudo -n)

log() { printf '\n== %s\n' "$*"; }
# With pipefail, "docker logs | grep -q" can fail on SIGPIPE.
app_log_has() { local text; text="$(docker logs "$APP" 2>&1)"; grep -q -- "$1" <<<"$text"; }
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILED=1; }

cleanup() {
  if [[ "$FAILED" != 0 ]]; then
    log "App log (last 200 lines)"
    docker logs --tail 200 "$APP" 2>&1 || true
  fi
  docker rm -f "$APP" "$APP-refused" "$APP-neighbour" "$APP-supervisor" >/dev/null 2>&1 || true
  rm -f "$SV_CONF"
  docker network rm "$NET" >/dev/null 2>&1 || true
  # The app has taken ownership of its data folders.
  docker run --rm -v "$DATA:/data" -v "$WORK:/work" --entrypoint chown "$IMAGE" -R "$(id -u):$(id -g)" /data /work >/dev/null 2>&1 || true
  rm -rf "$DATA" "$WORK" 2>/dev/null || true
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

# The interface is named hassio, like the bridge on a Home Assistant host.
start_app() {
  local security=("${SUPERVISOR_OPTS[@]}")
  # Only this version's profile is loaded.
  [[ -z "${START_IMAGE:-}" ]] || security=(--security-opt seccomp=unconfined)
  docker run -d --name "$APP" -v "${START_DATA:-$DATA}:/data" "${security[@]}" "$@" \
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

# signal_to <signal> <process name>: a shell command, as the profile has no pkill
signal_to() {
  # shellcheck disable=SC2016
  printf 'for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" != %s ] || kill -%s "${p#/proc/}"; done' "$2" "$1"
}

# stops_the_app <case> <its error> <seconds> <shell command in the app>
stops_the_app() {
  local start elapsed state
  start=$(date +%s)
  docker exec "$APP" sh -c "$4"
  for _ in $(seq 1 "$3"); do
    [[ "$(docker inspect --format '{{.State.Running}}' "$APP")" == false ]] && break
    sleep 1
  done
  elapsed=$(( $(date +%s) - start ))
  state="$(docker inspect --format '{{.State.Running}} {{.State.ExitCode}}' "$APP")"
  if [[ "$state" == "false "[1-9]* ]] && app_log_has "ERROR: $2"; then
    pass "$1 stopped the app within ${elapsed}s, and the log says so (running/exit: $state)"
  else
    fail "$1 (running/exit: $state, ${elapsed}s)"
  fi
  docker rm -f "$APP" >/dev/null
}

# start_checking <interval>=<seconds>...: with the start script checking more often
start_checking() {
  local args=() interval functions=/usr/local/share/atvloadly/functions.sh
  for interval in "$@"; do args+=(-e "s/^${interval%=*}=[0-9]*\$/$interval/"); done
  docker rm -f "$APP" >/dev/null 2>&1 || true
  docker run --rm --entrypoint sed "$IMAGE" 's/^  sleep 15 &$/  sleep 1 \&/' /run-haos.sh > "$WORK/fast.sh"
  docker run --rm --entrypoint sed "$IMAGE" "${args[@]}" "$functions" > "$WORK/fast-functions.sh"
  chmod 0755 "$WORK/fast.sh"
  chmod 0644 "$WORK/fast-functions.sh"
  local fast=(-v "$WORK/fast.sh:/run-haos.sh:ro" -v "$WORK/fast-functions.sh:$functions:ro")
  [[ "$(docker run --rm -v "$WORK:/fast:ro" --entrypoint sh "$IMAGE" -c \
       "diff /run-haos.sh /fast/fast.sh; diff $functions /fast/fast-functions.sh" | grep -c '^>')" == $(($# + 1)) ]] \
    || fail "the start script's intervals are not where this test expects them"
  start_app "${fast[@]}"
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
  ! app_log_has 'did not stop within' && pass "every component stopped on SIGTERM; none had to be killed" \
    || fail "a component had to be killed on a normal stop"
}

# "neighbour" is a container on the app's network, like another host-network app.
raw_get() {  # raw_get [neighbour] <target> <path>
  if [[ "$1" == neighbour ]]; then
    shift
    docker run --rm -i --network "container:$APP" --entrypoint python3 "$IMAGE" -I - "$@" < "$HERE/raw_get.py"
  else
    docker exec -i "$APP" python3 -I - "$@" < "$HERE/raw_get.py"
  fi
}

mcp_probe() {  # mcp_probe [token]
  docker run --rm -i --network "container:$APP" -e TOKEN="${1:-}" --entrypoint python3 "$IMAGE" -I - < "$HERE/mcp_check.py"
}

state_check() {  # state_check listeners|permissions [args...]
  docker exec -i "$APP" python3 -I - "$@" < "$HERE/state_check.py"
}
expected_listeners() {  # expected_listeners [mcp]
  local args=(listeners --tcp "$APP_IP:18099:www-data" --udp-user avahi --docker-dns)
  [[ "${1:-}" != mcp ]] || args+=(--tcp "127.0.0.1:5533:www-data")
  state_check "${args[@]}"
}

CONFINE=''
if ! command -v gcc >/dev/null 2>&1; then
  why_not='no C compiler for its probe'
elif ! "${HOST_ROOT[@]}" true 2>/dev/null; then
  why_not='needs root on this machine'
elif gcc -static -O1 -o "$WORK/confine" "$HERE/confine.c"; then
  CONFINE="$WORK/confine"
else
  why_not='its probe did not build'
fi
confinement_check() {
  local args=(--container "$APP" --confine "$CONFINE")
  [[ -z "${APPARMOR_PROFILE:-}" ]] || args+=(--apparmor "$APPARMOR_PROFILE")
  "${HOST_ROOT[@]}" python3 -I "$HERE/confinement_check.py" "${args[@]}" "$@"
}
kernel_log() { "${HOST_ROOT[@]}" dmesg; }
[[ -z "$CONFINE" || -z "${APPARMOR_PROFILE:-}" ]] || kernel_log > "$WORK/kernel-before"

log "What the app refuses to start with"
ON_BRIDGE=(--network "name=$NET,ip=172.30.32.11,driver-opt=com.docker.network.endpoint.ifname=hassio")
# refuses_to_start <case> <its error> <what it must not have got to> [docker run args...]
refuses_to_start() {
  local what="$1" error="$2" too_far="$3" text state
  shift 3
  docker run -d --name "$APP-refused" -v "${START_DATA:-$DATA}:/data" "$@" "$IMAGE" >/dev/null
  for _ in $(seq 1 120); do
    [[ "$(docker inspect --format '{{.State.Running}}' "$APP-refused")" == false ]] && break
    sleep 1
  done
  text="$(docker logs "$APP-refused" 2>&1)"
  state="$(docker inspect --format '{{.State.Running}} {{.State.ExitCode}}' "$APP-refused")"
  docker rm -f "$APP-refused" >/dev/null
  if [[ "$state" == "false "[1-9]* ]] && grep -qF -- "ERROR: $error" <<<"$text" && ! grep -qF -- "$too_far" <<<"$text"; then
    pass "$what (running/exit: $state)"
  else
    fail "$what (running/exit: $state)"
    tail -20 <<<"$text"
  fi
}
# Docker's own profile, or none if this machine has no AppArmor.
mkdir -p "$WORK/strict"
printf '{"require_apparmor": true}' > "$WORK/strict/options.json"
START_DATA="$WORK/strict" refuses_to_start "require_apparmor without the app's profile" \
  "require_apparmor is on, but this app's own AppArmor profile isn't enforced" 'Setting the owners and permissions of /data' \
  --security-opt seccomp=unconfined "${ON_BRIDGE[@]}"
[[ "$(ls -A "$WORK/strict")" == options.json ]] && pass "require_apparmor: /data was left alone" || fail "require_apparmor: /data was changed"

refuses_to_start "no hassio bridge" 'No IPv4 address on the hassio bridge' 'Starting Ingress proxy' \
  "${SUPERVISOR_OPTS[@]}" --network "$NET" --ip 172.30.32.11

mkdir -p "$WORK/linked"
printf '{}' > "$WORK/linked/options.json"
ln -s /etc "$WORK/linked/PlumeImpactor"
START_DATA="$WORK/linked" refuses_to_start "a symlink where the account sessions belong" \
  'The data folder could not be locked down' 'Starting private D-Bus' "${SUPERVISOR_OPTS[@]}" "${ON_BRIDGE[@]}"

docker run -d --name "$APP-neighbour" "${ON_BRIDGE[@]}" --entrypoint python3 "$IMAGE" -I -c '
import socket, time
s = socket.create_server(("0.0.0.0", 18099))
time.sleep(300)' >/dev/null
refuses_to_start "another app on the Ingress port" 'Port 18099 on 172.30.32.11 is already in use' 'Starting Ingress proxy' \
  "${SUPERVISOR_OPTS[@]}" --network "container:$APP-neighbour"
docker rm -f "$APP-neighbour" >/dev/null

# Ready, but without having opened the socket.
printf '#!/bin/sh\nwhile :; do :; done\n' > "$WORK/entrypoint.sh"
printf 'print("vX")\n' > "$WORK/ready.py"
chmod 0755 "$WORK/entrypoint.sh"
refuses_to_start "a backend socket it can't take over" 'Cannot take over the backend socket' 'READY:' \
  "${SUPERVISOR_OPTS[@]}" "${ON_BRIDGE[@]}" -v "$WORK/entrypoint.sh:/entrypoint.sh:ro" \
  -v "$WORK/ready.py:/usr/local/share/atvloadly/http-health.py:ro"

for code in 3 1; do
  printf 'import sys\nprint("made up", file=sys.stderr)\nsys.exit(%s)\n' "$code" > "$WORK/check-$code.py"
done
refuses_to_start "atvloadly not isolated" 'atvloadly is not isolated as expected: made up' 'READY:' \
  "${SUPERVISOR_OPTS[@]}" "${ON_BRIDGE[@]}" -v "$WORK/check-3.py:/usr/local/share/atvloadly/check-backend.py:ro"
refuses_to_start "an isolation check that can't finish at startup" 'atvloadly is not isolated as expected: made up' 'READY:' \
  "${SUPERVISOR_OPTS[@]}" "${ON_BRIDGE[@]}" -v "$WORK/check-1.py:/usr/local/share/atvloadly/check-backend.py:ro"

log "Saved config and environment that try to open a port"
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
docker exec "$APP" python3 -I -c '
import yaml, sys
cfg = yaml.safe_load(open("/run/atvloadly-secure-config.yaml"))
assert cfg["server"]["listen_addr"] == "unix:/run/atvloadly-backend/atvloadly.sock", cfg["server"]
assert cfg["mcp"]["enabled"] is False, cfg.get("mcp")
' && pass "runtime config: private socket and mcp.enabled false, despite the saved config" || fail "runtime config"
saved_after="$(docker run --rm -v "$DATA:/data" --entrypoint sha256sum "$IMAGE" /data/config.yaml)"
[[ "$saved_after" == "$saved_before" ]] && pass "saved /data/config.yaml left unchanged" || fail "saved /data/config.yaml was changed"
app_log_has 'atvloadly isolation verified: Unix socket only' \
  && pass "startup verified the isolation (server command line, socket, no TCP listener)" || fail "startup isolation check not logged"
docker exec "$APP" sh -c 'for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = atvloadly ] && echo "${p#/proc/}"; done' > "$DATA.pids" || true
if [[ "$(wc -l < "$DATA.pids")" == 1 ]] \
   && docker exec "$APP" python3 -I /usr/local/share/atvloadly/check-backend.py "$(cat "$DATA.pids")" "$SOCK"; then
  pass "one atvloadly process: its own user, no capabilities, runtime config, socket root:www-data 0660, no TCP listener"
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
for target in 127.0.0.1:5533 "$APP_IP:5533" "$SOCK"; do
  status="$(raw_get neighbour "$target" /api/version)"
  [[ "$status" == error:* ]] && pass "host-network neighbour cannot reach the backend at $target ($status)" \
    || fail "host-network neighbour reached $target: $status"
done
expected_listeners && pass "only the Ingress proxy listens on TCP, only Avahi on UDP, and no abstract Unix sockets" \
  || fail "unexpected sockets in the app's network namespace (see above)"

log "File permissions"
state_check permissions && pass "everything under /data belongs to the right user; runtime secrets locked down" \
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
  # Stands in for the Supervisor's Ingress proxy.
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
docker run --rm -v "$DATA:/data" --entrypoint sh "$IMAGE" -c '
set -e
mkdir -p /data/keys /data/PlumeImpactor/pairing_files /data/lockdown /data/ipa /data/log
echo "{}" > /data/PlumeImpactor/accounts.json
echo test > /data/keys/signing-identity.key
echo test > /data/PlumeImpactor/pairing_files/device.plist
echo test > /data/lockdown/device.plist
[ -e /data/settings.json ] || echo "{}" > /data/settings.json
# Something for confinement_check.py to try to run.
printf "#!/bin/sh\n" > /data/program
chmod 0755 /data/program /data/settings.json
chmod 0644 /data/config.yaml /data/PlumeImpactor/accounts.json /data/keys/signing-identity.key \
  /data/PlumeImpactor/pairing_files/device.plist /data/lockdown/device.plist
chmod 0755 /data/keys /data/PlumeImpactor /data/PlumeImpactor/pairing_files /data/lockdown
'
docker run --rm -v "$DATA:/data" --entrypoint python3 "$IMAGE" -I -c '
import json, sys
path = "/data/options.json"
with open(path) as f:
    options = json.load(f)
options.update(mcp_enabled=True, mcp_token=sys.argv[1], require_apparmor=bool(sys.argv[2]))
with open(path, "w") as f:
    json.dump(options, f, indent=2)
' "$MCP_TOKEN" "${APPARMOR_PROFILE:-}"
start_app
[[ -z "${APPARMOR_PROFILE:-}" ]] || pass "require_apparmor: the app starts under its own profile"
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
log "What each service can and can't do"
if [[ -n "$CONFINE" ]]; then
  if confinement_check --absent-from-processes <<<"$MCP_TOKEN"; then
    pass "each service is confined to what it needs${APPARMOR_PROFILE:+, under AppArmor profile $APPARMOR_PROFILE}"
  else
    fail "confinement (see above)"
  fi
elif [[ "${REQUIRE_CONFINEMENT:-}" == 1 ]]; then
  fail "the confinement check could not run: $why_not"
else
  echo "SKIP  confinement check: $why_not"
fi

log "MCP access"
status="$(mcp_probe)" || status=error
[[ "$status" == 401 ]] && pass "MCP without a token: 401" || fail "MCP without a token: $status"
status="$(mcp_probe wrong-token-0123456789)" || status=error
[[ "$status" == 401 ]] && pass "MCP with a wrong token: 401" || fail "MCP with a wrong token: $status"
status="$(mcp_probe "$MCP_TOKEN")" || status=error
[[ "$status" == initialized ]] && pass "MCP with the token: initialize returns atvloadly's server info" || fail "MCP with the token: $status"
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
# Frozen, so it can't act on SIGTERM.
docker exec "$APP" sh -c 'kill -STOP "$(cat /run/nginx-atvloadly/nginx.pid)"'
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

log "HTTP checks that fail while the app runs"
start_checking HTTP_INTERVAL=2 HTTP_RETRY=1 HTTP_TIMEOUT=2
stops_the_app "an atvloadly that stopped answering" 'atvloadly failed 3 HTTP checks in a row' 60 "$(signal_to STOP atvloadly)"
start_app

log "A service that dies stops the app"
stops_the_app "a killed Avahi" 'Avahi exited unexpectedly (status ' 40 "$(signal_to TERM avahi-daemon)"
start_app
stops_the_app "a killed atvloadly" 'atvloadly exited unexpectedly (status 137, as after SIGKILL)' 40 "$(signal_to KILL atvloadly)"

log "The repeated isolation check"
start_checking ISOLATION_INTERVAL=2 ISOLATION_RETRY=2
sleep 10
! app_log_has 'Isolation check' && pass "repeated isolation checks find nothing on a healthy app" || fail "isolation check on a healthy app"
# A socket mode the check doesn't allow, set the way only root could.
stops_the_app "a backend socket open to others" 'atvloadly is no longer isolated: ' 30 "chmod 0666 $SOCK"

if [[ -n "${PREVIOUS_IMAGE:-}" ]]; then
  log "Update from the previous release ($PREVIOUS_IMAGE)"
  docker rm -f "$APP" >/dev/null 2>&1 || true
  UPGRADE_DATA="$(mktemp -d)"
  # In a container, because /data is closed to this user by now.
  docker run --rm -v "$DATA:/from:ro" -v "$UPGRADE_DATA:/data" --entrypoint python3 "$IMAGE" -I -c '
import json, sys
with open("/from/options.json") as f:
    options = json.load(f)
options.update(mcp_enabled=True, mcp_token=sys.argv[1], require_apparmor=False)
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
    state_check permissions && pass "after the update: every file belongs to the right user" || fail "permissions after the update (see above)"
    docker stop -t 30 "$APP" >/dev/null && docker rm -f "$APP" >/dev/null

    log "Back to the previous release on the same data"
    START_DATA="$UPGRADE_DATA" START_IMAGE="$PREVIOUS_IMAGE" start_app \
      && pass "the previous release starts on data this one has used"
    docker stop -t 30 "$APP" >/dev/null && docker rm -f "$APP" >/dev/null

    log "Data as a restored backup leaves it"
    docker run --rm -v "$UPGRADE_DATA:/data" --entrypoint sh "$IMAGE" -c 'chown -R root:root /data && chmod -R g-w,o-w,-t /data'
    START_DATA="$UPGRADE_DATA" start_app
    state_check permissions && pass "after a restore: every file belongs to the right user again" || fail "permissions after a restore (see above)"
  else
    fail "could not pull $PREVIOUS_IMAGE (and it isn't a local image)"
  fi
  docker rm -f "$APP" >/dev/null 2>&1 || true
  docker run --rm -v "$UPGRADE_DATA:/data" --entrypoint chown "$IMAGE" -R "$(id -u):$(id -g)" /data >/dev/null 2>&1 || true
  rm -rf "$UPGRADE_DATA" 2>/dev/null || true
else
  echo "SKIP  update from the previous release (set PREVIOUS_IMAGE)"
fi

if [[ -n "${PERFORMANCE:-}" ]]; then
  # Only the upload can fail. What's normal for the figures isn't known yet.
  log "A 1 GiB upload, and performance"
  mkdir -p "$PERFORMANCE"
  measured=()
  measure() {  # measure <name>: of the app that start_app started
    local rc=0
    sleep 15
    python3 -I "$HERE/performance.py" measure --container "$APP" --out "$PERFORMANCE/$1.json" -- \
      docker run --rm --network "$NET" --ip 172.30.32.2 -v "$HERE:/checks:ro" --entrypoint python3 "$IMAGE" -I \
      /checks/ingress_check.py --base "http://$APP_IP:18099" --ingress-path "$INGRESS_PATH" --upload 1024 || rc=$?
    case "$rc" in
      0) pass "a 1 GiB upload gets through the Ingress proxy ($1)"; measured+=("$PERFORMANCE/$1.json") ;;
      3) echo "SKIP  performance ($1): it could not be measured" ;;
      *) fail "a 1 GiB upload ($1)" ;;
    esac
  }
  for name in previous this; do
    [[ "$name" == this || -n "${PREVIOUS_IMAGE:-}" ]] || continue
    docker rm -f "$APP" >/dev/null 2>&1 || true
    mkdir -p "$WORK/performance-$name"
    printf '{}' > "$WORK/performance-$name/options.json"
    if [[ "$name" == previous ]]; then
      START_DATA="$WORK/performance-$name" START_IMAGE="$PREVIOUS_IMAGE" start_app
    else
      START_DATA="$WORK/performance-$name" start_app
    fi
    measure "$name"
    left="$(docker run --rm -v "$WORK/performance-$name:/data" --entrypoint find "$IMAGE" /data/tmp -type f -size +1M)"
    [[ -z "$left" ]] && pass "nothing of the upload is left behind ($name)" || fail "left behind after the upload: $left"
  done
  docker rm -f "$APP" >/dev/null 2>&1 || true
  if (( ${#measured[@]} )); then
    python3 -I "$HERE/performance.py" table "${measured[@]}" | tee "$PERFORMANCE/performance.md" || true
  fi
fi

if [[ -n "$CONFINE" && -n "${APPARMOR_PROFILE:-}" ]]; then
  log "What the AppArmor profile refused"
  # If the probe's own refusals aren't there, the log can't show the app's either.
  kernel_log | grep -Fxv -f "$WORK/kernel-before" > "$WORK/kernel-after" || true
  refused="$(grep 'apparmor="DENIED"' "$WORK/kernel-after" | grep -F "profile=\"$APPARMOR_PROFILE" || true)"
  tried="$(grep -c 'comm="confine"' <<<"$refused" || true)"
  refused="$(grep -v 'comm="confine"' <<<"$refused" || true)"
  if [[ "$tried" == 0 ]]; then
    fail "the kernel log doesn't have what the probe was refused, so it can't show what the app was"
  elif grep -q 'kauditd_printk_skb: .*callbacks suppressed' "$WORK/kernel-after"; then
    fail "the kernel dropped some messages from its log (sysctl kernel.printk_ratelimit=0 stops that), so it may not have everything the app was refused"
  elif [[ -z "$refused" ]]; then
    pass "nothing the app itself did was refused by its profile (the log has $tried refusals of the probe's)"
  else
    fail "the profile refused something the app did:"
    printf '%s\n' "$refused" | sort -u | head -40
  fi
fi

if [[ "$FAILED" == 0 ]]; then
  log "All integration checks passed"
else
  log "Integration checks failed"
fi
exit "$FAILED"
