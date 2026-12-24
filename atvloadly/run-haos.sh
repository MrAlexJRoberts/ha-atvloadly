#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
log() { printf '[atvloadly-haos] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
now_ms() { local t="${EPOCHREALTIME//[.,]/}"; printf '%s\n' "${t:0:${#t}-3}"; }

# Set before anything starts, so a failure at any point stops what's running.
DBUS_PID='' AVAHI_PID='' NGINX_PID='' USBMUXD_PID='' UPSTREAM_PID=''
STOP_REQUESTED=false
CLEANED_UP=false
shutdown() {
  STOP_REQUESTED=true
  log 'Supervisor stop requested; forwarding SIGTERM to child services'
  exit 0
}
cleanup() {
  local code=$?
  trap - EXIT TERM INT
  [[ "$CLEANED_UP" == false ]] || return "$code"
  CLEANED_UP=true
  local i pid alive svc
  for pid in "$UPSTREAM_PID" "$USBMUXD_PID" "$NGINX_PID" "$AVAHI_PID"; do
    [[ -z "$pid" ]] || kill -TERM "$pid" 2>/dev/null || true
  done
  # The Supervisor kills the container after 60 s.
  for ((i = 0; i < 20; i++)); do
    alive=0
    for pid in "$UPSTREAM_PID" "$USBMUXD_PID" "$NGINX_PID" "$AVAHI_PID"; do
      [[ -z "$pid" ]] || { kill -0 "$pid" 2>/dev/null && alive=1 || true; }
    done
    (( alive == 0 )) && break
    sleep 1
  done
  for svc in "atvloadly:$UPSTREAM_PID" "usbmuxd's service:$USBMUXD_PID" "Ingress proxy (Nginx):$NGINX_PID" "Avahi:$AVAHI_PID"; do
    pid="${svc##*:}"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      log "${svc%:*} did not stop within 20s of SIGTERM; killing it"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  [[ -z "$DBUS_PID" ]] || kill -TERM "$DBUS_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  if [[ "$STOP_REQUESTED" == true ]]; then
    log 'Shutdown completed after Supervisor stop request'
  elif [[ -n "$DBUS_PID$AVAHI_PID$NGINX_PID$USBMUXD_PID$UPSTREAM_PID" ]]; then
    log "Stopped child services; exiting (code $code)"
  fi
  return "$code"
}
trap cleanup EXIT
trap shutdown TERM INT

# D-Bus forks, so it isn't this script's child and has no status to read. bash gives
# 128 plus the signal for a killed process, which one that exits with 137 can imitate.
service_died() {  # service_died <name:pid> <when>
  local name="${1%:*}" code=0 signal=''
  [[ "$name" != D-Bus ]] || fail "$name exited $2"
  wait "${1##*:}" || code=$?
  (( code <= 128 )) || signal="$(kill -l "$(( code - 128 ))" 2>/dev/null)" || true
  fail "$name exited $2 (status $code${signal:+, as after SIG$signal})"
}

# No --no-new-privs: AppArmor won't move a process that has it into a narrower
# profile.
NO_CAPS=(--init-groups --inh-caps=-all --bounding-set=-all --)
AS_DBUS=(setpriv --reuid=messagebus --regid=messagebus "${NO_CAPS[@]}")
AS_AVAHI=(setpriv --reuid=avahi --regid=avahi "${NO_CAPS[@]}")
AS_PROXY=(setpriv --reuid=www-data --regid=www-data "${NO_CAPS[@]}")
AS_ATVLOADLY=(setpriv --reuid=atvloadly --regid=atvloadly "${NO_CAPS[@]}")

# 0 if something is already listening there, 1 if not, 2 if it couldn't tell.
port_in_use() {
  python3 -I - "$1" "$2" <<'PY_PORT'
import errno, socket, sys
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((sys.argv[1], int(sys.argv[2])))
    except OSError as err:
        sys.exit(0 if err.errno == errno.EADDRINUSE else 2)
sys.exit(1)
PY_PORT
}

log "Starting version ${ATV_HAOS_VERSION:-dev}"
[[ -f /data/options.json ]] || fail 'Supervisor options missing'
get_str() { jq -er --arg k "$1" --arg d "$2" 'if has($k) then .[$k] | select(type=="string") else $d end' /data/options.json; }
get_bool() { jq -er --arg k "$1" --argjson d "$2" 'if has($k) then .[$k] | select(type=="boolean") | tostring else $d | tostring end' /data/options.json; }
get_int() { jq -er --arg k "$1" --argjson d "$2" 'if has($k) then .[$k] | select(type=="number" and floor==.) else $d end' /data/options.json; }
confinement_of() { cat "/proc/$1/attr/current" 2>/dev/null | tr -d '\0\n' || true; }
# Before anything changes /data or starts. The other services get their profiles from
# the same file.
REQUIRE_APPARMOR="$(get_bool require_apparmor false)"
if [[ "$REQUIRE_APPARMOR" == true ]]; then
  confinement="$(confinement_of $$)"
  [[ "$confinement" =~ ^[a-z0-9_]+_atvloadly' (enforce)'$ ]] \
    || fail "require_apparmor is on, but this app's own AppArmor profile isn't enforced (it runs as '${confinement:-unconfined}')"
fi
USE_IPV4="$(get_bool avahi_ipv4 true)"
USE_IPV6="$(get_bool avahi_ipv6 true)"
[[ "$USE_IPV4" == true || "$USE_IPV6" == true ]] || fail 'Both discovery families disabled'
# A missing table (IPv6 off) means no route, not an error. lo carries the
# kernel's unreachable IPv6 default.
default_route_iface() {  # default_route_iface 4|6 [routing table file]
  if [[ "$1" == 4 ]]; then
    awk 'NR > 1 && $2 == "00000000" && $8 == "00000000" { print $1; exit }' "${2:-/proc/net/route}" 2>/dev/null || true
  else
    awk '$1 == "00000000000000000000000000000000" && $2 == "00" && $10 != "lo" { print $10; exit }' \
      "${2:-/proc/net/ipv6_route}" 2>/dev/null || true
  fi
}
IFACE="$(get_str network_interface auto)" || fail 'Invalid interface option'
if [[ "$IFACE" == auto ]]; then
  families=(4 6)
  [[ "$USE_IPV4" == true ]] || families=(6 4)
  for family in "${families[@]}"; do
    IFACE="$(default_route_iface "$family")"
    [[ -z "$IFACE" ]] || break
  done
  [[ -n "$IFACE" ]] || fail 'network_interface is auto but there is no default route (IPv4 or IPv6); set network_interface to the LAN interface, such as enp1s0 or end0'
  log "network_interface auto: using default-route interface $IFACE (IPv$family)"
fi
[[ "$IFACE" =~ ^[A-Za-z0-9_.:-]+$ ]] || fail 'Invalid interface characters'
[[ -e "/sys/class/net/$IFACE" ]] || fail "Interface $IFACE does not exist"
# Only MCP listens on this.
PORT="$(get_int service_port 5533)" || fail 'Invalid service_port'
(( PORT >= 1024 && PORT <= 65535 && PORT != 18099 )) || fail 'service_port must be 1024-65535 and differ from 18099'
# atvloadly only browses. Publishing would announce the host's name twice.
PUBLISH="$(get_bool avahi_publish_addresses false)"
DEBUG="$(get_bool avahi_debug false)"
# ATV_ keeps these apart from the variables atvloadly reads itself.
ATV_MCP_ENABLED="$(get_bool mcp_enabled false)"
ATV_MCP_TOKEN="$(get_str mcp_token '')"
FILTER="$(get_bool suppress_avahi_invalid_interface_logs true)"
WAIT="$(get_int avahi_startup_wait_seconds 3)"
(( WAIT >= 1 && WAIT <= 15 )) || fail 'Avahi wait outside 1-15 seconds'
mkdir -p /run/dbus /run/avahi-daemon /var/lib/dbus /data /run/nginx-atvloadly/proxy_temp /run/nginx-atvloadly/client_temp
# The umask would close these to the services.
chown messagebus:messagebus /run/dbus
chown avahi:avahi /run/avahi-daemon
chmod 0755 /run/dbus /run/avahi-daemon /var/lib/dbus
chown -R www-data:www-data /run/nginx-atvloadly
chmod 0700 /run/nginx-atvloadly /run/nginx-atvloadly/proxy_temp /run/nginx-atvloadly/client_temp

log 'Setting the owners and permissions of /data'
bash /usr/local/share/atvloadly/harden-data.sh /data || fail 'The data folder could not be locked down (see above)'

# mktemp, so a link left in /data is never written through.
rm -f /data/machine-id.new  # left by versions before 0.7.0
if ! dbus-uuidgen --get=/data/machine-id >/dev/null 2>&1; then
  log 'Generating D-Bus machine ID'
  machine_id_new="$(mktemp /data/.machine-id.XXXXXX)" || fail 'Cannot create a file in /data'
  dbus-uuidgen > "$machine_id_new" || { rm -f "$machine_id_new"; fail 'dbus-uuidgen failed'; }
  mv -f -- "$machine_id_new" /data/machine-id
fi
chmod 0600 /data/machine-id
install -m 0644 /data/machine-id /etc/machine-id
ln -sfn /etc/machine-id /var/lib/dbus/machine-id

# setgid, so the socket atvloadly creates gets Nginx's group.
BACKEND_DIR=/run/atvloadly-backend
BACKEND_SOCKET="$BACKEND_DIR/atvloadly.sock"
rm -rf -- "$BACKEND_DIR"
mkdir -m 0750 -- "$BACKEND_DIR"
chown atvloadly:www-data -- "$BACKEND_DIR"
chmod 2750 -- "$BACKEND_DIR"
[[ ! -L "$BACKEND_DIR" && -d "$BACKEND_DIR" && "$(stat -c '%U:%G %a' -- "$BACKEND_DIR")" == 'atvloadly:www-data 2750' ]] \
  || fail "Cannot create the private backend socket directory $BACKEND_DIR"

if [[ ! -f /data/config.yaml ]]; then
  [[ -f /keep/config.yaml ]] || fail 'Upstream default config missing'
  cp /keep/config.yaml /data/config.yaml
fi
chmod 0600 /data/config.yaml
# In the environment, so the token is never on a command line.
MCP_STATE="$(ATV_MCP_TOKEN="$ATV_MCP_TOKEN" python3 -I /usr/local/share/atvloadly/render-runtime-config.py \
  /data/config.yaml /run/atvloadly-secure-config.yaml --listen-socket "$BACKEND_SOCKET" \
  --mcp-enabled "$ATV_MCP_ENABLED")" \
  || fail 'Cannot write the runtime config'
unset ATV_MCP_TOKEN
chown root:atvloadly /run/atvloadly-secure-config.yaml
chmod 0640 /run/atvloadly-secure-config.yaml
case "$MCP_STATE" in
  mcp=on) MCP_LISTEN=true ;;
  mcp=off) MCP_LISTEN=false ;;
  *) fail "Unexpected answer from the runtime config renderer: $MCP_STATE" ;;
esac

# The Supervisor reaches the app at the hassio bridge. Listening only there
# keeps it off the LAN.
INGRESS_WAIT_SECONDS=30
detect_ingress_host() {
  python3 - <<'PY_INGRESS_ADDR'
import fcntl, socket, struct, sys
SIOCGIFADDR = 0x8915
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        raw = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack('256s', b'hassio'))
except OSError:
    sys.exit(1)
print(socket.inet_ntoa(raw[20:24]))
PY_INGRESS_ADDR
}
wait_for_ingress_host() {
  local deadline=$((SECONDS + INGRESS_WAIT_SECONDS)) addr waited=false
  while :; do
    if addr="$(detect_ingress_host)" && [[ "$addr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      printf '%s\n' "$addr"
      return 0
    fi
    (( SECONDS < deadline )) || return 1
    [[ "$waited" == true ]] || log "Waiting up to ${INGRESS_WAIT_SECONDS}s for an IPv4 address on the hassio bridge" >&2
    waited=true
    sleep 1
  done
}
INGRESS_HOST="$(wait_for_ingress_host)" \
  || fail "No IPv4 address on the hassio bridge after ${INGRESS_WAIT_SECONDS}s. The Ingress proxy only listens there and does not fall back to all interfaces; this app needs Home Assistant OS or a Supervised install."
INGRESS_LISTEN="$INGRESS_HOST:18099"

[[ -f /etc/atvloadly/ingress-nginx.conf.template && -f /etc/atvloadly/mcp-nginx.conf.template ]] \
  || fail 'Ingress proxy config missing'
sed -e "s#{{BACKEND_SOCKET}}#$BACKEND_SOCKET#g" -e "s/{{INGRESS_LISTEN}}/$INGRESS_LISTEN/g" \
  /etc/atvloadly/ingress-nginx.conf.template > /run/atvloadly-nginx.conf
if [[ "$MCP_LISTEN" == true ]]; then
  sed -e "s/{{MCP_LISTEN}}/127.0.0.1:$PORT/g" /etc/atvloadly/mcp-nginx.conf.template > /run/atvloadly-nginx-mcp.conf
else
  printf '# MCP is off: no MCP listener.\n' > /run/atvloadly-nginx-mcp.conf
fi
! grep -q '{{' /run/atvloadly-nginx.conf /run/atvloadly-nginx-mcp.conf || fail 'Unrendered placeholder in Ingress proxy config'
chown root:www-data /run/atvloadly-nginx.conf /run/atvloadly-nginx-mcp.conf
chmod 0640 /run/atvloadly-nginx.conf /run/atvloadly-nginx-mcp.conf
"${AS_PROXY[@]}" nginx -t -c /run/atvloadly-nginx.conf || fail 'Ingress proxy validation failed'
# For the health check: what's in use now, not what options.json says later.
printf '%s\n' "$INGRESS_HOST" > /run/atvloadly-ingress-host
if [[ "$MCP_LISTEN" == true ]]; then
  printf '%s\n' "$PORT" > /run/atvloadly-mcp-port
else
  rm -f /run/atvloadly-mcp-port
fi

AVAHI_CONF=/etc/avahi/avahi-daemon.conf
[[ -f "$AVAHI_CONF" ]] || fail 'Avahi config missing'
grep -qx '\[server\]' "$AVAHI_CONF" || fail 'Avahi server section missing'
sed -i -E '/^[[:space:]]*(allow-interfaces|use-ipv4|use-ipv6|publish-addresses|disable-publishing)[[:space:]]*=/d' "$AVAHI_CONF"
sed -i "/^\[server\]$/a allow-interfaces=$IFACE\nuse-ipv4=$([[ "$USE_IPV4" == true ]] && echo yes || echo no)\nuse-ipv6=$([[ "$USE_IPV6" == true ]] && echo yes || echo no)" "$AVAHI_CONF"
if [[ "$PUBLISH" == true ]]; then AVAHI_PUB=yes AVAHI_NOPUB=no; else AVAHI_PUB=no AVAHI_NOPUB=yes; fi
if grep -qx '\[publish\]' "$AVAHI_CONF"; then
  sed -i "/^\[publish\]$/a disable-publishing=$AVAHI_NOPUB\npublish-addresses=$AVAHI_PUB" "$AVAHI_CONF"
else
  printf '\n[publish]\ndisable-publishing=%s\npublish-addresses=%s\n' "$AVAHI_NOPUB" "$AVAHI_PUB" >> "$AVAHI_CONF"
fi
log "Avahi: interface $IFACE, IPv4 $USE_IPV4, IPv6 $USE_IPV6, publishing $AVAHI_PUB"
log 'Starting private D-Bus'
DBUS_PID="$(umask 022; "${AS_DBUS[@]}" dbus-daemon --system --fork --nopidfile --print-pid=1)" || fail 'D-Bus startup failed'
[[ "$DBUS_PID" =~ ^[0-9]+$ ]] || fail 'Cannot determine private D-Bus PID'
[[ -S /run/dbus/system_bus_socket ]] || fail 'D-Bus socket unavailable'
chown messagebus:atvbus /run/dbus/system_bus_socket
chmod 0660 /run/dbus/system_bus_socket
"${AS_AVAHI[@]}" python3 -I - <<'PY_DBUS_CHECK' || fail 'Avahi cannot connect to private D-Bus socket (permission denied)'
import socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect('/run/dbus/system_bus_socket')
sock.close()
PY_DBUS_CHECK
log 'Private D-Bus socket accessible to Avahi'
# It already runs as its own user.
AVAHI_ARGS=(--no-chroot --no-drop-root)
[[ "$DEBUG" == true ]] && AVAHI_ARGS+=(--debug)
log "Starting private Avahi on $IFACE"
if [[ "$FILTER" == true ]]; then
  "${AS_AVAHI[@]}" avahi-daemon "${AVAHI_ARGS[@]}" \
    > >("${AS_AVAHI[@]}" awk -f /usr/local/share/atvloadly/avahi-log-filter.awk) 2>&1 &
else
  "${AS_AVAHI[@]}" avahi-daemon "${AVAHI_ARGS[@]}" &
fi
AVAHI_PID=$!
AVAHI_READY=false
deadline=$(( $(now_ms) + WAIT * 1000 ))
while :; do
  kill -0 "$AVAHI_PID" 2>/dev/null || service_died "Avahi:$AVAHI_PID" 'during startup'
  if [[ -S /run/avahi-daemon/socket ]]; then AVAHI_READY=true; break; fi
  (( $(now_ms) < deadline )) || break
  sleep 0.2
done
[[ "$AVAHI_READY" == true ]] || fail "Avahi socket unavailable after ${WAIT}s"

if port_in_use "$INGRESS_HOST" 18099; then
  fail "Port 18099 on $INGRESS_HOST is already in use by another process; the Ingress proxy needs it"
fi
if [[ "$MCP_LISTEN" == true ]] && port_in_use 127.0.0.1 "$PORT"; then
  fail "Port $PORT on 127.0.0.1 is already in use by another process; choose another service_port for MCP"
fi
log "Starting Ingress proxy on $INGRESS_LISTEN (Supervisor 172.30.32.2 only, MCP blocked)"
[[ "$MCP_LISTEN" == false ]] || log "MCP on: the proxy also passes /mcp, and nothing else, on 127.0.0.1:$PORT"
"${AS_PROXY[@]}" nginx -c /run/atvloadly-nginx.conf -g 'daemon off;' &
NGINX_PID=$!
NGINX_READY=false
deadline=$(( $(now_ms) + 5000 ))
while :; do
  kill -0 "$NGINX_PID" 2>/dev/null || service_died "Ingress proxy (Nginx):$NGINX_PID" 'during startup'
  if (exec 3<>"/dev/tcp/$INGRESS_HOST/18099") 2>/dev/null \
     && { [[ "$MCP_LISTEN" == false ]] || (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }; then
    NGINX_READY=true
    break
  fi
  (( $(now_ms) < deadline )) || break
  sleep 0.2
done
[[ "$NGINX_READY" == true ]] || fail "Ingress proxy not accepting connections on $INGRESS_HOST:18099 after 5s"

# usbmuxd itself failing to start isn't fatal: atvloadly asks for it again when
# it needs it.
log 'Starting usbmuxd as its own user'
bash /usr/local/share/atvloadly/usbmuxd-service.sh &
USBMUXD_PID=$!
deadline=$(( $(now_ms) + 20000 ))
until [[ -s /run/atvloadly-usbmuxd/state ]]; do
  kill -0 "$USBMUXD_PID" 2>/dev/null || service_died "usbmuxd's service:$USBMUXD_PID" 'during startup'
  (( $(now_ms) < deadline )) || fail "usbmuxd's service did not come up within 20s"
  sleep 0.2
done

log "Starting upstream atvloadly on its private socket $BACKEND_SOCKET (no TCP listener)"
# MCP_ENABLED and MCP_TOKEN would override the runtime config. SERVICE_PORT has
# to be positive: with a negative one atvloadly opens a random TCP port. /keep is
# opened up because upstream's entrypoint moves /keep/lib into /data.
unset MCP_ENABLED MCP_TOKEN LISTEN_ADDR CONFIG_FILE
ulimit -c 0
if [[ -d /keep/lib ]]; then
  chown root:atvloadly /keep
  chmod 1775 /keep
  find /keep/lib -type d -exec chown atvloadly:atvloadly {} +
fi
HOME=/home/atvloadly CONFIG_FILE=/run/atvloadly-secure-config.yaml LISTEN_ADDR="unix:$BACKEND_SOCKET" SERVICE_PORT="$PORT" \
  "${AS_ATVLOADLY[@]}" /entrypoint.sh &
UPSTREAM_PID=$!
READY_TIMEOUT=75
log "Waiting up to ${READY_TIMEOUT}s for the upstream API"
READY=false
why='no answer yet'
deadline=$(( $(now_ms) + READY_TIMEOUT * 1000 ))
while :; do
  for svc in "D-Bus:$DBUS_PID" "Avahi:$AVAHI_PID" "Ingress proxy (Nginx):$NGINX_PID" "usbmuxd's service:$USBMUXD_PID" "atvloadly:$UPSTREAM_PID"; do
    kill -0 "${svc##*:}" 2>/dev/null || service_died "$svc" 'during startup'
  done
  left=$(( deadline - $(now_ms) ))
  (( left > 0 )) || break
  max=2; (( left < 2000 )) && max="$(( left / 1000 )).$(printf '%03d' $(( left % 1000 )))"
  if why="$("${AS_PROXY[@]}" python3 -I /usr/local/share/atvloadly/http-health.py --version "$BACKEND_SOCKET" "$max" 2>&1)"; then
    READY=true
    break
  fi
  sleep 1
done
[[ "$READY" == true ]] || fail "Upstream API did not answer within ${READY_TIMEOUT}s: $why"
log "atvloadly $why answering on $BACKEND_SOCKET"
# The API has no login and plumesign runs as the same user, so once atvloadly has
# opened the socket only Nginx gets to connect. AppArmor can't do this: Home
# Assistant OS's kernel doesn't check Unix socket connections. The directory goes
# first, so the socket can't be swapped.
take_backend_socket() {
  chown -h root:www-data -- "$BACKEND_DIR" || return 1
  chmod 2750 -- "$BACKEND_DIR" || return 1
  [[ ! -L "$BACKEND_SOCKET" && -S "$BACKEND_SOCKET" ]] || return 1
  chown -h root:www-data -- "$BACKEND_SOCKET" || return 1
  chmod 0660 -- "$BACKEND_SOCKET"
}
take_backend_socket || fail "Cannot take over the backend socket $BACKEND_SOCKET"
ISOLATION_TIMEOUT=15
# 0 if atvloadly is isolated, 3 if it isn't. Anything else means it couldn't tell.
isolation_check() {
  local rc=0
  timeout -k 2 "$ISOLATION_TIMEOUT" python3 -I /usr/local/share/atvloadly/check-backend.py \
    "$UPSTREAM_PID" "$BACKEND_SOCKET" 2>&1 || rc=$?
  case "$rc" in
    124) echo "no result within ${ISOLATION_TIMEOUT}s" ;;
    137) echo 'killed before it finished' ;;
  esac
  return "$rc"
}
reason="$(isolation_check)" \
  || fail "atvloadly is not isolated as expected: ${reason:-no detail}"
log 'atvloadly isolation verified: Unix socket only (root:www-data 0660), no TCP listener, its own user, no capabilities'
# Only a warning unless require_apparmor is on: the users and capabilities hold
# without it.
confinement="$(confinement_of "$UPSTREAM_PID")"
if [[ "$confinement" == *_atvloadly//entrypoint//server' (enforce)' ]]; then
  log "AppArmor: this app's own profile is enforced ($confinement)"
elif [[ "$REQUIRE_APPARMOR" == true ]]; then
  fail "require_apparmor is on, but atvloadly runs under AppArmor '${confinement:-unconfined}'"
elif [[ -z "$confinement" ]]; then
  log "WARNING: AppArmor isn't available on this host, so this app's profile isn't applied"
else
  log "WARNING: atvloadly runs under AppArmor '$confinement', not this app's own enforced profile. The app works, with less to contain it."
fi
reason="$(/usr/local/bin/atv-healthcheck --sockets-only 2>&1)" || fail "Health check failed at startup: ${reason:-no detail}"
log 'READY: upstream API, protected proxy and discovery sockets healthy'

# Failures are only counted here. The Docker health check reads the state file
# and fails if it's overdue.
HTTP_INTERVAL=300
HTTP_RETRY=60
HTTP_TIMEOUT=10
HTTP_FAILURES=0
HTTP_UNEXPECTED=0
# Reported, not fatal: atvloadly has it restarted when an install needs it.
USBMUXD_STATE=running
usbmuxd_running() {
  local comm
  for comm in /proc/[0-9]*/comm; do
    [[ "$(cat "$comm" 2>/dev/null)" == usbmuxd ]] && return 0
  done
  return 1
}
HTTP_NEXT=$SECONDS
APP_STATE=''
# atvloadly could still open a port after startup. It takes two checks that found a
# problem to stop the app, and one that couldn't finish isn't one of them. That's
# 7 minutes at most: the interval, then two passes of the loop below and two checks,
# with everything in them running into its time limit.
ISOLATION_INTERVAL=300
ISOLATION_RETRY=60
ISOLATION_NEXT=$(( SECONDS + ISOLATION_INTERVAL ))
ISOLATION_PROBLEMS=0
ISOLATION_UNFINISHED=0
check_isolation() {
  local rc=0 found
  found="$(isolation_check)" || rc=$?
  found="${found//$'\n'/; }"
  case "$rc" in
    0)
      (( ISOLATION_PROBLEMS + ISOLATION_UNFINISHED == 0 )) || log 'Isolation check passing again'
      ISOLATION_PROBLEMS=0 ISOLATION_UNFINISHED=0
      ISOLATION_NEXT=$(( SECONDS + ISOLATION_INTERVAL ))
      ;;
    3)
      ISOLATION_PROBLEMS=$(( ISOLATION_PROBLEMS + 1 ))
      (( ISOLATION_PROBLEMS < 2 )) || fail "atvloadly is no longer isolated: $found"
      log "Isolation check found a problem, checking again: $found"
      ISOLATION_NEXT=$SECONDS
      ;;
    *)
      ISOLATION_UNFINISHED=$(( ISOLATION_UNFINISHED + 1 ))
      case "$ISOLATION_UNFINISHED" in
        1) log "Isolation check could not finish, trying again in ${ISOLATION_RETRY}s: $found" ;;
        3) log "WARNING: the isolation check could not finish 3 times in a row. The app keeps running unchecked until it can: $found" ;;
      esac
      ISOLATION_NEXT=$(( SECONDS + ISOLATION_RETRY ))
      ;;
  esac
}
# http_state <seconds until the next check> <state: detail>
# Writes "<now> <overdue after> <state: detail>". 15 s is one pass of the loop
# below and 30 s is margin.
http_state() {
  local due=$(( EPOCHSECONDS + $1 + 15 + ISOLATION_TIMEOUT + HTTP_TIMEOUT + 30 ))
  printf '%s %s %s\n' "$EPOCHSECONDS" "$due" "$2" > /run/atvloadly-http-health.new \
    && mv -f /run/atvloadly-http-health.new /run/atvloadly-http-health
}
http_state 0 'pending: no HTTP check yet'

HEALTH_FAILURES=0
while :; do
  sleep 15 &
  wait $! || true
  [[ "$STOP_REQUESTED" != true ]] || exit 0
  # D-Bus first: Avahi exits with it, and the log should name the cause.
  for svc in "D-Bus:$DBUS_PID" "Avahi:$AVAHI_PID" "Ingress proxy (Nginx):$NGINX_PID" "usbmuxd's service:$USBMUXD_PID" "atvloadly:$UPSTREAM_PID"; do
    kill -0 "${svc##*:}" 2>/dev/null || service_died "$svc" unexpectedly
  done
  if reason="$(/usr/local/bin/atv-healthcheck --sockets-only 2>&1)"; then
    (( HEALTH_FAILURES == 0 )) || log "Health check passing again after $HEALTH_FAILURES failure(s)"
    HEALTH_FAILURES=0
  else
    HEALTH_FAILURES=$(( HEALTH_FAILURES + 1 ))
    log "Health check failed ($HEALTH_FAILURES/3): ${reason:-no detail}"
    (( HEALTH_FAILURES < 3 )) || fail "Health check failed 3 times in a row: ${reason:-no detail}"
  fi

  (( SECONDS < ISOLATION_NEXT )) || check_isolation

  (( SECONDS >= HTTP_NEXT )) || continue
  if usbmuxd_running; then
    [[ "$USBMUXD_STATE" == running ]] || log 'usbmuxd is running again'
    USBMUXD_STATE=running
  elif [[ "$USBMUXD_STATE" == running ]]; then
    log 'usbmuxd is not running. atvloadly restarts it when it next installs or refreshes an app; the app keeps running.'
    USBMUXD_STATE=stopped
  fi
  rc=0
  # http-health.py has its own timeout; this one is for Python itself hanging.
  detail="$(timeout -k 2 $(( HTTP_TIMEOUT + 5 )) "${AS_PROXY[@]}" python3 -I /usr/local/share/atvloadly/http-health.py \
    "$BACKEND_SOCKET" "$HTTP_TIMEOUT" 2>&1)" || rc=$?
  (( rc != 124 && rc != 137 )) || detail="the HTTP check itself did not finish within $(( HTTP_TIMEOUT + 5 ))s"
  if (( rc != 0 && rc != 3 && rc != 4 )); then
    HTTP_FAILURES=$(( HTTP_FAILURES + 1 ))
    http_state "$HTTP_RETRY" "failing $HTTP_FAILURES/3: $detail"
    log "HTTP check failed ($HTTP_FAILURES/3): $detail"
    (( HTTP_FAILURES < 3 )) || fail "atvloadly failed 3 HTTP checks in a row: $detail"
    HTTP_NEXT=$(( SECONDS + HTTP_RETRY ))
    continue
  fi
  (( HTTP_FAILURES == 0 )) || log "HTTP check passing again after $HTTP_FAILURES failure(s)"
  HTTP_FAILURES=0
  HTTP_NEXT=$(( SECONDS + HTTP_INTERVAL ))
  case "$rc" in
    0) state=healthy ;;
    3) state=expired ;;
    *) state=unexpected ;;
  esac
  if [[ "$state" == unexpected ]]; then
    HTTP_UNEXPECTED=$(( HTTP_UNEXPECTED + 1 ))
    (( HTTP_UNEXPECTED != 3 )) || log "HTTP check: 3 unexpected answers in a row ($detail). atvloadly is running, but its /healthcheck may have changed; this app may need an update."
  else
    HTTP_UNEXPECTED=0
  fi
  http_state "$HTTP_INTERVAL" "$state: $detail"
  if [[ "$state" != "$APP_STATE" ]]; then
    case "$state" in
      healthy) log 'HTTP check: atvloadly is answering and reports no expired apps' ;;
      expired) log 'HTTP check: atvloadly reports apps with expired signatures. Refresh them in the web UI; the app keeps running.' ;;
      *) log "HTTP check: atvloadly answered, but not as expected ($detail). Treating it as running." ;;
    esac
    APP_STATE="$state"
  fi
done
