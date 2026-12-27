#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
# shellcheck source=functions.sh
source /usr/local/share/atvloadly/functions.sh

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

# No --no-new-privs: AppArmor won't move a process that has it into a narrower
# profile.
NO_CAPS=(--init-groups --inh-caps=-all --bounding-set=-all --)
AS_DBUS=(setpriv --reuid=messagebus --regid=messagebus "${NO_CAPS[@]}")
AS_AVAHI=(setpriv --reuid=avahi --regid=avahi "${NO_CAPS[@]}")
AS_PROXY=(setpriv --reuid=www-data --regid=www-data "${NO_CAPS[@]}")
AS_ATVLOADLY=(setpriv --reuid=atvloadly --regid=atvloadly "${NO_CAPS[@]}")

log "Starting version ${ATV_HAOS_VERSION:-dev}"
[[ -f /data/options.json ]] || fail 'Supervisor options missing'
# Before anything changes /data or starts.
REQUIRE_APPARMOR="$(get_bool require_apparmor false)"
check_own_profile
USE_IPV4="$(get_bool avahi_ipv4 true)"
USE_IPV6="$(get_bool avahi_ipv6 true)"
[[ "$USE_IPV4" == true || "$USE_IPV6" == true ]] || fail 'Both discovery families disabled'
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

set_avahi_config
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
take_backend_socket || fail "Cannot take over the backend socket $BACKEND_SOCKET"
reason="$(isolation_check)" \
  || fail "atvloadly is not isolated as expected: ${reason:-no detail}"
log 'atvloadly isolation verified: Unix socket only (root:www-data 0660), no TCP listener, its own user, no capabilities'
check_atvloadly_profile
reason="$(/usr/local/bin/atv-healthcheck --sockets-only 2>&1)" || fail "Health check failed at startup: ${reason:-no detail}"
log 'READY: upstream API, protected proxy and discovery sockets healthy'

http_state 0 'pending: no HTTP check yet'
HTTP_NEXT=$SECONDS
ISOLATION_NEXT=$(( SECONDS + ISOLATION_INTERVAL ))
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
  if (( SECONDS >= HTTP_NEXT )); then
    check_usbmuxd
    check_http
  fi
done
