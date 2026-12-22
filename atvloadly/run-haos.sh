#!/usr/bin/env bash
# Apple TV App Manager - security hardening / monitored lifecycle
set -Eeuo pipefail
umask 077
log() { printf '[atvloadly-haos] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
# Wall-clock milliseconds, for deadline-based waits (EPOCHREALTIME is bash 5).
now_ms() { local t="${EPOCHREALTIME//[.,]/}"; printf '%s\n' "${t:0:${#t}-3}"; }

# Child services and their lifecycle. The traps are set before any service
# starts, so a failure at any point stops whatever is already running.
DBUS_PID='' AVAHI_PID='' NGINX_PID='' UPSTREAM_PID=''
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
  for pid in "$UPSTREAM_PID" "$NGINX_PID" "$AVAHI_PID"; do
    [[ -z "$pid" ]] || kill -TERM "$pid" 2>/dev/null || true
  done
  # Give graceful shutdown a bounded opportunity before forcing exit: up to
  # 20 s, well inside the Supervisor's 60 s stop timeout. Stopping on SIGTERM
  # is all this can see; whether atvloadly finished its own work first is up
  # to atvloadly.
  for ((i = 0; i < 20; i++)); do
    alive=0
    for pid in "$UPSTREAM_PID" "$NGINX_PID" "$AVAHI_PID"; do
      [[ -z "$pid" ]] || { kill -0 "$pid" 2>/dev/null && alive=1 || true; }
    done
    (( alive == 0 )) && break
    sleep 1
  done
  for svc in "atvloadly:$UPSTREAM_PID" "Ingress proxy (Nginx):$NGINX_PID" "Avahi:$AVAHI_PID"; do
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
  elif [[ -n "$DBUS_PID$AVAHI_PID$NGINX_PID$UPSTREAM_PID" ]]; then
    log "Stopped child services; exiting (code $code)"
  fi
  return "$code"
}
trap cleanup EXIT
trap shutdown TERM INT
# Succeeds (0) only if another process is already listening on host:port. Such
# a process would make the start fail later and could even answer the
# readiness checks. 1 means free; 2 means the check itself could not tell, and
# the service's own start reports the problem. SO_REUSEADDR, as Nginx and Go
# use, so closing connections in TIME_WAIT do not count.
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

log "${ATV_HAOS_VERSION:-dev} secure-Ingress maintenance starting"
[[ -f /data/options.json ]] || fail 'Supervisor options missing'
get_str() { jq -er --arg k "$1" --arg d "$2" 'if has($k) then .[$k] | select(type=="string") else $d end' /data/options.json; }
get_bool() { jq -er --arg k "$1" --argjson d "$2" 'if has($k) then .[$k] | select(type=="boolean") | tostring else $d | tostring end' /data/options.json; }
get_int() { jq -er --arg k "$1" --argjson d "$2" 'if has($k) then .[$k] | select(type=="number" and floor==.) else $d end' /data/options.json; }
USE_IPV4="$(get_bool avahi_ipv4 true)"
USE_IPV6="$(get_bool avahi_ipv6 true)"
[[ "$USE_IPV4" == true || "$USE_IPV6" == true ]] || fail 'Both discovery families disabled'
# The interface carrying the default route of one address family, from the
# host network namespace's routing table, or nothing. 4 reads /proc/net/route,
# 6 reads /proc/net/ipv6_route (::/0, skipping lo, which carries the kernel's
# unreachable default). A missing table (IPv6 disabled, say) is no route, not
# a failure: under set -e that would stop the script before it tried the
# other family or said what to do.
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
  # Follow the interface that carries the default route, trying the family
  # used for discovery first: IPv4 unless only IPv6 discovery is on.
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
# service_port is only used for the MCP listener (see below); atvloadly itself
# has no TCP port.
PORT="$(get_int service_port 5533)" || fail 'Invalid service_port'
(( PORT >= 1024 && PORT <= 65535 && PORT != 18099 )) || fail 'service_port must be 1024-65535 and differ from 18099'
# atvloadly only browses mDNS (it never publishes services), so publishing is
# off by default. With host networking Avahi would otherwise announce the HAOS
# hostname alongside the host's own responder.
PUBLISH="$(get_bool avahi_publish_addresses false)"
DEBUG="$(get_bool avahi_debug false)"
# MCP stays off unless it is enabled and has a token (render-runtime-config.py
# decides); the Ingress proxy blocks /mcp regardless. The ATV_ prefix keeps
# these apart from the MCP_ENABLED/MCP_TOKEN variables atvloadly itself reads.
ATV_MCP_ENABLED="$(get_bool mcp_enabled false)"
ATV_MCP_TOKEN="$(get_str mcp_token '')"
FILTER="$(get_bool suppress_avahi_invalid_interface_logs true)"
WAIT="$(get_int avahi_startup_wait_seconds 3)"
(( WAIT >= 1 && WAIT <= 15 )) || fail 'Avahi wait outside 1-15 seconds'
mkdir -p /run/dbus /run/avahi-daemon /var/lib/dbus /data /run/nginx-atvloadly/proxy_temp /run/nginx-atvloadly/client_temp
# Global umask 077 protects persistent signing/configuration data. Runtime
# discovery sockets are *not* secrets: Avahi drops root privileges and must
# traverse /run/dbus and create/access its own /run/avahi-daemon socket.
chmod 0755 /run/dbus /var/lib/dbus
chown avahi:avahi /run/avahi-daemon
chmod 0755 /run/avahi-daemon
# Nginx workers (www-data) need a private spool for streamed IPA requests.
chown -R www-data:www-data /run/nginx-atvloadly
chmod 0700 /run/nginx-atvloadly /run/nginx-atvloadly/proxy_temp /run/nginx-atvloadly/client_temp

# Harden only the known upstream credentials, SQLite files and signing-key store.
# Do not recurse through IPA/application storage or alter files owned by
# other service accounts. Reject symlinks on sensitive paths: following one
# while root would unexpectedly modify another file.
log 'Auditing persistent signing/database file permissions (no contents read)'
[[ ! -L /data ]] || fail 'Persistent data directory must not be a symlink'
chown root:root /data
chmod 0700 /data
harden_file() {
  local path="$1"
  [[ ! -L "$path" ]] || fail "Sensitive file must not be a symlink: $path"
  [[ ! -e "$path" ]] || { [[ -f "$path" ]] || fail "Sensitive path is not regular: $path"; chown root:root "$path"; chmod 0600 "$path"; }
}
harden_dir() {
  local dir="$1"
  [[ ! -L "$dir" ]] || fail "Sensitive directory must not be a symlink: $dir"
  [[ ! -e "$dir" ]] || { [[ -d "$dir" ]] || fail "Sensitive path is not directory: $dir"; chown root:root "$dir"; chmod 0700 "$dir"; }
}
for sensitive in /data/app.db /data/app.db-wal /data/app.db-shm /data/settings.json /data/config.yaml /data/machine-id \
                 /data/PlumeImpactor/accounts.json; do
  harden_file "$sensitive"
done
# atvloadly's signing keys (keys/), plumesign's Apple account sessions
# (PlumeImpactor/accounts.json, above) and the device pairing records
# (PlumeImpactor/pairing_files/, lockdown/). The PlumeImpactor folder itself is
# closed too, but not walked: it also holds the signing libraries.
harden_dir /data/PlumeImpactor
for keydir in /data/keys /data/signing /data/certs /data/certificates; do
  harden_dir "$keydir"
  if [[ -d "$keydir" ]]; then
    # Symlinked key paths are not accepted, including nested entries.
    if find "$keydir" -mindepth 1 -type l -print -quit | grep -q .; then
      fail "Symlink present in protected signing directory: $keydir"
    fi
    # Deliberately only top-level files; never follow links or change user IPAs.
    while IFS= read -r -d '' keyfile; do harden_file "$keyfile"; done \
      < <(find "$keydir" -maxdepth 1 -type f -print0)
  fi
done
# Pairing records: the same, except that a link inside is left alone and
# logged rather than stopping the app, since these folders aren't ours.
for recorddir in /data/PlumeImpactor/pairing_files /data/lockdown; do
  harden_dir "$recorddir"
  [[ -d "$recorddir" ]] || continue
  if find "$recorddir" -mindepth 1 -type l -print -quit | grep -q .; then
    log "Leaving the symlink(s) in $recorddir alone; only regular files are restricted"
  fi
  while IFS= read -r -d '' recordfile; do harden_file "$recordfile"; done \
    < <(find "$recorddir" -maxdepth 1 -type f -print0)
done

# Persistent D-Bus ID repair retained from tested v0.4.3. The new ID goes to a
# fresh file that mktemp creates (never an existing path or a link left in
# /data, for example by a restored backup) and is renamed into place; the
# symlink check above has already covered /data/machine-id itself.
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

# atvloadly serves only on a Unix socket, never on TCP. The socket lives in a
# directory of this container's own /run (not a Supervisor mount): owned by
# root, group www-data so the Nginx workers can enter it, closed to everyone
# else. setgid gives the socket atvloadly creates (as root, mode 0660) the
# group www-data. Anything left from an earlier start of this container is
# removed first; a symlink here is removed, never followed.
BACKEND_DIR=/run/atvloadly-backend
BACKEND_SOCKET="$BACKEND_DIR/atvloadly.sock"
rm -rf -- "$BACKEND_DIR"
mkdir -m 0750 -- "$BACKEND_DIR"
chown root:www-data -- "$BACKEND_DIR"
chmod 2750 -- "$BACKEND_DIR"
[[ ! -L "$BACKEND_DIR" && -d "$BACKEND_DIR" && "$(stat -c '%U:%G %a' -- "$BACKEND_DIR")" == 'root:www-data 2750' ]] \
  || fail "Cannot create the private backend socket directory $BACKEND_DIR"

# Never modify the persisted upstream configuration. Create a runtime copy
# whose listen address is the socket; upstream's entrypoint runs the server
# from it through CONFIG_FILE (checked when the image is built).
if [[ ! -f /data/config.yaml ]]; then
  [[ -f /keep/config.yaml ]] || fail 'Upstream default config missing'
  cp /keep/config.yaml /data/config.yaml
fi
chmod 0600 /data/config.yaml
# The token reaches the renderer in its environment only, never on a command
# line, and is not kept in this shell afterwards. The renderer prints mcp=on
# only when atvloadly will serve MCP (the option is on and a valid token set).
MCP_STATE="$(ATV_MCP_TOKEN="$ATV_MCP_TOKEN" python3 -I /usr/local/share/atvloadly/render-runtime-config.py \
  /data/config.yaml /run/atvloadly-secure-config.yaml --listen-socket "$BACKEND_SOCKET" \
  --mcp-enabled "$ATV_MCP_ENABLED")" \
  || fail 'Cannot write the restrictive runtime config (private socket listener)'
unset ATV_MCP_TOKEN
case "$MCP_STATE" in
  mcp=on) MCP_LISTEN=true ;;
  mcp=off) MCP_LISTEN=false ;;
  *) fail "Unexpected answer from the runtime config renderer: $MCP_STATE" ;;
esac

# Supervisor reaches a host-network app's Ingress port at the hassio bridge
# gateway (normally 172.30.32.1). The proxy listens only there, which keeps
# TCP/18099 off the LAN. Home Assistant OS and Supervised installs always have
# this bridge; wait briefly in case it is still coming up, then refuse to start
# rather than listen on every interface.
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

# Render Nginx with the backend socket and the Ingress listen address. With MCP
# on, the same Nginx also listens on 127.0.0.1:service_port and passes /mcp,
# and only /mcp, to atvloadly (mcp-nginx.conf.template); with MCP off that
# port stays closed.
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
nginx -t -c /run/atvloadly-nginx.conf || fail 'Ingress proxy validation failed'
# Single source of truth for the periodic health check: the values this
# instance actually used, not options.json as it may read later.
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
# D-Bus system-bus socket normally permits local users to connect, while the
# daemon's policy controls which methods they can call. Isolate *credentials*
# using umask 077; use ordinary service-socket permissions here.
DBUS_PID="$(umask 022; dbus-daemon --system --fork --nopidfile --print-pid=1)" || fail 'D-Bus startup failed'
[[ "$DBUS_PID" =~ ^[0-9]+$ ]] || fail 'Cannot determine private D-Bus PID'
[[ -S /run/dbus/system_bus_socket ]] || fail 'D-Bus socket unavailable'
chown root:avahi /run/dbus/system_bus_socket
chmod 0660 /run/dbus/system_bus_socket
# Verify an actual AF_UNIX connection as the Avahi service account before
# launching Avahi; this catches the v0.5.0 crash immediately and clearly.
python3 - <<'PY_DBUS_CHECK' || fail 'Avahi cannot connect to private D-Bus socket (permission denied)'
import grp, os, pwd, socket
acct = pwd.getpwnam('avahi')
os.setgroups([])
os.setgid(acct.pw_gid)
os.setuid(acct.pw_uid)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect('/run/dbus/system_bus_socket')
sock.close()
PY_DBUS_CHECK
log 'Private D-Bus socket accessible to Avahi'
AVAHI_ARGS=(--no-chroot)
[[ "$DEBUG" == true ]] && AVAHI_ARGS+=(--debug)
log "Starting private Avahi on $IFACE"
if [[ "$FILTER" == true ]]; then
  avahi-daemon "${AVAHI_ARGS[@]}" > >(awk -f /usr/local/share/atvloadly/avahi-log-filter.awk) 2>&1 &
else
  avahi-daemon "${AVAHI_ARGS[@]}" &
fi
AVAHI_PID=$!
# avahi_startup_wait_seconds is the maximum wait; continue as soon as the
# socket exists instead of always sleeping for the full period.
AVAHI_READY=false
deadline=$(( $(now_ms) + WAIT * 1000 ))
while :; do
  kill -0 "$AVAHI_PID" 2>/dev/null || fail 'Avahi exited during startup'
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
nginx -c /run/atvloadly-nginx.conf -g 'daemon off;' &
NGINX_PID=$!
# Wait up to 5 seconds for the listeners. A bare TCP connect sends no request,
# so nothing is logged at the configured error_log level.
NGINX_READY=false
deadline=$(( $(now_ms) + 5000 ))
while :; do
  kill -0 "$NGINX_PID" 2>/dev/null || fail 'Ingress proxy (Nginx) exited during startup'
  if (exec 3<>"/dev/tcp/$INGRESS_HOST/18099") 2>/dev/null \
     && { [[ "$MCP_LISTEN" == false ]] || (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }; then
    NGINX_READY=true
    break
  fi
  (( $(now_ms) < deadline )) || break
  sleep 0.2
done
[[ "$NGINX_READY" == true ]] || fail "Ingress proxy not accepting connections on $INGRESS_HOST:18099 after 5s"

log "Starting upstream atvloadly on its private socket $BACKEND_SOCKET (no TCP listener)"
# Upstream's own entrypoint, unchanged: it prepares /data and usbmuxd, then
# execs the server with -c "$CONFIG_FILE". LISTEN_ADDR, which atvloadly reads
# ahead of its config, names the same socket. MCP_ENABLED and MCP_TOKEN would
# override the runtime config, so they are never passed. SERVICE_PORT only
# feeds -p, which a unix: listen address ignores; it must stay positive, as a
# negative port makes atvloadly listen on a random loopback TCP port.
unset MCP_ENABLED MCP_TOKEN LISTEN_ADDR CONFIG_FILE
ulimit -c 0
CONFIG_FILE=/run/atvloadly-secure-config.yaml LISTEN_ADDR="unix:$BACKEND_SOCKET" SERVICE_PORT="$PORT" \
  /entrypoint.sh &
UPSTREAM_PID=$!
READY_TIMEOUT=75
log "Waiting up to ${READY_TIMEOUT}s for the upstream API"
READY=false
why='no answer yet'
deadline=$(( $(now_ms) + READY_TIMEOUT * 1000 ))
while :; do
  for svc in "D-Bus:$DBUS_PID" "Avahi:$AVAHI_PID" "Ingress proxy (Nginx):$NGINX_PID" "atvloadly:$UPSTREAM_PID"; do
    kill -0 "${svc##*:}" 2>/dev/null || fail "${svc%:*} exited during startup"
  done
  left=$(( deadline - $(now_ms) ))
  (( left > 0 )) || break
  # Never let one request run past the deadline. /api/version must answer with
  # atvloadly's own JSON, not just any 200.
  max=2; (( left < 2000 )) && max="$(( left / 1000 )).$(printf '%03d' $(( left % 1000 )))"
  if why="$(python3 -I /usr/local/share/atvloadly/http-health.py --version "$BACKEND_SOCKET" "$max" 2>&1)"; then
    READY=true
    break
  fi
  sleep 1
done
[[ "$READY" == true ]] || fail "Upstream API did not answer within ${READY_TIMEOUT}s: $why"
log "atvloadly $why answering on $BACKEND_SOCKET"
# The server is what upstream's entrypoint exec'd, with the runtime config and
# socket; the socket is root:www-data 0660 and www-data can connect to it; and
# the server holds no listening TCP socket. Otherwise stop, never fall back.
reason="$(python3 -I /usr/local/share/atvloadly/check-backend.py "$UPSTREAM_PID" "$BACKEND_SOCKET" 2>&1)" \
  || fail "atvloadly is not isolated as expected: ${reason:-no detail}"
log 'atvloadly isolation verified: Unix socket only (root:www-data 0660), no TCP listener'
reason="$(/usr/local/bin/atv-healthcheck --sockets-only 2>&1)" || fail "Health check failed at startup: ${reason:-no detail}"
log 'READY: upstream API, protected proxy and discovery sockets healthy'

# HTTP check of atvloadly itself, which the socket checks cannot see hang:
# GET /healthcheck over the private socket every HTTP_INTERVAL seconds, and
# every HTTP_RETRY seconds while it is failing (atvloadly v0.9.3+ leaves these
# requests out of its access log). Expired app signatures are reported once,
# never treated as a failure; so is an answer this app does not recognise,
# with one more note if that keeps happening (most likely an upstream change).
#
# One failure policy: this loop alone counts HTTP failures and stops the app
# after three in a row. It records each result, with the time by which the
# next one is due, in a state file. The Docker health check reads that file
# without making a request; it does not count failures again, but it does fail
# when the record is missing or overdue, which means this loop has stopped.
HTTP_INTERVAL=300
HTTP_RETRY=60
HTTP_TIMEOUT=10
HTTP_FAILURES=0
HTTP_UNEXPECTED=0
# usbmuxd, which upstream's entrypoint starts, is checked with the HTTP check
# but only reported: atvloadly restarts it itself (/etc/init.d/usbmuxd
# restart) when an install runs into it, so it is neither supervised by PID
# nor a reason to stop the app.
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
# http_state <seconds until the next check> <state: detail>
# Line format: <written, epoch s> <overdue after, epoch s> <state>: <detail>.
# The next record can take the wait, one 15 s supervision cycle, the HTTP
# timeout and a margin for the socket checks.
http_state() {
  local due=$(( EPOCHSECONDS + $1 + 15 + HTTP_TIMEOUT + 30 ))
  printf '%s %s %s\n' "$EPOCHSECONDS" "$due" "$2" > /run/atvloadly-http-health.new \
    && mv -f /run/atvloadly-http-health.new /run/atvloadly-http-health
}
http_state 0 'pending: no HTTP check yet'

# Supervision, every 15 seconds. A component that exits stops the app at once.
# A failing socket check stops it after three in a row, so one slow moment
# does not, and so do three failed HTTP checks in a row (see above). Either
# way the app exits nonzero and the Supervisor records the failure; with
# Watchdog on, it restarts the app.
HEALTH_FAILURES=0
while :; do
  sleep 15 &
  wait $! || true
  [[ "$STOP_REQUESTED" != true ]] || exit 0
  # Dependencies first, so the root cause is named: Avahi exits with D-Bus.
  for svc in "D-Bus:$DBUS_PID" "Avahi:$AVAHI_PID" "Ingress proxy (Nginx):$NGINX_PID" "atvloadly:$UPSTREAM_PID"; do
    kill -0 "${svc##*:}" 2>/dev/null || fail "${svc%:*} exited unexpectedly"
  done
  if reason="$(/usr/local/bin/atv-healthcheck --sockets-only 2>&1)"; then
    (( HEALTH_FAILURES == 0 )) || log "Health check passing again after $HEALTH_FAILURES failure(s)"
    HEALTH_FAILURES=0
  else
    HEALTH_FAILURES=$(( HEALTH_FAILURES + 1 ))
    log "Health check failed ($HEALTH_FAILURES/3): ${reason:-no detail}"
    (( HEALTH_FAILURES < 3 )) || fail "Health check failed 3 times in a row: ${reason:-no detail}"
  fi

  (( SECONDS >= HTTP_NEXT )) || continue
  if usbmuxd_running; then
    [[ "$USBMUXD_STATE" == running ]] || log 'usbmuxd is running again'
    USBMUXD_STATE=running
  elif [[ "$USBMUXD_STATE" == running ]]; then
    log 'usbmuxd is not running. atvloadly restarts it when it next installs or refreshes an app; the app keeps running.'
    USBMUXD_STATE=stopped
  fi
  rc=0
  # http-health.py enforces the timeout on the whole request; timeout(1) is a
  # backstop in case Python itself hangs.
  detail="$(timeout -k 2 $(( HTTP_TIMEOUT + 5 )) python3 -I /usr/local/share/atvloadly/http-health.py \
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
