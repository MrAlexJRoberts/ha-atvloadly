#!/usr/bin/env bash
# The functions of run-haos.sh, which sources this file. Upper-case names are
# variables they share with it.
# shellcheck disable=SC2034

log() { printf '[atvloadly-haos] %s\n' "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }
now_ms() { local t="${EPOCHREALTIME//[.,]/}"; printf '%s\n' "${t:0:${#t}-3}"; }

# D-Bus forks, so it isn't this script's child and has no status to read. bash gives
# 128 plus the signal for a killed process, which one that exits with 137 can imitate.
service_died() {  # service_died <name:pid> <when>
  local name="${1%:*}" code=0 signal=''
  [[ "$name" != D-Bus ]] || fail "$name exited $2"
  wait "${1##*:}" || code=$?
  (( code <= 128 )) || signal="$(kill -l "$(( code - 128 ))" 2>/dev/null)" || true
  fail "$name exited $2 (status $code${signal:+, as after SIG$signal})"
}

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

get_str() { jq -er --arg k "$1" --arg d "$2" 'if has($k) then .[$k] | select(type=="string") else $d end' /data/options.json; }
get_bool() { jq -er --arg k "$1" --argjson d "$2" 'if has($k) then .[$k] | select(type=="boolean") | tostring else $d | tostring end' /data/options.json; }
get_int() { jq -er --arg k "$1" --argjson d "$2" 'if has($k) then .[$k] | select(type=="number" and floor==.) else $d end' /data/options.json; }
confinement_of() { cat "/proc/$1/attr/current" 2>/dev/null | tr -d '\0\n' || true; }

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

# The other services get their profiles from the same file.
check_own_profile() {
  [[ "$REQUIRE_APPARMOR" == true ]] || return 0
  local confinement
  confinement="$(confinement_of $$)"
  [[ "$confinement" =~ ^[a-z0-9_]+_atvloadly' (enforce)'$ ]] \
    || fail "require_apparmor is on, but this app's own AppArmor profile isn't enforced (it runs as '${confinement:-unconfined}')"
}

# Only a warning unless require_apparmor is on: the users and capabilities hold
# without it.
check_atvloadly_profile() {
  local confinement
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
}

AVAHI_CONF=/etc/avahi/avahi-daemon.conf
set_avahi_config() {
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
}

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

# atvloadly could still open a port after startup. It takes two checks that found a
# problem to stop the app, and one that couldn't finish isn't one of them. That's
# 7 minutes at most: the interval, then two passes of the loop in run-haos.sh and two
# checks, with everything in them running into its time limit.
ISOLATION_INTERVAL=300
ISOLATION_RETRY=60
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

# Reported, not fatal: atvloadly has it restarted when an install needs it.
USBMUXD_STATE=running
usbmuxd_running() {
  local comm
  for comm in /proc/[0-9]*/comm; do
    [[ "$(cat "$comm" 2>/dev/null)" == usbmuxd ]] && return 0
  done
  return 1
}
check_usbmuxd() {
  if usbmuxd_running; then
    [[ "$USBMUXD_STATE" == running ]] || log 'usbmuxd is running again'
    USBMUXD_STATE=running
  elif [[ "$USBMUXD_STATE" == running ]]; then
    log 'usbmuxd is not running. atvloadly restarts it when it next installs or refreshes an app; the app keeps running.'
    USBMUXD_STATE=stopped
  fi
}

# Failures are only counted here. The Docker health check reads the state file
# and fails if it's overdue.
HTTP_INTERVAL=300
HTTP_RETRY=60
HTTP_TIMEOUT=10
HTTP_FAILURES=0
HTTP_UNEXPECTED=0
APP_STATE=''
# http_state <seconds until the next check> <state: detail>
# Writes "<now> <overdue after> <state: detail>". 15 s is one pass of the loop
# in run-haos.sh and 30 s is margin.
http_state() {
  local due=$(( EPOCHSECONDS + $1 + 15 + ISOLATION_TIMEOUT + HTTP_TIMEOUT + 30 ))
  printf '%s %s %s\n' "$EPOCHSECONDS" "$due" "$2" > /run/atvloadly-http-health.new \
    && mv -f /run/atvloadly-http-health.new /run/atvloadly-http-health
}
check_http() {
  local rc=0 detail state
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
    return 0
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
}
