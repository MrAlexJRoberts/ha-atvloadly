#!/usr/bin/env bash
# Runs usbmuxd, and restarts it when usbmuxd-init.sh asks. atvloadly can't do that
# itself, as they run as different users. usbmuxd starts as root to open its
# socket, then drops to usbmux.
set -Eeuo pipefail
umask 077

DIR=/run/atvloadly-usbmuxd
DAEMON=/usr/sbin/usbmuxd
USER_NAME=usbmux
SOCKET=/run/usbmuxd
log() { printf '[atvloadly-haos] %s\n' "$*"; }

starts=0
running() { pgrep -u "$USER_NAME" -x "${DAEMON##*/}" >/dev/null; }
# Not by PID file, which usbmuxd can still write to.
stop_usbmuxd() {  # stop_usbmuxd <seconds before SIGKILL>
  local i
  pkill -TERM -u "$USER_NAME" -x "${DAEMON##*/}" || return 0
  for ((i = 0; i < $1 * 5; i++)); do
    running || return 0
    sleep 0.2
  done
  pkill -KILL -u "$USER_NAME" -x "${DAEMON##*/}" || true
}
start_usbmuxd() {
  local result=failed
  # atvloadly reads the pairing records through the group.
  if (umask 027; exec setpriv --inh-caps=-all --bounding-set=-all,+chown,+dac_override,+setgid,+setuid -- \
        "$DAEMON" --daemonize --nousb --user "$USER_NAME") </dev/null >/dev/null 3>&- \
     && [[ -S "$SOCKET" ]] && chown root:atvloadly "$SOCKET" && chmod 0660 "$SOCKET" && running; then
    result=ok
  fi
  starts=$((starts + 1))
  printf '%s %s\n' "$starts" "$result" > "$DIR/state.new" && chmod 0644 "$DIR/state.new" && mv -f "$DIR/state.new" "$DIR/state"
  [[ "$result" == ok ]]
}

rm -rf -- "$DIR"
mkdir -m 0755 -- "$DIR"
mkfifo -m 0620 "$DIR/request"
chown root:atvloadly "$DIR/request"
# Read-write, so there's never an end-of-file between requests.
exec 3<> "$DIR/request"
trap 'trap - TERM INT; stop_usbmuxd 3; exit 0' TERM INT

start_usbmuxd || log 'usbmuxd did not start. atvloadly asks for it again when it next installs or refreshes an app.'
while :; do
  request=''
  # -t so a stop signal isn't left waiting for a line.
  IFS= read -r -t 2 -n 16 -u 3 request || continue
  [[ "$request" == restart ]] || continue
  log 'atvloadly asked for usbmuxd to be restarted'
  stop_usbmuxd 10
  start_usbmuxd || log 'usbmuxd did not start again'
done
