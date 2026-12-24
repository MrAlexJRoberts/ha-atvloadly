#!/bin/sh
# Replaces upstream's /etc/init.d/usbmuxd. Its callers no longer run as root, so
# this asks usbmuxd-service.sh instead.
set -u
DIR=/run/atvloadly-usbmuxd
WAIT_SECONDS=45  # atvloadly gives this script a minute

fail() { echo "usbmuxd: $*" >&2; exit 1; }
state() { cat "$DIR/state" 2>/dev/null || echo '0 failed'; }

case "${1:-}" in
  start)
    # run-haos.sh has already started it.
    case "$(state)" in *' ok') exit 0 ;; *) fail 'not running' ;; esac
    ;;
  restart)
    [ -p "$DIR/request" ] || fail 'nothing is there to restart it'
    before="$(state)"
    echo restart > "$DIR/request" || fail 'the restart request was not taken'
    waited=0
    while [ "$(state)" = "$before" ]; do
      [ "$waited" -lt "$WAIT_SECONDS" ] || fail "not restarted within ${WAIT_SECONDS}s"
      sleep 1
      waited=$((waited + 1))
    done
    case "$(state)" in *' ok') exit 0 ;; *) fail 'did not start again' ;; esac
    ;;
  *)
    echo "Usage: /etc/init.d/usbmuxd {start|restart}" >&2
    exit 2
    ;;
esac
