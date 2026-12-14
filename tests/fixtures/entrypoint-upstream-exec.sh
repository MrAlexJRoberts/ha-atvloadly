#!/bin/sh
# Container entrypoint. The Dockerfile replaces atvloadly with the binary name.

# Prevent repeated crashes from filling /data with core dumps (#116).
ulimit -c 0
mkdir -p /data/lockdown
mkdir -p /data/tmp
mkdir -p /data/PlumeImpactor
mkdir -p /data/PlumeImpactor/pairing_files
mkdir -p $HOME/.config
export TMPDIR=/data/tmp
[ ! -e "$HOME/.config/PlumeImpactor" ] && ln -s /data/PlumeImpactor $HOME/.config/PlumeImpactor

if [ -d "/keep/lib" ]; then
    rm -rf /data/PlumeImpactor/lib
    cp -rf /keep/lib /data/PlumeImpactor/lib
    rm -rf /keep/lib
fi

if [ -d "/keep/DeveloperDiskImages" ]; then
    rm -rf /data/DeveloperDiskImages
    cp -rf /keep/DeveloperDiskImages /data/DeveloperDiskImages
fi

if [ ! -f "/data/config.yaml" ]; then
    cp /keep/config.yaml /data/config.yaml
fi

/etc/init.d/usbmuxd start

# exec replaces this shell, so the server runs as PID 1 and receives the
# SIGTERM from `docker stop` directly. A shell as PID 1 ignores SIGTERM, which
# left `docker stop` waiting out its timeout and then killing the server.
exec /usr/bin/atvloadly server -p ${SERVICE_PORT:-80} -c /data/config.yaml
