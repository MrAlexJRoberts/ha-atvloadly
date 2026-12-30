# .github/workflows/upstream.yml proposes updates to this line.
FROM ghcr.io/bitxeno/atvloadly:v0.10.0@sha256:f7bf0efcfb4e1c50e7ca499a212521a42b1f9ca40a6430a16ed493dd40241ed5

ARG BUILD_VERSION=dev
ARG BUILD_ARCH=""
ARG SOURCE_URL=""
ARG BUILD_REVISION=""
ARG BUILD_DATE=""

ENV DEBIAN_FRONTEND=noninteractive SERVICE_PORT=5533 ATV_HAOS_VERSION=${BUILD_VERSION}
COPY upgrade-os-packages.sh upstream-own-builds.txt /usr/local/share/atvloadly/
RUN sh /usr/local/share/atvloadly/upgrade-os-packages.sh /usr/local/share/atvloadly \
      /usr/local/share/atvloadly/upstream-own-builds.txt \
      avahi-daemon dbus jq tini mawk nginx python3-yaml curl avahi-utils

# Fixed IDs, because files under /data belong to them.
RUN groupadd --system --gid 10533 atvloadly \
 && groupadd --system --gid 10534 usbmux \
 && groupadd --system --gid 10535 atvbus \
 && useradd --system --uid 10533 --gid atvloadly --groups usbmux,atvbus \
      --home-dir /home/atvloadly --shell /usr/sbin/nologin --comment 'atvloadly and plumesign' atvloadly \
 && useradd --system --uid 10534 --gid usbmux --groups atvbus \
      --home-dir /nonexistent --shell /usr/sbin/nologin --comment 'usbmuxd' usbmux \
 && usermod --append --groups atvbus avahi \
 && install -d -o atvloadly -g atvloadly -m 0700 /home/atvloadly \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 && test -z "$(find / -xdev -type f -perm /6000)" \
 && ln -sf /dev/null /var/log/nginx/error.log

COPY run-haos.sh /run-haos.sh
COPY functions.sh /usr/local/share/atvloadly/functions.sh
COPY healthcheck.sh /usr/local/bin/atv-healthcheck
COPY avahi-log-filter.awk /usr/local/share/atvloadly/avahi-log-filter.awk
COPY ingress-nginx.conf.template mcp-nginx.conf.template /etc/atvloadly/
COPY render-runtime-config.py http-health.py check-backend.py check-upstream-entrypoint.sh harden-data.sh /usr/local/share/atvloadly/
COPY usbmuxd-service.sh usbmuxd-init.sh /usr/local/share/atvloadly/

# atvloadly can't start or stop usbmuxd any more, so its init script is replaced.
RUN test -s /keep/config.yaml \
 && test -x /entrypoint.sh \
 && test -x /usr/bin/atvloadly \
 && sh /usr/local/share/atvloadly/check-upstream-entrypoint.sh /entrypoint.sh /etc/init.d/usbmuxd \
 && install -m 0755 /usr/local/share/atvloadly/usbmuxd-init.sh /etc/init.d/usbmuxd \
 && chmod 0755 /run-haos.sh /usr/local/bin/atv-healthcheck

LABEL io.hass.version="${BUILD_VERSION}" \
      io.hass.type="app" \
      io.hass.arch="${BUILD_ARCH}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.revision="${BUILD_REVISION}" \
      org.opencontainers.image.version="${BUILD_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.description="Home Assistant app wrapping atvloadly (AGPL-3.0, https://github.com/bitxeno/atvloadly)"
# Longest startup: 30 s bridge, 15 s Avahi, 5 s Nginx, 20 s usbmuxd, 75 s API.
HEALTHCHECK --interval=30s --timeout=8s --start-period=150s --retries=3 CMD ["/usr/local/bin/atv-healthcheck"]
STOPSIGNAL SIGTERM
# Docker's default capabilities, minus the six nothing here uses. setpriv execs
# tini, so tini is still PID 1.
ENTRYPOINT ["/usr/bin/setpriv", "--inh-caps=-all", "--bounding-set=-all,+chown,+dac_override,+fowner,+fsetid,+kill,+setgid,+setuid,+setpcap", "--", "/usr/bin/tini", "-g", "--", "/run-haos.sh"]
