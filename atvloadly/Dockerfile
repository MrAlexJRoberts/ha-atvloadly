# Apple TV App Manager: an authenticated Home Assistant Ingress gateway in
# front of atvloadly, which serves only on a container-private Unix socket.
# The upstream image is pinned by its multi-architecture index digest; its
# binary and entrypoint are not modified.
# .github/workflows/upstream.yml proposes updates to this line.
FROM ghcr.io/bitxeno/atvloadly:v0.9.3@sha256:a701e91b9b36f9d66ed5af1a35c944f7e3640b751a49e91a213113788ae6314e

# BUILD_VERSION and BUILD_ARCH are passed by the Home Assistant Supervisor for
# local builds and by .github/workflows for published images.
ARG BUILD_VERSION=dev
ARG BUILD_ARCH=""
ARG SOURCE_URL=""
ARG BUILD_REVISION=""
ARG BUILD_DATE=""

ENV DEBIAN_FRONTEND=noninteractive SERVICE_PORT=5533 ATV_HAOS_VERSION=${BUILD_VERSION}
# Ubuntu's current updates for upstream's packages (its own builds of the
# device libraries are kept as they are), then this app's packages. The list
# of upstream's packages from before the upgrade stays in the image for the
# vulnerability scan.
COPY upgrade-os-packages.sh upstream-own-builds.txt /usr/local/share/atvloadly/
RUN sh /usr/local/share/atvloadly/upgrade-os-packages.sh /usr/local/share/atvloadly \
      /usr/local/share/atvloadly/upstream-own-builds.txt \
      avahi-daemon dbus jq tini mawk nginx python3-yaml curl avahi-utils

COPY run-haos.sh /run-haos.sh
COPY healthcheck.sh /usr/local/bin/atv-healthcheck
COPY avahi-log-filter.awk /usr/local/share/atvloadly/avahi-log-filter.awk
COPY ingress-nginx.conf.template mcp-nginx.conf.template /etc/atvloadly/
COPY render-runtime-config.py http-health.py check-backend.py check-upstream-entrypoint.sh harden-data.sh /usr/local/share/atvloadly/

# run-haos.sh runs upstream's entrypoint unchanged, so upstream's own setup
# (pairing records, usbmuxd, signing libraries, developer disk images) is
# kept, with CONFIG_FILE and LISTEN_ADDR pointing the server at the private
# socket. Fails the build if the upstream entrypoint no longer takes its
# config from CONFIG_FILE, no longer execs the server, or sets anything that
# could override the socket.
RUN test -s /keep/config.yaml \
 && test -x /entrypoint.sh \
 && test -x /usr/bin/atvloadly \
 && sh /usr/local/share/atvloadly/check-upstream-entrypoint.sh /entrypoint.sh \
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
# The start period covers the longest startup: up to 30 s for the hassio
# bridge, 15 s for Avahi, 5 s for Nginx and 75 s for the upstream API.
HEALTHCHECK --interval=30s --timeout=8s --start-period=150s --retries=3 CMD ["/usr/local/bin/atv-healthcheck"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/run-haos.sh"]
