# Apple TV App Manager: an authenticated Home Assistant Ingress gateway in
# front of a loopback-only atvloadly. The upstream image is pinned by its
# multi-architecture index digest and its binary is not modified.
# .github/workflows/upstream.yml proposes updates to this line.
FROM ghcr.io/bitxeno/atvloadly:v0.9.0@sha256:b85f8a9be2a1a4e381cda7adf99697534f6819d06908322fb61feb1d3b9b207b

# BUILD_VERSION and BUILD_ARCH are passed by the Home Assistant Supervisor for
# local builds and by .github/workflows for published images.
ARG BUILD_VERSION=dev
ARG BUILD_ARCH=""
ARG SOURCE_URL=""

ENV DEBIAN_FRONTEND=noninteractive SERVICE_PORT=5533 ATV_HAOS_VERSION=${BUILD_VERSION}
RUN apt-get update \
 && apt-get install -y --no-install-recommends avahi-daemon dbus jq tini mawk nginx python3-yaml curl avahi-utils \
 && rm -rf /var/lib/apt/lists/*

COPY run-haos.sh /run-haos.sh
COPY healthcheck.sh /usr/local/bin/atv-healthcheck
COPY avahi-log-filter.awk /usr/local/share/atvloadly/avahi-log-filter.awk
COPY ingress-nginx.conf.template /etc/atvloadly/ingress-nginx.conf.template
COPY ingress-signature-check.py render-runtime-config.py patch-upstream-entrypoint.sh /usr/local/share/atvloadly/

# Keep upstream's initialisation (pairing records, usbmuxd, signing libraries,
# developer disk images), but run the server from the restrictive runtime
# config and exec it. Fails the build if the upstream entrypoint changed in a
# way that could bypass the loopback restriction.
RUN test -s /keep/config.yaml \
 && test -x /entrypoint.sh \
 && test -x /usr/bin/atvloadly \
 && sh /usr/local/share/atvloadly/patch-upstream-entrypoint.sh /entrypoint.sh /entrypoint-haos-secure.sh \
 && chmod 0755 /run-haos.sh /usr/local/bin/atv-healthcheck

# Fails the build if the pinned frontend no longer contains every string in
# the template's build-specific rewrite block: an upstream update changed the
# compiled JavaScript and the Ingress rewrites need review.
RUN python3 -I /usr/local/share/atvloadly/ingress-signature-check.py \
      /etc/atvloadly/ingress-nginx.conf.template /usr/bin/atvloadly

LABEL io.hass.version="${BUILD_VERSION}" \
      io.hass.type="app" \
      io.hass.arch="${BUILD_ARCH}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.description="Home Assistant app wrapping atvloadly (AGPL-3.0, https://github.com/bitxeno/atvloadly)"
HEALTHCHECK --interval=30s --timeout=8s --start-period=100s --retries=3 CMD ["/usr/local/bin/atv-healthcheck"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/run-haos.sh"]
