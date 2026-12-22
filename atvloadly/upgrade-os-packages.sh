#!/bin/sh
# Install Ubuntu's updates for the packages the upstream image already has,
# then this app's own packages, at build time.
#
# Usage: upgrade-os-packages.sh <state-dir> <package>...
#
# Upstream rebuilds its image only when it releases, so its Ubuntu packages
# would otherwise keep every fix Ubuntu has published since. This lets a
# release of this app pick those fixes up on its own.
#
# Upstream also installs its own builds of some libraries from .deb files
# (usbmuxd2, libimobiledevice and the rest): versions that no apt source
# offers. Those are held, so an Ubuntu package that happens to share a name
# can never replace them, and the build fails if any of them changes anyway.
#
# Writes to <state-dir>:
#   upstream-packages.tsv  name<TAB>version of every package upstream's image
#                          had, before any change: the vulnerability scan
#                          uses it to tell inherited packages from added ones
#   held-packages.txt      the packages held as upstream's own builds
#
# APT_LISTS (default /var/lib/apt/lists) is emptied at the end; the unit tests
# point it elsewhere.
set -eu

STATE="${1:?usage: upgrade-os-packages.sh <state-dir> <package>...}"
shift
TAB="$(printf '\t')"
mkdir -p "$STATE"
BEFORE="$STATE/upstream-packages.tsv"
HELD="$STATE/held-packages.txt"
APT_LISTS="${APT_LISTS:-/var/lib/apt/lists}"

installed() {
  dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n' \
    | awk -F '\t' '$1 ~ /^ii/ { print $2 "\t" $3 }' | LC_ALL=C sort
}

installed > "$BEFORE"
[ -s "$BEFORE" ] || { echo "no installed packages found" >&2; exit 1; }

apt-get update

# A package whose installed version no apt source offers was installed from a
# file: hold it.
: > "$HELD"
while IFS="$TAB" read -r pkg ver; do
  if ! apt-cache madison "$pkg" | awk -F ' *[|] *' -v v="$ver" '$2 == v { found = 1 } END { exit !found }'; then
    printf '%s\n' "$pkg" >> "$HELD"
  fi
done < "$BEFORE"
if [ -s "$HELD" ]; then
  xargs apt-mark hold < "$HELD" > /dev/null
fi

apt-get -y -o Dpkg::Options::=--force-confold upgrade
apt-get install -y --no-install-recommends "$@"

status=0
while IFS="$TAB" read -r pkg ver; do
  grep -qxF "$pkg" "$HELD" || continue
  now="$(dpkg-query -W -f '${Version}' "$pkg" 2>/dev/null || true)"
  if [ "$now" != "$ver" ]; then
    echo "upstream's own build of $pkg changed from $ver to ${now:-(removed)}" >&2
    status=1
  fi
done < "$BEFORE"
[ "$status" = 0 ] || exit 1

if [ -s "$HELD" ]; then
  xargs apt-mark unhold < "$HELD" > /dev/null
fi
rm -rf "${APT_LISTS:?}"/*
echo "Upgraded Ubuntu packages; kept $(wc -l < "$HELD") upstream build(s) as they were: $(tr '\n' ' ' < "$HELD")"
