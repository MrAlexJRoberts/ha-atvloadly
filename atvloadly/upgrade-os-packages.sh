#!/bin/sh
# Install Ubuntu's updates for the packages the upstream image already has,
# then this app's own packages, at build time.
#
# Usage: upgrade-os-packages.sh <state-dir> <own-builds-file> <package>...
#
# Upstream rebuilds its image only when it releases, so its Ubuntu packages
# would otherwise keep every fix Ubuntu has published since. This lets a
# release of this app pick those fixes up on its own.
#
# Upstream also installs its own builds of some libraries from .deb files
# (usbmuxd2, libimobiledevice and the rest). Those are held, and the build
# fails if any of them changes anyway. A package is taken to be one of them
# if it is listed in <own-builds-file> (one name per line, # comments), so an
# Ubuntu package that one day shares a name can't replace it, or if no apt
# source offers a package of that name at all. Anything else is Ubuntu's and
# is upgraded, including when the installed version has since been
# superseded and is no longer in the archive.
#
# Writes to <state-dir>:
#   upstream-packages.tsv  name<TAB>version of every package upstream's image
#                          had, before any change: the vulnerability scan
#                          uses it to tell inherited packages from added ones
#   held-packages.tsv      name<TAB>version<TAB>why, for each package held as
#                          one of upstream's own builds
#   kept-back.tsv          name<TAB>installed<TAB>candidate, for each Ubuntu
#                          package apt left older than its candidate version
#
# APT_LISTS (default /var/lib/apt/lists) is emptied at the end; the unit tests
# point it elsewhere.
set -eu

STATE="${1:?usage: upgrade-os-packages.sh <state-dir> <own-builds-file> <package>...}"
OWN_LIST="${2:?usage: upgrade-os-packages.sh <state-dir> <own-builds-file> <package>...}"
shift 2
TAB="$(printf '\t')"
mkdir -p "$STATE"
BEFORE="$STATE/upstream-packages.tsv"
HELD="$STATE/held-packages.tsv"
KEPT="$STATE/kept-back.tsv"
OWN="$STATE/own-builds.txt"
APT_LISTS="${APT_LISTS:-/var/lib/apt/lists}"

installed() {
  dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n' \
    | awk -F '\t' '$1 ~ /^ii/ { print $2 "\t" $3 }' | LC_ALL=C sort
}
offered() {  # offered <package>: does any apt source have a package of that name?
  apt-cache madison "$1" 2>/dev/null | awk -F ' *[|] *' 'NF >= 3 { found = 1 } END { exit !found }'
}
candidate() {
  apt-cache policy "$1" 2>/dev/null | awk '$1 == "Candidate:" { print $2; exit }'
}

[ -r "$OWN_LIST" ] || { echo "can't read the list of upstream's own builds: $OWN_LIST" >&2; exit 1; }
sed -e 's/#.*//' -e 's/[[:space:]]//g' "$OWN_LIST" | grep -v '^$' | LC_ALL=C sort -u > "$OWN" || true
[ -s "$OWN" ] || { echo "the list of upstream's own builds is empty: $OWN_LIST" >&2; exit 1; }

installed > "$BEFORE"
[ -s "$BEFORE" ] || { echo "no installed packages found" >&2; exit 1; }

apt-get update

: > "$HELD"
while IFS="$TAB" read -r pkg ver; do
  if grep -qxF "$pkg" "$OWN"; then
    why="listed as upstream's own build"
  elif ! offered "$pkg"; then
    why="no apt source offers a package of this name"
  else
    continue
  fi
  printf '%s\t%s\t%s\n' "$pkg" "$ver" "$why" >> "$HELD"
done < "$BEFORE"
while read -r pkg; do
  cut -f1 "$BEFORE" | grep -qxF "$pkg" \
    || echo "note: $pkg is listed as upstream's own build but isn't installed; check $OWN_LIST" >&2
done < "$OWN"
if [ -s "$HELD" ]; then
  cut -f1 "$HELD" | xargs apt-mark hold > /dev/null
fi

apt-get -y -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade
apt-get install -y --no-install-recommends "$@"

status=0
while IFS="$TAB" read -r pkg ver why; do
  now="$(dpkg-query -W -f '${Version}' "$pkg" 2>/dev/null || true)"
  if [ "$now" != "$ver" ]; then
    echo "upstream's own build of $pkg changed from $ver to ${now:-(removed)}" >&2
    status=1
  fi
done < "$HELD"
[ "$status" = 0 ] || exit 1

# What apt didn't bring up to date, for example because the update needs a
# package it won't install on its own. Reported, not fixed here.
: > "$KEPT"
installed | while IFS="$TAB" read -r pkg ver; do
  cut -f1 "$HELD" | grep -qxF "$pkg" && continue
  want="$(candidate "$pkg")"
  if [ -n "$want" ] && [ "$want" != "(none)" ] && [ "$want" != "$ver" ]; then
    printf '%s\t%s\t%s\n' "$pkg" "$ver" "$want"
  fi
done > "$KEPT"

if [ -s "$HELD" ]; then
  cut -f1 "$HELD" | xargs apt-mark unhold > /dev/null
fi
rm -rf "${APT_LISTS:?}"/*
echo "Upgraded Ubuntu packages; held $(wc -l < "$HELD") package(s) as upstream's own builds: $(cut -f1 "$HELD" | tr '\n' ' ')"
while IFS="$TAB" read -r pkg ver why; do
  echo "  held $pkg $ver: $why"
done < "$HELD"
if [ -s "$KEPT" ]; then
  echo "Kept back by apt, older than Ubuntu's candidate:"
  while IFS="$TAB" read -r pkg ver want; do
    echo "  $pkg $ver (candidate $want)"
  done < "$KEPT"
fi
