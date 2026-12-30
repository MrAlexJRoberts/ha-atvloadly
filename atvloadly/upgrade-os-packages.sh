#!/bin/sh
# Usage: upgrade-os-packages.sh <state-dir> <package>...
#
# Upgrades upstream's Ubuntu packages, then installs this app's. A package that no
# apt source has is upstream's own build, and is held.
# <state-dir> gets the lists the vulnerability scan reads.
set -eu

STATE="${1:?usage: upgrade-os-packages.sh <state-dir> <package>...}"
shift
TAB="$(printf '\t')"
mkdir -p "$STATE"
BEFORE="$STATE/upstream-packages.tsv"
HELD="$STATE/held-packages.tsv"
KEPT="$STATE/kept-back.tsv"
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

installed > "$BEFORE"
[ -s "$BEFORE" ] || { echo "no installed packages found" >&2; exit 1; }

apt-get update

: > "$HELD"
while IFS="$TAB" read -r pkg ver; do
  offered "$pkg" \
    || printf '%s\t%s\t%s\n' "$pkg" "$ver" "no apt source offers a package of this name" >> "$HELD"
done < "$BEFORE"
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

# For example an update that needs a package it won't install by itself.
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
