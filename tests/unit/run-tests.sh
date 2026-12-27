#!/usr/bin/env bash
# SC2016: the expected strings contain literal JavaScript ${...} on purpose.
# SC2015: ok() always succeeds, so "test && ok || bad" is a safe if/else.
# shellcheck disable=SC2016,SC2015
# Usage: sudo tests/unit/run-tests.sh   (needs nginx, curl, shellcheck, PyYAML)
# COVERAGE_PYTHON, a Python with coverage.py, also records what the Python tests cover.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
ADDON="$ROOT/atvloadly"
FUNCTIONS="$ADDON/functions.sh"
FIXTURES="$ROOT/tests/fixtures"
WORK="$(mktemp -d)"
PASS=0
FAIL=0
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null; done
  [[ -f "$WORK/spool/nginx.pid" ]] && kill "$(cat "$WORK/spool/nginx.pid")" 2>/dev/null
  for f in "${CREATED[@]:-}"; do [[ -n "$f" ]] && rm -rf "$f"; done
  rm -rf "$WORK"
}
CREATED=()
trap cleanup EXIT

ok()   { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$*"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$*"; }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }
C=(curl -s --noproxy '*' --max-time 5)

echo "== Static checks"
check "shellcheck run-haos.sh" shellcheck -s bash -x -P "$ADDON" "$ADDON/run-haos.sh"
check "shellcheck functions.sh" shellcheck -s bash "$FUNCTIONS"
check "shellcheck healthcheck.sh" shellcheck -s bash "$ADDON/healthcheck.sh"
check "shellcheck check-upstream-entrypoint.sh" shellcheck -s sh "$ADDON/check-upstream-entrypoint.sh"
check "run-haos.sh clears atvloadly's environment overrides before the launch" grep -qx 'unset MCP_ENABLED MCP_TOKEN LISTEN_ADDR CONFIG_FILE' "$ADDON/run-haos.sh"
check "run-haos.sh starts upstream's entrypoint as atvloadly, with the runtime config and the socket" \
  bash -c "grep -A1 -x 'HOME=/home/atvloadly CONFIG_FILE=/run/atvloadly-secure-config.yaml LISTEN_ADDR=\"unix:\$BACKEND_SOCKET\" SERVICE_PORT=\"\$PORT\" \\\\' '$ADDON/run-haos.sh' | grep -qxF '  \"\${AS_ATVLOADLY[@]}\" /entrypoint.sh &'"
check "run-haos.sh drops every capability from each service" grep -qx 'NO_CAPS=(--init-groups --inh-caps=-all --bounding-set=-all --)' "$ADDON/run-haos.sh"
no_root_services() {
  ! grep -nE '(^|[^-/[:alnum:]_])(nginx (-c|-t)|avahi-daemon "|dbus-daemon --|/entrypoint\.sh &)' "$ADDON/run-haos.sh" | grep -vE '"\$\{AS_(DBUS|AVAHI|PROXY|ATVLOADLY)\[@\]\}"'
}
check "run-haos.sh starts no service without its own user" no_root_services
check "shellcheck usbmuxd-service.sh" shellcheck -s bash "$ADDON/usbmuxd-service.sh"
check "shellcheck usbmuxd-init.sh" shellcheck -s sh "$ADDON/usbmuxd-init.sh"
check "nothing proxies to or probes a backend TCP port" \
  bash -c "! grep -En 'BACKEND_PORT|backend-port|127\.0\.0\.1:\{\{|http://127\.0\.0\.1' '$ADDON'/run-haos.sh '$FUNCTIONS' '$ADDON'/healthcheck.sh '$ADDON'/*.template '$ADDON'/*.py"
check "shellcheck repository scripts" bash -c "shellcheck -s bash '$ROOT'/scripts/*.sh '$ROOT'/tests/unit/*.sh '$ROOT'/tests/integration/*.sh"
check "config.yaml parses" python3 -I -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$ADDON/config.yaml"
check "translations parse" python3 -I -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$ADDON/translations/en.yaml"
VERSION="$(python3 -I -c "import yaml,sys; print(yaml.safe_load(open(sys.argv[1]))['version'])" "$ADDON/config.yaml")"
check "version is not hard-coded in the Dockerfile" grep -q '^ARG BUILD_VERSION=dev$' "$ADDON/Dockerfile"
check "image labels carry the source commit, version and licence" bash -c "grep -q 'org.opencontainers.image.revision=\"\${BUILD_REVISION}\"' '$ADDON/Dockerfile' && grep -q 'org.opencontainers.image.licenses=' '$ADDON/Dockerfile'"
helpers_copied() {
  local name missing=0
  while IFS= read -r name; do
    grep -q "^COPY .*$name" "$ADDON/Dockerfile" && [[ -f "$ADDON/$name" ]] || { echo "not in the image: $name"; missing=1; }
  done < <(grep -ohE '/usr/local/share/atvloadly/[A-Za-z0-9._-]+' "$ADDON/run-haos.sh" "$FUNCTIONS" "$ADDON/healthcheck.sh" | xargs -n1 basename | sort -u)
  return "$missing"
}
check "every helper the start script uses is copied into the image" helpers_copied
functions_used() {
  local name unused=0
  while IFS= read -r name; do
    # Not grep -q: it stops reading early, which pipefail counts as a failure.
    [[ "$(cat "$ADDON/run-haos.sh" "$FUNCTIONS" | grep -vE "^(#|$name\(\))" | grep -cw "$name")" != 0 ]] \
      || { echo "never called: $name"; unused=1; }
  done < <(sed -nE 's/^([a-z_0-9]+)\(\) \{.*/\1/p' "$FUNCTIONS")
  return "$unused"
}
check "run-haos.sh calls every check in functions.sh" functions_used
templates_copied() {
  local name missing=0
  while IFS= read -r name; do
    grep -q "^COPY .*$name.* /etc/atvloadly/" "$ADDON/Dockerfile" && [[ -f "$ADDON/$name" ]] || { echo "not in the image: $name"; missing=1; }
  done < <(grep -ohE '/etc/atvloadly/[A-Za-z0-9._-]+' "$ADDON/run-haos.sh" | xargs -n1 basename | sort -u)
  return "$missing"
}
check "every Nginx template the start script uses is copied into the image" templates_copied
check "package-local.sh builds the local tarball" bash -c "out=\$(bash '$ROOT/scripts/package-local.sh' '$WORK/pkg') && [[ -s \"\${out##*  }\" ]]"
check "version is not hard-coded in run-haos.sh" bash -c "! grep -Eq 'v[0-9]+\.[0-9]+\.[0-9]+ secure-Ingress' '$ADDON/run-haos.sh'"
check "CHANGELOG starts with $VERSION" bash -c "grep -m1 '^## ' '$ADDON/CHANGELOG.md' | grep -q '^## $VERSION '"
check "config.yaml declares a prebuilt image per arch" grep -q '^image: "ghcr.io/[a-z0-9-]*/atvloadly-haos-{arch}"$' "$ADDON/config.yaml"
check "every option has a schema entry and a translation" python3 -I - "$ADDON" <<'PY_OPTS'
import sys, yaml
addon = sys.argv[1]
cfg = yaml.safe_load(open(f"{addon}/config.yaml"))
tr = yaml.safe_load(open(f"{addon}/translations/en.yaml"))["configuration"]
assert set(cfg["options"]) == set(cfg["schema"]) == set(tr), (set(cfg["options"]) ^ set(cfg["schema"]), set(cfg["options"]) ^ set(tr))
assert set(cfg["arch"]) == {"amd64", "aarch64"}, cfg["arch"]
PY_OPTS

echo "== Python unit tests"
PY_TESTS=(python3 -I)
[[ -z "${COVERAGE_PYTHON:-}" ]] || PY_TESTS=("$COVERAGE_PYTHON" -I -m coverage run "--rcfile=$HERE/coverage.ini")
check "repo_tool, render-runtime-config and checkers (unittest)" "${PY_TESTS[@]}" -m unittest discover -s "$HERE"

echo "== Integration test script"
# CI runs that script as an ordinary user, who can't read /data once the app has
# started.
it_no_host_reads() {
  ! sed '1,/^log "Start /d' "$ROOT/tests/integration/run-integration.sh" \
    | grep -nE '(<|>|\b(cat|cp|jq|grep|stat|ls|chmod|chown|python3)\b[^|]*) *"\$(DATA|UPGRADE_DATA)/'
}
check "it doesn't touch the app's data folder from the host once the app has started" it_no_host_reads

echo "== Sensitive files under /data (harden-data.sh)"
check "shellcheck harden-data.sh" shellcheck -s bash "$ADDON/harden-data.sh"
check "run-haos.sh restricts the data folder with harden-data.sh before anything starts" \
  grep -qx "bash /usr/local/share/atvloadly/harden-data.sh /data || fail 'The data folder could not be locked down (see above)'" "$ADDON/run-haos.sh"
# The image's accounts, without adding them to this machine.
cp /etc/passwd "$WORK/passwd"; cp /etc/group "$WORK/group"
printf 'atvloadly:x:10533:10533::/:/bin/false\nusbmux:x:10534:10534::/:/bin/false\n' >> "$WORK/passwd"
printf 'atvloadly:x:10533:\nusbmux:x:10534:atvloadly\n' >> "$WORK/group"
with_accounts() {
  unshare --mount bash -c 'mount --bind "$1" /etc/passwd && mount --bind "$2" /etc/group && shift 2 && exec "$@"' \
    bash "$WORK/passwd" "$WORK/group" "$@"
}
hd_run() { with_accounts bash "$ADDON/harden-data.sh" "$HD/data" > "$WORK/hd.out" 2>&1; }
check "the accounts have the same numbers in the image" bash -c "grep -q -- '--uid 10533 --gid atvloadly' '$ADDON/Dockerfile' \
  && grep -q -- '--uid 10534 --gid usbmux' '$ADDON/Dockerfile' && grep -q -- '--gid 10533 atvloadly' '$ADDON/Dockerfile' && grep -q -- '--gid 10534 usbmux' '$ADDON/Dockerfile'"
hd_setup() {
  HD="$WORK/hd"; rm -rf "$HD"; mkdir -p "$HD/data/PlumeImpactor/pairing_files" "$HD/data/lockdown" "$HD/data/keys" "$HD/elsewhere/pairing_files"
  mkdir -p "$HD/data/ipa/app1"
  for f in data/options.json data/machine-id data/app.db data/settings.json data/app.log data/ipa/app1/a.ipa \
           data/config.yaml data/PlumeImpactor/accounts.json data/PlumeImpactor/pairing_files/tv.plist \
           data/lockdown/tv.plist data/keys/signing-identity.key elsewhere/accounts.json elsewhere/pairing_files/tv.plist; do
    echo secret > "$HD/$f"; chmod 0644 "$HD/$f"
  done
  chmod 0755 "$HD/data" "$HD/data/PlumeImpactor" "$HD/data/PlumeImpactor/pairing_files" "$HD/data/lockdown" "$HD/data/keys"
}
hd_untouched() { [[ "$(stat -c %a "$HD/elsewhere/accounts.json") $(stat -c %a "$HD/elsewhere/pairing_files/tv.plist")" == '644 644' ]]; }
hd_state() { (cd "$HD/data" && stat -c '%n %u:%g %a' "$@" | tr '\n' ' '); }
hd_ok() {
  hd_setup
  chmod 0777 "$HD/data/ipa"
  hd_run || return 1
  [[ "$(hd_state . options.json config.yaml machine-id)" == '. 0:10533 1771 options.json 0:0 600 config.yaml 0:0 600 machine-id 0:0 600 ' ]] &&
  [[ "$(hd_state lockdown lockdown/tv.plist)" == 'lockdown 10534:10534 770 lockdown/tv.plist 10534:10534 640 ' ]] &&
  [[ "$(hd_state PlumeImpactor PlumeImpactor/accounts.json PlumeImpactor/pairing_files PlumeImpactor/pairing_files/tv.plist)" \
     == 'PlumeImpactor 10533:10533 700 PlumeImpactor/accounts.json 10533:10533 600 PlumeImpactor/pairing_files 10533:10533 700 PlumeImpactor/pairing_files/tv.plist 10533:10533 600 ' ]] &&
  [[ "$(hd_state keys keys/signing-identity.key app.db settings.json)" \
     == 'keys 10533:10533 700 keys/signing-identity.key 10533:10533 600 app.db 10533:10533 600 settings.json 10533:10533 600 ' ]] &&
  [[ "$(hd_state app.log ipa ipa/app1/a.ipa)" == 'app.log 10533:10533 600 ipa 10533:10533 700 ipa/app1/a.ipa 10533:10533 644 ' ]]
}
hd_again() {  # a second start changes nothing
  local before
  before="$(cd "$HD/data" && find . -printf '%p %u:%g %m\n' | sort)"
  hd_run && [[ "$(cd "$HD/data" && find . -printf '%p %u:%g %m\n' | sort)" == "$before" ]]
}
hd_new_install() {
  HD="$WORK/hd"; rm -rf "$HD"; mkdir -p "$HD/data"; echo '{}' > "$HD/data/options.json"
  hd_run && [[ "$(hd_state . lockdown options.json)" == '. 0:10533 1771 lockdown 10534:10534 770 options.json 0:0 600 ' ]]
}
hd_other_links() {  # links elsewhere under /data change hands, their targets don't
  hd_setup
  ln -s "$HD/elsewhere/accounts.json" "$HD/data/ipa/link"; ln -s "$HD/elsewhere" "$HD/data/linked-folder"
  hd_run && [[ "$(hd_state ipa/link linked-folder)" == 'ipa/link 10533:10533 777 linked-folder 10533:10533 777 ' ]] && hd_untouched \
    && [[ "$(stat -c %u "$HD/elsewhere" "$HD/elsewhere/accounts.json" | tr '\n' ' ')" == '0 0 ' ]]
}
hd_readers() {  # hd_readers <account> <file it can read>...
  local who="$1" f got=''; shift
  chmod 0711 "$WORK" "$HD"
  for f in options.json config.yaml machine-id app.db settings.json keys/signing-identity.key PlumeImpactor/accounts.json \
           PlumeImpactor/pairing_files/tv.plist lockdown/tv.plist ipa/app1/a.ipa; do
    with_accounts setpriv --reuid="$who" --regid="$who" --init-groups --inh-caps=-all --bounding-set=-all -- \
      cat "$HD/data/$f" >/dev/null 2>&1 && got+="$f "
  done
  [[ "$got" == "${*:+$* }" ]]
}
hd_refused() {  # hd_refused <what to replace with a link> <its target> <message>
  hd_setup
  rm -rf "${HD:?}/data/$1"; ln -s "$HD/$2" "$HD/data/$1"
  ! hd_run && grep -qF "$3" "$WORK/hd.out" && hd_untouched
}
hd_link_inside_records() {
  hd_setup
  ln -s "$HD/elsewhere/pairing_files/tv.plist" "$HD/data/PlumeImpactor/pairing_files/other.plist"
  hd_run && grep -q 'Leaving the symlink(s)' "$WORK/hd.out" && hd_untouched
}
hd_hard_link() {  # what atvloadly could leave behind on a host with fs.protected_hardlinks off
  hd_setup
  ln "$HD/data/options.json" "$HD/data/ipa/left-behind"
  hd_run && [[ "$(stat -c '%u:%g %a' "$HD/data/options.json")" == '0:0 600' ]]
}
check "harden-data: everything gets its owner and permissions" hd_ok
check "harden-data: a second start changes nothing" hd_again
check "harden-data: atvloadly can read its data, not the options, saved config or machine ID" hd_readers atvloadly app.db settings.json \
  keys/signing-identity.key PlumeImpactor/accounts.json PlumeImpactor/pairing_files/tv.plist lockdown/tv.plist ipa/app1/a.ipa
check "harden-data: usbmuxd's account can read its own pairing records and nothing else" hd_readers usbmux lockdown/tv.plist
check "harden-data: another service's account can read nothing" hd_readers www-data
check "harden-data: a new install gets a folder for usbmuxd's records" hd_new_install
check "harden-data: links elsewhere are never followed" hd_other_links
check "harden-data: a hard link to the options doesn't give them away" hd_hard_link
check "harden-data: a symlinked PlumeImpactor folder stops it before accounts.json is touched" \
  hd_refused PlumeImpactor elsewhere 'Sensitive directory must not be a symlink'
check "harden-data: a symlinked pairing_files folder stops it" \
  hd_refused PlumeImpactor/pairing_files elsewhere/pairing_files 'must not be a symlink'
check "harden-data: a symlinked accounts.json stops it" \
  hd_refused PlumeImpactor/accounts.json elsewhere/accounts.json 'Sensitive file must not be a symlink'
check "harden-data: a symlinked lockdown folder stops it" hd_refused lockdown elsewhere/pairing_files 'must not be a symlink'
check "harden-data: a link inside a pairing folder is left alone, and so is its target" hd_link_inside_records
check "harden-data: a link among the signing keys stops it" \
  hd_refused keys/signing-identity.key elsewhere/accounts.json 'Symlink present in protected signing directory'
hd_parent_link_only() {
  hd_setup
  mkdir -p "$HD/elsewhere/deep"; echo secret > "$HD/elsewhere/deep/accounts.json"; chmod 0644 "$HD/elsewhere/deep/accounts.json"
  rm -rf "${HD:?}/data/PlumeImpactor"; mkdir -p "$HD/data/PlumeImpactor"; ln -s "$HD/elsewhere/deep" "$HD/data/PlumeImpactor/pairing_files"
  ! hd_run && [[ "$(stat -c %a "$HD/elsewhere/deep/accounts.json")" == 644 ]]
}
check "harden-data: nothing under a symlinked folder is changed" hd_parent_link_only

echo "== OS package upgrade at build time (stub apt and dpkg)"
check "shellcheck upgrade-os-packages.sh" shellcheck -s sh "$ADDON/upgrade-os-packages.sh"
# Stand-ins for dpkg-query, apt-get, apt-cache and apt-mark:
#   installed  status<TAB>name<TAB>version
#   archive    name<TAB>version, only what is still published
#   held       names apt-mark has held
#   keepback   names apt-get upgrade leaves alone
# IGNORE_HOLDS=1 upgrades held packages anyway.
mkdir -p "$WORK/upg/bin" "$WORK/upg/lists"
cat > "$WORK/upg/bin/dpkg-query" <<'STUB'
#!/usr/bin/env bash
if [[ "$3" == *Status-Abbrev* ]]; then
  awk -F '\t' '{ printf "%s \t%s\t%s\n", $1, $2, $3 }' "$UPG/installed"
else
  awk -F '\t' -v p="$4" '$2 == p && $1 == "ii" { printf "%s", $3; found = 1 } END { exit !found }' "$UPG/installed"
fi
STUB
cat > "$WORK/upg/bin/apt-cache" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  madison)
    awk -F '\t' -v p="$2" '$1 == p { printf " %s | %s | http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n", $1, $2 }' "$UPG/archive" ;;
  policy)
    newest="$(awk -F '\t' -v p="$2" '$1 == p { v = $2 } END { print v }' "$UPG/archive")"
    [[ -n "$newest" ]] || newest="$(awk -F '\t' -v p="$2" '$2 == p { print $3 }' "$UPG/installed")"
    printf '%s:\n  Installed: x\n  Candidate: %s\n' "$2" "${newest:-(none)}" ;;
esac
STUB
cat > "$WORK/upg/bin/apt-mark" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  hold) shift; printf '%s\n' "$@" >> "$UPG/held" ;;
  unhold) shift; : > "$UPG/held" ;;
esac
STUB
cat > "$WORK/upg/bin/apt-get" <<'STUB'
#!/usr/bin/env bash
args=" $* "
if [[ "$args" == *" upgrade "* ]]; then
  while IFS=$'\t' read -r st name ver; do
    newest="$(awk -F '\t' -v p="$name" '$1 == p { v = $2 } END { print v }' "$UPG/archive")"
    held=false
    grep -qxF "$name" "$UPG/held" && [[ "${IGNORE_HOLDS:-}" != 1 ]] && held=true
    grep -qxF "$name" "$UPG/keepback" && held=true
    if [[ "$st" == ii && -n "$newest" && "$held" == false ]]; then
      ver="$newest"
    fi
    printf '%s\t%s\t%s\n' "$st" "$name" "$ver"
  done < "$UPG/installed" > "$UPG/installed.new"
  mv "$UPG/installed.new" "$UPG/installed"
fi
exit 0
STUB
chmod +x "$WORK/upg/bin/"*
upg_setup() {
  rm -rf "$WORK/upg/state" "$WORK/upg/held"; : > "$WORK/upg/held"; : > "$WORK/upg/keepback"
  # libc6 3.8 is no longer in the archive, libusb is an upstream build with the same
  # name as an Ubuntu package, and vendor-tool is in no apt source.
  printf 'ii\tlibc6\t2.35-0ubuntu3.8\nii\tdpkg\t1.21.1ubuntu2.6\nii\tlibusb\t1.0.26-1\nii\tusbmuxd2\t1.0.0-1\nii\tvendor-tool\t0.1\nrc\told-pkg\t1.0\n' > "$WORK/upg/installed"
  printf 'libc6\t2.35-0ubuntu3\nlibc6\t2.35-0ubuntu3.9\ndpkg\t1.21.1ubuntu2.6\ndpkg\t1.21.1ubuntu2.7\nlibusb\t1.0.27-1\n' > "$WORK/upg/archive"
  printf '# comment\nlibusb\n  usbmuxd2  # trailing comment\nlibplist\n' > "$WORK/upg/own"
  touch "$WORK/upg/lists/partial"
}
upg() { PATH="$WORK/upg/bin:$PATH" UPG="$WORK/upg" APT_LISTS="$WORK/upg/lists" sh "$ADDON/upgrade-os-packages.sh" "$WORK/upg/state" "${UPG_OWN:-$WORK/upg/own}" nginx jq; }
upg_ok() {
  upg_setup
  upg > "$WORK/upg/out" 2>&1 || return 1
  [[ "$(cat "$WORK/upg/state/upstream-packages.tsv")" == $'dpkg\t1.21.1ubuntu2.6\nlibc6\t2.35-0ubuntu3.8\nlibusb\t1.0.26-1\nusbmuxd2\t1.0.0-1\nvendor-tool\t0.1' ]] || return 1
  [[ "$(cat "$WORK/upg/state/held-packages.tsv")" == $'libusb\t1.0.26-1\tlisted as upstream\'s own build\nusbmuxd2\t1.0.0-1\tlisted as upstream\'s own build\nvendor-tool\t0.1\tno apt source offers a package of this name' ]] || return 1
  [[ ! -s "$WORK/upg/state/kept-back.tsv" ]] || return 1
  grep -q $'dpkg\t1.21.1ubuntu2.7' "$WORK/upg/installed" && grep -q $'libusb\t1.0.26-1' "$WORK/upg/installed" \
    && grep -q "note: libplist is listed as upstream's own build but isn't installed" "$WORK/upg/out" \
    && grep -q "held vendor-tool 0.1: no apt source offers a package of this name" "$WORK/upg/out" \
    && [[ ! -e "$WORK/upg/lists/partial" ]] && [[ ! -s "$WORK/upg/held" ]]
}
upg_superseded() {
  # A superseded version isn't in the archive, but is still Ubuntu's.
  upg_setup
  upg > "$WORK/upg/out" 2>&1 && grep -q $'libc6\t2.35-0ubuntu3.9' "$WORK/upg/installed" \
    && ! grep -q '^libc6' "$WORK/upg/state/held-packages.tsv"
}
upg_kept_back() {
  upg_setup
  echo dpkg > "$WORK/upg/keepback"
  upg > "$WORK/upg/out" 2>&1 && [[ "$(cat "$WORK/upg/state/kept-back.tsv")" == $'dpkg\t1.21.1ubuntu2.6\t1.21.1ubuntu2.7' ]] \
    && grep -q 'dpkg 1.21.1ubuntu2.6 (candidate 1.21.1ubuntu2.7)' "$WORK/upg/out"
}
upg_hold_broken() {
  upg_setup
  ! IGNORE_HOLDS=1 upg > "$WORK/upg/out" 2>&1 && grep -q "upstream's own build of libusb changed from 1.0.26-1 to 1.0.27-1" "$WORK/upg/out"
}
upg_no_list() {
  upg_setup
  ! UPG_OWN="$WORK/upg/missing" upg > "$WORK/upg/out" 2>&1 && grep -q "can't read the list of upstream's own builds" "$WORK/upg/out" || return 1
  printf '# nothing\n' > "$WORK/upg/empty"
  ! UPG_OWN="$WORK/upg/empty" upg > "$WORK/upg/out" 2>&1 && grep -q "is empty" "$WORK/upg/out"
}
check "upgrade: Ubuntu packages are updated, upstream's own and unoffered builds are held, the old list is kept" upg_ok
check "upgrade: a superseded Ubuntu version (no longer in the archive) is upgraded, not held" upg_superseded
check "upgrade: a package apt keeps back is reported with its candidate" upg_kept_back
check "upgrade: the build fails if one of upstream's own builds changes anyway" upg_hold_broken
check "upgrade: a missing or empty list of upstream's own builds fails the build" upg_no_list
check "upgrade: the repo's list names upstream's usbmuxd2 packages" \
  bash -c "for p in libusb libgeneral libplist libtatsu libimobiledevice-glue libusbmuxd libimobiledevice usbmuxd2; do grep -qx \"\$p\" '$ADDON/upstream-own-builds.txt' || exit 1; done"

echo "== Migration script (stub docker)"
# With a docker that runs the helper locally.
mkdir -p "$WORK/mig/bin" "$WORK/mig/sv/apps/data/local_atvloadly" "$WORK/mig/sv/apps/data/new_atvloadly" "$WORK/mig/sv/share"
python3 -I -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute("CREATE TABLE t (x)"); c.commit(); c.close()' \
  "$WORK/mig/sv/apps/data/local_atvloadly/app.db"
# START_DURING_COPY names an app that starts once the copy has run. DOCKER_PS_FAIL
# makes docker ps fail from the start (initial) or after the copy (final).
cat > "$WORK/mig/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  ps)
    [[ "${DOCKER_PS_FAIL:-}" == initial ]] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
    [[ "${DOCKER_PS_FAIL:-}" == final && -e "$MIG_ROOT/.copied" ]] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
    printf '%s\n' ${RUNNING_APPS:-}
    [[ -n "${START_DURING_COPY:-}" && -e "$MIG_ROOT/.copied" ]] && printf '%s\n' "$START_DURING_COPY"
    true ;;
  inspect) echo helper-image ;;
  run)
    shift
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -e) export "${2?}"; shift 2 ;;
        -v|--entrypoint) shift 2 ;;
        helper-image) shift; break ;;
        *) shift ;;
      esac
    done
    [[ "$ACTION" != migrate || "$APPLY" != true ]] || touch "$MIG_ROOT/.copied"
    SV_ROOT="$MIG_ROOT" exec python3 "$@" ;;
esac
STUB
chmod +x "$WORK/mig/bin/docker"
mig() { PATH="$WORK/mig/bin:$PATH" MIG_ROOT="$WORK/mig/sv" bash "$ROOT/scripts/migrate-local-to-repo.sh" "$@"; }
mig_dry() { mig --to new_atvloadly | grep -q 'Dry run' && [[ ! -e "$WORK/mig/sv/share/atvloadly-migration" ]]; }
mig_running() { ! RUNNING_APPS=app_new_atvloadly mig --to new_atvloadly --apply; }
mig_bad_time() { ! mig --to new_atvloadly --rollback yesterday; }
mig_apply() {
  mig --to new_atvloadly --apply \
    && cmp -s "$WORK/mig/sv/apps/data/local_atvloadly/app.db" "$WORK/mig/sv/apps/data/new_atvloadly/app.db"
}
check "migration: dry run succeeds and changes nothing" mig_dry
check "migration: refuses while an app is running" mig_running
check "migration: rejects a malformed rollback time" mig_bad_time
kept_folders() { find "$WORK/mig/sv/apps/data" -maxdepth 1 -name 'new_atvloadly.pre-migration-*' | wc -l; }
mig_started_meanwhile() {
  local db="$WORK/mig/sv/apps/data/new_atvloadly/app.db" before kept
  before="$(sha256sum < "$db")"
  kept="$(kept_folders)"
  sleep 1  # a new migration time, so this run's archive name differs
  ! START_DURING_COPY=app_new_atvloadly mig --to new_atvloadly --apply 2>"$WORK/mig/err" \
    && grep -q 'Nothing in the target was changed' "$WORK/mig/err" \
    && [[ "$(sha256sum < "$db")" == "$before" && "$(kept_folders)" == "$kept" ]]
}
check "migration: --apply copies the database into the target" mig_apply
rm -f "$WORK/mig/sv/.copied"
printf 'changed' >> "$WORK/mig/sv/apps/data/new_atvloadly/options.json"
check "migration: an app started during the copy stops it before the swap" mig_started_meanwhile
archives() { find "$WORK/mig/sv/share" -name '*.tar.gz' | wc -l; }
mig_ps_fails() {  # mig_ps_fails initial|final
  local target="$WORK/mig/sv/apps/data/new_atvloadly" before kept arch inode
  rm -f "$WORK/mig/sv/.copied"
  before="$(sha256sum < "$target/app.db")"; kept="$(kept_folders)"; arch="$(archives)"
  inode="$(stat -c %i "$target")"
  sleep 1  # a new migration time
  ! DOCKER_PS_FAIL="$1" mig --to new_atvloadly --apply 2>"$WORK/mig/err" || return 1
  grep -q 'cannot confirm both apps are stopped' "$WORK/mig/err" || return 1
  [[ "$(stat -c %i "$target")" == "$inode" ]] || return 1
  [[ "$(sha256sum < "$target/app.db")" == "$before" && "$(kept_folders)" == "$kept" ]] || return 1
  ! compgen -G "$WORK/mig/sv/apps/data/new_atvloadly.migrating-*" >/dev/null || return 1
  if [[ "$1" == initial ]]; then
    [[ "$(archives)" == "$arch" && ! -e "$WORK/mig/sv/.copied" ]]
  else
    grep -q 'Nothing in the target was changed' "$WORK/mig/err"
  fi
}
check "migration: docker ps failing at the start refuses before anything runs" mig_ps_fails initial
check "migration: docker ps failing at the final check stops before the swap" mig_ps_fails final
mig_apply_again() { sleep 1; rm -f "$WORK/mig/sv/.copied"; mig_apply; }
check "migration: a normal --apply still works afterwards" mig_apply_again

echo "== Vulnerability scan script (stub trivy and docker)"
# TRIVY_FAIL fails the scanner, TRIVY_EMPTY makes it write {}, SBOM_OF names another
# image in the SBOM.
mkdir -p "$WORK/scan/bin"
cat > "$WORK/scan/bin/trivy" <<'STUB'
#!/usr/bin/env bash
[[ -z "${TRIVY_FAIL:-}" ]] || { echo "FATAL failed to download vulnerability DB" >&2; exit 1; }
out="" fmt="" ref=""
while [[ $# -gt 0 ]]; do
  case "$1" in --output) out="$2"; shift 2 ;; --format) fmt="$2"; shift 2 ;; --*) [[ "$1" == --quiet ]] && shift || shift 2 ;; *) ref="$1"; shift ;; esac
done
if [[ "$fmt" == cyclonedx ]]; then
  printf '{"bomFormat":"CycloneDX","metadata":{"component":{"type":"container","name":"%s"}},"components":[]}\n' "${SBOM_OF:-$ref}" > "$out"
  exit 0
fi
[[ -z "${TRIVY_EMPTY:-}" ]] || { echo '{}' > "$out"; exit 0; }
printf '%s' '{"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"CreatedAt":"2026-12-17T10:00:00Z",' > "$out"
printf '"ArtifactName":"%s","ArtifactType":"container_image",' "$ref" >> "$out"
printf '%s\n' '"Metadata":{"DiffIDs":["sha256:base","sha256:app"],"ImageConfig":{"architecture":"amd64"}},"Results":[{"Target":"img (debian 12)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-0000-0009","PkgName":"curl","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH","Layer":{"DiffID":"sha256:app"}}]}]}' >> "$out"
STUB
printf '#!/usr/bin/env bash\necho %s\n' "'{\"linux/amd64\":{\"rootfs\":{\"diff_ids\":[\"sha256:base\"]}}}'" > "$WORK/scan/bin/docker"
chmod +x "$WORK/scan/bin/trivy" "$WORK/scan/bin/docker"
scan() { PATH="$WORK/scan/bin:$PATH" GITHUB_STEP_SUMMARY="$WORK/scan/summary-$1.md" bash "$ROOT/scripts/scan-image.sh" atv:test linux/amd64 amd64 "$WORK/scan/$1"; }
scan_ok() {
  scan ok >/dev/null && [[ -s "$WORK/scan/ok/sbom-amd64.cdx.json" ]] \
    && grep -q "| Added by this app's layers | 0 | 1 |" "$WORK/scan/summary-ok.md"
}
scan_down() {
  TRIVY_FAIL=1 GITHUB_ACTIONS=true scan down > "$WORK/scan/down.out" && grep -q '::error title=Vulnerability scan (amd64)::vulnerability scan failed' "$WORK/scan/down.out" \
    && grep -q 'Scanner problem' "$WORK/scan/summary-down.md"
}
gate() { python3 -I "$ROOT/scripts/trivy_report.py" gate "$WORK/scan/$1/scan-amd64.json" --exceptions "$ROOT/.github/scan-exceptions.json"; }
gate_fails() { ! gate "$1"; }
check "scan: report, SBOM and origin summary from the scanner's output" scan_ok
check "scan: the gate fails on the fixable high finding the app adds" gate_fails ok
gate_allowed() {
  printf '[{"id":"CVE-0000-0009","package":"curl","expires":"2099-01-01","reason":"test"}]' > "$WORK/scan/allow.json"
  python3 -I "$ROOT/scripts/trivy_report.py" gate "$WORK/scan/ok/scan-amd64.json" --exceptions "$WORK/scan/allow.json"
}
check "scan: the same complete report passes with an exact exception (control)" gate_allowed
check "scan: a scanner failure is reported as an error but does not fail the step" scan_down
check "scan: the gate fails when the scanner failed" gate_fails down
scan_empty() { TRIVY_EMPTY=1 scan empty >/dev/null && grep -q 'not a clean result\|Scanner problem' "$WORK/scan/summary-empty.md" && ! grep -q 'No known vulnerabilities' "$WORK/scan/summary-empty.md"; }
check "scan: an empty report is an incomplete scan, never zero findings" scan_empty
check "scan: the gate fails on an empty report" gate_fails empty
scan_other_sbom() { SBOM_OF=other:image scan sbom >/dev/null && grep -q "the SBOM is of 'other:image'" "$WORK/scan/summary-sbom.md"; }
check "scan: an SBOM of another image is reported" scan_other_sbom

echo "== Upstream entrypoint contract"
EP_CHECK="$ADDON/check-upstream-entrypoint.sh"
check "entrypoint (upstream v0.9.3) meets the contract" sh "$EP_CHECK" "$FIXTURES/entrypoint-upstream-v0.9.3.sh"
check "entrypoint (upstream v0.9.1, no CONFIG_FILE) fails the build" bash -c "! sh '$EP_CHECK' '$FIXTURES/entrypoint-upstream-v0.9.1.sh' 2>/dev/null"
ep_variant() {  # ep_variant <name> <sed expression or "prepend:<line>" or "append:<line>">
  local out="$WORK/ep-$1.sh"
  case "$2" in
    prepend:*) { printf '%s\n' "${2#prepend:}"; cat "$FIXTURES/entrypoint-upstream-v0.9.3.sh"; } > "$out" ;;
    append:*) { cat "$FIXTURES/entrypoint-upstream-v0.9.3.sh"; printf '%s\n' "${2#append:}"; } > "$out" ;;
    *) sed -e "$2" "$FIXTURES/entrypoint-upstream-v0.9.3.sh" > "$out" ;;
  esac
  cmp -s "$out" "$FIXTURES/entrypoint-upstream-v0.9.3.sh" && { echo "variant $1 did not change the fixture"; return 1; }
  ! sh "$EP_CHECK" "$out" 2>/dev/null
}
check "entrypoint without exec fails the build" ep_variant noexec 's#^exec /usr/bin/atvloadly#/usr/bin/atvloadly#'
check "entrypoint with another CONFIG_FILE default fails the build" ep_variant otherdefault 's#CONFIG_FILE:-/data/config.yaml#CONFIG_FILE:-/data/other.yaml#'
check "entrypoint with a fixed config path fails the build" ep_variant fixed 's#"${CONFIG_FILE:-/data/config.yaml}"#/data/config.yaml#'
check "entrypoint that passes its own listen address fails the build" ep_variant listen 's#\(CONFIG_FILE:-/data/config.yaml}"\)#\1 --listen-addr 0.0.0.0#'
check "entrypoint that passes --debug fails the build" ep_variant debug 's#\(CONFIG_FILE:-/data/config.yaml}"\)#\1 --debug#'
check "entrypoint that passes a second config fails the build" ep_variant twoconfigs 's#server -p#server -c /data/x.yaml -p#'
check "entrypoint that sets CONFIG_FILE fails the build" ep_variant setconfig 'prepend:CONFIG_FILE=/data/config.yaml'
check "entrypoint that exports LISTEN_ADDR fails the build" ep_variant setlisten 'prepend:export LISTEN_ADDR=0.0.0.0'
check "entrypoint that defaults MCP_TOKEN fails the build" ep_variant setmcp 'prepend:: "${MCP_TOKEN:=x}"'
check "entrypoint with two server lines fails the build" ep_variant twoservers 'append:/usr/bin/atvloadly server -c /data/config.yaml'
check "Dockerfile checks the upstream entrypoint" grep -q 'check-upstream-entrypoint.sh /entrypoint.sh' "$ADDON/Dockerfile"
EP="$FIXTURES/entrypoint-upstream-v0.9.3.sh" MUX_INIT="$FIXTURES/usbmuxd-init-upstream-v0.9.3.sh"
check "usbmuxd init script (upstream v0.9.3) is the one replaced" sh "$EP_CHECK" "$EP" "$MUX_INIT"
mux_variant() {  # mux_variant <name> <sed expression>
  sed -e "$2" "$MUX_INIT" > "$WORK/mux-$1.sh"
  ! cmp -s "$WORK/mux-$1.sh" "$MUX_INIT" && ! sh "$EP_CHECK" "$EP" "$WORK/mux-$1.sh" 2>/dev/null
}
check "usbmuxd init script with another option fails the build" mux_variant option 's/--nousb/--nousb --debug/'
check "usbmuxd init script with another program fails the build" mux_variant program 's#/usr/sbin/usbmuxd#/usr/sbin/netmuxd#'
check "usbmuxd init script that starts it another way fails the build" mux_variant start 's/--daemonize/--daemonize --user root/'
check "usbmuxd init script that adds options later fails the build" mux_variant later '$a DAEMON_OPTS="$DAEMON_OPTS --debug"'
check "a missing usbmuxd init script fails the build" bash -c "! sh '$EP_CHECK' '$EP' '$WORK/none' 2>/dev/null"
sed 's#^/etc/init.d/usbmuxd start#/usr/sbin/usbmuxd --daemonize#' "$EP" > "$WORK/ep-mux.sh"
check "an entrypoint that starts usbmuxd itself fails the build" bash -c "! cmp -s '$WORK/ep-mux.sh' '$EP' && ! sh '$EP_CHECK' '$WORK/ep-mux.sh' '$MUX_INIT' 2>/dev/null"
check "Dockerfile checks upstream's usbmuxd init script before replacing it" \
  bash -c "grep -A1 'check-upstream-entrypoint.sh /entrypoint.sh /etc/init.d/usbmuxd' '$ADDON/Dockerfile' | grep -q 'install -m 0755 /usr/local/share/atvloadly/usbmuxd-init.sh /etc/init.d/usbmuxd'"
check "usbmuxd-service.sh starts it with upstream's options" grep -q '"$DAEMON" --daemonize --nousb --user "$USER_NAME"' "$ADDON/usbmuxd-service.sh"

echo "== The usbmuxd request script"
MUX="$WORK/mux"; mkdir -p "$MUX"; mkfifo "$MUX/request"
sed "s#^DIR=.*#DIR=$MUX#; s#^WAIT_SECONDS=.*#WAIT_SECONDS=2#" "$ADDON/usbmuxd-init.sh" > "$WORK/usbmuxd-init.sh"
mux_client() { timeout 10 sh "$WORK/usbmuxd-init.sh" "$@"; }
mux_service() {  # mux_service <state afterwards>: takes one request, as usbmuxd-service.sh would
  ( IFS= read -r line < "$MUX/request"; printf '%s\n' "$line" > "$MUX/seen"; [[ -z "$1" ]] || echo "$1" > "$MUX/state" ) &
  PIDS+=($!)
}
echo '1 ok' > "$MUX/state"
check "start: succeeds when usbmuxd is up" mux_client start
echo '1 failed' > "$MUX/state"
check "start: fails when it isn't" bash -c "! timeout 10 sh '$WORK/usbmuxd-init.sh' start"
echo '1 ok' > "$MUX/state"; mux_service '2 ok'
check "restart: asks once and waits for the new start" mux_client restart
check "restart: the request is one word" grep -qx restart "$MUX/seen"
mux_service '3 failed'
check "restart: reports a start that failed" bash -c "! timeout 10 sh '$WORK/usbmuxd-init.sh' restart"
mux_service ''
check "restart: gives up when nothing happens" bash -c "timeout 10 sh '$WORK/usbmuxd-init.sh' restart 2>&1 | grep -q 'not restarted within 2s'"
check "anything else is refused" bash -c "timeout 10 sh '$WORK/usbmuxd-init.sh' stop; [[ \$? == 2 ]]"

echo "== The usbmuxd service"
# Stands in for usbmuxd: opens the socket as root, then runs as the user it is given.
# Like usbmuxd, the command returns once that is done. While $MUX_RUN/stubborn exists,
# a new one ignores SIGTERM. The service finds it by name, so the name is unique:
# another run of these tests would stop it otherwise.
MUX_RUN="$WORK/mux-run"; mkdir -p "$MUX_RUN"; chmod 0711 "$WORK"; chmod 0755 "$MUX_RUN"
MUX_NAME="usbmuxd$$"
cat > "$MUX_RUN/$MUX_NAME" <<PY
#!/usr/bin/python3 -I
import os, pwd, signal, socket, sys, time
path = '$MUX_RUN/socket'
if os.path.exists(path):
    os.unlink(path)
s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen()
if os.path.exists('$MUX_RUN/stubborn'):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
ready, done = os.pipe()
if os.fork():
    os.close(done); os.read(ready, 1); os._exit(0)
user = pwd.getpwnam(sys.argv[sys.argv.index('--user') + 1])
os.setgid(user.pw_gid); os.setuid(user.pw_uid)
os.close(done)
time.sleep(60)
PY
chmod 0755 "$MUX_RUN/$MUX_NAME"
sed -e "s#^DIR=.*#DIR=$MUX_RUN/state-dir#" -e "s#^DAEMON=.*#DAEMON=$MUX_RUN/$MUX_NAME#" -e "s#^SOCKET=.*#SOCKET=$MUX_RUN/socket#" \
  -e 's/^  stop_usbmuxd 10$/  stop_usbmuxd 1/' "$ADDON/usbmuxd-service.sh" > "$WORK/usbmuxd-service.sh"
mux_pid() { pgrep -r S,R,D -u 10534 -x "$MUX_NAME"; }
mux_state() {  # mux_state <what it should become>
  for _ in $(seq 1 50); do [[ "$(cat "$MUX_RUN/state-dir/state" 2>/dev/null)" == "$1" ]] && return 0; sleep 0.1; done
  return 1
}
mux_restart() {  # mux_restart <the state afterwards>: the old usbmuxd is gone and one new one runs
  local old new
  old="$(mux_pid)" && [[ "$old" != *$'\n'* ]] || return 1
  echo restart > "$MUX_RUN/state-dir/request"
  mux_state "$1" && new="$(mux_pid)" && [[ "$new" != *$'\n'* && "$new" != "$old" ]]
}
touch "$MUX_RUN/stubborn"
with_accounts bash "$WORK/usbmuxd-service.sh" > "$WORK/mux.log" 2>&1 &
check "usbmuxd service: starts usbmuxd, which drops to its own user" mux_state '1 ok'
rm "$MUX_RUN/stubborn"
check "usbmuxd service: one that ignores SIGTERM is killed and replaced" mux_restart '2 ok'
check "usbmuxd service: an ordinary one is replaced too" mux_restart '3 ok'
pkill -TERM -f "^bash $WORK/usbmuxd-service.sh"; wait "$!" 2>/dev/null
mux_none() { ! mux_pid; }
check "usbmuxd service: none is left when it stops" mux_none

echo "== AppArmor profile"
if command -v apparmor_parser >/dev/null 2>&1; then
  sed 's/^profile atvloadly /profile d37c76ea_atvloadly /' "$ADDON/apparmor.txt" > "$WORK/d37c76ea_atvloadly"
  check "apparmor.txt compiles once renamed to the slug" apparmor_parser -Q -K -T "$WORK/d37c76ea_atvloadly"
  # os-agent refuses any other name.
  check "it holds the slug's profile and the eight under it" \
    bash -c "[[ \"\$(apparmor_parser -Q -K -T -N '$WORK/d37c76ea_atvloadly' 2>/dev/null | sort | sed 's/^d37c76ea_atvloadly//' | tr '\n' ' ')\" \
      == ' //avahi //dbus //entrypoint //entrypoint//server //entrypoint//server//plumesign //entrypoint//server//usbmuxd_restart //nginx //usbmuxd ' ]]"
  # Home Assistant OS allows 10 s, on slower hardware.
  check "it compiles in under 2 s" timeout 2 apparmor_parser -Q -K -T "$WORK/d37c76ea_atvloadly"
elif [[ "${REQUIRE_APPARMOR:-}" == 1 ]]; then
  bad "apparmor_parser is not installed (REQUIRE_APPARMOR=1)"
else
  echo "SKIP  compiling the AppArmor profile: apparmor_parser is not installed"
fi
check "no derived entrypoint is built or run" bash -c "! grep -rq 'entrypoint-haos-secure' '$ADDON'"

echo "== What the AppArmor profile means for the start"
confined() {  # confined own|atvloadly <require_apparmor> <profile it runs under> <what the log says>
  local out
  out="$(bash -c 'set -Eeuo pipefail; source "$0"; log() { echo "$*"; }; fail() { echo "STOP $*"; exit 1; }
    REQUIRE_APPARMOR="$2" profile="$3" UPSTREAM_PID=1; confinement_of() { echo "$profile"; }
    "check_$1_profile"; echo STARTED' "$FUNCTIONS" "$1" "$2" "$3")"
  grep -qF -- "$4" <<<"$out"
}
for wrong in '' 'docker-default (enforce)' 'd37c76ea_atvloadly (complain)' 'd37c76ea_atvloadly//nginx (enforce)' 'x_atvloadly2 (enforce)'; do
  check "require_apparmor: the start script refuses '${wrong:-no profile}'" confined own true "$wrong" "STOP require_apparmor is on, but this app's own"
  check "without it, '${wrong:-no profile}' is no reason to stop" confined own false "$wrong" STARTED
done
check "require_apparmor: the start script accepts its own profile" confined own true 'd37c76ea_atvloadly (enforce)' STARTED
for wrong in '' 'docker-default (enforce)' 'd37c76ea_atvloadly (enforce)' 'd37c76ea_atvloadly//entrypoint//server (complain)'; do
  check "require_apparmor: atvloadly under '${wrong:-no profile}' stops the app" confined atvloadly true "$wrong" 'STOP require_apparmor is on, but atvloadly runs'
  check "without it, that is a warning" confined atvloadly false "$wrong" WARNING
done
check "atvloadly under its own profile is logged as enforced" \
  confined atvloadly true 'd37c76ea_atvloadly//entrypoint//server (enforce)' "this app's own profile is enforced"

echo "== Avahi configuration edit"
for publish in false true; do
  cp "$FIXTURES/avahi-daemon.conf.sample" "$WORK/avahi.conf"
  for _ in 1 2; do
    IFACE=enp1s0 USE_IPV4=true USE_IPV6=false PUBLISH=$publish \
      bash -c 'set -Eeuo pipefail; source "$0"; AVAHI_CONF="$1"; set_avahi_config' "$FUNCTIONS" "$WORK/avahi.conf" \
      || bad "Avahi config is written (publish=$publish)"
  done
  if [[ $publish == false ]]; then want_dis=yes want_pub=no; else want_dis=no want_pub=yes; fi
  if [[ "$(grep -c '^disable-publishing=' "$WORK/avahi.conf")" == 1 \
     && "$(grep -c '^publish-addresses=' "$WORK/avahi.conf")" == 1 \
     && "$(grep -c '^allow-interfaces=enp1s0$' "$WORK/avahi.conf")" == 1 \
     && "$(grep -c '^use-ipv6=no$' "$WORK/avahi.conf")" == 1 ]] \
     && grep -q "^disable-publishing=$want_dis$" "$WORK/avahi.conf" \
     && grep -q "^publish-addresses=$want_pub$" "$WORK/avahi.conf"; then
    ok "Avahi config correct and idempotent (publish=$publish)"
  else
    bad "Avahi config (publish=$publish)"; cat "$WORK/avahi.conf"
  fi
done

echo "== The isolation check while the app runs"
sed -e 's/^ISOLATION_TIMEOUT=.*/ISOLATION_TIMEOUT=1/' -e "s#/usr/local/share/atvloadly/check-backend.py#$WORK/fake-check.py#" \
  "$FUNCTIONS" > "$WORK/isolation.sh"
# Each check takes the next answer: ok, bad, crash, hang or killed.
cat > "$WORK/fake-check.py" <<'PY'
import os, sys, time
with open(os.environ['ANSWERS'], 'r+') as f:
    answer, _, rest = f.read().partition(' ')
    f.seek(0); f.truncate(); f.write(rest)
if answer == 'bad':
    print('listening on TCP', file=sys.stderr); sys.exit(3)
if answer == 'crash':
    raise RuntimeError('cannot look')
if answer == 'hang':
    time.sleep(30)
if answer == 'killed':
    os.kill(os.getpid(), 9)
PY
isolation_log() {  # isolation_log <answers>
  printf '%s ' "$1" > "$WORK/answers"
  ANSWERS="$WORK/answers" bash -c 'set -Eeuo pipefail; source "$0"
    log() { echo "$*"; }; fail() { echo "STOP $*"; exit 1; }
    UPSTREAM_PID=1 BACKEND_SOCKET=/sock
    for _ in $1; do check_isolation; echo "next in $((ISOLATION_NEXT - SECONDS))"; done; echo RUNNING' "$WORK/isolation.sh" "$1" 2>&1
}
isolation() {  # isolation <answers> <what the log has>...
  local want out
  out="$(isolation_log "$1")" || true; shift
  for want in "$@"; do grep -qF -- "$want" <<<"$out" || return 1; done
}
isolation_quiet() { [[ "$(isolation_log 'ok ok ok')" == $'next in 300\nnext in 300\nnext in 300\nRUNNING' ]]; }
isolation_logged_twice() { [[ "$(isolation_log 'crash crash crash crash crash' | grep -c 'could not finish')" == 2 ]]; }
check "isolation: checked every 300 s, with nothing in the log while it holds" isolation_quiet
check "isolation: one problem is checked again on the next pass, and doesn't stop the app" \
  isolation 'bad' 'checking again: listening on TCP' 'next in 0' RUNNING
check "isolation: a second one does" isolation 'bad bad' 'STOP atvloadly is no longer isolated: listening on TCP'
check "isolation: a problem that is gone the next time doesn't" isolation 'bad ok bad ok' 'Isolation check passing again' RUNNING
check "isolation: a check that crashes doesn't stop the app, however often" \
  isolation 'crash crash crash crash' 'trying again in 60s' 'cannot look' 'next in 60' RUNNING
check "isolation: one that hangs is cut off, and doesn't either" isolation 'hang hang' 'no result within 1s' 'next in 60' RUNNING
check "isolation: a killed check isn't reported as a slow one" isolation 'killed' 'killed before it finished' 'next in 60' RUNNING
check "isolation: that is logged the first and third time only" isolation_logged_twice
check "isolation: an unfinished check between two problems doesn't hide them" \
  isolation 'bad crash bad' 'STOP atvloadly is no longer isolated'

echo "== The HTTP check while the app runs"
sed "s#/usr/local/share/atvloadly/http-health.py#$WORK/fake-http.py#" "$FUNCTIONS" > "$WORK/http.sh"
# Each check takes the next exit status of http-health.py.
cat > "$WORK/fake-http.py" <<'PY'
import os, sys
with open(os.environ['ANSWERS'], 'r+') as f:
    answer, _, rest = f.read().partition(' ')
    f.seek(0); f.truncate(); f.write(rest)
print('answer', answer); sys.exit(int(answer))
PY
http_log() {  # http_log <exit statuses>
  printf '%s ' "$1" > "$WORK/answers"
  ANSWERS="$WORK/answers" bash -c 'set -Eeuo pipefail; source "$0"
    log() { echo "$*"; }; fail() { echo "STOP $*"; exit 1; }; http_state() { echo "state $*"; }
    AS_PROXY=(env) BACKEND_SOCKET=/sock
    for _ in $1; do check_http; echo "next in $((HTTP_NEXT - SECONDS))"; done; echo RUNNING' "$WORK/http.sh" "$1" 2>&1
}
http_check() {  # http_check <exit statuses> <what the log has>...
  local want out
  out="$(http_log "$1")" || true; shift
  for want in "$@"; do grep -qF -- "$want" <<<"$out" || return 1; done
}
http_logged_once() { [[ "$(http_log '3 3 3' | grep -c 'expired signatures')" == 1 ]]; }
check "HTTP: checked every 300 s while atvloadly answers" http_check '0 0' 'state 300 healthy: answer 0' 'next in 300' RUNNING
check "HTTP: a failure is tried again in 60 s" http_check '1' 'state 60 failing 1/3: answer 1' 'next in 60' RUNNING
check "HTTP: three in a row stop the app" http_check '1 1 1' 'STOP atvloadly failed 3 HTTP checks in a row: answer 1'
check "HTTP: an answer in between starts the count again" http_check '1 1 0 1 1' 'passing again after 2 failure(s)' RUNNING
check "HTTP: expired apps don't stop it" http_check '3 3 3' 'state 300 expired: answer 3' RUNNING
check "HTTP: that is logged once" http_logged_once
check "HTTP: an unknown answer doesn't stop it either" http_check '4 4 4' '3 unexpected answers in a row' RUNNING

echo "== Interface and address detection"
# shellcheck source=/dev/null
AUTO_IFACE="$(source "$FUNCTIONS"; default_route_iface 4)"
check "auto interface resolves to an existing interface (${AUTO_IFACE:-none})" test -n "$AUTO_IFACE" -a -e "/sys/class/net/$AUTO_IFACE"
printf 'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nend0\t0010A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n' > "$WORK/route-v6only"
printf '00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n' > "$WORK/ipv6-route"
printf 'fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     end0\n' >> "$WORK/ipv6-route"
cp "$WORK/ipv6-route" "$WORK/ipv6-route-none"
printf '00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000003 00000000 00450003     end0\n' >> "$WORK/ipv6-route"
check "default route: no IPv4 default in an IPv6-only table" \
  bash -c "source '$FUNCTIONS'; [[ -z \"\$(default_route_iface 4 '$WORK/route-v6only')\" ]]"
check "default route: IPv6 ::/0 found, the kernel's lo entry skipped" \
  bash -c "source '$FUNCTIONS'; [[ \"\$(default_route_iface 6 '$WORK/ipv6-route')\" == end0 ]]"
check "default route: nothing when neither family has one" \
  bash -c "source '$FUNCTIONS'; [[ -z \"\$(default_route_iface 6 '$WORK/ipv6-route-none')\" && -z \"\$(default_route_iface 4 /nonexistent)\" ]]"
route_under_errexit() {  # the start script's loop, under set -e, with missing tables
  bash -c "set -Eeuo pipefail; source '$FUNCTIONS'
    for family in 4 6; do IFACE=\"\$(default_route_iface \$family /nonexistent/\$family)\"; [[ -z \"\$IFACE\" ]] || break; done
    [[ -z \"\$IFACE\" ]] && echo reached-the-error-message"
}
check "default route: a missing table is no route, even under set -e" \
  bash -c "$(declare -f route_under_errexit); FUNCTIONS='$FUNCTIONS' route_under_errexit | grep -qx reached-the-error-message"
check "default route: IPv6 found when the IPv4 table is missing, under set -e" \
  bash -c "set -e; source '$FUNCTIONS'; [[ -z \"\$(default_route_iface 4 /nonexistent)\" ]]; [[ \"\$(default_route_iface 6 '$WORK/ipv6-route')\" == end0 ]]"
check "machine ID is written through mktemp, not a fixed path" \
  bash -c "grep -q 'mktemp /data/.machine-id.XXXXXX' '$ADDON/run-haos.sh' && ! grep -q '> /data/machine-id.new' '$ADDON/run-haos.sh'"
sed 's/b.hassio./b"lo"/' "$FUNCTIONS" > "$WORK/detect-lo.sh"
check "bridge address detection reads an interface address (lo -> 127.0.0.1)" \
  bash -c "source '$WORK/detect-lo.sh'; [[ \"\$(detect_ingress_host)\" == 127.0.0.1 ]]"
sed 's/b.hassio./b"nosuchif0"/' "$FUNCTIONS" > "$WORK/detect-none.sh"
check "bridge address detection fails cleanly for a missing interface" \
  bash -c "source '$WORK/detect-none.sh'; ! detect_ingress_host"
check "bridge wait returns the address as soon as it exists" \
  bash -c "source '$WORK/detect-lo.sh'; INGRESS_WAIT_SECONDS=5; [[ \"\$(wait_for_ingress_host)\" == 127.0.0.1 ]]"
check "bridge wait gives up after its deadline" \
  bash -c "source '$WORK/detect-none.sh'; INGRESS_WAIT_SECONDS=2; start=\$SECONDS; ! wait_for_ingress_host && (( SECONDS - start >= 2 && SECONDS - start <= 4 ))"
python3 -I -c 'import socket, time; s = socket.socket(); s.bind(("127.0.0.1", 18791)); s.listen(); time.sleep(20)' & PIDS+=($!)
sleep 0.5
check "port check: a listener counts as in use" bash -c "source '$FUNCTIONS'; port_in_use 127.0.0.1 18791"
check "port check: a free port does not" bash -c "source '$FUNCTIONS'; port_in_use 127.0.0.1 18792; [[ \$? == 1 ]]"
check "port check: an address it cannot bind is not reported as in use" bash -c "source '$FUNCTIONS'; port_in_use 203.0.113.9 18792; [[ \$? == 2 ]]"
check "no all-interfaces fallback for the Ingress listener" \
  bash -c "! grep -Eq 'INGRESS_LISTEN=[\"]?18099|listen 18099|0\\.0\\.0\\.0:18099' '$ADDON/run-haos.sh'"

echo "== How a service ended"
died() {  # died <name> <message> <what the service does>
  local out
  out="$(bash -c 'set -Eeuo pipefail; source "$0"; fail() { echo "$*"; exit 1; }
    bash -c "$2" & pid=$!
    while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
    service_died "$1:$pid" unexpectedly' "$FUNCTIONS" "$1" "$3" 2>/dev/null)"
  [[ "$out" == "$2" ]]
}
check "an exit status is reported as it is" died Avahi 'Avahi exited unexpectedly (status 3)' 'exit 3'
check "so is a clean exit" died Avahi 'Avahi exited unexpectedly (status 0)' 'exit 0'
check "a killed service names the signal, and nothing about why" \
  died atvloadly 'atvloadly exited unexpectedly (status 137, as after SIGKILL)' 'kill -KILL $$'
check "a crash names its signal" died atvloadly 'atvloadly exited unexpectedly (status 139, as after SIGSEGV)' 'kill -SEGV $$'
check "a high status that is no signal isn't called one" died usbmuxd 'usbmuxd exited unexpectedly (status 255)' 'exit 255'
check "D-Bus has no status to give" died D-Bus 'D-Bus exited unexpectedly' 'exit 3'

echo "== Nginx gateway"
mkdir -p "$WORK/www/assets"
cp "$FIXTURES/stub-bundle.js" "$WORK/www/assets/index.js"
printf '<!doctype html><html><head><script type="module" src="./assets/index.js"></script></head><body></body></html>\n' > "$WORK/www/index.html"
printf '{"href":"/","path":"/apps/1/icon"}\n' > "$WORK/www/api.json"
AS_PROXY=(setpriv --reuid=www-data --regid=www-data --init-groups --inh-caps=-all --bounding-set=-all --)
chmod 0711 "$WORK"
mkdir -m 0750 "$WORK/backend"; chown root:www-data "$WORK/backend"; chmod 2750 "$WORK/backend"
SOCK="$WORK/backend/atvloadly.sock"
MCP_TEST_PORT=15533
render_nginx() {  # render_nginx on|off
  sed -e "s#{{BACKEND_SOCKET}}#$SOCK#g" -e "s/{{INGRESS_LISTEN}}/127.0.0.1:18099/g" \
    "$ADDON/ingress-nginx.conf.template" > "$WORK/nginx.conf"
  if [[ "$1" == on ]]; then
    sed -e "s/{{MCP_LISTEN}}/127.0.0.1:$MCP_TEST_PORT/g" "$ADDON/mcp-nginx.conf.template" > "$WORK/nginx-mcp.conf"
  else
    printf '# MCP is off: no MCP listener.\n' > "$WORK/nginx-mcp.conf"
  fi
  ! grep -q '{{' "$WORK/nginx.conf" "$WORK/nginx-mcp.conf" || return 1
  sed -i -e 's/allow 172.30.32.2;/allow 127.0.0.1;/' \
         -e "s#include /run/atvloadly-nginx-mcp.conf;#include $WORK/nginx-mcp.conf;#" \
         -e "s#/run/nginx-atvloadly/#$WORK/spool/#g" "$WORK/nginx.conf"
}
check "rendered config has no placeholders (MCP off)" render_nginx off
check "Ingress proxy passes to the Unix socket" grep -q "server unix:$SOCK;" "$WORK/nginx.conf"
mkdir -p "$WORK/spool/proxy_temp" "$WORK/spool/client_temp"; chown -R www-data:www-data "$WORK/spool" 2>/dev/null
check "nginx -t accepts rendered config" "${AS_PROXY[@]}" nginx -t -c "$WORK/nginx.conf"
python3 -I "$FIXTURES/stub-backend.py" "$WORK/www" "$SOCK" & PIDS+=($!)
for _ in $(seq 1 50); do [[ -S "$SOCK" ]] && break; sleep 0.1; done
check "stub socket gets the directory's group (setgid) and mode 0660" \
  bash -c "[[ \"\$(stat -c '%U:%G %a' '$SOCK')\" == 'root:www-data 660' ]]"
"${AS_PROXY[@]}" nginx -c "$WORK/nginx.conf" </dev/null >/dev/null 2>"$WORK/nginx.err"
sleep 0.5
check "all of Nginx runs as www-data" bash -c "[[ \"\$(stat -c %U /proc/\$(cat '$WORK/spool/nginx.pid'))\" == www-data ]]"
IP='/api/hassio_ingress/AbC123_tok'
# "/api/..." must come through unchanged: the client resolves it against "./".
"${C[@]}" -H "X-Ingress-Path: $IP" -o "$WORK/served.js" http://127.0.0.1:18099/assets/index.js
cmp -s "$WORK/served.js" "$FIXTURES/stub-bundle.js" && ok "JavaScript passes through unchanged, over the socket" || bad "JavaScript was rewritten or not served"
HTML="$("${C[@]}" -H "X-Ingress-Path: $IP" http://127.0.0.1:18099/index.html)"
[[ "$(grep -o 'haos-atv-fluid-layout' <<<"$HTML" | wc -l)" == 1 ]] && ok "layout style injected once into HTML" || bad "layout style injection"
[[ "$HTML" == *'src="./assets/index.js"'* && "$HTML" != *"$IP"* ]] && ok "HTML asset path left relative" || bad "HTML asset path"
JSON="$("${C[@]}" -H "X-Ingress-Path: $IP" http://127.0.0.1:18099/api.json)"
[[ "$JSON" == '{"href":"/","path":"/apps/1/icon"}' ]] && ok "JSON responses untouched" || bad "JSON was rewritten: $JSON"
check "integration checker passes the stub UI through the proxy" \
  python3 -I "$ROOT/tests/integration/ingress_check.py" --base http://127.0.0.1:18099 --ingress-path "$IP" --skip-api --skip-ws
printf 'const u="/apps/1/icon";\n' > "$WORK/bad.js"
check "integration checker flags a root-absolute URL" bash -c "! python3 -I '$ROOT/tests/integration/ingress_check.py' --scan '$WORK/bad.js' --ingress-path '$IP' >/dev/null"
for p in /mcp /MCP /mcp/ /Mcp/x //mcp /m%63p /x/../mcp /mcp?x=1; do
  code="$("${C[@]}" --path-as-is -o /dev/null -w '%{http_code}' -H "X-Ingress-Path: $IP" "http://127.0.0.1:18099$p")"
  [[ "$code" == 404 ]] && ok "MCP blocked on Ingress: $p" || bad "MCP not blocked on Ingress: $p -> $code"
done
check "MCP off: nothing listens on the MCP port" bash -c "! (exec 3<>/dev/tcp/127.0.0.1/$MCP_TEST_PORT) 2>/dev/null"
OTHER_IP="$(python3 -I -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("192.0.2.123",9)); print(s.getsockname()[0])' 2>/dev/null)"
if [[ -n "$OTHER_IP" && "$OTHER_IP" != 127.* ]]; then
  check "listener bound to the rendered address only (refused on $OTHER_IP)" \
    bash -c "! (exec 3<>/dev/tcp/$OTHER_IP/18099) 2>/dev/null"
fi
check "bash /dev/tcp readiness probe connects to the listener" bash -c '(exec 3<>/dev/tcp/127.0.0.1/18099) 2>/dev/null'

echo "== MCP-only listener"
check "rendered config has no placeholders (MCP on)" render_nginx on
check "nginx -t accepts the config with the MCP listener" "${AS_PROXY[@]}" nginx -t -c "$WORK/nginx.conf"
kill -HUP "$(cat "$WORK/spool/nginx.pid")"
for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$MCP_TEST_PORT") 2>/dev/null && break; sleep 0.1; done
M="http://127.0.0.1:$MCP_TEST_PORT"
mcp_seen() {  # mcp_seen <curl args...>: prints the path the backend received, or the HTTP status
  local out
  out="$("${C[@]}" --path-as-is -w '\n%{http_code}' "$@")" || { echo curl-failed; return; }
  if [[ "${out##*$'\n'}" == 200 ]]; then
    python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["marker"], d["method"], d["path"], d["auth"])' "${out%$'\n'*}"
  else
    echo "${out##*$'\n'}"
  fi
}
[[ "$(mcp_seen "$M/mcp")" == 'MCP-REACHED GET /mcp False' ]] && ok "MCP port: GET /mcp reaches the backend as /mcp" || bad "MCP port: GET /mcp -> $(mcp_seen "$M/mcp")"
[[ "$(mcp_seen "$M/mcp?session=1")" == 'MCP-REACHED GET /mcp?session=1 False' ]] && ok "MCP port: query string passed on" || bad "MCP port: /mcp?session=1"
[[ "$(mcp_seen -X POST -H 'Authorization: Bearer x' -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0"}' "$M/mcp")" == 'MCP-REACHED POST /mcp True' ]] \
  && ok "MCP port: POST /mcp passes the body and the Authorization header" || bad "MCP port: POST /mcp"
for p in / /index.html /api/version /api/accounts /healthcheck /MCP /Mcp /mcp/ /mcp/x //mcp /m%63p /%6Dcp /x/../mcp /mcp/../api/version /mcp%2f /mcp%3Fx /mcp/%2e%2e/api/version '/mcp;x' /mcp.json; do
  got="$(mcp_seen "$M$p")"
  [[ "$got" == 404 ]] && ok "MCP port: $p -> 404" || bad "MCP port: $p -> $got"
done
got="$(mcp_seen -H 'Host: 127.0.0.1' -H 'X-Original-URL: /api/accounts' "$M/mcp")"
[[ "$got" == 'MCP-REACHED GET /mcp False' ]] && ok "MCP port: rewrite headers do not change the path" || bad "MCP port: rewrite headers -> $got"
check "MCP port is bound to loopback only" bash -c "[[ -z '$OTHER_IP' || '$OTHER_IP' == 127.* ]] || ! (exec 3<>/dev/tcp/$OTHER_IP/$MCP_TEST_PORT) 2>/dev/null"
for p in /mcp /MCP /mcp/; do
  code="$("${C[@]}" --path-as-is -o /dev/null -w '%{http_code}' -H "X-Ingress-Path: $IP" "http://127.0.0.1:18099$p")"
  [[ "$code" == 404 ]] && ok "MCP on: still blocked on Ingress: $p" || bad "MCP on: not blocked on Ingress: $p -> $code"
done
kill "$(cat "$WORK/spool/nginx.pid")" 2>/dev/null; sleep 0.3

echo "== Health check (temporary sockets under /run)"
HC_OK=true
for f in /run/atvloadly-backend /run/atvloadly-mcp-port /run/atvloadly-ingress-host /run/atvloadly-secure-config.yaml /run/atvloadly-http-health /run/avahi-daemon/socket /run/dbus/system_bus_socket; do
  [[ -e "$f" ]] && { echo "SKIP  health check: $f already exists on this machine"; HC_OK=false; }
done
if [[ "$HC_OK" == true ]]; then
  [[ -d /run/avahi-daemon ]] || { mkdir -p /run/avahi-daemon; CREATED+=(/run/avahi-daemon); }
  [[ -d /run/dbus ]] || { mkdir -p /run/dbus; CREATED+=(/run/dbus); }
  mkdir -p /run/atvloadly-backend
  CREATED+=(/run/atvloadly-backend /run/atvloadly-mcp-port /run/atvloadly-ingress-host /run/atvloadly-secure-config.yaml /run/atvloadly-http-health /run/avahi-daemon/socket /run/dbus/system_bus_socket)
  python3 -I - <<'PY' & PIDS+=($!)
import socket, time
socks = []
for path in ('/run/avahi-daemon/socket', '/run/dbus/system_bus_socket', '/run/atvloadly-backend/atvloadly.sock'):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(path); s.listen(8); socks.append(s)
# SO_REUSEADDR, as Nginx sets: the ingress tests above leave 18099 in TIME_WAIT.
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 18099)); s.listen(8); socks.append(s)
time.sleep(30)
PY
  LISTENERS=$!
  sleep 0.5
  touch /run/atvloadly-secure-config.yaml
  printf '127.0.0.1\n' > /run/atvloadly-ingress-host
  record() { printf '%s %s %s\n' "$(( EPOCHSECONDS + $1 ))" "$(( EPOCHSECONDS + $2 ))" "$3" > /run/atvloadly-http-health; }
  record 0 60 'healthy: healthy'
  check "healthcheck passes with all listeners up" bash "$ADDON/healthcheck.sh"
  mv /run/atvloadly-backend/atvloadly.sock /run/atvloadly-backend/moved.sock
  check "healthcheck fails when the backend socket is gone" bash -c "! bash '$ADDON/healthcheck.sh'"
  check "healthcheck names the failed component" \
    bash -c "bash '$ADDON/healthcheck.sh' 2>&1 >/dev/null | grep -q 'atvloadly backend socket /run/atvloadly-backend/atvloadly.sock'"
  mv /run/atvloadly-backend/moved.sock /run/atvloadly-backend/atvloadly.sock
  printf '18792\n' > /run/atvloadly-mcp-port
  check "healthcheck fails when the MCP listener is down" \
    bash -c "bash '$ADDON/healthcheck.sh' 2>&1 >/dev/null | grep -q 'MCP listener 127.0.0.1:18792'"
  printf '18099\n' > /run/atvloadly-mcp-port
  check "healthcheck rejects an invalid MCP port record" bash -c "! bash '$ADDON/healthcheck.sh'"
  rm -f /run/atvloadly-mcp-port
  record -100 60 'failing 2/3: no answer within 10s'
  check "one failure policy: a counted HTTP failure is left to the start script" bash "$ADDON/healthcheck.sh"
  record -100 -5 'failing 1/3: no answer within 10s'
  check "healthcheck fails when the HTTP record is overdue" \
    bash -c "bash '$ADDON/healthcheck.sh' 2>&1 >/dev/null | grep -q 'record overdue by [0-9]*s (last: failing 1/3'"
  check "healthcheck --sockets-only ignores the HTTP record" bash "$ADDON/healthcheck.sh" --sockets-only
  record -400 -1 'healthy: healthy'
  check "a healthy record that is overdue fails too" bash -c "! bash '$ADDON/healthcheck.sh'"
  record 0 20 'pending: no HTTP check yet'
  check "a pending record within its time passes" bash "$ADDON/healthcheck.sh"
  record 0 300 'expired: some enabled apps have expired signatures'
  check "healthcheck passes when apps have expired" bash "$ADDON/healthcheck.sh"
  printf 'healthy: an old-format record\n' > /run/atvloadly-http-health
  check "healthcheck fails on a malformed record" \
    bash -c "bash '$ADDON/healthcheck.sh' 2>&1 >/dev/null | grep -q 'record malformed'"
  rm -f /run/atvloadly-http-health
  check "healthcheck fails without the HTTP record" bash -c "! bash '$ADDON/healthcheck.sh'"
  record 0 60 'healthy: healthy'
  rm -f /run/atvloadly-ingress-host
  check "healthcheck fails without runtime state" bash -c "! bash '$ADDON/healthcheck.sh'"
  printf '127.0.0.1\n' > /run/atvloadly-ingress-host
  # Every listener hangs, and Docker gives the check 8 s.
  kill "$LISTENERS" 2>/dev/null; wait "$LISTENERS" 2>/dev/null
  rm -f /run/avahi-daemon/socket /run/dbus/system_bus_socket /run/atvloadly-backend/atvloadly.sock
  printf '18793\n' > /run/atvloadly-mcp-port
  python3 -I - <<'PY' & PIDS+=($!)
import socket, time
keep = []
for family, address in ((socket.AF_UNIX, '/run/avahi-daemon/socket'), (socket.AF_UNIX, '/run/dbus/system_bus_socket'),
                        (socket.AF_UNIX, '/run/atvloadly-backend/atvloadly.sock'), (socket.AF_INET, ('127.0.0.1', 18099)),
                        (socket.AF_INET, ('127.0.0.1', 18793))):
    server = socket.socket(family, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(address); server.listen(0)
    filler = socket.socket(family, socket.SOCK_STREAM); filler.setblocking(False)
    try:
        filler.connect(address)
    except BlockingIOError:
        pass
    keep += [server, filler]
time.sleep(30)
PY
  sleep 0.5
  hang_check() {
    local start end out
    start=$(date +%s%N)
    out="$(bash "$ADDON/healthcheck.sh" --sockets-only 2>&1)" && return 1
    end=$(date +%s%N)
    echo "$out"
    (( (end - start) / 1000000 < 7000 )) || return 1
    local name
    for name in 'D-Bus socket' 'Avahi socket' 'atvloadly backend socket' 'Ingress proxy 127.0.0.1:18099' 'MCP listener 127.0.0.1:18793'; do
      grep -q "$name" <<<"$out" || { echo "not named: $name"; return 1; }
    done
  }
  check "healthcheck ends within Docker's 8 s timeout when every socket hangs, naming each" hang_check
  # With 1 s, the first probe that hangs uses it all.
  awk "/<<'PY_SOCKETS'/{f=1; next} /^PY_SOCKETS\$/{f=0} f" "$ADDON/healthcheck.sh" | sed 's/time.monotonic() + 6.0/time.monotonic() + 1.0/' > "$WORK/probe.py"
  deadline_check() {
    local out start end
    grep -q 'time.monotonic() + 1.0' "$WORK/probe.py" || return 1
    start=$(date +%s%N)
    out="$(python3 -I "$WORK/probe.py" /run/atvloadly-backend/atvloadly.sock 127.0.0.1 18793 2>&1)" && return 1
    end=$(date +%s%N)
    (( (end - start) / 1000000 < 2000 )) && grep -q 'MCP listener 127.0.0.1:18793: not checked' <<<"$out"
  }
  check "healthcheck: a probe past the shared deadline is reported, not run late" deadline_check
  rm -f /run/atvloadly-mcp-port
fi

echo
echo "Passed: $PASS  Failed: $FAIL"
[[ "$FAIL" == 0 ]]
