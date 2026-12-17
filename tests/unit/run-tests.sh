#!/usr/bin/env bash
# SC2016: the expected strings contain literal JavaScript ${...} on purpose.
# SC2015: ok() always succeeds, so "test && ok || bad" is a safe if/else.
# shellcheck disable=SC2016,SC2015
# Offline regression tests for the Apple TV App Manager app.
#
# Usage: tests/unit/run-tests.sh
#
# Requires Linux, bash, python3 with PyYAML, nginx, curl and shellcheck. Run
# as root: it starts a throwaway nginx (as www-data) and creates temporary
# sockets under /run for the health-check test, removing them afterwards.
# Nothing here needs Home Assistant, Docker or an Apple TV; the integration
# test (tests/integration) covers the built image.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
ADDON="$ROOT/atvloadly"
FIXTURES="$ROOT/tests/fixtures"
WORK="$(mktemp -d)"
PASS=0
FAIL=0
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null; done
  [[ -f "$WORK/nginx.pid" ]] && kill "$(cat "$WORK/nginx.pid")" 2>/dev/null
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
check "shellcheck run-haos.sh" shellcheck -s bash "$ADDON/run-haos.sh"
check "shellcheck healthcheck.sh" shellcheck -s bash "$ADDON/healthcheck.sh"
check "shellcheck patch-upstream-entrypoint.sh" shellcheck -s sh "$ADDON/patch-upstream-entrypoint.sh"
check "shellcheck repository scripts" bash -c "shellcheck -s bash '$ROOT'/scripts/*.sh '$ROOT'/tests/unit/*.sh '$ROOT'/tests/integration/*.sh"
check "config.yaml parses" python3 -I -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$ADDON/config.yaml"
check "translations parse" python3 -I -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$ADDON/translations/en.yaml"
VERSION="$(python3 -I -c "import yaml,sys; print(yaml.safe_load(open(sys.argv[1]))['version'])" "$ADDON/config.yaml")"
check "version is not hard-coded in the Dockerfile" grep -q '^ARG BUILD_VERSION=dev$' "$ADDON/Dockerfile"
check "image labels carry the source commit, version and licence" bash -c "grep -q 'org.opencontainers.image.revision=\"\${BUILD_REVISION}\"' '$ADDON/Dockerfile' && grep -q 'org.opencontainers.image.licenses=' '$ADDON/Dockerfile'"
check "docs/index.html carries the current README.md" python3 -I "$ROOT/scripts/repo_tool.py" sync-docs --check
helpers_copied() {
  local name missing=0
  while IFS= read -r name; do
    grep -q "^COPY .*$name" "$ADDON/Dockerfile" && [[ -f "$ADDON/$name" ]] || { echo "not in the image: $name"; missing=1; }
  done < <(grep -ohE '/usr/local/share/atvloadly/[A-Za-z0-9._-]+' "$ADDON/run-haos.sh" "$ADDON/healthcheck.sh" | xargs -n1 basename | sort -u)
  return "$missing"
}
check "every helper the start script uses is copied into the image" helpers_copied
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
check "repo_tool, render-runtime-config and signature check (unittest)" python3 -I "$HERE/test_python.py"

echo "== Migration script (stub docker)"
# The wrapper's own checks, and the hand-off to the helper, with a stand-in for
# docker that runs the helper locally against a throwaway Supervisor folder.
mkdir -p "$WORK/mig/bin" "$WORK/mig/sv/apps/data/local_atvloadly" "$WORK/mig/sv/apps/data/new_atvloadly" "$WORK/mig/sv/share"
printf 'SQLite format 3\0db' > "$WORK/mig/sv/apps/data/local_atvloadly/app.db"
cat > "$WORK/mig/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  ps) printf '%s\n' ${RUNNING_APPS:-} ;;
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
check "migration: --apply copies the database into the target" mig_apply

echo "== Vulnerability scan script (stub trivy and docker)"
# Stand-ins write a one-finding report, an SBOM and the upstream image's
# layers; TRIVY_FAIL makes the scanner fail as a real outage would.
mkdir -p "$WORK/scan/bin"
cat > "$WORK/scan/bin/trivy" <<'STUB'
#!/usr/bin/env bash
[[ -z "${TRIVY_FAIL:-}" ]] || { echo "FATAL failed to download vulnerability DB" >&2; exit 1; }
out="" fmt=""
while [[ $# -gt 0 ]]; do case "$1" in --output) out="$2"; shift 2 ;; --format) fmt="$2"; shift 2 ;; *) shift ;; esac; done
if [[ "$fmt" == cyclonedx ]]; then echo '{"bomFormat":"CycloneDX","components":[]}' > "$out"; exit 0; fi
cat > "$out" <<'JSON'
{"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"CreatedAt":"2026-12-17T10:00:00Z","Results":[{"Target":"img (debian 12)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-0000-0009","PkgName":"curl","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH","Layer":{"DiffID":"sha256:app"}}]}]}
JSON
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
check "scan: report, SBOM and origin summary from the scanner's output" scan_ok
check "scan: a scanner failure is reported as an error but does not fail the step" scan_down

echo "== Ingress signature check"
python3 -I - "$FIXTURES/stub-bundle.js" "$WORK/fakebin" <<'PY'
import os, sys
js = open(sys.argv[1], 'rb').read()
with open(sys.argv[2], 'wb') as f:
    f.write(os.urandom(4096) + js + os.urandom(4096))
PY
check "all signatures present in synthetic binary" python3 -I "$ADDON/ingress-signature-check.py" "$ADDON/ingress-nginx.conf.template" "$WORK/fakebin"
grep -v '`/apps/' "$FIXTURES/stub-bundle.js" > "$WORK/stub-missing.js"
python3 -I -c "import sys; open(sys.argv[2],'wb').write(open(sys.argv[1],'rb').read())" "$WORK/stub-missing.js" "$WORK/fakebin-missing"
check "missing signature fails the check" bash -c "! python3 -I '$ADDON/ingress-signature-check.py' '$ADDON/ingress-nginx.conf.template' '$WORK/fakebin-missing'"
grep -v 'Build-specific rewrites' "$ADDON/ingress-nginx.conf.template" > "$WORK/no-markers.template"
check "template without markers fails the check" bash -c "! python3 -I '$ADDON/ingress-signature-check.py' '$WORK/no-markers.template' '$WORK/fakebin'"

echo "== Upstream entrypoint rewrite"
for variant in upstream-v0.8.9 upstream-v0.9.1; do
  out="$WORK/entrypoint-$variant.sh"
  if sh "$ADDON/patch-upstream-entrypoint.sh" "$FIXTURES/entrypoint-$variant.sh" "$out" \
     && grep -q '^exec /usr/bin/atvloadly server .* -c /run/atvloadly-secure-config.yaml' "$out" \
     && diff <(grep -v '^exec /usr/bin/atvloadly server ' "$FIXTURES/entrypoint-$variant.sh" | grep -v '^/usr/bin/atvloadly server ') \
             <(grep -v '^exec /usr/bin/atvloadly server ' "$out") >/dev/null; then
    ok "entrypoint ($variant): only the server line changes, to exec with the runtime config"
  else
    bad "entrypoint ($variant)"
  fi
done
printf '#!/bin/sh\n/usr/bin/atvloadly server -p 80 -c /data/other.yaml\n' > "$WORK/ep-other.sh"
check "entrypoint with another config path fails the build" bash -c "! sh '$ADDON/patch-upstream-entrypoint.sh' '$WORK/ep-other.sh' '$WORK/ep-other.out' 2>/dev/null"
printf '#!/bin/sh\n/usr/bin/atvloadly server -c /data/config.yaml\n/usr/bin/atvloadly server -c /data/config.yaml\n' > "$WORK/ep-two.sh"
check "entrypoint with two server lines fails the build" bash -c "! sh '$ADDON/patch-upstream-entrypoint.sh' '$WORK/ep-two.sh' '$WORK/ep-two.out' 2>/dev/null"
check "Dockerfile runs the entrypoint patch script" grep -q 'patch-upstream-entrypoint.sh /entrypoint.sh /entrypoint-haos-secure.sh' "$ADDON/Dockerfile"

echo "== Avahi configuration edit"
awk '/^grep -qx .\\\[server\\\]. "\$AVAHI_CONF"/{f=1;next} /^log "Avahi: interface/{f=0} f' "$ADDON/run-haos.sh" > "$WORK/avahi-block.sh"
check "Avahi block extracted from run-haos.sh" grep -q 'disable-publishing' "$WORK/avahi-block.sh"
for publish in false true; do
  cp "$FIXTURES/avahi-daemon.conf.sample" "$WORK/avahi.conf"
  for _ in 1 2; do
    AVAHI_CONF="$WORK/avahi.conf" IFACE=enp1s0 USE_IPV4=true USE_IPV6=false PUBLISH=$publish \
      bash -c 'set -Eeuo pipefail; source "$0"' "$WORK/avahi-block.sh" || bad "Avahi block runs (publish=$publish)"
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

echo "== Interface and address detection"
AUTO_IFACE="$(awk 'NR > 1 && $2 == "00000000" && $8 == "00000000" { print $1; exit }' /proc/net/route)"
check "auto interface resolves to an existing interface (${AUTO_IFACE:-none})" test -n "$AUTO_IFACE" -a -e "/sys/class/net/$AUTO_IFACE"
awk '/^detect_ingress_host\(\) \{/{f=1} f{print} f && /^\}/{exit}' "$ADDON/run-haos.sh" > "$WORK/detect.sh"
sed 's/b.hassio./b"lo"/' "$WORK/detect.sh" > "$WORK/detect-lo.sh"
check "bridge address detection reads an interface address (lo -> 127.0.0.1)" \
  bash -c "source '$WORK/detect-lo.sh'; [[ \"\$(detect_ingress_host)\" == 127.0.0.1 ]]"
sed 's/b.hassio./b"nosuchif0"/' "$WORK/detect.sh" > "$WORK/detect-none.sh"
check "bridge address detection fails cleanly for a missing interface" \
  bash -c "source '$WORK/detect-none.sh'; ! detect_ingress_host"
awk '/^wait_for_ingress_host\(\) \{/{f=1} f{print} f && /^\}/{exit}' "$ADDON/run-haos.sh" > "$WORK/wait.sh"
check "bridge wait returns the address as soon as it exists" \
  bash -c "log() { :; }; INGRESS_WAIT_SECONDS=5; source '$WORK/detect-lo.sh'; source '$WORK/wait.sh'; [[ \"\$(wait_for_ingress_host)\" == 127.0.0.1 ]]"
check "bridge wait gives up after its deadline" \
  bash -c "log() { :; }; INGRESS_WAIT_SECONDS=2; source '$WORK/detect-none.sh'; source '$WORK/wait.sh'; start=\$SECONDS; ! wait_for_ingress_host && (( SECONDS - start >= 2 && SECONDS - start <= 4 ))"
awk '/^port_in_use\(\) \{/{f=1} f{print} f && /^\}/{exit}' "$ADDON/run-haos.sh" > "$WORK/port.sh"
python3 -I -c 'import socket, time; s = socket.socket(); s.bind(("127.0.0.1", 18791)); s.listen(); time.sleep(20)' & PIDS+=($!)
sleep 0.5
check "port check: a listener counts as in use" bash -c "source '$WORK/port.sh'; port_in_use 127.0.0.1 18791"
check "port check: a free port does not" bash -c "source '$WORK/port.sh'; port_in_use 127.0.0.1 18792; [[ \$? == 1 ]]"
check "port check: an address it cannot bind is not reported as in use" bash -c "source '$WORK/port.sh'; port_in_use 203.0.113.9 18792; [[ \$? == 2 ]]"
check "no all-interfaces fallback for the Ingress listener" \
  bash -c "! grep -Eq 'INGRESS_LISTEN=[\"]?18099|listen 18099|0\\.0\\.0\\.0:18099' '$ADDON/run-haos.sh'"

echo "== Nginx gateway"
mkdir -p "$WORK/www/assets"
cp "$FIXTURES/stub-bundle.js" "$WORK/www/assets/index.js"
printf '<!doctype html><html><head><script type="module" src="/assets/index.js"></script></head><body></body></html>\n' > "$WORK/www/index.html"
printf '{"href":"/","path":"/apps/1/icon"}\n' > "$WORK/www/api.json"
# Render exactly as run-haos.sh does, listening on loopback for the test.
sed -e "s/{{BACKEND_PORT}}/5533/g" -e "s/{{INGRESS_LISTEN}}/127.0.0.1:18099/g" \
  "$ADDON/ingress-nginx.conf.template" > "$WORK/nginx.conf"
check "no unrendered placeholders" bash -c "! grep -q '{{' '$WORK/nginx.conf'"
# Test-only changes: admit the local test client, and keep pid/temp paths private.
sed -i -e 's/allow 172.30.32.2;/allow 127.0.0.1;/' \
       -e "s#pid /run/nginx-atvloadly.pid;#pid $WORK/nginx.pid;#" \
       -e "s#/run/nginx-atvloadly/#$WORK/spool/#g" "$WORK/nginx.conf"
mkdir -p "$WORK/spool/proxy_temp" "$WORK/spool/client_temp"; chown -R www-data:www-data "$WORK/spool" 2>/dev/null
check "nginx -t accepts rendered config" nginx -t -c "$WORK/nginx.conf"
python3 -I "$FIXTURES/stub-backend.py" "$WORK/www" 5533 & PIDS+=($!)
sleep 1
nginx -c "$WORK/nginx.conf" </dev/null >/dev/null 2>"$WORK/nginx.err"
sleep 0.5
IP='/api/hassio_ingress/AbC123_tok'
# The preloader's minified names change with every upstream build; take them
# from the template, which the stub bundle must match.
PRE="$(grep -oE '[A-Za-z_$][A-Za-z0-9_$]{0,3}=\{\},[A-Za-z_$][A-Za-z0-9_$]{0,3}="/",[A-Za-z_$][A-Za-z0-9_$]{0,3}=function' "$ADDON/ingress-nginx.conf.template" | head -n 1)"
grep -qF -- "$PRE" "$FIXTURES/stub-bundle.js" && ok "stub bundle uses the template's preloader ($PRE)" \
  || bad "stub bundle preloader differs from the template's ($PRE): run repo_tool.py refresh-rewrites"
JS="$("${C[@]}" -H "X-Ingress-Path: $IP" http://127.0.0.1:18099/assets/index.js)"
for expect in \
  "${PRE/=\"\/\",/=\"$IP\/\",}" \
  '{href:"#/home",class:"btn btn-ghost rounded-btn atv-brand min-w-0"}' \
  '`/api/hassio_ingress/AbC123_tok/apps/${e.ID}/icon`' \
  '`/api/hassio_ingress/AbC123_tok/apps/${e.ID}/log`' \
  '`/api/hassio_ingress/AbC123_tok/apps/${e}/custom-icon`' \
  'window.location.host}/api/hassio_ingress/AbC123_tok/ws/tools/scan' \
  'location.host+"/api/hassio_ingress/AbC123_tok/ws/install"' \
  '`/api/hassio_ingress/AbC123_tok/api/apps/${id}/refresh`' \
  '"/api/hassio_ingress/AbC123_tok/img/dummy.jpg"'; do
  if [[ "$JS" == *"$expect"* ]]; then ok "JS rewritten: $expect"; else bad "JS rewrite missing: $expect"; fi
done
if [[ "$JS" != *'`/apps/'* && "$JS" != *'{href:"/",class'* ]]; then ok "no root-absolute /apps/ or brand href left"; else bad "root-absolute URL left in JS"; fi
HTML="$("${C[@]}" -H "X-Ingress-Path: $IP" http://127.0.0.1:18099/index.html)"
[[ "$(grep -o 'haos-atv-fluid-layout' <<<"$HTML" | wc -l)" == 1 ]] && ok "layout style injected once into HTML" || bad "layout style injection"
[[ "$HTML" == *"src=\"$IP/assets/index.js\""* ]] && ok "HTML asset path rewritten" || bad "HTML asset path"
JSON="$("${C[@]}" -H "X-Ingress-Path: $IP" http://127.0.0.1:18099/api.json)"
[[ "$JSON" == '{"href":"/","path":"/apps/1/icon"}' ]] && ok "JSON responses untouched" || bad "JSON was rewritten: $JSON"
check "integration checker passes the stub UI through the proxy" \
  python3 -I "$ROOT/tests/integration/ingress_check.py" --base http://127.0.0.1:18099 --ingress-path "$IP" --skip-api --skip-ws
printf 'const u="/apps/1/icon";\n' > "$WORK/bad.js"
check "integration checker flags an unrewritten URL" bash -c "! python3 -I '$ROOT/tests/integration/ingress_check.py' --scan '$WORK/bad.js' --ingress-path '$IP' >/dev/null"
for p in /mcp /MCP /mcp/ /Mcp/x //mcp /m%63p /x/../mcp /mcp?x=1; do
  code="$("${C[@]}" --path-as-is -o /dev/null -w '%{http_code}' -H "X-Ingress-Path: $IP" "http://127.0.0.1:18099$p")"
  [[ "$code" == 404 ]] && ok "MCP blocked: $p" || bad "MCP not blocked: $p -> $code"
done
OTHER_IP="$(python3 -I -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("192.0.2.123",9)); print(s.getsockname()[0])' 2>/dev/null)"
if [[ -n "$OTHER_IP" && "$OTHER_IP" != 127.* ]]; then
  check "listener bound to the rendered address only (refused on $OTHER_IP)" \
    bash -c "! (exec 3<>/dev/tcp/$OTHER_IP/18099) 2>/dev/null"
fi
check "bash /dev/tcp readiness probe connects to the listener" bash -c '(exec 3<>/dev/tcp/127.0.0.1/18099) 2>/dev/null'

echo "== Health check (temporary sockets under /run)"
HC_OK=true
for f in /run/atvloadly-backend-port /run/atvloadly-ingress-host /run/atvloadly-secure-config.yaml /run/atvloadly-http-health /run/avahi-daemon/socket /run/dbus/system_bus_socket; do
  [[ -e "$f" ]] && { echo "SKIP  health check: $f already exists on this machine"; HC_OK=false; }
done
if [[ "$HC_OK" == true ]]; then
  [[ -d /run/avahi-daemon ]] || { mkdir -p /run/avahi-daemon; CREATED+=(/run/avahi-daemon); }
  [[ -d /run/dbus ]] || { mkdir -p /run/dbus; CREATED+=(/run/dbus); }
  CREATED+=(/run/atvloadly-backend-port /run/atvloadly-ingress-host /run/atvloadly-secure-config.yaml /run/avahi-daemon/socket /run/dbus/system_bus_socket)
  python3 -I - <<'PY' & PIDS+=($!)
import socket, time
socks = []
for path in ('/run/avahi-daemon/socket', '/run/dbus/system_bus_socket'):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(path); s.listen(8); socks.append(s)
time.sleep(30)
PY
  sleep 0.5
  touch /run/atvloadly-secure-config.yaml
  printf '5533\n' > /run/atvloadly-backend-port
  printf '127.0.0.1\n' > /run/atvloadly-ingress-host
  check "healthcheck passes with all listeners up" bash "$ADDON/healthcheck.sh"
  printf '5534\n' > /run/atvloadly-backend-port
  check "healthcheck fails when the backend port is not listening" bash -c "! bash '$ADDON/healthcheck.sh'"
  check "healthcheck names the failed component" \
    bash -c "bash '$ADDON/healthcheck.sh' 2>&1 >/dev/null | grep -q 'atvloadly backend 127.0.0.1:5534'"
  printf '5533\n' > /run/atvloadly-backend-port
  [[ -e /run/atvloadly-http-health ]] || CREATED+=(/run/atvloadly-http-health)
  printf 'failing 2/3: no answer within 10s\n' > /run/atvloadly-http-health
  check "healthcheck reports a failing HTTP check" \
    bash -c "bash '$ADDON/healthcheck.sh' 2>&1 >/dev/null | grep -q 'atvloadly HTTP check failing 2/3'"
  check "healthcheck --sockets-only ignores the HTTP state" bash "$ADDON/healthcheck.sh" --sockets-only
  printf 'expired: some enabled apps have expired signatures\n' > /run/atvloadly-http-health
  check "healthcheck passes when apps have expired" bash "$ADDON/healthcheck.sh"
  rm -f /run/atvloadly-http-health
  rm -f /run/atvloadly-backend-port
  check "healthcheck fails without runtime state" bash -c "! bash '$ADDON/healthcheck.sh'"
fi

echo
echo "Passed: $PASS  Failed: $FAIL"
[[ "$FAIL" == 0 ]]
