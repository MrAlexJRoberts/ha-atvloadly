# Changelog

## 0.7.1 — 2026-12-22

Security hardening. Nothing to change in your configuration; pairing records, Apple account sessions and signing identities carry over.

- The image build now upgrades the OS packages to Ubuntu's latest updates, including those inherited from upstream's image, so a fix Ubuntu has released no longer waits for upstream to rebuild. If apt has to keep a package back, the build log and the scan summary say which. Upstream's own builds of usbmuxd2 and libimobiledevice are kept exactly as upstream shipped them. A vulnerability that one of these updates brings in, which upstream's version didn't have, is treated as this app's own and blocks a release if it's fixable and critical or high.
- The Ingress proxy refuses a request whose path contains an encoded percent sign (`%25`), so a double-encoded path can't reach atvloadly as a different path from the one the proxy checked. atvloadly's web UI doesn't send such paths (the only value v0.9.3's frontend encodes into a path is a hex log id), and a `%` in a query string still works. This is general hardening, not a fix for GO-2026-4950 in fasthttp, atvloadly's web server library: that flaw is in how it reads file paths atvloadly picks itself, and needs upstream to update fasthttp.
- On every start, the Apple account sessions file, the pairing record folders and the files in them are made readable by root only, alongside the signing keys and database the app already restricted. A restore or migration that loosened them is put right. If one of the folders or files the app looks for is itself a symbolic link, or a folder above it is, the app stops instead of changing whatever the link points to. A link inside a pairing folder is logged and left alone.
- Each image is now built once by a dedicated workflow that signs a build provenance attestation for it, and is only released after that attestation is checked. You can check it yourself: see [Verifying an image](https://github.com/MrAlexJRoberts/ha-atvloadly/blob/main/SECURITY.md#verifying-an-image). Home Assistant doesn't check it for you. 0.7.0 and earlier have no attestations. A release finished by a later run is only made if the images it didn't build verify too.
- The latest release is rescanned every day for newly published vulnerabilities, by the digests it was released with, and an issue is opened when a rebuild would fix something, a package this app adds or updates has a critical or high vulnerability (fix or no fix, until it's gone), an inherited finding needs looking at, or a version tag has moved. The release notes now say which inherited findings Ubuntu has fixed.
- Check Apple TV pairing, an install and a refresh after updating.

## 0.7.0 — 2026-12-21

Security and reliability fixes from an independent audit. Your configuration, pairing records, Apple account sessions and signing identities carry over; nothing to change unless you used atvloadly's API directly (see the first point).

- atvloadly no longer listens on a network port at all. It serves only on a private socket inside the app, so the web UI and API are only reachable through Home Assistant's authenticated Ingress. Before, Home Assistant Core and other apps on the host network could call the whole API on `127.0.0.1:5533` without signing in. If you had anything calling that address, it stops working.
- MCP still works when you turn it on: `http://127.0.0.1:<service_port>/mcp` with the token, as before, but every other path there now returns 404. `service_port` is now only the MCP port. With MCP off, that port stays closed. To use a custom icon with the MCP `install_app` tool, upload it in the web UI first.
- At startup the app checks that atvloadly is running from its private config, listens on the socket with the right owner and permissions, and holds no TCP port. If any of that is wrong, the app stops instead of running exposed. A `listen_addr` or MCP setting in atvloadly's saved config, or in the environment, can't change it.
- atvloadly's own entrypoint now runs unchanged. The image build checks that it still takes its config from `CONFIG_FILE` and sets nothing that could get around the socket.
- Health checks go over the socket, with a hard time limit on each request. The Docker health check no longer counts HTTP failures a second time (the app still stops after three in a row). It now fails if the app's own checks stop running. Startup waits for atvloadly's real version answer, not just any reply.
- The log says when usbmuxd isn't running (atvloadly restarts it itself when it needs it) and when a component had to be killed on stop.
- `network_interface: auto` also works with only an IPv6 default route, and says what to do when there's no default route.
- Migration script: `--rollback` now works after a run that was interrupted halfway through its swap, which is exactly when the script tells you to use it. `--remove-old` refuses while the target folder is missing. Only one run at a time, every copied file is checked against the source, the database gets SQLite's integrity check, and it checks again that both apps are stopped just before the swap.
- Releases are blocked if this app's own layers add a fixable critical or high vulnerability, or if the scan didn't complete. Release notes now list each image's digest and include a scan of upstream's frontend and Go dependencies, which the image scan can't see.
- Check Apple TV pairing, an install and a refresh after updating.

## 0.6.6 — 2026-12-21

- Upstream atvloadly v0.9.3 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.3)), pinned by digest `sha256:a701e91b9b36…`. Previously v0.9.2.
- Apple ID logins work again. atvloadly now ships plumesign v2.7.1-patch.20, which stops logging in with the Mac identity the default anisette server started sending and Apple refused with `Authentication SRP error 503`. If a login failed, log in again. It also recovers by itself when the server rejects an account's saved anisette data ("Anisette not provisioned").
- The web UI works under Ingress without any URL rewriting, because atvloadly now builds every URL relative to the page. The proxy only adds the layout styles. The old rewrites are gone: they would have doubled the Ingress path on API calls.
- The image build still pins the server to the loopback runtime config with v0.9.3's new `CONFIG_FILE` entrypoint, and now refuses an entrypoint that sets its own listen address. The app also clears atvloadly's `LISTEN_ADDR` override before starting it.
- atvloadly no longer logs each `/healthcheck` request or the `ResolveHostName() failed` message at startup, so the docs no longer mention them.
- Upstream builds with Go 1.27 and updated modules with security fixes.
- CI builds both architectures, loads the web UI through the proxy and fails on any URL that would leave the Ingress path, including one with the path doubled. Check Apple TV pairing and an install after updating.

## 0.6.5 — 2026-12-19

- Upstream atvloadly v0.9.2 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.2)), pinned by digest `sha256:086e395a79c4…`. Previously v0.9.1.
- Proposed automatically by the upstream workflow. Before publishing, CI builds both architectures, checks the Ingress rewrite signatures against the new binary and loads the web UI through the proxy. Check Apple TV pairing and an install after updating.

## 0.6.4 — 2026-12-17

Security, reliability and release-engineering fixes. Nothing to change in your configuration. After updating, turn on **Watchdog** on the app's Info tab (see below).

**Security**

- **Ingress listens only on the hassio bridge.** If the app cannot find the bridge's address within 30 seconds, it stops with an error instead of listening on every interface.
- **Runtime config** is written atomically as a new private (0600) file and never through a symlink. Duplicate keys are rejected, as upstream does, and errors name the line and column, not the content.
- **Migration script** (`scripts/migrate-local-to-repo.sh`):
  - copies into a staging folder, checks the copy, and only then swaps it in;
  - keeps the old target folder for `--rollback`, and `--remove-old` deletes it later;
  - never writes through a symlink, and never leaves the target's old database or WAL beside the migrated one;
  - refuses symlinks that point outside the data, and device files;
  - makes its archive readable by root only.
  - See **Moving from a local install** in the documentation.

**Reliability**

- **HTTP health check.** Every 5 minutes the app asks atvloadly's `/healthcheck` whether it is answering (one line in atvloadly's log), so a backend that accepts connections but has stopped responding is caught.
  - **Expired apps** (a 503 saying some enabled apps have expired signatures) are logged once and never restart the app.
  - **A database error** (a 503 saying atvloadly could not check its apps), or no answer within 10 seconds, counts as a failure. The check is retried every minute, and the app stops after three failures in a row.
- **Supervision.** If a component (D-Bus, Avahi, the Ingress proxy or atvloadly) exits, the app stops and the log names it. A failing socket check stops it only after three failures in a row. **Turn on Watchdog** so the Supervisor restarts the app when it stops.
- **Startup.**
  - A failure partway through startup stops whatever had started, and so does a stop request.
  - Waits run against real deadlines: the upstream wait said 75 s but could take 225 s.
  - If another process already holds port 18099 or the backend port, startup stops with a clear message, instead of reporting READY.

**Releases**

- **Each image is built once.** It is pushed as a candidate, the integration test and a vulnerability scan run on that exact digest, and only when both architectures pass is the version tag pointed at the same image. What you install is exactly what was tested.
- **Published versions are immutable.** A version's images are never overwritten. A change to the app can't be released without a new version.
- **Images carry their source commit**, version, build date and licence.
- **Vulnerability scanning (report only).** Trivy scans each architecture.
  - Findings are split into those inherited from the upstream atvloadly image and those added by this app's own packages, with fixes where available.
  - Each release carries a CycloneDX SBOM and the full report for each architecture.
  - Findings don't block releases yet.

**Tests**

- **CI runs the app with a real `hassio` interface.** It checks that the proxy binds only there, that a start without the bridge fails, that a killed service stops the app, and that the HTTP health check works against the real upstream.
- **Stricter checks.** MCP must return a valid initialize result, web assets must be served with their own content type, and the asset limit fails instead of passing.
- **New unit tests** cover the migration, the renderer, the HTTP check, the scan report, both checkers, the release check, packaging and the docs sync.

**Project**

- Licensed under the GNU AGPL-3.0.
- SECURITY.md (in the repository) explains how to report a vulnerability privately.
- `main` takes changes only through pull requests that pass CI.
- `scripts/package-local.sh` now works on macOS and builds reproducible tarballs.

## 0.6.3 — 2026-12-16

- No longer marked experimental.
- New option `mcp_token`. MCP now only turns on when `mcp_enabled` is on **and** a token of at least 16 characters is set; MCP clients must send it as `Authorization: Bearer <token>`. In 0.6.2, turning `mcp_enabled` on served MCP on the host loopback with no token. If you use MCP, add a token after updating; until you do, MCP stays off and the log says why. `/mcp` stays blocked through Ingress either way.
- atvloadly's `MCP_ENABLED`/`MCP_TOKEN` environment overrides are cleared before it starts, so the app options are the only source of the MCP settings. The token is passed to the config renderer in its environment, not on a command line.
- Home Assistant backups now leave out folders that are rebuilt on start or only hold work in progress: `tmp`, `PlumeImpactor/lib`, `PlumeImpactor/backups/.staging` and `DeveloperDiskImages`. App-data archives under `ipa/<id>/backup` are still included. See **Backups** in the documentation.
- Documentation: the harmless `ResolveHostName() failed: Timeout reached` log line is explained.
- Tests: the integration test checks that the backend returns 404 for `/mcp` when MCP is off, then starts the app again on the same data with a token and checks 401 without it, acceptance with it, that the token is in no log, command line or environment, and that Ingress still blocks `/mcp`. The entrypoint fixture is now the file released in atvloadly v0.9.1.

## 0.6.2 — 2026-12-16

- Upstream atvloadly v0.9.1 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.1)), pinned by digest `sha256:0e0ea13d3740…`. Previously v0.9.0.
- Proposed automatically by the upstream workflow. Before publishing, CI builds both architectures, checks the Ingress rewrite signatures against the new binary and loads the web UI through the proxy. Check Apple TV pairing and an install after updating.

## 0.6.1 — 2026-12-14

- Upstream atvloadly v0.9.0 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.0)), pinned by digest `sha256:b85f8a9be2a1…`. Previously v0.8.9.
- Proposed automatically by the upstream workflow. Before publishing, CI builds both architectures, checks the Ingress rewrite signatures against the new binary and loads the web UI through the proxy. Check Apple TV pairing and an install after updating.

## 0.6.0 — 2026-12-14

Distribution as a Home Assistant app repository with prebuilt images. Upstream: atvloadly v0.8.9 (pinned by digest).

- Published as prebuilt images for **amd64 and aarch64** (Home Assistant Green, Yellow, Raspberry Pi 4/5) from GitHub Actions, so installing or updating pulls an image instead of building on the device.
- `network_interface` now defaults to `auto` (the interface that carries the default route). Installs with saved options keep their value.
- New option `mcp_enabled` (default off): sets `mcp.enabled` in atvloadly's runtime config. atvloadly releases that support it stop serving MCP on loopback; older releases ignore it. `/mcp` stays blocked through Ingress either way.
- The upstream entrypoint is patched by `patch-upstream-entrypoint.sh`, which accepts the current entrypoint and one that already `exec`s the server, and still fails the build on any other change.
- The runtime config is rendered by `render-runtime-config.py` (unchanged behaviour: loopback listener, persisted config untouched).
- The image version comes from the build (`BUILD_VERSION`), so it is no longer hard-coded in the scripts.
- Docs updated for multi-architecture installs, first-run pairing, free-account limits, refresh timing and licensing.
- CI: offline unit tests, image builds for both architectures (including the Ingress signature check), and an integration test that runs the image behind a simulated Supervisor and fails if any web UI URL would leave the Ingress path. A scheduled workflow proposes upstream atvloadly updates as pull requests.

**Validation:** offline tests pass locally (ShellCheck, nginx, stub-backend Ingress tests, entrypoint and config rendering, bump scripts). The image build and integration test run in GitHub Actions; they have not run in a real Docker environment yet. Apple TV pairing and installs need checking on hardware after the first published release.

## 0.5.14 — 2026-12-14

- Fix app icons, custom-icon previews and per-app task logs under Ingress. atvloadly v0.8.9 builds these as `` `/apps/${id}/…` `` template literals, which no rule rewrote; they now stay inside the Ingress path.
- Header logo rule no longer depends on the minifier's variable name (`qe=`); it matches the anchor's attributes only.
- Remove the v0.7.1 (`Nd="/"`) and v0.8.7 (`Bd="/"`) preloader rules. Neither string occurs in the pinned v0.8.9 binary.
- New build-time check (`ingress-signature-check.py`): the image build fails if the pinned binary lacks any string in the template's build-specific rewrite block. Patterns are read from the template, so new rules are covered automatically.
- The upstream entrypoint now `exec`s atvloadly, so the watchdog and shutdown path signal the server itself rather than upstream's `/bin/sh` wrapper. The build asserts the rewrite and that no `-c /data/config.yaml` remains.
- Ingress proxy listens on the hassio bridge address (normally `172.30.32.1`) instead of all interfaces, so TCP/18099 is no longer reachable from the LAN. If the address cannot be read, it falls back to the previous listener with a warning; the Supervisor-only ACL is unchanged.
- Avahi publishing is off by default (`disable-publishing=yes`, `publish-addresses=no`). atvloadly only browses `_apple-mobdev2`, `_remotepairing` and `_remotepairing-manual-pairing`. Installs with saved options keep their current value of `avahi_publish_addresses`.
- `avahi_startup_wait_seconds` is now a maximum: startup continues as soon as the Avahi socket appears. Nginx readiness is polled for up to 5 s instead of a fixed 1 s sleep.
- `network_interface: auto` follows the IPv4 default-route interface.
- The health check uses the backend port and Ingress address this instance applied at startup, not `options.json`.
- README, DOCS and option descriptions rewritten for v0.5.14 / atvloadly v0.8.9, including the shared host-loopback limitation. Changelog de-duplicated and reordered.

**Validation:** String counts from the live v0.8.9 container (`/apps/` 3, brand anchor 1, `qe=` brand 1, preloader 1, scanner WebSocket 1, `Bd`/`Nd` 0) informed the rule changes. Offline suite (`tests/run-tests.sh`) passes: ShellCheck, `nginx -t`, stub-backend rewrite/MCP/JSON/HTML checks, listener binding, signature check pass/fail cases, entrypoint rewrite against an entrypoint rebuilt from upstream's v0.8.9 Dockerfile, Avahi config edit (idempotent), bridge-address detection, health check. Not yet built or run on HAOS; Ingress through Home Assistant, Apple TV discovery, pairing, installs and refresh need checking after update.

## 0.5.13 — 2026-12-11

- Fix v0.8.9 Vite asset preloader using the exact observed Ir/Mu/Ae signature.
- Retain the prior dynamic API template-literal fix and pinned upstream image.
- No changes to ingress ACLs, backend binding, persistent data or discovery.
- Browser and signing validation pending on HAOS.


## 0.5.12 — 2026-12-11

- Upgrade upstream to atvloadly v0.8.9; immutable GHCR digest resolved at staging.
- Permanently retain the tested backtick API Ingress rewrite from v0.5.11.
- Retain existing security, branding, discovery and persistent data configuration.
- Upstream frontend compatibility and App Group signing require on-device validation.


## 0.5.11 — Ingress logo navigation

- Fix the upstream v0.8.7 `href:"/"` header brand anchor escaping the authenticated Home Assistant Ingress iframe to the HA dashboard. Replace only that exact brand link in the JavaScript response with the Vue hash-router Home route, `href:"#/home"`.
- Preserve all v0.5.10 responsive CSS and security restrictions.
- Add synthetic and HAR-driven Nginx regression tests for the brand link without adding the HAR or its sensitive tokens to the package.
- Validate with actual HAOS browser navigation after installation.


## 0.5.10 — Fluid responsive HAOS layout

- Remove the fixed 300px device-control column from v0.5.9. Device controls and Installed Apps now have flexible, font-relative sizing (`ch` bases), with automatic wrapping when available panel width decreases.
- Remove the extra viewport-dependent desktop split in the wrapper. A single CSS Flexbox rule adapts to the actual available Home Assistant app panel width as the window or Home Assistant sidebar changes.
- Remove upstream's main content width cap while retaining bounded fluid padding and existing upstream mobile device-control visibility.
- Keep changes limited to HTML styles inserted through authenticated Ingress. The upstream v0.8.7 image and digest, logo, WebSocket/asset rewrites, access controls, D-Bus/Avahi and persistent data are unchanged.
- Add desktop/tablet/mobile and collapsed/expanded-sidebar Chromium regression checks, plus the existing Nginx, API and MCP tests.

**Validation:** Local layout and proxy tests pass. Live HAOS/browser and physical Apple TV behaviour remain to be verified.


## 0.5.9 — Full-width HAOS Ingress layout (desktop only)

- Expand atvloadly v0.8.7's main desktop layout to fill Home Assistant's available panel width, instead of retaining upstream's `max-width: 1500px` centred column.
- Keep the Home page's device controls in a 300px left column while allowing Installed Apps to take remaining horizontal space on wide desktops. Preserve upstream mobile and tablet breakpoints.
- Add an HTML-only CSS override at the end of `<head>` through the authenticated Nginx Ingress proxy. No upstream code/assets, signing database, or persistent settings are modified.
- Add Nginx integration tests to confirm the override is emitted once in HTML, stays out of JSON responses, and does not weaken MCP or network access restrictions.
- Preserve v0.8.7 upstream image digest, v0.5.8 scanner WebSocket fix, app icon/logo, D-Bus, Avahi, health and security configuration.

**Validation:** Offline Nginx and package tests pass; live browser appearance and Apple TV pairing still require validation.


## 0.5.8 — v0.8.7 Ingress WebSocket compatibility

- Correct device scanner WebSocket URL exposed by the December 2026 browser HAR: upstream v0.8.7 constructs `${n}//${window.location.host}/ws/tools/scan`, which bypasses the Home Assistant Ingress prefix and fails to upgrade.
- Add a narrowly scoped Nginx JS response replacement for `window.location.host}/ws/` using the Supervisor-provided `X-Ingress-Path`. Retain all working Vite preloader and API rewrites.
- Add Nginx integration checks for synthetic and captured scanner JavaScript as well as an HTTP/1.1 WebSocket `101 Switching Protocols` upgrade through the proxy.
- Preserve upstream v0.8.7, branding, data, Ingress access controls, backend loopback binding, D-Bus and Avahi configuration, and the GUI-based update workflow.

**Validation:** Offline Nginx tests and actual HAR scanner chunk rewritten locally; authenticated browser and physical Apple TV scanning still require validation.


## 0.5.7 — v0.8.7 Ingress dynamic-import compatibility

- Correct the root-path Vite asset preload regression demonstrated by the December 2026 browser HAR: upstream atvloadly v0.8.7 generates `Bd="/"`, while the prior proxy rewrote only the v0.7.1 variable `Nd="/"`.
- Add a narrow Nginx substitution for `Bd="/"` to the Supervisor-provided Ingress prefix. Retain the previous rule for older bundles.
- Expand synthetic Nginx regression tests and support running those tests locally against the real HAR JavaScript response without shipping the HAR or its private data.
- Preserve the uploaded brand assets, upstream v0.8.7 digest, existing app slug, persisted signing data, D-Bus/Avahi, MCP restrictions and backend loopback binding.

**Validation:** Offline Nginx tests including the actual captured v0.8.7 main bundle. Live HAOS browser and Apple TV functionality still require validation.


## 0.5.6 — Updated Apple TV App Manager branding

- Replace Home Assistant app `icon.png` (256×256) and `logo.png` (512×512) with the **new supplied multicolour A design**, resized from the original image without regenerating or altering its design.
- Retain the original uploaded transparent PNG as `brand-source.png` (746×709) for future asset regeneration.
- No changes to the upstream atvloadly v0.8.7 image, runtime entrypoint, Ingress, MCP restrictions, D-Bus/Avahi, credentials, network privileges, database handling or health checks.
- Preserve the same local app identity (`local_atvloadly`) and use the normal stage-only Home Assistant GUI update workflow.

**Validation:** Branding and archive checks performed locally. HAOS build/GUI appearance and upstream v0.8.7 compatibility have not been verified on the target host.


## 0.5.5 — Upstream atvloadly v0.8.7

- Update the upstream atvloadly base image from v0.7.1 to v0.8.7, published 26 November 2026.
- Pin the base image to the verified GitHub Container Registry multi-architecture manifest digest to prevent unexpected changes to the upstream build.
- Preserve all HAOS-specific security controls from 0.5.4: loopback backend, authenticated Ingress, MCP proxy denial, file permissions, private D-Bus/Avahi and quiet health checks.
- Retain the upstream entrypoint compatibility assertion. **If upstream changed its command-line layout, the Docker build deliberately fails rather than silently exposing the management API.**
- Add an optional read-only GitHub release checker; it never downloads, replaces, or executes upstream code.
- All existing app data, pairing records and signing material remain in the Supervisor-managed /data volume. No source stage operation touches /data.

**Unverified:** Actual build/start/Ingress frontend/Apple TV signing compatibility with upstream v0.8.7. Database schema migrations may occur when the new upstream application first starts; take a cold HAOS app backup before updating.


## 0.5.4 — Quiet periodic health checks

- Replace repeated HTTP 200 and intentionally denied HTTP 403 watchdog/Docker health probes with read-only TCP and UNIX socket liveness checks.
- Retain startup HTTP API readiness, independent proxy access control, Supervisor-only allowlist, and manual SSH regression HTTP/API/MCP/WebSocket checks.
- Preserve installed application identity, persistent signing data, discovery topology, frontend Ingress rewrites and all existing runtime security restrictions.
- Limitation: socket liveness alone does not demonstrate the backend is processing HTTP; rerun the explicit security smoke test for deeper verification.


## 0.5.3 — Experimental security hardening

- Supervisor ingress and loopback-only upstream configuration retained from 0.5.2.
- Auto-start at boot and cold app backups for scheduled refresh/consistent SQLite backups.
- Targeted root-only sensitive data, key and DB file permissions; symlink safety checks.
- D-Bus socket restricted to root/avahi service group with verified unprivileged access.
- Added Docker HEALTHCHECK and periodic service watchdog/readiness, bounded SIGTERM cleanup.
- Removed explicit privileged NET_RAW request; retained required host discovery networking pending real hardware validation.
- Added Avahi troubleshooting tools and counter-based invalid-interface warning suppression.
- Added read-only SSH security regression for representative APIs, unauthenticated WebSocket upgrade, MCP path variants, file ownership, capabilities and health.
- Preserved existing frontend Vite Ingress rewrites, branding, slug and data.

Known limitations: upstream MCP remains on host-shared loopback; full authenticated API/upload/WebSocket/Apple TV functional tests await live validation. Not a stable community release.
