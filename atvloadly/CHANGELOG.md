# Changelog

## 0.7.7 (2027-01-01)

- Upstream atvloadly v0.10.1 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.10.1)), pinned by digest `sha256:44ee3749f9d7`. Previously v0.10.0.

## 0.7.6 (2026-12-30)

- Upstream atvloadly v0.10.0 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.10.0)), pinned by digest `sha256:f7bf0efcfb4e`. Previously v0.9.6.
- usbmuxd is no longer part of the app, because atvloadly doesn't use it any more.
- atvloadly no longer supports devices paired over Lockdown, the older protocol. This app has never paired a device that way, so it only matters if you brought data over from another atvloadly install. The web UI shows `Lockdown` next to such a device: pair it again, which needs tvOS 17.4 or later.

## 0.7.5 (2026-12-27)

- Upstream atvloadly v0.9.6 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.6)), pinned by digest `sha256:df7932549f73`. Previously v0.9.5.

## 0.7.4 (2026-12-27)

- The app checks every 5 minutes that atvloadly is still isolated, not only at startup. If two checks in a row find a problem, the app stops and the log says why.
- New option `require_apparmor`, off by default. With it on, the app refuses to start unless its own AppArmor profile is enforced.
- When a service stops by itself, the log gives its exit status, and the signal if there was one.

## 0.7.3 (2026-12-26)

- Upstream atvloadly v0.9.5 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.5)), pinned by digest `sha256:598cd3262e5c…`. Previously v0.9.3.

## 0.7.2 (2026-12-24)

- atvloadly, plumesign and usbmuxd no longer run as root. Every service has its own user and no capabilities, except that atvloadly and plumesign share one.
- The app has its own AppArmor profile, which limits what each service can open and run. Its security rating goes from 6 to 7.
- Files under `/data` belong to the service that uses them. This is set on every start, so existing installs and restored backups are updated on their own.
- Only Nginx can connect to atvloadly's API socket.

To go back to 0.7.1, uninstall the app before restoring its backup. See [Updating and rolling back](https://github.com/MrAlexJRoberts/ha-atvloadly/blob/main/atvloadly/DOCS.md#updating-and-rolling-back).

## 0.7.1 (2026-12-22)

- The image build installs Ubuntu's latest package updates instead of waiting for upstream to rebuild its image. Upstream's own builds of usbmuxd2 and libimobiledevice are kept.
- The Ingress proxy refuses paths with an encoded percent sign (`%25`).
- The Apple account sessions and pairing records are made readable by root only on every start. The app stops if one of those files or folders is a symlink.
- Images have a signed build provenance attestation. See [Verifying an image](https://github.com/MrAlexJRoberts/ha-atvloadly/blob/main/SECURITY.md#verifying-an-image).
- The latest release is scanned for new vulnerabilities every day.

## 0.7.0 (2026-12-21)

- atvloadly no longer listens on a network port, so the web UI and API are only reachable through Ingress. Before this, Home Assistant Core and other apps on the host network could use the API on `127.0.0.1:5533` without signing in. Anything of yours that used that address stops working.
- MCP still works at `http://127.0.0.1:<service_port>/mcp` with the token, and `service_port` is now only for that. To use a custom icon with the MCP `install_app` tool, upload it in the web UI first.
- The app checks on startup that atvloadly can't be reached any other way, and stops if it can.
- `network_interface: auto` also works with only an IPv6 default route.
- Migration script: `--rollback` works after an interrupted run, every copied file is checked against the source, and only one run can be going at a time.
- Releases are blocked by critical or high vulnerabilities in the packages this app adds, if there's a fix.

## 0.6.6 (2026-12-21)

- Upstream atvloadly v0.9.3 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.3)), pinned by digest `sha256:a701e91b9b36`. Previously v0.9.2.
- Fixes Apple ID logins failing with `Authentication SRP error 503`. If yours failed, log in again.
- The web UI works under Ingress without the proxy rewriting its URLs.

## 0.6.5 (2026-12-19)

- Upstream atvloadly v0.9.2 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.2)), pinned by digest `sha256:086e395a79c4`. Previously v0.9.1.

## 0.6.4 (2026-12-17)

Turn on **Watchdog** on the app's Info tab after updating, so the Supervisor restarts the app if it stops.

- The Ingress proxy only listens on the hassio bridge. If it can't find the bridge within 30 seconds, the app stops.
- The app asks atvloadly every 5 minutes whether it's working, and stops after three failures in a row. Expired apps are only logged.
- If a service exits, the app stops and the log names it.
- Startup stops with an error if port 18099 or the backend port is already in use.
- The migration script checks the copy before swapping it in, and has `--rollback` and `--remove-old`.
- Images are tested and scanned before release, and a published version is never overwritten. Each release has an SBOM and a scan report.
- Licensed under the GNU AGPL-3.0.

## 0.6.3 (2026-12-16)

- No longer marked experimental.
- New option `mcp_token`. MCP needs a token of at least 16 characters, which clients send as `Authorization: Bearer <token>`. In 0.6.2 it had none, so if you use MCP, add one after updating.
- Backups leave out folders that are rebuilt on start or only hold work in progress: `tmp`, `PlumeImpactor/lib`, `PlumeImpactor/backups/.staging` and `DeveloperDiskImages`.

## 0.6.2 (2026-12-16)

- Upstream atvloadly v0.9.1 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.1)), pinned by digest `sha256:0e0ea13d3740`. Previously v0.9.0.

## 0.6.1 (2026-12-14)

- Upstream atvloadly v0.9.0 ([release notes](https://github.com/bitxeno/atvloadly/releases/tag/v0.9.0)), pinned by digest `sha256:b85f8a9be2a1`. Previously v0.8.9.

## 0.6.0 (2026-12-14)

- Installs from an app repository, with prebuilt images for amd64 and aarch64.
- `network_interface` defaults to `auto`. Saved options are kept.
- New option `mcp_enabled`, off by default.

## 0.5.14 (2026-12-14)

- Fixes app icons, custom icon previews and per-app task logs under Ingress.
- The Ingress proxy listens on the hassio bridge address instead of all interfaces.
- Avahi publishing is off by default. Saved options are kept.
- `network_interface: auto` uses the interface with the IPv4 default route.
- `avahi_startup_wait_seconds` is now a maximum.

## 0.5.13 (2026-12-11)

- Fixes asset preloading under Ingress with atvloadly v0.8.9.

## 0.5.12 (2026-12-11)

- Upstream atvloadly v0.8.9.

## 0.5.11

- Fixes the header logo opening the Home Assistant dashboard instead of atvloadly's home page.

## 0.5.10

- The layout adapts to the width of the Home Assistant panel.

## 0.5.9

- The web UI uses the panel's full width on desktop.

## 0.5.8

- Fixes the device scanner's WebSocket under Ingress.

## 0.5.7

- Fixes asset preloading under Ingress with atvloadly v0.8.7.

## 0.5.6

- New icon and logo.

## 0.5.5

- Upstream atvloadly v0.8.7, pinned by digest. Previously v0.7.1.

## 0.5.4

- Health checks connect to each service without sending a request, which keeps the log quiet.

## 0.5.3

- Starts at boot, and stops while it's backed up.
- The signing keys and database are only readable by root.
- Added a Docker health check and a watchdog for the app's services.
- No longer asks for `NET_RAW`.
