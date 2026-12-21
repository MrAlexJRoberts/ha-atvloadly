# Apple TV App Manager

Unofficial Home Assistant app that runs [bitxeno/atvloadly](https://github.com/bitxeno/atvloadly) to sideload apps to Apple TV and iPhone and refresh their signatures automatically. The upstream image is pinned by digest and its binary is not modified. The pinned atvloadly version is listed in the changelog.

Open **Settings → Apps → Apple TV App Manager → Open Web UI**. There is no separate login: access is through Home Assistant's authenticated Ingress, so keep Home Assistant updated and protect your account with MFA.

## First steps

1. On the app's **Info** tab, turn on **Watchdog**, then start the app and open the web UI. With Watchdog on, the Supervisor restarts the app if it stops because a component failed (see below).
2. On the Apple TV, open **Settings → Remotes and Devices → Remote App and Devices** and keep that screen open.
3. In the web UI, select the Apple TV under **Add New Device** and enter the PIN it shows.
4. Sign in with an Apple account under **Accounts**. Upstream recommends a dedicated account rather than your everyday one, and Apple sends a 2FA code to that account's trusted devices or phone number when atvloadly signs in.
5. Select the paired Apple TV on the home page and install an IPA.

A free Apple account signs apps for 7 days, allows 3 sideloaded apps per device and 10 App IDs at a time (each app extension needs its own App ID). Under **Settings → Auto Refresh App**, choose refresh hours that end before your nightly Home Assistant backup (by default between 4:45 and 5:45), because the app stops while it is backed up.

## How it fits together

- **atvloadly** has no TCP port. It serves only on a Unix socket, `/run/atvloadly-backend/atvloadly.sock`, in a folder inside the app's own container that only root and the gateway's Nginx workers can open. Upstream's own entrypoint starts it, unchanged, with a runtime copy of its config that sets this socket as `listen_addr`. The wrapper never edits your persisted `/data/config.yaml`, and a `listen_addr` or MCP setting saved there doesn't change any of this. At startup the app checks that atvloadly is listening on the socket and nowhere else, and stops if it isn't.
- **Nginx Ingress gateway** listens on TCP 18099 on the hassio bridge address (normally `172.30.32.1`), so the port is not reachable from your LAN. It admits only the Supervisor's Ingress proxy (`172.30.32.2`) and returns 404 for `/mcp`. atvloadly's web UI uses relative URLs, so it works inside the Ingress path without any rewriting; the gateway only adds the layout styles to the page.
- **MCP**, only when you turn it on: the same Nginx also listens on `127.0.0.1:<service_port>` and passes `/mcp` there to atvloadly, which checks the token. Every other path on that port returns 404, so the web API stays behind Ingress.
- **Private D-Bus and Avahi** inside the app discover Apple TVs on the chosen interface. atvloadly only browses (`_apple-mobdev2._tcp`, `_remotepairing._tcp`, `_remotepairing-manual-pairing._tcp`), so publishing is off by default.
- **Supervision**: every 15 seconds the start script checks that D-Bus, Avahi, Nginx and atvloadly are running and that their sockets accept connections. Every 5 minutes it also asks atvloadly's `/healthcheck` whether it is answering, so a backend that accepts connections but has stopped responding is caught too. If a component exits, the app stops at once. It also stops after three failed socket checks in a row, or three failed HTTP checks in a row (retried every minute, each with a 10-second limit for the whole request). The log names the component. Apps with expired signatures are reported once and never cause a stop: that is atvloadly working, with apps to refresh. An answer the app doesn't recognise isn't a failure either, but three in a row are logged as a likely upstream change. usbmuxd is only reported (`usbmuxd is not running`): atvloadly restarts it itself when it next needs it. The app does not restart itself: turn on **Watchdog** on the Info tab and the Supervisor restarts it (with increasing delays if it keeps failing).
- **Docker health check**: connects to each component's socket, and reads the start script's record of its last HTTP check. It doesn't count HTTP failures a second time; it fails if that record is missing or overdue, which means the start script's own checks have stopped.

## Options

| Option | Default | Notes |
|---|---|---|
| `network_interface` | `auto` | Interface for Apple TV discovery. `auto` uses the interface that carries the default route: IPv4 first, or IPv6 first if only IPv6 discovery is on, then the other. If the host has no default route, enter a name such as `enp1s0` or `end0`. |
| `service_port` | `5533` | Port of the MCP listener on the host loopback, used only when `mcp_enabled` is on. 1024–65535, not 18099. atvloadly itself has no TCP port. |
| `avahi_ipv4` / `avahi_ipv6` | on / on | mDNS address families. At least one must be on. |
| `avahi_publish_addresses` | off | Lets Avahi publish this host's addresses. Not needed; when on it can clash with the HAOS hostname ("Host name conflict" in the log). |
| `avahi_debug` | off | Verbose Avahi logging. |
| `suppress_avahi_invalid_interface_logs` | on | Hides only the repetitive "Received packet from invalid interface." warning and prints a count every 250. |
| `avahi_startup_wait_seconds` | `3` | Maximum wait (1–15 s) for Avahi's socket; startup continues as soon as it appears. |
| `mcp_enabled` | off | Serves atvloadly's MCP endpoint (tools that install and refresh apps) at `http://127.0.0.1:<service_port>/mcp` on this machine's loopback. Only `/mcp` is reachable there; to use a custom icon with `install_app`, upload it in the web UI first. Never reachable through Ingress. Needs `mcp_token`: without a valid token MCP stays off, the port stays closed and the log says why. |
| `mcp_token` | empty | Token MCP clients must send as `Authorization: Bearer <token>`. At least 16 characters with no spaces; `openssl rand -hex 24` makes a good one. If empty, an `mcp.token` already set in atvloadly's own config is used. |

Changed defaults only apply if you have never saved this app's configuration; otherwise your saved values are kept.

## Security limits

- **MCP on the host loopback.** The app uses host networking for Apple TV discovery, so when MCP is on, `127.0.0.1:<service_port>` is the host's loopback: Home Assistant Core and other host-network apps on this machine can reach `/mcp` there, and the token is what protects it. Nothing else of atvloadly's API is reachable there. With MCP off, nothing of atvloadly's is reachable outside Ingress.
- **Relative URLs from upstream.** Ingress works because atvloadly builds every web UI URL relative to the page. CI loads the real web UI through the proxy and fails if any URL would leave the Ingress path, so an upstream update that breaks this fails CI instead of reaching you.

## Log messages worth knowing

- `READY: upstream API, protected proxy and discovery sockets healthy`: startup completed.
- `… did not stop within 20s of SIGTERM; killing it`: on stop, that component had to be killed. If it's atvloadly, it may have been in the middle of something; check the apps it was installing or refreshing.
- `Starting Ingress proxy on 172.30.32.1:18099`: the gateway is bound to the hassio bridge only.
- `ERROR: No IPv4 address on the hassio bridge after 30s`: the app could not find the bridge the Supervisor uses to reach it, and stops rather than listen on every interface. Home Assistant OS and Supervised installs always have this bridge; restart the app, and if it persists, check the host's network in **Settings → System → Network**.
- `network_interface auto: using default-route interface …`: the interface chosen for discovery.
- `ERROR: Port 18099 on 172.30.32.1 is already in use` or `Port 5533 on 127.0.0.1 is already in use`: another app on the host network holds that port. The second only happens with MCP on; choose another `service_port`.
- `atvloadly isolation verified: Unix socket only (root:www-data 0660), no TCP listener`: atvloadly started on its private socket. If this check fails, the app stops with `ERROR: atvloadly is not isolated as expected: …` instead of running with a listener it shouldn't have.
- `Health check failed (1/3): …`: a component stopped accepting connections; the message names it. The app stops after three failures in a row, or logs `Health check passing again` if it recovers.
- `ERROR: Avahi exited unexpectedly` (or D-Bus, the Ingress proxy, atvloadly): that component stopped, so the app stopped. With Watchdog on, the Supervisor starts it again.
- `HTTP check: atvloadly reports apps with expired signatures`: some enabled apps need refreshing (**Refresh** in the web UI, or check the account under **Accounts**). The app keeps running, and logs again when none are expired.
- `HTTP check failed (1/3): no answer within 10s` (or `database error`): atvloadly did not answer its health check, or could not read its database. The app stops after three in a row, or logs `HTTP check passing again` if it recovers.
- `MCP enabled; requests need the token` and `MCP on: the proxy also passes /mcp, and nothing else, on 127.0.0.1:5533`: MCP is on.
- `mcp_enabled is on but mcp_token is missing …`: MCP was asked for without a usable token, so it stays off.

## Backups

The app is backed up cold: the Supervisor stops it for the backup and starts it again afterwards. Backups hold atvloadly's database and settings, device pairing records, uploaded IPAs and any app-data archives atvloadly has made (`ipa/<id>/backup`), so they grow as you add apps and archives. Folders that are rebuilt on start or only hold work in progress are left out: `tmp`, `PlumeImpactor/lib`, `PlumeImpactor/backups/.staging` and `DeveloperDiskImages`.

## Updating and rolling back

Updates are published as new app versions after the CI checks pass. Before updating, a partial backup of this app (**Settings → System → Backups**) lets you roll back: restore that backup to return to the previous version and data. Upstream may migrate its database on first start of a new version.

## Moving from a local install

If you ran this app as a local install (built from `/addons/local`, slug `local_atvloadly`), its data (pairing records, Apple account sessions, signing identities and installed-app records) stays with that slug. `scripts/migrate-local-to-repo.sh` copies it to the repository install:

1. Take a backup of the local install (**Settings → System → Backups**).
2. Install **Apple TV App Manager** from this repository. Don't start it. Note its slug from the app's page (for example `d37c76ea_atvloadly`).
3. Stop the local install.
4. Copy `scripts/migrate-local-to-repo.sh` to `/share`. In the **Advanced SSH & Web Terminal** app, with **Protection mode** off (the script needs Docker), run it without `--apply` first. That only checks and reports:

   ```sh
   bash /share/migrate-local-to-repo.sh --to d37c76ea_atvloadly
   bash /share/migrate-local-to-repo.sh --to d37c76ea_atvloadly --apply
   ```

5. Start the repository install and check that your devices and apps are listed. Then uninstall the local install.

What `--apply` does:

- It refuses if either app is running, if another run of the script is working, if there isn't room for the archive and the copy, or if the source holds a symlink pointing outside it or a device file. It skips sockets and the folders atvloadly rebuilds on start.
- One run holds a lock from its first check until the swap is done, so no other run of the script can change these folders in between. The lock can't stop the Supervisor starting an app, for example for a scheduled backup. So keep both apps stopped, and don't start a backup or an update, until the script has finished.
- It archives the source to `/share/atvloadly-migration/local_atvloadly-<time>.tar.gz`.
- It copies the source into a new folder and checks the copy: every file against the source's SHA-256, and the database with SQLite's `quick_check`.
- It checks again that both apps are still stopped, keeps the target's own configuration, and only then swaps the copy in. The old target folder is kept.
- The source is never changed.

To undo it, stop the app and run the script with `--rollback <time>`, using the time the migration printed. That also works if a run was interrupted halfway through the swap and the target folder is missing, which the script tells you about. Once you're happy, `--remove-old <time>` deletes the folders it kept. It refuses while the target folder is missing, because the kept folder is then the only copy.

**The archive holds everything needed to act as your Apple account on these devices.** The script makes it readable by root only, but other apps that map `/share` run as root, and the Samba app shares `/share` on your network. Delete it once you no longer need it, or move it somewhere private.

## Licence

atvloadly is licensed under the GNU AGPL-3.0; its source is at https://github.com/bitxeno/atvloadly (the pinned version is in the changelog and the Dockerfile). This app's own source, including everything it adds to the upstream image, is in the repository linked from the app's page.
