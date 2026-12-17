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

- **atvloadly** runs with a runtime copy of its config that forces `listen_addr: 127.0.0.1`. The wrapper never edits your persisted `/data/config.yaml`.
- **Nginx Ingress gateway** listens on TCP 18099 on the hassio bridge address (normally `172.30.32.1`), so the port is not reachable from your LAN. It admits only the Supervisor's Ingress proxy (`172.30.32.2`), rewrites the web UI's root-absolute URLs into the Ingress path, and returns 404 for `/mcp`.
- **Private D-Bus and Avahi** inside the app discover Apple TVs on the chosen interface. atvloadly only browses (`_apple-mobdev2._tcp`, `_remotepairing._tcp`, `_remotepairing-manual-pairing._tcp`), so publishing is off by default.
- **Supervision**: every 15 seconds the start script checks that D-Bus, Avahi, Nginx and atvloadly are running and that their sockets accept connections. Every 5 minutes it also asks atvloadly's `/healthcheck` whether it is answering (one line in atvloadly's log each time), so a backend that accepts connections but has stopped responding is caught too. If a component exits, the app stops at once. It also stops after three failed socket checks in a row, or three failed HTTP checks in a row (retried every minute, each with a 10-second limit). The log names the component. Apps with expired signatures are reported once and never cause a stop: that is atvloadly working, with apps to refresh. The app does not restart itself: turn on **Watchdog** on the Info tab and the Supervisor restarts it (with increasing delays if it keeps failing).

## Options

| Option | Default | Notes |
|---|---|---|
| `network_interface` | `auto` | Interface for Apple TV discovery. `auto` uses the interface that carries the IPv4 default route; or enter a name such as `enp1s0` or `end0`. |
| `service_port` | `5533` | atvloadly's port on the host loopback. 1024–65535, not 18099. |
| `avahi_ipv4` / `avahi_ipv6` | on / on | mDNS address families. At least one must be on. |
| `avahi_publish_addresses` | off | Lets Avahi publish this host's addresses. Not needed; when on it can clash with the HAOS hostname ("Host name conflict" in the log). |
| `avahi_debug` | off | Verbose Avahi logging. |
| `suppress_avahi_invalid_interface_logs` | on | Hides only the repetitive "Received packet from invalid interface." warning and prints a count every 250. |
| `avahi_startup_wait_seconds` | `3` | Maximum wait (1–15 s) for Avahi's socket; startup continues as soon as it appears. |
| `mcp_enabled` | off | Lets atvloadly serve its MCP endpoint (tools that install and refresh apps) at `http://127.0.0.1:<service_port>/mcp` on this machine's loopback. Never reachable through Ingress. Needs `mcp_token`: without a valid token MCP stays off and the log says why. |
| `mcp_token` | empty | Token MCP clients must send as `Authorization: Bearer <token>`. At least 16 characters with no spaces; `openssl rand -hex 24` makes a good one. If empty, an `mcp.token` already set in atvloadly's own config is used. |

Changed defaults only apply if you have never saved this app's configuration; otherwise your saved values are kept.

## Security limits

- **Host loopback is shared.** The app uses host networking, so `127.0.0.1:<service_port>` is the host's loopback. Home Assistant Core and other host-network apps on this machine can call atvloadly's API there without signing in. It is not reachable from your LAN. When MCP is on, `/mcp` also needs the token.
- **Build-specific rewrites.** The Ingress URL rewrites match exact strings in upstream's compiled JavaScript. Every image build checks that each string still exists in the pinned binary, and CI loads the real web UI through the proxy and fails if any URL would leave the Ingress path. An upstream update that changes the bundle therefore fails CI instead of reaching you.

## Log messages worth knowing

- `READY: upstream API, protected proxy and discovery sockets healthy`: startup completed.
- `Starting Ingress proxy on 172.30.32.1:18099`: the gateway is bound to the hassio bridge only.
- `ERROR: No IPv4 address on the hassio bridge after 30s`: the app could not find the bridge the Supervisor uses to reach it, and stops rather than listen on every interface. Home Assistant OS and Supervised installs always have this bridge; restart the app, and if it persists, check the host's network in **Settings → System → Network**.
- `network_interface auto: using default-route interface …`: the interface chosen for discovery.
- `ERROR: Port 18099 on 172.30.32.1 is already in use` or `Port 5533 on 127.0.0.1 is already in use`: another app on the host network holds that port. For 5533, choose another `service_port`.
- `Health check failed (1/3): …`: a component stopped accepting connections; the message names it. The app stops after three failures in a row, or logs `Health check passing again` if it recovers.
- `ERROR: Avahi exited unexpectedly` (or D-Bus, the Ingress proxy, atvloadly): that component stopped, so the app stopped. With Watchdog on, the Supervisor starts it again.
- `HTTP check: atvloadly reports apps with expired signatures`: some enabled apps need refreshing (**Refresh** in the web UI, or check the account under **Accounts**). The app keeps running, and logs again when none are expired.
- `HTTP check failed (1/3): no answer within 10s` (or `database error`): atvloadly did not answer its health check, or could not read its database. The app stops after three in a row, or logs `HTTP check passing again` if it recovers.
- `GET | /healthcheck` every 5 minutes in atvloadly's own log: the HTTP check above.
- `ResolveHostName() failed: Timeout reached`, just before `Avahi discovery started...`: harmless. atvloadly looks up this host's own `.local` name only to log it, and nothing answers because address publishing is off (`avahi_publish_addresses`). Discovery starts a few seconds later as normal.
- `MCP enabled on the loopback listener`: MCP is on and requests need the token.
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

- It refuses if either app is running, or if the source holds a symlink pointing outside it or a device file. It skips sockets and the folders atvloadly rebuilds on start.
- It archives the source to `/share/atvloadly-migration/local_atvloadly-<time>.tar.gz`.
- It copies the source into a new folder, keeps the target's own configuration, checks the copy, and only then swaps it in. The old target folder is kept.
- The source is never changed.

To undo it, stop the app and run the script with `--rollback <time>`, using the time the migration printed. Once you're happy, `--remove-old <time>` deletes the folders it kept.

**The archive holds everything needed to act as your Apple account on these devices.** The script makes it readable by root only, but other apps that map `/share` run as root, and the Samba app shares `/share` on your network. Delete it once you no longer need it, or move it somewhere private.

## Licence

atvloadly is licensed under the GNU AGPL-3.0; its source is at https://github.com/bitxeno/atvloadly (the pinned version is in the changelog and the Dockerfile). This app's own source, including everything it adds to the upstream image, is in the repository linked from the app's page.
