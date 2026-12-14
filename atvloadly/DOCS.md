# Apple TV App Manager

Unofficial, experimental Home Assistant app that runs [bitxeno/atvloadly](https://github.com/bitxeno/atvloadly) to sideload apps to Apple TV and iPhone and refresh their signatures automatically. The upstream image is pinned by digest and its binary is not modified. The pinned atvloadly version is listed in the changelog.

Open **Settings → Apps → Apple TV App Manager → Open Web UI**. There is no separate login: access is through Home Assistant's authenticated Ingress, so keep Home Assistant updated and protect your account with MFA.

## First steps

1. Start the app and open the web UI.
2. On the Apple TV, open **Settings → Remotes and Devices → Remote App and Devices** and keep that screen open.
3. In the web UI, select the Apple TV under **Add New Device** and enter the PIN it shows.
4. Sign in with an Apple account under **Accounts**. Upstream recommends a dedicated account rather than your everyday one, and Apple sends a 2FA code to that account's trusted devices or phone number when atvloadly signs in.
5. Select the paired Apple TV on the home page and install an IPA.

A free Apple account signs apps for 7 days, allows 3 sideloaded apps per device and 10 App IDs at a time (each app extension needs its own App ID). Under **Settings → Auto Refresh App**, choose refresh hours that end before your nightly Home Assistant backup (by default between 4:45 and 5:45), because the app stops while it is backed up.

## How it fits together

- **atvloadly** runs with a runtime copy of its config that forces `listen_addr: 127.0.0.1`. The wrapper never edits your persisted `/data/config.yaml`.
- **Nginx Ingress gateway** listens on TCP 18099 on the hassio bridge address (normally `172.30.32.1`), so the port is not reachable from your LAN. It admits only the Supervisor's Ingress proxy (`172.30.32.2`), rewrites the web UI's root-absolute URLs into the Ingress path, and returns 404 for `/mcp`.
- **Private D-Bus and Avahi** inside the app discover Apple TVs on the chosen interface. atvloadly only browses (`_apple-mobdev2._tcp`, `_remotepairing._tcp`, `_remotepairing-manual-pairing._tcp`), so publishing is off by default.
- **Watchdog**: every 15 seconds the start script checks that atvloadly, Nginx and Avahi are running and their sockets accept connections. If not, the app exits so the Supervisor records the failure.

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
| `mcp_enabled` | off | Lets atvloadly serve its MCP endpoint (tools that install and refresh apps) on this machine's loopback. Never reachable through Ingress. Takes effect with atvloadly releases that support `mcp.enabled`. |

Changed defaults only apply if you have never saved this app's configuration; otherwise your saved values are kept.

## Security limits

- **Host loopback is shared.** The app uses host networking, so `127.0.0.1:<service_port>` is the host's loopback. Home Assistant Core and other host-network apps on this machine can call atvloadly's API there without signing in. It is not reachable from your LAN.
- **Build-specific rewrites.** The Ingress URL rewrites match exact strings in upstream's compiled JavaScript. Every image build checks that each string still exists in the pinned binary, and CI loads the real web UI through the proxy and fails if any URL would leave the Ingress path. An upstream update that changes the bundle therefore fails CI instead of reaching you.

## Log messages worth knowing

- `READY: upstream API, protected proxy and discovery sockets healthy`: startup completed.
- `Starting Ingress proxy on 172.30.32.1:18099`: the gateway is bound to the hassio bridge only.
- `WARNING: cannot read the hassio bridge address`: the gateway fell back to listening on all interfaces; the Supervisor-only ACL still applies.
- `network_interface auto: using default-route interface …`: the interface chosen for discovery.

## Updating and rolling back

Updates are published as new app versions after the CI checks pass. Before updating, a partial backup of this app (**Settings → System → Backups**) lets you roll back: restore that backup to return to the previous version and data. Upstream may migrate its database on first start of a new version.

## Licence

atvloadly is licensed under the GNU AGPL-3.0; its source is at https://github.com/bitxeno/atvloadly (the pinned version is in the changelog and the Dockerfile). This app's own source, including everything it adds to the upstream image, is in the repository linked from the app's page.
