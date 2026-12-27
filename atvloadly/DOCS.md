# Apple TV App Manager

Unofficial Home Assistant app that runs [bitxeno/atvloadly](https://github.com/bitxeno/atvloadly) to sideload apps to Apple TV and iPhone and refresh their signatures automatically. The upstream image is pinned by digest and its binary is not modified. The pinned atvloadly version is listed in the changelog.

To open it, go to **Settings > Apps > Apple TV App Manager** and select **Open Web UI**. There is no separate login: access is through Home Assistant's authenticated Ingress, so keep Home Assistant updated and protect your account with MFA.

## First steps

1. On the app's **Info** tab, turn on **Watchdog**, then start the app and open the web UI.
2. On the Apple TV, open **Settings > Remotes and Devices > Remote App and Devices** and keep that screen open.
3. In the web UI, select the Apple TV under **Add New Device** and enter the PIN it shows.
4. Sign in with an Apple Account under **Accounts**. Upstream recommends a dedicated account. Apple sends a 2FA code to that account's trusted devices or phone number when atvloadly signs in.
5. Select the paired Apple TV on the home page and install an IPA.

A free Apple Account signs apps for 7 days, and allows 3 sideloaded apps per device and 10 App IDs at a time. Each app extension needs its own App ID. Under **Settings > Auto Refresh App**, choose refresh hours that end before your nightly Home Assistant backup (by default between 4:45 and 5:45), because the app stops while it is backed up.

## What runs in the app

- atvloadly only listens on a private Unix socket inside the app. Nothing else on your network or on the Home Assistant host can reach it.
- Nginx passes Home Assistant's Ingress to that socket, on the hassio bridge only.
- Avahi and D-Bus find Apple TVs on the chosen interface.
- MCP, if you turn it on, is served at `/mcp` on `127.0.0.1:<service_port>`.

If one of these exits, or stops answering three checks in a row, the app stops and the log names it. Turn on **Watchdog** to have the Supervisor restart it.

At startup and every 5 minutes, the app also checks that atvloadly still has its own user, no capabilities, no TCP port, and a socket that only Nginx can open. If two checks in a row find a problem, the app stops. That's usually within 6 minutes of the problem, and 7 at most. A check that can't finish is tried again every minute and never stops the app, but until one finishes there's no limit on how long a problem takes to be found.

## Options

| Option | Default | Notes |
|---|---|---|
| `network_interface` | `auto` | Interface for Apple TV discovery. `auto` uses the interface that carries the default route: IPv4 first, or IPv6 first if only IPv6 discovery is on, then the other. If the host has no default route, enter a name such as `enp1s0` or `end0`. |
| `service_port` | `5533` | Port of the MCP listener on the host loopback, used only when `mcp_enabled` is on. 1024 to 65535, except 18099. atvloadly itself has no TCP port. |
| `avahi_ipv4` / `avahi_ipv6` | on / on | mDNS address families. At least one must be on. |
| `avahi_publish_addresses` | off | Lets Avahi publish this host's addresses. atvloadly doesn't need it, and it can clash with the HAOS hostname ("Host name conflict" in the log). |
| `avahi_debug` | off | Verbose Avahi logging. |
| `suppress_avahi_invalid_interface_logs` | on | Hides only the repetitive "Received packet from invalid interface." warning and prints a count every 250. |
| `avahi_startup_wait_seconds` | `3` | Maximum wait for Avahi's socket, from 1 to 15 seconds. |
| `mcp_enabled` | off | Serves atvloadly's MCP endpoint (tools that install and refresh apps) at `http://127.0.0.1:<service_port>/mcp` on this machine's loopback. Only `/mcp` is reachable there; to use a custom icon with `install_app`, upload it in the web UI first. Never reachable through Ingress. Needs `mcp_token`: without a valid token MCP stays off, the port stays closed and the log says why. |
| `mcp_token` | empty | Token MCP clients must send as `Authorization: Bearer <token>`. At least 16 characters with no spaces, for example from `openssl rand -hex 24`. If empty, an `mcp.token` already set in atvloadly's own config is used. |
| `require_apparmor` | off | Refuses to start unless this app's own AppArmor profile is enforced. When off, the app starts without the profile and logs a warning. With **Watchdog** on, the Supervisor tries a refused start a few more times. |

Changed defaults only apply if you have never saved this app's configuration; otherwise your saved values are kept.

## Security limits

- With MCP on, Home Assistant Core and other host-network apps can reach `/mcp`, and only the token protects it. With it off, nothing of atvloadly's is reachable outside Ingress.
- The app needs host networking to find Apple TVs, so its services can connect to anything the host can.
- Each service runs as its own user under its own AppArmor profile. A flaw in Nginx, Avahi, D-Bus or usbmuxd doesn't reach your Apple Account or signing keys. A flaw in atvloadly does, because it manages them.
- Your Home Assistant backups contain the Apple Account sessions and signing keys, so protect them like the account itself.

Releases from 0.7.1 on are signed. See [Verifying an image](https://github.com/MrAlexJRoberts/ha-atvloadly/blob/main/SECURITY.md#verifying-an-image).

## Notifications

The [notifications blueprint](https://github.com/MrAlexJRoberts/ha-atvloadly/blob/main/blueprints/automation/apple-tv-app-manager-notifications.yaml) sends atvloadly's notifications to your phones and tablets through the Companion App. The setup steps are in the [README](https://github.com/MrAlexJRoberts/ha-atvloadly#configure-notifications), and the [setup guide](https://mralexjroberts.github.io/ha-atvloadly/#configure-notifications) can generate the webhook ID and the URL for you.

- Only the title and message are used. Titles are cut at 200 characters and messages at 1,000.
- A message that's a single word gets `atvloadly: ` in front of it, because the Companion App treats some single words as commands.
- A device that's unavailable is skipped, and the Home Assistant log says so.
- To change who gets notified, edit the automation. To change the webhook ID, change it in the automation and at the end of the URL in atvloadly's settings.
- To get a newer version of the blueprint, use **Re-import blueprint** from its menu under **Settings > Automations & scenes > Blueprints**.

The webhook only accepts requests from your local network, but any device on it can use the webhook ID, so treat it like a password. Home Assistant includes it in the log when it refuses a request, so remove it before you share a log. Two automations with the same ID both run.

### Home Assistant before 2026.5

The blueprint needs 2026.5 or later. On older versions, create an automation, switch the editor to **Edit in YAML**, paste this and replace `YOUR-WEBHOOK-ID` and `YOUR_DEVICE`. The device's action is listed under **Developer tools > Actions** and starts with `notify.mobile_app_`. For more devices, copy the action once per device.

<!-- legacy-automation:start -->
```yaml
alias: atvloadly notifications
triggers:
  - trigger: webhook
    webhook_id: YOUR-WEBHOOK-ID
    allowed_methods:
      - POST
    local_only: true
actions:
  - action: notify.mobile_app_YOUR_DEVICE
    data: >-
      {%- set body = trigger.json if trigger.json is defined and trigger.json is mapping else {} -%}
      {%- set title = body.title | default('', true) | string | trim -%}
      {%- set message = body.message | default('', true) | string | trim -%}
      {%- set message = message or 'atvloadly sent a notification without a message.' -%}
      {{ {'title': title or 'Apple TV App Manager',
          'message': 'atvloadly: ' ~ message if message is match('[A-Za-z0-9_]+$') else message} }}
mode: queued
max: 20
```
<!-- legacy-automation:end -->

Set atvloadly up the same way as for the blueprint. If you switch to the blueprint later, disable this automation first, or both will run.

### Troubleshooting notifications

- The test says it was sent, but the automation has no new trace: Home Assistant answers a webhook request the same way when the ID matches nothing, so atvloadly can't tell. Check that the URL ends with exactly the webhook ID in the automation (it's case-sensitive), that **Content-Type** is `application/json`, and that you selected **Save** in atvloadly's settings and in the automation.
- The test fails with `responded with status code: 405`: **HTTP Method** isn't POST.
- The test fails with `connection refused`: nothing is answering on `127.0.0.1:8123`. If you changed Home Assistant's `server_port`, use that port. A Home Assistant that serves HTTPS itself (an `ssl_certificate` under `http:`) isn't covered by this setup.
- There's a trace, but no notification: open the trace. "No Companion App device to notify" means no device was chosen, or none can receive notifications right now. The log names devices that were skipped. If the trace shows the notification was sent, check the Companion App's notification permission on the phone.
- A phone or tablet isn't in the device list: the list shows the notify entities of the Companion App (Mobile App integration). They appear in Home Assistant 2026.5 and later, once the Companion App is signed in to this Home Assistant with notifications allowed. Open the app on the device, then check **Settings > Devices & services > Mobile App**.
- Only some devices get it: with **The devices chosen below**, select more under **Devices**, or switch to **Every Companion App device**. The log says if one was skipped or failed.

## Log messages

- `READY`: startup completed.
- `AppArmor: this app's own profile is enforced`: normal. A `WARNING` here means Home Assistant didn't load the profile; the app still works, with less to contain it. Turn on `require_apparmor` to have it refuse to start instead.
- `ERROR: require_apparmor is on, but`: the profile isn't enforced. Check that the host supports AppArmor, or turn the option off.
- `atvloadly asked for usbmuxd to be restarted`: an install couldn't reach the Apple TV and is being tried again. This is normal occasionally.
- `HTTP check: atvloadly reports apps with expired signatures`: refresh them in the web UI.
- `Health check failed (1/3)` or `HTTP check failed (1/3)`: a service isn't answering. The app stops after three in a row.
- `ERROR: Avahi exited unexpectedly (status 1)` (or another service): that service stopped, so the app stopped. A status above 128 is usually 128 plus the signal that ended it, such as 137 for SIGKILL. The app can't tell who sent the signal: if you suspect the host ran out of memory, look for `oom-kill` in the host's log.
- `ERROR: atvloadly is not isolated as expected`: atvloadly was reachable in a way it shouldn't be, so the app stopped.
- `ERROR: atvloadly is no longer isolated`: the same, found while the app was running.
- `Isolation check could not finish`: the check itself failed or ran out of time, which says nothing about atvloadly. It's tried again a minute later.
- `ERROR: No IPv4 address on the hassio bridge after 30s`: restart the app. If it persists, check the host's network under **Settings > System > Network**.
- `ERROR: Port <port> on <address> is already in use`: another app on the host network has that port. For 5533, choose another `service_port`.
- `mcp_enabled is on but mcp_token is missing`: MCP stays off until there's a valid token.

## Backups

The Supervisor stops the app while it's backed up. Backups include the database, settings, pairing records, uploaded IPAs and app-data archives, so they grow as you add apps.

## Updating and rolling back

Take a partial backup of this app before updating (**Settings > System > Backups**). To go back, restore it.

To go back from 0.7.2 or later to 0.7.1 or earlier, uninstall the app before restoring the backup. Otherwise the newer AppArmor profile stays loaded and the older version stops with `ERROR: Ingress proxy validation failed`.

## Moving from a local install

A local install (slug `local_atvloadly`) keeps its own data. `scripts/migrate-local-to-repo.sh` copies it to the repository install:

1. Take a backup of the local install.
2. Install **Apple TV App Manager** from this repository, but don't start it. Its slug is on the app's page, for example `d37c76ea_atvloadly`.
3. Stop the local install.
4. Copy the script to `/share`. In the **Advanced SSH & Web Terminal** app, with **Protection mode** off, run it. The first command only checks:

   ```sh
   bash /share/migrate-local-to-repo.sh --to d37c76ea_atvloadly
   bash /share/migrate-local-to-repo.sh --to d37c76ea_atvloadly --apply
   ```

5. Start the repository install and check that your devices and apps are listed. Then uninstall the local install.

Keep both apps stopped, and don't start a backup, until the script has finished. The local install's data isn't changed. To undo the copy, run the script with `--rollback <time>`, using the time it printed. `--remove-old <time>` deletes the folders it kept.

The script leaves an archive in `/share/atvloadly-migration` that contains the Apple Account sessions and signing keys. Delete it once you no longer need it.

## Licence

atvloadly is licensed under the GNU AGPL-3.0; its source is at https://github.com/bitxeno/atvloadly. This app's own source is in the repository linked from the app's page.
