<div align="center">

<img src="atvloadly/icon.png" width="88" height="88" alt="">

# Apple TV App Manager

**Sideload apps on Apple TV and iPhone from Home Assistant.**<br>
[atvloadly](https://github.com/bitxeno/atvloadly) can refresh your apps automatically before their signatures expire.

**[Open the interactive setup guide →](https://mralexjroberts.github.io/ha-atvloadly/)**

[Install](#install-in-home-assistant) &nbsp;·&nbsp; [Pair a device](#pair-a-device) &nbsp;·&nbsp; [Configure notifications](#configure-notifications) &nbsp;·&nbsp; [Troubleshooting](#troubleshooting) &nbsp;·&nbsp; [Documentation](atvloadly/DOCS.md) &nbsp;·&nbsp; [Changelog](atvloadly/CHANGELOG.md)

</div>

## Install in Home Assistant

Prebuilt for **Home Assistant OS** on `amd64` and `aarch64`.

1. Select **Add app repository** and confirm **Add**. You only need to do this once.
2. Select **Show app** to open Apple TV App Manager, then **Install → Start → Open Web UI**.

<!-- repo-links:start -->
[![Add repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https://github.com/MrAlexJRoberts/ha-atvloadly)
[![Open the app in Home Assistant](https://my.home-assistant.io/badges/supervisor_app.svg)](https://my.home-assistant.io/redirect/supervisor_app/?app=d37c76ea_atvloadly&repository_url=https://github.com/MrAlexJRoberts/ha-atvloadly)

Or add `https://github.com/MrAlexJRoberts/ha-atvloadly` as a repository from the app store's menu (**Repositories**). Home Assistant gives the app the slug `d37c76ea_atvloadly`.
<!-- repo-links:end -->

<details>
<summary><strong>Where do I add the repository manually?</strong></summary>

On Home Assistant OS, go to **Settings → Apps → Install app**. Open the **⋮** menu, select **Repositories** and paste the URL above. Select **Add**, then search for **Apple TV App Manager**.

[Home Assistant Container](https://www.home-assistant.io/docs/apps-and-integrations/#apps) has no app store. See [atvloadly's Docker instructions](https://github.com/bitxeno/atvloadly#installation) for a standalone installation.

</details>

## Pair a device

### Apple TV

1. On your Apple TV, open **Settings → Remotes and Devices → Remote App and Devices**. Leave that screen open.
2. In the web interface, open **Add New Device → Apple TV**. Refresh the list, select your Apple TV and choose **Start Pairing**.
3. Enter the PIN shown on the TV. Your Apple TV should now appear under **Paired Devices**.

<details>
<summary><strong>Using an iPhone?</strong></summary>

1. On an iPhone running iOS 17.4 or later, enable **Developer Mode**. Keep the phone unlocked and connected to Wi-Fi.
2. On a computer, use [idevice_pair](https://github.com/jkcoxson/idevice_pair) to enable wireless debugging and export a pairing file in **RPPairing** mode. Keep this file private.
3. In **Add New Device → iPhone**, select the phone, upload the pairing file and choose **Start Connecting**.

For automatic refresh, enable **iPhone Auto Refresh** in **Settings → Auto Refresh App**. The phone needs to be unlocked and on Wi-Fi when it refreshes.

</details>

## Install your first app

1. In the web interface, open **Accounts**. Sign in with a dedicated Apple Account and complete two-factor authentication.
2. Select your paired device and choose an `.ipa` file built for **tvOS** (Apple TV) or **iOS** (iPhone).
3. Select your signing account and choose **Install**. Check **Installed Apps** for the app name and expiry date.

Apps signed with a [free Apple Account](https://developer.apple.com/help/account/basics/about-your-developer-account/) expire after **7 days** unless refreshed. The limits are **3 sideloaded apps per device** and **10 App IDs per account**. Each app extension uses its own ID.

> [!TIP]
> **Apple TV refresh schedule**<br>
> Home Assistant stops the manager during backups. In **Settings → Auto Refresh App**, enable automatic refresh and choose a window that ends before your backup starts.

## Configure notifications

Optional. atvloadly can tell you when an app fails to refresh or has an update. This sends those notifications to your phone or tablet through the [Home Assistant Companion App](https://companion.home-assistant.io/). You need Home Assistant 2026.5 or later and the Companion App signed in on each device.

1. Import the blueprint, then create an automation from it.

   <!-- blueprint-link:start -->
   [![Import the notifications blueprint to Home Assistant](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FMrAlexJRoberts%2Fha-atvloadly%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fapple-tv-app-manager-notifications.yaml)
   <!-- blueprint-link:end -->

2. Enter a webhook ID. Make it long and random: the [setup guide](https://mralexjroberts.github.io/ha-atvloadly/#configure-notifications) can generate one in your browser. Choose the devices to notify, or **Every Companion App device**, and save the automation.
3. In the web interface, open **Settings**. Under **Notifications**, turn on **Enable** and set:
   - **Notification Type**: Webhook
   - **URL**: `http://127.0.0.1:8123/api/webhook/` followed by your webhook ID
   - **HTTP Method**: POST
   - **Content-Type**: `application/json`
   - **HTTP Headers**: leave empty
   - **Request Body**: `{"title":"{{title}}","message":"{{message}}"}`
4. Select **Save**, then **Send Test Notification**. Each chosen device should show "atvloadly" with the text "test message".

Importing the blueprint doesn't set up atvloadly for you, so step 3 is always needed. Keep the webhook ID private: anyone on your network who knows it can send notifications to your devices. To change who gets notified, edit the automation. atvloadly's settings stay the same. Using Home Assistant before 2026.5, or want more detail? See [Notifications](atvloadly/DOCS.md#notifications) in the documentation.

## Troubleshooting

<details>
<summary><strong>My Apple TV doesn't appear in the device list</strong></summary>

Keep the pairing screen open and check that Home Assistant and the Apple TV are on the same local network. Refresh the list.

If your host has multiple network interfaces, look for `network_interface auto` in the app log. Discovery follows the IPv4 default route. If that picks the wrong network, set [`network_interface`](atvloadly/DOCS.md#options) to the interface on the Apple TV's network.

</details>

<details>
<summary><strong>Why hasn't an app refreshed?</strong></summary>

Check that **Auto Refresh App** is enabled and the device is reachable. For an iPhone, check **iPhone Auto Refresh** and unlock the phone on Wi-Fi.

Apps signed with an [external certificate](https://github.com/bitxeno/atvloadly#external-certificate-p12-signing) don't refresh automatically. Install the app again with a renewed provisioning profile or certificate.

</details>

<details>
<summary><strong>The test notification doesn't arrive</strong></summary>

Open the automation's **Traces**. If there's no new trace, the request didn't reach it: check the URL in atvloadly ends with exactly the webhook ID in the automation, with **Content-Type** `application/json` and **HTTP Method** POST, and that you selected **Save** in both places. If there is a trace, check the devices it lists. Only devices with the Companion App signed in to this Home Assistant can be chosen. More checks are in [Notifications](atvloadly/DOCS.md#troubleshooting-notifications).

</details>

<details>
<summary><strong>How do I restore a previous version?</strong></summary>

Before updating, make a partial backup of **Apple TV App Manager** in **Settings → System → Backups**. [Restore that backup](atvloadly/DOCS.md#updating-and-rolling-back) to recover the previous version and its [data](atvloadly/DOCS.md#backups), including pairing records and uploaded IPAs.

</details>

## Access and security

The web interface uses your Home Assistant login through Ingress, and that's the only way in: atvloadly listens on a private socket inside the app, not on a network port. If you turn on MCP access, `/mcp` is also served on the host's loopback, protected by a token. [Review the security limits](atvloadly/DOCS.md#security-limits).

To report a vulnerability privately, see the [security policy](SECURITY.md).

## Project and licence

<details>
<summary><strong>Repository guide for contributors</strong></summary>

Read the [maintenance guide](MAINTAINING.md) for local test commands and the release process.

| Directory | What's inside |
| --- | --- |
| [`atvloadly/`](atvloadly/) | Home Assistant configuration, Nginx Ingress gateway, private Avahi discovery and watchdog |
| [`tests/unit/`](tests/unit/) | Offline tests for configuration, startup scripts and the Ingress proxy |
| [`tests/integration/`](tests/integration/) | Tests that load the web UI through Ingress with a simulated Supervisor |
| [`blueprints/`](blueprints/) | The notifications blueprint for Home Assistant |
| [`tests/blueprint/`](tests/blueprint/) | Tests of the blueprint in a real Home Assistant, and of the setup guide's notification tools |
| [`scripts/`](scripts/) | Versioning, upstream image pinning, packaging, data migration, scan reports and the daily security check |
| [`.github/workflows/`](.github/workflows/) | CI, security lint, vulnerability scans, attested image publishing, and daily upstream and security checks |

</details>

This unofficial Home Assistant app has no affiliation with Apple or the author of [atvloadly](https://github.com/bitxeno/atvloadly).

atvloadly is licensed under the [GNU AGPL-3.0](https://github.com/bitxeno/atvloadly/blob/master/LICENSE). Each build adds the [Home Assistant wrapper](atvloadly/) to a [pinned upstream image](atvloadly/Dockerfile) and leaves the atvloadly binary unchanged.

This repository's own code is licensed under the [GNU AGPL-3.0](LICENSE), version 3 or any later version.
