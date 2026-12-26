<img src="atvloadly/icon.png" width="88" height="88" alt="">

# Apple TV App Manager

Unofficial Home Assistant app that runs [atvloadly](https://github.com/bitxeno/atvloadly) to sideload apps on Apple TV and iPhone and refresh them before their signatures expire.

See also the [setup guide](https://mralexjroberts.github.io/ha-atvloadly/), [documentation](atvloadly/DOCS.md) and [changelog](atvloadly/CHANGELOG.md).

## Install in Home Assistant

Prebuilt for Home Assistant OS on `amd64` and `aarch64`.

1. Select **Add app repository** and confirm **Add**.
2. Select **Show app**, then **Install**, **Start** and **Open Web UI**.

<!-- repo-links:start -->
[![Add repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https://github.com/MrAlexJRoberts/ha-atvloadly)
[![Open the app in Home Assistant](https://my.home-assistant.io/badges/supervisor_app.svg)](https://my.home-assistant.io/redirect/supervisor_app/?app=d37c76ea_atvloadly&repository_url=https://github.com/MrAlexJRoberts/ha-atvloadly)

To add it by hand, open **Settings > Apps > Install app**, select **Repositories** in the three-dot menu and enter `https://github.com/MrAlexJRoberts/ha-atvloadly`. The app has the slug `d37c76ea_atvloadly`.
<!-- repo-links:end -->

[Home Assistant Container](https://www.home-assistant.io/docs/apps-and-integrations/#apps) has no app store. See [atvloadly's Docker instructions](https://github.com/bitxeno/atvloadly#installation) for a standalone installation.

## Pair a device

### Apple TV

1. On the Apple TV, open **Settings > Remotes and Devices > Remote App and Devices** and leave that screen open.
2. In the web interface, open **Add New Device > Apple TV**. Refresh the list, select your Apple TV and choose **Start Pairing**.
3. Enter the PIN shown on the TV. The Apple TV should now be listed under **Paired Devices**.

### iPhone

1. On an iPhone running iOS 17.4 or later, enable **Developer Mode**. Keep the phone unlocked and connected to Wi-Fi.
2. On a computer, use [idevice_pair](https://github.com/jkcoxson/idevice_pair) to enable wireless debugging and export a pairing file in **RPPairing** mode. Keep this file private.
3. In **Add New Device > iPhone**, select the phone, upload the pairing file and choose **Start Connecting**.

For automatic refresh, enable **iPhone Auto Refresh** in **Settings > Auto Refresh App**. The phone has to be unlocked and on Wi-Fi when it refreshes.

## Install your first app

1. In the web interface, open **Accounts**. Sign in with a dedicated Apple Account and complete two-factor authentication.
2. Select your paired device and choose an `.ipa` file built for tvOS (Apple TV) or iOS (iPhone).
3. Select your signing account and choose **Install**. The app and its expiry date are listed under **Installed Apps**.

Apps signed with a [free Apple Account](https://developer.apple.com/help/account/basics/about-your-developer-account/) expire after 7 days unless refreshed. The limits are 3 sideloaded apps per device and 10 App IDs per account, and each app extension uses its own ID.

Home Assistant stops the app during backups. Enable automatic refresh in **Settings > Auto Refresh App** and choose a window that ends before your backup starts.

## Configure notifications

atvloadly can notify you when an app fails to refresh or has an update. The blueprint sends those notifications to your phone or tablet through the [Home Assistant Companion App](https://companion.home-assistant.io/). It needs Home Assistant 2026.5 or later and the Companion App signed in on each device.

1. Import the blueprint, then create an automation from it.

   <!-- blueprint-link:start -->
   [![Import the notifications blueprint to Home Assistant](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FMrAlexJRoberts%2Fha-atvloadly%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fapple-tv-app-manager-notifications.yaml)
   <!-- blueprint-link:end -->

2. Enter a long, random webhook ID. The [setup guide](https://mralexjroberts.github.io/ha-atvloadly/#configure-notifications) can generate one in your browser. Choose the devices to notify, or **Every Companion App device**, and save the automation.
3. In the web interface, open **Settings**. Under **Notifications**, turn on **Enable** and set:
   - **Notification Type**: Webhook
   - **URL**: `http://127.0.0.1:8123/api/webhook/` followed by your webhook ID
   - **HTTP Method**: POST
   - **Content-Type**: `application/json`
   - **HTTP Headers**: leave empty
   - **Request Body**: `{"title":"{{title}}","message":"{{message}}"}`
4. Select **Save**, then **Send Test Notification**. Each chosen device should show "atvloadly" with the text "test message".

Keep the webhook ID private: anyone on your network who knows it can send notifications to your devices. To change who gets notified, edit the automation. For Home Assistant before 2026.5, see [Notifications](atvloadly/DOCS.md#notifications) in the documentation.

## Troubleshooting

### The Apple TV isn't in the device list

Keep the pairing screen open and check that Home Assistant and the Apple TV are on the same local network. Refresh the list.

If your host has multiple network interfaces, look for `network_interface auto` in the app log. Discovery follows the IPv4 default route. If that picks the wrong network, set [`network_interface`](atvloadly/DOCS.md#options) to the interface on the Apple TV's network.

### An app hasn't refreshed

Check that **Auto Refresh App** is enabled and the device is reachable. For an iPhone, check **iPhone Auto Refresh** and unlock the phone on Wi-Fi.

Apps signed with an [external certificate](https://github.com/bitxeno/atvloadly#external-certificate-p12-signing) don't refresh automatically. Install the app again with a renewed provisioning profile or certificate.

### The test notification doesn't arrive

Open the automation's **Traces**. If there's no new trace, the request didn't reach it. Check that the URL in atvloadly ends with exactly the webhook ID in the automation, that **Content-Type** is `application/json` and **HTTP Method** is POST, and that you selected **Save** in both places. If there is a trace, check the devices it lists. See also [Troubleshooting notifications](atvloadly/DOCS.md#troubleshooting-notifications).

### Going back to a previous version

Make a partial backup of the app in **Settings > System > Backups** before updating. To go back, see [Updating and rolling back](atvloadly/DOCS.md#updating-and-rolling-back).

## Access and security

The web interface is only reachable through Ingress, with your Home Assistant login. atvloadly listens on a private socket inside the app, not on a network port. If you turn on MCP access, `/mcp` is also served on the host's loopback, protected by a token. See [Security limits](atvloadly/DOCS.md#security-limits).

To report a vulnerability privately, see the [security policy](SECURITY.md).

## Project and licence

Test results from real devices help, most of all from ARM64 hosts such as a Raspberry Pi. Please use the [device test form](https://github.com/MrAlexJRoberts/ha-atvloadly/issues/new?template=device-test.yml).

For local test commands and the release process, see the [maintenance guide](MAINTAINING.md).

This app has no affiliation with Apple or the author of atvloadly.

atvloadly is licensed under the [GNU AGPL-3.0](https://github.com/bitxeno/atvloadly/blob/master/LICENSE). Each build adds the [Home Assistant wrapper](atvloadly/) to a [pinned upstream image](atvloadly/Dockerfile) and leaves the atvloadly binary unchanged.

This repository's own code is licensed under the [GNU AGPL-3.0](LICENSE), version 3 or any later version.
