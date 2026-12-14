# Apple TV App Manager for Home Assistant

A Home Assistant app that runs [atvloadly](https://github.com/bitxeno/atvloadly) to sideload apps to Apple TV (and iPhone) and keep them signed, behind Home Assistant's authenticated Ingress. Prebuilt for **amd64** and **aarch64**.

Unofficial and experimental. Not affiliated with atvloadly's author or with Apple.

## Install

<!-- repo-links:start -->
[![Add repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https://github.com/MrAlexJRoberts/ha-atvloadly)
[![Open the app in Home Assistant](https://my.home-assistant.io/badges/supervisor_app.svg)](https://my.home-assistant.io/redirect/supervisor_app/?app=d37c76ea_atvloadly&repository_url=https://github.com/MrAlexJRoberts/ha-atvloadly)

Or add `https://github.com/MrAlexJRoberts/ha-atvloadly` as a repository from the app store's menu (**Repositories**). Home Assistant gives the app the slug `d37c76ea_atvloadly`.
<!-- repo-links:end -->

Then install **Apple TV App Manager**, start it, and open the web UI. The app's Documentation tab covers pairing, options and security limits.

## What this repository contains

| Path | Purpose |
|---|---|
| `atvloadly/` | The app: wrapper image (Ingress gateway, private Avahi, watchdog) around the pinned upstream image |
| `tests/unit/` | Offline tests: scripts, Nginx rewrites against a stub backend, entrypoint and config handling |
| `tests/integration/` | Runs the built image behind a simulated Supervisor and loads the real web UI through the Ingress proxy |
| `scripts/` | `repo_tool.py` (version, upstream pin, repository settings), local packaging, data migration |
| `.github/workflows/` | CI on every change, image publishing, and a daily check that proposes upstream updates |

See [`MAINTAINING.md`](MAINTAINING.md) for how updates flow from upstream to a published release.

## Licence

atvloadly is licensed under the GNU AGPL-3.0 and its source is at https://github.com/bitxeno/atvloadly. The published images contain the pinned upstream image unmodified plus the files in `atvloadly/`.
