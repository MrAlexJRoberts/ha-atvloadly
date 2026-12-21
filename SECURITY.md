# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub's private vulnerability reporting:

**[Report a vulnerability](https://github.com/MrAlexJRoberts/ha-atvloadly/security/advisories/new)** (or the **Security** tab → **Report a vulnerability**).

Do not open a public issue, pull request or discussion for a vulnerability until a fix has been released.

Include what you can of:

- the app version (**Settings → Apps → Apple TV App Manager**) and the Home Assistant OS or Supervised version;
- what an attacker needs (for example: a device on the LAN, another app on the host network, a Home Assistant account) and what they can do;
- steps to reproduce, or a proof of concept.

You should hear back within 7 days. Once the problem is confirmed, I'll work on a fix, keep you updated, and publish an advisory crediting you (unless you'd rather not be named) when the fixed version is released.

## Scope

This repository is a Home Assistant wrapper around [bitxeno/atvloadly](https://github.com/bitxeno/atvloadly). Reports about either are welcome here:

- **The wrapper:** the Ingress proxy and its access list, the start script, the runtime config, the migration and packaging scripts, the CI and publishing workflows.
- **atvloadly itself:** if a problem is in upstream's code, report it here all the same. I'll pass it to the upstream maintainer privately and coordinate the fix and its release with them, rather than you having to find the right contact.

Known, documented limits are not vulnerabilities in themselves, though new ways to exploit them are welcome. The main one: with MCP turned on, `/mcp` is served on the host's loopback, so Home Assistant Core and other apps on the host network can reach it, and only its token protects it (see [Security limits](atvloadly/DOCS.md#security-limits)). Anything that reaches the rest of atvloadly's API without going through Ingress is a vulnerability.

## What each release includes

Each architecture's image is scanned with Trivy before it is released. The release on GitHub carries a CycloneDX SBOM and the full scan report for each architecture, the digest of each image, and a summary of the findings, split into those inherited from the upstream image and those added by this app. A critical or high finding that this app's own layers add, and that has a fix available, blocks the release, and so does a scan that didn't complete or whose report doesn't match the image. Findings inherited from upstream are reported, and passed on to upstream.

The image scan can't see the web frontend's npm packages, which end up bundled into JavaScript. So each release also reports `npm audit` of upstream's frontend lockfile and `govulncheck` of upstream's Go code, at the pinned tag. Those are upstream's to fix and don't block a release.

## Supported versions

Only the latest released version receives fixes. Updates are published as new app versions; Home Assistant offers them under **Settings → Apps**.
