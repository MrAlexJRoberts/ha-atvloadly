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

Each architecture's image is built once, by `.github/workflows/build.yml` on `main`, without any build cache. It is the only job that pushes an image (publishing then only adds the version tag to the tested digest), and it signs a build provenance attestation for the exact digest it pushed: which repository, workflow, commit and runner built it. The attestation is a Sigstore bundle signed with a short-lived certificate from GitHub's OIDC identity, recorded in Sigstore's public transparency log, and stored next to the image in GitHub's registry. The image is then tested and scanned by digest, and its version tag is only created after its attestation has been verified against that workflow, `main` and the commit being released. A published version tag is never moved or rebuilt. If a release is finished by a later run, an image that run didn't build is checked too: from 0.7.1 on, its attestation must verify against the commit its own label names, or the release stops. It is never attested again.

Each architecture's image is scanned with Trivy before it is released. The release on GitHub carries a CycloneDX SBOM and the full scan report for each architecture, the digest of each image, whether each image's attestation verifies, and a summary of the findings, split into those inherited from the upstream image and those added by this app. A critical or high finding in a package this app adds, with a fix its build can install, blocks the release (one that's only fixed in Ubuntu Pro isn't, and is tracked instead), and so does a scan that didn't complete or whose report doesn't match the image. Findings inherited from upstream are reported, and passed on to upstream.

The image scan can't see the web frontend's npm packages, which end up bundled into JavaScript. So each release also reports `npm audit` of upstream's frontend lockfile and `govulncheck` of upstream's Go code, at the pinned tag. Those are upstream's to fix and don't block a release.

## Verifying an image

With the [GitHub CLI](https://cli.github.com/) (these are the options of gh 2.89):

```sh
gh attestation verify oci://ghcr.io/mralexjroberts/atvloadly-haos-amd64:0.7.1 \
  --repo MrAlexJRoberts/ha-atvloadly \
  --signer-workflow MrAlexJRoberts/ha-atvloadly/.github/workflows/build.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
```

Use `atvloadly-haos-aarch64` for a Raspberry Pi or other 64-bit Arm machine, and the version you have installed. Version tags are never moved, so the tag is the image Home Assistant installed for that version; to check by digest instead, use the one in the release notes, as `oci://ghcr.io/mralexjroberts/atvloadly-haos-amd64@sha256:…`. A pass means that image was built by this repository's build workflow from a commit on `main`, and the output names the commit.

Versions up to and including 0.7.0 were built before attestations were added and have none. They won't get any, because an attestation made now would vouch for a build nobody watched.

Home Assistant doesn't check attestations itself: the Supervisor pulls the version tag without verifying signatures or provenance. Verifying is something you can do, not something that happens when the app installs or updates.

## Daily vulnerability checks

New vulnerabilities are found in packages long after they ship. Every day the `Security scan` workflow scans the images of the latest release again, along with upstream's source at that release's pinned version. It scans the digests the release published, as its own reports record them, not whatever the version tag points at today. It compares the results with those reports and opens or updates an issue labelled `security-scan` for:

- a critical or high finding in an OS package that now has a fix in Ubuntu's updates. A rebuild picks the fix up, whether the package came from upstream's image or from this app, so this calls for a new app version with no other change;
- a critical or high finding inherited from upstream, a critical or high npm advisory in upstream's frontend, or a Go advisory in code upstream calls or imports, that has no assessment, or whose assessment no longer covers it (see below);
- every outstanding critical or high finding in a package this app adds, or that its update of one of upstream's packages brought in, whether or not a fix exists yet and however long it has been there. These are this app's, so they're tracked on their own, apart from rebuilds, on one issue that carries over from release to release and says since when each has been tracked. Inherited findings never go here and never block a release;
- a version tag that no longer points at the digest its release published. This repository never moves a version tag, so that needs looking into before anything is installed or released;
- a scan that failed or didn't complete. A scan that didn't run is never reported as a clean one.

Runs don't open duplicates. An issue is only closed when every part of the scan it depends on completed and shows its condition is gone: while a part is failing, the issue keeps the findings that part last reported, and a new release doesn't reset them. One of this app's findings also stays if its severity is lowered later, until the images no longer have it. These issues only cover vulnerabilities that are already public. Report anything else privately, as above.

## Inherited vulnerabilities

Most findings are inherited from upstream's image and code, and are upstream's to fix. They don't block a release, because blocking would only hold back this app's own fixes. The build updates upstream's Ubuntu packages, though, and a finding that one of those updates brings in, which upstream's own version of the package didn't have, counts as this app's: a fixable critical or high one blocks the release like any other of ours.

Each inherited finding that matters gets a written assessment in `.github/inherited-assessments.json`: whether the vulnerable code is in the image or the web bundle, whether it is reachable, what an attacker would need and could do, what limits it here, whether upstream has a fix, and what is still uncertain. A finding is only marked as not affecting this app with evidence that the code isn't there or can't be reached, and only marked as mitigated with the control and the evidence that it works. General hardening that makes an attack harder is listed as such, not as a mitigation. Anything not yet established stays `unknown`. CI checks that every record follows these rules.

An assessment covers the package versions, the upstream release and the exact upstream image it was made for, and the files of this app whose controls it relies on, and has a date by which it must be reviewed again. The controls that decide who can reach atvloadly (the Ingress and administrator settings in `config.yaml`, both proxy configs, and how the app starts and checks atvloadly) are always listed together. It is reopened when the package version, the upstream release or the upstream image the release pins changes, when one of those files changes in the release in a way that could matter (not its comments, its version number or its descriptions), when the review is due, when the finding becomes more severe than assessed, or when it is marked fixed but still detected. A release of this app that changes nothing an assessment depends on doesn't reopen it. A frontend package said not to be in the web bundle is checked against the bundle that actually ships, in the atvloadly binary, on every CI run and every day; if it turns up, the assessment is reopened.

Some of what ships isn't covered by any scan result: `plumesign` (a Rust binary in which Trivy finds no dependency list), the anisette libraries taken from the Apple Music APK and Apple's developer disk images. The usbmuxd2 and libimobiledevice packages are bitxeno's own builds; Ubuntu's advisories are about Ubuntu's builds, so a finding or the lack of one says little about these.

## Supported versions

Only the latest released version receives fixes. Updates are published as new app versions; Home Assistant offers them under **Settings → Apps**.
