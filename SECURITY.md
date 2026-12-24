# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub's private vulnerability reporting:

**[Report a vulnerability](https://github.com/MrAlexJRoberts/ha-atvloadly/security/advisories/new)** (or the **Security** tab → **Report a vulnerability**).

Do not open a public issue, pull request or discussion for a vulnerability until a fix has been released.

Include the app version, what an attacker needs and can do, and steps to reproduce it. You should hear back within 7 days. When the fix is released I'll publish an advisory crediting you, unless you'd rather not be named.

## Scope

Reports about this app and about [atvloadly](https://github.com/bitxeno/atvloadly) itself are both welcome. I'll pass upstream problems on privately and coordinate the fix.

With MCP turned on, `/mcp` is served on the host's loopback and only its token protects it. That's a [documented limit](atvloadly/DOCS.md#security-limits). Reaching the rest of atvloadly's API without going through Ingress is a vulnerability, and so is a service reading or running something its user or `atvloadly/apparmor.txt` should have refused.

Only the latest version gets fixes.

## Verifying an image

Images from 0.7.1 on have a signed build provenance attestation. With the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify oci://ghcr.io/mralexjroberts/atvloadly-haos-amd64:0.7.1 \
  --repo MrAlexJRoberts/ha-atvloadly \
  --signer-workflow MrAlexJRoberts/ha-atvloadly/.github/workflows/build.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
```

Use `atvloadly-haos-aarch64` on 64-bit Arm, and the version you have installed. Home Assistant doesn't check attestations itself.

## Known vulnerabilities

Each release comes with an SBOM and a scan report for both images, and the latest release is scanned again every day. Issues labelled `security-scan` track what needs doing.

A release is blocked by a critical or high vulnerability in a package this app adds or updates, if there's a fix for it. Most findings are inherited from upstream's image and don't block one. The important ones are assessed in `.github/inherited-assessments.json`.

The scans don't cover `plumesign`, Apple's libraries and disk images, or upstream's own builds of usbmuxd2 and libimobiledevice.
