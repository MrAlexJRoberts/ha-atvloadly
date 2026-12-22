# Maintaining

## How an upstream release reaches Home Assistant

1. **Upstream workflow** (daily, or run it by hand with a tag): finds the latest atvloadly release and checks that its image has amd64 and arm64. If it differs from the pinned digest, it pushes `upstream/atvloadly-<tag>-<first 12 of the digest>` with the new pin, a patch version bump and a changelog entry, opens a pull request, and starts CI on that branch. The pull request description links the upstream release notes and lists what CI checks. The digest in the branch name means a tag that upstream re-publishes gets a pull request of its own. If a run pushed the branch but stopped before opening the pull request, the next run opens it. For an open pull request, it checks that the branch still pins that image, starts CI if it never ran on the branch's current commit, and shows a warning if that run failed or was cancelled. It doesn't retry or merge anything itself. A pull request you closed is left alone: delete its branch to have that image proposed again. It never proposes a version older than the pinned one. The decisions are in `repo_tool.py upstream-plan`, which the unit tests cover.
2. **CI** on the pull request:
   - `Unit / Lint and unit tests`: unit tests, workflow lint and the version check (`check-release`);
   - `Image (<arch>) / Build, test and scan`, for each architecture:
     - builds the image. `check-upstream-entrypoint.sh` fails the build if the new upstream entrypoint no longer execs the server with `-c "${CONFIG_FILE:-/data/config.yaml}"`, or sets anything that could override the socket (a listen address, a config, `CONFIG_FILE`, `LISTEN_ADDR`, `MCP_*`, debug output).
     - runs the integration test (aarch64 only with `ARM64_RUNNER` set). It runs the image behind a simulated Supervisor, loads the web UI and every asset through the proxy, and fails on any URL that would leave the Ingress path. It also checks the API, the `/mcp` block, a WebSocket upgrade, the access list, the HTTP health check, refusal without a hassio bridge, a killed service and a clean stop. It starts the app with a hostile saved config and environment, checks that atvloadly only listens on its socket, that the only listening sockets in the app are the expected ones (no abstract Unix sockets either), and that `/data`, the signing keys, Apple account sessions, pairing records and runtime config are root-only, including after a restart with them loosened. It sends malformed, oversized and double-encoded requests, holds 200 idle connections and cuts off an upload part-way, and checks the API still answers. On a native runner it also starts the latest release on fresh data, then this image on the same data, and checks the runtime config, listeners and permissions after the update. It checks from a container sharing the app's network (standing in for host-network processes) that nothing of atvloadly is reachable there, and that with MCP on only `/mcp` is, with the token. It also loads the web UI in headless Chromium through a stand-in for the Supervisor's Ingress proxy, at `/api/hassio_ingress/<token>/`. It visits every route and checks each shows its own page (one element that page always renders, with or without an Apple TV or account), asks the read-only API endpoints from the page, lets the Tools page connect its WebSocket, uploads a file and reloads a deep route. It fails if any request leaves that path, an asset or the page's API calls fail, or a route doesn't render. Other page errors are listed, not counted: it's a smoke test of the UI at the Ingress path, not of every feature. If an upstream release changes a page's markup, update `ROUTES` in `tests/integration/browser_check.py`. Screenshots of each route are kept as the `browser-<arch>` artifact. The stand-in is Nginx, not the real Supervisor (aiohttp), so a real Home Assistant check is still worth doing after a big frontend change. The test also freezes Nginx during a stop to check that a component ignoring SIGTERM is killed, named in the log and doesn't hold the stop past its timeout; a normal stop must not need that.
     - scans the image with Trivy (see [Vulnerability scans](#vulnerability-scans)).
   - `Blueprint / …`: the notifications blueprint in real Home Assistant installs, and the setup guide in a browser (see [Making a change](#making-a-change));
   - `Security lint / Bandit` and `Security lint / Gitleaks`: Bandit on the Python in `atvloadly/` and `scripts/` (medium and high findings fail), and Gitleaks over every commit of the branch.

   CodeQL (`codeql.yml`) runs separately on pull requests, on `main` and weekly, for the Python and the workflows. It isn't a required check (see [SETUP.md](SETUP.md#4-protect-main)); look at **Security → Code scanning** for what it finds.
3. **You** read the upstream release notes and merge. Nothing merges automatically. For a change to how atvloadly, usbmuxd or plumesign run, go through [the hardware checks](tests/device-checklist.md) on a local build first.
4. **Publish** (on merge to `main`, and only there: it stops on any other branch):
   - checks the version, runs the unit tests, and builds each architecture's image **once**, without a build cache, in `build.yml`;
   - pushes it as a candidate, `ghcr.io/<owner>/atvloadly-haos-<arch>:sha-<commit>`, a tag Home Assistant never offers, and attests it: a signed build provenance attestation for that digest, stored next to it in the registry. `build.yml` is the only job that pushes an image or can attest one (`promote` can write packages too, to add the version tag);
   - runs the integration test and the scan on that exact digest, with a read-only token;
   - when both architectures have passed, verifies each attestation (built by `build.yml`, from this commit on `main`, on a GitHub-hosted runner), then points `:<version>` at the same manifests without rebuilding, so what Home Assistant installs is exactly what was tested;
   - creates the `v<version>` release from the changelog, with the SBOMs and scan reports attached and whether each image's attestation verifies.

   Tagging and releasing run in the `release` environment, which only `main` can use ([SETUP.md](SETUP.md#2-workflow-permissions-and-the-arm64-runner)).

   A published version tag is never moved or overwritten. Whether one exists is read with `repo_tool.py image-state`, which stops the run on a registry or login error instead of taking it for a missing tag. If the version is fully released (both tags and the GitHub release, as after a documentation-only change), nothing runs. Run Publish by hand to finish a release that failed part-way: an architecture whose version tag already exists isn't rebuilt; its published digest is tested and scanned instead. From 0.7.1 on its provenance must still verify before the release goes ahead, against the commit its own revision label names (it may be an earlier commit of the same version). 0.7.0 and earlier were built before attestations, and the run says so rather than checking. An image built by an earlier run is never attested again: a new attestation would describe a build this run didn't do. If an architecture's candidate was built but never tagged, the next run builds it again rather than reuse it. Before creating the release, the release job checks for each architecture that the scan summary, the full report and the SBOM are all there, complete, and of the digest the version tag points at, and that the image carries this version's label. It lists the digests in the release notes, with the commit each image says it was built from (a re-run may reuse an image built from an earlier commit of the same version, and says so). If the release exists but an image doesn't, Publish stops and leaves it to you.
5. **Home Assistant** shows the update the next time it refreshes the repository.

Home Assistant reads the version from `main`, so for a few minutes after a merge it can offer an update whose images are still building. Installing in that window fails cleanly; retry after Publish finishes.

## Making a change

`main` only takes changes through a pull request whose CI checks pass on a branch that is up to date with `main` (the ruleset in `.github/rulesets/main.json`, see [SETUP.md](SETUP.md#4-protect-main)).

```sh
git switch -c my-change
git commit -am "Describe the change"
git push -u origin my-change
gh pr create --fill
gh pr checks --watch
gh pr merge --merge --delete-branch
```

Any change to what runs in the app (everything under `atvloadly/` except `DOCS.md`, `README.md`, `CHANGELOG.md` and the images) needs a new version: run `python3 scripts/repo_tool.py bump-version patch` and add a `## X.Y.Z — date` entry at the top of `atvloadly/CHANGELOG.md`. CI's `check-release` step fails without them. Documentation-only changes need no version.

The notifications blueprint (`blueprints/`) isn't part of the app either. People import it from `main`, so a change reaches them as soon as it's merged, with no version and no image. Home Assistant doesn't update an imported blueprint by itself: people pick up a change with **Re-import blueprint** on the Blueprints tab, which reads the blueprint's `source_url`. CI's `Blueprint` jobs run it in real Home Assistant installs: 2026.4.4, which must refuse it, 2026.5.0, the first version it supports, and a recent release. Raise the recent one in `.github/workflows/blueprint.yml` now and then. They also test the setup guide's notification section in a browser.

If you edit `README.md`, run `python3 scripts/repo_tool.py sync-docs`: the setup guide in `docs/index.html` carries a copy of it, and the unit tests fail when the copy is out of date.

## Vulnerability scans

Every CI and Publish run scans each architecture's image with Trivy and writes a summary to the run page. The full report (`vulnerabilities-<arch>.json`), a CycloneDX SBOM (`sbom-<arch>.cdx.json`) and the summary are kept as the run's `scan-<arch>` artifact. Releases carry the SBOMs and reports as assets, the digest of each image, and a short summary in their notes.

Findings are split by where the vulnerable package comes from. The image build upgrades the OS packages to the latest in Ubuntu's updates (`atvloadly/upgrade-os-packages.sh`), apart from upstream's own builds, so a fix Ubuntu has published reaches the next build without waiting for upstream. apt may still keep a package back, and those are listed (below). Before upgrading it records upstream's package list in the image (`/usr/local/share/atvloadly/upstream-packages.tsv`), and the scan uses that: a package in the list is **inherited from upstream**, and anything else was **added by this app** (Avahi, D-Bus, Nginx, jq, curl and so on). For a package in the list that the build updated, the scan also scans upstream's own image: a finding upstream's version had too is inherited, and one it didn't is **introduced by this app's update**, which the release gate treats as ours. An image without the list (0.7.0 and earlier) is split by the image layer Trivy records for each package instead.

Packages upstream installed from bitxeno's usbmuxd2 release (usbmuxd2 and the libimobiledevice libraries) are held at upstream's version, and the build fails if they change. They're told apart by name: those listed in `atvloadly/upstream-own-builds.txt`, and any package no apt source has at all. Whether the installed version is still in the archive doesn't matter: Ubuntu drops a version once a newer one replaces it, and that package is upgraded like any other. If upstream starts installing another package of its own, add it to the list; the build log says when a listed one is no longer installed. The held packages, with the reason for each, and any package the upgrade kept back (older than Ubuntu's candidate, usually because the update would need another package removed) are in the build log, in `held-packages.tsv` and `kept-back.tsv` in the image, and in the scan summary. A kept-back package's fixes aren't in that image.

Inherited findings are listed in two groups: those Ubuntu has fixed, which this app's next build picks up, and those fixed upstream or only in Ubuntu Pro (`+esm` versions), which it can't.

The release gate (`trivy_report.py gate`, the last step of each image job) fails when this app's layers add a critical or high finding, or its update of an upstream package brings one in, with a fix available. A fix that's only in Ubuntu Pro (`+esm`) doesn't count, because the build can't install it. Findings whose origin can't be worked out count as ours. Inherited findings never fail it, and neither does one with no fix: the daily scan tracks those. It also fails when the scan isn't complete, because a scan that didn't run isn't a clean one: Trivy couldn't be installed or its database couldn't be downloaded; the report isn't Trivy's schema 2 for exactly this image and architecture, with its layers and an OS package result; the upstream image's layers couldn't be read, or aren't the first layers of this image; or the SBOM isn't CycloneDX for this image. A complete report with no vulnerabilities is a clean result. Re-run the job after a scanner outage. To let a reviewed finding through while you wait for a fixed package, add it to `.github/scan-exceptions.json` with a reason and an expiry date:

```json
[{"id": "CVE-2026-12345", "package": "curl", "expires": "2027-01-31", "reason": "no fixed package in jammy-updates yet"}]
```

The id and package must match exactly. Add `"arch": "aarch64"` to limit it to one architecture, and `"target"` (the file a language package was found in, as the scan summary shows it) for a package inside a binary. It applies until that date and fails the gate after it. Keep the list short and the dates near.

The `Upstream source` job reports what the image scan can't see: `npm audit` of upstream's frontend lockfile (all dependencies, and without development ones) and `govulncheck` of its Go code, at the pinned tag (`scripts/scan-upstream-source.sh`). govulncheck's advisories are split into called, imported but not called, and required only. Standard library advisories are left out there, because they depend on the Go version govulncheck runs with; Trivy's scan of the shipped binary covers them. Its findings never block. Its coverage is checked: an npm report has to agree with its own totals and show that it read the lockfile, and govulncheck's output has to be a symbol-level scan with the list of modules it scanned. Otherwise that part is a scan problem, never zero findings, and the job fails so a pull request shows it. Publish doesn't wait for this job, and the release notes then say the report is incomplete. For each platform of the pinned image, the report also says whether its `org.opencontainers.image.revision` label names the scanned commit. That label is the image builder's claim, not an attestation. The raw npm and govulncheck reports are attached to the release. Pass anything relevant on to upstream.

## Daily security scan

`security-scan.yml` runs every morning, and can be run by hand. It takes the latest release, scans its two images by the digests that release published (not `main`'s), and scans upstream's source at the version that release pinned. `security_monitor.py compare` then compares the results with the reports attached to the release, and writes what changed to the run page and the `security-scan` artifact (`monitor.json`, plus the raw reports).

It keeps one issue open per kind of action, labelled `security-scan`, and closes it when the action is no longer needed. It only touches issues with its own marker, so you can comment on them or open your own. When findings are added to an open issue it also comments with their ids, because editing an issue notifies nobody:

- **Rebuild**: an OS package with a critical or high finding has a fix in Ubuntu's updates. Release a new version with no other change (below).
- **This app's own packages**: every outstanding critical or high finding in a package this app adds, or that its update of an upstream package brought in, with a fix or without, new or not. Where Ubuntu has a fix, it's in the Rebuild issue too. Where there isn't one, work out whether it's reachable here and what limits it, and whether the package can go. This issue outlives releases: a finding stays on it, with the release it was first tracked in, until complete scans of both images no longer have it, even if its severity is lowered in the meantime. If upstream's own image turns out to have it too, it moves to the inherited ones. Closed by hand, it's opened again the next day.
- **Assess**: a critical or high finding inherited from upstream, a critical or high npm advisory in upstream's frontend, or a Go advisory in code upstream calls or imports, with no assessment in `.github/inherited-assessments.json` that still covers it. The Why column says what's missing or changed. Add or review the assessment (below) and pass it on to upstream.
- **Tag moved**: a version tag points at a different digest from the one its release published. Nothing in this repository moves tags, so find out how before installing or releasing anything.
- **Scan problem**: some part of the scan failed or didn't complete. Re-run the workflow; if it keeps failing, find out why before trusting a quiet day.

The scan always scans the digests the release published, read from the reports attached to it. Each issue records its findings and the parts of the scan that found them (each architecture, upstream's source, the assessments, the bundle check, the tags). While a part is failing, the findings it reported before are kept, and so are the architectures it reported for a finding another part still sees, however many runs in a row fail. An issue only closes when every part it depends on completed without its condition. The assessments are read from `main`, and checked against the release's own commit (`git archive` of its tag): its upstream pin and its copies of the files in `wrapper_controls`.

### A security release with no other change

```sh
git switch -c security-rebuild
python3 scripts/repo_tool.py bump-version patch
```

Add a changelog entry naming the packages and advisories the issue lists, then make a pull request as usual. Publish builds new images, which pick up Ubuntu's fixed packages, and their scan should show the findings gone. The old version's images are left as they are.

### Assessing an inherited vulnerability

Each record in `.github/inherited-assessments.json` covers one package and the advisory ids it is assessed for. `security_monitor.py check-assessments` (run by the unit tests) refuses a record that is missing a field or claims more than its evidence:

- `present` and `reachable` are `yes`, `no` or `unknown`, and `yes` or `no` needs `present_evidence` or `reachable_evidence` saying how you know;
- `not-affected` needs `present` or `reachable` to be `no`; `mitigated` needs at least one compensating control and evidence that it works; `fixed` needs evidence of the fix;
- `uncertainty` says what hasn't been established. If you haven't checked something, say `unknown`.
- `versions`, `upstream` and `upstream_digest` say what it was made for: the package versions, the upstream tag and the upstream image digest. `release` is only the app release whose reports were assessed, and isn't compared. `review_by` is when it must be looked at again.
- `wrapper_controls` lists the files of this app whose controls the assessment counts on (the Ingress proxy config, say), each with a fingerprint. `python3 scripts/security_monitor.py fingerprint <path>...` prints the entries. The files that decide who can reach atvloadly (`ACCESS_CONTROLS` in the script) only hold together, so a record that lists one of them has to list them all: `config.yaml` (`ingress`, `panel_admin`, `host_network`, no `ports`), the `Dockerfile`, `run-haos.sh`, both proxy configs, `render-runtime-config.py`, `check-upstream-entrypoint.sh` and `check-backend.py`. The fingerprint leaves out blank and comment lines, `config.yaml`'s `version` and descriptive keys, and the `Dockerfile`'s upstream pin (`upstream_digest` covers that), so a version bump or an upstream update doesn't change it. Any other `config.yaml` key counts, including one added later. The unit tests fail when one of those files no longer matches, so a change to a control means checking the assessment again and updating its fingerprint.
- a frontend package with `present: no` and `not-affected` needs `bundle_check.absent`: strings that only that package contains, so the check can confirm it isn't in what ships.

The daily scan reopens a record (an Assess issue, with the reason) when the installed version, the upstream tag or the upstream image the release pins isn't one it covers, when a file in `wrapper_controls` differs in the release, when `review_by` has passed, when the finding is more severe than `severity`, when it's `fixed` but still detected, or when its bundle check fails. To renew one, check it again and update its scope, `reviewed` and `review_by`.

The frontend ships inside the atvloadly binary (Go's embed), so `security_monitor.py check-bundle` searches the binary itself. It first checks for strings only the frontend contains (`AxiosError`, `baseURL:"./"`), because an absence in a binary without the frontend proves nothing. CI runs it on every image it builds (a mismatch is a warning there) and the daily scan on the released images. Pick `bundle_check` strings from the package at the assessed version that survive minification, such as error messages, and check they aren't in a build of upstream's frontend.

## When an upstream update fails CI

- **"root-absolute URL"** / **"location.host"** / **"doubled"** (integration test): upstream's frontend no longer keeps every URL relative to the page. Since atvloadly v0.9.3 (bitxeno/atvloadly#336) the Ingress proxy rewrites no URLs, and the only root-absolute form it accepts is an axios `url:"/api/…"` in a file that sets `baseURL:"./"`. Report the change upstream with the failing string; adding a proxy rewrite back is a last resort, and must not touch the API client's URLs (prefixing them doubles the Ingress path).
- **Entrypoint check** (`check-upstream-entrypoint.sh: /entrypoint.sh: …`): upstream changed how its container starts, and the message says what. Look at the new `/entrypoint.sh` (`docker run --rm --entrypoint cat ghcr.io/bitxeno/atvloadly:<tag> /entrypoint.sh`). If the change is harmless, relax the check and add the file to `tests/fixtures/`. Don't go back to rewriting upstream's entrypoint: the app relies on running it unchanged.
- **"atvloadly is not isolated as expected"** (app log): at startup `check-backend.py` found atvloadly with another config or listen address, a socket with the wrong owner or mode, or a TCP listener. Find out why before anything else; never work around it by giving atvloadly a TCP port.
- **Startup or health failures**: the integration test prints the last 200 lines of the app log.

Push fixes to the same `upstream/atvloadly-<tag>-<digest>` branch; CI runs on every push to the pull request.

## Upstream changes this wrapper is ready for

## How the app starts atvloadly

Since 0.7.0 the app relies on four upstream features, all in atvloadly v0.9.3:

- `CONFIG_FILE` (bitxeno/atvloadly#333): `run-haos.sh` runs upstream's `/entrypoint.sh` unchanged with `CONFIG_FILE=/run/atvloadly-secure-config.yaml`. `check-upstream-entrypoint.sh` checks the contract at build time (`tests/fixtures/entrypoint-upstream-v0.9.3.sh` is the released file; the v0.9.1 one must fail).
- `listen_addr: unix:` (#337): `render-runtime-config.py` sets `listen_addr` to `unix:/run/atvloadly-backend/atvloadly.sock`, and `LISTEN_ADDR` (#329) is set to the same value, so neither a saved config nor the environment can move it. The folder is `root:www-data` 2750, so the socket atvloadly creates (0660) belongs to the Nginx workers' group. Nginx proxies to it, and `check-backend.py` confirms all of this at startup, including that atvloadly holds no TCP listener.
- `mcp.enabled`/`mcp.token` (#321): `render-runtime-config.py` only turns MCP on when a token of 16+ characters is set and prints `mcp=on`; only then does Nginx open the MCP-only listener (`mcp-nginx.conf.template`) on `127.0.0.1:<service_port>`. It passes exactly `/mcp` and returns 404 for everything else. `run-haos.sh` never passes `MCP_ENABLED`/`MCP_TOKEN` to atvloadly, so the rendered config decides.
- Relative URLs (#336): the Ingress proxy rewrites no URLs.

## Common commands

```sh
python3 scripts/repo_tool.py current-upstream                   # pinned tag and digest
python3 scripts/repo_tool.py bump-upstream --tag vX.Y.Z --digest sha256:<64 hex>
python3 scripts/repo_tool.py bump-version patch                 # for wrapper-only changes; add a changelog entry too
python3 scripts/repo_tool.py check-release                      # the version check CI runs (needs the git tags)
python3 scripts/repo_tool.py sync-docs                          # copy README.md into docs/index.html
sudo bash tests/unit/run-tests.sh                               # offline tests (Linux, needs nginx and shellcheck)
<ha-venv>/bin/python tests/blueprint/ha_check.py                # the blueprint in a real Home Assistant (Python 3.14 venv with homeassistant installed)
<playwright-python> tests/blueprint/page_check.py               # the setup guide's notification section in Chromium
docker build -t atv:test atvloadly && bash tests/integration/run-integration.sh atv:test   # needs Docker 28+
bash scripts/scan-image.sh atv:test linux/amd64 amd64 ./scan   # needs trivy; report in ./scan
python3 scripts/security_monitor.py check-assessments .github/inherited-assessments.json
bandit -r atvloadly scripts --severity-level medium --confidence-level medium
gitleaks git --redact .
scripts/package-local.sh                                        # tarball for /addons/local (Linux or macOS)
```

To find an upstream digest by hand:

```sh
docker buildx imagetools inspect ghcr.io/bitxeno/atvloadly:vX.Y.Z --format '{{json .Manifest}}' | jq -r .digest
```
