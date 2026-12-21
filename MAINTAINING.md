# Maintaining

## How an upstream release reaches Home Assistant

1. **Upstream workflow** (daily, or run it by hand with a tag): finds the latest atvloadly release and checks that its image has amd64 and arm64. If it differs from the pinned digest, it pushes `upstream/atvloadly-<tag>-<first 12 of the digest>` with the new pin, a patch version bump and a changelog entry, opens a pull request, and starts CI on that branch. The pull request description links the upstream release notes and lists what CI checks. The digest in the branch name means a tag that upstream re-publishes gets a pull request of its own. If a run pushed the branch but stopped before opening the pull request, the next run opens it. For an open pull request, it checks that the branch still pins that image, starts CI if it never ran on the branch's current commit, and shows a warning if that run failed or was cancelled. It doesn't retry or merge anything itself. A pull request you closed is left alone: delete its branch to have that image proposed again. It never proposes a version older than the pinned one. The decisions are in `repo_tool.py upstream-plan`, which the unit tests cover.
2. **CI** on the pull request:
   - `Unit / Lint and unit tests`: unit tests, workflow lint and the version check (`check-release`);
   - `Image (<arch>) / Build, test and scan`, for each architecture:
     - builds the image. `check-upstream-entrypoint.sh` fails the build if the new upstream entrypoint no longer execs the server with `-c "${CONFIG_FILE:-/data/config.yaml}"`, or sets anything that could override the socket (a listen address, a config, `CONFIG_FILE`, `LISTEN_ADDR`, `MCP_*`, debug output).
     - runs the integration test (aarch64 only with `ARM64_RUNNER` set). It runs the image behind a simulated Supervisor, loads the web UI and every asset through the proxy, and fails on any URL that would leave the Ingress path. It also checks the API, the `/mcp` block, a WebSocket upgrade, the access list, the HTTP health check, refusal without a hassio bridge, a killed service and a clean stop. It starts the app with a hostile saved config and environment, checks that atvloadly only listens on its socket, and checks from a container sharing the app's network (standing in for host-network processes) that nothing of atvloadly is reachable there, and that with MCP on only `/mcp` is, with the token. It also loads the web UI in headless Chromium through a stand-in for the Supervisor's Ingress proxy, at `/api/hassio_ingress/<token>/`. It visits every route and checks each shows its own page (one element that page always renders, with or without an Apple TV or account), asks the read-only API endpoints from the page, lets the Tools page connect its WebSocket, uploads a file and reloads a deep route. It fails if any request leaves that path, an asset or the page's API calls fail, or a route doesn't render. Other page errors are listed, not counted: it's a smoke test of the UI at the Ingress path, not of every feature. If an upstream release changes a page's markup, update `ROUTES` in `tests/integration/browser_check.py`. Screenshots of each route are kept as the `browser-<arch>` artifact. The stand-in is Nginx, not the real Supervisor (aiohttp), so a real Home Assistant check is still worth doing after a big frontend change. The test also freezes Nginx during a stop to check that a component ignoring SIGTERM is killed, named in the log and doesn't hold the stop past its timeout; a normal stop must not need that.
     - scans the image with Trivy (see [Vulnerability scans](#vulnerability-scans)).
3. **You** read the upstream release notes and merge. Nothing merges automatically.
4. **Publish** (on merge to `main`):
   - checks the version, runs the unit tests, and builds each architecture's image **once**;
   - pushes it as a candidate, `ghcr.io/<owner>/atvloadly-haos-<arch>:sha-<commit>`, a tag Home Assistant never offers;
   - runs the integration test and the scan on that exact digest;
   - when both architectures have passed, points `:<version>` at the same manifests without rebuilding, so what Home Assistant installs is exactly what was tested;
   - creates the `v<version>` release from the changelog, with the SBOMs and scan reports attached.

   A published version tag is never moved or overwritten. Whether one exists is read with `repo_tool.py image-state`, which stops the run on a registry or login error instead of taking it for a missing tag. If the version is fully released (both tags and the GitHub release, as after a documentation-only change), nothing runs. Run Publish by hand to finish a release that failed part-way: an architecture whose version tag already exists isn't rebuilt; its published digest is tested and scanned instead. Before creating the release, the release job checks for each architecture that the scan summary, the full report and the SBOM are all there, complete, and of the digest the version tag points at, and that the image carries this version's label. It lists the digests in the release notes, with the commit each image says it was built from (a re-run may reuse an image built from an earlier commit of the same version, and says so). If the release exists but an image doesn't, Publish stops and leaves it to you.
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

Findings are split by where the vulnerable package comes from. Trivy records the image layer of each package. A layer of the pinned upstream image means the finding is **inherited from upstream**: it goes away when upstream rebuilds its image, and an upstream update then brings the fix. Any other layer means it was **added by this app** (the packages the Dockerfile installs: Avahi, D-Bus, Nginx, jq, curl and so on). Those are ours to fix, usually by rebuilding so `apt-get` installs the fixed version.

The release gate (`trivy_report.py gate`, the last step of each image job) fails when this app's layers add a critical or high finding with a fix available. Findings whose origin can't be worked out count as ours. Inherited findings never fail it. It also fails when the scan isn't complete, because a scan that didn't run isn't a clean one: Trivy couldn't be installed or its database couldn't be downloaded; the report isn't Trivy's schema 2 for exactly this image and architecture, with its layers and an OS package result; the upstream image's layers couldn't be read, or aren't the first layers of this image; or the SBOM isn't CycloneDX for this image. A complete report with no vulnerabilities is a clean result. Re-run the job after a scanner outage. To let a reviewed finding through while you wait for a fixed package, add it to `.github/scan-exceptions.json` with a reason and an expiry date:

```json
[{"id": "CVE-2026-12345", "package": "curl", "expires": "2027-01-31", "reason": "no fixed package in jammy-updates yet"}]
```

The id and package must match exactly. Add `"arch": "aarch64"` to limit it to one architecture, and `"target"` (the file a language package was found in, as the scan summary shows it) for a package inside a binary. It applies until that date and fails the gate after it. Keep the list short and the dates near.

The `Upstream source` job reports what the image scan can't see: `npm audit` of upstream's frontend lockfile (all dependencies, and without development ones) and `govulncheck` of its Go code, at the pinned tag (`scripts/scan-upstream-source.sh`). govulncheck's advisories are split into called, imported but not called, and required only. Standard library advisories are left out there, because they depend on the Go version govulncheck runs with; Trivy's scan of the shipped binary covers them. Its findings never block. Its coverage is checked: an npm report has to agree with its own totals and show that it read the lockfile, and govulncheck's output has to be a symbol-level scan with the list of modules it scanned. Otherwise that part is a scan problem, never zero findings, and the job fails so a pull request shows it. Publish doesn't wait for this job, and the release notes then say the report is incomplete. For each platform of the pinned image, the report also says whether its `org.opencontainers.image.revision` label names the scanned commit. That label is the image builder's claim, not an attestation. The raw npm and govulncheck reports are attached to the release. Pass anything relevant on to upstream.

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
scripts/package-local.sh                                        # tarball for /addons/local (Linux or macOS)
```

To find an upstream digest by hand:

```sh
docker buildx imagetools inspect ghcr.io/bitxeno/atvloadly:vX.Y.Z --format '{{json .Manifest}}' | jq -r .digest
```
