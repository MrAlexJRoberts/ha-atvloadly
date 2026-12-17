# Maintaining

## How an upstream release reaches Home Assistant

1. **Upstream workflow** (daily, or run it by hand with a tag): finds the latest atvloadly release and checks that its image has amd64 and arm64. If it differs from the pinned digest, it pushes `upstream/atvloadly-<tag>` with the new pin, a patch version bump and a changelog entry, opens a pull request, and starts CI on that branch. It also copies the binary out of the new image and updates the Vite preloader rewrite, whose minified names change with almost every upstream frontend build (`repo_tool.py refresh-rewrites`). The pull request description says what changed and whether every build-specific rewrite string is present in the new binary.
2. **CI** on the pull request:
   - `Unit / Lint and unit tests`: unit tests, workflow lint and the version check (`check-release`);
   - `Image (<arch>) / Build, test and scan`, for each architecture:
     - builds the image. The Dockerfile's signature check fails the build if the new frontend no longer contains the strings the Ingress rewrites need.
     - runs the integration test (aarch64 only with `ARM64_RUNNER` set). It runs the image behind a simulated Supervisor, loads the web UI and every asset through the proxy, and fails on any URL that would leave the Ingress path. It also checks the API, the `/mcp` block, MCP with a token, a WebSocket upgrade, the access list, the HTTP health check, refusal without a hassio bridge, a killed service and a clean stop.
     - scans the image with Trivy (see [Vulnerability scans](#vulnerability-scans)).
3. **You** read the upstream release notes and merge. Nothing merges automatically.
4. **Publish** (on merge to `main`):
   - checks the version, runs the unit tests, and builds each architecture's image **once**;
   - pushes it as a candidate, `ghcr.io/<owner>/atvloadly-haos-<arch>:sha-<commit>`, a tag Home Assistant never offers;
   - runs the integration test and the scan on that exact digest;
   - when both architectures have passed, points `:<version>` at the same manifests without rebuilding, so what Home Assistant installs is exactly what was tested;
   - creates the `v<version>` release from the changelog, with the SBOMs and scan reports attached.

   A published version tag is never moved or overwritten. If both architectures of the version already exist (a documentation-only change), nothing is built. Run Publish by hand to finish a release that failed part-way.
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

If you edit `README.md`, run `python3 scripts/repo_tool.py sync-docs`: the setup guide in `docs/index.html` carries a copy of it, and the unit tests fail when the copy is out of date.

## Vulnerability scans

Every CI and Publish run scans each architecture's image with Trivy and writes a summary to the run page. The full report (`vulnerabilities-<arch>.json`), a CycloneDX SBOM (`sbom-<arch>.cdx.json`) and the summary are kept as the run's `scan-<arch>` artifact. Releases carry the SBOMs and reports as assets, and a short summary in their notes.

Findings are split by where the vulnerable package comes from. Trivy records the image layer of each package. A layer of the pinned upstream image means the finding is **inherited from upstream**: it goes away when upstream rebuilds its image, and an upstream update then brings the fix. Any other layer means it was **added by this app** (the packages the Dockerfile installs: Avahi, D-Bus, Nginx, jq, curl and so on). Those are ours to fix, usually by rebuilding so `apt-get` installs the fixed version.

Scanning only reports for now: no severity blocks a release. A scanner problem (Trivy could not be installed, or its database could not be downloaded) shows as an error on the run and in its summary, and does not block either. Re-run the job to get the report.

## When an upstream update fails CI

- **"Ingress rewrite signature(s) not found"** (image build) or **"root-absolute URL"** / **"location.host"** (integration test): upstream changed its compiled frontend in a way the automatic preloader refresh doesn't cover. Read the failing string, then update the build-specific block in `atvloadly/ingress-nginx.conf.template`. The integration test output names the file and shows the context.
  - Once upstream uses relative URLs (proposed upstream patch 4), the build-specific rules have nothing to match. Remove them. When the integration test passes without the generic rules too, those can go as well.
- **Entrypoint check** ("expected exactly one '/usr/bin/atvloadly server … -c /data/config.yaml' line"): upstream changed how its container starts. Look at the new `/entrypoint.sh` (`docker run --rm --entrypoint cat ghcr.io/bitxeno/atvloadly:<tag> /entrypoint.sh`), extend `atvloadly/patch-upstream-entrypoint.sh` and add the new form to `tests/fixtures/`.
- **Startup or health failures**: the integration test prints the last 200 lines of the app log.

Push fixes to the same `upstream/atvloadly-<tag>` branch; CI runs on every push to the pull request.

## Upstream changes this wrapper is ready for

Entrypoint `exec` (bitxeno/atvloadly#319) and `mcp.enabled`/`mcp.token` (#321) shipped in atvloadly v0.9.1. The first is accepted by `patch-upstream-entrypoint.sh` (`tests/fixtures/entrypoint-upstream-v0.9.1.sh` is the released file). The second backs the `mcp_enabled` and `mcp_token` options: `render-runtime-config.py` only turns MCP on when a token of 16+ characters is set, and `run-haos.sh` unsets atvloadly's `MCP_ENABLED`/`MCP_TOKEN` environment overrides so the rendered config decides. Still to come:

| Upstream change (patch) | Effect here |
|---|---|
| Relative URLs (4) | Signature check fails; remove the build-specific rewrites as above. |
| `listen_addr: unix:` (5) | Optional follow-up: serve the backend on a socket and point Nginx at `unix:`. This closes the shared-loopback gap. |

## Common commands

```sh
python3 scripts/repo_tool.py current-upstream                   # pinned tag and digest
python3 scripts/repo_tool.py bump-upstream --tag vX.Y.Z --digest sha256:<64 hex>
python3 scripts/repo_tool.py bump-version patch                 # for wrapper-only changes; add a changelog entry too
python3 scripts/repo_tool.py check-release                      # the version check CI runs (needs the git tags)
python3 scripts/repo_tool.py sync-docs                          # copy README.md into docs/index.html
python3 scripts/repo_tool.py refresh-rewrites --binary ./atvloadly --tag vX.Y.Z   # preloader rewrite from an upstream binary
sudo bash tests/unit/run-tests.sh                               # offline tests (Linux, needs nginx and shellcheck)
docker build -t atv:test atvloadly && bash tests/integration/run-integration.sh atv:test   # needs Docker 28+
bash scripts/scan-image.sh atv:test linux/amd64 amd64 ./scan   # needs trivy; report in ./scan
scripts/package-local.sh                                        # tarball for /addons/local (Linux or macOS)
```

To find an upstream digest by hand:

```sh
docker buildx imagetools inspect ghcr.io/bitxeno/atvloadly:vX.Y.Z --format '{{json .Manifest}}' | jq -r .digest
```
