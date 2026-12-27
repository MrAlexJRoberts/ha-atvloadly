# Maintaining

## Making a change

`main` only takes pull requests whose CI checks pass.

A new CodeQL alert of high or critical severity blocks merging as well. In `tests/`, CodeQL reports file modes that the tests need. Dismiss those alerts as used in tests. Some of its suggested fixes break the tests.

A change to anything under `atvloadly/`, except the docs and images, needs a new version and a changelog entry:

```sh
python3 scripts/repo_tool.py bump-version patch
```

The setup guide in `docs/index.html` repeats the steps in `README.md`, so change both.

The notifications blueprint isn't part of the app. People import it from `main`, so a change is live once it's merged.

## Releases

Merging a new version to `main` publishes it. Each architecture's image is built once and pushed as `sha-<commit>`, then tested and scanned by digest. If both pass, the version tag is pointed at the same image and the GitHub release is created.

Version tags are never moved. If a release fails part-way, run Publish again by hand: images that are already tagged are tested again, not rebuilt.

Home Assistant can offer the update a few minutes before the images are ready. Installing then fails, and works once Publish has finished.

## Upstream updates

A daily workflow opens a pull request for each new atvloadly release. Closing it stops that image from being proposed again, unless its branch is deleted too.

GitHub holds the pull request's checks until you approve them there. If there's nothing to approve, close it and reopen it yourself. CI started by hand doesn't count towards the required checks.

If CI fails on one:

- `check-upstream-entrypoint.sh`: upstream changed how its container starts. `run-haos.sh` runs the entrypoint unchanged and depends on it taking its config from `CONFIG_FILE`. `usbmuxd-service.sh` has to match upstream's init script.
- "root-absolute URL" or "doubled": the web UI no longer keeps its URLs relative to the page, which it has to for Ingress. Rewriting them in the proxy would double the path on API calls.
- "the profile refused something the app did": the new version opens or runs something that isn't in `apparmor.txt`.
- "atvloadly is not isolated as expected": it has a different listener, user or socket permissions than it should.

CI runs the app on amd64 and ARM64, but without an Apple TV, an Apple ID or the Supervisor. Test changes to how atvloadly, usbmuxd or plumesign run on a real host, and record the result in an issue made from the [device test form](.github/ISSUE_TEMPLATE/device-test.yml). What CI can't show at all is pairing, signing in with two-factor, installing and restoring a backup.

## Coverage

The unit test job's summary shows how much of the Python code the tests reach. It's only a report. The shell scripts aren't in it: the integration test covers them.

## Containment

| Service | User | Can read under `/data` |
| --- | --- | --- |
| Start script | root, 8 capabilities | `options.json`, `config.yaml`, `machine-id` |
| Nginx, Avahi, D-Bus | their own | nothing |
| usbmuxd | `usbmux` | `lockdown/` |
| atvloadly | `atvloadly` | everything except the start script's files |
| plumesign | `atvloadly` | `PlumeImpactor/`, `ipa/`, `tmp/`, `DeveloperDiskImages/` |

plumesign and atvloadly share a user, so only `apparmor.txt` separates them. CI loads the profile with the rule files of the AppArmor release Home Assistant OS ships (`APPARMOR_COMMIT` in `image.yml`), because Ubuntu's allow more.

## Vulnerabilities

The image build installs Ubuntu's updates, except for upstream's own builds of usbmuxd2 and libimobiledevice (`atvloadly/upstream-own-builds.txt`).

A release is blocked by a critical or high finding with a fix, in a package this app adds or updates, and by a scan that didn't complete. Findings inherited from upstream never block one. The same goes for merging: the upstream source scan has to complete, but its findings don't count. An exception goes in `.github/scan-exceptions.json`, with an optional `arch` and `target`:

```json
[{"id": "CVE-2026-12345", "package": "curl", "expires": "2027-01-31", "reason": "no fixed package in jammy-updates yet"}]
```

The latest release is scanned again every day, and one issue is kept open for each kind of problem. An issue closes by itself once a complete scan shows the problem is gone.

Inherited findings are assessed in `.github/inherited-assessments.json`. `check-assessments` rejects a record that claims more than its evidence, so use `unknown` for anything that hasn't been checked. A record is reopened when the package, the upstream image or one of its `wrapper_controls` files changes, or when `review_by` passes. `security_monitor.py fingerprint <path>` prints the fingerprint for a changed file.

## Common commands

```sh
sudo bash tests/unit/run-tests.sh
docker build -t atv:test atvloadly && bash tests/integration/run-integration.sh atv:test
bash scripts/scan-image.sh atv:test linux/amd64 amd64 ./scan
python3 scripts/security_monitor.py check-assessments .github/inherited-assessments.json
python3 scripts/repo_tool.py check-release
scripts/package-local.sh
```
