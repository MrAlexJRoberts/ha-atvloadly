# Setting up the repository

Run these commands on your Mac (they need `git` and `gh`, signed in with `gh auth login`). Nothing here touches your Home Assistant until step 6.

## 1. Unpack, set the repository and make the first commit

```sh
tar -xzf ha-atvloadly-repo.tar.gz
cd ha-atvloadly
python3 scripts/repo_tool.py set-repository --owner MrAlexJRoberts --repo ha-atvloadly
git init -b main
git add -A
git commit -m "Initial import of Apple TV App Manager 0.6.0"
```

`set-repository` already matches these defaults; run it with your own owner or name to change the app's URL, image names, repository file and README links.

## 2. Create the GitHub repository and push

```sh
gh repo create MrAlexJRoberts/ha-atvloadly --public --source . --remote origin --push
```

A public repository gets free arm64 runners and lets Home Assistant pull the images without credentials. With a private repository, the images still have to be public (step 4), or Home Assistant needs registry credentials.

## 3. Allow the workflows to open pull requests

```sh
gh api -X PUT repos/MrAlexJRoberts/ha-atvloadly/actions/permissions/workflow \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true
# Optional, public repositories: build and test aarch64 natively instead of under QEMU.
gh variable set ARM64_RUNNER --repo MrAlexJRoberts/ha-atvloadly --body ubuntu-24.04-arm
```

The workflows request the permissions they need per job. The first command keeps the default token read-only and allows the upstream workflow to open its pull requests.

## 4. First publish, then make the images public

The push in step 2 starts **CI** and **Publish**. Follow them with:

```sh
gh run list --repo MrAlexJRoberts/ha-atvloadly
gh run watch --repo MrAlexJRoberts/ha-atvloadly
```

When Publish has finished, open **github.com → your profile → Packages**. For each of `atvloadly-haos-amd64` and `atvloadly-haos-aarch64`, go to **Package settings → Change visibility → Public**. GitHub has no API for this; it is needed once per package.

## 5. Protect main (recommended)

On GitHub: **Settings → Branches → Add branch ruleset** for `main`, with "Require status checks to pass" set to the CI jobs (`Lint and unit tests`, `Image (amd64)`, `Image (aarch64)`). Upstream update PRs then cannot be merged until CI passes.

## 6. Install in Home Assistant

Use the button in the repository README, or add `https://github.com/MrAlexJRoberts/ha-atvloadly` as a repository in the app store. The app appears as **Apple TV App Manager** with the slug `d37c76ea_atvloadly`.

### Your existing local install

Your current install (`local_atvloadly`) holds your pairing records, Apple account session and installed-app records. Choose one of these:

**A. Keep the local install and update it in place.** No data moves. On your Mac:

```sh
scripts/package-local.sh
```

Copy `dist/Apple-TV-App-Manager-v0.6.0-local.tar.gz` to `/share` on Home Assistant, then in the SSH app:

```sh
mkdir -p /share/atvloadly-backups
tar -czf /share/atvloadly-backups/atvloadly-v0.5.14-$(date +%Y%m%d-%H%M%S).tar.gz -C /addons/local atvloadly
tar -xzf /share/Apple-TV-App-Manager-v0.6.0-local.tar.gz -C /addons/local
ha store reload
```

Then update the app in the UI. It builds on the device, as before.

**B. Move to the repository install.** The repository version then gets future updates as prebuilt images, but its data lives under the new slug, so copy it over:

1. Take a partial backup of Apple TV App Manager (**Settings → System → Backups**).
2. Install the repository version. Don't start it.
3. Stop the local version.
4. Copy `scripts/migrate-local-to-repo.sh` to `/share`, then in the SSH app with Protection mode off:

   ```sh
   bash /share/migrate-local-to-repo.sh --to d37c76ea_atvloadly           # dry run: shows what it will do
   bash /share/migrate-local-to-repo.sh --to d37c76ea_atvloadly --apply   # archives both, then copies
   ```

5. Set the repository version's options (Configuration tab), start it, and check that the Living Room Apple TV and your three apps are listed.
6. When you are satisfied, uninstall the local version. Its archive stays in `/share/atvloadly-migration/`.

The `atvloadly notifications` automation and the webhook settings carry over unchanged: the webhook settings live in the copied data.
