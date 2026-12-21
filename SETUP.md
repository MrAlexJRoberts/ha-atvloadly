# Setting up the repository

How to publish your own copy of this app repository, for example from a fork. You need `git`, Python 3 and the GitHub CLI signed in (`gh auth login`). Replace `OWNER` and `REPO` below with yours; for this repository they are `MrAlexJRoberts` and `ha-atvloadly`.

## 1. Point the app at your repository

```sh
python3 scripts/repo_tool.py set-repository --owner OWNER --repo REPO
git commit -am "Point the app at OWNER/REPO"
git push
```

This sets the app's URL and image names, `repository.yaml`, the README links (including the notifications blueprint's import button) and the blueprint's `source_url` and author, and prints the slug Home Assistant will give the app. The setup guide in `docs/index.html` has its own links to this repository: change those by hand.

A public repository gets free arm64 runners and lets Home Assistant pull the images without credentials. With a private repository the images still have to be public (step 3), or Home Assistant needs registry credentials.

## 2. Workflow permissions and the arm64 runner

```sh
gh api -X PUT repos/OWNER/REPO/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true
gh variable set ARM64_RUNNER --repo OWNER/REPO --body ubuntu-24.04-arm
```

The first keeps the default workflow token read-only (each job asks for what it needs) and lets the upstream workflow open its pull requests. The second builds and tests aarch64 natively (free for public repositories). Publish needs it: it runs the integration test on the exact image of each architecture before releasing, which QEMU cannot do.

## 3. First publish, then make the images public

Pushing to `main` starts **CI** and **Publish**. Follow them with `gh run watch --repo OWNER/REPO`.

When Publish has finished, open **github.com → your profile → Packages**. For each of `atvloadly-haos-amd64` and `atvloadly-haos-aarch64`, go to **Package settings → Change visibility → Public**. This is needed once per package, and GitHub has no API for it.

## 4. Protect main

`.github/rulesets/main.json` defines a ruleset for the default branch: no force pushes, no deletion, and changes only through a pull request whose CI checks (`Unit / Lint and unit tests`, `Image (amd64) / Build, test and scan`, `Image (aarch64) / Build, test and scan`) pass on a branch that is up to date with `main`. Create it once a pull request has run CI, so you can check the names match (`gh pr checks`):

```sh
gh api -X POST repos/OWNER/REPO/rulesets --input .github/rulesets/main.json
```

Check it with `gh api repos/OWNER/REPO/rules/branches/main`, which should list `deletion`, `non_fast_forward`, `pull_request` and `required_status_checks`. To change it later, edit it under **Settings → Rules → Rulesets**.

From then on, changes go through a pull request (see [Making a change](MAINTAINING.md#making-a-change)). The upstream workflow's pull requests already do.

## 5. Private vulnerability reporting

[SECURITY.md](SECURITY.md) asks people to report problems through GitHub's private vulnerability reporting. Turn it on:

```sh
gh api -X PUT repos/OWNER/REPO/private-vulnerability-reporting
gh api repos/OWNER/REPO/private-vulnerability-reporting --jq .enabled
```

The second command should print `true`. In the web UI it is **Settings → Advanced Security → Private vulnerability reporting → Enable**.

GitHub only tells you about a new report if you watch the repository: on the repository page choose **Watch → All Activity**, or **Watch → Custom → Security alerts**. For email as well, select **Email** under **Watching** in your [notification settings](https://github.com/settings/notifications).

## 6. Install in Home Assistant

Use the button in the README, or add `https://github.com/OWNER/REPO` as a repository in the app store. The app appears as **Apple TV App Manager**, with the slug `set-repository` printed.

If you used the app as a local install before, see [Moving from a local install](atvloadly/DOCS.md#moving-from-a-local-install).
