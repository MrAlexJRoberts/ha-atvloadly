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

The first keeps the default workflow token read-only (each job asks for what it needs) and lets the upstream workflow open its pull requests. The second builds and tests aarch64 natively (free for public repositories). Publish needs it: it runs the integration test on the exact image of each architecture before releasing, which QEMU cannot do. It must be a GitHub-hosted runner: Publish only releases an image whose build provenance says a GitHub-hosted runner built it.

Publish tags and releases images from an environment called `release`. GitHub creates it with no restrictions the first time a job uses it, so create it first, allowed to deploy from `main` only:

```sh
gh api -X PUT repos/OWNER/REPO/environments/release --input - <<'EOF'
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
EOF
gh api -X POST repos/OWNER/REPO/environments/release/deployment-branch-policies -f name=main -f type=branch
gh api repos/OWNER/REPO/environments/release/deployment-branch-policies --jq '.branch_policies[].name'
```

The last command should print `main`. Publish refuses to run anywhere but `main` anyway; the environment means that holds even if the workflow is changed on another branch. In the web UI it is **Settings → Environments → release → Deployment branches and tags**. If you'd like to approve each release by hand, add yourself under **Required reviewers** there and leave **Prevent self-review** off; Publish then waits for you before tagging.

## 3. First publish, then make the images public

Pushing to `main` starts **CI** and **Publish**. Follow them with `gh run watch --repo OWNER/REPO`.

When Publish has finished, open **github.com → your profile → Packages**. For each of `atvloadly-haos-amd64` and `atvloadly-haos-aarch64`, go to **Package settings → Change visibility → Public**. This is needed once per package, and GitHub has no API for it.

## 4. Protect main

`.github/rulesets/main.json` defines a ruleset for the default branch: no force pushes, no deletion, and changes only through a pull request whose CI checks pass on a branch that is up to date with `main`. No approval is needed. The required checks are the unit tests, both images, the blueprint in each Home Assistant version and the setup guide, Bandit and Gitleaks. Create it once a pull request has run CI, so you can check the names match (`gh pr checks`):

```sh
gh api -X POST repos/OWNER/REPO/rulesets --input .github/rulesets/main.json
```

Check it with `gh api repos/OWNER/REPO/rules/branches/main`, which should list `deletion`, `non_fast_forward`, `pull_request` and `required_status_checks`.

To bring a ruleset you already have up to date with the file, find its id and replace it:

```sh
gh api repos/OWNER/REPO/rulesets --jq '.[] | select(.name == "Protect main") | .id'
gh api -X PUT repos/OWNER/REPO/rulesets/RULESET_ID --input .github/rulesets/main.json
gh api repos/OWNER/REPO/rulesets/RULESET_ID --jq '.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context'
```

Do this after CI has run on the pull request that adds the new checks, and check the names against `gh pr checks`: a required check that never reports leaves every pull request waiting. CodeQL isn't a required check, because the upstream workflow's pull requests only get CI (a pull request opened by a workflow starts no other workflows), so it would never report on them. It still runs on every other pull request and on `main`, and its results are under **Security → Code scanning**. Leave CodeQL's default setup off (**Settings → Advanced Security → Code scanning**): with it on, GitHub refuses the results of `codeql.yml`.

From then on, changes go through a pull request (see [Making a change](MAINTAINING.md#making-a-change)). The upstream workflow's pull requests already do.

## 5. Private vulnerability reporting

[SECURITY.md](SECURITY.md) asks people to report problems through GitHub's private vulnerability reporting. Turn it on:

```sh
gh api -X PUT repos/OWNER/REPO/private-vulnerability-reporting
gh api repos/OWNER/REPO/private-vulnerability-reporting --jq .enabled
```

The second command should print `true`. In the web UI it is **Settings → Advanced Security → Private vulnerability reporting → Enable**.

Turn on secret scanning and push protection too, so GitHub warns about a secret in a commit and refuses a push that contains one (Gitleaks in CI checks the same from the other side):

```sh
gh api -X PATCH repos/OWNER/REPO --input - <<'EOF'
{"security_and_analysis": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}}}
EOF
gh api repos/OWNER/REPO --jq '.security_and_analysis'
```

GitHub only tells you about a new report if you watch the repository: on the repository page choose **Watch → All Activity**, or **Watch → Custom → Security alerts**. For email as well, select **Email** under **Watching** in your [notification settings](https://github.com/settings/notifications).

## 6. Install in Home Assistant

Use the button in the README, or add `https://github.com/OWNER/REPO` as a repository in the app store. The app appears as **Apple TV App Manager**, with the slug `set-repository` printed.

If you used the app as a local install before, see [Moving from a local install](atvloadly/DOCS.md#moving-from-a-local-install).
