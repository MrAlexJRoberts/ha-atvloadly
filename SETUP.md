# Setting up the repository

How to publish your own copy, for example from a fork. You need `git`, Python 3 and the GitHub CLI signed in. Replace `OWNER` and `REPO` with yours.

## 1. Point the app at your repository

```sh
python3 scripts/repo_tool.py set-repository --owner OWNER --repo REPO
git commit -am "Point the app at OWNER/REPO"
git push
```

This prints the slug Home Assistant will give the app. The links in `docs/index.html` have to be changed by hand.

## 2. Workflow permissions and the arm64 runner

```sh
gh api -X PUT repos/OWNER/REPO/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true
gh variable set ARM64_RUNNER --repo OWNER/REPO --body ubuntu-24.04-arm
```

The first lets the upstream workflow open pull requests. Publish needs the second, because it only releases images tested natively on a GitHub-hosted runner.

Publish releases from an environment called `release`. Limit it to `main`:

```sh
gh api -X PUT repos/OWNER/REPO/environments/release --input - <<'JSON'
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
gh api -X POST repos/OWNER/REPO/environments/release/deployment-branch-policies -f name=main -f type=branch
```

## 3. First publish, then make the images public

Pushing to `main` starts CI and Publish. When Publish has finished, open **Packages** on your profile and set `atvloadly-haos-amd64` and `atvloadly-haos-aarch64` to public under **Package settings > Change visibility**. GitHub has no API for this.

## 4. Protect main

`.github/rulesets/main.json` only allows changes through a pull request that passes CI. Create it once a pull request has run CI, because a required check that never reports blocks every pull request. The upstream source check only needs a complete scan, whatever it finds:

```sh
gh api -X POST repos/OWNER/REPO/rulesets --input .github/rulesets/main.json
```

To update an existing one:

```sh
gh api repos/OWNER/REPO/rulesets --jq '.[] | select(.name == "Protect main") | .id'
gh api -X PUT repos/OWNER/REPO/rulesets/RULESET_ID --input .github/rulesets/main.json
```

Leave CodeQL's default setup off, or GitHub refuses the results of `codeql.yml`. Both of its checks are required, so let it run on a pull request first too.

A new CodeQL alert in the lines a pull request changes also blocks it, if it's an error or a security alert rated high or critical. That only covers this repository's Python and workflows, not what Trivy or the upstream source scan find.

## 5. Security settings

```sh
gh api -X PUT repos/OWNER/REPO/private-vulnerability-reporting
gh api -X PATCH repos/OWNER/REPO --input - <<'JSON'
{"security_and_analysis": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}}}
JSON
```

GitHub only notifies you of a vulnerability report if you watch the repository for **Security alerts**.

## 6. Install in Home Assistant

Add `https://github.com/OWNER/REPO` as a repository in the app store. To move from a local install, see [Moving from a local install](atvloadly/DOCS.md#moving-from-a-local-install).
