#!/usr/bin/env python3
"""Maintenance tool for this Home Assistant app repository.

  repo_tool.py current-upstream
      Print the pinned upstream image as "<tag> <digest>".
  repo_tool.py bump-upstream --tag vX.Y.Z --digest sha256:<64 hex> [--date YYYY-MM-DD] [--notes-url URL]
      Pin a new upstream release: update the Dockerfile FROM line, bump the
      app version (patch) and add a changelog entry. Does nothing if the tag
      and digest are already pinned.
  repo_tool.py bump-version (patch|minor|major|X.Y.Z)
      Set the app version in config.yaml.
  repo_tool.py version
      Print the app version.
  repo_tool.py set-repository --owner OWNER --repo REPO
      Point config.yaml, repository.yaml and README.md at a GitHub repository
      and its GHCR images, and print the app slug Home Assistant will use.
  repo_tool.py changelog-section VERSION
      Print the changelog entry for VERSION (used for release notes).

Edits are line-based so comments and formatting are kept. Every command
validates its input and fails without writing anything if a file does not
look as expected.
"""
import argparse
import datetime
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / 'atvloadly'
DOCKERFILE = APP / 'Dockerfile'
CONFIG = APP / 'config.yaml'
CHANGELOG = APP / 'CHANGELOG.md'
REPOSITORY = ROOT / 'repository.yaml'
README = ROOT / 'README.md'

UPSTREAM_IMAGE = 'ghcr.io/bitxeno/atvloadly'
FROM_RE = re.compile(r'^FROM ' + re.escape(UPSTREAM_IMAGE) + r':(v\d+\.\d+\.\d+)@(sha256:[0-9a-f]{64})$', re.M)
TAG_RE = re.compile(r'^v\d+\.\d+\.\d+$')
DIGEST_RE = re.compile(r'^sha256:[0-9a-f]{64}$')
VERSION_LINE_RE = re.compile(r'^version: "(\d+)\.(\d+)\.(\d+)"$', re.M)
SLUG = 'atvloadly'


class ToolError(Exception):
    pass


def read(path):
    return path.read_text(encoding='utf-8')


def write(path, text):
    path.write_text(text, encoding='utf-8')


def current_upstream(root=ROOT):
    matches = FROM_RE.findall(read(root / 'atvloadly' / 'Dockerfile'))
    if len(matches) != 1:
        raise ToolError(f'expected one pinned "FROM {UPSTREAM_IMAGE}:<tag>@<digest>" line, found {len(matches)}')
    return matches[0]


def app_version(root=ROOT):
    matches = VERSION_LINE_RE.findall(read(root / 'atvloadly' / 'config.yaml'))
    if len(matches) != 1:
        raise ToolError('expected one version: "X.Y.Z" line in config.yaml')
    return tuple(int(x) for x in matches[0])


def next_version(current, how):
    major, minor, patch = current
    if how == 'patch':
        return major, minor, patch + 1
    if how == 'minor':
        return major, minor + 1, 0
    if how == 'major':
        return major + 1, 0, 0
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)', how)
    if not m:
        raise ToolError(f'invalid version or bump kind: {how}')
    new = tuple(int(x) for x in m.groups())
    if new <= current:
        raise ToolError(f'new version {how} must be greater than {".".join(map(str, current))}')
    return new


def set_version(new, root=ROOT):
    path = root / 'atvloadly' / 'config.yaml'
    text = read(path)
    text, n = VERSION_LINE_RE.subn('version: "%d.%d.%d"' % new, text)
    if n != 1:
        raise ToolError('could not update the version line in config.yaml')
    write(path, text)
    return '%d.%d.%d' % new


def bump_upstream(tag, digest, date=None, notes_url=None, root=ROOT):
    if not TAG_RE.match(tag):
        raise ToolError(f'invalid upstream tag: {tag}')
    if not DIGEST_RE.match(digest):
        raise ToolError(f'invalid digest: {digest}')
    old_tag, old_digest = current_upstream(root)
    if (old_tag, old_digest) == (tag, digest):
        return None

    dockerfile = root / 'atvloadly' / 'Dockerfile'
    text = read(dockerfile)
    text = FROM_RE.sub(f'FROM {UPSTREAM_IMAGE}:{tag}@{digest}', text)
    changelog_path = root / 'atvloadly' / 'CHANGELOG.md'
    changelog = read(changelog_path)
    if not changelog.startswith('# Changelog\n\n'):
        raise ToolError('CHANGELOG.md must start with "# Changelog" and a blank line')

    version = set_version(next_version(app_version(root), 'patch'), root)
    write(dockerfile, text)
    date = date or datetime.date.today().isoformat()
    notes_url = notes_url or f'https://github.com/bitxeno/atvloadly/releases/tag/{tag}'
    entry = (
        f'## {version} — {date}\n\n'
        f'- Upstream atvloadly {tag} ([release notes]({notes_url})), pinned by digest `{digest[:19]}…`. '
        f'Previously {old_tag}.\n'
        '- Proposed automatically by the upstream workflow. Before publishing, CI builds both architectures, '
        'checks the Ingress rewrite signatures against the new binary and loads the web UI through the proxy. '
        'Check Apple TV pairing and an install after updating.\n\n'
    )
    write(changelog_path, '# Changelog\n\n' + entry + changelog[len('# Changelog\n\n'):])
    return version


def repo_slug_hash(url):
    """Home Assistant's repository hash: sha1 of the lowercased URL, 8 hex chars."""
    return hashlib.sha1(url.lower().encode()).hexdigest()[:8]


def set_repository(owner, repo, root=ROOT):
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})', owner):
        raise ToolError(f'invalid GitHub owner: {owner}')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', repo):
        raise ToolError(f'invalid repository name: {repo}')
    url = f'https://github.com/{owner}/{repo}'
    image = f'ghcr.io/{owner.lower()}/atvloadly-haos-{{arch}}'
    slug = f'{repo_slug_hash(url)}_{SLUG}'

    config_path = root / 'atvloadly' / 'config.yaml'
    config = read(config_path)
    config, n_url = re.subn(r'^url: ".*"$', f'url: "{url}"', config, flags=re.M)
    config, n_img = re.subn(r'^image: ".*"$', f'image: "{image}"', config, flags=re.M)
    if n_url != 1 or n_img != 1:
        raise ToolError('config.yaml must contain one url: line and one image: line')

    repository = (
        'name: "Apple TV App Manager (atvloadly)"\n'
        f'url: "{url}"\n'
        f'maintainer: "{owner}"\n'
    )

    readme_path = root / 'README.md'
    readme = read(readme_path)
    start, end = '<!-- repo-links:start -->', '<!-- repo-links:end -->'
    if readme.count(start) != 1 or readme.count(end) != 1:
        raise ToolError('README.md must contain the repo-links markers once each')
    add_repo = f'https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url={url}'
    open_app = f'https://my.home-assistant.io/redirect/supervisor_app/?app={slug}&repository_url={url}'
    links = (
        f'{start}\n'
        f'[![Add repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)]({add_repo})\n'
        f'[![Open the app in Home Assistant](https://my.home-assistant.io/badges/supervisor_app.svg)]({open_app})\n\n'
        f"Or add `{url}` as a repository from the app store's menu (**Repositories**). "
        f'Home Assistant gives the app the slug `{slug}`.\n'
        f'{end}'
    )
    readme = readme[:readme.index(start)] + links + readme[readme.index(end) + len(end):]

    write(config_path, config)
    write(root / 'repository.yaml', repository)
    write(readme_path, readme)
    return url, image, slug


def changelog_section(version, root=ROOT):
    text = read(root / 'atvloadly' / 'CHANGELOG.md')
    m = re.search(r'^## ' + re.escape(version) + r' .*?(?=^## |\Z)', text, re.M | re.S)
    if not m:
        raise ToolError(f'no changelog entry for {version}')
    return m.group(0).strip() + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Maintain the app repository.')
    sub = parser.add_subparsers(dest='cmd', required=True)
    sub.add_parser('current-upstream')
    sub.add_parser('version')
    b = sub.add_parser('bump-upstream')
    b.add_argument('--tag', required=True)
    b.add_argument('--digest', required=True)
    b.add_argument('--date')
    b.add_argument('--notes-url')
    v = sub.add_parser('bump-version')
    v.add_argument('how')
    r = sub.add_parser('set-repository')
    r.add_argument('--owner', required=True)
    r.add_argument('--repo', required=True)
    c = sub.add_parser('changelog-section')
    c.add_argument('version')
    args = parser.parse_args(argv)

    try:
        if args.cmd == 'current-upstream':
            print(*current_upstream())
        elif args.cmd == 'version':
            print('%d.%d.%d' % app_version())
        elif args.cmd == 'bump-upstream':
            version = bump_upstream(args.tag, args.digest, args.date, args.notes_url)
            print(version or 'unchanged')
        elif args.cmd == 'bump-version':
            print(set_version(next_version(app_version(), args.how)))
        elif args.cmd == 'set-repository':
            url, image, slug = set_repository(args.owner, args.repo)
            print(f'url:   {url}\nimage: {image}\nslug:  {slug}')
        elif args.cmd == 'changelog-section':
            sys.stdout.write(changelog_section(args.version))
    except ToolError as err:
        print(f'repo_tool: {err}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
