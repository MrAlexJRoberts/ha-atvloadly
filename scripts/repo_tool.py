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
  repo_tool.py refresh-rewrites --binary PATH [--binary PATH] [--tag vX.Y.Z]
      Point the Vite preloader rewrite in ingress-nginx.conf.template (and the
      stub bundle the unit tests use) at the minified names in the given
      upstream binaries, which change between upstream builds. Fails if a
      binary has no single preloader match.
  repo_tool.py sync-docs [--check]
      Copy README.md into the setup guide (docs/index.html), which carries it
      for its "copy as Markdown" button. With --check, only fail if the copy
      is out of date.
  repo_tool.py package-local [OUTPUT-DIR]
      Build a deterministic tarball of the app for /addons/local, without the
      image: line so the Supervisor builds it on the device. Works anywhere
      Python 3 does, including macOS. Prints the sha256 and the path.
  repo_tool.py check-release
      Fail if the app's runtime files (everything under atvloadly/ except its
      documentation, changelog and images) changed since the latest vX.Y.Z tag
      without a higher version, if the version is lower than that tag, or if
      the changelog does not start with the version. Needs the git tags.

Edits are line-based so comments and formatting are kept. Every command
validates its input and fails without writing anything if a file does not
look as expected; each file is replaced atomically.
"""
import argparse
import datetime
import gzip
import hashlib
import html
import io
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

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
# Shown to users straight from the repository, so they change without a release.
RELEASE_EXEMPT = {'DOCS.md', 'README.md', 'CHANGELOG.md', 'icon.png', 'logo.png', 'brand-source.png'}
DOCS_MARKDOWN_RE = re.compile(r'(<textarea id="markdown"[^>]*>)(.*?)(</textarea>)', re.S)
PACKAGE_MTIME = 1767225600  # 2026-01-01T00:00:00Z, so packages are reproducible
RELEASE_TAG_RE = re.compile(r'^v(\d+)\.(\d+)\.(\d+)$')
CHANGELOG_TOP_RE = re.compile(r'^## (\d+)\.(\d+)\.(\d+) ', re.M)

# Vite's module preloader, minified, e.g. Ir={},Mu="/",Ae=function. Its base
# "/" is joined to assets/... at runtime, so it needs its own rewrite, and the
# variable names change whenever upstream rebuilds its frontend.
_NAME = r'[A-Za-z_$][A-Za-z0-9_$]{0,3}'
PRELOADER_RE = re.compile((_NAME + r'=\{\},' + _NAME + r'="/",' + _NAME + r'=function').encode())
PRELOADER_RULE_RE = re.compile(
    r"^(?P<indent>[ \t]*)sub_filter '(?P<match>" + _NAME + r'=\{\},' + _NAME + r'="/",' + _NAME
    + r"=function)' '[^'\n]*';$", re.M)
BLOCK_HEADER_RE = re.compile(
    r'^(?P<pre>[ \t]*# ---- Build-specific rewrites \(atvloadly )v\d+\.\d+\.\d+(?P<post>\) -*)$', re.M)


class ToolError(Exception):
    pass


def read(path):
    return path.read_text(encoding='utf-8')


def write(path, text):
    """Replace path with text atomically, keeping its mode."""
    path = pathlib.Path(path)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f'.{path.name}.')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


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


def with_version(text, new):
    text, n = VERSION_LINE_RE.subn('version: "%d.%d.%d"' % new, text)
    if n != 1:
        raise ToolError('could not update the version line in config.yaml')
    return text


def set_version(new, root=ROOT):
    path = root / 'atvloadly' / 'config.yaml'
    write(path, with_version(read(path), new))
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

    # Work out every file's new text before writing any of them.
    new = next_version(app_version(root), 'patch')
    version = '%d.%d.%d' % new
    config_path = root / 'atvloadly' / 'config.yaml'
    config = with_version(read(config_path), new)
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
    write(config_path, config)
    write(dockerfile, text)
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
    if (root / 'docs' / 'index.html').exists():
        sync_docs(root)
    return url, image, slug


def sync_docs(root=ROOT, check=False):
    """Copy README.md into docs/index.html. Returns True if it changed."""
    page_path = root / 'docs' / 'index.html'
    page = read(page_path)
    m = DOCS_MARKDOWN_RE.search(page)
    if not m:
        raise ToolError(f'{page_path}: no <textarea id="markdown"> found')
    copy = html.escape(read(root / 'README.md'), quote=False)
    if m.group(2) == copy:
        return False
    if check:
        raise ToolError('docs/index.html has an out-of-date copy of README.md; run: python3 scripts/repo_tool.py sync-docs')
    write(page_path, page[:m.start(2)] + copy + page[m.end(2):])
    return True


def package_local(out_dir, root=ROOT):
    """Write the /addons/local tarball. Returns (path, sha256)."""
    version = '%d.%d.%d' % app_version(root)
    app = root / 'atvloadly'
    config, n = re.subn(r'^image: .*\n', '', read(app / 'config.yaml'), flags=re.M)
    if n != 1:
        raise ToolError('config.yaml must contain exactly one image: line')

    def entry(name, isdir=False, data=b'', mode=0o644):
        info = tarfile.TarInfo(name)
        info.mtime, info.uid, info.gid, info.uname, info.gname = PACKAGE_MTIME, 0, 0, '', ''
        if isdir:
            info.type, info.mode = tarfile.DIRTYPE, 0o755
        else:
            info.size, info.mode = len(data), mode
        return info

    buf = io.BytesIO()
    # No file name and a zero time in the gzip header, so the bytes only depend on the content.
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.PAX_FORMAT) as tar:
            tar.addfile(entry('atvloadly', isdir=True))
            for path in sorted(app.rglob('*')):
                rel = path.relative_to(root).as_posix()
                if '__pycache__' in path.parts or path.is_symlink():
                    continue
                if path.is_dir():
                    tar.addfile(entry(rel, isdir=True))
                    continue
                data = config.encode() if path == app / 'config.yaml' else path.read_bytes()
                mode = 0o755 if os.access(path, os.X_OK) else 0o644
                tar.addfile(entry(rel, data=data, mode=mode), io.BytesIO(data))
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    tarball = out / f'Apple-TV-App-Manager-v{version}-local.tar.gz'
    fd, tmp = tempfile.mkstemp(dir=out, prefix='.package-')
    with os.fdopen(fd, 'wb') as f:
        f.write(buf.getvalue())
    os.chmod(tmp, 0o644)
    os.replace(tmp, tarball)
    return tarball, hashlib.sha256(buf.getvalue()).hexdigest()


def changelog_section(version, root=ROOT):
    text = read(root / 'atvloadly' / 'CHANGELOG.md')
    m = re.search(r'^## ' + re.escape(version) + r' .*?(?=^## |\Z)', text, re.M | re.S)
    if not m:
        raise ToolError(f'no changelog entry for {version}')
    return m.group(0).strip() + '\n'


def refresh_rewrites(binaries, tag=None, root=ROOT):
    """Update the preloader rewrite from upstream binaries. Returns (old, new)."""
    if tag is not None and not TAG_RE.match(tag):
        raise ToolError(f'not a release tag: {tag!r}')
    found = set()
    for binary in binaries:
        hits = sorted({m.decode('ascii') for m in PRELOADER_RE.findall(pathlib.Path(binary).read_bytes())})
        if len(hits) != 1:
            raise ToolError(f'{binary}: expected one Vite preloader, found {len(hits)} '
                            f'({", ".join(hits) or "none"}); update the build-specific rewrites by hand')
        found.update(hits)
    if len(found) != 1:
        raise ToolError(f'the binaries disagree on the Vite preloader: {", ".join(sorted(found))}')
    new = found.pop()
    path = root / 'atvloadly' / 'ingress-nginx.conf.template'
    text = read(path)
    rules = list(PRELOADER_RULE_RE.finditer(text))
    if len(rules) != 1:
        raise ToolError(f'{path}: expected one preloader sub_filter line, found {len(rules)}')
    rule = rules[0]
    old = rule.group('match')
    target = new.replace('="/",', '="$http_x_ingress_path/",', 1)
    updated = text[:rule.start()] + f"{rule.group('indent')}sub_filter '{new}' '{target}';" + text[rule.end():]
    if tag is not None:
        updated, count = BLOCK_HEADER_RE.subn(lambda m: m.group('pre') + tag + m.group('post'), updated)
        if count != 1:
            raise ToolError(f'{path}: build-specific block header not found')
    fixture = root / 'tests' / 'fixtures' / 'stub-bundle.js'
    fixture_text = None
    if fixture.exists():
        fixture_text = read(fixture)
        stub = sorted(set(PRELOADER_RE.findall(fixture_text.encode())))
        if len(stub) != 1:
            raise ToolError(f'{fixture}: expected one Vite preloader, found {len(stub)}')
        fixture_text = fixture_text.replace(stub[0].decode('ascii'), new)
    if updated != text:
        write(path, updated)
    if fixture_text is not None:
        write(fixture, fixture_text)
    return old, new


def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise ToolError(f'git {" ".join(args)} failed: {result.stderr.strip()}')
    return result.stdout


def check_release(root=ROOT):
    """Check the version against the latest release tag. Returns a summary."""
    version = app_version(root)
    shown = '%d.%d.%d' % version
    top = CHANGELOG_TOP_RE.search(read(root / 'atvloadly' / 'CHANGELOG.md'))
    if not top or tuple(int(x) for x in top.groups()) != version:
        raise ToolError(f'CHANGELOG.md must start with a "## {shown} — <date>" entry')
    tags = [tuple(int(x) for x in m.groups())
            for m in map(RELEASE_TAG_RE.match, git(root, 'tag', '--list', 'v*').split()) if m]
    if not tags:
        return f'{shown}: no release tags yet'
    latest = max(tags)
    tag = 'v%d.%d.%d' % latest
    changed = [path for path in git(root, 'diff', '--name-only', tag, '--', 'atvloadly').split()
               if pathlib.PurePosixPath(path).name not in RELEASE_EXEMPT or path.count('/') > 1]
    if version < latest:
        raise ToolError(f'version {shown} is lower than the latest release {tag}')
    if version == latest:
        if changed:
            raise ToolError(f'runtime files changed since {tag} but the version is still {shown}; '
                            f'bump it (repo_tool.py bump-version patch) and add a changelog entry: '
                            + ', '.join(changed))
        return f'{shown}: already released as {tag}; only documentation changed since'
    return f'{shown}: new release after {tag} ({len(changed)} runtime files changed)'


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
    w = sub.add_parser('refresh-rewrites')
    w.add_argument('--binary', action='append', required=True)
    w.add_argument('--tag')
    sub.add_parser('check-release')
    d = sub.add_parser('sync-docs')
    d.add_argument('--check', action='store_true')
    k = sub.add_parser('package-local')
    k.add_argument('out_dir', nargs='?', default=str(ROOT / 'dist'))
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
        elif args.cmd == 'refresh-rewrites':
            old, new = refresh_rewrites(args.binary, args.tag)
            print(f'preloader unchanged ({new})' if old == new else f'preloader {old} -> {new}')
        elif args.cmd == 'check-release':
            print(check_release())
        elif args.cmd == 'sync-docs':
            changed = sync_docs(check=args.check)
            print('docs/index.html updated' if changed else 'docs/index.html already matches README.md')
        elif args.cmd == 'package-local':
            path, digest = package_local(args.out_dir)
            print(f'{digest}  {path}')
    except ToolError as err:
        print(f'repo_tool: {err}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
