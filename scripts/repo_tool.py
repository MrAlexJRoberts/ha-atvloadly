#!/usr/bin/env python3
"""Maintenance tool for this repository.

repo_tool.py current-upstream [--ref GIT_REF]
repo_tool.py bump-upstream --tag vX.Y.Z --digest sha256:<64 hex> [--date YYYY-MM-DD] [--notes-url URL]
repo_tool.py bump-version (patch|minor|major|X.Y.Z)
repo_tool.py version
repo_tool.py set-repository --owner OWNER --repo REPO
repo_tool.py changelog-section VERSION
repo_tool.py package-local [OUTPUT-DIR]
repo_tool.py check-release
repo_tool.py expects-attestation VERSION
repo_tool.py image-state REF
repo_tool.py release-images --image IMAGE-WITH-{arch} --version X.Y.Z --scans DIR [--commit SHA]
repo_tool.py upstream-branch --tag vX.Y.Z --digest sha256:<64 hex>
repo_tool.py upstream-plan --tag vX.Y.Z --digest sha256:<64 hex> [--branch-pin TAG@DIGEST] [--prs JSON]
repo_tool.py ci-plan --head SHA [--runs JSON]
"""
import argparse
import datetime
import gzip
import hashlib
import io
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / 'atvloadly'
DOCKERFILE = APP / 'Dockerfile'
CONFIG = APP / 'config.yaml'
CHANGELOG = APP / 'CHANGELOG.md'
REPOSITORY = ROOT / 'repository.yaml'
README = ROOT / 'README.md'
BLUEPRINT = 'blueprints/automation/apple-tv-app-manager-notifications.yaml'

UPSTREAM_IMAGE = 'ghcr.io/bitxeno/atvloadly'
FROM_RE = re.compile(r'^FROM ' + re.escape(UPSTREAM_IMAGE) + r':(v\d+\.\d+\.\d+)@(sha256:[0-9a-f]{64})$', re.M)
TAG_RE = re.compile(r'^v\d+\.\d+\.\d+$')
DIGEST_RE = re.compile(r'^sha256:[0-9a-f]{64}$')
VERSION_LINE_RE = re.compile(r'^version: "(\d+)\.(\d+)\.(\d+)"$', re.M)
SLUG = 'atvloadly'
# These change without a release.
RELEASE_EXEMPT = {'DOCS.md', 'README.md', 'CHANGELOG.md', 'icon.png', 'logo.png', 'brand-source.png'}
PACKAGE_MTIME = 1767225600  # 2026-01-01T00:00:00Z, so packages are reproducible
RELEASE_TAG_RE = re.compile(r'^v(\d+)\.(\d+)\.(\d+)$')
CHANGELOG_TOP_RE = re.compile(r'^## (\d+)\.(\d+)\.(\d+) ', re.M)

# Any other failure (login, rate limit, network) must not pass for a missing tag,
# which would then be overwritten.
IMAGE_NOT_FOUND_RE = re.compile(r'\bnot found\b|manifest unknown|MANIFEST_UNKNOWN|name unknown|NAME_UNKNOWN', re.I)
IMAGE_DIGEST_RE = re.compile(r'^Digest:\s+(sha256:[0-9a-f]{64})\s*$', re.M)
ARCHES = ('amd64', 'aarch64')


class ToolError(Exception):
    pass


def read(path):
    return path.read_text(encoding='utf-8')


def write(path, text):
    """Atomically, keeping its mode."""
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


def current_upstream(root=ROOT, ref=None):
    """From the working tree or, given a git ref, as of that ref."""
    if ref:
        text = git(root, 'show', f'{ref}:atvloadly/Dockerfile')
    else:
        text = read(root / 'atvloadly' / 'Dockerfile')
    matches = FROM_RE.findall(text)
    if len(matches) != 1:
        raise ToolError(f'expected one pinned "FROM {UPSTREAM_IMAGE}:<tag>@<digest>" line, found {len(matches)}')
    return matches[0]


# The first version whose images have a build provenance attestation.
FIRST_ATTESTED = (0, 7, 1)


def expects_attestation(version):
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)', version)
    if not m:
        raise ToolError(f'not a version: {version!r}')
    return tuple(int(x) for x in m.groups()) >= FIRST_ATTESTED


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

    new = next_version(app_version(root), 'patch')
    version = '%d.%d.%d' % new
    config_path = root / 'atvloadly' / 'config.yaml'
    config = with_version(read(config_path), new)
    date = date or datetime.date.today().isoformat()
    notes_url = notes_url or f'https://github.com/bitxeno/atvloadly/releases/tag/{tag}'
    entry = (
        f'## {version} ({date})\n\n'
        f'- Upstream atvloadly {tag} ([release notes]({notes_url})), pinned by digest `{digest[:19]}`. '
        f'Previously {old_tag}.\n\n'
    )
    write(config_path, config)
    write(dockerfile, text)
    write(changelog_path, '# Changelog\n\n' + entry + changelog[len('# Changelog\n\n'):])
    return version


def repo_slug_hash(url):
    return hashlib.sha1(url.lower().encode(), usedforsecurity=False).hexdigest()[:8]


def blueprint_url(repository_url):
    return f'{repository_url}/blob/main/{BLUEPRINT}'


def blueprint_import_link(repository_url):
    return ('https://my.home-assistant.io/redirect/blueprint_import/?'
            + urllib.parse.urlencode({'blueprint_url': blueprint_url(repository_url)}))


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
        f'To add it by hand, open **Settings > Apps > Install app**, select **Repositories** in the three-dot menu '
        f'and enter `{url}`. The app has the slug `{slug}`.\n'
        f'{end}'
    )
    readme = readme[:readme.index(start)] + links + readme[readme.index(end) + len(end):]

    m = re.search(r'^( *)<!-- blueprint-link:start -->\n.*?^ *<!-- blueprint-link:end -->$', readme, re.M | re.S)
    if not m or readme.count('<!-- blueprint-link:start -->') != 1:
        raise ToolError('README.md must contain the blueprint-link markers once each')
    indent = m.group(1)
    readme = readme[:m.start()] + (
        f'{indent}<!-- blueprint-link:start -->\n'
        f'{indent}[![Import the notifications blueprint to Home Assistant]'
        f'(https://my.home-assistant.io/badges/blueprint_import.svg)]({blueprint_import_link(url)})\n'
        f'{indent}<!-- blueprint-link:end -->') + readme[m.end():]

    blueprint_path = root / BLUEPRINT
    blueprint = None
    if blueprint_path.exists():
        blueprint, n_src = re.subn(r'^  source_url: .*$', f'  source_url: {blueprint_url(url)}',
                                   read(blueprint_path), flags=re.M)
        blueprint, n_author = re.subn(r'^  author: .*$', f'  author: {owner}', blueprint, flags=re.M)
        if n_src != 1 or n_author != 1:
            raise ToolError(f'{BLUEPRINT} must contain one source_url: line and one author: line')

    write(config_path, config)
    write(root / 'repository.yaml', repository)
    write(readme_path, readme)
    if blueprint is not None:
        write(blueprint_path, blueprint)
    return url, image, slug


def package_local(out_dir, root=ROOT):
    """Returns (path, sha256)."""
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
    # No file name or time, so the same files give the same bytes.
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


def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise ToolError(f'git {" ".join(args)} failed: {result.stderr.strip()}')
    return result.stdout


def check_release(root=ROOT):
    version = app_version(root)
    shown = '%d.%d.%d' % version
    top = CHANGELOG_TOP_RE.search(read(root / 'atvloadly' / 'CHANGELOG.md'))
    if not top or tuple(int(x) for x in top.groups()) != version:
        raise ToolError(f'CHANGELOG.md must start with a "## {shown} (<date>)" entry')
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


def image_state(ref, run=subprocess.run):
    """The digest a reference points at, or None if it does not exist."""
    proc = run(['docker', 'buildx', 'imagetools', 'inspect', ref], capture_output=True, text=True)
    if proc.returncode == 0:
        m = IMAGE_DIGEST_RE.search(proc.stdout)
        if not m:
            raise ToolError(f'cannot read the digest of {ref}')
        return m.group(1)
    if IMAGE_NOT_FOUND_RE.search(proc.stderr or ''):
        return None
    detail = ' '.join((proc.stderr or proc.stdout or 'no output').split())[:300]
    raise ToolError(f'cannot tell whether {ref} exists: {detail}')


def image_labels(ref, run=subprocess.run):
    import json
    proc = run(['docker', 'buildx', 'imagetools', 'inspect', '--format', '{{json .Image}}', ref],
               capture_output=True, text=True)
    if proc.returncode != 0:
        raise ToolError(f'cannot read the config of {ref}: {" ".join((proc.stderr or "").split())[:200]}')
    try:
        config = json.loads(proc.stdout)
    except ValueError:
        raise ToolError(f'the config of {ref} is not JSON')
    if not isinstance(config, dict) or 'config' not in config:
        raise ToolError(f'{ref} is not a single-platform image')
    return (config.get('config') or {}).get('Labels') or {}


def release_images(image_template, version, scan_dir, commit='', run=subprocess.run):
    """Check the scans are complete and of the digests the version tags point at, and
    return the release notes section listing the images.
    """
    import json
    scan_dir = pathlib.Path(scan_dir)

    def load(name, what):
        try:
            return json.loads((scan_dir / name).read_text(encoding='utf-8'))
        except (OSError, ValueError) as err:
            raise ToolError(f'no usable {what} ({name}): {err}')

    lines = ['### Images', '', 'Each version tag points at exactly the image that was tested and scanned:', '']
    for arch in ARCHES:
        image = image_template.replace('{arch}', arch)
        digest = image_state(f'{image}:{version}', run)
        if digest is None:
            raise ToolError(f'{image}:{version} is not published')
        ref = f'{image}@{digest}'
        summary = load(f'scan-{arch}.json', f'scan summary for {arch}')
        if not isinstance(summary, dict) or summary.get('image') != ref:
            scanned = summary.get('image') if isinstance(summary, dict) else None
            raise ToolError(f'the {arch} scan is of {scanned}, but {image}:{version} is {digest}')
        if summary.get('complete') is not True:
            raise ToolError(f'the {arch} scan is not complete')
        report = load(f'vulnerabilities-{arch}.json', f'vulnerability report for {arch}')
        if not isinstance(report, dict) or report.get('ArtifactName') != ref:
            raise ToolError(f'the {arch} vulnerability report is not of {ref}')
        bom = load(f'sbom-{arch}.cdx.json', f'SBOM for {arch}')
        component = ((bom.get('metadata') or {}).get('component') or {}) if isinstance(bom, dict) else {}
        if bom.get('bomFormat') != 'CycloneDX' or (component.get('name') != ref and digest not in json.dumps(component)):
            raise ToolError(f'the {arch} SBOM is not of {ref}')
        labels = image_labels(ref, run)
        if labels.get('org.opencontainers.image.version') != version:
            raise ToolError(f"{ref} is labelled version {labels.get('org.opencontainers.image.version')!r}, "
                            f'not {version}')
        revision = labels.get('org.opencontainers.image.revision', '')
        note = ''
        if commit and revision and revision != commit:
            note = f' (built from {revision[:12]}, an earlier commit of this version, and tested again here)'
        elif not revision:
            note = ' (no revision label)'
        lines.append(f"- {arch}: `{ref}`, built from commit {revision[:12] or 'unknown'}{note}")
    return '\n'.join(lines) + '\n'


def upstream_branch(tag, digest):
    """Named with the digest, so a tag upstream publishes again gets its own."""
    return f'upstream/atvloadly-{tag}-{digest[7:19]}'


def plan_upstream_update(tag, digest, current_tag, current_digest, branch_pin, prs):
    """What the daily upstream check should do, as (action, message): none, skip,
    create, open-pr or ensure-ci. branch_pin is the 'tag@digest' the branch pins, or
    None if there's no branch.
    """
    for name, value, pattern in (('tag', tag, TAG_RE), ('current tag', current_tag, TAG_RE),
                                 ('digest', digest, DIGEST_RE), ('current digest', current_digest, DIGEST_RE)):
        if not pattern.match(value or ''):
            raise ToolError(f'invalid {name}: {value!r}')
    if (tag, digest) == (current_tag, current_digest):
        return 'none', f'{tag} ({digest}) is already pinned'

    def key(t):
        return tuple(int(x) for x in t[1:].split('.'))

    if key(tag) < key(current_tag):
        return 'skip', f'{tag} is older than the pinned {current_tag}; not proposing a downgrade'
    branch = upstream_branch(tag, digest)
    # Anything else on the branch needs a person to look.
    if branch_pin is not None and branch_pin != f'{tag}@{digest}':
        raise ToolError(f'{branch} exists but pins {branch_pin}, not {tag}@{digest}; check it by hand')
    open_prs = [p for p in prs if str(p.get('state', '')).upper() == 'OPEN']
    if open_prs:
        if branch_pin is None:
            raise ToolError(f'pull request #{open_prs[0]["number"]} is open but {branch} is gone; check it by hand')
        return 'ensure-ci', f'pull request #{open_prs[0]["number"]} is open for {branch}'
    if prs:
        p = prs[0]
        return 'skip', (f'pull request #{p["number"]} for {branch} was {str(p.get("state", "")).lower()}; '
                        f'delete the branch to have it proposed again')
    if branch_pin is None:
        return 'create', f'proposing {tag} ({digest}) on {branch}'
    return 'open-pr', f'{branch} exists without a pull request; opening it'


def plan_ci(head, runs):
    """Whether CI needs starting on an update branch, as (action, message): dispatch,
    running, ok or failed.
    """
    if not re.fullmatch(r'[0-9a-f]{40}', head or ''):
        raise ToolError(f'invalid head commit: {head!r}')
    mine = [r for r in runs if isinstance(r, dict) and r.get('headSha') == head]
    if not mine:
        return 'dispatch', f'CI has not run on {head[:12]}; starting it'
    run = mine[0]
    if run.get('status') != 'completed':
        return 'running', f"CI on {head[:12]} is {run.get('status')}"
    if run.get('conclusion') == 'success':
        return 'ok', f'CI passed on {head[:12]}'
    return 'failed', (f"CI on {head[:12]} ended {run.get('conclusion')}: {run.get('url', '')}. Look at it, then "
                      're-run it from the pull request or push a fix to the branch')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Maintain the app repository.')
    sub = parser.add_subparsers(dest='cmd', required=True)
    cu = sub.add_parser('current-upstream')
    cu.add_argument('--ref', help='a git ref (for example a release tag) to read the pin from')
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
    sub.add_parser('check-release')
    k = sub.add_parser('package-local')
    k.add_argument('out_dir', nargs='?', default=str(ROOT / 'dist'))
    ea = sub.add_parser('expects-attestation', help='print yes if images of VERSION must be attested, no if not')
    ea.add_argument('version')
    i = sub.add_parser('image-state')
    i.add_argument('ref')
    ri = sub.add_parser('release-images')
    ri.add_argument('--image', required=True)
    ri.add_argument('--version', required=True)
    ri.add_argument('--scans', required=True)
    ri.add_argument('--commit', default='')
    u = sub.add_parser('upstream-plan')
    u.add_argument('--tag', required=True)
    u.add_argument('--digest', required=True)
    u.add_argument('--branch-pin', default='')
    u.add_argument('--prs', default='[]', help='JSON list from gh pr list --json number,state,url')
    cp = sub.add_parser('ci-plan')
    cp.add_argument('--head', required=True)
    cp.add_argument('--runs', default='[]', help='JSON list from gh run list --json headSha,status,conclusion,url')
    ub = sub.add_parser('upstream-branch')
    ub.add_argument('--tag', required=True)
    ub.add_argument('--digest', required=True)
    args = parser.parse_args(argv)

    try:
        if args.cmd == 'current-upstream':
            print(*current_upstream(ref=args.ref))
        elif args.cmd == 'expects-attestation':
            print('yes' if expects_attestation(args.version) else 'no')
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
        elif args.cmd == 'check-release':
            print(check_release())
        elif args.cmd == 'package-local':
            path, digest = package_local(args.out_dir)
            print(f'{digest}  {path}')
        elif args.cmd == 'image-state':
            print(image_state(args.ref) or 'missing')
        elif args.cmd == 'release-images':
            sys.stdout.write(release_images(args.image, args.version, args.scans, args.commit))
        elif args.cmd == 'ci-plan':
            import json
            try:
                runs = json.loads(args.runs)
            except ValueError as err:
                raise ToolError(f'--runs is not JSON: {err}')
            action, message = plan_ci(args.head, runs if isinstance(runs, list) else [])
            print(f'action={action}')
            print(f'message={message}')
        elif args.cmd == 'upstream-branch':
            print(upstream_branch(args.tag, args.digest))
        elif args.cmd == 'upstream-plan':
            import json
            try:
                prs = json.loads(args.prs)
            except ValueError as err:
                raise ToolError(f'--prs is not JSON: {err}')
            current_tag, current_digest = current_upstream()
            action, message = plan_upstream_update(args.tag, args.digest, current_tag, current_digest,
                                                   args.branch_pin or None, prs)
            print(f'action={action}')
            print(f'branch={upstream_branch(args.tag, args.digest)}')
            print(f'message={message}')
    except ToolError as err:
        print(f'repo_tool: {err}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
