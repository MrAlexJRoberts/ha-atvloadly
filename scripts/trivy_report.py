#!/usr/bin/env python3
"""Summarise Trivy's vulnerability report of the app image.

  trivy_report.py summary --report vulnerabilities.json --upstream-config upstream-image.json
                          --platform linux/amd64 --arch amd64 --image REF --upstream-tag vX.Y.Z
                          [--errors FILE] --markdown OUT.md --counts OUT.json
  trivy_report.py release-notes COUNTS.json [COUNTS.json ...]

summary splits the findings by where the vulnerable package came from. Trivy
records the image layer it found each package in; a layer that belongs to the
pinned upstream image (its config, as printed by `docker buildx imagetools
inspect <image> --format '{{json .Image}}'`) means the finding is inherited
from upstream, and any other layer was added by this app's Dockerfile. It
writes a Markdown summary for the CI run and a counts file for the release
notes, and prints GitHub Actions annotations. Findings never make it fail:
scanning reports, it does not block releases. Scanner errors (passed in
--errors, one per line) are reported as errors.

release-notes prints the release-notes section for the counts files.
Only the Python standard library is used.
"""
import argparse
import json
import os
import sys

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
ORIGINS = {
    'app': "Added by this app's layers",
    'upstream': 'Inherited from upstream atvloadly {tag}',
    'unknown': 'Origin unknown (upstream layers not available)',
}
LIST_LIMIT = 50


def upstream_layers(config, platform):
    """The diff IDs of the upstream image's layers for platform."""
    if not isinstance(config, dict):
        return set()
    if 'rootfs' in config:
        images = [config]
    else:  # an index: {"linux/amd64": {...}, "linux/arm64": {...}}
        images = [v for k, v in config.items() if k == platform or k.startswith(platform + '/')]
    layers = set()
    for image in images:
        layers.update((image.get('rootfs') or {}).get('diff_ids') or [])
    return layers


def findings(report, layers):
    """One entry per vulnerability, package and version, with its origin."""
    found = {}
    for result in report.get('Results') or []:
        # OS package targets name the image; language targets are file paths.
        target = '' if result.get('Class') == 'os-pkgs' else result.get('Target', '')
        for vuln in result.get('Vulnerabilities') or []:
            key = (vuln.get('VulnerabilityID'), vuln.get('PkgName'), vuln.get('InstalledVersion'), target)
            if key in found:
                continue
            diff_id = (vuln.get('Layer') or {}).get('DiffID')
            if not layers or not diff_id:
                origin = 'unknown'
            else:
                origin = 'upstream' if diff_id in layers else 'app'
            severity = (vuln.get('Severity') or 'UNKNOWN').upper()
            found[key] = {
                'id': vuln.get('VulnerabilityID', '?'),
                'package': vuln.get('PkgName', '?') + (f' ({target})' if target else ''),
                'installed': vuln.get('InstalledVersion', ''),
                'fixed': vuln.get('FixedVersion') or '',
                'severity': severity if severity in SEVERITIES else 'UNKNOWN',
                'origin': origin,
            }
    return sorted(found.values(), key=lambda f: (SEVERITIES.index(f['severity']), f['id'], f['package']))


def count(found):
    counts = {}
    for origin in ORIGINS:
        mine = [f for f in found if f['origin'] == origin]
        if mine or origin != 'unknown':
            counts[origin] = {s: sum(f['severity'] == s for f in mine) for s in SEVERITIES}
            counts[origin]['fixable'] = sum(bool(f['fixed']) for f in mine)
            counts[origin]['total'] = len(mine)
    return counts


def table(rows):
    lines = ['| Severity | Vulnerability | Package | Installed | Fixed in |', '|---|---|---|---|---|']
    for f in rows[:LIST_LIMIT]:
        lines.append(f"| {f['severity'].title()} | {f['id']} | {f['package']} | {f['installed']} | {f['fixed'] or '—'} |")
    if len(rows) > LIST_LIMIT:
        lines.append(f'\n…and {len(rows) - LIST_LIMIT} more in the full report (workflow artifact).')
    return '\n'.join(lines)


def summary(args):
    errors = []
    if args.errors and os.path.exists(args.errors):
        with open(args.errors, encoding='utf-8') as f:
            errors = [line.strip() for line in f if line.strip()]
    out = {'arch': args.arch, 'image': args.image, 'errors': errors}
    md = [f'### Vulnerability scan: {args.arch}', '', f'`{args.image}`', '']
    try:
        with open(args.report, encoding='utf-8') as f:
            report = json.load(f)
    except (OSError, ValueError) as err:
        report = None
        if not any(e.startswith('vulnerability scan failed') for e in errors):
            errors.append(f'no usable Trivy report: {err}')
    for e in errors:
        md.append(f'> **Scanner problem:** {e}')
        annotate('error', f'Vulnerability scan ({args.arch})', e)
    if errors:
        md.append('')
    if report is not None:
        try:
            with open(args.upstream_config, encoding='utf-8') as f:
                layers = upstream_layers(json.load(f), args.platform)
        except (OSError, ValueError, TypeError):
            layers = set()
        found = findings(report, layers)
        counts = out['counts'] = count(found)
        version = (report.get('Trivy') or {}).get('Version', 'unknown')
        md += [f"Trivy {version}, scanned {report.get('CreatedAt', '')[:19].replace('T', ' ')} UTC. "
               'Report only: these findings do not block the release.', '',
               '| Where the package comes from | Critical | High | Medium | Low | Unknown | Fix available |',
               '|---|---:|---:|---:|---:|---:|---:|']
        for origin, c in counts.items():
            label = ORIGINS[origin].format(tag=args.upstream_tag)
            md.append(f'| {label} | ' + ' | '.join(str(c[s]) for s in SEVERITIES) + f" | {c['fixable']} |")
        app = [f for f in found if f['origin'] == 'app']
        if app:
            md += ['', f"<details><summary>Added by this app's layers ({len(app)})</summary>", '', table(app), '',
                   '</details>']
        inherited_fixable = [f for f in found if f['origin'] != 'app' and f['fixed']]
        if inherited_fixable:
            md += ['', f'<details><summary>Inherited, with a fix available upstream ({len(inherited_fixable)})'
                   '</summary>', '', table(inherited_fixable), '', '</details>']
        if not found:
            md += ['', 'No known vulnerabilities.']
        a = counts['app']
        note = (f"this app's layers: {a['CRITICAL']} critical, {a['HIGH']} high ({a['fixable']} fixable); "
                f"inherited: {sum(c['total'] for o, c in counts.items() if o != 'app')}")
        level = 'warning' if a['CRITICAL'] or a['HIGH'] else 'notice'
        annotate(level, f'Vulnerability scan ({args.arch})', note)
    with open(args.markdown, 'w', encoding='utf-8') as f:
        f.write('\n'.join(md) + '\n')
    with open(args.counts, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=2)
    return 0


def release_notes(paths):
    lines = ['### Vulnerability scan', '',
             'Report only. Each architecture was scanned with Trivy before release; the full reports and '
             'CycloneDX SBOMs are attached.', '']
    for path in paths:
        try:
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        counts = data.get('counts')
        if not counts:
            lines.append(f"- **{data.get('arch', '?')}**: not scanned ({'; '.join(data.get('errors') or ['no report'])})")
            continue
        app, inherited = counts.get('app', {}), [c for o, c in counts.items() if o != 'app']
        crit = sum(c['CRITICAL'] for c in inherited)
        high = sum(c['HIGH'] for c in inherited)
        lines.append(f"- **{data['arch']}**: added by this app: {app.get('CRITICAL', 0)} critical, "
                     f"{app.get('HIGH', 0)} high, {app.get('total', 0)} in all; inherited from upstream: "
                     f"{crit} critical, {high} high, {sum(c['total'] for c in inherited)} in all "
                     f"({sum(c['fixable'] for c in inherited)} with a fix available).")
    print('\n'.join(lines))
    return 0


def annotate(level, title, message):
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        print(f'::{level} title={title}::{message}')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('summary')
    s.add_argument('--report', required=True)
    s.add_argument('--upstream-config', required=True)
    s.add_argument('--platform', required=True)
    s.add_argument('--arch', required=True)
    s.add_argument('--image', required=True)
    s.add_argument('--upstream-tag', required=True)
    s.add_argument('--errors')
    s.add_argument('--markdown', required=True)
    s.add_argument('--counts', required=True)
    r = sub.add_parser('release-notes')
    r.add_argument('counts', nargs='+')
    args = parser.parse_args(argv)
    return summary(args) if args.cmd == 'summary' else release_notes(args.counts)


if __name__ == '__main__':
    sys.exit(main())
