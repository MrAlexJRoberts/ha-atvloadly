#!/usr/bin/env python3
"""Summarise the dependency scans of the pinned upstream atvloadly source.

  upstream_source.py summary --tag vX.Y.Z [--commit SHA] [--image-revision SHA]
                             [--npm npm-audit.json] [--npm-prod npm-audit-prod.json]
                             [--govulncheck govulncheck.json] [--errors FILE]
                             --markdown OUT.md --counts OUT.json
  upstream_source.py release-notes COUNTS.json

The image scan (Trivy) sees the OS packages and the Go binary in the image,
but not the web frontend's npm packages, which are bundled into JavaScript.
This covers that, from upstream's own source at the pinned tag:

  npm audit --package-lock-only on web/static/package-lock.json, once for
  everything and once without development dependencies (--omit=dev). Counts
  are npm's vulnerable-package entries, not unique advisories, and an entry
  is not proof that the bundled code is exploitable.

  govulncheck on the Go source. Each advisory is classed by the deepest
  level govulncheck found: called (the code calls a vulnerable function),
  imported (a vulnerable package is imported but nothing calls the
  vulnerable code) or required (only the module is in the build list).
  Standard library advisories are left out: they depend on the Go toolchain
  upstream builds with, and the image scan covers the binary that ships.

The tag is upstream's source; the image is pinned by digest separately. If
the pinned image has an org.opencontainers.image.revision label, it is
compared with the tag's commit (--image-revision); without one, nothing here
shows the image was built from exactly this source, and the report says so.

Findings here are upstream's: they are reported, never a reason to fail.
Problems running a scan (passed in --errors, or unreadable output) are
reported as such, not as a clean result. Only the Python standard library
is used.
"""
import argparse
import json
import os
import sys

NPM_SEVERITIES = ('critical', 'high', 'moderate', 'low', 'info')
LEVELS = ('called', 'imported', 'required')


def npm_summary(path):
    """npm audit's metadata counts and the vulnerable packages, or raise ValueError."""
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get('auditReportVersion') != 2:
        raise ValueError(f'{os.path.basename(path)} is not an npm audit report (version 2)')
    meta = (data.get('metadata') or {}).get('vulnerabilities') or {}
    counts = {s: int(meta.get(s, 0)) for s in NPM_SEVERITIES}
    counts['total'] = int(meta.get('total', sum(counts.values())))
    packages = []
    for name, v in sorted((data.get('vulnerabilities') or {}).items()):
        packages.append({'name': name, 'severity': v.get('severity', '?'), 'direct': bool(v.get('isDirect')),
                         'range': v.get('range', ''), 'fix': bool(v.get('fixAvailable'))})
    return counts, packages


def json_stream(text):
    """The JSON values in govulncheck's -format json output, in order."""
    decoder, pos, values = json.JSONDecoder(), 0, []
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return values
        value, pos = decoder.raw_decode(text, pos)
        values.append(value)


def govulncheck_summary(path):
    """One entry per advisory outside the standard library, with its level."""
    with open(path, encoding='utf-8') as f:
        messages = json_stream(f.read())
    if not any(isinstance(m, dict) and 'config' in m for m in messages):
        raise ValueError(f'{os.path.basename(path)} is not govulncheck JSON output')
    summaries = {m['osv']['id']: m['osv'].get('summary', '') for m in messages
                 if isinstance(m, dict) and isinstance(m.get('osv'), dict) and 'id' in m['osv']}
    found = {}
    for m in messages:
        finding = m.get('finding') if isinstance(m, dict) else None
        if not finding or not finding.get('trace'):
            continue
        frame = finding['trace'][0]
        module = frame.get('module', '?')
        if module == 'stdlib' or module == 'toolchain':
            continue
        level = 'called' if frame.get('function') else 'imported' if frame.get('package') else 'required'
        osv = finding.get('osv', '?')
        entry = found.setdefault(osv, {'id': osv, 'module': module, 'version': frame.get('version', ''),
                                       'fixed': finding.get('fixed_version', ''), 'level': level,
                                       'summary': summaries.get(osv, '')})
        if LEVELS.index(level) < LEVELS.index(entry['level']):
            entry['level'] = level
    return sorted(found.values(), key=lambda e: (LEVELS.index(e['level']), e['id']))


def provenance(commit, revision):
    """One line on whether the pinned image was built from the scanned commit."""
    if not commit:
        return 'Source commit unknown (the source could not be fetched).'
    if revision == '?':
        return f"Scanned source: {commit[:12]}. The pinned image's labels could not be read."
    if not revision:
        return (f'Scanned source: {commit[:12]}. The pinned image has no revision label, so it cannot be '
                'confirmed that the image was built from this commit.')
    if revision.startswith(commit) or commit.startswith(revision):
        return f'Scanned source: {commit[:12]}, the commit the pinned image says it was built from.'
    return (f'Scanned source: {commit[:12]}, but the pinned image says it was built from {revision[:12]}: '
            'these results may not describe the image.')


def summary(args):
    errors = []
    if args.errors and os.path.exists(args.errors):
        with open(args.errors, encoding='utf-8') as f:
            errors = [line.strip() for line in f if line.strip()]
    out = {'tag': args.tag, 'commit': args.commit or '', 'errors': errors,
           'provenance': provenance(args.commit, args.image_revision)}
    md = [f'### Upstream source dependencies: atvloadly {args.tag}', '', out['provenance'], '']
    for key, path in (('npm', args.npm), ('npm_prod', args.npm_prod)):
        if not path or not os.path.exists(path):
            continue
        try:
            counts, packages = npm_summary(path)
            out[key] = counts
            if key == 'npm_prod':
                out['npm_prod_packages'] = packages
        except (OSError, ValueError) as err:
            errors.append(f'npm audit output unusable: {err}')
    if args.govulncheck and os.path.exists(args.govulncheck):
        try:
            out['go'] = govulncheck_summary(args.govulncheck)
        except (OSError, ValueError) as err:
            errors.append(f'govulncheck output unusable: {err}')
    for e in errors:
        md.append(f'> **Scan problem:** {e}')
    if errors:
        md.append('')
    if 'npm' in out:
        a = out['npm']
        p = out.get('npm_prod')
        md.append(f"Web frontend (npm audit of upstream's lockfile): {a['critical']} critical, {a['high']} high, "
                  f"{a['moderate']} moderate, {a['low']} low entries"
                  + (f"; without development dependencies {p['critical']} critical, {p['high']} high, "
                     f"{p['moderate']} moderate, {p['low']} low." if p else '.'))
        prod = [x for x in out.get('npm_prod_packages', []) if x['severity'] in ('critical', 'high')]
        if prod:
            md += ['', '| Package (runtime dependency) | Severity | Direct | Affected | Fix available |',
                   '|---|---|---|---|---|']
            md += [f"| {x['name']} | {x['severity']} | {'yes' if x['direct'] else 'no'} | {x['range']} | "
                   f"{'yes' if x['fix'] else 'no'} |" for x in prod]
        md.append('')
    if 'go' in out:
        go = out['go']
        by_level = {lvl: [e for e in go if e['level'] == lvl] for lvl in LEVELS}
        md.append(f"Go modules (govulncheck, standard library excluded): {len(by_level['called'])} called, "
                  f"{len(by_level['imported'])} imported but not called, {len(by_level['required'])} required only.")
        if go:
            md += ['', '| Advisory | Module | Version | Fixed in | Level |', '|---|---|---|---|---|']
            md += [f"| {e['id']} | {e['module']} | {e['version']} | {e['fixed'] or '—'} | {e['level']} |" for e in go]
        md.append('')
    md.append("These are upstream's dependencies: reported here, fixed upstream, and not a reason to block a release.")
    with open(args.markdown, 'w', encoding='utf-8') as f:
        f.write('\n'.join(md) + '\n')
    with open(args.counts, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=2)
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        for e in errors:
            print(f'::error title=Upstream source scan::{e}')
    return 0


def release_notes(path):
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError) as err:
        print(f'### Upstream source dependencies\n\nNot scanned: {err}')
        return 0
    lines = [f"### Upstream source dependencies (atvloadly {data.get('tag', '?')})", '']
    if data.get('provenance'):
        lines.append(f"- {data['provenance']}")
    for e in data.get('errors') or []:
        lines.append(f'- Scan problem: {e}')
    if 'npm' in data:
        a, p = data['npm'], data.get('npm_prod') or {}
        lines.append(f"- Web frontend, npm audit of upstream's lockfile: {a['critical']} critical, {a['high']} high, "
                     f"{a['moderate']} moderate entries ({p.get('critical', '?')} critical, {p.get('high', '?')} high, "
                     f"{p.get('moderate', '?')} moderate without development dependencies).")
    if 'go' in data:
        go = data['go']
        called = [e['id'] for e in go if e['level'] == 'called']
        lines.append(f"- Go modules, govulncheck: {len(called)} called"
                     + (f" ({', '.join(called)})" if called else '')
                     + f", {sum(e['level'] == 'imported' for e in go)} imported but not called, "
                     f"{sum(e['level'] == 'required' for e in go)} required only. Standard library: see the image scan.")
    lines.append('- These are reported to upstream and do not block a release.')
    print('\n'.join(lines))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('summary')
    s.add_argument('--tag', required=True)
    s.add_argument('--commit')
    s.add_argument('--image-revision')
    s.add_argument('--npm')
    s.add_argument('--npm-prod')
    s.add_argument('--govulncheck')
    s.add_argument('--errors')
    s.add_argument('--markdown', required=True)
    s.add_argument('--counts', required=True)
    r = sub.add_parser('release-notes')
    r.add_argument('counts')
    args = parser.parse_args(argv)
    return summary(args) if args.cmd == 'summary' else release_notes(args.counts)


if __name__ == '__main__':
    sys.exit(main())
