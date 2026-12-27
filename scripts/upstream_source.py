#!/usr/bin/env python3
"""Summarise the dependency scans of the pinned upstream atvloadly source.

upstream_source.py summary --tag vX.Y.Z [--commit SHA] [--image REF@DIGEST]
                           [--image-config upstream-image.json]
                           [--npm npm-audit.json] [--npm-prod npm-audit-prod.json]
                           [--govulncheck govulncheck.json] [--tools tools.json]
                           [--errors FILE] --markdown OUT.md --counts OUT.json
upstream_source.py release-notes COUNTS.json [--sbom sbom-ARCH.cdx.json ...]

Covers what the image scan can't see: the npm packages bundled into the web UI,
and which Go advisories are in code that is called. Standard library advisories
are left out, because they depend on the Go version govulncheck runs with. The
revision label compared with the scanned commit is only the builder's claim.
"""
import argparse
import datetime
import json
import os
import re
import sys

NPM_SEVERITIES = ('critical', 'high', 'moderate', 'low', 'info')
LEVELS = ('called', 'imported', 'required')
PLATFORMS = ('linux/amd64', 'linux/arm64')
COMMIT_RE = re.compile(r'[0-9a-f]{40}')
MIN_ABBREV = 12
BINARY = 'usr/bin/atvloadly'
MODULE = 'github.com/bitxeno/atvloadly'


def npm_summary(path):
    """Raises ValueError if the report is not complete."""
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    name = os.path.basename(path)
    if not isinstance(data, dict) or data.get('auditReportVersion') != 2:
        raise ValueError(f'{name} is not an npm audit report (version 2)')
    meta = data.get('metadata')
    vulns = data.get('vulnerabilities')
    if not isinstance(meta, dict) or not isinstance(vulns, dict):
        raise ValueError(f'{name} has no metadata or vulnerability map')
    counts = meta.get('vulnerabilities')
    deps = meta.get('dependencies')
    if (not isinstance(counts, dict)
            or not all(isinstance(counts.get(k), int) for k in NPM_SEVERITIES + ('total',))
            or counts['total'] != sum(counts[k] for k in NPM_SEVERITIES)):
        raise ValueError(f'{name} has no consistent vulnerability counts')
    if not isinstance(deps, dict) or not isinstance(deps.get('total'), int) or deps['total'] <= 0:
        raise ValueError(f'{name} shows no dependencies read from the lockfile')
    if len(vulns) != counts['total']:
        raise ValueError(f'{name} lists {len(vulns)} vulnerable packages but counts {counts["total"]}')
    packages = []
    for pkg, v in sorted(vulns.items()):
        if not isinstance(v, dict) or v.get('severity') not in NPM_SEVERITIES:
            raise ValueError(f'{name} has a malformed entry for {pkg}')
        packages.append({'name': pkg, 'severity': v['severity'], 'direct': bool(v.get('isDirect')),
                         'range': str(v.get('range', '')), 'fix': bool(v.get('fixAvailable'))})
    for severity in NPM_SEVERITIES:
        if sum(p['severity'] == severity for p in packages) != counts[severity]:
            raise ValueError(f'{name}: its {severity} entries do not match its own count')
    out = {s: counts[s] for s in NPM_SEVERITIES}
    out['total'] = counts['total']
    out['dependencies'] = deps['total']
    return out, packages


def json_stream(text):
    decoder, pos, values = json.JSONDecoder(), 0, []
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return values
        value, pos = decoder.raw_decode(text, pos)
        values.append(value)


def govulncheck_summary(path):
    """Raises ValueError if the stream is not a complete symbol-level scan."""
    with open(path, encoding='utf-8') as f:
        messages = json_stream(f.read())
    name = os.path.basename(path)
    if not all(isinstance(m, dict) for m in messages):
        raise ValueError(f'{name} is not govulncheck JSON output')
    configs = [m['config'] for m in messages if isinstance(m.get('config'), dict)]
    sboms = [m['SBOM'] for m in messages if isinstance(m.get('SBOM'), dict)]
    if len(configs) != 1 or configs[0].get('scanner_name') != 'govulncheck':
        raise ValueError(f'{name} is not govulncheck JSON output (no config)')
    config = configs[0]
    if not str(config.get('protocol_version', '')).startswith('v1.'):
        raise ValueError(f"{name}: unsupported govulncheck protocol {config.get('protocol_version')!r}")
    if config.get('scan_level') != 'symbol':
        raise ValueError(f"{name}: scanned at {config.get('scan_level')!r} level, not symbol")
    if len(sboms) != 1 or not sboms[0].get('modules') or not sboms[0].get('roots'):
        raise ValueError(f'{name} is incomplete: no SBOM of the scanned modules')
    summaries = {m['osv']['id']: m['osv'].get('summary', '') for m in messages
                 if isinstance(m.get('osv'), dict) and 'id' in m['osv']}
    found = {}
    for m in messages:
        finding = m.get('finding')
        if finding is None:
            continue
        if not isinstance(finding, dict) or not finding.get('osv') or not isinstance(finding.get('trace'), list) \
                or not finding['trace'] or not isinstance(finding['trace'][0], dict):
            raise ValueError(f'{name} has a malformed finding')
        frame = finding['trace'][0]
        module = frame.get('module', '?')
        if module in ('stdlib', 'toolchain'):
            continue
        level = 'called' if frame.get('function') else 'imported' if frame.get('package') else 'required'
        osv = finding['osv']
        entry = found.setdefault(osv, {'id': osv, 'module': module, 'version': frame.get('version', ''),
                                       'fixed': finding.get('fixed_version', ''), 'level': level,
                                       'summary': summaries.get(osv, '')})
        if LEVELS.index(level) < LEVELS.index(entry['level']):
            entry['level'] = level
    info = {'scanner_version': config.get('scanner_version', ''), 'db': config.get('db', ''),
            'db_last_modified': config.get('db_last_modified', ''), 'go_version': sboms[0].get('go_version', ''),
            'modules': len(sboms[0]['modules']),
            'module_versions': {m['path']: m.get('version', '') for m in sboms[0]['modules'] if m.get('path')}}
    return sorted(found.values(), key=lambda e: (LEVELS.index(e['level']), e['id'])), info


def binary_modules(sbom):
    """{module: version} that Go recorded in the image's atvloadly binary."""
    components = {c.get('bom-ref'): c for c in sbom.get('components') or []}
    links = {d.get('ref'): d.get('dependsOn') or [] for d in sbom.get('dependencies') or []}
    binary = [ref for ref, c in components.items() if c.get('type') == 'application' and c.get('name') == BINARY]
    if len(binary) != 1:
        raise ValueError(f'the SBOM has {len(binary)} entries for /{BINARY}')
    seen, todo = set(), [binary[0]]
    while todo:
        for ref in links.get(todo.pop(), []):
            if ref not in seen:
                seen.add(ref)
                todo.append(ref)
    modules = {components[r]['name']: components[r].get('version', '') for r in seen
               if str(components.get(r, {}).get('purl', '')).startswith('pkg:golang/')}
    if MODULE not in modules:
        raise ValueError(f'the SBOM lists no Go modules for /{BINARY}')
    return modules


def module_problems(tag, scanned, shipped):
    """How the shipped modules differ from the scanned ones. The commit isn't needed."""
    problems = []
    # Go adds "+dirty" if the checkout had changes, which upstream's release builds have.
    if shipped[MODULE].removesuffix('+dirty') != tag:
        problems.append(f'it is {shipped[MODULE]}, not {tag}')
    for name, version in sorted(shipped.items()):
        if name not in (MODULE, 'stdlib') and scanned.get(name) != version:
            problems.append(f"{name} {version} (scanned: {scanned.get(name) or 'not there'})")
    return problems


def module_notes(data, sboms):
    scanned = (data.get('go_scan') or {}).get('module_versions')
    lines = []
    for path in sboms:
        name = os.path.basename(path).removeprefix('sbom-').removesuffix('.cdx.json')
        try:
            if not scanned:
                raise ValueError('the scan lists no modules')
            with open(path, encoding='utf-8') as f:
                shipped = binary_modules(json.load(f))
        except (OSError, ValueError, AttributeError, KeyError, TypeError) as err:
            lines.append(f'- Go modules in the {name} binary: could not be compared with the scanned source: {err}')
            continue
        problems = module_problems(data.get('tag'), scanned, shipped)
        built = f"{len(shipped) - ('stdlib' in shipped)} modules, built with Go {shipped.get('stdlib', '?').lstrip('v')}"
        if problems:
            more = f' and {len(problems) - 10} more' if len(problems) > 10 else ''
            lines.append(f"- **Go modules in the {name} binary differ from the scanned source** ({built}): "
                         + ', '.join(problems[:10]) + more)
        else:
            lines.append(f'- Go modules in the {name} binary: the same versions as in the scanned source ({built}).')
    if sboms:
        lines.append('- Those are the versions Go recorded in the binary. They are not provenance: upstream built it, and does not '
                     'attest its builds.')
    return lines


def image_labels(config):
    """{platform: revision label or ''}"""
    if isinstance(config, dict) and 'config' in config and 'architecture' in config:
        config = {f"{config.get('os', 'linux')}/{config['architecture']}": config}
    if not isinstance(config, dict):
        raise ValueError('the image config is not a JSON object')
    labels = {}
    for platform in PLATFORMS:
        image = next((v for k, v in sorted(config.items()) if k == platform or k.startswith(platform + '/')), None)
        if isinstance(image, dict):
            labels[platform] = str(((image.get('config') or {}).get('Labels') or {})
                                   .get('org.opencontainers.image.revision', ''))
    return labels


def provenance(commit, labels):
    if not commit:
        return {p: 'source not fetched' for p in PLATFORMS}
    out = {}
    for platform in PLATFORMS:
        rev = None if labels is None else labels.get(platform)
        if labels is None:
            out[platform] = 'labels could not be read'
        elif rev is None:
            out[platform] = 'not in the pinned image'
        elif not rev:
            out[platform] = 'no revision label'
        elif rev == commit or (len(rev) >= MIN_ABBREV and commit.startswith(rev)):
            out[platform] = f'label claims {rev[:12]}, the scanned commit'
        elif len(rev) < MIN_ABBREV and commit.startswith(rev):
            out[platform] = f'label {rev!r} is too short to compare'
        else:
            out[platform] = f'label claims {rev[:12]}, NOT the scanned commit'
    return out


def lock_versions(path):
    """{package name: sorted versions}"""
    with open(path, encoding='utf-8') as f:
        lock = json.load(f)
    packages = lock.get('packages') if isinstance(lock, dict) else None
    if not isinstance(packages, dict) or lock.get('lockfileVersion') not in (2, 3):
        raise ValueError('not an npm lockfile of version 2 or 3')
    out = {}
    for where, entry in packages.items():
        if '/node_modules/' in f'/{where}' and isinstance(entry, dict) and entry.get('version'):
            name = where.rsplit('node_modules/', 1)[1]
            out.setdefault(name, set()).add(str(entry['version']))
    return {name: sorted(v) for name, v in sorted(out.items())}


def summary(args):
    errors = []
    if args.errors and os.path.exists(args.errors):
        with open(args.errors, encoding='utf-8') as f:
            errors = [line.strip() for line in f if line.strip()]
    tools = {}
    if args.tools and os.path.exists(args.tools):
        try:
            with open(args.tools, encoding='utf-8') as f:
                tools = json.load(f)
        except (OSError, ValueError):
            tools = {}
    labels = None
    if args.image_config and os.path.exists(args.image_config):
        try:
            with open(args.image_config, encoding='utf-8') as f:
                labels = image_labels(json.load(f))
        except (OSError, ValueError) as err:
            errors.append(f"the pinned image's config is unusable: {err}")
    if args.commit and not COMMIT_RE.fullmatch(args.commit):
        errors.append(f'the scanned commit {args.commit!r} is not a full commit id')
    out = {'schema': 1, 'tag': args.tag, 'commit': args.commit or '', 'image': args.image or '',
           'scanned_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
           'tools': tools, 'errors': errors, 'provenance': provenance(args.commit, labels)}
    for key, path in (('npm', args.npm), ('npm_prod', args.npm_prod)):
        if not path or not os.path.exists(path):
            errors.append(f"npm audit ({'without dev dependencies' if key == 'npm_prod' else 'all'}) did not run")
            continue
        try:
            counts, packages = npm_summary(path)
            out[key] = counts
            if key == 'npm_prod':
                out['npm_prod_packages'] = packages
        except (OSError, ValueError) as err:
            errors.append(f'npm audit output unusable: {err}')
    if args.lockfile:
        try:
            versions = lock_versions(args.lockfile)
            for entry in out.get('npm_prod_packages', []):
                entry['versions'] = versions.get(entry['name'], [])
        except (OSError, ValueError) as err:
            errors.append(f'the frontend lockfile is unusable: {err}')
    if not args.govulncheck or not os.path.exists(args.govulncheck):
        errors.append('govulncheck did not run')
    else:
        try:
            out['go'], out['go_scan'] = govulncheck_summary(args.govulncheck)
        except (OSError, ValueError) as err:
            errors.append(f'govulncheck output unusable: {err}')
    out['complete'] = not errors

    md = [f'### Upstream source dependencies: atvloadly {args.tag}', '',
          f"Source: tag {args.tag}, commit {args.commit or 'unknown'}. Image: {args.image or 'unknown'}. "
          f"Scanned {out['scanned_at']}"
          + (f" with npm {tools['npm']}" if tools.get('npm') else '')
          + (f", govulncheck {tools['govulncheck']}" if tools.get('govulncheck') else '')
          + (f" ({tools['go']})" if tools.get('go') else '') + '.', '']
    md.append('Image revision labels (a claim by whoever built the image, not a verified attestation): '
              + '; '.join(f'{p}: {s}' for p, s in out['provenance'].items()) + '.')
    md.append('')
    for e in errors:
        md.append(f'> **Scan problem:** {e}')
    if errors:
        md += ['', '**This report is incomplete.** Parts that did not run or gave unusable output are not '
               'counted as clean.', '']
    if 'npm' in out:
        a = out['npm']
        p = out.get('npm_prod')
        md.append(f"Web frontend (npm audit of upstream's lockfile, {a['dependencies']} dependencies): "
                  f"{a['critical']} critical, {a['high']} high, {a['moderate']} moderate, {a['low']} low entries"
                  + (f"; in the non-dev part of the lockfile {p['critical']} critical, {p['high']} high, "
                     f"{p['moderate']} moderate, {p['low']} low." if p else '; the non-dev count is missing.'))
        prod = [x for x in out.get('npm_prod_packages', []) if x['severity'] in ('critical', 'high')]
        if prod:
            md += ['', '| Package (non-dev lockfile entry) | Severity | Direct | Affected | Fix available |',
                   '|---|---|---|---|---|']
            md += [f"| {x['name']} | {x['severity']} | {'yes' if x['direct'] else 'no'} | {x['range']} | "
                   f"{'yes' if x['fix'] else 'no'} |" for x in prod]
        md.append('')
    if 'go' in out:
        go, scan = out['go'], out['go_scan']
        by_level = {lvl: [e for e in go if e['level'] == lvl] for lvl in LEVELS}
        md.append(f"Go modules (govulncheck {scan['scanner_version'] or ''} with {scan['go_version'] or 'Go'}, "
                  f"database {scan['db_last_modified'][:10] or 'date unknown'}, {scan['modules']} modules, standard "
                  f"library excluded): {len(by_level['called'])} called, {len(by_level['imported'])} imported but "
                  f"not called, {len(by_level['required'])} required only.")
        if go:
            md += ['', '| Advisory | Module | Version | Fixed in | Level |', '|---|---|---|---|---|']
            md += [f"| {e['id']} | {e['module']} | {e['version']} | {e['fixed'] or 'none yet'} | {e['level']} |" for e in go]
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


def release_notes(path, sboms=()):
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError('not a JSON object')
    except (OSError, ValueError) as err:
        print(f'### Upstream source dependencies\n\nNot scanned, so nothing is known about them for this release: {err}')
        return 0
    lines = [f"### Upstream source dependencies (atvloadly {data.get('tag', '?')})", '']
    if data.get('complete') is not True:
        lines.append('- **Incomplete:** ' + '; '.join(data.get('errors') or ['unknown problem'])
                     + '. Missing parts are not counted as clean.')
    lines.append(f"- Source commit {data.get('commit') or 'unknown'}; image {data.get('image') or 'unknown'}; "
                 f"scanned {data.get('scanned_at', '?')}.")
    if data.get('provenance'):
        lines.append('- Image revision labels (a claim, not an attestation): '
                     + '; '.join(f'{p}: {s}' for p, s in data['provenance'].items()) + '.')
    if 'npm' in data:
        a, p = data['npm'], data.get('npm_prod') or {}
        lines.append(f"- Web frontend, npm audit of upstream's lockfile: {a['critical']} critical, {a['high']} high, "
                     f"{a['moderate']} moderate entries ({p.get('critical', '?')} critical, {p.get('high', '?')} high, "
                     f"{p.get('moderate', '?')} moderate in the non-dev part of the lockfile). Entries, not unique "
                     'advisories, and not proof the bundled code is affected.')
    if 'go' in data:
        go = data['go']
        called = [e['id'] for e in go if e['level'] == 'called']
        lines.append(f"- Go modules, govulncheck: {len(called)} called"
                     + (f" ({', '.join(called)})" if called else '')
                     + f", {sum(e['level'] == 'imported' for e in go)} imported but not called, "
                     f"{sum(e['level'] == 'required' for e in go)} required only. Standard library: see the image scan.")
    lines += module_notes(data, sboms)
    lines.append("- The raw reports are attached. Findings in upstream's dependencies do not block a release.")
    print('\n'.join(lines))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('summary')
    s.add_argument('--tag', required=True)
    s.add_argument('--commit')
    s.add_argument('--image')
    s.add_argument('--image-config')
    s.add_argument('--npm')
    s.add_argument('--npm-prod')
    s.add_argument('--govulncheck')
    s.add_argument('--lockfile', help="the frontend's package-lock.json, for the installed versions")
    s.add_argument('--tools')
    s.add_argument('--errors')
    s.add_argument('--markdown', required=True)
    s.add_argument('--counts', required=True)
    r = sub.add_parser('release-notes')
    r.add_argument('counts')
    r.add_argument('--sbom', action='append', default=[], help="an image's SBOM, to compare its Go modules")
    args = parser.parse_args(argv)
    return summary(args) if args.cmd == 'summary' else release_notes(args.counts, args.sbom)


if __name__ == '__main__':
    sys.exit(main())
