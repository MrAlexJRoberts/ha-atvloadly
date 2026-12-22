#!/usr/bin/env python3
"""Summarise Trivy's vulnerability report of the app image.

  trivy_report.py summary --report vulnerabilities.json --sbom sbom.cdx.json
                          --upstream-config upstream-image.json
                          [--upstream-packages upstream-packages.tsv]
                          --platform linux/amd64 --arch amd64 --image REF --upstream-tag vX.Y.Z
                          [--errors FILE] --markdown OUT.md --counts OUT.json
  trivy_report.py release-notes COUNTS.json [COUNTS.json ...]
  trivy_report.py gate COUNTS.json [--exceptions FILE] [--today YYYY-MM-DD]

summary splits the findings by where the vulnerable package came from. Trivy
records the image layer it found each package in; a layer that belongs to the
pinned upstream image (its config, as printed by `docker buildx imagetools
inspect <image> --format '{{json .Image}}'`) means the finding is inherited
from upstream, and any other layer was added by this app's Dockerfile.

The app's build also installs Ubuntu's updates for upstream's own packages,
and Trivy puts an updated package in the layer that updated it. So when the
image lists upstream's packages from before the update
(--upstream-packages, name<TAB>version per line, written by
upgrade-os-packages.sh), an OS package is inherited if upstream had it, under
any version, and added by this app otherwise. Language packages (for example
the Go modules in upstream's binary) are still placed by layer. Without the
list (images from before this change), OS packages are placed by layer too.

Each finding also says whether a fix for an OS package comes from Ubuntu's
ordinary updates, which this app's next build picks up, or only from Ubuntu
Pro (ESM), which it can't install.

It writes a Markdown summary for the CI run and a counts file for the release
notes and the daily scan (counts, the gated findings and every finding), and
prints GitHub Actions annotations. summary itself never fails on findings.
Scanner errors (passed in --errors, one per line) are reported as errors.

A report only counts as a scan if it is complete: Trivy's schema version 2
for a container image, of exactly the image given (--image) and its
architecture, with the image's layers and an OS package result (which may
have no vulnerabilities: that is a clean scan). The upstream image's layers
must be known for the platform and be the first layers of the app image, and
the SBOM must be CycloneDX for the same image. Anything less is an error, so
missing or partial data is never shown as zero findings.

release-notes prints the release-notes section for the counts files.

gate is the release policy. It needs a complete counts file of this schema. It fails (exit 1) when this app's own layers add
a critical or high finding that has a fix available, or when the scan
itself had a problem, since a scan that did not run must not pass for a
clean one. Findings whose origin is unknown count as the app's own. Findings
inherited from upstream never fail it: they are reported, and fixed upstream.
An exceptions file (JSON: a list of {"id", "package", "expires": "YYYY-MM-DD",
"reason"}, optionally also "target" (the file a language package was found
in) and "arch") lets a reviewed finding through until its expiry date. The
id and package must match exactly, and target and arch when given.
Only the Python standard library is used.
"""
import argparse
import datetime
import json
import os
import re
import sys

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
GATED_SEVERITIES = ('CRITICAL', 'HIGH')
GATED_ORIGINS = ('app', 'upgrade', 'unknown')
SCHEMA = 1
PACKAGE_NAME = re.compile(r'[a-z0-9][a-z0-9+.-]*')
ESM_VERSION = re.compile(r'[+~]esm\d')
TRIVY_ARCH = {'amd64': 'amd64', 'aarch64': 'arm64'}
EXCEPTION_KEYS = {'id', 'package', 'expires', 'reason', 'target', 'arch'}
ORIGINS = {
    'app': "Added by this app's layers",
    'upgrade': "Introduced by this app's update of an upstream package (upstream's version didn't have it)",
    'upstream': 'Inherited from upstream atvloadly {tag}',
    'unknown': 'Origin unknown (upstream layers not available)',
}
LIST_LIMIT = 50
# How the gate names the origin of a finding it stops a release for.
GATE_ORIGIN = {'app': "added by this app's layers",
               'upgrade': "brought in by this build's update of an upstream package",
               'unknown': 'whose origin is unknown, so it counts as this app\'s'}


def upstream_layers(config, platform):
    """The diff IDs of the upstream image's layers for platform, in order."""
    if not isinstance(config, dict):
        return []
    if 'rootfs' in config:
        images = [config]
    else:  # an index: {"linux/amd64": {...}, "linux/arm64": {...}}
        images = [v for k, v in sorted(config.items()) if k == platform or k.startswith(platform + '/')]
    for image in images:
        layers = (image.get('rootfs') or {}).get('diff_ids') if isinstance(image, dict) else None
        if isinstance(layers, list) and layers and all(isinstance(x, str) for x in layers):
            return layers
    return []


def report_problems(report, image, arch):
    """Why a Trivy report is not a complete scan of this image, or []."""
    if not isinstance(report, dict):
        return ['the Trivy report is not a JSON object']
    problems = []
    if report.get('SchemaVersion') != 2:
        problems.append(f"unsupported Trivy report schema {report.get('SchemaVersion')!r} (expected 2)")
    if report.get('ArtifactType') != 'container_image':
        problems.append(f"the Trivy report is not of a container image ({report.get('ArtifactType')!r})")
    if report.get('ArtifactName') != image:
        problems.append(f"the Trivy report is of {report.get('ArtifactName')!r}, not {image!r}")
    meta = report.get('Metadata') if isinstance(report.get('Metadata'), dict) else {}
    got = (meta.get('ImageConfig') or {}).get('architecture') if isinstance(meta.get('ImageConfig'), dict) else None
    if got != TRIVY_ARCH.get(arch, arch):
        problems.append(f'the Trivy report is of a {got!r} image, not {TRIVY_ARCH.get(arch, arch)!r}')
    diff_ids = meta.get('DiffIDs')
    if not isinstance(diff_ids, list) or not diff_ids:
        problems.append("the Trivy report lists none of the image's layers")
    results = report.get('Results')
    if not isinstance(results, list):
        problems.append('the Trivy report has no results list')
        return problems
    if not any(isinstance(r, dict) and r.get('Class') == 'os-pkgs' for r in results):
        problems.append('the Trivy report has no OS package result, so the OS packages were not scanned')
    for r in results:
        vulns = r.get('Vulnerabilities') if isinstance(r, dict) else None
        if not isinstance(r, dict) or (vulns is not None and not isinstance(vulns, list)):
            problems.append('the Trivy report has a malformed result')
            break
        if any(not isinstance(v, dict) or not all(isinstance(v.get(k), str) and v.get(k)
                                                    for k in ('VulnerabilityID', 'PkgName', 'Severity'))
               for v in vulns or []):
            problems.append(f"the Trivy report has a malformed vulnerability in {r.get('Target')!r}")
            break
    return problems


def sbom_problems(path, image):
    """Why the SBOM is not a CycloneDX SBOM of this image, or []."""
    try:
        with open(path, encoding='utf-8') as f:
            bom = json.load(f)
    except (OSError, ValueError) as err:
        return [f'no usable SBOM: {err}']
    if not isinstance(bom, dict) or bom.get('bomFormat') != 'CycloneDX':
        return ['the SBOM is not CycloneDX']
    component = (bom.get('metadata') or {}).get('component') if isinstance(bom.get('metadata'), dict) else None
    if not isinstance(component, dict):
        return ['the SBOM does not name the image it describes']
    digest = image.rsplit('@', 1)[1] if '@' in image else None
    if component.get('name') != image and not (digest and digest in json.dumps(component)):
        return [f"the SBOM is of {component.get('name')!r}, not {image!r}"]
    return []


def load_upstream_packages(path):
    """upstream-packages.tsv as {name: version}, None if there's no such file,
    or raise ValueError if it isn't a package list."""
    if not path or not os.path.exists(path):
        return None
    packages = {}
    with open(path, encoding='utf-8') as f:
        for n, line in enumerate(f, 1):
            parts = line.rstrip('\n').split('\t')
            if len(parts) != 2 or not PACKAGE_NAME.fullmatch(parts[0]) or not parts[1]:
                raise ValueError(f'{path} line {n} is not "name<TAB>version": {line[:80]!r}')
            packages[parts[0]] = parts[1]
    if not packages:
        raise ValueError(f'{path} lists no packages')
    return packages


def fix_source(fixed):
    """Where an OS package's fix comes from: '' (none), 'esm' (Ubuntu Pro only)
    or 'ubuntu'. Trivy lists the fixed versions of each advisory, comma
    separated; any one that isn't an ESM build will do."""
    versions = [v.strip() for v in fixed.split(',') if v.strip()]
    if not versions:
        return ''
    return 'ubuntu' if any(not ESM_VERSION.search(v) for v in versions) else 'esm'


def findings(report, layers, upstream_packages=None, upstream_ids=None):
    """One entry per vulnerability, package and version, with its origin.

    With upstream_ids (the (vulnerability, package) pairs a scan of upstream's
    own image found), a finding in an upstream package this build updated is
    only inherited if upstream's version had it too; otherwise the update
    brought it in, and it counts as this app's ('upgrade')."""
    found = {}
    for result in report.get('Results') or []:
        os_pkgs = result.get('Class') == 'os-pkgs'
        # OS package targets name the image; language targets are file paths.
        target = '' if os_pkgs else result.get('Target', '')
        for vuln in result.get('Vulnerabilities') or []:
            key = (vuln.get('VulnerabilityID'), vuln.get('PkgName'), vuln.get('InstalledVersion'), target)
            if key in found:
                continue
            pkg = vuln.get('PkgName', '?')
            installed = vuln.get('InstalledVersion', '')
            diff_id = (vuln.get('Layer') or {}).get('DiffID')
            upgraded = False
            if os_pkgs and upstream_packages is not None:
                origin = 'upstream' if pkg in upstream_packages else 'app'
                upgraded = pkg in upstream_packages and installed != upstream_packages[pkg]
                if upgraded and upstream_ids is not None and (vuln.get('VulnerabilityID'), pkg) not in upstream_ids:
                    origin = 'upgrade'
            elif not layers or not diff_id:
                origin = 'unknown'
            else:
                origin = 'upstream' if diff_id in layers else 'app'
            severity = (vuln.get('Severity') or 'UNKNOWN').upper()
            fixed = vuln.get('FixedVersion') or ''
            found[key] = {
                'id': vuln.get('VulnerabilityID', '?'),
                'pkg': pkg,
                'target': target,
                'package': pkg + (f' ({target})' if target else ''),
                'installed': installed,
                'fixed': fixed,
                'severity': severity if severity in SEVERITIES else 'UNKNOWN',
                'origin': origin,
                'class': 'os' if os_pkgs else 'lang',
                'upgraded': upgraded,
                'fix_source': fix_source(fixed) if os_pkgs else ('upstream' if fixed else ''),
            }
    return sorted(found.values(), key=lambda f: (SEVERITIES.index(f['severity']), f['id'], f['package']))


def upgraded_count(sbom_path, upstream_packages):
    """How many of upstream's Ubuntu packages this build changed, from the
    SBOM's deb components, or None if that can't be told."""
    if upstream_packages is None:
        return None
    try:
        with open(sbom_path, encoding='utf-8') as f:
            bom = json.load(f)
    except (OSError, ValueError):
        return None
    changed = set()
    for c in bom.get('components') or [] if isinstance(bom, dict) else []:
        if isinstance(c, dict) and str(c.get('purl', '')).startswith('pkg:deb/'):
            name, version = c.get('name'), c.get('version')
            if name in upstream_packages and version and version != upstream_packages[name]:
                changed.add(name)
    return len(changed)


def count(found):
    counts = {}
    for origin in ORIGINS:
        mine = [f for f in found if f['origin'] == origin]
        if mine or origin in ('app', 'upstream'):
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


def upstream_finding_ids(path, image, arch):
    """The (vulnerability, package) pairs in the scan of upstream's own image."""
    with open(path, encoding='utf-8') as f:
        report = json.load(f)
    problems = report_problems(report, image, arch)
    if problems:
        raise ValueError('; '.join(problems))
    return {(v.get('VulnerabilityID'), v.get('PkgName')) for r in report.get('Results') or []
            if r.get('Class') == 'os-pkgs' for v in r.get('Vulnerabilities') or []}


def load_rows(path, columns):
    """The three-column rows of one of the build's lists (kept-back.tsv:
    name, installed, candidate; held-packages.tsv: name, version, why), or
    None if the image has no such list."""
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding='utf-8') as f:
        rows = [line.rstrip('\n').split('\t') for line in f if line.strip()]
    if not all(len(r) == 3 and all(r) for r in rows):
        raise ValueError(f'{os.path.basename(path)} lines must be {columns}')
    return rows


def summary(args):
    errors = []
    if args.errors and os.path.exists(args.errors):
        with open(args.errors, encoding='utf-8') as f:
            errors = [line.strip() for line in f if line.strip()]
    out = {'schema': SCHEMA, 'arch': args.arch, 'image': args.image, 'errors': errors, 'complete': False}
    try:
        upstream_packages = load_upstream_packages(args.upstream_packages)
    except (OSError, ValueError) as err:
        upstream_packages = None
        errors.append(f"upstream's package list is unusable: {err}")
    out['classification'] = 'packages' if upstream_packages is not None else 'layers'
    upstream_ids = None
    if upstream_packages is not None:
        if args.upstream_report and args.upstream_image:
            try:
                upstream_ids = upstream_finding_ids(args.upstream_report, args.upstream_image, args.arch)
            except (OSError, ValueError) as err:
                errors.append("the scan of upstream's own image is unusable, so a finding in a package this build "
                              f'updated cannot be told from one upstream already had: {err}')
        else:
            errors.append("no scan of upstream's own image, so a finding in a package this build updated cannot be "
                          'told from one upstream already had')
    for field, path, columns, what in (
            ('kept_back', args.kept_back, 'name<TAB>installed<TAB>candidate', 'the packages the build kept back'),
            ('held', args.held, 'name<TAB>version<TAB>why', "the packages the build held as upstream's own")):
        try:
            out[field] = load_rows(path, columns)
        except (OSError, ValueError) as err:
            out[field] = None
            errors.append(f'the list of {what} is unusable: {err}')
    md = [f'### Vulnerability scan: {args.arch}', '', f'`{args.image}`', '']
    try:
        with open(args.report, encoding='utf-8') as f:
            report = json.load(f)
    except (OSError, ValueError) as err:
        report = None
        if not any(e.startswith('vulnerability scan failed') for e in errors):
            errors.append(f'no usable Trivy report: {err}')
    layers = []
    if report is not None:
        problems = report_problems(report, args.image, args.arch)
        errors += problems
        if problems:
            report = None  # never count findings from a report that is not a complete scan
    if report is not None:
        try:
            with open(args.upstream_config, encoding='utf-8') as f:
                layers = upstream_layers(json.load(f), args.platform)
        except (OSError, ValueError, TypeError):
            layers = []
        image_layers = report['Metadata']['DiffIDs']
        if not layers:
            errors.append(f"the upstream image's layers for {args.platform} are unknown, so findings cannot be "
                          'split by origin')
        elif image_layers[:len(layers)] != layers:
            errors.append('the image is not built on the pinned upstream image: its first layers differ')
    errors += sbom_problems(args.sbom, args.image)
    for e in errors:
        md.append(f'> **Scanner problem:** {e}')
        annotate('error', f'Vulnerability scan ({args.arch})', e)
    if errors:
        md.append('')
    if report is not None:
        found = findings(report, set(layers), upstream_packages, upstream_ids)
        counts = out['counts'] = count(found)
        out['findings'] = found
        out['upgraded_packages'] = upgraded_count(args.sbom, upstream_packages)
        # What the release gate looks at: fixable critical/high findings that
        # this app's layers add (or whose origin is unknown). A fix that's
        # only in Ubuntu Pro isn't one this build can install, so it doesn't
        # count; the daily scan tracks the finding like any other unfixed one.
        out['gated'] = [f for f in found if f['origin'] in GATED_ORIGINS
                        and f['severity'] in GATED_SEVERITIES and f['fixed'] and f['fix_source'] != 'esm']
        version = (report.get('Trivy') or {}).get('Version', 'unknown')
        md += [f"Trivy {version}, scanned {report.get('CreatedAt', '')[:19].replace('T', ' ')} UTC. "
               "A fixable critical or high finding that this app adds, or brings in by updating an upstream "
               "package, blocks the release; "
               'inherited findings are reported only.', '']
        if upstream_packages is not None:
            n = out['upgraded_packages']
            md += [("OS packages are sorted by upstream's package list: one upstream had is inherited, even when "
                    "this app's build updated it" + (f' (this build updated {n} of them)' if n is not None else '')
                    + '.'), '']
        md += [
               '| Where the package comes from | Critical | High | Medium | Low | Unknown | Fix available |',
               '|---|---:|---:|---:|---:|---:|---:|']
        for origin, c in counts.items():
            label = ORIGINS[origin].format(tag=args.upstream_tag)
            md.append(f'| {label} | ' + ' | '.join(str(c[s]) for s in SEVERITIES) + f" | {c['fixable']} |")
        app = [f for f in found if f['origin'] == 'app']
        if app:
            md += ['', f"<details><summary>Added by this app's layers ({len(app)})</summary>", '', table(app), '',
                   '</details>']
        introduced = [f for f in found if f['origin'] == 'upgrade']
        if introduced:
            md += ['', "<details><summary>Introduced by this build's update of an upstream package "
                   f'({len(introduced)})</summary>', '', table(introduced), '', '</details>']
        ours = ('app', 'upgrade')
        rebuild = [f for f in found if f['origin'] not in ours and f['fix_source'] == 'ubuntu']
        if rebuild:
            md += ['', f"<details><summary>Inherited, fixed in Ubuntu's updates: this app's next build picks the fix "
                   f'up ({len(rebuild)})</summary>', '', table(rebuild), '', '</details>']
        elsewhere = [f for f in found if f['origin'] not in ours and f['fixed'] and f['fix_source'] != 'ubuntu']
        if elsewhere:
            md += ['', f'<details><summary>Inherited, fixed upstream or only in Ubuntu Pro ({len(elsewhere)})'
                   '</summary>', '', table(elsewhere), '', '</details>']
        if not found:
            md += ['', 'No known vulnerabilities.' if not errors else
                   'The report lists no vulnerabilities, but the scan is incomplete (see above), so this is not '
                   'a clean result.']
        if out.get('held'):
            md += ['', f"Held at upstream's version by the build's upgrade ({len(out['held'])}): "
                   + ', '.join(f'{n} {v} ({why})' for n, v, why in out['held'])]
        if out.get('kept_back'):
            md += ['', f"Kept back by the build's upgrade, so their fixes aren't in this image "
                   f"({len(out['kept_back'])}): " + ', '.join(f'{n} {i} (candidate: {v})' for n, i, v in
                                                                 out['kept_back'])]
        a = counts['app']
        up = counts.get('upgrade', {'CRITICAL': 0, 'HIGH': 0})
        note = (f"this app's layers: {a['CRITICAL']} critical, {a['HIGH']} high ({a['fixable']} fixable); "
                f"introduced by updating upstream packages: {up['CRITICAL']} critical, {up['HIGH']} high; "
                f"inherited: {sum(c['total'] for o, c in counts.items() if o not in ours)}")
        level = 'warning' if a['CRITICAL'] or a['HIGH'] else 'notice'
        annotate(level, f'Vulnerability scan ({args.arch})', note)
    out['complete'] = report is not None and not errors
    with open(args.markdown, 'w', encoding='utf-8') as f:
        f.write('\n'.join(md) + '\n')
    with open(args.counts, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=2)
    return 0


def load_exceptions(path):
    """The exceptions file as a list of dicts, checked for the needed fields."""
    if not path:
        return []
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError('the exceptions file must hold a JSON list')
    for e in data:
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e.get(k).strip() for k in
                                              ('id', 'package', 'expires', 'reason')):
            raise ValueError(f'each exception needs id, package, expires and reason: {e!r}')
        unknown = set(e) - EXCEPTION_KEYS
        if unknown:
            raise ValueError(f'unknown field(s) {sorted(unknown)} in exception {e["id"]}')
        if any(k in e and not isinstance(e[k], str) for k in ('target', 'arch')):
            raise ValueError(f'target and arch must be strings in exception {e["id"]}')
        datetime.date.fromisoformat(e['expires'])
    return data


def exception_for(finding, arch, exceptions):
    """The exception that covers this finding exactly, or None."""
    for e in exceptions:
        if (e['id'] == finding['id'] and e['package'] == finding['pkg']
                and e.get('target', finding['target']) == finding['target']
                and e.get('arch', arch) == arch):
            return e
    return None


def gate(path, exceptions_path=None, today=None):
    """Exit status of the release gate for one counts file; prints why."""
    today = today or datetime.date.today()
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        exceptions = load_exceptions(exceptions_path)
    except (OSError, ValueError) as err:
        print(f'gate: cannot read its input: {err}', file=sys.stderr)
        return 1
    if not isinstance(data, dict):
        print('gate: the counts file is not a JSON object', file=sys.stderr)
        return 1
    arch = data.get('arch', '?')
    problems = []
    if data.get('schema') != SCHEMA:
        problems.append(f"the counts file is not of schema {SCHEMA} (got {data.get('schema')!r})")
    errors = data.get('errors')
    if not isinstance(errors, list):
        problems.append('the counts file has no errors list')
        errors = []
    problems += [f'the scan had a problem: {e}' for e in errors]
    gated = data.get('gated')
    if (not isinstance(data.get('counts'), dict) or 'app' not in data['counts'] or not isinstance(gated, list)
            or not all(isinstance(f, dict) and {'id', 'pkg', 'target', 'package'} <= set(f) for f in gated)):
        problems.append('there is no complete scan result to check')
        gated = []
    if data.get('complete') is not True:
        problems.append('the scan is not marked complete')
    for f in gated:
        match = exception_for(f, arch, exceptions)
        what = f"{f['severity'].lower()} {f['id']} in {f['package']} {f['installed']} (fixed in {f['fixed']})"
        if match and datetime.date.fromisoformat(match['expires']) >= today:
            print(f"gate ({arch}): allowed until {match['expires']}: {what}: {match['reason']}")
            continue
        if match:
            problems.append(f"{what}: its exception expired on {match['expires']}")
        else:
            problems.append(f"{what}, {GATE_ORIGIN.get(f.get('origin'), GATE_ORIGIN['app'])}")
    for p in problems:
        annotate('error', f'Release gate ({arch})', p)
        print(f'gate ({arch}): {p}', file=sys.stderr)
    if not problems:
        print(f"gate ({arch}): passed: no fixable critical or high finding that this app adds or brings in")
    return 1 if problems else 0


def release_notes(paths):
    lines = ['### Vulnerability scan', '',
             'Each architecture was scanned with Trivy before release; the full reports and CycloneDX SBOMs are '
             "attached. A fixable critical or high finding that this app adds, or brings in by updating an "
             "upstream package, blocks a release; findings upstream's own image already had are reported here "
             'and fixed upstream.', '']
    for path in paths:
        try:
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        counts = data.get('counts')
        if not counts or data.get('complete') is not True:
            lines.append(f"- **{data.get('arch', '?')}**: scan incomplete, no counts given "
                         f"({'; '.join(data.get('errors') or ['no report'])})")
            continue
        app, upgrade = counts.get('app', {}), counts.get('upgrade')
        inherited = [c for o, c in counts.items() if o not in ('app', 'upgrade')]
        crit = sum(c['CRITICAL'] for c in inherited)
        high = sum(c['HIGH'] for c in inherited)
        brought = (f"brought in by updating upstream packages: {upgrade.get('CRITICAL', 0)} critical, "
                   f"{upgrade.get('HIGH', 0)} high, {upgrade.get('total', 0)} in all; " if upgrade else '')
        lines.append(f"- **{data['arch']}**: added by this app: {app.get('CRITICAL', 0)} critical, "
                     f"{app.get('HIGH', 0)} high, {app.get('total', 0)} in all; {brought}inherited from upstream: "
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
    s.add_argument('--sbom', required=True)
    s.add_argument('--upstream-config', required=True)
    s.add_argument('--upstream-packages')
    s.add_argument('--upstream-report', help="Trivy's report of upstream's own image, for this platform")
    s.add_argument('--upstream-image', help='the upstream image that report names')
    s.add_argument('--kept-back', help="the build's kept-back.tsv, if the image has one")
    s.add_argument('--held', help="the build's held-packages.tsv, if the image has one")
    s.add_argument('--platform', required=True)
    s.add_argument('--arch', required=True)
    s.add_argument('--image', required=True)
    s.add_argument('--upstream-tag', required=True)
    s.add_argument('--errors')
    s.add_argument('--markdown', required=True)
    s.add_argument('--counts', required=True)
    r = sub.add_parser('release-notes')
    r.add_argument('counts', nargs='+')
    g = sub.add_parser('gate')
    g.add_argument('counts')
    g.add_argument('--exceptions')
    g.add_argument('--today', type=datetime.date.fromisoformat)
    args = parser.parse_args(argv)
    if args.cmd == 'gate':
        return gate(args.counts, args.exceptions, args.today)
    return summary(args) if args.cmd == 'summary' else release_notes(args.counts)


if __name__ == '__main__':
    sys.exit(main())
