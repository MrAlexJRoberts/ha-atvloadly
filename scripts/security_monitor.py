#!/usr/bin/env python3
"""The daily security scan of the latest release, and the risk assessments of
inherited vulnerabilities.

  security_monitor.py check-assessments FILE
  security_monitor.py compare --release vX.Y.Z --scans DIR --baseline DIR
                              --assessments FILE --out monitor.json --markdown monitor.md
  security_monitor.py issues --monitor monitor.json --existing issues.json --out plan.json

check-assessments checks .github/inherited-assessments.json: every record
names its advisories and package, where it was found, whether the package is
in what ships and whether the vulnerable code can be reached, who could
exploit it and how badly, the controls around it, upstream's fix and the
references, what is still unknown, a status and the date it was reviewed. A
record may only say not-affected or mitigated with evidence for it, and
"unknown" anywhere needs the uncertainty spelled out.

compare takes today's scans of a release (DIR from scan-image.sh for each
architecture, with UPSTREAM_REF set to the release, and upstream-source/ from
scan-upstream-source.sh) and the reports attached to that release when it was
published (vulnerabilities-<arch>.json, upstream-source-upstream-source.json,
upstream-source-npm-audit-prod.json). The release's own reports are
classified again the same way as today's, so the two compare like for like.
It reports:

  new          findings today that the release's report didn't have
                 (newly disclosed, or newly matched)
  newly fixed  findings that had no fix then and have one now
  rebuild      OS package findings, critical or high, with a fix in Ubuntu's
                 ordinary updates: a release of this app picks it up (its
                 build installs them), whatever the upstream image does
  assess       critical or high inherited findings, production npm
                 advisories of upstream's frontend and govulncheck findings in
                 upstream's Go code, that have no assessment record

A part that didn't complete (a scan problem, a missing release report) is
reported as incomplete, never as a clean result.

issues plans the GitHub issues: one per kind (rebuild, assess, scan), each
with a marker in its body, so a day's run updates the open issue rather than
adding another, and closes it once the condition is gone. existing is
`gh issue list --label security-scan --state open --json number,title,body`.

Only the Python standard library is used.
"""
import argparse
import datetime
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import trivy_report  # noqa: E402

SCHEMA = 1
ARCHES = (('amd64', 'linux/amd64'), ('aarch64', 'linux/arm64'))
ACTION_SEVERITIES = ('CRITICAL', 'HIGH')
NPM_ACTION_SEVERITIES = ('critical', 'high')
GO_ACTION_LEVELS = ('called', 'imported')
MARKER = '<!-- security-monitor:{key} -->'
MARKER_RE = re.compile(r'<!-- security-monitor:([a-z-]+) -->')
LIST_LIMIT = 60

SOURCES = ('image-os', 'image-lang', 'npm-prod', 'go')
YES_NO = ('yes', 'no', 'unknown')
STATUSES = ('investigating', 'affected', 'not-affected', 'mitigated', 'fixed')
REQUIRED = ('ids', 'package', 'source', 'severity', 'present', 'present_evidence', 'reachable',
            'reachable_evidence', 'attacker_access', 'impact', 'compensating_controls', 'upstream_fix',
            'upstream_refs', 'uncertainty', 'status', 'evidence', 'reviewed')


# Assessments --------------------------------------------------------------

def assessment_problems(data):
    """Why the assessments file isn't valid, as a list (empty if it is)."""
    if not isinstance(data, dict) or not isinstance(data.get('assessments'), list):
        return ['the file must be a JSON object with an "assessments" list']
    problems, seen = [], set()
    for n, a in enumerate(data['assessments'], 1):
        where = f'assessment {n}'
        if not isinstance(a, dict):
            problems.append(f'{where} is not an object')
            continue
        missing = [k for k in REQUIRED if k not in a]
        unknown = sorted(set(a) - set(REQUIRED) - {'notes'})
        if missing:
            problems.append(f'{where} lacks {", ".join(missing)}')
        if unknown:
            problems.append(f'{where} has unknown field(s) {", ".join(unknown)}')
        if missing:
            continue
        ids = a['ids']
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i.strip() for i in ids):
            problems.append(f'{where}: ids must be a non-empty list of advisory IDs')
            ids = []
        where = f'assessment {n} ({", ".join(ids[:2]) or "?"} in {a.get("package")})'
        for k in ('package', 'severity', 'present_evidence', 'reachable_evidence', 'attacker_access', 'impact',
                  'upstream_fix', 'uncertainty'):
            if not isinstance(a[k], str):
                problems.append(f'{where}: {k} must be text')
        for k in ('compensating_controls', 'upstream_refs', 'evidence'):
            if not isinstance(a[k], list) or not all(isinstance(x, str) and x.strip() for x in a[k]):
                problems.append(f'{where}: {k} must be a list of text (it can be empty)')
        if not isinstance(a['package'], str) or not a['package'].strip():
            problems.append(f'{where}: package is empty')
        if a['source'] not in SOURCES:
            problems.append(f'{where}: source must be one of {", ".join(SOURCES)}')
        for k in ('present', 'reachable'):
            if a[k] not in YES_NO:
                problems.append(f'{where}: {k} must be yes, no or unknown')
        if a['status'] not in STATUSES:
            problems.append(f'{where}: status must be one of {", ".join(STATUSES)}')
        try:
            datetime.date.fromisoformat(a['reviewed'])
        except (TypeError, ValueError):
            problems.append(f'{where}: reviewed must be a date (YYYY-MM-DD)')
        text = {k: a[k].strip() if isinstance(a[k], str) else '' for k in a}
        for k in ('present', 'reachable'):
            if a[k] in ('yes', 'no') and not text.get(f'{k}_evidence'):
                problems.append(f'{where}: {k} is "{a[k]}" without {k}_evidence')
        if 'unknown' in (a['present'], a['reachable']) and not text['uncertainty']:
            problems.append(f'{where}: something is unknown, so uncertainty must say what')
        evidence = a['evidence'] if isinstance(a['evidence'], list) else []
        if a['status'] == 'not-affected':
            if not (a['present'] == 'no' or a['reachable'] == 'no'):
                problems.append(f'{where}: not-affected needs present or reachable to be "no"')
            if not evidence:
                problems.append(f'{where}: not-affected needs evidence')
        if a['status'] == 'mitigated':
            if not a['compensating_controls'] or not evidence:
                problems.append(f'{where}: mitigated needs compensating controls and evidence that they work')
        if a['status'] == 'fixed' and not evidence:
            problems.append(f'{where}: fixed needs evidence (the release or commit with the fix)')
        for i in ids:
            key = (i, a['package'])
            if key in seen:
                problems.append(f'{where}: {i} in {a["package"]} is assessed twice')
            seen.add(key)
    return problems


def load_assessments(path):
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    problems = assessment_problems(data)
    if problems:
        raise ValueError('; '.join(problems))
    index = {}
    for a in data['assessments']:
        for i in a['ids']:
            index[(i, a['package'])] = a
    return index


def check_assessments(path):
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError) as err:
        print(f'check-assessments: cannot read {path}: {err}', file=sys.stderr)
        return 1
    problems = assessment_problems(data)
    for p in problems:
        print(f'check-assessments: {p}', file=sys.stderr)
    if not problems:
        print(f"check-assessments: {len(data['assessments'])} assessment(s), all complete")
    return 1 if problems else 0


# Reading the scans ----------------------------------------------------------

def load_json(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def key(f):
    return (f['id'], f['pkg'], f['target'])


def image_part(arch, platform, scans, baseline):
    """Today's scan of one architecture against its release report."""
    part = {'arch': arch, 'complete': False, 'errors': [], 'findings': [], 'new': [], 'newly_fixed': []}
    try:
        today = load_json(os.path.join(scans, f'scan-{arch}.json'))
    except (OSError, ValueError) as err:
        part['errors'].append(f"no usable scan summary for {arch}: {err}")
        return part
    part['image'] = today.get('image')
    if today.get('complete') is not True or not isinstance(today.get('findings'), list):
        part['errors'] += [f'{arch}: {e}' for e in (today.get('errors') or ['the scan is not complete'])]
        return part
    found = today['findings']
    part['findings'] = found
    part['classification'] = today.get('classification')
    # The release's report, placed the same way as today's.
    try:
        report = load_json(os.path.join(baseline, f'vulnerabilities-{arch}.json'))
    except (OSError, ValueError) as err:
        part['errors'].append(f"the release's {arch} report is missing, so nothing can be called new: {err}")
        return part
    problems = trivy_report.report_problems(report, today.get('image'), arch)
    if problems:
        part['errors'] += [f"the release's {arch} report: {p}" for p in problems]
        return part
    try:
        layers = trivy_report.upstream_layers(load_json(os.path.join(scans, f'upstream-image-{arch}.json')), platform)
    except (OSError, ValueError):
        layers = []
    try:
        packages = trivy_report.load_upstream_packages(os.path.join(scans, f'upstream-packages-{arch}.tsv'))
    except (OSError, ValueError) as err:
        part['errors'].append(f"{arch}: upstream's package list is unusable: {err}")
        return part
    then = {key(f): f for f in trivy_report.findings(report, set(layers), packages)}
    part['new'] = [f for f in found if key(f) not in then]
    part['newly_fixed'] = [f for f in found if key(f) in then and f['fixed'] and not then[key(f)]['fixed']]
    part['complete'] = True
    return part


def npm_advisories(audit):
    """{(GHSA, package): {severity, title, url, range}} from an npm audit report."""
    out = {}
    for name, v in (audit.get('vulnerabilities') or {}).items():
        for via in v.get('via') or []:
            if isinstance(via, dict) and via.get('url'):
                ghsa = via['url'].rstrip('/').rsplit('/', 1)[-1]
                out[(ghsa, name)] = {'id': ghsa, 'pkg': name, 'severity': str(via.get('severity', '')).lower(),
                                     'title': via.get('title', ''), 'range': via.get('range', '')}
    return out


def source_part(scans, baseline):
    """Today's scan of upstream's source against the release's."""
    part = {'complete': False, 'errors': [], 'npm': [], 'go': [], 'new': []}
    folder = os.path.join(scans, 'upstream-source')
    try:
        counts = load_json(os.path.join(folder, 'upstream-source.json'))
        audit = load_json(os.path.join(folder, 'npm-audit-prod.json'))
    except (OSError, ValueError) as err:
        part['errors'].append(f"no usable upstream source scan: {err}")
        return part
    if counts.get('complete') is not True:
        part['errors'] += [f'upstream source: {e}' for e in (counts.get('errors') or ['the scan is not complete'])]
        return part
    part['tag'], part['commit'] = counts.get('tag'), counts.get('commit')
    npm = npm_advisories(audit)
    part['npm'] = sorted(npm.values(), key=lambda a: (a['severity'] != 'critical', a['severity'] != 'high', a['pkg'],
                                                     a['id']))
    part['go'] = [{'id': g['id'], 'pkg': g['module'], 'level': g['level'], 'fixed': g.get('fixed', ''),
                   'title': g.get('summary', '')} for g in counts.get('go') or []]
    try:
        then_npm = npm_advisories(load_json(os.path.join(baseline, 'upstream-source-npm-audit-prod.json')))
        then_go = {(g['id'], g['module']) for g in
                   load_json(os.path.join(baseline, 'upstream-source-upstream-source.json')).get('go') or []}
    except (OSError, ValueError) as err:
        part['errors'].append(f"the release's upstream source reports are missing, so nothing can be called new: {err}")
        return part
    part['new'] = ([a for k, a in npm.items() if k not in then_npm]
                   + [g for g in part['go'] if (g['id'], g['pkg']) not in then_go])
    part['complete'] = True
    return part


# Comparing ------------------------------------------------------------------

def compare(release, scans, baseline, assessments_path):
    out = {'schema': SCHEMA, 'release': release, 'errors': [], 'images': {}, 'complete': False}
    try:
        assessed = load_assessments(assessments_path)
    except (OSError, ValueError) as err:
        assessed = {}
        out['errors'].append(f'the assessments file is unusable: {err}')
    for arch, platform in ARCHES:
        out['images'][arch] = image_part(arch, platform, scans, baseline)
    out['source'] = source_part(scans, baseline)
    for part in [*out['images'].values(), out['source']]:
        out['errors'] += part['errors']

    rebuild, assess, tracked = {}, {}, {}
    for arch, part in out['images'].items():
        for f in part['findings']:
            if f['severity'] not in ACTION_SEVERITIES:
                continue
            if f['class'] == 'os' and f['fix_source'] == 'ubuntu':
                rebuild.setdefault(key(f), {**f, 'arches': []})['arches'].append(arch)
            elif f['origin'] != 'app':
                item = {'id': f['id'], 'pkg': f['pkg'], 'source': f"image-{f['class']}", 'severity': f['severity'],
                        'detail': f"{f['installed']} in {arch}" + (f", fixed in {f['fixed']}" if f['fixed'] else '')}
                (tracked if (f['id'], f['pkg']) in assessed else assess).setdefault((f['id'], f['pkg']), item)
    for a in out['source'].get('npm', []):
        if a['severity'] in NPM_ACTION_SEVERITIES:
            item = {'id': a['id'], 'pkg': a['pkg'], 'source': 'npm-prod', 'severity': a['severity'].upper(),
                    'detail': a['title']}
            (tracked if (a['id'], a['pkg']) in assessed else assess).setdefault((a['id'], a['pkg']), item)
    for g in out['source'].get('go', []):
        if g['level'] in GO_ACTION_LEVELS:
            item = {'id': g['id'], 'pkg': g['pkg'], 'source': 'go', 'severity': g['level'],
                    'detail': g['title'] + (f" (fixed in {g['fixed']})" if g['fixed'] else '')}
            (tracked if (g['id'], g['pkg']) in assessed else assess).setdefault((g['id'], g['pkg']), item)
    out['rebuild'] = sorted(rebuild.values(), key=lambda f: (trivy_report.SEVERITIES.index(f['severity']), f['id']))
    out['assess'] = sorted(assess.values(), key=lambda a: (a['source'], a['pkg'], a['id']))
    out['tracked'] = [{**item, 'status': assessed[k]['status'], 'reviewed': assessed[k]['reviewed']}
                      for k, item in sorted(tracked.items())]
    out['complete'] = not out['errors']
    return out


def finding_rows(rows):
    lines = ['| Severity | Vulnerability | Package | Installed | Fixed in |', '|---|---|---|---|---|']
    for f in rows[:LIST_LIMIT]:
        where = f" ({', '.join(f['arches'])})" if f.get('arches') else ''
        lines.append(f"| {f['severity'].title()} | {f['id']} | {f['package']}{where} | {f['installed']} | "
                     f"{f['fixed'] or '—'} |")
    if len(rows) > LIST_LIMIT:
        lines.append(f'\n…and {len(rows) - LIST_LIMIT} more in the workflow artifact.')
    return '\n'.join(lines)


def item_rows(rows):
    lines = ['| Source | Advisory | Package | Severity or level | Detail |', '|---|---|---|---|---|']
    for a in rows[:LIST_LIMIT]:
        lines.append(f"| {a['source']} | {a['id']} | {a['pkg']} | {a['severity']} | {a['detail'][:120]} |")
    if len(rows) > LIST_LIMIT:
        lines.append(f'\n…and {len(rows) - LIST_LIMIT} more in the workflow artifact.')
    return '\n'.join(lines)


def markdown(m):
    md = [f"### Daily security scan of {m['release']}", '']
    for e in m['errors']:
        md.append(f'> **Incomplete:** {e}')
    if m['errors']:
        md += ['', 'Parts of the scan did not complete, so missing findings below are not a clean result.', '']
    for arch, part in m['images'].items():
        if part['complete'] or part['findings']:
            counts = trivy_report.count(part['findings'])
            total = sum(c['total'] for c in counts.values())
            md.append(f"- {arch}: `{part.get('image')}`, {total} finding(s), {len(part['new'])} new since the "
                      f"release, {len(part['newly_fixed'])} with a fix that wasn't there at release.")
    src = m['source']
    if src.get('tag'):
        md.append(f"- upstream source {src['tag']}: {len(src['npm'])} production npm advisories, "
                  f"{len(src['go'])} govulncheck finding(s), {len(src['new'])} new since the release.")
    md.append('')
    if m['rebuild']:
        md += [f"#### Fixed in Ubuntu's updates ({len(m['rebuild'])}): a new release of this app picks them up", '',
               finding_rows(m['rebuild']), '']
    if m['assess']:
        md += [f"#### Inherited, with no assessment ({len(m['assess'])})", '', item_rows(m['assess']), '']
    if m['tracked']:
        groups = {}
        for t in m['tracked']:
            groups.setdefault((t['pkg'], t['source'], t['status'], t['reviewed']), []).append(t['id'])
        md += [f"#### Inherited and assessed ({len(m['tracked'])} advisories)", '',
               '| Package | Source | Advisories | Status | Reviewed |', '|---|---|---|---|---|']
        md += [f"| {pkg} | {source} | {', '.join(ids) if len(ids) <= 3 else f'{len(ids)} advisories'} | {status} | "
               f'{reviewed} |' for (pkg, source, status, reviewed), ids in sorted(groups.items())]
        md.append('')
    new = [f for p in m['images'].values() for f in p['new']]
    if new:
        md += [f'<details><summary>New in the image since the release ({len(new)})</summary>', '',
               finding_rows(sorted(new, key=lambda f: trivy_report.SEVERITIES.index(f['severity']))), '',
               '</details>', '']
    if m['complete'] and not (m['rebuild'] or m['assess']):
        md.append('Nothing to act on.')
    return '\n'.join(md) + '\n'


# Issues ---------------------------------------------------------------------

def wanted_issues(m):
    """{key: (title, body)} for the conditions that hold today."""
    release = m['release']
    issues = {}
    if m['rebuild']:
        issues['rebuild'] = (
            f'Security fixes for {release} available by releasing the app again',
            '\n'.join([
                f"Ubuntu has published fixes for critical or high findings in the {release} images. This app's "
                'build installs Ubuntu\'s updates, so a new release picks them up, without waiting for upstream:',
                '', finding_rows(m['rebuild']), '',
                '```', 'python3 scripts/repo_tool.py bump-version patch', '```', '',
                'Then add a changelog entry, open a pull request and merge it once CI passes. Publish builds, tests '
                'and scans the new images before releasing them.']))
    if m['assess']:
        issues['assess'] = (
            f'Inherited vulnerabilities to assess ({release})',
            '\n'.join([
                f'These critical or high findings in {release}, or in the upstream source it was built from, have '
                'no record in `.github/inherited-assessments.json`. Each needs one: whether the package ships, '
                'whether the vulnerable code can be reached, what an attacker needs, the controls around it, '
                "upstream's fix and what's still unknown. See SECURITY.md.",
                '', item_rows(m['assess'])]))
    if m['errors']:
        issues['scan'] = (
            f'Daily security scan of {release} is incomplete',
            '\n'.join([
                'Part of the daily scan did not complete, so its results are not a clean bill of health:', '',
                *[f'- {e}' for e in m['errors']], '',
                'This closes by itself once a daily scan completes.']))
    return issues


def plan_issues(m, existing):
    """The issue operations for today, as a list of dicts."""
    wanted = wanted_issues(m)
    open_by_key = {}
    for issue in existing:
        found = MARKER_RE.search(issue.get('body') or '')
        if found and found.group(1) not in open_by_key:
            open_by_key[found.group(1)] = issue
        elif found:
            # A duplicate (for example from a run that overlapped): close it.
            open_by_key.setdefault('_duplicates', []).append(issue)
    ops = []
    for k, (title, body) in wanted.items():
        body = f'{MARKER.format(key=k)}\n{body}\n'
        issue = open_by_key.get(k)
        if issue is None:
            ops.append({'op': 'create', 'key': k, 'title': title, 'body': body})
        elif issue.get('title') != title or (issue.get('body') or '').strip() != body.strip():
            ops.append({'op': 'update', 'key': k, 'number': issue['number'], 'title': title, 'body': body})
    for k, issue in open_by_key.items():
        if k == '_duplicates':
            ops += [{'op': 'close', 'key': 'duplicate', 'number': i['number'],
                     'comment': 'A duplicate of another open issue from the daily security scan.'} for i in issue]
        elif k not in wanted:
            ops.append({'op': 'close', 'key': k, 'number': issue['number'],
                        'comment': f"The daily security scan of {m['release']} no longer finds this."})
    return ops


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    a = sub.add_parser('check-assessments')
    a.add_argument('file')
    c = sub.add_parser('compare')
    c.add_argument('--release', required=True)
    c.add_argument('--scans', required=True)
    c.add_argument('--baseline', required=True)
    c.add_argument('--assessments', required=True)
    c.add_argument('--out', required=True)
    c.add_argument('--markdown', required=True)
    i = sub.add_parser('issues')
    i.add_argument('--monitor', required=True)
    i.add_argument('--existing', required=True)
    i.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    if args.cmd == 'check-assessments':
        return check_assessments(args.file)
    if args.cmd == 'compare':
        m = compare(args.release, args.scans, args.baseline, args.assessments)
        with open(args.out, 'w', encoding='utf-8') as f:
            json.dump(m, f, indent=2)
        with open(args.markdown, 'w', encoding='utf-8') as f:
            f.write(markdown(m))
        for e in m['errors']:
            trivy_report.annotate('error', 'Daily security scan', e)
        return 0
    with open(args.monitor, encoding='utf-8') as f:
        m = json.load(f)
    with open(args.existing, encoding='utf-8') as f:
        existing = json.load(f)
    if not isinstance(existing, list):
        print('issues: the existing issues must be a JSON list', file=sys.stderr)
        return 1
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(plan_issues(m, existing), f, indent=2)
    return 0


if __name__ == '__main__':
    sys.exit(main())
