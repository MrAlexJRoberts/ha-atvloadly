#!/usr/bin/env python3
"""The daily security scan of the latest release, and the risk assessments of
inherited vulnerabilities.

  security_monitor.py check-assessments FILE [--root DIR]
  security_monitor.py fingerprint PATH...
  security_monitor.py check-bundle --assessments FILE --binary PATH --out bundle.json
  security_monitor.py compare --release vX.Y.Z --released-tree DIR --scans DIR --baseline DIR
                              --assessments FILE --out monitor.json --markdown monitor.md
  security_monitor.py issues --monitor monitor.json --existing issues.json --out plan.json

check-assessments checks .github/inherited-assessments.json: every record
names its advisories and package, where it was found, whether the package is
in what ships and whether the vulnerable code can be reached, who could
exploit it and how badly, the controls around it, upstream's fix and the
references, what is still unknown, a status and the date it was reviewed. A
record may only say not-affected or mitigated with evidence for it, and
"unknown" anywhere needs the uncertainty spelled out. Each record is scoped:
the package versions it covers, the upstream tag and image digest, the
wrapper files whose controls it relies on (wrapper_controls, each with a
fingerprint; fingerprint prints them. It ignores blank and comment lines,
config.yaml's version and descriptive keys and the Dockerfile's upstream
pin, so a version-only release changes none of them. A record that relies on
any of ACCESS_CONTROLS lists them all),
and a date by which it must be reviewed again. Its release field only says
whose reports it was made from, and isn't compared, so a release that
changes nothing it depends on doesn't reopen it. A frontend package said not
to be in the bundle needs a bundle_check, strings that must be absent from
(or present in) what ships. With --root, check-assessments also checks the
fingerprints against that checkout.

check-bundle searches the shipped atvloadly binary, which embeds the web
frontend, for each record's bundle_check strings. It first checks that the
binary carries the frontend at all (BUNDLE_SENTINELS), since an absence means
nothing otherwise.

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
  wrapper      every outstanding critical or high finding in packages this
                 app adds, or that its update of one of upstream's brought
                 in, with a fix or without, new or not
  assess       critical or high inherited findings, production npm
                 advisories of upstream's frontend and govulncheck findings in
                 upstream's Go code, that have no assessment record, or whose
                 record no longer applies: another version, upstream tag or
                 upstream image, a changed wrapper control, a review that is
                 due, a worse severity than assessed, marked fixed but still
                 detected, or a bundle check that now fails. released-tree is
                 the release's own files, where the upstream pin and the
                 wrapper controls are read
  tag moved    a version tag that no longer points at the digest the release
                 published (the release's own report is the record of it)

The images scanned are always the digests the release published, read from
its reports, never whatever the tag points at today. A part that didn't
complete (a scan problem, a missing release report) is reported as
incomplete, never as a clean result.

issues plans the GitHub issues: one per kind (rebuild, wrapper, assess, tag, scan),
each with a marker in its body, so a day's run updates the open issue rather
than adding another. Each issue also records its items and the parts of the
scan that found them. When a part didn't complete today, the items it found
before are kept, and so are the architectures and parts an item found today
had before, so a run of failures loses none of them. The same record carries
findings over from one release to the next, with the release each was first
tracked in, and keeps one whose severity was lowered until it's gone. An
issue is only closed when every part it depends on completed and none of its
items is left. An update that adds items also comments, since editing an
issue notifies nobody. existing is
`gh issue list --label security-scan --state open --json number,title,body`.

Only the Python standard library is used.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import repo_tool  # noqa: E402
import trivy_report  # noqa: E402

SCHEMA = 1
ARCHES = (('amd64', 'linux/amd64'), ('aarch64', 'linux/arm64'))
ACTION_SEVERITIES = ('CRITICAL', 'HIGH')
LOWER_SEVERITIES = tuple(s for s in trivy_report.SEVERITIES if s not in ACTION_SEVERITIES)
NPM_ACTION_SEVERITIES = ('critical', 'high')
GO_ACTION_LEVELS = ('called', 'imported')
MARKER = '<!-- security-monitor:{key} -->'
MARKER_RE = re.compile(r'<!-- security-monitor:([a-z-]+) -->')
ITEMS = '<!-- security-monitor-items:{json} -->'
ITEMS_RE = re.compile(r'<!-- security-monitor-items:(.*?) -->', re.S)
LIST_LIMIT = 60
DIGEST_RE = re.compile(r'@(sha256:[0-9a-f]{64})$')
# The frontend is in the binary only if these are; see check-bundle.
BUNDLE_SENTINELS = ('AxiosError', 'baseURL:"./"')
# Which parts of the scan each issue depends on, besides the images.
DEPENDS = {'rebuild': (), 'wrapper': (), 'assess': ('source', 'assessments', 'bundle'), 'tag': ('tags',)}
# Findings in packages this app adds, or brings in by updating upstream's:
# the release gate's origins.
OURS = ('app', 'upgrade', 'unknown')
DIGEST_ONLY_RE = re.compile(r'sha256:[0-9a-f]{64}')
# What keeps atvloadly reachable only through Ingress, by administrators, and
# through the token-protected MCP listener. They only hold together, so an
# assessment that relies on any of them has to list them all.
ACCESS_CONTROLS = (
    'atvloadly/config.yaml',                  # ingress, panel_admin, host_network, no ports
    'atvloadly/Dockerfile',                   # what starts, and the entrypoint check at build
    'atvloadly/run-haos.sh',                  # where the proxy listens; the environment atvloadly starts with
    'atvloadly/ingress-nginx.conf.template',  # admits only the Supervisor
    'atvloadly/mcp-nginx.conf.template',      # passes only /mcp
    'atvloadly/render-runtime-config.py',     # private socket; MCP only with a token
    'atvloadly/check-upstream-entrypoint.sh',  # upstream's entrypoint can't override that
    'atvloadly/check-backend.py',             # checked again on the running server
)
# config.yaml keys that change with every release or only describe the app.
# Any other key counts, one added later included.
CONFIG_METADATA = ('version', 'name', 'description', 'url', 'image', 'panel_title', 'panel_icon')
CONFIG_KEY_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*:')
HEX64_RE = re.compile(r'[0-9a-f]{64}')
RANKS = {'critical': 4, 'high': 3, 'medium': 2, 'moderate': 2, 'low': 1,
         'called': 3, 'imported': 2, 'required': 1}

SOURCES = ('image-os', 'image-lang', 'npm-prod', 'go')
YES_NO = ('yes', 'no', 'unknown')
STATUSES = ('investigating', 'affected', 'not-affected', 'mitigated', 'fixed')
REQUIRED = ('ids', 'package', 'source', 'severity', 'versions', 'upstream', 'upstream_digest', 'release',
            'wrapper_controls', 'present',
            'present_evidence', 'reachable', 'reachable_evidence', 'attacker_access', 'impact',
            'compensating_controls', 'upstream_fix', 'upstream_refs', 'uncertainty', 'status', 'evidence',
            'reviewed', 'review_by')
OPTIONAL = ('notes', 'bundle_check')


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
        unknown = sorted(set(a) - set(REQUIRED) - set(OPTIONAL))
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
        dates = {}
        for k in ('reviewed', 'review_by'):
            try:
                dates[k] = datetime.date.fromisoformat(a[k])
            except (TypeError, ValueError):
                problems.append(f'{where}: {k} must be a date (YYYY-MM-DD)')
        if len(dates) == 2 and dates['review_by'] < dates['reviewed']:
            problems.append(f'{where}: review_by is before reviewed')
        versions = a['versions']
        if not isinstance(versions, list) or not versions or not all(isinstance(v, str) and v.strip() for v in versions):
            problems.append(f'{where}: versions must list the version(s) of the package that were assessed')
        if not isinstance(a['upstream'], str) or not re.fullmatch(r'v\d+\.\d+\.\d+\S*', a['upstream']):
            problems.append(f'{where}: upstream must be the upstream tag that was assessed, such as v0.9.3')
        if not isinstance(a['upstream_digest'], str) or not DIGEST_ONLY_RE.fullmatch(a['upstream_digest']):
            problems.append(f'{where}: upstream_digest must be the digest of the upstream image that was assessed')
        controls = a['wrapper_controls']
        if not isinstance(controls, list) or not all(
                isinstance(c, dict) and set(c) == {'path', 'sha256'} and isinstance(c['path'], str)
                and c['path'] and not c['path'].startswith('/') and '..' not in c['path'].split('/')
                and isinstance(c['sha256'], str) and HEX64_RE.fullmatch(c['sha256']) for c in controls):
            problems.append(f'{where}: wrapper_controls must list {{"path", "sha256"}} for each of this app\'s files '
                            'the assessment relies on (an empty list if none); see security_monitor.py fingerprint')
        else:
            listed = {c['path'] for c in controls}
            absent = [c for c in ACCESS_CONTROLS if c not in listed]
            if listed & set(ACCESS_CONTROLS) and absent:
                problems.append(f'{where}: wrapper_controls has some of the files that restrict who reaches atvloadly '
                                f'but not {", ".join(absent)}; they only hold together, so list them all')
        if not isinstance(a['release'], str) or not re.fullmatch(r'\d+\.\d+\.\d+', a['release']):
            problems.append(f"{where}: release must be the app release whose reports were assessed, such as 0.7.0")
        check = a.get('bundle_check')
        if check is not None:
            if (not isinstance(check, dict) or not check or set(check) - {'absent', 'present'}
                    or not all(isinstance(v, list) and v and all(isinstance(x, str) and len(x) >= 8 for x in v)
                               for v in check.values())):
                problems.append(f'{where}: bundle_check must have "absent" and/or "present" lists of strings '
                                'of 8 characters or more')
        if (a['source'] == 'npm-prod' and a['status'] == 'not-affected' and a['present'] == 'no'
                and not (isinstance(check, dict) and check.get('absent'))):
            problems.append(f'{where}: a frontend package said not to ship needs bundle_check.absent, so the '
                            'shipped bundle can be checked')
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


def check_assessments(path, root=None):
    """The records' completeness and, with root, that the wrapper files each
    one relies on still match their fingerprints there."""
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError) as err:
        print(f'check-assessments: cannot read {path}: {err}', file=sys.stderr)
        return 1
    problems = assessment_problems(data)
    if not problems and root:
        problems = [f"assessment {n + 1} ({data['assessments'][n]['package']}) relies on {p}, which {why}: check "
                    "it still holds, then update its sha256 (security_monitor.py fingerprint)"
                    for n, p, why in control_problems(data['assessments'], root)]
    for p in problems:
        print(f'check-assessments: {p}', file=sys.stderr)
    if not problems:
        print(f"check-assessments: {len(data['assessments'])} assessment(s), all complete")
    return 1 if problems else 0


def control_fingerprint(path, text):
    """sha256 of a wrapper file without what can't change a control: blank and
    comment lines, config.yaml's version and descriptive keys, and the
    Dockerfile's upstream pin, which upstream_digest covers by itself. So a
    version-only release leaves every fingerprint as it was."""
    lines = [line.rstrip() for line in text.splitlines()]
    kept = [line for line in lines if line.strip() and not line.strip().startswith('#')]
    name = os.path.basename(path)
    if name == 'config.yaml':
        counted, skipping = [], False
        for line in kept:
            if not line[0].isspace() and not line.startswith('-'):  # a top-level key starts
                key_name = CONFIG_KEY_RE.match(line)
                skipping = bool(key_name) and key_name.group(1) in CONFIG_METADATA
            if not skipping:
                counted.append(line)
        kept = counted
    elif name == 'Dockerfile':
        kept = [line for line in kept if not repo_tool.FROM_RE.fullmatch(line)]
    return hashlib.sha256('\n'.join(kept).encode()).hexdigest()


def file_fingerprint(root, path):
    try:
        with open(os.path.join(root, path), encoding='utf-8') as f:
            return control_fingerprint(path, f.read())
    except (OSError, UnicodeDecodeError):
        return None


def released_scope(tree):
    """What the release pinned and shipped, read from its own files: the
    upstream tag and digest, and a way to fingerprint its wrapper files."""
    tag, digest = repo_tool.current_upstream(root=pathlib.Path(tree))
    return {'upstream': tag, 'upstream_digest': digest, 'tree': tree}


def control_problems(records, root):
    """Wrapper controls whose files under root don't match the fingerprint
    recorded, as [(record index, path, why)]."""
    out = []
    for n, a in enumerate(records):
        for c in a.get('wrapper_controls') or []:
            now = file_fingerprint(root, c['path'])
            if now is None:
                out.append((n, c['path'], 'is missing'))
            elif now != c['sha256']:
                out.append((n, c['path'], 'has changed'))
    return out


def rank(level):
    return RANKS.get(str(level).lower(), 0)


def reopen_reason(a, item, ctx):
    """Why an assessment no longer covers this finding, or None if it does."""
    # a['release'] is only where the evidence came from: a release that
    # changes nothing an assessment depends on doesn't reopen it.
    if ctx.get('upstream') and a['upstream'] != ctx['upstream']:
        return f"assessed for upstream {a['upstream']}, the release has {ctx['upstream']}"
    if ctx.get('upstream_digest') and a['upstream_digest'] != ctx['upstream_digest']:
        return (f"assessed for upstream image {a['upstream_digest'][:19]}…, the release pins "
                f"{ctx['upstream_digest'][:19]}…")
    versions = item.get('versions') or []
    if not versions:
        return 'the installed version is not known, so the assessment cannot be matched to it'
    other = [v for v in versions if v not in a['versions']]
    if other:
        return f"assessed for {', '.join(a['versions'])}, now {', '.join(versions)}"
    if a['status'] == 'fixed':
        return 'marked fixed, but still detected'
    if rank(item['severity']) > rank(a['severity']):
        return f"now {item['severity']}, assessed as {a['severity']}"
    if ctx['today'] > datetime.date.fromisoformat(a['review_by']):
        return f"review was due by {a['review_by']}"
    for c in a.get('wrapper_controls') or []:
        now = file_fingerprint(ctx['tree'], c['path']) if ctx.get('tree') else None
        if now != c['sha256']:
            return (f"relies on {c['path']}, which " + ("the release doesn't have" if now is None else
                                                        'in the release differs from the one assessed'))
    result = (ctx.get('bundle') or {}).get(tuple(a['ids']) + (a['package'],))
    if a.get('bundle_check') and result is not None and not result['ok']:
        return 'the shipped bundle no longer matches: ' + '; '.join(result['problems'])
    return None


def check_bundle(assessments_path, binary_path):
    """Each bundle_check against the shipped binary."""
    out = {'binary': binary_path, 'errors': [], 'results': [], 'complete': False}
    try:
        with open(assessments_path, encoding='utf-8') as f:
            records = json.load(f)['assessments']
        with open(binary_path, 'rb') as f:
            data = f.read()
    except (OSError, ValueError, KeyError, TypeError) as err:
        out['errors'].append(f'cannot read the inputs: {err}')
        return out
    out['sha256'] = hashlib.sha256(data).hexdigest()
    missing = [s for s in BUNDLE_SENTINELS if s.encode() not in data]
    if missing:
        out['errors'].append(f"the binary doesn't carry the web frontend ({', '.join(missing)} not found), so an "
                             'absence in it means nothing')
        return out
    for a in records:
        check = a.get('bundle_check')
        if not check:
            continue
        problems = [f'{s!r} is in the bundle' for s in check.get('absent', []) if s.encode() in data]
        problems += [f'{s!r} is not in the bundle' for s in check.get('present', []) if s.encode() not in data]
        out['results'].append({'ids': a['ids'], 'package': a['package'], 'ok': not problems, 'problems': problems})
    out['complete'] = True
    return out


# Reading the scans ----------------------------------------------------------

def load_json(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def key(f):
    return (f['id'], f['pkg'], f['target'])


def image_part(arch, platform, scans, baseline):
    """Today's scan of one architecture against its release report."""
    part = {'arch': arch, 'complete': False, 'errors': [], 'findings': [], 'new': [], 'newly_fixed': [],
            'release_digest': ''}
    # The release's report is the record of the digest it published.
    try:
        report = load_json(os.path.join(baseline, f'vulnerabilities-{arch}.json'))
    except (OSError, ValueError) as err:
        report = None
        part['errors'].append(f"the release's {arch} report is missing, so neither its digest nor what is new "
                              f'is known: {err}')
    if report is not None:
        found = DIGEST_RE.search(str(report.get('ArtifactName', '')))
        if found:
            part['release_digest'] = found.group(1)
        else:
            part['errors'].append(f"the release's {arch} report doesn't name an image digest")
    try:
        today = load_json(os.path.join(scans, f'scan-{arch}.json'))
    except (OSError, ValueError) as err:
        part['errors'].append(f"no usable scan summary for {arch}: {err}")
        return part
    part['image'] = today.get('image')
    if today.get('complete') is not True or not isinstance(today.get('findings'), list):
        part['errors'] += [f'{arch}: {e}' for e in (today.get('errors') or ['the scan is not complete'])]
        return part
    scanned = DIGEST_RE.search(str(today.get('image') or ''))
    if part['release_digest'] and (not scanned or scanned.group(1) != part['release_digest']):
        part['errors'].append(f"{arch}: today's scan is of {today.get('image')}, not {part['release_digest']}, "
                              'the digest the release published')
        return part
    found = today['findings']
    part['findings'] = found
    part['classification'] = today.get('classification')
    if report is None or part['errors']:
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
    part = {'complete': False, 'errors': [], 'npm': [], 'go': [], 'new': [], 'npm_versions': {}}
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
    part['npm_versions'] = {e['name']: list(e.get('versions') or []) for e in counts.get('npm_prod_packages') or []
                            if isinstance(e, dict) and e.get('name')}
    npm = npm_advisories(audit)
    part['npm'] = sorted(npm.values(), key=lambda a: (a['severity'] != 'critical', a['severity'] != 'high', a['pkg'],
                                                     a['id']))
    part['go'] = [{'id': g['id'], 'pkg': g['module'], 'version': g.get('version', ''), 'level': g['level'],
                   'fixed': g.get('fixed', ''), 'title': g.get('summary', '')} for g in counts.get('go') or []]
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


def bundle_part(scans, assessments):
    """{(ids..., package): {ok, problems}} from each architecture's bundle check."""
    part = {'complete': False, 'errors': [], 'results': {}}
    if not any(a.get('bundle_check') for a in assessments.values()):
        part['complete'] = True
        return part
    for arch, _ in ARCHES:
        try:
            data = load_json(os.path.join(scans, f'bundle-{arch}.json'))
        except (OSError, ValueError) as err:
            part['errors'].append(f'the {arch} bundle check did not run: {err}')
            continue
        if data.get('complete') is not True:
            part['errors'] += [f'{arch} bundle check: {e}' for e in data.get('errors') or ['not complete']]
            continue
        for r in data.get('results') or []:
            k = tuple(r['ids']) + (r['package'],)
            got = part['results'].setdefault(k, {'ok': True, 'problems': []})
            got['ok'] = got['ok'] and r['ok']
            got['problems'] += [f'{arch}: {p}' for p in r['problems']]
    part['complete'] = not part['errors']
    return part


def tags_part(scans, images):
    """Whether each version tag still points at the digest its release published."""
    part = {'complete': False, 'errors': [], 'moved': []}
    try:
        tags = load_json(os.path.join(scans, 'tags.json'))
    except (OSError, ValueError) as err:
        part['errors'].append(f'the version tags were not checked: {err}')
        return part
    for arch, _ in ARCHES:
        info = tags.get(arch) if isinstance(tags, dict) else None
        released = images[arch].get('release_digest')
        if not isinstance(info, dict) or info.get('error') or not info.get('digest'):
            why = info.get('error') if isinstance(info, dict) and info.get('error') else 'no digest recorded'
            part['errors'].append(f'the {arch} version tag could not be read: {why}')
        elif not released:
            part['errors'].append(f"the {arch} version tag can't be compared: the release's digest isn't known")
        elif info['digest'] != released:
            part['moved'].append({'id': info.get('tag', arch), 'pkg': arch, 'arch': arch, 'tag': info.get('tag', ''),
                                  'now': info['digest'], 'released': released, 'parts': ['tags']})
    part['complete'] = not part['errors']
    return part


# Comparing ------------------------------------------------------------------

def is_ours(f):
    """In a package this app adds, or brought in by its update of one of
    upstream's (or of unknown origin, which the release gate counts as ours)."""
    return f['origin'] in OURS


def is_rebuild(f):
    """Fixed in Ubuntu's ordinary updates, so the next build picks the fix up."""
    return f['class'] == 'os' and f['fix_source'] == 'ubuntu'


# The issues made from the image scans alone, and which findings each covers.
# A finding can be in both: ours to track until it's gone, and fixable now.
IMAGE_KINDS = {'rebuild': is_rebuild, 'wrapper': is_ours}


def severity_order(item):
    return (trivy_report.SEVERITIES.index(item['severity']), item['id'], item['package'])


def image_items(images, wanted, severities):
    """The findings an issue covers, once each, with the architectures that have them."""
    items = {}
    for arch, part in images.items():
        new = {key(f) for f in part['new']}
        for f in part['findings']:
            if f['severity'] in severities and wanted(f):
                item = items.setdefault(key(f), {k: f[k] for k in ('id', 'pkg', 'package', 'severity', 'installed',
                                                                   'fixed', 'origin', 'fix_source')}
                                        | {'new': False, 'arches': [], 'parts': []})
                item['new'] = item['new'] or key(f) in new
                item['arches'].append(arch)
                item['parts'].append(arch)
    return sorted(items.values(), key=severity_order)


def compare(release, scans, baseline, assessments_path, released_tree=None, today=None):
    today = today or datetime.date.today()
    out = {'schema': SCHEMA, 'release': release, 'date': today.isoformat(), 'errors': [], 'images': {},
           'complete': False}
    try:
        assessed = load_assessments(assessments_path)
        assessments_ok = True
    except (OSError, ValueError) as err:
        assessed, assessments_ok = {}, False
        out['errors'].append(f'the assessments file is unusable: {err}')
    scope = {}
    try:
        if not released_tree:
            raise ValueError('none given')
        scope = released_scope(released_tree)
        out['upstream'], out['upstream_digest'] = scope['upstream'], scope['upstream_digest']
    except (OSError, ValueError, repo_tool.ToolError) as err:
        assessments_ok = False
        out['errors'].append("the release's own files can't be read, so the assessments can't be checked against "
                             f'the upstream image it pins and the controls it ships: {err}')
    for arch, platform in ARCHES:
        out['images'][arch] = image_part(arch, platform, scans, baseline)
    out['source'] = source_part(scans, baseline)
    out['bundle'] = bundle_part(scans, assessed)
    out['tags'] = tags_part(scans, out['images'])
    for part in [*out['images'].values(), out['source'], out['bundle'], out['tags']]:
        out['errors'] += part['errors']
    out['parts_complete'] = {**{arch: p['complete'] for arch, p in out['images'].items()},
                             'source': out['source']['complete'], 'assessments': assessments_ok,
                             'bundle': out['bundle']['complete'], 'tags': out['tags']['complete']}
    ctx = {**scope, 'today': today, 'bundle': out['bundle']['results']}
    # Keyed by advisories and package for the lookup above; a list in the report.
    out['bundle'] = {**out['bundle'], 'results': [{'ids': list(k[:-1]), 'package': k[-1], **r}
                                                  for k, r in out['bundle']['results'].items()]}

    inherited = {}
    for arch, part in out['images'].items():
        for f in part['findings']:
            if f['severity'] not in ACTION_SEVERITIES or is_rebuild(f) or is_ours(f):
                continue
            item = inherited.setdefault((f['id'], f['pkg']), {
                'id': f['id'], 'pkg': f['pkg'], 'source': f"image-{f['class']}", 'severity': f['severity'],
                'detail': f"{f['installed']} in {arch}" + (f", fixed in {f['fixed']}" if f['fixed'] else ''),
                'versions': [], 'parts': []})
            if f['installed'] not in item['versions']:
                item['versions'].append(f['installed'])
            item['parts'].append(arch)
    src = out['source']
    for a in src.get('npm', []):
        if a['severity'] in NPM_ACTION_SEVERITIES:
            inherited.setdefault((a['id'], a['pkg']), {
                'id': a['id'], 'pkg': a['pkg'], 'source': 'npm-prod', 'severity': a['severity'].upper(),
                'detail': a['title'], 'versions': list(src['npm_versions'].get(a['pkg'], [])), 'parts': ['source']})
    for g in src.get('go', []):
        if g['level'] in GO_ACTION_LEVELS:
            inherited.setdefault((g['id'], g['pkg']), {
                'id': g['id'], 'pkg': g['pkg'], 'source': 'go', 'severity': g['level'],
                'detail': g['title'] + (f" (fixed in {g['fixed']})" if g['fixed'] else ''),
                'versions': [g['version']] if g.get('version') else [], 'parts': ['source']})
    assess, tracked = [], []
    for k, item in sorted(inherited.items()):
        record = assessed.get(k)
        if record is None:
            assess.append({**item, 'reason': 'no assessment'})
            continue
        reason = reopen_reason(record, item, ctx)
        if reason:
            assess.append({**item, 'reason': reason})
        else:
            tracked.append({**item, 'status': record['status'], 'reviewed': record['reviewed'],
                            'review_by': record['review_by']})
    # Every outstanding one, not only those new since the release. The lower
    # ones are for findings an issue already tracks: see merged_items.
    out['lower'] = {}
    for kind, wanted in IMAGE_KINDS.items():
        out[kind] = image_items(out['images'], wanted, ACTION_SEVERITIES)
        out['lower'][kind] = image_items(out['images'], wanted, LOWER_SEVERITIES)
    out['assess'] = sorted(assess, key=lambda a: (a['source'], a['pkg'], a['id']))
    out['tracked'] = tracked
    out['tag'] = out['tags']['moved']
    out['complete'] = not out['errors']
    return out


def severity_text(f):
    return f['severity'].title() + (f" (was {f['was'].title()})" if f.get('was') else '')


def finding_rows(rows):
    lines = ['| Severity | Vulnerability | Package | Installed | Fixed in |', '|---|---|---|---|---|']
    for f in rows[:LIST_LIMIT]:
        where = f" ({', '.join(f['arches'])})" if f.get('arches') else ''
        lines.append(f"| {severity_text(f)} | {f['id']} | {f['package']}{where} | {f['installed']} | "
                     f"{f['fixed'] or '—'} |")
    if len(rows) > LIST_LIMIT:
        lines.append(f'\n…and {len(rows) - LIST_LIMIT} more in the workflow artifact.')
    return '\n'.join(lines)


def item_rows(rows):
    lines = ['| Source | Advisory | Package | Severity or level | Detail | Why |', '|---|---|---|---|---|---|']
    for a in rows[:LIST_LIMIT]:
        lines.append(f"| {a['source']} | {a['id']} | {a['pkg']} | {a['severity']} | {a['detail'][:120]} | "
                     f"{a.get('reason', '')[:160]} |")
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
    if m.get('wrapper'):
        md += [f"#### Outstanding in this app's own packages ({len(m['wrapper'])}), with or without a fix", '',
               wrapper_rows(m['wrapper']), '']
    if m.get('tag'):
        md += [f"#### Version tags that moved ({len(m['tag'])})", '', tag_rows(m['tag']), '']
    if m['assess']:
        md += [f"#### Inherited, to assess or review again ({len(m['assess'])})", '', item_rows(m['assess']), '']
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
    if m['complete'] and not (m['rebuild'] or m.get('wrapper') or m['assess'] or m.get('tag')):
        md.append('Nothing to act on.')
    return '\n'.join(md) + '\n'


def wrapper_rows(rows):
    origin = {'app': 'added by this app', 'upgrade': "this app's update of an upstream package",
              'unknown': "unknown, counted as this app's"}
    lines = ['| Severity | Vulnerability | Package | Installed | Fix | Where from | Tracked since |',
             '|---|---|---|---|---|---|---|']
    for f in rows[:LIST_LIMIT]:
        where = f" ({', '.join(f['arches'])})" if f.get('arches') else ''
        fix = {'ubuntu': f"{f['fixed']} (Ubuntu)", 'esm': f"only in Ubuntu Pro ({f['fixed']})"}.get(
            f.get('fix_source'), f['fixed'] or 'none yet')
        since = (f"{f['since']} ({f['since_date']})" if f.get('since') else
                 'new since the release' if f.get('new') else 'the release or before')
        lines.append(f"| {severity_text(f)} | {f['id']} | {f['package']}{where} | {f['installed']} | {fix} | "
                     f"{origin.get(f.get('origin'), f.get('origin', ''))} | {since} |")
    if len(rows) > LIST_LIMIT:
        lines.append(f'\n…and {len(rows) - LIST_LIMIT} more in the workflow artifact.')
    return '\n'.join(lines)


def tag_rows(rows):
    lines = ['| Architecture | Tag | Now points at | The release published |', '|---|---|---|---|']
    lines += [f"| {t['arch']} | {t['tag']} | `{t['now']}` | `{t['released']}` |" for t in rows]
    return '\n'.join(lines)


# Issues ---------------------------------------------------------------------

ITEM_FIELDS = {'rebuild': ('id', 'pkg', 'package', 'severity', 'was', 'installed', 'fixed', 'arches', 'parts'),
               'wrapper': ('id', 'pkg', 'package', 'severity', 'was', 'installed', 'fixed', 'origin', 'fix_source',
                           'since', 'since_date', 'arches', 'parts'),
               'assess': ('id', 'pkg', 'source', 'severity', 'detail', 'reason', 'parts'),
               'tag': ('id', 'pkg', 'arch', 'tag', 'now', 'released', 'parts')}


def item_id(item):
    # package names the file too, for a package inside a binary.
    return f"{item['id']}|{item.get('package') or item['pkg']}"


def issue_items(body):
    """The items an issue recorded, or None if it recorded none (or they don't parse)."""
    found = ITEMS_RE.search(body or '')
    if not found:
        return None
    try:
        items = json.loads(found.group(1))
    except ValueError:
        return None
    return items if isinstance(items, list) and all(isinstance(i, dict) and 'id' in i and 'pkg' in i
                                                    for i in items) else None


def items_comment(items):
    # "--" can only be inside a JSON string, where \u002d reads back the same.
    text = json.dumps(items, separators=(',', ':'), sort_keys=True).replace('--', '-\\u002d')
    return ITEMS.format(json=text)


def merged_items(kind, m, issue):
    """What a kind's issue should list today: {items, complete, carried, added}.

    items is None when the issue must be left exactly as it is. The issue's
    own record of its items is what carries a finding from one day, and one
    release, to the next: an item only leaves when every part of the scan
    that could show it completed and none of them has it any more."""
    done = m.get('parts_complete') or {}
    depends = [arch for arch, _ in ARCHES] + list(DEPENDS[kind])
    complete = all(done.get(p) for p in depends)
    out = {'items': None, 'complete': False, 'carried': 0, 'added': []}
    if kind == 'assess' and not done.get('assessments'):
        # Without the records every finding would look unassessed.
        return out
    earlier = issue_items(issue.get('body')) if issue else []
    if earlier is None and not complete:
        # No record of what it held: keep it as it is rather than guess.
        return out
    recorded = earlier is not None and issue is not None
    before = {item_id(i): i for i in earlier or []}
    items = [dict(i) for i in m.get(kind) or []]
    # A finding already tracked stays until it's gone, even if its severity
    # has since been lowered: closing on that would call it fixed.
    seen = {item_id(i) for i in items}
    for i in (m.get('lower') or {}).get(kind) or []:
        old = before.get(item_id(i))
        if old and item_id(i) not in seen:
            items.append({**i, 'was': old.get('was') or old['severity']})
    # An item from a part that didn't complete today can't be called fixed.
    seen = {item_id(i) for i in items}
    unsure = {p for p in depends if not done.get(p)}
    kept = [dict(i) for i in before.values() if unsure and item_id(i) not in seen
            and (not i.get('parts') or set(i['parts']) & unsure or (kind == 'assess' and not done.get('bundle')))]
    carried = len(kept)
    for i in items:
        old = before.get(item_id(i)) or {}
        # Nor can it be called gone from that part when another part found it
        # today: keep the earlier architectures that couldn't be checked.
        extra = False
        for field in ('parts', 'arches'):
            add = [p for p in old.get(field) or [] if p in unsure and p not in (i.get(field) or [])]
            if add:
                i[field] = list(i.get(field) or []) + add
                extra = True
        carried += extra
        # When it was first tracked, whatever has been released since.
        i['since'], i['since_date'] = old.get('since') or m['release'], old.get('since_date') or m.get('date', '')
    items += kept
    if kind in IMAGE_KINDS:
        items.sort(key=severity_order)
    out.update(complete=complete, carried=carried,
               items=[{k: i[k] for k in ITEM_FIELDS[kind] if k in i} for i in items],
               added=[i for i in items if item_id(i) not in before] if recorded else [])
    return out


def issue_text(kind, release, items, kept):
    note = ([f'{kept} of these are carried over from an earlier scan, wholly or for some architectures, because the '
             "part of today's scan that would show whether they are fixed did not complete.", ''] if kept else [])
    if kind == 'rebuild':
        return (f'Security fixes for {release} available by releasing the app again', '\n'.join([
            f"Ubuntu has published fixes for critical or high findings in the {release} images. This app's "
            'build installs Ubuntu\'s updates, so a new release picks them up, without waiting for upstream:',
            '', *note, finding_rows(items), '',
            '```', 'python3 scripts/repo_tool.py bump-version patch', '```', '',
            'Then add a changelog entry, open a pull request and merge it once CI passes. Publish builds, tests '
            'and scans the new images before releasing them.']))
    if kind == 'wrapper':
        # No release in the title: this issue outlives releases.
        return ("Critical or high vulnerabilities in this app's own packages", '\n'.join([
            "Outstanding in packages this app adds to upstream's image, or that its update of one of upstream's "
            f"packages brought in, as of the latest scan of {release}. They're this app's to deal with, whether or "
            'not a fix exists yet:', '',
            *note, wrapper_rows(items), '',
            "Where Ubuntu has a fix, the rebuild issue covers releasing it. Where there's none yet, work out "
            'whether the vulnerable code is reachable in this app and what would limit it, and whether the '
            "package can be dropped or replaced. One without a fix doesn't block a release.", '',
            'This issue stays open across releases, and a finding stays on it until complete scans of the images '
            "no longer have it. It closes by itself when the list is empty; closed by hand, it's opened again."]))
    if kind == 'assess':
        return (f'Inherited vulnerabilities to assess ({release})', '\n'.join([
            f'These critical or high findings in {release}, or in the upstream source it was built from, have no '
            'record in `.github/inherited-assessments.json` that still covers them: the Why column says what is '
            'missing or has changed. Each needs a record, or the existing one reviewed and its scope updated: '
            'whether the package ships, whether the vulnerable code can be reached, what an attacker needs, the '
            "controls around it, upstream's fix and what's still unknown. See SECURITY.md.",
            '', *note, item_rows(items)]))
    return (f'A published version tag of {release} has moved', '\n'.join([
        f'A version tag of {release} no longer points at the image the release published. Version tags are '
        'never moved by this repository, so find out who or what moved it before installing or releasing '
        'anything. The daily scan keeps scanning the published digest.', '', *note, tag_rows(items)]))


def closing_comment(kind, m, issue):
    release = m['release']
    if kind == 'wrapper':
        text = f"Complete scans of both {release} images no longer find any of these in this app's own packages."
        found = {(f['id'], f['package']) for part in (m.get('images') or {}).values() for f in part['findings']
                 if not is_ours(f)}
        moved = [i for i in issue_items(issue.get('body')) or [] if (i['id'], i.get('package')) in found]
        if moved:
            text += (' ' + ', '.join(f"{i['id']} ({i['package']})" for i in moved[:10]) + " is still in the image, "
                     "but upstream's own image has it too now, so it's tracked as inherited.")
        return text
    return {
        'rebuild': f"Complete scans of both {release} images no longer find anything here that Ubuntu's updates fix.",
        'assess': f'The daily security scan of {release} completed, and every inherited critical or high finding is '
                  'covered by an assessment or gone.',
        'tag': f'Both version tags of {release} point at the digests the release published.',
        'scan': f'The daily security scan of {release} completed.',
    }.get(kind, f'The daily security scan of {release} completed and no longer finds this.')


def plan_issues(m, existing):
    """The issue operations for today, as a list of dicts."""
    release = m['release']
    open_by_key, duplicates = {}, []
    for issue in existing:
        found = MARKER_RE.search(issue.get('body') or '')
        if found and found.group(1) not in open_by_key:
            open_by_key[found.group(1)] = issue
        elif found:
            # A duplicate (for example from a run that overlapped): close it.
            duplicates.append(issue)
    wanted, keep_as_is, added = {}, set(), {}
    for kind in ('rebuild', 'wrapper', 'assess', 'tag'):
        merged = merged_items(kind, m, open_by_key.get(kind))
        if merged['items']:
            title, text = issue_text(kind, release, merged['items'], merged['carried'])
            wanted[kind] = (title, f"{text}\n\n{items_comment(merged['items'])}")
            added[kind] = merged['added']
        elif merged['items'] is None or not merged['complete']:
            keep_as_is.add(kind)
    if m['errors']:
        wanted['scan'] = (
            f'Daily security scan of {release} is incomplete',
            '\n'.join([
                'Part of the daily scan did not complete, so its results are not a clean bill of health. Issues '
                'about findings are left open, with their earlier findings, until the part that found them '
                'completes again:', '',
                *[f'- {e}' for e in m['errors']], '',
                'This closes by itself once a daily scan completes.']))
    ops = []
    for k, (title, body) in wanted.items():
        body = f'{MARKER.format(key=k)}\n{body}\n'
        issue = open_by_key.get(k)
        if issue is None:
            ops.append({'op': 'create', 'key': k, 'title': title, 'body': body})
        elif issue.get('title') != title or (issue.get('body') or '').strip() != body.strip():
            op = {'op': 'update', 'key': k, 'number': issue['number'], 'title': title, 'body': body}
            if added.get(k):
                # Editing an issue notifies nobody, and these stay open for a
                # long time, so what's new on one is said in a comment.
                names = [f"{i['id']} ({i.get('package') or i['pkg']})" for i in added[k]]
                op['comment'] = ('New on this list: ' + ', '.join(names[:20])
                                 + (f' and {len(names) - 20} more' if len(names) > 20 else '') + '.')
            ops.append(op)
    ops += [{'op': 'close', 'key': 'duplicate', 'number': i['number'],
             'comment': 'A duplicate of another open issue from the daily security scan.'} for i in duplicates]
    for k, issue in open_by_key.items():
        if k not in wanted and k not in keep_as_is:
            ops.append({'op': 'close', 'key': k, 'number': issue['number'], 'comment': closing_comment(k, m, issue)})
    return ops


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    a = sub.add_parser('check-assessments')
    a.add_argument('file')
    a.add_argument('--root', help="check the wrapper_controls fingerprints against this checkout")
    fp = sub.add_parser('fingerprint', help="print the wrapper_controls entry for each file")
    fp.add_argument('paths', nargs='+')
    bc = sub.add_parser('check-bundle')
    bc.add_argument('--assessments', required=True)
    bc.add_argument('--binary', required=True)
    bc.add_argument('--out', required=True)
    c = sub.add_parser('compare')
    c.add_argument('--release', required=True)
    c.add_argument('--released-tree', required=True, help="the files of the release's commit (git archive TAG)")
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
        return check_assessments(args.file, args.root)
    if args.cmd == 'fingerprint':
        entries = []
        for path in args.paths:
            digest = file_fingerprint('.', path)
            if digest is None:
                print(f'fingerprint: cannot read {path}', file=sys.stderr)
                return 1
            entries.append({'path': path, 'sha256': digest})
        print(json.dumps(entries, indent=2))
        return 0
    if args.cmd == 'check-bundle':
        result = check_bundle(args.assessments, args.binary)
        with open(args.out, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
        for e in result['errors']:
            trivy_report.annotate('error', 'Bundle check', e)
        for r in result['results']:
            if not r['ok']:
                trivy_report.annotate('warning', f"Bundle check: {r['package']}", '; '.join(r['problems']))
        return 0
    if args.cmd == 'compare':
        m = compare(args.release, args.scans, args.baseline, args.assessments, released_tree=args.released_tree)
        # Both worked out before either is written: half a report is worse
        # than none, which the issues job reports as a scan that failed.
        report, text = json.dumps(m, indent=2), markdown(m)
        with open(args.out, 'w', encoding='utf-8') as f:
            f.write(report)
        with open(args.markdown, 'w', encoding='utf-8') as f:
            f.write(text)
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
