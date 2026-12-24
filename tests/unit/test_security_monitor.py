import datetime
import io
import json
import pathlib
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from support import NEW_DIGEST, ROOT, RepoCopy, TRIVY_REPORT, load, trivy_vuln

repo_tool = load('repo_tool', ROOT / 'scripts' / 'repo_tool.py')
trivy_report = load('trivy_report', ROOT / 'scripts' / 'trivy_report.py')
security_monitor = load('security_monitor', ROOT / 'scripts' / 'security_monitor.py')


def assessment(**overrides):
    a = {
        'ids': ['GHSA-aaaa-bbbb-cccc'], 'package': 'left-pad', 'source': 'npm-prod', 'severity': 'high',
        'present': 'no', 'present_evidence': 'not in the bundle', 'reachable': 'no',
        'reachable_evidence': 'not in the bundle', 'attacker_access': 'n/a', 'impact': 'none',
        'compensating_controls': [], 'upstream_fix': 'left-pad 2', 'upstream_refs': [], 'uncertainty': '',
        'status': 'not-affected', 'evidence': ['grep of the bundle'], 'reviewed': '2026-12-22',
        'versions': ['1.0.0'], 'upstream': 'v0.9.3', 'upstream_digest': 'sha256:' + 'e' * 64, 'release': '0.7.0',
        'wrapper_controls': [], 'review_by': '2027-03-22', 'bundle_check': {'absent': ['left-pad-signature']}}
    a.update(overrides)
    return a


class TestAssessments(unittest.TestCase):
    def problems(self, *records):
        return security_monitor.assessment_problems({'assessments': list(records)})

    def test_the_repository_file_is_complete(self):
        self.assertEqual(security_monitor.check_assessments(str(ROOT / '.github' / 'inherited-assessments.json')), 0)

    def test_a_complete_record_passes(self):
        self.assertEqual(self.problems(assessment()), [])

    def test_the_wrapper_controls_match_this_checkout(self):
        self.assertEqual(security_monitor.check_assessments(str(ROOT / '.github' / 'inherited-assessments.json'),
                                                            root=str(ROOT)), 0)
        self.assertTrue(any(c['path'] == 'atvloadly/ingress-nginx.conf.template'
                            for a in json.loads((ROOT / '.github' / 'inherited-assessments.json').read_text())['assessments']
                            for c in a['wrapper_controls']))

    def test_fingerprints_ignore_comments_and_blank_lines(self):
        def fp(text):
            return security_monitor.control_fingerprint('atvloadly/run-haos.sh', text)
        self.assertEqual(fp('a\nb\n'), fp('# note\na  \n\n  # indented\nb\n'))
        self.assertNotEqual(fp('a\nb\n'), fp('a\nc\n'))

    def test_every_access_control_is_listed_by_a_record_that_uses_one(self):
        records = json.loads((ROOT / '.github' / 'inherited-assessments.json').read_text())['assessments']
        using = [a for a in records if a['wrapper_controls']]
        self.assertTrue(using)
        for a in using:
            self.assertLessEqual(set(security_monitor.ACCESS_CONTROLS), {c['path'] for c in a['wrapper_controls']})
        for path in security_monitor.ACCESS_CONTROLS:
            self.assertTrue((ROOT / path).is_file(), path)
        one = {'path': 'atvloadly/ingress-nginx.conf.template', 'sha256': 'a' * 64}
        problems = self.problems(assessment(wrapper_controls=[one]))
        self.assertTrue(any('but not atvloadly/config.yaml' in p for p in problems), problems)
        everything = [{'path': p, 'sha256': 'a' * 64} for p in security_monitor.ACCESS_CONTROLS]
        self.assertEqual(self.problems(assessment(wrapper_controls=everything)), [])

    def test_scope_fields_are_checked(self):
        bad = {'upstream_digest': 'sha256:short', 'wrapper_controls': [{'path': '../etc/passwd', 'sha256': 'x'}]}
        problems = self.problems(assessment(**bad))
        self.assertTrue(any('upstream_digest must be' in p for p in problems), problems)
        self.assertTrue(any('wrapper_controls must list' in p for p in problems), problems)
        self.assertTrue(any('lacks' in p and 'wrapper_controls' in p
                            for p in self.problems({k: v for k, v in assessment().items() if k != 'wrapper_controls'})))

    def test_not_affected_needs_evidence(self):
        self.assertTrue(any('not-affected needs evidence' in p for p in self.problems(assessment(evidence=[]))))
        self.assertTrue(any('needs present or reachable to be "no"' in p
                            for p in self.problems(assessment(present='yes', reachable='unknown',
                                                              uncertainty='not traced'))))

    def test_mitigated_needs_controls_and_evidence(self):
        bad = self.problems(assessment(status='mitigated', present='yes', reachable='yes',
                                       reachable_evidence='called', evidence=[]))
        self.assertTrue(any('mitigated needs compensating controls' in p for p in bad))
        ok = self.problems(assessment(status='mitigated', present='yes', reachable='yes', reachable_evidence='called',
                                      compensating_controls=['Ingress only'], evidence=['integration test']))
        self.assertEqual(ok, [])

    def test_yes_or_no_needs_its_evidence_and_unknown_needs_uncertainty(self):
        self.assertTrue(any('present is "no" without present_evidence' in p
                            for p in self.problems(assessment(present_evidence=''))))
        self.assertTrue(any('uncertainty must say what' in p
                            for p in self.problems(assessment(reachable='unknown', status='affected'))))

    def test_shape_and_duplicates(self):
        self.assertEqual(security_monitor.assessment_problems([]),
                         ['the file must be a JSON object with an "assessments" list'])
        self.assertTrue(any('lacks' in p for p in self.problems({'ids': ['X']})))
        self.assertTrue(any('unknown field(s) severityy' in p for p in self.problems(assessment(severityy='x'))))
        self.assertTrue(any('status must be one of' in p for p in self.problems(assessment(status='fine'))))
        self.assertTrue(any('source must be one of' in p for p in self.problems(assessment(source='pypi'))))
        self.assertTrue(any('reviewed must be a date' in p for p in self.problems(assessment(reviewed='today'))))
        self.assertTrue(any('assessed twice' in p for p in self.problems(assessment(), assessment())))

    def test_records_are_scoped(self):
        self.assertTrue(any('versions must list' in p for p in self.problems(assessment(versions=[]))))
        self.assertTrue(any('upstream must be the upstream tag' in p for p in self.problems(assessment(upstream='main'))))
        self.assertTrue(any('release must be the app release' in p for p in self.problems(assessment(release='v0.7'))))
        self.assertTrue(any('review_by is before reviewed' in p
                            for p in self.problems(assessment(review_by='2026-01-01'))))
        self.assertTrue(any('lacks' in p and 'review_by' in p
                            for p in self.problems({k: v for k, v in assessment().items() if k != 'review_by'})))

    def test_a_frontend_package_said_not_to_ship_needs_a_bundle_check(self):
        no_check = {k: v for k, v in assessment().items() if k != 'bundle_check'}
        self.assertTrue(any('needs bundle_check.absent' in p for p in self.problems(no_check)))
        self.assertTrue(any('bundle_check must have' in p
                            for p in self.problems(assessment(bundle_check={'absent': ['short']}))))
        self.assertEqual(self.problems({**no_check, 'source': 'go'}), [])


class TestControlFingerprints(RepoCopy):

    def prints(self):
        return {p: security_monitor.file_fingerprint(self.tmp, p) for p in security_monitor.ACCESS_CONTROLS}

    def changed_by(self, path, old, new):
        before = self.prints()
        target = self.tmp / path
        text = target.read_text(encoding='utf-8')
        self.assertEqual(text.count(old), 1, f'{old!r} in {path}')
        target.write_text(text.replace(old, new), encoding='utf-8')
        after = self.prints()
        target.write_text(text, encoding='utf-8')
        return [p for p in before if before[p] != after[p]]

    def test_a_version_only_release_changes_nothing(self):
        before = self.prints()
        self.assertTrue(all(before.values()), before)
        for part in ('patch', 'minor'):
            repo_tool.set_version(repo_tool.next_version(repo_tool.app_version(self.tmp), part), root=self.tmp)
        self.assertEqual(self.prints(), before)

    def test_an_upstream_update_is_left_to_the_digest(self):
        before = self.prints()
        repo_tool.bump_upstream('v9.9.9', NEW_DIGEST, date='2027-01-02', root=self.tmp)
        self.assertEqual(self.prints(), before)
        self.assertEqual(security_monitor.released_scope(self.tmp)['upstream_digest'], NEW_DIGEST)

    def test_descriptions_and_comments_change_nothing(self):
        config = 'atvloadly/config.yaml'
        for old, new in (('panel_title: "Apple TV App Manager"', 'panel_title: "ATV"'), ('mdi:apple', 'mdi:television'),
                         ('backup: cold\n', '# a note\nbackup: cold\n'),
                         ('description: "Sideload apps', 'description: "Put apps')):
            self.assertEqual(self.changed_by(config, old, new), [], old)

    def test_ingress_and_administrator_settings_count(self):
        config = 'atvloadly/config.yaml'
        for old, new in (
                ('panel_admin: true', 'panel_admin: false'), ('panel_admin: true\n', ''),
                ('ingress: true', 'ingress: false'), ('ingress_port: 18099', 'ingress_port: 0'),
                ('host_network: true', 'host_network: false'), ('hassio_api: false', 'hassio_api: true'),
                ('init: false\n', 'init: false\nports:\n  80/tcp: 8080\n'),
                ('panel_icon: "mdi:apple"\n', 'panel_icon: "mdi:apple"\n"panel_admin": false\n'),
                ('mcp_enabled: false', 'mcp_enabled: true')):
            self.assertEqual(self.changed_by(config, old, new), [config], (old, new))

    def test_startup_controls_count(self):
        for path, old, new in (
                ('atvloadly/Dockerfile', '"--", "/run-haos.sh"]', '"--", "/entrypoint.sh"]'),
                ('atvloadly/Dockerfile', ' && sh /usr/local/share/atvloadly/check-upstream-entrypoint.sh '
                 '/entrypoint.sh /etc/init.d/usbmuxd \\\n', ''),
                ('atvloadly/run-haos.sh', 'INGRESS_LISTEN="$INGRESS_HOST:18099"', 'INGRESS_LISTEN="0.0.0.0:18099"'),
                ('atvloadly/run-haos.sh', 'unset MCP_ENABLED MCP_TOKEN LISTEN_ADDR CONFIG_FILE\n', ''),
                ('atvloadly/run-haos.sh', 'LISTEN_ADDR="unix:$BACKEND_SOCKET"', 'LISTEN_ADDR="0.0.0.0:80"'),
                ('atvloadly/ingress-nginx.conf.template', '        deny all;\n', ''),
                ('atvloadly/mcp-nginx.conf.template', '    location / { return 404; }\n', ''),
                ('atvloadly/check-upstream-entrypoint.sh', 'fail "the server is not started with exec"', 'true'),
                ('atvloadly/Dockerfile', '"--bounding-set=-all,', '"--bounding-set=+all,')):
            self.assertEqual(self.changed_by(path, old, new), [path], (path, old))

    def test_containment_counts(self):
        records = json.loads((ROOT / '.github' / 'inherited-assessments.json').read_text())['assessments']
        for path, old, new in (
                ('atvloadly/harden-data.sh', 'chmod 1771', 'chmod 1777'),
                ('atvloadly/apparmor.txt', '  capability setpcap,\n', '  capability setpcap,\n  capability sys_admin,\n')):
            with self.subTest(path):
                target = self.tmp / path
                before, text = security_monitor.file_fingerprint(self.tmp, path), target.read_text(encoding='utf-8')
                self.assertEqual(text.count(old), 1)
                target.write_text(text.replace(old, new), encoding='utf-8')
                self.assertNotEqual(security_monitor.file_fingerprint(self.tmp, path), before)
                self.assertTrue(any(c['path'] == path for a in records for c in a['wrapper_controls']))


OTHERS = [v for v in TRIVY_REPORT['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'curl']


class TestSecurityMonitor(unittest.TestCase):

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.scans, self.base = self.tmp / 'scans', self.tmp / 'base'
        (self.scans / 'upstream-source').mkdir(parents=True)
        self.base.mkdir()
        self.audit = {'auditReportVersion': 2, 'vulnerabilities': {
            'left-pad': {'via': [{'url': 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', 'severity': 'high',
                                  'title': 'left-pad pads too much', 'range': '<2'}]}}}
        self.source = {'complete': True, 'tag': 'v0.9.3', 'commit': 'c' * 40, 'errors': [],
                       'npm_prod_packages': [{'name': 'left-pad', 'severity': 'high', 'versions': ['1.0.0']}],
                       'go': [{'id': 'GO-2026-0001', 'module': 'example.com/m', 'version': 'v1', 'fixed': 'v2',
                               'level': 'imported', 'summary': 'm is broken'}]}
        self.assessments = {'assessments': [assessment()]}
        self.release, self.digests = 'v0.7.1', {'amd64': '1' * 64, 'aarch64': '2' * 64}
        self.release_tree = self.tmp / 'released'
        (self.release_tree / 'atvloadly').mkdir(parents=True)
        self.release_files()

    def release_files(self, digest='e' * 64, proxy='allow 172.30.32.2;\ndeny all;\n', version='0.7.1'):
        for path in security_monitor.ACCESS_CONTROLS:
            (self.release_tree / path).write_text(f'the contents of {path}\n')
        (self.release_tree / 'atvloadly' / 'config.yaml').write_text(f'version: "{version}"\npanel_admin: true\n')
        (self.release_tree / 'atvloadly' / 'Dockerfile').write_text(
            f'ARG X\nFROM ghcr.io/bitxeno/atvloadly:v0.9.3@sha256:{digest}\n')
        (self.release_tree / 'atvloadly' / 'ingress-nginx.conf.template').write_text(proxy)

    def write(self, path, data):
        path.write_text(json.dumps(data))

    def scan(self, arch, report, image):
        platform = dict(security_monitor.ARCHES)[arch]
        self.write(self.scans / f'vuln-{arch}.json', report)
        self.write(self.scans / f'upstream-image-{arch}.json',
                   {platform: {'rootfs': {'diff_ids': ['sha256:base1', 'sha256:base2']}}})
        self.write(self.scans / f'sbom-{arch}.cdx.json', {'bomFormat': 'CycloneDX', 'metadata': {'component': {'name': image}}})
        with redirect_stdout(io.StringIO()):
            trivy_report.main(['summary', '--report', str(self.scans / f'vuln-{arch}.json'),
                               '--sbom', str(self.scans / f'sbom-{arch}.cdx.json'),
                               '--upstream-config', str(self.scans / f'upstream-image-{arch}.json'),
                               '--upstream-packages', str(self.scans / f'upstream-packages-{arch}.tsv'),
                               '--platform', platform, '--arch', arch, '--image', image, '--upstream-tag', 'v0.9.3',
                               '--markdown', str(self.scans / f'scan-{arch}.md'),
                               '--counts', str(self.scans / f'scan-{arch}.json')])

    def report(self, arch, vulns):
        r = json.loads(json.dumps(TRIVY_REPORT))
        image = f'ghcr.io/o/atvloadly-haos-{arch}@sha256:{self.digests[arch]}'
        r['ArtifactName'] = image
        r['Metadata']['ImageConfig']['architecture'] = trivy_report.TRIVY_ARCH[arch]
        r['Results'][0]['Vulnerabilities'] = vulns
        return r, image

    def prepare(self, today_extra=(), release_vulns=None):
        for arch in ('amd64', 'aarch64'):
            then = release_vulns if release_vulns is not None else list(TRIVY_REPORT['Results'][0]['Vulnerabilities'])
            base, image = self.report(arch, then)
            self.write(self.base / f'vulnerabilities-{arch}.json', base)
            today, _ = self.report(arch, list(TRIVY_REPORT['Results'][0]['Vulnerabilities']) + list(today_extra))
            self.scan(arch, today, image)
        self.write(self.scans / 'upstream-source' / 'upstream-source.json', self.source)
        self.write(self.scans / 'upstream-source' / 'npm-audit-prod.json', self.audit)
        self.write(self.base / 'upstream-source-upstream-source.json', self.source)
        self.write(self.base / 'upstream-source-npm-audit-prod.json', self.audit)
        self.write(self.tmp / 'assessments.json', self.assessments)
        self.extras()

    def extras(self, moved=None, bundle_ok=True):
        tags = {}
        for arch in ('amd64', 'aarch64'):
            digest = f'sha256:{self.digests[arch]}'
            tags[arch] = {'tag': f'ghcr.io/o/atvloadly-haos-{arch}:0.7.1', 'digest': moved if moved else digest,
                          'error': ''}
            self.write(self.scans / f'bundle-{arch}.json', {'complete': True, 'errors': [], 'results': [
                {'ids': ['GHSA-aaaa-bbbb-cccc'], 'package': 'left-pad', 'ok': bundle_ok,
                 'problems': [] if bundle_ok else ["'left-pad-signature' is in the bundle"]}]})
        self.write(self.scans / 'tags.json', tags)

    def compare(self, today=datetime.date(2026, 12, 23), released=True):
        return security_monitor.compare(self.release, str(self.scans), str(self.base), str(self.tmp / 'assessments.json'),
                                        released_tree=str(self.release_tree) if released else None, today=today)

    def test_new_findings_fixes_and_rebuilds(self):
        new = trivy_vuln('CVE-2026-0010', 'libxml2', '2.9.13', 'HIGH', 'sha256:base1', '2.9.13+dfsg-1ubuntu0.5')
        zlib_then = [v for v in TRIVY_REPORT['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'zlib1g']
        zlib_then.append(trivy_vuln('CVE-0000-0004', 'zlib1g', '1:1.2.13', 'LOW', 'sha256:base2'))
        self.prepare(today_extra=[new], release_vulns=zlib_then)
        m = self.compare()
        self.assertTrue(m['complete'], m['errors'])
        self.assertEqual([f['id'] for f in m['images']['amd64']['new']], ['CVE-2026-0010'])
        self.assertEqual(m['images']['amd64']['newly_fixed'], [])
        rebuild = {(f['id'], f['pkg']): f['arches'] for f in m['rebuild']}
        self.assertEqual(rebuild[('CVE-2026-0010', 'libxml2')], ['amd64', 'aarch64'])
        self.assertIn(('CVE-0000-0003', 'curl'), rebuild)
        self.assertEqual(m['assess'][0]['id'], 'GO-2026-0001')

    def test_a_fix_that_appears_after_the_release(self):
        old = trivy_vuln('CVE-2026-0011', 'libyaml-0-2', '0.2.2', 'HIGH', 'sha256:base1')
        now = trivy_vuln('CVE-2026-0011', 'libyaml-0-2', '0.2.2', 'HIGH', 'sha256:base1', '0.2.2-1ubuntu0.1')
        base = list(TRIVY_REPORT['Results'][0]['Vulnerabilities']) + [old]
        for arch in ('amd64', 'aarch64'):
            r, image = self.report(arch, base)
            self.write(self.base / f'vulnerabilities-{arch}.json', r)
            r2, _ = self.report(arch, list(TRIVY_REPORT['Results'][0]['Vulnerabilities']) + [now])
            self.scan(arch, r2, image)
        self.prepare_source_only()
        m = self.compare()
        self.assertEqual([f['id'] for f in m['images']['aarch64']['newly_fixed']], ['CVE-2026-0011'])
        self.assertIn('CVE-2026-0011', [f['id'] for f in m['rebuild']])

    def prepare_source_only(self):
        self.write(self.scans / 'upstream-source' / 'upstream-source.json', self.source)
        self.write(self.scans / 'upstream-source' / 'npm-audit-prod.json', self.audit)
        self.write(self.base / 'upstream-source-upstream-source.json', self.source)
        self.write(self.base / 'upstream-source-npm-audit-prod.json', self.audit)
        self.write(self.tmp / 'assessments.json', self.assessments)
        self.extras()

    def test_esm_only_fixes_are_for_assessment_not_rebuild(self):
        esm = trivy_vuln('CVE-2026-0012', 'libtiff5', '4.3.0', 'HIGH', 'sha256:base1', '4.3.0-6ubuntu0.10+esm1')
        self.prepare(today_extra=[esm])
        m = self.compare()
        self.assertNotIn('CVE-2026-0012', [f['id'] for f in m['rebuild']])
        self.assertIn(('CVE-2026-0012', 'libtiff5'), [(a['id'], a['pkg']) for a in m['assess']])

    def test_assessed_advisories_are_tracked_not_raised(self):
        self.prepare()
        m = self.compare()
        self.assertEqual([(t['id'], t['status']) for t in m['tracked']], [('GHSA-aaaa-bbbb-cccc', 'not-affected')])
        self.assertNotIn('GHSA-aaaa-bbbb-cccc', [a['id'] for a in m['assess']])

    def test_incomplete_parts_are_reported_not_clean(self):
        self.prepare()
        (self.scans / 'scan-aarch64.json').unlink()
        (self.base / 'upstream-source-npm-audit-prod.json').unlink()
        m = self.compare()
        self.assertFalse(m['complete'])
        self.assertTrue(any('no usable scan summary for aarch64' in e for e in m['errors']), m['errors'])
        self.assertTrue(any("release's upstream source reports are missing" in e for e in m['errors']))
        self.assertIn('**Incomplete:**', security_monitor.markdown(m))
        plan = security_monitor.plan_issues(m, [])
        self.assertIn('scan', [p['key'] for p in plan if p['op'] == 'create'])

    def test_a_scan_problem_today_is_incomplete(self):
        self.prepare()
        data = json.loads((self.scans / 'scan-amd64.json').read_text())
        data.update(complete=False, errors=['vulnerability scan failed: DB download timed out'])
        self.write(self.scans / 'scan-amd64.json', data)
        m = self.compare()
        self.assertFalse(m['complete'])
        self.assertEqual(m['images']['amd64']['findings'], [])
        self.assertTrue(any('DB download timed out' in e for e in m['errors']))

    def test_issues_are_created_updated_and_closed_without_duplicates(self):
        new = trivy_vuln('CVE-2026-0010', 'libxml2', '2.9.13', 'HIGH', 'sha256:base1', '2.9.13+dfsg-1ubuntu0.5')
        self.prepare(today_extra=[new])
        m = self.compare()
        plan = security_monitor.plan_issues(m, [])
        self.assertEqual(sorted((p['op'], p['key']) for p in plan),
                         [('create', 'assess'), ('create', 'rebuild'), ('create', 'wrapper')])
        rebuild = next(p for p in plan if p['key'] == 'rebuild')
        self.assertTrue(rebuild['body'].startswith('<!-- security-monitor:rebuild -->'))
        self.assertIn('bump-version patch', rebuild['body'])
        existing = [{'number': 10 + n, 'title': p['title'], 'body': p['body']} for n, p in enumerate(plan)]
        self.assertEqual(security_monitor.plan_issues(m, existing), [])
        changed = [dict(e) for e in existing]
        changed[0]['body'] = changed[0]['body'].replace('CVE', 'CVX')
        ops = security_monitor.plan_issues(m, changed)
        self.assertEqual([(o['op'], o['number']) for o in ops], [('update', 10)])
        dup = existing + [{'number': 99, 'title': 'x', 'body': existing[0]['body']}]
        m['rebuild'] = []
        ops = security_monitor.plan_issues(m, dup)
        self.assertIn(('close', 99), [(o['op'], o['number']) for o in ops])
        self.assertIn(('close', 10), [(o['op'], o['number']) for o in ops])

    def issues_for(self, m, existing=()):
        plan = security_monitor.plan_issues(m, list(existing))
        return plan, {p['key']: p for p in plan}

    def as_existing(self, plan):
        return [{'number': 10 + n, 'title': p['title'], 'body': p['body']} for n, p in enumerate(plan)
                if p['op'] == 'create']

    def test_an_incomplete_scan_keeps_findings_and_closes_nothing(self):
        new = trivy_vuln('CVE-2026-0010', 'libxml2', '2.9.13', 'HIGH', 'sha256:base1', '2.9.13+dfsg-1ubuntu0.5')
        self.prepare(today_extra=[new])
        existing = self.as_existing(security_monitor.plan_issues(self.compare(), []))
        self.assertEqual(sorted(e['body'].splitlines()[0] for e in existing),
                         ['<!-- security-monitor:assess -->', '<!-- security-monitor:rebuild -->',
                          '<!-- security-monitor:wrapper -->'])
        # aarch64's scan fails, so it can't say the finding is fixed.
        self.prepare()
        data = json.loads((self.scans / 'scan-aarch64.json').read_text())
        data.update(complete=False, findings=[], errors=['vulnerability scan failed: DB download timed out'])
        self.write(self.scans / 'scan-aarch64.json', data)
        m = self.compare()
        self.assertNotIn('CVE-2026-0010', [f['id'] for f in m['rebuild']])
        plan, by_key = self.issues_for(m, existing)
        self.assertFalse([p for p in plan if p['op'] == 'close'], plan)
        self.assertIn('scan', by_key)
        rebuild = next(e for e in existing if 'security-monitor:rebuild' in e['body'])
        body = by_key['rebuild']['body'] if 'rebuild' in by_key else rebuild['body']
        self.assertIn('CVE-2026-0010', body)
        self.assertIn('carried over from an earlier scan', by_key.get('rebuild', {}).get('body', 'carried over from an earlier scan'))
        self.prepare()
        plan, by_key = self.issues_for(self.compare(), existing)
        self.assertEqual(by_key['rebuild']['op'], 'update')
        self.assertNotIn('CVE-2026-0010', by_key['rebuild']['body'])
        self.assertNotIn('carried over', by_key['rebuild']['body'])

    def test_a_failed_source_scan_keeps_the_assessment_issue(self):
        self.prepare()
        existing = self.as_existing(security_monitor.plan_issues(self.compare(), []))
        self.assertTrue(any('GO-2026-0001' in e['body'] for e in existing))
        (self.scans / 'upstream-source' / 'upstream-source.json').write_text(json.dumps({'complete': False,
                                                                                          'errors': ['npm failed']}))
        m = self.compare()
        self.assertEqual(m['assess'], [])
        plan, by_key = self.issues_for(m, existing)
        self.assertNotIn('close', [p['op'] for p in plan if p['key'] == 'assess'])
        self.assertIn('GO-2026-0001', by_key['assess']['body'] if 'assess' in by_key else existing[0]['body'])

    def test_an_unusable_assessments_file_leaves_the_assessment_issue_alone(self):
        self.prepare()
        existing = self.as_existing(security_monitor.plan_issues(self.compare(), []))
        (self.tmp / 'assessments.json').write_text('{"assessments": [{"ids": []}]}')
        plan, by_key = self.issues_for(self.compare(), existing)
        self.assertNotIn('assess', by_key)
        self.assertIn('scan', by_key)

    def test_an_issue_without_recorded_items_is_not_closed_on_an_incomplete_scan(self):
        self.prepare()
        (self.scans / 'scan-amd64.json').unlink()
        old = {'number': 7, 'title': 'old', 'body': '<!-- security-monitor:rebuild -->\nfrom before items were kept'}
        plan, _ = self.issues_for(self.compare(), [old])
        self.assertNotIn(7, [p.get('number') for p in plan])

    def test_a_failed_scan_job_closes_nothing(self):
        # What the issues job writes when the scan job died.
        m = {'release': 'v0.7.1', 'rebuild': [], 'assess': [], 'errors': ['the scan job failed before it finished']}
        items = {
            'rebuild': {'id': 'CVE-1', 'pkg': 'libc6', 'package': 'libc6', 'severity': 'HIGH', 'installed': '1',
                        'fixed': '2', 'arches': ['amd64'], 'parts': ['amd64']},
            'assess': {'id': 'GHSA-1', 'pkg': 'axios', 'source': 'npm-prod', 'severity': 'HIGH', 'detail': 'd',
                       'reason': 'no assessment', 'parts': ['source']},
            'tag': {'id': 'x:0.7.1', 'pkg': 'amd64', 'arch': 'amd64', 'tag': 'x:0.7.1', 'now': 'sha256:b',
                    'released': 'sha256:a', 'parts': ['tags']},
        }
        existing = [{'number': n, 'title': k,
                     'body': f'<!-- security-monitor:{k} -->\nbefore\n{security_monitor.items_comment([items[k]])}'}
                    for n, k in ((3, 'rebuild'), (4, 'assess'), (5, 'tag'))]
        plan = security_monitor.plan_issues(m, existing)
        self.assertFalse([p for p in plan if p['op'] == 'close'], plan)
        self.assertEqual([p['key'] for p in plan if p['op'] == 'create'], ['scan'])

    def released(self, tag, vulns):
        n = int(tag.rsplit('.', 1)[1])
        self.release, self.digests = tag, {'amd64': f'{n}a' * 32, 'aarch64': f'{n}b' * 32}
        self.prepare(release_vulns=vulns)
        for arch in ('amd64', 'aarch64'):
            self.scan(arch, *self.report(arch, vulns))

    def scan_fails(self, arch):
        data = json.loads((self.scans / f'scan-{arch}.json').read_text())
        data.update(complete=False, findings=[], errors=['vulnerability scan failed: DB download timed out'])
        self.write(self.scans / f'scan-{arch}.json', data)

    def only_on(self, arch, vuln):
        self.prepare()
        report, image = self.report(arch, list(TRIVY_REPORT['Results'][0]['Vulnerabilities']) + [vuln])
        self.scan(arch, report, image)

    def arches_in(self, plan, existing, kind, vid):
        body = next((p['body'] for p in plan if p['key'] == kind and p['op'] in ('create', 'update')), None)
        if body is None:
            body = next(e['body'] for e in existing if f'security-monitor:{kind}' in e['body'])
        return sorted(next(i['arches'] for i in security_monitor.issue_items(body) if i['id'] == vid))

    def apply(self, plan, existing):
        by_number = {e['number']: dict(e) for e in existing}
        for n, p in enumerate(plan):
            if p['op'] == 'create':
                by_number[100 + n] = {'number': 100 + n, 'title': p['title'], 'body': p['body']}
            elif p['op'] == 'update':
                by_number[p['number']].update(title=p['title'], body=p['body'])
            elif p['op'] == 'close':
                by_number.pop(p['number'], None)
        return list(by_number.values())

    def test_architectures_survive_consecutive_partial_failures(self):
        fixable = trivy_vuln('CVE-2026-0010', 'libxml2', '2.9.13', 'HIGH', 'sha256:base1', '2.9.13+dfsg-1ubuntu0.5')
        self.prepare(today_extra=[fixable])
        existing = self.apply(security_monitor.plan_issues(self.compare(), []), [])
        self.assertEqual(self.arches_in([], existing, 'rebuild', 'CVE-2026-0010'), ['aarch64', 'amd64'])
        # aarch64 can't be checked, so it stays on the record.
        for day in (2, 3):
            self.only_on('amd64', fixable)
            self.scan_fails('aarch64')
            plan = security_monitor.plan_issues(self.compare(), existing)
            self.assertFalse([p for p in plan if p['op'] == 'close' and p['key'] == 'rebuild'], plan)
            self.assertEqual(self.arches_in(plan, existing, 'rebuild', 'CVE-2026-0010'), ['aarch64', 'amd64'], day)
            existing = self.apply(plan, existing)
        self.only_on('amd64', fixable)
        plan = security_monitor.plan_issues(self.compare(), existing)
        self.assertEqual(self.arches_in(plan, existing, 'rebuild', 'CVE-2026-0010'), ['amd64'])

    def test_findings_in_our_packages_get_their_own_issue_with_or_without_a_fix(self):
        unfixed = trivy_vuln('CVE-2026-0020', 'nginx', '1.22.1-9', 'CRITICAL', 'sha256:app1')
        inherited = trivy_vuln('CVE-2026-0021', 'libtiff5', '4.3.0', 'HIGH', 'sha256:base1')
        self.prepare(today_extra=[unfixed, inherited])
        m = self.compare()
        self.assertTrue(m['complete'], m['errors'])
        ours = {(f['id'], f['pkg']): f for f in m['wrapper']}
        self.assertIn(('CVE-2026-0020', 'nginx'), ours)
        self.assertEqual(ours[('CVE-2026-0020', 'nginx')]['arches'], ['amd64', 'aarch64'])
        self.assertNotIn(('CVE-2026-0021', 'libtiff5'), ours)
        self.assertIn('CVE-2026-0021', [a['id'] for a in m['assess']])
        self.assertNotIn('CVE-2026-0020', [f['id'] for f in m['rebuild']])
        self.assertFalse(ours[('CVE-0000-0003', 'curl')]['new'])
        self.assertTrue(ours[('CVE-2026-0020', 'nginx')]['new'])
        self.assertIn('CVE-0000-0003', [f['id'] for f in m['rebuild']])
        plan, by_key = self.issues_for(m)
        self.assertEqual(by_key['wrapper']['op'], 'create')
        self.assertIn("this app's own packages", by_key['wrapper']['title'])
        self.assertIn('| Critical | CVE-2026-0020 | nginx (amd64, aarch64) | 1.22.1-9 | none yet | added by this app | '
                      'v0.7.1 (2026-12-23) |', by_key['wrapper']['body'])
        self.assertNotIn('CVE-2026-0020', by_key['rebuild']['body'])
        existing = self.apply(plan, [])
        self.prepare(today_extra=[unfixed])
        self.scan_fails('aarch64')
        plan = security_monitor.plan_issues(self.compare(), existing)
        self.assertFalse([p for p in plan if p['op'] == 'close' and p['key'] == 'wrapper'], plan)
        existing = self.apply(plan, existing)
        self.released('v0.7.2', OTHERS)
        plan, by_key = self.issues_for(self.compare(), existing)
        self.assertEqual(by_key['wrapper']['op'], 'close')

    def gate(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return [trivy_report.main(['gate', str(self.scans / f'scan-{arch}.json')]) for arch in ('amd64', 'aarch64')]

    def wrapper_item(self, issues, vid):
        issue = next((i for i in issues if 'security-monitor:wrapper' in i['body']), None)
        self.assertIsNotNone(issue, f'the issue for {vid} was closed')
        return issue, next((i for i in security_monitor.issue_items(issue['body']) if i['id'] == vid), None)

    def test_an_unfixed_finding_is_tracked_across_releases_until_it_is_gone(self):
        def nginx(severity='HIGH', installed='1.22.1-9'):
            return trivy_vuln('CVE-2026-0020', 'nginx', installed, severity, 'sha256:app1')

        # In the release's own report, so never new since the release.
        self.released('v0.7.1', OTHERS + [nginx()])
        m = self.compare(today=datetime.date(2026, 12, 23))
        self.assertTrue(m['complete'], m['errors'])
        self.assertEqual(m['images']['amd64']['new'], [])
        self.assertEqual(self.gate(), [0, 0])
        issues = self.apply(security_monitor.plan_issues(m, []), [])
        first, item = self.wrapper_item(issues, 'CVE-2026-0020')
        self.assertEqual((item['since'], item['since_date'], item['arches']), ('v0.7.1', '2026-12-23', ['amd64', 'aarch64']))

        for tag, day, installed in (('v0.7.2', 5, '1.22.1-9'), ('v0.7.3', 9, '1.22.1-9ubuntu1')):
            self.released(tag, OTHERS + [nginx(installed=installed)])
            self.assertEqual(self.gate(), [0, 0], tag)
            plan = security_monitor.plan_issues(self.compare(today=datetime.date(2027, 1, day)), issues)
            self.assertFalse([p for p in plan if p['key'] == 'wrapper' and (p['op'] != 'update' or p.get('comment'))], plan)
            issues = self.apply(plan, issues)
            issue, item = self.wrapper_item(issues, 'CVE-2026-0020')
            self.assertEqual(issue['number'], first['number'])
            self.assertEqual((item['since'], item['since_date'], item['installed']), ('v0.7.1', '2026-12-23', installed))
            self.assertIn(f'latest scan of {tag}', issue['body'])

        self.released('v0.7.4', OTHERS + [nginx()])
        self.scan_fails('aarch64')
        issues = self.apply(security_monitor.plan_issues(self.compare(), issues), issues)
        self.assertEqual(sorted(self.wrapper_item(issues, 'CVE-2026-0020')[1]['arches']), ['aarch64', 'amd64'])

        self.released('v0.7.5', OTHERS + [nginx('MEDIUM')])
        issues = self.apply(security_monitor.plan_issues(self.compare(), issues), issues)
        issue, item = self.wrapper_item(issues, 'CVE-2026-0020')
        self.assertEqual((item['severity'], item['was'], item['since']), ('MEDIUM', 'HIGH', 'v0.7.1'))
        self.assertIn('| Medium (was High) | CVE-2026-0020 |', issue['body'])

        self.released('v0.7.6', OTHERS)
        self.scan_fails('aarch64')
        issues = self.apply(security_monitor.plan_issues(self.compare(), issues), issues)
        self.assertEqual(self.wrapper_item(issues, 'CVE-2026-0020')[1]['arches'], ['amd64', 'aarch64'])

        self.released('v0.7.6', OTHERS)
        plan, by_key = self.issues_for(self.compare(), issues)
        self.assertEqual((by_key['wrapper']['op'], by_key['wrapper']['number']), ('close', first['number']))
        self.assertIn('Complete scans of both v0.7.6 images', by_key['wrapper']['comment'])

    def test_the_commands_the_workflow_runs(self):
        self.released('v0.7.1', OTHERS + [trivy_vuln('CVE-2026-0020', 'nginx', '1.22.1-9', 'HIGH', 'sha256:app1')])
        out = {n: str(self.tmp / n) for n in ('monitor.json', 'monitor.md', 'existing.json', 'plan.json')}
        with redirect_stdout(io.StringIO()):
            self.assertEqual(security_monitor.main([
                'compare', '--release', self.release, '--released-tree', str(self.release_tree), '--scans', str(self.scans),
                '--baseline', str(self.base), '--assessments', str(self.tmp / 'assessments.json'),
                '--out', out['monitor.json'], '--markdown', out['monitor.md']]), 0)
        m = json.loads(pathlib.Path(out['monitor.json']).read_text())
        self.assertTrue(m['complete'], m['errors'])
        self.assertEqual(m['bundle']['results'], [{'ids': ['GHSA-aaaa-bbbb-cccc'], 'package': 'left-pad', 'ok': True,
                                                   'problems': []}])
        self.assertIn("Outstanding in this app's own packages (1)", pathlib.Path(out['monitor.md']).read_text())
        pathlib.Path(out['existing.json']).write_text('[]')
        self.assertEqual(security_monitor.main(['issues', '--monitor', out['monitor.json'], '--existing', out['existing.json'],
                                                '--out', out['plan.json']]), 0)
        plan = json.loads(pathlib.Path(out['plan.json']).read_text())
        self.assertEqual(sorted((p['op'], p['key']) for p in plan),
                         [('create', 'assess'), ('create', 'rebuild'), ('create', 'wrapper')])

    def test_a_lower_severity_alone_opens_nothing(self):
        self.released('v0.7.1', OTHERS + [trivy_vuln('CVE-2026-0020', 'nginx', '1.22.1-9', 'MEDIUM', 'sha256:app1')])
        m = self.compare()
        self.assertEqual(m['wrapper'], [])
        self.assertNotIn('wrapper', [p['key'] for p in security_monitor.plan_issues(m, [])])

    def test_a_finding_upstream_now_has_too_moves_to_the_inherited_ones(self):
        vuln = trivy_vuln('CVE-2026-0022', 'libc6', '2.35-0ubuntu3.9', 'HIGH', 'sha256:base1')
        self.released('v0.7.1', OTHERS + [vuln])
        for arch in ('amd64', 'aarch64'):
            data = json.loads((self.scans / f'scan-{arch}.json').read_text())
            next(f for f in data['findings'] if f['id'] == 'CVE-2026-0022')['origin'] = 'upgrade'
            self.write(self.scans / f'scan-{arch}.json', data)
        issues = self.apply(security_monitor.plan_issues(self.compare(), []), [])
        self.released('v0.7.2', OTHERS + [vuln])
        m = self.compare()
        self.assertIn('CVE-2026-0022', [a['id'] for a in m['assess']])
        plan, by_key = self.issues_for(m, issues)
        self.assertEqual(by_key['wrapper']['op'], 'close')
        self.assertIn("CVE-2026-0022 (libc6) is still in the image, but upstream's own image has it too now",
                      by_key['wrapper']['comment'])

    def test_a_finding_of_unknown_origin_is_tracked_once_as_ours(self):
        self.released('v0.7.1', OTHERS + [trivy_vuln('CVE-2026-0023', 'libfoo', '1', 'HIGH', '')])
        m = self.compare()
        self.assertIn(('CVE-2026-0023', 'unknown'), [(f['id'], f['origin']) for f in m['wrapper']])
        self.assertNotIn('CVE-2026-0023', [a['id'] for a in m['assess']])

    def test_new_findings_on_an_open_issue_are_said_in_a_comment(self):
        one = trivy_vuln('CVE-2026-0020', 'nginx', '1.22.1-9', 'HIGH', 'sha256:app1')
        two = trivy_vuln('CVE-2026-0024', 'jq', '1.6-2.1', 'CRITICAL', 'sha256:app1')
        self.released('v0.7.1', OTHERS + [one])
        issues = self.apply(security_monitor.plan_issues(self.compare(), []), [])
        self.released('v0.7.1', OTHERS + [one, two])
        plan, by_key = self.issues_for(self.compare(), issues)
        self.assertEqual(by_key['wrapper']['op'], 'update')
        self.assertEqual(by_key['wrapper']['comment'], 'New on this list: CVE-2026-0024 (jq).')
        self.assertEqual(security_monitor.plan_issues(self.compare(), self.apply(plan, issues)), [])

    def test_an_issue_with_many_findings_fits_in_a_github_issue(self):
        many = [trivy_vuln(f'CVE-2026-1{n:03}', 'libavahi-common3', '0.8-5ubuntu5.2', 'HIGH', 'sha256:app1', '0.8-5ubuntu5.3')
                for n in range(150)]
        self.released('v0.7.1', OTHERS + many)
        for p in security_monitor.plan_issues(self.compare(), []):
            self.assertLess(len(p['body']), 65536, p['key'])

    def test_a_finding_an_update_of_upstreams_package_brought_in_is_ours(self):
        brought = trivy_vuln('CVE-2026-0022', 'libc6', '2.35-0ubuntu3.9', 'HIGH', 'sha256:base1')
        self.prepare(today_extra=[brought])
        for arch in ('amd64', 'aarch64'):
            data = json.loads((self.scans / f'scan-{arch}.json').read_text())
            for f in data['findings']:
                if f['id'] == 'CVE-2026-0022':
                    f['origin'] = 'upgrade'
            self.write(self.scans / f'scan-{arch}.json', data)
        m = self.compare()
        self.assertIn(('CVE-2026-0022', 'upgrade'), [(f['id'], f['origin']) for f in m['wrapper']])
        self.assertNotIn('CVE-2026-0022', [a['id'] for a in m['assess']])
        self.assertIn("this app's update of an upstream package", security_monitor.wrapper_rows(m['wrapper']))

    def test_assessments_follow_the_released_upstream_image_and_controls(self):
        proxy = 'allow 172.30.32.2;\ndeny all;\n'
        controls = [{'path': p, 'sha256': security_monitor.file_fingerprint(self.release_tree, p)}
                    for p in security_monitor.ACCESS_CONTROLS]
        cases = {
            'digest': ({}, {'digest': 'f' * 64}, 'assessed for upstream image sha256:eeeeeeeeeeee, the release pins '
                                                  'sha256:ffffffffffff'),
            'control changed': ({'wrapper_controls': controls}, {'proxy': 'allow all;\n'},
                                'relies on atvloadly/ingress-nginx.conf.template, which in the release differs from the one assessed'),
            'control gone': ({'wrapper_controls': [{'path': 'atvloadly/gone.conf', 'sha256': 'a' * 64}]}, {},
                             "relies on atvloadly/gone.conf, which the release doesn't have"),
        }
        for name, (record, files, reason) in cases.items():
            self.assessments = {'assessments': [assessment(**record)]}
            self.prepare()
            self.release_files(**files)
            got = {(a['id'], a['reason']) for a in self.compare()['assess']}
            self.assertIn(('GHSA-aaaa-bbbb-cccc', reason), got, name)
        for name, record, files in (
                ('comment', {'wrapper_controls': controls}, {'proxy': '# reworded\n' + proxy + '\n# more\n'}),
                ('release', {'release': '0.6.0', 'wrapper_controls': controls}, {'version': '0.7.2'})):
            self.assessments = {'assessments': [assessment(**record)]}
            self.prepare()
            self.release_files(**files)
            m = self.compare()
            self.assertEqual([t['id'] for t in m['tracked'] if t['source'] == 'npm-prod'], ['GHSA-aaaa-bbbb-cccc'], name)

    def test_without_the_released_files_assessments_are_left_alone(self):
        self.prepare()
        existing = self.as_existing(security_monitor.plan_issues(self.compare(), []))
        m = self.compare(released=False)
        self.assertFalse(m['parts_complete']['assessments'])
        self.assertTrue(any("the release's own files can't be read" in e for e in m['errors']), m['errors'])
        plan, by_key = self.issues_for(m, existing)
        self.assertNotIn('assess', by_key)

    def reopened(self, **record):
        self.assessments = {'assessments': [assessment(**record)]}
        self.prepare()
        return self.compare()

    def test_assessments_reopen_when_their_scope_changes(self):
        cases = {
            'versions': ({'versions': ['0.9.0']}, 'assessed for 0.9.0, now 1.0.0'),
            'upstream': ({'upstream': 'v0.9.2'}, 'assessed for upstream v0.9.2, the release has v0.9.3'),
            'review': ({'reviewed': '2026-01-01', 'review_by': '2026-06-01'}, 'review was due by 2026-06-01'),
            'severity': ({'severity': 'moderate'}, 'now HIGH, assessed as moderate'),
            'fixed': ({'status': 'fixed', 'present': 'yes', 'present_evidence': 'x', 'reachable': 'unknown',
                       'uncertainty': 'u', 'bundle_check': {'present': ['left-pad-signature']}},
                      'marked fixed, but still detected'),
        }
        for name, (record, reason) in cases.items():
            m = self.reopened(**record)
            got = {(a['id'], a['reason']) for a in m['assess']}
            self.assertIn(('GHSA-aaaa-bbbb-cccc', reason), got, name)
            self.assertNotIn('GHSA-aaaa-bbbb-cccc', [t['id'] for t in m['tracked']], name)

    def test_a_failing_bundle_check_reopens_and_a_missing_one_is_incomplete(self):
        self.prepare()
        self.extras(bundle_ok=False)
        m = self.compare()
        self.assertIn(('GHSA-aaaa-bbbb-cccc', "the shipped bundle no longer matches: amd64: 'left-pad-signature' is "
                       "in the bundle; aarch64: 'left-pad-signature' is in the bundle"),
                      {(a['id'], a['reason']) for a in m['assess']})
        (self.scans / 'bundle-aarch64.json').unlink()
        m = self.compare()
        self.assertFalse(m['parts_complete']['bundle'])
        self.assertTrue(any('aarch64 bundle check did not run' in e for e in m['errors']))

    def test_a_moved_tag_is_reported_and_the_release_digest_is_what_counts(self):
        self.prepare()
        self.extras(moved='sha256:' + '9' * 64)
        m = self.compare()
        self.assertEqual([t['arch'] for t in m['tag']], ['amd64', 'aarch64'])
        plan, by_key = self.issues_for(m)
        self.assertIn('has moved', by_key['tag']['title'])
        self.assertIn('sha256:' + '9' * 64, by_key['tag']['body'])
        existing = self.as_existing(plan)
        self.write(self.scans / 'tags.json', {'amd64': {'tag': 't', 'digest': '', 'error': 'registry error'}})
        plan, _ = self.issues_for(self.compare(), existing)
        self.assertNotIn(('close', 'tag'), [(p['op'], p['key']) for p in plan])
        self.extras()
        plan, _ = self.issues_for(self.compare(), existing)
        self.assertIn(('close', 'tag'), [(p['op'], p['key']) for p in plan])

    def test_a_scan_of_another_digest_is_refused(self):
        self.prepare()
        data = json.loads((self.scans / 'scan-amd64.json').read_text())
        data['image'] = 'ghcr.io/o/atvloadly-haos-amd64@sha256:' + '9' * 64
        self.write(self.scans / 'scan-amd64.json', data)
        m = self.compare()
        self.assertFalse(m['images']['amd64']['complete'])
        self.assertTrue(any('not sha256:' + '1' * 64 in e for e in m['errors']), m['errors'])

    def test_check_bundle(self):
        records = self.tmp / 'records.json'
        self.write(records, {'assessments': [assessment()]})
        binary = self.tmp / 'atvloadly'
        binary.write_bytes(b'\0ELF AxiosError baseURL:"./" app code')
        result = security_monitor.check_bundle(str(records), str(binary))
        self.assertTrue(result['complete'])
        self.assertEqual(result['results'][0]['ok'], True)
        binary.write_bytes(b'AxiosError baseURL:"./" left-pad-signature')
        self.assertEqual(security_monitor.check_bundle(str(records), str(binary))['results'][0]['problems'],
                         ["'left-pad-signature' is in the bundle"])
        binary.write_bytes(b'a Go binary with no web assets')
        result = security_monitor.check_bundle(str(records), str(binary))
        self.assertFalse(result['complete'])
        self.assertIn("doesn't carry the web frontend", result['errors'][0])

    def test_unmarked_issues_are_left_alone(self):
        self.prepare()
        m = self.compare()
        ops = security_monitor.plan_issues(m, [{'number': 5, 'title': 'Someone else', 'body': 'hi'}])
        self.assertNotIn(5, [o.get('number') for o in ops])
