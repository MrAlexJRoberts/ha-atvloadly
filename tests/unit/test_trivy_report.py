import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from support import ROOT, TRIVY_REPORT, load, trivy_vuln

trivy_report = load('trivy_report', ROOT / 'scripts' / 'trivy_report.py')

UPSTREAM_INDEX = {
    'linux/amd64': {'architecture': 'amd64', 'rootfs': {'type': 'layers', 'diff_ids': ['sha256:base1', 'sha256:base2']}},
    'linux/arm64': {'architecture': 'arm64', 'rootfs': {'type': 'layers', 'diff_ids': ['sha256:armbase']}},
}


class TestTrivyReport(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / 'report.json').write_text(json.dumps(TRIVY_REPORT))
        (self.tmp / 'upstream.json').write_text(json.dumps(UPSTREAM_INDEX))
        (self.tmp / 'sbom.json').write_text(json.dumps(
            {'bomFormat': 'CycloneDX', 'metadata': {'component': {'type': 'container', 'name': 'atv-ci:amd64'}}}))

    UPSTREAM_IMAGE = 'ghcr.io/bitxeno/atvloadly@sha256:' + 'a' * 64

    def summarise(self, report='report.json', upstream='upstream.json', errors=None, sbom='sbom.json', packages=None,
                  upstream_vulns=None, upstream_report=True, kept_back=None, held=None):
        args = ['summary', '--report', str(self.tmp / report), '--sbom', str(self.tmp / sbom),
                '--upstream-config', str(self.tmp / upstream),
                '--platform', 'linux/amd64', '--arch', 'amd64', '--image', 'atv-ci:amd64',
                '--upstream-tag', 'v0.9.1', '--markdown', str(self.tmp / 'scan.md'),
                '--counts', str(self.tmp / 'scan.json')]
        if packages is not None:
            (self.tmp / 'packages.tsv').write_text(packages)
            args += ['--upstream-packages', str(self.tmp / 'packages.tsv')]
            if upstream_report:
                up = json.loads(json.dumps(TRIVY_REPORT))
                up['ArtifactName'] = self.UPSTREAM_IMAGE
                if upstream_vulns is not None:
                    up['Results'][0]['Vulnerabilities'] = upstream_vulns
                (self.tmp / 'upstream-report.json').write_text(json.dumps(up))
                args += ['--upstream-report', str(self.tmp / 'upstream-report.json'),
                         '--upstream-image', self.UPSTREAM_IMAGE]
        if kept_back is not None:
            (self.tmp / 'kept-back.tsv').write_text(kept_back)
            args += ['--kept-back', str(self.tmp / 'kept-back.tsv')]
        if held is not None:
            (self.tmp / 'held-packages.tsv').write_text(held)
            args += ['--held', str(self.tmp / 'held-packages.tsv')]
        if errors is not None:
            (self.tmp / 'errors.txt').write_text(errors)
            args += ['--errors', str(self.tmp / 'errors.txt')]
        with redirect_stdout(io.StringIO()) as out, mock.patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}):
            self.assertEqual(trivy_report.main(args), 0)
        self.annotations = out.getvalue()
        return json.loads((self.tmp / 'scan.json').read_text()), (self.tmp / 'scan.md').read_text()

    def test_upstream_layers_by_platform(self):
        self.assertEqual(trivy_report.upstream_layers(UPSTREAM_INDEX, 'linux/amd64'), ['sha256:base1', 'sha256:base2'])
        self.assertEqual(trivy_report.upstream_layers({'linux/arm64/v8': UPSTREAM_INDEX['linux/arm64']}, 'linux/arm64'),
                         ['sha256:armbase'])
        self.assertEqual(trivy_report.upstream_layers(UPSTREAM_INDEX['linux/amd64'], 'linux/amd64'),
                         ['sha256:base1', 'sha256:base2'])
        self.assertEqual(trivy_report.upstream_layers({'linux/amd64': {'rootfs': {'diff_ids': []}}}, 'linux/amd64'), [])

    def test_splits_by_origin_and_counts_fixes(self):
        data, md = self.summarise()
        app, upstream = data['counts']['app'], data['counts']['upstream']
        self.assertEqual((app['CRITICAL'], app['MEDIUM'], app['total'], app['fixable']), (1, 1, 2, 1))
        self.assertEqual((upstream['HIGH'], upstream['MEDIUM'], upstream['LOW'], upstream['total'], upstream['fixable']),
                         (1, 1, 1, 3, 2))  # the duplicate libssl3 entry counts once
        self.assertNotIn('unknown', data['counts'])
        self.assertIn("| Added by this app's layers | 1 | 0 | 1 | 0 | 0 | 1 |", md)
        self.assertIn('| Inherited from upstream atvloadly v0.9.1 | 0 | 1 | 1 | 1 | 0 | 2 |', md)
        self.assertIn('| Critical | CVE-0000-0003 | curl | 7.88.1-10 | 7.88.1-10+deb12u9 |', md)
        self.assertIn('golang.org/x/net (usr/bin/atvloadly)', md)
        self.assertIn('blocks the release', md)
        self.assertEqual([(g['id'], g['package']) for g in data['gated']], [('CVE-0000-0003', 'curl')])
        self.assertIn('::warning title=Vulnerability scan (amd64)::', self.annotations)

    def test_findings_are_listed_with_where_their_fix_comes_from(self):
        data, _ = self.summarise()
        self.assertEqual(data['classification'], 'layers')
        by_id = {(f['id'], f['pkg']): f for f in data['findings']}
        self.assertEqual(len(data['findings']), 5)
        self.assertEqual(by_id[('CVE-0000-0001', 'libssl3')]['fix_source'], 'ubuntu')
        self.assertEqual(by_id[('CVE-0000-0004', 'zlib1g')]['fix_source'], '')
        self.assertEqual(by_id[('GHSA-test-test-test', 'golang.org/x/net')]['fix_source'], 'upstream')
        self.assertEqual({f['class'] for f in data['findings']}, {'os', 'lang'})

    def test_fix_source(self):
        self.assertEqual(trivy_report.fix_source(''), '')
        self.assertEqual(trivy_report.fix_source('2.9.12+dfsg-5ubuntu4.15+esm1'), 'esm')
        self.assertEqual(trivy_report.fix_source('1.0~esm2'), 'esm')
        self.assertEqual(trivy_report.fix_source('1.0-1ubuntu0.2, 1.0-1ubuntu0.2+esm1'), 'ubuntu')
        self.assertEqual(trivy_report.fix_source('1.21.1ubuntu2.7'), 'ubuntu')
        # "esm" elsewhere in a version isn't an ESM build.
        self.assertEqual(trivy_report.fix_source('1.0-resmooth1'), 'ubuntu')

    def test_upgraded_upstream_packages_stay_inherited(self):
        report = json.loads(json.dumps(TRIVY_REPORT))
        for v in report['Results'][0]['Vulnerabilities']:
            if v['PkgName'] == 'libssl3':
                v['Layer'] = {'DiffID': 'sha256:app1'}
        (self.tmp / 'upgraded.json').write_text(json.dumps(report))
        (self.tmp / 'sbom-full.json').write_text(json.dumps({
            'bomFormat': 'CycloneDX', 'metadata': {'component': {'type': 'container', 'name': 'atv-ci:amd64'}},
            'components': [
                {'name': 'libssl3', 'version': '3.0.15-1', 'purl': 'pkg:deb/debian/libssl3@3.0.15-1'},
                {'name': 'zlib1g', 'version': '1:1.2.13', 'purl': 'pkg:deb/debian/zlib1g@1:1.2.13'},
                {'name': 'nginx', 'version': '1.22.1-9', 'purl': 'pkg:deb/debian/nginx@1.22.1-9'},
                {'name': 'golang.org/x/net', 'version': 'v0.30.0', 'purl': 'pkg:golang/golang.org/x/net@v0.30.0'}]}))
        data, md = self.summarise(report='upgraded.json', sbom='sbom-full.json',
                                  packages='libssl3\t3.0.14-1\nzlib1g\t1:1.2.13\n')
        self.assertEqual(data['classification'], 'packages')
        self.assertTrue(data['complete'], data['errors'])
        by_pkg = {f['pkg']: f for f in data['findings']}
        self.assertEqual((by_pkg['libssl3']['origin'], by_pkg['libssl3']['upgraded']), ('upstream', True))
        self.assertEqual((by_pkg['zlib1g']['origin'], by_pkg['zlib1g']['upgraded']), ('upstream', False))
        self.assertEqual(by_pkg['nginx']['origin'], 'app')
        self.assertEqual(by_pkg['curl']['origin'], 'app')
        self.assertEqual(by_pkg['golang.org/x/net']['origin'], 'upstream')
        self.assertEqual([(g['id'], g['package']) for g in data['gated']], [('CVE-0000-0003', 'curl')])
        self.assertEqual(data['upgraded_packages'], 1)
        self.assertIn('this build updated 1 of them', md)
        self.assertIn("fixed in Ubuntu's updates: this app's next build picks the fix up (1)", md)

    def upgraded(self):
        report = json.loads(json.dumps(TRIVY_REPORT))
        for v in report['Results'][0]['Vulnerabilities']:
            if v['PkgName'] == 'libssl3':
                v['Layer'] = {'DiffID': 'sha256:app1'}
        (self.tmp / 'upgraded.json').write_text(json.dumps(report))
        return report

    def test_a_finding_the_upgrade_brought_in_is_this_apps(self):
        # Upstream's own libssl3 didn't have the finding, so the update brought it in.
        report = self.upgraded()
        others = [v for v in report['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'libssl3']
        data, md = self.summarise(report='upgraded.json', packages='libssl3\t3.0.14-1\nzlib1g\t1:1.2.13\n',
                                  upstream_vulns=others)
        self.assertTrue(data['complete'], data['errors'])
        by_pkg = {f['pkg']: f for f in data['findings']}
        self.assertEqual(by_pkg['libssl3']['origin'], 'upgrade')
        self.assertEqual(by_pkg['zlib1g']['origin'], 'upstream')
        self.assertIn("Introduced by this build's update of an upstream package", md)
        self.assertIn(('CVE-0000-0001', 'libssl3'), [(g['id'], g['pkg']) for g in data['gated']])
        self.assertEqual(trivy_report.main(['gate', str(self.tmp / 'scan.json')]), 1)

    def test_an_upgraded_package_that_upstream_had_the_finding_in_stays_inherited(self):
        # Upstream's 3.0.14-1 had it too, so the update didn't bring it in.
        self.upgraded()
        data, _ = self.summarise(report='upgraded.json', packages='libssl3\t3.0.14-1\nzlib1g\t1:1.2.13\n')
        self.assertTrue(data['complete'], data['errors'])
        ssl = [f for f in data['findings'] if f['pkg'] == 'libssl3']
        self.assertTrue(ssl and all(f['origin'] == 'upstream' and f['upgraded'] for f in ssl), ssl)
        self.assertNotIn('libssl3', [g['pkg'] for g in data['gated']])

    def test_only_our_findings_with_a_fix_the_build_can_install_block(self):
        cases = {  # (layer, fixed version) -> blocks
            ('sha256:app1', '1.2-0ubuntu1'): 1,
            ('sha256:app1', ''): 0,                          # no fix yet
            ('sha256:app1', '1.2-0ubuntu1+esm1'): 0,         # only in Ubuntu Pro
            ('sha256:app1', '1.2-0ubuntu1+esm1, 1.2-0ubuntu2'): 1,
            ('sha256:base1', '1.2-0ubuntu1'): 0,             # inherited
            ('sha256:base1', ''): 0,
        }
        for (layer, fixed), blocks in cases.items():
            report = json.loads(json.dumps(TRIVY_REPORT))
            report['Results'][0]['Vulnerabilities'] = [trivy_vuln('CVE-2026-0030', 'jq', '1.1', 'CRITICAL', layer, fixed)]
            (self.tmp / 'one.json').write_text(json.dumps(report))
            data, _ = self.summarise(report='one.json')
            self.assertTrue(data['complete'], data['errors'])
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(trivy_report.main(['gate', str(self.tmp / 'scan.json')]), blocks, (layer, fixed))

    def test_release_notes_keep_upgrade_findings_apart_from_inherited_ones(self):
        report = self.upgraded()
        others = [v for v in report['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'libssl3']
        self.summarise(report='upgraded.json', packages='libssl3\t3.0.14-1\nzlib1g\t1:1.2.13\n', upstream_vulns=others)
        with redirect_stdout(io.StringIO()) as out:
            trivy_report.main(['release-notes', str(self.tmp / 'scan.json')])
        notes = out.getvalue()
        self.assertIn('brought in by updating upstream packages: 0 critical, 1 high, 1 in all', notes)
        self.assertIn('inherited from upstream: 0 critical, 0 high,', notes)

    def test_upgraded_packages_need_upstreams_own_scan(self):
        self.upgraded()
        data, md = self.summarise(report='upgraded.json', packages='libssl3\t3.0.14-1\n', upstream_report=False)
        self.assertFalse(data['complete'])
        self.assertTrue(any("no scan of upstream's own image" in e for e in data['errors']), data['errors'])

    def test_kept_back_packages_are_listed(self):
        data, md = self.summarise(packages='libssl3\t3.0.14-1\n', kept_back='libssl3\t3.0.14-1\t3.0.15-1\n')
        self.assertEqual(data['kept_back'], [['libssl3', '3.0.14-1', '3.0.15-1']])
        self.assertIn('Kept back by the build', md)
        data, _ = self.summarise(packages='libssl3\t3.0.14-1\n', kept_back='libssl3 3.0.14-1\n')
        self.assertFalse(data['complete'])

    def test_held_packages_are_listed(self):
        held = 'vendor-tool\t0.1\tno apt source offers a package of this name\n'
        data, md = self.summarise(packages='vendor-tool\t0.1\n', held=held)
        self.assertEqual(data['held'], [['vendor-tool', '0.1', 'no apt source offers a package of this name']])
        self.assertIn("Held at upstream's version by the build's upgrade (1): vendor-tool 0.1", md)
        data, _ = self.summarise(packages='vendor-tool\t0.1\n', held='vendor-tool\t0.1\n')
        self.assertFalse(data['complete'])
        data, _ = self.summarise(packages='vendor-tool\t0.1\n')
        self.assertIsNone(data['held'])

    def test_unusable_package_list_is_a_scan_problem(self):
        data, md = self.summarise(packages='not a package list\n')
        self.assertFalse(data['complete'])
        self.assertTrue(any("upstream's package list is unusable" in e for e in data['errors']), data['errors'])
        self.assertEqual(self.run_gate(), 1)

    def test_without_upstream_layers_origins_are_unknown(self):
        data, md = self.summarise(upstream='missing.json')
        self.assertEqual(data['counts']['unknown']['total'], 5)
        self.assertEqual(data['counts']['app']['total'], 0)
        self.assertIn('Origin unknown', md)

    def test_scanner_failure_is_reported_not_raised(self):
        data, md = self.summarise(report='missing.json', errors='vulnerability scan failed: DB download timed out\n')
        self.assertNotIn('counts', data)
        self.assertEqual(data['errors'], ['vulnerability scan failed: DB download timed out'])
        self.assertIn('**Scanner problem:** vulnerability scan failed', md)
        self.assertIn('::error title=Vulnerability scan (amd64)::vulnerability scan failed', self.annotations)

    def run_gate(self, exceptions=None, today='2026-12-21'):
        args = ['gate', str(self.tmp / 'scan.json'), '--today', today]
        if exceptions is not None:
            (self.tmp / 'exceptions.json').write_text(json.dumps(exceptions))
            args += ['--exceptions', str(self.tmp / 'exceptions.json')]
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = trivy_report.main(args)
        self.gate_output = out.getvalue() + err.getvalue()
        return code

    def test_gate_fails_on_a_fixable_critical_the_app_adds(self):
        self.summarise()
        self.assertEqual(self.run_gate(), 1)
        self.assertIn('critical CVE-0000-0003 in curl 7.88.1-10 (fixed in 7.88.1-10+deb12u9)', self.gate_output)

    def test_gate_ignores_inherited_findings(self):
        report = json.loads(json.dumps(TRIVY_REPORT))
        vulns = report['Results'][0]['Vulnerabilities']
        report['Results'][0]['Vulnerabilities'] = [v for v in vulns if v['VulnerabilityID'] != 'CVE-0000-0003']
        (self.tmp / 'report.json').write_text(json.dumps(report))
        data, _ = self.summarise()
        self.assertEqual(data['counts']['upstream']['HIGH'], 1)  # inherited, fixable: reported only
        self.assertEqual(self.run_gate(), 0)
        self.assertIn('passed', self.gate_output)

    def test_gate_exceptions_need_a_date_and_expire(self):
        self.summarise()
        allow = [{'id': 'CVE-0000-0003', 'package': 'curl', 'expires': '2027-01-31', 'reason': 'no fixed package yet'}]
        self.assertEqual(self.run_gate(allow), 0)
        self.assertIn('allowed until 2027-01-31', self.gate_output)
        self.assertEqual(self.run_gate(allow, today='2027-02-01'), 1)
        self.assertIn('expired on 2027-01-31', self.gate_output)
        self.assertEqual(self.run_gate([{'id': 'CVE-0000-0003', 'package': 'curl', 'reason': 'x'}]), 1)
        self.assertIn('cannot read its input', self.gate_output)

    def test_gate_fails_when_the_scan_did_not_run(self):
        self.summarise(report='missing.json', errors='vulnerability scan failed: DB download timed out\n')
        self.assertEqual(self.run_gate(), 1)
        self.assertIn('the scan had a problem: vulnerability scan failed', self.gate_output)

    def test_gate_counts_unknown_origins_as_the_apps(self):
        data, _ = self.summarise(upstream='missing.json')
        self.assertEqual({g['id'] for g in data['gated']}, {'CVE-0000-0001', 'CVE-0000-0003'})
        self.assertEqual(self.run_gate(), 1)

    def write_report(self, **changes):
        report = json.loads(json.dumps(TRIVY_REPORT))
        for key, value in changes.items():
            if value is None:
                report.pop(key, None)
            else:
                report[key] = value
        (self.tmp / 'changed.json').write_text(json.dumps(report))
        return 'changed.json'

    def test_incomplete_reports_are_never_clean(self):
        meta_other_arch = dict(TRIVY_REPORT['Metadata'], ImageConfig={'architecture': 'arm64'})
        cases = {
            'empty object': '{}',
            'not an object': '[]',
            'old schema': self.write_report(SchemaVersion=1),
            'another image': self.write_report(ArtifactName='atv-ci:other'),
            'no results': self.write_report(Results=None),
            'no OS result': self.write_report(Results=[TRIVY_REPORT['Results'][1]]),
            'other architecture': self.write_report(Metadata=meta_other_arch),
            'no layers': self.write_report(Metadata={'ImageConfig': {'architecture': 'amd64'}}),
        }
        for name, content in cases.items():
            if content.startswith(('{', '[')):
                (self.tmp / 'case.json').write_text(content)
                content = 'case.json'
            data, md = self.summarise(report=content)
            self.assertNotIn('counts', data, name)
            self.assertIs(data['complete'], False, name)
            self.assertTrue(data['errors'], name)
            self.assertNotIn('No known vulnerabilities', md, name)
            self.assertEqual(self.run_gate(), 1, name)

    def test_a_valid_report_without_vulnerabilities_is_clean(self):
        clean = [dict(r, Vulnerabilities=[]) if r['Class'] == 'os-pkgs' else dict(r, Vulnerabilities=[])
                 for r in TRIVY_REPORT['Results']]
        data, md = self.summarise(report=self.write_report(Results=clean))
        self.assertIs(data['complete'], True)
        self.assertEqual(data['errors'], [])
        self.assertIn('No known vulnerabilities.', md)
        self.assertEqual(self.run_gate(), 0)

    def test_sbom_and_layers_must_match_the_image(self):
        (self.tmp / 'other-sbom.json').write_text(json.dumps(
            {'bomFormat': 'CycloneDX', 'metadata': {'component': {'name': 'atv-ci:other'}}}))
        data, _ = self.summarise(sbom='other-sbom.json')
        self.assertIn("the SBOM is of 'atv-ci:other', not 'atv-ci:amd64'", data['errors'])
        data, _ = self.summarise(sbom='missing.json')
        self.assertTrue(any(e.startswith('no usable SBOM') for e in data['errors']))
        (self.tmp / 'other-upstream.json').write_text(json.dumps({'linux/amd64': {'rootfs': {'diff_ids': ['sha256:x']}}}))
        data, _ = self.summarise(upstream='other-upstream.json')
        self.assertIn('the image is not built on the pinned upstream image: its first layers differ', data['errors'])
        self.assertEqual(self.run_gate(), 1)

    def test_gate_needs_the_current_schema(self):
        self.summarise()
        data = json.loads((self.tmp / 'scan.json').read_text())
        for broken in ({k: v for k, v in data.items() if k != 'schema'}, {**data, 'gated': None},
                       {**data, 'counts': {}}, {**data, 'complete': False}, {**data, 'errors': 'none'}):
            (self.tmp / 'scan.json').write_text(json.dumps(broken))
            self.assertEqual(self.run_gate([{'id': 'CVE-0000-0003', 'package': 'curl', 'expires': '2099-01-01',
                                             'reason': 'r'}]), 1, broken)

    def test_exceptions_match_exactly(self):
        self.summarise()
        base = {'id': 'CVE-0000-0003', 'expires': '2027-01-31', 'reason': 'waiting for a package'}
        for package in ('cur', 'curl-extra', 'Curl'):
            self.assertEqual(self.run_gate([dict(base, package=package)]), 1, package)
        self.assertEqual(self.run_gate([dict(base, package='curl', arch='aarch64')]), 1)
        self.assertEqual(self.run_gate([dict(base, package='curl', target='usr/bin/x')]), 1)
        self.assertEqual(self.run_gate([dict(base, package='curl', arch='amd64', target='')]), 0)
        self.assertEqual(self.run_gate([dict(base, id='CVE-0000-0009', package='curl'), dict(base, package='curl')]), 0)
        self.assertEqual(self.run_gate([dict(base, package='curl', reason=' ')]), 1)
        self.assertEqual(self.run_gate([dict(base, package='curl', pakage='typo')]), 1)
        self.assertEqual(self.run_gate([dict(base, package='curl', expires='31/01/2027')]), 1)

    def test_repository_exceptions_file_is_valid(self):
        self.assertIsInstance(trivy_report.load_exceptions(ROOT / '.github' / 'scan-exceptions.json'), list)

    def test_release_notes(self):
        self.summarise()
        good = self.tmp / 'scan.json'
        (self.tmp / 'failed.json').write_text(json.dumps({'arch': 'aarch64', 'errors': ['DB download timed out']}))
        with redirect_stdout(io.StringIO()) as out:
            trivy_report.main(['release-notes', str(good), str(self.tmp / 'failed.json')])
        notes = out.getvalue()
        self.assertIn('- amd64: added by this app: 1 critical, 0 high, 2 in all; inherited from upstream: '
                      '0 critical, 1 high, 3 in all (2 with a fix available).', notes)
        self.assertIn('- aarch64: scan incomplete, no counts given (DB download timed out)', notes)
