import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from support import ROOT, load

upstream_source = load('upstream_source', ROOT / 'scripts' / 'upstream_source.py')

NPM_AUDIT = {
    'auditReportVersion': 2,
    'vulnerabilities': {
        'axios': {'name': 'axios', 'severity': 'high', 'isDirect': True, 'range': '1.0.0 - 1.19.0', 'fixAvailable': True},
        'nanoid': {'name': 'nanoid', 'severity': 'high', 'isDirect': False, 'range': '<3.3.18', 'fixAvailable': True},
        'i18next': {'name': 'i18next', 'severity': 'moderate', 'isDirect': True, 'range': '<26.3.4',
                    'fixAvailable': {'name': 'i18next', 'version': '26.3.4', 'isSemVerMajor': True}},
    },
    'metadata': {'vulnerabilities': {'info': 0, 'low': 0, 'moderate': 1, 'high': 2, 'critical': 0, 'total': 3},
                 'dependencies': {'prod': 80, 'dev': 128, 'optional': 22, 'peer': 0, 'peerOptional': 0, 'total': 207}},
}

# One advisory each at symbol, package and module level, and one in the standard
# library, which is left to the image scan.
GOVULNCHECK = '\n'.join(json.dumps(m, indent=2) for m in [
    {'config': {'protocol_version': 'v1.0.0', 'scanner_name': 'govulncheck', 'scanner_version': 'v1.11.0',
                'db': 'https://vuln.go.dev', 'db_last_modified': '2026-12-20T18:00:00Z', 'scan_level': 'symbol'}},
    {'progress': {'message': 'Scanning your code and 412 packages across 63 dependent modules for known vulnerabilities...'}},
    {'SBOM': {'go_version': 'go1.27.5', 'roots': ['github.com/bitxeno/atvloadly'],
              'modules': [{'path': 'github.com/bitxeno/atvloadly'}, {'path': 'github.com/valyala/fasthttp', 'version': 'v1.55.0'}]}},
    {'osv': {'id': 'GO-2026-0001', 'summary': 'called one'}},
    {'osv': {'id': 'GO-2026-4950', 'summary': 'fasthttp issue'}},
    {'osv': {'id': 'GO-2026-0003', 'summary': 'module only'}},
    {'osv': {'id': 'GO-2026-0004', 'summary': 'stdlib one'}},
    {'finding': {'osv': 'GO-2026-0001', 'fixed_version': 'v0.30.0', 'trace': [{'module': 'golang.org/x/net', 'version': 'v0.29.0'}]}},
    {'finding': {'osv': 'GO-2026-0001', 'fixed_version': 'v0.30.0',
                 'trace': [{'module': 'golang.org/x/net', 'version': 'v0.29.0', 'package': 'golang.org/x/net/html'}]}},
    {'finding': {'osv': 'GO-2026-0001', 'fixed_version': 'v0.30.0',
                 'trace': [{'module': 'golang.org/x/net', 'version': 'v0.29.0', 'package': 'golang.org/x/net/html',
                            'function': 'Parse'},
                           {'module': 'github.com/bitxeno/atvloadly', 'package': 'github.com/bitxeno/atvloadly/internal/ipa',
                            'function': 'readInfo'}]}},
    {'finding': {'osv': 'GO-2026-4950', 'fixed_version': 'v1.70.0',
                 'trace': [{'module': 'github.com/valyala/fasthttp', 'version': 'v1.55.0', 'package': 'github.com/valyala/fasthttp'}]}},
    {'finding': {'osv': 'GO-2026-0003', 'fixed_version': 'v2.0.1', 'trace': [{'module': 'example.com/old', 'version': 'v2.0.0'}]}},
    {'finding': {'osv': 'GO-2026-0004', 'fixed_version': 'v1.27.6',
                 'trace': [{'module': 'stdlib', 'version': 'v1.27.5', 'package': 'net/http', 'function': 'Serve'}]}},
])

COMMIT = 'cc587dbe87fb10d504192b4b02224c6cee5335d8'


def image_index(amd64_rev=COMMIT, arm64_rev=COMMIT):
    def config(arch, rev):
        labels = {} if rev is None else {'org.opencontainers.image.revision': rev}
        return {'architecture': arch, 'os': 'linux', 'config': {'Labels': labels}}
    return {'linux/amd64': config('amd64', amd64_rev), 'linux/arm64': config('arm64', arm64_rev)}


class TestUpstreamSource(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def summarise(self, npm=NPM_AUDIT, go=GOVULNCHECK, errors=None, index=None, commit=COMMIT):
        args = ['summary', '--tag', 'v0.9.3', '--commit', commit, '--image', 'ghcr.io/bitxeno/atvloadly@sha256:x',
                '--markdown', str(self.tmp / 'out.md'), '--counts', str(self.tmp / 'out.json')]
        (self.tmp / 'index.json').write_text(json.dumps(image_index() if index is None else index))
        args += ['--image-config', str(self.tmp / 'index.json')]
        if npm is not None:
            (self.tmp / 'npm.json').write_text(json.dumps(npm) if isinstance(npm, dict) else npm)
            args += ['--npm', str(self.tmp / 'npm.json'), '--npm-prod', str(self.tmp / 'npm.json')]
        if go is not None:
            (self.tmp / 'go.json').write_text(go)
            args += ['--govulncheck', str(self.tmp / 'go.json')]
        if errors:
            (self.tmp / 'errors.txt').write_text(errors)
            args += ['--errors', str(self.tmp / 'errors.txt')]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(upstream_source.main(args), 0)
        return json.loads((self.tmp / 'out.json').read_text()), (self.tmp / 'out.md').read_text()

    def test_levels_and_stdlib(self):
        data, md = self.summarise()
        self.assertIs(data['complete'], True, data['errors'])
        self.assertEqual([(e['id'], e['level']) for e in data['go']],
                         [('GO-2026-0001', 'called'), ('GO-2026-4950', 'imported'), ('GO-2026-0003', 'required')])
        self.assertNotIn('GO-2026-0004', md)
        self.assertIn('1 called, 1 imported but not called, 1 required only', md)
        self.assertIn('govulncheck v1.11.0 with go1.27.5, database 2026-12-20, 2 modules', md)
        self.assertIn('| GO-2026-4950 | github.com/valyala/fasthttp | v1.55.0 | v1.70.0 | imported |', md)

    def test_npm_counts_and_non_dev_packages(self):
        data, md = self.summarise()
        self.assertEqual((data['npm']['high'], data['npm']['moderate'], data['npm']['total']), (2, 1, 3))
        self.assertIn('| Package (non-dev lockfile entry) |', md)
        self.assertIn('| axios | high | yes | 1.0.0 - 1.19.0 | yes |', md)
        self.assertNotIn('| i18next |', md)  # moderate: counted, not listed

    def test_incomplete_npm_reports_are_not_clean(self):
        no_deps = json.loads(json.dumps(NPM_AUDIT))
        no_deps['metadata']['dependencies'] = {'total': 0}
        short_map = json.loads(json.dumps(NPM_AUDIT))
        del short_map['vulnerabilities']['nanoid']
        wrong_sev = json.loads(json.dumps(NPM_AUDIT))
        wrong_sev['vulnerabilities']['nanoid']['severity'] = 'moderate'
        for name, npm in (('bare', {'auditReportVersion': 2}), ('no deps', no_deps), ('short map', short_map),
                          ('severities disagree', wrong_sev), ('error object', '{"error": {"code": "ENOLOCK"}}')):
            data, md = self.summarise(npm=npm)
            self.assertNotIn('npm', data, name)
            self.assertIs(data['complete'], False, name)
            self.assertIn('npm audit output unusable', md, name)
            self.assertIn('This report is incomplete', md, name)

    def test_incomplete_govulncheck_streams_are_not_clean(self):
        config_only = json.dumps({'config': {'protocol_version': 'v1.0.0', 'scanner_name': 'govulncheck',
                                             'scan_level': 'symbol'}})
        module_level = GOVULNCHECK.replace('"scan_level": "symbol"', '"scan_level": "module"')
        no_sbom = '\n'.join(json.dumps(m) for m in upstream_source.json_stream(GOVULNCHECK) if 'SBOM' not in m)
        for name, go in (('config only', config_only), ('module level', module_level), ('no SBOM', no_sbom),
                         ('not JSON', 'not json'), ('empty', '')):
            data, md = self.summarise(go=go)
            self.assertNotIn('go', data, name)
            self.assertIs(data['complete'], False, name)
            self.assertIn('govulncheck output unusable', md, name)

    def test_missing_scans_are_not_clean(self):
        data, md = self.summarise(npm=None, go=None)
        self.assertEqual(data['errors'], ['npm audit (all) did not run', 'npm audit (without dev dependencies) did not run',
                                          'govulncheck did not run'])
        self.assertNotIn('Web frontend', md)
        self.assertNotIn('Go modules', md)

    SCANNED = {'github.com/bitxeno/atvloadly': '', 'github.com/valyala/fasthttp': 'v1.55.0', 'example.com/unused': 'v1.0.0'}

    def notes_for(self, shipped, scanned=SCANNED, name='usr/bin/atvloadly'):
        """The release notes' line on an image whose binary has these modules, one level deep each."""
        chain = list(shipped)
        refs = {m: f'pkg:golang/{m}@{v}' for m, v in shipped.items()}
        sbom = {'components': [{'bom-ref': 'app', 'type': 'application', 'name': name}]
                + [{'bom-ref': refs[m], 'type': 'library', 'name': m, 'version': v, 'purl': refs[m]} for m, v in shipped.items()]
                + [{'bom-ref': 'deb', 'type': 'library', 'name': 'curl', 'version': '1', 'purl': 'pkg:deb/ubuntu/curl@1'}],
                'dependencies': [{'ref': a, 'dependsOn': [b]} for a, b in
                                 zip(['app'] + [refs[m] for m in chain], [refs[m] for m in chain])]
                + [{'ref': 'image', 'dependsOn': ['app', 'deb']}]}
        path = self.tmp / 'sbom-amd64.cdx.json'
        path.write_text(json.dumps(sbom))
        line, note = upstream_source.module_notes({'tag': 'v0.9.3', 'go_scan': {'module_versions': scanned}}, [str(path)])
        self.assertIn('not provenance', note)
        return line

    def test_shipped_modules_are_compared_with_the_scanned_ones(self):
        good = {'github.com/bitxeno/atvloadly': 'v0.9.3+dirty', 'github.com/valyala/fasthttp': 'v1.55.0', 'stdlib': 'v1.27.5'}
        self.assertEqual(self.notes_for(good), '- Go modules in the amd64 binary: the same versions as in the scanned '
                                               'source (2 modules, built with Go 1.27.5).')
        for change, want in (({'github.com/valyala/fasthttp': 'v1.54.0'}, 'fasthttp v1.54.0 (scanned: v1.55.0)'),
                             ({'example.com/extra': 'v2.0.0'}, "example.com/extra v2.0.0 (scanned: not there)"),
                             ({'github.com/bitxeno/atvloadly': 'v0.9.2'}, 'it is v0.9.2, not v0.9.3')):
            line = self.notes_for({**good, **change})
            self.assertIn('differ from the scanned source', line)
            self.assertIn(want, line)

    def test_modules_that_cannot_be_compared_are_not_called_the_same(self):
        good = {'github.com/bitxeno/atvloadly': 'v0.9.3', 'github.com/valyala/fasthttp': 'v1.55.0'}
        for line in (self.notes_for(good, scanned=None), self.notes_for(good, name='usr/bin/other'),
                     self.notes_for({'github.com/valyala/fasthttp': 'v1.55.0'}),
                     upstream_source.module_notes({'go_scan': {'module_versions': self.SCANNED}}, ['/none/sbom-amd64.cdx.json'])[0]):
            self.assertIn('could not be compared', line)

    def test_provenance_per_platform(self):
        p = upstream_source.provenance(COMMIT, upstream_source.image_labels(image_index()))
        self.assertEqual(set(p.values()), {'label claims cc587dbe87fb, the scanned commit'})
        p = upstream_source.provenance(COMMIT, upstream_source.image_labels(image_index(arm64_rev='a' * 40)))
        self.assertEqual(p['linux/amd64'], 'label claims cc587dbe87fb, the scanned commit')
        self.assertEqual(p['linux/arm64'], 'label claims aaaaaaaaaaaa, NOT the scanned commit')
        p = upstream_source.provenance(COMMIT, upstream_source.image_labels(image_index(amd64_rev=None, arm64_rev='c')))
        self.assertEqual(p['linux/amd64'], 'no revision label')
        self.assertEqual(p['linux/arm64'], "label 'c' is too short to compare")
        p = upstream_source.provenance(COMMIT, upstream_source.image_labels(image_index(arm64_rev=COMMIT[:12])))
        self.assertEqual(p['linux/arm64'], 'label claims cc587dbe87fb, the scanned commit')
        self.assertEqual(set(upstream_source.provenance(COMMIT, None).values()), {'labels could not be read'})
        self.assertEqual(upstream_source.provenance(COMMIT, {'linux/amd64': COMMIT})['linux/arm64'],
                         'not in the pinned image')
        data, md = self.summarise(commit='cc587db')
        self.assertIn("the scanned commit 'cc587db' is not a full commit id", data['errors'])

    def test_release_notes(self):
        self.summarise()
        with redirect_stdout(io.StringIO()) as out:
            upstream_source.main(['release-notes', str(self.tmp / 'out.json')])
        notes = out.getvalue()
        self.assertNotIn('Incomplete', notes)
        self.assertIn('2 high, 1 moderate entries', notes)
        self.assertIn('1 called (GO-2026-0001), 1 imported but not called, 1 required only', notes)
        self.assertIn('linux/arm64: label claims cc587dbe87fb, the scanned commit', notes)
        self.summarise(go=None)
        with redirect_stdout(io.StringIO()) as out:
            upstream_source.main(['release-notes', str(self.tmp / 'out.json')])
        self.assertIn('**Incomplete:** govulncheck did not run', out.getvalue())
        with redirect_stdout(io.StringIO()) as out:
            upstream_source.main(['release-notes', str(self.tmp / 'missing.json')])
        self.assertIn('Not scanned', out.getvalue())

    def scan(self, **fail):
        """Runs the scan script with stand-ins for its tools. The scans have findings."""
        import subprocess
        bin_dir, data = self.tmp / 'bin', self.tmp / 'data'
        bin_dir.mkdir(exist_ok=True)
        data.mkdir(exist_ok=True)
        (data / 'npm.json').write_text(json.dumps(NPM_AUDIT))
        (data / 'go.json').write_text(GOVULNCHECK)
        (data / 'image.json').write_text(json.dumps(image_index()))
        (data / 'lock.json').write_text(json.dumps({'lockfileVersion': 3, 'packages': {
            '': {}, 'node_modules/axios': {'version': '1.6.0'}}}))
        stubs = {
            'git': f'''if [ "$3" = clone ]; then
              [ -z "$FAIL_CLONE" ] || exit 128
              for dir; do :; done
              mkdir -p "$dir/web/static" && cp {data}/lock.json "$dir/web/static/package-lock.json"
            else echo {COMMIT}; fi''',
            'npm': f'''[ "$1" = audit ] || exec echo 11.0.0
              [ -z "$FAIL_NPM" ] || {{ echo '{{"error": {{}}}}'; exit 1; }}
              cat {data}/npm.json; exit 1''',
            'go': f'''[ "$1" = install ] || exec echo go1.27.5
              mkdir -p "$GOBIN"
              printf '#!/bin/sh\\n[ -z "$FAIL_GO" ] || exit 1\\ncat {data}/go.json\\n' > "$GOBIN/govulncheck"
              chmod +x "$GOBIN/govulncheck"''',
            'docker': f'[ -z "$FAIL_IMAGE" ] && cat {data}/image.json'}
        for name, body in stubs.items():
            (bin_dir / name).write_text(f'#!/bin/sh\n{body}\n')
            (bin_dir / name).chmod(0o755)
        env = {'PATH': f'{bin_dir}:{os.environ["PATH"]}', **{k: '1' for k in fail}}
        proc = subprocess.run(['bash', str(ROOT / 'scripts' / 'scan-upstream-source.sh'), str(self.tmp / 'scan')],
                              env=env, capture_output=True, text=True)
        return proc.returncode, json.loads((self.tmp / 'scan' / 'upstream-source.json').read_text())

    def test_findings_pass_the_required_check(self):
        code, data = self.scan()
        self.assertEqual((code, data['errors']), (0, []))
        self.assertEqual(data['npm']['high'], 2)
        self.assertEqual([e['id'] for e in data['go'] if e['level'] == 'called'], ['GO-2026-0001'])

    def test_an_incomplete_scan_fails_the_required_check(self):
        for fail in ('FAIL_CLONE', 'FAIL_NPM', 'FAIL_GO', 'FAIL_IMAGE'):
            with self.subTest(fail):
                code, data = self.scan(**{fail: True})
                self.assertEqual(code, 1)
                self.assertTrue(data['errors'])
