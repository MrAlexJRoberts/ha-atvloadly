import itertools
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from support import ROOT, load

repo_tool = load('repo_tool', ROOT / 'scripts' / 'repo_tool.py')
security_monitor = load('security_monitor', ROOT / 'scripts' / 'security_monitor.py')


@unittest.skipUnless(shutil.which('jq') and shutil.which('bash'), 'needs jq and bash')
class TestIssuesJob(unittest.TestCase):

    def setUp(self):
        import yaml
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        w = yaml.safe_load((ROOT / '.github' / 'workflows' / 'security-scan.yml').read_text(encoding='utf-8'))
        self.script = next(st['run'] for st in w['jobs']['issues']['steps'] if st.get('name') == 'Plan and apply')
        (self.tmp / 'scripts').symlink_to(ROOT / 'scripts')
        (self.tmp / 'bin').mkdir()
        gh = self.tmp / 'bin' / 'gh'
        gh.write_text('#!/bin/bash\nif [[ "$1 $2" == "issue list" ]]; then cat "$EXISTING"; exit; fi\n'
                      'printf "%s\\n" "$(printf "%s|" "$@")" >> "$CALLS"\n'
                      'if [[ "$*" == *--body-file* ]]; then cat body.md >> "$BODIES"; fi\n')
        gh.chmod(0o755)

    def run_script(self, existing=()):
        (self.tmp / 'existing-issues.json').write_text(json.dumps(list(existing)))
        env = {**os.environ, 'PATH': f"{self.tmp / 'bin'}:{os.environ['PATH']}", 'EXISTING': str(self.tmp / 'existing-issues.json'),
               'CALLS': str(self.tmp / 'calls'), 'BODIES': str(self.tmp / 'bodies'), 'RELEASE': 'v0.7.1',
               'RUN_URL': 'https://example.com/run', 'GITHUB_STEP_SUMMARY': str(self.tmp / 'summary')}
        done = subprocess.run(['bash', '-e', '-c', self.script], cwd=self.tmp, env=env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        read = {n: (self.tmp / n).read_text() if (self.tmp / n).exists() else '' for n in ('calls', 'bodies')}
        return [c for c in read['calls'].splitlines() if c.startswith('issue|')], read['bodies']

    def test_a_scan_job_that_left_no_report_is_reported_and_closes_nothing(self):
        # actions/download-artifact leaves no folder.
        item = {'id': 'CVE-1', 'pkg': 'nginx', 'package': 'nginx', 'severity': 'HIGH', 'installed': '1', 'fixed': '',
                'origin': 'app', 'fix_source': '', 'arches': ['amd64'], 'parts': ['amd64']}
        body = f'<!-- security-monitor:wrapper -->\n{security_monitor.items_comment([item])}'
        calls, bodies = self.run_script([{'number': 4, 'title': 't', 'body': body}])
        self.assertTrue(any(c.startswith('issue|create|') and 'is incomplete' in c for c in calls), calls)
        self.assertFalse([c for c in calls if c.startswith('issue|close|')], calls)
        self.assertIn('the scan job failed before it finished', bodies)

    def test_half_a_report_counts_as_a_failed_scan(self):
        (self.tmp / 'monitor').mkdir()
        (self.tmp / 'monitor' / 'monitor.json').write_text('{"release": "v0.7.1", "rebuild": [')
        calls, bodies = self.run_script()
        self.assertEqual([c.split('|')[1] for c in calls], ['create'], calls)
        self.assertIn('the scan job failed before it finished', bodies)

    def test_an_update_that_adds_findings_edits_and_comments(self):
        def item(vid):
            return {'id': vid, 'pkg': 'nginx', 'package': 'nginx', 'severity': 'HIGH', 'installed': '1', 'fixed': '',
                    'origin': 'app', 'fix_source': '', 'new': True, 'arches': ['amd64'], 'parts': ['amd64']}
        m = {'release': 'v0.7.1', 'date': '2026-12-23', 'rebuild': [], 'wrapper': [item('CVE-1'), item('CVE-2')], 'assess': [],
             'tag': [], 'errors': [], 'images': {}, 'parts_complete': dict.fromkeys(
                 ('amd64', 'aarch64', 'source', 'assessments', 'bundle', 'tags'), True)}
        (self.tmp / 'monitor').mkdir()
        (self.tmp / 'monitor' / 'monitor.json').write_text(json.dumps(m))
        body = f"<!-- security-monitor:wrapper -->\n{security_monitor.items_comment([item('CVE-1')])}"
        calls, _ = self.run_script([{'number': 4, 'title': 't', 'body': body}])
        self.assertEqual([c.split('|')[1:3] for c in calls], [['edit', '4'], ['comment', '4']], calls)
        self.assertIn('New on this list: CVE-2 (nginx). (https://example.com/run)', calls[1])


class TestDeviceTestForm(unittest.TestCase):
    def test_github_accepts_it(self):
        # GitHub hides a form it can't read, without an error.
        import yaml
        form = yaml.safe_load((ROOT / '.github' / 'ISSUE_TEMPLATE' / 'device-test.yml').read_text(encoding='utf-8'))
        self.assertTrue(all(isinstance(form[k], str) and form[k] for k in ('name', 'description', 'title')))
        fields = [f for f in form['body'] if f['type'] != 'markdown']
        ids = [f['id'] for f in fields]
        self.assertEqual(len(ids), len(set(ids)))
        for f in fields:
            self.assertIn(f['type'], ('input', 'textarea', 'dropdown', 'checkboxes'), f['id'])
            self.assertTrue(f['attributes']['label'], f['id'])
        labels = [o['label'] for f in fields if f['type'] == 'checkboxes' for o in f['attributes']['options']]
        self.assertEqual(len(labels), len(set(labels)))


class TestWorkflowSecurity(unittest.TestCase):

    # Which jobs may hold each write permission, as workflow:job.
    WRITERS = {
        'id-token': {'build.yml:build', 'publish.yml:build-amd64', 'publish.yml:build-aarch64'},
        'attestations': {'build.yml:build', 'publish.yml:build-amd64', 'publish.yml:build-aarch64'},
        'packages': {'build.yml:build', 'publish.yml:build-amd64', 'publish.yml:build-aarch64', 'publish.yml:promote'},
        'contents': {'publish.yml:release', 'upstream.yml:propose'},
        'pull-requests': {'upstream.yml:propose'},
        'issues': {'security-scan.yml:issues'},
        'security-events': {'codeql.yml:analyze'},
    }
    # Pushes the update branch.
    PUSHERS = {'upstream.yml:propose'}
    BUILD_ACTIONS = {'actions/checkout', 'docker/setup-qemu-action', 'docker/setup-buildx-action',
                     'docker/login-action', 'docker/build-push-action', 'actions/attest'}

    @classmethod
    def setUpClass(cls):
        import yaml
        cls.workflows = {}
        for path in sorted((ROOT / '.github' / 'workflows').glob('*.yml')):
            text = path.read_text(encoding='utf-8')
            data = yaml.safe_load(text)
            data['on'] = data.pop(True, data.get('on'))  # PyYAML reads "on" as true
            cls.workflows[path.name] = (text, data)

    def jobs(self):
        for name, (_, w) in self.workflows.items():
            for job_id, job in (w.get('jobs') or {}).items():
                yield name, job_id, job

    def test_actions_are_pinned_to_commits(self):
        for name, (text, _) in self.workflows.items():
            for m in re.finditer(r'^\s*(?:-\s*)?uses:\s*(\S+)(.*)$', text, re.M):
                ref, rest = m.group(1), m.group(2)
                if ref.startswith('./'):
                    continue
                self.assertRegex(ref, r'^[\w.-]+/[\w./-]+@[0-9a-f]{40}$', f'{name}: {ref} is not pinned to a commit')
                self.assertRegex(rest, r'#\s*v\d', f'{name}: {ref} has no version comment')

    def test_top_level_permissions_are_read_only(self):
        for name, (_, w) in self.workflows.items():
            triggers = w['on'] if isinstance(w['on'], dict) else {w['on']: None}
            if set(triggers) == {'workflow_call'}:
                continue
            self.assertEqual(w.get('permissions'), {'contents': 'read'}, name)
            self.assertNotIn('pull_request_target', triggers, name)

    def test_write_permissions_only_where_needed(self):
        seen = {perm: set() for perm in self.WRITERS}
        for name, job_id, job in self.jobs():
            for perm, level in (job.get('permissions') or {}).items():
                if level == 'write':
                    self.assertIn(perm, self.WRITERS, f'{name}:{job_id} has {perm}: write')
                    self.assertIn(f'{name}:{job_id}', self.WRITERS[perm], f'{name}:{job_id} has {perm}: write')
                    seen[perm].add(f'{name}:{job_id}')
        self.assertEqual(seen, self.WRITERS)

    def test_checkouts_drop_their_credentials(self):
        for name, job_id, job in self.jobs():
            for step in job.get('steps') or []:
                if str(step.get('uses', '')).startswith('actions/checkout@'):
                    keep = (step.get('with') or {}).get('persist-credentials', True)
                    if f'{name}:{job_id}' in self.PUSHERS:
                        self.assertNotEqual(keep, False, f'{name}:{job_id} needs its credentials to push')
                    else:
                        self.assertIs(keep, False, f'{name}:{job_id} keeps its checkout credentials')

    def test_event_data_never_goes_straight_into_a_script(self):
        for name, job_id, job in self.jobs():
            for step in job.get('steps') or []:
                script = step.get('run') or ''
                for m in re.finditer(r'\$\{\{(.*?)\}\}', script):
                    self.assertNotRegex(m.group(1), r'github\.(event|head_ref)|inputs\.',
                                        f'{name}:{job_id} puts {m.group(0)} into a script; pass it in env')

    def test_publish_only_from_main(self):
        _, w = self.workflows['publish.yml']
        self.assertEqual(set(w['on']), {'push', 'workflow_dispatch'})
        self.assertEqual(w['on']['push']['branches'], ['main'])
        first = w['jobs']['prepare']['steps'][0]
        self.assertEqual(first['if'], "github.ref != 'refs/heads/main'")
        self.assertIn('exit 1', first['run'])
        for job_id, job in w['jobs'].items():
            if job_id != 'prepare':
                self.assertIn('prepare', job.get('needs', []), f'{job_id} must wait for the main check')
        for job_id in ('promote', 'release'):
            self.assertEqual(w['jobs'][job_id].get('environment'), 'release', job_id)

    def test_promotion_verifies_the_build_provenance(self):
        _, w = self.workflows['publish.yml']
        script = '\n'.join(st.get('run', '') for st in w['jobs']['promote']['steps'])
        self.assertIn('gh attestation verify', script)
        for flag in ('--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/build.yml"',
                     '--source-ref refs/heads/main', '--source-digest "$GITHUB_SHA"', '--deny-self-hosted-runners'):
            self.assertIn(flag, script)
        self.assertLess(script.index('gh attestation verify'), script.index('imagetools create'))
        existing = script[script.index('if [[ "$current" != missing ]]'):script.index('built="BUILT_')]
        self.assertIn('--source-digest "$rev"', existing)
        self.assertIn('if [[ "$attested" == yes ]]', existing)
        self.assertIn('expects-attestation "$VERSION"', script)
        release = '\n'.join(st.get('run', '') for st in w['jobs']['release']['steps'])
        self.assertIn('not creating the release', release)

    def test_which_versions_must_be_attested(self):
        self.assertFalse(repo_tool.expects_attestation('0.7.0'))
        self.assertFalse(repo_tool.expects_attestation('0.6.9'))
        self.assertTrue(repo_tool.expects_attestation('0.7.1'))
        self.assertTrue(repo_tool.expects_attestation('1.0.0'))
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.expects_attestation('v0.7.1')

    def pull_request_checks(self):
        def names(job):
            name = job.get('name', '')
            if '${{' not in name:
                return [name]
            matrix = (job.get('strategy') or {}).get('matrix', {})
            include = matrix.get('include') or [dict(zip(matrix, values)) for values in itertools.product(*matrix.values())]
            out = []
            for entry in include:
                expanded = re.sub(r'\$\{\{\s*matrix\.(\w+)\s*\}\}', lambda m: str(entry[m.group(1)]), name)
                out.append(expanded)
            self.assertTrue(out and all('${{' not in n for n in out), f'cannot expand the check name {name!r}')
            return out
        checks = set()
        jobs = [job for _, w in self.workflows.values() if 'pull_request' in w['on'] for job in w['jobs'].values()]
        for job in jobs:
            called = job.get('uses', '')
            if called.startswith('./.github/workflows/'):
                inner = self.workflows[called.rsplit('/', 1)[1]][1]['jobs']
                checks |= {f"{job['name']} / {n}" for j in inner.values() for n in names(j)}
            else:
                checks |= set(names(job))
        return checks

    def test_required_checks_run_on_pull_requests(self):
        # A required check that no job reports leaves every pull request waiting.
        ruleset = json.loads((ROOT / '.github' / 'rulesets' / 'main.json').read_text(encoding='utf-8'))
        required = {c['context'] for r in ruleset['rules'] if r['type'] == 'required_status_checks'
                    for c in r['parameters']['required_status_checks']}
        self.assertLessEqual(required, self.pull_request_checks())
        for check in ('Blueprint / Home Assistant (recent)', 'Blueprint / Setup guide',
                      'Security lint / Bandit', 'Security lint / Gitleaks', 'Analyse (python)', 'Analyse (actions)'):
            self.assertIn(check, required)
        self.assertFalse(any(r['type'] == 'pull_request' and r['parameters'].get('required_approving_review_count')
                             for r in ruleset['rules']), 'the ruleset must not require approvals')
        self.assertIn('Upstream source / Dependency report', required)

    def test_only_codeql_alerts_block_merging(self):
        # Trivy's findings are mostly upstream's, so they must not.
        ruleset = json.loads((ROOT / '.github' / 'rulesets' / 'main.json').read_text(encoding='utf-8'))
        self.assertEqual([r['parameters'] for r in ruleset['rules'] if r['type'] == 'code_scanning'], [
            {'code_scanning_tools': [{'tool': 'CodeQL', 'security_alerts_threshold': 'high_or_higher',
                                      'alerts_threshold': 'errors'}]}])

    def test_the_build_job_runs_nothing_else(self):
        _, w = self.workflows['build.yml']
        steps = w['jobs']['build']['steps']
        used = {st['uses'].split('@')[0] for st in steps if 'uses' in st}
        self.assertEqual(used, self.BUILD_ACTIONS)
        attest = next(st for st in steps if st.get('uses', '').startswith('actions/attest@'))
        self.assertEqual(attest['with']['subject-digest'], '${{ steps.push.outputs.digest }}')
        self.assertIs(attest['with']['push-to-registry'], True)
        push = next(st for st in steps if st.get('id') == 'push')
        self.assertIs(push['with']['no-cache'], True)
        self.assertIs(push['with']['provenance'], False)
        _, image = self.workflows['image.yml']
        self.assertEqual(image['jobs']['image']['permissions'], {'contents': 'read', 'packages': 'read'})
