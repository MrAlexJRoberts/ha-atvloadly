#!/usr/bin/env python3
"""Unit tests for the repository's Python tools. Run: python3 -I tests/unit/test_python.py"""
import base64
import datetime
import hashlib
import html
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

# Importing the scripts must not leave __pycache__ folders in the app directory.
sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


repo_tool = load('repo_tool', ROOT / 'scripts' / 'repo_tool.py')
render = load('render_runtime_config', ROOT / 'atvloadly' / 'render-runtime-config.py')
ingress = load('ingress_check', ROOT / 'tests' / 'integration' / 'ingress_check.py')
mcp_check = load('mcp_check', ROOT / 'tests' / 'integration' / 'mcp_check.py')
http_health = load('http_health', ROOT / 'atvloadly' / 'http-health.py')
check_backend = load('check_backend', ROOT / 'atvloadly' / 'check-backend.py')
trivy_report = load('trivy_report', ROOT / 'scripts' / 'trivy_report.py')
upstream_source = load('upstream_source', ROOT / 'scripts' / 'upstream_source.py')
security_monitor = load('security_monitor', ROOT / 'scripts' / 'security_monitor.py')

NEW_DIGEST = 'sha256:' + 'a' * 64
SOCKET = '/run/atvloadly-backend/atvloadly.sock'


def load_migration_helper():
    """The Python helper embedded in migrate-local-to-repo.sh, as a module."""
    import re
    import types
    text = (ROOT / 'scripts' / 'migrate-local-to-repo.sh').read_text(encoding='utf-8')
    m = re.search(r"<<'IN_HELPER'\n(.*?)\nIN_HELPER\n", text, re.S)
    module = types.ModuleType('migrate_helper')
    exec(compile(m.group(1), 'migrate-local-to-repo.sh (helper)', 'exec'), module.__dict__)
    return module


migrate = load_migration_helper()


class RepoCopy(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        for name in ('atvloadly', 'scripts', 'blueprints'):
            shutil.copytree(ROOT / name, self.tmp / name)
        for name in ('README.md', 'repository.yaml'):
            shutil.copy2(ROOT / name, self.tmp / name)

    def text(self, rel):
        return (self.tmp / rel).read_text(encoding='utf-8')


class TestRepoTool(RepoCopy):
    def test_current_upstream_is_pinned(self):
        tag, digest = repo_tool.current_upstream(self.tmp)
        self.assertRegex(tag, r'^v\d+\.\d+\.\d+$')
        self.assertRegex(digest, r'^sha256:[0-9a-f]{64}$')

    def test_bump_upstream_updates_dockerfile_version_and_changelog(self):
        before = repo_tool.app_version(self.tmp)
        old_tag, _ = repo_tool.current_upstream(self.tmp)
        version = repo_tool.bump_upstream('v9.9.9', NEW_DIGEST, date='2027-01-02', root=self.tmp)
        self.assertEqual(version, '%d.%d.%d' % (before[0], before[1], before[2] + 1))
        self.assertEqual(repo_tool.current_upstream(self.tmp), ('v9.9.9', NEW_DIGEST))
        self.assertIn(f'version: "{version}"', self.text('atvloadly/config.yaml'))
        changelog = self.text('atvloadly/CHANGELOG.md')
        self.assertTrue(changelog.startswith(f'# Changelog\n\n## {version} — 2027-01-02\n'))
        self.assertIn(f'Upstream atvloadly v9.9.9', changelog)
        self.assertIn(f'Previously {old_tag}', changelog)
        # The rest of the Dockerfile is untouched.
        self.assertEqual(self.text('atvloadly/Dockerfile').count('FROM '), 1)

    def test_bump_upstream_is_idempotent(self):
        repo_tool.bump_upstream('v9.9.9', NEW_DIGEST, root=self.tmp)
        snapshot = {p: self.text(p) for p in ('atvloadly/Dockerfile', 'atvloadly/config.yaml', 'atvloadly/CHANGELOG.md')}
        self.assertIsNone(repo_tool.bump_upstream('v9.9.9', NEW_DIGEST, root=self.tmp))
        for path, content in snapshot.items():
            self.assertEqual(self.text(path), content, path)

    def test_bump_upstream_rejects_bad_input_without_writing(self):
        before = {p: self.text(p) for p in ('atvloadly/Dockerfile', 'atvloadly/config.yaml', 'atvloadly/CHANGELOG.md')}
        for tag, digest in (('9.9.9', NEW_DIGEST), ('v9.9.9', 'sha256:xyz'), ('v9.9.9;rm', NEW_DIGEST)):
            with self.assertRaises(repo_tool.ToolError):
                repo_tool.bump_upstream(tag, digest, root=self.tmp)
        for path, content in before.items():
            self.assertEqual(self.text(path), content, path)

    def test_bump_version(self):
        major, minor, patch = repo_tool.app_version(self.tmp)
        self.assertEqual(repo_tool.next_version((1, 2, 3), 'patch'), (1, 2, 4))
        self.assertEqual(repo_tool.next_version((1, 2, 3), 'minor'), (1, 3, 0))
        self.assertEqual(repo_tool.next_version((1, 2, 3), 'major'), (2, 0, 0))
        self.assertEqual(repo_tool.next_version((1, 2, 3), '1.10.0'), (1, 10, 0))
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.next_version((1, 2, 3), '1.2.3')
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.next_version((1, 2, 3), 'latest')
        repo_tool.set_version((major, minor + 1, 0), self.tmp)
        self.assertEqual(repo_tool.app_version(self.tmp), (major, minor + 1, 0))

    def test_set_repository(self):
        url, image, slug = repo_tool.set_repository('Some-Owner', 'my-repo', self.tmp)
        self.assertEqual(url, 'https://github.com/Some-Owner/my-repo')
        self.assertEqual(image, 'ghcr.io/some-owner/atvloadly-haos-{arch}')
        expected_hash = hashlib.sha1(url.lower().encode()).hexdigest()[:8]
        self.assertEqual(slug, f'{expected_hash}_atvloadly')
        config = self.text('atvloadly/config.yaml')
        self.assertIn(f'url: "{url}"', config)
        self.assertIn(f'image: "{image}"', config)
        self.assertIn(f'url: "{url}"', self.text('repository.yaml'))
        readme = self.text('README.md')
        self.assertIn(f'app={slug}&repository_url={url}', readme)
        self.assertEqual(readme.count('<!-- repo-links:start -->'), 1)
        # The blueprint and its import link point at the new repository.
        blueprint_page = f'{url}/blob/main/{repo_tool.BLUEPRINT}'
        self.assertIn(urllib.parse.urlencode({'blueprint_url': blueprint_page}), readme)
        self.assertNotIn('MrAlexJRoberts', readme.split('<!-- blueprint-link:start -->')[1].split('<!-- blueprint-link:end -->')[0])
        blueprint = self.text(repo_tool.BLUEPRINT)
        self.assertIn(f'\n  source_url: {blueprint_page}\n', blueprint)
        self.assertIn('\n  author: Some-Owner\n', blueprint)
        # Running it again gives the same result.
        repo_tool.set_repository('Some-Owner', 'my-repo', self.tmp)
        self.assertEqual(self.text('README.md'), readme)
        self.assertEqual(self.text(repo_tool.BLUEPRINT), blueprint)
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.set_repository('bad owner', 'repo', self.tmp)

    def test_changelog_section(self):
        version = '%d.%d.%d' % repo_tool.app_version(self.tmp)
        section = repo_tool.changelog_section(version, self.tmp)
        self.assertTrue(section.startswith(f'## {version} '))
        self.assertNotIn('\n## ', section)
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.changelog_section('0.0.0', self.tmp)

    def test_cli_reports_errors_without_traceback(self):
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            code = repo_tool.main(['bump-version', 'not-a-version'])
        self.assertEqual(code, 1)
        self.assertIn('repo_tool:', err.getvalue())


class TestCheckRelease(RepoCopy):
    """check-release against a throwaway git repository with release tags."""

    def git(self, *args):
        import subprocess
        subprocess.run(['git', '-C', str(self.tmp), *args], check=True, capture_output=True)

    def setUp(self):
        super().setUp()
        self.git('init', '-q')
        self.git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'empty')
        self.git('add', '-A')
        self.git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'release')
        self.version = '%d.%d.%d' % repo_tool.app_version(self.tmp)
        self.git('tag', f'v{self.version}')

    def edit(self, rel, append):
        path = self.tmp / rel
        path.write_text(path.read_text(encoding='utf-8') + append, encoding='utf-8')

    def bump(self):
        new = repo_tool.set_version(repo_tool.next_version(repo_tool.app_version(self.tmp), 'patch'), self.tmp)
        changelog = self.tmp / 'atvloadly' / 'CHANGELOG.md'
        text = changelog.read_text(encoding='utf-8')
        changelog.write_text(text.replace('# Changelog\n\n', f'# Changelog\n\n## {new} — 2026-12-17\n\n- x\n\n', 1),
                             encoding='utf-8')
        return new

    def test_unchanged_release_passes(self):
        self.assertIn('already released', repo_tool.check_release(self.tmp))

    def test_current_upstream_as_of_a_release_tag(self):
        released = repo_tool.current_upstream(self.tmp)
        new_digest = 'sha256:' + 'f' * 64
        repo_tool.bump_upstream('v9.9.9', new_digest, root=self.tmp)
        self.assertEqual(repo_tool.current_upstream(self.tmp), ('v9.9.9', new_digest))
        # The daily scan of a release reads that release's pin, not the working tree's.
        self.assertEqual(repo_tool.current_upstream(self.tmp, ref=f'v{self.version}'), released)
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.current_upstream(self.tmp, ref='v0.0.0-missing')

    def test_documentation_change_needs_no_bump(self):
        self.edit('atvloadly/DOCS.md', '\nMore docs.\n')
        self.assertIn('only documentation changed', repo_tool.check_release(self.tmp))

    def test_runtime_change_without_bump_fails(self):
        self.edit('atvloadly/run-haos.sh', '\n# change\n')
        with self.assertRaisesRegex(repo_tool.ToolError, 'atvloadly/run-haos.sh'):
            repo_tool.check_release(self.tmp)

    def test_translation_change_without_bump_fails(self):
        self.edit('atvloadly/translations/en.yaml', '\n')
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.check_release(self.tmp)

    def test_runtime_change_with_bump_passes(self):
        self.edit('atvloadly/run-haos.sh', '\n# change\n')
        new = self.bump()
        self.assertIn(f'{new}: new release', repo_tool.check_release(self.tmp))

    def test_bump_without_changelog_entry_fails(self):
        repo_tool.set_version(repo_tool.next_version(repo_tool.app_version(self.tmp), 'patch'), self.tmp)
        with self.assertRaisesRegex(repo_tool.ToolError, 'CHANGELOG.md must start'):
            repo_tool.check_release(self.tmp)

    def test_version_below_latest_tag_fails(self):
        major, minor, patch = repo_tool.app_version(self.tmp)
        self.git('tag', f'v{major}.{minor + 1}.0')
        with self.assertRaisesRegex(repo_tool.ToolError, 'lower than the latest release'):
            repo_tool.check_release(self.tmp)


class TestPackageLocal(RepoCopy):
    def test_reproducible_without_the_image_line(self):
        import tarfile
        (self.tmp / 'atvloadly' / '__pycache__').mkdir()
        (self.tmp / 'atvloadly' / '__pycache__' / 'x.pyc').write_bytes(b'x')
        os.chmod(self.tmp / 'atvloadly' / 'run-haos.sh', 0o755)
        first, digest = repo_tool.package_local(self.tmp / 'out1', self.tmp)
        second, digest2 = repo_tool.package_local(self.tmp / 'out2', self.tmp)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(digest, digest2)
        self.assertEqual(digest, hashlib.sha256(first.read_bytes()).hexdigest())
        version = '%d.%d.%d' % repo_tool.app_version(self.tmp)
        self.assertEqual(first.name, f'Apple-TV-App-Manager-v{version}-local.tar.gz')
        with tarfile.open(first) as tar:
            names = tar.getnames()
            config = tar.extractfile('atvloadly/config.yaml').read().decode()
            run = tar.getmember('atvloadly/run-haos.sh')
            members = tar.getmembers()
        self.assertNotIn('image:', config)
        self.assertEqual(config, self.text('atvloadly/config.yaml').replace(
            next(l for l in self.text('atvloadly/config.yaml').splitlines(True) if l.startswith('image: ')), ''))
        self.assertFalse(any('__pycache__' in n for n in names))
        self.assertEqual(run.mode, 0o755)
        self.assertTrue(all(m.uid == 0 and m.gid == 0 and m.mtime == repo_tool.PACKAGE_MTIME for m in members))

    def test_refuses_a_config_without_an_image_line(self):
        config = self.tmp / 'atvloadly' / 'config.yaml'
        config.write_text(''.join(l for l in config.read_text().splitlines(True) if not l.startswith('image: ')))
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.package_local(self.tmp / 'out', self.tmp)


class TestSyncDocs(RepoCopy):
    def setUp(self):
        super().setUp()
        shutil.copytree(ROOT / 'docs', self.tmp / 'docs')

    def test_in_sync(self):
        self.assertFalse(repo_tool.sync_docs(self.tmp, check=True))

    def test_out_of_date_copy_is_caught_and_fixed(self):
        readme = self.tmp / 'README.md'
        readme.write_text(readme.read_text(encoding='utf-8') + '\nNew <line> & more.\n', encoding='utf-8')
        with self.assertRaisesRegex(repo_tool.ToolError, 'out-of-date copy'):
            repo_tool.sync_docs(self.tmp, check=True)
        self.assertTrue(repo_tool.sync_docs(self.tmp))
        self.assertIn('New &lt;line&gt; &amp; more.', self.text('docs/index.html'))
        self.assertFalse(repo_tool.sync_docs(self.tmp, check=True))

    def test_set_repository_keeps_the_copy_in_sync(self):
        repo_tool.set_repository('someone', 'fork', self.tmp)
        self.assertFalse(repo_tool.sync_docs(self.tmp, check=True))


class TestRegistryAndRelease(unittest.TestCase):
    """repo_tool's registry lookup, release check and upstream update plan."""
    D1, D2 = 'sha256:' + '1' * 64, 'sha256:' + '2' * 64
    PINNED = ('v0.9.3', 'sha256:' + 'a' * 64)

    @staticmethod
    def docker(results, labels=None):
        """A stand-in for subprocess.run: results maps a ref to (code, stdout, stderr) for a plain
        inspect; labels maps a ref to the Labels its config inspect returns."""
        import subprocess

        def run(argv, capture_output, text):
            ref = argv[-1]
            if '--format' in argv:
                if labels is None or ref not in labels:
                    return subprocess.CompletedProcess(argv, 1, '', 'ERROR: not found')
                return subprocess.CompletedProcess(argv, 0, json.dumps({'architecture': 'amd64',
                                                                        'config': {'Labels': labels[ref]}}), '')
            code, out, err = results[ref]
            return subprocess.CompletedProcess(argv, code, out, err)
        return run

    def inspect_ok(self, digest):
        return (0, f'Name:      x\nMediaType: application/vnd.oci.image.manifest.v1+json\nDigest:    {digest}\n', '')

    def test_image_state(self):
        run = self.docker({
            'img:1': self.inspect_ok(self.D1),
            'img:missing': (1, '', 'ERROR: ghcr.io/o/img:missing: not found'),
            'img:unknown': (1, '', 'ERROR: failed to resolve: MANIFEST_UNKNOWN: manifest unknown'),
            'img:denied': (1, '', 'ERROR: unexpected status from HEAD request: 403 Forbidden: denied'),
            'img:network': (1, '', 'ERROR: dial tcp: lookup ghcr.io: i/o timeout'),
            'img:nodigest': (0, 'Name: x\n', ''),
        })
        self.assertEqual(repo_tool.image_state('img:1', run), self.D1)
        self.assertIsNone(repo_tool.image_state('img:missing', run))
        self.assertIsNone(repo_tool.image_state('img:unknown', run))
        # Anything else must never read as "missing", or a published tag
        # could be overwritten.
        for ref in ('img:denied', 'img:network', 'img:nodigest'):
            with self.assertRaises(repo_tool.ToolError, msg=ref):
                repo_tool.image_state(ref, run)

    def evidence(self, digests, skip=(), report_of=None, sbom_of=None, complete=True):
        """A scan folder as the release job downloads it."""
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for arch, digest in digests.items():
            ref = f'ghcr.io/o/app-{arch}@{digest}'
            files = {
                f'scan-{arch}.json': {'schema': 1, 'arch': arch, 'image': ref, 'complete': complete},
                f'vulnerabilities-{arch}.json': {'SchemaVersion': 2, 'ArtifactName': (report_of or {}).get(arch, ref)},
                f'sbom-{arch}.cdx.json': {'bomFormat': 'CycloneDX',
                                          'metadata': {'component': {'name': (sbom_of or {}).get(arch, ref)}}},
            }
            for name, doc in files.items():
                if name not in skip:
                    (d / name).write_text(json.dumps(doc))
        return d

    def release_run(self, version='1.0.0', revision='c' * 40):
        tags = {'ghcr.io/o/app-amd64:1.0.0': self.inspect_ok(self.D1),
                'ghcr.io/o/app-aarch64:1.0.0': self.inspect_ok(self.D2)}
        labels = {f'ghcr.io/o/app-{a}@{d}': {'org.opencontainers.image.version': version,
                                             'org.opencontainers.image.revision': revision}
                  for a, d in (('amd64', self.D1), ('aarch64', self.D2))}
        return self.docker(tags, labels)

    def test_release_images(self):
        notes = repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0',
                                         self.evidence({'amd64': self.D1, 'aarch64': self.D2}), 'c' * 40,
                                         self.release_run())
        self.assertIn(f'- amd64: `ghcr.io/o/app-amd64@{self.D1}`, built from commit cccccccccccc', notes)
        self.assertIn(f'- aarch64: `ghcr.io/o/app-aarch64@{self.D2}`', notes)
        # A re-run that reuses an image built from an earlier commit says so.
        notes = repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0',
                                         self.evidence({'amd64': self.D1, 'aarch64': self.D2}), 'd' * 40,
                                         self.release_run())
        self.assertIn('an earlier commit of this version', notes)

    def test_release_images_refuses_a_scan_of_another_build(self):
        # HA-04: a re-run rebuilt amd64, but the version tag kept the old digest.
        with self.assertRaises(repo_tool.ToolError) as cm:
            repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0', self.evidence({'amd64': self.D2, 'aarch64': self.D2}),
                                     run=self.release_run())
        self.assertIn('the amd64 scan is of', str(cm.exception))

    def test_release_images_checks_the_attached_evidence(self):
        # R-04: the full reports and SBOMs must be there and of the same digest.
        both = {'amd64': self.D1, 'aarch64': self.D2}
        cases = {
            'missing report': self.evidence(both, skip={'vulnerabilities-aarch64.json'}),
            'missing SBOM': self.evidence(both, skip={'sbom-amd64.cdx.json'}),
            'missing summary': self.evidence(both, skip={'scan-aarch64.json'}),
            'report of another image': self.evidence(both, report_of={'amd64': f'ghcr.io/o/app-amd64@{self.D2}'}),
            'SBOM of another image': self.evidence(both, sbom_of={'aarch64': 'ghcr.io/o/other:latest'}),
            'incomplete scan': self.evidence(both, complete=False),
        }
        for name, folder in cases.items():
            with self.assertRaises(repo_tool.ToolError, msg=name):
                repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0', folder, run=self.release_run())
        with self.assertRaises(repo_tool.ToolError) as cm:
            repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0', self.evidence(both),
                                     run=self.release_run(version='0.9.9'))
        self.assertIn("labelled version '0.9.9'", str(cm.exception))

    def test_release_images_needs_both_tags(self):
        run = self.docker({'ghcr.io/o/app-amd64:1.0.0': self.inspect_ok(self.D1),
                           'ghcr.io/o/app-aarch64:1.0.0': (1, '', 'not found')})
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0', self.evidence({'amd64': self.D1, 'aarch64': self.D2}),
                                     run=run)

    def plan(self, tag, digest, branch_pin=None, prs=()):
        return repo_tool.plan_upstream_update(tag, digest, *self.PINNED, branch_pin, list(prs))

    def test_upstream_plan(self):
        new = ('v0.9.4', self.D1)
        pin = 'v0.9.4@' + self.D1
        self.assertEqual(self.plan(*self.PINNED)[0], 'none')
        self.assertEqual(self.plan(*new)[0], 'create')
        # A pushed branch whose pull request was never opened (HA-09).
        self.assertEqual(self.plan(*new, branch_pin=pin)[0], 'open-pr')
        self.assertEqual(self.plan(*new, branch_pin=pin, prs=[{'number': 7, 'state': 'OPEN'}])[0], 'ensure-ci')
        action, message = self.plan(*new, branch_pin=pin, prs=[{'number': 7, 'state': 'CLOSED'}])
        self.assertEqual(action, 'skip')
        self.assertIn('#7', message)
        self.assertEqual(self.plan(*new, branch_pin=pin, prs=[{'number': 7, 'state': 'MERGED'}])[0], 'skip')
        with self.assertRaises(repo_tool.ToolError):
            self.plan(*new, branch_pin='unreadable')
        # Never a downgrade.
        self.assertEqual(self.plan('v0.9.2', self.D1)[0], 'skip')
        self.assertEqual(self.plan('v0.10.0', self.D1)[0], 'create')

    def test_upstream_plan_checks_the_pin_before_the_pull_request(self):
        # R-05: an open pull request used to be trusted before the branch pin
        # was compared with the proposed image.
        pr = [{'number': 7, 'state': 'OPEN'}]
        with self.assertRaises(repo_tool.ToolError):
            self.plan('v0.9.4', self.D1, branch_pin='v0.9.4@' + self.D2, prs=pr)
        with self.assertRaises(repo_tool.ToolError):
            self.plan('v0.9.4', self.D1, branch_pin='unreadable', prs=[{'number': 7, 'state': 'CLOSED'}])
        with self.assertRaises(repo_tool.ToolError):
            self.plan('v0.9.4', self.D1, branch_pin=None, prs=pr)  # open PR, branch gone

    def test_ci_plan(self):
        head, older = 'a' * 40, 'b' * 40
        runs = lambda *r: [dict(zip(('headSha', 'status', 'conclusion', 'url'), x)) for x in r]
        self.assertEqual(repo_tool.plan_ci(head, [])[0], 'dispatch')
        # A run on an older commit doesn't count for the current head.
        self.assertEqual(repo_tool.plan_ci(head, runs((older, 'completed', 'success', 'u')))[0], 'dispatch')
        self.assertEqual(repo_tool.plan_ci(head, runs((head, 'in_progress', '', 'u')))[0], 'running')
        self.assertEqual(repo_tool.plan_ci(head, runs((head, 'completed', 'success', 'u')))[0], 'ok')
        for conclusion in ('failure', 'cancelled', 'timed_out'):
            action, message = repo_tool.plan_ci(head, runs((head, 'completed', conclusion, 'https://x/run/1')))
            self.assertEqual(action, 'failed', conclusion)
            self.assertIn('https://x/run/1', message)
        # The newest run for the head decides.
        self.assertEqual(repo_tool.plan_ci(head, runs((head, 'completed', 'success', 'u'),
                                                      (head, 'completed', 'failure', 'u')))[0], 'ok')
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.plan_ci('', [])

    def test_upstream_plan_same_tag_new_digest(self):
        # Upstream re-published the pinned tag: a new branch of its own, even
        # if the branch for the old digest is still around.
        self.assertEqual(self.plan('v0.9.3', self.D2)[0], 'create')
        self.assertNotEqual(repo_tool.upstream_branch('v0.9.3', self.D2),
                            repo_tool.upstream_branch(*self.PINNED))
        self.assertEqual(repo_tool.upstream_branch('v0.9.3', self.D2), 'upstream/atvloadly-v0.9.3-222222222222')

    def test_upstream_plan_rejects_bad_input(self):
        for args in (('0.9.4', self.D1), ('v0.9.4', 'sha256:abc'), ('v0.9.4;x', self.D1)):
            with self.assertRaises(repo_tool.ToolError):
                self.plan(*args)


class TestRenderRuntimeConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_main(self, source_text, mcp='false', token=None, listen_socket=SOCKET):
        src, dst = self.tmp / 'config.yaml', self.tmp / 'runtime.yaml'
        src.write_text(source_text, encoding='utf-8')
        env = dict(os.environ)
        env.pop('ATV_MCP_TOKEN', None)
        if token is not None:
            env['ATV_MCP_TOKEN'] = token
        err, out = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stderr(err), redirect_stdout(out):
            code = render.main([str(src), str(dst), '--listen-socket', listen_socket, '--mcp-enabled', mcp])
        self.stderr, self.stdout = err.getvalue(), out.getvalue()
        return code, src, dst

    def runtime_mcp(self, source_text, mcp, token=None):
        import yaml
        code, _, dst = self.run_main(source_text, mcp, token)
        self.assertEqual(code, 0)
        return yaml.safe_load(dst.read_text())['mcp']

    def test_forces_the_socket_and_sets_mcp_keeping_other_keys(self):
        import yaml
        code, src, dst = self.run_main(
            'server:\n  work_dir: /data\n  listen_addr: 0.0.0.0\n  port: 80\nlog:\n  log_file: /data/app.log\n'
            'mcp:\n  token: keep-me\n', 'false')
        self.assertEqual(code, 0)
        self.assertEqual(self.stdout, 'mcp=off\n')
        cfg = yaml.safe_load(dst.read_text())
        self.assertEqual(cfg['server'], {'work_dir': '/data', 'listen_addr': f'unix:{SOCKET}', 'port': 80})
        self.assertEqual(cfg['log'], {'log_file': '/data/app.log'})
        self.assertEqual(cfg['mcp'], {'token': 'keep-me', 'enabled': False})
        self.assertEqual(stat.S_IMODE(os.stat(dst).st_mode), 0o600)
        # The persisted config is not modified.
        self.assertIn('listen_addr: 0.0.0.0', src.read_text())

    def test_mcp_needs_a_token(self):
        # Asked for without a usable token, MCP stays off and the log says why.
        for token in (None, '', 'short-token', 'has spaces in the middle'):
            self.assertIs(self.runtime_mcp('server:\n  work_dir: /data\n', 'true', token)['enabled'], False, token)
            self.assertIn('MCP stays off', self.stderr)
            # The caller opens the MCP listener only on mcp=on.
            self.assertEqual(self.stdout, 'mcp=off\n')

    def test_mcp_enabled_with_token_option(self):
        token = 'ci-token-0123456789abcdef'
        mcp = self.runtime_mcp('server:\n  work_dir: /data\nmcp:\n  token: older-token-from-config\n', 'true', token)
        self.assertEqual(mcp, {'token': token, 'enabled': True})
        self.assertIn('MCP enabled', self.stderr)
        self.assertNotIn(token, self.stderr)
        self.assertEqual(self.stdout, 'mcp=on\n')

    def test_mcp_enabled_with_token_in_persisted_config(self):
        mcp = self.runtime_mcp('mcp:\n  token: token-set-in-config-0123\n', 'true', '')
        self.assertEqual(mcp, {'token': 'token-set-in-config-0123', 'enabled': True})

    def test_mcp_off_even_with_token(self):
        mcp = self.runtime_mcp('', 'false', 'ci-token-0123456789abcdef')
        self.assertIs(mcp['enabled'], False)
        self.assertEqual(self.stderr, '')

    def test_existing_destination_mode_is_replaced(self):
        dst = self.tmp / 'runtime.yaml'
        dst.write_text('old')
        os.chmod(dst, 0o644)
        code, _, dst = self.run_main('server:\n  work_dir: /data\n')
        self.assertEqual(code, 0)
        self.assertEqual(stat.S_IMODE(os.lstat(dst).st_mode), 0o600)

    def test_symlink_destination_is_replaced_not_followed(self):
        victim = self.tmp / 'victim.txt'
        victim.write_text('untouched')
        (self.tmp / 'runtime.yaml').symlink_to(victim)
        code, _, dst = self.run_main('server:\n  work_dir: /data\n')
        self.assertEqual(code, 0)
        self.assertEqual(victim.read_text(), 'untouched')
        self.assertFalse(dst.is_symlink())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ['config.yaml', 'runtime.yaml', 'victim.txt'])

    def test_duplicate_keys_are_rejected(self):
        code, _, dst = self.run_main('server:\n  listen_addr: 0.0.0.0\nserver:\n  port: 1\n')
        self.assertEqual(code, 1)
        self.assertIn("duplicate key 'server' (line 3, column 1)", self.stderr)
        self.assertFalse(dst.exists())
        code, _, _ = self.run_main('mcp:\n  token: a-token-0123456789\n  token: b-token-0123456789\n')
        self.assertEqual(code, 1)
        self.assertNotIn('token-0123456789', self.stderr)

    def test_errors_name_the_position_not_the_content(self):
        code, _, _ = self.run_main('mcp:\n  token: "SECRET-TOKEN-0123456789\n')
        self.assertEqual(code, 1)
        self.assertNotIn('SECRET', self.stderr)
        self.assertRegex(self.stderr, r'line \d+, column \d+')

    def test_empty_and_null_server(self):
        import yaml
        for text in ('', 'server:\n', 'server: null\n'):
            code, _, dst = self.run_main(text)
            self.assertEqual(code, 0, text)
            self.assertEqual(yaml.safe_load(dst.read_text())['server']['listen_addr'], f'unix:{SOCKET}')

    def test_rejects_an_unsafe_socket_path(self):
        for path in ('relative.sock', '/run/a b.sock', '/run/../etc/x.sock', '/run//x.sock', '/run/./x.sock',
                     '/run/x.sock\n', '/' + 'a' * 120, '/run/$(id).sock', ''):
            code, _, dst = self.run_main('server:\n  work_dir: /data\n', listen_socket=path)
            self.assertEqual(code, 1, path)
            self.assertIn('invalid listen socket path', self.stderr)
            self.assertFalse(dst.exists(), path)
            self.assertEqual(self.stdout, '')

    def test_rejects_invalid_config(self):
        for text in ('- a\n- list\n', 'server: [1, 2]\n', 'server: {\n'):
            code, _, _ = self.run_main(text)
            self.assertEqual(code, 1, text)


def make_db(path, note):
    """A real SQLite database holding one note, in rollback-journal mode."""
    import sqlite3
    con = sqlite3.connect(path)
    with con:
        con.execute('CREATE TABLE notes (note TEXT)')
        con.executemany('INSERT INTO notes VALUES (?)', [(note,)] + [(f'row {i}' * 20,) for i in range(400)])
    con.close()


def db_note(path):
    import sqlite3
    con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        return con.execute('SELECT note FROM notes LIMIT 1').fetchone()[0]
    finally:
        con.close()


class TestMigration(unittest.TestCase):
    """The migration helper, against a throwaway Supervisor data folder."""
    STAMP = '20261217-101500'

    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.base = self.root / 'apps' / 'data'
        self.src, self.dst = self.base / 'local_atvloadly', self.base / 'd37_atvloadly'
        for d in (self.src / 'PlumeImpactor' / 'lib', self.src / 'tmp', self.src / 'ipa' / '3', self.dst, self.root / 'share'):
            d.mkdir(parents=True)
        make_db(self.src / 'app.db', 'source database')
        (self.src / 'app.db-wal').write_bytes(b'source wal')
        (self.src / 'settings.json').write_text('{"source": true}')
        (self.src / 'options.json').write_text('{"from": "source"}')
        (self.src / 'ipa' / '3' / 'app.ipa').write_bytes(b'ipa')
        (self.src / 'PlumeImpactor' / 'lib' / 'libx.so').write_bytes(b'rebuilt on start')
        (self.src / 'tmp' / 'upload').write_bytes(b'work in progress')
        os.chmod(self.src / 'settings.json', 0o600)
        make_db(self.dst / 'app.db', 'fresh target database')
        (self.dst / 'app.db-wal').write_bytes(b'stale target wal')
        (self.dst / 'options.json').write_text('{"from": "target"}')
        self.outside = self.root / 'outside.txt'
        self.outside.write_text('precious')

    def run_helper(self, apply=True, action='migrate', stamp=STAMP, answer='SWAP', source='local_atvloadly'):
        """Run the helper in this process; at READY-TO-SWAP it gets `answer`."""
        env = {'SV_ROOT': str(self.root), 'FROM': source, 'TO': 'd37_atvloadly',
               'APPLY': 'true' if apply else 'false', 'ACTION': action, 'STAMP': stamp}
        out = io.StringIO()
        old_umask = os.umask(0o022)  # the helper must not depend on the caller's umask
        try:
            with redirect_stdout(out), redirect_stderr(out):
                return migrate.main(env, answer=answer if callable(answer) else (lambda: answer))
        finally:
            os.umask(old_umask)
            self.output = out.getvalue()

    def start_helper(self, stamp=STAMP, source='local_atvloadly'):
        """Run the helper as its own process, as the script does, and wait
        until it has copied and asks READY-TO-SWAP. Returns the process."""
        import subprocess
        code = (ROOT / 'scripts' / 'migrate-local-to-repo.sh').read_text()
        import re
        helper = self.root / 'helper.py'
        helper.write_text(re.search(r"<<'IN_HELPER'\n(.*?)\nIN_HELPER\n", code, re.S).group(1))
        env = {'SV_ROOT': str(self.root), 'FROM': source, 'TO': 'd37_atvloadly', 'APPLY': 'true',
               'ACTION': 'migrate', 'STAMP': stamp, 'PATH': os.environ.get('PATH', '')}
        proc = subprocess.Popen([sys.executable, '-I', str(helper)], env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        lines = []
        for line in proc.stdout:
            lines.append(line)
            if line.strip() == 'READY-TO-SWAP':
                return proc
        proc.wait()
        self.fail('the helper ended without asking READY-TO-SWAP:\n' + ''.join(lines))

    def snapshot(self, path):
        return {str(p.relative_to(path)): (p.read_bytes() if p.is_file() and not p.is_symlink() else None)
                for p in sorted(path.rglob('*'))}

    def test_dry_run_changes_nothing(self):
        before = self.snapshot(self.root)
        self.assertEqual(self.run_helper(apply=False), 0)
        self.assertEqual(self.snapshot(self.root), before)
        self.assertIn('Dry run', self.output)

    def test_apply_replaces_the_target_and_keeps_its_options(self):
        source_before = self.snapshot(self.src)
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(db_note(self.dst / 'app.db'), 'source database')
        self.assertIn('app.db passes SQLite quick_check', self.output)
        # Replaced, not merged: the target's own WAL is gone with its database.
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual((self.dst / 'options.json').read_text(), '{"from": "target"}')
        self.assertEqual((self.dst / 'ipa' / '3' / 'app.ipa').read_bytes(), b'ipa')
        self.assertEqual(stat.S_IMODE(os.stat(self.dst / 'settings.json').st_mode), 0o600)
        # Rebuilt-on-start folders are not copied.
        self.assertFalse((self.dst / 'tmp').exists())
        self.assertFalse((self.dst / 'PlumeImpactor' / 'lib').exists())
        # The old target is kept for rollback; the source is untouched.
        old = self.base / f'd37_atvloadly.pre-migration-{self.STAMP}'
        self.assertEqual((old / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual(self.snapshot(self.src), source_before)
        self.assertEqual([p.name for p in self.base.iterdir() if '.migrating-' in p.name], [])

    def test_archive_is_private(self):
        self.assertEqual(self.run_helper(), 0)
        out = self.root / 'share' / 'atvloadly-migration'
        archive = out / f'local_atvloadly-{self.STAMP}.tar.gz'
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(archive).st_mode), 0o600)
        import tarfile
        with tarfile.open(archive) as tar:
            names = tar.getnames()
        self.assertIn('local_atvloadly/app.db', names)
        self.assertNotIn('local_atvloadly/PlumeImpactor/lib/libx.so', names)

    def test_never_writes_through_a_link_in_the_target(self):
        (self.dst / 'settings.json').symlink_to(self.outside)
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(self.outside.read_text(), 'precious')
        self.assertFalse((self.dst / 'settings.json').is_symlink())

    def test_refuses_a_link_out_of_the_source(self):
        (self.src / 'escape').symlink_to(self.outside)
        (self.src / 'ipa' / 'up').symlink_to('../../../outside.txt')
        before = self.snapshot(self.root)
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('escape', str(cm.exception))
        self.assertIn('ipa/up', str(cm.exception))
        self.assertEqual(self.snapshot(self.root), before)

    def test_copies_a_link_inside_the_source(self):
        (self.src / 'ipa' / 'current').symlink_to('3')
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(os.readlink(self.dst / 'ipa' / 'current'), '3')

    def test_skips_fifos(self):
        os.mkfifo(self.src / 'pipe')
        self.assertEqual(self.run_helper(), 0)
        self.assertFalse(os.path.lexists(self.dst / 'pipe'))
        self.assertIn('pipe (socket or FIFO)', self.output)

    def test_refuses_a_source_database_that_is_not_sqlite(self):
        (self.src / 'app.db').write_bytes(b'not a database')
        with self.assertRaises(migrate.Refused):
            self.run_helper()
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ['d37_atvloadly', 'local_atvloadly'])

    def test_refuses_a_symlinked_target(self):
        shutil.rmtree(self.dst)
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        self.dst.symlink_to(elsewhere)
        with self.assertRaises(migrate.Refused):
            self.run_helper()
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_removes_the_staging_folder_of_an_interrupted_run(self):
        leftover = self.base / 'd37_atvloadly.migrating-20261201-000000'
        leftover.mkdir()
        (leftover / 'half-copied').write_text('x')
        self.assertEqual(self.run_helper(), 0)
        self.assertFalse(leftover.exists())

    def test_swap_failure_puts_the_target_back(self):
        real_rename = os.rename
        calls = []

        def flaky(a, b):
            calls.append((a, b))
            if len(calls) == 2:  # the staging folder moving into place
                raise OSError('simulated failure')
            return real_rename(a, b)

        with mock.patch.object(migrate.os, 'rename', flaky):
            with self.assertRaises(OSError):
                self.run_helper()
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertFalse(any('.migrating-' in p.name or '.pre-migration-' in p.name for p in self.base.iterdir()))

    def test_rollback_and_remove_old(self):
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(self.run_helper(action='rollback'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        migrated = self.base / f'd37_atvloadly.migrated-{self.STAMP}'
        self.assertEqual((migrated / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual(self.run_helper(action='remove-old'), 0)
        self.assertFalse(migrated.exists())
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ['d37_atvloadly', 'local_atvloadly'])
        with self.assertRaises(migrate.Refused):
            self.run_helper(action='remove-old')


    def test_refuses_a_corrupt_database(self):
        path = self.src / 'app.db'
        data = bytearray(path.read_bytes())
        page = int.from_bytes(data[16:18], 'big')
        data[page * 2:page * 2 + 64] = b'\xff' * 64  # damage a b-tree page, keep the header
        path.write_bytes(bytes(data))
        (self.src / 'app.db-wal').unlink()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('app.db failed its integrity check', str(cm.exception))
        self.assertEqual(db_note(self.dst / 'app.db'), 'fresh target database')
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ['d37_atvloadly', 'local_atvloadly'])

    def test_a_copy_that_differs_from_the_source_is_caught(self):
        real = migrate.copy_tree

        def tampered(src, staging, entries):
            digests = real(src, staging, entries)
            with open(os.path.join(staging, 'settings.json'), 'r+b') as f:
                f.write(b'X')  # same size, different content
            return digests

        with mock.patch.object(migrate, 'copy_tree', tampered):
            with self.assertRaises(migrate.Refused) as cm:
                self.run_helper()
        self.assertIn('copy check failed for settings.json', str(cm.exception))
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')

    def test_apply_asks_before_the_swap(self):
        # At READY-TO-SWAP the copy is checked and the target still untouched.
        seen = {}

        def answer():
            staging = self.base / f'd37_atvloadly.migrating-{self.STAMP}'
            seen['target'] = (self.dst / 'app.db-wal').read_bytes()
            seen['staged'] = (staging / 'app.db-wal').read_bytes()
            seen['options staged'] = (staging / 'options.json').exists()
            return 'SWAP'

        self.assertEqual(self.run_helper(answer=answer), 0)
        self.assertEqual(seen, {'target': b'stale target wal', 'staged': b'source wal', 'options staged': False})
        self.assertIn('READY-TO-SWAP', self.output)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual((self.dst / 'options.json').read_text(), '{"from": "target"}')

    def test_no_swap_without_a_yes(self):
        # ABORT, or end of input because the script stopped: nothing changes
        # in the target, and the copy is removed.
        for answer in ('ABORT', '', 'swap please'):
            stamp = '20261217-1015%02d' % len(answer)
            self.assertEqual(self.run_helper(answer=answer, stamp=stamp), 1, answer)
            self.assertIn('nothing in the target was changed', self.output)
            self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
            self.assertEqual([p.name for p in self.base.iterdir() if '.migrating-' in p.name or
                              '.pre-migration-' in p.name], [], answer)

    def test_script_rechecks_the_apps_before_answering(self):
        text = (ROOT / 'scripts' / 'migrate-local-to-repo.sh').read_text()
        tail = text[text.index('\nIN_HELPER\n)"\n'):]
        self.assertRegex(tail, r'READY-TO-SWAP(.*\n)*.*if apps_stopped; then\n.*SWAP.*\n.*else\n.*ABORT')

    def test_lock_spans_copy_and_swap(self):
        # R-01: a second run between the copy and the swap used to delete the
        # first run's copy and stage its own, so the first run swapped in the
        # wrong source. Now every other run is refused until the first ends.
        other = self.base / 'other_atvloadly'
        other.mkdir()
        (other / 'settings.json').write_text('{"source": "other"}')
        first = self.start_helper()
        staging = self.base / f'd37_atvloadly.migrating-{self.STAMP}'
        for kwargs in ({'source': 'other_atvloadly'}, {'source': 'other_atvloadly', 'stamp': '20261217-101501'},
                       {}, {'action': 'rollback'}, {'action': 'remove-old'}, {'apply': False}):
            with self.assertRaises(migrate.Refused, msg=kwargs) as cm:
                self.run_helper(**kwargs)
            self.assertIn('another run', str(cm.exception))
            self.assertTrue(staging.is_dir(), kwargs)
        out, _ = first.communicate('SWAP\n', timeout=30)
        self.assertEqual(first.returncode, 0, out)
        self.assertEqual((self.dst / 'settings.json').read_text(), '{"source": true}')

    def test_end_of_input_aborts_a_separate_helper(self):
        first = self.start_helper()
        out, _ = first.communicate('', timeout=30)
        self.assertEqual(first.returncode, 1, out)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertFalse((self.base / f'd37_atvloadly.migrating-{self.STAMP}').exists())

    def test_a_killed_helper_frees_the_lock(self):
        # Killed while waiting: the kernel drops the lock, the next run treats
        # the staging folder as left over and removes it, and the target was
        # never touched.
        first = self.start_helper()
        first.kill()
        first.wait()
        self.assertTrue((self.base / f'd37_atvloadly.migrating-{self.STAMP}').is_dir())
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual(self.run_helper(stamp='20261217-101600'), 0)
        self.assertIn('Removing the staging folder of an interrupted run', self.output)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')

    def test_same_time_twice_is_refused_cleanly(self):
        # Two runs in the same second: a clear refusal before anything is
        # copied, not a traceback halfway through.
        self.assertEqual(self.run_helper(), 0)
        before = self.snapshot(self.base)
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('already exist', str(cm.exception))
        self.assertEqual(self.snapshot(self.base), before)

    def interrupted_swap(self):
        """The state a kill between the two renames of the swap leaves: the
        target moved to .pre-migration-<time>, the verified copy still in
        .migrating-<time>, and no target folder at all."""
        self.assertEqual(self.run_helper(), 0)
        os.rename(self.dst, self.base / f'd37_atvloadly.migrating-{self.STAMP}')
        self.assertFalse(os.path.lexists(self.dst))

    def test_interrupted_swap_points_to_rollback(self):
        self.interrupted_swap()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('--rollback', str(cm.exception))

    def test_rollback_after_an_interrupted_swap(self):
        # HA-03: the run above tells the user to --rollback; that must work.
        self.interrupted_swap()
        source_before = self.snapshot(self.src)
        self.assertEqual(self.run_helper(action='rollback'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual((self.dst / 'options.json').read_text(), '{"from": "target"}')
        self.assertFalse(os.path.lexists(self.base / f'd37_atvloadly.pre-migration-{self.STAMP}'))
        self.assertEqual(self.snapshot(self.src), source_before)
        self.assertIn('nothing to keep', self.output)
        # The migration can then run again, and clears the old staging folder.
        self.assertEqual(self.run_helper(stamp='20261217-111500'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual([n.name for n in self.base.iterdir() if '.migrating-' in n.name], [])

    def test_rollback_interrupted_between_its_renames(self):
        self.assertEqual(self.run_helper(), 0)
        os.rename(self.dst, self.base / f'd37_atvloadly.migrated-{self.STAMP}')
        self.assertEqual(self.run_helper(action='rollback'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual((self.base / f'd37_atvloadly.migrated-{self.STAMP}' / 'app.db-wal').read_bytes(), b'source wal')

    def test_rollback_with_a_missing_target_needs_a_plain_folder(self):
        self.interrupted_swap()
        old = self.base / f'd37_atvloadly.pre-migration-{self.STAMP}'
        os.rename(old, self.root / 'moved-away')
        old.symlink_to(self.root / 'moved-away')
        with self.assertRaises(migrate.Refused):
            self.run_helper(action='rollback')
        self.assertFalse(os.path.lexists(self.dst))
        self.assertTrue(old.is_symlink())

    def test_rollback_with_a_missing_target_names_other_runs(self):
        self.interrupted_swap()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper(action='rollback', stamp='20261201-000000')
        self.assertIn(f'd37_atvloadly.pre-migration-{self.STAMP}', str(cm.exception))
        self.assertFalse(os.path.lexists(self.dst))

    def test_rollback_refuses_a_target_that_is_not_a_folder(self):
        self.interrupted_swap()
        self.dst.write_text('not a folder')
        with self.assertRaises(migrate.Refused):
            self.run_helper(action='rollback')
        self.assertEqual(self.dst.read_text(), 'not a folder')
        self.assertTrue((self.base / f'd37_atvloadly.pre-migration-{self.STAMP}').is_dir())

    def test_remove_old_refuses_while_the_target_is_missing(self):
        # The pre-migration folder is then the only copy of the target's data.
        self.interrupted_swap()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper(action='remove-old')
        self.assertIn('--rollback', str(cm.exception))
        self.assertTrue((self.base / f'd37_atvloadly.pre-migration-{self.STAMP}').is_dir())

    def test_one_run_at_a_time(self):
        import fcntl
        fd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = self.snapshot(self.root)
        for action in ('migrate', 'rollback', 'remove-old'):
            with self.assertRaises(migrate.Refused) as cm:
                self.run_helper(action=action)
            self.assertIn('another run', str(cm.exception))
        self.assertEqual(self.snapshot(self.root), before)


class TestMcpCheck(unittest.TestCase):
    RESULT = ('{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}},"protocolVersion":"2025-06-18",'
              '"serverInfo":{"name":"atvloadly-mcp","version":"v0.9.1"}}}')

    def test_initialize_over_sse(self):
        # The go-sdk streamable handler's framing: event, id, data, blank line.
        body = f'event: message\nid: 0_0\ndata: {self.RESULT}\n\n'.encode()
        self.assertEqual(mcp_check.verdict(200, 'text/event-stream', body), 'initialized')
        crlf = body.replace(b'\n', b'\r\n')
        self.assertEqual(mcp_check.verdict(200, 'text/event-stream', crlf), 'initialized')

    def test_initialize_as_json(self):
        self.assertEqual(mcp_check.verdict(200, 'application/json; charset=utf-8', self.RESULT.encode()),
                         'initialized')

    def test_errors_are_not_success(self):
        for status in (400, 401, 404, 500, 503):
            self.assertEqual(mcp_check.verdict(status, 'text/plain', b'nope'), str(status))
        self.assertTrue(mcp_check.verdict(200, 'text/html', b'<html>').startswith('200 but unreadable'))
        self.assertTrue(mcp_check.verdict(200, 'application/json', b'not json').startswith('200 but unreadable'))
        error = b'{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad"}}'
        self.assertTrue(mcp_check.verdict(200, 'application/json', error).startswith('200 but JSON-RPC error'))
        other = self.RESULT.replace('atvloadly-mcp', 'something-else').encode()
        self.assertTrue(mcp_check.verdict(200, 'application/json', other).startswith('200 but server is'))
        self.assertEqual(mcp_check.verdict(200, 'text/event-stream', b': keep-alive\n\n'),
                         '200 but no initialize result')


def unix_sockets_allowed():
    """Some sandboxes refuse AF_UNIX sockets (EPERM); those tests skip there."""
    import socket
    path = pathlib.Path(tempfile.mkdtemp()) / 's'
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(str(path))
        return True
    except OSError:
        return False
    finally:
        shutil.rmtree(path.parent, ignore_errors=True)


@unittest.skipUnless(unix_sockets_allowed(), 'this environment does not allow AF_UNIX sockets')
class TestHttpHealth(unittest.TestCase):
    """http-health.py over a Unix socket against upstream's answers (stub backend)."""

    def setUp(self):
        import subprocess
        import time
        self.www = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.www)
        self.sock = str(self.www / 'backend.sock')
        self.server = subprocess.Popen([sys.executable, '-I', str(ROOT / 'tests' / 'fixtures' / 'stub-backend.py'),
                                        str(self.www), self.sock])
        self.addCleanup(self.server.wait)
        self.addCleanup(self.server.kill)
        for _ in range(50):
            if os.path.exists(self.sock):
                break
            time.sleep(0.1)

    def mode(self, mode):
        (self.www / 'healthcheck.mode').write_text(mode)

    def test_healthy(self):
        self.assertEqual(http_health.probe(self.sock, 5), (http_health.OK, 'healthy'))

    def test_expired_apps_are_not_a_failure(self):
        self.mode('expired')
        code, text = http_health.probe(self.sock, 5)
        self.assertEqual(code, http_health.EXPIRED)
        self.assertIn('expired', text)

    def test_database_error_is_a_failure(self):
        self.mode('dberror')
        code, text = http_health.probe(self.sock, 5)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('database error', text)

    def test_no_answer_is_a_failure_within_the_timeout(self):
        import time
        self.mode('hang')
        start = time.monotonic()
        code, text = http_health.probe(self.sock, 1)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('no answer within 1s', text)
        self.assertLess(time.monotonic() - start, 2)

    def test_timeout_covers_the_whole_request(self):
        # One byte a second never trips a per-read timeout; the deadline must.
        import time
        self.mode('drip')
        start = time.monotonic()
        code, text = http_health.probe(self.sock, 2.5)
        self.assertEqual((code, text), (http_health.FAILED, 'no answer within 2.5s'))
        self.assertLess(time.monotonic() - start, 3.5)

    def test_redirects_are_not_followed(self):
        self.mode('redirect')
        code, text = http_health.probe(self.sock, 5)
        self.assertEqual(code, http_health.UNKNOWN)
        self.assertIn('answered 302', text)

    def test_reads_a_bounded_body(self):
        self.mode('huge')
        with mock.patch.object(http_health.http.client.HTTPResponse, 'read',
                               autospec=True, side_effect=http_health.http.client.HTTPResponse.read) as read:
            code, _ = http_health.probe(self.sock, 5)
        self.assertEqual(code, http_health.UNKNOWN)
        self.assertEqual([c.args[1:] for c in read.call_args_list], [(http_health.MAX_BODY,)])

    def test_connection_refused_is_a_failure(self):
        self.server.kill()
        self.server.wait()
        code, text = http_health.probe(self.sock, 2)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('request failed', text)

    def test_missing_socket_is_a_failure(self):
        code, text = http_health.probe(str(self.www / 'nothing.sock'), 2)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('No such file', text)

    def test_other_answers(self):
        self.assertEqual(http_health.classify(404, b'Cannot GET /healthcheck')[0], http_health.UNKNOWN)
        self.assertEqual(http_health.classify(200, b'{"code":200,"data":{"status":"new"}}')[0], http_health.UNKNOWN)
        self.assertEqual(http_health.classify(500, b'<html>oops</html>')[0], http_health.FAILED)
        self.assertEqual(http_health.classify(503, b'not json')[0], http_health.FAILED)

    def test_version(self):
        self.assertEqual(http_health.probe_version(self.sock, 5), (http_health.OK, 'v0.9.3'))

    def test_version_needs_atvloadlys_answer(self):
        bad = [(200, b'<html>proxy page</html>'), (200, b'{"code":200,"msg":"success","data":"v0.9.3"}'),
               (200, b'{"code":-1,"data":{"version":"v0.9.3"}}'), (200, b'{"code":200,"data":{"version":""}}'),
               (200, b'{"code":200,"data":{"version":"latest"}}'), (502, b'Bad Gateway'), (200, b'[]')]
        for status, body in bad:
            self.assertEqual(http_health.classify_version(status, body)[0], http_health.FAILED, body)
        for version in ('v0.9.3', '0.9.3', 'v0.10.0-rc.1', '1.2'):
            body = json.dumps({'code': 200, 'msg': 'success', 'data': {'version': version}}).encode()
            self.assertEqual(http_health.classify_version(200, body), (http_health.OK, version))

    def test_command_line_exit_codes(self):
        import subprocess
        script = [sys.executable, '-I', str(ROOT / 'atvloadly' / 'http-health.py')]
        self.assertEqual(subprocess.run(script + [self.sock, '5'], capture_output=True).returncode, 0)
        self.mode('expired')
        self.assertEqual(subprocess.run(script + [self.sock, '5'], capture_output=True).returncode, 3)
        self.mode('dberror')
        result = subprocess.run(script + [self.sock, '5'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('database error', result.stdout)
        result = subprocess.run(script + ['--version', self.sock, '0.500'], capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (0, 'v0.9.3\n'))
        for bad in (['5533'], [self.sock, '0'], [self.sock, 'x'], [], ['--version']):
            self.assertEqual(subprocess.run(script + bad, capture_output=True).returncode, 2, bad)


@unittest.skipUnless(os.geteuid() == 0, 'needs root: changes ownership and switches user')
class TestCheckBackend(unittest.TestCase):
    """check-backend.py against a stand-in server process (root only)."""

    def setUp(self):
        import grp
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        os.chmod(self.tmp, 0o711)
        self.dir = self.tmp / 'backend'
        self.dir.mkdir(mode=0o750)
        os.chown(self.dir, 0, grp.getgrnam('www-data').gr_gid)
        os.chmod(self.dir, 0o2750)
        self.sock = str(self.dir / 'atvloadly.sock')
        self.config = str(self.tmp / 'runtime.yaml')

    def server(self, *, tcp=False, env_extra=None, args=None, mode=0o660):
        """A process shaped like the server: a Unix listener at self.sock, and a TCP one if asked."""
        import subprocess
        import time
        code = ('import os, socket, sys, time\n'
                's = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(); os.chmod(sys.argv[1], int(sys.argv[2], 8))\n'
                'if sys.argv[3] == "tcp":\n'
                '    t = socket.socket(); t.bind(("127.0.0.1", 0)); t.listen()\n'
                'print("up", flush=True); time.sleep(60)\n')
        env = {'PATH': '/usr/bin:/bin', 'LISTEN_ADDR': f'unix:{self.sock}', 'CONFIG_FILE': self.config,
               **(env_extra or {})}
        script = self.tmp / 'server.py'
        script.write_text(code)
        argv = [sys.executable, '-I', str(script), self.sock, f'{mode:o}', 'tcp' if tcp else 'unix']
        argv += args if args is not None else ['server', '-p', '5533', '-c', self.config]
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        proc.stdout.readline()
        time.sleep(0.1)
        return proc.pid

    def problems(self, pid):
        server = os.path.realpath(sys.executable)
        with mock.patch.object(check_backend, 'SERVER', server), \
             mock.patch.object(check_backend, 'RUNTIME_CONFIG', self.config):
            err = io.StringIO()
            with redirect_stderr(err):
                code = check_backend.main([str(pid), self.sock])
        return code, err.getvalue().splitlines()

    def test_isolated_server_passes(self):
        self.assertEqual(self.problems(self.server()), (0, []))

    def test_tcp_listener_is_reported(self):
        code, problems = self.problems(self.server(tcp=True))
        self.assertEqual(code, 1)
        self.assertEqual(len(problems), 1, problems)
        self.assertRegex(problems[0], r'^atvloadly is listening on TCP \(tcp 0100007F:[0-9A-F]{4}\)$')

    def test_listen_addr_and_mcp_environment_are_reported(self):
        code, problems = self.problems(self.server(env_extra={'LISTEN_ADDR': '0.0.0.0', 'MCP_TOKEN': 'x'}))
        self.assertEqual(code, 1)
        self.assertTrue(any('LISTEN_ADDR is 0.0.0.0' in p for p in problems), problems)
        self.assertTrue(any('MCP_TOKEN' in p for p in problems), problems)

    def test_command_line_is_checked(self):
        code, problems = self.problems(self.server(args=['server', '-c', '/data/config.yaml', '--listen-addr', 'x']))
        self.assertEqual(code, 1)
        self.assertTrue(any("['/data/config.yaml']" in p for p in problems), problems)
        self.assertTrue(any('--listen-addr' in p for p in problems), problems)

    def test_another_executable_is_reported(self):
        pid = self.server()
        with mock.patch.object(check_backend, 'RUNTIME_CONFIG', self.config):
            problems = check_backend.process_problems(pid, self.sock)
        self.assertTrue(any(p.endswith(', not /usr/bin/atvloadly') for p in problems), problems)

    def test_socket_mode_and_access(self):
        pid = self.server(mode=0o666)
        code, problems = self.problems(pid)
        self.assertEqual(code, 1)
        self.assertTrue(any('666' in p for p in problems), problems)
        # The directory still keeps everyone but root and www-data out.
        self.assertFalse(any('nobody can connect' in p for p in problems), problems)
        os.chmod(self.dir, 0o2755)
        code, problems = self.problems(pid)
        self.assertTrue(any('nobody can connect' in p for p in problems), problems)

    def test_www_data_without_access_is_reported(self):
        pid = self.server(mode=0o600)
        code, problems = self.problems(pid)
        self.assertEqual(code, 1)
        self.assertTrue(any('www-data (Nginx) cannot connect' in p for p in problems), problems)

    def test_missing_socket_is_reported(self):
        pid = self.server()
        os.unlink(self.sock)
        code, problems = self.problems(pid)
        self.assertEqual(code, 1)
        self.assertTrue(any('No such file' in p for p in problems), problems)


def trivy_vuln(vid, pkg, installed, severity, layer, fixed=''):
    """A vulnerability as Trivy's JSON report (schema 2) has it."""
    return {'VulnerabilityID': vid, 'PkgID': f'{pkg}@{installed}', 'PkgName': pkg, 'InstalledVersion': installed,
            'FixedVersion': fixed, 'Status': 'fixed' if fixed else 'affected', 'Severity': severity,
            'Layer': {'Digest': 'sha256:d' + layer[-4:], 'DiffID': layer} if layer else {}}


TRIVY_REPORT = {
    'SchemaVersion': 2, 'Trivy': {'Version': '0.77.0'}, 'CreatedAt': '2026-12-17T10:00:00.123Z',
    'ArtifactName': 'atv-ci:amd64', 'ArtifactType': 'container_image',
    'Metadata': {'DiffIDs': ['sha256:base1', 'sha256:base2', 'sha256:app1'], 'ImageConfig': {'architecture': 'amd64'}},
    'Results': [
        {'Target': 'atv-ci:amd64 (debian 12.11)', 'Class': 'os-pkgs', 'Type': 'debian', 'Vulnerabilities': [
            trivy_vuln('CVE-0000-0001', 'libssl3', '3.0.15-1', 'HIGH', 'sha256:base1', '3.0.16-1'),
            trivy_vuln('CVE-0000-0002', 'nginx', '1.22.1-9', 'MEDIUM', 'sha256:app1'),
            trivy_vuln('CVE-0000-0003', 'curl', '7.88.1-10', 'CRITICAL', 'sha256:app1', '7.88.1-10+deb12u9'),
            trivy_vuln('CVE-0000-0001', 'libssl3', '3.0.15-1', 'HIGH', 'sha256:base1', '3.0.16-1'),
            trivy_vuln('CVE-0000-0004', 'zlib1g', '1:1.2.13', 'LOW', 'sha256:base2'),
        ]},
        {'Target': 'usr/bin/atvloadly', 'Class': 'lang-pkgs', 'Type': 'gobinary', 'Vulnerabilities': [
            trivy_vuln('GHSA-test-test-test', 'golang.org/x/net', 'v0.30.0', 'MEDIUM', 'sha256:base2', '0.33.0'),
        ]},
        {'Target': 'Python', 'Class': 'lang-pkgs', 'Type': 'python-pkg'},
    ],
}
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
                # Upstream's own image: by default it had every finding the fixture has.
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
        # The gate looks at the fixable critical curl finding the app adds, not
        # at the inherited high libssl3 one.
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
        # After the build upgrades libssl3, Trivy places it in the app's layer.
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
        # Language packages are still placed by layer.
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
        # Upstream's own libssl3 didn't have the finding: this build's update did.
        report = self.upgraded()
        others = [v for v in report['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'libssl3']
        data, md = self.summarise(report='upgraded.json', packages='libssl3\t3.0.14-1\nzlib1g\t1:1.2.13\n',
                                  upstream_vulns=others)
        self.assertTrue(data['complete'], data['errors'])
        by_pkg = {f['pkg']: f for f in data['findings']}
        self.assertEqual(by_pkg['libssl3']['origin'], 'upgrade')
        self.assertEqual(by_pkg['zlib1g']['origin'], 'upstream')
        self.assertIn("Introduced by this build's update of an upstream package", md)
        # A fixable high finding the update brought in goes to the release gate.
        self.assertIn(('CVE-0000-0001', 'libssl3'), [(g['id'], g['pkg']) for g in data['gated']])
        self.assertEqual(trivy_report.main(['gate', str(self.tmp / 'scan.json')]), 1)

    def test_an_upgraded_package_that_upstream_had_the_finding_in_stays_inherited(self):
        # Upstream's 3.0.14-1 had CVE-0000-0001 too: updating didn't bring it in,
        # so it is upstream's and doesn't block a release.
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
        held = "usbmuxd2\t1.0.0-1\tlisted as upstream's own build\n"
        data, md = self.summarise(packages='usbmuxd2\t1.0.0-1\n', held=held)
        self.assertEqual(data['held'], [['usbmuxd2', '1.0.0-1', "listed as upstream's own build"]])
        self.assertIn("Held at upstream's version by the build's upgrade (1): usbmuxd2 1.0.0-1", md)
        data, _ = self.summarise(packages='usbmuxd2\t1.0.0-1\n', held='usbmuxd2\t1.0.0-1\n')
        self.assertFalse(data['complete'])
        # An image built before the list existed simply has none.
        data, _ = self.summarise(packages='usbmuxd2\t1.0.0-1\n')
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
        # R-02: {} used to read as "No known vulnerabilities" and pass the gate.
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
        # R-03: an exception for "cur" (or "curl-extra") must not cover curl.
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
        self.assertIn('- **amd64**: added by this app: 1 critical, 0 high, 2 in all; inherited from upstream: '
                      '0 critical, 1 high, 3 in all (2 with a fix available).', notes)
        self.assertIn('- **aarch64**: scan incomplete, no counts given (DB download timed out)', notes)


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

# govulncheck -format json: a stream of pretty-printed JSON objects. One
# advisory is found at module, package and symbol level (so it is "called"),
# one only at package level, one only at module level, and one in the
# standard library, which the report leaves to the image scan.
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
    """`docker buildx imagetools inspect --format '{{json .Image}}'` of a two-platform index."""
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
        # R-02: {"auditReportVersion": 2} alone used to read as zero findings.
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
        # R-02: a config-only stream used to read as zero findings.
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

    def test_provenance_per_platform(self):
        # R-04: each platform's label separately, full commits, never a short prefix.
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


class FakeApp:
    """A stand-in for the Ingress proxy: an HTML page referencing assets."""

    def __init__(self, assets=3, js_type='application/javascript', refuse_double_encoding=True):
        import http.server
        import threading
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send(self, code, ctype, body):
                self.send_response(code)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def double_encoded(self):
                # As the Nginx rule: a %25 before any query is refused.
                if refuse_double_encoding and '%25' in self.path.split('?', 1)[0]:
                    self.send(400, 'text/plain', b'bad request')
                    return True
                return False

            def do_GET(self):
                if self.double_encoded():
                    return
                if self.path.split('?', 1)[0] == '/':
                    refs = ''.join(f'<script src="/api/hassio_ingress/CItoken/assets/c{i}.js"></script>'
                                   for i in range(assets))
                    self.send(200, 'text/html', ('<html><head><style id="haos-atv-fluid-layout"></style></head>'
                                                 f'<body>{refs}</body></html>').encode())
                elif self.path.startswith('/assets/'):
                    self.send(200, app.js_type, b'console.log(1)')
                elif self.path.split('?', 1)[0] == '/api/version':
                    self.send(200, 'application/json', b'{"code":200}')
                else:
                    self.send(404, 'text/plain', b'not found')

            def do_POST(self):
                if not self.double_encoded():
                    self.send(404, 'text/plain', b'not found')

        self.js_type = js_type
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.client = ingress.Client(f'http://127.0.0.1:{self.server.server_port}', '/api/hassio_ingress/CItoken')

    def check(self):
        # The malformed requests test Nginx's own limits, which this server
        # doesn't have; TestIngressCheck checks that they are sent.
        with mock.patch.object(ingress, 'malformed_requests', return_value=[]) as sent:
            result = ingress.check_app(self.client, skip_ws=True)
        self.malformed_sent = sent.called
        return result

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class TestIngressCheck(unittest.TestCase):
    def app(self, **kw):
        app = FakeApp(**kw)
        self.addCleanup(app.close)
        return app

    def test_passes_a_good_app(self):
        app = self.app()
        failures, notes = app.check()
        self.assertEqual(failures, [])
        self.assertIn('checked index.html and 3 assets', notes)
        self.assertTrue(app.malformed_sent)

    def test_double_encoded_paths_passed_on_fail(self):
        failures, _ = self.app(refuse_double_encoding=False).check()
        self.assertEqual(len(failures), 5)
        self.assertTrue(all('want 400 (encoded percent sign)' in f for f in failures), failures)

    def test_malformed_requests_a_proxy_lets_through_fail(self):
        # A proxy that passes everything on: each case must be reported, and
        # only the request line that isn't HTTP is answered as Nginx does.
        def passes_everything(head):
            if head.startswith(b'NOT A REQUEST'):
                return b'HTTP/1.1 400 Bad Request\r\n\r\n'
            return b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n'
        failures = ingress.malformed_requests(self.raw_server(passes_everything))
        self.assertEqual(len(failures), 5, failures)
        self.assertTrue(any(f.startswith('a 20 kB request line: got 404') for f in failures), failures)
        self.assertFalse(any('not HTTP' in f for f in failures), failures)
        self.assertIn('after the malformed requests, GET /api/version returned 404', failures)

    def test_malformed_requests_pass_when_refused_as_nginx_does(self):
        def like_nginx(head):
            line = head.split(b'\r\n', 1)[0]
            if len(line) > 8192:
                status = b'414 Request-URI Too Large'
            elif b'X-Big:' in head:
                status = b'400 Bad Request'
            elif not line.endswith(b'HTTP/1.1'):
                status = b'400 Bad Request'
            elif b'Content-Length: 5368709120' in head:
                status = b'413 Request Entity Too Large'
            elif b'Content-Length: -1' in head:
                status = b'400 Bad Request'
            else:
                status = b'200 OK'
            return b'HTTP/1.1 ' + status + b'\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
        self.assertEqual(ingress.malformed_requests(self.raw_server(like_nginx)), [])

    def test_raw_status(self):
        replies = {b'GET': b'HTTP/1.1 200 OK\r\n\r\n', b'BAD': b'HTTP/1.1 400 Bad Request\r\n\r\n',
                   b'NIN': b'<html>no status line</html>', b'CLO': b''}
        client = self.raw_server(lambda head: replies[head[:3]])
        self.assertEqual(ingress.raw_status(client, b'GET /api/version HTTP/1.1\r\nHost: x\r\n\r\n'), 200)
        self.assertEqual(ingress.raw_status(client, b'BAD REQUEST\r\n\r\n'), 400)
        # No status line, or the connection closed without a reply: 0, never a guess.
        self.assertEqual(ingress.raw_status(client, b'NINE\r\n\r\n'), 0)
        self.assertEqual(ingress.raw_status(client, b'CLOSE\r\n\r\n'), 0)

    def raw_server(self, reply):
        """A socket server that reads one request's head and sends reply(head).

        Python's http.server answers some malformed requests differently from
        one version to the next (with or without a status line), so the
        checker's own logic is tested against fixed replies here. The real
        Nginx limits are checked by the integration test."""
        import socket
        import threading
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(16)
        srv.settimeout(0.2)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                with conn:
                    conn.settimeout(5)
                    head = b''
                    try:
                        while b'\r\n\r\n' not in head and len(head) < 65536:
                            chunk = conn.recv(65536)
                            if not chunk:
                                break
                            head += chunk
                        conn.sendall(reply(head))
                    except OSError:
                        pass
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def close():
            stop.set()
            thread.join(2)
            srv.close()
        self.addCleanup(close)
        return ingress.Client(f'http://127.0.0.1:{srv.getsockname()[1]}', '/api/hassio_ingress/CItoken')

    def test_html_served_for_javascript_fails(self):
        failures, _ = self.app(js_type='text/html').check()
        self.assertEqual(len(failures), 3, failures)
        self.assertIn("served as 'text/html'", failures[0])

    def test_charset_parameter_is_accepted(self):
        failures, _ = self.app(js_type='text/javascript; charset=utf-8').check()
        self.assertEqual(failures, [])

    def test_too_many_assets_fails_instead_of_passing(self):
        with mock.patch.object(ingress, 'MAX_ASSETS', 10):
            failures, _ = self.app(assets=15).check()
        self.assertEqual(len(failures), 1, failures)
        self.assertIn('stopped after 10 assets with 5 more not checked', failures[0])


class TestFindProblems(unittest.TestCase):
    IP = '/api/hassio_ingress/CItoken'
    CALLS = 'getVersion:()=>l({url:"/api/version",method:"get"}),getDevice:e=>l({url:`/api/devices/${e}`,method:"get"})'

    def problems(self, text):
        return ingress.find_problems(text, self.IP, 'api.js')

    def test_axios_urls_pass_with_a_relative_base(self):
        # As in atvloadly v0.9.3: the client resolves "/api/..." against "./".
        self.assertEqual(self.problems('const l=er.create({baseURL:"./",timeout:5e3});' + self.CALLS), [])

    def test_axios_urls_fail_without_a_relative_base(self):
        for base in ('', 'const l=er.create({baseURL:"/",timeout:5e3});'):
            self.assertEqual(len(self.problems(base + self.CALLS)), 2)

    def test_axios_urls_already_prefixed_are_doubled(self):
        # What the old "/api proxy rewrite does to atvloadly v0.9.3's client.
        text = 'const l=er.create({baseURL:"./"});l({url:"/api/hassio_ingress/CItoken/api/version"})'
        problems = self.problems(text)
        self.assertEqual(len(problems), 1)
        self.assertIn('doubled', problems[0])

    def test_only_api_urls_given_to_axios_are_accepted(self):
        base = 'const l=er.create({baseURL:"./"});'
        for text in ('const u="/api/version";', 'l({url:"/apps/1/icon"})', 'fetch(`/api/x`)'):
            self.assertEqual(len(self.problems(base + text)), 1, text)


class TestBlueprint(unittest.TestCase):
    """The notifications blueprint, read without Home Assistant.

    tests/blueprint/ha_check.py runs it in a real Home Assistant."""

    @classmethod
    def setUpClass(cls):
        import yaml

        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!input', lambda loader, node: ('!input', loader.construct_scalar(node)))
        cls.text = (ROOT / repo_tool.BLUEPRINT).read_text(encoding='utf-8')
        cls.doc = yaml.load(cls.text, Loader=Loader)
        cls.meta = cls.doc['blueprint']
        cls.repository = re.search(r'^url: "(.+)"$', (ROOT / 'atvloadly' / 'config.yaml').read_text(), re.M).group(1)

    def test_metadata(self):
        self.assertEqual(self.meta['domain'], 'automation')
        self.assertEqual(self.meta['homeassistant'], {'min_version': '2026.5.0'})
        self.assertEqual(self.meta['source_url'], f'{self.repository}/blob/main/{repo_tool.BLUEPRINT}')

    def test_webhook_trigger_is_local_post_only(self):
        self.assertEqual(self.doc['triggers'], [{
            'trigger': 'webhook', 'webhook_id': ('!input', 'webhook_id'),
            'allowed_methods': ['POST'], 'local_only': True}])

    def test_webhook_id_has_no_default_and_is_masked(self):
        webhook = self.meta['input']['webhook_id']
        self.assertNotIn('default', webhook)
        self.assertEqual(webhook['selector'], {'text': {'type': 'password'}})
        # No webhook ID anywhere in the file, beyond the input itself.
        self.assertNotRegex(self.text, r'atvloadly-[A-Za-z0-9_-]{20,}')

    def test_recipients_are_companion_app_notify_entities(self):
        devices = self.meta['input']['devices']
        self.assertEqual(devices['default'], [])
        self.assertEqual(devices['selector'], {'entity': {
            'multiple': True, 'filter': [{'domain': 'notify', 'integration': 'mobile_app'}]}})
        self.assertEqual([o['value'] for o in self.meta['input']['recipients']['selector']['select']['options']],
                         ['selected', 'all'])
        self.assertIn("integration_entities('mobile_app')", self.doc['variables']['candidates'])

    def test_queued(self):
        self.assertEqual((self.doc['mode'], self.doc['max']), ('queued', 20))

    def test_sends_only_title_and_message_with_send_message(self):
        actions = json.dumps(self.doc['actions'])
        self.assertNotIn('notify.notify', self.text)
        self.assertNotIn('notify.mobile_app_', self.text)
        self.assertNotRegex(self.text, r'trigger\.(data|query)')
        send = self.doc['actions'][-1]['repeat']['sequence']
        self.assertEqual(send, [{'action': 'notify.send_message', 'continue_on_error': True,
                                 'target': {'entity_id': '{{ repeat.item }}'}, 'data': '{{ notification }}'}])
        self.assertEqual(actions.count('notify.send_message'), 1)
        # The request is read in one place, for title and message only.
        self.assertEqual(self.text.count('trigger.'), self.doc['variables']['notification'].count('trigger.'))
        self.assertIn("{%- for key in ['title', 'message'] -%}", self.doc['variables']['notification'])

    def test_links_in_the_docs(self):
        link = repo_tool.blueprint_import_link(self.repository)
        readme = (ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn(f'(https://my.home-assistant.io/badges/blueprint_import.svg)]({link})', readme)
        page = (ROOT / 'docs' / 'index.html').read_text(encoding='utf-8')
        rendered = page.split('<textarea id="markdown"')[0]
        self.assertEqual(rendered.count(f'href="{html.escape(link)}"'), 2)
        self.assertIn('id="configure-notifications"', rendered)
        self.assertIn('href="#configure-notifications"', rendered)

    def test_documented_manual_automation(self):
        import yaml
        docs = (ROOT / 'atvloadly' / 'DOCS.md').read_text(encoding='utf-8')
        block = re.search(r'<!-- legacy-automation:start -->\n```yaml\n(.*?)```\n<!-- legacy-automation:end -->',
                          docs, re.S).group(1)
        automation = yaml.safe_load(block)
        self.assertEqual(automation['triggers'], [{'trigger': 'webhook', 'webhook_id': 'YOUR-WEBHOOK-ID',
                                                   'allowed_methods': ['POST'], 'local_only': True}])
        self.assertEqual(automation['mode'], 'queued')
        self.assertEqual(automation['actions'][0]['action'], 'notify.mobile_app_YOUR_DEVICE')

    def test_upstream_bodies_fixture(self):
        fixture = json.loads((ROOT / 'tests' / 'blueprint' / 'upstream-v0.9.3-bodies.json').read_text(encoding='utf-8'))
        for body in fixture['bodies']:
            decoded = json.loads(base64.b64decode(body['body_base64']))
            self.assertEqual(decoded, {'title': body['title'], 'message': body['message']}, body['name'])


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
        # A change to a file an assessment relies on needs the assessment
        # checked again; a comment-only change doesn't.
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
        # Go and image records don't need one.
        self.assertEqual(self.problems({**no_check, 'source': 'go'}), [])


class TestControlFingerprints(RepoCopy):
    """On copies of the real files: what reopens an assessment and what doesn't."""

    def prints(self):
        return {p: security_monitor.file_fingerprint(self.tmp, p) for p in security_monitor.ACCESS_CONTROLS}

    def changed_by(self, path, old, new):
        """The controls whose fingerprint changes with one edit to one file."""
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
                # Keys that aren't there today, and one hidden after a descriptive key.
                ('init: false\n', 'init: false\nports:\n  80/tcp: 8080\n'),
                ('panel_icon: "mdi:apple"\n', 'panel_icon: "mdi:apple"\n"panel_admin": false\n'),
                ('mcp_enabled: false', 'mcp_enabled: true')):
            self.assertEqual(self.changed_by(config, old, new), [config], (old, new))

    def test_startup_controls_count(self):
        for path, old, new in (
                ('atvloadly/Dockerfile', '"--", "/run-haos.sh"]', '"--", "/entrypoint.sh"]'),
                ('atvloadly/Dockerfile', ' && sh /usr/local/share/atvloadly/check-upstream-entrypoint.sh /entrypoint.sh \\\n', ''),
                ('atvloadly/run-haos.sh', 'INGRESS_LISTEN="$INGRESS_HOST:18099"', 'INGRESS_LISTEN="0.0.0.0:18099"'),
                ('atvloadly/run-haos.sh', 'unset MCP_ENABLED MCP_TOKEN LISTEN_ADDR CONFIG_FILE\n', ''),
                ('atvloadly/run-haos.sh', 'LISTEN_ADDR="unix:$BACKEND_SOCKET"', 'LISTEN_ADDR="0.0.0.0:80"'),
                ('atvloadly/ingress-nginx.conf.template', '        deny all;\n', ''),
                ('atvloadly/mcp-nginx.conf.template', '    location / { return 404; }\n', ''),
                ('atvloadly/check-upstream-entrypoint.sh', 'fail "the server is not started with exec"', 'true')):
            self.assertEqual(self.changed_by(path, old, new), [path], (path, old))


# The fixture without curl's: nothing critical or high in the app's own packages.
OTHERS = [v for v in TRIVY_REPORT['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'curl']


class TestSecurityMonitor(unittest.TestCase):
    """compare and issues over a release's report and today's scans."""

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
        # The release's own files, as security-scan.yml extracts them.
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
        """Today's scan files for one architecture, as scan-image.sh leaves them."""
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
        """The tag check and the bundle check, as security-scan.yml leaves them."""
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
        # A new high in an OS package, with a fix in Ubuntu's updates; and the
        # zlib1g low, which had no fix at release and has one now.
        new = trivy_vuln('CVE-2026-0010', 'libxml2', '2.9.13', 'HIGH', 'sha256:base1', '2.9.13+dfsg-1ubuntu0.5')
        zlib_then = [v for v in TRIVY_REPORT['Results'][0]['Vulnerabilities'] if v['PkgName'] != 'zlib1g']
        zlib_then.append(trivy_vuln('CVE-0000-0004', 'zlib1g', '1:1.2.13', 'LOW', 'sha256:base2'))
        self.prepare(today_extra=[new], release_vulns=zlib_then)
        m = self.compare()
        self.assertTrue(m['complete'], m['errors'])
        self.assertEqual([f['id'] for f in m['images']['amd64']['new']], ['CVE-2026-0010'])
        # The release's report had no fix for zlib1g either (same fixture); nothing newly fixed.
        self.assertEqual(m['images']['amd64']['newly_fixed'], [])
        rebuild = {(f['id'], f['pkg']): f['arches'] for f in m['rebuild']}
        self.assertEqual(rebuild[('CVE-2026-0010', 'libxml2')], ['amd64', 'aarch64'])
        # curl, critical and fixable, is the app's own: a rebuild fixes it too.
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
        # The next day, nothing changed: no operations.
        existing = [{'number': 10 + n, 'title': p['title'], 'body': p['body']} for n, p in enumerate(plan)]
        self.assertEqual(security_monitor.plan_issues(m, existing), [])
        # A changed finding list updates the issue in place.
        changed = [dict(e) for e in existing]
        changed[0]['body'] = changed[0]['body'].replace('CVE', 'CVX')
        ops = security_monitor.plan_issues(m, changed)
        self.assertEqual([(o['op'], o['number']) for o in ops], [('update', 10)])
        # A duplicate is closed, and a condition that's gone closes its issue.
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
        # The next day aarch64's scan fails and amd64 no longer shows the
        # finding: aarch64 can't say it's fixed, so it stays, and nothing closes.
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
        # Once both scans complete without it, it goes (curl, still fixable, keeps the issue open).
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
        # What the issues job writes when the scan job died before comparing:
        # no record of which parts completed, so nothing may be called fixed.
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
        """A new release, with images of its own, whose reports and first scans have vulns."""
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
        """Today's scans with vuln found on arch alone."""
        self.prepare()
        report, image = self.report(arch, list(TRIVY_REPORT['Results'][0]['Vulnerabilities']) + [vuln])
        self.scan(arch, report, image)

    def arches_in(self, plan, existing, kind, vid):
        """The architectures the kind's issue records for vid, after the plan."""
        body = next((p['body'] for p in plan if p['key'] == kind and p['op'] in ('create', 'update')), None)
        if body is None:
            body = next(e['body'] for e in existing if f'security-monitor:{kind}' in e['body'])
        return sorted(next(i['arches'] for i in security_monitor.issue_items(body) if i['id'] == vid))

    def apply(self, plan, existing):
        """The open issues after a plan, as the issues job leaves them."""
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
        # Day 1: both scans complete and find it, on both architectures.
        fixable = trivy_vuln('CVE-2026-0010', 'libxml2', '2.9.13', 'HIGH', 'sha256:base1', '2.9.13+dfsg-1ubuntu0.5')
        self.prepare(today_extra=[fixable])
        existing = self.apply(security_monitor.plan_issues(self.compare(), []), [])
        self.assertEqual(self.arches_in([], existing, 'rebuild', 'CVE-2026-0010'), ['aarch64', 'amd64'])
        # Days 2 and 3: amd64 still finds it, aarch64's scan fails. aarch64
        # can't have been checked, so it stays on the record both days.
        for day in (2, 3):
            self.only_on('amd64', fixable)
            self.scan_fails('aarch64')
            plan = security_monitor.plan_issues(self.compare(), existing)
            self.assertFalse([p for p in plan if p['op'] == 'close' and p['key'] == 'rebuild'], plan)
            self.assertEqual(self.arches_in(plan, existing, 'rebuild', 'CVE-2026-0010'), ['aarch64', 'amd64'], day)
            existing = self.apply(plan, existing)
        # Day 4: aarch64 completes without it, so only amd64 is left.
        self.only_on('amd64', fixable)
        plan = security_monitor.plan_issues(self.compare(), existing)
        self.assertEqual(self.arches_in(plan, existing, 'rebuild', 'CVE-2026-0010'), ['amd64'])

    def test_findings_in_our_packages_get_their_own_issue_with_or_without_a_fix(self):
        # nginx is the app's own (an app layer); no fix exists yet.
        unfixed = trivy_vuln('CVE-2026-0020', 'nginx', '1.22.1-9', 'CRITICAL', 'sha256:app1')
        # An inherited one, new too: for assessment, not this issue.
        inherited = trivy_vuln('CVE-2026-0021', 'libtiff5', '4.3.0', 'HIGH', 'sha256:base1')
        self.prepare(today_extra=[unfixed, inherited])
        m = self.compare()
        self.assertTrue(m['complete'], m['errors'])
        ours = {(f['id'], f['pkg']): f for f in m['wrapper']}
        self.assertIn(('CVE-2026-0020', 'nginx'), ours)
        self.assertEqual(ours[('CVE-2026-0020', 'nginx')]['arches'], ['amd64', 'aarch64'])
        self.assertNotIn(('CVE-2026-0021', 'libtiff5'), ours)
        self.assertIn('CVE-2026-0021', [a['id'] for a in m['assess']])
        # No fix, so it's not a rebuild. curl's, which the release's own report
        # already had, is outstanding all the same; having a fix, it's both.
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
        # It stays while aarch64's scan fails, and closes once both complete without it.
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
        """The release gate's exit status for each architecture's scan."""
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return [trivy_report.main(['gate', str(self.scans / f'scan-{arch}.json')]) for arch in ('amd64', 'aarch64')]

    def wrapper_item(self, issues, vid):
        issue = next((i for i in issues if 'security-monitor:wrapper' in i['body']), None)
        self.assertIsNotNone(issue, f'the issue for {vid} was closed')
        return issue, next((i for i in security_monitor.issue_items(issue['body']) if i['id'] == vid), None)

    def test_an_unfixed_finding_is_tracked_across_releases_until_it_is_gone(self):
        def nginx(severity='HIGH', installed='1.22.1-9'):
            return trivy_vuln('CVE-2026-0020', 'nginx', installed, severity, 'sha256:app1')

        # v0.7.1 ships with it: it's in the release's own report, so it was
        # never "new since the release". No fix, so it doesn't block either.
        self.released('v0.7.1', OTHERS + [nginx()])
        m = self.compare(today=datetime.date(2026, 12, 23))
        self.assertTrue(m['complete'], m['errors'])
        self.assertEqual(m['images']['amd64']['new'], [])
        self.assertEqual(self.gate(), [0, 0])
        issues = self.apply(security_monitor.plan_issues(m, []), [])
        first, item = self.wrapper_item(issues, 'CVE-2026-0020')
        self.assertEqual((item['since'], item['since_date'], item['arches']), ('v0.7.1', '2026-12-23', ['amd64', 'aarch64']))

        # v0.7.2 and v0.7.3 still have it, v0.7.3 in a newer nginx: the same
        # issue, still dated from v0.7.1, with nothing closed or announced.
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

        # The first scan of v0.7.4 fails on aarch64: nothing is lost with the change of release.
        self.released('v0.7.4', OTHERS + [nginx()])
        self.scan_fails('aarch64')
        issues = self.apply(security_monitor.plan_issues(self.compare(), issues), issues)
        self.assertEqual(sorted(self.wrapper_item(issues, 'CVE-2026-0020')[1]['arches']), ['aarch64', 'amd64'])

        # In v0.7.5 its severity is lowered. It's still there, so it stays.
        self.released('v0.7.5', OTHERS + [nginx('MEDIUM')])
        issues = self.apply(security_monitor.plan_issues(self.compare(), issues), issues)
        issue, item = self.wrapper_item(issues, 'CVE-2026-0020')
        self.assertEqual((item['severity'], item['was'], item['since']), ('MEDIUM', 'HIGH', 'v0.7.1'))
        self.assertIn('| Medium (was High) | CVE-2026-0020 |', issue['body'])

        # v0.7.6 is clean on amd64, but aarch64 couldn't be scanned: not closed yet.
        self.released('v0.7.6', OTHERS)
        self.scan_fails('aarch64')
        issues = self.apply(security_monitor.plan_issues(self.compare(), issues), issues)
        self.assertEqual(self.wrapper_item(issues, 'CVE-2026-0020')[1]['arches'], ['amd64', 'aarch64'])

        # Both complete without it: only now does it close.
        self.released('v0.7.6', OTHERS)
        plan, by_key = self.issues_for(self.compare(), issues)
        self.assertEqual((by_key['wrapper']['op'], by_key['wrapper']['number']), ('close', first['number']))
        self.assertIn('Complete scans of both v0.7.6 images', by_key['wrapper']['comment'])

    def test_the_commands_the_workflow_runs(self):
        # compare and issues as security-scan.yml calls them, files and all,
        # with a bundle check in the assessments.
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
        # The next release is built on an upstream image that ships that libc6.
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
        # Said once: the next day has nothing to do.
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
            'digest': ({}, {'digest': 'f' * 64}, 'assessed for upstream image sha256:eeeeeeeeeeee…, the release pins '
                                                  'sha256:ffffffffffff…'),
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
        # Not reopened: a comment-only change to a control, or another release
        # of the app that changes nothing the assessment depends on.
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
        # An unreadable tag is incomplete: an open tag issue stays open.
        existing = self.as_existing(plan)
        self.write(self.scans / 'tags.json', {'amd64': {'tag': 't', 'digest': '', 'error': 'registry error'}})
        plan, _ = self.issues_for(self.compare(), existing)
        self.assertNotIn(('close', 'tag'), [(p['op'], p['key']) for p in plan])
        # Back where it was: closed.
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
        # Without the frontend in it, an absence proves nothing.
        binary.write_bytes(b'a Go binary with no web assets')
        result = security_monitor.check_bundle(str(records), str(binary))
        self.assertFalse(result['complete'])
        self.assertIn("doesn't carry the web frontend", result['errors'][0])

    def test_unmarked_issues_are_left_alone(self):
        self.prepare()
        m = self.compare()
        ops = security_monitor.plan_issues(m, [{'number': 5, 'title': 'Someone else', 'body': 'hi'}])
        self.assertNotIn(5, [o.get('number') for o in ops])


@unittest.skipUnless(shutil.which('jq') and shutil.which('bash'), 'needs jq and bash')
class TestIssuesJob(unittest.TestCase):
    """security-scan.yml's "Plan and apply" script, run as it is with a stand-in gh."""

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
        # No artifact at all: actions/download-artifact leaves no folder.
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


class TestWorkflowSecurity(unittest.TestCase):
    """What the workflows may do, so a later edit can't quietly widen it."""

    # Which jobs may hold each write permission, as workflow:job.
    WRITERS = {
        'id-token': {'build.yml:build', 'publish.yml:build-amd64', 'publish.yml:build-aarch64'},
        'attestations': {'build.yml:build', 'publish.yml:build-amd64', 'publish.yml:build-aarch64'},
        'packages': {'build.yml:build', 'publish.yml:build-amd64', 'publish.yml:build-aarch64', 'publish.yml:promote'},
        'contents': {'publish.yml:release', 'upstream.yml:propose'},
        'pull-requests': {'upstream.yml:propose'},
        'actions': {'upstream.yml:propose'},  # starts CI on the pull request it opens
        'issues': {'security-scan.yml:issues'},
        'security-events': {'codeql.yml:analyze'},
    }
    # The only checkout allowed to keep its credentials: it pushes a branch.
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
                continue  # reusable: the caller's job decides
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
        # An image an earlier run already tagged is verified too, against the
        # commit in its own revision label, from 0.7.1 on.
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

    def ci_checks(self):
        """The check names CI reports, as a required status check names them."""
        def names(job):
            name = job.get('name', '')
            if '${{' not in name:
                return [name]
            include = (job.get('strategy') or {}).get('matrix', {}).get('include', [])
            out = []
            for entry in include:
                expanded = re.sub(r'\$\{\{\s*matrix\.(\w+)\s*\}\}', lambda m: str(entry[m.group(1)]), name)
                out.append(expanded)
            self.assertTrue(out and all('${{' not in n for n in out), f'cannot expand the check name {name!r}')
            return out
        checks = set()
        for job in self.workflows['ci.yml'][1]['jobs'].values():
            called = job.get('uses', '')
            if called.startswith('./.github/workflows/'):
                inner = self.workflows[called.rsplit('/', 1)[1]][1]['jobs']
                checks |= {f"{job['name']} / {n}" for j in inner.values() for n in names(j)}
            else:
                checks |= set(names(job))
        return checks

    def test_required_checks_are_reported_by_ci(self):
        # A required check that no job reports leaves every pull request waiting.
        ruleset = json.loads((ROOT / '.github' / 'rulesets' / 'main.json').read_text(encoding='utf-8'))
        required = {c['context'] for r in ruleset['rules'] if r['type'] == 'required_status_checks'
                    for c in r['parameters']['required_status_checks']}
        self.assertLessEqual(required, self.ci_checks())
        for check in ('Blueprint / Home Assistant (recent)', 'Blueprint / Setup guide',
                      'Security lint / Bandit', 'Security lint / Gitleaks'):
            self.assertIn(check, required)
        self.assertFalse(any(r['type'] == 'pull_request' and r['parameters'].get('required_approving_review_count')
                             for r in ruleset['rules']), 'the ruleset must not require approvals')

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
        # The tests and scans, which install tools and run the image, only read.
        _, image = self.workflows['image.yml']
        self.assertEqual(image['jobs']['image']['permissions'], {'contents': 'read', 'packages': 'read'})


if __name__ == '__main__':
    unittest.main(verbosity=1)
