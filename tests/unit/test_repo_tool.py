import hashlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout

from support import NEW_DIGEST, ROOT, RepoCopy, load

repo_tool = load('repo_tool', ROOT / 'scripts' / 'repo_tool.py')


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
        self.assertTrue(changelog.startswith(f'# Changelog\n\n## {version} (2027-01-02)\n'))
        self.assertIn(f'Upstream atvloadly v9.9.9', changelog)
        self.assertIn(f'Previously {old_tag}', changelog)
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
        blueprint_page = f'{url}/blob/main/{repo_tool.BLUEPRINT}'
        self.assertIn(urllib.parse.urlencode({'blueprint_url': blueprint_page}), readme)
        self.assertNotIn('MrAlexJRoberts', readme.split('<!-- blueprint-link:start -->')[1].split('<!-- blueprint-link:end -->')[0])
        blueprint = self.text(repo_tool.BLUEPRINT)
        self.assertIn(f'\n  source_url: {blueprint_page}\n', blueprint)
        self.assertIn('\n  author: Some-Owner\n', blueprint)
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
        changelog.write_text(text.replace('# Changelog\n\n', f'# Changelog\n\n## {new} (2026-12-17)\n\n- x\n\n', 1),
                             encoding='utf-8')
        return new

    def test_unchanged_release_passes(self):
        self.assertIn('already released', repo_tool.check_release(self.tmp))

    def test_current_upstream_as_of_a_release_tag(self):
        released = repo_tool.current_upstream(self.tmp)
        new_digest = 'sha256:' + 'f' * 64
        repo_tool.bump_upstream('v9.9.9', new_digest, root=self.tmp)
        self.assertEqual(repo_tool.current_upstream(self.tmp), ('v9.9.9', new_digest))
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


class TestRegistryAndRelease(unittest.TestCase):
    D1, D2 = 'sha256:' + '1' * 64, 'sha256:' + '2' * 64
    PINNED = ('v0.9.3', 'sha256:' + 'a' * 64)

    @staticmethod
    def docker(results, labels=None):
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
        # "missing" would let a published tag be overwritten.
        for ref in ('img:denied', 'img:network', 'img:nodigest'):
            with self.assertRaises(repo_tool.ToolError, msg=ref):
                repo_tool.image_state(ref, run)

    def evidence(self, digests, skip=(), report_of=None, sbom_of=None, complete=True):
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
        notes = repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0',
                                         self.evidence({'amd64': self.D1, 'aarch64': self.D2}), 'd' * 40,
                                         self.release_run())
        self.assertIn('an earlier commit of this version', notes)

    def test_release_images_refuses_a_scan_of_another_build(self):
        with self.assertRaises(repo_tool.ToolError) as cm:
            repo_tool.release_images('ghcr.io/o/app-{arch}', '1.0.0', self.evidence({'amd64': self.D2, 'aarch64': self.D2}),
                                     run=self.release_run())
        self.assertIn('the amd64 scan is of', str(cm.exception))

    def test_release_images_checks_the_attached_evidence(self):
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
        self.assertEqual(self.plan(*new, branch_pin=pin)[0], 'open-pr')
        self.assertEqual(self.plan(*new, branch_pin=pin, prs=[{'number': 7, 'state': 'OPEN'}])[0], 'ensure-ci')
        action, message = self.plan(*new, branch_pin=pin, prs=[{'number': 7, 'state': 'CLOSED'}])
        self.assertEqual(action, 'skip')
        self.assertIn('#7', message)
        self.assertEqual(self.plan(*new, branch_pin=pin, prs=[{'number': 7, 'state': 'MERGED'}])[0], 'skip')
        with self.assertRaises(repo_tool.ToolError):
            self.plan(*new, branch_pin='unreadable')
        self.assertEqual(self.plan('v0.9.2', self.D1)[0], 'skip')
        self.assertEqual(self.plan('v0.10.0', self.D1)[0], 'create')

    def test_upstream_plan_checks_the_pin_before_the_pull_request(self):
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
        self.assertEqual(repo_tool.plan_ci(head, runs((older, 'completed', 'success', 'u')))[0], 'dispatch')
        self.assertEqual(repo_tool.plan_ci(head, runs((head, 'in_progress', '', 'u')))[0], 'running')
        self.assertEqual(repo_tool.plan_ci(head, runs((head, 'completed', 'success', 'u')))[0], 'ok')
        for conclusion in ('failure', 'cancelled', 'timed_out'):
            action, message = repo_tool.plan_ci(head, runs((head, 'completed', conclusion, 'https://x/run/1')))
            self.assertEqual(action, 'failed', conclusion)
            self.assertIn('https://x/run/1', message)
        self.assertEqual(repo_tool.plan_ci(head, runs((head, 'completed', 'success', 'u'),
                                                      (head, 'completed', 'failure', 'u')))[0], 'ok')
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.plan_ci('', [])

    def test_upstream_plan_same_tag_new_digest(self):
        self.assertEqual(self.plan('v0.9.3', self.D2)[0], 'create')
        self.assertNotEqual(repo_tool.upstream_branch('v0.9.3', self.D2),
                            repo_tool.upstream_branch(*self.PINNED))
        self.assertEqual(repo_tool.upstream_branch('v0.9.3', self.D2), 'upstream/atvloadly-v0.9.3-222222222222')

    def test_upstream_plan_rejects_bad_input(self):
        for args in (('0.9.4', self.D1), ('v0.9.4', 'sha256:abc'), ('v0.9.4;x', self.D1)):
            with self.assertRaises(repo_tool.ToolError):
                self.plan(*args)
