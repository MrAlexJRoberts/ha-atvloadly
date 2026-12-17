#!/usr/bin/env python3
"""Unit tests for the repository's Python tools. Run: python3 -I tests/unit/test_python.py"""
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import stat
import sys
import tempfile
import unittest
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
signature = load('ingress_signature_check', ROOT / 'atvloadly' / 'ingress-signature-check.py')
ingress = load('ingress_check', ROOT / 'tests' / 'integration' / 'ingress_check.py')
mcp_check = load('mcp_check', ROOT / 'tests' / 'integration' / 'mcp_check.py')
http_health = load('http_health', ROOT / 'atvloadly' / 'http-health.py')
trivy_report = load('trivy_report', ROOT / 'scripts' / 'trivy_report.py')

NEW_DIGEST = 'sha256:' + 'a' * 64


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
        for name in ('atvloadly', 'scripts'):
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
        # Running it again gives the same result.
        repo_tool.set_repository('Some-Owner', 'my-repo', self.tmp)
        self.assertEqual(self.text('README.md'), readme)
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


class TestRefreshRewrites(RepoCopy):
    TEMPLATE = 'atvloadly/ingress-nginx.conf.template'

    def binary(self, *chunks):
        path = self.tmp / f'atvloadly-{len(list(self.tmp.glob("atvloadly-*")))}'
        path.write_bytes(b'\x00\x7fELF '.join(chunk.encode() for chunk in chunks))
        return path

    def test_points_the_preloader_rule_at_the_new_names(self):
        binary = self.binary('var', 'Ab={},Cd="/",Ef=function(e,t){', 'end')
        old, new = repo_tool.refresh_rewrites([binary], 'v9.9.9', root=self.tmp)
        self.assertNotEqual(old, new)
        self.assertEqual(new, 'Ab={},Cd="/",Ef=function')
        text = self.text(self.TEMPLATE)
        self.assertIn("""sub_filter 'Ab={},Cd="/",Ef=function' 'Ab={},Cd="$http_x_ingress_path/",Ef=function';""", text)
        self.assertNotIn(f"sub_filter '{old}'", text)
        self.assertIn('# ---- Build-specific rewrites (atvloadly v9.9.9) ', text)
        self.assertEqual(repo_tool.refresh_rewrites([binary], 'v9.9.9', root=self.tmp), (new, new))

    def test_refuses_no_match_several_matches_or_disagreeing_binaries(self):
        before = self.text(self.TEMPLATE)
        cases = (
            [self.binary('no preloader here')],
            [self.binary('Ab={},Cd="/",Ef=function', 'Gh={},Ij="/",Kl=function')],
            [self.binary('Ab={},Cd="/",Ef=function'), self.binary('Gh={},Ij="/",Kl=function')],
        )
        for binaries in cases:
            with self.assertRaises(repo_tool.ToolError):
                repo_tool.refresh_rewrites(binaries, root=self.tmp)
        with self.assertRaises(repo_tool.ToolError):
            repo_tool.refresh_rewrites([self.binary('Ab={},Cd="/",Ef=function')], 'v9.9', root=self.tmp)
        self.assertEqual(self.text(self.TEMPLATE), before)

    def test_keeps_the_stub_bundle_in_step(self):
        shutil.copytree(ROOT / 'tests' / 'fixtures', self.tmp / 'tests' / 'fixtures')
        repo_tool.refresh_rewrites([self.binary('Ab={},Cd="/",Ef=function')], root=self.tmp)
        stub = self.text('tests/fixtures/stub-bundle.js')
        self.assertIn('Ab={},Cd="/",Ef=function(', stub)
        self.assertEqual(len(repo_tool.PRELOADER_RE.findall(stub.encode())), 1)


class TestRenderRuntimeConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_main(self, source_text, mcp='false', token=None):
        src, dst = self.tmp / 'config.yaml', self.tmp / 'runtime.yaml'
        src.write_text(source_text, encoding='utf-8')
        env = dict(os.environ)
        env.pop('ATV_MCP_TOKEN', None)
        if token is not None:
            env['ATV_MCP_TOKEN'] = token
        err = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stderr(err):
            code = render.main([str(src), str(dst), '--mcp-enabled', mcp])
        self.stderr = err.getvalue()
        return code, src, dst

    def runtime_mcp(self, source_text, mcp, token=None):
        import yaml
        code, _, dst = self.run_main(source_text, mcp, token)
        self.assertEqual(code, 0)
        return yaml.safe_load(dst.read_text())['mcp']

    def test_forces_loopback_and_sets_mcp_keeping_other_keys(self):
        import yaml
        code, src, dst = self.run_main(
            'server:\n  work_dir: /data\n  listen_addr: 0.0.0.0\nlog:\n  log_file: /data/app.log\nmcp:\n  token: keep-me\n', 'false')
        self.assertEqual(code, 0)
        cfg = yaml.safe_load(dst.read_text())
        self.assertEqual(cfg['server'], {'work_dir': '/data', 'listen_addr': '127.0.0.1'})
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

    def test_mcp_enabled_with_token_option(self):
        token = 'ci-token-0123456789abcdef'
        mcp = self.runtime_mcp('server:\n  work_dir: /data\nmcp:\n  token: older-token-from-config\n', 'true', token)
        self.assertEqual(mcp, {'token': token, 'enabled': True})
        self.assertIn('MCP enabled', self.stderr)
        self.assertNotIn(token, self.stderr)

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
            self.assertEqual(yaml.safe_load(dst.read_text())['server']['listen_addr'], '127.0.0.1')

    def test_rejects_invalid_config(self):
        for text in ('- a\n- list\n', 'server: [1, 2]\n', 'server: {\n'):
            code, _, _ = self.run_main(text)
            self.assertEqual(code, 1, text)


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
        (self.src / 'app.db').write_bytes(migrate.SQLITE_HEADER + b'source database')
        (self.src / 'app.db-wal').write_bytes(b'source wal')
        (self.src / 'settings.json').write_text('{"source": true}')
        (self.src / 'options.json').write_text('{"from": "source"}')
        (self.src / 'ipa' / '3' / 'app.ipa').write_bytes(b'ipa')
        (self.src / 'PlumeImpactor' / 'lib' / 'libx.so').write_bytes(b'rebuilt on start')
        (self.src / 'tmp' / 'upload').write_bytes(b'work in progress')
        os.chmod(self.src / 'settings.json', 0o600)
        (self.dst / 'app.db').write_bytes(migrate.SQLITE_HEADER + b'fresh target database')
        (self.dst / 'app.db-wal').write_bytes(b'stale target wal')
        (self.dst / 'options.json').write_text('{"from": "target"}')
        self.outside = self.root / 'outside.txt'
        self.outside.write_text('precious')

    def run_helper(self, apply=True, action='migrate', stamp=STAMP):
        env = {'SV_ROOT': str(self.root), 'FROM': 'local_atvloadly', 'TO': 'd37_atvloadly',
               'APPLY': 'true' if apply else 'false', 'ACTION': action, 'STAMP': stamp}
        out = io.StringIO()
        old_umask = os.umask(0o022)  # the helper must not depend on the caller's umask
        try:
            with redirect_stdout(out), redirect_stderr(out):
                code = migrate.main(env)
        finally:
            os.umask(old_umask)
        self.output = out.getvalue()
        return code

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
        self.assertEqual((self.dst / 'app.db').read_bytes(), migrate.SQLITE_HEADER + b'source database')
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


class TestHttpHealth(unittest.TestCase):
    """http-health.py against upstream's /healthcheck answers (stub backend)."""

    def setUp(self):
        import socket
        import subprocess
        self.www = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.www)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            self.port = s.getsockname()[1]
        self.server = subprocess.Popen([sys.executable, '-I', str(ROOT / 'tests' / 'fixtures' / 'stub-backend.py'),
                                        str(self.www), str(self.port)])
        self.addCleanup(self.server.wait)
        self.addCleanup(self.server.kill)
        import time
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)

    def mode(self, mode):
        (self.www / 'healthcheck.mode').write_text(mode)

    def test_healthy(self):
        self.assertEqual(http_health.probe(self.port, 5), (http_health.OK, 'healthy'))

    def test_expired_apps_are_not_a_failure(self):
        self.mode('expired')
        code, text = http_health.probe(self.port, 5)
        self.assertEqual(code, http_health.EXPIRED)
        self.assertIn('expired', text)

    def test_database_error_is_a_failure(self):
        self.mode('dberror')
        code, text = http_health.probe(self.port, 5)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('database error', text)

    def test_no_answer_is_a_failure_within_the_timeout(self):
        import time
        self.mode('hang')
        start = time.monotonic()
        code, text = http_health.probe(self.port, 1)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('no answer within 1s', text)
        self.assertLess(time.monotonic() - start, 3)

    def test_connection_refused_is_a_failure(self):
        self.server.kill()
        self.server.wait()
        code, text = http_health.probe(self.port, 2)
        self.assertEqual(code, http_health.FAILED)
        self.assertIn('request failed', text)

    def test_other_answers(self):
        self.assertEqual(http_health.classify(404, b'Cannot GET /healthcheck')[0], http_health.UNKNOWN)
        self.assertEqual(http_health.classify(200, b'{"code":200,"data":{"status":"new"}}')[0], http_health.UNKNOWN)
        self.assertEqual(http_health.classify(500, b'<html>oops</html>')[0], http_health.FAILED)
        self.assertEqual(http_health.classify(503, b'not json')[0], http_health.FAILED)

    def test_command_line_exit_codes(self):
        import subprocess
        script = [sys.executable, '-I', str(ROOT / 'atvloadly' / 'http-health.py'), str(self.port), '5']
        self.assertEqual(subprocess.run(script, capture_output=True).returncode, 0)
        self.mode('expired')
        self.assertEqual(subprocess.run(script, capture_output=True).returncode, 3)
        self.mode('dberror')
        result = subprocess.run(script, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('database error', result.stdout)


def trivy_vuln(vid, pkg, installed, severity, layer, fixed=''):
    """A vulnerability as Trivy's JSON report (schema 2) has it."""
    return {'VulnerabilityID': vid, 'PkgID': f'{pkg}@{installed}', 'PkgName': pkg, 'InstalledVersion': installed,
            'FixedVersion': fixed, 'Status': 'fixed' if fixed else 'affected', 'Severity': severity,
            'Layer': {'Digest': 'sha256:d' + layer[-4:], 'DiffID': layer} if layer else {}}


TRIVY_REPORT = {
    'SchemaVersion': 2, 'Trivy': {'Version': '0.77.0'}, 'CreatedAt': '2026-12-17T10:00:00.123Z',
    'ArtifactName': 'atv-ci:amd64', 'ArtifactType': 'container_image',
    'Metadata': {'DiffIDs': ['sha256:base1', 'sha256:base2', 'sha256:app1']},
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

    def summarise(self, report='report.json', upstream='upstream.json', errors=None):
        args = ['summary', '--report', str(self.tmp / report), '--upstream-config', str(self.tmp / upstream),
                '--platform', 'linux/amd64', '--arch', 'amd64', '--image', 'atv-ci:amd64',
                '--upstream-tag', 'v0.9.1', '--markdown', str(self.tmp / 'scan.md'),
                '--counts', str(self.tmp / 'scan.json')]
        if errors is not None:
            (self.tmp / 'errors.txt').write_text(errors)
            args += ['--errors', str(self.tmp / 'errors.txt')]
        with redirect_stdout(io.StringIO()) as out, mock.patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}):
            self.assertEqual(trivy_report.main(args), 0)
        self.annotations = out.getvalue()
        return json.loads((self.tmp / 'scan.json').read_text()), (self.tmp / 'scan.md').read_text()

    def test_upstream_layers_by_platform(self):
        self.assertEqual(trivy_report.upstream_layers(UPSTREAM_INDEX, 'linux/amd64'), {'sha256:base1', 'sha256:base2'})
        self.assertEqual(trivy_report.upstream_layers({'linux/arm64/v8': UPSTREAM_INDEX['linux/arm64']}, 'linux/arm64'),
                         {'sha256:armbase'})
        self.assertEqual(trivy_report.upstream_layers(UPSTREAM_INDEX['linux/amd64'], 'linux/amd64'),
                         {'sha256:base1', 'sha256:base2'})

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
        self.assertIn('Report only', md)
        self.assertIn('::warning title=Vulnerability scan (amd64)::', self.annotations)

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

    def test_release_notes(self):
        self.summarise()
        good = self.tmp / 'scan.json'
        (self.tmp / 'failed.json').write_text(json.dumps({'arch': 'aarch64', 'errors': ['DB download timed out']}))
        with redirect_stdout(io.StringIO()) as out:
            trivy_report.main(['release-notes', str(good), str(self.tmp / 'failed.json')])
        notes = out.getvalue()
        self.assertIn('- **amd64**: added by this app: 1 critical, 0 high, 2 in all; inherited from upstream: '
                      '0 critical, 1 high, 3 in all (2 with a fix available).', notes)
        self.assertIn('- **aarch64**: not scanned (DB download timed out)', notes)


class FakeApp:
    """A stand-in for the Ingress proxy: an HTML page referencing assets."""

    def __init__(self, assets=3, js_type='application/javascript'):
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

            def do_GET(self):
                if self.path == '/':
                    refs = ''.join(f'<script src="/api/hassio_ingress/CItoken/assets/c{i}.js"></script>'
                                   for i in range(assets))
                    self.send(200, 'text/html', ('<html><head><style id="haos-atv-fluid-layout"></style></head>'
                                                 f'<body>{refs}</body></html>').encode())
                elif self.path.startswith('/assets/'):
                    self.send(200, app.js_type, b'console.log(1)')
                elif self.path == '/api/version':
                    self.send(200, 'application/json', b'{"code":200}')
                else:
                    self.send(404, 'text/plain', b'not found')

            def do_POST(self):
                self.send(404, 'text/plain', b'not found')

        self.js_type = js_type
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.client = ingress.Client(f'http://127.0.0.1:{self.server.server_port}', '/api/hassio_ingress/CItoken')

    def check(self):
        return ingress.check_app(self.client, skip_ws=True)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class TestIngressCheck(unittest.TestCase):
    def app(self, **kw):
        app = FakeApp(**kw)
        self.addCleanup(app.close)
        return app

    def test_passes_a_good_app(self):
        failures, notes = self.app().check()
        self.assertEqual(failures, [])
        self.assertIn('checked index.html and 3 assets', notes)

    def test_html_served_for_javascript_fails(self):
        failures, _ = self.app(js_type='text/html').check()
        self.assertEqual(len(failures), 3)
        self.assertIn("served as 'text/html'", failures[0])

    def test_charset_parameter_is_accepted(self):
        failures, _ = self.app(js_type='text/javascript; charset=utf-8').check()
        self.assertEqual(failures, [])

    def test_too_many_assets_fails_instead_of_passing(self):
        with mock.patch.object(ingress, 'MAX_ASSETS', 10):
            failures, _ = self.app(assets=15).check()
        self.assertEqual(len(failures), 1)
        self.assertIn('stopped after 10 assets with 5 more not checked', failures[0])


class TestSignatureCheck(unittest.TestCase):
    def test_against_stub_bundle(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        template = ROOT / 'atvloadly' / 'ingress-nginx.conf.template'
        bundle = (ROOT / 'tests' / 'fixtures' / 'stub-bundle.js').read_bytes()
        good = tmp / 'good.bin'
        good.write_bytes(os.urandom(512) + bundle + os.urandom(512))
        bad = tmp / 'bad.bin'
        bad.write_bytes(repo_tool.PRELOADER_RE.sub(b'Zz={},Yy="/",Xx=function', bundle))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(signature.main(str(template), str(good)), 0)
            self.assertEqual(signature.main(str(template), str(bad)), 1)


if __name__ == '__main__':
    unittest.main(verbosity=1)
