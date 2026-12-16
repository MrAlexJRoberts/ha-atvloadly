#!/usr/bin/env python3
"""Unit tests for the repository's Python tools. Run: python3 -I tests/unit/test_python.py"""
import hashlib
import importlib.util
import io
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

NEW_DIGEST = 'sha256:' + 'a' * 64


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
