import io
import os
import pathlib
import shutil
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from support import ROOT, load

render = load('render_runtime_config', ROOT / 'atvloadly' / 'render-runtime-config.py')
SOCKET = '/run/atvloadly-backend/atvloadly.sock'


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
        self.assertIn('listen_addr: 0.0.0.0', src.read_text())

    def test_mcp_needs_a_token(self):
        for token in (None, '', 'short-token', 'has spaces in the middle'):
            self.assertIs(self.runtime_mcp('server:\n  work_dir: /data\n', 'true', token)['enabled'], False, token)
            self.assertIn('MCP stays off', self.stderr)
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
