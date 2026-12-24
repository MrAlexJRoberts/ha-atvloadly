import io
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

from support import ROOT, load

check_backend = load('check_backend', ROOT / 'atvloadly' / 'check-backend.py')


@unittest.skipUnless(os.geteuid() == 0, 'needs root: changes ownership and switches user')
class TestCheckBackend(unittest.TestCase):
    # Any account this machine has.
    ACCOUNT = 'games'

    def setUp(self):
        import grp
        import pwd
        self.account = pwd.getpwnam(self.ACCOUNT)
        self.www = grp.getgrnam('www-data').gr_gid
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        os.chmod(self.tmp, 0o711)
        self.dir = self.tmp / 'backend'
        self.dir.mkdir(mode=0o750)
        os.chown(self.dir, self.account.pw_uid, self.www)
        os.chmod(self.dir, 0o2750)
        self.sock = str(self.dir / 'atvloadly.sock')
        self.config = str(self.tmp / 'runtime.yaml')
        for name, value in (('ACCOUNT', self.ACCOUNT), ('GROUPS', (self.ACCOUNT,))):
            patch = mock.patch.object(check_backend, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def take(self):
        os.chown(self.dir, 0, self.www)
        os.chmod(self.dir, 0o2750)
        if os.path.exists(self.sock):
            os.chown(self.sock, 0, self.www)

    def server(self, *, tcp=False, env_extra=None, args=None, mode=0o660, user=None, caps='-all', groups=(), take=True):
        """A Unix listener at self.sock, and a TCP one if asked."""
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
        script.chmod(0o644)
        user = self.ACCOUNT if user is None else user
        argv = ['setpriv', f'--reuid={user}', f'--regid={user}', f'--groups={",".join(groups)}' if groups else '--clear-groups',
                '--inh-caps=-all', f'--bounding-set={caps}', '--']
        argv += [sys.executable, '-I', str(script), self.sock, f'{mode:o}', 'tcp' if tcp else 'unix']
        argv += args if args is not None else ['server', '-p', '5533', '-c', self.config]
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        proc.stdout.readline()
        time.sleep(0.1)
        if take:
            self.take()
        return proc.pid

    def problems(self, pid):
        server = os.path.realpath(sys.executable)
        with mock.patch.object(check_backend, 'SERVER', server), \
             mock.patch.object(check_backend, 'RUNTIME_CONFIG', self.config):
            err = io.StringIO()
            with redirect_stderr(err):
                code = check_backend.main([str(pid), self.sock])
        return code, err.getvalue().splitlines()

    def assertOnly(self, pid, pattern):
        code, problems = self.problems(pid)
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertEqual(len(problems), 1, problems)
        self.assertRegex(problems[0], pattern)

    def test_isolated_server_passes(self):
        self.assertEqual(self.problems(self.server()), (0, []))

    def test_tcp_listener_is_reported(self):
        self.assertOnly(self.server(tcp=True), r'^atvloadly is listening on TCP \(tcp 0100007F:[0-9A-F]{4}\)$')

    def test_listen_addr_and_mcp_environment_are_reported(self):
        code, problems = self.problems(self.server(env_extra={'LISTEN_ADDR': '0.0.0.0', 'MCP_TOKEN': 'x'}))
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertTrue(any('LISTEN_ADDR is 0.0.0.0' in p for p in problems), problems)
        self.assertTrue(any('MCP_TOKEN' in p for p in problems), problems)

    def test_command_line_is_checked(self):
        code, problems = self.problems(self.server(args=['server', '-c', '/data/config.yaml', '--listen-addr', 'x']))
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertTrue(any("['/data/config.yaml']" in p for p in problems), problems)
        self.assertTrue(any('--listen-addr' in p for p in problems), problems)

    def test_another_executable_is_reported(self):
        pid = self.server()
        with mock.patch.object(check_backend, 'RUNTIME_CONFIG', self.config):
            problems = check_backend.as_account(self.ACCOUNT, check_backend.process_problems, pid, self.sock)
        self.assertTrue(any(p.endswith(', not /usr/bin/atvloadly') for p in problems), problems)

    def test_a_server_running_as_root_is_reported(self):
        pid = self.server(user='root', caps='-all,+dac_override')
        code, problems = self.problems(pid)
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertTrue(any(re.match(r'server Uid is 0 0 0 0, not \d+', p) for p in problems), problems)
        self.assertTrue(any(re.match(r'server Gid is 0 0 0 0, not \d+', p) for p in problems), problems)

    def test_a_capability_it_could_regain_is_reported(self):
        self.assertOnly(self.server(caps='-all,+net_raw'), r'^server has capabilities \(CapBnd\)$')

    def test_an_extra_group_is_reported(self):
        self.assertOnly(self.server(groups=('www-data',)), rf'^server is also in group\(s\) {self.www}$')

    def test_a_socket_left_with_its_own_user_is_reported(self):
        code, problems = self.problems(self.server(take=False))
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertTrue(any(f'{self.ACCOUNT} can connect to' in p for p in problems), problems)
        self.assertEqual(sum('(root:www-data)' in p for p in problems), 2, problems)

    def test_socket_mode_and_access(self):
        pid = self.server(mode=0o666)
        code, problems = self.problems(pid)
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertTrue(any('666' in p for p in problems), problems)
        self.assertFalse(any('can connect to' in p for p in problems), problems)
        os.chmod(self.dir, 0o2755)
        code, problems = self.problems(pid)
        self.assertTrue(any('nobody can connect' in p for p in problems), problems)
        self.assertTrue(any(f'{self.ACCOUNT} can connect' in p for p in problems), problems)

    def test_www_data_without_access_is_reported(self):
        pid = self.server(mode=0o600)
        code, problems = self.problems(pid)
        self.assertEqual(code, check_backend.NOT_ISOLATED)
        self.assertTrue(any('www-data (Nginx) cannot connect' in p for p in problems), problems)

    def test_missing_socket_is_reported(self):
        pid = self.server()
        os.unlink(self.sock)
        code, problems = self.problems(pid)
        self.assertEqual(code, check_backend.UNKNOWN)
        self.assertTrue(any('No such file' in p for p in problems), problems)

    def test_a_process_that_is_gone_is_reported(self):
        self.server()
        code, problems = self.problems(2 ** 22 - 1)
        self.assertEqual(code, check_backend.UNKNOWN)
        self.assertTrue(any('cannot inspect process' in p for p in problems), problems)

    def test_a_check_that_crashes_is_unknown(self):
        def crash():
            raise RuntimeError
        self.assertEqual(check_backend.as_account(self.ACCOUNT, crash), [f'the check as {self.ACCOUNT} failed'])
        pid = self.server()
        with mock.patch.object(check_backend, 'listener_problems', crash):
            code, problems = self.problems(pid)
        self.assertEqual((code, problems), (check_backend.UNKNOWN, [f'the check as {self.ACCOUNT} failed']))

    def test_a_problem_counts_even_if_something_else_is_unknown(self):
        def crash():
            raise RuntimeError
        pid = self.server(caps='-all,+net_raw')
        with mock.patch.object(check_backend, 'listener_problems', crash):
            code, problems = self.problems(pid)
        self.assertEqual((code, len(problems)), (check_backend.NOT_ISOLATED, 2), problems)

    def test_a_server_too_busy_to_answer_is_unknown(self):
        pid = self.server()
        with mock.patch.object(check_backend, 'connects_as', side_effect=OSError('connection test timed out')):
            code, problems = self.problems(pid)
        self.assertEqual((code, problems), (check_backend.UNKNOWN, ['connection test timed out']))

    def test_a_crash_of_the_whole_script_is_unknown(self):
        import subprocess
        # This machine has no atvloadly account.
        proc = subprocess.run([sys.executable, '-I', str(ROOT / 'atvloadly' / 'check-backend.py'), '1', self.sock],
                              capture_output=True, text=True)
        self.assertIn('KeyError', proc.stderr)
        self.assertEqual(proc.returncode, check_backend.UNKNOWN)
