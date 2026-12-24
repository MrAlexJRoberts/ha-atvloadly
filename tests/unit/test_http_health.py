import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from support import ROOT, load

http_health = load('http_health', ROOT / 'atvloadly' / 'http-health.py')


def unix_sockets_allowed():
    """Some sandboxes refuse AF_UNIX sockets."""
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
        # Never trips a per-read timeout.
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
