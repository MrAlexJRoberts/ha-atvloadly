import unittest
from unittest import mock

from support import ROOT, load

ingress = load('ingress_check', ROOT / 'tests' / 'integration' / 'ingress_check.py')


class FakeApp:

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
        # These test Nginx's own limits, which this server doesn't have.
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
        self.assertEqual(ingress.raw_status(client, b'NINE\r\n\r\n'), 0)
        self.assertEqual(ingress.raw_status(client, b'CLOSE\r\n\r\n'), 0)

    def raw_server(self, reply):
        """Python's http.server answers malformed requests differently between versions, so
        the replies are fixed here.
        """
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
        # As in atvloadly v0.9.3.
        self.assertEqual(self.problems('const l=er.create({baseURL:"./",timeout:5e3});' + self.CALLS), [])

    def test_axios_urls_fail_without_a_relative_base(self):
        for base in ('', 'const l=er.create({baseURL:"/",timeout:5e3});'):
            self.assertEqual(len(self.problems(base + self.CALLS)), 2)

    def test_axios_urls_already_prefixed_are_doubled(self):
        # What the old proxy rewrite did to it.
        text = 'const l=er.create({baseURL:"./"});l({url:"/api/hassio_ingress/CItoken/api/version"})'
        problems = self.problems(text)
        self.assertEqual(len(problems), 1)
        self.assertIn('doubled', problems[0])

    def test_only_api_urls_given_to_axios_are_accepted(self):
        base = 'const l=er.create({baseURL:"./"});'
        for text in ('const u="/api/version";', 'l({url:"/apps/1/icon"})', 'fetch(`/api/x`)'):
            self.assertEqual(len(self.problems(base + text)), 1, text)
