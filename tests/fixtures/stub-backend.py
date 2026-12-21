"""Minimal stand-in for the atvloadly backend: serves a directory, and
answers anything under /mcp with a marker so a proxy leak is obvious.

Usage: stub-backend.py <directory> <port | /path/to/unix.sock>

Given a path, it listens on a Unix socket there with mode 0660, as atvloadly
v0.9.3 does for listen_addr unix:<path>.

/mcp answers 200 with MCP-REACHED and the method, raw request path and
whether an Authorization header arrived, so tests can see exactly what a
proxy passed on. /api/version answers like upstream's. /healthcheck answers
like upstream's; a file named healthcheck.mode in the served directory picks
the answer: healthy (the default), expired, dberror, hang (never answers),
drip (sends the headers, then one byte a second), redirect (302 to
/healthcheck2) or huge (a 1 MiB body)."""
import functools
import http.server
import json
import os
import socketserver
import sys
import time

HEALTH = {
    'healthy': (200, {'code': 200, 'msg': 'success', 'data': {'status': 'healthy', 'time': 0}}),
    'expired': (503, {'code': 200, 'msg': 'success', 'data': {'status': 'unhealthy', 'time': 0}}),
    'dberror': (503, {'code': -1, 'msg': 'failed to check app status', 'data': None}),
}
VERSION = {'code': 200, 'msg': 'success', 'data': {'commit': 'cc587db', 'version': 'v0.9.3', 'build_date': '2026-12-20'}}


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        '.js': 'application/javascript',
        '.json': 'application/json',
    }

    def log_message(self, *args):
        pass

    def send_json(self, status, doc):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def mcp(self):
        length = int(self.headers.get('Content-Length') or 0)
        if length:
            self.rfile.read(length)
        body = json.dumps({'marker': 'MCP-REACHED', 'method': self.command, 'path': self.path,
                           'auth': 'Authorization' in self.headers}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path.lower().lstrip('/').startswith('mcp'):
            self.mcp()
            return
        self.send_error(405)

    def do_GET(self):
        if self.path == '/healthcheck':
            self.healthcheck()
            return
        if self.path == '/api/version':
            self.send_json(200, VERSION)
            return
        if self.path.lower().lstrip('/').startswith('mcp'):
            self.mcp()
            return
        super().do_GET()

    def healthcheck(self):
        try:
            with open(os.path.join(self.directory, 'healthcheck.mode'), encoding='utf-8') as f:
                mode = f.read().strip()
        except FileNotFoundError:
            mode = 'healthy'
        if mode == 'hang':
            time.sleep(3600)
            return
        if mode == 'drip':
            self.send_response(200)
            self.send_header('Content-Length', '3600')
            self.end_headers()
            for _ in range(3600):
                self.wfile.write(b' ')
                self.wfile.flush()
                time.sleep(1)
            return
        if mode == 'redirect':
            self.send_response(302)
            self.send_header('Location', '/healthcheck2')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if mode == 'huge':
            body = b'{"code":200,"data":{"status":"healthy"},"pad":"' + b'x' * (1 << 20) + b'"}'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json(*HEALTH[mode])


class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        request, _ = super().get_request()
        return request, ('unix', 0)


directory, where = sys.argv[1], sys.argv[2]
handler = functools.partial(Handler, directory=directory)
if where.startswith('/'):
    if os.path.exists(where):
        os.unlink(where)
    server = UnixHTTPServer(where, handler)
    os.chmod(where, 0o660)
else:
    server = http.server.ThreadingHTTPServer(('127.0.0.1', int(where)), handler)
server.serve_forever()
