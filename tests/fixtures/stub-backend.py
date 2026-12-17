"""Minimal stand-in for the atvloadly backend: serves a directory, and
answers anything under /mcp with a marker so a proxy leak is obvious.

/healthcheck answers like upstream's. A file named healthcheck.mode in the
served directory picks the answer: healthy (the default), expired, dberror,
or hang (never answers)."""
import functools
import http.server
import json
import os
import sys
import time

HEALTH = {
    'healthy': (200, {'code': 200, 'msg': 'success', 'data': {'status': 'healthy', 'time': 0}}),
    'expired': (503, {'code': 200, 'msg': 'success', 'data': {'status': 'unhealthy', 'time': 0}}),
    'dberror': (503, {'code': -1, 'msg': 'failed to check app status', 'data': None}),
}


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        '.js': 'application/javascript',
        '.json': 'application/json',
    }

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == '/healthcheck':
            self.healthcheck()
            return
        if self.path.lower().lstrip('/').startswith('mcp'):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'MCP-REACHED')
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
        status, doc = HEALTH[mode]
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


directory, port = sys.argv[1], int(sys.argv[2])
http.server.ThreadingHTTPServer(('127.0.0.1', port),
                                functools.partial(Handler, directory=directory)).serve_forever()
