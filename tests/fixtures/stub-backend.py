"""Minimal stand-in for the atvloadly backend: serves a directory, and
answers anything under /mcp with a marker so a proxy leak is obvious."""
import functools
import http.server
import sys


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        '.js': 'application/javascript',
        '.json': 'application/json',
    }

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.lower().lstrip('/').startswith('mcp'):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'MCP-REACHED')
            return
        super().do_GET()


directory, port = sys.argv[1], int(sys.argv[2])
http.server.ThreadingHTTPServer(('127.0.0.1', port),
                                functools.partial(Handler, directory=directory)).serve_forever()
