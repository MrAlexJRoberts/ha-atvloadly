#!/usr/bin/env python3
"""Check the app's Ingress proxy the way Home Assistant's Supervisor uses it.

Run from the Supervisor's address (172.30.32.2) against a running app:

  ingress_check.py --base http://172.30.32.10:18099 --ingress-path /api/hassio_ingress/CItoken
  ingress_check.py --base http://172.30.32.10:18099 --expect-denied      (from any other address)
  ingress_check.py --scan FILE --ingress-path /api/hassio_ingress/CItoken  (offline: check one file)
  ingress_check.py --base http://172.30.32.10:18099 --stress     (from 172.30.32.2: load and interruptions)

The Supervisor strips the Ingress prefix and passes it in X-Ingress-Path, so
requests go to plain paths. The check loads the HTML, every JS and CSS asset
it references (following chunk references), and fails if any of them would
make the browser request a URL outside the Ingress path, if an asset is not
served with its own content type (an HTML fallback page for a missing .js
file would otherwise pass), or if there are more assets than it will follow.
It also checks the API, the /mcp block and a WebSocket upgrade through the
proxy, that double-encoded paths are refused, and that malformed and
oversized requests are turned away by the proxy while the app keeps serving.
From any other address (--expect-denied), every request, a WebSocket upgrade
and one claiming the Supervisor's address in its headers are all refused.

Only the Python standard library is used, so it runs inside the app image.
"""
import argparse
import base64
import http.client
import json
import os
import re
import socket
import sys
import urllib.parse

APP_DIRS = r'(?:api|apps|ws|img|assets)'
ROOT_ABSOLUTE = re.compile(r'(["\'`(])(/' + APP_DIRS + r'/[^"\'`)\s]{0,80})')
LOCATION_HOST = re.compile(r'location\.host')
PRELOAD_BASE = re.compile(r'[A-Za-z_$][\w$]*="/",[A-Za-z_$][\w$]*=function')
ROOT_LINK = re.compile(r'href(?::|=)"/"')
# atvloadly v0.9.3+ (bitxeno/atvloadly#336) keeps "/api/..." in its axios calls,
# e.g. l({url:"/api/version"}), and creates the client with baseURL "./", so
# axios requests "./api/version", relative to the page. Like upstream's own
# relative-URL test, accept exactly that: an /api/ URL given as an axios url:
# in a file that also sets the relative base.
RELATIVE_API_BASE = re.compile(r'baseURL:\s*["\']\./["\']')
AXIOS_URL_KEY = re.compile(r'\burl:\s*$')
ASSET_REF = re.compile(r'(?:^|[^\w/.-])((?:\./|/)?(?:[\w.-]+/)*assets/[\w.-]+\.(?:js|css))')
# The upstream build has well under 100 assets. Reaching this limit fails the
# check rather than passing with assets left unchecked.
MAX_ASSETS = 1000
ASSET_TYPES = {
    '.js': ('application/javascript', 'text/javascript'),
    '.css': ('text/css',),
}


def content_type_problem(path, ctype):
    """Why ctype is wrong for the asset at path, or None."""
    want = ASSET_TYPES.get(os.path.splitext(path)[1])
    mime = ctype.split(';', 1)[0].strip().lower()
    if want and mime not in want:
        return f'served as {ctype or "no Content-Type"!r}, want {" or ".join(want)}'
    return None


def find_problems(text, ingress_path, name):
    """Return descriptions of URLs in text that would escape the Ingress path."""
    problems = []
    prefix = ingress_path.rstrip('/') + '/'

    def context(pos):
        return text[max(0, pos - 40):pos + 60].replace('\n', ' ')

    relative_api = RELATIVE_API_BASE.search(text) is not None
    for m in ROOT_ABSOLUTE.finditer(text):
        axios_url = relative_api and AXIOS_URL_KEY.search(text, max(0, m.start() - 16), m.start())
        if m.group(2).startswith(prefix):
            # A proxy rewrite added the Ingress path, but the client still
            # resolves the URL against "./", so the path would appear twice.
            if axios_url:
                problems.append(f'{name}: axios URL {m.group(2)!r} already carries the Ingress path; '
                                f'with baseURL "./" it is requested with the path doubled: …{context(m.start())}…')
            continue
        if axios_url and m.group(2).startswith('/api/'):
            continue
        problems.append(f'{name}: root-absolute URL {m.group(2)!r}: …{context(m.start())}…')
    for m in LOCATION_HOST.finditer(text):
        window = text[m.end():m.end() + 80]
        if '/ws/' in window and ingress_path not in window:
            problems.append(f'{name}: WebSocket URL built from location.host without the Ingress path: …{context(m.start())}…')
    for m in PRELOAD_BASE.finditer(text):
        problems.append(f'{name}: Vite preload base "/" not rewritten: …{context(m.start())}…')
    for m in ROOT_LINK.finditer(text):
        problems.append(f'{name}: link to the server root: …{context(m.start())}…')
    return problems


class Client:
    def __init__(self, base, ingress_path):
        url = urllib.parse.urlsplit(base)
        self.host, self.port = url.hostname, url.port or 80
        self.ingress_path = ingress_path

    def request(self, path, method='GET', headers=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        hdrs = {'X-Ingress-Path': self.ingress_path, 'Accept-Encoding': 'identity'}
        hdrs.update(headers or {})
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, resp.getheader('Content-Type', ''), body


def to_request_path(ref, ingress_path):
    ref = ref.split('?', 1)[0].split('#', 1)[0]
    if ref.startswith(ingress_path):
        ref = ref[len(ingress_path):]
    ref = ref.lstrip('.')
    return '/' + ref.lstrip('/')


def websocket_status(client, path):
    key = base64.b64encode(os.urandom(16)).decode()
    origin = f'http://{client.host}:{client.port}'
    request = (
        f'GET {path} HTTP/1.1\r\nHost: {client.host}:{client.port}\r\n'
        'Upgrade: websocket\r\nConnection: Upgrade\r\n'
        f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
        f'Origin: {origin}\r\nSec-Fetch-Site: same-origin\r\n'
        f'X-Ingress-Path: {client.ingress_path}\r\n\r\n'
    )
    with socket.create_connection((client.host, client.port), timeout=15) as s:
        s.sendall(request.encode())
        status_line = s.recv(4096).split(b'\r\n', 1)[0].decode(errors='replace')
    parts = status_line.split()
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0


def raw_status(client, data, timeout=15):
    """The status of one raw request, or 0 if the connection closed without one."""
    with socket.create_connection((client.host, client.port), timeout=timeout) as s:
        s.sendall(data)
        reply = b''
        while b'\r\n' not in reply:
            chunk = s.recv(4096)
            if not chunk:
                break
            reply += chunk
    parts = reply.split(b'\r\n', 1)[0].split()
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0


def malformed_requests(client):
    """Requests the proxy must turn away itself; the API must still answer after."""
    failures = []
    head = f'Host: {client.host}\r\nX-Ingress-Path: {client.ingress_path}\r\n'
    cases = (
        ('a 20 kB request line', f"GET /{'a' * 20000} HTTP/1.1\r\n{head}\r\n", (414,)),
        ('a 20 kB header', f"GET /api/version HTTP/1.1\r\n{head}X-Big: {'a' * 20000}\r\n\r\n", (400, 431, 494)),
        ('a request line that is not HTTP', 'NOT A REQUEST\r\n\r\n', (400,)),
        ('a body over the 4 GiB limit', f'POST /api/upload HTTP/1.1\r\n{head}Content-Type: application/octet-stream\r\n'
                                        'Content-Length: 5368709120\r\n\r\n', (413,)),
        ('an invalid Content-Length', f'POST /api/upload HTTP/1.1\r\n{head}Content-Length: -1\r\n\r\n', (400,)),
    )
    for what, request, want in cases:
        try:
            status = raw_status(client, request.encode())
        except OSError as err:
            status = f'error: {err}'
        if status not in want:
            failures.append(f'{what}: got {status}, want {" or ".join(map(str, want))} from the proxy')
    status, _, body = client.request('/api/version')
    if status != 200:
        failures.append(f'after the malformed requests, GET /api/version returned {status}')
    return failures


def stress(client, idle=200):
    """Idle connections held open, then an upload cut off part-way: the API
    must keep answering through both."""
    failures = []
    held = []
    try:
        for _ in range(idle):
            held.append(socket.create_connection((client.host, client.port), timeout=10))
        status, _, _ = client.request('/api/version')
        if status != 200:
            failures.append(f'with {idle} idle connections open, GET /api/version returned {status}')
    except OSError as err:
        failures.append(f'opening {idle} connections: {err}')
    finally:
        for s in held:
            s.close()
    boundary = 'atvcheck'
    head = (f'POST /api/upload HTTP/1.1\r\nHost: {client.host}\r\nX-Ingress-Path: {client.ingress_path}\r\n'
            f'Content-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: 52428800\r\n\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="cut.ipa"\r\n'
            'Content-Type: application/octet-stream\r\n\r\n')
    try:
        with socket.create_connection((client.host, client.port), timeout=15) as s:
            s.sendall(head.encode() + b'\0' * (1 << 20))
    except OSError as err:
        failures.append(f'starting the upload: {err}')
    for _ in range(3):
        status, _, _ = client.request('/api/version')
        if status == 200:
            break
    else:
        failures.append(f'after an upload cut off part-way, GET /api/version returned {status}')
    return failures


def check_app(client, skip_api=False, skip_ws=False):
    failures, notes = [], []

    status, ctype, body = client.request('/')
    if status != 200 or 'text/html' not in ctype:
        return [f'GET / returned {status} {ctype!r}'], notes
    html = body.decode('utf-8', errors='replace')
    if html.count('id="haos-atv-fluid-layout"') != 1:
        failures.append('layout style not injected exactly once into the HTML')
    failures += find_problems(html, client.ingress_path, 'index.html')

    queue = [to_request_path(m.group(1), client.ingress_path) for m in ASSET_REF.finditer(html)]
    seen = set()
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        if len(seen) >= MAX_ASSETS:
            left = len(set(queue) - seen) + 1
            failures.append(f'stopped after {MAX_ASSETS} assets with {left} more not checked; raise MAX_ASSETS')
            break
        seen.add(path)
        status, ctype, body = client.request(path)
        if status != 200:
            failures.append(f'GET {path} returned {status}')
            continue
        problem = content_type_problem(path, ctype)
        if problem:
            failures.append(f'GET {path} {problem}')
            continue
        text = body.decode('utf-8', errors='replace')
        failures += find_problems(text, client.ingress_path, path)
        for m in ASSET_REF.finditer(text):
            queue.append(to_request_path(m.group(1), client.ingress_path))
    if not any(p.endswith('.js') for p in seen):
        failures.append('no JavaScript assets were found in the page')
    notes.append(f'checked index.html and {len(seen)} assets')

    if not skip_api:
        status, ctype, body = client.request('/api/version')
        try:
            ok = status == 200 and json.loads(body).get('code') == 200
        except ValueError:
            ok = False
        if not ok:
            failures.append(f'GET /api/version through the proxy returned {status}: {body[:120]!r}')

    for path in ('/mcp', '/MCP', '/mcp/', '/Mcp/x', '//mcp', '/m%63p', '/x/../mcp'):
        status, _, _ = client.request(path, method='POST', headers={'Content-Type': 'application/json'})
        if status != 404:
            failures.append(f'POST {path} returned {status}, want 404')
    # Double encoding: Nginx would match these as other paths and pass them on
    # as they are, for atvloadly to decode again.
    for path in ('/%256dcp', '/m%2563p', '/%25%36%64cp', '/api%252f..%252fmcp', '/assets/%2525'):
        status, _, _ = client.request(path, method='POST', headers={'Content-Type': 'application/json'})
        if status != 400:
            failures.append(f'POST {path} returned {status}, want 400 (encoded percent sign)')
    if not skip_api:
        status, _, _ = client.request('/api/version?q=%25')
        if status != 200:
            failures.append(f'GET /api/version?q=%25 returned {status}: a percent sign in the query must pass')
        failures += malformed_requests(client)

    if not skip_ws:
        status = websocket_status(client, '/ws/tools/scan')
        if status != 101:
            failures.append(f'WebSocket upgrade of /ws/tools/scan returned {status}, want 101')
    return failures, notes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--base')
    parser.add_argument('--ingress-path', default='/api/hassio_ingress/CItoken')
    parser.add_argument('--expect-denied', action='store_true')
    parser.add_argument('--scan', metavar='FILE')
    parser.add_argument('--skip-api', action='store_true')
    parser.add_argument('--skip-ws', action='store_true')
    parser.add_argument('--stress', action='store_true')
    args = parser.parse_args()

    if args.scan:
        with open(args.scan, encoding='utf-8', errors='replace') as f:
            problems = find_problems(f.read(), args.ingress_path, args.scan)
        for p in problems:
            print('FAIL', p)
        return 1 if problems else 0

    if not args.base:
        parser.error('--base is required unless --scan is given')
    client = Client(args.base, args.ingress_path)

    if args.expect_denied:
        failures = []
        status, _, _ = client.request('/')
        if status != 403:
            failures.append(f'request from a non-Supervisor address returned {status}, want 403')
        # The allow list is by connecting address: headers can't claim another.
        status, _, _ = client.request('/api/version', headers={
            'X-Forwarded-For': '172.30.32.2', 'X-Real-IP': '172.30.32.2', 'Forwarded': 'for=172.30.32.2'})
        if status != 403:
            failures.append(f'request claiming the Supervisor in its headers returned {status}, want 403')
        status = websocket_status(client, '/ws/tools/scan')
        if status != 403:
            failures.append(f'WebSocket upgrade from a non-Supervisor address returned {status}, want 403')
        for f in failures:
            print('FAIL', f)
        if not failures:
            print('PASS requests, a WebSocket upgrade and forged forwarding headers from a non-Supervisor address were denied (403)')
        return 1 if failures else 0

    if args.stress:
        failures = stress(client)
        for f in failures:
            print('FAIL', f)
        if not failures:
            print('PASS the API kept answering with 200 idle connections open and after an upload cut off part-way')
        return 1 if failures else 0

    failures, notes = check_app(client, args.skip_api, args.skip_ws)
    for n in notes:
        print('INFO', n)
    for f in failures:
        print('FAIL', f)
    if not failures:
        print('PASS web UI, assets, API, /mcp block and WebSocket upgrade through the Ingress proxy')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
