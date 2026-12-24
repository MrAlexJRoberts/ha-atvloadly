#!/usr/bin/env python3
"""Ask atvloadly, over its private Unix socket, whether it is answering.

Usage: http-health.py [--version] <backend socket> [timeout seconds]

Exits 0 if healthy, 1 if it failed, and 3 (apps with expired signatures) or 4 (an
answer this doesn't recognise) if atvloadly is working but there's something to
say. --version checks /api/version instead, and exits 0 or 1.

The answers are in web/router.go and web/api_result.go: a 503 with code 200 means
expired apps, and with code -1 a database error.
"""
import http.client
import json
import re
import signal
import socket
import sys

OK, FAILED, EXPIRED, UNKNOWN = 0, 1, 3, 4
MAX_BODY = 4096
VERSION_RE = re.compile(r'v?\d+\.\d+[0-9A-Za-z.+-]*')


class Deadline(Exception):
    """The whole request took longer than the timeout."""


class UnixHTTPConnection(http.client.HTTPConnection):

    def __init__(self, path, timeout):
        super().__init__('localhost', timeout=timeout)
        self.unix_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.unix_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _expired(signum, frame):
    raise Deadline


def get(path, url, timeout):
    """The timeout is for the whole request. It uses SIGALRM, so call this from the main
    thread.
    """
    conn = UnixHTTPConnection(path, timeout)
    previous = signal.signal(signal.SIGALRM, _expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout)
        conn.request('GET', url, headers={'Accept': 'application/json', 'Connection': 'close'})
        resp = conn.getresponse()
        return resp.status, resp.read(MAX_BODY)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        conn.close()


def request(path, url, timeout):
    try:
        return get(path, url, timeout)
    except (Deadline, socket.timeout, TimeoutError):
        return None, f'no answer within {timeout:g}s'
    except http.client.HTTPException as err:
        return None, f'invalid HTTP answer: {type(err).__name__}'
    except OSError as err:
        return None, f'request failed: {err.strerror or err}'


def envelope(body):
    try:
        doc = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def classify(status, body):
    doc = envelope(body)
    data = doc.get('data') if doc else None
    reported = data.get('status') if isinstance(data, dict) else None
    code = doc.get('code') if doc else None
    if status == 200:
        if reported == 'healthy':
            return OK, 'healthy'
        return UNKNOWN, f'answered 200 with an unexpected body: {body[:80]!r}'
    if status == 503 and code == 200 and reported == 'unhealthy':
        return EXPIRED, 'some enabled apps have expired signatures'
    if status == 503 and code == -1:
        msg = doc.get('msg') or 'no message'
        return FAILED, f'atvloadly could not check its apps (database error): {msg}'
    if status >= 500:
        return FAILED, f'server error {status}: {body[:80]!r}'
    return UNKNOWN, f'answered {status}: {body[:80]!r}'


def classify_version(status, body):
    if status != 200:
        return FAILED, f'/api/version answered {status}: {body[:80]!r}'
    doc = envelope(body)
    data = doc.get('data') if doc else None
    version = data.get('version') if isinstance(data, dict) else None
    if not doc or doc.get('code') != 200 or not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        return FAILED, f'/api/version is not atvloadly\'s answer: {body[:80]!r}'
    return OK, version


def probe(path, timeout):
    status, body = request(path, '/healthcheck', timeout)
    if status is None:
        return FAILED, body
    return classify(status, body)


def probe_version(path, timeout):
    status, body = request(path, '/api/version', timeout)
    if status is None:
        return FAILED, body
    return classify_version(status, body)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    version = bool(argv) and argv[0] == '--version'
    if version:
        argv.pop(0)
    try:
        if not 1 <= len(argv) <= 2 or not argv[0].startswith('/'):
            raise ValueError
        timeout = float(argv[1]) if len(argv) > 1 else 10.0
        if not 0 < timeout <= 300:
            raise ValueError
    except ValueError:
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    code, text = (probe_version if version else probe)(argv[0], timeout)
    print(text)
    return code


if __name__ == '__main__':
    sys.exit(main())
