#!/usr/bin/env python3
"""Ask atvloadly, over its private Unix socket, whether it is answering.

Usage: http-health.py [--version] <backend socket> [timeout seconds]

Without --version it requests /healthcheck, prints one line describing the
result and exits with:
  0  healthy: 200, no enabled app has an expired signature
  3  expired: 503 saying some enabled apps have expired signatures. atvloadly
     is working; the apps need refreshing. Not a reason to restart.
  4  answered, but not in a form this script knows (for example after an
     upstream change). atvloadly is responding, so not a failure either.
  1  failed: no answer within the timeout, connection refused, a server error,
     or a 503 saying atvloadly could not read its database.

With --version it requests /api/version, the startup readiness check, and
exits 0 (printing the version) only for a 200 carrying atvloadly's JSON
envelope with a version in it; anything else exits 1 with the reason.

Upstream's responses (web/router.go, web/api_result.go in atvloadly v0.9.3):
  200 {"code":200,"msg":"success","data":{"status":"healthy",...}}
  503 {"code":200,"msg":"success","data":{"status":"unhealthy",...}}   expired apps
  503 {"code":-1,"msg":"failed to check app status","data":null}       database error
  200 {"code":200,"msg":"success","data":{"commit":..,"version":..,"build_date":..}}  /api/version

The timeout is a hard limit on the whole request, not on each socket
operation. Redirects are never followed and at most 4 KiB of the body is
read. Only the Python standard library is used. Each request is one line in
atvloadly's log, except /healthcheck, which v0.9.3+ leaves out.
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
    """HTTP/1.1 over a Unix socket."""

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
    """(status, first MAX_BODY bytes of the body) of GET url, within timeout.

    Uses SIGALRM for the overall deadline, so call it from the main thread.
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
    """(status, body), or (None, reason) when there was no usable answer."""
    try:
        return get(path, url, timeout)
    except (Deadline, socket.timeout, TimeoutError):
        return None, f'no answer within {timeout:g}s'
    except http.client.HTTPException as err:
        return None, f'invalid HTTP answer: {type(err).__name__}'
    except OSError as err:
        return None, f'request failed: {err.strerror or err}'


def envelope(body):
    """atvloadly's {"code","msg","data"} JSON object, or None."""
    try:
        doc = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def classify(status, body):
    """(exit code, description) for a /healthcheck status and response body."""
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
    """(exit code, version or reason) for an /api/version status and body."""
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
