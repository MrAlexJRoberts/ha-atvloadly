#!/usr/bin/env python3
"""Ask atvloadly's /healthcheck whether it is answering, and what it says.

Usage: http-health.py <backend port> [timeout seconds]

Prints one line describing the result and exits with:
  0  healthy: 200, no enabled app has an expired signature
  3  expired: 503 saying some enabled apps have expired signatures. atvloadly
     is working; the apps need refreshing. Not a reason to restart.
  4  answered, but not in a form this script knows (for example after an
     upstream change). atvloadly is responding, so not a failure either.
  1  failed: no answer within the timeout, connection refused, a server error,
     or a 503 saying atvloadly could not read its database.

Upstream's responses (web/router.go, web/api_result.go in atvloadly v0.9.1):
  200 {"code":200,"msg":"success","data":{"status":"healthy",...}}
  503 {"code":200,"msg":"success","data":{"status":"unhealthy",...}}   expired apps
  503 {"code":-1,"msg":"failed to check app status","data":null}       database error
Only the Python standard library is used. Each check is one request, which
atvloadly writes to its log.
"""
import json
import socket
import sys
import urllib.error
import urllib.request

OK, FAILED, EXPIRED, UNKNOWN = 0, 1, 3, 4


def classify(status, body):
    """(exit code, description) for an HTTP status and response body."""
    try:
        doc = json.loads(body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        doc = None
    data = doc.get('data') if isinstance(doc, dict) else None
    reported = data.get('status') if isinstance(data, dict) else None
    code = doc.get('code') if isinstance(doc, dict) else None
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


def probe(port, timeout):
    url = f'http://127.0.0.1:{port}/healthcheck'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as resp:
            return classify(resp.status, resp.read(4096))
    except urllib.error.HTTPError as err:
        return classify(err.code, err.read(4096))
    except (socket.timeout, TimeoutError):
        return FAILED, f'no answer within {timeout:g}s'
    except urllib.error.URLError as err:
        reason = err.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return FAILED, f'no answer within {timeout:g}s'
        return FAILED, f'request failed: {getattr(reason, "strerror", None) or reason}'
    except OSError as err:
        return FAILED, f'request failed: {err.strerror or err}'


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not 1 <= len(argv) <= 2 or not argv[0].isdigit():
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    code, text = probe(int(argv[0]), float(argv[1]) if len(argv) > 1 else 10.0)
    print(text)
    return code


if __name__ == '__main__':
    sys.exit(main())
