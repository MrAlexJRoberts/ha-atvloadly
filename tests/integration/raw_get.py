#!/usr/bin/env python3
"""Send one GET with the request path exactly as given, and print the status.

Usage: raw_get.py <unix socket path | host:port> <request path>

Runs where the target is reachable, for example:

  docker exec -i <app> python3 -I - /run/atvloadly-backend/atvloadly.sock /mcp < raw_get.py

The path is sent byte for byte (no normalisation, no encoding), so proxy and
backend path handling can be compared. Prints the HTTP status code, or
"error: <reason>" when there is no HTTP answer (for example, connection
refused, or no such socket). Only the Python standard library is used.
"""
import socket
import sys


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or not argv[1].startswith('/'):
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    target, path = argv
    try:
        if target.startswith('/'):
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(10)
            conn.connect(target)
        else:
            host, port = target.rsplit(':', 1)
            conn = socket.create_connection((host, int(port)), timeout=10)
        with conn:
            conn.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'.encode('latin-1'))
            head = b''
            while b'\r\n' not in head and len(head) < 4096:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                head += chunk
    except OSError as err:
        print(f'error: {err.strerror or err}')
        return 0
    status = head.split(b'\r\n', 1)[0].split()
    print(status[1].decode() if len(status) >= 2 and status[0].startswith(b'HTTP/') else f'error: no HTTP status {head[:40]!r}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
