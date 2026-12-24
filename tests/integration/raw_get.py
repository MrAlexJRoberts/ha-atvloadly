#!/usr/bin/env python3
"""Send one GET with the path exactly as given, and print the status or "error: ...".

Usage: raw_get.py <unix socket path | host:port> <request path>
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
