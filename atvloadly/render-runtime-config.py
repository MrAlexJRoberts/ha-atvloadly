#!/usr/bin/env python3
"""Render atvloadly's runtime config from the persisted one.

Usage: ATV_MCP_TOKEN=<token> render-runtime-config.py <persisted config.yaml> <runtime config>
           --listen-socket <path> --mcp-enabled true|false

The persisted /data/config.yaml is never modified. The runtime copy:
  - sets server.listen_addr to unix:<path>, so atvloadly serves only on a Unix
    socket in a container-private directory, which the wrapper's Nginx reaches
    and no other process on the host network can (atvloadly v0.9.3+);
  - enables MCP only when the app option asks for it and a token is set (the
    mcp_token option, or mcp.token already in the persisted config), so the
    endpoint is never open without one. The Ingress proxy blocks /mcp anyway.
The token comes from the ATV_MCP_TOKEN environment variable rather than the
command line, which other processes can read. The effective MCP state is
printed on stdout as mcp=on or mcp=off, so the caller only opens the MCP
listener when atvloadly will actually serve MCP.

The runtime copy is written to a new 0600 file in the same directory and
renamed into place, so an existing file's mode or a symlink at the destination
never carries over, and readers never see a half-written file. Duplicate keys
are rejected, as upstream's YAML parser does. Errors name the line and column,
never the content. The result is read back and checked.
"""
import argparse
import os
import re
import stat
import sys
import tempfile

import yaml

# Long enough not to be guessed; no whitespace, since it is sent in a header.
TOKEN_RE = re.compile(r'\S{16,}')
# An absolute path of safe characters, short enough for sockaddr_un (108 bytes
# including the terminating NUL).
SOCKET_RE = re.compile(r'/[A-Za-z0-9._/-]{1,105}')


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects a key defined twice in one mapping."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError:
                continue  # unhashable keys fail in the base class with a clear message
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None, f'duplicate key {key!r}', key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)


def describe(err):
    """A YAML error as problem and position only: never the offending text."""
    if isinstance(err, yaml.MarkedYAMLError):
        mark = err.problem_mark or err.context_mark
        what = err.problem or err.context or 'invalid YAML'
        if mark is not None:
            return f'{what} (line {mark.line + 1}, column {mark.column + 1})'
        return what
    return type(err).__name__


def write_private(dest, cfg):
    """Write cfg to dest as a new 0600 file, atomically."""
    directory = os.path.dirname(os.path.abspath(dest))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix='.runtime-config-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), 0o600)
            yaml.safe_dump(cfg, f, sort_keys=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def valid_token(token):
    return isinstance(token, str) and TOKEN_RE.fullmatch(token) is not None


def valid_socket(path):
    return (isinstance(path, str) and SOCKET_RE.fullmatch(path) is not None
            and '//' not in path and '/../' not in path + '/' and '/./' not in path + '/')


def render(cfg, mcp_enabled, mcp_token='', listen_socket=None):
    if not valid_socket(listen_socket):
        raise ValueError('the listen socket must be an absolute path of letters, digits, . _ - and /')
    if cfg is None:
        cfg = {}
    if not isinstance(cfg, dict):
        raise ValueError('expected a YAML mapping at the top level')
    server = cfg.setdefault('server', {})
    if server is None:
        server = cfg['server'] = {}
    if not isinstance(server, dict):
        raise ValueError('server must be a mapping')
    server['listen_addr'] = 'unix:' + listen_socket
    mcp = cfg.get('mcp')
    if not isinstance(mcp, dict):
        mcp = {}
    if mcp_token:
        mcp['token'] = mcp_token
    mcp['enabled'] = bool(mcp_enabled and valid_token(mcp.get('token')))
    cfg['mcp'] = mcp
    return cfg


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('source')
    parser.add_argument('dest')
    parser.add_argument('--listen-socket', required=True)
    parser.add_argument('--mcp-enabled', choices=('true', 'false'), required=True)
    args = parser.parse_args(argv)
    requested = args.mcp_enabled == 'true'
    if not valid_socket(args.listen_socket):
        print(f'[atvloadly-haos] invalid listen socket path: {args.listen_socket!r}', file=sys.stderr)
        return 1

    try:
        with open(args.source, encoding='utf-8') as f:
            # UniqueKeyLoader is a SafeLoader: no Python objects are built.
            cfg = render(yaml.load(f, Loader=UniqueKeyLoader), requested,  # nosec B506
                         os.environ.get('ATV_MCP_TOKEN', ''), args.listen_socket)
    except yaml.YAMLError as err:
        print(f'[atvloadly-haos] invalid upstream config {args.source}: {describe(err)}', file=sys.stderr)
        return 1
    except (OSError, ValueError) as err:
        print(f'[atvloadly-haos] invalid upstream config {args.source}: {err}', file=sys.stderr)
        return 1

    try:
        write_private(args.dest, cfg)
    except OSError as err:
        print(f'[atvloadly-haos] cannot write {args.dest}: {err.strerror}', file=sys.stderr)
        return 1

    st = os.lstat(args.dest)
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600:
        print(f'[atvloadly-haos] {args.dest} is not a private regular file', file=sys.stderr)
        return 1
    with open(args.dest, encoding='utf-8') as f:
        check = yaml.safe_load(f)
    if check.get('server', {}).get('listen_addr') != 'unix:' + args.listen_socket:
        print('[atvloadly-haos] cannot enforce the private backend socket', file=sys.stderr)
        return 1
    enabled = check.get('mcp', {}).get('enabled') is True
    if requested and not enabled:
        print('[atvloadly-haos] mcp_enabled is on but mcp_token is missing, shorter than 16 '
              'characters or contains spaces: MCP stays off', file=sys.stderr)
    elif enabled:
        print('[atvloadly-haos] MCP enabled; requests need the token', file=sys.stderr)
    print('mcp=on' if enabled else 'mcp=off')
    return 0


if __name__ == '__main__':
    sys.exit(main())
