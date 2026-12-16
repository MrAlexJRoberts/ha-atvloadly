#!/usr/bin/env python3
"""Render atvloadly's runtime config from the persisted one.

Usage: ATV_MCP_TOKEN=<token> render-runtime-config.py <persisted config.yaml> <runtime config> --mcp-enabled true|false

The persisted /data/config.yaml is never modified. The runtime copy:
  - forces server.listen_addr to 127.0.0.1, so the backend is only reachable
    through the wrapper's authenticated Ingress proxy;
  - enables MCP only when the app option asks for it and a token is set (the
    mcp_token option, or mcp.token already in the persisted config), so the
    endpoint is never open without one. The Ingress proxy blocks /mcp anyway.
The token comes from the ATV_MCP_TOKEN environment variable rather than the
command line, which other processes can read. The runtime copy is written with
mode 0600, and the result is read back and checked.
"""
import argparse
import os
import re
import sys

import yaml

# Long enough not to be guessed; no whitespace, since it is sent in a header.
TOKEN_RE = re.compile(r'\S{16,}')


def valid_token(token):
    return isinstance(token, str) and TOKEN_RE.fullmatch(token) is not None


def render(cfg, mcp_enabled, mcp_token=''):
    if cfg is None:
        cfg = {}
    if not isinstance(cfg, dict):
        raise ValueError('expected a YAML mapping at the top level')
    server = cfg.setdefault('server', {})
    if server is None:
        server = cfg['server'] = {}
    if not isinstance(server, dict):
        raise ValueError('server must be a mapping')
    server['listen_addr'] = '127.0.0.1'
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
    parser.add_argument('--mcp-enabled', choices=('true', 'false'), required=True)
    args = parser.parse_args(argv)
    requested = args.mcp_enabled == 'true'

    try:
        with open(args.source, encoding='utf-8') as f:
            cfg = render(yaml.safe_load(f), requested, os.environ.get('ATV_MCP_TOKEN', ''))
    except (OSError, yaml.YAMLError, ValueError) as err:
        print(f'[atvloadly-haos] invalid upstream config {args.source}: {err}', file=sys.stderr)
        return 1

    fd = os.open(args.dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        yaml.safe_dump(cfg, f, sort_keys=False)

    with open(args.dest, encoding='utf-8') as f:
        check = yaml.safe_load(f)
    if check.get('server', {}).get('listen_addr') != '127.0.0.1':
        print('[atvloadly-haos] cannot enforce backend loopback binding', file=sys.stderr)
        return 1
    enabled = check.get('mcp', {}).get('enabled') is True
    if requested and not enabled:
        print('[atvloadly-haos] mcp_enabled is on but mcp_token is missing, shorter than 16 '
              'characters or contains spaces: MCP stays off', file=sys.stderr)
    elif enabled:
        print('[atvloadly-haos] MCP enabled on the loopback listener; requests need the token',
              file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
