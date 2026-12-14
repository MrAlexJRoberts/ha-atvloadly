#!/usr/bin/env python3
"""Render atvloadly's runtime config from the persisted one.

Usage: render-runtime-config.py <persisted config.yaml> <runtime config> --mcp-enabled true|false

The persisted /data/config.yaml is never modified. The runtime copy:
  - forces server.listen_addr to 127.0.0.1, so the backend is only reachable
    through the wrapper's authenticated Ingress proxy;
  - sets mcp.enabled from the app option. Releases of atvloadly that do not
    know this setting ignore it, so it is safe to set ahead of upstream
    support. The Ingress proxy blocks /mcp in either case.
It is written with mode 0600, and the result is read back and checked.
"""
import argparse
import os
import sys

import yaml


def render(cfg, mcp_enabled):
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
    mcp['enabled'] = mcp_enabled
    cfg['mcp'] = mcp
    return cfg


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('source')
    parser.add_argument('dest')
    parser.add_argument('--mcp-enabled', choices=('true', 'false'), required=True)
    args = parser.parse_args(argv)

    try:
        with open(args.source, encoding='utf-8') as f:
            cfg = render(yaml.safe_load(f), args.mcp_enabled == 'true')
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
    return 0


if __name__ == '__main__':
    sys.exit(main())
