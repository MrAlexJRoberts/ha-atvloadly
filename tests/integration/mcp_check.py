#!/usr/bin/env python3
"""Send an MCP initialize request to 127.0.0.1:5533 (or MCP_URL).

docker exec -i -e TOKEN=<token or empty> <app> python3 -I - < mcp_check.py

Prints "initialized", the HTTP status, or why the answer wasn't valid.
"""
import json
import os
import sys
import urllib.error
import urllib.request

URL = os.environ.get('MCP_URL') or 'http://127.0.0.1:5533/mcp'
SERVER_NAME = 'atvloadly-mcp'
REQUEST = {
    'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
    'params': {'protocolVersion': '2025-06-18', 'capabilities': {},
               'clientInfo': {'name': 'integration-test', 'version': '0'}},
}


def messages(ctype, raw):
    mime = ctype.split(';', 1)[0].strip().lower()
    text = raw.decode('utf-8')
    if mime == 'application/json':
        return [json.loads(text)]
    if mime != 'text/event-stream':
        raise ValueError(f'unexpected Content-Type {ctype!r}')
    found, data = [], []
    for line in text.splitlines() + ['']:
        if line.startswith('data:'):
            data.append(line[5:].lstrip())
        elif not line and data:
            found.append(json.loads('\n'.join(data)))
            data = []
    return found


def verdict(status, ctype, raw):
    if status != 200:
        return str(status)
    try:
        found = messages(ctype, raw)
    except ValueError as err:
        return f'200 but unreadable: {err}'
    for msg in found:
        if msg.get('jsonrpc') != '2.0' or msg.get('id') != REQUEST['id']:
            continue
        if 'error' in msg:
            return f"200 but JSON-RPC error: {msg['error']}"
        result = msg.get('result') or {}
        if result.get('serverInfo', {}).get('name') != SERVER_NAME:
            return f"200 but server is {result.get('serverInfo')!r}"
        if not result.get('protocolVersion'):
            return '200 but no protocolVersion'
        return 'initialized'
    return '200 but no initialize result'


def main():
    req = urllib.request.Request(URL, data=json.dumps(REQUEST).encode(), method='POST', headers={
        'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'})
    token = os.environ.get('TOKEN', '')
    if token:
        req.add_header('Authorization', f'Bearer {token}')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            print(verdict(resp.status, resp.headers.get('Content-Type', ''), resp.read()))
    except urllib.error.HTTPError as err:
        print(err.code)
    except OSError as err:
        print(f'request failed: {err}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
