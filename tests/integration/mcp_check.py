#!/usr/bin/env python3
"""Probe atvloadly's MCP endpoint with an initialize request.

Runs in the app's network namespace: inside the app container, or in a
container sharing its network, as a host-network process would on HAOS.

  docker exec -i -e TOKEN=<token or empty> <app> python3 -I - < mcp_check.py

The MCP listener is the app's Nginx on 127.0.0.1:<service_port> (5533 in the
integration test; MCP_URL overrides the URL); with MCP off nothing listens
there and this prints "request failed: ...".

Prints "initialized" when the server answers 200 with a JSON-RPC initialize
result from atvloadly's MCP server, the HTTP status for an HTTP error, or a
short reason when a 200 response is not a valid initialize result. Only the
Python standard library is used.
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
    """JSON-RPC messages from an application/json or text/event-stream body."""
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
    except ValueError as err:  # includes JSON errors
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
