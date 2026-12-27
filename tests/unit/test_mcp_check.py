import unittest

from support import ROOT, load

mcp_check = load('mcp_check', ROOT / 'tests' / 'integration' / 'mcp_check.py')


class TestMcpCheck(unittest.TestCase):
    RESULT = ('{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}},"protocolVersion":"2025-06-18",'
              '"serverInfo":{"name":"atvloadly-mcp","version":"v0.9.1"}}}')

    def test_initialize_over_sse(self):
        body = f'event: message\nid: 0_0\ndata: {self.RESULT}\n\n'.encode()
        self.assertEqual(mcp_check.verdict(200, 'text/event-stream', body), 'initialized')
        crlf = body.replace(b'\n', b'\r\n')
        self.assertEqual(mcp_check.verdict(200, 'text/event-stream', crlf), 'initialized')

    def test_initialize_as_json(self):
        self.assertEqual(mcp_check.verdict(200, 'application/json; charset=utf-8', self.RESULT.encode()),
                         'initialized')

    def test_errors_are_not_success(self):
        for status in (400, 401, 404, 500, 503):
            self.assertEqual(mcp_check.verdict(status, 'text/plain', b'nope'), str(status))
        self.assertTrue(mcp_check.verdict(200, 'text/html', b'<html>').startswith('200 but unreadable'))
        self.assertTrue(mcp_check.verdict(200, 'application/json', b'not json').startswith('200 but unreadable'))
        error = b'{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad"}}'
        self.assertTrue(mcp_check.verdict(200, 'application/json', error).startswith('200 but JSON-RPC error'))
        other = self.RESULT.replace('atvloadly-mcp', 'something-else').encode()
        self.assertTrue(mcp_check.verdict(200, 'application/json', other).startswith('200 but server is'))
        self.assertEqual(mcp_check.verdict(200, 'text/event-stream', b': keep-alive\n\n'),
                         '200 but no initialize result')
