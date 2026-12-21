#!/usr/bin/env python3
"""Load the web UI in a real browser at an Ingress path, the way Home
Assistant shows it, and check that nothing leaves that path.

Usage: browser_check.py --url http://172.30.32.2:8099/api/hassio_ingress/CItoken/
                        [--executable PATH] [--screenshots DIR]

The URL is a stand-in for the Supervisor's Ingress proxy (run-integration.sh
starts one at the Supervisor's address): it serves the app under the Ingress
path only, strips the path and passes the request on, as the Supervisor does.
In headless Chromium (Playwright), the check:
  - loads the page and each of the app's routes, checks that each route shows
    its own page (one element that page always renders, with or without an
    Apple TV or account), and reloads a deep route;
  - asks the safe read-only API endpoints, from the page, and checks they
    answer with atvloadly's JSON;
  - opens the Tools page, whose scanner connects a WebSocket;
  - uploads an 8 MB file that is not an IPA through the page (atvloadly saves
    it, fails to parse it, deletes it and says so), so a request body goes
    through Ingress, Nginx and the socket;
and fails if any request, WebSocket included, goes outside the Ingress path,
if a script, stylesheet, image, font or page fails to load, if a module or
chunk fails to load, if the app shell or a route's page does not render, if
an API call the page makes gets a server error, if a safe endpoint does not
answer properly, or if the scanner's WebSocket or the upload does not get
through. Other page errors are listed but do not fail it. This is a smoke
test of the UI at the Ingress path, not a test of every feature.

Needs the playwright Python package and its Chromium (or --executable).
"""
import argparse
import json
import pathlib
import sys
import time

# Each route and an element its page always renders (v0.9.3's page templates).
ROUTES = {
    'home': '.home-page',
    'add-device': '.alert.atv-warning',
    'tools': '.atv-scanner-page .atv-scanner-log',
    'activity': '.activity-page header h1',
    'settings': '.settings-page .atv-section-heading',
    'account': '.atv-account-page .atv-account-table',
    'laboratory': '.alert.atv-warning',
}
# Read-only endpoints and what their data must be.
SAFE_API = {
    'api/version': lambda d: isinstance(d, dict) and isinstance(d.get('version'), str) and d['version'],
    'api/settings': lambda d: isinstance(d, dict) and {'app', 'task', 'update', 'notification', 'network'} <= set(d),
    'api/devices': lambda d: d is None or isinstance(d, list),
    'api/accounts': lambda d: d is None or isinstance(d, list),
    'api/apps': lambda d: d is None or isinstance(d, list),
}
API_GET = '''async (path) => {
  const res = await fetch('./' + path, {headers: {Accept: 'application/json'}});
  return {status: res.status, text: await res.text()};
}'''
LOADED_TYPES = {'document', 'script', 'stylesheet', 'image', 'font'}
CHUNK_ERRORS = ('Failed to fetch dynamically imported module', 'Importing a module script failed',
                'Loading chunk', 'Unable to preload CSS', 'error loading dynamically imported module')
UPLOAD = '''async () => {
  const body = new FormData();
  body.append('files', new Blob([new Uint8Array(8 * 1024 * 1024)]), 'not-an-app.ipa');
  const res = await fetch('./api/upload', {method: 'POST', body});
  return {status: res.status, text: await res.text()};
}'''


class Watch:
    """Everything the page asks for, and what went wrong."""

    def __init__(self, page, prefix):
        self.prefix = prefix
        self.ws_prefix = 'ws' + prefix[len('http'):]
        self.requests, self.failures, self.page_errors, self.websockets = [], [], [], []
        self.inflight = 0
        page.on('request', self.on_request)
        page.on('requestfinished', lambda r: self.done())
        page.on('requestfailed', self.on_failed)
        page.on('response', self.on_response)
        page.on('pageerror', lambda e: self.page_errors.append(str(e)))
        page.on('websocket', lambda ws: self.websockets.append(ws.url))

    def on_request(self, request):
        self.inflight += 1
        self.requests.append((request.resource_type, request.method, request.url))

    def done(self):
        self.inflight = max(0, self.inflight - 1)

    def on_failed(self, request):
        self.done()
        if request.resource_type in LOADED_TYPES:
            self.failures.append(f'{request.resource_type} {request.url} failed: {request.failure}')

    def on_response(self, response):
        if response.status >= 400 and response.request.resource_type in LOADED_TYPES:
            self.failures.append(f'{response.request.resource_type} {response.url} returned {response.status}')
        elif response.status >= 500 and response.url.startswith(self.prefix + 'api/'):
            self.failures.append(f'API {response.url} returned {response.status}')

    def escapes(self):
        out = [f'{kind} {method} {url}' for kind, method, url in self.requests
               if not url.startswith((self.prefix, 'data:', 'blob:'))]
        out += [f'websocket {url}' for url in self.websockets if not url.startswith(self.ws_prefix)]
        return out


def settle(page, watch, quiet=0.7, limit=20.0):
    """Wait until no request has been in flight for `quiet` seconds."""
    deadline, calm_since = time.monotonic() + limit, None
    while time.monotonic() < deadline:
        page.wait_for_timeout(100)
        if watch.inflight == 0:
            calm_since = calm_since or time.monotonic()
            if time.monotonic() - calm_since >= quiet:
                return
        else:
            calm_since = None


def run(url, executable=None, screenshots=None):
    from playwright.sync_api import sync_playwright
    problems, notes = [], []
    shots = pathlib.Path(screenshots) if screenshots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=executable) if executable else p.chromium.launch()
        page = browser.new_page(viewport={'width': 1280, 'height': 900})
        watch = Watch(page, url)
        try:
            page.goto(url, wait_until='load')
            settle(page, watch)
            if page.locator('.app-container').count() == 0:
                problems.append('the app shell (.app-container) did not render')
            if page.locator('style#haos-atv-fluid-layout').count() != 1:
                problems.append('the Home Assistant layout style is not in the page exactly once')
            for route, landmark in ROUTES.items():
                page.evaluate(f"location.hash = '#/{route}'")
                settle(page, watch)
                if page.evaluate('location.hash') != f'#/{route}':
                    problems.append(f"#/{route} did not stay on its route (now {page.evaluate('location.hash')})")
                try:
                    page.locator(f'.main-container {landmark}').first.wait_for(state='visible', timeout=5000)
                except Exception:  # Playwright's TimeoutError
                    problems.append(f'#/{route} did not render its page ({landmark} not shown)')
                if shots:
                    page.screenshot(path=str(shots / f'{route}.png'))
                if route == 'tools':
                    try:
                        page.get_by_text('Connected to scanner').first.wait_for(timeout=10000)
                    except Exception:  # Playwright's TimeoutError
                        problems.append("the Tools page's scanner WebSocket did not connect")
                    if not any('/ws/tools/scan' in u for u in watch.websockets):
                        problems.append('the Tools page opened no WebSocket to ws/tools/scan')
            page.evaluate("location.hash = '#/settings'")
            page.reload(wait_until='load')
            settle(page, watch)
            if page.locator('.app-container').count() == 0:
                problems.append('reloading #/settings did not render the app')
            for path, valid in SAFE_API.items():
                got = page.evaluate(API_GET, path)
                try:
                    answer = json.loads(got['text'])
                except ValueError:
                    answer = None
                ok = got['status'] == 200 and isinstance(answer, dict) and answer.get('code') == 200
                if not ok or not valid(answer.get('data')):
                    problems.append(f"GET {path} through Ingress: {got['status']} {got['text'][:120]!r}")
            upload = page.evaluate(UPLOAD)
            try:
                answer = json.loads(upload['text'])
            except ValueError:
                answer = {}
            if upload['status'] != 200 or answer.get('code') != -1 or 'No file uploaded' in str(answer.get('msg')):
                problems.append(f"the upload did not reach atvloadly as a file: {upload['status']} {upload['text'][:160]!r}")
            else:
                notes.append(f"upload of 8 MB reached atvloadly, which refused it as expected: {answer.get('msg')!r}")
            settle(page, watch)
        finally:
            browser.close()
    problems += [f'request outside the Ingress path: {e}' for e in watch.escapes()]
    problems += watch.failures
    for error in watch.page_errors:
        if any(marker in error for marker in CHUNK_ERRORS):
            problems.append(f'a module or chunk failed to load: {error[:200]}')
        else:
            notes.append(f'page error (not counted): {error[:200]}')
    api = sorted({u[len(url):].split('?')[0] for k, m, u in watch.requests if u.startswith(url + 'api/')})
    notes.insert(0, f'{len(watch.requests)} requests, all checked; {len(watch.websockets)} WebSocket(s): '
                    f"{', '.join(watch.websockets) or 'none'}; API paths: {', '.join(api) or 'none'}")
    return problems, notes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--url', required=True, help='the Ingress URL, ending in /')
    parser.add_argument('--executable', help='a Chromium or Chrome binary instead of Playwright\'s')
    parser.add_argument('--screenshots', help='directory for a screenshot of each route')
    args = parser.parse_args(argv)
    if not args.url.endswith('/'):
        parser.error('--url must end in /')
    problems, notes = run(args.url, args.executable, args.screenshots)
    for note in notes:
        print(f'INFO {note}')
    for problem in problems:
        print(f'FAIL {problem}')
    if not problems:
        print('PASS web UI in a browser at the Ingress path: every route, the scanner WebSocket, an upload '
              'and a reload, with nothing outside the path')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
