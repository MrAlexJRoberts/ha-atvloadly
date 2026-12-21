"""Browser test of the setup guide's notification section (docs/index.html).

    python3 tests/blueprint/page_check.py [--executable PATH] [--screenshots DIR]

Serves docs/ on 127.0.0.1 (a secure context, so the clipboard API works) and
checks, at a desktop and a phone size: the webhook ID generator, the URL built
from it, the copy buttons, that nothing is stored or requested elsewhere, the
import links, the GitHub preview and Copy Markdown, the layout fitting the
screen, and the page without JavaScript.

Needs the playwright Python package and its Chromium (or --executable).
"""

import argparse
import base64
import functools
import http.server
import importlib.util
import pathlib
import re
import sys
import threading

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('repo_tool', ROOT / 'scripts' / 'repo_tool.py')
repo_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repo_tool)

REPOSITORY = re.search(r'^url: "(.+)"$', (ROOT / 'atvloadly' / 'config.yaml').read_text(), re.M).group(1)
IMPORT_LINK = repo_tool.blueprint_import_link(REPOSITORY)
WEBHOOK_BASE = 'http://127.0.0.1:8123/api/webhook/'
BODY = '{"title":"{{title}}","message":"{{message}}"}'
ID_RE = re.compile(r'^atvloadly-[A-Za-z0-9_-]{43}$')

VIEWPORTS = {
    'desktop': {'viewport': {'width': 1280, 'height': 900}},
    'phone': {'viewport': {'width': 390, 'height': 844}, 'device_scale_factor': 3, 'is_mobile': True,
              'has_touch': True},
}

PASSED = []
FAILED = []


def check(name, ok, detail=''):
    (PASSED if ok else FAILED).append(name)
    print(('PASS  ' if ok else 'FAIL  ') + name + ('' if ok or not detail else f'\n      {detail}'), flush=True)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve():
    handler = functools.partial(Quiet, directory=str(ROOT / 'docs'))
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def decoded_length(webhook_id):
    tail = webhook_id.removeprefix('atvloadly-')
    return len(base64.urlsafe_b64decode(tail + '=' * (-len(tail) % 4)))


def visible(page, selector):
    return page.locator(selector).first.is_visible()


def guide_checks(browser, origin, size, options, screenshots):
    context = browser.new_context(**options)
    context.grant_permissions(['clipboard-read', 'clipboard-write'], origin=origin)
    page = context.new_page()
    requests, errors, failed = [], [], []
    page.on('request', lambda r: requests.append((r.url, r.post_data or '')))
    page.on('pageerror', lambda e: errors.append(str(e)))
    # A failed load is checked by its response below; the browser asks for
    # /favicon.ico by itself, and the page has none.
    page.on('console', lambda m: m.type == 'error' and not m.text.startswith('Failed to load resource')
            and errors.append(m.text))
    page.on('response', lambda r: r.status >= 400 and not r.url.endswith('/favicon.ico')
            and failed.append((r.status, r.url)))
    page.goto(origin + '/index.html#configure-notifications')
    page.wait_for_load_state('networkidle')

    first = page.locator('#webhook-id').text_content()
    check(f'{size}: an ID is made on load', bool(ID_RE.match(first)) and decoded_length(first) == 32, first)
    check(f'{size}: the URL is built from it', page.locator('#webhook-url').text_content() == WEBHOOK_BASE + first)
    page.locator('#new-webhook-id').click()
    second = page.locator('#webhook-id').text_content()
    check(f'{size}: New makes a different ID and updates the URL',
          ID_RE.match(second) and second != first and page.locator('#webhook-url').text_content() == WEBHOOK_BASE + second)
    many = page.evaluate('''() => { const seen = new Set();
        for (let i = 0; i < 500; i++) { newWebhookId(); seen.add(select('#webhook-id').textContent); }
        return [...seen]; }''')
    check(f'{size}: 500 IDs are all different and well formed',
          len(many) == 500 and all(ID_RE.match(i) and decoded_length(i) == 32 for i in many))
    page.locator('#new-webhook-id').click()
    current = page.locator('#webhook-id').text_content()

    for which, want in (('webhook-id', current), ('webhook-url', WEBHOOK_BASE + current), ('webhook-body', BODY)):
        page.evaluate('navigator.clipboard.writeText("")')
        button = page.locator(f'[data-copy="{which}"]')
        check(f'{size}: copy button for {which} is visible', button.is_visible())
        button.click()
        got = page.evaluate('navigator.clipboard.readText()')
        check(f'{size}: {which} copies exactly', got == want, (got, want))
        check(f'{size}: {which} shows a confirmation', page.locator('#feedback.on').is_visible())

    hrefs = page.eval_on_selector_all('#configure-notifications ~ ol a[href*="blueprint_import"]',
                                      'els => els.map(e => e.href)')
    check(f'{size}: both import links go to the blueprint import dialog for this repository',
          len(hrefs) == 2 and set(hrefs) == {IMPORT_LINK}, hrefs)
    check(f'{size}: the import button is visible in the guide', visible(page, '.guide-only a[href*="blueprint_import"]'))
    check(f'{size}: the contents link to the section', visible(page, 'aside a.jump[href="#configure-notifications"]'))
    check(f'{size}: troubleshooting is still in the contents', visible(page, 'aside a.jump[href="#troubleshooting"]'))

    width = page.evaluate('[document.documentElement.scrollWidth, window.innerWidth]')
    check(f'{size}: nothing is wider than the screen', width[0] <= width[1], width)
    for selector in ('#webhook-id', '#webhook-url', '#webhook-body'):
        box = page.locator(selector).bounding_box()
        field = page.locator(selector).locator('xpath=..').bounding_box()
        check(f'{size}: {selector} fits in its field', box['x'] + box['width'] <= field['x'] + field['width'] + 1,
              (box, field))

    stored = page.evaluate('[localStorage.length, sessionStorage.length, document.cookie, location.href]')
    check(f'{size}: nothing is stored and the ID is not in the address',
          stored[:3] == [0, 0, ''] and not context.cookies() and current not in stored[3], stored)
    elsewhere = [u for u, _ in requests if not u.startswith(origin) and not u.startswith('data:')]
    leaked = [u for u, body in requests if any(i in u or i in body for i in [first, second, current])]
    check(f'{size}: no request leaves the page\'s own origin', not elsewhere, elsewhere)
    check(f'{size}: no request carries a webhook ID', not leaked, leaked)
    check(f'{size}: no script errors', not errors, errors)
    check(f'{size}: everything the page loads is there', not failed, failed)

    if screenshots:
        page.locator('#configure-notifications').scroll_into_view_if_needed()
        page.evaluate("document.querySelector('#configure-notifications').scrollIntoView()")
        page.screenshot(path=str(pathlib.Path(screenshots) / f'guide-{size}.png'), full_page=False)

    # GitHub preview: the README as GitHub shows it.
    page.locator('button[data-mode="gh"]').click()
    check(f'{size}: GitHub preview shows the import badge', visible(page, '.gh-only.badges a[href*="blueprint_import"]'))
    check(f'{size}: GitHub preview hides the generator', not page.locator('#webhook-id').is_visible())
    check(f'{size}: GitHub preview links the setup guide for an ID',
          visible(page, '#configure-notifications ~ ol .gh-only a[href$="#configure-notifications"]'))
    width = page.evaluate('[document.documentElement.scrollWidth, window.innerWidth]')
    check(f'{size}: GitHub preview fits the screen', width[0] <= width[1], width)
    if screenshots:
        page.evaluate("document.querySelector('#configure-notifications').scrollIntoView()")
        page.screenshot(path=str(pathlib.Path(screenshots) / f'github-{size}.png'), full_page=False)
    page.evaluate('navigator.clipboard.writeText("")')
    page.locator('button[data-copy="md"]').click()
    markdown = page.evaluate('navigator.clipboard.readText()')
    check(f'{size}: Copy Markdown gives the README exactly',
          markdown == (ROOT / 'README.md').read_text(encoding='utf-8'))
    context.close()


def no_script_checks(browser, origin):
    context = browser.new_context(java_script_enabled=False)
    page = context.new_page()
    page.goto(origin + '/index.html')
    text = page.locator('#webhook-id').text_content()
    check('without JavaScript: no ID, and it says what to do instead', 'JavaScript' in text, text)
    check('without JavaScript: the copy and New buttons are hidden',
          not page.locator('#new-webhook-id').is_visible() and not page.locator('[data-copy="webhook-url"]').is_visible())
    check('without JavaScript: the settings to enter are still listed',
          'application/json' in page.locator('#configure-notifications ~ ol').text_content())
    context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--executable', help='a Chromium or Chrome binary instead of Playwright\'s')
    parser.add_argument('--screenshots', help='folder for screenshots of the section')
    args = parser.parse_args()
    if args.screenshots:
        pathlib.Path(args.screenshots).mkdir(parents=True, exist_ok=True)
    server = serve()
    origin = f'http://127.0.0.1:{server.server_address[1]}'
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=args.executable) if args.executable else p.chromium.launch()
            for size, options in VIEWPORTS.items():
                guide_checks(browser, origin, size, options, args.screenshots)
            no_script_checks(browser, origin)
            browser.close()
    finally:
        server.shutdown()
    print(f'{len(PASSED)} passed, {len(FAILED)} failed')
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
