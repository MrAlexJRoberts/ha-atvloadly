"""End-to-end test of the notifications blueprint against a real Home Assistant.

Run it with the Python of a virtualenv that has the homeassistant package:

    python tests/blueprint/ha_check.py

It starts Home Assistant in a temporary config folder, onboards a user,
registers fake Companion App devices whose push URL points at a local capture
server, imports the blueprint over the websocket API as the UI does, creates
automations from it through the config API, and then sends webhooks the way
atvloadly does. Nothing outside the temporary folder is touched.
"""

import asyncio
import base64
import json
import os
import pathlib
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import aiohttp
import yaml
from aiohttp import web

ROOT = pathlib.Path(__file__).resolve().parents[2]
BLUEPRINT_FILE = ROOT / 'blueprints' / 'automation' / 'apple-tv-app-manager-notifications.yaml'
DOCS_FILE = ROOT / 'atvloadly' / 'DOCS.md'
BODIES = json.loads((pathlib.Path(__file__).parent / 'upstream-v0.9.3-bodies.json').read_text())['bodies']
GITHUB_URL = ('https://github.com/MrAlexJRoberts/ha-atvloadly/blob/main/'
              'blueprints/automation/apple-tv-app-manager-notifications.yaml')
BLUEPRINT_PATH = 'MrAlexJRoberts/apple-tv-app-manager-notifications.yaml'
LOGGER = 'blueprints.apple_tv_app_manager.notifications'
FALLBACK_TITLE = 'Apple TV App Manager'
FALLBACK_MESSAGE = 'atvloadly sent a notification without a message.'

PASSED = []
FAILED = []


def check(name, ok, detail=''):
    (PASSED if ok else FAILED).append(name)
    print(('PASS  ' if ok else 'FAIL  ') + name + ('' if ok or not detail else f'\n      {detail}'), flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def new_webhook_id():
    return 'atvloadly-' + secrets.token_urlsafe(32)


class Capture:
    """Stands in for the Companion App push relay. Device 'broken' fails."""

    def __init__(self):
        self.pushes = []

    async def push(self, request):
        device = request.match_info['device']
        body = await request.json()
        self.pushes.append({'device': device, 'title': body.get('title'), 'message': body.get('message'),
                            'keys': sorted(body)})
        if device == 'broken':
            return web.json_response({'message': 'push relay rejected the notification'}, status=500)
        return web.json_response({})

    async def blueprint(self, request):
        return web.Response(text=BLUEPRINT_FILE.read_text(encoding='utf-8'), content_type='text/yaml')

    async def wait(self, count, timeout=10):
        deadline = time.monotonic() + timeout
        while len(self.pushes) < count and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        return list(self.pushes)


class HA:
    def __init__(self, port, session):
        self.base = f'http://127.0.0.1:{port}'
        self.session = session
        self.token = None
        self.ws = None
        self.msg_id = 0

    def headers(self):
        return {'Authorization': f'Bearer {self.token}'}

    async def onboard(self):
        client_id = self.base + '/'
        async with self.session.post(self.base + '/api/onboarding/users', json={
                'client_id': client_id, 'name': 'Test', 'username': 'test',
                'password': secrets.token_urlsafe(16), 'language': 'en'}) as r:
            code = (await r.json())['auth_code']
        async with self.session.post(self.base + '/auth/token', data={
                'grant_type': 'authorization_code', 'code': code, 'client_id': client_id}) as r:
            self.token = (await r.json())['access_token']
        self.ws = await self.session.ws_connect(self.base + '/api/websocket')
        await self.ws.receive_json()
        await self.ws.send_json({'type': 'auth', 'access_token': self.token})
        assert (await self.ws.receive_json())['type'] == 'auth_ok'

    async def call_ws(self, payload):
        self.msg_id += 1
        await self.ws.send_json({'id': self.msg_id, **payload})
        while True:
            msg = await self.ws.receive_json()
            if msg.get('id') == self.msg_id and msg.get('type') == 'result':
                return msg

    async def register_device(self, name, slug, manufacturer, push_url):
        async with self.session.post(self.base + '/api/mobile_app/registrations', headers=self.headers(), json={
                'app_id': 'io.robbie.HomeAssistant' if manufacturer == 'Apple' else 'io.homeassistant.companion.android',
                'app_name': 'Home Assistant', 'app_version': '2026.5', 'device_name': name,
                'manufacturer': manufacturer, 'model': 'Test', 'os_name': 'Test', 'os_version': '1',
                'supports_encryption': False, 'device_id': f'device-{slug}',
                'app_data': {'push_token': f'token-{slug}', 'push_url': push_url}}) as r:
            assert r.status == 201, await r.text()
            return (await r.json())['webhook_id']

    async def state(self, entity_id):
        async with self.session.get(f'{self.base}/api/states/{entity_id}', headers=self.headers()) as r:
            return (await r.json()) if r.status == 200 else None

    async def set_state(self, entity_id, state):
        async with self.session.post(f'{self.base}/api/states/{entity_id}', headers=self.headers(),
                                     json={'state': state}) as r:
            assert r.status in (200, 201)

    async def wait_state(self, entity_id, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if (s := await self.state(entity_id)) is not None:
                return s
            await asyncio.sleep(0.2)
        return None

    async def save_automation(self, automation_id, alias, config):
        async with self.session.post(f'{self.base}/api/config/automation/config/{automation_id}',
                                     headers=self.headers(), json={'alias': alias, **config}) as r:
            return r.status, await r.json()

    async def webhook(self, webhook_id, body=None, *, raw=None, method='POST',
                      content_type='application/json', headers=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        h = {'Content-Type': content_type, 'User-Agent': 'atvloadly', **(headers or {})}
        async with self.session.request(method, f'{self.base}/api/webhook/{webhook_id}', data=data,
                                        headers=h) as r:
            return r.status

    async def log_entries(self):
        return (await self.call_ws({'type': 'system_log/list'}))['result']

    async def clear_log(self):
        await self.call_ws({'type': 'call_service', 'domain': 'system_log', 'service': 'clear'})

    async def last_trace(self, automation_id):
        traces = (await self.call_ws({'type': 'trace/list', 'domain': 'automation',
                                      'item_id': automation_id}))['result']
        return max(traces, key=lambda t: t['timestamp']['start']) if traces else None


def ours(entries):
    return [' '.join(e['message']) for e in entries if e['name'] == LOGGER]


def webhook_log(entries, webhook_id):
    return [' '.join(e['message']) for e in entries if webhook_id in ' '.join(e['message'])]


async def run(config_dir):
    capture = Capture()
    capture_port = free_port()
    app = web.Application()
    app.router.add_post('/push/{device}', capture.push)
    app.router.add_get('/blueprints/apple-tv-app-manager-notifications.yaml', capture.blueprint)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, '127.0.0.1', capture_port).start()
    push_base = f'http://127.0.0.1:{capture_port}/push/'

    ha_port = free_port()
    (config_dir / 'configuration.yaml').write_text(f"""
homeassistant:
  name: Blueprint test
  latitude: 51.5
  longitude: -0.1
  elevation: 0
  unit_system: metric
  time_zone: UTC
  currency: GBP
  country: GB
http:
  server_host: 127.0.0.1
  server_port: {ha_port}
  use_x_forwarded_for: true
  trusted_proxies:
    - 127.0.0.1
api:
onboarding:
config:
automation: !include automations.yaml
mobile_app:
notify:
logger:
  default: warning
""")
    (config_dir / 'automations.yaml').write_text('[]\n')
    log = open(config_dir / 'hass-output.log', 'w')
    hass = subprocess.Popen([sys.executable, '-m', 'homeassistant', '-c', str(config_dir)],
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        async with aiohttp.ClientSession() as session:
            ha = HA(ha_port, session)
            deadline = time.monotonic() + 600
            while True:
                if hass.poll() is not None:
                    raise SystemExit(f'Home Assistant exited early, see {config_dir}/hass-output.log')
                try:
                    async with session.get(ha.base + '/api/onboarding') as r:
                        if r.status == 200:
                            break
                except aiohttp.ClientError:
                    pass
                if time.monotonic() > deadline:
                    raise SystemExit('Home Assistant did not start')
                await asyncio.sleep(1)
            await ha.onboard()
            # The HTTP API answers before every integration has loaded.
            while True:
                async with session.get(ha.base + '/api/config', headers=ha.headers()) as r:
                    config = await r.json()
                if config['state'] == 'RUNNING':
                    break
                if time.monotonic() > deadline:
                    raise SystemExit('Home Assistant did not finish starting')
                await asyncio.sleep(1)
            print(f'Home Assistant {config["version"]}', flush=True)
            if tuple(int(x) for x in config['version'].split('.')[:2]) >= (2026, 5):
                await tests(ha, capture, push_base, capture_port)
            else:
                await older_version_tests(ha, capture, push_base, capture_port)
    finally:
        hass.terminate()
        try:
            hass.wait(60)
        except subprocess.TimeoutExpired:
            hass.kill()
        log.close()
        await runner.cleanup()


async def tests(ha, capture, push_base, capture_port):
    from homeassistant.components.blueprint import importer

    # The import badge links a github.com file URL. Home Assistant fetches its
    # raw form and suggests a file name under the author's folder.
    check('GitHub URL maps to the raw file',
          importer._get_github_import_url(GITHUB_URL) == GITHUB_URL.replace(
              'https://github.com/', 'https://raw.githubusercontent.com/').replace('/blob/', '/'))

    imported = await ha.call_ws({'type': 'blueprint/import',
                                 'url': f'http://127.0.0.1:{capture_port}/blueprints/apple-tv-app-manager-notifications.yaml'})
    check('blueprint imports', imported['success'], imported)
    result = imported['result']
    check('blueprint validates on import', not result.get('validation_errors'), result.get('validation_errors'))
    saved = await ha.call_ws({'type': 'blueprint/save', 'domain': 'automation', 'path': BLUEPRINT_PATH,
                              'yaml': result['raw_data'], 'source_url': GITHUB_URL})
    check('blueprint saves', saved['success'], saved)
    listed = (await ha.call_ws({'type': 'blueprint/list', 'domain': 'automation'}))['result']
    check('blueprint is listed', BLUEPRINT_PATH in listed and 'error' not in listed[BLUEPRINT_PATH], listed.get(BLUEPRINT_PATH))

    async def create(automation_id, webhook_id, recipients='selected', devices=()):
        status, body = await ha.save_automation(automation_id, f'atvloadly {automation_id}', {
            'use_blueprint': {'path': BLUEPRINT_PATH, 'input': {
                'webhook_id': webhook_id, 'recipients': recipients, 'devices': list(devices)}}})
        entity = f'automation.atvloadly_{automation_id}'
        state = await ha.wait_state(entity)
        return status == 200 and state is not None and state['state'] == 'on', (status, body, state)

    async def sent(webhook_id, body, expect, **kw):
        capture.pushes.clear()
        status = await ha.webhook(webhook_id, body, **kw)
        got = await capture.wait(len(expect)) if expect else await settle(capture)
        return status, got

    # No Companion App devices yet: "every device" has nobody to send to.
    hook_all = new_webhook_id()
    ok, info = await create('all', hook_all, recipients='all')
    check('automation created from the blueprint (every device)', ok, info)
    await ha.clear_log()
    status, got = await sent(hook_all, {'title': 'x', 'message': 'y'}, [])
    entries = await ha.log_entries()
    check('every device, none registered: nothing sent, warning logged',
          status == 200 and not got and any('none of the Companion App devices' in m for m in ours(entries)),
          (status, got, ours(entries)))
    trace = await ha.last_trace('all')
    check('every device, none registered: run stops cleanly', trace and trace['script_execution'] == 'finished', trace)

    device_hook = await ha.register_device('Test Phone A', 'a', 'Apple', push_base + 'a')
    await ha.register_device('Test Phone B', 'b', 'Google', push_base + 'b')
    # Real devices also register sensors under mobile_app; only notify entities are targets.
    async with ha.session.post(f'{ha.base}/api/webhook/{device_hook}', json={'type': 'register_sensor', 'data': {
            'type': 'sensor', 'unique_id': 'battery_level', 'name': 'Battery Level', 'state': 80,
            'unit_of_measurement': '%', 'device_class': 'battery'}}) as r:
        check('a Companion App sensor registers too', r.status in (200, 201), await r.text())
    check('the sensor exists', await ha.wait_state('sensor.test_phone_a_battery_level') is not None)
    await ha.register_device('Broken Tablet', 'broken', 'Google', push_base + 'broken')
    for e in ('notify.test_phone_a', 'notify.test_phone_b', 'notify.broken_tablet'):
        check(f'{e} exists', await ha.wait_state(e) is not None)

    hook_one = new_webhook_id()
    ok, info = await create('one', hook_one, devices=['notify.test_phone_a'])
    check('automation created (one device)', ok, info)
    status, got = await sent(hook_one, {'title': 'atvloadly', 'message': 'test message'}, ['a'])
    check('one device: delivered once with title and message',
          status == 200 and [(p['device'], p['title'], p['message']) for p in got] == [('a', 'atvloadly', 'test message')],
          (status, got))
    check('only title and message reach the push relay',
          got and got[0]['keys'] == ['message', 'push_token', 'registration_info', 'title'], got)

    hook_two = new_webhook_id()
    ok, info = await create('two', hook_two, devices=['notify.test_phone_a', 'notify.test_phone_b'])
    check('automation created (two devices)', ok, info)
    status, got = await sent(hook_two, {'title': 'T', 'message': 'M'}, ['a', 'b'])
    check('two devices: each gets it once', sorted(p['device'] for p in got) == ['a', 'b'], got)

    hook_bad = new_webhook_id()
    ok, info = await create('broken', hook_bad, devices=['notify.broken_tablet', 'notify.test_phone_a'])
    check('automation created (failing device first)', ok, info)
    status, got = await sent(hook_bad, {'title': 'T', 'message': 'after failure'}, ['broken', 'a'])
    trace = await ha.last_trace('broken')
    check('a failing device does not stop the others',
          sorted(p['device'] for p in got) == ['a', 'broken'] and trace['script_execution'] == 'finished',
          (got, trace and trace['script_execution']))

    status, got = await sent(hook_all, {'title': 'T', 'message': 'all'}, ['a', 'b', 'broken'])
    check('every device: all three registered devices', sorted(p['device'] for p in got) == ['a', 'b', 'broken'], got)

    await ha.register_device('New Phone', 'new', 'Apple', push_base + 'new')
    await ha.wait_state('notify.new_phone')
    status, got = await sent(hook_all, {'title': 'T', 'message': 'new device'}, ['a', 'b', 'broken', 'new'])
    check('every device: a device registered later is included without editing the automation',
          sorted(p['device'] for p in got) == ['a', 'b', 'broken', 'new'], got)

    hook_none = new_webhook_id()
    ok, info = await create('none', hook_none, devices=[])
    check('automation created with no devices chosen', ok, info)
    await ha.clear_log()
    status, got = await sent(hook_none, {'title': 'T\n2026-01-01 ERROR (MainThread) [fake] injected', 'message': 'M'}, [])
    entries = await ha.log_entries()
    check('no devices chosen: nothing sent, warning says so',
          not got and any('no devices are chosen' in m for m in ours(entries)), (got, ours(entries)))
    check('a title with line breaks stays on one log line',
          ours(entries) and all('\n' not in m and 'T 2026-01-01 ERROR' in m for m in ours(entries)), ours(entries))

    await ha.set_state('notify.test_phone_b', 'unavailable')
    await ha.clear_log()
    status, got = await sent(hook_two, {'title': 'T', 'message': 'M'}, ['a'])
    await settle(capture)
    entries = await ha.log_entries()
    check('unavailable chosen device: skipped and named in a warning, others still notified',
          [p['device'] for p in capture.pushes] == ['a']
          and any('notify.test_phone_b' in m and 'unavailable' in m for m in ours(entries)),
          (capture.pushes, ours(entries)))
    status, got = await sent(hook_all, {'title': 'T', 'message': 'M'}, ['a', 'broken', 'new'])
    await settle(capture)
    check('every device: unavailable device left out',
          sorted(p['device'] for p in capture.pushes) == ['a', 'broken', 'new'], capture.pushes)
    await ha.set_state('notify.test_phone_b', 'unknown')

    hook_gone = new_webhook_id()
    ok, info = await create('gone', hook_gone, devices=['notify.removed_phone', 'notify.test_phone_a'])
    status, got = await sent(hook_gone, {'title': 'T', 'message': 'M'}, ['a'])
    await settle(capture)
    check('chosen device that no longer exists: skipped', [p['device'] for p in capture.pushes] == ['a'], capture.pushes)

    # Payloads, all to phone A.
    cases = [
        ('empty object', {}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('no message', {'title': 'Only a title'}, 'Only a title', FALLBACK_MESSAGE),
        ('no title', {'message': 'Only a message'}, FALLBACK_TITLE, 'Only a message'),
        ('blank strings', {'title': '   ', 'message': '\n\t '}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('null values', {'title': None, 'message': None}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('wrong types', {'title': ['a'], 'message': {'b': 1}}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('booleans', {'title': True, 'message': False}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('numbers', {'title': 12.5, 'message': 42}, '12.5', 'atvloadly: 42'),
        ('surrounding whitespace trimmed', {'title': '  T  ', 'message': '\nline one\nline two\n\n'}, 'T', 'line one\nline two'),
        ('json array body', ['title', 'message'], FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('json string body', 'just a string', FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('extra fields ignored', {'title': 'T', 'message': 'A message.', 'target': 'notify.test_phone_b',
                                  'data': {'actions': [{'action': 'URI', 'uri': 'https://example.invalid'}]},
                                  'entity_id': 'notify.broken_tablet', 'action': 'notify.notify'}, 'T', 'A message.'),
        ('literal look-alike title', {'title': 'None', 'message': 'A message.'}, 'None', 'A message.'),
        ('numeric-looking text kept exactly', {'title': '1.50', 'message': '0.'}, '1.50', '0.'),
        ('companion command neutralised', {'title': 'T', 'message': 'request_location_update'}, 'T',
         'atvloadly: request_location_update'),
        ('padded command neutralised', {'title': 'T', 'message': '  clear_badge \n'}, 'T', 'atvloadly: clear_badge'),
        ('android command neutralised', {'title': 'T', 'message': 'command_dnd'}, 'T', 'atvloadly: command_dnd'),
        ('TTS command neutralised', {'title': 'T', 'message': 'TTS'}, 'T', 'atvloadly: TTS'),
        ('python literal look-alikes kept as text', {'title': 'None', 'message': "[1, 2] {'a': 1} True"},
         'None', "[1, 2] {'a': 1} True"),
        ('literal None message', {'title': 'True', 'message': 'None'}, 'True', 'atvloadly: None'),
        ('python literal look-alike message', {'title': 'T', 'message': "['a', 'b']"}, 'T', "['a', 'b']"),
        ('number-like strings kept as text', {'title': '007', 'message': '1e5 0x10 -0.0'}, '007', '1e5 0x10 -0.0'),
        ('templates are not run', {'title': "{{ states('sun.sun') }}", 'message': "{% if true %}yes{% endif %} {{ 7 * 7 }}"},
         "{{ states('sun.sun') }}", "{% if true %}yes{% endif %} {{ 7 * 7 }}"),
        ('long title cut', {'title': 'T' * 500, 'message': 'A message.'}, 'T' * 199 + '…', 'A message.'),
        ('one bare word gets a prefix', {'title': 'T', 'message': 'Done'}, 'T', 'atvloadly: Done'),
        ('long message cut', {'title': 'T', 'message': 'é' * 5000}, 'T', 'é' * 999 + '…'),
    ]
    for name, body, title, message in cases:
        status, got = await sent(hook_one, body, ['a'])
        await settle(capture)
        check(f'payload: {name}',
              [(p['title'], p['message']) for p in capture.pushes] == [(title, message)],
              (body, capture.pushes))

    for f in BODIES:
        capture.pushes.clear()
        await ha.webhook(hook_one, raw=base64.b64decode(f['body_base64']), content_type=f['content_type'])
        await capture.wait(1)
        await settle(capture)
        want = (f['title'].strip() or FALLBACK_TITLE, f['message'].strip() or FALLBACK_MESSAGE)
        check(f'atvloadly v0.9.3 body: {f["name"]}',
              [(p['title'], p['message']) for p in capture.pushes] == [want], (want, capture.pushes))

    # Requests the automation must not act on. Each is followed by a normal
    # notification: the queue runs in order, so anything the bad request had
    # started would arrive before it.
    async def refused(name, ok_status, **kw):
        capture.pushes.clear()
        status = await ha.webhook(kw.pop('webhook_id', hook_one), {'title': 'bad', 'message': 'bad'}, **kw)
        await ha.webhook(hook_one, {'title': 'sentinel', 'message': f'after {name}'})
        await capture.wait(1)
        await settle(capture)
        check(f'refused: {name}', status in ok_status
              and [(p['title'], p['message']) for p in capture.pushes] == [('sentinel', f'after {name}')],
              (status, capture.pushes))

    await ha.clear_log()
    await refused('GET', {405}, method='GET')
    await refused('PUT', {405}, method='PUT')
    await refused('HEAD', {200}, method='HEAD')
    await refused('remote client through a proxy', {200}, headers={'X-Forwarded-For': '203.0.113.9'})
    await refused('wrong webhook ID', {200}, webhook_id=new_webhook_id())
    entries = await ha.log_entries()
    check('refused methods and remote clients are logged',
          len(webhook_log(entries, hook_one)) >= 2, [' '.join(e['message']) for e in entries])

    capture.pushes.clear()
    status = await ha.webhook(hook_one, {'title': 'from LAN', 'message': 'M'}, headers={'X-Forwarded-For': '192.168.1.20'})
    await capture.wait(1)
    check('a client on the local network is accepted (local_only means local network, not just this host)',
          [p['title'] for p in capture.pushes] == ['from LAN'], capture.pushes)

    await refused('malformed JSON', {200}, raw=b'{"title": "unterminated')
    capture.pushes.clear()
    await ha.webhook(hook_one, raw=b'title=T&message=M', content_type='application/x-www-form-urlencoded')
    await capture.wait(1)
    await settle(capture)
    check('form body: not read, sent with the fallback text',
          [(p['title'], p['message']) for p in capture.pushes] == [(FALLBACK_TITLE, FALLBACK_MESSAGE)], capture.pushes)

    capture.pushes.clear()
    for i in range(8):
        await ha.webhook(hook_one, {'title': 'burst', 'message': str(i) + '.'})
    got = await capture.wait(8, timeout=20)
    check('queued: eight back-to-back notifications all arrive, in order',
          [p['message'] for p in got] == [f'{i}.' for i in range(8)], [p['message'] for p in got])

    # The manual automation DOCS.md gives for older versions, running next to
    # the blueprint, as an existing automation would.
    hook_manual = await legacy_automation(ha, 'test_phone_b')
    capture.pushes.clear()
    await ha.webhook(hook_manual, {'title': 'manual', 'message': 'still works'})
    await ha.webhook(hook_one, {'title': 'blueprint', 'message': 'also works'})
    got = await capture.wait(2)
    check('the documented manual automation keeps working alongside the blueprint',
          sorted((p['device'], p['title']) for p in got) == [('a', 'blueprint'), ('b', 'manual')], got)

    entries = await ha.log_entries()
    check('blueprint warnings never include a webhook ID',
          not any(h in m for m in ours(entries) for h in (hook_all, hook_one, hook_two, hook_bad, hook_none, hook_gone)),
          ours(entries))
    errors = [e for e in entries if e['level'] in ('ERROR', 'CRITICAL') and 'Error processing webhook' not in ' '.join(e['message'])
              and 'Error sending notification to Broken Tablet' not in ' '.join(e['message'])]
    check('no unexpected errors in the Home Assistant log', not errors,
          [(e['name'], ' '.join(e['message'])[:200]) for e in errors])


def docs_legacy_automation(webhook_id, device):
    """The manual automation from DOCS.md, filled in."""
    import re
    text = DOCS_FILE.read_text(encoding='utf-8')
    m = re.search(r'<!-- legacy-automation:start -->\n```yaml\n(.*?)```\n<!-- legacy-automation:end -->', text, re.S)
    assert m, 'DOCS.md has no legacy-automation block'
    filled = m.group(1).replace('YOUR-WEBHOOK-ID', webhook_id).replace('YOUR_DEVICE', device)
    return yaml.safe_load(filled)


async def legacy_automation(ha, device):
    webhook_id = new_webhook_id()
    config = docs_legacy_automation(webhook_id, device)
    alias = config.pop('alias')
    status, body = await ha.save_automation('legacy', alias, config)
    state = await ha.wait_state('automation.atvloadly_notifications')
    check('the documented manual automation is accepted', status == 200 and state and state['state'] == 'on',
          (status, body, state))
    return webhook_id


async def older_version_tests(ha, capture, push_base, capture_port):
    imported = await ha.call_ws({'type': 'blueprint/import',
                                 'url': f'http://127.0.0.1:{capture_port}/blueprints/apple-tv-app-manager-notifications.yaml'})
    errors = imported.get('result', {}).get('validation_errors') or []
    check('before 2026.5 the blueprint is refused with the version it needs',
          imported['success'] and errors == ['Requires at least Home Assistant 2026.5.0'], imported)

    await ha.register_device('Test Phone A', 'a', 'Apple', push_base + 'a')
    hook = await legacy_automation(ha, 'test_phone_a')
    cases = [
        ('test button', {'title': 'atvloadly', 'message': 'test message'}, 'atvloadly', 'test message'),
        ('empty object', {}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('blank and null', {'title': '  ', 'message': None}, FALLBACK_TITLE, FALLBACK_MESSAGE),
        ('trimmed', {'title': ' T ', 'message': '\nline one\nline two\n\n'}, 'T', 'line one\nline two'),
        ('command neutralised', {'title': 'T', 'message': 'clear_badge'}, 'T', 'atvloadly: clear_badge'),
        ('literal look-alikes kept as text', {'title': 'None', 'message': '1.50'}, 'None', '1.50'),
        ('templates are not run', {'title': '{{ 7 * 7 }}', 'message': "{{ states('sun.sun') }} here"},
         '{{ 7 * 7 }}', "{{ states('sun.sun') }} here"),
        ('json string body', 'just a string', FALLBACK_TITLE, FALLBACK_MESSAGE),
    ]
    for name, body, title, message in cases:
        capture.pushes.clear()
        await ha.webhook(hook, body)
        await capture.wait(1)
        await settle(capture)
        check(f'manual automation payload: {name}',
              [(p['device'], p['title'], p['message']) for p in capture.pushes] == [('a', title, message)],
              (body, capture.pushes))
    for f in BODIES:
        capture.pushes.clear()
        await ha.webhook(hook, raw=base64.b64decode(f['body_base64']), content_type=f['content_type'])
        await capture.wait(1)
        await settle(capture)
        want = (f['title'].strip() or FALLBACK_TITLE, f['message'].strip() or FALLBACK_MESSAGE)
        check(f'manual automation, atvloadly v0.9.3 body: {f["name"]}',
              [(p['title'], p['message']) for p in capture.pushes] == [want], (want, capture.pushes))
    capture.pushes.clear()
    status = await ha.webhook(hook, {'title': 'bad', 'message': 'bad request'}, method='GET')
    await ha.webhook(hook, {'title': 'sentinel', 'message': 'after GET'})
    await capture.wait(1)
    await settle(capture)
    check('manual automation refuses GET', status == 405 and [p['title'] for p in capture.pushes] == ['sentinel'],
          (status, capture.pushes))


async def settle(capture, quiet=0.6):
    """Wait until no push has arrived for `quiet` seconds."""
    last = -1
    while last != len(capture.pushes):
        last = len(capture.pushes)
        await asyncio.sleep(quiet)
    return list(capture.pushes)


def main():
    config_dir = pathlib.Path(tempfile.mkdtemp(prefix='ha-blueprint-'))
    keep = os.environ.get('KEEP_CONFIG') == '1'
    try:
        asyncio.run(run(config_dir))
    finally:
        print(f'{len(PASSED)} passed, {len(FAILED)} failed', flush=True)
        if FAILED or keep:
            print(f'Home Assistant config and log kept in {config_dir}')
        else:
            shutil.rmtree(config_dir, ignore_errors=True)
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
