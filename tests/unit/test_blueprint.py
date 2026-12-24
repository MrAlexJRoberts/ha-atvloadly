import base64
import html
import json
import re
import unittest

from support import ROOT, load

repo_tool = load('repo_tool', ROOT / 'scripts' / 'repo_tool.py')


class TestBlueprint(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import yaml

        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!input', lambda loader, node: ('!input', loader.construct_scalar(node)))
        cls.text = (ROOT / repo_tool.BLUEPRINT).read_text(encoding='utf-8')
        cls.doc = yaml.load(cls.text, Loader=Loader)
        cls.meta = cls.doc['blueprint']
        cls.repository = re.search(r'^url: "(.+)"$', (ROOT / 'atvloadly' / 'config.yaml').read_text(), re.M).group(1)

    def test_metadata(self):
        self.assertEqual(self.meta['domain'], 'automation')
        self.assertEqual(self.meta['homeassistant'], {'min_version': '2026.5.0'})
        self.assertEqual(self.meta['source_url'], f'{self.repository}/blob/main/{repo_tool.BLUEPRINT}')

    def test_webhook_trigger_is_local_post_only(self):
        self.assertEqual(self.doc['triggers'], [{
            'trigger': 'webhook', 'webhook_id': ('!input', 'webhook_id'),
            'allowed_methods': ['POST'], 'local_only': True}])

    def test_webhook_id_has_no_default_and_is_masked(self):
        webhook = self.meta['input']['webhook_id']
        self.assertNotIn('default', webhook)
        self.assertEqual(webhook['selector'], {'text': {'type': 'password'}})
        self.assertNotRegex(self.text, r'atvloadly-[A-Za-z0-9_-]{20,}')

    def test_recipients_are_companion_app_notify_entities(self):
        devices = self.meta['input']['devices']
        self.assertEqual(devices['default'], [])
        self.assertEqual(devices['selector'], {'entity': {
            'multiple': True, 'filter': [{'domain': 'notify', 'integration': 'mobile_app'}]}})
        self.assertEqual([o['value'] for o in self.meta['input']['recipients']['selector']['select']['options']],
                         ['selected', 'all'])
        self.assertIn("integration_entities('mobile_app')", self.doc['variables']['candidates'])

    def test_queued(self):
        self.assertEqual((self.doc['mode'], self.doc['max']), ('queued', 20))

    def test_sends_only_title_and_message_with_send_message(self):
        actions = json.dumps(self.doc['actions'])
        self.assertNotIn('notify.notify', self.text)
        self.assertNotIn('notify.mobile_app_', self.text)
        self.assertNotRegex(self.text, r'trigger\.(data|query)')
        send = self.doc['actions'][-1]['repeat']['sequence']
        self.assertEqual(send, [{'action': 'notify.send_message', 'continue_on_error': True,
                                 'target': {'entity_id': '{{ repeat.item }}'}, 'data': '{{ notification }}'}])
        self.assertEqual(actions.count('notify.send_message'), 1)
        self.assertEqual(self.text.count('trigger.'), self.doc['variables']['notification'].count('trigger.'))
        self.assertIn("{%- for key in ['title', 'message'] -%}", self.doc['variables']['notification'])

    def test_links_in_the_docs(self):
        link = repo_tool.blueprint_import_link(self.repository)
        readme = (ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn(f'(https://my.home-assistant.io/badges/blueprint_import.svg)]({link})', readme)
        page = (ROOT / 'docs' / 'index.html').read_text(encoding='utf-8')
        self.assertEqual(page.count(f'href="{html.escape(link)}"'), 1)
        self.assertIn('id="configure-notifications"', page)
        self.assertIn('href="#configure-notifications"', page)

    def test_documented_manual_automation(self):
        import yaml
        docs = (ROOT / 'atvloadly' / 'DOCS.md').read_text(encoding='utf-8')
        block = re.search(r'<!-- legacy-automation:start -->\n```yaml\n(.*?)```\n<!-- legacy-automation:end -->',
                          docs, re.S).group(1)
        automation = yaml.safe_load(block)
        self.assertEqual(automation['triggers'], [{'trigger': 'webhook', 'webhook_id': 'YOUR-WEBHOOK-ID',
                                                   'allowed_methods': ['POST'], 'local_only': True}])
        self.assertEqual(automation['mode'], 'queued')
        self.assertEqual(automation['actions'][0]['action'], 'notify.mobile_app_YOUR_DEVICE')

    def test_upstream_bodies_fixture(self):
        fixture = json.loads((ROOT / 'tests' / 'blueprint' / 'upstream-v0.9.3-bodies.json').read_text(encoding='utf-8'))
        for body in fixture['bodies']:
            decoded = json.loads(base64.b64decode(body['body_base64']))
            self.assertEqual(decoded, {'title': body['title'], 'message': body['message']}, body['name'])
