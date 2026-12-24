import re
import unittest

from support import ROOT


class TestAppArmorProfile(unittest.TestCase):
    CHILDREN = ('dbus', 'avahi', 'nginx', 'usbmuxd', 'entrypoint', 'entrypoint//server', 'entrypoint//server//plumesign',
                'entrypoint//server//usbmuxd_restart')
    FLAGS = 'flags=(attach_disconnected,mediate_deleted)'

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / 'atvloadly' / 'apparmor.txt').read_text()
        cls.headers, cls.rules, name = {}, {}, None
        for number, line in enumerate(cls.text.splitlines(), 1):
            start = re.match(r'( *)profile (\S+)(.*)\{$', line)
            if start:
                name = start.group(2)
                cls.headers[name] = (len(start.group(1)), start.group(3).strip(), number)
                cls.rules[name] = []
            elif re.fullmatch(r' *\}', line):
                name = 'atvloadly' if line.startswith(' ') else None
            elif name and line.strip() and not line.strip().startswith('#'):
                cls.rules[name].append(' '.join(line.split()))

    def test_the_supervisor_renames_one_profile_and_no_other_line(self):
        # The Supervisor's own pattern
        lines = [line for line in self.text.splitlines() if re.match(r'^profile ([^ ]+).*$', line)]
        self.assertEqual(lines, [f'profile atvloadly {self.FLAGS} {{'])
        rest = self.text.replace(lines[0], '')
        self.assertNotRegex(re.sub(r'#.*|/\S*|\*_atvloadly\S*', '', rest), r'\batvloadly\b')

    def test_every_profile_is_there_and_none_is_nested_deeper(self):
        # AppArmor 3.1 compiles a profile inside a nested one but can't load it.
        self.assertEqual(sorted(self.headers), sorted(('atvloadly',) + self.CHILDREN))
        for name in self.CHILDREN:
            self.assertEqual(self.headers[name][0], 2, name)

    def test_every_profile_enforces(self):
        for name, (_, header, _) in self.headers.items():
            self.assertTrue(header.endswith(self.FLAGS), (name, header))
        self.assertNotRegex(re.sub(r'#.*', '', self.text), r'complain|unconfined\)|audit')

    def test_dockers_default_rules_are_in_every_profile(self):
        fixture = (ROOT / 'tests' / 'fixtures' / 'docker-default-deny-rules.txt').read_text().splitlines()
        denied = [line for line in fixture if line and not line.startswith('#')]
        network = {line for line in denied if line.startswith('deny network ')}
        self.assertEqual(len(denied) - len(network), 15)
        for name, rules in self.rules.items():
            for rule in denied:
                if rule in network:
                    family = rule.split()[2].rstrip(',')
                    self.assertFalse([r for r in rules if r.startswith('network') and family in r], (name, rule))
                else:
                    self.assertIn(rule, rules, name)

    def test_nothing_is_allowed_wholesale(self):
        for name, rules in self.rules.items():
            for rule in rules:
                self.assertNotRegex(rule, r'^(capability|network|file|signal|ptrace|mount|umount|remount|pivot_root|dbus|userns|all),?$', name)
                self.assertNotRegex(rule, r'^(allow |audit )?(mount|umount|remount|pivot_root|change_profile|userns)', name)
                self.assertNotRegex(rule, r'^/?(\{,\})?/?\*\*? ', name)
                if not rule.startswith('deny '):
                    self.assertNotRegex(rule, r' [rwmklidDaA]*[uU]x', (name, rule))
                    self.assertNotRegex(rule, r'^(owner )?/(usr|bin|sbin|lib|boot|etc/(passwd|group|ld))\S* \S*w', (name, rule))

    def test_the_services_can_run_only_what_they_need(self):
        runs = {name: sorted(r for r in rules if re.search(r' (r?m?r?i|[cC])x', r)) for name, rules in self.rules.items()}
        for name in ('dbus', 'avahi', 'nginx', 'usbmuxd', 'entrypoint//server//plumesign'):
            self.assertEqual(runs[name], [], name)
        self.assertEqual(runs['entrypoint//server'], ['/etc/init.d/usbmuxd cx,', '/usr/bin/plumesign cx,'])
        self.assertNotIn('python', ' '.join(runs['entrypoint'] + runs['entrypoint//server//usbmuxd_restart']))

    def test_each_nested_step_is_entered_by_its_program(self):
        for parent, child, program in (('entrypoint', 'entrypoint//server', '/usr/bin/atvloadly'),
                                       ('entrypoint//server', 'entrypoint//server//plumesign', '/usr/bin/plumesign'),
                                       ('entrypoint//server', 'entrypoint//server//usbmuxd_restart', '/etc/init.d/usbmuxd')):
            self.assertIn(f'{program} cx,', self.rules[parent])
            self.assertEqual(self.headers[child][1], f'{program} {self.FLAGS}')
        # "cx -> name" inside a nested profile looks for it in the wrong place.
        for name in self.CHILDREN:
            self.assertFalse([r for r in self.rules[name] if '->' in r], name)

    def test_capabilities_are_the_ones_the_app_starts_with(self):
        have = {name: {r.split()[1].rstrip(',') for r in rules if r.startswith('capability ')} for name, rules in self.rules.items()}
        dockerfile = (ROOT / 'atvloadly' / 'Dockerfile').read_text()
        service = (ROOT / 'atvloadly' / 'usbmuxd-service.sh').read_text()
        start = re.search(r'^ENTRYPOINT .*"--bounding-set=-all,([^"]+)"', dockerfile, re.M).group(1)
        self.assertEqual(have.pop('atvloadly'), {c.lstrip('+') for c in start.split(',')})
        usbmuxd = re.search(r'--bounding-set=-all,(\S+) --', service).group(1)
        self.assertEqual(have.pop('usbmuxd'), {c.lstrip('+') for c in usbmuxd.split(',')})
        for name, caps in have.items():
            self.assertEqual(caps, set(), name)

    def test_secrets_are_listed_only_where_they_belong(self):
        outer = ' '.join(r for r in self.rules['atvloadly'] if re.search(r' \S*r\S*,$', r))
        for secret in ('app.db', 'accounts.json', 'pairing_files', 'keys', 'lockdown', 'settings'):
            self.assertNotIn(secret, outer)
        self.assertIn('/data/** w,', self.rules['atvloadly'])
        for name in ('dbus', 'avahi', 'nginx', 'entrypoint//server//usbmuxd_restart'):
            self.assertFalse([r for r in self.rules[name] if r.startswith('/data')], name)
        self.assertEqual([r.split()[0] for r in self.rules['usbmuxd'] if r.startswith('/data')], ['/data/lockdown/', '/data/lockdown/*'])
        plumesign = [r.split()[0] for r in self.rules['entrypoint//server//plumesign'] if r.startswith('/data')]
        self.assertEqual(plumesign, ['/data/', '/data/PlumeImpactor/{,**}', '/data/PlumeImpactor/lib/**', '/data/{ipa,tmp}/{,**}',
                                     '/data/DeveloperDiskImages/{,**}'])
        self.assertIn('deny /data/{options.json,config.yaml,machine-id} rwklx,', self.rules['entrypoint//server'])
