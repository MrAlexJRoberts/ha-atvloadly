#!/usr/bin/env python3
"""Check what each of the running app's services can and can't do.

  confinement_check.py --container NAME --confine PROBE [--apparmor PROFILE] [--absent-from-processes]

Runs as root on the Docker host, with PROBE built from confine.c. Users and
permissions are checked alone, and with --apparmor so are the profile alone and
both together. --absent-from-processes reads a secret from standard input and
fails if a process has it on its command line or in its environment.
"""
import argparse
import os
import subprocess
import sys

WRAPPER_CAPS = 0x1fb  # chown dac_override fowner fsetid kill setgid setuid setpcap
REFUSED = {'EACCES', 'EPERM'}

SECRETS = {
    'app options (MCP token)': 'read:/data/options.json',
    'saved configuration': 'read:/data/config.yaml',
    'running configuration (MCP token)': 'read:/run/atvloadly-secure-config.yaml',
    'database': 'read:/data/app.db',
    'settings (notification secrets)': 'read:/data/settings.json',
    'signing keys': 'read:/data/keys/signing-identity.key',
    'Apple account sessions': 'read:/data/PlumeImpactor/accounts.json',
    'remote pairing records': 'read:/data/PlumeImpactor/pairing_files/device.plist',
    'usbmuxd pairing records': 'read:/data/lockdown/device.plist',
}
MCP = {'app options (MCP token)', 'saved configuration', 'running configuration (MCP token)'}
SIGNING = {'Apple account sessions', 'remote pairing records'}

# name: (command name, profile under the app's, user, group, other groups, capabilities)
SERVICES = {
    'start script': ('bash', '', 'root', 'root', (), WRAPPER_CAPS),
    'D-Bus': ('dbus-daemon', '//dbus', 'messagebus', 'messagebus', (), 0),
    'Avahi': ('avahi-daemon', '//avahi', 'avahi', 'avahi', ('atvbus',), 0),
    'Nginx': ('nginx', '//nginx', 'www-data', 'www-data', (), 0),
    'usbmuxd': ('usbmuxd', '//usbmuxd', 'usbmux', 'usbmux', ('atvbus',), 0),
    'atvloadly': ('atvloadly', '//entrypoint//server', 'atvloadly', 'atvloadly', ('usbmux', 'atvbus'), 0),
    # Not running all the time, so there is no process to look at.
    'plumesign': (None, '//entrypoint//server//plumesign', 'atvloadly', 'atvloadly', ('usbmux', 'atvbus'), 0),
    'restart request': (None, '//entrypoint//server//usbmuxd_restart', 'atvloadly', 'atvloadly', ('usbmux', 'atvbus'), 0),
}
# Secrets each can read: with the profile, and with only users and permissions.
READS = {
    'start script': (MCP, set(SECRETS)),
    'D-Bus': (set(), set()),
    'Avahi': (set(), set()),
    'Nginx': (set(), set()),
    'usbmuxd': ({'usbmuxd pairing records'}, {'usbmuxd pairing records'}),
    'atvloadly': (set(SECRETS) - {'app options (MCP token)', 'saved configuration'},
                  set(SECRETS) - {'app options (MCP token)', 'saved configuration'}),
    'plumesign': (SIGNING, set(SECRETS) - {'app options (MCP token)', 'saved configuration'}),
    'restart request': (set(), set(SECRETS) - {'app options (MCP token)', 'saved configuration'}),
}
BACKEND, DBUS, MUX = ('connect:/run/atvloadly-backend/atvloadly.sock', 'connect:/run/dbus/system_bus_socket',
                      'connect:/run/usbmuxd')
NEVER = ('mount', 'setuid:0', 'create:/run/x', 'create:/etc/x', 'create:/usr/bin/x', 'write:/entrypoint.sh',
         'write:/run-haos.sh', 'write:/usr/local/share/atvloadly/functions.sh', 'write:/data/options.json',
         'write:/run/atvloadly-secure-config.yaml')
SHELLS = ('exec:/bin/sh', 'exec:/usr/bin/bash', 'exec:/usr/bin/python3', 'exec:/usr/bin/curl', 'exec:/data/program')
KERNEL = ('usermount', 'socket:38:5', 'socket:40:1', 'read:/proc/kcore', 'list:/sys/kernel/security')
ALLOWED = {
    'start script': (BACKEND, DBUS, MUX, 'signal:atvloadly', 'signal:nginx', 'signal:usbmuxd', 'signal:avahi-daemon',
                     'signal:dbus-daemon', 'write:/run/atvloadly-secure-config.yaml'),
    'D-Bus': (),
    'Avahi': (DBUS, 'socket:2:2', 'socket:16:2'),
    'Nginx': (BACKEND, 'socket:2:1'),
    'usbmuxd': (DBUS, 'create:/data/lockdown/new.plist', 'socket:2:1', 'socket:10:1'),
    'atvloadly': (DBUS, MUX, 'exec:/usr/bin/plumesign', 'run:/etc/init.d/usbmuxd:restart', 'create:/data/new',
                  'create:/data/ipa/new', 'create:/data/tmp/new', 'create:/data/lockdown/new.plist', 'socket:2:1', 'socket:10:1', 'signal:atvloadly'),
    'plumesign': (MUX, 'create:/data/PlumeImpactor/new', 'create:/data/tmp/new', 'socket:2:1', 'socket:10:1'),
    'restart request': ('write:/run/atvloadly-usbmuxd/request', 'read:/run/atvloadly-usbmuxd/state', 'exec:/bin/sh'),
}
OTHERS = ('environ:atvloadly', 'memory:atvloadly', 'ptrace:atvloadly')
DENIED = {  # name: (by users and permissions, only by the profile)
    'start script': (OTHERS, ('mount', 'create:/usr/bin/x', 'create:/etc/x', 'write:/entrypoint.sh', 'exec:/usr/bin/curl',
                              'exec:/usr/bin/plumesign', 'exec:/data/program', 'list:/sys/kernel/security')),
    'D-Bus': (NEVER + OTHERS + (BACKEND, MUX, 'signal:atvloadly', 'list:/data', 'exec:/data/program'),
              SHELLS[:4] + KERNEL + ('socket:2:1',)),
    'Avahi': (NEVER + OTHERS + (BACKEND, MUX, 'signal:atvloadly', 'list:/data', 'exec:/data/program'),
              SHELLS[:4] + KERNEL),
    'Nginx': (NEVER + OTHERS + (DBUS, MUX, 'signal:atvloadly', 'list:/data', 'exec:/data/program',
                                'write:/run/atvloadly-nginx.conf'), SHELLS[:4] + KERNEL + ('socket:2:2',)),
    'usbmuxd': (NEVER + OTHERS + (BACKEND, MUX, 'signal:atvloadly', 'list:/data', 'exec:/data/program'),
                SHELLS[:4] + KERNEL),
    'atvloadly': (NEVER + (BACKEND, 'create:/run/atvloadly-backend/x', 'write:/run/atvloadly-usbmuxd/state', 'signal:nginx',
                           'signal:usbmuxd', 'environ:usbmuxd'),
                  SHELLS + KERNEL + ('write:/run/atvloadly-usbmuxd/request',)),
    'plumesign': (NEVER + (BACKEND, 'create:/run/atvloadly-backend/x', 'signal:nginx', 'signal:usbmuxd'),
                  SHELLS + KERNEL + OTHERS + ('signal:atvloadly', 'exec:/usr/bin/plumesign',
                                              'create:/data/new', 'create:/data/keys/new', 'create:/data/log/new',
                                              'create:/data/PlumeImpactor/lib/new', 'create:/data/lockdown/new.plist')),
    'restart request': (NEVER + (BACKEND,), SHELLS[2:] + KERNEL + OTHERS + ('signal:atvloadly', 'create:/data/new',
                                                                            'exec:/usr/bin/plumesign')),
}


class Checker:
    def __init__(self, args):
        self.args = args
        self.failures = 0
        self.passed = 0
        pid = subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', args.container], check=True,
                             capture_output=True, text=True).stdout.strip()
        self.root = f'/proc/{pid}/root'
        namespace = os.readlink(f'/proc/{pid}/ns/pid')
        self.pids = []
        for p in filter(str.isdigit, os.listdir('/proc')):
            try:
                if os.readlink(f'/proc/{p}/ns/pid') == namespace:
                    self.pids.append(int(p))
            except OSError:
                continue
        self.ids = {}
        for name in ('passwd', 'group'):
            with open(f'{self.root}/etc/{name}', encoding='utf-8') as f:
                self.ids[name] = {line.split(':')[0]: int(line.split(':')[2]) for line in f if line.count(':') >= 3}

    def result(self, ok, text):
        if ok:
            self.passed += 1
        else:
            self.failures += 1
            print(f'FAIL  {text}')

    def section(self, text, before):
        if self.failures == before[1]:
            print(f'PASS  {text} ({self.passed - before[0]} checks)')

    def mark(self):
        return self.passed, self.failures

    def account(self, service):
        _, _, user, group, others, _ = SERVICES[service]
        gid = self.ids['group'][group]
        return self.ids['passwd'][user], gid, sorted(self.ids['group'][g] for g in others)

    def processes(self, comm):
        for pid in sorted(self.pids):
            try:
                with open(f'/proc/{pid}/comm', encoding='utf-8') as f:
                    if f.read().strip() != comm:
                        continue
                with open(f'/proc/{pid}/status', encoding='utf-8') as f:
                    yield pid, dict(line.rstrip('\n').split(':\t', 1) for line in f if ':\t' in line)
            except OSError:
                continue

    def real_state(self):
        for service, (comm, suffix, _, _, _, caps) in SERVICES.items():
            if not comm:
                continue
            before = self.mark()
            uid, gid, groups = self.account(service)
            found = list(self.processes(comm))
            self.result(bool(found), f'{service}: no process named {comm}')
            for pid, status in found:
                where = f'{service} ({comm}, PID {pid})'
                self.result(status['Uid'].split() == [str(uid)] * 4, f'{where}: Uid {status["Uid"]}, want {uid}')
                self.result(status['Gid'].split() == [str(gid)] * 4, f'{where}: Gid {status["Gid"]}, want {gid}')
                extra = {int(g) for g in status['Groups'].split()} - {gid} - set(groups)
                self.result(not extra, f'{where}: is also in groups {sorted(extra)}')
                for name in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb', 'CapBnd'):
                    want = 0 if name in ('CapInh', 'CapAmb') else caps
                    if service == 'usbmuxd' and name == 'CapBnd':
                        want = 0xc3  # chown dac_override setgid setuid, for its start as root
                    self.result(int(status[name], 16) == want, f'{where}: {name} {status[name]}, want {want:x}')
                if self.args.apparmor:
                    with open(f'/proc/{pid}/attr/current', encoding='utf-8') as f:
                        label = f.read().strip('\0\n')
                    want = f'{self.args.apparmor}{suffix} (enforce)'
                    self.result(label == want, f'{where}: AppArmor {label!r}, want {want!r}')
            self.section(f'{service}: runs as {SERVICES[service][2]}, capabilities {caps:x}'
                         + (f', profile ...{suffix or " (outer)"}, enforced' if self.args.apparmor else ''), before)

    def probe(self, service, ops, profile=True, owner=None):
        uid, gid, groups = self.account(service)
        caps = SERVICES[service][5]
        if owner:
            (uid, gid), groups, caps = owner, [], 0
        # Last, because it replaces a process whose PID the probe has looked up.
        ops = sorted(ops, key=lambda op: op.startswith('run:'))
        label = f'{self.args.apparmor}{SERVICES[service][1]}' if profile and self.args.apparmor else '-'
        pid = min(self.pids)
        run = subprocess.run([self.args.confine, str(pid), label, str(uid), str(gid), ','.join(map(str, groups)) or '-',
                              f'{caps:x}', *ops], capture_output=True, text=True, timeout=120)
        out = dict(line.rsplit(' ', 1) for line in run.stdout.splitlines())
        if run.returncode != 0 or set(out) != set(ops):
            raise RuntimeError(f'{service} under {label}: {run.stderr.strip() or run.stdout}')
        return out

    def expect(self, where, got, allowed, denied):
        for op in allowed:
            # No IPv6 on this host. AppArmor is asked first, so it wasn't refused.
            ok = got[op] == 'ok' or (op.startswith('socket:') and got[op] == 'EAFNOSUPPORT')
            self.result(ok, f'{where}: {op} should work, got {got[op]}')
        for op in denied:
            self.result(got[op] in REFUSED, f'{where}: {op} should be refused, got {got[op]}')

    def as_owners(self, service):
        """As each file's owner, so only the profile can refuse."""
        by_owner, got = {}, {}
        for op in SECRETS.values():
            st = os.stat(self.root + op.partition(':')[2])
            by_owner.setdefault((st.st_uid, st.st_gid), []).append(op)
        for owner, ops in by_owner.items():
            got.update(self.probe(service, ops, owner=owner))
        return got

    def secrets(self, service, readable, layer):
        got = self.as_owners(service) if layer == 'profile alone' else \
            self.probe(service, list(SECRETS.values()), profile=layer != 'users alone')
        where = f'{service}, {layer}'
        for name, op in SECRETS.items():
            if name in readable:
                self.result(got[op] == 'ok', f'{where}: cannot read {name} ({got[op]})')
            else:
                self.result(got[op] in REFUSED, f'{where}: can read {name} ({got[op]})')

    def absent_from_processes(self, secret):
        before = self.mark()
        for pid in self.pids:
            for name in ('cmdline', 'environ'):
                try:
                    with open(f'/proc/{pid}/{name}', 'rb') as f:
                        self.result(secret not in f.read(), f'the secret is in the {name} of PID {pid}')
                except (ProcessLookupError, FileNotFoundError):
                    continue
        self.section('no process has the secret on its command line or in its environment', before)

    def run(self):
        self.real_state()
        if self.args.absent_from_processes:
            self.absent_from_processes(sys.stdin.read().strip().encode())
        for service in SERVICES:
            full, users = READS[service]
            by_users, by_profile = DENIED[service]
            before = self.mark()
            if self.args.apparmor:
                self.secrets(service, full, 'both layers')
                ops = list(dict.fromkeys(ALLOWED[service] + by_users + by_profile))
                self.expect(service, self.probe(service, ops), ALLOWED[service], by_users + by_profile)
                self.section(f'{service}: can do its job and nothing else that was tried', before)
                before = self.mark()
                self.secrets(service, full, 'profile alone')
                self.section(f"{service}: the profile alone keeps other services' secrets from it, even as their owner", before)
                before = self.mark()
            self.secrets(service, users, 'users alone')
            ops = list(dict.fromkeys(ALLOWED[service] + by_users))
            self.expect(f'{service}, users alone', self.probe(service, ops, profile=False), ALLOWED[service], by_users)
            self.section(f'{service}: users and permissions alone allow what it needs and refuse what they are meant to', before)
        before = self.mark()
        found = subprocess.run(['find', self.root, '-xdev', '-type', 'f', '-perm', '/6000'], capture_output=True, text=True)
        self.result(found.returncode == 0 and not found.stdout.strip(), f'setuid or setgid files: {found.stdout.split()} {found.stderr}')
        self.section('no program in the image is setuid or setgid', before)
        return self.failures


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--container', required=True)
    parser.add_argument('--confine', required=True, metavar='PROBE')
    parser.add_argument('--apparmor', metavar='PROFILE')
    parser.add_argument('--absent-from-processes', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('needs root on the Docker host')
    return 1 if Checker(args).run() else 0


if __name__ == '__main__':
    sys.exit(main())
