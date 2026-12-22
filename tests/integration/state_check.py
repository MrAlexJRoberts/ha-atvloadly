#!/usr/bin/env python3
"""Check the running app's sockets and file permissions from inside it.

  state_check.py listeners --tcp ADDR:PORT:COMM [--tcp ...] --udp-user USER [...] [--docker-dns]
  state_check.py permissions

listeners lists every listening TCP socket and bound UDP socket in the app's
network namespace with the process that holds it, and fails on any that the
arguments don't allow: a TCP socket only at that address and port and held by
that process name, a UDP socket only when owned by one of the --udp-user
accounts. A process that has changed user (Avahi does) can't have its open
files read here without CAP_SYS_PTRACE, so the owning account, which the
kernel records with each socket, is what's matched. With --docker-dns,
sockets on 127.0.0.11 that no process here holds are allowed: that's Docker's
own DNS resolver on a user-defined network, which the test runs on and Home
Assistant OS doesn't have. It also fails on any listening abstract Unix
socket: those belong to the network namespace, and on Home Assistant OS every
host-network app shares this one, so any of them could connect.

permissions fails if anything under /data (atvloadly's data, signing keys,
Apple account sessions and pairing records) is not owned by root or can be
read, written or entered by anyone else, and checks the runtime files with
secrets in them.

Run as root in the app container (docker exec ... python3 -I - < state_check.py).
Only the Python standard library is used.
"""
import argparse
import ipaddress
import os
import socket
import stat
import struct
import sys

ACCEPTCON = 0x10000


def hex_addr(text, family):
    host, port = text.split(':')
    raw = bytes.fromhex(host)
    if family == socket.AF_INET:
        addr = socket.inet_ntop(family, struct.pack('<I', struct.unpack('>I', raw)[0]))
    else:
        addr = socket.inet_ntop(family, b''.join(struct.pack('<I', struct.unpack('>I', raw[i:i + 4])[0])
                                                 for i in range(0, 16, 4)))
    return str(ipaddress.ip_address(addr)), int(port, 16)


def socket_owners():
    """{inode: process name} for every socket a process holds."""
    owners = {}
    for pid in filter(str.isdigit, os.listdir('/proc')):
        try:
            with open(f'/proc/{pid}/comm', encoding='utf-8') as f:
                comm = f.read().strip()
            for fd in os.listdir(f'/proc/{pid}/fd'):
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
                if target.startswith('socket:['):
                    owners.setdefault(target[8:-1], comm)
        except OSError:
            continue
    return owners


def inet_sockets(owners):
    """[(proto, addr, port, comm, user)] of listening TCP and bound UDP sockets;
    comm is '?' when no process here can be seen holding it."""
    found = []
    for proto, family, wanted in (('tcp', socket.AF_INET, '0A'), ('tcp6', socket.AF_INET6, '0A'),
                                  ('udp', socket.AF_INET, '07'), ('udp6', socket.AF_INET6, '07')):
        try:
            with open(f'/proc/net/{proto}', encoding='utf-8') as f:
                lines = f.read().splitlines()[1:]
        except FileNotFoundError:
            continue
        for line in lines:
            fields = line.split()
            if fields[3] != wanted:
                continue
            addr, port = hex_addr(fields[1], family)
            found.append((proto.rstrip('6'), addr, port, owners.get(fields[9], '?'), _user(int(fields[7]))))
    return found


def abstract_listeners(owners):
    found = []
    with open('/proc/net/unix', encoding='utf-8') as f:
        for line in f.read().splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 8 and fields[7].startswith('@') and int(fields[3], 16) & ACCEPTCON:
                found.append((fields[7], owners.get(fields[6], '?')))
    return found


def listeners(args):
    owners = socket_owners()
    allowed_tcp = set()
    for spec in args.tcp or []:
        addr, port, comm = spec.rsplit(':', 2)
        allowed_tcp.add((str(ipaddress.ip_address(addr)), int(port), comm))
    failures = []
    for proto, addr, port, comm, user in inet_sockets(owners):
        held = f'{comm}, user {user}'
        if proto == 'tcp' and (addr, port, comm) in allowed_tcp:
            print(f'PASS  tcp {addr}:{port} ({held}) is expected')
            allowed_tcp.discard((addr, port, comm))
        elif proto == 'udp' and user in (args.udp_user or []):
            print(f'PASS  udp {addr}:{port} ({held}) is expected')
        elif args.docker_dns and addr == '127.0.0.11' and comm == '?':
            print(f"INFO  {proto} {addr}:{port}: Docker's DNS resolver for the test network")
        else:
            failures.append(f'unexpected {proto} socket {addr}:{port} ({held})')
    for addr, port, comm in sorted(allowed_tcp):
        failures.append(f'expected tcp {addr}:{port} ({comm}) is not listening')
    for name, comm in abstract_listeners(owners):
        failures.append(f'abstract Unix socket {name} held by {comm}: reachable from every host-network app')
    for f in failures:
        print(f'FAIL  {f}')
    return 1 if failures else 0


def mode_problem(path, want_mode, want_owner='root:root'):
    st = os.lstat(path)
    owner = f'{_user(st.st_uid)}:{_group(st.st_gid)}'
    got = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        return f'{path} is a symlink'
    if got != want_mode or owner != want_owner:
        return f'{path} is {owner} {got:04o}, want {want_owner} {want_mode:04o}'
    return None


def _user(uid):
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group(gid):
    import grp
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def permissions(args):
    failures, checked = [], 0
    for path, mode, owner in (('/data', 0o700, 'root:root'),
                              ('/data/config.yaml', 0o600, 'root:root'),
                              ('/data/machine-id', 0o600, 'root:root'),
                              ('/run/atvloadly-secure-config.yaml', 0o600, 'root:root'),
                              ('/run/atvloadly-backend', 0o2750, 'root:www-data')):
        if os.path.lexists(path):
            problem = mode_problem(path, mode, owner)
            failures += [problem] if problem else []
        elif path != '/data/machine-id':
            failures.append(f'{path} is missing')
    for root, dirs, files in os.walk('/data', followlinks=False):
        for name in dirs + files:
            path = os.path.join(root, name)
            # The Supervisor's own file, rewritten on every options change.
            if path == '/data/options.json':
                continue
            st = os.lstat(path)
            checked += 1
            if stat.S_ISLNK(st.st_mode):
                continue
            if st.st_uid != 0 or st.st_gid != 0:
                failures.append(f'{path} is owned by {_user(st.st_uid)}:{_group(st.st_gid)}, not root')
            elif stat.S_IMODE(st.st_mode) & 0o077:
                failures.append(f'{path} is {stat.S_IMODE(st.st_mode):04o}: open to group or others')
    for f in failures[:40]:
        print(f'FAIL  {f}')
    if len(failures) > 40:
        print(f'FAIL  …and {len(failures) - 40} more')
    if not failures:
        print(f'PASS  {checked} entries under /data are root-only; the runtime secrets and socket folder are locked down')
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    lst = sub.add_parser('listeners')
    lst.add_argument('--tcp', action='append')
    lst.add_argument('--udp-user', action='append')
    lst.add_argument('--docker-dns', action='store_true')
    sub.add_parser('permissions')
    args = parser.parse_args()
    return listeners(args) if args.cmd == 'listeners' else permissions(args)


if __name__ == '__main__':
    sys.exit(main())
