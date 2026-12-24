#!/usr/bin/env python3
"""Check that atvloadly is isolated the way the wrapper intends.

Usage: check-backend.py <server pid> <socket path>

Exits 0 if it is, and 3 if it isn't. Exits 1 if part of it couldn't be checked and
the rest was fine, as Python itself does when it fails. Prints what it found on
stderr. Runs as root, but without CAP_SYS_PTRACE, so what only the server's own user
can read in /proc is read as that user.
"""
import grp
import json
import os
import pwd
import socket
import stat
import sys

SERVER = '/usr/bin/atvloadly'
ACCOUNT = 'atvloadly'
GROUPS = ('atvloadly', 'usbmux', 'atvbus')
CAP_SETS = ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')
RUNTIME_CONFIG = '/run/atvloadly-secure-config.yaml'
TCP_LISTEN = '0A'
NOT_ISOLATED = 3
UNKNOWN = 1


class Unchecked(str):
    """Something that couldn't be checked, so not a problem in itself."""


def read(path):
    with open(path, 'rb') as f:
        return f.read()


def process_problems(pid, sock_path):
    problems = []
    try:
        exe = os.readlink(f'/proc/{pid}/exe')
        args = read(f'/proc/{pid}/cmdline').split(b'\0')[:-1]
        env = dict(item.split(b'=', 1) for item in read(f'/proc/{pid}/environ').split(b'\0') if b'=' in item)
    except OSError as err:
        return [Unchecked(f'cannot inspect process {pid}: {err.strerror or err}')]
    if exe != SERVER:
        problems.append(f'process {pid} is {exe}, not {SERVER}')
    config = [args[i + 1] for i, a in enumerate(args[:-1]) if a in (b'-c', b'--config')]
    if config != [RUNTIME_CONFIG.encode()]:
        problems.append(f'server config is {[c.decode(errors="replace") for c in config]}, not [{RUNTIME_CONFIG}]')
    if any(a == b'--listen-addr' or a.startswith(b'--listen-addr=') for a in args):
        problems.append('server was given --listen-addr')
    if env.get(b'LISTEN_ADDR') != b'unix:' + sock_path.encode():
        problems.append(f'server LISTEN_ADDR is {env.get(b"LISTEN_ADDR", b"unset").decode(errors="replace")}, '
                        f'not unix:{sock_path}')
    for name in (b'MCP_ENABLED', b'MCP_TOKEN'):
        if name in env:
            problems.append(f'server environment has {name.decode()}')
    return problems


def privilege_problems(pid, status_path=None):
    try:
        text = read(status_path or f'/proc/{pid}/status').decode()
    except OSError as err:
        return [Unchecked(f'cannot read the status of process {pid}: {err.strerror or err}')]
    fields = dict(line.split(':', 1) for line in text.splitlines() if ':' in line)
    account = pwd.getpwnam(ACCOUNT)
    problems = []
    for name, want in (('Uid', account.pw_uid), ('Gid', account.pw_gid)):
        # Real, effective, saved and filesystem.
        if fields.get(name, '').split() != [str(want)] * 4:
            problems.append(f'server {name} is {" ".join(fields.get(name, "missing").split())}, not {want} ({ACCOUNT})')
    allowed = {str(grp.getgrnam(g).gr_gid) for g in GROUPS}
    extra = sorted(set(fields.get('Groups', '').split()) - allowed)
    if extra:
        problems.append(f'server is also in group(s) {", ".join(extra)}')
    held = [k for k in CAP_SETS if int(fields.get(k, '1').strip(), 16)]
    if held:
        problems.append(f'server has capabilities ({", ".join(held)})')
    return problems


def as_account(user, check, *args):
    """check(*args), a list of problems, run in a child process as user."""
    account = pwd.getpwnam(user)
    receive, send = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(receive)
            if os.geteuid() == 0:
                os.setgroups([])
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)
            try:
                found = check(*args)
            except OSError as err:
                found = [Unchecked(f'cannot check process {args[0]}: {err.strerror or err}')]
            with os.fdopen(send, 'w', encoding='utf-8') as f:
                json.dump([[isinstance(p, Unchecked), p] for p in found], f)
            os._exit(0)
        except BaseException:
            os._exit(1)
    os.close(send)
    with os.fdopen(receive, encoding='utf-8') as f:
        text = f.read()
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        return [Unchecked(f'the check as {user} failed')]
    return [Unchecked(p) if unchecked else p for unchecked, p in json.loads(text)]


def socket_problems(sock_path):
    problems = []
    www = grp.getgrnam('www-data').gr_gid
    directory = os.path.dirname(sock_path)
    for path, kind, want_mode in ((directory, stat.S_ISDIR, 0o2750), (sock_path, stat.S_ISSOCK, 0o660)):
        try:
            st = os.lstat(path)
        except OSError as err:
            problems.append(Unchecked(f'{path}: {err.strerror or err}'))
            continue
        if not kind(st.st_mode):
            problems.append(f'{path} is not a {"directory" if kind is stat.S_ISDIR else "socket"}')
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, www, want_mode):
            problems.append(f'{path} is {st.st_uid}:{st.st_gid} {stat.S_IMODE(st.st_mode):o}, '
                            f'not 0:{www} (root:www-data) {want_mode:o}')
    return problems


def connects_as(user, sock_path):
    account = pwd.getpwnam(user)
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(3)
                s.connect(sock_path)
            os._exit(0)
        except PermissionError:
            os._exit(1)
        except BaseException:
            os._exit(2)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    if code not in (0, 1):
        raise OSError(f'connection test as {user} failed for another reason (exit {code})')
    return code == 0


def access_problems(sock_path):
    problems = []
    try:
        if not connects_as('www-data', sock_path):
            problems.append(f'www-data (Nginx) cannot connect to {sock_path}')
        for account in (ACCOUNT, 'nobody'):
            if connects_as(account, sock_path):
                problems.append(f'{account} can connect to {sock_path}')
    except (KeyError, OSError) as err:
        problems.append(Unchecked(err))
    return problems


def listening_tcp(pid, net='/proc/net'):
    listening = {}
    for name in ('tcp', 'tcp6'):
        try:
            lines = read(f'{net}/{name}').decode().splitlines()[1:]
        except FileNotFoundError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 9 and fields[3] == TCP_LISTEN:
                listening[fields[9]] = f'{name} {fields[1]}'
    found = []
    fd_dir = f'/proc/{pid}/fd'
    for fd in os.listdir(fd_dir):
        try:
            target = os.readlink(f'{fd_dir}/{fd}')
        except OSError:
            continue
        if target.startswith('socket:[') and target[8:-1] in listening:
            found.append(listening[target[8:-1]])
    return found


def listener_problems(pid):
    try:
        return [f'atvloadly is listening on TCP ({addr})' for addr in listening_tcp(pid)]
    except OSError as err:
        return [Unchecked(f'cannot list the sockets of process {pid}: {err.strerror or err}')]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or not argv[0].isdigit() or not argv[1].startswith('/'):
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    pid, sock_path = int(argv[0]), argv[1]
    problems = as_account(ACCOUNT, process_problems, pid, sock_path) + privilege_problems(pid)
    problems += socket_problems(sock_path) + access_problems(sock_path)
    problems += as_account(ACCOUNT, listener_problems, pid)
    for problem in problems:
        print(problem, file=sys.stderr)
    if any(not isinstance(p, Unchecked) for p in problems):
        return NOT_ISOLATED
    return UNKNOWN if problems else 0


if __name__ == '__main__':
    sys.exit(main())
