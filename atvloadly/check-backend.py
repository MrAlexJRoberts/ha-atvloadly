#!/usr/bin/env python3
"""Check, at startup, that atvloadly is isolated the way the wrapper intends.

Usage: check-backend.py <server pid> <socket path>

Run as root, once the server answers. Checks that:
  - the process is /usr/bin/atvloadly (upstream's entrypoint exec'd it), run
    with -c /run/atvloadly-secure-config.yaml and no --listen-addr, with
    LISTEN_ADDR naming the socket and no MCP_ENABLED or MCP_TOKEN;
  - the socket is a socket owned by root, group www-data, mode 0660, in a
    directory owned by root:www-data with mode 2750;
  - www-data can connect to it and an unrelated account (nobody) cannot;
  - the process holds no listening TCP socket, IPv4 or IPv6.
Prints every problem found on stderr, one per line, and exits 1; exits 0
silently when all hold. Only the Python standard library is used; nothing is
sent over the socket.
"""
import grp
import os
import pwd
import socket
import stat
import sys

SERVER = '/usr/bin/atvloadly'
RUNTIME_CONFIG = '/run/atvloadly-secure-config.yaml'
TCP_LISTEN = '0A'  # TCP_LISTEN in /proc/net/tcp's st column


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
        return [f'cannot inspect process {pid}: {err.strerror or err}']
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


def socket_problems(sock_path):
    problems = []
    www = grp.getgrnam('www-data').gr_gid
    directory = os.path.dirname(sock_path)
    for path, kind, want_mode in ((directory, stat.S_ISDIR, 0o2750), (sock_path, stat.S_ISSOCK, 0o660)):
        try:
            st = os.lstat(path)
        except OSError as err:
            problems.append(f'{path}: {err.strerror or err}')
            continue
        if not kind(st.st_mode):
            problems.append(f'{path} is not a {"directory" if kind is stat.S_ISDIR else "socket"}')
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, www, want_mode):
            problems.append(f'{path} is {st.st_uid}:{st.st_gid} {stat.S_IMODE(st.st_mode):o}, '
                            f'not 0:{www} (root:www-data) {want_mode:o}')
    return problems


def connects_as(user, sock_path):
    """True if the account can connect to the socket, False if refused."""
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
        if connects_as('nobody', sock_path):
            problems.append(f'nobody can connect to {sock_path}')
    except (KeyError, OSError) as err:
        problems.append(str(err))
    return problems


def listening_tcp(pid, net='/proc/net'):
    """Local addresses of the TCP sockets in LISTEN state that pid holds."""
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


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or not argv[0].isdigit() or not argv[1].startswith('/'):
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    pid, sock_path = int(argv[0]), argv[1]
    problems = process_problems(pid, sock_path) + socket_problems(sock_path) + access_problems(sock_path)
    try:
        problems += [f'atvloadly is listening on TCP ({addr})' for addr in listening_tcp(pid)]
    except OSError as err:
        problems.append(f'cannot list the sockets of process {pid}: {err.strerror or err}')
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
