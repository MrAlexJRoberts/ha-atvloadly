#!/usr/bin/env python3
"""Measure a running app, for information.

  performance.py measure --container NAME --out FILE.json -- <command that uploads>
  performance.py table FILE.json...

measure reads the time from start to READY, the image size, and the app's memory when
idle and at its highest while the command runs. Runs on the Docker host. Memory is
RssAnon added up over the app's processes, because the cgroup's own figure includes the
page cache, which grows with every upload. The upload's time includes starting the
container that sends it.

measure exits with 1 if the command failed, and 3 if it couldn't measure.
"""
import argparse
import datetime
import json
import platform
import subprocess
import sys
import threading
import time

READY = 'READY: '
NOT_MEASURED = 3
INTERVAL = 0.05
MIB = 1024 * 1024


class CommandFailed(Exception):
    pass


def docker(*args):
    return subprocess.run(['docker', *args], capture_output=True, text=True, check=True).stdout


def parse_time(text):
    """Docker prints nanoseconds, which datetime doesn't take."""
    whole, _, fraction = text.rstrip('Z').partition('.')
    moment = datetime.datetime.fromisoformat(whole).replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp() + float(f'0.{fraction or 0}')


def ready_seconds(started, log):
    for line in log.splitlines():
        stamp, _, text = line.partition(' ')
        if READY in text:
            return round(parse_time(stamp) - parse_time(started), 1)
    raise ValueError('the app is not READY')


def anonymous_kib(status):
    for line in status.splitlines():
        if line.startswith('RssAnon:'):
            return int(line.split()[1])
    return 0


def memory(pids):
    total = 0
    for pid in pids:
        try:
            with open(f'/proc/{pid}/status', encoding='utf-8') as f:
                total += anonymous_kib(f.read())
        except OSError:
            continue
    return total * 1024


def app_pids(container):
    return [int(p) for p in docker('top', container, '-eo', 'pid').split()[1:]]


def highest_memory(container, command):
    """The highest seen while command runs, and how long it took."""
    peak, done = 0, threading.Event()

    def sample():
        nonlocal peak
        pids, listed = [], 0
        while not done.is_set():
            if time.monotonic() - listed > 1:
                pids, listed = app_pids(container), time.monotonic()
            peak = max(peak, memory(pids))
            done.wait(INTERVAL)

    sampler = threading.Thread(target=sample)
    sampler.start()
    start = time.monotonic()
    try:
        if subprocess.run(command, stdout=subprocess.DEVNULL).returncode:
            raise CommandFailed
    finally:
        took = time.monotonic() - start
        done.set()
        sampler.join()
    return peak, took


def measure(container, command):
    info = json.loads(docker('inspect', container))[0]
    log = subprocess.run(['docker', 'logs', '--timestamps', container], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, check=True).stdout
    idle = memory(app_pids(container))
    peak, took = highest_memory(container, command)
    return {
        'version': info['Config']['Labels'].get('org.opencontainers.image.version', 'unknown'),
        'image': info['Config']['Image'], 'machine': platform.machine(),
        'image_mib': round(json.loads(docker('image', 'inspect', info['Image']))[0]['Size'] / MIB),
        'ready_s': ready_seconds(info['State']['StartedAt'], log),
        'idle_mib': round(idle / MIB, 1), 'peak_mib': round(peak / MIB, 1), 'upload_s': round(took, 1)}


ROWS = (('Start to READY', 'ready_s', 's'), ('Memory when idle', 'idle_mib', 'MiB'),
        ('Highest memory during a 1 GiB upload', 'peak_mib', 'MiB'), ('Time for that upload', 'upload_s', 's'),
        ('Image size', 'image_mib', 'MiB'))


def table(results):
    lines = [f"### Performance on {results[-1]['machine']}, for information", '',
             '| | ' + ' | '.join(r['version'] for r in results) + ' |', '|---|' + '---:|' * len(results)]
    lines += [f'| {name} | ' + ' | '.join(f'{r[key]} {unit}' for r in results) + ' |' for name, key, unit in ROWS]
    return '\n'.join(lines) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('measure')
    m.add_argument('--container', required=True)
    m.add_argument('--out', required=True)
    m.add_argument('command', nargs='+')
    t = sub.add_parser('table')
    t.add_argument('files', nargs='+')
    args = parser.parse_args(argv)
    if args.cmd == 'measure':
        try:
            result = measure(args.container, args.command)
        except CommandFailed:
            return 1
        except Exception as err:
            print(f'not measured: {err!r}', file=sys.stderr)
            return NOT_MEASURED
        with open(args.out, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
        return 0
    results = []
    for path in args.files:
        with open(path, encoding='utf-8') as f:
            results.append(json.load(f))
    print(table(results), end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
