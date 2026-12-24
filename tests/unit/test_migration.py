import io
import os
import pathlib
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from support import ROOT


def load_migration_helper():
    import re
    import types
    text = (ROOT / 'scripts' / 'migrate-local-to-repo.sh').read_text(encoding='utf-8')
    m = re.search(r"<<'IN_HELPER'\n(.*?)\nIN_HELPER\n", text, re.S)
    module = types.ModuleType('migrate_helper')
    exec(compile(m.group(1), 'migrate-local-to-repo.sh (helper)', 'exec'), module.__dict__)
    return module


migrate = load_migration_helper()


def make_db(path, note):
    """In rollback-journal mode."""
    import sqlite3
    con = sqlite3.connect(path)
    with con:
        con.execute('CREATE TABLE notes (note TEXT)')
        con.executemany('INSERT INTO notes VALUES (?)', [(note,)] + [(f'row {i}' * 20,) for i in range(400)])
    con.close()


def db_note(path):
    import sqlite3
    con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        return con.execute('SELECT note FROM notes LIMIT 1').fetchone()[0]
    finally:
        con.close()


class TestMigration(unittest.TestCase):
    STAMP = '20261217-101500'

    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.base = self.root / 'apps' / 'data'
        self.src, self.dst = self.base / 'local_atvloadly', self.base / 'd37_atvloadly'
        for d in (self.src / 'PlumeImpactor' / 'lib', self.src / 'tmp', self.src / 'ipa' / '3', self.dst, self.root / 'share'):
            d.mkdir(parents=True)
        make_db(self.src / 'app.db', 'source database')
        (self.src / 'app.db-wal').write_bytes(b'source wal')
        (self.src / 'settings.json').write_text('{"source": true}')
        (self.src / 'options.json').write_text('{"from": "source"}')
        (self.src / 'ipa' / '3' / 'app.ipa').write_bytes(b'ipa')
        (self.src / 'PlumeImpactor' / 'lib' / 'libx.so').write_bytes(b'rebuilt on start')
        (self.src / 'tmp' / 'upload').write_bytes(b'work in progress')
        os.chmod(self.src / 'settings.json', 0o600)
        make_db(self.dst / 'app.db', 'fresh target database')
        (self.dst / 'app.db-wal').write_bytes(b'stale target wal')
        (self.dst / 'options.json').write_text('{"from": "target"}')
        self.outside = self.root / 'outside.txt'
        self.outside.write_text('precious')

    def run_helper(self, apply=True, action='migrate', stamp=STAMP, answer='SWAP', source='local_atvloadly'):
        """In this process, answering READY-TO-SWAP with `answer`."""
        env = {'SV_ROOT': str(self.root), 'FROM': source, 'TO': 'd37_atvloadly',
               'APPLY': 'true' if apply else 'false', 'ACTION': action, 'STAMP': stamp}
        out = io.StringIO()
        old_umask = os.umask(0o022)
        try:
            with redirect_stdout(out), redirect_stderr(out):
                return migrate.main(env, answer=answer if callable(answer) else (lambda: answer))
        finally:
            os.umask(old_umask)
            self.output = out.getvalue()

    def start_helper(self, stamp=STAMP, source='local_atvloadly'):
        """As its own process, up to READY-TO-SWAP."""
        import subprocess
        code = (ROOT / 'scripts' / 'migrate-local-to-repo.sh').read_text()
        import re
        helper = self.root / 'helper.py'
        helper.write_text(re.search(r"<<'IN_HELPER'\n(.*?)\nIN_HELPER\n", code, re.S).group(1))
        env = {'SV_ROOT': str(self.root), 'FROM': source, 'TO': 'd37_atvloadly', 'APPLY': 'true',
               'ACTION': 'migrate', 'STAMP': stamp, 'PATH': os.environ.get('PATH', '')}
        proc = subprocess.Popen([sys.executable, '-I', str(helper)], env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        lines = []
        for line in proc.stdout:
            lines.append(line)
            if line.strip() == 'READY-TO-SWAP':
                return proc
        proc.wait()
        self.fail('the helper ended without asking READY-TO-SWAP:\n' + ''.join(lines))

    def snapshot(self, path):
        return {str(p.relative_to(path)): (p.read_bytes() if p.is_file() and not p.is_symlink() else None)
                for p in sorted(path.rglob('*'))}

    def test_dry_run_changes_nothing(self):
        before = self.snapshot(self.root)
        self.assertEqual(self.run_helper(apply=False), 0)
        self.assertEqual(self.snapshot(self.root), before)
        self.assertIn('Dry run', self.output)

    def test_apply_replaces_the_target_and_keeps_its_options(self):
        source_before = self.snapshot(self.src)
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(db_note(self.dst / 'app.db'), 'source database')
        self.assertIn('app.db passes SQLite quick_check', self.output)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual((self.dst / 'options.json').read_text(), '{"from": "target"}')
        self.assertEqual((self.dst / 'ipa' / '3' / 'app.ipa').read_bytes(), b'ipa')
        self.assertEqual(stat.S_IMODE(os.stat(self.dst / 'settings.json').st_mode), 0o600)
        self.assertFalse((self.dst / 'tmp').exists())
        self.assertFalse((self.dst / 'PlumeImpactor' / 'lib').exists())
        old = self.base / f'd37_atvloadly.pre-migration-{self.STAMP}'
        self.assertEqual((old / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual(self.snapshot(self.src), source_before)
        self.assertEqual([p.name for p in self.base.iterdir() if '.migrating-' in p.name], [])

    def test_archive_is_private(self):
        self.assertEqual(self.run_helper(), 0)
        out = self.root / 'share' / 'atvloadly-migration'
        archive = out / f'local_atvloadly-{self.STAMP}.tar.gz'
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(archive).st_mode), 0o600)
        import tarfile
        with tarfile.open(archive) as tar:
            names = tar.getnames()
        self.assertIn('local_atvloadly/app.db', names)
        self.assertNotIn('local_atvloadly/PlumeImpactor/lib/libx.so', names)

    def test_never_writes_through_a_link_in_the_target(self):
        (self.dst / 'settings.json').symlink_to(self.outside)
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(self.outside.read_text(), 'precious')
        self.assertFalse((self.dst / 'settings.json').is_symlink())

    def test_refuses_a_link_out_of_the_source(self):
        (self.src / 'escape').symlink_to(self.outside)
        (self.src / 'ipa' / 'up').symlink_to('../../../outside.txt')
        before = self.snapshot(self.root)
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('escape', str(cm.exception))
        self.assertIn('ipa/up', str(cm.exception))
        self.assertEqual(self.snapshot(self.root), before)

    def test_copies_a_link_inside_the_source(self):
        (self.src / 'ipa' / 'current').symlink_to('3')
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(os.readlink(self.dst / 'ipa' / 'current'), '3')

    def test_skips_fifos(self):
        os.mkfifo(self.src / 'pipe')
        self.assertEqual(self.run_helper(), 0)
        self.assertFalse(os.path.lexists(self.dst / 'pipe'))
        self.assertIn('pipe (socket or FIFO)', self.output)

    def test_refuses_a_source_database_that_is_not_sqlite(self):
        (self.src / 'app.db').write_bytes(b'not a database')
        with self.assertRaises(migrate.Refused):
            self.run_helper()
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ['d37_atvloadly', 'local_atvloadly'])

    def test_refuses_a_symlinked_target(self):
        shutil.rmtree(self.dst)
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        self.dst.symlink_to(elsewhere)
        with self.assertRaises(migrate.Refused):
            self.run_helper()
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_removes_the_staging_folder_of_an_interrupted_run(self):
        leftover = self.base / 'd37_atvloadly.migrating-20261201-000000'
        leftover.mkdir()
        (leftover / 'half-copied').write_text('x')
        self.assertEqual(self.run_helper(), 0)
        self.assertFalse(leftover.exists())

    def test_swap_failure_puts_the_target_back(self):
        real_rename = os.rename
        calls = []

        def flaky(a, b):
            calls.append((a, b))
            if len(calls) == 2:
                raise OSError('simulated failure')
            return real_rename(a, b)

        with mock.patch.object(migrate.os, 'rename', flaky):
            with self.assertRaises(OSError):
                self.run_helper()
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertFalse(any('.migrating-' in p.name or '.pre-migration-' in p.name for p in self.base.iterdir()))

    def test_rollback_and_remove_old(self):
        self.assertEqual(self.run_helper(), 0)
        self.assertEqual(self.run_helper(action='rollback'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        migrated = self.base / f'd37_atvloadly.migrated-{self.STAMP}'
        self.assertEqual((migrated / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual(self.run_helper(action='remove-old'), 0)
        self.assertFalse(migrated.exists())
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ['d37_atvloadly', 'local_atvloadly'])
        with self.assertRaises(migrate.Refused):
            self.run_helper(action='remove-old')


    def test_refuses_a_corrupt_database(self):
        path = self.src / 'app.db'
        data = bytearray(path.read_bytes())
        page = int.from_bytes(data[16:18], 'big')
        data[page * 2:page * 2 + 64] = b'\xff' * 64  # damage a b-tree page, keep the header
        path.write_bytes(bytes(data))
        (self.src / 'app.db-wal').unlink()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('app.db failed its integrity check', str(cm.exception))
        self.assertEqual(db_note(self.dst / 'app.db'), 'fresh target database')
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ['d37_atvloadly', 'local_atvloadly'])

    def test_a_copy_that_differs_from_the_source_is_caught(self):
        real = migrate.copy_tree

        def tampered(src, staging, entries):
            digests = real(src, staging, entries)
            with open(os.path.join(staging, 'settings.json'), 'r+b') as f:
                f.write(b'X')
            return digests

        with mock.patch.object(migrate, 'copy_tree', tampered):
            with self.assertRaises(migrate.Refused) as cm:
                self.run_helper()
        self.assertIn('copy check failed for settings.json', str(cm.exception))
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')

    def test_apply_asks_before_the_swap(self):
        seen = {}

        def answer():
            staging = self.base / f'd37_atvloadly.migrating-{self.STAMP}'
            seen['target'] = (self.dst / 'app.db-wal').read_bytes()
            seen['staged'] = (staging / 'app.db-wal').read_bytes()
            seen['options staged'] = (staging / 'options.json').exists()
            return 'SWAP'

        self.assertEqual(self.run_helper(answer=answer), 0)
        self.assertEqual(seen, {'target': b'stale target wal', 'staged': b'source wal', 'options staged': False})
        self.assertIn('READY-TO-SWAP', self.output)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual((self.dst / 'options.json').read_text(), '{"from": "target"}')

    def test_no_swap_without_a_yes(self):
        for answer in ('ABORT', '', 'swap please'):
            stamp = '20261217-1015%02d' % len(answer)
            self.assertEqual(self.run_helper(answer=answer, stamp=stamp), 1, answer)
            self.assertIn('nothing in the target was changed', self.output)
            self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
            self.assertEqual([p.name for p in self.base.iterdir() if '.migrating-' in p.name or
                              '.pre-migration-' in p.name], [], answer)

    def test_script_rechecks_the_apps_before_answering(self):
        text = (ROOT / 'scripts' / 'migrate-local-to-repo.sh').read_text()
        tail = text[text.index('\nIN_HELPER\n)"\n'):]
        self.assertRegex(tail, r'READY-TO-SWAP(.*\n)*.*if apps_stopped; then\n.*SWAP.*\n.*else\n.*ABORT')

    def test_lock_spans_copy_and_swap(self):
        # The second run would delete the first one's copy.
        other = self.base / 'other_atvloadly'
        other.mkdir()
        (other / 'settings.json').write_text('{"source": "other"}')
        first = self.start_helper()
        staging = self.base / f'd37_atvloadly.migrating-{self.STAMP}'
        for kwargs in ({'source': 'other_atvloadly'}, {'source': 'other_atvloadly', 'stamp': '20261217-101501'},
                       {}, {'action': 'rollback'}, {'action': 'remove-old'}, {'apply': False}):
            with self.assertRaises(migrate.Refused, msg=kwargs) as cm:
                self.run_helper(**kwargs)
            self.assertIn('another run', str(cm.exception))
            self.assertTrue(staging.is_dir(), kwargs)
        out, _ = first.communicate('SWAP\n', timeout=30)
        self.assertEqual(first.returncode, 0, out)
        self.assertEqual((self.dst / 'settings.json').read_text(), '{"source": true}')

    def test_end_of_input_aborts_a_separate_helper(self):
        first = self.start_helper()
        out, _ = first.communicate('', timeout=30)
        self.assertEqual(first.returncode, 1, out)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertFalse((self.base / f'd37_atvloadly.migrating-{self.STAMP}').exists())

    def test_a_killed_helper_frees_the_lock(self):
        # The kernel drops the lock of a killed run.
        first = self.start_helper()
        first.kill()
        first.wait()
        self.assertTrue((self.base / f'd37_atvloadly.migrating-{self.STAMP}').is_dir())
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual(self.run_helper(stamp='20261217-101600'), 0)
        self.assertIn('Removing the staging folder of an interrupted run', self.output)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')

    def test_same_time_twice_is_refused_cleanly(self):
        self.assertEqual(self.run_helper(), 0)
        before = self.snapshot(self.base)
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('already exist', str(cm.exception))
        self.assertEqual(self.snapshot(self.base), before)

    def interrupted_swap(self):
        """What a kill between the two renames leaves."""
        self.assertEqual(self.run_helper(), 0)
        os.rename(self.dst, self.base / f'd37_atvloadly.migrating-{self.STAMP}')
        self.assertFalse(os.path.lexists(self.dst))

    def test_interrupted_swap_points_to_rollback(self):
        self.interrupted_swap()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper()
        self.assertIn('--rollback', str(cm.exception))

    def test_rollback_after_an_interrupted_swap(self):
        self.interrupted_swap()
        source_before = self.snapshot(self.src)
        self.assertEqual(self.run_helper(action='rollback'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual((self.dst / 'options.json').read_text(), '{"from": "target"}')
        self.assertFalse(os.path.lexists(self.base / f'd37_atvloadly.pre-migration-{self.STAMP}'))
        self.assertEqual(self.snapshot(self.src), source_before)
        self.assertIn('nothing to keep', self.output)
        self.assertEqual(self.run_helper(stamp='20261217-111500'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'source wal')
        self.assertEqual([n.name for n in self.base.iterdir() if '.migrating-' in n.name], [])

    def test_rollback_interrupted_between_its_renames(self):
        self.assertEqual(self.run_helper(), 0)
        os.rename(self.dst, self.base / f'd37_atvloadly.migrated-{self.STAMP}')
        self.assertEqual(self.run_helper(action='rollback'), 0)
        self.assertEqual((self.dst / 'app.db-wal').read_bytes(), b'stale target wal')
        self.assertEqual((self.base / f'd37_atvloadly.migrated-{self.STAMP}' / 'app.db-wal').read_bytes(), b'source wal')

    def test_rollback_with_a_missing_target_needs_a_plain_folder(self):
        self.interrupted_swap()
        old = self.base / f'd37_atvloadly.pre-migration-{self.STAMP}'
        os.rename(old, self.root / 'moved-away')
        old.symlink_to(self.root / 'moved-away')
        with self.assertRaises(migrate.Refused):
            self.run_helper(action='rollback')
        self.assertFalse(os.path.lexists(self.dst))
        self.assertTrue(old.is_symlink())

    def test_rollback_with_a_missing_target_names_other_runs(self):
        self.interrupted_swap()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper(action='rollback', stamp='20261201-000000')
        self.assertIn(f'd37_atvloadly.pre-migration-{self.STAMP}', str(cm.exception))
        self.assertFalse(os.path.lexists(self.dst))

    def test_rollback_refuses_a_target_that_is_not_a_folder(self):
        self.interrupted_swap()
        self.dst.write_text('not a folder')
        with self.assertRaises(migrate.Refused):
            self.run_helper(action='rollback')
        self.assertEqual(self.dst.read_text(), 'not a folder')
        self.assertTrue((self.base / f'd37_atvloadly.pre-migration-{self.STAMP}').is_dir())

    def test_remove_old_refuses_while_the_target_is_missing(self):
        # It's the only copy of the target's data then.
        self.interrupted_swap()
        with self.assertRaises(migrate.Refused) as cm:
            self.run_helper(action='remove-old')
        self.assertIn('--rollback', str(cm.exception))
        self.assertTrue((self.base / f'd37_atvloadly.pre-migration-{self.STAMP}').is_dir())

    def test_one_run_at_a_time(self):
        import fcntl
        fd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = self.snapshot(self.root)
        for action in ('migrate', 'rollback', 'remove-old'):
            with self.assertRaises(migrate.Refused) as cm:
                self.run_helper(action=action)
            self.assertIn('another run', str(cm.exception))
        self.assertEqual(self.snapshot(self.root), before)
