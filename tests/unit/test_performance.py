import io
import itertools
import os
import unittest
from contextlib import redirect_stderr
from unittest import mock

from support import ROOT, load

performance = load('performance', ROOT / 'tests' / 'integration' / 'performance.py')


class TestPerformance(unittest.TestCase):
    RESULT = {'version': '0.7.3', 'machine': 'x86_64', 'ready_s': 2.4, 'idle_mib': 18.5, 'peak_mib': 82.6,
              'upload_s': 3.0, 'image_mib': 1093}

    def test_time_to_ready(self):
        log = ('2026-12-24T19:40:01.123456789Z [atvloadly-haos] Starting version 0.7.3\n'
               '2026-12-24T19:40:03.500000000Z [atvloadly-haos] READY: upstream API\n')
        self.assertEqual(performance.ready_seconds('2026-12-24T19:40:01Z', log), 2.5)
        with self.assertRaises(ValueError):
            performance.ready_seconds('2026-12-24T19:40:01Z', log.splitlines()[0])

    def test_memory_leaves_out_the_page_cache(self):
        self.assertEqual(performance.anonymous_kib('VmRSS:\t  900 kB\nRssAnon:\t  120 kB\nRssFile:\t  780 kB\n'), 120)
        self.assertGreater(performance.memory([os.getpid(), 2 ** 22 - 1]), 0)

    def test_the_highest_memory_is_kept(self):
        with mock.patch.object(performance, 'app_pids', return_value=[1]), \
             mock.patch.object(performance, 'memory', side_effect=itertools.chain([5, 90], itertools.repeat(7))):
            peak, took = performance.highest_memory('app', ['sleep', '0.3'])
        self.assertEqual(peak, 90)
        self.assertGreater(took, 0.2)

    def test_only_a_failed_upload_fails(self):
        def run(**kwargs):
            with mock.patch.object(performance, 'measure', **kwargs), redirect_stderr(io.StringIO()):
                return performance.main(['measure', '--container', 'app', '--out', '/dev/null', 'true'])
        self.assertEqual(run(return_value=self.RESULT), 0)
        self.assertEqual(run(side_effect=performance.CommandFailed), 1)
        self.assertEqual(run(side_effect=FileNotFoundError('docker')), performance.NOT_MEASURED)

    def test_table(self):
        text = performance.table([{**self.RESULT, 'version': '0.7.2', 'peak_mib': 80.1}, self.RESULT])
        self.assertIn('| | 0.7.2 | 0.7.3 |\n|---|---:|---:|\n', text)
        self.assertIn('| Highest memory during a 1 GiB upload | 80.1 MiB | 82.6 MiB |', text)
