import copy
import unittest
from measurement_quality import new_passes, quality_problems, process_problem


def process(pid=42, start=100):
    fields = ['S'] + ['0'] * 18 + [str(start)] + ['0'] * 4
    return {'path': f'/proc/{pid}', 'cmdline': 'fixture',
            'stat': f'{pid} (worker (name)) ' + ' '.join(fields),
            'status': 'VmRSS:\t1000 kB\n', 'fdCount': 4,
            'limits': 'Max open files            1024                 4096                 files\n'}


def record():
    samples = []
    for at, tick, stamp in [(100, 10, 90), (105, 11, 90), (110, 12, 101), (115, 13, 101)]:
        samples.append({'at': at, 'pppoe': {'value': {'ticks': tick, 'pass': {'totalMs': 1}}},
                        'binding': {'value': {'rssKb': 1000, 'pass': {'at': stamp}, 'timings': {'totalMs': 2}}},
                        'processes': [process()], 'platformProcesses': {'netifd': [process(43)]},
                        'memory': 'MemTotal: 2097152 kB\nMemAvailable: 1500000 kB\n'})
    return {'at': 100, 'cpuBefore': [process()],
            'platformLimitsBefore': {'netifd': {'processes': [process(43)]}}, 'samples': samples}


class MeasurementQualityTests(unittest.TestCase):
    def test_cached_passes_and_first_boundary_do_not_inflate_sample_count(self):
        value = record()
        passes, errors = new_passes(value, 'binding')
        self.assertEqual(errors, [])
        self.assertEqual(passes, [{'key': 101, 'observedAt': 110, 'ms': 2}])
        self.assertEqual(len(new_passes(value, 'pppoe')[0]), 3)
        self.assertEqual(quality_problems(value, 1), [])
        self.assertIn('binding: 1 new observed passes, requires 100', quality_problems(value, 100))

    def test_missing_reversed_and_over_budget_passes_are_preserved_as_errors(self):
        for change, expected in [(None, 'unread'), (80, 'backwards')]:
            value = record()
            value['samples'][-1]['binding']['value']['pass']['at'] = change
            self.assertTrue(any(expected in e for e in quality_problems(value)))
        value = record()
        value['samples'][2]['binding']['value']['timings']['totalMs'] = 3001
        self.assertTrue(any('3001 ms exceeds 3000' in e for e in quality_problems(value)))
        value = record()
        value['samples'][-1]['binding']['value']['timings']['totalMs'] = 3001
        self.assertTrue(any('cached pass duration changed' in e for e in quality_problems(value)))

    def test_fd_count_cannot_be_substituted_with_fdsize_or_unread_proc(self):
        for key, value in [('fdCount', None), ('fdCount', True), ('fdCount', 1024),
                           ('status', ''), ('stat', ''), ('limits', '')]:
            with self.subTest(key=key, value=value):
                self.assertIsNotNone(process_problem({**process(), key: value}))
        self.assertIsNone(process_problem(process()))

    def test_counter_identity_preserves_two_passes_in_one_second_and_clock_steps(self):
        value = record()
        value['schema'] = 3
        for sample, tick, wall, duration in zip(value['samples'], [20, 21, 22, 22], [90, 100, 100, 100], [1, 2, 3, 3]):
            sample['binding']['value'].update(ticks=tick, **{'pass': {'at': wall}, 'timings': {'totalMs': duration}})
        passes, errors = new_passes(value, 'binding')
        self.assertEqual(errors, [])
        self.assertEqual([p['key'] for p in passes], [21, 22])
        self.assertEqual([p['ms'] for p in passes], [2, 3])
        # NTP can change wall time. A new process counter is still a new pass.
        value['samples'][2]['binding']['value']['pass']['at'] = 1
        self.assertEqual(new_passes(value, 'binding'), (passes, []))
        value['samples'][3]['binding']['value']['ticks'] = 19
        self.assertTrue(any('backwards' in e for e in new_passes(value, 'binding')[1]))

    def test_counter_identity_cannot_accept_missing_counters_or_changed_cached_duration(self):
        value = record()
        value['schema'] = 3
        self.assertTrue(any('unread' in e for e in new_passes(value, 'binding')[1]))
        for sample in value['samples']:
            sample['binding']['value']['ticks'] = 20
        value['samples'][2]['binding']['value']['timings']['totalMs'] = 9
        self.assertTrue(any('cached pass duration changed' in e for e in new_passes(value, 'binding')[1]))

    def test_nonfinite_or_boolean_duration_is_not_a_successful_pass(self):
        for bad in [float('nan'), float('inf'), float('-inf'), True]:
            value = record()
            value['samples'][2]['binding']['value']['timings']['totalMs'] = bad
            with self.subTest(bad=bad):
                self.assertTrue(any('unread' in e for e in new_passes(value, 'binding')[1]))

    def test_reused_pid_memory_pressure_and_missing_process_fail(self):
        for kind in ['restart', 'pressure', 'unread', 'missing', 'duplicate', 'rss']:
            value = copy.deepcopy(record())
            sample = value['samples'][2]
            if kind == 'restart': sample['processes'][0] = process(start=999)
            if kind == 'pressure': sample['memory'] = 'MemTotal: 2097152 kB\nMemAvailable: 65536 kB\n'
            if kind == 'unread': sample['memory'] = None
            if kind == 'missing': sample['processes'] = []
            if kind == 'duplicate': sample['processes'].append(process())
            if kind == 'rss': sample['binding']['value']['rssKb'] = 40001
            with self.subTest(kind=kind): self.assertTrue(quality_problems(value))


if __name__ == '__main__': unittest.main()
