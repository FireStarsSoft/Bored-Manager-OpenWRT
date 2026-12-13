import json
import pathlib
import runpy
import tempfile
import unittest

from test_rig_tools import measured

MODULE = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-measurements.py')))


def current_record():
    value = measured()
    value.update(target='vm', board={'model': 'fixture'},
                 hostContext=dict(kernel='test', machine='x86_64', bootId='host', cpuModel='fixture',
                                  availableCpuIds=[0, 1], memoryTotalKiB=2097152), guestBootId='guest')
    return value


class MeasurementSummaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = pathlib.Path(temporary.name) / 'raw.json'

    def summarize(self, value):
        self.path.write_text(json.dumps(value))
        return MODULE['summarize']([self.path])

    def test_valid_current_record_keeps_independent_passes(self):
        value = current_record()
        result = self.summarize(value)
        self.assertEqual(result['passes']['pppoe']['samples'], 19)
        self.assertEqual(result['passes']['binding']['samples'], 6)
        self.assertEqual(result['verification'], 'current window gates re-evaluated')
        self.assertFalse(result['qualified'])

    def test_historical_schema_is_diagnostic_without_new_acceptance_claim(self):
        value = current_record()
        value['schema'] = 3
        for row in value['samples']:
            for name in ['pppoe', 'binding']:
                del row[name]['value']['passTotals']
        result = self.summarize(value)
        self.assertEqual(result['verification'], 'legacy diagnostic only; not current acceptance')
        self.assertFalse(result['qualified'])
        self.assertFalse(result['calibrated'])

    def test_complete_flag_cannot_hide_failed_resource_read_or_backend_gates(self):
        for error in ['fd', 'rss', 'memory', 'read', 'backend', 'too-few-passes', 'one-daemon']:
            value = current_record()
            if error == 'fd': value['samples'][3]['processes'][0]['fdCount'] = 1024
            if error == 'rss': value['samples'][3]['binding']['value']['rssKb'] = 40001
            if error == 'memory': value['samples'][3]['memory'] = 'MemTotal: 2097152 kB\nMemAvailable: 60000 kB\n'
            if error == 'read': value['samples'][3]['sessions']['value']['read'] = False
            if error == 'backend': value['agent']['backend'] = 'bmfast'
            if error == 'too-few-passes': value['minimumPasses'] = 19
            if error == 'one-daemon': value['cpuAfter'] = value['cpuAfter'][:1]
            with self.subTest(error=error), self.assertRaises(ValueError):
                self.summarize(value)

    def test_complete_must_be_boolean_true_and_an_input_is_required(self):
        for flag in [1, 'true', False, None]:
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.summarize({**current_record(), 'complete': flag})
        with self.assertRaises(ValueError):
            MODULE['summarize']([])

    def test_statistics_expose_missing_values_without_bool_nan_or_negative_numbers(self):
        result = MODULE['distribution']([3, 5, None, True, float('nan'), float('inf'), -1])
        self.assertEqual(result['samples'], 2)
        self.assertEqual(result['missing'], 5)
        self.assertEqual(result['median'], 4)
        self.assertIsNone(result['p95'])


if __name__ == '__main__':
    unittest.main()
