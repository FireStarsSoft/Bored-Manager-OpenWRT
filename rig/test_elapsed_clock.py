import pathlib
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0,str(pathlib.Path(__file__).parent))
import elapsed_clock
import observe


class ElapsedClockTests(unittest.TestCase):
    def test_linux_measures_raw_when_adjusted_monotonic_is_slower_and_wall_steps(self):
        state={'raw':100.,'mono':200.,'wall':1000.}
        with mock.patch.object(elapsed_clock.sys,'platform','linux'), \
                mock.patch.object(elapsed_clock.time,'CLOCK_MONOTONIC_RAW',4,create=True), \
                mock.patch.object(elapsed_clock.time,'clock_gettime',side_effect=lambda _:state['raw'],create=True) as raw, \
                mock.patch.object(elapsed_clock.time,'monotonic',side_effect=lambda:state['mono']), \
                mock.patch.object(elapsed_clock.time,'time',side_effect=lambda:state['wall']):
            before=elapsed_clock.snapshot()
            state.update(raw=120.,mono=219.,wall=990.)
            record=elapsed_clock.interval(before)
        self.assertEqual(record['elapsedSeconds'],20.)
        self.assertEqual(record['adjustedMonotonicSeconds'],19.)
        self.assertEqual(record['wallSeconds'],-10.)
        self.assertEqual(raw.call_args_list,[mock.call(4),mock.call(4)])

    def test_windows_uses_performance_counter(self):
        with mock.patch.object(elapsed_clock.sys,'platform','win32'), \
                mock.patch.object(elapsed_clock.time,'perf_counter',return_value=42.) as counter, \
                mock.patch.object(elapsed_clock.time,'clock_gettime',create=True) as raw:
            self.assertEqual(elapsed_clock.now(),42.)
            self.assertEqual(elapsed_clock.clock_name(),'Windows performance counter')
        counter.assert_called_once_with();raw.assert_not_called()

    def test_missing_raw_clock_does_not_silently_measure_adjusted_time(self):
        with mock.patch.object(elapsed_clock.sys,'platform','linux'),mock.patch.object(elapsed_clock,'time') as timer:
            del timer.CLOCK_MONOTONIC_RAW
            with self.assertRaisesRegex(RuntimeError,'CLOCK_MONOTONIC_RAW'):elapsed_clock.now()
            timer.monotonic.assert_not_called()

    def test_negative_nonfinite_and_changed_clock_are_rejected(self):
        before={'clock':'raw','elapsed':100.,'adjustedMonotonic':200.,'wall':300.}
        for after in [{**before,'elapsed':99.},{**before,'elapsed':float('nan')},{**before,'clock':'other'}]:
            with self.assertRaises(ValueError):elapsed_clock.interval(before,after)

    def test_observation_default_reports_actual_raw_roundtrip(self):
        result=subprocess.CompletedProcess(['ssh'],0,b'{}',b'')
        with mock.patch.object(elapsed_clock.sys,'platform','linux'), \
                mock.patch.object(elapsed_clock.time,'CLOCK_MONOTONIC_RAW',4,create=True), \
                mock.patch.object(elapsed_clock.time,'clock_gettime',side_effect=[100.,120.],create=True):
            value=observe.read(['ssh'],'read-only',runner=mock.Mock(return_value=result))
        self.assertEqual(value['sshRoundTripMs'],20000.)
        self.assertEqual(value['elapsedClock'],'CLOCK_MONOTONIC_RAW')

    def test_observation_reports_clock_failure_without_making_an_ssh_call(self):
        runner=mock.Mock()
        def unavailable():raise RuntimeError('clock unavailable')
        value=observe.read(['ssh'],'read-only',runner=runner,clock=unavailable)
        self.assertFalse(value['ok']);self.assertIsNone(value['sshRoundTripMs'])
        runner.assert_not_called()

    def test_mixed_clock_samples_cannot_be_combined(self):
        samples=[{'ok':True,'sshRoundTripMs':20,'elapsedClock':'raw'},
                 {'ok':True,'sshRoundTripMs':19,'elapsedClock':'adjusted'}]
        with self.assertRaisesRegex(ValueError,'different host elapsed clocks'):observe.summarize(samples)
        self.assertIsNone(observe.summarize([{'ok':True,'sshRoundTripMs':20}])['elapsedClock'])


if __name__=='__main__':unittest.main(verbosity=2)
