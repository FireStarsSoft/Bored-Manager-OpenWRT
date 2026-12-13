"""Readiness retries through the real peer workload loop; no VM or peer access."""
import pathlib
import tempfile
import time
import unittest
from unittest import mock

import host_peer as h
from test_host_peer import FunctionalFixtures


class ReferenceReadinessTests(FunctionalFixtures, unittest.TestCase):
    def test_transient_rows_recover_then_require_existing_full_strict_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            workload, vm, before, _ = self.functional(directory)
            for row in vm.inventory['assignments'][:896]: row['wanStatus'] = 'error'
            def recover(_):
                for row in vm.inventory['assignments']: row['wanStatus'] = 'bound'
            with mock.patch.object(h.time, 'sleep', side_effect=recover) as sleep:
                state = workload.state('patched', before, 150)
            result = workload.report['workload']['patched']
            self.assertTrue(result['complete'])
            self.assertEqual(len(result['observations']), 1)
            self.assertIn('896 recovery statuses', result['observations'][0]['error'])
            self.assertEqual(result['kernelProof']['movedClients'], [])
            self.assertEqual(result['stickyProof']['activeChoices'], 1000)
            self.assertEqual(len(state['inventory']['assignments']), 1000)
            self.assertFalse((pathlib.Path(directory)/'patched-0-state.json').exists())
            self.assertTrue((pathlib.Path(directory)/'patched-1-state.json').is_file())
            sleep.assert_called_once()
            self.assertFalse(workload.report['workload']['patchedWorkloadVerified'])

    def test_persistent_recovery_exhausts_existing_deadline_without_ready_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            workload, vm, before, _ = self.functional(directory)
            vm.inventory['assignments'][-1]['wanStatus'] = 'warning'
            clock = [10000.0]
            original_deadline = clock[0]+h.ROLLBACK_RESERVE+4
            workload.io.deadline = original_deadline
            def advance(seconds): clock[0] += seconds
            with mock.patch.object(h.time, 'monotonic', side_effect=lambda: clock[0]), \
                    mock.patch.object(h.time, 'sleep', side_effect=advance) as sleep:
                with self.assertRaisesRegex(TimeoutError, 'bounded full workload readiness: patched'):
                    workload.state('patched', before, 150)
            self.assertEqual(clock[0], original_deadline-h.ROLLBACK_RESERVE)
            self.assertEqual(sleep.call_args_list, [mock.call(3), mock.call(1)])
            result = workload.report['workload']['patched']
            self.assertFalse(result['complete'])
            self.assertGreaterEqual(len(result['observations']), 1)
            self.assertIn('1 recovery statuses', result['observations'][0]['error'])
            self.assertNotIn('kernelProof', result)
            self.assertNotIn('stickyProof', result)
            self.assertEqual(workload.io.deadline, original_deadline)
            self.assertLessEqual(workload.io.phase_deadline, original_deadline-h.ROLLBACK_RESERVE)
            self.assertFalse(any(pathlib.Path(directory).glob('patched-*-state.json')))

    def test_corruption_with_recovery_status_is_terminal_without_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            workload, vm, before, _ = self.functional(directory)
            vm.inventory['assignments'][0]['wanStatus'] = 'dialing'
            vm.inventory['assignments'][-1]['table'] = 999
            with mock.patch.object(h.time, 'sleep') as sleep:
                with self.assertRaises(ValueError) as failure:
                    workload.state('patched', before, 150)
            self.assertNotIsInstance(failure.exception, h.PendingWorkload)
            sleep.assert_not_called()
            result = workload.report['workload']['patched']
            self.assertFalse(result['complete'])
            self.assertEqual(result['observations'], [])
            self.assertIsNone(result['state'])
            self.assertNotIn('kernelProof', result)

    def test_complete_read_after_phase_deadline_cannot_claim_readiness(self):
        with tempfile.TemporaryDirectory() as directory:
            workload, _, before, _ = self.functional(directory)
            read = workload.reader.read
            def late_read(label, *, assignment_cohort_before, assignment_cohort_cross_outage=False):
                self.assertIs(assignment_cohort_before, before['inventory'])
                self.assertIs(assignment_cohort_cross_outage, False)
                state = read(label, assignment_cohort_before=assignment_cohort_before,
                             assignment_cohort_cross_outage=assignment_cohort_cross_outage)
                workload.io.phase_deadline = time.monotonic()-1
                return state
            with mock.patch.object(workload.reader, 'read', side_effect=late_read):
                with self.assertRaisesRegex(TimeoutError, 'full state read exceeded phase deadline'):
                    workload.state('patched', before, 150)
            result = workload.report['workload']['patched']
            self.assertFalse(result['complete'])
            self.assertTrue(pathlib.Path(result['state']['path']).is_file())
            self.assertNotIn('kernelProof', result)
            self.assertNotIn('stickyProof', result)
            self.assertFalse(workload.report['workload']['patchedWorkloadVerified'])
            self.assertFalse(workload.report['workload']['originalWorkloadRestored'])


if __name__ == '__main__': unittest.main()
