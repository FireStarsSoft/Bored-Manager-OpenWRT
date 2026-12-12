import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from pass_capture import PassCapture, diagnostic_budget
from test_pass_observer import fixture
from test_resource_observer import host_fixture, stat


class PassCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        (self.root / 'work').mkdir()
        (self.root / 'work/qemu.pid').write_text('42')
        self.out = self.root / 'diagnostic'
        self.out.mkdir()
        self.vm = SimpleNamespace(profile={'role': 'scale'}, root=self.root,
            remote='/tmp/bm-rig-transition-123', ssh=['must-not-run-ssh'], ownership=Mock(), run=Mock())

    def tearDown(self):
        self.temp.cleanup()

    def capture(self, guest=None, host=None):
        if guest is None: guest = fixture([[10], [10, 20], [10, 20, 30]])
        if host is None: host = host_fixture()
        for name, rows in [('guest', guest), ('host', host)]:
            (self.out / (name + '.jsonl')).write_text(''.join(json.dumps(row)+'\n' for row in rows))
        value = PassCapture(self.vm, self.out)
        value.process = SimpleNamespace(wait=lambda **kwargs: 0, poll=lambda: 0)
        return value

    def test_budget_and_role_refusals_precede_capture(self):
        diagnostic_budget(26, 32, 0)
        for values in [(27, 32, 0), (110, 32, 100), (0, 1, 0), (20, 0, 0),
                       (True, 1, 0), (20, 1, False), (20, 1, 1)]:
            with self.assertRaises(ValueError): diagnostic_budget(*values)
        self.vm.profile['role'] = 'router'
        with self.assertRaises(ValueError): PassCapture(self.vm, self.out)
        self.vm.run.assert_not_called()

    def test_wrong_qemu_identity_stops_before_ssh_or_spawn(self):
        value = PassCapture(self.vm, self.out)
        for identity in [None, {'pid': 43}]:
            with patch('pass_capture.qemu_process', return_value=identity), patch('resource_observer.subprocess.Popen') as spawn:
                with self.assertRaises(ValueError): value.start()
                spawn.assert_not_called()
                self.vm.run.assert_not_called()

    @unittest.skipUnless(sys.platform == 'linux' and os.environ.get('UCODE_BIN'), 'real pinned ucode required')
    def test_actual_guest_guard_accepts_both_controller_markers_and_rejects_other_paths(self):
        # Only the bus is absent locally. Execute the actual guest script in
        # ucode: a valid controller marker must reach the connection check;
        # invalid paths must fail before that check. No marker file is opened
        # or created and this does not claim a successful ubus collection.
        modules = self.root / 'modules'
        modules.mkdir()
        (modules / 'ubus.uc').write_text('export function connect() { return null; };\n')
        command = [os.environ['UCODE_BIN'], '-L', str(modules / '*.uc')]
        if os.environ.get('UCODE_FS_DIR'):
            command += ['-L', os.environ['UCODE_FS_DIR'] + '/*.so']
        command += [str(pathlib.Path(__file__).with_name('pass-observer.uc'))]
        for remote in ['/tmp/bm-rig-transition-123', '/root/bm-rig-topology-123']:
            self.vm.remote = remote
            marker = PassCapture(self.vm, self.out).marker
            with self.subTest(marker=marker):
                result = subprocess.run(command, capture_output=True, text=True, timeout=5,
                    env=dict(os.environ, BM_RIG_OBSERVER_STOP=marker))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('observer cannot connect', result.stderr)
                self.assertNotIn('invalid stop marker', result.stderr)
        for marker in ['/etc/config/network', '/root/bm-rig-topology-x/observer-stop',
                       '/root/bm-rig-topology-123/../observer-stop',
                       '/root/bm-rig-topology-123/observer-stop;id',
                       '/root/bm-rig-transition-123/observer-stop',
                       '/tmp/bm-rig-topology-123/observer-stop', '']:
            with self.subTest(marker=marker):
                result = subprocess.run(command, capture_output=True, text=True, timeout=5,
                    env=dict(os.environ, BM_RIG_OBSERVER_STOP=marker))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('invalid stop marker', result.stderr)
                self.assertNotIn('observer cannot connect', result.stderr)

    def test_host_aliases_preserve_raw_clock_ticks_and_threads(self):
        value = PassCapture(self.vm, self.out)
        raw = host_fixture()[1]
        raw['netdev'] = 'many client interfaces\n' * 1000
        with patch('resource_observer.host_sample', return_value=copy.deepcopy(raw)):
            row = value.sample_host()
        self.assertEqual(row['monotonic'], raw['monotonicMs']/1000)
        self.assertEqual(row['elapsedClock'], 'CLOCK_MONOTONIC_RAW')
        self.assertEqual(row['ticksPerSecond'], 250)
        self.assertEqual(row['qemuStat'], raw['processes']['qemu']['stat'])
        self.assertEqual(row['processes'], raw['processes'])
        self.assertNotIn('netdev', row)
        self.assertTrue(row['omitted'])

    def test_finish_keeps_failure_events_and_never_claims_acceptance(self):
        value = self.capture(guest=fixture([[10], [10, 4001], [10, 4001, 30]]))
        result = value.finish()
        self.assertTrue(result['complete'], result)
        self.assertFalse(result['acceptance'])
        self.assertEqual(result['guestDeadlineSeconds'], 900)
        self.assertEqual(result['guest']['events'][0]['exactSinglePassMs'], 4001)
        self.assertEqual(self.vm.run.call_args.args[1], 'touch /tmp/bm-rig-transition-123/observer-stop')
        self.assertIs(value.finish(), result)
        self.assertEqual(self.vm.run.call_count, 1)

    def test_expired_truncated_unread_and_restarted_observations_cannot_pass(self):
        for case in ['expired', 'unread', 'truncated', 'host-restarted']:
            guest = fixture([[10], [10, 20], [10, 20, 30]])
            host = host_fixture()
            if case == 'expired': guest[-1]['stopped'] = False
            if case == 'unread': guest[2]['pppoe'] = {'error': 'timeout'}
            if case == 'truncated': guest.pop()
            if case == 'host-restarted': host[1]['processes']['qemu']['stat'] = stat(start=2)
            with self.subTest(case=case):
                value = self.capture(guest, host)
                self.assertFalse(value.finish()['complete'])
                self.assertTrue((self.out / 'guest.jsonl').is_file())

    def test_host_limit_and_expiry_keep_the_collection_incomplete(self):
        value = PassCapture(self.vm, self.out)
        value.sample_host = lambda: {'oversized': 'x'*150}
        with patch('resource_observer.MAX_BYTES', 100): value.poll_host()
        self.assertIn('byte bound', value.errors[0])
        self.assertEqual(value.file('host.jsonl').stat().st_size, 0)
        value.file('host.jsonl').unlink()
        value.errors = []
        value.host_samples = 2
        value.sample_host = lambda: {'small': True}
        value.stop = SimpleNamespace(wait=lambda _: False)
        value.poll_host()
        self.assertIn('expired', value.errors[0])

    @unittest.skipUnless(sys.platform == 'linux', 'POSIX owned process-group cleanup')
    def test_lost_ssh_stops_only_the_observer_child_and_retains_failure(self):
        value = self.capture()
        unrelated = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)
        owned = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)
        value.process = owned
        self.vm.run.side_effect = TimeoutError('SSH unavailable')
        try:
            result = value.finish()
            self.assertFalse(result['complete'])
            self.assertIsNotNone(owned.poll())
            self.assertIsNone(unrelated.poll())
            self.assertTrue(any('SSH unavailable' in item for item in result['errors']))
        finally:
            for child in [owned, unrelated]:
                if child.poll() is None: child.terminate()
                child.wait(timeout=5)


if __name__ == '__main__': unittest.main()
