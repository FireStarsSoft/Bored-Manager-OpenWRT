"""Exercise the actual CLI and capture composition; only I/O is substituted."""
import contextlib
import copy
import importlib.util
import io
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

PATH = pathlib.Path(__file__).with_name('forwarding-diagnostic.py')
SPEC = importlib.util.spec_from_file_location('forwarding_diagnostic_passive_test_target', PATH)
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)


class Clock:
    def __init__(self): self.value = 0
    def __call__(self): return self.value
    def wait(self, seconds): self.value += seconds; return False


class PassiveDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.wire = self.root / 'wire.json'; self.wire.write_text('{}')
        self.profile_path = self.root / 'profile.json'; self.profile_path.write_text('{}')
        self.profile = dict(role='scale', name='bm-scale-s500', profilePath=str(self.profile_path))
        self.clock = Clock()
        self.snapshot = {key: key for key in ['boot', 'config', 'packages', 'firmware', 'module',
                                             'native', 'luci', 'networkInit', 'nft', 'publishers']}
        self.state = dict(snapshot=self.snapshot, inventory={})
        self.lease = contextlib.nullcontext(42)
        self.report = None; self.vm = None; self.capture = None
        self.finish_complete = True; self.finish_failure = None; self.start_failure = None
        self.alive_after_finish = False

    def tearDown(self): self.tmp.cleanup()

    def make_vm(self, profile, out, report):
        self.report = report
        self.vm = SimpleNamespace(profile=profile, root=self.root,
            remote='/tmp/bm-rig-transition-1234567890', report=report,
            ownership=Mock(), run=Mock(), save=Mock())
        def check(label, value):
            if not value: raise ValueError('check failed: ' + label)
        self.vm.check = Mock(side_effect=check)
        return self.vm

    def make_capture(self, vm, out, *, guard):
        self.capture = SimpleNamespace(marker=vm.remote+'/observer-stop', thread=None,
            process=Mock(), stop=SimpleNamespace(wait=self.clock.wait))
        self.capture.process.poll.return_value = None
        def start():
            guard('capture-opening')
            if self.start_failure: raise self.start_failure
        def finish():
            self.capture.process.poll.return_value = None if self.alive_after_finish else 0
            if self.finish_failure: raise self.finish_failure
            return dict(complete=self.finish_complete, guest=dict(collectionComplete=self.finish_complete))
        self.capture.start = Mock(side_effect=start)
        self.capture.finish = Mock(side_effect=finish)
        return self.capture

    @contextlib.contextmanager
    def runtime(self):
        reader = SimpleNamespace(read=Mock(side_effect=lambda label: copy.deepcopy(self.state)))
        with contextlib.ExitStack() as stack:
            self.load = stack.enter_context(patch.object(TOOL, 'load_profile', return_value=self.profile))
            self.ctor = stack.enter_context(patch.object(TOOL, 'LabSession', side_effect=self.make_vm))
            self.reader = stack.enter_context(patch.object(TOOL, 'ReferenceState', return_value=reader))
            self.locks = stack.enter_context(patch.object(TOOL, 'target_lock', return_value=self.lease))
            self.lock_check = stack.enter_context(patch('rig_runner.verify_target_lock'))
            self.captures = stack.enter_context(patch('pass_capture.PassCapture', side_effect=self.make_capture))
            stack.enter_context(patch.object(TOOL.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(TOOL.time, 'monotonic', side_effect=self.clock))
            stack.enter_context(patch.object(TOOL, 'source_hashes', return_value={'tool': 'pinned'}))
            stack.enter_context(patch.object(TOOL, 'fingerprint', return_value='pinned-input'))
            stack.enter_context(patch.object(TOOL, 'host_neighbors', return_value={'stable': True}))
            stack.enter_context(patch.object(TOOL, 'neighbor_delta', return_value={'table_fulls': 0}))
            stack.enter_context(patch.object(TOOL, 'kernel_proof', return_value={'complete': True}))
            self.flow = stack.enter_context(patch.object(TOOL, 'run_case', side_effect=AssertionError('unexpected flow')))
            self.plan = stack.enter_context(patch.object(TOOL, 'plan_case', return_value={'legacy': True}))
            self.packets = stack.enter_context(patch.object(TOOL, 'FlowCapture', side_effect=AssertionError('unexpected packet capture')))
            self.flow_process = stack.enter_context(patch.object(TOOL, 'FlowProcessCapture', side_effect=AssertionError('unexpected process capture')))
            yield reader

    def invoke(self, flags, *, suffix='case'):
        argv = [str(PATH), '--profile', str(self.profile_path), '--wire-clients', str(self.wire),
                '--out', str(self.root/suffix), '--maintenance', *flags]
        with patch('sys.argv', argv), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return TOOL.main()

    def test_passive_bounds_use_actual_composition_without_flows(self):
        for seconds in [120, 840]:
            with self.subTest(seconds=seconds), self.runtime() as reader:
                self.assertEqual(self.invoke(['--passive-seconds', str(seconds)], suffix=str(seconds)), 0)
                self.assertEqual(self.clock.value, seconds)
                self.assertEqual(self.report['forwardingRuns'], [])
                self.assertFalse(self.report['injectedForwarding'])
                self.assertEqual(self.report['flowVerification'], 'NOTRUN')
                self.assertFalse(self.report['causalAttribution'])
                self.assertFalse(self.report['acceptance'])
                self.flow.assert_not_called(); self.plan.assert_not_called()
                self.packets.assert_not_called(); self.flow_process.assert_not_called()
                self.locks.assert_called_once_with(self.profile)
                self.capture.start.assert_called_once(); self.capture.finish.assert_called_once()
                self.assertEqual([call.args[0] for call in reader.read.call_args_list], ['before', 'after'])
                self.assertTrue(self.report['observerKitRemoved'])
                self.assertEqual(self.vm.run.call_args.args[0], 'passive-observer-kit-cleanup')
            self.clock = Clock()

    def test_invalid_duration_and_conflicts_refuse_before_transport(self):
        variants = [['--passive-seconds', value] for value in ['119', '841', '-1', '1.5']]
        variants += [['--passive-seconds','120', *tail] for tail in
                     [['--rounds','2'], ['--capture-clients','1'], ['--capture-process'],
                      ['--capture-all-links'], ['--client-order','reverse']]]
        variants += [['--passive-seconds','120',flag] for flag in
                     ['--daemon-pass-attribution', '--ppp-phase-diagnostic']]
        for index, flags in enumerate(variants):
            with self.subTest(flags=flags), self.runtime():
                with self.assertRaises(SystemExit): self.invoke(flags, suffix='invalid'+str(index))
                self.ctor.assert_not_called(); self.locks.assert_not_called()
                self.flow.assert_not_called(); self.captures.assert_not_called()

    def test_passive_entry_refuses_invalid_request_before_lease(self):
        for value in [119, 841, True, 120.0]:
            with self.subTest(value=value), self.runtime():
                with self.assertRaisesRegex(ValueError, 'passive seconds'):
                    TOOL.passive_observation(None, None, self.profile, self.root, {}, value)
                self.locks.assert_not_called(); self.captures.assert_not_called()

    def test_plan_passive_does_not_create_capture_or_plan_forwarding(self):
        with self.runtime():
            self.assertEqual(self.invoke(['--passive-seconds','120','--plan']), 0)
            self.assertEqual(self.report['scheduledObservationSeconds'], 120)
            self.assertIsNone(self.report['forwarding'])
            self.plan.assert_not_called(); self.flow.assert_not_called()
            self.captures.assert_not_called(); self.locks.assert_not_called()

    def test_default_and_explicit_zero_keep_legacy_plan(self):
        for index, flags in enumerate([['--plan'], ['--plan','--passive-seconds','0']]):
            with self.subTest(flags=flags), self.runtime():
                self.assertEqual(self.invoke(flags, suffix='legacy'+str(index)), 0)
                self.plan.assert_called_once()
                self.assertEqual(self.plan.call_args.args[0], 'forwarding')
                self.assertEqual(self.report['forwarding'], {'legacy': True})
                self.assertNotIn('mode', self.report)
                self.assertNotIn('requestedPassiveSeconds', self.report)
                self.captures.assert_not_called()

    def test_body_failure_still_finishes_owned_capture(self):
        self.start_failure = ValueError('capture body refused')
        with self.runtime():
            self.assertEqual(self.invoke(['--passive-seconds','120']), 1)
            self.assertIn('capture body refused', self.report['error'])
            self.capture.finish.assert_called_once()
            self.assertTrue(self.report['observerKitRemoved'])
            self.assertFalse(self.report['complete'])

    def test_cleanup_failure_never_becomes_complete(self):
        self.finish_failure = ValueError('capture closing refused')
        with self.runtime():
            self.assertEqual(self.invoke(['--passive-seconds','120']), 1)
            self.assertIn('capture closing refused', self.report['observerCleanupError'])
            self.assertFalse(self.report['complete'])

    def test_incomplete_stream_is_not_success(self):
        self.finish_complete = False
        with self.runtime():
            self.assertEqual(self.invoke(['--passive-seconds','120']), 1)
            self.assertFalse(self.report['observerComplete'])
            self.assertFalse(self.report['complete'])

    def test_live_child_prevents_marker_removal(self):
        self.alive_after_finish = True
        with self.runtime():
            self.assertEqual(self.invoke(['--passive-seconds','120']), 1)
            self.vm.run.assert_not_called()
            self.assertIn('children are not closed', self.report['observerCleanupError'])
            self.assertFalse(self.report['observerKitRemoved'])

    def test_protected_closing_mismatch_is_retained_after_capture_cleanup(self):
        with self.runtime() as reader:
            changed = copy.deepcopy(self.state); changed['snapshot']['config'] = 'changed'
            reader.read.side_effect = [copy.deepcopy(self.state), changed]
            self.assertEqual(self.invoke(['--passive-seconds','120']), 1)
            self.capture.finish.assert_called_once()
            self.assertTrue(self.report['observerKitRemoved'])
            self.assertIn('same config', self.report['closingError'])
            self.assertFalse(self.report['complete'])

    def test_wait_rejects_early_exit_and_stop(self):
        capture = SimpleNamespace(process=Mock(), stop=SimpleNamespace(wait=self.clock.wait))
        capture.process.poll.return_value = 0
        with self.assertRaisesRegex(ValueError, 'exited'): TOOL.passive_wait(capture, 120, clock=self.clock)
        capture.process.poll.return_value = None
        capture.stop.wait = lambda unused: True
        with self.assertRaisesRegex(ValueError, 'stopped'): TOOL.passive_wait(capture, 120, clock=self.clock)


if __name__ == '__main__': unittest.main(verbosity=2)
