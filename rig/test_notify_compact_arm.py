"""Actual full writer/owner lifecycle regressions; no guest timing grant."""
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import lab_session
import notify_ordinary_owner as owner
import rig_runner
import test_notify_ordinary_owner as fixtures


class CompactArmPublicationTests(unittest.TestCase):
    fixture = fixtures.PreArmPublicationLifecycleTests.fixture
    armed = fixtures.PreArmPublicationLifecycleTests.armed

    def default_restored(self, *owners):
        for value in owners:
            self.assertFalse(hasattr(value.vm, '_ordinary_arm_compact'))
            value.vm.save()
            body = (value.vm.out/'result.json').read_bytes()
            self.assertIn(b'\n  "', body)
            self.assertEqual(json.loads(body), json.loads(json.dumps(value.vm.report)))

    def test_every_arm_full_save_is_durable_and_preserves_nested_values_and_intents(self):
        with tempfile.TemporaryDirectory() as directory:
            parent, other, outer, root, observations, child = self.fixture(directory)
            with parent.prepare_up_publication(outer.before_up) as prepared:
                calls = []
                real = rig_runner.save_json
                def writer(path, value, *, compact=False):
                    self.assertTrue(compact)
                    self.assertIsNone(getattr(parent, '_up_source_transaction', None))
                    real(path, value, compact=compact)
                    actual = json.loads(path.read_bytes())
                    self.assertEqual(actual, json.loads(json.dumps(value)))
                    calls.append(actual)
                with patch.object(lab_session, 'save_json', side_effect=writer):
                    parent.row['sourceCapture'] = dict(tracingAttempted=True, localChildPid=123,
                        ready=dict(values=('kiểm chứng', None, True)), armTiming=dict(milestones=[]))
                    parent.vm.save()
                    other.row['armed'] = dict(roles=('agent', 'pppoe', 'wanbind'))
                    other.vm.save()
                    before = len(observations)
                    parent.guard(); other.guard()
                    self.assertGreater(len(observations), before)
                    parent.command('arm-durable-intent', ['/bin/true'], b'actual stdin')
                    parent.record(dict(phases=[dict(phase='create', complete=True)], errors=[]))
                states = [v['ordinaryActor']['commands'][-1].get('state', 'intent')
                          for v in calls if v['ordinaryActor']['commands']]
                for state in ('intent', 'spawn-intent', 'running', 'finished'):
                    self.assertIn(state, states)
                self.assertGreater(len(calls), 6)
                self.assertEqual(json.loads((parent.vm.out/'result.json').read_bytes())['ordinaryActor']['protocol'],
                                 dict(phases=[dict(phase='create', complete=True)], errors=[]))
            self.default_restored(parent, other)

    def test_current_json_handoff_keeps_all_eight_transports_and_original_caps(self):
        with tempfile.TemporaryDirectory() as directory:
            parent, other, outer, root, observations, child = self.fixture(directory)
            with parent.prepare_up_publication(outer.before_up) as prepared:
                self.armed(parent, other, outer, child)
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    self.assertTrue(prepared.consumed)
                    self.assertTrue(all(not hasattr(v.vm, '_ordinary_arm_compact') for v in (parent, other)))
                    fixtures.BeforeUpSourceTransactionTests.exercise(self, transaction, transport=True)
                self.assertEqual(transaction.index, 8)
                self.assertTrue(transaction.publication.complete)
                self.assertEqual((transaction.publication.MAX_EVENTS, transaction.publication.MAX_EVENT,
                                  transaction.publication.MAX_BYTES), (128, 65536, 1 << 20))
                parent.guard(); transaction.admit_up(); self.assertTrue(transaction.admitted)
            self.default_restored(parent, other)

    def test_partial_arm_interrupt_and_hook_corruption_preserve_first_error_and_defaults(self):
        for fault in ('before-arm', 'partial-arm', 'hook', 'lease', 'interrupt', 'descriptor-close'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                parent, other, outer, root, observations, child = self.fixture(directory)
                original = KeyboardInterrupt('primary arm fault') if fault == 'interrupt' else OSError('primary arm fault')
                caught = None
                try:
                    with parent.prepare_up_publication(outer.before_up) as prepared:
                        reserved = prepared.fd
                        if fault == 'partial-arm': self.armed(parent, other, outer, child)
                        if fault == 'hook': parent.vm._ordinary_arm_compact = object()
                        if fault == 'lease': other.lease = object()
                        if fault == 'descriptor-close': os.close(reserved)
                        raise original
                except BaseException as error: caught = error
                self.assertIs(caught, original)
                self.assertTrue(prepared.closed); self.assertIsNone(prepared.fd)
                with self.assertRaises(OSError): os.fstat(reserved)
                self.assertIsNone(parent._up_publication_preparation)
                other.lease = parent.lease
                self.default_restored(parent, other)

    def test_existing_late_foreign_and_nested_hooks_refuse_without_adopting_them(self):
        for fault in ('existing', 'late', 'nested'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                parent, other, outer, root, observations, child = self.fixture(directory)
                foreign = object()
                if fault == 'existing':
                    parent.vm._ordinary_arm_compact = foreign
                    with self.assertRaisesRegex(ValueError, 'foreign pre-arm session'):
                        parent.prepare_up_publication(outer.before_up)
                    self.assertIs(parent.vm._ordinary_arm_compact, foreign)
                    del parent.vm._ordinary_arm_compact
                elif fault == 'late':
                    prepared = parent.prepare_up_publication(outer.before_up); reserved = prepared.fd
                    other.vm._ordinary_arm_compact = foreign
                    with self.assertRaisesRegex(ValueError, 'nested or foreign hook'): prepared.__enter__()
                    with self.assertRaises(OSError): os.fstat(reserved)
                    self.assertIs(other.vm._ordinary_arm_compact, foreign)
                    del other.vm._ordinary_arm_compact
                else:
                    with parent.prepare_up_publication(outer.before_up):
                        with self.assertRaisesRegex(ValueError, 'unarmed prepared chain'):
                            parent.prepare_up_publication(outer.before_up)
                self.default_restored(parent, other)

    def test_real_nonfinite_and_writer_failure_restore_defaults_and_keep_last_full_report(self):
        for fault in ('nonfinite', 'writer'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                parent, other, outer, root, observations, child = self.fixture(directory)
                with self.assertRaises((ValueError, OSError)):
                    with parent.prepare_up_publication(outer.before_up):
                        before = (parent.vm.out/'result.json').read_bytes()
                        if fault == 'nonfinite':
                            parent.vm.report['invalid'] = float('nan'); parent.vm.save()
                        else:
                            with patch.object(lab_session, 'save_json', side_effect=OSError('actual writer failure')):
                                parent.vm.save()
                self.assertEqual((parent.vm.out/'result.json').read_bytes(), before)
                parent.vm.report.pop('invalid', None)
                self.default_restored(parent, other)

    def test_partial_entry_and_unpublished_current_handoff_never_leave_compact_flags(self):
        for fault in ('entry', 'handoff'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                parent, other, outer, root, observations, child = self.fixture(directory)
                prepared = parent.prepare_up_publication(outer.before_up); reserved = prepared.fd
                if fault == 'entry':
                    real = owner._UpPublicationPreparation.guard
                    def guard(value):
                        real(value)
                        if value.compact_sessions: raise OSError('entry after two flags')
                    with patch.object(owner._UpPublicationPreparation, 'guard', guard):
                        with self.assertRaisesRegex(OSError, 'entry after two flags'): prepared.__enter__()
                else:
                    with prepared:
                        self.armed(parent, other, outer, child)
                        parent.vm.report['unpublished'] = True
                        with self.assertRaisesRegex(ValueError, 'current lifecycle publication differs'):
                            with parent.up_proof_transaction(outer.before_up): pass
                with self.assertRaises(OSError): os.fstat(reserved)
                self.default_restored(parent, other)

    def test_unrelated_session_and_old_nonselected_modes_keep_original_full_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            parent, other, outer, root, observations, child = self.fixture(directory)
            outer.inner.inner.selected_socket_ledger = False
            with parent.prepare_up_publication(outer.before_up):
                self.assertFalse(hasattr(parent.vm, '_ordinary_arm_compact'))
                self.default_restored(parent, other)
            vm = lab_session.LabSession.__new__(lab_session.LabSession)
            vm.out = pathlib.Path(directory)/'foreign'; vm.out.mkdir(); vm.report = dict(value=('unicode', None))
            vm.save(); before = (vm.out/'result.json').read_bytes()
            vm._ordinary_arm_compact = object()
            with self.assertRaisesRegex(ValueError, 'foreign hook'): vm.save()
            self.assertEqual((vm.out/'result.json').read_bytes(), before)


if __name__ == '__main__': unittest.main()
