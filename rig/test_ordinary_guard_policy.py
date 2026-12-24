"""Bounded local control-flow/negative tests; fixtures never prove guest undo."""
import copy
import json
import pathlib
import re
import time
import types
import unittest
from unittest.mock import patch

import ordinary_guard_policy as guard


def fixture():
    base = {name: {'main': {'.name': 'main', '.type': name.removeprefix('bm_'),
        '.anonymous': False, '.index': 0, 'enabled': '1', 'native': '0'}}
        for name in guard.MUTABLE}
    original = dict(original={}, allowed={}, backup='/tmp/bm-rig-transition-1234567890/config.tar.gz',
                    backupSha256='a' * 64, directory={})
    for name in ('bm_agent', 'bm_pppoe', 'network'):
        row = dict(sha256='1' * 64, size=20, mode=0o600, uid=0, gid=0, nlink=1, type='file')
        original['original'][name] = row
        original['allowed'][name] = [copy.deepcopy(row)]
    preview = dict(complete=True, closed=True, nonce='a' * 32, wanted=6,
        beforeSettings=dict(enabled=True, counter_interval=5, redial_after=120, redial_batch=20),
        originalUci=base, bodies={n: {} for n in guard.MUTABLE})
    for name in guard.MUTABLE:
        for role in guard.POLICIES if name == 'bm_agent' else ('changed',):
            uci = copy.deepcopy(base[name])
            if name == 'bm_agent':
                if role != 'absent': uci['main']['guard'] = role
            else: uci['main']['counter_interval'] = '6'
            body = json.dumps(uci, sort_keys=True)
            preview['bodies'][name][role] = dict(body=body, sha256=guard.sha(body.encode()),
                size=len(body.encode()), mode=0o600, uci=uci)
    return original, preview


class BodyBridgeTests(unittest.TestCase):
    def test_only_declared_two_option_states_extend_hashes(self):
        original, preview = fixture(); unchanged = copy.deepcopy(original)
        result = guard.declared_bridge(original, preview)
        self.assertEqual(original, unchanged)
        self.assertEqual(result['allowed']['network'], original['allowed']['network'])
        self.assertEqual(len(result['allowed']['bm_agent']), 4)
        self.assertEqual(len(result['allowed']['bm_pppoe']), 2)

    def test_foreign_option_changed_in_preview_is_refused(self):
        original, preview = fixture()
        preview['bodies']['bm_agent']['auto']['uci']['main']['native'] = '1'
        with self.assertRaisesRegex(ValueError, 'semantic delta'): guard.declared_bridge(original, preview)

    def test_unknown_body_hash_is_refused(self):
        original, preview = fixture()
        preview['bodies']['bm_pppoe']['changed']['sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'semantic delta'): guard.declared_bridge(original, preview)

    def test_unclosed_preview_and_boolean_bounds_are_refused(self):
        for field, value in [('closed', False), ('wanted', True), ('wanted', 301)]:
            original, preview = fixture(); preview[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                guard.declared_bridge(original, preview)

    def test_extra_or_missing_preview_variant_is_refused(self):
        original, preview = fixture(); preview['bodies']['bm_agent']['foreign'] = {}
        with self.assertRaisesRegex(ValueError, 'fixed preview'): guard.declared_bridge(original, preview)


class FakeIdle:
    __file__ = __file__
    decode = staticmethod(json.loads)
    @staticmethod
    def read_file(file, cap): return pathlib.Path(file).read_bytes(), {'path': str(file)}
    @staticmethod
    def fence_program(expected, body): return json.dumps(expected).encode()

    class IdleSession:
        def __init__(self):
            self.args = types.SimpleNamespace(before_build_sha256='a', after_build_sha256='a',
                before_revision=17, after_revision=17, inventory_only=False)
            self.vm = types.SimpleNamespace(report={}, save=lambda: None)
            self.row = {}; self.inputs = []; self.token = 'a' * 32
            self.directory = {}; self.old = {}; self.staged_metadata = {'config.tar.gz': {}, 'config.uc': {}}
            self.original = [{'configs': []}]
            self.stage_ready = False; self.armed = False; self.cleanup_mode = False
            self.deadline = time.monotonic() + 600; self.cleanup_deadline = self.deadline + 240
            self.events = []; self.native = dict(configs='original', history=history_fixture(), guard=False)
            self.error_mode = None; self.config_expected, self.fixture_preview = fixture()
        def five_expected(self): return {}
        def stage(self):
            self.events.append('stage'); self.preview = copy.deepcopy(self.fixture_preview); self.stage_ready = True
        def arm(self): self.events.append('owner-arm'); self.armed = True
        def command(self, label, argv, data, **kwargs):
            req = json.loads(data); op = req['operation']; self.events.append(op + ':' + str(req['policy']))
            if self.error_mode == 'lost-ack': raise TimeoutError('retained remote result unknown')
            opening = copy.deepcopy(self.native)
            if self.error_mode == 'foreign-native': opening['configs'] = 'foreign'
            if op == 'phase':
                self.native['history']['rows']['/etc/bm/snapshots']['identity']['mtime'] += 1
            if self.error_mode == 'foreign-history':
                opening['history']['rows']['/etc/bm/snapshots/legacy/meta.json']['sha256'] = 'f' * 64
            if self.error_mode == 'rebase-history':
                self.native['history']['rows']['/etc/bm/snapshots/legacy/meta.json']['sha256'] = 'f' * 64
            result = dict(complete=True, nonce=req['nonce'], operation=op, opening=opening,
                          closing=copy.deepcopy(self.native), restored=op != 'inspect')
            if self.error_mode == 'stale-nonce': result['nonce'] = 'b' * 32
            return json.dumps(result).encode()
        def snapshot(self, label, **kwargs): self.events.append(('snapshot', label, kwargs)); return kwargs
        def close(self):
            self.events.append('owner-close'); self.snapshot('unapplied-armed-closing')
            self.row.update(restored=True, cleanupComplete=True); self.armed = False


class OwnerFlowTests(unittest.TestCase):
    def owner(self): return guard.session_type(FakeIdle)()

    def test_three_actual_dispatch_paths_use_one_owner_and_original_close(self):
        owner = self.owner(); owner.transition()
        self.assertEqual(owner.events[:2], ['stage', 'owner-arm'])
        self.assertEqual([e for e in owner.events if isinstance(e, str) and e.startswith('phase:')],
                         ['phase:off', 'phase:auto', 'phase:absent'])
        self.assertIn('restore:None', owner.events)
        self.assertTrue(owner.row['cleanupComplete'])
        self.assertFalse(owner.vm.report['retainedCandidate'])
        snap = [e for e in owner.events if isinstance(e, tuple)][0]
        self.assertEqual(snap[2], dict(config_restored=True, packages_changed=False))

    def test_lost_ack_refuses_cleanup_without_adopting_later_state(self):
        owner = self.owner(); owner.stage(); owner.arm(); owner.guard_operation('inspect')
        owner.error_mode = 'lost-ack'
        with self.assertRaises(TimeoutError): owner.guard_operation('phase', 'auto')
        owner.error_mode = None
        with self.assertRaisesRegex(ValueError, 'unknown'): owner.close()
        self.assertNotIn('owner-close', owner.events)

    def test_foreign_native_state_refuses_before_authorizing_restore(self):
        owner = self.owner(); owner.stage(); owner.arm(); owner.guard_operation('inspect')
        owner.error_mode = 'foreign-native'
        with self.assertRaisesRegex(ValueError, 'exact last'): owner.guard_operation('phase', 'off')
        with self.assertRaisesRegex(ValueError, 'unknown'): owner.close()

    def test_stale_nonce_never_advances_known_state(self):
        owner = self.owner(); owner.stage(); owner.arm(); owner.guard_operation('inspect')
        known = copy.deepcopy(owner.guard_known); owner.error_mode = 'stale-nonce'
        with self.assertRaisesRegex(ValueError, 'matching complete'): owner.guard_operation('phase', 'auto')
        self.assertEqual(owner.guard_known, known)
        self.assertTrue(owner.guard_pending)

    def test_unknown_policy_or_insufficient_reserve_never_dispatches(self):
        owner = self.owner(); owner.stage(); owner.arm(); owner.guard_operation('inspect')
        with self.assertRaises(ValueError): owner.guard_operation('phase', 'native-auto')
        owner.deadline = time.monotonic() + 100
        with self.assertRaisesRegex(ValueError, 'reserve'): owner.guard_operation('phase', 'off')
        self.assertEqual(owner.events, ['stage', 'owner-arm', 'inspect:None'])

    def test_initial_history_is_immutable_across_all_three_phases(self):
        owner = self.owner(); owner.transition()
        self.assertEqual(owner.guard_history, history_fixture())
        self.assertEqual(owner.row['ordinaryGuard']['historyBaseline'], history_fixture())
        self.assertNotEqual(owner.guard_known['history'], owner.guard_history,
                            'only proved owned add/remove may age the root')

    def test_never_rebase_changed_history_from_a_later_reply(self):
        owner = self.owner(); owner.stage(); owner.arm(); owner.guard_operation('inspect')
        baseline = copy.deepcopy(owner.guard_history); owner.error_mode = 'rebase-history'
        with self.assertRaisesRegex(ValueError, 'immutable initial'): owner.guard_operation('phase', 'auto')
        self.assertEqual(owner.guard_history, baseline)
        with self.assertRaisesRegex(ValueError, 'unknown'): owner.close()

    def test_full_last_history_native_state_remains_an_independent_cas(self):
        owner = self.owner(); owner.stage(); owner.arm(); owner.guard_operation('inspect')
        owner.error_mode = 'foreign-history'
        with self.assertRaisesRegex(ValueError, 'exact last'): owner.guard_operation('phase', 'off')
        self.assertTrue(owner.guard_pending)

    def test_no_phase_before_or_second_initial_history_inspection(self):
        owner = self.owner(); owner.stage(); owner.arm()
        with self.assertRaisesRegex(ValueError, 'one initial'): owner.guard_operation('phase', 'off')
        owner.guard_operation('inspect')
        with self.assertRaisesRegex(ValueError, 'one initial'): owner.guard_operation('inspect')

    def test_unmodified_owner_snapshot_flags_stay_strict(self):
        owner = self.owner(); owner.snapshot('ordinary')
        self.assertEqual(owner.events[-1], ('snapshot', 'ordinary', {}))


def history_fixture():
    root = '/etc/bm/snapshots'
    return dict(rows={root: dict(identity=dict(type='directory', dev={'major': 0, 'minor': 20},
        inode=100, uid=0, gid=0, mode=0o700, nlink=4, size=80, mtime=1, ctime=1),
        names=['baseline', 'legacy']), root+'/legacy/meta.json': dict(sha256='a'*64)}, bytes=10)


if __name__ == '__main__': unittest.main()
