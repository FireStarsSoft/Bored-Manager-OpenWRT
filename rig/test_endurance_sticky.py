"""Same-phase sticky evidence: real parsers/kernel, mocked SSH except one POSIX case."""
import copy
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

from endurance import Series, capture_sticky, sticky_choices, verdict
from host_underlay import MAX_READ
from rig_runner import save_json
from test_endurance import window
from test_network_window import BOOT, workload

REMOTE = '/etc/bm/state/wanbind-rig_clients.json'


def state(wan=2, lan=4):
    snapshot, inventory = workload(wan=wan, lan=lan)
    snapshot.update(boot=BOOT, **{name: name+'-unchanged' for name in
        ('config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers')})
    for row in inventory['sessions']:
        row.update(rxBps=0, txBps=0, uptime=1)
    for index, row in enumerate(inventory['assignments']):
        row['assignedAt'] = 100+index
    return dict(snapshot=snapshot, inventory=inventory)


def cache(current):
    rows = current['inventory']['assignments']
    return dict(schema=1, sticky={r['mac']: r['wan'] for r in rows},
        assignedAt={r['mac']: r['assignedAt'] for r in rows}, held={})


def encoded(value):
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode()


class VM:
    def __init__(self, out):
        self.out, self.report, self.ssh = out, {}, ['mocked-ssh']
        self.fail_complete = self.fail_error = False

    def save(self):
        rows = self.report.get('stickyWitnesses', [])
        if rows and (self.fail_complete and rows[-1]['complete']
                     or self.fail_error and rows[-1].get('error')):
            raise OSError('sticky publication failed')
        save_json(self.out/'result.json', self.report)


class Reader:
    def __init__(self, vm, closing, mutate=None):
        self.vm, self.closing, self.mutate, self.calls = vm, closing, mutate, []

    def read(self, label):
        self.calls.append(label)
        save_json(self.vm.out/(label+'-state.json'), self.closing)
        if self.mutate:
            self.mutate(self.vm)
        return copy.deepcopy(self.closing)


class EnduranceStickyTests(unittest.TestCase):
    def fixture(self, root, current=None, closing=None, mutate=None):
        current = state() if current is None else current
        vm = VM(root)
        save_json(root/'before-state.json', current)
        reader = Reader(vm, copy.deepcopy(current) if closing is None else closing, mutate)
        return vm, reader, current

    def command(self, raw, *, error=None, stderr=b'', closing_digest=None):
        calls = []

        def run(argv, *, timeout, stdout_cap, stderr_cap, record, on_record, out_dir, label):
            calls.append((argv, timeout, stdout_cap, stderr_cap, label))
            is_hash = 'sha256sum' in argv[-1]
            body = ((closing_digest or hashlib.sha256(raw).hexdigest())+'  '+REMOTE+'\n').encode() if is_hash else raw
            record.update(state='finished', exit=0, cleanup=dict(stopped=True, errors=[], pendingPid=None))
            for name, data in [('stdout', body), ('stderr', stderr)]:
                target = out_dir/(label+'.'+name)
                target.write_bytes(data)
                record[name] = dict(path=str(target), bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest(), truncated=False)
            on_record(record)
            if error:
                raise error
            return dict(stdout=body, stderr=stderr, record=record)

        return run, calls

    def test_real_500_1000_cache_matches_every_current_wan_and_assignment_time(self):
        current = state(500, 1000)
        before = copy.deepcopy(current)
        proof = sticky_choices(encoded(cache(current)), current['inventory'])
        self.assertEqual(proof['activeChoices'], 1000)
        self.assertEqual(proof['assignedAtMatches'], 1000)
        self.assertTrue(proof['allActiveClientsPersisted'])
        self.assertEqual(len(proof['cohortSha256']), 64)
        self.assertEqual(current, before)

    def test_last_client_bad_choice_time_schema_hold_and_foreign_cohort_are_refused(self):
        current = state(500, 1000)
        mac = current['inventory']['assignments'][-1]['mac']
        mutations = [
            lambda saved: saved['sticky'].__setitem__(mac, 'r5101'),
            lambda saved: saved['assignedAt'].__setitem__(mac, 1),
            lambda saved: saved['assignedAt'].__setitem__(mac, True),
            lambda saved: saved['assignedAt'].pop(mac),
            lambda saved: saved['held'].__setitem__(mac, 1),
            lambda saved: saved['sticky'].__setitem__('02:42:ff:ff:ff:ff', 'r5101'),
            lambda saved: saved.__setitem__('schema', True),
            lambda saved: saved.__setitem__('extra', 0),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                saved = cache(current)
                mutate(saved)
                with self.assertRaises(ValueError):
                    sticky_choices(encoded(saved), current['inventory'])
        bad = copy.deepcopy(current)
        bad['inventory']['assignments'][-1]['assignedAt'] = None
        with self.assertRaisesRegex(ValueError, 'current assignment time differs'):
            sticky_choices(encoded(cache(current)), bad['inventory'])

    def test_duplicate_nonfinite_empty_and_overcap_cache_never_become_zero_choices(self):
        for raw in (b'{"schema":1,"schema":1}', b'{"schema":NaN}', b'', b'x'*(MAX_READ+1)):
            with self.subTest(kind=raw[:32]), self.assertRaises(ValueError):
                sticky_choices(raw, state()['inventory'])

    def test_cache_capture_retains_raw_hash_and_strict_closing_kernel_in_same_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            current = state()
            closing = copy.deepcopy(current)
            for row in closing['inventory']['sessions']:
                row.update(rxBps=123.5, txBps=291, uptime=2)
            vm, reader, current = self.fixture(root, current, closing)
            raw = encoded(cache(current))
            command, calls = self.command(raw)
            with patch('decision_session.bounded_command', command):
                result = capture_sticky(vm, reader, 'before', current)
            witness = vm.report['stickyWitnesses'][0]
            self.assertEqual(result, closing)
            self.assertTrue(witness['complete'])
            self.assertEqual(witness['kernelProof']['movedClients'], [])
            self.assertEqual((witness['kernelProof']['wanCount'], witness['kernelProof']['lanCount']), (2, 4))
            self.assertEqual(pathlib.Path(witness['cacheState']['path']).read_bytes(), raw)
            self.assertEqual(witness['cacheState']['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(reader.calls, ['before-sticky-closing'])
            self.assertEqual([(r[1], r[2], r[3]) for r in calls], [(20, MAX_READ, 16384), (20, 1024, 16384)])
            self.assertEqual(json.loads((root/'result.json').read_text())['stickyWitnesses'][0], witness)

    def test_assignment_identity_boot_config_and_kernel_races_are_terminal(self):
        for kind in ('assignedAt', 'clientIP', 'pref', 'boot', 'config', 'kernel'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                current = state()
                closing = copy.deepcopy(current)
                row = closing['inventory']['assignments'][-1]
                if kind == 'assignedAt': row['assignedAt'] += 1
                if kind == 'clientIP': row['ip'] = '10.10.99.1'
                if kind == 'pref': row['pref'] += 20
                if kind == 'boot': closing['snapshot']['boot'] = '22222222-2222-3333-4444-555555555555'
                if kind == 'config': closing['snapshot']['config'] += '-different'
                if kind == 'kernel': closing['snapshot']['rules'] += '\n23000: from 10.10.99.1 lookup 10101'
                vm, reader, current = self.fixture(root, current, closing)
                command, calls = self.command(encoded(cache(current)))
                with patch('decision_session.bounded_command', command), self.assertRaises(ValueError):
                    capture_sticky(vm, reader, 'before', current)
                self.assertFalse(vm.report['stickyWitnesses'][0]['complete'])
                self.assertEqual(len(calls), 1)
                self.assertEqual(reader.calls, ['before-sticky-closing'])

    def test_closing_cache_hash_change_is_terminal_and_preserves_first_raw_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            vm, reader, current = self.fixture(root)
            raw = encoded(cache(current))
            command, calls = self.command(raw, closing_digest='0'*64)
            with patch('decision_session.bounded_command', command), self.assertRaisesRegex(ValueError, 'cache changed or closing hash unread'):
                capture_sticky(vm, reader, 'before', current)
            witness = vm.report['stickyWitnesses'][0]
            self.assertFalse(witness['complete'])
            self.assertEqual(pathlib.Path(witness['cacheState']['path']).read_bytes(), raw)
            self.assertEqual(len(calls), 2)

    def test_unread_failed_timeout_and_stderr_read_keep_failure_without_retry(self):
        for error, stderr in ((ValueError('mock read exit 1'), b''), (TimeoutError('mock read deadline'), b''), (None, b'warning')):
            with self.subTest(error=error, stderr=stderr), tempfile.TemporaryDirectory() as directory:
                vm, reader, current = self.fixture(pathlib.Path(directory))
                command, calls = self.command(encoded(cache(current)), error=error, stderr=stderr)
                expected = type(error) if error is not None else ValueError
                with patch('decision_session.bounded_command', command), self.assertRaises(expected):
                    capture_sticky(vm, reader, 'before', current)
                witness = vm.report['stickyWitnesses'][0]
                self.assertFalse(witness['complete'])
                self.assertEqual(len(calls), 1)
                self.assertEqual(reader.calls, [])
                self.assertTrue(pathlib.Path(witness['cacheRead']['stdout']['path']).is_file())

    def test_retained_state_or_cache_artifact_drift_cannot_publish_a_witness(self):
        for kind in ('state', 'cache', 'same-bytes-replacement'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                def mutate(vm):
                    path = root/('before-state.json' if kind == 'state' else 'before-sticky.stdout')
                    if kind == 'same-bytes-replacement':
                        replacement = root/'replacement'
                        replacement.write_bytes(path.read_bytes())
                        os.replace(replacement, path)
                    else:
                        path.write_bytes(b'changed')
                vm, reader, current = self.fixture(root, mutate=mutate)
                command, calls = self.command(encoded(cache(current)))
                with patch('decision_session.bounded_command', command), self.assertRaisesRegex(ValueError, 'artifact.*differ|artifacts changed'):
                    capture_sticky(vm, reader, 'before', current)
                self.assertFalse(vm.report['stickyWitnesses'][0]['complete'])
                self.assertEqual(len(calls), 2)

    def test_publication_failure_cannot_replace_read_error_or_leave_complete_true(self):
        for fault in ('read-and-save', 'complete-save'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                vm, reader, current = self.fixture(root)
                vm.fail_error = fault == 'read-and-save'
                vm.fail_complete = fault == 'complete-save'
                primary = ValueError('primary cache read') if fault == 'read-and-save' else None
                command, _ = self.command(encoded(cache(current)), error=primary)
                expected = ValueError if primary else OSError
                with patch('decision_session.bounded_command', command), self.assertRaises(expected) as caught:
                    capture_sticky(vm, reader, 'before', current)
                witness = vm.report['stickyWitnesses'][0]
                self.assertFalse(witness['complete'])
                if primary:
                    self.assertIs(caught.exception, primary)
                    self.assertEqual(str(caught.exception), 'primary cache read')
                    self.assertIn('publication failed', caught.exception.__notes__[0])
                    self.assertEqual(witness['publicationError'], 'OSError: sticky publication failed')
                else:
                    self.assertFalse(json.loads((root/'result.json').read_text())['stickyWitnesses'][0]['complete'])

    def test_full_verdict_requires_every_ordered_sticky_boundary_without_changing_duration_or_pass_gates(self):
        series = Series()
        for index in range(8): series.add(window(21*index))
        labels = ['before']
        for index in range(8):
            labels.append(f'window-{index:04d}-state')
            if index < 7: labels.append(f'window-{index:04d}-after-activities')
        report = dict(requestedSeconds=86400, elapsedSeconds=86600, observedSeconds=86401,
            requestedLoad=dict(wan=500, lan=1000), inputsUnchanged=True, stateProved=True, continuousIdentities=True,
            metrics=series.report(), windows=[{} for _ in range(8)],
            activities=[dict(kind=kind, complete=True) for kind in
                ['forwarding']*3+['dhcp-renew']*2+['reconnect']*3+['browser']*2],
            stickyWitnesses=[dict(label=label, complete=True) for label in labels])
        self.assertTrue(verdict(report)['enduranceAccepted'])
        for kind in ('missing', 'false', 'order', 'duplicate', 'absent'):
            with self.subTest(kind=kind):
                bad = copy.deepcopy(report)
                if kind == 'missing': bad['stickyWitnesses'].pop()
                if kind == 'false': bad['stickyWitnesses'][-1]['complete'] = False
                if kind == 'order': bad['stickyWitnesses'].reverse()
                if kind == 'duplicate': bad['stickyWitnesses'][1]['label'] = 'before'
                if kind == 'absent': del bad['stickyWitnesses']
                self.assertFalse(verdict(bad)['complete'])
                self.assertFalse(verdict(bad)['enduranceAccepted'])
        report['observedSeconds'] = 86399
        self.assertFalse(verdict(report)['enduranceAccepted'])

    @unittest.skipUnless(os.name == 'posix', 'real bounded subprocess/group cleanup requires POSIX')
    def test_real_owned_local_command_retains_bounded_raw_and_reaps_both_children(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            vm, reader, current = self.fixture(root, current=state(500, 1000))
            source = root/'local-cache.json'
            source.write_bytes(encoded(cache(current)))
            vm.ssh = [sys.executable, '-B', '-c',
                'import hashlib,pathlib,sys;body=pathlib.Path(sys.argv[1]).read_bytes();'
                'sys.stdout.buffer.write((hashlib.sha256(body).hexdigest()+"  '+REMOTE+'\\n").encode()'
                ' if "sha256sum" in sys.argv[2] else body)', str(source)]
            returned = capture_sticky(vm, reader, 'before', current)
            self.assertEqual(returned, current)
            witness = vm.report['stickyWitnesses'][0]
            self.assertTrue(witness['complete'])
            self.assertEqual(witness['stickyProof']['assignedAtMatches'], 1000)
            for key in ('cacheRead', 'closingHashRead'):
                record = witness[key]
                self.assertEqual(record['exit'], 0)
                self.assertEqual(record['state'], 'finished')
                self.assertTrue(record['cleanup']['stopped'])
                self.assertIsNone(record['cleanup']['pendingPid'])
                self.assertFalse(record['stdout']['truncated'])
                self.assertEqual(record['stdout']['sha256'], hashlib.sha256(pathlib.Path(record['stdout']['path']).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
