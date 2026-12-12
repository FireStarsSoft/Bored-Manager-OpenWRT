"""Real reference/page/cache/kernel producers; hardware I/O is a local fixture."""
import contextlib
import copy
import io
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from backend_reference import BackendReference, LABELS, reference_complete, reference_required
from endurance import capture_sticky
from mapping_policy import capture_witness, validate_witness
from rig_runner import save_json
from scale_state import ReferenceState, SNAPSHOTS
import test_endurance_sticky as sticky_fixture
from test_endurance_sticky import cache, encoded, REMOTE
from test_mapping_policy import policy_inputs, swap_clients
from test_network_window import BOOT
from test_scale_state import ReadOnlyVM

RIG = pathlib.Path(__file__).parent
WINDOW = runpy.run_path(str(RIG/'backend-window.py'))


def fixture(root, *, configured=False):
    vm = ReadOnlyVM(root)
    vm.report = dict(backend='ucode', requestedLoad=dict(wan=500, lan=1000))
    vm.ssh = ['mocked-ssh']
    vm.save = lambda: save_json(vm.out/'result.json', vm.report)
    vm.kernel.update(boot=BOOT+'\n', **{key: key+'-unchanged\n' for key in
        ('config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers')})
    for row in vm.inventory['sessions']:
        row.update(rxBps=0, txBps=0, uptime=1)  # Explicit healthy producer telemetry.
    for index, row in enumerate(vm.inventory['assignments']):
        row['assignedAt'] = 100+index
    context = None
    if configured:
        info, manual, config = policy_inputs(True)
        vm.info['wanbind'], vm.manual_bindings, vm.kernel['config'] = info, manual, config
        context = validate_witness(capture_witness(json.dumps(info), json.dumps(manual), config, config))
    return vm, BackendReference(vm, context=context)


def command(vm, **kwargs):
    # Only the external command boundary is mocked: actual retained bytes,
    # strict page/state/cache parsers and kernel oracles remain unmodified.
    return sticky_fixture.EnduranceStickyTests().command(encoded(cache(dict(inventory=vm.inventory))), **kwargs)


def pass_flags(report):
    report.update(measurementPassed=True, rollbackProved=True, watchdogExited=True, inputsUnchanged=True,
        children=[dict(label=label, complete=True) for label in
                  ('forwarding-before', 'latency', 'forwarding-after', 'forwarding-restored')])


class BackendReferenceTests(unittest.TestCase):
    def test_actual_full_reference_pages_cache_and_kernel_close_all_six_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            vm, reference = fixture(pathlib.Path(directory))
            run, calls = command(vm)
            with mock.patch('decision_session.bounded_command', run):
                for label in LABELS:
                    current = reference.capture(label)
                    self.assertEqual(len(current['inventory']['assignments']), 1000)
                reference.close()
            pass_flags(vm.report)
            self.assertTrue(reference_complete(vm.report)); self.assertTrue(WINDOW['completed'](vm.report))
            self.assertEqual(vm.pages, [('sessions', 0), ('assignments', 0), ('assignments', 500)]*12)
            self.assertEqual(len(calls), 12)
            for row, witness in zip(vm.report['referenceStates'], vm.report['stickyWitnesses']):
                self.assertEqual(row['kernelProof']['movedClients'], [])
                self.assertEqual((row['kernelProof']['wanCount'], row['kernelProof']['lanCount']), (500, 1000))
                self.assertEqual(witness['stickyProof']['assignedAtMatches'], 1000)
                self.assertEqual(pathlib.Path(witness['cacheState']['path']).read_bytes(), encoded(cache(current)))
            self.assertEqual(json.loads((vm.out/'result.json').read_text())['referenceStates'], vm.report['referenceStates'])

    def test_configured_policy_is_fresh_and_same_phase_never_allows_remap(self):
        with tempfile.TemporaryDirectory() as directory:
            vm, reference = fixture(pathlib.Path(directory), configured=True)
            run, unused = command(vm)
            with mock.patch('decision_session.bounded_command', run):
                first = reference.capture('before')
            self.assertTrue(reference.context['allocationPolicy']['remap'])
            self.assertEqual(validate_witness(first['mappingPolicyWitness']), reference.context)
            self.assertFalse(vm.report['referenceStates'][0]['kernelProof']['remapAllowed'])
            swap_clients(dict(snapshot=vm.kernel, inventory=vm.inventory))
            run, unused = command(vm)
            with mock.patch('decision_session.bounded_command', run), self.assertRaisesRegex(ValueError, 'ready mapping|mapping/preferences'):
                reference.capture('measurement-before')
            self.assertFalse(vm.report['referenceStates'][-1]['complete'])

    def test_optional_sticky_policy_default_keeps_legacy_strict_and_refuses_context_drift(self):
        for configured in (False, True):
            with self.subTest(configured=configured), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory), configured=configured)
                reader = ReferenceState(vm, 500, 1000)
                current = reader.read('legacy')
                run, unused = command(vm)
                with mock.patch('decision_session.bounded_command', run):
                    self.assertEqual(capture_sticky(vm, reader, 'legacy', current)['inventory'], current['inventory'])
                if configured:
                    configured_reader = ReferenceState(vm, 500, 1000, mapping_policy='configured',
                                                       mapping_policy_context=reference.context)
                    fresh = configured_reader.read('requires-explicit')
                    with mock.patch('decision_session.bounded_command', run), self.assertRaisesRegex(ValueError, 'mapping policy'):
                        capture_sticky(vm, configured_reader, 'requires-explicit', fresh)
                    fresh = configured_reader.read('explicit')
                    with mock.patch('decision_session.bounded_command', run):
                        closed = capture_sticky(vm, configured_reader, 'explicit', fresh,
                                                mapping_policy=reference.context)
                    self.assertEqual(validate_witness(closed['mappingPolicyWitness']), reference.context)
                    vm.info['wanbind']['instances'][0]['remap'] = False
                    with self.assertRaisesRegex(ValueError, 'sealed context'):
                        reference.capture('before')

    def test_last_client_wrong_cache_choice_time_hold_or_foreign_cohort_is_terminal(self):
        mutations = {
            'wan': lambda saved, mac: saved['sticky'].__setitem__(mac, 'r5101'),
            'time': lambda saved, mac: saved['assignedAt'].__setitem__(mac, 1),
            'bool-time': lambda saved, mac: saved['assignedAt'].__setitem__(mac, True),
            'missing': lambda saved, mac: saved['sticky'].pop(mac),
            'held': lambda saved, mac: saved['held'].__setitem__(mac, 1),
            'foreign': lambda saved, mac: saved['sticky'].__setitem__('02:42:ff:ff:ff:ff', 'r5101')}
        for name, mutate in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory))
                saved = cache(dict(inventory=vm.inventory)); mutate(saved, vm.inventory['assignments'][-1]['mac'])
                run, calls = sticky_fixture.EnduranceStickyTests().command(encoded(saved))
                with mock.patch('decision_session.bounded_command', run), self.assertRaises(ValueError):
                    reference.capture('before')
                self.assertEqual(len(calls), 1); self.assertFalse(reference_complete(vm.report))
                self.assertFalse(vm.report['referenceStates'][0]['complete'])

    def test_unread_malformed_or_timed_out_cache_keeps_raw_and_never_retries(self):
        for raw, error in ((b'', None), (b'{"schema":1,"schema":1}', None),
                           (b'{"schema":NaN}', None), (b'{}', TimeoutError('bounded read expired'))):
            with self.subTest(raw=raw, error=error), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory)); run, calls = sticky_fixture.EnduranceStickyTests().command(raw, error=error)
                with mock.patch('decision_session.bounded_command', run), self.assertRaises((ValueError, TimeoutError)):
                    reference.capture('before')
                self.assertEqual(len(calls), 1)
                row = vm.report['stickyWitnesses'][0]
                self.assertEqual(pathlib.Path(row['cacheRead']['stdout']['path']).read_bytes(), raw)
                self.assertFalse(row['complete']); self.assertFalse(vm.report['referenceStates'][0]['complete'])

    def test_actual_page_unread_duplicate_and_scope_fail_before_cache_read(self):
        for kind in ('unread', 'duplicate', 'missing', 'wan-status'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory)); run, calls = command(vm)
                if kind == 'unread': vm.info['wanbind']['read'] = False
                elif kind == 'duplicate': vm.inventory['assignments'][-1] = copy.deepcopy(vm.inventory['assignments'][0])
                elif kind == 'missing': vm.inventory['assignments'].pop()
                else: vm.inventory['sessions'][-1]['status'] = 'down'
                with mock.patch('decision_session.bounded_command', run), self.assertRaises((ValueError, RuntimeError)):
                    reference.capture('before')
                self.assertEqual(calls, []); self.assertFalse(reference_complete(vm.report))

    def test_actual_owned_rule_and_foreign_rule_route_or_link_drift_is_refused(self):
        for kind in ('owned-missing', 'owned-duplicate', 'foreign-rule', 'foreign-route', 'foreign-link'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory)); run, unused = command(vm)
                with mock.patch('decision_session.bounded_command', run): reference.capture('before')
                rule = next(r for r in vm.kernel['rules'].splitlines() if r.startswith('10000:'))
                if kind == 'owned-missing': vm.kernel['rules'] = vm.kernel['rules'].replace(rule+'\n', '', 1)
                elif kind == 'owned-duplicate': vm.kernel['rules'] += '\n'+rule
                elif kind == 'foreign-rule': vm.kernel['rules'] += '\n40000: from 192.0.2.10 lookup 123'
                elif kind == 'foreign-route': vm.kernel['routes'] += '\n198.51.100.0/24 dev eth9 scope link'
                else: vm.kernel['links'] = vm.kernel['links'].replace('eth2: <BROADCAST', 'eth2: <NOARP,BROADCAST')
                with mock.patch('decision_session.bounded_command', run), self.assertRaises(ValueError):
                    reference.capture('measurement-before')
                self.assertFalse(vm.report['referenceStates'][-1]['complete'])

    def test_cache_state_race_and_closing_hash_drift_cannot_publish_boundary(self):
        for kind in ('assignment-time', 'boot', 'config', 'hash'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory)); run, calls = command(vm, **({'closing_digest': '0'*64} if kind == 'hash' else {}))
                def raced(*args, **kwargs):
                    result = run(*args, **kwargs)
                    if len(calls) == 1:
                        if kind == 'assignment-time': vm.inventory['assignments'][-1]['assignedAt'] += 1
                        elif kind in ('boot', 'config'): vm.kernel[kind] += 'changed\n'
                    return result
                with mock.patch('decision_session.bounded_command', raced), self.assertRaises(ValueError):
                    reference.capture('before')
                self.assertFalse(vm.report['referenceStates'][0]['complete'])
                self.assertLessEqual(len(calls), 2)

    def test_closing_reread_rejects_earlier_cache_or_state_artifact_replacement(self):
        for artifact in ('cacheState', 'openingState', 'closingState'):
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as directory:
                vm, reference = fixture(pathlib.Path(directory)); run, unused = command(vm)
                with mock.patch('decision_session.bounded_command', run):
                    for label in LABELS: reference.capture(label)
                pin = vm.report['stickyWitnesses'][0][artifact]; path = pathlib.Path(pin['path'])
                retained = path.read_bytes(); replacement = path.with_suffix('.replacement'); replacement.write_bytes(retained)
                os.replace(replacement, path)  # Same content, different owned inode.
                with self.assertRaisesRegex(ValueError, 'artifact changed/unread'): reference.close()
                self.assertEqual(path.read_bytes(), retained)
                self.assertFalse(vm.report['referenceArtifactsUnchanged']); self.assertFalse(reference_complete(vm.report))

    def test_incomplete_or_mixed_witness_cannot_pass_current_ucode_but_legacy_modes_stay_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            vm, reference = fixture(pathlib.Path(directory)); run, unused = command(vm)
            with mock.patch('decision_session.bounded_command', run):
                for label in LABELS: reference.capture(label)
                reference.close()
            pass_flags(vm.report)
            for kind in ('missing', 'unordered', 'count', 'policy', 'partial', 'bool', 'moved', 'closure'):
                bad = copy.deepcopy(vm.report)
                if kind == 'missing': bad.pop('stickyWitnesses')
                elif kind == 'unordered': bad['referenceStates'].reverse()
                elif kind == 'count': bad['stickyWitnesses'][-1]['stickyProof']['assignedAtMatches'] = 999
                elif kind == 'policy': bad['referenceStates'][-1]['mappingPolicy'] = dict(schema=1, mode='unknown')
                elif kind == 'partial': bad['referenceStates'][-1]['complete'] = False
                elif kind == 'bool': bad['referenceStates'][-1]['kernelProof']['wanCount'] = True
                elif kind == 'moved': bad['referenceStates'][-1]['kernelProof']['movedClients'] = [{}]
                else: bad['referenceArtifactsUnchanged'] = False
                with self.subTest(kind=kind): self.assertFalse(WINDOW['completed'](bad))
            legacy = {}; pass_flags(legacy)
            self.assertTrue(WINDOW['completed'](legacy))
            for backend, wan, lan in (('bmfast', 500, 1000), ('ucode', 1, 1)):
                old = dict(legacy, backend=backend, requestedLoad=dict(wan=wan, lan=lan))
                self.assertFalse(reference_required(old)); self.assertTrue(WINDOW['completed'](old))

    @unittest.skipUnless(os.name == 'posix', 'real bounded local subprocess/group cleanup requires POSIX')
    def test_real_bounded_local_cache_children_are_reaped_with_full_reference_reader(self):
        with tempfile.TemporaryDirectory() as directory:
            vm, reference = fixture(pathlib.Path(directory)); path = vm.out/'cache-input.json'
            path.write_bytes(encoded(cache(dict(inventory=vm.inventory))))
            vm.ssh = [sys.executable, '-B', '-c',
                'import hashlib,pathlib,sys;body=pathlib.Path(sys.argv[1]).read_bytes();'
                'sys.stdout.buffer.write((hashlib.sha256(body).hexdigest()+"  '+REMOTE+'\\n").encode()'
                ' if "sha256sum" in sys.argv[2] else body)', str(path)]
            reference.capture('before')
            row = vm.report['stickyWitnesses'][0]
            self.assertEqual(row['stickyProof']['assignedAtMatches'], 1000)
            for key in ('cacheRead', 'closingHashRead'):
                self.assertEqual(row[key]['exit'], 0); self.assertTrue(row[key]['cleanup']['stopped'])
                self.assertIsNone(row[key]['cleanup']['pendingPid']); self.assertFalse(row[key]['stdout']['truncated'])


class BackendReferenceMainTests(unittest.TestCase):
    def invoke(self, root, *, bad_cache=False, measurement_error=False):
        main = runpy.run_path(str(RIG/'backend-window.py'))['main']; ns = main.__globals__; events = []
        profile_path = root/'scale.json'; profile_path.write_text('{}')
        wire = root/'wire.json'; wire.write_text('{}')
        out = root/'out'; original = b"config main 'main'\n\toption native '0'\n"
        profile = dict(name='bm-scale-s500', role='scale', host='127.0.0.1', port=2222,
            purpose='fixture', rigRoot=str(root), profilePath=str(profile_path), identity=str(root/'id'), knownHosts=str(root/'hosts'))
        class Session(ReadOnlyVM):
            def __init__(vm, profile, out, report):
                prepared, unused = fixture(out)
                vm.__dict__.update(prepared.__dict__); vm.report = report
                vm.profile, vm.root, vm.stamp, vm.remote, vm.hostname = profile, root, '123', '/tmp/bm-rig-transition-123', 'bm-scale-s500'
                vm.save = lambda: save_json(vm.out/'result.json', vm.report)
            def check(vm, label, ok):
                if not ok: raise RuntimeError(label)
            def ownership(vm): events.append('ownership')
            def call(vm, label, obj, method='info', body=None):
                if obj == 'system':
                    return dict(hostname=vm.hostname, model='QEMU', release=dict(version='25.12.5', target='x86/64', revision='r33051-f5dae5ece4'))
                field = method; rows = copy.deepcopy(vm.inventory[field]); offset, limit = body['offset'], body['limit']
                return dict(total=len(rows), offset=offset, limit=limit, capped=offset+limit<len(rows), read=True, complete=True,
                    **{field: rows[offset:offset+limit], 'filtered' if field == 'sessions' else 'filteredCount': len(rows)})
            def run(vm, label, command, data=b'', **kwargs):
                events.append(label)
                if label.startswith('reference-'): return super().run(label, command, data, **kwargs)
                if command == 'read boot': return subprocess.CompletedProcess(command, 0, (BOOT+'\n').encode(), b'')
                if command.startswith('ubus -t 15 call '):
                    words = shlex.split(command); name = words[4].removeprefix('bm.')
                    value = copy.deepcopy(vm.info[name])
                    if name == 'pppoe': value['total'] = 500
                    return subprocess.CompletedProcess(command, 0, json.dumps(value).encode(), b'')
                return subprocess.CompletedProcess(command, 0, b'controlled hardware boundary\n', b'')
            def read(vm, label, command):
                if label == 'watchdog-pid': return b'99\n'
                return original.replace(b"native '0'", b"native '1'") if label in ('candidate-config', 'candidate-export') else original
            def console(vm, command, label): events.append('console-'+label)
            def upload(vm, name, body): events.append('upload-'+name)
        @contextlib.contextmanager
        def lease(unused):
            events.append('lease')
            try: yield 41
            finally: events.append('unlock')
        def execute(argv, stdout, stderr, *args):
            target = pathlib.Path(argv[argv.index('--output')+1]); events.append('child-'+target.parent.name)
            if measurement_error and target.parent.name == 'latency': raise RuntimeError('measured child failed')
            target.write_text(json.dumps(dict(complete=True))); return 0
        def cache_read(*args, **kwargs):
            state = json.loads((out/'reference-before-state.json').read_text())
            saved = cache(state)
            if bad_cache and kwargs['label'] == 'reference-before-sticky':
                saved['assignedAt'][state['inventory']['assignments'][-1]['mac']] += 1
            run, unused = sticky_fixture.EnduranceStickyTests().command(encoded(saved))
            events.append(kwargs['label']); return run(*args, **kwargs)
        argv = ['--profile', str(profile_path), '--out', str(out), '--wire-clients', str(wire),
                '--backend', 'ucode', '--wan', '500', '--lan', '1000', '--samples', '20', '--maintenance']
        with mock.patch.dict(ns, load_profile=lambda unused: profile, LabSession=Session, target_lock=lease,
            SNAPSHOTS={'boot':'read boot'}, execute=execute, summarize=lambda raw:dict(passed=True)), \
                mock.patch.object(os, 'geteuid', return_value=0, create=True), \
                mock.patch.object(ns['time'], 'sleep', return_value=None), \
                mock.patch('decision_session.bounded_command', cache_read), contextlib.redirect_stdout(io.StringIO()):
            status = main(argv)
        return status, json.loads((out/'result.json').read_text()), events

    def test_real_main_current_load_requires_all_producers_before_disarm_and_unlock(self):
        with tempfile.TemporaryDirectory() as directory:
            status, report, events = self.invoke(pathlib.Path(directory))
            self.assertEqual(status, 0); self.assertTrue(report['complete'])
            self.assertEqual([r['label'] for r in report['referenceStates']], list(LABELS))
            self.assertTrue(reference_complete(report)); self.assertTrue(report['rollbackProved'])
            self.assertLess(events.index('reference-before-sticky'), events.index('upload-switch-body.sh'))
            self.assertLess(events.index('reference-measurement-before-sticky'), events.index('child-latency'))
            self.assertLess(events.index('child-latency'), events.index('reference-measurement-after-sticky'))
            self.assertLess(events.index('reference-closing-sticky-closing-hash'), events.index('disarm'))
            self.assertLess(events.index('watchdog-exited'), events.index('unlock'))

    def test_real_main_wrong_last_cached_assignment_cannot_measure_or_mutate(self):
        with tempfile.TemporaryDirectory() as directory:
            status, report, events = self.invoke(pathlib.Path(directory), bad_cache=True)
            self.assertEqual(status, 1); self.assertFalse(report['complete'])
            self.assertIn('assignment time differs', report['error'])
            self.assertFalse(any(e.startswith('child-') or e.startswith('upload-') for e in events))
            self.assertFalse(report['referenceStates'][0]['complete']); self.assertEqual(events[-1], 'unlock')

    def test_real_main_failed_measurement_keeps_failure_while_full_restoration_disarms(self):
        with tempfile.TemporaryDirectory() as directory:
            status, report, events = self.invoke(pathlib.Path(directory), measurement_error=True)
            self.assertEqual(status, 1); self.assertFalse(report['complete'])
            self.assertIn('measured child failed', report['error']); self.assertNotIn('recoveryError', report)
            self.assertTrue(report['rollbackProved']); self.assertTrue(report['watchdogExited'])
            self.assertEqual([r['label'] for r in report['referenceStates']], ['before','measurement-before','restored-before','closing'])
            self.assertFalse(reference_complete(report)); self.assertLess(events.index('disarm'), events.index('unlock'))


if __name__ == '__main__':
    unittest.main()
