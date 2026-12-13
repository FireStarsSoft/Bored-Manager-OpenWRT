"""Managed measurement refusals, lease composition and bounded child cleanup; no VM."""
import argparse
import contextlib
import io
import json
import os
import pathlib
import runpy
import signal
import tempfile
import time
import types
import unittest
from unittest import mock

import peer_profile
from rig_cases import plan_case, RIG

SHA = 'a' * 64
BOOT = '11111111-2222-3333-4444-555555555555'
POSIX_TIMER = all(hasattr(signal, name) for name in
                  ('SIGALRM', 'ITIMER_REAL', 'getitimer', 'setitimer'))


def entry(name):
    return runpy.run_path(str(RIG / name))['main']


class Timer:
    SIGALRM = 14
    ITIMER_REAL = 0

    def __init__(self, active=False):
        self.handler = self.original = object()
        self.timer = (5.0, 1.0) if active else (0.0, 0.0)
        self.calls = []

    def getsignal(self, _):
        return self.handler

    def signal(self, _, handler):
        self.handler = handler

    def getitimer(self, _):
        return self.timer

    def setitimer(self, _, seconds, interval=0):
        self.timer = (seconds, interval)
        self.calls.append(self.timer)


class MeasurementPeerGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ.get('BM_MEASUREMENT_GUARD_TEST_TMP'))
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.profile_file = self.root / 'scale.json'
        self.profile_file.write_text('{}')
        self.wire = self.root / 'wire.json'; self.wire.write_text('{}')
        self.identity = self.root / 'id'; self.identity.write_text('fixture')
        self.known = self.root / 'hosts'; self.known.write_text('fixture')
        self.profile = dict(name='bm-scale-s500', role='scale', host='127.0.0.1', port=2222,
                            purpose='fixture', rigRoot=str(self.root), profilePath=str(self.profile_file),
                            identity=str(self.identity), knownHosts=str(self.known))
        self.pin = dict(path=str(self.root / 'activation.json'), sha256=SHA)
        self.loaded = dict(pin=self.pin, report={}, descriptor={})
        self.base = {
            'measure-vm.py': ['--identity', str(self.identity), '--known-hosts', str(self.known),
                              '--output', str(self.root/'raw.json'), '--profile', str(self.profile_file)],
            'backend-window.py': ['--profile', str(self.profile_file), '--out', str(self.root/'backend'),
                                  '--wire-clients', str(self.wire), '--backend', 'ucode', '--wan', '1',
                                  '--lan', '1', '--maintenance', '--plan'],
            'measure-topology-vm.py': ['--profile', str(self.profile_file), '--topology', 'missing.json',
                                       '--wire-directory', 'missing', '--out', str(self.root/'topology')],
            'topology-window.py': ['--profile', str(self.profile_file), '--prepared', 'missing',
                                   '--wire-clients', str(self.wire), '--out', str(self.root/'window'),
                                   '--maintenance', '--plan'],
        }

    def pins(self):
        return ['--peer-profile', self.pin['path'], '--peer-profile-sha256', SHA]

    def test_all_half_pairs_refused_before_loading_or_output(self):
        for name, args in self.base.items():
            for half in [['--peer-profile', self.pin['path']], ['--peer-profile-sha256', SHA]]:
                with self.subTest(tool=name, half=half[0]):
                    main = entry(name)
                    with mock.patch.dict(main.__globals__, load_profile=mock.Mock(side_effect=AssertionError('late load'))), \
                            contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        main(args + half)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['hosts', 'id', 'scale.json', 'wire.json'])

    def test_topology_owned_plan_is_offline_and_never_claims_live_continuation(self):
        main = entry('topology-window.py'); ns = main.__globals__
        prepared=self.root/'prepared';prepared.mkdir();(prepared/'result.json').write_text('{}')
        (prepared/'topology.json').write_text('{}')
        args=self.base['topology-window.py'][:];args[args.index('--prepared')+1]=str(prepared)
        plan=dict(variant='fixture',expected=dict(wan=500,lan=1000))
        session=mock.Mock(side_effect=AssertionError('VM contact'))
        with mock.patch.dict(ns,load_profile=lambda _:self.profile,LabSession=session,source_hashes=lambda:{},
                             prepared=lambda _:(plan,dict(candidateHashes={}))), \
                mock.patch.object(peer_profile,'load_managed_profile',return_value=self.loaded), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(args+self.pins()),0)
        session.assert_not_called()
        report=json.loads((self.root/'window/result.json').read_text())
        self.assertTrue(report['planReady']);self.assertFalse(report['ownedBootContinuationProved'])
        self.assertFalse(report['complete']);self.assertFalse(report['applied'])

    def test_topology_live_missing_owned_primitives_refuses_before_output_contact_or_prepare(self):
        main=entry('topology-window.py');ns=main.__globals__
        args=self.base['topology-window.py'][:];args.remove('--plan')
        session=mock.Mock();prepare=mock.Mock()
        with mock.patch.dict(ns,load_profile=lambda _:self.profile,LabSession=session,prepared=prepare,
                             owned_boot_ready=mock.Mock(side_effect=ValueError('POSIX serial unavailable'))), \
                mock.patch.object(os,'geteuid',return_value=0,create=True), \
                mock.patch.object(peer_profile,'load_managed_profile',return_value=self.loaded), \
                self.assertRaisesRegex(ValueError,'POSIX serial unavailable'):
            main(args+self.pins())
        session.assert_not_called();prepare.assert_not_called();self.assertFalse((self.root/'window').exists())

    def test_invalid_topology_activation_refuses_before_output_or_contact(self):
        for name in ('topology-window.py','measure-topology-vm.py'):
            main=entry(name);ns=main.__globals__;session=mock.Mock()
            with self.subTest(tool=name),mock.patch.dict(ns,load_profile=lambda _:self.profile,load_plan=lambda _:{},LabSession=session), \
                    mock.patch.object(peer_profile,'load_managed_profile',side_effect=ValueError('not CLOSED')), \
                    self.assertRaisesRegex(ValueError,'not CLOSED'):
                main(self.base[name]+self.pins())
            session.assert_not_called()
        self.assertFalse((self.root/'window').exists());self.assertFalse((self.root/'topology').exists())

    def test_owned_topology_measurement_refuses_imported_replayed_unqualified_and_wrong_lease_witness(self):
        from topology_owned_boot import TopologyOwnedBoot
        main=entry('measure-topology-vm.py');ns=main.__globals__;plan={}
        for fault in ('report','unqualified','replayed','lease','plan'):
            owner=TopologyOwnedBoot.__new__(TopologyOwnedBoot)
            owner.vm=types.SimpleNamespace(profile=self.profile);owner.loaded=self.loaded;owner.lease=41
            owner.plan=plan;owner.state='candidate-qualified'
            if fault=='report':owner=dict(complete=True,state='candidate-qualified')
            elif fault=='unqualified':owner.state='candidate-observed'
            elif fault=='replayed':owner.state='original-qualified'
            elif fault=='lease':owner.lease=42
            elif fault=='plan':owner.plan=dict(foreign=True)
            session=mock.Mock(side_effect=AssertionError('VM contact'))
            with self.subTest(fault=fault),mock.patch.dict(ns,load_profile=lambda _:self.profile,load_plan=lambda _:plan,LabSession=session), \
                    mock.patch.object(peer_profile,'load_managed_profile',return_value=self.loaded),self.assertRaisesRegex(ValueError,'witness|lease|profile'):
                main(self.base['measure-topology-vm.py']+self.pins(),lock_descriptor=41,owned_boot=owner)
            session.assert_not_called();self.assertFalse((self.root/'topology').exists())

    def test_invalid_activation_refused_before_measurement_output(self):
        main = entry('measure-vm.py')
        with mock.patch.dict(main.__globals__, load_profile=lambda _: self.profile), \
                mock.patch.object(peer_profile, 'load_ordinary_profile', side_effect=ValueError('not CLOSED')), \
                self.assertRaisesRegex(ValueError, 'not CLOSED'):
            main(self.base['measure-vm.py'] + self.pins())
        self.assertFalse((self.root/'raw.json').exists())

    def test_managed_dump_retains_existing_maintenance_environment_refusal(self):
        main=entry('measure-vm.py');ns=main.__globals__;load=mock.Mock()
        with mock.patch.dict(os.environ,{},clear=True), mock.patch.dict(ns,load_profile=load), \
                contextlib.redirect_stderr(io.StringIO()) as stderr,self.assertRaises(SystemExit):
            main(self.base['measure-vm.py']+self.pins()+['--include-dump'])
        self.assertIn('RIG_TARGET=vm and RIG_MODE=maintenance',stderr.getvalue())
        load.assert_not_called();self.assertFalse((self.root/'raw.json').exists())

    def test_latency_planner_propagates_pin_and_profile_without_cli_lock_bypass(self):
        opts = dict(wan=500, lan=1000, backend='ucode', samples=110, interval_seconds=32,
                    minimum_passes=100, peer_profile=self.pin['path'], peer_profile_sha256=SHA)
        plan = plan_case('latency', self.profile, opts, self.root/'raw.json')
        argv = plan['argv']
        for flag, value in [('--profile', str(self.profile_file)), ('--peer-profile', self.pin['path']),
                            ('--peer-profile-sha256', SHA), ('--minimum-passes', '100')]:
            self.assertEqual(argv[argv.index(flag)+1], value)
        self.assertFalse(any('lock' in word for word in argv))
        opts.pop('peer_profile_sha256')
        with self.assertRaisesRegex(ValueError, 'required together'):
            plan_case('latency', self.profile, opts, self.root/'raw.json')

    def test_measurement_inherits_verified_same_process_lease(self):
        main = entry('measure-vm.py'); ns = main.__globals__
        verify, acquire, collect = mock.Mock(), mock.Mock(), mock.Mock(return_value=1)
        with mock.patch.dict(ns, load_profile=lambda _: self.profile, verify_target_lock=verify,
                             target_lock=acquire, collect=collect), \
                mock.patch.object(peer_profile, 'load_ordinary_profile', return_value=self.loaded):
            self.assertEqual(main(self.base['measure-vm.py'] + self.pins(), lock_descriptor=41), 1)
        verify.assert_called_once_with(self.profile, 41)
        acquire.assert_not_called()
        self.assertEqual(collect.call_args.args[3], 41)

    def test_unowned_lease_refused_before_collector(self):
        main = entry('measure-vm.py'); ns = main.__globals__; collect = mock.Mock()
        with mock.patch.dict(ns, load_profile=lambda _: self.profile, collect=collect,
                             verify_target_lock=mock.Mock(side_effect=ValueError('unowned lease'))), \
                mock.patch.object(peer_profile, 'load_ordinary_profile', return_value=self.loaded), \
                self.assertRaisesRegex(ValueError, 'unowned lease'):
            main(self.base['measure-vm.py'] + self.pins(), lock_descriptor=41)
        collect.assert_not_called()

    def test_standalone_managed_measurement_acquires_and_releases_lease(self):
        main = entry('measure-vm.py'); ns = main.__globals__; events = []
        @contextlib.contextmanager
        def lock(profile):
            events.append('acquire')
            try: yield 42
            finally: events.append('release')
        def fail(*args):
            self.assertEqual(args[3], 42); raise RuntimeError('collector failed')
        with mock.patch.dict(ns, load_profile=lambda _: self.profile, target_lock=lock, collect=fail), \
                mock.patch.object(peer_profile, 'load_ordinary_profile', return_value=self.loaded), \
                self.assertRaisesRegex(RuntimeError, 'collector failed'):
            main(self.base['measure-vm.py'] + self.pins())
        self.assertEqual(events, ['acquire', 'release'])

    def test_legacy_measurement_does_not_add_managed_lock(self):
        main = entry('measure-vm.py'); ns = main.__globals__; lock = mock.Mock()
        args = self.base['measure-vm.py'][:-2]
        collect = mock.Mock(return_value=0)
        with mock.patch.dict(ns, target_lock=lock, collect=collect):
            self.assertEqual(main(args), 0)
        lock.assert_not_called()
        self.assertEqual(collect.call_args.args[1:], (None, None, None))

    def test_deadline_restores_environment_handler_and_timer_on_success(self):
        scope = entry('backend-window.py').__globals__['measurement_process_scope']; ns = scope.__wrapped__.__globals__
        timer = Timer()
        with mock.patch.dict(ns, signal=timer), mock.patch.dict(os.environ, RIG_TARGET='original', clear=False):
            old_mode = os.environ.pop('RIG_MODE', None)
            try:
                with scope(20, 'scale'):
                    self.assertEqual(os.environ['RIG_TARGET'], 'vm')
                    self.assertEqual(os.environ['RIG_MODE'], 'maintenance')
                    self.assertEqual(timer.timer, (20, 0))
                self.assertEqual(os.environ['RIG_TARGET'], 'original')
                self.assertNotIn('RIG_MODE', os.environ)
                self.assertIs(timer.handler, timer.original)
                self.assertEqual(timer.timer, (0.0, 0.0))
            finally:
                if old_mode is not None: os.environ['RIG_MODE'] = old_mode

    def test_swallowed_deadline_stays_failed_and_cleanup_has_own_bound(self):
        scope = entry('backend-window.py').__globals__['measurement_process_scope']; ns = scope.__wrapped__.__globals__
        timer = Timer(); previous = dict(os.environ)
        with mock.patch.dict(ns, signal=timer), self.assertRaisesRegex(TimeoutError, 'child wall deadline'):
            with scope(20, 'scale', cleanup_seconds=10):
                try: timer.handler(timer.SIGALRM, None)
                except TimeoutError: pass  # Models a collector retaining its error evidence.
                self.assertEqual(timer.timer, (10, 0))
        self.assertEqual(dict(os.environ), previous)
        self.assertIs(timer.handler, timer.original)
        self.assertEqual(timer.timer, (0.0, 0.0))

    def test_second_cleanup_expiry_and_body_failure_restore_process_state(self):
        scope = entry('backend-window.py').__globals__['measurement_process_scope']; ns = scope.__wrapped__.__globals__
        for second in [True, False]:
            timer = Timer(); previous = dict(os.environ)
            with mock.patch.dict(ns, signal=timer), self.assertRaises((TimeoutError, RuntimeError)):
                with scope(20, 'scale'):
                    if not second: raise RuntimeError('original child failure')
                    try: timer.handler(timer.SIGALRM, None)
                    except TimeoutError: pass
                    timer.handler(timer.SIGALRM, None)
            self.assertEqual(dict(os.environ), previous)
            self.assertIs(timer.handler, timer.original)
            self.assertEqual(timer.timer, (0.0, 0.0))

    def test_active_outer_timer_and_non_posix_refused_without_mutation(self):
        scope = entry('backend-window.py').__globals__['measurement_process_scope']; ns = scope.__wrapped__.__globals__
        for timer in [Timer(active=True), types.SimpleNamespace()]:
            previous = dict(os.environ)
            with mock.patch.dict(ns, signal=timer), self.assertRaisesRegex(ValueError, 'timer|POSIX'):
                with scope(20, 'scale'): self.fail('unsupported deadline entered')
            self.assertEqual(dict(os.environ), previous)
            if isinstance(timer, Timer):
                self.assertEqual(timer.calls, [])
                self.assertIs(timer.handler, timer.original)

    @unittest.skipUnless(POSIX_TIMER, 'requires real POSIX process timer')
    def test_real_posix_swallowed_expiry_stays_failed_and_restores_process_state(self):
        scope = entry('backend-window.py').__globals__['measurement_process_scope']
        previous_handler = signal.getsignal(signal.SIGALRM)
        previous_timer = signal.getitimer(signal.ITIMER_REAL)
        self.assertEqual(previous_timer, (0.0, 0.0))
        previous_env = dict(os.environ)
        expired = False
        with self.assertRaisesRegex(TimeoutError, 'child wall deadline'):
            with scope(0.03, 'scale', cleanup_seconds=0.3):
                self.assertEqual(os.environ['RIG_TARGET'], 'vm')
                self.assertEqual(os.environ['RIG_MODE'], 'maintenance')
                try:
                    time.sleep(0.5)
                except TimeoutError:
                    expired = True  # Returning after the caught alarm must still fail.
        self.assertTrue(expired)
        self.assertIs(signal.getsignal(signal.SIGALRM), previous_handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), previous_timer)
        self.assertEqual(dict(os.environ), previous_env)

    @unittest.skipUnless(POSIX_TIMER, 'requires real POSIX process timer')
    def test_real_posix_cleanup_cap_interrupts_and_restores_process_state(self):
        scope = entry('backend-window.py').__globals__['measurement_process_scope']
        previous_handler = signal.getsignal(signal.SIGALRM)
        previous_timer = signal.getitimer(signal.ITIMER_REAL)
        self.assertEqual(previous_timer, (0.0, 0.0))
        previous_env = dict(os.environ)
        first_expired = False
        with self.assertRaisesRegex(TimeoutError, 'cleanup exceeded'):
            with scope(0.03, 'scale', cleanup_seconds=0.03):
                try:
                    time.sleep(0.5)
                except TimeoutError:
                    first_expired = True
                time.sleep(0.5)  # The independently armed cleanup alarm must interrupt.
        self.assertTrue(first_expired)
        self.assertIs(signal.getsignal(signal.SIGALRM), previous_handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), previous_timer)
        self.assertEqual(dict(os.environ), previous_env)

    def test_initial_unknown_boot_refuses_measurement_and_final_guard_still_runs(self):
        main = entry('measure-vm.py'); ns = main.__globals__; labels = []
        class Guard:
            def __init__(guard, vm, loaded, lease): self.assertEqual(lease, 41)
            def verify(guard, label):
                labels.append(label); raise ValueError('guest boot changed')
        args = argparse.Namespace(identity=str(self.identity), known_hosts=str(self.known),
                                  output=str(self.root/'raw.json'), backend='ucode', profile=str(self.profile_file))
        subprocess_run = mock.Mock(side_effect=AssertionError('measurement reached guest'))
        with mock.patch.object(peer_profile, 'OrdinaryPeerProfileGuard', Guard), \
                mock.patch.object(ns['subprocess'], 'run', subprocess_run), \
                mock.patch.dict(ns, source_hashes=lambda: {}), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ns['collect'](args, self.profile, self.loaded, 41), 1)
        raw = json.loads((self.root/'raw.json').read_text())
        self.assertFalse(raw['complete']); self.assertIn('guest boot changed', raw['error'])
        self.assertEqual(labels, ['initial', 'final'])
        self.assertEqual(len(raw['peerProfileErrors']), 2)
        subprocess_run.assert_not_called()

    def test_backend_completion_rejects_guard_error_despite_restored_workload(self):
        done = entry('backend-window.py').__globals__['completed']
        record = dict(measurementPassed=True, rollbackProved=True, watchdogExited=True, inputsUnchanged=True,
                      children=[dict(label=label, complete=True) for label in
                                ['forwarding-before', 'latency', 'forwarding-after', 'forwarding-restored']])
        self.assertTrue(done(record))
        record['peerProfileErrors'] = [dict(label='cleanup-after', error='foreign peer generation')]
        self.assertFalse(done(record))

    def test_original_read_error_and_final_source_change_both_remain_visible(self):
        main = entry('measure-vm.py'); ns = main.__globals__; labels = []
        class Guard:
            def __init__(guard, vm, loaded, lease): pass
            def verify(guard, label): labels.append(label); return dict(verified=True)
        args = argparse.Namespace(identity=str(self.identity), known_hosts=str(self.known),
                                  output=str(self.root/'raw.json'), backend='ucode', profile=str(self.profile_file))
        with mock.patch.object(peer_profile,'OrdinaryPeerProfileGuard',Guard), \
                mock.patch.object(ns['subprocess'],'run',side_effect=RuntimeError('original guest read failure')), \
                mock.patch.dict(ns, source_hashes=mock.Mock(side_effect=[{}, {'changed':'source'}]),
                                host_context=lambda: {}), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ns['collect'](args,self.profile,self.loaded,41),1)
        raw=json.loads((self.root/'raw.json').read_text())
        self.assertEqual(raw['error'],'original guest read failure')
        self.assertIn('source or profile changed',raw['peerProfileCleanupErrors'][0])
        self.assertFalse(raw['complete']); self.assertEqual(labels,['initial','final'])

    def test_standalone_topology_reader_refuses_unknown_boot_under_inherited_lease(self):
        main=entry('measure-topology-vm.py'); ns=main.__globals__; labels=[]
        from load_topology import topology as canonical_topology
        plan=canonical_topology('multi')
        topology=self.root/'topology.json';topology.write_text(json.dumps(plan))
        wire_directory=self.root/'topology-wire';wire_directory.mkdir()
        # Inert local read inputs only: the unknown-boot guard must stop before
        # any reader/DHCP/current workload proof. Use the actual canonical plan.
        for lan in plan['lans']:
            if lan['dhcpClients']:
                (wire_directory/(lan['name']+'-dhcp.json')).write_text('{}')
        reader=ns['TopologyState'](None,plan,{})
        reader.read=mock.Mock()
        verify=mock.Mock(); acquire=mock.Mock(side_effect=AssertionError('nested lock'))
        class Guard:
            def __init__(guard,vm,loaded,lease): self.assertEqual(lease,41)
            def verify(guard,label): labels.append(label);raise ValueError('guest boot changed')
        args=self.base['measure-topology-vm.py'][:]
        args[args.index('--topology')+1]=str(topology)
        args[args.index('--wire-directory')+1]=str(wire_directory)
        with mock.patch.dict(ns,load_profile=lambda _:self.profile,
                             source_hashes=lambda:{},host_context=lambda:{},TopologyState=lambda *_:reader,
                             verify_target_lock=verify,target_lock=acquire,
                             summarize=lambda _:dict(passed=False,problems=['unknown boot'])), \
                mock.patch.object(ns['LabSession'],'ownership',return_value=None), \
                mock.patch.object(peer_profile,'load_managed_profile',return_value=self.loaded), \
                mock.patch.object(peer_profile,'PeerProfileGuard',Guard), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(args+self.pins()+['--verify-topology-sticky'],lock_descriptor=41),1)
        verify.assert_called_once_with(self.profile,41);acquire.assert_not_called();reader.read.assert_not_called()
        raw=json.loads((self.root/'topology/raw.json').read_text())
        self.assertFalse(raw['complete']);self.assertEqual(labels,['initial','final'])
        self.assertEqual(len(raw['peerProfileErrors']),2)
        self.assertFalse(raw['topologyStickyComplete'])
        self.assertEqual(raw['topologyStickyWitnesses'],[])
        self.assertEqual(raw['error'],'ValueError: guest boot changed')
        self.assertEqual(raw['topologyStickyCleanupErrors'],['ValueError: topology sticky mode is not enabled'])

    def test_backend_child_expiry_cannot_pass_and_owned_restoration_runs_before_unlock(self):
        main = entry('backend-window.py'); ns = main.__globals__; events = []; timer = Timer()
        original = b"config main 'main'\n\toption native '0'\n"
        candidate = original.replace(b"native '0'", b"native '1'")
        test = self
        class Session:
            def __init__(vm, profile, out, report):
                vm.profile, vm.out, vm.report = profile, pathlib.Path(out), report
                vm.root, vm.stamp, vm.remote = test.root, '123', '/tmp/bm-rig-transition-123'
                vm.hostname = 'bm-scale-s500'
            def save(vm): (vm.out/'result.json').write_text(json.dumps(vm.report))
            def check(vm, name, ok):
                if not ok: raise RuntimeError(name)
            def ownership(vm): events.append('ownership')
            def call(vm, label, obj, method, body=None):
                if obj == 'system':
                    return dict(hostname=vm.hostname, model='QEMU', release=dict(version='25.12.5',
                                target='x86/64', revision='r33051-f5dae5ece4'))
                if method == 'sessions': return dict(sessions=[dict(section='r1', ip='100.64.0.1', status='up')])
                return dict(assignments=[dict(ip='10.0.0.1', mac='02:00:00:00:00:01', wan='r1',
                                             table=10000, wanStatus='bound')])
            def run(vm, label, command, *args, **kwargs):
                events.append(label)
                value = {'backend':'ucode', 'interfaces':{'complete':True}, 'guard':{'armed':False},
                         'native':{'rulesSafe':True,'compatible':True,'autoQualified':False}}
                if '-bm.pppoe-' in label: value = dict(read=True, complete=True, total=1)
                if '-bm.wanbind-' in label:
                    value = dict(read=True, complete=True, instances=[dict(id='rig_clients', bound=1, waiting=0)])
                raw = json.dumps(value).encode() if '-bm.' in label else (BOOT+'\n').encode()
                return types.SimpleNamespace(stdout=raw, stderr=b'', returncode=0)
            def read(vm, label, command):
                if label == 'watchdog-pid': return b'99\n'
                return candidate if label in ('candidate-config', 'candidate-export') else original
            def console(vm, command, label): events.append('console-'+label)
            def upload(vm, name, body): events.append('upload-'+name)
        class Guard:
            def __init__(guard, vm, loaded, lease): test.assertEqual(lease,41)
            def verify(guard, label): events.append('guard-'+label); return dict(verified=True,label=label)
        @contextlib.contextmanager
        def lock(profile):
            events.append('lock')
            try: yield 41
            finally: events.append('unlock')
        def execute(argv, stdout, stderr, timeout, *args):
            output = pathlib.Path(argv[argv.index('--output')+1])
            events.append('child-'+output.parent.name)
            output.write_text(json.dumps(dict(complete=True)))
            return 0
        def timed_measure(argv, *, lock_descriptor):
            test.assertEqual(lock_descriptor,41)
            test.assertEqual(os.environ['RIG_TARGET'],'vm')
            test.assertEqual(os.environ['RIG_MODE'],'maintenance')
            try: timer.handler(timer.SIGALRM,None)
            except TimeoutError: pass
            return 0  # An incorrectly swallowed timeout must still fail the parent.
        args = self.base['backend-window.py'][:]; args.remove('--plan'); args += self.pins()
        previous = dict(os.environ)
        with mock.patch.dict(ns, load_profile=lambda _: self.profile, LabSession=Session,
                             target_lock=lock, source_hashes=lambda: {}, signal=timer, MEASURE=timed_measure,
                             execute=execute, SNAPSHOTS={'boot':'read boot'},
                             VALIDATE_PAGE=lambda reply,field,*_: (reply[field],None)), \
                mock.patch.object(os,'geteuid',return_value=0,create=True), \
                mock.patch.object(ns['time'],'sleep',return_value=None), \
                mock.patch.object(peer_profile,'load_managed_profile',return_value=self.loaded), \
                mock.patch.object(peer_profile,'PeerProfileGuard',Guard), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(args),1)
        result = json.loads((self.root/'backend/result.json').read_text())
        self.assertFalse(result['complete']); self.assertTrue(result['rollbackProved'])
        self.assertTrue(result['watchdogExited']); self.assertIn('child wall deadline',result['error'])
        child = next(row for row in result['children'] if row['label']=='latency')
        self.assertTrue(child['timedOut']); self.assertFalse(child['complete'])
        for action in ['guard-cleanup-before','console-restore-ucode','child-forwarding-restored',
                       'watchdog-exited','guard-cleanup-after']:
            self.assertIn(action,events); self.assertLess(events.index(action),events.index('unlock'))
        self.assertEqual(dict(os.environ),previous)
        self.assertIs(timer.handler,timer.original); self.assertEqual(timer.timer,(0.0,0.0))


class OriginalPeerMeasurementConsumerTests(unittest.TestCase):
    setUp=MeasurementPeerGuardTests.setUp

    def test_original_measurement_refuses_imported_unqualified_wrong_plan_lease_and_managed_mix_before_output(self):
        from topology_owned_boot import OriginalPeerMeasurementOwner
        main=entry('measure-topology-vm.py');ns=main.__globals__
        plan=dict(variant='multi')
        for fault in ('report','unqualified','lease','plan','managed','mixed-owner','staged-reference'):
            owner=OriginalPeerMeasurementOwner.__new__(OriginalPeerMeasurementOwner)
            owner.vm=types.SimpleNamespace(profile=self.profile);owner.plan=plan;owner.lease=41;owner.state='candidate-qualified'
            if fault=='report':owner=dict(state='candidate-qualified')
            elif fault=='unqualified':owner.state='candidate-observed'
            elif fault=='lease':owner.lease=42
            elif fault=='plan':owner.plan=dict(variant='mixed')
            args=self.base['measure-topology-vm.py']+(['--peer-profile','fixture','--peer-profile-sha256',SHA] if fault=='managed' else [])
            kwargs=dict(lock_descriptor=41,original_owner=owner)
            if fault=='mixed-owner':kwargs['owned_boot']=object()
            if fault=='staged-reference':kwargs['original_reference']={}
            contact=mock.Mock(side_effect=AssertionError('late VM contact'))
            with self.subTest(fault=fault),mock.patch.dict(ns,load_profile=lambda _:self.profile,load_plan=lambda _:plan,LabSession=contact), \
                    mock.patch.object(peer_profile,'load_managed_profile',return_value=self.loaded),self.assertRaisesRegex(ValueError,'original peer'):
                main(args,**kwargs)
            contact.assert_not_called();self.assertFalse((self.root/'topology').exists())

    def test_original_window_owner_scope_forwards_same_object_lease_and_exact_acceptance_diagnostic_timers(self):
        main=entry("topology-window.py");ns=main.__globals__;call=ns["owned_measurement"]
        for samples,interval,seconds in ((20,1,140),(110,32,3910),(26,32,970)):
            owner=types.SimpleNamespace(vm=types.SimpleNamespace(report={}))
            check=mock.Mock();measure=mock.Mock(return_value=0)
            with self.subTest(samples=samples),mock.patch.dict(ns,MEASURE=measure):
                self.assertEqual(call(["fixed"],samples,interval,41,owner,check,original_peer=True),0)
            self.assertEqual(measure.call_args.args,(["fixed"],))
            self.assertIs(measure.call_args.kwargs["original_owner"],owner)
            self.assertEqual(measure.call_args.kwargs["lock_descriptor"],41)
            self.assertEqual(measure.call_args.kwargs["phase_budget"],(samples,interval,check,owner.vm.report))
            check.assert_not_called() # The real writer invokes both checks inside its scopes.
            self.assertEqual(samples*(interval+3)+60,seconds)

    def test_original_window_swallowed_alarm_or_late_closing_cannot_return_success(self):
        main=entry("measure-topology-vm.py");ns=main.__globals__
        scope=ns["MEASUREMENT_SCOPE"];scope_ns=scope.__wrapped__.__globals__
        for fault in ("swallowed","closing"):
            timer=Timer();events=[];parent={};owner=object()
            def check(label,*,qualified):events.append(label)
            def measure(*args,phases,**kwargs):
                phases.next("collector");self.assertEqual(timer.timer,(3910,0))
                phases.next("after");self.assertEqual(timer.timer,(180,0))
                events.append("closing-evidence")
                if fault=="swallowed":
                    try:timer.handler(None,None)
                    except TimeoutError:events.append("swallowed-timeout")
                    return 0
                timer.handler(None,None)
            with self.subTest(fault=fault),mock.patch.dict(scope_ns,signal=timer),mock.patch.dict(ns,_main=measure),self.assertRaisesRegex(TimeoutError,"child wall deadline"):
                main([],lock_descriptor=41,original_owner=owner,phase_budget=(110,32,check,parent))
            self.assertTrue(parent["measurementPhaseBudget"]["failed"])
            self.assertFalse(parent["measurementPhaseBudget"]["complete"])
            self.assertIs(timer.handler,timer.original);self.assertEqual(timer.timer,(0.0,0.0))

    def test_original_live_missing_primitives_refuses_before_output_contact_or_preparation(self):
        main=entry('topology-window.py');ns=main.__globals__
        args=self.base['topology-window.py'][:];args.remove('--plan')
        args+=['--measure-samples','110','--interval-seconds','32','--minimum-passes','100']
        contact=mock.Mock();guard=mock.Mock();prepare=mock.Mock(return_value=(dict(variant='multi'),{}))
        with mock.patch.dict(ns,load_profile=lambda _:self.profile,prepared=prepare,LabSession=contact,
                OriginalPeerIdentityGuard=guard,owned_boot_ready=mock.Mock(side_effect=ValueError('POSIX serial unavailable'))), \
                mock.patch.object(os,'geteuid',return_value=0,create=True),self.assertRaisesRegex(ValueError,'POSIX serial unavailable'):
            main(args)
        contact.assert_not_called();guard.assert_not_called();self.assertFalse((self.root/'window').exists())


    @unittest.skipUnless(os.name=='posix','positive original owner needs actual POSIX FD and module device proof')
    def test_real_qualified_original_owner_reaches_main_reader_and_preserves_current_reader_guard(self):
        from test_topology_owned_boot import original_peer_fixture,OriginalPeerOwnerTests
        main=entry('measure-topology-vm.py');ns=main.__globals__
        class ReaderReached(Exception):pass
        with original_peer_fixture(self) as f:
            f.vm.profile['role']='scale'
            owner=f.make();self.addCleanup(owner.close)
            harness=OriginalPeerOwnerTests(methodName='runTest')
            harness.transition(owner,f)
            reader,paths,state,flow=harness.candidate(owner,f)
            owner.qualify_current(reader,lambda _:flow,paths)
            self.assertEqual(owner.state,'candidate-qualified')
            self.assertEqual(owner.steps[-1]['qualification']['flows'],2000)
            for name,proof in reader.proofs.items():
                (f.root/(name+'-dhcp.json')).write_text(json.dumps(proof))
            profile_file=f.root/'profile.json';profile_file.write_text('{}')
            plan_file=f.root/'topology.json';plan_file.write_text(json.dumps(owner.plan))
            output=f.root/'main-positive'
            args=['--profile',str(profile_file),'--topology',str(plan_file),'--wire-directory',str(f.root),
                '--out',str(output),'--verify-topology-sticky']
            def contact(profile,reads,metadata):
                self.assertIs(profile,f.vm.profile)
                self.assertEqual(reads,output/'reads');self.assertEqual(metadata,{})
                self.assertTrue(reads.is_dir())
                raise ReaderReached('real owner passed entry; external reader construction reached')
            contact_mock=mock.Mock(side_effect=contact)
            with mock.patch.dict(ns,load_profile=lambda _:f.vm.profile,load_plan=lambda _:owner.plan,LabSession=contact_mock), \
                    self.assertRaises(ReaderReached):
                main(args,lock_descriptor=41,original_owner=owner)
            contact_mock.assert_called_once()
            self.assertTrue(any(row['label']=='original-owner-measurement-entry' for row in owner.checks))
            # The later closure must read its actual reader, not always owner.vm.
            child=types.SimpleNamespace(profile=f.vm.profile,read=mock.Mock(side_effect=f.vm.read))
            owner.measurement_guard(child,41).verify('child-reader-positive')
            self.assertGreaterEqual(child.read.call_count,4)
            child.read.side_effect=lambda *_:(f.base.initial_boot+'\n').encode()
            with self.assertRaisesRegex(ValueError,'guest boot changed'):
                owner.measurement_guard(child,41)
            for fault in ('profile','lease','unqualified','identity','inputs'):
                bad_output=f.root/('main-negative-'+fault)
                bad_args=args[:];bad_args[bad_args.index('--out')+1]=str(bad_output)
                incoming_profile=f.vm.profile
                if fault=='profile':incoming_profile=dict(f.vm.profile,name='foreign')
                if fault=='unqualified':owner.state='candidate-observed'
                if fault=='identity':f.peer['start']+=1
                if fault=='inputs':f.inputs[0]=False
                with self.subTest(fault=fault),mock.patch.dict(ns,load_profile=lambda _:incoming_profile,
                        load_plan=lambda _:owner.plan,LabSession=contact_mock),self.assertRaises(ValueError):
                    main(bad_args,lock_descriptor=42 if fault=='lease' else 41,original_owner=owner)
                self.assertFalse(bad_output.exists());self.assertEqual(contact_mock.call_count,1)
                owner.state='candidate-qualified';f.peer['start']=456;f.inputs[0]=True



class ManagedDefaultRunnerTests(unittest.TestCase):
    """Actual runner and measurement main; only guest collection is a fixture."""
    setUp = MeasurementPeerGuardTests.setUp

    def options(self, **values):
        return dict(wan=1, lan=2, backend='ucode', samples=20,
                    interval_seconds=1, minimum_passes=5,
                    peer_profile=self.pin['path'], peer_profile_sha256=SHA, **values)

    def diagnostic(self, result, out):
        """Retain the runner's first failure and bounded local fixture channels."""
        streams = {}
        for name in ('stdout.log', 'stderr.log'):
            path = pathlib.Path(out) / name
            if not path.is_file():
                streams[name] = dict(present=False)
                continue
            with path.open('rb') as stream:
                body = stream.read(8193)
            streams[name] = dict(present=True, truncated=len(body) > 8192,
                prefix=body[:8192].decode('utf-8', errors='backslashreplace'))
        return json.dumps(dict(result=result, localFixtureStreams=streams), sort_keys=True)
    def rival(self):
        import subprocess, sys
        command=[sys.executable,'-B','-c',
            'import fcntl,sys;f=open(sys.argv[1],"a+");fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)',
            str(pathlib.Path(self.profile['rigRoot'])/'work/bm-test.lock')]
        return subprocess.run(command,capture_output=True,timeout=3).returncode

    @contextlib.contextmanager
    def dispatch(self, collect, *, timer=None, peer_error=None, loaded_profile=None, delegate_error=None):
        import rig_runner as runner
        original_run_path=runpy.run_path
        original=original_run_path(str(RIG/'backend-window.py'))
        main=original['MEASURE'];scope=original['measurement_process_scope']
        self.delegated_runpy_paths=[]
        def load(path, *args, **kwargs):
            if path == str(runner.RIG/'backend-window.py'):
                self.assertEqual(args,());self.assertEqual(kwargs,{})
                return original
            self.delegated_runpy_paths.append(path)
            if delegate_error is not None:
                raise delegate_error
            return original_run_path(path,*args,**kwargs)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(runpy,'run_path',side_effect=load))
            stack.enter_context(mock.patch.dict(main.__globals__,load_profile=lambda _:self.profile if loaded_profile is None else loaded_profile,collect=collect))
            loader=stack.enter_context(mock.patch.object(peer_profile,'load_ordinary_profile',
                side_effect=peer_error,return_value=self.loaded))
            if timer is not None:stack.enter_context(mock.patch.dict(scope.__wrapped__.__globals__,signal=timer))
            yield runner,loader,scope

    @unittest.skipUnless(os.name=='posix' and POSIX_TIMER,'real POSIX target lease')
    def test_real_runner_main_keeps_one_lease_and_exact_environment(self):
        import rig_runner as runner,sys
        from test_rig_tools import measured
        previous_env=dict(os.environ);previous_flag=sys.dont_write_bytecode
        for mode in ('observe','maintenance'):
            with self.subTest(mode=mode):
                options=self.options(**(dict(include_dump=True,maintenance=True) if mode=='maintenance' else {}))
                out=self.root/mode;plan=plan_case('latency',self.profile,options,out/'raw.json');seen=[]
                def collect(args,profile,loaded,fd):
                    runner.verify_target_lock(profile,fd);self.assertNotEqual(self.rival(),0)
                    self.assertIs(loaded,self.loaded);self.assertEqual(os.environ['RIG_TARGET'],'vm')
                    self.assertEqual(os.environ['RIG_MODE'],mode)
                    self.assertEqual(os.environ['PYTHONDONTWRITEBYTECODE'],'1');self.assertTrue(sys.dont_write_bytecode)
                    seen.append(fd);pathlib.Path(args.output).write_text(json.dumps(measured()))
                    print('original collector output');return 0
                with self.dispatch(collect) as (_,loader,_):
                    value=runner.run_case(plan,self.profile,out,options)
                    loader.assert_called_once()
                self.assertTrue(value['complete'],self.diagnostic(value,out));self.assertEqual(len(seen),1)
                self.assertIn(str(RIG/'measure-vm.py'),self.delegated_runpy_paths)
                self.assertEqual(self.rival(),0)
                self.assertEqual((out/'stdout.log').read_text(),'original collector output\n')
                self.assertEqual((out/'stderr.log').read_bytes(),b'')
                self.assertEqual(dict(os.environ),previous_env);self.assertIs(sys.dont_write_bytecode,previous_flag)

    @unittest.skipUnless(os.name=='posix' and POSIX_TIMER,'real POSIX target lease')
    def test_inherited_lease_not_released_and_bad_leases_refuse_before_main(self):
        import rig_runner as runner
        from test_rig_tools import measured
        calls=[];options=self.options()
        def collect(args,profile,loaded,fd):
            runner.verify_target_lock(profile,fd);calls.append(fd)
            pathlib.Path(args.output).write_text(json.dumps(measured()));return 0
        with self.dispatch(collect):
            with runner.target_lock(self.profile) as fd:
                out=self.root/'inherited';plan=plan_case('latency',self.profile,options,out/'raw.json')
                value=runner.run_case(plan,self.profile,out,options,lock_descriptor=fd)
                self.assertTrue(value['complete'],self.diagnostic(value,out))
                self.assertEqual(calls,[fd]);self.assertNotEqual(self.rival(),0)
                self.assertIn(str(RIG/'measure-vm.py'),self.delegated_runpy_paths)
                runner.verify_target_lock(self.profile,fd)
                for fault in ('foreign','closed','other-target','other-pid'):
                    with self.subTest(fault=fault):
                        bad=self.root/fault;badplan=plan_case('latency',self.profile,options,bad/'raw.json')
                        if fault in ('foreign','closed'):
                            foreign=(self.root/(fault+'.lock')).open('a+');descriptor=foreign.fileno()
                            if fault=='closed':foreign.close()
                        else:
                            descriptor=fd;path=pathlib.Path(self.profile['rigRoot'])/'work/bm-test.lock'
                            original=path.read_bytes();record=json.loads(original)
                            record['pid' if fault=='other-pid' else 'port']=-1
                            path.write_text(json.dumps(record))
                        try:
                            result=runner.run_case(badplan,self.profile,bad,options,lock_descriptor=descriptor)
                            self.assertFalse(result['complete']);self.assertFalse((bad/'raw.json').exists())
                        finally:
                            if fault in ('other-target','other-pid'):path.write_bytes(original)
                            elif not foreign.closed:foreign.close()
                self.assertEqual(calls,[fd])
            self.assertEqual(self.rival(),0)

    @unittest.skipUnless(os.name=='posix' and POSIX_TIMER,'real POSIX target lease')
    def test_wrong_plan_and_peer_failure_never_reach_collection(self):
        import copy,rig_runner as runner
        options=self.options();collector=mock.Mock(side_effect=AssertionError('collection reached'))
        with self.dispatch(collector):
            for fault in ('script','python','mode','timeout','argv'):
                out=self.root/fault;plan=plan_case('latency',self.profile,options,out/'raw.json')
                if fault=='script':plan['argv'][1]='/foreign/measure-vm.py'
                elif fault=='python':plan['argv'][0]='/foreign/python'
                elif fault=='mode':plan['mode']='maintenance'
                elif fault=='timeout':plan['timeoutSeconds']+=120
                else:plan['argv'].append('--include-dump')
                result=runner.run_case(plan,self.profile,out,options)
                self.assertFalse(result['complete']);self.assertIn('exact original plan',result['error'])
                self.assertFalse((out/'raw.json').exists())
        with self.dispatch(collector,peer_error=ValueError('closed peer/source proof changed')):
            out=self.root/'peer';plan=plan_case('latency',self.profile,options,out/'raw.json')
            result=runner.run_case(plan,self.profile,out,options)
            self.assertFalse(result['complete']);self.assertIn('peer/source proof changed',result['error'])
        with self.dispatch(collector,loaded_profile=dict(self.profile,role='upgrade')):
            out=self.root/'parser';plan=plan_case('latency',self.profile,options,out/'raw.json')
            result=runner.run_case(plan,self.profile,out,options)
            self.assertFalse(result['complete']);self.assertEqual(result['exitCode'],2)
            self.assertEqual(result['state'],'failed')
            self.assertIn('isolated scale profile',(out/'stderr.log').read_text())
        collector.assert_not_called();self.assertEqual(self.rival(),0)

    @unittest.skipUnless(os.name=='posix' and POSIX_TIMER,'real POSIX target lease')
    def test_cleanup_inside_original_total_and_swallowed_timeout_cannot_pass(self):
        import rig_runner as runner
        from test_rig_tools import measured
        options=self.options();timer=Timer();out=self.root/'timeout'
        plan=plan_case('latency',self.profile,options,out/'raw.json')
        def collect(args,profile,loaded,fd):
            self.assertLessEqual(timer.calls[0][0]+120,plan['timeoutSeconds'])
            self.assertGreater(timer.calls[0][0],plan['timeoutSeconds']-121)
            try:timer.handler(timer.SIGALRM,None)
            except TimeoutError:pass
            self.assertEqual(timer.timer,(120,0))
            pathlib.Path(args.output).write_text(json.dumps(measured()));return 0
        with self.dispatch(collect,timer=timer):result=runner.run_case(plan,self.profile,out,options)
        self.assertFalse(result['complete']);self.assertIn('child wall deadline',result['error'])
        self.assertTrue(json.loads((out/'raw.json').read_text())['complete'])
        self.assertIs(timer.handler,timer.original);self.assertEqual(timer.timer,(0.,0.))
        self.assertEqual(self.rival(),0)
        # Even a normal return plus channel finalization cannot certify success
        # after the SAME absolute executor deadline.
        import time
        timer=Timer();out=self.root/'final-publication'
        plan=plan_case('latency',self.profile,options,out/'raw.json')
        def collect_late(args,profile,loaded,fd):
            pathlib.Path(args.output).write_text(json.dumps(measured()));return 0
        with self.dispatch(collect_late,timer=timer),mock.patch.object(time,'monotonic',
                side_effect=[100.,100.,100.+plan['timeoutSeconds']+.01]):
            result=runner.run_case(plan,self.profile,out,options)
        self.assertFalse(result['complete']);self.assertIn('original total wall budget',result['error'])
        self.assertTrue((out/'raw.json').is_file());self.assertEqual(self.rival(),0)

    @unittest.skipUnless(os.name=='posix' and POSIX_TIMER,'real POSIX target lease')
    def test_unsupported_deadline_failure_and_raw_summary_source_failures_stay_failed(self):
        import rig_runner as runner,sys,threading
        from test_rig_tools import measured,totals
        from latency_summary import summarize
        options=self.options();previous=dict(os.environ);flag=sys.dont_write_bytecode
        # A completed 3001ms pass already present at the first cached boundary
        # is history, not a newly observed overrun. Preserve that distinction
        # with consistent repeated tick1 durations and cumulative counters.
        cached=measured()
        for sample in cached['samples']:
            value=sample['binding']['value'];tick=value['ticks']
            value['passTotals']=totals([3001]+[2]*(tick-1))
            if tick==1:
                value['timings']['totalMs']=value['pass']['totalMs']=3001
        cached_summary=summarize(cached)
        self.assertTrue(cached_summary['passed'],json.dumps(cached_summary,sort_keys=True))
        self.assertEqual(cached_summary['passes']['binding']['outcomes']['overBudget'],0)
        for fault in ('timer','worker','raw','summary','source','collector','delegate'):
            with self.subTest(fault=fault):
                out=self.root/fault;plan=plan_case('latency',self.profile,options,out/'raw.json');calls=[]
                def collect(args,profile,loaded,fd):
                    calls.append(fd);body=measured()
                    if fault=='raw':body['complete']=False
                    if fault=='summary':
                        # Tick2 first completes at poll3. Polls3..5 repeat the
                        # same actual 3001ms duration; later cumulative totals
                        # retain exactly this one new over-budget completion.
                        for sample in body['samples'][3:]:
                            value=sample['binding']['value'];tick=value['ticks']
                            value['passTotals']=totals([2,3001]+[2]*(tick-2))
                            if tick==2:
                                value['timings']['totalMs']=value['pass']['totalMs']=3001
                    pathlib.Path(args.output).write_text(json.dumps(body))
                    if fault=='collector':raise RuntimeError('original collect failure')
                    return 0
                with self.dispatch(collect,timer=Timer(active=fault=='timer'),
                        delegate_error=RuntimeError('original delegated loader failure') if fault=='delegate' else None):
                    with contextlib.ExitStack() as stack:
                        if fault=='worker':stack.enter_context(mock.patch.object(threading,'current_thread',return_value=object()))
                        if fault=='source':stack.enter_context(mock.patch.object(runner,'source_hashes',side_effect=[{}, {'changed':'fixture'}]))
                        result=runner.run_case(plan,self.profile,out,options)
                self.assertFalse(result['complete'])
                if fault in ('timer','worker'):self.assertEqual(calls,[])
                elif fault=='source':self.assertFalse(result['sourceUnchanged'])
                elif fault=='delegate':
                    self.assertIn(str(RIG/'measure-vm.py'),self.delegated_runpy_paths)
                    self.assertEqual(result.get('error'),'RuntimeError: original delegated loader failure',self.diagnostic(result,out))
                elif fault=='summary':
                    self.assertTrue(result['rawComplete'],self.diagnostic(result,out))
                    self.assertIn('summaryPassed',result,self.diagnostic(result,out))
                    self.assertFalse(result['summaryPassed'],self.diagnostic(result,out))
                    summary=json.loads((out/'summary.json').read_text())
                    self.assertEqual(summary['passes']['binding']['outcomes']['overBudget'],1)
                    self.assertEqual(summary['passes']['binding']['observed']['max'],3001)
                self.assertEqual(dict(os.environ),previous);self.assertIs(sys.dont_write_bytecode,flag)
                self.assertEqual(self.rival(),0)


if __name__ == '__main__': unittest.main()
