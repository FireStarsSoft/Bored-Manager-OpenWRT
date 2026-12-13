"""Local real-file/lifecycle fixtures; no VM or native qualification."""
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import notify_named_metrics as named
import rig_runner
import sampled_ubusd_queue as queue
from host_underlay import read_file
from lab_session import LabSession
from rig_runner import save_json, source_hashes
from test_sampled_ubusd_queue import census, records, encode

RIG = Path(__file__).parent
REAL_OWNERSHIP = LabSession.ownership


class NamedBacklogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._source_original_rig = rig_runner.RIG
        cls._source_expected = source_hashes()
        cls._source_bodies = {}
        cls._source_temp = tempfile.TemporaryDirectory(prefix='bm-named-source-')
        cls._source_rig = Path(cls._source_temp.name).absolute()/'rig'
        cls._source_rig.mkdir()
        cls._source_patch = None
        try:
            for name, expected in cls._source_expected.items():
                raw = (cls._source_original_rig/name).read_bytes()
                if hashlib.sha256(raw).hexdigest() != expected:
                    raise AssertionError('named fixture opening source drift: '+name)
                cls._source_bodies[name] = raw
                (cls._source_rig/name).write_bytes(raw)
            cls._source_patch = patch.object(rig_runner, 'RIG', cls._source_rig)
            cls._source_patch.start()
            if source_hashes() != cls._source_expected:
                raise AssertionError('named fixture physical copy hash mismatch')
            if {p.name: p.read_bytes() for p in cls._source_rig.iterdir()} != cls._source_bodies:
                raise AssertionError('named fixture physical copy byte mismatch')
            cls.addClassCleanup(cls._close_source_fixture)
        except BaseException:
            if cls._source_patch is not None:
                cls._source_patch.stop()
            cls._source_temp.cleanup()
            raise

    @classmethod
    def _close_source_fixture(cls):
        try:
            if rig_runner.RIG != cls._source_rig or source_hashes() != cls._source_expected:
                raise AssertionError('named fixture closing source hash drift')
            if {p.name: p.read_bytes() for p in cls._source_rig.iterdir()} != cls._source_bodies:
                raise AssertionError('named fixture closing source byte drift')
        finally:
            try:
                for name, raw in cls._source_bodies.items():
                    (cls._source_rig/name).write_bytes(raw)
            finally:
                cls._source_patch.stop()
                cls._source_temp.cleanup()
        if rig_runner.RIG != cls._source_original_rig or source_hashes() != cls._source_expected:
            raise AssertionError('named fixture original source/global restoration drift')

    def test_copied_source_drift_refuses_real_guard_and_restores_backing(self):
        with self.fixture() as f:
            path = self._source_rig/'notify_named_metrics.py'
            original = path.read_bytes()
            try:
                path.write_bytes(original+b'\n# named fixture source drift negative\n')
                self.assertNotEqual(source_hashes(), self._source_expected)
                with self.assertRaisesRegex(ValueError, 'queue leased profile/tool source drift'):
                    f.window.guard()
            finally:
                path.write_bytes(original)
            self.assertEqual(rig_runner.RIG, self._source_rig)
            self.assertEqual(source_hashes(), self._source_expected)
            self.assertEqual(path.read_bytes(), original)
            f.window.guard()

    @contextlib.contextmanager
    def fixture(self, role='upgrade'):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory).absolute(); out = root/'out'; out.mkdir()
            name, port, basename = ('bm-upgrade-acceptance', 2223, 'bm-upgrade-acceptance') if role == 'upgrade' else ('bm-scale-s500', 2222, 'bm-rig')
            private = root/basename; (private/'.secrets').mkdir(parents=True)
            profile = dict(schema=1, role=role, name=name, host='127.0.0.1', port=port, rigRoot=str(private))
            for key in ('profilePath', 'identity', 'knownHosts'):
                path = root/key if key == 'profilePath' else private/'.secrets'/key
                path.write_bytes(b'local fixture input\n'); profile[key] = str(path)
            probe = root/'probe'; probe.write_bytes(b'local synthetic probe')
            report = dict(target=name, ssh='127.0.0.1:'+str(port), toolHashes=source_hashes(), metrics={})
            vm = LabSession(profile, out, report)
            guest = census(); guest['hostname'] = name
            events = []
            def command(window, label, argv, data=b'', cap=131072, seconds=25):
                window.guard(); events.append(label)
                raw = (json.dumps(guest).encode() if label in ('queue-before', 'queue-pre-capture', 'queue-after', 'queue-closing') else
                       json.dumps(queue.LAYOUT).encode() if label == 'queue-layout' else
                       encode(records()) if label == 'queue-samples' else b'')
                row = dict(label=label, state='finished', exit=0, remoteSystemReturns=[0],
                           remoteDescendantsUnknown=False, cleanup=dict(stopped=True, errors=[]))
                for channel, body in (('stdout', raw), ('stderr', b'bm-decision-command rc=0\n')):
                    path = out/(label+'.'+channel); path.write_bytes(body)
                    row[channel] = {**read_file(path, cap if channel == 'stdout' else 16384)[1], 'truncated': False}
                window.row['commands'].append(row)
                return raw
            stack.enter_context(patch.object(queue, 'probe_input', side_effect=lambda path: read_file(path)))
            stack.enter_context(patch.object(queue, 'host_identity', return_value={'boot': 'local-host-fixture'}))
            stack.enter_context(patch.object(queue, 'qemu_epoch', return_value={'pid': 9, 'epoch': 'local-qemu-fixture'}))
            stack.enter_context(patch.object(queue, 'verify_target_lock', side_effect=lambda p,l: None if l == 42 else named.need(False, 'lease')))
            stack.enter_context(patch.object(LabSession, 'ownership', side_effect=lambda: events.append('ownership')))
            stack.enter_context(patch.object(queue.QueueWindow, 'command', command))
            stack.enter_context(patch.object(queue.QueueWindow, 'empty_directory', return_value={'inode': 1}))
            stack.enter_context(patch.object(queue.QueueWindow, 'metadata', return_value={'owned': 'synthetic helper'}))
            stack.enter_context(patch.object(queue.QueueWindow, 'remove_owned', side_effect=lambda: events.append('remove-owned')))
            window = queue.QueueWindow(vm, 42, str(probe), samples=2, interval_ms=100)
            window.collect(); window.close()
            yield SimpleNamespace(root=root, out=out, profile=profile, probe=probe,
                                  vm=vm, window=window, events=events, stack=stack)

    def test_closed_real_lifecycle_replays_pins_and_publishes_sampled_bytes_only(self):
        with self.fixture() as f:
            publication = named.prepare_backlog(f.window); named.attach_backlog(f.vm.report, publication)
            named.verify_backlog(publication); report = f.vm.report
            self.assertTrue(report['sampledGlobalBacklogMetricQualified']); self.assertEqual(report['globalBacklog'], 40)
            self.assertEqual(report['metrics']['globalBacklog'], 40)
            evidence = report['namedMetricEvidence']['globalBacklog']
            self.assertEqual(evidence['unit'], 'bytes'); self.assertEqual(len(evidence['samples']), 2)
            self.assertEqual(evidence['maxReadNs'], 200000); self.assertEqual(evidence['intervalMs'], 100)
            self.assertEqual(evidence['sampleWindow'], dict(startedNs='10000000000', finishedNs='10100200000'))
            self.assertFalse(evidence['atomicSnapshot']); self.assertFalse(evidence['continuousPeak'])
            self.assertIsNone(evidence['kernelQueues']['value']); self.assertIsNone(report['deliveryDrop'])
            self.assertTrue(all(report[k] is False for k in named.GENERAL))
            self.assertIn('remove-owned', f.events); self.assertTrue(evidence['rawPins'])

    def test_independent_target_labels_do_not_borrow_selected_delivery(self):
        for role in ('scale', 'upgrade'):
            with self.subTest(role=role), self.fixture(role) as f:
                named.attach_backlog(f.vm.report, named.prepare_backlog(f.window))
                evidence = f.vm.report['namedMetricEvidence']['globalBacklog']
                self.assertEqual(evidence['target'], f.profile['name']); self.assertEqual(evidence['ssh'], f.vm.report['ssh'])
                self.assertFalse(f.vm.report['selectedDeliveryMetricQualified']); self.assertIsNone(f.vm.report['deliveryDrop'])

    def test_pure_replay_and_forged_metadata_never_grant_live_origin(self):
        result = named.replay_backlog(encode(records()), samples=2, interval_ms=100, pid=1038, start_ticks=2**63+123)
        self.assertEqual(result['observation']['metric']['maximumObservedBytes'], 40)
        self.assertFalse(result['sampledGlobalBacklogMetricQualified']); self.assertIsNone(result['globalBacklog'])
        for value in ({'complete': True, 'sampledGlobalBacklogMetricQualified': True}, SimpleNamespace(complete=True), True):
            with self.subTest(value=value), self.assertRaises(ValueError): named.prepare_backlog(value)
            with self.assertRaises(ValueError): named.attach_backlog({}, value)

    def test_incomplete_unclosed_or_forged_bool_refuses(self):
        mutations = [lambda w: w.row.__setitem__('complete', 1), lambda w: w.row.__setitem__('measurementComplete', False),
                     lambda w: w.row.__setitem__('sourceInputsUnchanged', False), lambda w: w.row['cleanup'].__setitem__('complete', 1),
                     lambda w: w.row['cleanup'].__setitem__('temporaryState', 'retained'), lambda w: setattr(w, 'created', False),
                     lambda w: w.row['commands'][0].__setitem__('remoteSystemReturns', [False]),
                     lambda w: w.row['commands'][0].__setitem__('exit', False)]
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.fixture() as f, self.assertRaises(ValueError):
                mutate(f.window); named.prepare_backlog(f.window)

    def test_caps_truncation_bad_hash_outside_path_and_marker_refuse(self):
        mutations = [lambda f: f.window.row['commands'][0]['stdout'].__setitem__('bytes', 131073),
                     lambda f: f.window.row['commands'][0]['stdout'].__setitem__('truncated', True),
                     lambda f: f.window.row['commands'][0]['stdout'].__setitem__('sha256', '0'*64),
                     lambda f: f.window.row['commands'][0]['stdout'].__setitem__('path', str(f.root/'foreign')),
                     lambda f: (f.out/'queue-before.stderr').write_bytes(b'bm-decision-command rc=0\nbm-decision-command rc=0\n')]
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.fixture() as f, self.assertRaises(ValueError):
                mutate(f); named.prepare_backlog(f.window)

    def test_schema_footer_and_collected_replay_mismatch_refuse(self):
        for mutation in ('footer', 'sum', 'row'):
            with self.subTest(mutation=mutation), self.fixture() as f, self.assertRaises(ValueError):
                if mutation == 'row': f.window.row['metric']['maximumObservedBytes'] = 41
                else:
                    rows = records(); rows[-1]['complete'] = False if mutation == 'footer' else True
                    if mutation == 'sum': rows[0]['totalTxqBytes'] = 41
                    path = f.out/'queue-samples.stdout'; path.write_bytes(encode(rows))
                    command = next(c for c in f.window.row['commands'] if c['label'] == 'queue-samples')
                    command['stdout'] = {**read_file(path)[1], 'truncated': False}
                named.prepare_backlog(f.window)

    def test_source_runtime_owner_epoch_and_target_drift_refuse(self):
        mutations = [lambda f: f.vm.report.__setitem__('toolHashes', {}), lambda f: f.vm.report.__setitem__('target', 'foreign'),
                     lambda f: f.window.row['guestClosing'].__setitem__('bootId', 'foreign'),
                     lambda f: f.window.row.__setitem__('exactUbusdSha256', '0'*64),
                     lambda f: setattr(f.window, 'lease', 99)]
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.fixture() as f, self.assertRaises(ValueError):
                mutate(f); named.prepare_backlog(f.window)

    def test_final_raw_drift_and_guard_failure_refuse_after_optimistic_attach(self):
        for fault in ('raw', 'guard'):
            with self.subTest(fault=fault), self.fixture() as f:
                publication = named.prepare_backlog(f.window); named.attach_backlog(f.vm.report, publication)
                if fault == 'raw': (f.out/'queue-samples.stdout').write_bytes(b'changed\n')
                else: f.window.lease = 99
                with self.assertRaises(ValueError): named.verify_backlog(publication)
                named.demote(f.vm.report, 'late fault')
                self.assertIsNone(f.vm.report['globalBacklog']); self.assertFalse(f.vm.report['sampledGlobalBacklogMetricQualified'])

    def test_delivery_refusal_preserves_candidate_diagnostic_and_null_metrics(self):
        report = dict(candidateDeliveryComplete=True, metrics=dict(deliveryDrop=0), deliveryDrop=0)
        named.refuse_delivery(report)
        self.assertTrue(report['candidateDeliveryComplete']); self.assertFalse(report['selectedDeliveryMetricQualified'])
        self.assertIsNone(report['deliveryDrop']); self.assertIsNone(report['metrics']['deliveryDrop'])

    def run_cli(self, f, fault=None, real_ownership=False):
        main = runpy.run_path(str(RIG/'measure-notify-vm.py'))['main']; out = f.root/'cli-out'
        @contextlib.contextmanager
        def lease(profile):
            f.events.append('lease'); yield 42; f.events.append('released')
        original_command = queue.QueueWindow.command
        def command(window, *args, **kwargs):
            previous = f.out; f.out = window.vm.out
            # The fixture transport closure's output directory is rebound below.
            try: return original_command(window, *args, **kwargs)
            finally: f.out = previous
        # Reuse real constructor/collect/close/guard but redirect the existing fixture
        # transport's retained raw channels to the actual CLI owner output.
        def bounded(window, label, argv, data=b'', cap=131072, seconds=25):
            window.guard(); f.events.append(label)
            raw = json.dumps(census()).encode() if label in ('queue-before','queue-pre-capture','queue-after','queue-closing') else json.dumps(queue.LAYOUT).encode() if label=='queue-layout' else encode(records()) if label=='queue-samples' else b''
            row = dict(label=label,state='finished',exit=0,remoteSystemReturns=[0],remoteDescendantsUnknown=False,cleanup=dict(stopped=True,errors=[]))
            for channel, body in (('stdout',raw),('stderr',b'bm-decision-command rc=0\n')):
                path=window.vm.out/(label+'.'+channel);path.write_bytes(body)
                row[channel]={**read_file(path,cap if channel=='stdout' else 16384)[1],'truncated':False}
            window.row['commands'].append(row);return raw
        real_save = LabSession.save; injected = []; positive_attempts = []
        f.cli_out = out
        def save(vm):
            positive = vm.report.get('sampledGlobalBacklogMetricQualified') is True
            if positive: positive_attempts.append(len(vm.report['checks']))
            if positive and len(positive_attempts) == 2 and fault and fault.startswith('nested-'):
                injected.append(True)
                expected=(json.dumps(vm.report,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode()
                f.failed_prefix=expected[:-3]
                f.optimistic_before_fault=(vm.out/'result.json').read_bytes()
                source=vm.out/'result.tmp'
                if fault=='nested-foreign': source.write_bytes(b'foreign temporary')
                elif fault=='nested-symlink':
                    foreign=vm.out/'foreign';foreign.write_bytes(f.failed_prefix);source.symlink_to(foreign)
                elif fault=='nested-hardlink':
                    foreign=vm.out/'foreign';foreign.write_bytes(f.failed_prefix);os.link(foreign,source)
                elif fault=='nested-cap':
                    with source.open('wb') as stream: stream.truncate((32 << 20)+1)
                else: source.write_bytes(f.failed_prefix)
                if fault=='nested-collision': (vm.out/'unclosed-temp.prefix').write_bytes(b'older retained failure')
                raise OSError('late nested pre-replace fixture failure')
            if vm.report.get('sampledGlobalBacklogMetricQualified') is True and not injected and fault == 'pre-replace':
                injected.append(True)
                expected=(json.dumps(vm.report,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode()
                f.failed_prefix=expected[:-3]
                (vm.out/'result.tmp').write_bytes(f.failed_prefix)
                raise OSError('pre-replace fsync fixture failure')
            real_save(vm)
            if vm.report.get('sampledGlobalBacklogMetricQualified') is True and not injected:
                injected.append(True)
                if fault == 'raw': (vm.out/'queue-samples.stdout').write_bytes(b'late drift\n')
                if fault == 'guard': vm.profile['port'] = 99
                if fault == 'save': raise OSError('publication fsync fixture failure')
        with contextlib.ExitStack() as stack:
            if real_ownership:
                # Keep ownership/check/save real; only the local fixture PID-file
                # and its single cmdline read replace the OS/VM input layer.
                work=Path(f.profile['rigRoot'])/'work';work.mkdir(parents=True)
                (work/'qemu.pid').write_text('123456789\n')
                original_read=Path.read_bytes
                def read_cmdline(path):
                    if path == Path('/proc/123456789/cmdline'):
                        return b'\0'.join([b'qemu-system-x86_64',str(work/'openwrt.img').encode(),
                            str(work/'console.sock').encode(),b'-m',b'1024',b'-smp',b'2'])
                    if str(path).startswith('/proc/'):
                        raise AssertionError('unexpected host process read: '+str(path))
                    return original_read(path)
                stack.enter_context(patch.object(Path,'read_bytes',read_cmdline))
                stack.enter_context(patch.object(LabSession,'ownership',REAL_OWNERSHIP))
            if fault=='nested-retention-oserror':
                preserve=named.preserve_failed_temporary
                def retention(*args):
                    with patch.object(named.os,'fsync',side_effect=OSError('nested retention fsync fixture failure')):
                        return preserve(*args)
                stack.enter_context(patch.object(named,'preserve_failed_temporary',retention))
            with patch.dict(main.__globals__, load_profile=lambda path: f.profile, target_lock=lease,
                        os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)), \
                    patch.object(queue.QueueWindow,'command',bounded), patch.object(LabSession,'save',save):
                code=main(['--profile',f.profile['profilePath'],'--out',str(out),'--mode','backlog','--queue-probe',str(f.probe),'--queue-samples','2','--maintenance'])
        f.positive_attempts=positive_attempts
        return code,out,json.loads((out/'result.json').read_text())

    def test_actual_cli_real_ownership_nested_saves_close_successfully(self):
        with self.fixture() as f:
            code,out,report=self.run_cli(f,real_ownership=True)
            self.assertEqual(code,0);self.assertTrue(report['sampledGlobalBacklogMetricQualified'])
            self.assertGreaterEqual(len(f.positive_attempts),5)
            self.assertTrue(all(row['passed'] for row in report['checks']))
            self.assertEqual({row['name'] for row in report['checks']},
                             {'owned QEMU process','reference VM CPUs and RAM'})
            self.assertFalse((out/'unclosed-result.json').exists())

    def test_actual_cli_real_nested_pre_replace_uses_latest_attempt_and_demotes(self):
        with self.fixture() as f:
            code,out,report=self.run_cli(f,'nested-pre-replace',real_ownership=True)
            self.assertEqual(code,1);self.assertFalse(report['complete'])
            self.assertFalse(report['sampledGlobalBacklogMetricQualified']);self.assertIsNone(report['globalBacklog'])
            self.assertEqual((out/'unclosed-temp.prefix').read_bytes(),f.failed_prefix)
            self.assertEqual((out/'unclosed-result.json').read_bytes(),f.optimistic_before_fault)
            self.assertGreater(f.positive_attempts[1],f.positive_attempts[0])
            self.assertFalse(f.optimistic_before_fault.startswith(f.failed_prefix))
            self.assertIn('late nested pre-replace fixture failure',report['publicationError'])
            self.assertFalse((out/'result.tmp').exists());self.assertIsNone(report['deliveryDrop'])

    def test_actual_cli_nested_foreign_link_collision_and_cap_refusals_quarantine_first(self):
        for fault in ('nested-foreign','nested-symlink','nested-hardlink','nested-collision','nested-cap'):
            with self.subTest(fault=fault),self.fixture() as f:
                with self.assertRaises((ValueError,OSError)):
                    self.run_cli(f,fault,real_ownership=True)
                out=f.cli_out
                self.assertFalse((out/'result.json').exists())
                self.assertEqual((out/'unclosed-result.json').read_bytes(),f.optimistic_before_fault)
                self.assertTrue(os.path.lexists(out/'result.tmp'))
                if fault=='nested-foreign':self.assertEqual((out/'result.tmp').read_bytes(),b'foreign temporary')
                if fault=='nested-collision':self.assertEqual((out/'unclosed-temp.prefix').read_bytes(),b'older retained failure')
                if fault in ('nested-symlink','nested-hardlink'):self.assertEqual((out/'foreign').read_bytes(),f.failed_prefix)
                if fault=='nested-cap':self.assertEqual((out/'result.tmp').stat().st_size,(32 << 20)+1)

    def test_actual_cli_nested_retention_oserror_keeps_quarantined_final_and_both_prefixes(self):
        with self.fixture() as f:
            with self.assertRaisesRegex(OSError,'nested retention fsync fixture failure'):
                self.run_cli(f,'nested-retention-oserror',real_ownership=True)
            out=f.cli_out
            self.assertFalse((out/'result.json').exists())
            self.assertEqual((out/'unclosed-result.json').read_bytes(),f.optimistic_before_fault)
            self.assertEqual((out/'result.tmp').read_bytes(),f.failed_prefix)
            self.assertEqual((out/'unclosed-temp.prefix').read_bytes(),f.failed_prefix)

    def test_publication_boundary_keeps_failed_attempt_and_restores_instance_method(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory).absolute();report={'value':40};calls=[]
            def fail():
                calls.append(True);(out/'result.tmp').write_bytes(b'{\n');raise OSError('owned save failure')
            vm=SimpleNamespace(out=out,report=report,save=fail)
            with named.publication_saves(vm) as saves:
                with self.assertRaisesRegex(OSError,'owned save failure'):vm.save()
                expected=saves.expected
                with self.assertRaisesRegex(ValueError,'prior publication save incomplete'):vm.save()
                self.assertIs(saves.expected,expected);self.assertEqual(len(calls),1)
            self.assertIs(vm.save,fail)

    def test_publication_boundary_refuses_preexisting_final_and_quarantine_collision(self):
        for path in ('result.json','unclosed-result.json'):
            with self.subTest(path=path),tempfile.TemporaryDirectory() as directory:
                out=Path(directory).absolute();(out/path).write_bytes(b'foreign')
                vm=SimpleNamespace(out=out,report={},save=lambda:self.fail('unexpected save'))
                with self.assertRaises(ValueError):
                    with named.publication_saves(vm):pass
                self.assertEqual((out/path).read_bytes(),b'foreign')

    def test_actual_cli_lifecycle_publishes_only_closed_sampled_backlog(self):
        with self.fixture() as f:
            code,out,report=self.run_cli(f)
            self.assertEqual(code,0);self.assertEqual(report['globalBacklog'],40)
            self.assertTrue(report['sampledGlobalBacklogMetricQualified']);self.assertIsNone(report['deliveryDrop'])
            self.assertEqual(f.events[-1],'released');self.assertFalse((out/'unclosed-result.json').exists())

    def test_actual_cli_late_raw_guard_and_save_failures_demote_keep_optimistic_raw(self):
        for fault in ('raw','guard','save'):
            with self.subTest(fault=fault),self.fixture() as f:
                code,out,report=self.run_cli(f,fault)
                self.assertEqual(code,1);self.assertFalse(report['complete'])
                self.assertFalse(report['sampledGlobalBacklogMetricQualified']);self.assertIsNone(report['globalBacklog'])
                self.assertIsNone(report['deliveryDrop']);self.assertEqual(f.events[-1],'released')
                optimistic=json.loads((out/'unclosed-result.json').read_text())
                self.assertEqual(optimistic['globalBacklog'],40);self.assertTrue(optimistic['sampledGlobalBacklogMetricQualified'])
                self.assertTrue((out/'queue-samples.stdout').exists())

    def test_actual_cli_pre_replace_partial_prefix_survives_demoted_save(self):
        with self.fixture() as f:
            code,out,report=self.run_cli(f,'pre-replace')
            self.assertEqual(code,1);self.assertFalse(report['sampledGlobalBacklogMetricQualified'])
            self.assertIsNone(report['globalBacklog']);self.assertIsNone(report['deliveryDrop'])
            self.assertIn('pre-replace fsync fixture failure',report['publicationError'])
            retained=report['publicationTemporaryPrefix'];body=(out/'unclosed-temp.prefix').read_bytes()
            self.assertTrue(retained['partialPrefix']);self.assertEqual(retained['bytes'],len(body))
            self.assertIn(b'"sampledGlobalBacklogMetricQualified": true',body)
            self.assertEqual(body,f.failed_prefix);self.assertFalse((out/'result.tmp').exists())
            previous=json.loads((out/'unclosed-result.json').read_text())
            self.assertFalse(previous['sampledGlobalBacklogMetricQualified'])
            self.assertEqual(f.events[-1],'released')

    def test_failed_temporary_refuses_foreign_prefix_unknown_attempt_or_collision(self):
        for fault in ('foreign','unknown-attempt','collision'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                out=Path(directory).absolute();expected=named.publication_save_attempt({'value':40},out)
                raw=b'foreign' if fault=='foreign' else expected[:-2]
                (out/'result.tmp').write_bytes(raw)
                if fault=='collision':(out/'unclosed-temp.prefix').write_bytes(b'older retained failure')
                with self.assertRaises(ValueError):
                    named.preserve_failed_temporary(out,None if fault=='unknown-attempt' else expected)
                self.assertEqual((out/'result.tmp').read_bytes(),raw)
                if fault=='collision':self.assertEqual((out/'unclosed-temp.prefix').read_bytes(),b'older retained failure')

    def test_failed_temporary_refuses_symlink_and_hardlink_without_touching_target(self):
        for kind in ('symlink','hardlink'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                out=Path(directory).absolute();expected=named.publication_save_attempt({'value':40},out)
                foreign=out/'foreign';foreign.write_bytes(expected)
                try:
                    if kind=='symlink':(out/'result.tmp').symlink_to(foreign)
                    else:os.link(foreign,out/'result.tmp')
                except OSError:
                    if os.name=='nt':continue
                    raise
                with self.assertRaises(ValueError):named.preserve_failed_temporary(out,expected)
                self.assertEqual(foreign.read_bytes(),expected);self.assertFalse((out/'unclosed-temp.prefix').exists())

    def test_retention_oserror_is_not_silenced_and_original_prefix_remains(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory).absolute();expected=named.publication_save_attempt({'value':40},out)
            raw=expected[:-2];(out/'result.tmp').write_bytes(raw)
            with patch.object(named.os,'fsync',side_effect=OSError('retention fsync fixture failure')):
                with self.assertRaisesRegex(OSError,'retention fsync fixture failure'):
                    named.preserve_failed_temporary(out,expected)
            self.assertEqual((out/'result.tmp').read_bytes(),raw)
            self.assertEqual((out/'unclosed-temp.prefix').read_bytes(),raw)


if __name__ == '__main__': unittest.main()
