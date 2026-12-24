"""Offline composition tests; all locks, children and evidence are test-owned."""
import copy
import importlib.util
import json
import os
import pathlib
import tempfile
import time
import sys
import subprocess
import unittest
from unittest import mock

import decision_session as ds
from rig_runner import target_lock, verify_target_lock

spec = importlib.util.spec_from_file_location('decision_window', pathlib.Path(__file__).with_name('decision-window.py'))
window = importlib.util.module_from_spec(spec);spec.loader.exec_module(window)


class ReferenceTests(unittest.TestCase):
    def fixture(self):
        old = {name: dict(sha256=('a' if i == 0 else 'b' if i == 1 else 'c')*64)
               for i,name in enumerate(sorted(ds.MODIFIED))}
        new = {name: dict(sha256='d'*64) for name in old};new[ds.ADDED] = dict(sha256='e'*64)
        module = ''.join(sorted(row['sha256']+'  /'+name+'\n' for name,row in old.items()))
        reference = dict(snapshot=dict(module=module,config='config',boot='boot'),inventory=dict(assignments=[dict(wan='r5101')]))
        return reference, dict(original=dict(payload=old),diagnosticBuild=dict(payload=new),
                               modified=sorted(ds.MODIFIED),added=ds.ADDED)

    def test_retargets_only_exact_payload_delta_without_changing_reference(self):
        before,checked = self.fixture();preserved = copy.deepcopy(before)
        after = window.diagnostic_reference(before,checked)
        self.assertEqual(before,preserved);self.assertEqual(after['inventory'],before['inventory'])
        self.assertEqual(after['snapshot']['config'],'config')
        for name,row in checked['diagnosticBuild']['payload'].items():
            self.assertIn(row['sha256']+'  /'+name+'\n',after['snapshot']['module'])

    def test_wrong_original_or_preexisting_helper_is_not_retargeted(self):
        for mode in ('wrong','missing','helper','duplicate'):
            with self.subTest(mode=mode):
                before,checked = self.fixture();lines = before['snapshot']['module'].splitlines(True)
                if mode == 'wrong':lines[0] = 'f'*64+lines[0][64:]
                if mode == 'missing':lines.pop()
                if mode == 'helper':lines.append('e'*64+'  /'+ds.ADDED+'\n')
                if mode == 'duplicate':lines.append(lines[0])
                before['snapshot']['module'] = ''.join(lines)
                with self.assertRaises(ValueError):window.diagnostic_reference(before,checked)


class OrderingTests(unittest.TestCase):
    def run_case(self,failure=None,*,budget=1380,host_restored=True):
        import fcntl
        with tempfile.TemporaryDirectory() as d:
            profile=dict(rigRoot=d,name='bm-scale-s500',host='127.0.0.1',port=2222)
            actions=[]
            with target_lock(profile) as lease:
                class Session:
                    report=dict(diagnostic=True,acceptance=False,coldAccepted=False)
                    def act(self,name):
                        verify_target_lock(profile,lease)
                        with (pathlib.Path(d)/'work/bm-test.lock').open('r+') as rival:
                            with unittest.TestCase().assertRaises(BlockingIOError):
                                fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        actions.append(name)
                        if name == failure or (isinstance(failure,tuple) and name in failure):
                            raise ValueError('first '+name+' failure')
                    def preflight(self):self.act('preflight')
                    def stage(self):self.act('stage')
                    def arm(self):self.act('arm')
                    def install(self):self.act('install')
                    def baseline(self):self.act('baseline')
                    def prepare_inner(self):self.act('prepare-inner')
                    def remaining(self):return budget
                    def inner(self):self.act('inner');self.report['innerComplete']=True
                    def collect(self):self.act('collect');self.report['traceComplete']=True
                    def restore(self):self.act('restore');self.report['moduleRestored']=True
                    def host_restored(self):return host_restored
                    def verify_original(self):self.act('verify-original');self.report['originalWorkloadRestored']=True
                    def disarm(self):self.act('disarm');self.report['watchdogExited']=True
                    def close(self):self.act('close');self.report['childrenStopped']=True
                    def save(self):self.act('save')
                session = Session();code = window.run_window(session)
                verify_target_lock(profile,lease);os.fstat(lease)
                report = copy.deepcopy(session.report)
            with (pathlib.Path(d)/'work/bm-test.lock').open('r+') as rival:
                fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(rival,fcntl.LOCK_UN)
            return code,report,actions

    def test_outer_real_lock_retained_and_trace_precedes_restore(self):
        code,report,actions = self.run_case()
        self.assertEqual(code,0)
        self.assertEqual(actions,['preflight','stage','arm','install','baseline','prepare-inner','inner',
                                  'collect','restore','verify-original','disarm','close','save'])
        self.assertTrue(report['complete']);self.assertFalse(report['acceptance']);self.assertFalse(report['coldAccepted'])

    def test_every_failure_restores_after_trace_and_retains_first_error(self):
        for step in ('arm','install','baseline','prepare-inner','inner','collect'):
            with self.subTest(step=step):
                code,report,actions = self.run_case(step)
                self.assertEqual(code,1);self.assertIn('first '+step+' failure',report['error'])
                self.assertTrue(report['moduleRestored'])
                self.assertLess(actions.index('collect'),actions.index('restore'))
                self.assertLess(actions.index('restore'),actions.index('disarm'))
                if step == 'arm':self.assertNotIn('install',actions)

    def test_budget_refusal_and_unknown_host_restoration_do_not_claim_success(self):
        code,report,actions = self.run_case(budget=1379)
        self.assertEqual(code,1);self.assertNotIn('inner',actions);self.assertTrue(report['moduleRestored'])
        code,report,actions = self.run_case(host_restored=False)
        self.assertEqual(code,1);self.assertNotIn('verify-original',actions)
        self.assertTrue(report['workloadRecoveryPending']);self.assertFalse(report['complete'])

    def test_module_restoration_and_workload_verdict_are_separate(self):
        code,report,actions = self.run_case('verify-original')
        self.assertEqual(code,1);self.assertTrue(report['moduleRestored'])
        self.assertNotIn('originalWorkloadRestored',report);self.assertIn('verify-original',report['recoveryError'])
        self.assertIn('disarm',actions)

    def test_primary_install_error_survives_failed_rollback_and_watchdog_stays_armed(self):
        code,report,actions=self.run_case(('install','restore'))
        self.assertEqual(code,1);self.assertIn('install failure',report['error'])
        self.assertIn('restore failure',report['recoveryError']);self.assertNotIn('disarm',actions)
        self.assertNotIn('moduleRestored',report)


class RuntimeTests(unittest.TestCase):
    def test_read_only_guard_never_adopts_replacement_and_labels_each_map_read(self):
        with tempfile.TemporaryDirectory() as directory:
            profile=dict(rigRoot=directory,name='bm-scale-s500',host='127.0.0.1',port=2222)
            expected=dict(hostIdentity={'bootId':'host'},vmIdentity={'pid':1},guestBootId='guest',peerIdentity={'pid':2})
            build=dict(binaries=dict(original=dict(sha256='a'*64)))
            capture=mock.Mock();capture.identity.return_value={'pid':2}
            with target_lock(profile) as lease, mock.patch.object(window.hp,'peer_capture',return_value=capture), \
                    mock.patch.object(window.hp,'host_identity',return_value=expected['hostIdentity']), \
                    mock.patch.object(window.vm_boot,'capture',return_value=expected['vmIdentity']), \
                    mock.patch.object(window,'source_hashes',return_value={'p':'a'}), \
                    mock.patch.object(window.hp,'check_build_tree'), \
                    mock.patch.object(window.hp,'loaded_module',return_value=dict(file=dict(sha256='a'*64))) as maps:
                report={};guard=window.ReadOnlyPeerGuard(profile,expected,build,report,mock.Mock(),{'p':'a'},lease)
                guard.guard();guard.guard()
                self.assertEqual([row.args[-1] for row in maps.call_args_list],['readonly-maps-1','readonly-maps-2'])
                capture.identity.return_value={'pid':3}
                with self.assertRaisesRegex(ValueError,'no adoption'):guard.guard()
                self.assertEqual(report['activePeer'],{'pid':2})

    def test_actual_bounded_transport_retains_timeout_under_real_lease(self):
        with tempfile.TemporaryDirectory() as directory:
            profile=dict(rigRoot=directory,name='bm-scale-s500',host='127.0.0.1',port=2222)
            out=pathlib.Path(directory)/'out';out.mkdir()
            session=window.Session.__new__(window.Session)
            session.out=out;session.profile=profile;session.prepared=None;session.deadline=time.monotonic()+1800
            manifest=out/'manifest.json';manifest.write_text('{}')
            session.plan=dict(toolHashes=window.source_hashes(),inputManifest=window.hp.read_file(manifest)[1]);session.report=dict(commands=[])
            session.vm=mock.Mock(ssh=[sys.executable,'-c','import sys,time;print("partial",flush=True);time.sleep(10)'])
            with target_lock(profile) as lease:
                session.lease=lease
                with self.assertRaises(TimeoutError):session.command('timeout','unused',seconds=.05,cap=16384)
                verify_target_lock(profile,lease)
            row=session.report['commands'][0]
            self.assertEqual(row['label'],'timeout');self.assertTrue(row['cleanup']['stopped'])
            self.assertIn('TimeoutError',row['error'])
            self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(),b'partial\n')

    def test_snapshot_required_pins_are_not_zero_or_ambiguous(self):
        text='a'*64+'  /a\n'+'b'*64+'  /b\n'
        self.assertEqual(window.snapshot_hashes(text,{'/a'}),{'/a':'a'*64})
        for value,required in [(text,{'/missing'}),(text+text,{'/a'}),('unread',{'/a'})]:
            with self.assertRaises(ValueError):window.snapshot_hashes(value,required)

    def test_inactive_wrong_generation_or_failed_trace_refused_before_peer_trial(self):
        boot='12345678-1234-1234-1234-123456789abc'
        source=dict(baseManifestSha256='a'*64,patchSha256='b'*64,templateSha256='c'*64)
        generation=dict(bootId=boot,pid=123,startTicks='456',sourceClass='diagnostic-variant',
            directory=ds.trace_commands(boot,123,'456')['directory'])
        status=dict(schema=1,diagnostic=True,acceptance=False,generation=generation,
            pins=dict(base='a'*64,patch='b'*64,template='c'*64),state='active',complete=False,
            clock='CLOCK_MONOTONIC',limits=ds.TRACE_LIMITS,endedMono=None,endedWall=None,
            attempted=1,stored=1,bytes=300,lastError=None,dropped=0,snapshotIncomplete=0,
            oversize=0,writeErrors=0,metadataErrors=0,cleanupErrors=0)
        state=dict(daemons=[dict(name='wanbindd',path='/proc/123',
            cmdline='/usr/bin/ucode -R -S /usr/share/bm/wanbindd.uc ',
            stat='123 (ucode) S '+'0 '*18+'456 0')])
        session=window.Session.__new__(window.Session)
        session.prepared=dict(guestBootId=boot);session.plan=dict(values=dict(variantProof=source))
        session.report={};session.save=mock.Mock();session.command=mock.Mock(return_value=json.dumps(status).encode())
        session.trace_ready(state)
        self.assertEqual(session.report['traceReady']['generation'],generation)
        self.assertIn('/proc/123/stat',session.command.call_args.args[1])
        for change in (dict(state='sealed'),dict(stored=0),dict(bytes=None),dict(snapshotIncomplete=1),
                dict(attempted=True),dict(generation={**generation,'startTicks':'789'}),dict(pins={})): 
            with self.subTest(change=change):
                session.report={};session.command.return_value=json.dumps({**status,**change}).encode()
                with self.assertRaises(ValueError):session.trace_ready(state)
                self.assertNotIn('traceReady',session.report)

    def test_live_trace_guard_refuses_changed_argv_with_same_pid_and_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            (root/'stat').write_text('123 (ucode) S '+'0 '*18+'456 0')
            original=b'/usr/bin/ucode\0-R\0-S\0/usr/share/bm/wanbindd.uc\0'
            command=window.trace_process_guard(123,'456').replace('/proc/123',str(root))+'printf guard-passed'
            for argv in (original,original+b'\0',original.replace(b'wanbindd',b'agentddd'),b'/bin/sh\0'):
                with self.subTest(argv=argv):
                    (root/'cmdline').write_bytes(argv)
                    result=subprocess.run(['/bin/sh','-c',command],capture_output=True,timeout=5)
                    self.assertEqual(result.returncode==0,argv==original,result.stderr.decode())
                    self.assertEqual(result.stdout,b'guard-passed' if argv==original else b'')
            (root/'cmdline').write_bytes(original)
            (root/'stat').write_text('123 (ucode) S '+'0 '*18+'789 0')
            self.assertNotEqual(subprocess.run(['/bin/sh','-c',command],capture_output=True,timeout=5).returncode,0)

    def test_failed_inner_restore_requires_known_closed_cleanup(self):
        session=window.Session.__new__(window.Session)
        session.prepared=dict(peerIdentity={'pid':1});session.report=dict(children=[])
        session.inner_report=None
        self.assertTrue(session.host_restored());self.assertEqual(session.after_expected,session.prepared)
        session.report['children']=[dict(phase='trial',state='intent')]
        self.assertFalse(session.host_restored())
        closed=dict(originalFileRestored=True,originalServerReady=True,recoveryPending=False,activePeer={'pid':2},
            watchdogCleanup=dict(stopped=True),childCleanupBeforeUnlock=dict(stopped=True),
            workloadChildCleanupBeforeUnlock=dict(stopped=True))
        session.inner_report=closed
        self.assertTrue(session.host_restored());self.assertEqual(session.after_expected['peerIdentity'],{'pid':2})
        self.assertEqual(session.prepared['peerIdentity'],{'pid':1})
        for key in ('watchdogCleanup','childCleanupBeforeUnlock','workloadChildCleanupBeforeUnlock'):
            session.inner_report=copy.deepcopy(closed);session.inner_report[key]['stopped']=False
            self.assertFalse(session.host_restored())

    def trace_case(self,*,active=False,missing=False,changed=False,old=False):
        boot='12345678-1234-1234-1234-123456789abc';pid,start=123,'45'
        commands=ds.trace_commands(boot,pid,start);source=dict(base='a'*64,patch='b'*64,template='c'*64)
        records=json.dumps(dict(schema=1,generation=f'{boot}:{pid}:{start}',sequence=1,mono=[1,0],wall=2)).encode()+b'\n'
        status=dict(schema=1,diagnostic=True,acceptance=False,generation=dict(bootId=boot,pid=pid,startTicks=start,
            directory=commands['directory'],sourceClass='diagnostic-variant'),pins=source,
            attempted=1,stored=1,bytes=len(records),dropped=0,snapshotIncomplete=0,oversize=0,writeErrors=0,
            metadataErrors=0,cleanupErrors=0,state='sealed',complete=True,beganMono=[0,0],beganWall=1,
            endedMono=[2,0],endedWall=3,lastError=None,clock='CLOCK_MONOTONIC',
            policyClock='caller ctx.now (wall seconds)',limits=copy.deepcopy(ds.TRACE_LIMITS))
        session=window.Session.__new__(window.Session);session.prepared=dict(guestBootId=boot)
        session.generated={};session.prior_traces={commands['directory']} if old else set()
        session.plan=dict(values=dict(variantProof=dict(baseManifestSha256=source['base'],patchSha256=source['patch'],templateSha256=source['template'])))
        session.report={};session.save=mock.Mock();session.remaining=lambda:500
        def command(label,command,**kwargs):
            if label=='trace-discover':return b'' if missing else (commands['directory']+'\n').encode()
            if label.endswith('initial'):
                value=copy.deepcopy(status)
                if active:value.update(state='active',complete=False)
                return json.dumps(value).encode()
            if label.endswith('stop'):return b''
            if 'identity' in label:return b'identity-changed' if changed and label.endswith('after') else b'identity'
            if 'status' in label:return json.dumps(status).encode()
            if label.endswith('records'):return records
            raise AssertionError(label)
        session.command=mock.Mock(side_effect=command)
        with mock.patch.object(window.time,'sleep') as sleep:
            error=None
            try:session.collect()
            except ValueError as value:error=value
        return session,error,sleep

    def test_trace_stop_then_stable_terminal_read_before_restore(self):
        session,error,sleep=self.trace_case(active=True)
        self.assertIsNone(error);self.assertTrue(session.report['traceComplete']);sleep.assert_called_once_with(1.2)
        labels=[row.args[0] for row in session.command.call_args_list]
        self.assertLess(labels.index('trace-0-stop'),labels.index('trace-0-status-before'))
        self.assertLess(labels.index('trace-0-records'),labels.index('trace-0-status-after'))
        self.assertFalse(session.report['traceCollections'][0][0]['summary']['acceptance'])

    def test_missing_prior_only_or_changed_trace_is_incomplete_and_retained(self):
        for kwargs in (dict(missing=True),dict(old=True),dict(changed=True)):
            session,error,_=self.trace_case(**kwargs)
            self.assertIsNotNone(error);self.assertFalse(session.report['traceComplete'])
            self.assertIn('traceCollections',session.report)
            if kwargs.get('changed'):self.assertIn('changed during collection',session.report['traceCollections'][0][0]['error'])

    def test_trace_budget_exhaustion_preserves_restore_reserve_and_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            profile=dict(rigRoot=directory,name='bm-scale-s500',host='127.0.0.1',port=2222)
            out=pathlib.Path(directory)/'out';out.mkdir();actions=[]
            real=window.Session.__new__(window.Session)
            manifest=out/'manifest.json';manifest.write_text('{}')
            real.profile=profile;real.out=out;real.prepared=None
            real.plan=dict(toolHashes=window.source_hashes(),inputManifest=window.hp.read_file(manifest)[1])
            real.report=dict(commands=[]);real.vm=mock.Mock();real.remaining=lambda:480
            with target_lock(profile) as lease, mock.patch.object(ds,'bounded_command') as execute:
                real.lease=lease
                class Sequence:
                    report=dict(diagnostic=True,acceptance=False,coldAccepted=False)
                    def preflight(self):pass
                    def stage(self):pass
                    def arm(self):pass
                    def install(self):pass
                    def baseline(self):pass
                    def prepare_inner(self):pass
                    def remaining(self):return 1380
                    def inner(self):self.report['innerComplete']=True
                    def collect(self):
                        actions.append('collect');real.command('trace-discover','unused')
                    def restore(self):
                        verify_target_lock(profile,lease);actions.append('restore')
                        unittest.TestCase().assertEqual(real.remaining(),480)
                        self.report['moduleRestored']=True
                    def host_restored(self):return False
                    def disarm(self):self.report['watchdogExited']=True
                    def close(self):self.report['childrenStopped']=True
                    def save(self):pass
                sequence=Sequence();self.assertEqual(window.run_window(sequence),1)
                verify_target_lock(profile,lease);execute.assert_not_called()
            self.assertEqual(actions,['collect','collect','restore'])
            self.assertIn('reserved deadline',sequence.report['error'])
            self.assertTrue(sequence.report['moduleRestored'])

    def test_cleanup_failure_does_not_skip_final_provenance_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);p=root/'input.json';p.write_text('{}')
            _,pin=window.hp.read_file(p)
            session=window.Session.__new__(window.Session);session.out=root;session.started=time.monotonic()
            session.inputs={'before':pin};session.plan=dict(inputManifest=pin,toolHashes=window.source_hashes())
            session.checked=dict(original=dict(packages={}),diagnosticBuild=dict(packages={}))
            session.report=dict(commands=[],children=[])
            functional=mock.Mock();functional.io.cleanup.side_effect=ValueError('owned cleanup failure')
            host=mock.Mock();host.close.return_value=dict(stopped=True);host.records=[]
            functional.io.records=[];session.deadline=time.monotonic()+1800
            session.workloads=[(functional,host,{},mock.Mock())]
            with self.assertRaisesRegex(ValueError,'cleanup failure'):session.close()
            host.close.assert_called_once()
            self.assertEqual(session.report['state'],'closed')
            self.assertTrue(session.report['inputsUnchanged']);self.assertTrue(session.report['inputManifestUnchanged'])
            self.assertTrue(session.report['sourceUnchanged']);self.assertFalse(session.report['childrenStopped'])

    def test_plan_refuses_bad_manifest_before_any_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            p=pathlib.Path(directory)/'input.json'
            for body in (b'{}',b'{"schema":1,"schema":1}',b'[]'):
                p.write_bytes(body)
                with mock.patch.object(ds,'inspect_build') as inspect, mock.patch.object(window,'target_lock') as lock:
                    with self.assertRaises(ValueError):window.load_plan(p,ds.sha(body))
                    inspect.assert_not_called();lock.assert_not_called()
            p.write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError,'pin mismatch'):window.load_plan(p,'a'*64)

    def test_cli_owned_and_borrowed_lease_cover_whole_runtime(self):
        import fcntl
        with tempfile.TemporaryDirectory() as directory:
            profile=dict(rigRoot=directory,name='bm-scale-s500',host='127.0.0.1',port=2222)
            plan=dict(profile=profile)
            def runtime(session):
                lease=session.args[2];verify_target_lock(profile,lease)
                with (pathlib.Path(directory)/'work/bm-test.lock').open('r+') as rival:
                    with self.assertRaises(BlockingIOError):fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
                return 0
            class LocalSession:
                def __init__(self,*args):self.args=args
            with mock.patch.object(window,'load_plan',return_value=plan),mock.patch.object(window,'Session',LocalSession), \
                    mock.patch.object(window,'run_window',side_effect=runtime):
                args=['--phase','run','--maintenance','--input','unused','--input-sha256','a'*64]
                self.assertEqual(window.main(args+['--out',str(pathlib.Path(directory)/'owned')]),0)
                with target_lock(profile) as lease:
                    self.assertEqual(window.main(args+['--out',str(pathlib.Path(directory)/'borrowed')],lock_descriptor=lease),0)
                    verify_target_lock(profile,lease);os.fstat(lease)
                invalid=pathlib.Path(directory)/'invalid'
                with self.assertRaises((ValueError,OSError,RuntimeError)):
                    window.main(args+['--out',str(invalid)],lock_descriptor=-1)
                self.assertFalse(invalid.exists())

    def test_cli_lock_exit_failure_cannot_leave_successful_report(self):
        import contextlib
        for failure in (RuntimeError('unlock failed'), KeyboardInterrupt('interrupted unlock')):
            for original_error in (None, 'original workload failure'):
                with self.subTest(failure=type(failure).__name__, original=original_error), tempfile.TemporaryDirectory() as directory:
                    out=pathlib.Path(directory)/'output'
                    profile=dict(rigRoot=directory,name='bm-scale-s500',host='127.0.0.1',port=2222)
                    @contextlib.contextmanager
                    def broken_lock(_):
                        with target_lock(profile) as lease:
                            yield lease
                        raise failure
                    class LocalSession:
                        def __init__(self,plan,path,lease):
                            self.path=path
                            self.report=dict(complete=True,state='closed',acceptance=False)
                            if original_error:self.report['error']=original_error
                        def save(self):
                            window.hp.save_report(self.path/'result.json',self.report)
                    def runtime(session):
                        session.save()
                        return 0
                    with mock.patch.object(window,'load_plan',return_value=dict(profile=profile)), \
                            mock.patch.object(window,'target_lock',side_effect=broken_lock), \
                            mock.patch.object(window,'Session',LocalSession), \
                            mock.patch.object(window,'run_window',side_effect=runtime):
                        code=window.main(['--phase','run','--maintenance','--input','unused',
                            '--input-sha256','a'*64,'--out',str(out)])
                    result=json.loads((out/'result.json').read_text())
                    self.assertEqual(code,1)
                    self.assertFalse(result['complete'])
                    self.assertIn(type(failure).__name__,result['lockCleanupError'])
                    if original_error:self.assertEqual(result['error'],original_error)


if __name__ == '__main__':unittest.main()
