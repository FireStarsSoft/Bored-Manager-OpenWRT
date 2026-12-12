import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from unittest import mock
import lab_session
import pathlib
import runpy
import unittest

from latency_summary import summarize
from load_topology import topology
from test_rig_tools import measured

CHECK=runpy.run_path(str(pathlib.Path(__file__).with_name('measure-vm.py')))['problems']


def window():
    result=measured();plan=topology('mixed')
    result.update(topology=plan,assignmentScope='',requestedLoad=dict(sessions=480,assignments=800,wan=500,lan=1000))
    for sample in result['samples']:
        sample['sessions']['value'].update(total=480,sessions=[dict(status='up') for _ in range(480)])
        sample['assignments']['value'].update(total=800,assignments=[{} for _ in range(500)])
        sample['wanInfo']['value'].update(complete=True,instances=[dict(id='rig_multi1',bound=600,waiting=0),dict(id='rig_multi2',bound=200,waiting=0)])
    return result


class TopologyMeasurementTests(unittest.TestCase):
    def test_diagnostic_polling_is_explicit_and_does_not_erase_overruns(self):
        value=window();value['diagnosticOnly']=True
        result=summarize(value)
        self.assertTrue(result['passed'])
        self.assertTrue(result['diagnosticOnly'])
        self.assertIn('not performance acceptance',result['kind'])
        value['problems']=['retained overrun']
        self.assertFalse(summarize(value)['passed'])

    def test_counts_cover_both_instances_and_keep_static_clients_separate(self):
        value=window()
        self.assertEqual(CHECK(value,480,800,'ucode',20,dict(rig_multi1=600,rig_multi2=200)),[])
        self.assertTrue(summarize(value)['passed'])
        value['requestedLoad']['lan']=800
        self.assertFalse(summarize(value)['passed'])

    def test_same_total_cannot_hide_an_unread_missing_or_misallocated_instance(self):
        mutations=[lambda v:v['samples'][1]['wanInfo']['value'].update(read=False),
            lambda v:v['samples'][1]['wanInfo']['value'].update(complete=False),
            lambda v:v['samples'][1]['wanInfo']['value']['instances'].pop(),
            lambda v:v['samples'][1]['wanInfo']['value']['instances'][0].update(bound=599),
            lambda v:v['samples'][1]['wanInfo']['value']['instances'][1].update(waiting=1),
            lambda v:v.update(assignmentScope='rig_clients'),
            lambda v:v['topology']['expected'].update(static=0),
            lambda v:v['samples'][1]['binding']['value'].update(rssKb=40001)]
        for i,change in enumerate(mutations):
            value=window();change(value)
            with self.subTest(case=i):self.assertFalse(summarize(value)['passed'])

    def test_legacy_single_instance_still_uses_its_original_gate(self):
        self.assertTrue(summarize(measured())['passed'])
        value=measured();value['samples'][3]['wanInfo']['value']['instances'][0]['bound']=1
        self.assertFalse(summarize(value)['passed'])


class MeasurementPhaseBudgetTests(unittest.TestCase):
    def api(self):return runpy.run_path(str(pathlib.Path(__file__).with_name('measure-topology-vm.py')))

    def test_request_policy_preserves_diagnostic_and_strict_collector_seconds(self):
        phases=self.api()['MeasurementPhases']
        for samples,interval,seconds in ((20,1,140),(110,32,3910),(26,32,970)):
            with self.subTest(samples=samples):
                self.assertEqual(phases(samples,interval).plan,dict(beforeSeconds=180,collectorSeconds=seconds,afterSeconds=180,failureEvidenceSeconds=120))
        for samples,interval in ((True,1),(19,1),(121,1),(20,0),(20,61),(20,True)):
            with self.subTest(samples=samples,interval=interval),self.assertRaises(ValueError):phases(samples,interval)

    def test_sequential_scopes_never_nest_and_restore_exact_original_timer_and_environment(self):
        from test_measurement_peer_guard import Timer
        api=self.api();scope=api['MEASUREMENT_SCOPE'];timer=Timer();previous=dict(os.environ)
        with mock.patch.dict(scope.__wrapped__.__globals__,signal=timer):
            with api['MeasurementPhases'](20,1) as phases:
                self.assertEqual(timer.timer,(180,0));phases.next('collector')
                self.assertEqual(timer.timer,(140,0));phases.next('after')
                self.assertEqual(timer.timer,(180,0))
        self.assertTrue(phases.report['complete']);self.assertFalse(phases.report['failed'])
        self.assertEqual([r['label'] for r in phases.report['phases']],['before','collector','after'])
        self.assertEqual(timer.calls,[(180,0),(0,0),(0.0,0.0),(140,0),(0,0),(0.0,0.0),(180,0),(0,0),(0.0,0.0)])
        self.assertEqual(dict(os.environ),previous);self.assertIs(timer.handler,timer.original)

    def test_active_outer_timer_and_repeated_or_reversed_phase_transitions_refuse(self):
        from test_measurement_peer_guard import Timer
        api=self.api();scope=api['MEASUREMENT_SCOPE'];timer=Timer(active=True)
        with mock.patch.dict(scope.__wrapped__.__globals__,signal=timer),self.assertRaisesRegex(ValueError,'active process timer'):
            with api['MeasurementPhases'](20,1):self.fail('nested timer entered')
        self.assertEqual(timer.calls,[]);self.assertEqual(timer.timer,(5.0,1.0))
        timer=Timer()
        with mock.patch.dict(scope.__wrapped__.__globals__,signal=timer):
            for bad in ('before','after','failure-evidence'):
                with self.subTest(phase=bad),api['MeasurementPhases'](20,1) as phases:
                    with self.assertRaisesRegex(ValueError,'phase order'):phases.next(bad)

    def test_each_phase_expiry_demotes_permanently_and_never_refreshes_failure_reserve(self):
        from test_measurement_peer_guard import Timer
        api=self.api();scope=api['MEASUREMENT_SCOPE']
        for label in ('before','collector','after'):
            timer=Timer();clock=[10.0]
            with self.subTest(phase=label),mock.patch.dict(scope.__wrapped__.__globals__,signal=timer),mock.patch.object(api['time'],'monotonic',side_effect=lambda:clock[0]):
                with api['MeasurementPhases'](20,1) as phases:
                    if label!='before':phases.next('collector')
                    if label=='after':phases.next('after')
                    clock[0]=phases.current['deadlineMonotonic']
                    try:timer.handler(None,None)
                    except TimeoutError as error:phases.fail(error)
                    end=phases.failure_deadline;count=len(timer.calls)
                    clock[0]+=1;phases.fail(ValueError('second failure'))
                    self.assertEqual(phases.failure_deadline,end);self.assertEqual(len(timer.calls),count)
                    with self.assertRaisesRegex(ValueError,'prior failure'):phases.next('collector')
                self.assertTrue(phases.report['failed']);self.assertFalse(phases.report['complete'])
                self.assertEqual(timer.timer,(0.0,0.0))

    def test_failure_evidence_expiry_cannot_publish_another_success_or_reset_timer(self):
        from test_measurement_peer_guard import Timer
        api=self.api();scope=api['MEASUREMENT_SCOPE'];timer=Timer();clock=[10.0]
        with mock.patch.dict(scope.__wrapped__.__globals__,signal=timer),mock.patch.object(api['time'],'monotonic',side_effect=lambda:clock[0]),self.assertRaisesRegex(TimeoutError,'failure-evidence'):
            with api['MeasurementPhases'](20,1) as phases:
                phases.fail(ValueError('first failure'));count=len(timer.calls)
                clock[0]=phases.failure_deadline
                with self.assertRaises(TimeoutError):phases.fail(ValueError('second failure'))
                self.assertEqual(len(timer.calls),count);phases.check()
        self.assertTrue(phases.report['failed']);self.assertEqual(timer.timer,(0.0,0.0))

    def test_phase_request_mismatch_refuses_before_output_or_owner_contact(self):
        api=self.api();root=pathlib.Path('never-created-phase-fixture')
        phases=api['MeasurementPhases'](20,1)
        contact=mock.Mock(side_effect=AssertionError('owner contacted'))
        with mock.patch.dict(api['_main'].__globals__,load_profile=contact),self.assertRaisesRegex(ValueError,'differs from actual collector argv'):
            api['_main'](['--profile','fixture','--topology','fixture','--wire-directory','fixture','--out',str(root),'--samples','110','--interval-seconds','32'],phases=phases)
        contact.assert_not_called();self.assertFalse(root.exists())

    def writer(self,samples,interval,fault=None):
        """Actual production writer + real spool/files; only VM/RPC oracles are fakes."""
        import contextlib,types
        from topology_owned_boot import OriginalPeerMeasurementOwner
        from rig_runner import save_json
        api=self.api();main=api['main'];ns=main.__globals__;plan=topology('multi');parent={};events=[]
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);profile=dict(role='scale');wire=root/'wire';wire.mkdir()
            for lan in plan['lans']:(wire/(lan['name']+'-dhcp.json')).write_text('{}')
            profile_file=root/'profile.json';profile_file.write_text('{}');topology_file=root/'topology.json';topology_file.write_text('{}')
            owner=OriginalPeerMeasurementOwner.__new__(OriginalPeerMeasurementOwner)
            owner.vm=types.SimpleNamespace(profile=profile);owner.plan=plan;owner.lease=41;owner.state='candidate-qualified'
            def active():return parent['measurementPhaseBudget']['phases'][-1]['label']
            def guard(label):
                events.append((label,active()))
                if fault=='failure-evidence' and label=='final':raise ValueError('second evidence failure')
                return {}
            owner.measurement_guard=lambda *args:types.SimpleNamespace(verify=guard)
            owner.report=lambda:{}
            body=json.dumps(dict(requestedSamples=samples,samples=[dict(index=i) for i in range(samples)])).encode()
            rig=root/'source/rig';rig.mkdir(parents=True);(rig/'measure.uc').write_bytes(body)
            class Session(lab_session.LabSession):
                def __init__(self,profile,out,report):
                    self.profile,self.out,self.report=profile,out,report;self.root=root;self.report.update(runs=[],checks=[])
                    self.ssh=[sys.executable,'-B','-c','import sys;sys.stdout.buffer.write(sys.stdin.buffer.read());sys.exit('+str(7 if fault=='collector' else 0)+')']
                def ownership(self):events.append(('ownership',active()))
                def read(self,*args):return b'unchanged'
            class Reader:
                def __init__(self,*args,**kwargs):self.sticky_witnesses=[]
                def enable_sticky(self,*args):pass
                def read(self,label):
                    events.append((label,active()))
                    if label==fault or (fault=='failure-evidence' and label=='after'):raise ValueError('first '+str(fault)+' failure')
                    state=dict(boot='fixture-boot',clients=[],kernel={},sessions=[])
                    save_json(root/'out/reads'/(label+'-state.json'),state)
                    return state
                def check_sticky(self,*args):return True
            def write(path,value,**kwargs):
                events.append((path.name,active()));return save_json(path,value,**kwargs)
            def check(label,*,qualified):
                self.assertTrue(qualified);events.append((label,active()))
                if fault=='postcheck-expiry' and label=='measurement-after':
                    import signal
                    signal.getsignal(signal.SIGALRM)(None,None)
            args=['--profile',str(profile_file),'--topology',str(topology_file),'--wire-directory',str(wire),'--out',str(root/'out'),'--samples',str(samples),'--interval-seconds',str(interval),'--minimum-passes',str(100 if samples==110 else 0),'--verify-topology-sticky']
            with mock.patch.dict(ns,load_profile=lambda _:profile,load_plan=lambda _:plan,verify_target_lock=lambda *args:None,
                    source_hashes=lambda:{},host_context=lambda:{},validate_context=lambda *args:None,LabSession=Session,TopologyState=Reader,RIG=rig,
                    read_peer_state=lambda *args:{},validate_limits=lambda *args:None,GATES=lambda *args:[],quality_problems=lambda *args:[],
                    summarize=lambda result:dict(passed=result['complete'],problems=result.get('problems',[])),save_json=write), \
                    mock.patch('topology_sticky.same_phase',return_value=dict(complete=True)),contextlib.redirect_stdout(__import__('io').StringIO()):
                if fault=='postcheck-expiry':
                    with self.assertRaisesRegex(TimeoutError,'child wall deadline'):
                        main(args,lock_descriptor=41,original_owner=owner,phase_budget=(samples,interval,check,parent))
                else:
                    code=main(args,lock_descriptor=41,original_owner=owner,phase_budget=(samples,interval,check,parent))
                    self.assertEqual(code,1 if fault else 0,json.loads((root/'out/raw.json').read_bytes()).get('error'))
            raw=json.loads((root/'out/raw.json').read_bytes());summary=json.loads((root/'out/summary.json').read_bytes())
            published_positive=fault is None or fault=='postcheck-expiry'
            self.assertEqual(raw['complete'],published_positive);self.assertEqual(summary['passed'],published_positive)
            self.assertFalse(raw['measurementPhaseBudget']['complete']);self.assertFalse(summary['measurementPhaseBudget']['complete'])
            self.assertTrue(raw['measurementPhaseBudget']['serializedAtPublication'])
            self.assertTrue(raw['measurementPhaseBudget']['parentFinalClosureAuthoritative'])
            self.assertIn('at-publication/incomplete',raw['measurementPhaseBudget']['scope'])
            if published_positive or fault in ('after','failure-evidence'):self.assertEqual(len(raw['samples']),samples)
            if fault!='before':
                consumer=raw['collectorConsumerBudget']
                transport=json.loads((root/'out/reads/result.json').read_bytes())['runs'][-1]
                self.assertEqual(consumer['transportDeadlineMonotonic'],transport['deadlineMonotonic'])
                self.assertEqual(consumer['deadlineMonotonic'],raw['measurementPhaseBudget']['phases'][2]['deadlineMonotonic'])
                self.assertEqual(transport['elapsedSeconds']<samples*(interval+3)+60,True)
                self.assertTrue(all(transport[k] is True for k in ('complete','childClosed','sessionClosed','processGroupClosed')))
            self.assertEqual(raw['minimumPasses'],100 if samples==110 else 0)
            self.assertEqual(parent['measurementPhaseBudget']['plan']['collectorSeconds'],samples*(interval+3)+60)
            self.assertEqual(parent['measurementPhaseBudget']['complete'],fault is None)
            self.assertEqual(parent['measurementPhaseBudget']['failed'],fault is not None)
            self.assertIn(('before','before'),events)
            closing='after' if published_positive else 'failure-evidence'
            if published_positive:
                self.assertIn(('measured','after'),events);self.assertIn(('after','after'),events)
            else:
                self.assertIn('first '+str(fault)+' failure',raw['error']) if fault!='collector' else self.assertIn('collector exited',raw['error'])
                self.assertEqual([r['label'] for r in parent['measurementPhaseBudget']['phases']].count('failure-evidence'),1)
                self.assertIn(('final','failure-evidence'),events)
            self.assertIn(('raw.json',closing),events);self.assertIn(('summary.json',closing),events)
            self.assertEqual(events[0],('measurement-before','before'));self.assertEqual(events[-1],('measurement-after',closing))

    def test_actual_writer_20_by1_preserves_all_samples_and_after_scoped_publication(self):
        self.writer(20,1)
        for fault in ('before','collector','after','failure-evidence','postcheck-expiry'):
            with self.subTest(fault=fault):self.writer(20,1,fault)

    def test_actual_writer_110_by32_preserves_strict100_and_after_scoped_publication(self):self.writer(110,32)


@unittest.skipUnless(os.name=='posix','spooled collector requires actual POSIX FD/session proof')
class SpoolCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=os.environ.get('BM_MEASUREMENT_GUARD_TEST_TMP'))
        self.addCleanup(self.temp.cleanup);self.root=pathlib.Path(self.temp.name)
        self.vm=lab_session.LabSession.__new__(lab_session.LabSession)
        self.vm.out=self.root;self.vm.report=dict(runs=[],checks=[])

    def child(self,code):
        self.vm.ssh=[sys.executable,'-B','-c',code]

    def capture(self,body=b'{"samples":[]}',code=0,stderr=b'',timeout=15):
        self.child('import os,sys; b=sys.stdin.buffer.read(); sys.stdout.buffer.write(b); sys.stdout.buffer.flush(); '
            'os.write(2,bytes.fromhex('+repr(stderr.hex())+')); sys.exit('+str(code)+')')
        return self.vm.run_spooled('measure','fixed-fixture',body,timeout=timeout,expected=None)

    def test_real_spooled_bytes_stdin_exit_stderr_and_no_response_buffers(self):
        body=b'{"text":"'+('Ã©'*20000).encode()+b'","samples":[]}'
        got=self.capture(body,code=7,stderr=b'fixture diagnostic\n')
        self.assertEqual(got.returncode,7)
        self.assertIsInstance(got.stdout,dict);self.assertIsInstance(got.stderr,dict)
        self.assertEqual(pathlib.Path(got.stdout['path']).read_bytes(),body)
        self.assertEqual(got.stdout['sha256'],hashlib.sha256(body).hexdigest())
        self.assertEqual(got.stdout['bytes'],len(body));self.assertEqual(got.stderr['bytes'],19)
        self.assertEqual(pathlib.Path(got.stderr['path']).read_bytes(),b'fixture diagnostic\n')
        row=self.vm.report['runs'][-1]
        self.assertTrue(row['complete']);self.assertTrue(row['childClosed'])
        self.assertFalse(row['stdoutTruncated']);self.assertFalse(row['stderrTruncated'])
        self.assertGreaterEqual(row['finishedMonotonic'],row['startedMonotonic'])
        with self.assertRaisesRegex(ValueError,'diagnostic'):got.load_json()

    def test_real_caps_retain_prefix_false_and_terminate_owned_child(self):
        self.assertEqual(lab_session.SPOOL_STDOUT_CAP,64*1024**2)
        self.assertEqual(lab_session.SPOOL_STDERR_CAP,1024**2)
        for name,fd,cap in [('stdout',1,lab_session.SPOOL_STDOUT_CAP),('stderr',2,lab_session.SPOOL_STDERR_CAP)]:
            with self.subTest(stream=name):
                self.child('import os; left='+str(cap+1)+'; b=b"x"*65536; '
                    '\nwhile left: n=os.write('+str(fd)+',b[:min(left,len(b))]); left-=n')
                with self.assertRaisesRegex(ValueError,'exceeds byte cap'):
                    self.vm.run_spooled(name,'fixed-fixture',timeout=15,expected=None)
                row=self.vm.report['runs'][-1]
                self.assertFalse(row['complete']);self.assertTrue(row['outputLimit'])
                self.assertTrue(row[name+'Truncated']);self.assertTrue(row['childClosed'])
                self.assertFalse(row['childCleanupPending']);self.assertEqual(row[name]['bytes'],cap)
                self.assertEqual(pathlib.Path(row[name]['path']).stat().st_size,cap)

    def test_real_timeout_preserves_partial_files_first_error_and_closed_child(self):
        self.child('import os,signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); '
            'os.write(1,b"partial"); time.sleep(30)')
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.run_spooled('timeout','fixed-fixture',timeout=.15,expected=None)
        row=self.vm.report['runs'][-1]
        self.assertFalse(row['complete']);self.assertTrue(row['timedOut'])
        self.assertTrue(row['childClosed']);self.assertFalse(row['childCleanupPending'])
        self.assertIn('TimeoutExpired',row['captureError']);self.assertTrue(row['stdoutTruncated'])
        self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(),b'partial')

    def test_loading_refuses_same_byte_replacement_symlink_hardlink_and_hash_drift(self):
        for fault in ('inode','symlink','hardlink','bytes'):
            with self.subTest(fault=fault):
                got=self.capture();path=pathlib.Path(got.stdout['path']);body=path.read_bytes()
                self.assertEqual(got.load_json(),{'samples':[]})
                if fault=='inode':
                    replacement=path.with_suffix('.replacement');replacement.write_bytes(body);os.replace(replacement,path)
                elif fault=='symlink':
                    replacement=path.with_suffix('.target');replacement.write_bytes(body);path.unlink();path.symlink_to(replacement)
                elif fault=='hardlink':os.link(path,path.with_suffix('.second-link'))
                else:path.write_bytes(b'{"samples":[1]}')
                with self.assertRaises((ValueError,OSError)):got.load_json()

    def test_json_missing_truncated_nonobject_and_incomplete_capture_never_become_success(self):
        for body in (b'',b'{"samples":[',b'[]',b'{"samples":[]} trailing'):
            with self.subTest(body=body):
                got=self.capture(body)
                with self.assertRaises((ValueError,json.JSONDecodeError)):got.load_json()
        got=self.capture();row=copy.deepcopy(self.vm.report['runs'][-1])
        for key in ('complete','timedOut','outputLimit','childClosed','childCleanupPending','stdoutTruncated','stderrTruncated'):
            bad=copy.deepcopy(row);bad[key]=False if key in ('complete','childClosed') else True
            with self.subTest(field=key),self.assertRaisesRegex(ValueError,'incomplete'):
                lab_session.FileCapture(bad,got.deadline)

    def test_real_consumer_guards_before_load_and_preserves_first_guard_memory_error(self):
        consume=runpy.run_path(str(pathlib.Path(__file__).with_name('measure-topology-vm.py')))['collect_topology']
        body=b'{"requestedSamples":110,"samples":[]}'
        self.child('import os,sys; os.write(1,sys.stdin.buffer.read())')
        result={};events=[];parse=mock.Mock(side_effect=AssertionError('parse reached before failed guard'))
        def guard(label):
            events.append(label);self.assertEqual(result['collectorPhase'],'measured-peer-guard')
            self.assertIsInstance(result['collectorCapture']['stdout'],dict)
            self.assertEqual(pathlib.Path(result['collectorCapture']['stdout']['path']).read_bytes(),body)
            raise MemoryError('retained measured guard error')
        with mock.patch.object(lab_session.FileCapture,'load_json',parse),self.assertRaisesRegex(MemoryError,'retained measured'):
            consume(self.vm,'fixed-fixture',body,15,result,guard)
        parse.assert_not_called();self.assertEqual(events,['measured'])
        self.assertNotIn('requestedSamples',result)
        self.assertEqual(result['collectorPhase'],'measured-peer-guard')
        self.assertEqual(result['collectorCapture']['stdout']['bytes'],len(body))
        self.assertTrue(self.vm.report['runs'][-1]['childClosed'])

    def test_real_110_poll_payload_file_guard_and_parse_under_current_as_budget(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading
        from rig_runner import save_json
        consume=runpy.run_path(str(pathlib.Path(__file__).with_name('measure-topology-vm.py')))['collect_topology']
        actual=os.environ.get('BM_COLLECTOR_CLOSED_STDOUT');wanted=os.environ.get('BM_COLLECTOR_CLOSED_SHA256')
        context=os.environ.get('BM_COLLECTOR_CLOSED_CONTEXT')
        if bool(actual)!=bool(wanted):self.fail('physical fixture path and SHA required together')
        if bool(actual)!=bool(context):self.fail('actual fixture requires its unchanged parent raw context')
        phases=[];events=[];result={};context_pin=None
        def checkpoint(phase):
            with open('/proc/self/status','rb') as stream:body=stream.read(65537)
            self.assertLessEqual(len(body),65536)
            found={}
            for line in body.decode('ascii').splitlines():
                key,_,value=line.partition(':')
                if key in ('VmSize','VmPeak','VmRSS','Threads'):
                    self.assertNotIn(key,found);parts=value.split()
                    self.assertTrue(parts and parts[0].isdigit())
                    if key!='Threads':self.assertEqual(parts[1:],['kB'])
                    else:self.assertEqual(len(parts),1)
                    found[key]=int(parts[0])
            self.assertEqual(set(found),{'VmSize','VmPeak','VmRSS','Threads'})
            phases.append(dict(phase=phase,monotonic=time.monotonic(),**found))
        checkpoint('opening')
        try:
            # Eight actual workers reach their allocation high-water and close
            # before capture, like the prior bounded forwarding worker pool.
            # This is local allocator/thread headroom, not a live peer guard.
            barrier=threading.Barrier(9)
            def worker():
                allocation=bytearray(65536);barrier.wait(timeout=10)
                return threading.get_ident(),allocation
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures=[pool.submit(worker) for _ in range(8)]
                barrier.wait(timeout=10);checkpoint('eight-workers-live')
                workers=[future.result(timeout=10) for future in futures]
                self.assertEqual(len({row[0] for row in workers}),8)
            del workers;checkpoint('prior-worker-highwater')
            if actual:
                path=pathlib.Path(actual)
                self.assertTrue(path.is_absolute());self.assertEqual(path,path.resolve(strict=True))
                self.assertEqual(wanted,'23d8614b6379f0f819306262f951b59608d70017fa03df9fd3a7b23948801ab0')
                pin=lab_session._spool_pin(path,lab_session.SPOOL_STDOUT_CAP,time.monotonic()+30)
                self.assertEqual(pin['sha256'],wanted);self.assertEqual(pin['bytes'],32132828)
                context_pin=lab_session._spool_pin(pathlib.Path(context),1024**2,time.monotonic()+30)
                self.assertEqual(context_pin['sha256'],'4c57301d502d15f5a45ea65254eea80628f924e9ce4f332dc7b993f9f0e37c1a')
                self.assertEqual(context_pin['bytes'],439658)
                with open(context,encoding='utf-8') as stream:result=json.load(stream)
                self.assertIs(result['complete'],False)
                self.assertNotIn('samples',result)
            else:
                path=self.root/'synthetic-110.json'
                with path.open('w') as stream:
                    stream.write('{"requestedSamples":110,"samples":[')
                    for index in range(110):
                        if index:stream.write(',')
                        json.dump(dict(at=index,fixtureIndex=index),stream)
                    stream.write('],"fixturePadding":"')
                    for _ in range(512):stream.write('x'*65536)
                    stream.write('"}')
                pin=lab_session._spool_pin(path,lab_session.SPOOL_STDOUT_CAP,time.monotonic()+30)
            self.child('import sys; f=open(sys.argv[-1],"rb"); '
                '\nwhile True:\n b=f.read(65536)\n if not b: break\n sys.stdout.buffer.write(b)')
            def guard(label):
                events.append(label);checkpoint('measured-local-guard-before-load')
                self.assertEqual(result['collectorPhase'],'measured-peer-guard')
                row=result['collectorCapture']['stdout']
                self.assertIsInstance(row,dict);self.assertEqual(row['sha256'],pin['sha256'])
                self.assertEqual(row['bytes'],pin['bytes']);self.assertNotIn('samples',result)
                self.assertFalse(any(isinstance(value,(bytes,bytearray)) for value in row.values()))
            consume(self.vm,str(path),b'',60,result,guard)
            checkpoint('decoded')
            self.assertEqual(events,['measured']);self.assertEqual(result['collectorPhase'],'merged')
            self.assertEqual(result['requestedSamples'],110);self.assertEqual(len(result['samples']),110)
            problems=None
            if actual:
                # Invoke the unchanged real gate on the real collector graph.
                # Retain any problem and the historical failed parent context.
                wanted_instances={row['instance']:row['dhcpClients'] for row in result['topology']['lans'] if row['dhcpClients']}
                problems=CHECK(result,500,1000,'ucode',110,wanted_instances)
                self.assertIsInstance(problems,list);self.assertIs(result['complete'],False)
                checkpoint('real-gates')
            saved=self.root/'decoded-result.json';save_json(saved,result);checkpoint('final-save')
            self.assertTrue(saved.is_file())
            closing=lab_session._spool_pin(path,lab_session.SPOOL_STDOUT_CAP,time.monotonic()+30)
            self.assertEqual(closing,pin)
            lab_session._spool_pin(self.vm.out/(self.vm.report['runs'][-1]['file']+'.stdout'),lab_session.SPOOL_STDOUT_CAP,time.monotonic()+30)
            if context_pin:
                self.assertEqual(lab_session._spool_pin(pathlib.Path(context),1024**2,time.monotonic()+30),context_pin)
            checkpoint('final-local-guard')
            self.assertEqual([row['phase'] for row in phases][-2:],['final-save','final-local-guard'])
        finally:
            print('BM_COLLECTOR_MEMORY_QUALIFICATION '+json.dumps(dict(
                actualClosedPayload=bool(actual),phases=phases,guestAcceptance=False,
                guardScope='local source/byte/identity representative guard; no live owner/VM proof',
                fullDecodedGraph=True,addressSpaceBudget=1024**3,priorThreadPoolWorkers=8),sort_keys=True))

    def test_invalid_input_deadline_and_aliased_output_refuse_before_child(self):
        child=mock.Mock(side_effect=AssertionError('invalid scope started child'))
        for data,timeout in ((bytearray(),1),(b'',True),(b'',0),(b'',float('nan')),(b'',7621)):
            with self.subTest(timeout=timeout),mock.patch.object(lab_session.subprocess,'Popen',child),self.assertRaises(ValueError):
                self.vm.run_spooled('invalid','fixed-fixture',data,timeout=timeout)
        alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
        self.vm.out=alias
        with mock.patch.object(lab_session.subprocess,'Popen',child),self.assertRaisesRegex(ValueError,'alias'):
            self.vm.run_spooled('invalid','fixed-fixture')
        child.assert_not_called();self.assertEqual(self.vm.report['runs'],[])

    def test_closing_same_byte_replacement_and_late_save_cannot_publish_success(self):
        original_pin=lab_session._spool_pin
        def replace(path,cap,deadline):
            if str(path).endswith('.stdout'):
                replacement=path.with_suffix('.swap');replacement.write_bytes(path.read_bytes());os.replace(replacement,path)
            return original_pin(path,cap,deadline)
        with mock.patch.object(lab_session,'_spool_pin',side_effect=replace),self.assertRaisesRegex(ValueError,'FD identity changed'):
            self.capture()
        self.assertFalse(self.vm.report['runs'][-1]['complete'])
        save=self.vm.save;calls=[]
        def late_save():
            calls.append(1)
            if len(calls)==1:time.sleep(1.25)
            save()
        self.vm.save=late_save
        with self.assertRaises(TimeoutError):self.capture(timeout=1)
        row=self.vm.report['runs'][-1]
        self.assertFalse(row['complete']);self.assertTrue(row['timedOut'])
        self.assertIn('deadline',row['publicationError'])


    def test_real_session_descendant_and_unread_census_cannot_complete(self):
        baseline=self.capture()
        self.assertEqual(baseline.load_json(),{'samples':[]})
        row=self.vm.report['runs'][-1]
        self.assertTrue(row['sessionClosed']);self.assertTrue(row['processGroupClosed'])
        for alternate in (False,True):
            with self.subTest(alternateGroup=alternate):
                self.child('import os,time; pid=os.fork(); '
                    '\nif pid==0:\n '+('os.setpgid(0,0); ' if alternate else '')+
                    'os.close(0); os.close(1); os.close(2); time.sleep(30); os._exit(0)'
                    '\nos.write(1,b\'{"samples":[]}\'); os._exit(0)')
                with self.assertRaisesRegex(ValueError,'residual descendants'):
                    self.vm.run_spooled('descendant','fixed-fixture',timeout=15,expected=None)
                row=self.vm.report['runs'][-1]
                self.assertFalse(row['complete']);self.assertIn('residual descendants',row['captureError'])
                self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(),b'{"samples":[]}')
                # A zombie pending init reaping is not claimed session closure.
                if row.get('childCleanupPending'):self.assertFalse(row.get('sessionClosed',False))
                else:self.assertTrue(row['sessionClosed'])
        with mock.patch.object(lab_session,'_spool_session',side_effect=PermissionError('unread census')):
            with self.assertRaisesRegex(PermissionError,'unread census'):self.capture()
        self.assertFalse(self.vm.report['runs'][-1]['complete'])
        self.assertTrue(self.vm.report['runs'][-1]['childCleanupPending'])
        for field in ('sessionClosed','processGroupClosed'):
            bad=copy.deepcopy(self.vm.report['runs'][0]);bad[field]=False
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'incomplete'):
                lab_session.FileCapture(bad,baseline.deadline)

    def test_host_memory_checkpoint_real_fields_and_unread_remain_null(self):
        baseline=lab_session.collector_host_memory()
        self.assertNotIn('error',baseline)
        for name in ('VmSize','VmPeak','VmRSS','Threads'):
            self.assertIs(type(baseline[name]),int);self.assertGreater(baseline[name],0)
        valid=b'VmSize: 100 kB\nVmPeak: 120 kB\nVmRSS: 90 kB\nThreads: 1\n'
        for body in (valid.replace(b'VmRSS: 90 kB\n',b''),valid+ b'VmSize: 1 kB\n',
                valid.replace(b'90 kB',b'unknown kB'),b'x'*65537):
            with self.subTest(body=body[:80]),mock.patch('builtins.open',mock.mock_open(read_data=body)):
                value=lab_session.collector_host_memory()
            self.assertIn('error',value)
            for name in ('VmSize','VmPeak','VmRSS','Threads'):self.assertIsNone(value[name])
        with mock.patch('builtins.open',side_effect=PermissionError('unread')):
            value=lab_session.collector_host_memory()
        self.assertIn('PermissionError',value['error']);self.assertIsNone(value['VmSize'])



if __name__=='__main__':unittest.main()
