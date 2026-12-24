"""Real parser and leased observer lifecycle; no router proof from fixtures."""
import copy
import contextlib
import hashlib
import json
import os
import pathlib
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from notify_measurement import analyze, NotifyCapture, MAX_BYTES, MAX_RECORD, MAX_EVENTS
from rig_runner import save_json

RIG=pathlib.Path(__file__).parent
BOOT='11111111-2222-3333-4444-555555555555';RUN='a'*32;SHA='b'*64


def capture(count=2):
    gen=dict(bootId=BOOT,pid=321,startTicks='123456')
    head=dict(kind='header',schema=1,diagnostic=True,runId=RUN,sourceSha256=SHA,generation=gen,
        object='network.interface',clock='CLOCK_MONOTONIC',mono=[10,0],seconds=10,
        limits=dict(records=8192,bytes=MAX_BYTES,recordBytes=MAX_RECORD,seconds=10))
    payload=dict(type='interface.update',data=dict(interface='r5101',up=True),info=dict(peer=77,seq=12))
    rows=[head]+[dict(kind='observer-receive',sequence=i+1,mono=[10,i+1],payload=copy.deepcopy(payload)) for i in range(count)]
    rows.append(dict(kind='footer',schema=1,runId=RUN,generation=copy.deepcopy(gen),mono=[20,0],
        attempted=count,stored=count,reason='window-end',complete=True,errors=[]))
    return rows


def encode(rows):return b''.join((json.dumps(row,separators=(',',':'),allow_nan=False)+'\n').encode() for row in rows)


class NotifyParserTests(unittest.TestCase):
    def test_real_projection_preserves_duplicate_occurrences_without_claiming_wire_identity_or_loss(self):
        rows=capture();before=copy.deepcopy(rows);proof=analyze(encode(rows),RUN,SHA,BOOT)
        self.assertEqual(proof['observerReceived'],2);self.assertEqual(proof['duplicatePayloadOccurrences'],1)
        self.assertTrue(proof['collectionComplete']);self.assertFalse(proof['measurementComplete'])
        self.assertTrue(all(value is None for value in proof['metrics'].values()))
        self.assertIsNone(proof['subscriberDeliveryLoss']);self.assertIsNone(proof['historyEvictions'])
        self.assertEqual(rows,before)

    def test_zero_received_is_only_complete_subscriber_window_not_zero_source_or_delivery_loss(self):
        proof=analyze(encode(capture(0)),RUN,SHA,BOOT)
        self.assertEqual(proof['observerReceived'],0)
        self.assertIsNone(proof['metrics']['deliveryDrop']);self.assertIsNone(proof['metrics']['netifdPublished'])

    def test_source_run_boot_generation_clock_and_sequence_drift_are_hard_refusals(self):
        changes=[lambda r:r[0].__setitem__('runId','c'*32),lambda r:r[-1]['generation'].__setitem__('pid',322),
            lambda r:r[0].__setitem__('sourceSha256','c'*64),lambda r:r[0].__setitem__('clock','wall'),
            lambda r:r[1].__setitem__('sequence',2),lambda r:r[1].__setitem__('mono',[9,0]),
            lambda r:r[-1].__setitem__('mono',[8,0]),lambda r:r[0].__setitem__('mono',[True,0]),
            lambda r:r[0]['limits'].__setitem__('seconds',10.0)]
        for change in changes:
            with self.subTest(change=change):
                rows=capture();change(rows)
                with self.assertRaises(ValueError):analyze(encode(rows),RUN,SHA,BOOT)

    def test_partial_capped_malformed_unknown_stage_and_object_loss_never_measure_drop(self):
        changes=[lambda r:r.pop(),lambda r:r.insert(1,copy.deepcopy(r[0])),
            lambda r:r[-1].__setitem__('complete',False),lambda r:r[-1].__setitem__('reason','capacity'),
            lambda r:r[-1].__setitem__('stored',1),lambda r:r[1].__setitem__('kind','source-publish'),
            lambda r:r[1].__setitem__('kind','object-remove'),lambda r:r[1]['payload'].__setitem__('info',None)]
        for change in changes:
            with self.subTest(change=change):
                rows=capture();change(rows)
                with self.assertRaises(ValueError):analyze(encode(rows),RUN,SHA,BOOT)
        for raw in (b'',encode(capture())[:-1],b'{"schema":1,"schema":1}\n{}\n',b'NaN\n{}\n',b'x'*(MAX_BYTES+1)):
            with self.assertRaises((ValueError,TypeError)):analyze(raw,RUN,SHA,BOOT)

    def test_short_or_zero_scheduled_window_refuses_without_claiming_delivery_metrics(self):
        for mono in ([10,0],[15,0],[19,999999999],[25,1]):
            with self.subTest(mono=mono):
                rows=capture(0);rows[-1]['mono']=mono
                with self.assertRaisesRegex(ValueError,'monotonic bound'):
                    analyze(encode(rows),RUN,SHA,BOOT)
        for mono in ([20,0],[25,0]):
            rows=capture(0);rows[-1]['mono']=mono
            proof=analyze(encode(rows),RUN,SHA,BOOT)
            self.assertTrue(proof['collectionComplete'])
            self.assertFalse(proof['measurementComplete'])
            self.assertTrue(all(value is None for value in proof['metrics'].values()))

    def test_payload_is_preserved_whole_and_fractional_clock_or_nonfinite_data_refused(self):
        rows=capture();rows[1]['payload']['data']['large']='x'*MAX_RECORD
        with self.assertRaises(ValueError):analyze(encode(rows),RUN,SHA,BOOT)
        rows=capture();rows[1]['mono']=[10,0.5]
        with self.assertRaises(ValueError):analyze(encode(rows),RUN,SHA,BOOT)
        with self.assertRaises(ValueError):analyze(encode(capture()).replace(b'true',b'NaN'),RUN,SHA,BOOT)


class NotifySeamTests(unittest.TestCase):
    def seam(self):return runpy.run_path(str(RIG/'reconnect-window.py'))['notification_leg']

    def test_default_none_adds_no_calls_and_arm_precedes_mutation_finish_follows(self):
        events=[];vm=object()
        class Observer:
            def arm(self,vm,label):events.append('armed')
            def finish(self,vm,label):events.append('finished');return dict(complete=True)
        with self.seam()(vm,None,'fixture'):events.append('default')
        self.assertEqual(events,['default']);events.clear()
        with self.seam()(vm,Observer(),'fixture'):events.append('down-up')
        self.assertEqual(events,['armed','down-up','finished'])

    def test_arm_failure_cannot_mutate_and_cleanup_failure_cannot_replace_original(self):
        primary=ValueError('original arm failure');events=[]
        class Observer:
            def arm(self,vm,label):events.append('arm');raise primary
            def finish(self,vm,label):events.append('finish');raise OSError('finish failure')
        with self.assertRaises(ValueError) as caught:
            with self.seam()(object(),Observer(),'fixture'):events.append('MUTATION')
        self.assertIs(caught.exception,primary);self.assertEqual(events,['arm','finish'])
        self.assertIn('finish failure',primary.__notes__[0])

    def test_leg_failure_retains_primary_and_bad_final_capture_stays_failed(self):
        events=[]
        class Observer:
            def arm(self,vm,label):events.append('arm')
            def finish(self,vm,label):events.append('finish');return dict(complete=False)
        primary=RuntimeError('down failure')
        with self.assertRaises(RuntimeError) as caught:
            with self.seam()(object(),Observer(),'fixture'):raise primary
        self.assertIs(caught.exception,primary);self.assertIn('incomplete',primary.__notes__[0])
        with self.assertRaisesRegex(ValueError,'incomplete'):
            with self.seam()(object(),Observer(),'fixture'):pass

    def test_cli_no_maintenance_or_unpinned_reconnect_refuses_before_output(self):
        tool=runpy.run_path(str(RIG/'measure-notify-vm.py'))
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);out=root/'out'
            for flags in ([],['--maintenance','--mode','reconnect']):
                with self.assertRaises(SystemExit):tool['main'](['--profile',str(root/'missing'),'--out',str(out),*flags])
                self.assertFalse(out.exists())

    def test_finished_or_expired_observer_cannot_begin_controlled_mutation(self):
        from types import SimpleNamespace
        import time
        for exited,elapsed in ((0,0),(None,11)):
            with self.subTest(exited=exited,elapsed=elapsed):
                collector=NotifyCapture({},42)
                collector.child=SimpleNamespace(poll=lambda:exited)
                collector.row=dict(startup=capture()[0]);collector.began=time.monotonic()-elapsed
                with patch.object(collector,'check'),self.assertRaisesRegex(ValueError,'ended before'):
                    collector.before_mutation(object(),'fixture')

    def _actual_main_case(self,fault,*,publication=False):
        # Real controller call chain; transport/kernel fakes prove ordering only.
        from test_network_window import workload
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);out=root/'out';rigroot=root/'bm-rig';(rigroot/'recovery').mkdir(parents=True)
            profilefile=root/'profile';profilefile.write_text('{}');wire=root/'wire';wire.write_text('{}')
            profile=dict(role='scale',host='127.0.0.1',port=2222,name='bm-scale-s500',
                rigRoot=str(rigroot),profilePath=str(profilefile))
            events=[];held={};_,inventory=workload(wan=500,lan=1000);backup=b'private backup fixture'
            class VM:
                def __init__(self,profile,out,report):
                    self.profile,self.out,self.report=profile,out,report;held['report']=report;self.root=rigroot;self.stamp='1'
                    self.remote='/tmp/bm-rig-transition-1';self.ssh=['unused'];self.hostname='bm-scale-s500';self.up=True
                def save(self):
                    if publication and 'finishedAt' in self.report:raise OSError('final publication fixture')
                    save_json(self.out/'result.json',self.report)
                def ownership(self):events.append('ownership')
                def check(self,name,ok):
                    if not ok:raise RuntimeError(name)
                def run(self,label,command,*args,**kw):
                    return SimpleNamespace(stdout=(BOOT+'\n').encode() if label.endswith('-boot') else b'unchanged\n',stderr=b'',returncode=0)
                def read(self,label,command):
                    if label.startswith('backup-hash'):return (hashlib.sha256(backup).hexdigest()+'  fixture\n').encode()
                    return b'123\n'
                def upload(self,*args):pass
                def console(self,command,label,*args):
                    events.append(label)
                    if label=='recover-selected-wan':self.up=True
                def call(self,label,obj,method='info',body=None):
                    if obj=='system':return dict(hostname=self.hostname,model='QEMU',release=dict(target='x86/64',version='25.12.5',revision='r33051-f5dae5ece4'))
                    if method=='action':
                        action=body['action'];events.append(action);self.up=action=='up'
                        return dict(ok=True,action=action,pool='rig500',sections=['r5101'],skipped=[])
                    if method=='status':return dict(up=self.up)
                    return {}
            class Checkpoints:
                problems=[]
                def capture(self,*args,**kw):pass
            observer=NotifyCapture(profile,42)
            primary=ValueError('primary observer '+fault)
            script=root/'observer.uc';script.write_bytes(b'original observer fixture')
            from host_underlay import read_file
            script_pin=read_file(script,MAX_RECORD)[1]
            def arm(vm,label):
                events.append('observer-arm')
                if fault=='arm':raise primary
                observer.tools={};observer.script_pin=script_pin
                observer.child=SimpleNamespace(poll=lambda:None)
                observer.row=dict(startup=capture()[0]);observer.began=__import__('time').monotonic()
                if fault=='script-drift':script.write_bytes(b'replaced observer fixture')
            def finish(vm,label):
                events.append('observer-finish')
                if fault in ('arm','finish'):raise primary if fault=='finish' else OSError('cleanup after arm')
                return dict(complete=True)
            def plan(kind,profile,options,raw):
                self.assertEqual((options['wan'],options['lan']),(500,1000))
                return dict(argv=['fixture-flow'],timeoutSeconds=1)
            def execute(argv,output,*args,**kw):
                events.append('full-flow-call');save_json(output.parent/'raw.json',dict(complete=True));return 0
            tool=runpy.run_path(str(RIG/'reconnect-window.py'));main=tool['main']
            with patch.dict(main.__globals__,LabSession=VM,load_profile=lambda unused:profile,
                    ready_inventory=lambda *args,**kw:copy.deepcopy(inventory),PassCheckpoints=Checkpoints,
                    plan_case=plan,execute=execute,source_hashes=lambda:{},verify_target_lock=lambda *args:None,
                    kernel_proof=lambda *args,**kw:dict(fixtureOnly=True)),\
                    patch('subprocess.run',return_value=SimpleNamespace(stdout=backup)),\
                    patch('os.geteuid',return_value=0),patch('time.sleep'),\
                    patch.object(observer,'arm',side_effect=arm),patch.object(observer,'finish',side_effect=finish),\
                    contextlib.ExitStack() as stack:
                stack.enter_context(patch('notify_measurement.verify_target_lock',return_value=None))
                stack.enter_context(patch('notify_measurement.source_hashes',return_value={'changed':'source'} if fault=='tools-drift' else {}))
                if fault not in ('tools-drift','script-drift'):stack.enter_context(patch.object(observer,'before_mutation'))
                try:
                    code=main(['--profile',str(profilefile),'--out',str(out),'--wire-clients',str(wire),
                    '--section','r5101','--wan','500','--lan','1000','--cycles','1','--maintenance'],
                        lock_descriptor=42,notify_observer=observer)
                except Exception as error:
                    caught=error;code=None
                else:caught=None
            report=held['report']
            self.assertTrue(report['restored'])
            self.assertEqual(events.count('observer-finish'),1)
            self.assertIn('observer-arm',events)
            self.assertEqual(events.count('full-flow-call'),2)
            self.assertTrue(all(child['complete'] for child in report['children']))
            self.assertTrue(report['cycles'][0]['watchdogExited'])
            if fault in ('arm','finish','tools-drift','script-drift'):
                self.assertFalse(report['complete']);self.assertIn('recover-selected-wan',events)
                expected={'tools-drift':'ValueError: notify controller tools changed',
                    'script-drift':'ValueError: notify observer source changed'}.get(fault,'ValueError: primary observer '+fault)
                self.assertEqual(report['error'],expected)
                if fault!='finish':self.assertNotIn('down',events)
            if publication:
                self.assertIsNotNone(caught);self.assertFalse(report['complete'])
                self.assertEqual(report['publicationError'],'OSError: final publication fixture')
                if fault=='finish':
                    self.assertIs(caught,primary)
                    self.assertIsInstance(caught.__cause__,OSError)
                    self.assertTrue(any('final publication' in note for note in caught.__notes__))
                else:
                    self.assertIsInstance(caught,OSError);self.assertNotIn('error',report)
            else:
                self.assertIsNone(caught);self.assertEqual(code,1)
                self.assertNotIn('publicationError',report)

    @unittest.skipUnless(os.name=='posix','real ucode regex evaluation supplied by full POSIX gate')
    def test_exact_producer_identity_guard_accepts_only_seconds1_to10_and_pinned_keys(self):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode')
        self.assertTrue(runtime,'full POSIX gate must supply actual UCODE_BIN')
        source=(RIG/'notify-observer.uc').read_text()
        first="let run = getenv('BM_NOTIFY_RUN')"
        last='seconds = int(seconds);'
        self.assertEqual(source.count(first),1);self.assertEqual(source.count(last),1)
        fragment=source[source.index(first):source.index(last)+len(last)]
        valid=dict(BM_NOTIFY_RUN='a'*32,BM_NOTIFY_SHA='b'*64,BM_NOTIFY_SECONDS='10')
        cases=[]
        for seconds in range(1,11):
            cases.append(dict(values={**valid,'BM_NOTIFY_SECONDS':str(seconds)},accepted=True,seconds=seconds))
        for seconds in ('0','11','-1','+1',' 1','1 ','1.0','01','x','',None):
            cases.append(dict(values={**valid,'BM_NOTIFY_SECONDS':seconds},accepted=False))
        missing=dict(valid);missing.pop('BM_NOTIFY_SECONDS');cases.append(dict(values=missing,accepted=False))
        for key,length in (('BM_NOTIFY_RUN',32),('BM_NOTIFY_SHA',64)):
            for value in (None,'','g'*length,'A'*length,'a'*(length-1),'a'*(length+1)):
                cases.append(dict(values={**valid,key:value},accepted=False))
            missing=dict(valid);missing.pop(key);cases.append(dict(values=missing,accepted=False))
        # Execute the unmodified producer guard text and real match()/int()
        # builtins; inject only getenv values. No fs/ubus/observer execution.
        harness="""
function probe(values) {
 let getenv = function(key) { return values[key]; };
 try {
"""+fragment+"""
  return { accepted: true, seconds: seconds };
 } catch (e) { return { accepted: false, error: ''+e }; }
}
let cases = """+json.dumps([case['values'] for case in cases])+""";
let results = [];
for (let values in cases) push(results,probe(values));
printf('%J\\n',results);
"""
        with tempfile.TemporaryDirectory() as directory:
            script=pathlib.Path(directory)/'guard.uc';script.write_text(harness)
            result=subprocess.run([runtime,str(script)],capture_output=True,timeout=8)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace')[:4096])
        self.assertFalse(result.stderr);self.assertLess(len(result.stdout),16384)
        results=json.loads(result.stdout);self.assertEqual(len(results),len(cases))
        for index,(wanted,observed) in enumerate(zip(cases,results)):
            with self.subTest(index=index,values=wanted['values']):
                self.assertIs(observed['accepted'],wanted['accepted'])
                if wanted['accepted']:
                    self.assertEqual(observed,dict(accepted=True,seconds=wanted['seconds']))
                else:self.assertIn('notify identity/limits',observed['error'])

    @unittest.skipUnless(os.name=='posix','real ucode execution supplied by full POSIX gate')
    def test_actual_producer_timer_fragment_waits_full_window_and_rearm_failure_is_terminal(self):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode')
        self.assertTrue(runtime,'full POSIX gate must supply actual UCODE_BIN')
        source=(RIG/'notify-observer.uc').read_text()
        start=' // TIMER-GUARD-BEGIN:';end=' // TIMER-GUARD-END'
        self.assertEqual(source.count(start),1);self.assertEqual(source.count(end),1)
        fragment=source[source.index('\n',source.index(start))+1:source.index(end)]
        # Execute the exact producer callback with real ucode; only clock/loop
        # transport are injected. This does not prove the installed libuloop.
        harness="""
function fixture(mode) {
 let errors = [], reason = 'window-end', began = [10, 999999500], seconds = 10;
 let times = mode == 'reverse' ? [[9,0]] : [[20,999999499],[20,999999500]];
 let at = 0, ended = 0, rearms = [], callback = null;
 let clock = function(raw) { return times[at++]; };
 let loop = {
  timer: function(delay, fn) {
   if (delay != 10000) die('scheduled duration differs');
   callback = fn;
   return { set: function(ms) { push(rearms,ms); return mode != 'refuse'; } };
  },
  end: function() { ended++; }
 };
"""+fragment+"""
 callback();
 let firstEnded = ended;
 if (mode == 'early') callback();
 return {mode:mode,firstEnded:firstEnded,ended:ended,rearms:rearms,errors:errors,reason:reason};
}
printf('%J\\n',[fixture('early'),fixture('refuse'),fixture('reverse')]);
"""
        with tempfile.TemporaryDirectory() as directory:
            script=pathlib.Path(directory)/'timer.uc';script.write_text(harness)
            result=subprocess.run([runtime,str(script)],capture_output=True,timeout=8)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace')[:4096])
        self.assertFalse(result.stderr);self.assertLess(len(result.stdout),4096)
        early,refused,reversed_=json.loads(result.stdout)
        self.assertEqual(early,dict(mode='early',firstEnded=0,ended=1,rearms=[1],errors=[],reason='window-end'))
        for row,message in ((refused,'rearm refused'),(reversed_,'clock reversed')):
            self.assertEqual(row['firstEnded'],1);self.assertEqual(row['ended'],1)
            self.assertEqual(row['reason'],'capture-error');self.assertEqual(len(row['errors']),1)
            self.assertIn(message,row['errors'][0])

    @unittest.skipUnless(os.name=='posix','actual reconnect main uses POSIX root/borrowed lease')
    def test_actual_main_capture_failure_keeps_original_wan_restore_full_flow_calls_and_first_error(self):
        for fault in ('arm','finish'):
            with self.subTest(fault=fault):self._actual_main_case(fault)

    @unittest.skipUnless(os.name=='posix','actual reconnect main and file metadata require POSIX')
    def test_actual_main_tools_and_observer_drift_refuse_down_keep_cleanup_and_full_recovery(self):
        for fault in ('tools-drift','script-drift'):
            with self.subTest(fault=fault):self._actual_main_case(fault)

    @unittest.skipUnless(os.name=='posix','actual reconnect main uses POSIX root/borrowed lease')
    def test_actual_main_final_publication_failure_retains_observer_primary_and_recovery(self):
        self._actual_main_case('finish',publication=True)

    @unittest.skipUnless(os.name=='posix','actual reconnect main uses POSIX root/borrowed lease')
    def test_actual_main_successful_functional_run_cannot_hide_final_publication_failure(self):
        self._actual_main_case('success',publication=True)

    @unittest.skipUnless(os.name=='posix','owned process group closure requires POSIX')
    def test_real_local_complete_stream_reaps_owned_child_and_keeps_raw_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);script=RIG/'notify-observer.uc'
            from host_underlay import read_file
            source,source_pin=read_file(script,MAX_RECORD)
            rows=capture();rows[0]['sourceSha256']=source_pin['sha256']
            data=encode(rows);stdout=root/'out';stderr=root/'err'
            with stdout.open('xb') as out,stderr.open('xb') as err:
                child=subprocess.Popen([sys.executable,'-B','-c','import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))',data.hex()],
                    stdout=out,stderr=err,start_new_session=True)
            class VM:
                profile={};remote='/tmp/bm-rig-transition-1';out=root;report={}
                def save(self):save_json(root/'result.json',self.report)
                def run(self,*args,**kw):return None
                def read(self,*args):return (BOOT+'\n').encode()
            vm=VM();collector=NotifyCapture({},42)
            collector.child=child;collector.stdout=stdout;collector.stderr=stderr;collector.began=__import__('time').monotonic()
            collector.row=dict(complete=False,startup=rows[0]);collector.script_pin=source_pin;collector.script_bytes=source
            collector.boot=BOOT;collector.run=RUN;collector.tools={};collector.remote='/tmp/bm-rig-transition-1/notify-'+RUN+'.uc'
            collector.runtime={}
            with patch.object(collector,'check'),patch('notify_measurement.source_hashes',return_value={}),\
                    patch('notify_measurement.runtime',return_value={}):
                result=collector.finish(vm,'fixture')
            self.assertTrue(result['complete']);self.assertTrue(result['cleanup']['stopped'])
            self.assertTrue(result['guestObserverExited']);self.assertEqual(child.poll(),0)
            self.assertEqual(result['stdout']['sha256'],hashlib.sha256(data).hexdigest())
            self.assertEqual(collector.finish(vm,'fixture'),result)

    @unittest.skipUnless(os.name=='posix','owned child/error retention requires POSIX')
    def test_real_failed_local_child_retains_raw_and_stderr_without_complete_or_loss_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);stdout=root/'out';stderr=root/'err'
            data=encode(capture());errors=b'failed child\n'
            with stdout.open('xb') as out,stderr.open('xb') as err:
                child=subprocess.Popen([sys.executable,'-B','-c',
                    'import sys;sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]));sys.stderr.write("failed child\\n");sys.exit(1)',data.hex()],
                    stdout=out,stderr=err,start_new_session=True)
            class VM:
                remote='/tmp/bm-rig-transition-1';report={}
                def save(self):save_json(root/'result.json',self.report)
                def run(self,*args,**kw):pass
            vm=VM();collector=NotifyCapture({},42)
            collector.child=child;collector.stdout=stdout;collector.stderr=stderr;collector.began=__import__('time').monotonic()
            collector.row=dict(complete=False);collector.boot=BOOT;collector.run=RUN
            collector.script_pin=dict(sha256=SHA);collector.remote='/tmp/bm-rig-transition-1/notify-'+RUN+'.uc'
            with patch.object(collector,'check'),self.assertRaisesRegex(ValueError,'child failed'):
                collector.finish(vm,'fixture')
            row=collector.row;self.assertFalse(row['complete']);self.assertTrue(row['cleanup']['stopped'])
            self.assertEqual(child.poll(),1);self.assertNotIn('proof',row)
            self.assertEqual(row['stdout']['sha256'],hashlib.sha256(data).hexdigest())
            self.assertEqual(row['stderr']['sha256'],hashlib.sha256(errors).hexdigest())


if __name__=='__main__':unittest.main()
