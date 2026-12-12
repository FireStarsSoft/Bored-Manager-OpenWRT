"""Batch handshake regressions; local receipts never qualify a VM capture."""
import copy
import hashlib
import json
import os
import pathlib
import selectors
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import notify_receiver_batch as batch
import notify_receiver_window as h
from host_underlay import read_file
from rig_cases import RIG
from test_notify_receiver_trace import GEN, RUN, PINS, fixture, encoded
from test_notify_receiver_window import reference, daemons
from test_sticky_trace import command


def spec_and_row(mode='arm', phase=None):
    generations={}
    statuses={}
    for role,pid in (('pppoe',321),('wanbind',322)):
        gen=copy.deepcopy(GEN);gen.update(role=role,pid=pid)
        gen['argv'][3]='/usr/share/bm/'+h.ROLES[role]+'.uc'
        generations[role]=gen
        _,status=fixture();status.update(generation=gen,state='active',complete=False,
            beganMono=[100,10],endedMono=None,attempted=0,stored=0,bytes=256,outstanding=0)
        statuses[role]=status
    spec=dict(schema=1,root='/tmp/bm-rig-transition-1234567890/notify-receiver',
        bootId=GEN['bootId'],runId=RUN,pins=PINS,generations=generations,section='r5101',files=[],sinks={})
    row=dict(schema=1,mode=mode,nonce='e'*32,phase=phase,runId=RUN,pins=PINS,
        clock='CLOCK_MONOTONIC',beganMono=[100,0],receiptMono=[100,100],
        armWriteBeforeMono=[100,1] if mode=='arm' else None,armWriteAfterMono=[100,2] if mode=='arm' else None,statuses=statuses,files=[],generations=generations,
        actionBeforeMono=[100,50] if mode=='action' else None,
        actionAfterMono=[100,75] if mode=='action' else None,
        actionReply=dict(ok=True,action=phase,pool='rig500',sections=['r5101'],skipped=[]) if mode=='action' else None)
    return copy.deepcopy(spec),copy.deepcopy(row)


class ReceiverBatchTests(unittest.TestCase):
    def test_arm_uses_one_owned_receipt_instead_of_serial_put_and_status_transfers(self):
        # This same test against V44 arm fails its no-put/one-batch assertions.
        # Fakes prove call ordering only; the POSIX methods check real ucode.
        spec,row=spec_and_row()
        session=h.ReceiverWindow.__new__(h.ReceiverWindow)
        session.profile={};session.lease=42;session.deadline=1800;session.receivers=spec['generations'];session.report={}
        session.prepare_batch=Mock();session.batch=Mock(return_value=row);session.put=Mock();session.save=Mock()
        session.statuses=Mock(return_value=row['statuses'])
        session.root=spec['root'];session.owner=RUN;session.boot=GEN['bootId'];session.variant={'variantSha256':PINS['variant']}
        with patch.object(h.time,'monotonic',return_value=100):
            capture=h.ReceiverCapture(session);capture.check=Mock()
            capture.arm(SimpleNamespace(profile={}), 'one-owned')
        session.prepare_batch.assert_called_once();session.batch.assert_called_once_with('arm',deadline=102)
        session.put.assert_not_called();session.statuses.assert_not_called()
        self.assertEqual(capture.row['active'],row['statuses']);self.assertFalse(capture.row['complete'])

    def test_receipt_exact_pid_start_token_hash_and_census_refuse_before_mutation(self):
        spec,row=spec_and_row()
        self.assertEqual(batch.receipt(encoded(row),spec,'arm','e'*32),row)
        changes=(lambda x:x['statuses']['pppoe']['generation'].update(pid=999),
            lambda x:x['statuses']['pppoe']['generation'].update(startTicks='999'),
            lambda x:x.update(runId='f'*32),lambda x:x['statuses']['wanbind']['pins'].update(variant='f'*64),
            lambda x:x['statuses']['wanbind'].update(errors=['unread']),
            lambda x:x['statuses'].pop('wanbind'),lambda x:x['statuses']['pppoe'].update(attempted=True),
            lambda x:x.update(nonce='f'*32),lambda x:x['statuses']['pppoe'].update(bytes=8388609))
        for change in changes:
            bad=copy.deepcopy(row);change(bad)
            with self.subTest(change=change),self.assertRaises((ValueError,TypeError)):
                batch.receipt(encoded(bad),spec,'arm','e'*32)

    def test_receipt_two_second_guest_arm_deadline_and_ten_second_overlap_are_not_extended(self):
        for mode in ('arm','check','boundary'):
            phase='down-before' if mode=='boundary' else None
            spec,row=spec_and_row(mode,phase)
            for stamp in ([102,0],[110,10]):
                bad=copy.deepcopy(row);bad['receiptMono']=stamp
                if mode=='arm' or stamp==[110,10]:
                    with self.subTest(mode=mode,stamp=stamp),self.assertRaises(TimeoutError):batch.receipt(encoded(bad),spec,mode,'e'*32,phase)
            bad=copy.deepcopy(row);bad['statuses']['wanbind']['beganMono']=[101,0]
            with self.assertRaises(ValueError):batch.receipt(encoded(bad),spec,mode,'e'*32,phase)

    def test_receipt_clock_types_missing_raw_nonfinite_and_unexpected_action_are_terminal(self):
        spec,row=spec_and_row()
        for value in (b'',b'{',encoded({}),encoded(row)+b'{}',encoded(row)[:10],b'x'*65537):
            with self.subTest(raw=value[:20]),self.assertRaises(ValueError):batch.receipt(value,spec,'arm','e'*32)
        for key,value in (('receiptMono',[True,0]),('receiptMono',[99,0]),('armWriteBeforeMono',[101,0]),('actionReply',{})):
            bad=copy.deepcopy(row);bad[key]=value
            with self.subTest(key=key,value=value),self.assertRaises((ValueError,TimeoutError)):batch.receipt(encoded(bad),spec,'arm','e'*32)

    def test_typed_action_receipt_keeps_acknowledgment_and_exact_guest_boundaries(self):
        spec,row=spec_and_row('action','down')
        self.assertEqual(batch.receipt(encoded(row),spec,'action','e'*32,'down'),row)
        for change in (lambda x:x.update(actionBeforeMono=[99,0]),lambda x:x.update(actionAfterMono=[100,40]),
                       lambda x:x['actionReply'].update(sections=['r5102']),lambda x:x['actionReply'].update(ok=False)):
            bad=copy.deepcopy(row);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):batch.receipt(encoded(bad),spec,'action','e'*32,'down')

    def test_boundary_order_duplicate_and_foreign_action_envelope_cannot_send_a_child(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow)
        session.profile={};session.lease=42;session.deadline=time.monotonic()+1800;session.critical_active=True;session.section='r5101'
        capture=h.ReceiverCapture(session);capture.row={};capture.leg={};session.batch=Mock()
        with self.assertRaises(ValueError):capture.boundary(SimpleNamespace(profile={}), 'up-before')
        session.batch.assert_not_called()
        spec,row=spec_and_row('boundary','down-before');session.batch.return_value=row
        capture.boundary(SimpleNamespace(profile={}), 'down-before')
        with self.assertRaises(ValueError):capture.boundary(SimpleNamespace(profile={}), 'down-before')
        vm=h.LabSession.__new__(h.LabSession);vm.profile={};vm.console=Mock();vm.save=Mock()
        capture.bind(vm)
        with self.assertRaisesRegex(ValueError,'typed WAN'):vm.run('down-1','ubus -t 15 call bm.pppoe action '+shlex.quote(json.dumps(dict(id='rig500',sections=['r5102'],action='down'))))
        self.assertEqual(session.batch.call_count,1)

    def _source_session(self,directory):
        root=pathlib.Path(directory);used=root/'used.py';used.write_bytes(b'# immutable executed source\n')
        manifest=root/'manifest';manifest.write_bytes(b'{}');wire=root/'wire';wire.write_bytes(b'{}')
        session=h.ReceiverWindow.__new__(h.ReceiverWindow)
        session.profile={};session.lease=42;session.out=root;session.report={};session.tools={'used.py':'a'*64,'unused.py':'b'*64}
        session.critical_sources={'used.py':read_file(used)[1]};session.manifest_pin=read_file(manifest)[1];session.wire_pin=read_file(wire)[1]
        session.variant=dict(inputPins=[]);session.generated_pins={};session.guard_peer=SimpleNamespace(verify_host=Mock(),verify=Mock())
        session.critical_paths={str(p) for p in root.rglob('*')};session.critical_new_files=set();session.critical_active=True
        return session,used

    def test_executed_source_drift_before_boundary_refuses_before_guest_command(self):
        with tempfile.TemporaryDirectory() as directory:
            session,used=self._source_session(directory);session.deadline=time.monotonic()+1800;session.command=Mock()
            used.write_bytes(b'# drift\n');capture=h.ReceiverCapture(session);capture.row={}
            with patch.object(h,'verify_target_lock'),self.assertRaisesRegex(ValueError,'executed source changed'):
                capture.boundary(SimpleNamespace(profile={}), 'down-before')
            session.command.assert_not_called()

    def test_unrelated_full_tool_closing_drift_restores_original_but_never_closes_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            session,_=self._source_session(directory);session._full_guard=Mock(side_effect=ValueError('unrelated tool changed'))
            session.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890',console=Mock())
            session.root=session.vm.remote+'/notify-receiver'
            session.report['installedRuntimeBefore']={path:'d'*64 for path in ('/usr/bin/ucode','/sbin/ubusd','/sbin/netifd')}
            paths=[session.vm.remote+'/owner',session.root+'/control.json',*session.report['installedRuntimeBefore']]
            pins={path:dict(path=path,sha256='d'*64,metadata='1:1:1:0:644:1:10',bytes=10) for path in paths}
            session.batch_spec={'files':list(pins.values())};session.remote_record=Mock(side_effect=lambda path,**kw:copy.deepcopy(pins[path]))
            session.current_receivers=Mock()
            session.vm.console.side_effect=lambda command,label,**kw:kw['before_send']()
            session.armed=True;session.restore_needed=True;session.functions=[];session.leg_children=[]
            session.script_pins={'restore.sh':'a'*64};session.report['sourceWatchdog']={};session.remaining=Mock(return_value=600)
            session.verify_modules=Mock();session.run_script=Mock()
            session.diagnostic_state={'daemons':daemons(1)};restored=reference();restored['daemons']=daemons(2)
            session.functional=Mock(return_value=restored)
            with patch.object(h,'verify_target_lock'),patch.object(h,'source_hashes',return_value={'used.py':'a'*64,'unused.py':'c'*64}):
                with self.assertRaisesRegex(ValueError,'unrelated tool'):session.close_critical()
                self.assertTrue(session.report['criticalUnrelatedSourceDrift'])
                self.assertEqual(session.close(reference()),[])
            session.vm.console.assert_called_once();session.functional.assert_called_once()
            self.assertTrue(session.report['originalWorkloadRestored']);self.assertFalse(session.report['recoveryPending'])
            self.assertIn('criticalClosingError',session.report);self.assertNotIn('complete',session.report)
            self.assertFalse(session.recovery_guard_active)

    def test_used_source_closing_drift_refuses_foreground_restore_and_keeps_independent_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            session,used=self._source_session(directory);used.write_bytes(b'# untrusted source\n')
            session._full_guard=Mock(side_effect=ValueError('used source changed'))
            session.vm=SimpleNamespace(console=Mock());session.armed=True;session.restore_needed=True
            session.functions=[];session.leg_children=[];session.report['sourceWatchdog']={}
            with patch.object(h,'verify_target_lock'),patch.object(h,'source_hashes',return_value={'used.py':'c'*64}):
                with self.assertRaisesRegex(ValueError,'used source'):session.close_critical()
                session.close(reference())
            session.vm.console.assert_not_called();self.assertTrue(session.report['recoveryPending'])
            self.assertIn('criticalRecoveryRefused',session.report);self.assertIn('not claimed restored',session.report['criticalIndependentRecoveryScope'])
            self.assertNotIn('originalWorkloadRestored',session.report)

    def test_prepared_generation_control_or_runtime_drift_refuses_foreground_restore(self):
        for kind in ('generation','control','runtime'):
            with self.subTest(kind=kind):
                session=h.ReceiverWindow.__new__(h.ReceiverWindow)
                session.report={'installedRuntimeBefore':{'/usr/bin/ucode':'a'*64},'sourceWatchdog':{}}
                session.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890',console=Mock())
                session.root=session.vm.remote+'/notify-receiver';session.armed=True;session.restore_needed=True
                session.functions=[];session.leg_children=[];session.guard=Mock();session.current_receivers=Mock()
                path='/usr/bin/ucode' if kind=='runtime' else session.root+'/control.json'
                pin={'path':path,'sha256':'a'*64};session.batch_spec={'files':[pin]}
                session.remote_record=Mock(return_value=pin if kind=='generation' else {'path':path,'sha256':'b'*64})
                if kind=='generation':session.current_receivers.side_effect=ValueError('receiver generation changed')
                failures=session.close(reference())
                self.assertTrue(failures);session.vm.console.assert_not_called()
                self.assertTrue(session.report['recoveryPending']);self.assertIn('criticalRecoveryRefused',session.report)
                self.assertNotIn('originalWorkloadRestored',session.report)

    def test_critical_reservation_covers_both_raw_channels_and_retains_unknown_partial_charge(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow)
        session.deadline=time.monotonic()+1800;session.report={};session.out=pathlib.Path('/unused')
        session.critical_active=True;session.critical_budget=dict(files=0,bytes=0);session.critical_new_files=set()
        session.counter=0;session.commands=[];session.vm=SimpleNamespace(ssh=['owned-fixture'])
        with patch.object(h.ds,'bounded_command',side_effect=ValueError('unknown partial')):
            with self.assertRaisesRegex(ValueError,'unknown partial'):session.command('status-fixture','true')
        self.assertEqual(session.critical_budget,dict(files=2,bytes=(2<<20)+16384+2));self.assertEqual(len(session.critical_new_files),2)
        session.critical_budget=dict(files=8191,bytes=h.MAX_ARTIFACT-1)
        with patch.object(h.ds,'bounded_command') as child,self.assertRaisesRegex(ValueError,'reservation'):session.command('over-cap','true')
        child.assert_not_called()

    def test_full_closing_inventory_refuses_untracked_artifact_and_encoded_report_expansion(self):
        with tempfile.TemporaryDirectory() as directory:
            session,_=self._source_session(directory);session._full_guard=Mock();(session.out/'foreign.raw').write_bytes(b'foreign')
            with self.assertRaisesRegex(ValueError,'untracked'):session.close_critical()
            session.artifact_budget=Mock(return_value=dict(files=5,bytes=h.MAX_ARTIFACT-1))
            with patch.object(h.hp,'save_report') as write,self.assertRaisesRegex(ValueError,'combined artifact cap'):session.save()
            write.assert_not_called()
            with patch.object(h,'MAX_ARTIFACT',128),patch.object(h.hp,'save_report') as write,self.assertRaisesRegex(ValueError,'encoded artifact cap'):
                session.publish(session.out/'reconnect/result.json',{'foreignResult':'\u20ac'*32})
            write.assert_not_called()

    def test_static_closure_includes_runpy_literal_aliases_and_fixed_subprocess_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);bodies={
                'notify_receiver_window.py':b'import alias\n', 'notify_receiver_batch.py':b'pass\n',batch.TEMPLATE:b'// native template\n',
                'measure-notify-receiver-vm.py':b'import runpy\nrunpy.run_path("reconnect-window.py")\n',
                'reconnect-window.py':b'subprocess.run(["fixed.py"])\n', 'alias.py':b'__import__("leaf")\n',
                'leaf.py':b'pass\n','fixed.py':b'pass\n','unrelated.py':b'pass\n'}
            for name,body in bodies.items():(root/name).write_bytes(body)
            tools={name:hashlib.sha256(body).hexdigest() for name,body in bodies.items()}
            with patch.object(batch,'RIG',root):pins=batch.source_closure(tools)
            self.assertTrue({'alias.py','leaf.py','fixed.py','reconnect-window.py'}<=pins.keys())
            self.assertNotIn('unrelated.py',pins)

    def test_host_monotonic_checkpoints_keep_pending_unknown_and_defer_only_json_save(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.report={};session.critical_active=True
        session.out=pathlib.Path('/unused')
        with patch.object(h.time,'monotonic_ns',side_effect=[100,120,200,240]),patch.object(h.hp,'save_report') as publish:
            with session.timing('inventory-probe'):
                pending=session.report['hostMonotonicCheckpoints'][-1]
                self.assertIsNone(pending['endedMonoNs']);self.assertIsNone(pending['elapsedNs'])
            session.save();publish.assert_not_called()
        rows=session.report['hostMonotonicCheckpoints']
        self.assertEqual(rows[0]['elapsedNs'],20);self.assertEqual(rows[1]['elapsedNs'],40)
        self.assertTrue(all('cause' not in row for row in rows))

    def test_host_backward_clock_retains_original_body_failure_and_unknown_elapsed(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.report={}
        original=RuntimeError('original timed body failure')
        with patch.object(h.time,'monotonic_ns',side_effect=[100,90]):
            with self.assertRaisesRegex(RuntimeError,'original timed body failure') as failure:
                with session.timing('failed-body-backwards-clock'):raise original
        self.assertIs(failure.exception,original)
        self.assertTrue(any('clock backwards' in note for note in original.__notes__))
        row=session.report['hostMonotonicCheckpoints'][-1]
        self.assertEqual(row['error'],'RuntimeError: original timed body failure')
        self.assertIn('clock backwards',row['clockError'])
        self.assertEqual(row['endedMonoNs'],90);self.assertIsNone(row['elapsedNs'])
        with patch.object(h.time,'monotonic_ns',side_effect=[200,190]):
            with self.assertRaisesRegex(ValueError,'clock backwards'):
                with session.timing('successful-body-backwards-clock'):pass
        row=session.report['hostMonotonicCheckpoints'][-1]
        self.assertEqual(row['error'],row['clockError'])
        self.assertEqual(row['endedMonoNs'],190);self.assertIsNone(row['elapsedNs'])


@unittest.skipUnless(os.name=='posix','real ucode batch execution requires POSIX')
class ReceiverBatchUcodeTests(unittest.TestCase):
    def setUp(self):
        # The bounded rig runner supplies physical pinned runtime/module paths.
        # Missing setup is a failure; never discover a different PATH binary.
        runtime=os.environ.get('UCODE_BIN');fsdir=os.environ.get('UCODE_FS_DIR')
        self.assertTrue(runtime,'actual UCODE_BIN required')
        self.assertTrue(fsdir,'actual UCODE_FS_DIR/fs.so required')
        self.assertTrue(pathlib.Path(runtime).is_absolute(),'absolute UCODE_BIN required')
        self.assertTrue(pathlib.Path(fsdir).is_absolute(),'absolute UCODE_FS_DIR required')
        _,self.runtime_pin=read_file(runtime,32<<20)
        self.assertTrue(os.access(runtime,os.X_OK),'actual UCODE_BIN must be executable')
        if os.environ.get('UCODE_SHA256'):
            self.assertEqual(self.runtime_pin['sha256'],os.environ['UCODE_SHA256'],'actual ucode runtime hash differs')
        self.runtime=self.runtime_pin['path']
        _,self.fs_pin=read_file(pathlib.Path(fsdir)/'fs.so',32<<20)
        self.fsdir=pathlib.Path(self.fs_pin['path']).parent
        _,self.template_pin=read_file(RIG/batch.TEMPLATE,1<<20)

    def _program(self,tail,*,rendered=None):
        # Bracket each actual probe, including its unchanged template body,
        # runtime executable and native fs module, before and after execution.
        pins=((self.runtime_pin,32<<20),(self.fs_pin,32<<20),(self.template_pin,1<<20))
        for pin,cap in pins:self.assertEqual(read_file(pin['path'],cap)[1],pin,'opening real-ucode probe pin drift')
        raw,pin=read_file(RIG/batch.TEMPLATE,1<<20)
        self.assertEqual(pin,self.template_pin,'actual batch template changed')
        body=(raw if rendered is None else rendered).decode('utf-8').split('// TEST_ENTRYPOINT_BOUNDARY:')[0]
        body=body.replace('@SPEC@','{}').replace("import { connect } from 'ubus';","let connect=function(){die('fixture cannot connect live ubus');};")
        primary=None
        try:
            with tempfile.TemporaryDirectory() as directory:
                path=pathlib.Path(directory)/'probe.uc';path.write_text(body+'\n'+tail)
                code,out,err=command([self.runtime,'-L',str(self.fsdir/'*.so'),str(path)])
            self.assertEqual(code,0,err);self.assertFalse(err);return json.loads(out)
        except BaseException as error:
            primary=error;raise
        finally:
            closing_primary=None
            for pin,cap in pins:
                try:self.assertEqual(read_file(pin['path'],cap)[1],pin,'closing real-ucode probe pin drift')
                except BaseException as closing:
                    if primary is not None:primary.add_note('real-ucode probe closing pin: '+str(closing))
                    elif closing_primary is None:closing_primary=closing
                    else:closing_primary.add_note('real-ucode probe closing pin: '+str(closing))
            if primary is None and closing_primary is not None:raise closing_primary

    def _scenario(self,fault='',mode='arm',phase=None):
        spec,row=spec_and_row(mode,phase)
        data=json.dumps(dict(spec=spec,statuses=row['statuses'],request=dict(mode=mode,nonce='e'*32,phase=phase)),separators=(',',':'))
        return self._program('let f='+data+'''; let tick=100000000100,armed=false,actions=0;
let io={clock:()=>[int(tick/1000000000),tick%1000000000],wait:function(){tick+=10000000;},guard:()=>true,
 status:function(role){let row=json(sprintf('%J',f.statuses[role]));if(f.request.mode=='arm' && !armed){row.state='prepared';row.beganMono=null;row.bytes=0;}return row;},
 writeArm:function(){armed=true;for(let role in ['pppoe','wanbind'])f.statuses[role].beganMono=[100,100];return true;},prepareAction:()=>true,action:function(action){actions++;return {ok:true,action:action,pool:'rig500',sections:['r5101'],skipped:[]};}};
''' + fault + '''
let result=null,error=null;try{result=runBatch(io,f.spec,f.request);}catch(e){error=''+e;}
print(sprintf('%J\n',{result:result,error:error,actions:actions,armed:armed}));''')

    def test_real_ucode_paired_arm_has_two_actual_receipts_within_unchanged_limit(self):
        value=self._scenario();self.assertIsNone(value['error']);self.assertTrue(value['armed'])
        spec,_=spec_and_row();row=value['result'];batch.receipt(encoded(row),spec,'arm','e'*32)

    def test_real_ucode_wrong_pid_start_token_hash_unread_missing_or_late_arm_cannot_mutate(self):
        faults=("f.statuses.pppoe.generation.pid=999;", "f.statuses.wanbind.generation.startTicks='999';",
            "f.statuses.pppoe.runId='f';", "f.statuses.pppoe.pins.variant='f';",
            "f.statuses.pppoe.errors=['unread'];", "f.statuses.wanbind=null;",
            "for(let role in ['pppoe','wanbind']){f.statuses[role].attempted=8190;f.statuses[role].stored=8190;}",
            "io.guard=function(){tick+=2000000000;return true;};",
            "io.writeArm=function(){tick+=2000000000;armed=true;return true;};")
        for fault in faults:
            with self.subTest(fault=fault):
                value=self._scenario(fault);self.assertIsNone(value['result']);self.assertIsNotNone(value['error']);self.assertEqual(value['actions'],0)

    def test_real_ucode_action_requires_both_current_windows_and_keeps_ordered_actual_boundaries(self):
        good=self._scenario(mode='action',phase='down');self.assertIsNone(good['error']);self.assertEqual(good['actions'],1)
        spec,_=spec_and_row('action','down');batch.receipt(encoded(good['result']),spec,'action','e'*32,'down')
        for fault in ("tick=110000000010;", "f.statuses.wanbind.beganMono=[101,0];", "f.request.phase='shell';",
                      "f.statuses.pppoe.state='window-end';f.statuses.pppoe.complete=true;f.statuses.pppoe.endedMono=[110,10];",
                      "io.guard=()=>false;", "io.prepareAction=function(){tick+=11000000000;return true;};"):
            with self.subTest(fault=fault):
                value=self._scenario(fault,mode='action',phase='down');self.assertIsNotNone(value['error']);self.assertEqual(value['actions'],0)

    def test_real_ucode_native_file_hash_identity_and_symlink_negatives_are_not_fake_sha(self):
        self.assertEqual(os.geteuid(),0,'bounded rig runner must select its root POSIX scope for native ownership proofs')
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'module.uc';path.write_bytes(b'// exact owned local bytes\n');path.chmod(0o644)
            st=path.stat();pin=dict(path=str(path),bytes=st.st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),metadata=f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}:{st.st_ino}:0:644:1:{st.st_size}')
            def probe(value):return self._program('let error=null;try{fileRecord('+json.dumps(value)+');}catch(e){error=""+e;}print(sprintf("%J\\n",{error:error}));')
            self.assertIsNone(probe(pin)['error'])
            bad=copy.deepcopy(pin);bad['sha256']='0'*64;self.assertIsNotNone(probe(bad)['error'])
            bad=copy.deepcopy(pin);bad['metadata']=bad['metadata'].replace(':644:',':600:');self.assertIsNotNone(probe(bad)['error'])
            link=path.with_name('link.uc');link.symlink_to(path);bad=copy.deepcopy(pin);bad['path']=str(link);self.assertIsNotNone(probe(bad)['error'])

    def test_actual_census_render_and_native_proc_preserve_nonroot_platform_uid(self):
        # A local physical Python fixture has an explicit /sbin/ubusd argv[0].
        # It is not the guest ubus service. All stat/cmdline/status/FD/limit data
        # below are actual /proc reads; processRecord and render are unchanged.
        import notify_receiver_normal as normal
        from test_notify_receiver_normal import ordinary_state
        self.assertEqual(os.geteuid(),0,'native UID fixture requires the owned root POSIX runner')
        python_path=pathlib.Path(sys.executable).resolve(strict=True)
        _,python_pin=read_file(python_path,32<<20)
        with tempfile.TemporaryDirectory() as directory:
            # No UID81 access to this root-only scratch or the runner's TMPDIR.
            # A whitespace-free inline argument preserves census's argv roundtrip.
            code="r=__import__('resource');r.setrlimit(r.RLIMIT_AS,(67108864,67108864));"
            code+="r.setrlimit(r.RLIMIT_CPU,(5,5));r.setrlimit(r.RLIMIT_CORE,(0,0));"
            code+="__import__('signal').alarm(60);__import__('os').setresuid(81,81,81);"
            code+="print('ready',flush=True);__import__('time').sleep(60)"
            self.assertNotRegex(code,r'\s')
            child=subprocess.Popen(['/sbin/ubusd','-I','-B','-c',code],executable=python_pin['path'],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            try:
                with selectors.DefaultSelector() as poll:
                    poll.register(child.stdout,selectors.EVENT_READ)
                    self.assertTrue(poll.select(5),'bounded UID fixture readiness deadline')
                    self.assertEqual(os.read(child.stdout.fileno(),1024),b'ready\n')
                base=pathlib.Path('/proc')/str(child.pid)
                def row():
                    return dict(name='ubusd',path=str(base),stat=(base/'stat').read_text(),
                        cmdline=(base/'cmdline').read_bytes().decode().replace('\x00',' '),
                        status=(base/'status').read_text(),limits=(base/'limits').read_text(),
                        fdCount=len(list((base/'fd').iterdir())))
                actual=row();state=ordinary_state()
                state['platform'][1]=actual
                fixed=normal.census(state);gen=fixed['ubusd']
                self.assertEqual(gen['uids'],[81,81,81,81]);self.assertEqual(gen['pid'],child.pid)
                self.assertEqual(gen['argv'],['/sbin/ubusd','-I','-B','-c',code,''])
                self.assertRegex(actual['limits'],r'(?m)^Max cpu time[ \t]+5[ \t]+5[ \t]+seconds[ \t]*$')
                self.assertRegex(actual['limits'],r'(?m)^Max address space[ \t]+67108864[ \t]+67108864[ \t]+bytes[ \t]*$')
                self.assertRegex(actual['limits'],r'(?m)^Max core file size[ \t]+0[ \t]+0[ \t]+bytes[ \t]*$')
                spec,_=spec_and_row();spec['files']=[{}]*7;spec['sinks']={'pppoe':{},'wanbind':{}}
                from notify_receiver_trace import PAIRED_LIMITS
                spec.update(limits=copy.deepcopy(PAIRED_LIMITS),fixedProcesses=fixed)
                rendered=batch.render(spec)
                self.assertIn(b'processRecord(gen,gen.uids);',rendered)
                def probe(changed=None,default_root=False):
                    expression='SPEC.fixedProcesses.ubusd' if changed is None else json.dumps(changed)
                    call='processRecord(gen)' if default_root else 'processRecord(gen,gen.uids)'
                    return self._program('let gen='+expression+';let error=null,accepted=false;'
                        'try{'+call+';accepted=true;}catch(e){error=""+e;}'
                        'print(sprintf("%J\\n",{accepted:accepted,error:error}));',rendered=rendered)
                good=probe();self.assertTrue(good['accepted']);self.assertIsNone(good['error'])
                changes=[('pid',lambda r:r.update(pid=0),'batch PID unread'),
                    ('start',lambda r:r.update(startTicks=str(int(r['startTicks'])+1)),'batch PID/start/argv/UID changed'),
                    ('argv',lambda r:r['argv'].__setitem__(0,'/sbin/foreign'),'batch PID/start/argv/UID changed')]
                for index in range(4):
                    changes.append(('uid-'+str(index),lambda r,i=index:r['uids'].__setitem__(i,82),'batch PID/start/argv/UID changed'))
                for label,mutate,expected_error in changes:
                    changed=copy.deepcopy(gen);mutate(changed)
                    with self.subTest(fault=label):
                        value=probe(changed);self.assertFalse(value['accepted']);self.assertIn(expected_error,value['error'])
                # The new platform exception does not grant a nonroot receiver.
                rejected=probe(default_root=True)
                self.assertFalse(rejected['accepted']);self.assertIn('batch PID/start/argv/UID changed',rejected['error'])
                self.assertIsNone(child.poll(),'retained UID fixture must remain the same live generation')
                closing=ordinary_state();closing['platform'][1]=row()
                self.assertEqual(normal.census(closing)['ubusd'],gen)
                self.assertEqual(pathlib.Path(sys.executable).resolve(strict=True),python_path)
                self.assertEqual(read_file(python_pin['path'],32<<20)[1],python_pin)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid,signal.SIGTERM)
                    try:child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=2)
                else:child.wait(timeout=2)
                child.stdout.close();child.stderr.close()
                self.assertIsNotNone(child.returncode,'owned UID fixture must be reaped')


if __name__=='__main__':unittest.main()
