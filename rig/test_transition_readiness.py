import copy
import hashlib
import json
import os
import pathlib
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import transition_readiness as tr
from network_recovery import kernel_proof
from scale_state import PendingWorkload
from support_boundary import unchanged_reference
from test_network_window import workload


def value(epoch=0):
    snapshot, inventory = workload(epoch)
    return dict(snapshot=snapshot, inventory=inventory)


def peer_rows(state, offset=0):
    return [dict(ifname='ppp'+str(offset+i), username='rig', type='pppoe', state='active',
        ip=row['ip'], **{'calling-sid': row['mac']}, uptime='00:00:20')
        for i,row in enumerate(state['inventory']['sessions'])]


def table(rows):
    columns=['ifname','username','calling-sid','ip','type','state','uptime']
    return (' | '.join(columns)+'\n'+'\n'.join(' | '.join(row[k] for k in columns) for row in rows)+'\n').encode()


class Clock:
    def __init__(self): self.now=0; self.sleeps=[]
    def monotonic(self): return self.now
    def sleep(self, seconds): self.sleeps.append(seconds); self.now+=seconds


class VM:
    def __init__(self, root): self.root=root;self.out=root/'out';self.out.mkdir();self.ssh=['never-vm'];self.report={}
    def save(self): pass


class FakePeer:
    generation=1
    def __init__(self,*args,**kwargs): self.argv=['fixture-cli']
    def identity(self,full=False):
        row=dict(pid=42,startTime=self.generation,hostBoot='fixture',listener='owned',cli='pinned')
        return {**row,'sha256':'0'*64} if full else row


class FakeReader:
    tables=[]
    def __init__(self,out,seconds): self.out=out;self.bytes=0;self.records=[];self.deadline=seconds;self.child=None
    def read(self,label,argv,maximum):
        body=self.tables.pop(0) if argv==['fixture-cli'] else b'{}'
        if len(body)>maximum: raise ValueError('fixture output cap')
        path=self.out/(label+'.stdout');path.write_bytes(body);self.bytes+=len(body)
        self.records.append(dict(label=label,command=argv,exit=0,stdout=dict(path=str(path),bytes=len(body),
            sha256=hashlib.sha256(body).hexdigest())))
        return body
    def close(self): return dict(stopped=True,exit=0)


class TransitionReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
        self.clock=Clock();FakePeer.generation=1;FakeReader.tables=[]
        self.patches=[patch.object(tr,'PeerSessionCapture',FakePeer),patch.object(tr,'ReadCommands',FakeReader),
            patch.object(tr.time,'monotonic',self.clock.monotonic),patch.object(tr.time,'sleep',self.clock.sleep)]
        for item in self.patches:item.start()
        self.vm=VM(self.root)
    def tearDown(self):
        for item in reversed(self.patches):item.stop()
        self.temp.cleanup()
    def waiter(self,tables):
        FakeReader.tables=list(tables)
        result=tr.TransitionReadiness(self.vm,'test')
        result.pin_baseline(value()['inventory'])
        return result
    def prove(self,state):
        return kernel_proof(value()['snapshot'],state['snapshot'],value()['inventory'],state['inventory'],
                            require_recreated=False,allow_remap=False)

    def test_exact_old_rows_drain_then_fresh_dut_and_kernel_before_ready(self):
        old,new=peer_rows(value()),peer_rows(value(1),20)
        waiter=self.waiter([table(old),table(old+new),table(new)])
        reads=[]
        got=waiter.wait(lambda vm,label: reads.append(label) or value(1),self.prove,initial=value(1))
        waiter.close()
        self.assertEqual(got,value(1));self.assertEqual(len(reads),1)
        self.assertEqual(self.clock.sleeps,[5]);self.assertTrue(waiter.report['ready'])
        self.assertEqual([r['peer']['oldRows'] for r in waiter.report['observations']],[2,0])
        self.assertEqual(len(waiter.reader.records),3);self.assertEqual(waiter.report['elapsedSeconds'],5)
        for row in waiter.reader.records:self.assertTrue(pathlib.Path(row['stdout']['path']).is_file())
        self.assertFalse(waiter.report['acceptance'])

    def test_initial_and_final_dut_reads_are_separately_pinned_not_overwritten(self):
        waiter=self.waiter([table(peer_rows(value())),table(peer_rows(value()))])
        waiter.wait(lambda *args:value(),self.prove)
        reads=waiter.report['observations'][0]['dutReads']
        self.assertEqual(len(reads),2)
        self.assertNotEqual(reads[0]['artifact']['path'],reads[1]['artifact']['path'])
        self.assertTrue(all(pathlib.Path(row['artifact']['path']).is_file() for row in reads))

    def test_finish_old_rows_are_pending_not_accepted(self):
        old,new=peer_rows(value()),peer_rows(value(1),20);old[0]['state']='finish'
        summary=tr.classify_peer(old+new,value(1)['inventory']['sessions'],{tr.peer_key(r) for r in old})
        self.assertFalse(summary['ready']);self.assertEqual((summary['oldFinish'],summary['oldActive']),(1,1))

    def test_missing_unknown_duplicate_or_malformed_current_never_waits(self):
        old,new=peer_rows(value()),peer_rows(value(1),20)
        cases=[new[:1],new+[dict(old[0],ifname='ppp99',ip='10.64.99.1')],new+[new[0]],
            [dict(new[0],ip='')]+new[1:],[dict(new[0],state='finish')]+new[1:],
            [dict(new[0],**{'calling-sid':'00:00:00:00:00:00'})]+new[1:],
            [dict(new[0],ifname=new[1]['ifname'])]+new[1:]]
        for rows in cases:
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                tr.classify_peer(rows,value(1)['inventory']['sessions'],{tr.peer_key(r) for r in old})

    def test_terminal_peer_error_retains_raw_failed_sample(self):
        waiter=self.waiter([table(peer_rows(value())),table(peer_rows(value(1),20)[:1])])
        with self.assertRaisesRegex(ValueError,'missing from peer'):
            waiter.wait(lambda *args:value(1),self.prove,initial=value(1))
        self.assertEqual(len(waiter.reader.records),2);self.assertFalse(waiter.report['ready'])
        self.assertIn('missing from peer',waiter.report['error']);self.assertEqual(self.clock.sleeps,[])

    def test_peer_generation_replacement_refuses_before_cli(self):
        waiter=self.waiter([table(peer_rows(value()))]);FakePeer.generation=2
        with self.assertRaisesRegex(ValueError,'identity changed'):
            waiter.wait(lambda *args:value(1),self.prove,initial=value(1))
        self.assertEqual(len(waiter.reader.records),1)

    def test_known_status_retry_requires_strict_identity_and_raw_is_unchanged(self):
        old=value()['inventory'];current=copy.deepcopy(old);current['assignments'][0]['wanStatus']='error'
        validate=lambda checked:unchanged_reference(old,checked['sessions'],checked['assignments'])
        with self.assertRaises(PendingWorkload):tr.ready_boundary_inventory(old,current,validate)
        self.assertEqual(current['assignments'][0]['wanStatus'],'error')
        for field,bad in [('table',123),('wanIp','10.64.99.1'),('pref',29999),('wanStatus','unknown')]:
            broken=copy.deepcopy(current);broken['assignments'][0][field]=bad
            with self.subTest(field=field),self.assertRaises(ValueError) as error:
                tr.ready_boundary_inventory(old,broken,validate)
            self.assertNotIsInstance(error.exception,PendingWorkload)

    def test_known_status_recovers_but_unread_pending_is_terminal(self):
        waiter=self.waiter([table(peer_rows(value())),table(peer_rows(value()))])
        states=[PendingWorkload('reference assignments not ready: 2 recovery statuses'),value(),value()]
        def read(*args):
            row=states.pop(0)
            if isinstance(row,Exception):raise row
            return row
        self.assertEqual(waiter.wait(read,self.prove),value());self.assertEqual(self.clock.sleeps,[5])
        self.assertIn('pendingStatus',waiter.report['observations'][0])
        other=tr.TransitionReadiness(self.vm,'unread',previous=waiter)
        with self.assertRaisesRegex(ValueError,'DUT readiness unread'):
            other.wait(lambda *args:(_ for _ in ()).throw(PendingWorkload('unread response: sessions')),self.prove)

    def test_persistent_known_status_has_one_absolute_deadline(self):
        waiter=self.waiter([table(peer_rows(value()))])
        with self.assertRaises(TimeoutError):
            waiter.wait(lambda *args:(_ for _ in ()).throw(PendingWorkload(
                'reference assignments not ready: 2 recovery statuses')),self.prove)
        self.assertEqual(self.clock.now,180);self.assertEqual(len(waiter.report['observations']),36)
        self.assertFalse(waiter.report['ready']);self.assertEqual(len(waiter.reader.records),1)

    def test_known_session_status_recovers_through_existing_bounded_loop(self):
        waiter=self.waiter([table(peer_rows(value())),table(peer_rows(value()))])
        states=[PendingWorkload('reference sessions not ready: 499 recovery statuses'),value(),value()]
        def read(*args):
            row=states.pop(0)
            if isinstance(row,Exception):raise row
            return row
        self.assertEqual(waiter.wait(read,self.prove),value())
        self.assertEqual(self.clock.sleeps,[5])
        self.assertFalse(waiter.report['observations'][0]['dutReady'])
        self.assertTrue(waiter.report['ready'])

    def test_persistent_session_status_uses_unchanged_absolute_deadline(self):
        waiter=self.waiter([table(peer_rows(value()))])
        with self.assertRaises(TimeoutError):
            waiter.wait(lambda *args:(_ for _ in ()).throw(PendingWorkload(
                'reference sessions not ready: 499 recovery statuses')),self.prove)
        self.assertEqual(self.clock.now,180)
        self.assertEqual(len(waiter.report['observations']),36)
        self.assertFalse(waiter.report['ready'])
        self.assertEqual(len(waiter.reader.records),1)

    def test_moving_cohort_is_explicit_and_does_not_reset_deadline(self):
        old,one,two=peer_rows(value()),peer_rows(value(1),20),peer_rows(value(2),40)
        waiter=self.waiter([table(old),table(one),table(one+two),table(two)])
        got=waiter.wait(lambda *args:value(2),self.prove,initial=value(1))
        self.assertEqual(got,value(2));self.assertEqual(self.clock.now,10)
        self.assertIn('cohortChanged',waiter.report['observations'][0])
        self.assertEqual([row['peer']['oldRows'] for row in waiter.report['observations']],[0,2,0])
        self.assertEqual(waiter.report['hostMonotonicStart'],0)

    def test_removed_added_fixture_needs_explicit_healthy_phase_witness(self):
        old=peer_rows(value());extra=dict(old[0],ifname='ppp99',ip='10.64.9.1',**{'calling-sid':'00:11:22:33:44:55'})
        with self.assertRaisesRegex(ValueError,'unknown peer'):
            tr.classify_peer(old+[extra],value()['inventory']['sessions'],{tr.peer_key(r) for r in old})
        summary=tr.classify_peer(old+[dict(extra,state='finish')],value()['inventory']['sessions'],
            {tr.peer_key(r) for r in old+[extra]})
        self.assertEqual(summary['oldFinish'],1);self.assertFalse(summary['ready'])

    def test_reserve_refuses_before_child_read_and_cleanup_is_recorded(self):
        waiter=self.waiter([table(peer_rows(value()))]);waiter.reader.bytes=tr.MAX_BYTES-tr.MAX_METADATA
        with self.assertRaisesRegex(ValueError,'reserve exhausted'):
            waiter.wait(lambda *args:value(),self.prove,initial=value())
        self.assertEqual(len(waiter.reader.records),1);waiter.close()
        self.assertTrue(waiter.report['cleanup']['stopped'])

    def test_late_successful_dut_read_does_not_accept_phase_timeout(self):
        waiter=self.waiter([table(peer_rows(value())),table(peer_rows(value()))])
        def read(*args):self.clock.now=181;return value()
        with self.assertRaisesRegex(TimeoutError,'DUT read exceeded'):
            waiter.wait(read,self.prove,initial=value())
        self.assertFalse(waiter.report['ready'])


class BoundedReadinessTransportTests(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix','real bounded snapshot reader requires POSIX')
    def test_real_reference_snapshot_stdin_records_then_semantics_and_repeat(self):
        from scale_state import ReferenceState
        from test_scale_state import ReadOnlyVM
        window=runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))
        semantic='0'*64+'  -\n'
        command='set -eu; for p in '+' '.join(window['CONFIGS'])+'; do uci export "$p" | sha256sum; done'
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);model=ReadOnlyVM(root);responses={}
            model.info['agent']['interfaces']['auditing']=None
            original=model.run
            def capture(label,cmd,data=b'',**kwargs):
                result=original(label,cmd,data,**kwargs)
                responses[json.dumps([cmd,hashlib.sha256(data).hexdigest()])]=result.stdout.decode()
                return result
            model.run=capture
            before=ReferenceState(model,500,1000,compact=True).read('fixture')
            responses[json.dumps([command,hashlib.sha256(b'').hexdigest()])]=semantic
            data_file=root/'responses.json';data_file.write_text(json.dumps(responses))
            child=root/'snapshot-child.py'
            child.write_text('import hashlib,json,pathlib,sys\n'
                'command=sys.argv[2]\n'
                'data=sys.stdin.buffer.read() if command=="ucode -" else b""\n'
                'key=json.dumps([command,hashlib.sha256(data).hexdigest()])\n'
                'sys.stdout.write(json.loads(pathlib.Path(sys.argv[1]).read_text())[key])\n')
            vm=VM(root);vm.ssh=[sys.executable,str(child),str(data_file)]
            # Real ReadCommands and bounded_command run every snapshot/process
            # child. Only their public synthetic reply bodies are fixtures.
            with patch.object(tr,'PeerSessionCapture',FakePeer):
                waiter=tr.TransitionReadiness(vm,'snapshot-contract')
                def read(reads,label):
                    value=ReferenceState(reads,500,1000,compact=True).read(label)
                    value['configSemantics']=reads.read(label+'-config-semantics',command).decode()
                    return value
                try:
                    for _ in range(2):
                        result=waiter.wait(read,lambda value:window['restored_firewall_proof'](before,value,semantic),peer=False)
                        self.assertEqual(result['inventory'],before['inventory'])
                    self.assertEqual(waiter.guest.read('after-snapshots',command),semantic.encode())
                    records=waiter.reader.records
                    self.assertEqual(len({row['label'] for row in records}),len(records))
                    inventories=[row for row in records if row.get('inputBytes')]
                    self.assertEqual(len(inventories),4)
                    self.assertEqual([row['guestLabel'].rsplit('-',1)[-1] for row in inventories],
                        ['daemons','platform','daemons','platform'])
                    self.assertTrue(all(row['exit']==0 and pathlib.Path(row['stdout']['path']).is_file() for row in records))
                    self.assertEqual(waiter.reader.deadline,waiter.wait_started+180)
                    with self.assertRaisesRegex(ValueError,'label/read bound'):
                        waiter.reader.read(records[0]['label'],vm.ssh+[command])
                finally:
                    waiter.close()
                    self.assertTrue(waiter.report['cleanup']['stopped'])

    @unittest.skipUnless(os.name=='posix','real bounded pipe runner requires POSIX')
    def test_real_read_child_output_cap_retains_prefix_and_reaps(self):
        with tempfile.TemporaryDirectory() as directory:
            vm=VM(pathlib.Path(directory));vm.ssh=[sys.executable,'-c','import os;os.write(1,b"x"*(2*1024*1024))']
            with patch.object(tr,'PeerSessionCapture',FakePeer):waiter=tr.TransitionReadiness(vm,'cap')
            with self.assertRaisesRegex(ValueError,'read incomplete'):waiter.guest.run('read','ignored')
            self.assertEqual(waiter.reader.records[0]['stdout']['bytes'],tr.MAX_GUEST_READ)
            self.assertTrue(waiter.reader.records[0]['outputLimit']);self.assertIsNone(waiter.reader.child)
            waiter.close();self.assertTrue(waiter.report['cleanup']['stopped'])


@unittest.skipUnless(os.name=='posix','real bounded snapshot reader requires POSIX')
class RestoredInterfaceAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name);self.cases=0
        self.addCleanup(self.temp.cleanup)

    def case(self, mutate=None, *, binder=False):
        from scale_state import ReferenceState, SNAPSHOTS
        from test_scale_state import ReadOnlyVM
        from test_boundary_cleanup import nft_fixture
        self.cases+=1;root=self.root/str(self.cases);root.mkdir()
        window=runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))
        model=ReadOnlyVM(root);model.info['agent']['interfaces']['auditing']=None
        model.kernel['nft']=nft_fixture();responses={};original=model.run
        def key(command,data=b''):return json.dumps([command,hashlib.sha256(data).hexdigest()])
        def capture(label,command,data=b'',**kwargs):
            result=original(label,command,data,**kwargs);responses[key(command,data)]=result.stdout.decode();return result
        model.run=capture;before=ReferenceState(model,500,1000,compact=True).read('fixture')
        semantic='0'*64+'  -\n'
        semantics='set -eu; for p in '+' '.join(window['CONFIGS'])+'; do uci export "$p" | sha256sum; done'
        responses[key(semantics)]=semantic
        agent_key=key('ubus -t 10 call bm.agent info {}');ready=responses[agent_key]
        audit=json.loads(ready);audit['interfaces']=dict(complete=False,auditing=dict(done=250,total=505))
        responses[agent_key]=json.dumps(audit)
        keys=dict(agent=agent_key,pppoe=key('ubus -t 10 call bm.pppoe info {}'),
            wanbind=key('ubus -t 10 call bm.wanbind info {}'),rules=key(SNAPSHOTS['rules']),nft=key(SNAPSHOTS['nft']),
            sessions=next(k for k in responses if 'bm.pppoe sessions' in k),
            assignments=next(k for k in responses if 'bm.wanbind assignments' in json.loads(k)[0]
                and '"offset": 0' in json.loads(k)[0]))
        if mutate:mutate(responses,keys)
        file=root/'responses.json';file.write_text(json.dumps(responses))
        child=root/'snapshot-child.py';child.write_text('import hashlib,json,pathlib,sys\n'
            'command=sys.argv[2]\n'
            'data=sys.stdin.buffer.read() if command=="ucode -" else b""\n'
            'key=json.dumps([command,hashlib.sha256(data).hexdigest()])\n'
            'sys.stdout.write(json.loads(pathlib.Path(sys.argv[1]).read_text())[key])\n')
        vm=VM(root);vm.ssh=[sys.executable,str(child),str(file)]
        with patch.object(tr,'PeerSessionCapture',FakePeer):waiter=tr.TransitionReadiness(vm,'audit-contract')
        self.addCleanup(waiter.close)
        def read(reads,label):
            value=ReferenceState(reads,500,1000,compact=True,
                interface_audit_total=window['RESTORED_INTERFACE_AUDIT_TOTAL'],
                binder_audit_total=505 if binder else None).read(label)
            value['configSemantics']=reads.read(label+'-config-semantics',semantics).decode();return value
        return waiter,before,responses,file,agent_key,ready,read,lambda v:window['restored_firewall_proof'](before,v,semantic,allow_reconnect=binder)

    def binder_case(self, change=None):
        def mutate(rows,keys):
            agent=json.loads(rows[keys['agent']]);agent['interfaces']=dict(complete=True,auditing=None)
            rows[keys['agent']]=json.dumps(agent)
            binder=json.loads(rows[keys['wanbind']])
            binder.update(read=False,complete=False,auditing=dict(done=250,total=505,sweep=0))
            if change:change(binder,rows,keys)
            rows[keys['wanbind']]=json.dumps(binder)
        return self.case(mutate,binder=True)

    def test_binder_audit_preserves_full_raw_state_before_pending_then_finishes(self):
        waiter,before,responses,file,_,_,read,prove=self.binder_case()
        binder_key=next(k for k in responses if json.loads(k)[0]=='ubus -t 10 call bm.wanbind info {}')
        def settle():
            self.assertEqual(len(waiter.reader.records),25)
            self.assertEqual(waiter.report['observations'][-1]['pendingStatus'],'reference binder audit pending: 250 of 505 sweep 0')
            pending=pathlib.Path(waiter.report['observations'][0]['dutReads'][0]['artifact']['path'])
            raw=json.loads(pending.read_text())
            self.assertEqual(raw['inventory'],before['inventory'])
            self.assertEqual(raw['infos']['wanbind']['auditing'],dict(done=250,total=505,sweep=0))
            binder=json.loads(responses[binder_key]);binder.update(read=True,complete=True,auditing=None)
            responses[binder_key]=json.dumps(binder);file.write_text(json.dumps(responses))
        with patch.object(waiter,'pause',side_effect=settle):result=waiter.wait(read,prove,peer=False)
        self.assertEqual(result['inventory'],before['inventory'])
        self.assertTrue(waiter.report['ready']);self.assertEqual(len(waiter.reader.records),50)
        self.assertEqual(waiter.reader.deadline,waiter.wait_started+180)

    def test_binder_audit_refuses_metadata_and_full_state_corruption_before_retry(self):
        changes=[lambda b,r,k:b.pop('auditing'),lambda b,r,k:b.update(read=True),
            lambda b,r,k:b.update(complete=True),lambda b,r,k:b.update(read=0),
            lambda b,r,k:b.update(auditing=None),lambda b,r,k:b.update(blind='unread'),
            lambda b,r,k:b['auditing'].update(done=True),lambda b,r,k:b['auditing'].update(done=-1),
            lambda b,r,k:b['auditing'].update(done=505),lambda b,r,k:b['auditing'].update(total=506),
            lambda b,r,k:b['auditing'].pop('sweep'),lambda b,r,k:b['auditing'].update(sweep=True),
            lambda b,r,k:b['auditing'].update(sweep=-1),lambda b,r,k:b['auditing'].update(foreign=0),
            lambda b,r,k:b['instances'][0].update(bound=999),lambda b,r,k:b['instances'][0].update(waiting=1),
            lambda b,r,k:r.update({k['rules']:r[k['rules']].replace('32766: from all lookup main','')}),
            lambda b,r,k:r.update({k['nft']:r[k['nft']]+'# foreign\n'}),
            lambda b,r,k:r.update({k['assignments']:r[k['assignments']].replace('"wanStatus": "bound"','"wanStatus": "error"',1)})]
        for change in changes:
            waiter,_,_,_,_,_,read,prove=self.binder_case(change)
            with self.subTest(change=change),patch.object(waiter,'pause',side_effect=AssertionError('invalid binder state retried')):
                with self.assertRaises(ValueError):waiter.wait(read,prove,peer=False)
            self.assertFalse(waiter.report['ready']);self.assertEqual(len(waiter.report['observations']),1)

    def test_persistent_binder_audit_has_one_deadline_and_ordinary_reader_refuses_it(self):
        from scale_state import ReferenceState
        from test_scale_state import ReadOnlyVM
        clock=Clock()
        with patch.object(tr.time,'monotonic',clock.monotonic):
            waiter,_,_,_,_,_,read,prove=self.binder_case()
            with patch.object(waiter,'pause',side_effect=lambda:setattr(clock,'now',180)):
                with self.assertRaises(TimeoutError):waiter.wait(read,prove,peer=False)
            self.assertFalse(waiter.report['ready']);self.assertEqual(waiter.reader.deadline,180)
        model=ReadOnlyVM(self.root);model.info['wanbind'].update(read=False,complete=False,auditing=dict(done=250,total=505,sweep=0))
        with self.assertRaises(PendingWorkload):ReferenceState(model,500,1000).read('ordinary-binder')

    def test_real_published_audit_reads_full_rows_and_kernel_then_becomes_complete(self):
        waiter,before,responses,file,key,ready,read,prove=self.case()
        pause=waiter.pause
        def settle():
            self.assertEqual(len(waiter.reader.records),25)
            self.assertEqual(waiter.report['observations'][-1]['pendingStatus'],'reference interface audit pending: 250 of 505')
            responses[key]=ready;file.write_text(json.dumps(responses));pause()
        with patch.object(waiter,'pause',side_effect=settle):result=waiter.wait(read,prove,peer=False)
        self.assertEqual(result['infos']['agent']['interfaces'],dict(complete=True,auditing=None))
        self.assertEqual(result['inventory'],before['inventory']);self.assertEqual(len(waiter.reader.records),50)
        self.assertEqual(waiter.reader.deadline,waiter.wait_started+180)
        pending=pathlib.Path(waiter.report['observations'][0]['dutReads'][0]['artifact']['path'])
        self.assertEqual(json.loads(pending.read_text())['infos']['agent']['interfaces'],
            dict(complete=False,auditing=dict(done=250,total=505)))

    def test_real_stalled_audit_times_out_without_acceptance_or_new_deadline(self):
        clock=Clock()
        with patch.object(tr.time,'monotonic',clock.monotonic):
            waiter,_,_,_,_,_,read,prove=self.case()
            with patch.object(waiter,'pause',side_effect=lambda:setattr(clock,'now',180)):
                with self.assertRaises(TimeoutError):waiter.wait(read,prove,peer=False)
            self.assertEqual(waiter.reader.deadline,180);self.assertEqual(waiter.report['elapsedSeconds'],180)
            self.assertFalse(waiter.report['ready']);self.assertEqual(len(waiter.reader.records),25)

    def test_actual_reader_rejects_adverse_metadata_protocol_rows_and_kernel_before_retry(self):
        def json_change(field,change):
            def mutate(rows,keys):
                row=json.loads(rows[keys[field]]);change(row);rows[keys[field]]=json.dumps(row)
            return mutate
        mutations=[
            json_change('agent',lambda v:v.update(interfaces=dict(complete=False,auditing=None))),
            json_change('agent',lambda v:v.update(interfaces=dict(complete=True,auditing=dict(done=250,total=505)))),
            json_change('agent',lambda v:v.update(interfaces=dict(complete=False,auditing=dict(done=True,total=505)))),
            json_change('agent',lambda v:v.update(interfaces=dict(complete=False,auditing=dict(done=-1,total=505)))),
            json_change('agent',lambda v:v.update(interfaces=dict(complete=False,auditing=dict(done=505,total=505)))),
            json_change('agent',lambda v:v.update(interfaces=dict(complete=False,auditing=dict(done=250,total=506)))),
            json_change('agent',lambda v:v.update(interfaces=dict(complete=False,auditing=dict(done=250)))),
            json_change('agent',lambda v:v.update(guard=dict(armed=True))),
            json_change('pppoe',lambda v:v.update(read=False)),
            json_change('wanbind',lambda v:v['instances'][0].update(bound=999,waiting=1)),
            json_change('sessions',lambda v:v['sessions'][1].update(ip=v['sessions'][0]['ip'])),
            json_change('sessions',lambda v:v['sessions'][0].update(status='unknown')),
            json_change('assignments',lambda v:v['assignments'][0].update(wanStatus='error')),
            json_change('assignments',lambda v:v['assignments'][0].update(mac='02:42:39:ff:ff:ff')),
            lambda rows,keys:rows.update({keys['rules']:rows[keys['rules']].replace('32766: from all lookup main','')}),
            lambda rows,keys:rows.update({keys['nft']:rows[keys['nft']]+'# foreign\n'}),
        ]
        for mutate in mutations:
            waiter,_,_,_,_,_,read,prove=self.case(mutate)
            with self.subTest(mutate=mutate),patch.object(waiter,'pause',side_effect=AssertionError('invalid state retried')):
                with self.assertRaises(ValueError):waiter.wait(read,prove,peer=False)
            self.assertFalse(waiter.report['ready']);self.assertEqual(len(waiter.report['observations']),1)

    def test_ordinary_reference_state_keeps_published_audit_unread(self):
        from scale_state import PendingWorkload, ReferenceState
        from test_scale_state import ReadOnlyVM
        model=ReadOnlyVM(self.root);model.info['agent']['interfaces']=dict(complete=False,auditing=dict(done=250,total=505))
        with self.assertRaisesRegex(PendingWorkload,'reference workload not fully read/bound'):
            ReferenceState(model,500,1000).read('ordinary')


if __name__=='__main__':unittest.main()
