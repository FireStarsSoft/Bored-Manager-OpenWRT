"""Offline recovery-only fences; no VM, network or foreign process contact."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

import recover_peer as r
import host_peer as h
import peer_profile as p

spec=importlib.util.spec_from_file_location('recover_peer_cli',pathlib.Path(__file__).with_name('recover-peer.py'))
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)


def write(path,value):
    path=pathlib.Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value));return path


def flags(**values):return dict(r.FLAGS,recoveryCase='failed-topology-host-recovery',**values)


class ScopeTests(unittest.TestCase):
    def test_flags_and_immutable_guest_process_source_geometry(self):
        r.recovery_flags(flags())
        for key in r.FLAGS:
            value=flags();value[key]=not value[key]
            with self.subTest(key=key),self.assertRaises(ValueError):r.recovery_flags(value)
        original=dict(guestBootId='old',hostIdentity={'boot':'host'},vmIdentity={'pid':1},
            originalConfig={'inode':3},originalModule={'inode':4},toolHashes={'source':'sha'})
        value=dict(original,private='/new',journalPath='/out/result.json',managedRollback={'activation':{},'descriptor':{}},workloadFlowArgv=[])
        r.validate_geometry(value,original,{},{},'/out/result.json','/new')
        for key in original:
            changed=copy.deepcopy(value);changed[key]='replacement'
            with self.subTest(key=key),self.assertRaises(ValueError):r.validate_geometry(changed,original,{},{},'/out/result.json','/new')

    def test_actual_normal_loaders_refuse_recovery_journal_even_with_historical_proofs(self):
        value=flags(schema=1,case=h.trial_case(h.CONFIG_TRIAL),trialMode=h.CONFIG_TRIAL,phase='rollback',
            state='recovery-closed',target='bm-scale-s500',ssh='127.0.0.1:2222',hostRestoreComplete=True,
            historicalSource={'sha256':'a'*64},workload={'patchedWorkloadVerified':True},recoveryPending=True)
        profile={'name':'bm-scale-s500'}
        with mock.patch.object(h,'scale_profile'),mock.patch.object(p,'_json',return_value=(value,{})):
            for loader in (p.restored_rollback_witness,p.load_managed_profile,p.load_rollback_profile,p.load_qualification):
                with self.subTest(loader=loader.__name__),self.assertRaises(ValueError):loader('journal','a'*64,profile)

    def test_final_save_failure_does_not_hide_primary_or_grant_host_completion(self):
        value=flags(error='primary restore error',hostRestoreComplete=True)
        helper=types.SimpleNamespace(save_report=mock.Mock(side_effect=OSError('disk full')))
        self.assertFalse(r.safe_publish(helper,'result',value))
        self.assertEqual(value['error'],'primary restore error');self.assertFalse(value['hostRestoreComplete'])
        self.assertIn('disk full',value['saveErrors'][0]);r.recovery_flags(value)


class MappingPolicyStageTests(unittest.TestCase):
    """Real stage/policy/journal checks with explicitly mocked local I/O fences."""
    def fixture(self,directory,configured=True):
        from mapping_policy import capture_witness
        from test_mapping_policy import policy_inputs
        root=pathlib.Path(directory);out=root/'out';out.mkdir()
        profile=dict(name='bm-scale-s500',role='scale',host='127.0.0.1',port=2222,
            purpose='offline recovery journal fixture',rigRoot=str(root/'rig'),
            identity=str(root/'id'),knownHosts=str(root/'known-hosts'))
        tools={'mapping_policy.py':hashlib.sha256((h.RIG/'mapping_policy.py').read_bytes()).hexdigest()}
        original=dict(managedProfile=True,trialMode=h.CONFIG_TRIAL,guestBootId='historical-guest',
            private=str(root/'old'),toolHashes=tools,initialPeer={'pid':56,'start':'124'},
            originalConfig=dict(device=1,inode=2,bytes=3,sha256='a'*64,mode=0o600,uid=0,gid=0),
            originalModule=dict(device=1,inode=3,bytes=4,sha256='b'*64,mode=0o644,uid=0,gid=0),
            slot=dict(device=1,inode=4,bytes=3,sha256='c'*64,mode=0o600,uid=0,gid=0))
        active=dict(inputs=dict(profile={},wireClients={'path':str(root/'wire.json')}),
            moduleRecord=copy.deepcopy(original['originalModule']),configRecord=copy.deepcopy(original['slot']),
            slotRecord=copy.deepcopy(original['originalConfig']),activePeer=copy.deepcopy(original['initialPeer']),events=[])
        if configured:
            info,manual,config=policy_inputs()
            witness=capture_witness(json.dumps(info),json.dumps(manual),config,config)
            for value in (original,active):
                value.update(mappingPolicy=copy.deepcopy(witness['context']),mappingPolicyWitness=copy.deepcopy(witness))
        loaded=dict(descriptor=original,report=active,pin={'path':'activation','sha256':'d'*64},descriptorPin={'sha256':'e'*64})
        # Windows cannot prove the production POSIX file/lease fences. This
        # portable layer mocks them; policy hashes/producer and validators are real.
        def read(path,maximum=32*1024**2):
            path=pathlib.Path(path);body=path.read_bytes()
            if len(body)>maximum:raise ValueError('mock local read exceeded its cap')
            row=path.stat()
            return body,dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),
                identity=dict(device=row.st_dev,inode=row.st_ino,size=len(body),uid=row.st_uid))
        def record(path):
            pin=read(path)[1];row=pathlib.Path(path).stat()
            return dict(pin,device=row.st_dev,inode=row.st_ino,mode=row.st_mode&0o777,uid=row.st_uid,gid=row.st_gid)
        helper=types.SimpleNamespace(**{name:getattr(h,name) for name in
            ('path_no_links','trial_case','CONFIG_TRIAL')},RIG=h.RIG,
            source_pins=lambda:copy.deepcopy(tools),save_report=write,file_record=record,read_file=read,
            process_start=lambda _:321)
        owner=r.Recovery(helper,p,profile,loaded,{}, {'sha256':'f'*64},root/'manifest.json','0'*64,{})
        def check(report,lease,initial=False):
            h.validate_journal(report,owner.descriptor,owner.descriptor_pin);r.recovery_flags(report)
        owner.check=mock.Mock(side_effect=check)
        return owner,out,original,active

    def stage(self,owner,out):
        with (out.parent/'lease').open('wb') as lease,mock.patch.object(p,'_helper',return_value=owner.h):
            return owner.stage(out,lease.fileno(),{})

    def test_configured_stage_propagates_canonical_policy_and_witness_to_real_validator(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,out,original,active=self.fixture(directory)
            descriptor,report=self.stage(owner,out)
            h.validate_journal(report,descriptor,report['descriptor'])
            with mock.patch.object(p,'_helper',return_value=owner.h):
                self.assertEqual(p._mapping_context(report,descriptor),original['mappingPolicy'])
            for key in ('mappingPolicy','mappingPolicyWitness'):
                self.assertEqual(report[key],original[key]);self.assertIsNot(report[key],original[key])
                self.assertIsNot(report[key],active[key])
            self.assertEqual(report['mappingPolicyWitness']['info']['raw'],original['mappingPolicyWitness']['info']['raw'])
            self.assertEqual(h.decode(owner.h.read_file(out/'result.json')[0]),report)
            self.assertEqual(descriptor['guestBootId'],'historical-guest')
            r.recovery_flags(report);self.assertTrue(report['recoveryPending'])
            self.assertFalse(report['hostRestoreComplete']);self.assertTrue(report['qualificationUnproven'])
            self.assertEqual(report['workload'],dict(pending=True,originalWorkloadRestored=False))

    def test_stage_refuses_missing_mismatched_or_tampered_sealed_policy_before_publication(self):
        for fault in ('report-context','descriptor-context','report-witness','descriptor-witness',
                      'context-drift','witness-drift','invalid-shared-witness','policy-source'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                owner,out,original,active=self.fixture(directory)
                if fault=='report-context':active.pop('mappingPolicy')
                elif fault=='descriptor-context':original.pop('mappingPolicy')
                elif fault=='report-witness':active.pop('mappingPolicyWitness')
                elif fault=='descriptor-witness':original.pop('mappingPolicyWitness')
                elif fault=='context-drift':active['mappingPolicy']['allocationPolicy']['remap']=False
                elif fault=='witness-drift':active['mappingPolicyWitness']['info']['raw']+=' '
                elif fault=='invalid-shared-witness':
                    for value in (original,active):value['mappingPolicyWitness']['info']['sha256']='0'*64
                else:original['toolHashes']['mapping_policy.py']='0'*64
                with self.assertRaises(ValueError):self.stage(owner,out)
                owner.check.assert_not_called();self.assertFalse((out/'result.json').exists())
                self.assertFalse(pathlib.Path(owner.profile['rigRoot'],'recovery').exists())

    def test_strict_stage_keeps_legacy_default_and_explicit_context_without_witness(self):
        from mapping_policy import strict_context
        for explicit in (False,True):
            with self.subTest(explicit=explicit),tempfile.TemporaryDirectory() as directory:
                owner,out,original,active=self.fixture(directory,configured=False)
                if explicit:
                    for value in (original,active):value['mappingPolicy']=strict_context()
                descriptor,report=self.stage(owner,out)
                h.validate_journal(report,descriptor,report['descriptor']);r.recovery_flags(report)
                self.assertEqual(p._mapping_context(report,descriptor),strict_context())
                self.assertEqual('mappingPolicy' in report,explicit)
                self.assertNotIn('mappingPolicyWitness',report)

    def test_staged_policy_or_recovery_flags_cannot_be_changed_before_original_validator(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,out,_,_=self.fixture(directory);descriptor,report=self.stage(owner,out)
            for field in ('mappingPolicy','mappingPolicyWitness'):
                changed=copy.deepcopy(report);changed.pop(field)
                with self.subTest(field=field),self.assertRaises(ValueError):h.validate_journal(changed,descriptor,report['descriptor'])
            changed=copy.deepcopy(report);changed['mappingPolicyWitness']['configAfter']+='changed'
            with self.assertRaises(ValueError):h.validate_journal(changed,descriptor,report['descriptor'])
            for field in r.FLAGS:
                changed=copy.deepcopy(report);changed[field]=not changed[field]
                with self.subTest(field=field),self.assertRaises(ValueError):r.recovery_flags(changed)


class MainTests(unittest.TestCase):
    def run_main(self,directory,mode='success',watchdog=False,controller='matching'):
        root=pathlib.Path(directory);events=[];held=[False];out=root/'out';private=root/'new-guard';private.mkdir()
        profile=dict(name='bm-scale-s500',rigRoot=str(root/'rig'),host='127.0.0.1',port=2222)
        loaded=dict(report={'inputs':{'profile':{}}},descriptor={},pin={})
        descriptor=dict(private=str(private),journalPath=str(out/'result.json'))
        pin=dict(path=str(private/'descriptor.json'),bytes=10,sha256='a'*64,
            identity={'device':1,'inode':2,'size':10,'uid':0})
        journal=flags(descriptor=pin,controller={'pid':123,'start':456},hostRestoreComplete=False,recoveryPending=True)
        class Reader:
            records=[];bytes=0;calls=0
            def close(self):
                self.calls+=1;events.append(('reader-close',held[0]))
                return {'stopped':self.calls>1,'pendingChildPid':777} if mode=='pending-reader' else {'stopped':True}
        reader=Reader()
        class Trial:
            def restore(self):
                events.append(('restore',held[0]))
                if mode=='restore-error':raise ValueError('primary original restore failed')
                journal.update(originalFileRestored=True,originalServerReady=True)
            def guard(self):events.append(('guard',held[0]))
            def close(self):events.append(('trial-close',held[0]))
        trial=Trial()
        def make_reader(*values,**options):
            self.assertEqual(options['seconds'],900);events.append(('reader-created',held[0]));return reader
        class Owner:
            seal={'controller':{'pid':123,'start':456}}
            def __init__(self,*values):self.report=journal;self.journal=out/'result.json';self.h=values[0];self.descriptor=descriptor
            def preflight(self,*values):events.append(('preflight',held[0]));return {}
            def stage(self,*values):return descriptor,journal
            def attach(self,*values):
                if controller=='seal-drift':journal['controller']={'pid':123,'start':457}
            def check_inputs(self,*values):events.append(('inputs',held[0]))
            def check(self,*values):events.append(('check',held[0]))
            def closing_check(self,*values):events.append(('closing',held[0]))
            def factory(self,*values):
                def create(*args):events.append(('trial-created',held[0]));return trial
                return create
        class Guard:
            def __init__(self,*values):self.private=private;self.child=None
            def disarm(self):
                events.append(('disarm',held[0]));write(private/'watchdog.json',dict(complete=True,exitReason='disarmed',fired=False))
                return dict(stopped=True,exit=0)
            def pending(self):events.append(('pending',held[0]));return dict(stopped=False,pid=888)
        def save(path,value):
            events.append(('save',held[0]))
            if mode=='save-before-restore' and value.get('watchdogArmed'):raise OSError('intent journal save failed')
            if mode=='restore-error' and value.get('error'):raise OSError('final disk full')
            write(path,value)
        def read(path,*values):return pathlib.Path(path).read_bytes(),{'path':str(path),'sha256':'b'*64}
        def popen(*args,**kwargs):
            events.append(('arm',held[0]))
            if mode not in ('delayed-arm','arm-timeout'):
                emit_ack()
            return types.SimpleNamespace(poll=lambda:None,pid=888)
        def emit_ack():
            events.append(('ack',held[0]));write(private/'watchdog.json',dict(schema=1,armed=mode!='arm-error',fired=False,
                complete=False,descriptor=pin,controller={'pid':123,'startTime':456}))
        virtual=[0.]
        def sleep(seconds):
            virtual[0]+=34 if mode=='delayed-arm' else 30
            if mode=='delayed-arm':emit_ack()
        wait=lambda *args:r.wait_watchdog_ack(*args,clock=lambda:virtual[0],sleep=sleep)
        @contextlib.contextmanager
        def lock(*values):
            held[0]=True;events.append(('lock',True))
            try:yield 9
            finally:events.append(('unlock',True));held[0]=False
        helper=types.SimpleNamespace(RIG=root/'old/source/rig',MAX_SECONDS=900,path_no_links=lambda value:pathlib.Path(value),
            scale_profile=mock.Mock(),pinned_json=lambda *args:(descriptor,pin) if args[0]=='descriptor' else ({},{}),
            BoundedConsole=mock.Mock(),ReadCommands=make_reader,WatchdogChild=Guard,
            read_file=read,decode=json.loads,save_report=save,process_start=lambda *_:456,
            watchdog=mock.Mock(return_value={'complete':True}))
        if mode=='watch-save-error':
            def failed_watchdog(*args,**kwargs):
                journal['watchdogRollbackError']='ValueError: primary parent-death restore failed'
                raise OSError('watchdog final publication failed')
            helper.watchdog.side_effect=failed_watchdog
        if watchdog:
            out.mkdir();write(out/'result.json',journal)
        argv=[item for key in ('profile','activation','activation-sha256','failed-topology','failed-topology-sha256',
            'controller-manifest','controller-manifest-sha256') for item in ('--'+key,key)]
        argv+=['--out',str(out),'--maintenance']
        if watchdog:argv+=['--watchdog','--descriptor','descriptor','--descriptor-sha256','a'*64,
            '--controller-pid','123','--controller-start','457' if controller!='matching' else '456']
        os_proxy=types.SimpleNamespace(name='posix',geteuid=lambda:0,getpid=lambda:123)
        with (mock.patch.object(cli,'os',os_proxy),mock.patch.object(cli,'controller_source',return_value=(root,{})),
              mock.patch.object(cli,'original_modules',return_value=(helper,types.SimpleNamespace(load_rollback_profile=lambda *args:loaded))),
              mock.patch.object(cli,'sha',return_value='c'*64),mock.patch.object(cli,'Recovery',Owner),
              mock.patch('rig_cases.load_profile',return_value=profile),mock.patch('rig_runner.target_lock',lock),
              mock.patch('rig_runner.verify_target_lock'),mock.patch.object(cli.subprocess,'Popen',side_effect=popen),
              mock.patch.object(cli,'wait_watchdog_ack',side_effect=wait),
              contextlib.redirect_stdout(io.StringIO()) as stdout):
            if watchdog and controller!='matching':
                with self.assertRaisesRegex(ValueError,'sealed recovery controller'):cli.main(argv)
                helper.watchdog.assert_not_called();return events,journal,{}
            code=cli.main(argv)
        receipt=private/'facade-watchdog-error.json'
        return events,journal,{'exit':code,'stdout':stdout.getvalue(),'helper':helper,
            'workerErrorReceipt':json.loads(receipt.read_bytes()) if receipt.exists() else None}

    def test_main_arms_before_restore_and_disposes_under_lease_with_unqualified_result(self):
        with tempfile.TemporaryDirectory() as directory:events,journal,got=self.run_main(directory)
        self.assertEqual(got['exit'],0);self.assertTrue(journal['hostRestoreComplete']);r.recovery_flags(journal)
        self.assertLess(events.index(('arm',True)),events.index(('restore',True)))
        self.assertLess(events.index(('disarm',True)),events.index(('unlock',True)))
        self.assertTrue(journal['watchdog']['helperOnly']);self.assertTrue(journal['recoveryPending'])

    def test_arm_or_intent_save_failure_never_restores_and_keeps_guard_pending(self):
        for mode in ('arm-error','save-before-restore'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as directory:
                events,journal,got=self.run_main(directory,mode)
                self.assertEqual(got['exit'],1);self.assertNotIn(('restore',True),events)
                self.assertNotIn(('disarm',True),events);self.assertIn(('pending',True),events);r.recovery_flags(journal)

    def test_primary_restore_error_survives_final_save_failure_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:events,journal,got=self.run_main(directory,'restore-error')
        self.assertEqual(got['exit'],1);self.assertIn('primary original restore failed',journal['error'])
        self.assertTrue(journal['saveErrors']);self.assertIn(('trial-close',True),events)
        self.assertIn(('reader-close',True),events);self.assertNotIn(('disarm',True),events)

    def test_pending_owned_reader_retried_before_unlock_without_disarm(self):
        with tempfile.TemporaryDirectory() as directory:events,journal,got=self.run_main(directory,'pending-reader')
        self.assertEqual(events.count(('reader-close',True)),2);self.assertEqual(got['exit'],1)
        self.assertTrue(journal['childCleanupBeforeUnlock']['stopped']);self.assertFalse(journal['ownedChildrenPending'])
        self.assertNotIn(('disarm',True),events);self.assertTrue(journal['cleanupErrors'])

    def test_worker_controller_argument_or_seal_drift_refuses_before_arm(self):
        for mismatch in ('args-drift','seal-drift'):
            with self.subTest(mismatch=mismatch),tempfile.TemporaryDirectory() as directory:
                self.run_main(directory,watchdog=True,controller=mismatch)

    def test_worker_publication_error_preserves_original_watchdog_restore_error(self):
        with tempfile.TemporaryDirectory() as directory:_,journal,got=self.run_main(directory,'watch-save-error',watchdog=True)
        self.assertEqual(got['exit'],1);self.assertIn('primary parent-death restore failed',journal['watchdogRollbackError'])
        self.assertNotIn('watchdogFacadeError',journal)
        self.assertIn('watchdog final publication failed',got['workerErrorReceipt']['watchdogFacadeError']);r.recovery_flags(journal)
        self.assertFalse(journal['hostRestoreComplete']);self.assertTrue(journal['recoveryPending'])

    def test_delayed_source_startup_ack_precedes_restore_and_restore_budget_creation(self):
        with tempfile.TemporaryDirectory() as directory:events,journal,got=self.run_main(directory,'delayed-arm')
        self.assertEqual(got['exit'],0);self.assertEqual(journal['watchdogStartup']['maxSeconds'],90)
        self.assertEqual(journal['watchdogStartup']['elapsedSeconds'],34)
        self.assertTrue(journal['watchdogStartup']['acknowledged'])
        self.assertLess(events.index(('ack',True)),events.index(('reader-created',True)))
        self.assertLess(events.index(('ack',True)),events.index(('trial-created',True)))
        self.assertLess(events.index(('ack',True)),events.index(('restore',True)))

    def test_startup_timeout_has_primary_error_and_pending_child_without_restore(self):
        with tempfile.TemporaryDirectory() as directory:events,journal,got=self.run_main(directory,'arm-timeout')
        self.assertEqual(got['exit'],1);self.assertIn('startup acknowledgement timed out',journal['error'])
        self.assertFalse(journal['watchdogStartup']['acknowledged']);self.assertFalse(journal['watchdogPending']['stopped'])
        self.assertNotIn(('restore',True),events);self.assertNotIn(('trial-close',True),events)


class StartupTests(unittest.TestCase):
    def fixture(self,directory):
        private=pathlib.Path(directory);pin=dict(path=str(private/'descriptor.json'),bytes=10,sha256='a'*64,
            identity=dict(device=1,inode=2,size=10,uid=0))
        controller=dict(pid=123,startTime=456);value=dict(schema=1,armed=True,fired=False,complete=False,descriptor=pin,controller=controller)
        child=mock.Mock(pid=777);child.poll.return_value=None
        guard=types.SimpleNamespace(private=private,child=child)
        helper=types.SimpleNamespace(decode=json.loads,read_file=lambda path,*_: (path.read_bytes(),{'path':str(path)}))
        return pin,controller,value,guard,helper

    def test_timeout_is_bounded_and_exit_refuses_without_reading_missing_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            pin,controller,ack,guard,helper=self.fixture(directory);virtual=[0.];report={}
            def sleep(seconds):virtual[0]+=seconds
            with self.assertRaises(TimeoutError):r.wait_watchdog_ack(helper,guard,pin,controller,report,seconds=1,clock=lambda:virtual[0],sleep=sleep)
            self.assertLessEqual(virtual[0],1.1);self.assertFalse(report['watchdogStartup']['acknowledged'])
            guard.child.poll.return_value=1
            with self.assertRaisesRegex(ValueError,'exited before arming'):
                r.wait_watchdog_ack(helper,guard,pin,controller,{},clock=lambda:0,sleep=lambda _:self.fail('sleep after exit'))

    def test_wrong_descriptor_controller_or_state_and_malformed_receipts_refuse(self):
        for field in ('sha256','identity','bytes','path','controller','fired','complete','armed','malformed','array'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as directory:
                pin,controller,ack,guard,helper=self.fixture(directory);ack=copy.deepcopy(ack)
                if field in ('sha256','identity','bytes','path'):ack['descriptor'][field]='wrong'
                elif field=='controller':ack[field]['startTime']+=1
                elif field not in ('malformed','array'):ack[field]=not ack[field]
                path=guard.private/'watchdog.json'
                path.write_bytes(b'{' if field=='malformed' else json.dumps([] if field=='array' else ack).encode())
                report={}
                with self.assertRaises(ValueError):r.wait_watchdog_ack(helper,guard,pin,controller,report,clock=lambda:0)
                self.assertFalse(report['watchdogStartup']['acknowledged'])

    def test_exit_during_read_and_ack_read_crossing_deadline_refuse(self):
        for mode in ('exit','deadline'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as directory:
                pin,controller,ack,guard,helper=self.fixture(directory);write(guard.private/'watchdog.json',ack)
                virtual=[0.];read=helper.read_file
                def reading(*args):
                    result=read(*args)
                    if mode=='exit':guard.child.poll.return_value=1
                    else:virtual[0]=90
                    return result
                helper.read_file=reading;report={}
                with self.assertRaises((ValueError,TimeoutError)):
                    r.wait_watchdog_ack(helper,guard,pin,controller,report,clock=lambda:virtual[0])
                self.assertFalse(report['watchdogStartup']['acknowledged'])

    def test_unread_receipt_and_invalid_wait_budget_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            pin,controller,ack,guard,helper=self.fixture(directory);write(guard.private/'watchdog.json',ack)
            helper.read_file=mock.Mock(side_effect=OSError('unread receipt'))
            with self.assertRaisesRegex(OSError,'unread receipt'):r.wait_watchdog_ack(helper,guard,pin,controller,{},clock=lambda:0)
            for seconds in (0,91,float('nan'),True):
                with self.subTest(seconds=seconds),self.assertRaises(ValueError):
                    r.wait_watchdog_ack(helper,guard,pin,controller,{},seconds=seconds)

    def test_actual_parent_publication_between_worker_read_and_write_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            private=pathlib.Path(directory);journal=private/'result.json'
            historical=flags(controller={'pid':123,'start':456},descriptor={'sha256':'a'*64},events=[{'state':'historical'}])
            write(journal,historical);published=dict(historical,error='TimeoutError: primary startup timeout',state='recovery-closed')
            final=[]
            def check(latest):
                r.recovery_flags(latest)
                # Parent publishes after the worker read, before its publication.
                write(journal,published);final.append(journal.read_bytes())
            helper=types.SimpleNamespace(read_file=lambda path,*_: (pathlib.Path(path).read_bytes(),{'path':str(path)}),
                decode=json.loads,path_no_links=lambda path:pathlib.Path(path))
            owner=types.SimpleNamespace(h=helper,journal=journal,descriptor={'private':str(private)},report=historical,check_inputs=check)
            got=r.publish_watchdog_failure(owner,ValueError('worker controller is not alive before arming'))
            self.assertTrue(got['published']);self.assertEqual(journal.read_bytes(),final[0])
            receipt=json.loads((private/'facade-watchdog-error.json').read_bytes());r.recovery_flags(receipt)
            self.assertIn('worker controller',receipt['watchdogFacadeError']);self.assertFalse(receipt['hostRestoreComplete'])
            self.assertIn('primary startup timeout',json.loads(journal.read_bytes())['error'])

    def test_invalid_or_changed_worker_refresh_refuses_receipt_without_overwrite(self):
        for mode in ('unread','events','controller','flags'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as directory:
                private=pathlib.Path(directory);journal=private/'result.json';initial=flags(controller={'pid':123},events=[])
                changed=copy.deepcopy(initial)
                if mode=='events':changed['events']=[{'state':'unknown'}]
                elif mode=='controller':changed['controller']['pid']=999
                elif mode=='flags':changed['complete']=True
                write(journal,changed)
                if mode=='unread':journal.write_bytes(b'{')
                before=journal.read_bytes()
                helper=types.SimpleNamespace(read_file=lambda path,*_: (pathlib.Path(path).read_bytes(),{}),decode=json.loads,
                    path_no_links=lambda path:pathlib.Path(path))
                owner=types.SimpleNamespace(h=helper,journal=journal,descriptor={'private':str(private)},report=initial,check_inputs=r.recovery_flags)
                result=r.publish_watchdog_failure(owner,OSError('worker error'))
                self.assertFalse(result['published']);self.assertTrue(result['recoveryPending'])
                self.assertEqual(journal.read_bytes(),before);self.assertFalse((private/'facade-watchdog-error.json').exists())


@unittest.skipUnless(os.name=='posix','real staged file exchange, lease and descriptor fixtures require POSIX')
class RealRestoreTests(unittest.TestCase):
    @contextlib.contextmanager
    def staged(self,directory,configured=False):
        from test_peer_profile import managed_fixture,configured_fixture,json_file
        from rig_runner import target_lock
        with (configured_fixture if configured else managed_fixture)(directory) as f,contextlib.ExitStack() as stack:
            if configured:
                stack.enter_context(mock.patch.object(h,'source_pins',return_value=f['descriptor']['toolHashes']))
                stack.enter_context(mock.patch.object(h,'RIG',f['sourceRig']))
                stack.enter_context(mock.patch('rig_cases.RIG',f['sourceRig']))
            loaded=p.load_rollback_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
            root=pathlib.Path(directory);manifest=write(root/'source-hashes.json',{'rig/core.py':'a'*64})
            failed=dict(schema=1,case='topology-window',target=f['profile']['name'],ssh='127.0.0.1:2222',complete=False,
                finishedAt='closed',error='serial failure',peerProfile=loaded['pin'],inputsUnchanged=True,
                kit={'recoveryIdentity':dict(hostIdentity=loaded['descriptor']['hostIdentity'],vmIdentity=loaded['descriptor']['vmIdentity'])})
            failed_pin=json_file(root/'failed.json',failed)
            owner=r.Recovery(h,p,f['profile'],loaded,failed,failed_pin,manifest,r.sha(manifest),{})
            with mock.patch.object(h,'controller_alive',return_value=False),mock.patch('topology_owned_boot.verify_recovery_generation'),target_lock(f['profile']) as lease:
                out=root/'new-recovery';out.mkdir();descriptor,journal=owner.stage(out,lease,owner.old_guard())
                yield f,owner,lease,descriptor,journal

    def test_real_stage_geometry_history_and_loader_refusal(self):
        with tempfile.TemporaryDirectory() as directory,self.staged(directory) as (f,owner,lease,descriptor,journal):
            owner.check(journal,lease);r.recovery_flags(journal)
            self.assertEqual(descriptor['guestBootId'],f['descriptor']['guestBootId'])
            self.assertEqual(journal['events'],f['report']['events'])
            self.assertEqual(journal['workload'],{'pending':True,'originalWorkloadRestored':False})
            self.assertEqual(journal['historicalSource'],f['activationPin']);self.assertTrue(journal['qualificationUnproven'])
            h.validate_descriptor(descriptor,journal['descriptor'],f['profile'],f['report']['inputs']['profile'])
            p.validate_rollback_descriptor(descriptor,journal['descriptor'],f['profile'],f['report']['inputs']['profile'])
            digest=h.read_file(owner.journal)[1]['sha256']
            with self.assertRaises(ValueError):p.restored_rollback_witness(str(owner.journal),digest,f['profile'])

    def test_real_factory_restores_original_inode_and_retains_false_qualification(self):
        with tempfile.TemporaryDirectory() as directory,self.staged(directory) as (f,owner,lease,descriptor,journal):
            reader=types.SimpleNamespace(records=[],bytes=0)
            trial=owner.factory(lease)(f['profile'],descriptor,journal,reader,lambda:h.save_report(owner.journal,journal))
            trial.stop_active=mock.Mock(side_effect=lambda:journal.update(activePeer=None))
            trial.start=mock.Mock(side_effect=lambda _:journal.update(activePeer=f['report']['activePeer']))
            trial.readiness=mock.Mock() # synthetic external peer readiness only
            try:trial.restore();trial.restore()
            finally:trial.close()
            self.assertTrue(h.same_object(h.file_record(trial.swap_file),descriptor['originalConfig']))
            self.assertTrue(journal['hostRestoreComplete']);self.assertTrue(journal['recoveryPending']);r.recovery_flags(journal)
            self.assertEqual(trial.stop_active.call_count,1);self.assertEqual(trial.start.call_count,1)

    def test_configured_real_stage_retains_policy_through_atomic_restore_without_guest_grant(self):
        with tempfile.TemporaryDirectory() as directory,self.staged(directory,configured=True) as (f,owner,lease,descriptor,journal):
            h.validate_journal(journal,descriptor,journal['descriptor']);owner.check(journal,lease)
            self.assertEqual(journal['mappingPolicy'],f['context'])
            self.assertEqual(journal['mappingPolicyWitness'],f['descriptor']['mappingPolicyWitness'])
            self.assertEqual(descriptor['guestBootId'],f['descriptor']['guestBootId'])
            trial=owner.factory(lease)(f['profile'],descriptor,journal,types.SimpleNamespace(records=[],bytes=0),
                lambda:h.save_report(owner.journal,journal))
            trial.stop_active=mock.Mock(side_effect=lambda:journal.update(activePeer=None))
            trial.start=mock.Mock(side_effect=lambda _:journal.update(activePeer=f['report']['activePeer']))
            trial.readiness=mock.Mock() # external peer transport is not exercised
            try:trial.restore()
            finally:trial.close()
            self.assertTrue(h.same_object(h.file_record(trial.swap_file),descriptor['originalConfig']))
            self.assertTrue(journal['hostRestoreComplete']);self.assertTrue(journal['recoveryPending'])
            h.validate_journal(journal,descriptor,journal['descriptor']);r.recovery_flags(journal)
            self.assertEqual(journal['mappingPolicyWitness'],f['descriptor']['mappingPolicyWitness'])
            pin=h.read_file(owner.journal)[1]
            with self.assertRaises(ValueError):p.restored_rollback_witness(pin['path'],pin['sha256'],f['profile'])

    def test_source_lease_process_journal_and_descriptor_drift_fail_before_actions(self):
        for fault in ('source','lock','controller','descriptor','child','module-record','active-peer'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory,self.staged(directory) as (f,owner,lease,descriptor,journal):
                if fault=='source':owner.manifest.write_text('changed')
                elif fault=='lock':owner.seal['lock']['inode']+=1
                elif fault=='controller':journal['controller']['start']+=1
                elif fault=='descriptor':pathlib.Path(descriptor['private'],'descriptor.json').write_text('{}')
                elif fault=='child':journal['activeWorkloadChild']={'pid':777}
                elif fault=='module-record':journal['moduleRecord']['inode']+=1
                else:journal['activePeer']={'pid':999,'start':'999'}
                with self.assertRaises(ValueError):owner.factory(lease)(f['profile'],descriptor,journal,mock.Mock(),lambda:None)

    def test_attach_rejects_changed_controller_before_worker_arm(self):
        with tempfile.TemporaryDirectory() as directory,self.staged(directory) as (f,owner,lease,descriptor,journal):
            journal['controller']['start']+=1
            with self.assertRaisesRegex(ValueError,'sealed recovery controller'):
                owner.attach(descriptor,h.read_file(journal['descriptor']['path'])[1],journal)

    def test_real_sealed_worker_error_receipt_preserves_newer_parent_failure(self):
        with tempfile.TemporaryDirectory() as directory,self.staged(directory) as (f,owner,lease,descriptor,journal):
            parent=copy.deepcopy(journal);parent.update(error='TimeoutError: primary startup timeout',state='recovery-closed')
            check=owner.check_inputs
            def publish_parent(latest):
                check(latest);h.save_report(owner.journal,parent)
            owner.check_inputs=publish_parent
            result=r.publish_watchdog_failure(owner,ValueError('controller is not alive before arming'))
            self.assertTrue(result['published']);self.assertEqual(h.decode(h.read_file(owner.journal)[0]),parent)
            raw=h.decode(h.read_file(pathlib.Path(descriptor['private'])/'facade-watchdog-error.json')[0]);r.recovery_flags(raw)
            self.assertEqual(raw['descriptor'],journal['descriptor']);self.assertEqual(raw['recoverySeal'],journal['recoverySeal'])

    def test_original_controller_pid_start_reuse_and_dead_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            proc=pathlib.Path(directory);row=proc/'500/stat';row.parent.mkdir()
            row.write_text('500 (owned controller) '+' '.join(['S']+['0']*18+['123']))
            self.assertTrue(h.controller_alive(500,123,proc));self.assertFalse(h.controller_alive(500,124,proc))
            row.write_text(row.read_text().replace(') S',') Z'))
            self.assertFalse(h.controller_alive(500,123,proc));row.unlink();self.assertFalse(h.controller_alive(500,123,proc))

    def test_original_dead_parent_watchdog_uses_sealed_factory_and_never_qualifies_workload(self):
        from rig_runner import verify_target_lock
        with tempfile.TemporaryDirectory() as directory,self.staged(directory) as (f,owner,lease,descriptor,journal):
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value={'stopped':True}
            restores=[]
            def factory(*values):
                trial=owner.factory(lease)(*values)
                trial.stop_active=mock.Mock(side_effect=lambda:trial.report.update(activePeer=None))
                trial.start=mock.Mock(side_effect=lambda _:trial.report.update(activePeer=f['report']['activePeer']))
                real=trial.restore
                def restore():restores.append(True);real()
                trial.restore=restore;return trial
            # Transport/process observations are synthetic; journal validators,
            # inode exchange/retirement, original watchdog and save are real.
            armed=[False]
            def alive(pid,start):
                if pid==journal['controller']['pid'] and not armed[0]:armed[0]=True;return True
                return False
            with mock.patch.object(h,'controller_alive',side_effect=alive),mock.patch.object(h,'ReadCommands',return_value=reader):
                result=h.watchdog(f['profile'],f['report']['inputs']['profile'],descriptor,journal['descriptor'],
                    journal['controller']['pid'],journal['controller']['start'],lock=lambda _:contextlib.nullcontext(lease),factory=factory)
            self.assertEqual(restores,[True]);self.assertTrue(result['fired']);self.assertTrue(result['complete'])
            durable=h.decode(h.read_file(owner.journal)[0]);r.recovery_flags(durable)
            self.assertTrue(durable['hostRestoreComplete']);self.assertTrue(durable['recoveryPending'])
            verify_target_lock(f['profile'],lease)


if __name__=='__main__':unittest.main()
