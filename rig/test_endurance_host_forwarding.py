"""Controlled host-context lifecycle tests; no iptables, VM or packets."""
import contextlib
import copy
import hashlib
import json
import os
import pathlib
import runpy
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import Mock, patch, create_autospec

from lab_session import LabSession

import endurance_host_forwarding as e
import test_host_bridge_firewall as fixtures

WINDOW=runpy.run_path(str(pathlib.Path(__file__).with_name('endurance-window.py')))
SOURCES={'endurance_host_forwarding.py':'a'*64}
PROVIDERS={name:{'provider':name} for name in ('ip','iptables','iptables-save','nft')}
BOOT='12345678-1234-1234-1234-123456789abc'


class EnduranceHostForwardingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name);self.calls=[];self.phases=[];self.scopes=[];self.guest_sessions=[];self.guest_deadline_seconds=180
        self.state=fixtures.context();self.before=copy.deepcopy(self.state)
        self.profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222)
        self.inputs=dict(request=dict(executionHold=False,sourceHashes=SOURCES,providers=PROVIDERS),
            pin={},forwarding={'guestBootId':BOOT},forwardingPin={},observation=dict(before=self.before),
            pythonPin=dict(path=str(pathlib.Path(sys.executable).resolve())))
        self.host_pending=False;self.failure_after=None;self.restore_fails=False;self.child_pending=False
        self.child_exit=0;self.child_error=False;self.business_hook=None
        self.real_bounded_command=e.decision_session.bounded_command
        owner=self
        class Operation:
            write=fixtures.h.Operation.write
            require_budget=fixtures.h.Operation.require_budget
            def __init__(self,profile,out,report,forwarding,pin,lease):
                owner.assertEqual(lease,77);owner.phases.append(pathlib.Path(out).name)
                self.out,self.report=pathlib.Path(out),report;self.sources=SOURCES;self.host={}
                self.reader=types.SimpleNamespace(deadline=time.monotonic()+owner.guest_deadline_seconds,tools={},bytes=0,records=[])
                self.reader.tool=lambda name:self.reader.tools.setdefault(name,PROVIDERS[name])
                self.reader.close=lambda:dict(stopped=not(owner.host_pending and self.out.name=='enable'),
                    pendingChildPid=42 if owner.host_pending and self.out.name=='enable' else None)
                self.samples=[];self.vm=create_autospec(LabSession,instance=True)
                self.vm.run.return_value=subprocess.CompletedProcess([],0,stdout=('bm-scale-s500\n'+BOOT+'\n').encode(),stderr=b'')
                owner.guest_sessions.append(self.vm)
            def save(self):e.save_report(self.out/'result.json',self.report)
            def guard(self):pass
            def snapshot(self):
                self.reader.records.append(dict(finishedAtNs=time.time_ns(),exit=0,timedOut=False,outputLimit=False))
                value=copy.deepcopy(owner.state);value['nft']=fixtures.nft_for_filter(value['filter'])
                self.samples.append(value['readLengths']);return value
            def command(self,label,tool,args,cap):
                action='insert' if '-I' in args else 'delete';bridge=args[args.index('-i')+1]
                owner.calls.append((action,bridge,list(args)))
                self.reader.records.append(dict(finishedAtNs=time.time_ns(),exit=0,timedOut=False,outputLimit=False))
                if action=='delete' and owner.restore_fails:raise ValueError('controlled restore unknown')
                row=['-A','FORWARD',*fixtures.h.rule(bridge,fixtures.C)]
                if action=='insert':owner.state['filter'].insert(4,row)
                else:owner.state['filter'].remove(row)
                if owner.failure_after==bridge and action=='insert':raise ValueError('controlled partial enable')
                return b''
        @contextlib.contextmanager
        def scope(seconds,role,*,cleanup_seconds):
            owner.scopes.append((seconds,cleanup_seconds));yield
        self.addCleanup(patch.stopall)
        patch.dict(e.CORE,Operation=Operation,scale_profile=lambda unused:None,validate_forwarding=lambda *a:None).start()
        patch.object(e,'source_hashes',return_value=SOURCES).start()
        patch.object(e,'verify_target_lock',side_effect=lambda profile,fd:self.assertEqual(fd,77)).start()
        patch.object(e.ForwardingContext,'verify_inputs',lambda unused:None).start()
        patch.object(e,'PROCESS_SCOPE',scope).start()
        patch.object(e.secrets,'token_hex',return_value='a'*32).start()
        patch.object(e,'plan_case',side_effect=lambda kind,profile,options,raw:self.plan(kind)).start()
        patch.object(e,'run_case',side_effect=self.case).start()
        patch.object(e.decision_session,'bounded_command',side_effect=self.command).start()

    def plan(self,kind='forwarding'):
        return dict(case=kind,mode='maintenance',timeoutSeconds=1800,argv=[sys.executable,'controlled-frozen-business.py'])

    def context(self):return e.ForwardingContext(self.inputs,self.profile,77,self.root/'host')

    def command(self,argv,**kwargs):
        self.assertEqual(os.environ['RIG_TARGET'],'vm');self.assertEqual(os.environ['RIG_MODE'],'maintenance')
        self.assertLessEqual(kwargs['timeout'],1800)
        record=kwargs['record'];record.update(state='finished',exit=self.child_exit,
            cleanup=dict(stopped=not self.child_pending,pendingPid=42 if self.child_pending else None),pid=42)
        for name in ('stdout','stderr'):
            p=kwargs['out_dir']/('business.'+name);p.write_bytes(b'controlled '+name.encode())
            record[name]=dict(path=str(p),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),truncated=False)
        kwargs['on_record'](record)
        if self.business_hook:self.business_hook()
        if self.child_exit:raise ValueError('controlled native exit1')
        if self.child_error:raise TimeoutError('controlled business timeout')
        return dict(stdout=b'controlled stdout',stderr=b'controlled stderr',record=record)

    def case(self,plan,profile,directory,options,*,executor,lock_descriptor):
        self.assertEqual(lock_descriptor,77);directory.mkdir()
        try:
            code=executor(plan['argv'],directory/'stdout.log',directory/'stderr.log',plan['timeoutSeconds'],'maintenance','scale')
            return dict(complete=code==0,finishedAt='actual-controlled-end',exitCode=code,
                sourceUnchanged=True,profileUnchanged=True,inputsUnchanged=True)
        except Exception as error:
            return dict(complete=False,finishedAt='actual-controlled-end',exitCode=None,error=str(error))

    def test_exact_original_four_rules_reverse_restore_and_parent_lease(self):
        ctx=self.context();result=ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(result['complete']);self.assertTrue(ctx.row['complete']);self.assertTrue(ctx.row['restored'])
        self.assertEqual(self.phases,['observe','enable','restore'])
        self.assertEqual([(a,b) for a,b,_ in self.calls],
            [('insert',b) for b in e.BRIDGES]+[('delete',b) for b in reversed(e.BRIDGES)])
        for action,bridge,args in self.calls:
            prefix=['-w','5','-t','filter',*(['-I','FORWARD','1'] if action=='insert' else ['-D','FORWARD'])]
            self.assertEqual(args,[*prefix,*fixtures.h.rule(bridge,fixtures.C)])
        self.assertEqual(self.state['filter'],self.before['filter'])
        self.assertEqual([cleanup for _,cleanup in self.scopes],[5,5,3,5,1])
        self.assertLessEqual(sum(seconds+cleanup for seconds,cleanup in self.scopes),2365)

    def test_guest_identity_matches_actual_lab_session_run_signature_and_remaining_budget(self):
        self.guest_deadline_seconds=2
        self.context().run(self.plan(),self.root/'case',{})
        self.assertEqual(len(self.guest_sessions),3)
        for vm in self.guest_sessions:
            vm.read.assert_not_called()
            self.assertEqual(vm.run.call_count,2)
            for call in vm.run.call_args_list:
                self.assertIn(call.args[0],('endurance-host-guest-identity','endurance-host-guest-closing'))
                self.assertEqual(call.args[1],'/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id')
                self.assertGreater(call.kwargs['timeout'],0);self.assertLessEqual(call.kwargs['timeout'],2)

    def test_partial_enable_skips_business_and_restores_exact_attempted_prefix(self):
        self.failure_after=e.BRIDGES[1];ctx=self.context()
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertFalse(ctx.row['child']['started']);self.assertTrue(ctx.row['restored'])
        self.assertEqual([(a,b) for a,b,_ in self.calls],
            [('insert',b) for b in e.BRIDGES[:2]]+[('delete',b) for b in reversed(e.BRIDGES[:2])])
        self.assertFalse(ctx.row['complete'])

    def test_closed_business_failure_and_timeout_both_restore_then_stop(self):
        for timeout in (False,True):
            with self.subTest(timeout=timeout):
                self.calls.clear();self.phases.clear();self.child_exit=0 if timeout else 1;self.child_error=timeout
                ctx=self.context()
                with self.assertRaises(ValueError):ctx.run(self.plan('dhcp-renew'),self.root/'case',{})
                self.assertTrue(ctx.row['child']['started'])
                self.assertTrue(ctx.row['restored']);self.assertFalse(ctx.row['complete'])
                self.assertEqual(self.state['filter'],self.before['filter'])
                # Separate owned evidence for each controlled activity.
                import shutil
                shutil.rmtree(self.root/'host');shutil.rmtree(self.root/'case')

    def test_unknown_business_child_does_not_strand_known_host_rules(self):
        self.child_pending=True;ctx=self.context()
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertFalse(ctx.row['child']['closed']);self.assertTrue(ctx.row['ownedRulesRestored'])
        self.assertFalse(ctx.row['complete']);self.assertEqual(self.state['filter'],self.before['filter'])

    def test_unknown_host_mutator_blocks_racing_inverse(self):
        self.host_pending=True;ctx=self.context()
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(ctx.row['manualFallbackRequired']);self.assertFalse(ctx.row['restored'])
        self.assertFalse(any(a=='delete' for a,_,_ in self.calls));self.assertFalse(ctx.row['complete'])

    def test_restore_failure_retains_journal_and_never_claims_clean_or_cap_pass(self):
        self.restore_fails=True;ctx=self.context()
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(ctx.row['manualFallbackRequired']);self.assertFalse(ctx.row['restored'])
        self.assertFalse(ctx.row['complete']);self.assertIn('restoreError',ctx.row)
        self.assertEqual(len(ctx.enable['journal']),4)

    def test_foreign_rule_is_preserved_while_owned_rules_removed_acceptance_fails(self):
        foreign=['-A','DOCKER-USER','-s','192.0.2.1/32','-j','ACCEPT']
        self.business_hook=lambda:self.state['filter'].append(foreign)
        ctx=self.context()
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(ctx.row['ownedRulesRestored']);self.assertFalse(ctx.row['protectedBaselineUnchanged'])
        self.assertIn(foreign,self.state['filter']);self.assertFalse(ctx.row['complete'])
        self.assertFalse(fixtures.h.own_rows(self.state['filter'],fixtures.C))

    def test_expired_shared_budget_refuses_before_host_enable(self):
        ctx=self.context();ctx.deadline=time.monotonic()+1
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertEqual(self.calls,[]);self.assertFalse(ctx.row['complete'])

    def test_unknown_case_or_changed_business_plan_refuses_without_mutation(self):
        for plan in (self.plan('latency'),{**self.plan(),'argv':['iptables','-F']}):
            with self.subTest(plan=plan),self.assertRaises(ValueError):self.context().run(plan,self.root/'case',{})
            self.assertEqual(self.calls,[])
            import shutil
            shutil.rmtree(self.root/'host')

    def test_runtime_request_hold_refuses_without_owned_directory(self):
        self.inputs['request']['executionHold']=True
        with self.assertRaisesRegex(ValueError,'HOLD'):self.context()
        self.assertFalse((self.root/'host').exists());self.assertEqual(self.calls,[])

    def test_activity_dispatch_default_off_and_only_forwarding_renew_use_context(self):
        original=WINDOW['activity_case'].__globals__
        with patch.dict(original,run_case=Mock(return_value='plain')) as unused:
            for kind in ('forwarding','dhcp-renew','latency'):
                self.assertEqual(WINDOW['activity_case'](kind,{},self.profile,self.root/kind,{},77,None,{},lambda:None),'plain')
        with patch.object(e,'ForwardingContext') as constructor:
            constructor.return_value.row={};constructor.return_value.run.return_value='context'
            for kind in ('forwarding','dhcp-renew'):
                event={};self.assertEqual(WINDOW['activity_case'](kind,{},self.profile,self.root/kind,{},77,self.inputs,event,lambda:None),'context')
                self.assertIs(event['hostForwarding'],constructor.return_value.row)
                self.assertEqual(constructor.call_args.args[2],77)

    def test_each_activity_uses_fresh_nonce(self):
        with patch.object(e.secrets,'token_hex',side_effect=['b'*32,'c'*32]):
            a=self.context();b=e.ForwardingContext(self.inputs,self.profile,77,self.root/'host2')
        self.assertNotEqual(a.comment,b.comment)

    def test_final_body_receipt_is_pending_until_parent_receives_post_publication_endcap(self):
        ctx=self.context();ctx.run(self.plan(),self.root/'case',{})
        body=json.loads((ctx.out/'result.json').read_text())
        self.assertFalse(body['complete']);self.assertTrue(body['bodyComplete']);self.assertTrue(body['outerEndcapPending'])
        self.assertTrue(ctx.row['complete']);self.assertFalse(ctx.row['outerEndcapPending'])
        self.assertTrue(ctx.row['operationClosedWithinWindow'])
        self.assertEqual(ctx.row['publication']['sha256'],hashlib.sha256((ctx.out/'result.json').read_bytes()).hexdigest())

    def test_late_final_publication_cannot_claim_complete_or_total_cap(self):
        ctx=self.context();original=ctx.save
        def save():
            original()
            if ctx.row.get('outerEndcapPending'):ctx.deadline=time.monotonic()-1
        ctx.save=save
        with self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(ctx.row['ownedRulesRestored']);self.assertFalse(ctx.row['complete'])
        self.assertFalse(ctx.row['operationClosedWithinWindow']);self.assertIn('publicationError',ctx.row)

    def test_scope_rejects_swallowed_first_expiry_and_still_runs_host_inverse(self):
        calls=[]
        @contextlib.contextmanager
        def scope(seconds,role,*,cleanup_seconds):
            calls.append(cleanup_seconds);yield
            if cleanup_seconds==3:raise TimeoutError('managed measurement exceeded its child wall deadline')
        ctx=self.context()
        with patch.object(e,'PROCESS_SCOPE',scope),self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(ctx.row['ownedRulesRestored']);self.assertFalse(ctx.row['complete'])
        self.assertIn('TimeoutError',ctx.row['error'])

    def test_second_expiry_in_original_case_finally_propagates_to_host_inverse(self):
        import rig_runner
        for name in ('identity','knownHosts','profilePath'):
            path=self.root/name;path.write_text('{}');self.profile[name]=str(path)
        real_save=rig_runner.save_json
        def save(path,value,**kwargs):
            if value.get('state')=='failed':
                self.assertTrue(ctx.row['child']['started'])
                self.assertEqual(e.decision_session.bounded_command.call_count,1)
                self.assertIn('TimeoutError: controlled business timeout',value.get('error',''))
                raise TimeoutError('managed measurement cleanup exceeded its bounded deadline')
            return real_save(path,value,**kwargs)
        self.child_error=True;ctx=self.context()
        with patch.object(e,'run_case',rig_runner.run_case),patch.object(rig_runner,'source_hashes',return_value=SOURCES),\
                patch.object(rig_runner,'verify_target_lock'),patch.object(rig_runner,'save_json',side_effect=save),\
                self.assertRaises(ValueError):ctx.run(self.plan(),self.root/'case',{})
        self.assertTrue(ctx.row['ownedRulesRestored']);self.assertFalse(ctx.row['complete'])
        self.assertIn('cleanup exceeded',ctx.row['error'])

    @unittest.skipUnless(sys.platform=='linux','actual bounded POSIX child cleanup')
    def test_actual_existing_bounded_executor_c0_c1_and_timeout_close_and_restore(self):
        for action in ('c0','c1','timeout'):
            code="import os,time;print(os.environ['RIG_TARGET'],os.environ['RIG_MODE'],flush=True);"
            code+=('time.sleep(5)' if action=='timeout' else 'raise SystemExit('+('1' if action=='c1' else '0')+')')
            plan=dict(case='forwarding',timeoutSeconds=1,argv=[sys.executable,'-c',code])
            with self.subTest(action=action),patch.object(e,'plan_case',return_value=plan),\
                    patch.object(e.decision_session,'bounded_command',side_effect=self.real_bounded_command):
                ctx=self.context()
                if action=='c0':self.assertTrue(ctx.run(plan,self.root/'case',{})['complete'])
                else:
                    with self.assertRaises(ValueError):ctx.run(plan,self.root/'case',{})
                self.assertTrue(ctx.row['child']['started']);self.assertTrue(ctx.row['child']['closed'])
                self.assertTrue(ctx.row['ownedRulesRestored'])
                self.assertEqual(ctx.row['child']['command']['cleanup']['pendingPid'],None)
                retained=self.root/'case'/('business.stdout' if action=='timeout' else 'stdout.log')
                self.assertEqual(retained.read_bytes(),b'vm maintenance\n')
            import shutil
            shutil.rmtree(self.root/'host');shutil.rmtree(self.root/'case')


class HostForwardingRequestTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
        def write(name,value):
            p=self.root/name;p.write_text(json.dumps(value));return self.pin(p)
        self.profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
            profilePath=str(self.root/'profile.json'))
        profile=write('profile.json',self.profile)
        before=fixtures.context()
        observation=write('observation.json',dict(phase='observe',complete=True,sourceUnchanged=True,
            applied=False,active=False,needsTemporaryRules=True,protectedFirewallUnchanged=True,
            protectedNativeFirewallUnchanged=True,ownedChildClosure=dict(stopped=True,pendingChildPid=None),
            executableProvidersUnchanged=True,finishedAt='closed',commands=[dict(finishedAtNs=1,exit=0,timedOut=False,outputLimit=False)],
            before=before,after=before))
        forwarding=write('forwarding.json',{'creation':'controlled file fixture'})
        self.authority=dict(schema=1,sharedHostApproved=True,operationMode='normal-operation',bridges=list(e.BRIDGES),
            maxWindowSeconds=2365,profileSha256=profile['sha256'],protectedObservationSha256=observation['sha256'],
            forwardingProofSha256=forwarding['sha256'])
        authority=write('authority.json',self.authority)
        self.request=dict(schema=1,executionHold=False,operationMode='normal-operation',target=dict(name='bm-scale-s500',host='127.0.0.1',port=2222),
            profileSha256=profile['sha256'],bridges=list(e.BRIDGES),maxWindowSeconds=2365,
            forwardingProof=forwarding,protectedObservation=observation,authority=authority,sourceHashes=SOURCES,
            providers=PROVIDERS,python=self.pin(pathlib.Path(sys.executable).resolve()))
        self.path=self.root/'request.json'

    def pin(self,path):
        body=path.read_bytes();return dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest())

    def load(self,request=None,mode='normal-operation'):
        self.path.write_text(json.dumps(self.request if request is None else request))
        return e.load_request(str(self.path),self.pin(self.path)['sha256'],self.profile,mode)

    def test_typed_file_only_request_and_actual_python_provider(self):
        with patch.dict(e.CORE,Operation=Mock(side_effect=AssertionError('no host operation during request read'))):
            loaded=self.load()
        self.assertEqual(loaded['request'],self.request)
        self.assertEqual(loaded['pythonPin']['path'],str(pathlib.Path(sys.executable).resolve()))

    def test_unknown_fields_mode_bridge_count_window_and_bad_pins_refuse(self):
        changes=[dict(extra=True),dict(schema=True),dict(executionHold='false'),dict(maxWindowSeconds=2366),
            dict(maxWindowSeconds=True),dict(bridges=list(reversed(e.BRIDGES))),dict(bridges=list(e.BRIDGES)+['docker0']),
            dict(sourceHashes={'../foreign.py':'a'*64}),dict(providers={}),dict(profileSha256='0'*64)]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):self.load({**self.request,**change})
        with self.assertRaisesRegex(ValueError,'normal-operation'):self.load(mode='recovery')
        self.path.write_text(json.dumps(self.request))
        with self.assertRaisesRegex(ValueError,'checksum'):e.load_request(str(self.path),'0'*64,self.profile,'normal-operation')

    def test_unused_byteidentical_python_file_is_not_a_runtime_provider(self):
        unused=self.root/'unused-python';unused.write_bytes(pathlib.Path(sys.executable).read_bytes())
        with self.assertRaisesRegex(ValueError,'actual controller/child Python'):
            self.load({**self.request,'python':self.pin(unused)})

    def test_repinned_contradictory_or_missing_original_firewall_closure_refuses(self):
        path=self.root/'observation.json';original=json.loads(path.read_text())
        for fault in ('pending','missing-pending','provider','missing-provider','empty-commands','unfinished','timed-out','output-limit','exit-type'):
            value=copy.deepcopy(original)
            if fault=='pending':value['ownedChildClosure']['pendingChildPid']=42
            elif fault=='missing-pending':value['ownedChildClosure'].pop('pendingChildPid')
            elif fault=='provider':value['executableProvidersUnchanged']=False
            elif fault=='missing-provider':value.pop('executableProvidersUnchanged')
            elif fault=='empty-commands':value['commands']=[]
            elif fault=='unfinished':value['commands'][0]['finishedAtNs']=None
            elif fault=='timed-out':value['commands'][0]['timedOut']=True
            elif fault=='output-limit':value['commands'][0]['outputLimit']=True
            else:value['commands'][0]['exit']=True
            path.write_text(json.dumps(value));pin=self.pin(path)
            authority=self.root/'authority.json';authority.write_text(json.dumps({**self.authority,'protectedObservationSha256':pin['sha256']}))
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'original firewall'):
                self.load({**self.request,'protectedObservation':pin,'authority':self.pin(authority)})
        closed=copy.deepcopy(original);closed['commands'][0]['exit']=1
        e.firewall_closed(closed)  # Original typed C1 is closed, never business acceptance.

    def test_authority_cannot_enlarge_window_or_hide_unclosed_host_child(self):
        for change in (dict(sharedHostApproved=False),dict(maxWindowSeconds=2366)):
            p=self.root/'authority.json';p.write_text(json.dumps({**self.authority,**change}))
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.load({**self.request,'authority':self.pin(p)})
        p=self.root/'observation.json';value=json.loads(p.read_text());value['ownedChildClosure']['stopped']=False
        p.write_text(json.dumps(value))
        authority=self.root/'authority.json';authority.write_text(json.dumps({**self.authority,
            'protectedObservationSha256':self.pin(p)['sha256']}))
        with self.assertRaisesRegex(ValueError,'closed protected observation'):
            self.load({**self.request,'protectedObservation':self.pin(p),
                'authority':self.pin(authority)})

    def test_pair_and_normal_mode_required_before_job_or_window_launch(self):
        import test_endurance_job as jobs
        for tool in (jobs.TOOL,WINDOW):
            args=(['start','--job',str(self.root/'job'),'--host-forwarding-request',str(self.path)] if tool is jobs.TOOL else
                ['--profile',self.profile['profilePath'],'--out',str(self.root/'out'),'--wire-clients',self.profile['profilePath'],
                 '--node','node','--browser','chrome','--wan','500','--lan','1000','--host-forwarding-request',str(self.path)])
            with self.subTest(tool=tool['__file__']),patch.dict(tool['main'].__globals__,load_profile=lambda unused:self.profile),\
                    contextlib.redirect_stderr(__import__('io').StringIO()),self.assertRaises(SystemExit):tool['main'](args)

    @unittest.skipUnless(sys.platform=='linux','existing Linux persistent-job caller')
    def test_job_forwards_canonical_pair_pins_descriptor_and_refuses_equals_metadata(self):
        import test_endurance_job as jobs
        self.path.write_text(json.dumps(self.request));body,pin=e.read_file(self.path,2<<20)
        root=self.root/'job-fixture';root.mkdir();args,profile,script,_=jobs.EnduranceJobTests().job_inputs(root)
        command=[];expected=dict(pid=123,uid=0,argv=command)
        def launch(argv,**kwargs):command.extend(argv);return types.SimpleNamespace(pid=123)
        args+=['--operation-mode','normal-operation','--host-forwarding-request',str(self.path),
            '--host-forwarding-request-sha256',pin['sha256']]
        with patch.object(e,'load_request',return_value=dict(pin=pin,request=dict(executionHold=False))),\
                patch.dict(jobs.TOOL['main'].__globals__,load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                    source_snapshot=lambda unused:(script,{}),identity=lambda unused:expected),\
                patch.object(jobs.TOOL['os'],'geteuid',return_value=0),patch.object(jobs.TOOL['subprocess'],'Popen',side_effect=launch),\
                contextlib.redirect_stdout(__import__('io').StringIO()):
            self.assertEqual(jobs.TOOL['main'](args),0)
            self.assertTrue(jobs.TOOL['describe'](root/'job')['running'])
        row=json.loads((root/'job/job.json').read_text());self.assertEqual(row['hostForwarding'],pin)
        self.assertEqual(command[command.index('--host-forwarding-request')+1],str(self.path))
        index=row['command'].index('--host-forwarding-request')
        row['command'][index:index+2]=['--host-forwarding-request='+str(self.path)]
        row['controller']['argv']=row['command'];(root/'job/job.json').write_text(json.dumps(row))
        with self.assertRaisesRegex(ValueError,'canonical'):jobs.TOOL['describe'](root/'job')


if __name__=='__main__':unittest.main()
