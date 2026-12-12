"""Focused ordinary topology caller, fresh oracle and phase-control contracts.
No VM, network or kernel mutation is performed by these fixtures.
"""
import ast
import contextlib
import io
import runpy
import time
import copy
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

import endurance_host_forwarding as forwarding
import host_topology
import lab_session
import topology_clients
import topology_phase_budget as policy
import transport_clients
import test_endurance_host_forwarding as original_tests
BOOT=original_tests.BOOT
REAL_VERIFY_INPUTS=forwarding.ForwardingContext.verify_inputs

STRICT=dict(mode='strict',samples=110,intervalSeconds=32,minimumPasses=100)


def public_plan(test, options, *, variant='multi'):
    """Run the actual public CLI plan path using local, nonauthorizing fixtures.

    The prepared files exercise its real parser/hash/report consumers. These
    fixture reports grant no VM authority. No credentials or external caller
    are read, and every network/VM entry is an unexpected-call sentinel.
    """
    from load_topology import topology
    api=runpy.run_path(str(pathlib.Path(__file__).with_name('topology-window.py')))
    with tempfile.TemporaryDirectory() as tmp:
        root=pathlib.Path(tmp);source=root/'prepared';(source/'config').mkdir(parents=True)
        plan=topology(variant);(source/'topology.json').write_text(json.dumps(plan))
        hashes={}
        for name in api['PACKAGES']:
            body=b'# local plan fixture only\n';(source/'config'/name).write_bytes(body)
            hashes[name]=hashlib.sha256(body).hexdigest()
        (source/'result.json').write_text(json.dumps(dict(complete=True,inputsUnchanged=True,
            variant=variant,modules=api['MODULES']()[1],candidateHashes=hashes)))
        profile=root/'profile.json';profile.write_text(json.dumps(dict(schema=1,role='scale',name='bm-scale-s500',
            host='127.0.0.1',port=2222,rigRoot=str(root/'owned-rig'))))
        wire=root/'wire.json';wire.write_text('{}');out=root/'result'
        argv=['--plan','--maintenance','--profile',str(profile),'--prepared',str(source),
            '--wire-clients',str(wire),'--out',str(out),*options]
        sentinels={k:Mock(side_effect=AssertionError('plan attempted '+k)) for k in
            ('LabSession','target_lock','original_execute','owned_boot_ready','MEASUREMENT_READY')}
        with patch.dict(api['_main'].__globals__,sentinels),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            try:code=api['main'](argv)
            except BaseException:
                test.assertFalse(out.exists());raise
        test.assertEqual(code,0)
        for sentinel in sentinels.values():sentinel.assert_not_called()
        report=json.loads((out/'result.json').read_bytes())
        test.assertTrue(report['planReady']);test.assertFalse(report['complete']);test.assertFalse(report['applied'])
        return report


class CallerAndPhaseTests(unittest.TestCase):
    def tearDown(self):policy.reset_phase()

    def test_public_plan_consumes_sampling_mode_without_acceptance(self):
        for diagnostic,samples,interval,minimum in [(False,110,32,100),(True,20,1,0)]:
            options=['--measure-samples',str(samples),'--interval-seconds',str(interval),'--minimum-passes',str(minimum)]
            if diagnostic:options.append('--setup-pass-diagnostic')
            report=public_plan(self,options)
            self.assertEqual(report['measurementRequest'],dict(samples=samples,intervalSeconds=interval,minimumPasses=minimum))
            self.assertEqual(report['diagnosticOnly'],diagnostic)
            self.assertFalse(report['performanceAccepted']);self.assertFalse(report['enduranceAccepted'])
            self.assertFalse(report['functionalComplete'])

    def test_bad_modes_counts_and_unreviewed_permission_refuse(self):
        for change in [dict(mode='other'),dict(samples=True),dict(intervalSeconds=0),dict(intervalSeconds=61),
                       dict(minimumPasses=99),dict(samples=100),dict(minimumPasses=True),dict(extra=1)]:
            with self.subTest(change=change),self.assertRaises(ValueError):policy.measurement({**STRICT,**change})
        for options in [['--measure-samples','19'],['--measure-samples','True'],
                ['--measure-samples','110','--minimum-passes','110'],['--measure-samples','110','--interval-seconds','61'],
                ['--original-restore-dhcp','fallback']]:
            with self.subTest(options=options),self.assertRaises(SystemExit):public_plan(self,options)
        budget=policy.lifecycle_budget('multi',STRICT)
        options=['--measure-samples','110','--minimum-passes','100','--lifecycle-budget-json',json.dumps(budget),
            '--original-restore-dhcp','cached-acquire']
        with self.assertRaises(SystemExit):public_plan(self,options)  # no reference-owner approval

    def test_lifecycle_envelope_includes_independent_closing_and_windows_reserve(self):
        b=policy.lifecycle_budget('multi',STRICT)
        self.assertEqual(b['measurementPhases'],dict(before=180,collector=3910,after=180,failureEvidence=120))
        self.assertEqual(b['wholeWindowSeconds'],sum(b['phaseSeconds'].values())+4390+120)
        self.assertGreater(b['wholeWindowSeconds'],7200)
        self.assertEqual(b['windowsCallerSeconds'],b['wholeWindowSeconds']+120)
        self.assertGreaterEqual(b['phaseSeconds']['restore'],b['restore']['originalReference'])
        with self.assertRaises(ValueError):policy.lifecycle_budget('over-support',STRICT)
        phase=policy.Phase('prepare',10,clock=lambda:1)
        with self.assertRaises(TimeoutError):phase.admit(11)

    def test_public_completion_requires_exact_restoration_and_error_free_sources(self):
        # Execute the actual public completion statements, not a copied oracle.
        path=pathlib.Path(__file__).with_name('topology-window.py')
        main=next(n for n in ast.parse(path.read_bytes()).body if isinstance(n,ast.FunctionDef) and n.name=='_main')
        completion=next(n for n in ast.walk(main) if isinstance(n,ast.Assign) and
            any(isinstance(t,ast.Subscript) and ast.unparse(t)=="report['complete']" for t in n.targets))
        reference=next(n for n in ast.walk(main) if isinstance(n,ast.If) and
            ast.unparse(n.test)=='args.reference_host_bridge_approved' and
            any(isinstance(t,ast.Name) and t.id=='reference_phases' for t in ast.walk(n)))
        code=compile(ast.fix_missing_locations(ast.Module(body=[reference,completion],type_ignores=[])),str(path),'exec')
        def finish(report):
            scope=dict(report=report,args=types.SimpleNamespace(reference_host_bridge_approved=True,
                shared_host_bridge_approved=True,setup_pass_diagnostic=False),managed_peer=None,sticky_required=True)
            exec(code,scope);return report['complete']
        value=dict(functionalComplete=True,restored=True,inputsUnchanged=True,topologyStickyComplete=True,
            watchdog=dict(exitReason='disarmed'),host=dict(restored=True),clientOwnership=dict(restored=True),
            candidateHostFirewall=dict(restored=True),referenceHostFirewall={k:dict(complete=True,restored=True)
                for k in ('forwarding-original-before','forwarding-original-after')})
        self.assertTrue(finish(copy.deepcopy(value)))
        for fault in ('timeout','watchdog','native','reference','sticky','phase','source'):
            report=copy.deepcopy(value)
            if fault=='timeout':report['error']='TimeoutError: command deadline'
            elif fault=='watchdog':report['watchdog']['exitReason']='fired'
            elif fault=='native':report['clientOwnership']['restored']=None
            elif fault=='reference':report['referenceHostFirewall']['forwarding-original-after']['restored']=None
            elif fault=='sticky':report['topologyStickyComplete']=False
            elif fault=='phase':report['lifecycleClosingError']='TimeoutError: restore expired'
            else:report['inputsUnchanged']=False
            with self.subTest(fault=fault):self.assertFalse(finish(report))

    def test_inactive_timeout_identity_clamping_expiration_and_exception_reset(self):
        self.assertIs(policy.command_timeout(15),15)
        clock=[10.0]
        with self.assertRaisesRegex(RuntimeError,'fixture'):
            with policy.Phase('prepare',10,clock=lambda:clock[0]):
                clock[0]=17
                self.assertEqual(policy.command_timeout(15),3)
                raise RuntimeError('fixture')
        self.assertIsNone(policy.active_phase());self.assertEqual(policy.command_timeout(15),15)
        with self.assertRaisesRegex(TimeoutError,'expired'), policy.Phase('prepare',1,clock=lambda:clock[0]):
            clock[0]+=2
            with patch.object(transport_clients.subprocess,'run') as spawned,self.assertRaises(TimeoutError):transport_clients.run(['ip','link','set'])
            spawned.assert_not_called()

    def test_original_consumers_keep_defaults_and_clamp_before_spawn(self):
        with patch.object(transport_clients.subprocess,'run',return_value=types.SimpleNamespace(stdout=b'ok')) as spawned:
            transport_clients.run(['ip','link','show']);self.assertEqual(spawned.call_args.kwargs['timeout'],15)
            with policy.Phase('prepare',2):
                transport_clients.run(['ip','link','set']);self.assertLessEqual(spawned.call_args.kwargs['timeout'],2)
        owner=host_topology.HostTopology.__new__(host_topology.HostTopology);owner.command=['ip']
        with patch.object(host_topology.subprocess,'run',return_value=types.SimpleNamespace(stdout=b'ok')) as spawned:
            owner.run('link','show');self.assertEqual(spawned.call_args.kwargs['timeout'],15)
            with policy.Phase('restore',2):
                owner.run('link','delete');self.assertLessEqual(spawned.call_args.kwargs['timeout'],2)

        with tempfile.TemporaryDirectory() as tmp:
            vm=lab_session.LabSession.__new__(lab_session.LabSession)
            vm.out=pathlib.Path(tmp);vm.report=dict(runs=[],checks=[]);vm.ssh=['fixture']
            result=types.SimpleNamespace(stdout=b'ok',stderr=b'',returncode=0)
            with patch.object(lab_session.subprocess,'run',return_value=result) as spawned,patch.object(vm,'save'):
                vm.run('inactive','fixture',expected=None);self.assertEqual(spawned.call_args.kwargs['timeout'],60)
                with policy.Phase('prepare',2):
                    vm.run('clamped','fixture',expected=None);self.assertLessEqual(spawned.call_args.kwargs['timeout'],2)
            clock=[1.0]
            with self.assertRaisesRegex(TimeoutError,'expired'), policy.Phase('prepare',1,clock=lambda:clock[0]):
                clock[0]=3
                with patch.object(lab_session.subprocess,'run') as spawned,patch.object(lab_session.socket,'socket') as socket:
                    for call in (lambda:vm.run('expired','fixture'),lambda:vm.console('fixture','expired'),lambda:vm.run_spooled('expired','fixture')):
                        with self.assertRaises(TimeoutError):call()
                    spawned.assert_not_called();socket.assert_not_called()

    def test_actual_verified_bootstrap_before_phase_module_import(self):
        rig=pathlib.Path(__file__).parent
        bootstrap=types.ModuleType('captured_test_bootstrap')
        bootstrap.__file__=str(rig/'diagnose_retirement_bookkeeping.py')
        exec(compile(pathlib.Path(bootstrap.__file__).read_bytes(),bootstrap.__file__,'exec'),bootstrap.__dict__)
        import builtins
        original_import=builtins.__import__
        def imported(name,*args,**kwargs):
            if name=='topology_phase_budget':raise AssertionError('bootstrap must not load phase module')
            return original_import(name,*args,**kwargs)
        # The enclosing original runner guards all1640 files. This native fixture
        # exercises the original pre-import seam without duplicating that I/O.
        with tempfile.TemporaryDirectory() as tmp:
            source=pathlib.Path(tmp)/'source';(source/'rig').mkdir(parents=True)
            names=('transport_clients.py','host_underlay.py','vm_boot.py','decision_session.py','resource_observer.py','rig_runner.py')
            hashes={}
            for name in names:
                body=(rig/name).read_bytes();(source/'rig'/name).write_bytes(body)
                hashes['rig/'+name]=hashlib.sha256(body).hexdigest()
            manifest=source.parent/'source-hashes.json';manifest.write_text(json.dumps(hashes))
            with patch.object(builtins,'__import__',side_effect=imported):
                bundle=bootstrap.source_bundle(source,manifest,hashlib.sha256(manifest.read_bytes()).hexdigest())
                self.assertEqual(set(bundle['guard']()),set(hashes))
                self.assertTrue(callable(bundle['codec'].command_timeout))

    def test_restore_phase_entry_has_no_new_publication_failure_boundary(self):
        import ast
        tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes())
        node=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='begin_phase')
        vm=Mock();vm.save.side_effect=OSError('publication unavailable')
        report={'lifecyclePhases':[]}
        scope=dict(Phase=policy.Phase,lifecycle={'phaseSeconds':{'restore':10}},report=report,vm=vm)
        exec(compile(ast.Module(body=[node],type_ignores=[]),'original-parent-begin-phase','exec'),scope)
        restoration=scope['begin_phase']('restore','restore')
        try:
            self.assertIs(policy.active_phase(),restoration)
            self.assertEqual(report['lifecyclePhases'],[restoration.row]);vm.save.assert_not_called()
        finally:restoration.close()

    def test_actual_parent_direct_dispatch_and_flow_reserve(self):
        import ast
        tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes())
        imports={(n.module,a.name,a.asname) for n in tree.body if isinstance(n,ast.ImportFrom) for a in n.names}
        self.assertIn(('rig_runner','execute','original_execute'),imports)
        self.assertIn(('flow_batch','run_batch','original_run_batch'),imports)
        nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ('execute','run_batch')]
        spawned=Mock(return_value=0);flow=Mock(return_value={'complete':True})
        scope=dict(original_execute=spawned,original_run_batch=flow,command_timeout=policy.command_timeout,
                   active_phase=policy.active_phase,FLOW_BATCH_RESERVE_SECONDS=policy.FLOW_BATCH_RESERVE_SECONDS)
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-parent-dispatch','exec'),scope)
        self.assertEqual(scope['execute'](['fixed'],'out','err',15,'maintenance','scale'),0)
        self.assertEqual(spawned.call_args.args[3],15)
        self.assertEqual(scope['run_batch']([],{},lambda:None),{'complete':True});flow.reset_mock()
        clock=[1.0]
        with self.assertRaisesRegex(TimeoutError,'expired'),policy.Phase('prepare',2,clock=lambda:clock[0]):
            self.assertEqual(scope['execute'](['fixed'],'out','err',15,'maintenance','scale'),0)
            self.assertEqual(spawned.call_args.args[3],2)
            spawned.reset_mock();clock[0]=4
            with self.assertRaises(TimeoutError):scope['execute'](['fixed'],'out','err',15,'maintenance','scale')
            spawned.assert_not_called()
        clock[0]=1
        with policy.Phase('prepare',1799,clock=lambda:clock[0]):
            with self.assertRaises(TimeoutError):scope['run_batch']([],{},lambda:None)
            flow.assert_not_called()
        self.assertEqual(policy.lifecycle_budget('multi',STRICT)['prepare']['candidateFlowsPolicy'],1800)
        self.assertEqual(policy.lifecycle_budget('multi',STRICT)['postMeasurement']['candidateFlowsPolicy'],1800)
        clock[0]=1
        with self.assertRaisesRegex(TimeoutError,'expired'),policy.Phase('post-measurement',1801,clock=lambda:clock[0]):
            def expired_return(*args,**kwargs):clock[0]=1803;return {'complete':True}
            flow.side_effect=expired_return
            with self.assertRaisesRegex(TimeoutError,'expired'):scope['run_batch']([],{},lambda:None)
        self.assertEqual(flow.call_count,1);self.assertIsNone(policy.active_phase())

    def test_expired_prepare_does_not_consume_restore_reserve(self):
        clock=[1.0];p=policy.Phase('prepare',1,clock=lambda:clock[0]);p.__enter__();clock[0]=3
        with self.assertRaises(TimeoutError):p.remaining()
        policy.reset_phase()
        with policy.Phase('restore',10,clock=lambda:clock[0]) as restoration:
            self.assertEqual(restoration.remaining(),10)
            with patch.object(transport_clients.subprocess,'run',return_value=types.SimpleNamespace(stdout=b'ok')) as spawned:
                transport_clients.run(['ip','netns','delete','owned']);spawned.assert_called_once()
        self.assertIsNone(policy.active_phase())

    def test_mid1000_loop_expires_before_next_write_and_retains_intent(self):
        clock=[1.0];written=[]
        with tempfile.TemporaryDirectory() as tmp:
            plan=dict(lans=[dict(name='rig_lan1',gateway='10.31.0.1',prefix=22)])
            owner=topology_clients.TopologyClients(plan,pathlib.Path(tmp)/'clients')
            selected=[dict(lan='rig_lan1',namespace='owned'+str(i),veth='v'+str(i),bridge='b',uplink='u',downlink='d',rootBridge='r') for i in range(1000)]
            created=set()
            def prepare(row,*unused):
                transport_clients.run(['controlled-write',row['namespace']]);created.add(row['veth']);return row
            def physical(name,*unused):return None if name.startswith('v') and name not in created else {'ifindex':1}
            def spawn(argv,**unused):written.append(argv);clock[0]+=1;return types.SimpleNamespace(stdout=b'')
            with patch.object(topology_clients,'link',side_effect=physical),patch.object(topology_clients.pathlib.Path,'exists',return_value=False),                 patch.object(topology_clients,'ensure_client',side_effect=prepare),patch.object(transport_clients.subprocess,'run',side_effect=spawn),                 self.assertRaisesRegex(TimeoutError,'expired'), policy.Phase('prepare',3,clock=lambda:clock[0]):
                with self.assertRaises(TimeoutError):owner.prepare(selected)
            self.assertEqual(len(written),3);self.assertEqual(len(owner.report['clients']),4)
            self.assertEqual(owner.report['clients'][-1]['state'],'intent');self.assertFalse(owner.report['prepared'])


class FreshReferenceTests(unittest.TestCase):
    def setUp(self):
        self.base=original_tests.EnduranceHostForwardingTests('test_exact_original_four_rules_reverse_restore_and_parent_lease');self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.root=self.base.root;self.boot=BOOT;self.proof_boot=BOOT
        self.profile={**self.base.profile,'profilePath':str(self.root/'profile.json'),'rigRoot':str(self.root/'rig')}
        pathlib.Path(self.profile['profilePath']).write_text(json.dumps(self.profile))
        self.wire=self.root/'wire.json';self.wire.write_text(json.dumps({'guestBootId':self.boot}))
        self.base.state['bridgeNetfilter']={'bridgeNF':'1',**{b:'1' for b in forwarding.BRIDGES}}
        self.base.state['filterSummary']={'policies':{'FORWARD':'DROP'}}
        original=forwarding.CORE['Operation'];owner=self
        class Operation(original):
            def __init__(one,*args):
                super().__init__(*args);one.host={'bootId':'boot'}
                one.vm.read.return_value=('bm-scale-s500\n'+owner.boot+'\n').encode()
        self.addCleanup(patch.stopall)
        patch.dict(forwarding.CORE,Operation=Operation).start()
        patch.object(forwarding,'run_case',side_effect=self.prepare).start()
        # Use the actual strict loader/provider checks; fake only VM/HOST observations.
        self.original_validate=__import__('runpy').run_path(str(pathlib.Path(forwarding.__file__).with_name('host-bridge-firewall.py')))['validate_forwarding']
        patch.dict(forwarding.CORE,validate_forwarding=self.original_validate).start()

    def prepare(self,plan,profile,directory,options,**kwargs):
        self.assertEqual(kwargs['lock_descriptor'],77)
        self.assertTrue(options['prepare_only']);self.assertTrue(options['existing_clients_only'])
        directory.mkdir()
        names=('transport-vm.py','transport_clients.py','transport_client.py','dhcp_wire.py','peer_state.py','resource_limits.py','observe.py','elapsed_clock.py','host_neighbors.py')
        raw=dict(task='TCP/UDP fixture preparation',prepared=True,complete=True,trafficAttempted=False,sourceClosingEqual=True,
                 preparedClients=1000,results=[],observed=[],errors=[],closingErrors=[],selected=[{} for i in range(1000)],
                 vm='bm-scale-s500',ssh='127.0.0.1:2222',clients=1000,namespaceInventory=str(pathlib.Path(profile['rigRoot'])/'work/transport-clients'),
                 hostNeighbors=dict(complete=True,before={'boot':'boot'},after={'boot':'boot'}),guestBootId=self.proof_boot,
                 sourceSha256={n:hashlib.sha256(pathlib.Path(forwarding.__file__).with_name(n).read_bytes()).hexdigest() for n in names})
        (directory/'raw.json').write_text(json.dumps(raw))
        return dict(complete=True,sourceUnchanged=True,profileUnchanged=True,inputsUnchanged=True)

    def test_each_oracle_builds_fresh_exact_request_with_new_boot_and_wire(self):
        before=forwarding.fresh_reference_inputs(self.profile,self.wire,77,self.root/'before',shared_host_approved=True)
        self.boot=self.proof_boot='87654321-4321-4321-4321-cba987654321';self.wire.write_text(json.dumps({'guestBootId':self.boot}))
        after=forwarding.fresh_reference_inputs(self.profile,self.wire,77,self.root/'after',shared_host_approved=True)
        self.assertNotEqual(before['pin']['path'],after['pin']['path'])
        self.assertNotEqual(before['forwardingPin']['sha256'],after['forwardingPin']['sha256'])
        self.assertNotEqual(before['freshWirePin']['sha256'],after['freshWirePin']['sha256'])
        self.assertEqual(after['forwarding']['guestBootId'],self.boot)
        self.assertEqual(after['request']['maxWindowSeconds'],2365)
        self.assertEqual(after['request']['bridges'],list(forwarding.BRIDGES))
        self.assertEqual(self.base.calls,[])

    def test_stale_after_proof_and_missing_permission_refuse_before_permits(self):
        self.boot='87654321-4321-4321-4321-cba987654321'
        with self.assertRaisesRegex(ValueError,'current boot'):forwarding.fresh_reference_inputs(self.profile,self.wire,77,self.root/'stale',shared_host_approved=True)
        with self.assertRaisesRegex(ValueError,'approval'):forwarding.fresh_reference_inputs(self.profile,self.wire,77,self.root/'unapproved')
        self.assertFalse((self.root/'unapproved').exists());self.assertEqual(self.base.calls,[])

    def test_fresh_wire_physical_replacement_refuses_before_any_permit(self):
        inputs=forwarding.fresh_reference_inputs(self.profile,self.wire,77,self.root/'fresh',shared_host_approved=True)
        context=forwarding.ForwardingContext(inputs,self.profile,77,self.root/'guarded-window')
        REAL_VERIFY_INPUTS(context)
        replacement=self.root/'replacement-wire';replacement.write_bytes(self.wire.read_bytes())
        replacement.replace(self.wire)
        with self.assertRaisesRegex(ValueError,'freshWirePin'):REAL_VERIFY_INPUTS(context)
        self.assertEqual(self.base.calls,[])

    def test_failed_preparation_cannot_create_request_or_nonce_permits(self):
        with patch.object(forwarding,'run_case',return_value={'complete':False}),self.assertRaises(ValueError):
            forwarding.fresh_reference_inputs(self.profile,self.wire,77,self.root/'failed',shared_host_approved=True)
        self.assertFalse((self.root/'failed/request.json').exists());self.assertEqual(self.base.calls,[])

    def test_existing_context_restores_four_only_on_success_and_business_error(self):
        # Original full context/error/partial-prefix cases run separately too.
        for fail in (False,True):
            with self.subTest(fail=fail):
                self.base.calls.clear();self.base.child_exit=1 if fail else 0
                self.base.inputs['observation']['before']=copy.deepcopy(self.base.state)
                ctx=forwarding.ForwardingContext(self.base.inputs,self.base.profile,77,self.root/('window'+str(fail)))
                with patch.object(forwarding,'run_case',side_effect=self.base.case),patch.dict(forwarding.CORE,validate_forwarding=lambda *unused:None):
                    if fail:
                        with self.assertRaises(ValueError):ctx.run(self.base.plan(),self.root/('case'+str(fail)),{})
                    else:ctx.run(self.base.plan(),self.root/('case'+str(fail)),{})
                self.assertTrue(ctx.row['restored']);self.assertIs(ctx.row['active'],False)
                self.assertEqual([b for a,b,v in self.base.calls if a=='delete'],list(reversed(forwarding.BRIDGES)))


class MergedPublicReferenceTests(unittest.TestCase):
    def test_opt_in_derived_deadline_retains_legacy_no_rule_and_exact_inverse(self):
        import test_host_bridge_firewall as bridge_tests
        h=bridge_tests.h
        budget=policy.lifecycle_budget('multi',STRICT)
        contract=bridge_tests.ReferenceBridgeWindowTests('test_enable_real_journal_and_original_reverse_inverse_under_held_lease')
        for needs_rules in (False,True):
            with self.subTest(needs_rules=needs_rules),contract.window() as (old,events,state,ops,clock,guard):
                whole=clock[0]+budget['wholeWindowSeconds']
                with self.assertRaises(ValueError):h.reference_deadline(whole)
                deadline=h.reference_deadline(whole,lifecycle_budget=budget)
                self.assertEqual(deadline,clock[0]+2365)
                wrong=copy.deepcopy(budget);wrong['wholeWindowSeconds']-=1
                with self.assertRaises(ValueError):h.reference_deadline(whole,lifecycle_budget=wrong)
                with self.assertRaises(ValueError):h.reference_deadline(clock[0]+2364,lifecycle_budget=budget)
                with self.assertRaises(ValueError):h.reference_deadline(clock[0]-1,lifecycle_budget=budget)
                self.assertEqual(events,[])
                window=h.ReferenceBridgeWindow(old.profile,old.directory.parent/'derived',old.forwarding_pin['path'],
                    old.lease,guard,approved=True,deadline=deadline,whole_deadline=whole,lifecycle_budget=budget)
                if not needs_rules:state['bridgeNetfilter']['bridgeNF']='0'
                original=copy.deepcopy(state['filter'])
                window.enable();clock[0]+=1
                self.assertEqual(window.deadline,deadline);self.assertEqual(window.whole_deadline,whole)
                window.restore(oracle_closed=True)
                self.assertEqual(state['filter'],original);self.assertTrue(window.report['restored'])
                self.assertTrue(window.report['complete']);self.assertFalse(window.report['active'])
                self.assertIs(window.report['cleanupPending'],False)
                self.assertEqual(events,([('-I',b) for b in h.BRIDGES]+[('-D',b) for b in reversed(h.BRIDGES)]) if needs_rules else [])
                self.assertTrue(all(op.reader.deadline<=clock[0]+180 for op in ops))


    def test_merged_helper_keeps_one_owner_fresh_after_proof_and_fixed_outer_deadline(self):
        import runpy
        api=runpy.run_path(str(pathlib.Path(__file__).with_name('topology-window.py')))
        hook=api['reference_host_oracle'];budget=policy.lifecycle_budget('multi',STRICT)
        windows=[];events=[]
        class Window:
            def __init__(one,profile,directory,proof,lease,guard,**options):
                one.proof=pathlib.Path(proof);one.options=options
                one.report=dict(complete=False,restored=False,active=False,cleanupPending=True)
                windows.append(one);events.append('new')
            def enable(one):events.append('enable')
            def oracle_timeout(one):return 1800
            def restore(one,*,oracle_closed):
                events.append('restore');one.report.update(complete=oracle_closed,restored=oracle_closed,active=False,cleanupPending=not oracle_closed)
        def execute(argv,stdout,stderr,timeout,mode,role):
            raw=pathlib.Path(argv[argv.index('--output')+1]);prepare='--prepare-only' in argv
            self.assertIn('--existing-clients-only',argv)
            self.assertLessEqual(timeout,180 if prepare else 1800)
            events.append('prepare' if prepare else 'oracle')
            raw.write_text(json.dumps(dict(task='TCP/UDP fixture preparation' if prepare else 'TCP/UDP functional forwarding',
                complete=True,prepared=prepare,trafficAttempted=not prepare)))
            return 0
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                purpose='test',rigRoot=str(root),identity=str(root/'id'),knownHosts=str(root/'hosts'))
            clock=[100.0];whole=clock[0]+budget['wholeWindowSeconds'];report={}
            vm=types.SimpleNamespace(save=Mock(),check=lambda label,good:self.assertTrue(good,label))
            deadline=api['CANDIDATE_FIREWALL']['reference_deadline']
            with patch.object(policy.time,'monotonic',side_effect=lambda:clock[0]),patch.dict(hook.__globals__,
                    CANDIDATE_FIREWALL=dict(reference_deadline=deadline,ReferenceBridgeWindow=Window),execute=execute):
                for label in ('forwarding-original-before','forwarding-original-after'):
                    hook(profile,root/(label+'-new-wire.json'),root/label,77,vm,Mock(),whole,report,lifecycle_budget=budget)
                    events.append('returned');clock[0]+=1
            self.assertEqual(events,['prepare','new','enable','oracle','restore','returned']*2)
            self.assertNotEqual(windows[0].proof,windows[1].proof)
            self.assertTrue(all(w.options['whole_deadline']==whole and w.options['lifecycle_budget']==budget for w in windows))
            self.assertEqual(set(report['referenceHostFirewall']),{'forwarding-original-before','forwarding-original-after'})
            self.assertNotIn('referenceHostForwarding',report)
            self.assertTrue(all(w.report['restored'] is True and w.report['cleanupPending'] is False for w in windows))


class PlannedOriginalRestoreTests(unittest.TestCase):
    def tearDown(self):policy.reset_phase()

    def test_public_plan_restore_mode_and_derived_budget_are_explicit(self):
        budget=policy.lifecycle_budget('multi',STRICT)
        self.assertEqual(budget['controllerCPUSeconds'],1800)
        self.assertEqual(policy.validated_lifecycle_budget(budget),budget)
        base=['--measure-samples','110','--interval-seconds','32','--minimum-passes','100']
        self.assertEqual(public_plan(self,base)['originalRestoreDHCP'],'renew')
        for mode in ('renew','cached-acquire'):
            options=base+['--original-restore-dhcp',mode,'--reference-host-bridge-approved',
                '--reference-whole-deadline-monotonic',str(time.monotonic()+budget['wholeWindowSeconds']),
                '--lifecycle-budget-json',json.dumps(budget)]
            report=public_plan(self,options)
            self.assertEqual(report['originalRestoreDHCP'],mode);self.assertEqual(report['lifecycleBudget'],budget)
            self.assertTrue(report['referenceHostFirewallRequested'])
        for bad in (None,True,1,'','unknown','fallback'):
            with self.subTest(mode=bad),self.assertRaises(SystemExit):public_plan(self,base+['--original-restore-dhcp',str(bad)])
        for key,value in [('controllerCPUSeconds',300),('controllerCPUSeconds',900),('wholeWindowSeconds',budget['wholeWindowSeconds']+1)]:
            wrong={**budget,key:value}
            with self.subTest(key=key),self.assertRaises(ValueError):policy.validated_lifecycle_budget(wrong)

    def test_cached_dispatch_and_real_prepacket_contract_never_fallback(self):
        import ipaddress,runpy
        import test_dhcp_boot as captures
        from dhcp_boot import cached_boot_clients,check_current_leases
        path=pathlib.Path(__file__).with_name('topology-window.py')
        api=runpy.run_path(str(path));hook=api['normal_restore_dhcp'];legacy=Mock(return_value='legacy-wire')
        profile=dict(identity='/owned/id',knownHosts='/owned/known')
        def check(label,good):
            if not good:raise ValueError(label)
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);captured=root/'genuine-beforeboot.json';captured.write_text('{"closed":"capture"}')
            vm=types.SimpleNamespace(check=check,report={});events=[];fault=[None]
            def producer(argv,stdout,stderr,timeout,mode,role,**unused):
                events.append(list(argv));self.assertEqual((mode,role),('maintenance','scale'));self.assertLessEqual(timeout,1800)
                self.assertEqual(argv[argv.index('--cached-addresses')+1],str(captured))
                wanted=hashlib.sha256(captured.read_bytes()).hexdigest()
                self.assertEqual(argv[argv.index('--cached-addresses-sha256')+1],wanted)
                self.assertIn('--wait-expected-cached-offer',argv);self.assertNotIn('--resume',argv)
                self.assertEqual(argv[argv.index('--clients')+1],'1000')
                if fault[0]=='exception':raise TimeoutError('original child timeout')
                value=dict(complete=True,requested=1000,acknowledged=1000,newAcknowledged=1000,reusedAcknowledged=0,
                    configUnchanged=True,bootUnchanged=True,inputUnchanged=True,sourceUnchanged=True,
                    cachedAddresses=dict(path=str(captured.resolve()),sha256=wanted,waitExpectedOffer=True))
                if fault[0] in value:value[fault[0]]=False if fault[0].endswith('Unchanged') else 1
                if fault[0]=='complete':value['complete']=False
                if fault[0]=='reusedAcknowledged':value['reusedAcknowledged']=1
                if fault[0]=='hash':value['cachedAddresses']['sha256']='0'*64
                if fault[0]=='captureChanged':captured.write_text('changed-after-admission')
                pathlib.Path(argv[argv.index('--output')+1]).write_text(json.dumps(value))
                return 1 if fault[0]=='exit' else 0
            with patch.dict(hook.__globals__,original_execute=producer):
                self.assertEqual(hook('renew',profile,captured,root,77,legacy,vm),'legacy-wire')
                legacy.assert_called_once_with('renew',captured,'dhcp-original-renew',77);self.assertEqual(events,[]);legacy.reset_mock()
                with policy.Phase('restore',100,clock=lambda:1):self.assertEqual(hook('cached-acquire',profile,captured,root,77,legacy,vm),root/'dhcp-original-acquire.json')
                self.assertTrue(vm.report['originalRestoreDHCPAcquisition']['validated']);legacy.assert_not_called()
                for bad in ('exit','exception','complete','newAcknowledged','reusedAcknowledged','hash','captureChanged','configUnchanged','bootUnchanged','sourceUnchanged'):
                    fault[0]=bad;before=len(events);captured.write_text('{"closed":"capture"}')
                    with self.subTest(fault=bad),self.assertRaises((ValueError,TimeoutError)):hook('cached-acquire',profile,captured,root,77,legacy,vm)
                    self.assertEqual(len(events),before+1);legacy.assert_not_called()
                before=len(events)
                with self.assertRaises(ValueError):hook('fallback',profile,captured,root,77,legacy,vm)
                self.assertEqual(len(events),before);legacy.assert_not_called()
            # Run the actual existing producer's pinned-input and cached
            # prepacket AST blocks. No socket/namespace/VM code executes.
            source=pathlib.Path(__file__).with_name('dhcp-wire-vm.py');tree=ast.parse(source.read_bytes())
            main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
            input_node=next(n for n in main.body if isinstance(n,ast.If) and ast.unparse(n.test)=='args.cached_addresses')
            body_node=next(n for n in ast.walk(main) if isinstance(n,ast.If) and ast.unparse(n.test)=='cached is not None')
            blocks=compile(ast.fix_missing_locations(ast.Module(body=[input_node,body_node],type_ignores=[])),str(source),'exec')
            proof=captures.before();rows=[]
            for i in range(1,1001):
                row=dict(captures.ROW,mac=bytes([2,66,57,0,i//256,i%256]).hex(':'),
                    ip=str(ipaddress.IPv4Address(int(captures.LAN.network.network_address)+i+10)),xid=i,hostname=f'bmr-wire{i:04d}')
                row['offer']=row['ip'];rows.append(row)
            proof.update(requested=1000,leaseText='\n'.join(f"200 {r['mac']} {r['ip']} client *" for r in rows),leaseBefore={r['mac']:200 for r in rows})
            proof['wireReport'].update(requested=1000,acknowledged=1000,clients=rows)
            for bad in (None,'hash','config','boot','server'):
                saved=root/'captured1000.json';saved.write_text(json.dumps(proof));sha=hashlib.sha256(saved.read_bytes()).hexdigest()
                args=types.SimpleNamespace(cached_addresses=str(saved),cached_addresses_sha256='0'*64 if bad=='hash' else sha,resume=None,topology=None,clients=1000,wait_expected_cached_offer=True)
                scope=dict(args=args,pathlib=pathlib,hashlib=hashlib,json=json,cached=None,
                    parser=types.SimpleNamespace(error=lambda why:(_ for _ in ()).throw(ValueError(why))),
                    remote=lambda cmd:'changed' if bad=='config' and cmd.startswith('find ') else ('pinned configuration hashes' if cmd.startswith('find ') else ('300' if cmd=='date +%s' else '')),
                    report=dict(guestBootId=captures.OLD if bad=='boot' else captures.NEW),lan=captures.LAN,
                    cached_boot_clients=cached_boot_clients,check_current_leases=check_current_leases,lease_file='/tmp/dhcp.leases',
                    server_mac='52:54:00:50:00:ff' if bad=='server' else captures.ROW['serverMac'])
                if bad is None:
                    exec(blocks,scope);self.assertEqual(len(scope['cached_by_mac']),1000);self.assertEqual(scope['report']['cachedAddresses']['expiredHistoricalLeases'],1000)
                else:
                    with self.subTest(contract=bad),self.assertRaises(ValueError):exec(blocks,scope)


if __name__=='__main__':unittest.main()
