"""Local controller seams; none of these fixtures connects to a VM."""
import copy
import errno
import json
import pathlib
import runpy
import tempfile
import types
import unittest
import contextlib
import os
import signal
import subprocess
import sys
import time
from unittest import mock

from daemon_profile_window import DaemonProfileWindow
from daemon_profile_window import TARGETS
from lab_session import digest
from rig_cases import RIG
from rig_runner import target_lock as real_target_lock, verify_target_lock as real_verify_target_lock

API=runpy.run_path(str(RIG/'profile-daemon-vm.py'))
Context=API['TopologyProfileContext']
Budget=API['StandaloneProfileBudget']


class StandaloneProfileBoundsTests(unittest.TestCase):
    def budget(self):
        now=[100.0];budget=Budget(clock=lambda:now[0])
        return now,budget

    def vm(self):
        return types.SimpleNamespace(profile={'name':'fixture'},run=mock.Mock(return_value='run'),
            console=mock.Mock(return_value='console'),ownership=mock.Mock(),save=mock.Mock())

    def scope(self,vm,budget,report):
        backend={'measurement_process_scope':lambda *a,**k:contextlib.nullcontext()}
        return mock.patch.dict(API['standalone_profile_scope'].__wrapped__.__globals__,
            runpy=types.SimpleNamespace(run_path=lambda p:backend),verify_target_lock=mock.Mock())

    def test_absolute_active_and_closing_deadlines_never_reset_on_second_close(self):
        now,budget=self.budget();now[0]=1400
        self.assertEqual(budget.timeout(1800,'forward',reserve=10),10)
        now[0]=1410
        with mock.patch.object(signal,'setitimer') as timer:
            budget.begin_closing();self.assertEqual(budget.closing_end,1530)
            now[0]=1450;budget.begin_closing();timer.assert_called_once_with(signal.ITIMER_REAL,120)
        self.assertEqual(budget.remaining('closing'),80)
        now[0]=1530
        with self.assertRaises(TimeoutError):budget.remaining('closing expired')
        self.assertIsNotNone(budget.receipt()['deadlineError'])

    def test_insufficient_reserve_refuses_before_apply_and_actual_apply_dispatch(self):
        now,budget=self.budget();now[0]=1361
        with self.assertRaisesRegex(TimeoutError,'reserve'):budget.before_apply()
        vm=self.vm();original=vm.run;report={}
        with self.scope(vm,budget,report),API['standalone_profile_scope'](vm,3,report,budget):
            with self.assertRaisesRegex(TimeoutError,'reserve'):vm.run('profile-apply','write')
        original.assert_not_called();self.assertFalse(report['complete'])

    def test_run_console_clamps_and_checks_console_immediately_before_send(self):
        now,budget=self.budget();vm=self.vm();report={};run=vm.run;console=vm.console
        def call(command,label,**kwargs):
            now[0]=1421;kwargs['before_send']()
        console.side_effect=call
        now[0]=1410
        with self.scope(vm,budget,report),API['standalone_profile_scope'](vm,3,report,budget):
            vm.run('read','cmd',timeout=60)
            self.assertEqual(run.call_args.kwargs['timeout'],10)
            with self.assertRaises(TimeoutError):vm.console('read','serial',seconds=180)
        self.assertFalse(report['complete']);self.assertIs(vm.run,run);self.assertIs(vm.console,console)

    def test_run_return_after_expiry_demotes_even_if_timeout_is_caught(self):
        now,budget=self.budget();vm=self.vm();report={'complete':True}
        vm.run.side_effect=lambda *a,**k:now.__setitem__(0,1421)
        with self.scope(vm,budget,report),API['standalone_profile_scope'](vm,3,report,budget):
            try:vm.run('read','cmd')
            except TimeoutError:pass
        self.assertFalse(report['complete']);self.assertIn('read-closing',report['deadlineError'])

    def test_expired_closing_forbids_all_later_dispatch_after_caught_errors(self):
        now,budget=self.budget();vm=self.vm();run=vm.run;console=vm.console;report={'complete':True}
        with self.scope(vm,budget,report),mock.patch.object(signal,'setitimer'),API['standalone_profile_scope'](vm,3,report,budget):
            budget.begin_closing();now[0]=221
            for call in (lambda:vm.run('restored','read'),lambda:vm.console('read','restored')):
                with self.assertRaises(TimeoutError):call()
        run.assert_not_called();console.assert_not_called();self.assertFalse(report['complete'])

    def test_forwarding_reclamps_at_executor_after_plan_preparation_and_reserves_cleanup(self):
        now,budget=self.budget();vm=self.vm();now[0]=1300
        plan_timeout=budget.timeout(1800,'plan',reserve=10);now[0]=1350
        execute=mock.Mock(return_value=0)
        with mock.patch.dict(API['bounded_forwarding_executor'].__globals__,execute=execute,verify_target_lock=mock.Mock()):
            result=API['bounded_forwarding_executor'](vm,3,budget)(['child'],None,None,plan_timeout,'maintenance','scale')
        self.assertEqual(result,0);self.assertEqual(execute.call_args.args[3],60)
        now[0]=1411
        with mock.patch.dict(API['bounded_forwarding_executor'].__globals__,execute=execute,verify_target_lock=mock.Mock()):
            with self.assertRaises(TimeoutError):API['bounded_forwarding_executor'](vm,3,budget)(['child'],None,None,1800,'maintenance','scale')
        self.assertEqual(execute.call_count,1)

    def test_lease_or_owner_failure_never_dispatches(self):
        for failure in ('lease','owner'):
            now,budget=self.budget();vm=self.vm();run=vm.run;report={}
            verify=mock.Mock(side_effect=ValueError('lease')) if failure=='lease' else mock.Mock()
            if failure=='owner':vm.ownership.side_effect=ValueError('owner')
            backend={'measurement_process_scope':lambda *a,**k:contextlib.nullcontext()}
            with mock.patch.dict(API['standalone_profile_scope'].__wrapped__.__globals__,
                runpy=types.SimpleNamespace(run_path=lambda p:backend),verify_target_lock=verify):
                with self.assertRaisesRegex(ValueError,failure),API['standalone_profile_scope'](vm,3,report,budget):vm.run('read','cmd')
            run.assert_not_called()

    def test_backend_scope_exit_timeout_is_saved_as_failure(self):
        @contextlib.contextmanager
        def expired(*args,**kwargs):
            yield
            raise TimeoutError('caught backend alarm')
        now,budget=self.budget();vm=self.vm();report={'complete':True}
        with mock.patch.dict(API['standalone_profile_scope'].__wrapped__.__globals__,
            runpy=types.SimpleNamespace(run_path=lambda p:{'measurement_process_scope':expired})):
            with API['standalone_profile_scope'](vm,3,report,budget):pass
        self.assertFalse(report['complete']);self.assertIn('caught backend alarm',report['deadlineError'])

    def test_expired_session_refuses_before_backend_scope_or_any_dispatch(self):
        now,budget=self.budget();now[0]=1420;vm=self.vm();run=vm.run;report={}
        scope=mock.Mock()
        with mock.patch.dict(API['standalone_profile_scope'].__wrapped__.__globals__,
            runpy=types.SimpleNamespace(run_path=lambda p:{'measurement_process_scope':scope})):
            with self.assertRaises(TimeoutError),API['standalone_profile_scope'](vm,3,report,budget):
                self.fail('expired session yielded')
        scope.assert_not_called();run.assert_not_called();self.assertFalse(report['complete'])

    def test_invalid_dispatch_timeout_and_missing_child_cleanup_reserve_refuse(self):
        now,budget=self.budget()
        for value in (True,False,0,-1,float('inf'),float('nan'),'60'):
            with self.subTest(value=value),self.assertRaises(ValueError):budget.timeout(value,'invalid')
        now[0]=1410
        with self.assertRaises(TimeoutError):budget.timeout(1800,'no cleanup reserve',reserve=10)

    def test_default_and_managed_paths_do_not_install_timer_or_session_wrappers(self):
        vm=self.vm();old=vm.__dict__.copy();report={}
        with mock.patch.object(signal,'setitimer',side_effect=AssertionError('default timer')):
            with API['standalone_profile_scope'](vm,3,report,None):self.assertEqual(vm.__dict__,old)
        self.assertEqual(vm.__dict__,old);self.assertEqual(report,{})


class StandaloneProfileBoundsNativeTests(unittest.TestCase):
    def test_real_first_and_second_alarm_caught_still_fail_and_forbid_dispatch(self):
        # Real POSIX timer; short fixture budgets do not change production constants.
        if os.name!='posix':self.skipTest('real POSIX signal required')
        budget=Budget();budget.active_end=budget.started+0.3;budget.absolute_end=budget.started+0.6
        vm=types.SimpleNamespace(profile={},run=mock.Mock(),console=mock.Mock(),ownership=mock.Mock(),save=mock.Mock())
        report={'complete':True};run=vm.run
        with mock.patch.dict(API['standalone_profile_scope'].__wrapped__.__globals__,verify_target_lock=mock.Mock()):
            with API['standalone_profile_scope'](vm,3,report,budget):
                try:time.sleep(1)
                except TimeoutError:pass
                budget.begin_closing()
                try:time.sleep(1)
                except TimeoutError:pass
                with self.assertRaises(TimeoutError):vm.run('late','never')
        self.assertFalse(report['complete']);run.assert_not_called()

    def test_existing_owned_execute_timeout_reaps_real_child_before_return(self):
        if os.name!='posix':self.skipTest('real POSIX process group required')
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);pidfile=root/'pid'
            child="import os,pathlib,time;pathlib.Path("+repr(str(pidfile))+").write_text(str(os.getpid()));time.sleep(30)"
            budget=Budget();budget.active_end=budget.started+10.6
            vm=types.SimpleNamespace(profile={},ownership=mock.Mock())
            with mock.patch.dict(API['bounded_forwarding_executor'].__globals__,verify_target_lock=mock.Mock()):
                with self.assertRaises(subprocess.TimeoutExpired):
                    API['bounded_forwarding_executor'](vm,3,budget)([sys.executable,'-B','-c',child],root/'out',root/'err',1800,'maintenance','scale')
            self.assertTrue(pidfile.is_file());pid=int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError):os.kill(pid,0)


class ProfileDaemonControllerTests(unittest.TestCase):
    def context(self,root):
        from topology_state import TopologyState
        from topology_clients import TopologyClients
        from topology_owned_boot import OriginalPeerMeasurementOwner
        vm=types.SimpleNamespace(profile={'name':'fixture'},out=root/'parent',report={},stamp='old',remote='/tmp/bm-rig-transition-1')
        reader=TopologyState.__new__(TopologyState);reader.vm=vm
        reader.plan={'variant':'mixed','expected':{'lan':1000}}
        clients=TopologyClients(reader.plan,root)
        clients.report.update(prepared=True,clients=[dict(state='ready',identity={'id':i}) for i in range(1000)])
        clients.save()
        owner=OriginalPeerMeasurementOwner.__new__(OriginalPeerMeasurementOwner);owner.vm=vm;owner.verify=mock.Mock()
        lock=object();guard=mock.Mock()
        with mock.patch.dict(API['TopologyProfileContext'].__init__.__globals__,verify_target_lock=mock.Mock()):
            context=Context(vm,reader,clients,owner,lock,guard)
        return context

    def test_current_owner_client_journal_and_lease_checked_before_every_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);ctx=self.context(root);checks=mock.Mock()
            def forward(clients,report,save):report['complete']=True
            with mock.patch.dict(ctx.check.__globals__,verify_target_lock=checks,run_batch=mock.Mock(side_effect=forward)):
                result={};ctx.forward({'clients':ctx.expected},result,lambda:None)
                self.assertTrue(result['complete']);self.assertEqual(checks.call_count,2)
                self.assertEqual(ctx.owner.verify.call_count,3)
                self.assertTrue(all(c.kwargs=={'require_qualified':True} for c in ctx.owner.verify.call_args_list))

    def test_foreign_closed_or_changed_owner_and_journal_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx=self.context(pathlib.Path(tmp))
            with mock.patch.dict(ctx.check.__globals__,verify_target_lock=mock.Mock()):
                ctx.owner.verify.side_effect=ValueError('owner closed')
                with self.assertRaisesRegex(ValueError,'owner closed'):ctx.check('closed')
                ctx.owner.verify.side_effect=None
                for mutate in [lambda:ctx.clients.report.update(restored=True),
                    lambda:ctx.clients.report['clients'][0].update(state='intent'),
                    lambda:ctx.clients.report['clients'][0]['identity'].update(id=-1)]:
                    saved=copy.deepcopy(ctx.clients.report);mutate()
                    with self.assertRaises(ValueError):ctx.check('changed')
                    ctx.clients.report=saved
                (ctx.clients.directory/'ownership.json').write_text('{}')
                with self.assertRaisesRegex(ValueError,'journal pin'):ctx.check('disk-drift')
            with self.assertRaisesRegex(ValueError,'current owned'):
                Context(ctx.vm,ctx.reader,ctx.clients,types.SimpleNamespace(vm=ctx.vm),ctx.lock,ctx.guard)

    def test_forwarding_uses_actual_current_clients_and_refuses_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx=self.context(pathlib.Path(tmp))
            with mock.patch.dict(ctx.check.__globals__,verify_target_lock=mock.Mock(),run_batch=mock.Mock()) as namespace:
                with self.assertRaisesRegex(ValueError,'current clients'):ctx.forward({'clients':[]},{},lambda:None)
                self.assertFalse(namespace['run_batch'].called)
                with self.assertRaisesRegex(ValueError,'incomplete'):ctx.forward({'clients':ctx.expected},{},lambda:None)
                self.assertEqual(namespace['run_batch'].call_args.args[0],ctx.expected)

    def test_same_session_evidence_namespace_restores_on_success_and_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);ctx=self.context(root);old=ctx.vm.__dict__.copy()
            ctx.check=mock.Mock()
            for fail in (False,True):
                try:
                    with API['diagnostic_session'](ctx.vm.profile,root/'child',{},ctx) as vm:
                        self.assertIs(vm,ctx.vm);self.assertIs(vm,ctx.reader.vm);self.assertIs(vm,ctx.owner.vm)
                        self.assertNotEqual(vm.remote,old['remote']);self.assertNotEqual(vm.stamp,old['stamp'])
                        self.assertEqual(vm.out,root/'child');self.assertEqual(vm.report['runs'],[])
                        if fail:raise ValueError('body failed')
                except ValueError as error:self.assertEqual(str(error),'body failed')
                self.assertEqual(ctx.vm.__dict__,old)

    def test_post_apply_epoch_is_fresh_once_and_never_rebound_midwindow(self):
        vm=types.SimpleNamespace(hostname='bm-scale-s500',report={})
        window=DaemonProfileWindow(vm,attribution=True,run_id='a'*32)
        original=dict(epoch=dict(bootId='boot',pid=1,startTicks='10'),identities={'agentd':('a',1),'pppoed':('p',2)},
            executable=dict(path='/usr/bin/ucode',sha256='a'*64))
        current=copy.deepcopy(original);current['epoch'].update(pid=2,startTicks='20')
        window.state['epochs']['original']=original
        def epoch(label):window.state['epochs'][label]=copy.deepcopy(current);return copy.deepcopy(current)
        window.epoch=epoch
        self.assertEqual(window.bind_epoch(),current['epoch'])
        with self.assertRaisesRegex(ValueError,'already bound'):window.bind_epoch()
        window.verify_epoch('stable');current['epoch']['pid']=3
        with self.assertRaisesRegex(ValueError,'restarted'):window.verify_epoch('changed')
        self.assertEqual(window.bound_epoch['pid'],2)

    def test_apply_restart_cannot_change_other_daemons_boot_or_executable(self):
        for changed in ('same','boot','agent','executable'):
            vm=types.SimpleNamespace(hostname='bm-scale-s500',report={});window=DaemonProfileWindow(vm,attribution=True)
            original=dict(epoch={'bootId':'boot','pid':1,'startTicks':'10'},identities={'agentd':('a',1),'pppoed':('p',2)},executable={'sha256':'a'})
            current=copy.deepcopy(original)
            if changed!='same':current['epoch']['pid']=2
            if changed=='boot':current['epoch']['bootId']='other'
            if changed=='agent':current['identities']['agentd']=('a',2)
            if changed=='executable':current['executable']['sha256']='b'
            window.state['epochs']['original']=original;window.epoch=lambda label:current
            with self.subTest(changed=changed),self.assertRaises(ValueError):window.bind_epoch()

    def test_all_four_logs_are_retained_even_when_one_read_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm=types.SimpleNamespace(out=pathlib.Path(tmp));seen=[];report={}
            def read(vm,kind):
                seen.append(kind);(vm.out/(kind+'.jsonl')).write_bytes(b'raw\n')
                if kind=='context':raise ValueError('refused')
                return b'raw\n'
            with mock.patch.dict(API['collect_attribution'].__globals__,read_attribution_log=read):
                with self.assertRaisesRegex(ValueError,'context: refused'):API['collect_attribution'](vm,None,report)
            self.assertEqual(seen,['pass','context','instance','adopt']);self.assertEqual(len(report['attributionLogPins']),4)

    def test_collector_marker_demotes_run_after_full_normal_restoration_epoch(self):
        vm=types.SimpleNamespace(hostname='bm-scale-s500',report={},remote='/tmp/bm-rig-transition-1',console=mock.Mock(),save=mock.Mock())
        window=DaemonProfileWindow(vm,attribution=True);window.armed=True
        window.original={kind:b'original' for kind in TARGETS};window.metadata={kind:'644:0:0' for kind in TARGETS}
        base=dict(epoch={'bootId':'boot','pid':1,'startTicks':'10'},identities={'agentd':('a',1),'pppoed':('p',2)},executable={'sha256':'a'})
        restored=copy.deepcopy(base);restored['epoch']['pid']=3
        window.state['epochs']['original']=base;window.bound_epoch={'bootId':'boot','pid':2,'startTicks':'20'}
        window.verify_epoch=mock.Mock();window.epoch=mock.Mock(return_value=restored)
        def read(label,command):
            if label.startswith('restored-metadata-'):return b'644:0:0'
            if label.startswith('restored-'):return (digest(b'original')+'  module').encode()
            return b'123'
        vm.read=read;vm.check=lambda label,ok:self.assertTrue(ok,label)
        def run(label,command):
            if label=='profile-no-collector-error':raise ValueError('full marker')
        vm.run=mock.Mock(side_effect=run)
        with mock.patch('daemon_profile_window.time.sleep'):
            with self.assertRaisesRegex(ValueError,'full marker'):window.restore()
        window.epoch.assert_called_once_with('restored')
        self.assertTrue(window.state['restored']);self.assertTrue(window.state['watchdogExited'])
        self.assertEqual(window.state['collectorError'],'full marker')

    def test_reference_mapping_comparison_preserves_sticky_fields_and_allows_live_counters(self):
        before={'sessions':[dict(section='wan',ip='10.0.0.2',table=1,device='eth0',vlan=1,pool='pool',mac='a',uptime=10)],
            'assignments':[dict(ip='10.1.0.2',mac='b',wan='wan',wanIp='10.0.0.2',table=1,pref=100,assignedAt=10,age=1)]}
        after=copy.deepcopy(before);after['sessions'][0]['uptime']=20;after['assignments'][0]['age']=2
        self.assertTrue(API['reference_equal'](before,after))
        for field in ('wan','table','pref','assignedAt'):
            changed=copy.deepcopy(after);changed['assignments'][0][field]='changed'
            with self.subTest(field=field):self.assertFalse(API['reference_equal'](before,changed))

    def test_topology_pair_or_owner_is_required_before_any_apply(self):
        profile={'role':'scale','name':'fixture'}
        cases=[['--topology','plan'],['--wire-directory','proofs'],['--topology','plan','--wire-directory','proofs','--pass-attribution'],
            ['--pass-attribution'],['--wire-clients','proof','--rounds','3']]
        for extra in cases:
            with self.subTest(extra=extra),mock.patch.dict(API['main'].__globals__,load_profile=lambda p:profile,
                topology_inputs=lambda *a:({}, {}, {}),DaemonProfileWindow=mock.Mock(side_effect=AssertionError('apply not allowed'))):
                with self.assertRaises(SystemExit):API['main'](['--profile','fixture','--out','unused','--maintenance',*extra])


class CurrentOperationalIntegrationTests(unittest.TestCase):
    def run_controller(self,fault=None,lease_mode='closed'):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);wire=root/'wire.json';wire.write_text('{}');events=[];created=[]
            profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(root))
            if os.name!='posix':self.skipTest('real target_lock requires POSIX flock')
            leases=[]
            class Lease:
                def __enter__(self):
                    self.owner=real_target_lock(profile);self.fd=self.owner.__enter__();leases.append(self)
                    real_verify_target_lock(profile,self.fd);events.append('lease')
                    return types.SimpleNamespace(closed=True) if lease_mode=='invalid' else self.fd
                def close(self):
                    if self.owner is not None:self.owner.__exit__(None,None,None);self.owner=None
                def __exit__(self,*args):
                    if lease_mode=='closed':self.close();events.append('lease-closed')
                    else:events.append('lease-open')
            class VM:
                def __init__(self,profile,out,report):self.profile,self.out,self.report=profile,out,report
                def ownership(self):events.append('ownership')
                def save(self):pass
                def read(self,label,command):return b'1' if label.startswith('window-') else b'unchanged'
                def check(self,label,ok):
                    if not ok:raise ValueError(label)
            class Reference:
                def __init__(self,*args):pass
                def read(self,*args):return dict(snapshot=dict(boot='boot'),inventory=dict(sessions=[],assignments=[]))
                def processes(self,*args):return []
            class Window:
                def __init__(self,vm,**kwargs):self.state=dict(restored=False,watchdogExited=False,applied=False)
                def apply(self,*args):events.append('apply');self.state['applied']=True
                def restore(self):events.append('restore');self.state.update(restored=True,watchdogExited=True)
                def bind_epoch(self):return {}
                def verify_epoch(self,*args):pass
            class Guard:
                def __init__(self,*args):self.phases={};created.append(self)
                def collect(self,vm,lock,budget,phase,window=None):
                    events.append('guard-'+phase)
                    if phase==fault:raise ValueError('guard '+phase)
                    if phase=='after':assert window.state['restored'] and window.state['watchdogExited']
                    self.phases[phase]=dict(admission=True)
                def finish(self,vm,budget,lease_closed):
                    events.append('finish')
                    assert type(lease_closed) is bool
                    if lease_closed is not True:
                        vm.report.update(complete=False,currentGuardError='known-helper admission owned lease descriptor closed')
                    else:assert vm.report['complete'] is (fault is None)
                    self.final=copy.deepcopy(vm.report)
            class Budget:
                child_cleanup_seconds=10
                failure=None
                def before_apply(self):events.append('reserve')
                def begin_closing(self):events.append('closing')
                def timeout(self,seconds,*args,**kw):return seconds
                def receipt(self):return {}
            def forwarding(plan,profile,directory,*args,**kwargs):
                directory.mkdir();(directory/'result.json').write_text('{}');events.append('forward');return dict(complete=True)
            @contextlib.contextmanager
            def session(profile,out,report,managed):yield VM(profile,out,report)
            replacements=dict(load_profile=lambda _:profile,target_lock=lambda _:Lease(),diagnostic_session=session,
                standalone_profile_scope=lambda *a:contextlib.nullcontext(),StandaloneProfileBudget=Budget,
                ReferenceState=Reference,DaemonProfileWindow=Window,platform_identities=lambda _:[],
                kernel_proof=lambda *a,**k:{},plan_case=lambda *a,**k:dict(timeoutSeconds=1800),run_case=forwarding,
                fingerprint=lambda _:'pin',source_hashes=lambda :{},collect_attribution=lambda *a:events.append('logs'))
            try:
                with mock.patch.dict(API['main'].__globals__,**replacements),mock.patch('profile_current_guard.CurrentOperationalGuard',Guard),mock.patch.object(os,'geteuid',return_value=0,create=True):
                    code=API['main'](['--profile','profile','--out',str(root/'out'),'--wire-clients',str(wire),'--maintenance','--rounds','1','--pass-attribution','--current-guard','spec','--current-guard-sha256','a'*64])
                return code,events,created[0].final
            finally:
                for lease in leases:lease.close()

    def test_guard_uses_same_owner_before_apply_after_restore_and_final_lease_close(self):
        code,events,report=self.run_controller();self.assertEqual(code,0,report)
        self.assertTrue(report['complete'])
        self.assertIsNone(report.get('error'));self.assertIsNone(report.get('currentGuardError'))
        self.assertEqual(events.count('forward'),1)
        self.assertEqual(len(report['children']),1);self.assertIs(report['children'][0]['complete'],True)
        self.assertLess(events.index('guard-before'),events.index('apply'))
        self.assertLess(events.index('apply'),events.index('forward'))
        self.assertLess(events.index('forward'),events.index('restore'))
        self.assertLess(events.index('restore'),events.index('guard-after'))
        self.assertLess(events.index('lease-closed'),events.index('finish'))

    def test_guard_failure_before_apply_does_not_write_and_closing_failure_demotes(self):
        for fault in ['before','after']:
            with self.subTest(fault=fault):
                code,events,report=self.run_controller(fault);self.assertEqual(code,1,report)
                self.assertFalse(report['complete'])
                self.assertLess(events.index('lease-closed'),events.index('finish'))
                if fault=='before':
                    self.assertEqual(report.get('error'),'ValueError: guard before')
                    self.assertIsNone(report.get('currentGuardError'))
                    self.assertNotIn('apply',events);self.assertNotIn('forward',events)
                    self.assertNotIn('guard-after',events);self.assertEqual(report['children'],[])
                else:
                    self.assertIsNone(report.get('error'))
                    self.assertEqual(report.get('currentGuardError'),'guard after')
                    self.assertEqual(events.count('forward'),1)
                    self.assertEqual(len(report['children']),1);self.assertIs(report['children'][0]['complete'],True)
                    self.assertLess(events.index('forward'),events.index('restore'))
                    self.assertLess(events.index('restore'),events.index('guard-after'))

    def test_guard_options_are_paired_and_restricted_before_candidate_or_guest_use(self):
        for extra in [['--current-guard','spec'],['--current-guard-sha256','a'*64],
            ['--current-guard','spec','--current-guard-sha256','a'*64]]:
            with mock.patch.dict(API['main'].__globals__,load_profile=lambda _:dict(role='scale'),DaemonProfileWindow=mock.Mock(side_effect=AssertionError('no guest'))):
                with self.assertRaises(SystemExit):API['main'](['--profile','p','--out','o','--wire-clients','x','--maintenance',*extra])


    def test_real_owned_active_descriptor_refuses_publication_after_restore(self):
        code,events,report=self.run_controller(lease_mode='active')
        self.assertEqual(code,1);self.assertFalse(report['complete'])
        self.assertEqual(report['currentGuardError'],'known-helper admission owned lease descriptor closed')
        self.assertEqual(events.count('forward'),1)
        self.assertLess(events.index('restore'),events.index('guard-after'))
        self.assertLess(events.index('lease-open'),events.index('finish'))
        self.assertNotIn('lease-closed',events)

    def test_closed_attribute_object_cannot_substitute_for_integer_owner(self):
        code,events,report=self.run_controller(lease_mode='invalid')
        self.assertEqual(code,1);self.assertFalse(report['complete'])
        self.assertEqual(report['currentGuardError'],'known-helper admission owned lease descriptor closed')
        self.assertEqual(events.count('forward'),1)
        self.assertLess(events.index('lease-open'),events.index('finish'))


class LeaseDescriptorFinalizationTests(unittest.TestCase):
    def lock_profile(self,root):
        return dict(rigRoot=str(root),name='fixture',host='127.0.0.1',port=2222)

    def test_real_target_lock_integer_open_then_closed(self):
        if os.name!='posix':self.skipTest('POSIX flock required')
        with tempfile.TemporaryDirectory() as tmp:
            profile=self.lock_profile(tmp)
            with real_target_lock(profile) as fd:
                self.assertIs(type(fd),int);real_verify_target_lock(profile,fd)
                self.assertIs(API['target_lock_closed'](fd),False)
            self.assertIs(API['target_lock_closed'](fd),True)

    def test_invalid_types_and_standard_descriptors_never_call_fstat(self):
        values=[None,True,False,'3',3.0,-1,0,1,2,types.SimpleNamespace(closed=True)]
        with mock.patch.object(os,'fstat',side_effect=AssertionError('invalid descriptor reached kernel')) as fstat:
            for value in values:
                with self.subTest(value=value):self.assertIs(API['target_lock_closed'](value),False)
            fstat.assert_not_called()

    def test_only_ebadf_is_positive_closed_evidence(self):
        for number in [errno.EIO,errno.EPERM,errno.EINVAL,None]:
            with self.subTest(errno=number),mock.patch.object(os,'fstat',side_effect=OSError(number,'unread')):
                self.assertIs(API['target_lock_closed'](9),False)
        with mock.patch.object(os,'fstat',side_effect=OSError(errno.EBADF,'closed')):
            self.assertIs(API['target_lock_closed'](9),True)

    def test_out_of_range_integer_cannot_grant_closure(self):
        for error in [OverflowError('too large'),ValueError('invalid')]:
            with self.subTest(error=type(error).__name__),mock.patch.object(os,'fstat',side_effect=error):
                self.assertIs(API['target_lock_closed'](1<<100),False)

    def test_reused_descriptor_is_open_and_refuses(self):
        if os.name!='posix':self.skipTest('POSIX flock required')
        with tempfile.TemporaryDirectory() as tmp:
            with real_target_lock(self.lock_profile(tmp)) as fd:pass
            # The closed descriptor can be reused; a fresh successful fstat is
            # never evidence of the previous generation's closure.
            with open(pathlib.Path(tmp)/'replacement','xb') as stream:
                self.assertEqual(stream.fileno(),fd)
                self.assertIs(API['target_lock_closed'](fd),False)

    def publication(self,root,closed):
        from profile_current_guard import CurrentOperationalGuard
        guard=object.__new__(CurrentOperationalGuard)
        guard.failed=None;guard.phases={p:dict(admission=True) for p in ('before','after')}
        guard.row={};guard.recheck=lambda:None
        class VM:
            out=root
            report=dict(complete=True,currentOperationalGuard=guard.row)
            def save(self):
                from lab_session import LabSession
                LabSession.save(self)
        vm=VM();budget=types.SimpleNamespace(remaining=lambda label:10)
        guard.finish(vm,budget,closed)
        self.assertEqual(json.loads((root/'result.json').read_bytes()),vm.report)
        return vm.report,guard.row

    def test_real_finish_rejects_open_lease_with_exact_reason(self):
        if os.name!='posix':self.skipTest('POSIX flock required')
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            with real_target_lock(self.lock_profile(root)) as fd:
                report,row=self.publication(root,API['target_lock_closed'](fd))
            self.assertFalse(report['complete'])
            self.assertEqual(report['currentGuardError'],'known-helper admission owned lease descriptor closed')
            self.assertIs(row['normalPublicationClosed'],False)
            self.assertIsNone(row['currentOnlyLiveAttributionAdmission'])

    def test_real_finish_publishes_after_real_lease_closure(self):
        if os.name!='posix':self.skipTest('POSIX flock required')
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            with real_target_lock(self.lock_profile(root)) as fd:pass
            report,row=self.publication(root,API['target_lock_closed'](fd))
            self.assertIs(report['complete'],True)
            self.assertIs(row['ownedLeaseDescriptorClosed'],True)
            self.assertIs(row['normalPublicationClosed'],True)
            self.assertIs(row['currentOnlyLiveAttributionAdmission'],True)



class ProfileWindowRestartGuardTests(unittest.TestCase):
    def capture(self, root):
        # Real window generation/apply/restore logic; external VM calls are local
        # spies. The POSIX cases below execute its exact generated switch against
        # private fixture paths and the shipped service_stopped function body.
        from daemon_profile_window import SOURCES
        class VM:
            hostname='bm-scale-s500'
            remote='/tmp/bm-rig-transition-1'
            stamp='fixture'
            def __init__(self):
                self.root=root;self.report={};self.uploads={};self.calls=[]
            def check(self, name, passed):
                if passed is not True:raise AssertionError(name)
            def save(self):pass
            def upload(self, name, body):self.uploads[name]=body
            def run(self, label, command, *args, **kwargs):
                self.calls.append(('run',label,command))
                return types.SimpleNamespace(returncode=0,stdout=b'',stderr=b'')
            def console(self, command, label, **kwargs):
                self.calls.append(('console',label,command))
            def read(self, label, command):
                if label.startswith('original-'):
                    return SOURCES[label.removeprefix('original-')].read_bytes()
                if label.startswith('metadata-') or label.startswith('restored-metadata-'):
                    return b'644:0:0\n'
                if label.startswith('restored-'):
                    return (digest(SOURCES[label.removeprefix('restored-')].read_bytes())+'  restored\n').encode()
                if label=='profile-watchdog-pid':return b'123\n'
                raise AssertionError('unexpected fixture read '+label)
        vm=VM();window=DaemonProfileWindow(vm)
        with mock.patch('daemon_profile_window.time.sleep'):
            window.apply('fixture-boot');window.restore()
        return vm,window

    def shell_fixture(self, root, vm):
        init=RIG.parent/'packages/bm-wanbind/files/etc/init.d/bm-wanbind'
        source=init.read_text()
        body=source.split('service_stopped() {',1)[1].split('\n}',1)[0]
        self.assertIn('[ "$PKG_UPGRADE" = "1" ]',body)
        self.assertIn('/usr/sbin/bmwan flush',body)
        spy=root/'bmwan';events=root/'events'
        spy.write_text('#!/bin/sh\nprintf "flush:%s\\n" "$*" >> "$BM_FIXTURE_EVENTS"\n')
        spy.chmod(0o700)
        hook=root/'init-fixture'
        # Only executable path substitution is fixture-specific; guard and
        # flush behavior are copied from the shipped init body, not mirrored.
        hook.write_text('#!/bin/sh\nlogger() { :; }\nservice_stopped() {'+
            body.replace('/usr/sbin/bmwan',str(spy))+'\n}\n'+
            'case "$1" in stop|restart) service_stopped;; *) exit 2;; esac\n'+
            'printf "verb:%s:guard:%s\\n" "$1" "${PKG_UPGRADE-absent}" >> "$BM_FIXTURE_EVENTS"\n')
        hook.chmod(0o700)
        stage=root/'stage';stage.mkdir()
        for name,body in vm.uploads.items():(stage/name).write_bytes(body)
        hostname=root/'hostname';hostname.write_text('bm-scale-s500\n')
        boot=root/'boot';boot.write_text('fixture-boot\n')
        switch=vm.uploads['switch.sh'].decode()
        self.assertEqual(switch.count('PKG_UPGRADE=1 /etc/init.d/bm-wanbind restart'),1)
        switch=switch.replace(vm.remote,str(stage)).replace('/etc/init.d/bm-wanbind',str(hook))
        switch=switch.replace('/proc/sys/kernel/hostname',str(hostname)).replace('/proc/sys/kernel/random/boot_id',str(boot))
        targets={}
        for name,path in TARGETS.items():
            local=root/(name+'-installed.uc');local.write_bytes(vm.uploads[name+'-original.uc'])
            switch=switch.replace(path,str(local));targets[name]=local
        (stage/'switch.sh').write_text(switch)
        env=os.environ.copy();env.pop('PKG_UPGRADE',None);env['BM_FIXTURE_EVENTS']=str(events)
        return stage,hook,events,env,targets

    def test_apply_normal_restore_and_watchdog_share_scoped_no_flush_restart(self):
        with tempfile.TemporaryDirectory(prefix='bm-pw-') as tmp:
            vm,window=self.capture(pathlib.Path(tmp))
            switch=vm.uploads['switch.sh'].decode();watchdog=vm.uploads['watchdog.sh'].decode()
            self.assertEqual(switch.splitlines()[-1],'PKG_UPGRADE=1 /etc/init.d/bm-wanbind restart')
            self.assertNotIn('\n/etc/init.d/bm-wanbind restart\n',switch)
            self.assertIn(('run','profile-apply','sh '+vm.remote+'/switch.sh diagnostic'),vm.calls)
            self.assertIn(('console','profile-restore','sh '+vm.remote+'/switch.sh original'),vm.calls)
            self.assertIn('sh '+vm.remote+'/switch.sh original\n',watchdog)
            self.assertNotIn('/etc/init.d/bm-wanbind',watchdog)
            self.assertTrue(window.state['applied']);self.assertTrue(window.state['restored'])
            self.assertTrue(window.state['watchdogExited'])

    def test_real_generated_apply_restore_and_watchdog_switch_preserve_hook_rules(self):
        if os.name!='posix':self.skipTest('real POSIX shell required')
        with tempfile.TemporaryDirectory(prefix='bm-pw-') as tmp:
            root=pathlib.Path(tmp);vm,window=self.capture(root)
            stage,hook,events,env,targets=self.shell_fixture(root,vm)
            for variant in ('verify','diagnostic','original'):
                got=subprocess.run(['/bin/sh',str(stage/'switch.sh'),variant],env=env,capture_output=True,timeout=10)
                self.assertEqual(got.returncode,0,got.stderr.decode());self.assertEqual(got.stderr,b'')
                if variant=='verify':self.assertFalse(events.exists())
                else:
                    for name,path in targets.items():
                        self.assertEqual(path.read_bytes(),vm.uploads[name+'-'+variant+'.uc'])
            watchdog=vm.uploads['watchdog.sh'].decode()
            restore=next(x for x in watchdog.splitlines() if x=='sh '+vm.remote+'/switch.sh original')
            # Run only the exact watchdog's shared restoration dispatch, not a
            # timer or a modeled recovery loop. The 1500s production watchdog
            # and its unchanged closure gates are covered separately.
            got=subprocess.run(['/bin/sh','-c',restore.replace(vm.remote,str(stage))],env=env,capture_output=True,timeout=10)
            self.assertEqual(got.returncode,0,got.stderr.decode());self.assertEqual(got.stderr,b'')
            self.assertEqual(events.read_text().splitlines(),['verb:restart:guard:1']*3)
            for name,path in targets.items():self.assertEqual(path.read_bytes(),vm.uploads[name+'-original.uc'])

    def test_real_regular_service_stop_still_flushes_and_upgrade_env_is_local(self):
        if os.name!='posix':self.skipTest('real POSIX shell required')
        with tempfile.TemporaryDirectory(prefix='bm-pw-') as tmp:
            root=pathlib.Path(tmp);vm,_=self.capture(root)
            stage,hook,events,env,targets=self.shell_fixture(root,vm)
            original=os.environ.get('PKG_UPGRADE')
            for variant,values in [('stop',env),('restart',{**env,'PKG_UPGRADE':'1'}),('stop',env)]:
                got=subprocess.run(['/bin/sh',str(hook),variant],env=values,capture_output=True,timeout=10)
                self.assertEqual(got.returncode,0,got.stderr.decode());self.assertEqual(got.stderr,b'')
            self.assertEqual(events.read_text().splitlines(),[
                'flush:flush','verb:stop:guard:absent','verb:restart:guard:1','flush:flush','verb:stop:guard:absent'])
            self.assertEqual(os.environ.get('PKG_UPGRADE'),original)




class PPPProfileWindowTests(unittest.TestCase):
    def test_role_is_explicit_and_epoch_only_restarts_ppp(self):
        vm=types.SimpleNamespace(hostname='bm-scale-s500',report={})
        with self.assertRaises(ValueError):DaemonProfileWindow(vm,ppp=True)
        window=DaemonProfileWindow(vm,attribution=True,ppp=True)
        original=dict(epoch=dict(bootId='boot',pid=10,startTicks='10'),
            identities={'agentd':('a',1),'wanbindd':('w',2)},executable=dict(path='/usr/bin/ucode',sha256='a'*64))
        value=copy.deepcopy(original);value['epoch'].update(pid=20,startTicks='20')
        window.state['epochs']['original']=copy.deepcopy(original)
        window.epoch=lambda label:copy.deepcopy(value)
        window.state['epochs']['instrumented']=copy.deepcopy(value)
        self.assertEqual(window.bind_epoch(),value['epoch']);window.verify_epoch('same')
        for kind in ('agentd','wanbindd'):
            changed=copy.deepcopy(value);changed['identities'][kind]=('changed',9)
            window.epoch=lambda label:changed
            with self.subTest(kind=kind),self.assertRaises(ValueError):window.verify_epoch('drift')
        window.epoch=lambda label:{**value,'epoch':{**value['epoch'],'startTicks':'21'}}
        with self.assertRaises(ValueError):window.verify_epoch('restarted')
        self.assertEqual(window.bound_epoch,dict(bootId='boot',pid=20,startTicks='20'))

    def capture(self,root):
        from daemon_profile_window import PPP_SOURCES
        sources=PPP_SOURCES
        class VM:
            hostname='bm-scale-s500';remote='/tmp/bm-rig-transition-1';stamp='ppp-fixture'
            def __init__(self):self.root=root;self.report={};self.uploads={};self.calls=[]
            def save(self):pass
            def upload(self,name,body):self.uploads[name]=body
            def check(self,label,passed):
                if passed is not True:raise AssertionError(label)
            def run(self,label,command,*args,**kwargs):
                self.calls.append((label,command));return types.SimpleNamespace(returncode=0,stdout=b'',stderr=b'')
            def console(self,command,label,**kwargs):self.calls.append((label,command))
            def read(self,label,command):
                if label=='original-ppp':return sources['ppp'].read_bytes()
                if label.startswith('metadata-') or label.startswith('restored-metadata-'):return b'644:0:0'
                if label=='restored-ppp':return (digest(sources['ppp'].read_bytes())+' restored').encode()
                if label=='profile-watchdog-pid':return b'123'
                raise AssertionError(label)
        vm=VM();window=DaemonProfileWindow(vm,attribution=True,ppp=True,run_id='a'*32)
        original=dict(epoch=dict(bootId='fixture-boot',pid=1,startTicks='10'),
            identities={'agentd':('a',1),'wanbindd':('w',2)},executable={'sha256':'a'})
        restored=copy.deepcopy(original);restored['epoch'].update(pid=3,startTicks='30')
        def epoch(label):
            value=restored if label=='restored' else original
            window.state['epochs'][label]=copy.deepcopy(value);return copy.deepcopy(value)
        window.epoch=epoch
        with mock.patch('daemon_profile_window.time.sleep'):window.apply('fixture-boot')
        return vm,window

    def test_ppp_apply_normal_restore_and_collector_failure_keep_exact_backup(self):
        with tempfile.TemporaryDirectory(prefix='bm-ppp-window-') as tmp:
            vm,window=self.capture(pathlib.Path(tmp));window.bound_epoch=dict(bootId='fixture-boot',pid=2,startTicks='20')
            window.verify_epoch=mock.Mock(side_effect=ValueError('instrumented epoch drift'))
            with mock.patch('daemon_profile_window.time.sleep'),self.assertRaisesRegex(ValueError,'epoch drift'):window.restore()
            self.assertTrue(window.state['restored']);self.assertTrue(window.state['watchdogExited'])
            self.assertEqual(set(window.original),{'ppp'});self.assertEqual(set(window.state['backup']),{'ppp'})
            self.assertEqual(vm.uploads['ppp-original.uc'],(pathlib.Path(tmp)/'recovery/ppp-fixture/ppp-original.uc').read_bytes())
            switch=vm.uploads['switch.sh'].decode();self.assertEqual(switch.splitlines()[-1],'PKG_UPGRADE=1 /etc/init.d/bm-pppoe restart')
            self.assertNotIn('bm-wanbind restart',switch);self.assertIn('ppp.jsonl',dict(vm.calls)['profile-empty-logs'])
            self.assertIn(('profile-restore','sh '+vm.remote+'/switch.sh original'),vm.calls)
            self.assertIn('sh '+vm.remote+'/switch.sh original',vm.uploads['watchdog.sh'].decode())

    def test_real_generated_ppp_switch_restores_bytes_mode_and_refuses_changed_source(self):
        if os.name!='posix':self.skipTest('real POSIX shell required')
        from daemon_profile_window import PPP_TARGETS
        with tempfile.TemporaryDirectory(prefix='bm-ppp-switch-') as tmp:
            root=pathlib.Path(tmp);vm,window=self.capture(root);stage=root/'stage';stage.mkdir()
            for name,body in vm.uploads.items():(stage/name).write_bytes(body)
            installed=root/'live.uc';installed.write_bytes(vm.uploads['ppp-original.uc']);installed.chmod(0o644)
            hostname=root/'hostname';hostname.write_text('bm-scale-s500\n');boot=root/'boot';boot.write_text('fixture-boot\n')
            events=root/'events';service=root/'service';service.write_text('#!/bin/sh\nprintf "%s:%s\\n" "$1" "${PKG_UPGRADE-absent}" >> "$BM_PPP_EVENTS"\n');service.chmod(0o700)
            text=vm.uploads['switch.sh'].decode().replace(vm.remote,str(stage)).replace(PPP_TARGETS['ppp'],str(installed))
            text=text.replace('/proc/sys/kernel/hostname',str(hostname)).replace('/proc/sys/kernel/random/boot_id',str(boot))
            text=text.replace('/etc/init.d/bm-pppoe',str(service));(stage/'switch.sh').write_text(text)
            env={**os.environ,'BM_PPP_EVENTS':str(events)};env.pop('PKG_UPGRADE',None)
            for variant in ('diagnostic','original'):
                got=subprocess.run(['/bin/sh',str(stage/'switch.sh'),variant],env=env,capture_output=True,timeout=10)
                self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stderr,b'')
                self.assertEqual(installed.read_bytes(),vm.uploads['ppp-'+variant+'.uc']);self.assertEqual(installed.stat().st_mode&0o777,0o644)
            before=events.read_bytes();installed.write_bytes(b'foreign')
            got=subprocess.run(['/bin/sh',str(stage/'switch.sh'),'diagnostic'],env=env,capture_output=True,timeout=10)
            self.assertNotEqual(got.returncode,0);self.assertEqual(installed.read_bytes(),b'foreign');self.assertEqual(events.read_bytes(),before)
            self.assertEqual(before,b'restart:1\nrestart:1\n')

    def test_ppp_cli_rejects_implicit_or_managed_mode_before_guest_use(self):
        with mock.patch.dict(API['main'].__globals__,load_profile=lambda _:dict(role='scale')):
            for extra in ([],['--pass-attribution','--topology','t','--wire-directory','w']):
                with self.subTest(extra=extra),self.assertRaises(SystemExit):
                    API['main'](['--profile','p','--out','unused','--ppp-pass-attribution',*extra])


if __name__=='__main__':unittest.main()
