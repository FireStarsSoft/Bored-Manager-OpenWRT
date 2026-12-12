"""Ordinary receiver adapter fixtures; no installed VM or delivery qualification."""
import contextlib
import copy
import io
import json
import os
import pathlib
import runpy
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import notify_receiver_normal as n
import notify_receiver_trace as trace
import notify_receiver_window as window
import notify_receiver_batch as batch
import test_notify_receiver_trace as parser_fixtures
import test_notify_receiver_window as receiver_fixtures
import test_topology_owned_boot as owner_fixtures
from rig_cases import RIG
from rig_runner import save_json


def ordinary_state(epoch=0):
    state=receiver_fixtures.reference()
    client=state['inventory']['assignments'][0]
    old=f"{client['pref']}: from {client['ip']} lookup {client['table']}"
    if client['ip']=='10.10.0.1':
        client['ip']='10.10.4.1'
        state['snapshot']['rules']=state['snapshot']['rules'].replace(old,f"{client['pref']}: from {client['ip']} lookup {client['table']}")
    for row in state['inventory']['assignments']:row['assignedAt']=123
    state['daemons']=receiver_fixtures.daemons(epoch)
    state['platform']=[dict(receiver_fixtures.proc(name,pid,pid),cmdline='/sbin/'+name)
                       for name,pid in (('netifd',40),('ubusd',50))]
    for row in state['daemons']+state['platform']:
        uid=81 if row['name']=='ubusd' else 0
        row['status']+='Uid:\t'+ '\t'.join([str(uid)]*4)+'\n'
    return state


def wire(state):
    return dict(complete=True,ssh='127.0.0.1:2222',requested=1000,acknowledged=1000,lan='10.10.0.1/21',
        guestBootId=state['snapshot']['boot'].strip(),clients=[dict(row,state='bound',offer=row['ip'],xid=index,
        leaseSeconds=3600,serverMac='52:54:00:42:19:01') for index,row in enumerate(state['inventory']['assignments'])])


def prepared(state):
    result={}
    for role,name in window.ROLES.items():
        pid,start=n.identities(state['daemons'])[name]
        result[role]=dict(bootId=state['snapshot']['boot'].strip(),role=role,pid=int(pid.split('/')[-1]),startTicks=str(start),
            argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/'+name+'.uc',''])
    return result


@contextlib.contextmanager
def state_fixture(test):
    # Real full kernel/cohort/ACK and real capture_sticky parser/file brackets;
    # only the bounded guest transport and full-state producer are local fixtures.
    with tempfile.TemporaryDirectory() as temp:
        root=pathlib.Path(temp);state=ordinary_state();ack=wire(state)
        ack_path=root/'wire.json';save_json(ack_path,ack);ack_pin=n.read_file(ack_path,n.hp.WORKLOAD_BYTES)[1]
        report={};save=lambda:n.hp.save_report(root/'result.json',report)
        owner=SimpleNamespace(wire_pin=ack_pin,boot=state['snapshot']['boot'].strip(),guard=Mock(),remaining=lambda recovery:600)
        obj=n.OriginalReceiverWorkload.__new__(n.OriginalReceiverWorkload)
        obj.owner,obj.report,obj.save,obj.recovery=owner,report,save,False
        obj.io=SimpleNamespace(deadline=time.monotonic()+600,phase_deadline=None)
        obj.scope=lambda *args:contextlib.nullcontext()
        obj.vm=SimpleNamespace(out=root,report=report,save=save,ssh=['fixture-only'])
        leases=['2000 '+r['mac']+' '+r['ip']+' fixture *' for r in ack['clients']]
        obj.vm.read=Mock(side_effect=lambda label,command: ('1000\n' if command=='date +%s' else '\n'.join(leases)+'\n').encode())
        saved=dict(schema=1,sticky={r['mac']:r['wan'] for r in state['inventory']['assignments']},
                   assignedAt={r['mac']:r['assignedAt'] for r in state['inventory']['assignments']},held={})
        def read(label):save_json(root/(label+'-state.json'),state);return copy.deepcopy(state)
        obj.reader=SimpleNamespace(read=read);obj.pins=[]
        def bounded(argv,*,record,out_dir,label,**kwargs):
            raw=(n.hp.sha_bytes(parser_fixtures.encoded(saved))+'  /etc/bm/state/wanbind-rig_clients.json\n').encode() if 'sha256sum' in argv[-1] else parser_fixtures.encoded(saved)
            path=out_dir/(label+'.stdout');path.write_bytes(raw)
            record['stdout']=n.read_file(path,n.hp.WORKLOAD_BYTES)[1]
            record['stderr']=dict(path=str(out_dir/(label+'.stderr')),bytes=0,sha256=n.hp.sha_bytes(b''))
            return dict(stdout=raw,stderr=b'')
        import decision_session
        with patch.object(decision_session,'bounded_command',side_effect=bounded):
            yield SimpleNamespace(obj=obj,state=state,saved=saved,ack=ack,leases=leases,root=root,ack_path=ack_path)


class NormalReceiverTests(unittest.TestCase):
    def test_explicit_original_passive_admission_keeps_managed_profile_required(self):
        self.assertTrue(n.owner_mode(True,'passive',None,None))
        self.assertFalse(n.owner_mode(False,'reconnect','actual.json','a'*64))
        for args in ((True,'reconnect',None,None),(True,'passive','actual.json','a'*64),
                     (False,'passive',None,None),(False,'passive','actual.json',None),(1,'passive',None,None)):
            with self.subTest(args=args),self.assertRaises(ValueError):n.owner_mode(*args)

    def test_fixed_five_process_context_refuses_unknown_numeric_and_foreign_argv(self):
        expected=n.census(ordinary_state());self.assertEqual(n.fixed_processes(expected),expected)
        changes=[lambda x:x.pop('ubusd'),lambda x:x.update(foreign=x['agentd']),
            lambda x:x['agentd'].update(pid=True),lambda x:x['netifd'].update(startTicks=40),
            lambda x:x['ubusd'].update(argv=['/sbin/foreign','']),lambda x:x['agentd']['argv'].__setitem__(1,'-X'),
            lambda x:x['ubusd'].update(pid=x['netifd']['pid']),lambda x:x['netifd'].update(argv=['/sbin/netifd','\0','']),
            lambda x:x['netifd'].update(argv=['/sbin/netifd','x'*513,''])]
        for mutate in changes:
            bad=copy.deepcopy(expected);mutate(bad)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):n.fixed_processes(bad)

    def test_actual_census_pins_four_uids_and_refuses_unread_ambiguous_or_nonroot_agent(self):
        state=ordinary_state();expected=n.census(state)
        self.assertEqual(expected['agentd']['uids'],[0,0,0,0])
        self.assertEqual(expected['netifd']['uids'],[0,0,0,0])
        self.assertEqual(expected['ubusd']['uids'],[81,81,81,81])
        self.assertEqual(n.fixed_processes(expected),expected)
        for status in ('VmRSS: 100 kB\n','VmRSS: 100 kB\nUid:\t81\t81\t81\n',
                'VmRSS: 100 kB\nUid:\t81\t81\t81\t-1\n',
                'VmRSS: 100 kB\nUid:\t81\t81\t81\tbad\n',
                'VmRSS: 100 kB\nUid:\t81\t81\t81\t81\nUid:\t81\t81\t81\t81\n'):
            bad=copy.deepcopy(state);bad['platform'][1]['status']=status
            with self.subTest(status=status),self.assertRaises(ValueError):n.census(bad)
        bad=copy.deepcopy(state);bad['daemons'][0]['status']='VmRSS: 100 kB\nUid:\t81\t81\t81\t81\n'
        with self.assertRaises(ValueError):n.census(bad)
        for value in (None,[],[81]*3,[81]*5,[81,81,81,-1],[81,81,81,True],[81,81,81,81.0],['81']*4):
            bad=copy.deepcopy(expected);bad['ubusd']['uids']=value
            with self.subTest(uids=value),self.assertRaises(ValueError):n.fixed_processes(bad)
        bad=copy.deepcopy(expected);bad['ubusd'].pop('uids')
        with self.assertRaises(ValueError):n.fixed_processes(bad)

    def test_two_diagnostic_and_two_restoration_restarts_are_exact_and_platform_fixed(self):
        old,diag,after=ordinary_state(),ordinary_state(1),ordinary_state(2)
        gen=prepared(diag)
        self.assertEqual(n.generation_proof(old,diag,'diagnostic-before',receivers=gen)['phase'],'diagnostic-before')
        n.generation_proof(old,diag,'diagnostic-after',diagnostic=diag)
        n.generation_proof(old,after,'original-after',diagnostic=diag)
        for fault in ('agent','netifd','ubusd','one-receiver','foreign-prepared','late-receiver','no-diagnostic'):
            changed=copy.deepcopy(diag);expected=copy.deepcopy(gen);phase='diagnostic-before';kwargs=dict(receivers=expected)
            if fault=='agent':changed['daemons'][0]=receiver_fixtures.proc('agentd',99,99)
            elif fault in ('netifd','ubusd'):
                row=next(r for r in changed['platform'] if r['name']==fault);row.update(path='/proc/99',stat=receiver_fixtures.proc(fault,99,99)['stat'])
            elif fault=='one-receiver':changed['daemons'][1]=old['daemons'][1]
            elif fault=='foreign-prepared':expected['pppoe']['pid']=99
            elif fault=='late-receiver':phase='diagnostic-after';kwargs=dict(diagnostic=after)
            else:phase='original-after';kwargs={}
            with self.subTest(fault=fault),self.assertRaises(ValueError):n.generation_proof(old,changed,phase,**kwargs)

    def test_half_budget_real_parser_accepts_literal_lineage_and_refuses_other_profile(self):
        rows,status=copy.deepcopy(parser_fixtures.fixture())
        rows[0]['limits']=copy.deepcopy(trace.PAIRED_LIMITS);status['limits']=copy.deepcopy(trace.PAIRED_LIMITS)
        raw=b''.join(map(parser_fixtures.encoded,rows));status['bytes']=len(raw)
        proof=trace.analyze(raw,parser_fixtures.encoded(status),parser_fixtures.RUN,parser_fixtures.PINS,parser_fixtures.GEN,limits=trace.PAIRED_LIMITS)
        self.assertTrue(proof['collectionComplete']);self.assertEqual(proof['callbacks'],1)
        self.assertTrue(all(v is None for v in proof['metrics'].values()))
        with self.assertRaises(ValueError):trace.analyze(raw,parser_fixtures.encoded(status),parser_fixtures.RUN,parser_fixtures.PINS,parser_fixtures.GEN)
        for key,value in (('records',4096.0),('bytes',True),('seconds',11),('recordBytes',65537)):
            bad=copy.deepcopy(trace.PAIRED_LIMITS);bad[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):trace.capture_limits(bad)

    def test_half_budget_status_and_actual_render_keep_global_cap_and_fixed_census(self):
        from test_notify_receiver_batch import spec_and_row
        spec,row=spec_and_row();spec['files']=[{}]*7;spec['sinks']={'pppoe':{},'wanbind':{}}
        original=batch.render(spec)
        spec.update(limits=copy.deepcopy(trace.PAIRED_LIMITS),fixedProcesses=n.census(ordinary_state()))
        body=batch.render(spec)
        self.assertIn(b'processRecord(gen);',body);self.assertIn(b'ordinary receiver forbids WAN mutation',body)
        self.assertIn(b'processRecord(gen,gen.uids);',body)
        self.assertEqual(n.census(ordinary_state())['ubusd']['uids'],[81,81,81,81])
        self.assertIn(b'status.attempted<=4094 && status.bytes<=4194304',body)
        self.assertIn(b'need(records<=8192 && bytes<=8388608',body)
        self.assertNotIn(b'ordinary receiver forbids WAN mutation',original)
        for status in row['statuses'].values():status['limits']=copy.deepcopy(trace.PAIRED_LIMITS)
        # Receipt fixture has its original exact files field; update it to match.
        row['files']=spec['files'];self.assertEqual(batch.receipt(parser_fixtures.encoded(row),spec,'arm','e'*32),row)
        for key,value in (('bytes',4194305),('attempted',4095),('attempted',True)):
            bad=copy.deepcopy(row);bad['statuses']['pppoe'][key]=value
            if key=='attempted':bad['statuses']['pppoe']['stored']=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):batch.receipt(parser_fixtures.encoded(bad),spec,'arm','e'*32)
        for bad in ({**spec,'limits':trace.LIMITS},{k:v for k,v in spec.items() if k!='fixedProcesses'}):
            with self.assertRaises(ValueError):batch.render(bad)

    def test_inherited_prepared_reads_real_paired_status_and_keeps_managed_default(self):
        from test_notify_receiver_batch import spec_and_row
        # Actual inherited prepared(), decode/status_context/generation/stem and
        # current_receivers() run. Only finite remote transport is a local file
        # adapter; no prepared/parser/generation function is replaced.
        for profile,fault in [('paired','none'),('managed','none')]+[('paired',fault) for fault in
                ('mismatch','truncated','fake-pid','fake-argv','numeric-start','missing-field','duplicate-role')]:
            with self.subTest(profile=profile,fault=fault),tempfile.TemporaryDirectory() as temp:
                spec,row=spec_and_row('status');limits=trace.PAIRED_LIMITS if profile=='paired' else trace.LIMITS
                statuses=copy.deepcopy(row['statuses'])
                for status in statuses.values():
                    status.update(limits=copy.deepcopy(limits),state='prepared',complete=False,
                        beganMono=None,endedMono=None,attempted=0,stored=0,bytes=0,outstanding=0)
                owner=n.OriginalReceiverWindow.__new__(n.OriginalReceiverWindow) if profile=='paired' else window.ReceiverWindow.__new__(window.ReceiverWindow)
                owner.root=spec['root'];owner.boot=spec['bootId'];owner.owner=spec['runId'];owner.pins=spec['pins']
                owner.deadline=time.monotonic()+600;owner.receivers={}
                if profile=='paired':owner.capture_limits=copy.deepcopy(limits)
                paths={role:owner.stem(role,gen)+'.status.json' for role,gen in spec['generations'].items()}
                if fault=='mismatch':statuses['pppoe']['limits']=copy.deepcopy(trace.LIMITS)
                elif fault=='fake-pid':statuses['pppoe']['generation']['pid']+=1
                elif fault=='fake-argv':statuses['pppoe']['generation']['argv'][3]='/usr/share/bm/foreign.uc'
                elif fault=='numeric-start':statuses['pppoe']['generation']['startTicks']=123
                elif fault=='missing-field':statuses['pppoe'].pop('runId')
                elif fault=='duplicate-role':statuses['wanbind']['generation']['role']='pppoe'
                files={}
                for role,status in statuses.items():
                    path=pathlib.Path(temp)/(role+'.status.json');raw=parser_fixtures.encoded(status)
                    if fault=='truncated' and role=='pppoe':raw=raw[:-2]
                    path.write_bytes(raw);files[paths[role]]=path
                commands=[]
                def command(label,text,**kwargs):
                    commands.append((label,text))
                    if label=='prepared-list':return ('\n'.join(paths.values())+'\n').encode()
                    self.assertEqual(label,'generation')
                    self.assertIn('/proc/',text);self.assertIn('/cmdline',text);self.assertIn('/stat',text)
                    return b''
                owner.command=command
                def remote(path,cap):
                    self.assertEqual(cap,16384)
                    return n.read_file(files[path],cap)
                owner.remote_file=remote
                self.assertIs(owner.prepared.__func__,window.ReceiverWindow.prepared)
                with patch.object(window,'status_context',wraps=window.status_context) as validator:
                    if fault=='none':
                        owner.prepared()
                        self.assertEqual(owner.receivers,spec['generations'])
                        self.assertEqual(validator.call_count,2)
                        self.assertTrue(all(call.kwargs['limits']==(limits if profile=='paired' else None) for call in validator.call_args_list))
                        self.assertEqual([label for label,_ in commands],['prepared-list','generation','generation'])
                    else:
                        with self.assertRaises(ValueError):owner.prepared()
                        self.assertEqual(owner.receivers,{})
                        self.assertEqual([label for label,_ in commands],['prepared-list'])

    def test_original_owner_and_guest_batch_refuse_action_before_transport(self):
        session=n.OriginalReceiverWindow.__new__(n.OriginalReceiverWindow)
        session.profile={};session.lease=41;session.deadline=time.monotonic()+1800
        with patch.object(window.ReceiverWindow,'batch') as dispatch:
            for mode,phase in (('action','down'),('boundary','down-before'),('shell',None)):
                with self.subTest(mode=mode),self.assertRaises(ValueError):session.batch(mode,phase=phase,deadline=time.monotonic()+2)
            dispatch.assert_not_called()
        with self.assertRaises(ValueError):window.ReceiverCapture(session,passive=False)
        self.assertTrue(window.ReceiverCapture(session,passive=True).passive)

    def test_full_state_cache_kernel_and_current_ack_producer_is_real_without_trial(self):
        with state_fixture(self) as f:
            result=f.obj.state('before',None)
            self.assertEqual(result,f.state);self.assertFalse(hasattr(f.obj,'trial'))
            self.assertEqual(f.obj.report['states']['before']['kernel']['lanCount'],1000)
            self.assertEqual(f.obj.report['stickyWitnesses'][0]['stickyProof']['assignedAtMatches'],1000)
            self.assertTrue(f.obj.report['states']['before']['currentLeases']);f.obj.closing_pins()
            self.assertEqual(len(f.obj.pins),1)

    def test_current_ack_expiry_and_missing_identity_refuse_before_ready_credit(self):
        for fault in ('expired','missing','wrong-boot'):
            with self.subTest(fault=fault),state_fixture(self) as f:
                if fault=='expired':f.leases[:]=[line.replace('2000 ','999 ',1) for line in f.leases]
                elif fault=='missing':f.leases.pop()
                else:f.obj.owner.boot='99999999-9999-9999-9999-999999999999'
                with self.assertRaises(ValueError):f.obj.state('before',None)
                self.assertEqual(f.obj.report.get('states',{}),{})

    def test_wrong_cache_assignment_hold_kernel_and_closing_body_remain_terminal(self):
        for fault in ('choice','assignedAt','held','kernel','closing-body'):
            with self.subTest(fault=fault),state_fixture(self) as f:
                row=f.state['inventory']['assignments'][0]
                if fault=='choice':f.saved['sticky'][row['mac']]='foreign'
                elif fault=='assignedAt':f.saved['assignedAt'][row['mac']]+=1
                elif fault=='held':f.saved['held'][row['mac']]=123
                elif fault=='kernel':f.state['snapshot']['rules']=f.state['snapshot']['rules'].replace(f"{row['pref']}: from {row['ip']} lookup {row['table']}",'')
                else:
                    f.obj.state('before',None)
                    pathlib.Path(f.obj.pins[0]['path']).write_bytes(b'{}\n')
                    with self.assertRaises(ValueError):f.obj.closing_pins()
                    continue
                with self.assertRaises(ValueError):f.obj.state('before',None)
                self.assertEqual(f.obj.report.get('states',{}),{})

    def test_actual_forwarding_plan_loader_and_token_oracle_refuse_wrong_source(self):
        # Execute the real plan/result/file loader and token/source oracle; the
        # external transport writes an explicit full synthetic result only.
        for fault in ('none','source','missing-flow','child-error'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temp:
                root=pathlib.Path(temp);state=ordinary_state();ack=root/'wire.json';save_json(ack,wire(state))
                for name in ('profile','identity','knownHosts'):(root/name).write_bytes(b'fixture\n')
                profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,purpose='isolated reference scale and forwarding VM fixture',rigRoot=str(root),
                    profilePath=str(root/'profile'),identity=str(root/'identity'),knownHosts=str(root/'knownHosts'))
                pin=n.read_file(ack,n.hp.WORKLOAD_BYTES)[1]
                owner=SimpleNamespace(profile=profile,lease=41,wire_pin=pin,guard=Mock(),remaining=lambda recovery:600)
                obj=n.OriginalReceiverWorkload.__new__(n.OriginalReceiverWorkload)
                obj.owner,obj.recovery,obj.report,obj.save=owner,False,{},Mock();obj.pins=[]
                obj.scope=lambda *args:contextlib.nullcontext();obj.vm=SimpleNamespace(out=root)
                def execute(label,argv,*,directory,**kwargs):
                    self.assertEqual(argv.count('--existing-clients-only'),1)
                    raw=owner_fixtures.full_forwarding(state,dict(path=pin['path'],sha256=pin['sha256']))
                    if fault=='source':raw['observed'][0]['source'][0]='10.99.0.1'
                    elif fault=='missing-flow':raw['observed'].pop()
                    save_json(directory/'raw.json',raw)
                    return SimpleNamespace(returncode=1 if fault=='child-error' else 0,stdout=b'',stderr=b'')
                obj.io=SimpleNamespace(deadline=time.monotonic()+600,phase_deadline=None,used=lambda:0,extra_bytes=0,
                    directory_bytes=n.hp.WorkloadIO.directory_bytes,execute=execute)
                with patch.object(n,'run_case',wraps=n.run_case),patch('rig_runner.verify_target_lock'):
                    if fault=='none':
                        raw,actual=obj.flows(state)
                        self.assertEqual(len(raw['observed']),2000);self.assertEqual(len(raw['selected']),1000)
                        self.assertEqual(n.read_file(actual['path'],n.hp.WORKLOAD_BYTES)[1],actual)
                        self.assertEqual(json.loads((root/'forwarding/result.json').read_bytes())['plan']['timeoutSeconds'],120)
                    else:
                        with self.assertRaises(ValueError):obj.flows(state)

    def test_real_notify_plan_dispatch_refuses_retained_fixture_before_creator_or_traffic(self):
        # Real notify flows -> real plan_case/run_case -> production transport
        # main chooses existing_client. Network/native leaves stay controlled;
        # the existing-client predicate itself has separate no-write tests.
        from test_transport_preparation import TransportPreparationTests
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp);state=ordinary_state();ack=root/'wire.json';save_json(ack,wire(state))
            for name in ('profile','identity','knownHosts'):(root/name).write_bytes(b'fixture\n')
            profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                purpose='isolated reference scale and forwarding VM fixture',rigRoot=str(root),
                profilePath=str(root/'profile'),identity=str(root/'identity'),knownHosts=str(root/'knownHosts'))
            pin=n.read_file(ack,n.hp.WORKLOAD_BYTES)[1]
            owner=SimpleNamespace(profile=profile,lease=41,wire_pin=pin,guard=Mock(),remaining=lambda recovery:600)
            obj=n.OriginalReceiverWorkload.__new__(n.OriginalReceiverWorkload)
            obj.owner,obj.recovery,obj.report,obj.save=owner,False,{},Mock();obj.pins=[]
            obj.scope=lambda *args:contextlib.nullcontext();obj.vm=SimpleNamespace(out=root)
            dispatched=[]
            def execute(label,argv,*,directory,**kwargs):
                self.assertEqual(argv.count('--existing-clients-only'),1)
                fixture=TransportPreparationTests('runTest')
                rc,raw,created,sockets=fixture.exercise(1000,prepare=False,existing=True,
                    failure='existing',forwarding_argv=argv)
                self.assertEqual((rc,created,sockets),(1,0,0))
                self.assertTrue(raw['existingClientsOnly']);self.assertFalse(raw['complete'])
                self.assertIn('existing-clients-only refuses',raw['error'])
                dispatched.append(raw)
                save_json(directory/'raw.json',raw)
                return SimpleNamespace(returncode=rc,stdout=b'',stderr=b'')
            obj.io=SimpleNamespace(deadline=time.monotonic()+600,phase_deadline=None,used=lambda:0,extra_bytes=0,
                directory_bytes=n.hp.WorkloadIO.directory_bytes,execute=execute)
            with patch('rig_runner.verify_target_lock'),self.assertRaisesRegex(ValueError,'ordinary full forwarding failed'):
                obj.flows(state)
            self.assertEqual(len(dispatched),1)
            result=json.loads((root/'forwarding/result.json').read_bytes())
            self.assertFalse(result['complete'])
            self.assertEqual(result['plan']['timeoutSeconds'],120)
            self.assertEqual(result['plan']['argv'].count('--existing-clients-only'),1)
    def test_actual_cli_original_selection_has_no_managed_loader_or_wan_action(self):
        main=runpy.run_path(str(RIG/'measure-notify-receiver-vm.py'))['main']
        for failure in (False,True):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temp:
                root=pathlib.Path(temp);profile=root/'profile.json';profile.write_bytes(b'{}')
                ack=root/'wire.json';ack.write_bytes(b'{}');events=[];report_holder={}
                original=ordinary_state();diag=ordinary_state(1)
                class Window(n.OriginalReceiverWindow):
                    def __init__(self,*args):
                        self.out=args[-3];self.report=args[-2];self.deadline=time.monotonic()+1800
                        report_holder['report']=self.report;self.vm=SimpleNamespace(console=Mock())
                        self.variant=receiver_fixtures.variant()
                    def artifact_budget(self):return super().artifact_budget()
                    def guard(self,label):events.append(label)
                    def remaining(self,recovery=False):return 600
                    def functional(self,label,reference):events.append(label);return copy.deepcopy(original if label=='original-before' else diag)
                    def stage(self,reference):events.append('stage')
                    def prepared(self):events.append('prepared')
                    def receiver_census(self,state):events.append('census')
                    def close(self,state):events.append('close');self.report.update(originalWorkloadRestored=True,recoveryPending=False,cleanupErrors=[])
                class Capture:
                    def __init__(self,session,*,passive):self.session=session;self.row={'complete':False};self.assertPassive=passive
                @contextlib.contextmanager
                def passive(vm,capture,label):
                    self.assertTrue(capture.assertPassive);events.append('passive')
                    if failure:raise ValueError('fixture actual sink failure')
                    yield
                    capture.row['complete']=True
                def load(path):
                    if str(path).endswith('reconnect-window.py'):return dict(notification_leg=passive,main=Mock(side_effect=AssertionError('WAN action forbidden')))
                    raise AssertionError('unexpected nested tool')
                managed=Mock(side_effect=AssertionError('managed loader forbidden'))
                with patch.dict(main.__globals__,OriginalReceiverWindow=Window,ReceiverCapture=Capture,load_managed_profile=managed,
                    load_profile=lambda _:dict(role='scale',host='127.0.0.1',port=2222),target_lock=lambda _:contextlib.nullcontext(41),
                    runtime=lambda *a:{'runtime':'same'},os=SimpleNamespace(name='posix',geteuid=lambda:0),runpy=SimpleNamespace(run_path=load)),contextlib.redirect_stdout(io.StringIO()):
                    code=main(['--profile',str(profile),'--out',str(root/'out'),'--source-manifest-sha256','b'*64,
                        '--wire-clients',str(ack),'--wire-sha256',n.hp.sha_bytes(b'{}'),'--original-peer','--mode','passive','--maintenance'])
                actual=json.loads((root/'out/result.json').read_bytes());managed.assert_not_called()
                self.assertEqual(code,1 if failure else 0);self.assertEqual(actual['complete'],not failure)
                self.assertIsNone(actual['inputs']['activation']);self.assertTrue(actual['originalWorkloadRestored'])
                self.assertLess(events.index('census'),events.index('passive'));self.assertIn('close',events)
                self.assertFalse(actual['acceptance']);self.assertFalse(actual['liveReady'])

    def test_actual_cli_invalid_original_mode_refuses_before_loader_lock_or_output(self):
        main=runpy.run_path(str(RIG/'measure-notify-receiver-vm.py'))['main']
        with tempfile.TemporaryDirectory() as temp:
            out=pathlib.Path(temp)/'new'
            managed=Mock();lock=Mock()
            with patch.dict(main.__globals__,load_profile=lambda _:dict(role='scale',host='127.0.0.1',port=2222),load_managed_profile=managed,
                target_lock=lock,os=SimpleNamespace(name='posix',geteuid=lambda:0)):
                with self.assertRaisesRegex(ValueError,'passive'):
                    main(['--profile','not-read','--out',str(out),'--source-manifest-sha256','b'*64,'--wire-clients','not-read',
                        '--wire-sha256','a'*64,'--original-peer','--mode','reconnect','--maintenance'])
            managed.assert_not_called();lock.assert_not_called();self.assertFalse(out.exists())

    def test_original_restore_uses_unchanged_finally_even_after_capture_failure(self):
        session=n.OriginalReceiverWindow.__new__(n.OriginalReceiverWindow)
        session.report={'sourceWatchdog':{},'error':'ValueError: capture failed'};session.armed=True;session.restore_needed=True
        session.functions=[];session.leg_children=[];session.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890',console=Mock())
        session.script_pins={'restore.sh':'a'*64};session.guard=Mock();session.remaining=Mock(return_value=60)
        session.verify_modules=Mock();session.run_script=Mock();session.diagnostic_state=ordinary_state(1)
        session.functional=Mock(return_value=ordinary_state(2))
        self.assertEqual(session.close(ordinary_state()),[])
        self.assertEqual(session.report['error'],'ValueError: capture failed');self.assertTrue(session.report['originalWorkloadRestored'])
        self.assertFalse(session.report['recoveryPending']);self.assertTrue(session.report['sourceWatchdog']['disarmed'])
        session.functional.side_effect=ValueError('full sticky restore refused');session.report={'sourceWatchdog':{}}
        self.assertTrue(session.close(ordinary_state()));self.assertTrue(session.report['recoveryPending'])
        self.assertNotIn('originalWorkloadRestored',session.report)


@unittest.skipUnless(os.name=='posix','actual original peer file/FD guard requires POSIX')
class NormalReceiverPosixTests(unittest.TestCase):
    def test_real_original_identity_guard_constructs_adapter_without_fake_descriptor(self):
        with owner_fixtures.original_peer_fixture(self) as f:
            source=f.root/'frozen/source';source.mkdir(parents=True)
            for name in trace.HOOKS:
                path=source/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(trace.regular(RIG.parent/name))
            manifest=parser_fixtures.encoded(trace.HOOKS);(source.parent/'source-hashes.json').write_bytes(manifest)
            out=f.root/'normal';out.mkdir();profile=f.root/'profile.json';profile.write_bytes(b'{}')
            f.vm.profile['profilePath']=str(profile);f.vm.remote='/tmp/bm-rig-transition-1234567890'
            report=dict(mode='passive',ordinaryOperation=True,inputs=dict(profile=n.read_file(profile,1<<20)[1]))
            with patch.object(n,'LabSession',return_value=f.vm),patch.object(n,'source_hashes',side_effect=lambda:copy.deepcopy(f.source)),patch.object(window,'source_hashes',side_effect=lambda:copy.deepcopy(f.source)),patch.object(window,'verify_target_lock'):
                owner=n.OriginalReceiverWindow(f.vm.profile,None,n.read_file(f.wire_path,n.hp.WORKLOAD_BYTES)[1],source,trace.sha(manifest),out,report,41)
                self.assertIs(type(owner.guard_peer),n.OriginalPeerIdentityGuard);self.assertIsNone(owner.loaded)
                self.assertEqual(owner.variant['limits'],trace.PAIRED_LIMITS);self.assertFalse(report['acceptance'])
                self.assertTrue(all(v is None for v in report['metrics'].values()))
                f.peer['start']+=1
                with self.assertRaisesRegex(ValueError,'generation changed'):owner.guard('same-bytes-new-peer')

    def test_real_ucode_half_profile_preserves_business_and_terminal_overflow(self):
        helper=parser_fixtures.ReceiverRealUcodeTests('test_generated_actual_ppp_and_wanbind_functions_preserve_actions_reference_and_exact_latency')
        for role in ('pppoe','wanbind'):
            with self.subTest(role=role):
                original=helper.run_probe(role=role,original=True,limits=trace.PAIRED_LIMITS)
                value=helper.run_probe(role=role,limits=trace.PAIRED_LIMITS)
                self.assertEqual(value['actions'],original['actions']);self.assertTrue(value['resultSame'])
                proof=trace.analyze(value['raw'].encode(),parser_fixtures.encoded(value['status']),parser_fixtures.RUN,parser_fixtures.PINS,value['status']['generation'],limits=trace.PAIRED_LIMITS)
                self.assertEqual(proof['callbacks'],1);self.assertGreater(proof['linkedFoldExits'],0)
                # Record-count refusal uses the exact real sink with the full
                # unchanged paired profile. Minimal direct callback records do
                # not repeat thousands of large business/action outputs; the
                # healthy generated-business assertions above stay separate.
                overflow=helper.run_probe(extra="for(let i=0;i<3000;i++){let ticket=writer.enter('callback',{type:'fixture',data:{},info:{}});writer.leave(ticket,null);}",role=role,limits=trace.PAIRED_LIMITS)
                self.assertFalse(overflow['status']['complete'])
                self.assertEqual(overflow['status']['state'],'capture-error')
                self.assertEqual(overflow['status']['limits'],trace.PAIRED_LIMITS)
                self.assertEqual(overflow['status']['attempted'],4095)
                self.assertEqual(overflow['status']['stored'],4094)
                self.assertTrue(any('receiver record count cap' in error for error in overflow['status']['errors']))
                self.assertLessEqual(overflow['status']['bytes'],trace.PAIRED_LIMITS['bytes'])
                self.assertEqual(len(overflow['raw'].splitlines()),4095)  # one header +4,094 stored stages; no successful footer
                self.assertEqual(len(overflow['actions']),len(value['actions']))
                with self.assertRaises(ValueError):trace.analyze(overflow['raw'].encode(),parser_fixtures.encoded(overflow['status']),parser_fixtures.RUN,parser_fixtures.PINS,overflow['status']['generation'],limits=trace.PAIRED_LIMITS)

    def test_real_generated_ordinary_batch_has_passive_admission_before_any_action(self):
        from test_notify_receiver_batch import spec_and_row
        from test_sticky_trace import command
        runtime=os.environ.get('UCODE_BIN');fsdir=os.environ.get('UCODE_FS_DIR')
        self.assertTrue(runtime,'physical UCODE_BIN required');self.assertTrue(fsdir,'physical fs module path required')
        runtime_pin=n.read_file(runtime,32<<20)[1];fs_pin=n.read_file(pathlib.Path(fsdir)/'fs.so',32<<20)[1]
        spec,row=spec_and_row('status');spec['files']=[{}]*7;spec['sinks']={'pppoe':{},'wanbind':{}}
        spec.update(limits=trace.PAIRED_LIMITS,fixedProcesses=n.census(ordinary_state()))
        for value in row['statuses'].values():value['limits']=trace.PAIRED_LIMITS
        body=batch.render(spec).decode().split('// TEST_ENTRYPOINT_BOUNDARY:')[0]
        body=body.replace("import { connect } from 'ubus';","let connect=()=>die('fixture cannot connect live bus');")
        script=body+'\nlet statuses='+json.dumps(row['statuses'])+";let actions=0;let io={clock:()=>[100,100],guard:()=>true,status:(role)=>statuses[role],action:()=>{actions++;return {};},prepareAction:()=>true};let results=[];"
        for mode,phase in (('status',None),('action','down'),('boundary','down-before')):
            script+='try{let result=runBatch(io,SPEC,'+json.dumps(dict(mode=mode,phase=phase,nonce='e'*32))+');push(results,{ok:true});}catch(e){push(results,{error:""+e});}\n'
        script+="printf('%J\\n',{results:results,actions:actions});"
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)/'ordinary-batch.uc';path.write_text(script)
            code,out,error=command([runtime,'-L',str(pathlib.Path(fsdir)/'*.so'),str(path)])
        self.assertEqual(code,0,error);self.assertFalse(error);value=json.loads(out)
        self.assertEqual(value['results'][0],{'ok':True});self.assertEqual(value['actions'],0)
        self.assertTrue(all('ordinary receiver forbids WAN mutation' in r['error'] for r in value['results'][1:]))
        self.assertEqual(n.read_file(runtime,32<<20)[1],runtime_pin);self.assertEqual(n.read_file(pathlib.Path(fsdir)/'fs.so',32<<20)[1],fs_pin)



class OriginalClosingArtifactTests(unittest.TestCase):
    @contextlib.contextmanager
    def closing_fixture(self, fault=None):
        import subprocess
        import topology_owned_boot as owned
        from lab_session import LabSession
        from host_underlay import read_file
        with tempfile.TemporaryDirectory() as directory:
            out=pathlib.Path(directory);used=out/'used.py';used.write_bytes(b'# retained source\n')
            manifest=out/'manifest';manifest.write_bytes(b'{}');wire_path=out/'wire';wire_path.write_bytes(b'{}')
            session=window.ReceiverWindow.__new__(window.ReceiverWindow)
            session.out=out;session.profile={};session.lease=42;session.report={'runs':[],'checks':[]}
            session.tools={'used.py':read_file(used)[1]['sha256']}
            session.manifest_pin=read_file(manifest)[1];session.wire_pin=read_file(wire_path)[1]
            session.variant={'inputPins':[]};session.generated_pins={};session.critical_active=True
            vm=LabSession.__new__(LabSession);vm.out=out;vm.profile={};vm.report=session.report;vm.ssh=['fixture-transport']
            session.vm=vm;vm.save()
            peer=owned.OriginalPeerIdentityGuard.__new__(owned.OriginalPeerIdentityGuard)
            peer.vm=vm;peer.lease=42;peer.controller={'source':'fixed'};peer.source={'owner':'fixed'}
            peer.expected={'generation':{'pid':7,'start':'99'},'config':'fixed'};peer.initial_boot=receiver_fixtures.BOOT
            session.guard_peer=peer
            paths=vm.evidence_paths('critical-closing-boot')
            session.critical_paths={str(p) for p in out.rglob('*')};session.critical_new_files=set()
            session.critical_budget=session.artifact_budget()
            calls=[]
            def capture(label):
                calls.append(label)
                if label.endswith('-after'):
                    if fault=='extra':(out/'foreign.raw').write_bytes(b'foreign')
                    elif fault=='changed':paths['stdout'].write_bytes(b'x'*37)
                    elif fault=='disappeared':used.unlink()
                    elif fault=='missing-output':paths['stderr'].unlink()
                value=copy.deepcopy(peer.expected)
                if fault=='pid':value['generation']['pid']=8
                return value
            peer._capture=Mock(side_effect=capture)
            def transport(argv,**kwargs):
                self.assertEqual(argv,['fixture-transport','cat /proc/sys/kernel/random/boot_id'])
                self.assertEqual(kwargs['timeout'],60);self.assertEqual(kwargs['input'],b'')
                body=(peer.initial_boot+'\n').encode()
                if fault=='boot':body=('a'*36+'\n').encode()
                return subprocess.CompletedProcess(argv,1 if fault=='exit' else 0,body,b'bad' if fault=='stderr' else b'')
            with patch.object(owned.TopologyOwnedBoot,'_controller',return_value=peer.controller), \
                    patch.object(owned,'source_hashes',return_value={'owner':'drift'} if fault=='source' else peer.source), \
                    patch.object(owned,'verify_target_lock'),patch.object(window,'source_hashes',return_value=session.tools), \
                    patch.object(window,'verify_target_lock'),patch('lab_session.subprocess.run',side_effect=transport) as child:
                yield session,paths,child,calls

    def test_actual_original_guard_run_closes_reserved_boot_pair_and_legacy_names(self):
        with self.closing_fixture() as (session,paths,child,calls):
            original_budget=copy.deepcopy(session.critical_budget)
            session.close_critical()
            child.assert_called_once();self.assertEqual(len(calls),2)
            self.assertFalse(session.critical_active)
            self.assertEqual(session.critical_new_files,{str(p) for p in paths.values()})
            self.assertEqual(session.critical_budget,dict(files=original_budget['files']+2,bytes=original_budget['bytes']+37))
            self.assertEqual(paths['stdout'].read_bytes(),(session.guard_peer.initial_boot+'\n').encode())
            self.assertEqual(paths['stderr'].read_bytes(),b'')
            self.assertEqual(session.report['runs'][0]['file'],'0000-critical-closing-boot')
            self.assertEqual(session.vm.evidence_paths('next')['stdout'].name,'0001-next.stdout')
            with self.assertRaisesRegex(ValueError,'invalid evidence label'):session.vm.evidence_paths('bad/name')
            self.assertNotIn('criticalRecoveryRefused',session.report)

    def test_real_closing_producer_rejects_extra_changed_disappeared_or_unread_channels(self):
        # Positive producer control precedes every mutation; faults occur inside
        # the actual OriginalPeerIdentityGuard after-read host closing seam.
        for fault,diagnostic in [('extra','untracked'),('changed','artifact changed'),
                ('disappeared','artifact disappeared'),('missing-output',''),('stderr','byte limit'),('exit','exit')]:
            with self.subTest(fault=fault):
                with self.closing_fixture() as (session,_,child,_):
                    session.close_critical();child.assert_called_once()
                with self.closing_fixture(fault) as (session,_,child,_):
                    with self.assertRaises(Exception) as error:session.close_critical()
                    if diagnostic:self.assertIn(diagnostic,str(error.exception))
                    child.assert_called_once();self.assertFalse(session.critical_active)

    def test_closing_reservation_refuses_existing_path_and_both_caps_before_read(self):
        for fault in ('exists','file-cap','byte-cap'):
            with self.subTest(fault=fault),self.closing_fixture() as (session,paths,child,calls):
                if fault=='exists':paths['stderr'].write_bytes(b'')
                elif fault=='file-cap':session.critical_budget['files']=8191
                else:session.critical_budget['bytes']=window.MAX_ARTIFACT-36
                with self.assertRaisesRegex(ValueError,'already exists|reservation'):session.close_critical()
                child.assert_not_called();self.assertFalse(calls);self.assertFalse(session.critical_active)

    def test_actual_closing_guard_still_refuses_source_process_and_boot_drift(self):
        for fault,diagnostic in [('source','controller/profile/source changed'),('pid','generation changed'),
                ('boot','guest boot changed')]:
            with self.subTest(fault=fault),self.closing_fixture(fault) as (session,_,child,_):
                with self.assertRaisesRegex(ValueError,diagnostic):session.close_critical()
                self.assertIn('criticalRecoveryRefused',session.report)
                if fault=='boot':child.assert_called_once()
                else:child.assert_not_called()

    def test_late_same_byte_closing_output_replacement_is_refused(self):
        with self.closing_fixture() as (session,paths,child,_):
            inventory=session.artifact_budget
            def replace_then_inventory():
                body=paths['stdout'].read_bytes();temp=session.out/'replacement';temp.write_bytes(body)
                os.replace(temp,paths['stdout'])
                return inventory()
            session.artifact_budget=replace_then_inventory
            with self.assertRaisesRegex(ValueError,'artifact identity changed'):session.close_critical()
            child.assert_called_once()

if __name__=='__main__':unittest.main()
