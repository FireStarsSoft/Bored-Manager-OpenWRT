"""Local receiver lifecycle proofs; fakes never qualify an installed VM window."""
import contextlib
import copy
import io
import hashlib
import json
import pathlib
import os
import runpy
import shlex
import shutil
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import notify_receiver_window as h
from test_cold_boot import full_state
from test_notify_receiver_trace import fixture, encoded, GEN, RUN, PINS
from test_topology_owned_boot import full_forwarding
from rig_cases import RIG
from rig_runner import save_json
from test_sticky_trace import command

BOOT=GEN['bootId']


def full_config_paths():
    extras=('attendedsysupgrade','rpcd','uhttpd','dropbear','system','luci',
            'bm_agent.apk-new','bm_pppoe.apk-new','bm_wanbind.apk-new')
    return set(h.ds.CONFIGS)|{'/etc/config/'+name for name in extras}


def full_config_text(paths=None):
    return ''.join(sorted(hashlib.sha256(path.encode()).hexdigest()+'  '+path+'\n'
                          for path in (full_config_paths() if paths is None else paths)))


def proc(name,pid,start):
    return dict(name=name,path='/proc/'+str(pid),cmdline='/usr/bin/ucode -R -S /usr/share/bm/'+name+'.uc ',
        stat=str(pid)+' (ucode) S '+' '.join(['0']*18+[str(start),'0']),status='VmRSS: 100 kB\n',limits='Max open files 1024 1024 files\n',fdCount=3)


def daemons(epoch=0):return [proc('agentd',10,10),proc('pppoed',20+epoch,20+epoch),proc('wanbindd',30+epoch,30+epoch)]


def variant():
    rows=[];outputs={}
    for name,sha in h.HOOKS.items():
        installed='/'+name.split('/files/',1)[1];rows.append(dict(source=name,installed=installed,originalSha256=sha,diagnosticSha256='e'*64))
        outputs[name]=dict(sha256='e'*64)
    rows.append(dict(source=h.HELPER,installed='/usr/share/ucode/bm/notify_receiver_trace.uc',originalAbsent=True,diagnosticSha256='f'*64));outputs[h.HELPER]=dict(sha256='f'*64)
    return dict(restoreAllowlist=rows,outputs=outputs)


def reference():
    state=full_state(0);state['snapshot']['module']=''.join(sha+'  /'+name.split('/files/',1)[1]+'\n' for name,sha in h.HOOKS.items())+'0'*64+'  /www/bm/unrelated.js\n'
    state['daemons']=daemons();return state


class ReceiverWindowTests(unittest.TestCase):

    @contextlib.contextmanager
    def _config_stage_fixture(self,config,firmware=None):
        # Real stage/script producer with explicit transport fakes, not a VM proof.
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);session=h.ReceiverWindow.__new__(h.ReceiverWindow)
            session.out=root;session.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890')
            session.root=session.vm.remote+'/notify-receiver';session.boot=BOOT;session.owner=RUN
            session.manifest_sha='a'*64;session.report={};session.originals={};session.variant=variant()
            session.variant.update(variantSha256='b'*64,templateSha256='c'*64)
            session.guard=Mock();session.command=Mock(return_value=b'');session.put=Mock();session.verify_modules=Mock()
            session.run_script=Mock(side_effect=lambda name,**kw:b'123 456\n' if name=='arm.sh' else b'')
            actual={}
            for index,name in enumerate(sorted(h.HOOKS)):
                body=(RIG.parent/name).read_bytes();path='/'+name.split('/files/',1)[1]
                self.assertEqual(hashlib.sha256(body).hexdigest(),h.HOOKS[name])
                actual[path]=(body,dict(remote=dict(path=path,sha256=h.HOOKS[name],metadata=f'1:1:{index+1}:0:644:1:{len(body)}')))
                staged=root/'variant/source'/name;staged.parent.mkdir(parents=True,exist_ok=True);staged.write_bytes(body)
            staged=root/'variant/source'/h.HELPER;staged.parent.mkdir(parents=True,exist_ok=True);staged.write_bytes(b'// fixture helper\n')
            session.remote_file=Mock(side_effect=lambda path,cap:actual[path])
            original=reference();original['snapshot']['config']=config
            original['snapshot']['firmware']=(''.join('d'*64+'  '+p+'\n' for p in sorted(h.ds.FIRMWARE)) if firmware is None else firmware)
            yield session,original

    def test_actual_stage_full15_config_census_retains_all_hashes_without_core_filter(self):
        text=full_config_text()
        with self._config_stage_fixture(text) as (session,original):
            session.stage(original)
            expected={path:hashlib.sha256(path.encode()).hexdigest() for path in full_config_paths()}
            self.assertEqual(session.report['sourceConfigSnapshot'],dict(bytes=len(text.encode()),sha256=hashlib.sha256(text.encode()).hexdigest(),hashes=expected))
            self.assertEqual(len(expected),15);self.assertEqual(set(expected)&h.ds.CONFIGS,h.ds.CONFIGS)
            self.assertTrue(session.armed);self.assertTrue(session.restore_needed)
            self.assertEqual(session.report['sourceWatchdog']['ack'],'123 456')
            for name in ('apply.sh','restore.sh','verify-original.sh','verify-diagnostic.sh','arm.sh','disarm.sh'):
                self.assertEqual(session.parts[name].count(h.hp.SNAPSHOTS['config']),2)
                for path,sha in expected.items():self.assertIn(sha+'  '+path,session.parts[name])
            self.assertTrue(all(len(body.encode())<=256*1024 for body in session.parts.values()))

    def test_full_config_parser_requires_core_canonical_hash_namespace_and_no_duplicates(self):
        text=full_config_text();expected={p:hashlib.sha256(p.encode()).hexdigest() for p in full_config_paths()}
        self.assertEqual(h.config_hashes(text),expected)
        self.assertEqual(h.config_hashes(full_config_text(h.ds.CONFIGS)),{p:expected[p] for p in h.ds.CONFIGS})
        bad=[('missing-core',full_config_text(full_config_paths()-{'/etc/config/dhcp'})),
             ('namespace',text.replace('/etc/config/system','/etc/configuration/system')),
             ('nested',text.replace('/etc/config/system','/etc/config/sub/system')),
             ('dotdot',text.replace('/etc/config/system','/etc/config/..')),
             ('duplicate',text+text.splitlines()[0]+'\n'),('bad-sha','g'+text[1:]),
             ('blank',text+'\n'),('crlf',text.replace('\n','\r\n')),
             ('order','\n'.join(reversed(text.splitlines()))+'\n'),('unterminated',text.rstrip('\n')),
             ('unread',None),('bytes',text.encode()),('overbound','x'*(256*1024+1))]
        for fault,raw in bad:
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'full config hash inventory'):h.config_hashes(raw)

    def test_malformed_full_config_or_firmware_refuses_before_guard_mkdir_put_or_arm(self):
        valid=full_config_text();firmware=''.join('d'*64+'  '+p+'\n' for p in sorted(h.ds.FIRMWARE))
        cases=[('missing-core',full_config_text(full_config_paths()-{'/etc/config/network'}),firmware),
               ('foreign-namespace',valid.replace('/etc/config/system','/etc/foreign/system'),firmware),
               ('duplicate',valid+valid.splitlines()[0]+'\n',firmware),
               ('firmware-missing',valid,firmware.split('\n',1)[1])]
        for fault,config,fw in cases:
            with self.subTest(fault=fault),self._config_stage_fixture(config,fw) as (session,original):
                with self.assertRaises(ValueError):session.stage(original)
                for method in (session.guard,session.command,session.put,session.remote_file,session.run_script):method.assert_not_called()
                self.assertNotIn('sourceWatchdog',session.report);self.assertFalse(hasattr(session,'script_pins'))

    def test_exact_monotonic_pairs_refuse_bool_float_overflow_order_schema(self):
        self.assertEqual(h.mono([4,999999999]),4999999999)
        for value in ([True,0],[1.0,0],[0,-1],[0,10**9],[-1,0],None,[0],[0,0,0]):
            with self.subTest(value=value),self.assertRaises(ValueError):h.mono(value)

    def test_generation_role_argv_pid_start_and_boot_are_exact(self):
        self.assertEqual(h.generation(GEN,'pppoe',BOOT),GEN)
        for key,value in [('pid',True),('startTicks',123),('role','wanbind'),('bootId','foreign'),('argv',GEN['argv'][:-1])]:
            row=copy.deepcopy(GEN);row[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):h.generation(row,'pppoe',BOOT)

    def test_prepared_active_terminal_context_requires_strict_types_and_full_identity(self):
        _,status=fixture();status['generation']=copy.deepcopy(GEN)
        self.assertEqual(h.status_context(status,'pppoe',BOOT,RUN,PINS),status)
        changes=[lambda s:s.update(stored=True),lambda s:s.update(complete=1),lambda s:s['limits'].update(seconds=10.0),
            lambda s:s.update(errors=['sink']),lambda s:s.update(runId='f'*32),lambda s:s['generation'].update(pid=True),
            lambda s:s.update(endedMono=[109,0]),lambda s:s.update(extra=0),lambda s:s.update(attempted=10)]
        for change in changes:
            bad=copy.deepcopy(status);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):h.status_context(bad,'pppoe',BOOT,RUN,PINS)

    def test_actual_two_ten_second_windows_must_contain_all_four_leg_boundaries(self):
        proofs={}
        for role in h.ROLES:
            proofs[role]=dict(proof={'collectionComplete':True},status=dict(beganMono=[100,0],endedMono=[110,0]))
        leg=dict(zip(('down-before','down-after','up-before','up-after'),[[101,0],[102,0],[103,0],[104,0]]))
        self.assertTrue(h.coverage(proofs,leg)['bothWindowsCoverLeg'])
        changes=[lambda p,l:p.pop('wanbind'),lambda p,l:l.pop('up-after'),lambda p,l:l.update(**{'up-after':[111,0]}),
            lambda p,l:p['pppoe']['status'].update(beganMono=[102,0]),lambda p,l:l.update(**{'down-after':[100,0]}),
            lambda p,l:p['wanbind']['proof'].update(collectionComplete=False)]
        for change in changes:
            p,l=copy.deepcopy((proofs,leg));change(p,l)
            with self.subTest(change=change),self.assertRaises(ValueError):h.coverage(p,l)

    def test_controlled_leg_requires_actual_completed_selected_wan_fold_not_other_callbacks(self):
        rows,status=fixture();rows[4]['payload']['iface']['name']='r5101';raw=b''.join(map(encoded,rows))
        self.assertEqual(h.controlled_folds(raw,'pppoe','r5101')['completedCalls'],1)
        for fault in ('foreign','wrong-role','missing-exit'):
            bad=copy.deepcopy(rows)
            if fault=='foreign':bad[4]['payload']['iface']['name']='r5102'
            elif fault=='missing-exit':bad=[row for row in bad if row.get('stage')!='ppp-fold' or row.get('phase')!='exit']
            with self.subTest(fault=fault),self.assertRaises(ValueError):h.controlled_folds(b''.join(map(encoded,bad)),'wanbind' if fault=='wrong-role' else 'pppoe','r5101')

    def test_exact_two_restarts_require_agent_unchanged_and_no_pid_reuse(self):
        self.assertEqual(set(h.two_restarted(daemons(),daemons(1))),{'pppoed','wanbindd'})
        for rows in (daemons(),[proc('agentd',11,11),*daemons(1)[1:]],daemons(1)[:2],daemons(1)+[daemons(1)[1]]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):h.two_restarted(daemons(),rows)

    def test_prepared_generation_must_equal_full_current_daemon_census(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.current_receivers=Mock()
        session.receivers={role:dict(GEN,role=role,pid=pid,startTicks=str(pid),argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/'+daemon+'.uc','']) for role,pid,daemon in [('pppoe',21,'pppoed'),('wanbind',31,'wanbindd')]}
        session.receiver_census({'daemons':daemons(1)});session.current_receivers.assert_called_once()
        for role in h.ROLES:
            session.receivers[role]['startTicks']='99'
            with self.subTest(role=role),self.assertRaisesRegex(ValueError,'census'):session.receiver_census({'daemons':daemons(1)})
            session.receivers[role]['startTicks']=str(session.receivers[role]['pid'])

    def test_raw_transfer_retains_exact_bytes_and_refuses_short_cap_or_closing_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.out=pathlib.Path(directory);session.counter=0
            body=b'x'*65536+b'last';pin=dict(path='/owned/raw',metadata='1:1:2:0:600:1:'+str(len(body)),bytes=len(body),sha256=h.hp.sha_bytes(body))
            session.remote_record=Mock(return_value=pin);session.command=Mock(side_effect=[body[:65536],body[65536:]])
            raw,record=session.remote_file('/owned/raw',len(body));self.assertEqual(raw,body);self.assertEqual(record['remote'],pin)
            self.assertEqual(pathlib.Path(record['local']['path']).read_bytes(),body)
            for fault in ('short','cap','replacement'):
                session.command=Mock(side_effect=[body[:65536],body[65536:]])
                session.remote_record=Mock(side_effect=[pin,dict(pin,metadata='1:1:3:0:600:1:'+str(len(body)))]) if fault=='replacement' else Mock(return_value=pin)
                if fault=='short':session.command=Mock(return_value=b'short')
                with self.subTest(fault=fault),self.assertRaises(ValueError):session.remote_file('/owned/raw',len(body)-1 if fault=='cap' else len(body))

    def test_full5001000_module_projection_preserves_unrelated_and_raw_original(self):
        before=reference();untouched=copy.deepcopy(before);view=h.projected_reference(before,variant())
        self.assertEqual(before,untouched);self.assertEqual(len(view['inventory']['sessions']),500);self.assertEqual(len(view['inventory']['assignments']),1000)
        self.assertIn('0'*64+'  /www/bm/unrelated.js',view['snapshot']['module'])
        self.assertEqual(view['inventory'],before['inventory']);self.assertEqual(view['snapshot']['rules'],before['snapshot']['rules'])
        for change in ('original','helper','extra','duplicate'):
            old,v=copy.deepcopy((before,variant()))
            if change=='original':old['snapshot']['module']=old['snapshot']['module'].replace(next(iter(h.HOOKS.values())),'1'*64)
            elif change=='helper':old['snapshot']['module']+='f'*64+'  /usr/share/ucode/bm/notify_receiver_trace.uc\n'
            elif change=='extra':v['restoreAllowlist'].append(v['restoreAllowlist'][0])
            else:old['snapshot']['module']+=old['snapshot']['module'].splitlines()[0]+'\n'
            with self.subTest(change=change),self.assertRaises(ValueError):h.projected_reference(old,v)

    def test_full_current1000_tcp_udp_source_and_token_oracle_refuses_corruption(self):
        state=full_state(0);wire=dict(path='/fixture/current-ack.json',sha256='a'*64);raw=full_forwarding(state,wire)
        self.assertEqual(h.forwarding_proof(raw,state,wire)['flows'],2000)
        changes=[lambda r:r['observed'][0].update(source=['198.51.100.250',1]),lambda r:r['observed'][1].update(token=r['observed'][0]['token']),
            lambda r:r['selected'][0].update(wan='foreign'),lambda r:r['results'][999].update(exit=1),lambda r:r['observed'].pop(),
            lambda r:r.update(guestBootId='foreign'),lambda r:r['dhcpEvidence'].update(sha256='b'*64)]
        for change in changes:
            bad=copy.deepcopy(raw);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):h.forwarding_proof(bad,state,wire)

    def test_actual_full_kernel_after_traffic_refuses_partial_move_and_bad_rule(self):
        before=full_state(0);after=copy.deepcopy(before)
        h.traffic_proof(before,after)
        for change in ('partial','mapping','rule'):
            bad=copy.deepcopy(after)
            if change=='partial':bad['inventory']['assignments'].pop()
            elif change=='mapping':bad['inventory']['assignments'][0]['wan']='foreign'
            else:bad['snapshot']['rules']=bad['snapshot']['rules'].replace('lookup','unread',1)
            with self.subTest(change=change),self.assertRaises(ValueError):h.traffic_proof(before,bad)

    def test_script_ownership_scope_restore_pins_and_service_preservation_are_exact(self):
        originals={name:dict(sha256=sha,metadata='1:1:'+str(i+1)+':0:644:1:100') for i,(name,sha) in enumerate(h.HOOKS.items())}
        parts=h.scripts('/tmp/bm-rig-transition-1234567890',BOOT,RUN,originals,variant(),{p:'a'*64 for p in h.ds.CONFIGS},{p:'b'*64 for p in h.ds.FIRMWARE})
        self.assertEqual(set(parts),{'apply.sh','restore.sh','verify-original.sh','verify-diagnostic.sh','watchdog.sh','arm.sh','disarm.sh'})
        for name in ('apply.sh','restore.sh'):
            self.assertEqual(parts[name].count('PKG_UPGRADE=1 '),2);self.assertNotIn('/etc/init.d/bm-agent',parts[name]);self.assertNotIn('apk add',parts[name])
        self.assertIn('module-restored-workload-unverified',parts['restore.sh']);self.assertIn('watchdog.identity',parts['arm.sh'])
        self.assertIn('candidate-0.identity',parts['restore.sh']);self.assertIn('restored-0.identity',parts['restore.sh'])
        self.assertLess(parts['apply.sh'].index('candidate-0.identity'),parts['apply.sh'].index('mv '))

    def test_script_foreign_original_config_metadata_and_root_refuse_before_render(self):
        originals={name:dict(sha256=sha,metadata='1:1:'+str(i+1)+':0:644:1:100') for i,(name,sha) in enumerate(h.HOOKS.items())}
        for change in ('root','hash','metadata','configs'):
            old=copy.deepcopy(originals);configs={p:'a'*64 for p in h.ds.CONFIGS};remote='/tmp/bm-rig-transition-1234567890'
            if change=='root':remote+='/../foreign'
            elif change=='hash':old[next(iter(old))]['sha256']='0'*64
            elif change=='metadata':old[next(iter(old))]['metadata']='1:1:1:1:644:1:100'
            else:configs.pop(next(iter(configs)))
            with self.subTest(change=change),self.assertRaises(ValueError):h.scripts(remote,BOOT,RUN,old,variant(),configs,{p:'b'*64 for p in h.ds.FIRMWARE})

    def test_exact_capture_type_source_drift_and_ended_window_refuse_before_mutation(self):
        with self.assertRaises(ValueError):h.ReceiverCapture(SimpleNamespace())
        session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.profile={};session.lease=42;session.deadline=time.monotonic()+1800
        session.guard=Mock();session.verify_modules=Mock();session.current_receivers=Mock();session.statuses=Mock(return_value={'pppoe':{'state':'window-end'},'wanbind':{'state':'active'}})
        capture=h.ReceiverCapture(session);capture.row={};vm=SimpleNamespace(profile={})
        with self.assertRaisesRegex(ValueError,'active'):capture.before_mutation(vm,'before-down')
        session.guard.side_effect=ValueError('source drift')
        with self.assertRaisesRegex(ValueError,'source drift'):capture.before_mutation(vm,'before-down')
        session.current_receivers.assert_called_once()

    def test_shared_deadline_refuses_transport_before_child_and_keeps_restore_reserve(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.deadline=time.monotonic()-1
        with self.assertRaises(TimeoutError):session.remaining(True)
        session.deadline=time.monotonic()+h.RESTORE_RESERVE-1
        with self.assertRaises(TimeoutError):session.remaining(False)
        self.assertGreater(session.remaining(True),0)
        session.artifact_budget=Mock()
        with patch.object(h.ds,'bounded_command') as child,self.assertRaises(TimeoutError):session.command('none','true')
        child.assert_not_called()

    def test_capture_generation_check_rejects_deadline_crossed_during_current_read(self):
        clock=[100.0];session=h.ReceiverWindow.__new__(h.ReceiverWindow)
        session.profile={};session.lease=42;session.deadline=1800
        session.guard=Mock();session.verify_modules=Mock()
        session.current_receivers=Mock(side_effect=lambda:clock.__setitem__(0,201.0))
        with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]):
            capture=h.ReceiverCapture(session);capture.deadline=200
            with self.assertRaisesRegex(TimeoutError,'closing inner deadline'):
                capture.check(SimpleNamespace(profile={}), 'delayed-generation')
        session.current_receivers.assert_called_once()

    def test_capture_transfer_parse_and_publication_cannot_close_after_inner_deadline(self):
        # Real parser input contains both receiver lineages, full headers and
        # terminal censuses. Only transport/clock/publication are local fakes.
        for fault in ('raw-transfer','status-transfer','parse','publication','none'):
            with self.subTest(fault=fault):
                clock=[100.0];session=h.ReceiverWindow.__new__(h.ReceiverWindow)
                session.profile={};session.lease=42;session.deadline=1800;session.owner=RUN;session.pins=PINS;session.report={}
                session.guard=Mock();session.verify_modules=Mock();session.current_receivers=Mock();session.receivers={};data={};statuses={};saved=[];transfers=[]
                for role in h.ROLES:
                    rows,status=copy.deepcopy(fixture());gen=copy.deepcopy(GEN)
                    if role=='wanbind':
                        gen.update(role=role,pid=322,argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/wanbindd.uc',''])
                        rows=[r for r in rows if r.get('stage')!='ppp-observe']
                        for index,row in enumerate(rows[1:-1],1):
                            row['sequence']=index
                            if row['stage']=='ppp-fold':row['stage']='wanbind-fold'
                    rows[0]['generation']=rows[-1]['generation']=gen;status['generation']=gen
                    status['attempted']=status['stored']=rows[-1]['attempted']=rows[-1]['stored']=len(rows)-2
                    raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
                    session.receivers[role]=gen;statuses[role]=status
                    data[role+'.jsonl']=raw;data[role+'.status.json']=encoded(status)
                session.statuses=Mock(return_value=statuses);session.stem=lambda role,gen:role
                def transfer(path,cap):
                    transfers.append(path);body=data[path];self.assertLessEqual(len(body),cap)
                    if fault=='raw-transfer' and path.endswith('.jsonl') or fault=='status-transfer' and path.endswith('.status.json'):clock[0]=201
                    return body,{'fixturePath':path,'sha256':h.hp.sha_bytes(body)}
                session.remote_file=transfer
                def save():
                    saved.append(copy.deepcopy(session.report))
                    if fault=='publication' and session.report['receiverCapture'].get('complete') is True:clock[0]=201
                session.save=save
                actual_analyze=h.analyze
                def analyze(*args):
                    value=actual_analyze(*args)
                    if fault=='parse':clock[0]=201
                    return value
                with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),patch.object(h,'analyze',side_effect=analyze):
                    capture=h.ReceiverCapture(session,passive=True);capture.deadline=200;capture.began=100;capture.row={'complete':False};session.report['receiverCapture']=capture.row
                    if fault=='none':
                        self.assertTrue(capture.finish(SimpleNamespace(profile={}), 'fixture')['complete'])
                        self.assertEqual(len(transfers),4);self.assertEqual(set(capture.row['proofs']),set(h.ROLES))
                    else:
                        with self.assertRaisesRegex(TimeoutError,'inner deadline'):capture.finish(SimpleNamespace(profile={}), 'fixture')
                        self.assertFalse(capture.row['complete']);self.assertFalse(saved[-1]['receiverCapture']['complete'])
                        if fault=='raw-transfer':self.assertEqual(transfers,['pppoe.jsonl'])
                        if fault=='publication':
                            self.assertTrue(saved[0]['receiverCapture']['complete']);self.assertEqual(len(saved),2)

    def test_restore_and_full_original_workload_are_independent_of_capture_error(self):
        session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.report={'sourceWatchdog':{}};session.armed=True;session.restore_needed=True;session.functions=[];session.leg_children=[]
        session.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890',console=Mock());session.script_pins={'restore.sh':'a'*64}
        session.guard=Mock();session.remaining=Mock(return_value=60);session.verify_modules=Mock();session.run_script=Mock()
        session.diagnostic_state={'daemons':daemons(1)};session.functional=Mock(return_value={'daemons':daemons(2)})
        self.assertEqual(session.close(reference()),[]);session.functional.assert_called_once()
        self.assertTrue(session.report['moduleRestored']);self.assertTrue(session.report['originalWorkloadRestored']);self.assertFalse(session.report['recoveryPending'])
        command=session.vm.console.call_args.args[0];self.assertTrue(all(len(line)<=200 for line in command.splitlines()))
        session.functional.side_effect=ValueError('bad full original kernel');session.report={'sourceWatchdog':{}}
        self.assertTrue(session.close(reference()));self.assertTrue(session.report['moduleRestored']);self.assertTrue(session.report['recoveryPending']);self.assertNotIn('originalWorkloadRestored',session.report)

    def test_actual_cli_cleanup_and_publication_preserve_first_failure_and_no_green(self):
        main=runpy.run_path(str(RIG/'measure-notify-receiver-vm.py'))['main']
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=root/'profile';wire=root/'wire';profile.write_text('{}');wire.write_text('{}')
            profile_value=dict(role='scale',host='127.0.0.1',port=2222);held={};events=[]
            primary=ValueError('first source guard failure')
            class Window(h.ReceiverWindow):
                def __init__(self,*args):self.out=args[-3];self.report=args[-2];held['report']=self.report;self.deadline=time.monotonic()+1800
                def guard(self,label):events.append(label);raise primary
                def close(self,original):events.append('close');self.report.update(moduleRestored=True,originalWorkloadRestored=False,recoveryPending=True)
                def artifact_budget(self):return super().artifact_budget()
            loaded=dict(pin={'path':'fixture','sha256':'a'*64},descriptor={'guestBootId':BOOT})
            with patch.dict(main.__globals__,ReceiverWindow=Window,load_profile=lambda _:profile_value,load_managed_profile=lambda *a:loaded,target_lock=lambda _:contextlib.nullcontext(42),os=SimpleNamespace(name='posix',geteuid=lambda:0)),patch.object(h.hp,'save_report',side_effect=OSError('publication failure')),contextlib.redirect_stdout(io.StringIO()):
                code=main(['--profile',str(profile),'--out',str(root/'out'),'--source-manifest-sha256','b'*64,'--peer-profile','unused','--peer-profile-sha256','a'*64,'--wire-clients',str(wire),'--wire-sha256',h.hp.sha_bytes(b'{}'),'--maintenance'])
            self.assertEqual(code,1);self.assertIn('close',events);self.assertFalse(held['report']['complete'])
            self.assertEqual(held['report']['error'],'ValueError: first source guard failure');self.assertEqual(held['report']['publicationError'],'OSError: publication failure')
            self.assertFalse(held['report']['originalWorkloadRestored']);self.assertTrue(held['report']['recoveryPending'])

    def _actual_cli_disk_publication(self,fault):
        main=runpy.run_path(str(RIG/'measure-notify-receiver-vm.py'))['main']
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=root/'profile';wire=root/'wire';profile.write_text('{}');wire.write_text('{}')
            profile_value=dict(role='scale',host='127.0.0.1',port=2222);events=[];clock=[100.0];saves=[];held={}
            class Window(h.ReceiverWindow):
                def __init__(self,*args):
                    self.out=args[-3];self.report=args[-2];held['report']=self.report;self.deadline=1800
                    self.vm=SimpleNamespace(console=lambda *a,**k:None)
                def guard(self,label):
                    events.append(label)
                    if fault in ('source','failed-republish') and label=='publication-final':raise ValueError('post-save source drift')
                    if fault in ('second-source','second-failed-republish') and label=='publication-closed-final':raise ValueError('second post-save source drift')
                def remaining(self,*a):return 1000
                def functional(self,label,*a):events.append(label);return {'daemons':daemons(0 if label=='original-before' else 1)}
                def stage(self,*a):
                    self.variant=variant();events.append('stage')
                    if fault=='first-primary':raise ValueError('original first failure')
                def prepared(self):pass
                def receiver_census(self,*a):pass
                def close(self,*a):events.extend(['restore-original-sources','full-original-workload']);self.report.update(moduleRestored=True,originalWorkloadRestored=True,recoveryPending=False)
                def artifact_budget(self):return super().artifact_budget()
            class Capture:
                def __init__(self,*a,**kw):self.row={'complete':True}
            loaded=dict(pin={'path':'fixture','sha256':'a'*64},descriptor={'guestBootId':BOOT},baseline={})
            def publish(path,report):
                saves.append(copy.deepcopy(report))
                if fault=='first-primary' or fault=='failed-republish' and len(saves)>1 or fault=='second-failed-republish' and len(saves)>2:raise OSError('failed verdict write')
                if fault=='first-save' and len(saves)==1:raise OSError('first publication failure')
                # Actual saved bytes and actual retirement are asserted below;
                # this portable fixture does not claim directory-fsync proof.
                save_json(path,report)
                if fault=='write-then-fail' and len(saves)==1:raise OSError('publication fsync failure')
                if fault=='deadline' or fault=='second-deadline' and len(saves)==2:clock[0]=1801
            with (patch.dict(main.__globals__,ReceiverWindow=Window,ReceiverCapture=Capture,load_profile=lambda _:profile_value,
                    load_managed_profile=lambda *a:loaded,target_lock=lambda _:contextlib.nullcontext(42),
                    projected_reference=lambda state,*a:state,runtime=lambda *a:{'fixture':'runtime'},
                    runpy=SimpleNamespace(run_path=lambda _:dict(notification_leg=lambda *a:contextlib.nullcontext())),
                    time=SimpleNamespace(monotonic=lambda:clock[0]),os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)),
                    patch.object(h.hp,'save_report',side_effect=publish),contextlib.redirect_stdout(io.StringIO()) as output):
                code=main(['--profile',str(profile),'--out',str(root/'out'),'--source-manifest-sha256','b'*64,'--peer-profile','unused',
                    '--peer-profile-sha256','a'*64,'--wire-clients',str(wire),'--wire-sha256',h.hp.sha_bytes(b'{}'),'--maintenance'])
            summary=json.loads(output.getvalue());self.assertIn('restore-original-sources',events);self.assertIn('full-original-workload',events)
            self.assertTrue(held['report']['originalWorkloadRestored']);self.assertFalse(held['report']['recoveryPending'])
            if fault!='first-primary':
                self.assertEqual(held['report']['diagnosticReceiverGenerations'],h.two_restarted(daemons(),daemons(1)))
                self.assertTrue(summary['collectionComplete'])
            if fault=='none':
                self.assertEqual(code,0);persisted=json.loads((root/'out/result.json').read_bytes())
                self.assertTrue(persisted['complete']);self.assertTrue(persisted['publicationClosed']);self.assertFalse((root/'out/unclosed-result.json').exists())
            else:
                self.assertEqual(code,1);self.assertFalse(summary['complete']);self.assertFalse(summary['publicationClosed'])
                if fault in ('failed-republish','second-failed-republish','first-primary'):
                    self.assertFalse((root/'out/result.json').exists());self.assertIn('failed verdict write',summary['publicationRecoveryError'])
                    if fault in ('failed-republish','second-failed-republish'):
                        unclosed=json.loads((root/'out/unclosed-result.json').read_bytes())
                        self.assertEqual(unclosed['complete'],fault=='second-failed-republish');self.assertEqual(unclosed['publicationClosed'],fault=='second-failed-republish')
                    else:self.assertEqual(summary['error'],'ValueError: original first failure')
                else:
                    persisted=json.loads((root/'out/result.json').read_bytes());self.assertFalse(persisted['complete']);self.assertFalse(persisted['publicationClosed'])
                    self.assertEqual((root/'out/unclosed-result.json').exists(),fault!='first-save');self.assertEqual(persisted['error'],summary['error']);self.assertIn('publicationError',persisted)
            return saves

    def test_actual_cli_disk_postpublication_source_and_deadline_failure_retains_failed_result(self):
        for fault in ('source','second-source','deadline','second-deadline','first-save','write-then-fail','none'):
            with self.subTest(fault=fault):self._actual_cli_disk_publication(fault)

    def test_actual_cli_disk_failed_republish_retains_unclosed_candidate_and_original_primary(self):
        for fault in ('failed-republish','second-failed-republish','first-primary'):
            with self.subTest(fault=fault):self._actual_cli_disk_publication(fault)

    def _actual_reconnect(self,fault):
        # The real main admits the exact ReceiverCapture type and executes the
        # actual down/up/finally call chain. Only transport/kernel are fixtures.
        from test_network_window import workload
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);out=root/'out';rigroot=root/'rig';(rigroot/'recovery').mkdir(parents=True)
            profilefile=root/'profile';profilefile.write_text('{}');wire=root/'wire';wire.write_text('{}')
            profile=dict(role='scale',host='127.0.0.1',port=2222,name='bm-scale-s500',rigRoot=str(rigroot),profilePath=str(profilefile))
            _,inventory=workload(wan=500,lan=1000);held={};events=[];backup=b'unchanged selected WAN backup'
            class VM:
                def __init__(self,profile,out,report):
                    self.profile,self.out,self.report=profile,out,report;self.root=rigroot;self.stamp='1';self.remote='/tmp/bm-rig-transition-1';self.ssh=['unused'];self.hostname='bm-scale-s500';self.up=True;held['report']=report
                def save(self):save_json(self.out/'result.json',self.report)
                def ownership(self):events.append('ownership')
                def check(self,label,ok):
                    if not ok:raise ValueError(label)
                def run(self,label,*args,**kw):return SimpleNamespace(stdout=(BOOT+'\n').encode() if label.endswith('-boot') else b'unchanged\n',stderr=b'',returncode=0)
                def read(self,label,*args):return (hashlib.sha256(backup).hexdigest()+'  fixture\n').encode() if label.startswith('backup-hash') else b'123\n'
                def upload(self,*args):pass
                def console(self,command,label,*args):
                    events.append(label)
                    if label=='recover-selected-wan':self.up=True
                def call(self,label,obj,method='info',body=None):
                    if obj=='system':return dict(hostname=self.hostname,model='QEMU',release=dict(target='x86/64',version='25.12.5',revision='r33051-f5dae5ece4'))
                    if method=='action':
                        events.append(body['action']);self.up=body['action']=='up';return dict(ok=True,action=body['action'],pool='rig500',sections=['r5101'],skipped=[])
                    if method=='status':return dict(up=self.up)
                    return {}
            class Checkpoints:
                problems=[]
                def capture(self,*args,**kw):pass
            session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.profile=profile;session.lease=42;session.deadline=time.monotonic()+1800
            session.guard=Mock();session.verify_modules=Mock();session.current_receivers=Mock();session.statuses=Mock(return_value={role:{'state':'active'} for role in h.ROLES})
            observer=h.ReceiverCapture(session);primary=ValueError('source changed immediately before down')
            def arm(vm,label):
                events.append('receiver-arm');observer.row={}
                if fault=='source':session.guard.side_effect=[primary,None,None]
            def finish(vm,label):
                events.append('receiver-finish')
                if fault=='finish':raise ValueError('actual receiver terminal incomplete')
                return {'complete':True}
            def boundary(vm,phase):events.append(phase)
            def plan(kind,profile,options,raw):
                self.assertEqual((options['wan'],options['lan']),(500,1000));return dict(argv=['fixture-flow'],timeoutSeconds=1)
            def flow(argv,stdout,stderr,timeout,label):
                events.append('full-flow-call');save_json(stdout.parent/'raw.json',dict(complete=True));return 0
            main=runpy.run_path(str(RIG/'reconnect-window.py'))['main']
            with patch.dict(main.__globals__,LabSession=VM,load_profile=lambda _:profile,ready_inventory=lambda *a,**k:copy.deepcopy(inventory),PassCheckpoints=Checkpoints,plan_case=plan,source_hashes=lambda:{},verify_target_lock=lambda *a:None,kernel_proof=lambda *a,**k:dict(fixtureOnly=True)),patch('subprocess.run',return_value=SimpleNamespace(stdout=backup)),patch('os.geteuid',return_value=0,create=True),patch('time.sleep'),patch.object(observer,'bind'),patch.object(observer,'arm',side_effect=arm),patch.object(observer,'finish',side_effect=finish),patch.object(observer,'boundary',side_effect=boundary),patch.object(observer,'forwarding',side_effect=flow):
                code=main(['--profile',str(profilefile),'--out',str(out),'--wire-clients',str(wire),'--section','r5101','--wan','500','--lan','1000','--cycles','1','--maintenance'],lock_descriptor=42,notify_observer=observer)
            report=held['report'];self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertTrue(report['restored'])
            self.assertEqual(events.count('receiver-finish'),1);self.assertIn('recover-selected-wan',events);self.assertEqual(events.count('full-flow-call'),2)
            self.assertTrue(all(row['complete'] for row in report['children']));self.assertTrue(report['cycles'][0]['watchdogExited'])
            if fault=='source':
                self.assertNotIn('down',events);self.assertNotIn('down-before',events);self.assertEqual(report['error'],'ValueError: '+str(primary))
            else:
                self.assertLess(events.index('receiver-arm'),events.index('down-before'));self.assertLess(events.index('down-before'),events.index('down'));self.assertLess(events.index('up'),events.index('up-after'));self.assertEqual(report['error'],'ValueError: actual receiver terminal incomplete')

    def test_actual_reconnect_receiver_source_failure_prevents_down_but_keeps_original_recovery(self):self._actual_reconnect('source')

    def test_actual_reconnect_receiver_terminal_failure_preserves_four_boundaries_and_full_recovery(self):self._actual_reconnect('finish')


@unittest.skipUnless(os.name=='posix','actual owned file/ucode metadata transactions are mandatory in full POSIX gate')
class ReceiverRestoreFileTests(unittest.TestCase):
    @contextlib.contextmanager
    def kit(self,*,full_configs=False):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(runtime,'actual UCODE_BIN required');self.assertEqual(os.geteuid(),0)
        runtime_command=shlex.quote(runtime);fsdir=os.environ.get('UCODE_FS_DIR')
        if fsdir:
            self.assertTrue((pathlib.Path(fsdir)/'fs.so').is_file(),'actual UCODE_FS_DIR/fs.so required')
            runtime_command+=' -L '+shlex.quote(str(pathlib.Path(fsdir)/'*.so'))
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);remote=root/'kit';remote.mkdir(mode=0o700);installed=root/'installed';installed.mkdir()
            originals={};v=variant();owner=remote/'owner';owner.write_text(RUN+'\n');owner.chmod(0o600)
            def target(path):return installed/path.lstrip('/')
            def write(path,body,mode=0o644):
                path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body);path.chmod(mode)
            for index,name in enumerate(sorted(h.HOOKS)):
                original=(RIG.parent/name).read_bytes();diag=original+b'\n// temporary fixture variant\n';path=target('/'+name.split('/files/',1)[1]);write(path,original)
                st=path.stat();originals[name]=dict(sha256=h.hp.sha_bytes(original),metadata=f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}:{st.st_ino}:0:644:1:{st.st_size}')
                v['outputs'][name]['sha256']=h.hp.sha_bytes(diag);write(remote/('original-'+str(index)+'.uc'),original,0o600);write(remote/('diagnostic-'+str(index)+'.uc'),diag,0o600)
            helper=b'// fixture helper\n';v['outputs'][h.HELPER]['sha256']=h.hp.sha_bytes(helper);write(remote/'helper.uc',helper,0o600)
            configs={p:h.hp.sha_bytes(p.encode()) for p in (full_config_paths() if full_configs else h.ds.CONFIGS)};firmware={p:h.hp.sha_bytes(p.encode()) for p in h.ds.FIRMWARE}
            for path in configs|firmware:write(target(path),path.encode())
            hostname=root/'hostname';hostname.write_text('bm-scale-s500\n');boot=root/'boot';boot.write_text(BOOT+'\n');events=root/'restart-events'
            for service in ('bm-pppoe','bm-wanbind'):
                write(target('/etc/init.d/'+service),('#!/bin/sh\n[ "$PKG_UPGRADE" = 1 ] && [ "$1" = restart ] || exit 1\nprintf "%s\\n" '+service+' >> '+shlex.quote(str(events))+'\n').encode(),0o755)
            rendered=h.scripts('/tmp/bm-rig-transition-1234567890',BOOT,RUN,originals,v,configs,firmware)
            for name,text in rendered.items():
                # Only external filesystem/clock-host dependencies are mapped to
                # scratch. Global sync is omitted: this proves owned identities,
                # fail-fast replacement and restart arguments, not crash durability.
                text=text.replace('/tmp/bm-rig-transition-1234567890',str(remote)).replace('/proc/sys/kernel/hostname',str(hostname)).replace('/proc/sys/kernel/random/boot_id',str(boot))
                for prefix in ('/usr/share','/usr/lib','/etc','/sbin','/lib/functions'):text=text.replace(prefix,str(installed)+prefix)
                text=text.replace('/usr/bin/ucode',runtime_command).replace('\nsync\n','\n:\n')
                write(remote/name,text.encode(),0o600)
            def run(name):return command(['/bin/sh',str(remote/name)])
            yield target,remote,events,run,originals,v


    def test_actual_full15_snapshot_producer_reaches_generated_apply_and_restore(self):
        with self.kit(full_configs=True) as (target,remote,events,run,originals,v):
            # Execute the unchanged real full-config producer against only scratch.
            config_dir=target('/etc/config');producer=h.hp.SNAPSHOTS['config']
            self.assertEqual(producer,r'find /etc/config -type f -exec sha256sum {} \; | sort')
            code,raw,error=command(['/bin/sh','-c',producer.replace('/etc/config',shlex.quote(str(config_dir)))])
            self.assertIs(type(raw),str);self.assertIs(type(error),str)
            self.assertEqual(code,0,error);self.assertEqual(error,'')
            canonical=raw.replace(str(config_dir),'/etc/config')
            self.assertEqual(canonical,full_config_text());self.assertEqual(len(h.config_hashes(canonical)),15)
            before={path:target(path).read_bytes() for path in full_config_paths()}
            for name in ('verify-original.sh','apply.sh','verify-diagnostic.sh','restore.sh','verify-original.sh'):
                code,out,error=run(name);self.assertEqual(code,0,(name,error[:4096]));self.assertLess(len(out)+len(error),65536)
            self.assertEqual(before,{path:target(path).read_bytes() for path in full_config_paths()})
            self.assertEqual(events.read_text().splitlines(),['bm-pppoe','bm-wanbind']*2)

    def test_actual_full_config_add_remove_mutation_symlink_directory_refuse_before_apply(self):
        for fault in ('addition','removal','mutation','symlink','directory'):
            with self.subTest(fault=fault),self.kit(full_configs=True) as (target,remote,events,run,originals,v):
                path=target('/etc/config/system');extra=target('/etc/config/foreign')
                if fault=='addition':extra.write_bytes(b'new config')
                elif fault=='removal':path.unlink()
                elif fault=='mutation':path.write_bytes(b'changed original')
                elif fault=='symlink':extra.symlink_to(path)
                else:extra.mkdir()
                original_bodies={name:target('/'+name.split('/files/',1)[1]).read_bytes() for name in h.HOOKS}
                code,out,error=run('apply.sh');self.assertNotEqual(code,0,(fault,error[:4096]))
                self.assertFalse(events.exists());self.assertFalse((remote/'candidate-0.identity').exists())
                self.assertFalse((remote/'watchdog.identity').exists());self.assertFalse(target('/usr/share/ucode/bm/notify_receiver_trace.uc').exists())
                self.assertEqual(original_bodies,{name:target('/'+name.split('/files/',1)[1]).read_bytes() for name in h.HOOKS})

    def test_actual_full_config_change_after_apply_refuses_restore_verify_arm_disarm(self):
        with self.kit(full_configs=True) as (target,remote,events,run,originals,v):
            code,out,error=run('apply.sh');self.assertEqual(code,0,error[:4096])
            diagnostic={name:target('/'+name.split('/files/',1)[1]).read_bytes() for name in h.HOOKS}
            target('/etc/config/foreign').write_bytes(b'late config')
            for name in ('verify-diagnostic.sh','restore.sh','verify-original.sh','arm.sh','disarm.sh'):
                code,out,error=run(name);self.assertNotEqual(code,0,(name,error[:4096]))
                self.assertEqual(diagnostic,{key:target('/'+key.split('/files/',1)[1]).read_bytes() for key in h.HOOKS})
            self.assertEqual(events.read_text().splitlines(),['bm-pppoe','bm-wanbind'])
            self.assertFalse((remote/'watchdog.identity').exists());self.assertFalse((remote/'watchdog.disarm').exists())

    def test_actual_generated_apply_restore_and_idempotent_closure_touch_only_owned_files(self):
        with self.kit() as (target,remote,events,run,originals,v):
            unrelated=target('/usr/share/ucode/bm/unrelated.uc');unrelated.parent.mkdir(parents=True,exist_ok=True);unrelated.write_bytes(b'foreign');inode=unrelated.stat().st_ino
            for name in ('verify-original.sh','apply.sh','verify-diagnostic.sh','restore.sh','verify-original.sh','restore.sh','verify-original.sh'):
                code,out,error=run(name);self.assertEqual(code,0,(name,error[:4096]));self.assertLess(len(out)+len(error),65536)
            self.assertFalse(target('/usr/share/ucode/bm/notify_receiver_trace.uc').exists());self.assertEqual(unrelated.read_bytes(),b'foreign');self.assertEqual(unrelated.stat().st_ino,inode)
            for name,row in originals.items():self.assertEqual(h.hp.sha_bytes(target('/'+name.split('/files/',1)[1]).read_bytes()),row['sha256'])
            self.assertEqual(events.read_text().splitlines(),['bm-pppoe','bm-wanbind']*3)

    def test_actual_generated_restore_refuses_foreign_same_bytes_inode_and_preapply_config_drift(self):
        with self.kit() as (target,remote,events,run,originals,v):
            cfg=target(next(iter(h.ds.CONFIGS)));cfg.write_bytes(b'foreign config')
            code,out,error=run('apply.sh');self.assertNotEqual(code,0);self.assertFalse(events.exists());self.assertFalse((remote/'candidate-0.identity').exists())
        with self.kit() as (target,remote,events,run,originals,v):
            code,out,error=run('apply.sh');self.assertEqual(code,0,error[:4096]);name=sorted(h.HOOKS)[0];path=target('/'+name.split('/files/',1)[1])
            old=path.stat().st_ino;foreign=path.with_name(path.name+'.foreign');foreign.write_bytes(path.read_bytes());foreign.chmod(0o644);foreign.replace(path);self.assertNotEqual(path.stat().st_ino,old)
            code,out,error=run('restore.sh');self.assertNotEqual(code,0);self.assertEqual(h.hp.sha_bytes(path.read_bytes()),v['outputs'][name]['sha256'])
            self.assertEqual(events.read_text().splitlines(),['bm-pppoe','bm-wanbind']);self.assertFalse((remote/'restored-0.identity').exists())



# Local dependency fixtures prove syntax of exact whole generated libraries;
# they do not prove the guest's installed native modules or VM restoration.
@unittest.skipUnless(os.name=='posix','whole-library ucode compile cases are mandatory in full POSIX gate')
class ReceiverModuleCompileTests(unittest.TestCase):
    @contextlib.contextmanager
    def stage_fixture(self,*,broken=None,sentinel=False):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode')
        self.assertTrue(runtime,'actual UCODE_BIN required')
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);source=root/'frozen/source';source.mkdir(parents=True)
            originals={}
            for name,digest in h.HOOKS.items():
                body=(RIG.parent/name).read_bytes();self.assertEqual(hashlib.sha256(body).hexdigest(),digest)
                path=source/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body);originals[name]=body
            manifest=encoded(h.HOOKS);(source.parent/'source-hashes.json').write_bytes(manifest)
            session=h.ReceiverWindow.__new__(h.ReceiverWindow);session.out=root/'out';session.out.mkdir()
            session.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890')
            session.root=session.vm.remote+'/notify-receiver';session.boot=BOOT;session.owner=RUN
            session.manifest_sha=hashlib.sha256(manifest).hexdigest();session.report={};session.originals={}
            session.armed=False;session.restore_needed=False
            session.variant=h.build(source,session.out/'variant',session.manifest_sha,receiver_root=session.root)
            bodies={name:(session.out/'variant/source'/name).read_bytes() for name in (*h.HOOKS,h.HELPER)}
            for name,body in bodies.items():
                self.assertIn(b'export function ',body)
                suffix=b''
                if sentinel:suffix+=b'\nprint("forbidden-module-top-level-execution\\n"); die("compile must not execute");\n'
                if name==broken:suffix+=b'\nexport function invalidSyntax( {\n'
                if suffix:
                    body+=suffix;bodies[name]=body;(session.out/'variant/source'/name).write_bytes(body)
                    session.variant['outputs'][name]=dict(bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
                    for row in session.variant['restoreAllowlist']:
                        if row['source']==name:row['diagnosticSha256']=hashlib.sha256(body).hexdigest()
            scratch=root/'staged';scratch.mkdir();staged={};events=[];compiled=[]
            def local(path):
                self.assertTrue(path.startswith(session.vm.remote+'/'))
                return scratch/path[len(session.vm.remote)+1:]
            def put(path,body):
                self.assertNotIn(path,staged);self.assertLessEqual(len(body),256*1024)
                staged[path]=body;file=local(path);file.parent.mkdir(parents=True,exist_ok=True)
                # Only the importing entrypoint's external path is mapped.
                # Every complete generated library is written byte-for-byte.
                if pathlib.PurePosixPath(path).name.startswith('compile-entry-'):
                    body=body.replace(session.vm.remote.encode(),str(scratch).encode())
                file.write_bytes(body)
            dependency_argv=[]
            fsdir=os.environ.get('UCODE_FS_DIR')
            if fsdir:dependency_argv+=['-L',str(pathlib.Path(fsdir)/'*.so')]
            for relative in ('packages/ci/fakes/*.uc','packages/ci/stubs/*.uc',
                    'packages/bm-agent/files/usr/share/ucode/*.uc',
                    'packages/bm-pppoe-pool/files/usr/share/ucode/*.uc',
                    'packages/bm-wanbind/files/usr/share/ucode/*.uc'):
                dependency_argv+=['-L',str(RIG.parent/relative)]
            def transport(label,text,**kw):
                events.append(label)
                if label.startswith('ucode-syntax-') or label=='ucode-helper-syntax':
                    argv=shlex.split(text);self.assertEqual(argv[0],'/usr/bin/ucode')
                    self.assertIn('-c',argv);self.assertNotIn('-e',argv)
                    argv=[runtime,*dependency_argv,*[value.replace(session.vm.remote,str(scratch)) for value in argv[1:]]]
                    code,raw,error=command(argv);compiled.append(dict(label=label,argv=argv,code=code,stdout=raw,stderr=error))
                    if code!=0:raise RuntimeError(label+' compile exit'+str(code)+': '+error[:4096])
                    self.assertEqual(raw,'','syntax-only compiler executed module code');self.assertEqual(error,'')
                    output=pathlib.Path(argv[argv.index('-o')+1]);self.assertTrue(output.is_file());self.assertGreater(output.stat().st_size,0)
                return b''
            def verify(which,**kw):events.append('verify-'+which)
            def run_script(name,**kw):
                events.append(name)
                return b'123 456\n' if name=='arm.sh' else b''
            session.guard=Mock(side_effect=lambda label:events.append('guard-'+label))
            session.put=put;session.command=transport;session.verify_modules=Mock(side_effect=verify)
            session.run_script=Mock(side_effect=run_script)
            def remote_file(path,cap):
                name=next(name for name in h.HOOKS if path=='/'+name.split('/files/',1)[1]);body=originals[name]
                return body,dict(remote=dict(path=path,sha256=h.HOOKS[name],metadata='1:1:1:0:644:1:'+str(len(body))))
            session.remote_file=remote_file;original=reference()
            original['snapshot']['config']=full_config_text(h.ds.CONFIGS)
            original['snapshot']['firmware']=''.join('d'*64+'  '+p+'\n' for p in sorted(h.ds.FIRMWARE))
            yield session,original,staged,compiled,events,bodies

    def assert_all_whole_modules(self,session,staged,compiled,events,bodies):
        self.assertEqual([row['label'] for row in compiled],['ucode-syntax-'+str(n) for n in range(4)]+['ucode-helper-syntax'])
        for index,name in enumerate(sorted(h.HOOKS)):
            path=session.vm.remote+'/diagnostic-'+str(index)+'.uc'
            self.assertEqual(staged[path],bodies[name])
            self.assertEqual(staged[session.vm.remote+'/compile-entry-'+str(index)+'.uc'],
                ('import * as diagnostic from '+json.dumps(path)+';\n').encode())
        self.assertEqual(staged[session.vm.remote+'/helper.uc'],bodies[h.HELPER])
        self.assertEqual(staged[session.vm.remote+'/compile-libs/bm/notify_receiver_trace.uc'],bodies[h.HELPER])
        self.assertEqual(staged[session.vm.remote+'/compile-entry-helper.uc'],
            ('import * as diagnostic from '+json.dumps(session.vm.remote+'/helper.uc')+';\n').encode())
        self.assertTrue(all(row['code']==0 and row['stdout']==row['stderr']=='' for row in compiled))
        self.assertLess(events.index('ucode-helper-syntax'),events.index('verify-original'))
        self.assertLess(events.index('verify-original'),events.index('arm.sh'))
        self.assertLess(events.index('arm.sh'),events.index('apply.sh'))

    def test_actual_stage_compiles_all_five_complete_generated_libraries_as_modules_before_arm(self):
        with self.stage_fixture() as (session,original,staged,compiled,events,bodies):
            session.stage(original);self.assert_all_whole_modules(session,staged,compiled,events,bodies)
            self.assertTrue(session.armed);self.assertTrue(session.restore_needed)
            self.assertEqual(session.report['sourceWatchdog']['ack'],'123 456')

    def test_actual_module_syntax_failure_in_each_complete_generated_body_prevents_arm_and_install(self):
        for name in (*sorted(h.HOOKS),h.HELPER):
            with self.subTest(module=name),self.stage_fixture(broken=name) as (session,original,staged,compiled,events,bodies):
                with self.assertRaisesRegex(RuntimeError,'ucode-(?:syntax-[0-3]|helper-syntax) compile exit'):session.stage(original)
                # A failure of another intact library is not this negative.
                # The helper is imported by the first hook through its alias.
                index=0 if name==h.HELPER else sorted(h.HOOKS).index(name)
                expected=['ucode-syntax-'+str(n) for n in range(index+1)]
                self.assertEqual([row['label'] for row in compiled],expected)
                self.assertTrue(all(row['code']==0 and row['stdout']==row['stderr']=='' for row in compiled[:-1]))
                self.assertNotEqual(compiled[-1]['code'],0)
                damaged=(session.vm.remote+'/compile-libs/bm/notify_receiver_trace.uc' if name==h.HELPER
                         else session.vm.remote+'/diagnostic-'+str(index)+'.uc')
                self.assertEqual(staged[damaged],bodies[name])
                self.assertEqual(session.variant['outputs'][name]['sha256'],hashlib.sha256(bodies[name]).hexdigest())
                self.assertIn(b'export function invalidSyntax( {',staged[damaged])
                error=compiled[-1]['stderr']
                self.assertIn('Syntax error',error);self.assertIn(pathlib.PurePosixPath(damaged).name,error)
                self.assertIn('invalidSyntax',error)
                self.assertNotIn('Exports may only appear',error)
                session.verify_modules.assert_not_called();session.run_script.assert_not_called()
                self.assertFalse(session.armed);self.assertFalse(session.restore_needed)
                self.assertNotIn('sourceWatchdog',session.report);self.assertNotIn('arm.sh',events);self.assertNotIn('apply.sh',events)

    def test_actual_stage_compile_only_never_runs_module_top_level_sentinel(self):
        with self.stage_fixture(sentinel=True) as (session,original,staged,compiled,events,bodies):
            self.assertTrue(all(b'forbidden-module-top-level-execution' in body for body in bodies.values()))
            session.stage(original);self.assert_all_whole_modules(session,staged,compiled,events,bodies)
            self.assertTrue(session.armed);self.assertTrue(session.restore_needed)


if __name__=='__main__':unittest.main()
