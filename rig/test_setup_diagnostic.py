import contextlib
import ast
import copy
import json
import os
import pathlib
import runpy
import tempfile
import unittest
import types
import shlex
import subprocess
from unittest import mock

from context_profile import topology_inputs, probe
from daemon_recovery import identities
from decision_session import bounded_command
from load_topology import topology
from pass_capture import PassCapture
from pass_observer import analyze
from resource_observer import ResourceCapture
from rig_cases import RIG
from rig_runner import fingerprint, source_hashes
from test_measurement_quality import process
from test_pass_observer import fixture
from test_resource_observer import host_fixture
from pass_capture import SETUP_REFERENCE_MAX_BYTES, SETUP_ARTIFACT_NAMES
from resource_observer import MAX_BYTES


def daemons():
    return [dict(process(10+i*10),name=name,cmdline='ucode /usr/share/bm/'+name+'.uc')
            for i,name in enumerate(['agentd','pppoed','wanbindd'])]


def setup_rows(windows=None):
    rows=fixture(windows or [[4172],[4172]+[10]*100])
    ids=daemons();request=dict(mode='setup',seconds=120,boot=rows[0]['boot'],identities=identities(ids))
    rows[0].update(mode='setup',requestedSeconds=120,intervalMs=1000,maxSeconds=900,monotonicMs=1000,identities=copy.deepcopy(ids))
    rows[-1].update(mode='setup',requestedSeconds=120,stopped=False,scheduled=True,startedMonotonicMs=1000,
                    monotonicMs=121010,identities=copy.deepcopy(ids))
    for index,row in enumerate(rows[1:-1]):
        row['monotonicMs']=1000+index*1000
        for p,identity in zip(row['processes'],ids):p['stat']=identity['stat']
    return rows,request


class SetupParserTests(unittest.TestCase):
    def test_initial_4172_is_left_censored_separate_from_100_clean_new_passes(self):
        rows,request=setup_rows();got=analyze(rows,setup_request=request)
        self.assertTrue(got['collectionComplete']);self.assertTrue(got['initialLifetimeLeftCensored'])
        self.assertIsNone(got['initialLifetimeAttribution']);self.assertEqual(got['initialLifetime']['binding']['maxMs'],4172)
        self.assertEqual(got['initialLifetime']['binding']['overBudget'],1)
        self.assertEqual(got['observedWindow']['binding']['attempts'],100)
        self.assertEqual(got['observedWindow']['binding']['overBudget'],0)
        self.assertEqual(got['recordingBounds'],dict(clock='guest monotonic milliseconds',started=1000,scheduledEnd=121000,finished=121010))

    def test_scheduled_stream_requires_pinned_request_and_never_repairs_expired_history(self):
        rows,request=setup_rows()
        with self.assertRaises(ValueError):analyze(rows)
        changes=[('mode','marker'),('seconds',119),('seconds',True),('boot','foreign')]
        for key,value in changes:
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):analyze(rows,setup_request={**request,key:value})
        for target,key,value in [(0,'mode','marker'),(0,'maxSeconds',120),(-1,'scheduled',False),(-1,'stopped',True),
                                 (-1,'requestedSeconds',119),(-1,'monotonicMs',120999),(-1,'monotonicMs',901000)]:
            bad=copy.deepcopy(rows);bad[target][key]=value
            with self.subTest(target=target,key=key,value=value),self.assertRaises(ValueError):analyze(bad,setup_request=request)
        old=fixture([[10],[10,20]]);old[-1]['stopped']=False
        with self.assertRaises(ValueError):analyze(old)

    def test_daemon_restart_missing_role_footer_and_clock_reversal_refuse(self):
        rows,request=setup_rows()
        for change in [lambda r:r[0]['identities'].pop(),lambda r:r[-1]['identities'].pop(),
                       lambda r:r[-1]['identities'][0].update(stat=process(99)['stat']),
                       lambda r:r[-1]['identities'][0].update(stat=process(10,999)['stat']),
                       lambda r:r[1]['processes'][0].update(stat=process(10,999)['stat']),
                       lambda r:r[2].update(monotonicMs=1000),lambda r:r[-1].update(boot='foreign')]:
            bad=copy.deepcopy(rows);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):analyze(bad,setup_request=request)

    def test_generation_reset_unread_and_counters_do_not_become_zero(self):
        rows,request=setup_rows()
        for change in [lambda r:r[2]['binding']['value']['passTotals'].update(generation=1),
                       lambda r:r[2]['pppoe'].update(value=None),lambda r:r[1].update(processes=[])]:
            bad=copy.deepcopy(rows);change(bad)
            with self.subTest(change=change):self.assertFalse(analyze(bad,setup_request=request)['collectionComplete'])

    def test_multiple_slow_passes_remain_unattributed_and_exact_3000_not_over_budget(self):
        rows,request=setup_rows([[3000],[3000,4001,20]])
        got=analyze(rows,setup_request=request)
        self.assertEqual(got['initialLifetime']['binding']['overBudget'],0)
        for event in got['events']:
            self.assertIsNone(event['exactSinglePassMs']);self.assertIsNone(event['phases'])
        rows,request=setup_rows([[10],[10,4001]])
        for name in ['binding','pppoe']:
            totals=rows[2][name]['value']['passTotals'];totals.update(completed=1,unread=1)
        got=analyze(rows,setup_request=request)
        self.assertTrue(got['collectionComplete'])
        self.assertTrue(all(e['exactSinglePassMs'] is None and e['phases'] is None for e in got['events']))

    def test_default_marker_stream_still_requires_normal_stop(self):
        got=analyze(fixture([[10],[10,20]]));self.assertTrue(got['collectionComplete']);self.assertEqual(got['mode'],'marker')


class SetupCaptureTests(unittest.TestCase):
    def finished_capture(self, root, *, partial=False):
        # Real producer finish/analyzers/writers, mocked process/VM transport only.
        rows,request=setup_rows()
        if partial:rows.pop()
        host=host_fixture()
        for row in host:
            threads=row['processes']['qemu']['threads']
            original=threads['42']
            threads.update({str(10000+i):dict(original) for i in range(5120)})
        root=pathlib.Path(root)
        for name,values in [('guest',rows),('host',host)]:
            (root/(name+'.jsonl')).write_text(''.join(json.dumps(row)+'\n' for row in values))
        (root/'guest.stderr').write_bytes(b'')
        capture=PassCapture.__new__(PassCapture)
        capture.setup=True;capture.finished=None;capture.directory=root;capture.errors=[]
        capture.process=mock.Mock();capture.process.wait.return_value=0;capture.process.poll.return_value=0
        capture.stop=mock.Mock();capture.thread=None;capture.files=[];capture.vm=mock.Mock()
        capture.request=request;capture.tools=source_hashes();capture.validate_owner=mock.Mock()
        capture.marker='/tmp/fixture-setup-stop'
        capture.finish()
        return capture,request

    def test_actual_completed_writer_handoff_keeps_oversize_host_summary_and_all_raw(self):
        consumer=runpy.run_path(str(RIG/'measure-topology-vm.py'))['setup_reference']
        with tempfile.TemporaryDirectory() as temporary:
            capture,request=self.finished_capture(temporary)
            summary=capture.file('summary.json')
            self.assertTrue(capture.finished['complete'])
            self.assertGreater(summary.stat().st_size,SETUP_REFERENCE_MAX_BYTES)
            before={name:fingerprint(capture.file(name)) for name in SETUP_ARTIFACT_NAMES}
            # Execute the exact parent handoff block, then the real consumer.
            tree=ast.parse((RIG/'topology-window.py').read_text())
            handoff=next(node for node in ast.walk(tree) if isinstance(node,ast.If)
                and any(isinstance(stmt,ast.Assign) and any(ast.unparse(target)=="report['setupDiagnosticReference']"
                    for target in stmt.targets) for stmt in node.body))
            report={};vm=mock.Mock()
            exec(compile(ast.fix_missing_locations(ast.Module(body=[handoff],type_ignores=[])),
                'actual-topology-setup-handoff','exec'),dict(setup_observer=capture,report=report,vm=vm))
            vm.check.assert_called_once_with('setup diagnostic collection complete',True)
            reference=report['setupDiagnosticReference'];path=pathlib.Path(reference['path'])
            self.assertLessEqual(path.stat().st_size,SETUP_REFERENCE_MAX_BYTES)
            self.assertEqual(reference['sha256'],fingerprint(path))
            self.assertEqual({name:fingerprint(capture.file(name)) for name in SETUP_ARTIFACT_NAMES},before)
            with self.assertRaises(ValueError):consumer(summary,fingerprint(summary),request['boot'])
            got=consumer(path,reference['sha256'],request['boot'])
            self.assertEqual(got['minimumPassesContribution'],0)
            for name in ['initialLifetime','observedWindow','recordingBounds']:
                self.assertEqual(got[name],capture.finished['guest'][name])
            self.assertEqual(capture.process.wait.call_args_list,[mock.call(timeout=125),mock.call(timeout=10)])

    def test_actual_writer_reference_rejects_tampered_missing_or_truncated_full_files(self):
        consumer=runpy.run_path(str(RIG/'measure-topology-vm.py'))['setup_reference']
        with tempfile.TemporaryDirectory() as temporary:
            capture,request=self.finished_capture(temporary);reference=capture.setup_reference()
            for name in SETUP_ARTIFACT_NAMES:
                path=capture.file(name);body=path.read_bytes()
                for fault in ['changed','truncated','missing']:
                    with self.subTest(name=name,fault=fault):
                        if fault=='missing':path.unlink()
                        else:path.write_bytes(body+b' ' if fault=='changed' else body[:-1] if body else b'x')
                        with self.assertRaises((ValueError,OSError)):
                            consumer(reference['path'],reference['sha256'],request['boot'])
                        with self.assertRaises((ValueError,OSError)):capture.setup_reference()
                        path.write_bytes(body)
            path=pathlib.Path(reference['path']);path.write_bytes(path.read_bytes()+b' ')
            with self.assertRaises(ValueError):consumer(path,reference['sha256'],request['boot'])

    def test_actual_partial_producer_cannot_publish_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            capture,_=self.finished_capture(temporary,partial=True)
            self.assertFalse(capture.finished['complete'])
            summary=capture.file('summary.json');pin=fingerprint(summary)
            with self.assertRaises(ValueError):capture.setup_reference()
            self.assertFalse(capture.file('setup-reference.json').exists())
            self.assertEqual(fingerprint(summary),pin)

    def test_actual_writer_refuses_oversize_projection_without_losing_full_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            capture,_=self.finished_capture(temporary)
            before={name:fingerprint(capture.file(name)) for name in SETUP_ARTIFACT_NAMES}
            capture.setup_summary_reference['guest']['observedWindow']['fixturePadding']='x'*SETUP_REFERENCE_MAX_BYTES
            with self.assertRaises(ValueError):capture.setup_reference()
            self.assertFalse(capture.file('setup-reference.json').exists())
            self.assertEqual({name:fingerprint(capture.file(name)) for name in SETUP_ARTIFACT_NAMES},before)

    def test_compact_reference_retains_existing_source_boot_request_and_acceptance_guards(self):
        consumer=runpy.run_path(str(RIG/'measure-topology-vm.py'))['setup_reference']
        with tempfile.TemporaryDirectory() as temporary:
            capture,request=self.finished_capture(temporary);reference=capture.setup_reference()
            path=pathlib.Path(reference['path']);value=json.loads(path.read_bytes())
            changes=[('complete',False),('mode','marker'),('diagnosticOnly',False),('calibrated',True),
                ('acceptance',True),('performanceAccepted',True),('enduranceAccepted',True),
                ('inputsUnchanged',False),('toolHashes',{}),('observerSourceSha256','0'*64)]
            for key,bad in changes:
                changed=copy.deepcopy(value);changed['summary'][key]=bad;path.write_text(json.dumps(changed))
                with self.subTest(key=key),self.assertRaises(ValueError):consumer(path,fingerprint(path),request['boot'])
            for where,key,bad in [('request','seconds',119),('request','boot','foreign'),
                ('guest','collectionComplete',False),('guest','initialLifetimeLeftCensored',False),('guest','mode','marker')]:
                changed=copy.deepcopy(value);changed['summary'][where][key]=bad;path.write_text(json.dumps(changed))
                with self.subTest(where=where,key=key),self.assertRaises(ValueError):consumer(path,fingerprint(path),request['boot'])
            path.write_text(json.dumps(value))
            with self.assertRaises(ValueError):consumer(path,fingerprint(path),'foreign')

    def test_compact_and_artifact_caps_fixed_basenames_and_physical_files_are_enforced(self):
        consumer=runpy.run_path(str(RIG/'measure-topology-vm.py'))['setup_reference']
        with tempfile.TemporaryDirectory() as temporary:
            capture,request=self.finished_capture(temporary);reference=capture.setup_reference()
            path=pathlib.Path(reference['path']);body=path.read_bytes();value=json.loads(body)
            path.write_bytes(body+b' '*SETUP_REFERENCE_MAX_BYTES)
            with self.assertRaises(ValueError):consumer(path,fingerprint(path),request['boot'])
            path.write_bytes(body)
            for name in SETUP_ARTIFACT_NAMES:
                artifact=capture.file(name);original=artifact.read_bytes()
                with self.subTest(name=name),artifact.open('wb') as stream:stream.truncate(MAX_BYTES+1)
                with self.assertRaises(ValueError):consumer(path,fingerprint(path),request['boot'])
                with self.assertRaises(ValueError):capture.setup_reference()
                artifact.write_bytes(original)
            for key,bad in [('name','../summary.json'),('bytes',True),('bytes',MAX_BYTES+1),('sha256','invalid')]:
                changed=copy.deepcopy(value);changed['artifacts']['summary.json'][key]=bad;path.write_text(json.dumps(changed))
                with self.subTest(key=key),self.assertRaises(ValueError):consumer(path,fingerprint(path),request['boot'])
            for fault in ['schema','missing','extra']:
                changed=copy.deepcopy(value)
                if fault=='schema':changed['schema']='foreign'
                elif fault=='missing':changed['artifacts'].pop('guest.jsonl')
                else:changed['artifacts']['../summary.json']=changed['artifacts']['summary.json']
                path.write_text(json.dumps(changed))
                with self.subTest(fault=fault),self.assertRaises(ValueError):consumer(path,fingerprint(path),request['boot'])
            path.write_bytes(body)
            from pass_capture import setup_file
            with mock.patch.object(pathlib.Path,'lstat',return_value=types.SimpleNamespace(st_mode=0o120777)):
                with self.assertRaises(ValueError):setup_file(path,SETUP_REFERENCE_MAX_BYTES)
            with mock.patch('pass_capture.json.loads',side_effect=json.loads) as decode:
                consumer(path,fingerprint(path),request['boot'])
                self.assertEqual(decode.call_count,1)
                self.assertLessEqual(len(decode.call_args.args[0]),SETUP_REFERENCE_MAX_BYTES)

    def test_observed_transition_keeps_original_owner_checks_before_capture(self):
        fn=runpy.run_path(str(RIG/'topology-window.py'))['setup_observed_owner']
        owner=mock.Mock(current_boot='old');calls=[]
        owner.observe.side_effect=lambda boot:calls.append(('observe',boot))
        owner.verify.side_effect=lambda label,**kw:calls.append(('verify',kw))
        self.assertEqual(fn(owner,'new',daemons()),identities(daemons()))
        self.assertEqual(calls,[('observe','new'),('verify',dict(require_qualified=False))])
        owner.current_boot='new';calls.clear();fn(owner,'new',daemons())
        self.assertEqual(calls,[('verify',dict(require_qualified=False))])
        with self.assertRaisesRegex(ValueError,'refused'):fn(None,'new',daemons())
        owner.reset_mock()
        with self.assertRaises(ValueError):fn(owner,'new',daemons()[:2])
        owner.observe.assert_not_called();owner.verify.assert_not_called()

    def test_parent_finally_closes_capture_before_each_existing_normal_restore(self):
        # Static composition contract; no VM/restoration success is inferred.
        tree=ast.parse((RIG/'topology-window.py').read_text())
        main=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='main')
        frame=next(node for node in ast.walk(main) if isinstance(node,ast.Try)
            and any(isinstance(n,ast.Name) and n.id=='setup_observer' for stmt in node.finalbody for n in ast.walk(stmt)))
        closing=ast.unparse(ast.Module(body=frame.finalbody,type_ignores=[]))
        for later in ['clients.restore()', 'host.restore()', "owned_boot.trigger('original')"]:
            self.assertLess(closing.index('setup_observer.finish()'),closing.index(later))

    def test_actual_wait_body_propagates_partial_start_and_keeps_original_retry(self):
        # Execute the exact existing nested wait body with explicit transports.
        # Only its closure binding becomes a fixture-global binding here.
        tree=ast.parse((RIG/'topology-window.py').read_text())
        wait=next(node for node in ast.walk(tree) if isinstance(node,ast.FunctionDef) and node.name=='wait_ppp')
        wait.body=[ast.Global(names=node.names) if isinstance(node,ast.Nonlocal) else node for node in wait.body]
        module=ast.fix_missing_locations(ast.Module(body=[wait],type_ignores=[]))
        tool=runpy.run_path(str(RIG/'topology-window.py'))
        with tempfile.TemporaryDirectory() as temporary:
            boot='11111111-2222-3333-4444-555555555555'
            reply=types.SimpleNamespace(returncode=0,stderr=b'',stdout=(boot+'\n'+json.dumps(dict(read=True,complete=True,total=500))).encode())
            vm=mock.Mock(root=pathlib.Path(temporary));vm.run.return_value=reply
            owner=mock.Mock(current_boot='old');capture=mock.Mock();capture.process=object()
            capture.start.side_effect=RuntimeError('partial setup child')
            reader=mock.Mock();reader.page.return_value=[dict(status='up',ip='10.0.0.1')]
            ns=dict(time=types.SimpleNamespace(monotonic=lambda:0,sleep=lambda x:None),vm=vm,
                args=types.SimpleNamespace(setup_pass_diagnostic=True),setup_observer=None,setup_attempted=False,setup_ready=False,
                json=json,re=__import__('re'),shlex=shlex,subprocess=subprocess,reference=mock.Mock(),
                setup_observed_owner=tool['setup_observed_owner'],owned_boot=owner,out=pathlib.Path(temporary),
                PassCapture=lambda *a,**kw:capture,peer_check=lambda *a,**kw:None,plan={},baseline={},staged=False,
                TopologyState=lambda *a,**kw:reader,report={},read_peer_state=lambda *a:{},save_json=lambda *a:None,
                SetupDiagnosticRefused=tool['SetupDiagnosticRefused'])
            ns['reference'].processes.return_value=daemons();exec(compile(module,'fixed-wait-fixture','exec'),ns)
            with self.assertRaisesRegex(RuntimeError,'partial setup child'):ns['wait_ppp']('candidate-boot',500,'old')
            self.assertIs(ns['setup_observer'],capture);self.assertFalse(ns['setup_ready']);self.assertEqual(vm.run.call_count,1)
            # Setup failure must never disable the existing normal restore retry.
            vm.run.side_effect=[ValueError('ordinary pending'),reply]
            self.assertEqual(ns['wait_ppp']('original-boot',500,'old'),boot)

    def test_scheduled_finish_waits_before_inherited_stop_and_preserves_failure(self):
        for fail in (False,True):
            with self.subTest(fail=fail),tempfile.TemporaryDirectory() as temporary:
                capture=PassCapture.__new__(PassCapture);capture.setup=True;capture.finished=None
                capture.process=mock.Mock();capture.errors=[];capture.request={};capture.tools=source_hashes()
                capture.directory=pathlib.Path(temporary);events=[]
                capture.file('guest.stderr').write_bytes(b'')
                def wait(**kw):
                    events.append(('scheduled',kw))
                    if fail:raise TimeoutError('missing scheduled footer')
                capture.process.wait.side_effect=wait;capture.validate_owner=lambda:events.append('guard')
                def close(current):events.append('inherited-stop-and-close');return dict(complete=not current.errors,errors=current.errors)
                with mock.patch.object(ResourceCapture,'finish',close):got=capture.finish()
                self.assertEqual(events[0],('scheduled',dict(timeout=125)))
                self.assertEqual(events[-1],'inherited-stop-and-close');self.assertEqual(got['complete'],not fail)
                self.assertFalse(got['performanceAccepted']);self.assertFalse(got['enduranceAccepted'])

    def test_host_sampling_stops_when_scheduled_guest_exits_without_waiting_for_workload(self):
        with tempfile.TemporaryDirectory() as temporary:
            capture=PassCapture.__new__(PassCapture);capture.setup=True;capture.directory=pathlib.Path(temporary)
            capture.host_samples=125;capture.errors=[];capture.process=mock.Mock();capture.process.poll.side_effect=[None,0]
            capture.stop=mock.Mock();capture.stop.wait.return_value=False;capture.sample_host=lambda:dict(clock='host monotonic',value=1)
            capture.poll_host()
            self.assertEqual(capture.errors,[])
            self.assertEqual(len(capture.file('host.jsonl').read_text().splitlines()),2)
            capture.stop.wait.assert_called_once_with(1)

    def test_setup_reference_pin_does_not_contribute_to_minimum_100_passes(self):
        fn=runpy.run_path(str(RIG/'measure-topology-vm.py'))['setup_reference']
        rows,request=setup_rows();guest=analyze(rows,setup_request=request)
        value=dict(complete=True,mode='setup',request=request,guest=guest,diagnosticOnly=True,calibrated=False,
                   acceptance=False,performanceAccepted=False,enduranceAccepted=False,inputsUnchanged=True,
                   toolHashes=source_hashes(),observerSourceSha256=fingerprint(RIG/'pass-observer.uc'))
        with tempfile.TemporaryDirectory() as temporary:
            path=pathlib.Path(temporary)/'summary.json';path.write_text(json.dumps(value));pin=fingerprint(path)
            got=fn(path,pin,request['boot']);self.assertEqual(got['minimumPassesContribution'],0)
            with self.assertRaises(ValueError):fn(path,pin,'foreign')
            for key,bad in [('complete',False),('performanceAccepted',True),('inputsUnchanged',False),('toolHashes',{})]:
                path.write_text(json.dumps({**value,key:bad}))
                with self.subTest(key=key),self.assertRaises(ValueError):fn(path,fingerprint(path))
            path.write_text(json.dumps(value)+' ')
            with self.assertRaises(ValueError):fn(path,pin)


class ContextTopologyTests(unittest.TestCase):
    def test_explicit_multi_mixed_modes_derive_dhcp_leases_not_all_managed_clients(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary)
            for variant,dhcp,static in [('multi',1000,0),('mixed',800,200)]:
                plan=topology(variant);path=root/'topology.json';path.write_text(json.dumps(plan))
                for lan in plan['lans']:
                    if lan['dhcpClients']:(root/(lan['name']+'-dhcp.json')).write_text(json.dumps(dict(complete=True)))
                got,proofs,pins=topology_inputs(path,root)
                self.assertEqual(got['expected']['dhcp'],dhcp);self.assertEqual(got['expected']['static'],static)
                self.assertEqual(got['expected']['lan'],1000)
                self.assertEqual(set(proofs),{l['name'] for l in plan['lans'] if l['dhcpClients']})
                self.assertIn('length(value.ctx.leases)!='+str(dhcp),probe('/tmp/bm-rig-transition-1',2,dhcp))
                first=next(iter(proofs));(root/(first+'-dhcp.json')).write_text('{"complete":false}')
                with self.assertRaises(ValueError):topology_inputs(path,root)
            path.write_text(json.dumps(topology('single-50')))
            with self.assertRaises(ValueError):topology_inputs(path,root)

    def test_pairing_and_full_counts_refused_before_vm_creation(self):
        tool=runpy.run_path(str(RIG/'profile-context-vm.py'));main=tool['main'];g=main.__globals__
        profile=dict(role='scale',name='bm-scale-s500')
        with mock.patch.dict(g,load_profile=lambda p:profile,LabSession=mock.Mock(side_effect=AssertionError('VM reached'))):
            for extra in [['--topology','missing'],['--wire-directory','missing']]:
                with self.subTest(extra=extra),contextlib.redirect_stderr(__import__('io').StringIO()),self.assertRaises(SystemExit):
                    main(['--profile','fixture','--out','unused','--wan','500','--lan','1000','--maintenance']+extra)

    def controller(self, variant, fault=None):
        tool=runpy.run_path(str(RIG/'profile-context-vm.py'));main=tool['main'];g=main.__globals__
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);profile_file=root/'profile';profile_file.write_text('{}')
            profile=dict(role='scale',name='bm-scale-s500');reports=[];uploads={};calls=[]
            plan=topology(variant) if variant else None;proof_file=None
            if plan:
                (root/'topology.json').write_text(json.dumps(plan))
                for lan in plan['lans']:
                    if lan['dhcpClients']:
                        proof_file=root/(lan['name']+'-dhcp.json');proof_file.write_text('{"complete":true}')
            state=dict(boot='boot',clients=[dict(ip='retained')],kernel=dict(complete=True),state=dict(rules='retained'))
            snapshot={k:'retained' for k in ['boot','config','packages','firmware','module','native','luci','networkInit','nft','publishers','pids']}
            reference_state=dict(snapshot=snapshot,inventory={})
            class VM:
                remote='/tmp/bm-rig-transition-1'
                def __init__(self,p,out,report):reports.append(report)
                def ownership(self):pass
                def save(self):pass
                def check(self,label,good):
                    calls.append(label)
                    if not good:raise ValueError(label)
                def read(self,label,command):
                    if label=='installed-source':return (RIG.parent/tool['SOURCE']).read_bytes().replace(b'\r\n',b'\n')
                    return b'retained'
                def upload(self,name,body):uploads[name]=body.decode()
                def run(self,label,command,**kw):
                    if label.startswith('profile-'):
                        if fault=='input':proof_file.write_text('{"complete":false}')
                        if fault=='parent':raise RuntimeError('fixture parent failure')
                        return type('Reply',(),dict(stdout=json.dumps(dict(complete=True,samples=[dict(phases=[dict(phase='rules4',ms=1,userTicks=1,systemTicks=0)])]))))()
                    return None
            class Reference:
                def __init__(self,*args):calls.append('ReferenceState')
                def read(self,label):calls.append('reference-'+label);return copy.deepcopy(reference_state)
                def processes(self,label,platform):
                    if not platform:
                        rows=daemons()
                        if fault=='epoch' and label.startswith('after'):rows[0]['stat']=process(10,999)['stat']
                        return rows
                    return [dict(process(40+i*10),name=name,cmdline='/sbin/'+name) for i,name in enumerate(['netifd','ubusd'])]
            class Reader:
                def __init__(self,vm,actual,proofs):
                    self.assert_plan=actual;calls.append(('TopologyState',actual['variant'],set(proofs)))
                def read(self,label):calls.append('topology-'+label);return copy.deepcopy(state)
            patches=dict(load_profile=lambda p:profile,LabSession=VM,ReferenceState=Reference,TopologyState=Reader,
                target_lock=lambda p:contextlib.nullcontext(),kernel_proof=lambda *a,**kw:dict(complete=True))
            argv=['--profile',str(profile_file),'--out',str(root/'out'),'--wan','500','--lan','1000','--samples','1','--runs','1','--maintenance']
            if plan:argv+=['--topology',str(root/'topology.json'),'--wire-directory',str(root)]
            with mock.patch.dict(g,patches),contextlib.redirect_stdout(__import__('io').StringIO()):code=main(argv)
            return code,reports[0],uploads,calls

    def test_controller_routes_explicit_topology_and_preserves_default_reference(self):
        for variant,leases in [(None,1000),('multi',1000),('mixed',800)]:
            with self.subTest(variant=variant):
                code,report,uploads,calls=self.controller(variant)
                self.assertEqual(code,0,report);self.assertFalse(report['acceptance'])
                self.assertIn('length(value.ctx.leases)!='+str(leases),uploads['probe.uc'])
                self.assertTrue(report['inputsUnchanged']);self.assertTrue(report['kernelProof']['complete'])
                if variant:
                    self.assertIn(('TopologyState',variant,{'rig_lan1','rig_lan2'}),calls)
                    self.assertNotIn('reference-before',calls);self.assertEqual(report['managedClients'],1000)
                else:self.assertIn('reference-before',calls);self.assertNotIn('topology',report)

    def test_controller_input_change_daemon_epoch_and_parent_failure_never_complete(self):
        for fault in ['input','epoch','parent']:
            with self.subTest(fault=fault):
                code,report,uploads,calls=self.controller('mixed',fault)
                self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['acceptance'])
                self.assertIn('topology-after',calls)


@unittest.skipUnless(os.environ.get('UCODE_BIN'),'retained actual ucode required')
class SetupNativeTests(unittest.TestCase):
    def test_exact_observer_compiles_with_actual_fs_and_nonexecuting_ubus_fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);(root/'ubus.uc').write_text('export function connect(){return null;};\n')
            cmd=[os.environ['UCODE_BIN'],'-L',str(root/'*.uc')]
            if os.environ.get('UCODE_FS_DIR'):cmd+=['-L',os.environ['UCODE_FS_DIR']+'/*.so']
            cmd+=['-c','-o',str(root/'observer.ucb'),str(RIG/'pass-observer.uc')]
            got=bounded_command(cmd,timeout=10,stdout_cap=4096,stderr_cap=4096)
            self.assertEqual(got['stderr'],b'');self.assertTrue((root/'observer.ucb').is_file())


if __name__=='__main__':unittest.main()
