import copy
import contextlib
import ast
import hashlib
import json
import os
import sys
import subprocess
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import resource_assessment as a
from endurance import Series
import test_endurance as fixtures
window=fixtures.window
budget_window=fixtures.budget_window


def encoded(value):return (json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode()


def qualified_decision_body():
    """A reviewed historical producer, independent of the working-tree body."""
    body=Path(__file__).with_name('fixtures').joinpath('decision_session-qualified-5694.py').read_bytes()
    if a.digest(body)!=a.HOST_DECISION_PRODUCERS[1]:raise ValueError('qualified test producer fixture differs')
    return body


@contextlib.contextmanager
def qualified_host_root():
    """Use current physical producer bytes and the exact compatibility proof."""
    rig=Path(a.__file__).parent
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        for name in a.HOST_PRODUCERS:
            (root/name).write_bytes((rig/name).read_bytes())
        with patch.object(a,'__file__',str(root/'resource_assessment.py')):yield root


def isolated_host_assessment(request,pin,*,smoke=False):
    """Import the actual qualified producer from the synthetic source copy."""
    config=json.loads(request.read_bytes());rig=Path(config['sourceRoot'])/'rig'
    code=('import json,sys;sys.path.insert(0,sys.argv[1]);import resource_assessment as a;'
          'result=a.'+('assess_host_contexts' if smoke else 'assess')+'(sys.argv[2],sys.argv[3]);'
          'print(json.dumps(result,sort_keys=True,allow_nan=False))')
    run=subprocess.run([sys.executable,'-I','-B','-c',code,str(rig),str(request),pin],capture_output=True,timeout=45)
    if run.returncode!=0:raise AssertionError(run.stderr.decode()+run.stdout.decode())
    return json.loads(run.stdout)


class SchedulingControllerTests(unittest.TestCase):
    def controller(self):return Path(a.__file__).with_name('endurance-window.py').read_bytes()

    def test_current_wrapper_projects_entire_module_to_original_scheduler(self):
        body=self.controller()
        self.assertEqual(a.digest(body),a.CURRENT_CONTROLLER_SHA)
        self.assertEqual(a.scheduler_projection(body),a.SCHEDULER_AST_SHA)
        historical=ast.unparse(a.current_controller_projection(body)).encode()
        self.assertEqual(a.digest(a.ast_key(ast.parse(historical)).encode()),a.CONTEXT_CONTROLLER_AST_SHA)
        self.assertEqual(a.scheduler_projection(historical),a.SCHEDULER_AST_SHA)

    def test_changed_schedule_mode_lock_child_or_wrapper_refuses(self):
        body=self.controller()
        changes=[(b'next_renew=now()-clock_start+4*3600',b'next_renew=now()-clock_start+1*3600'),
            (b"default='recovery'",b"default='normal-operation'"),
            (b'with target_lock(profile) as lock_fd:',b'with target_lock(profile) as other_fd:'),
            (b"child('dhcp-renew',label+'-renew',lock_fd)",b"child('forwarding',label+'-renew',lock_fd)"),
            (b'lock_descriptor=lock_fd)',b'lock_descriptor=None)'),
            (b'maxWindowSeconds=2365',b'maxWindowSeconds=2366'),
            (b'context.run(plan,directory,options)',b'context.run(plan,directory,{})')]
        changes += [(b"args.operation_mode=='normal-operation'",b"args.operation_mode=='recovery'"),
            (b'loader,peer_guard_type=load_managed_profile,PeerProfileGuard',b'loader,peer_guard_type=load_ordinary_profile,OrdinaryPeerProfileGuard'),
            (b'peer_guard=peer_guard_type(vm,managed_peer,lock_fd)',b'peer_guard=PeerProfileGuard(vm,managed_peer,lock_fd)'),
            (b'loader(args.peer_profile,args.peer_profile_sha256,profile)',b'loader(args.peer_profile,args.peer_profile_sha256,None)')]
        for before,after in changes:
            self.assertIn(before,body)
            with self.subTest(before=before),self.assertRaises(ValueError):
                a.scheduler_projection(body.replace(before,after))

    def test_only_three_exact_qualified_bodies_and_source_job_pin_binding(self):
        self.assertEqual(a.scheduling_controller({'rig/endurance-window.py':a.CONTROLLER_SHA},'/not-read'),a.CONTROLLER_SHA)
        with self.assertRaisesRegex(ValueError,'body unsupported'):
            a.scheduling_controller({'rig/endurance-window.py':a.digest(self.controller()+b'\n# unknown successor\n')},'/not-read')
        for selected,body in ((a.CONTEXT_CONTROLLER_SHA,ast.unparse(a.current_controller_projection(self.controller())).encode()),
                              (a.CURRENT_CONTROLLER_SHA,self.controller())):
            with patch.object(a,'pinned_read',return_value=body) as reader:
                self.assertEqual(a.scheduling_controller({'rig/endurance-window.py':selected},'/fixed'),selected)
            self.assertEqual(reader.call_args.args[1],selected)

    def test_enabled_context_cannot_be_flattened_into_original_off_capsule(self):
        a.require_context_off({},dict(activities=[]),['--operation-mode','normal-operation'])
        for command,job,report in [
            ([flag],{},dict(activities=[])) for flag in ('--host-forwarding-request','--host-forwarding-request=/proof',
                '--host-forwarding-request-sha256','--host-forwarding-request-s=abc')
        ]+ [([],dict(hostForwarding=None),dict(activities=[])),
             ([],{},dict(hostForwarding=None,activities=[])),
             ([],{},dict(activities=[dict(hostForwarding=dict(complete=True))]))]:
            with self.subTest(command=command,job=job,report=report),self.assertRaisesRegex(ValueError,'host journal'):
                a.require_context_off(job,report,command)


class PolicySchedulerProjectionTests(unittest.TestCase):
    def controller(self):
        return Path(a.__file__).with_name('endurance-window.py').read_bytes()

    def project_scratch(self,body):
        with tempfile.TemporaryDirectory() as directory:
            file=Path(directory)/'policy-controller.py';file.write_bytes(body)
            return a.policy_scheduler_projection(file.read_bytes())

    def test_true_policy_body_projects_to_the_original_scheduler(self):
        body=self.controller()
        self.assertEqual(a.digest(body),a.POLICY_CONTROLLER_SHA)
        self.assertEqual(self.project_scratch(body),a.SCHEDULER_AST_SHA)

    def test_changed_interval_sample_order_lock_child_and_mode_refuse(self):
        body=self.controller()
        changes=[(b'next_renew=now()-clock_start+4*3600',b'next_renew=now()-clock_start+1*3600'),
            (b"default=32,help=",b"default=31,help="),
            (b'with target_lock(profile) as lock_fd:',b'with target_lock(profile) as other_fd:'),
            (b"child('dhcp-renew',label+'-renew',lock_fd)",b"child('forwarding',label+'-renew',lock_fd)"),
            (b"default='recovery'",b"default='normal-operation'")]
        for before,after in changes:
            self.assertIn(before,body)
            with self.subTest(change=before),self.assertRaises(ValueError):
                self.project_scratch(body.replace(before,after,1))
        lines=body.splitlines(keepends=True)
        raw=next(line for line in lines if b"raw=json.loads((directory/'raw.json').read_text())" in line)
        summary=next(line for line in lines if b'summary=series.add(raw,recovery_gap=recovery_gap)' in line)
        lines.remove(raw);lines.insert(lines.index(summary)+1,raw)
        with self.subTest(change='sample order'),self.assertRaises(ValueError):
            self.project_scratch(b''.join(lines))

    def test_duplicate_and_missing_policy_node_refuse(self):
        body=self.controller()
        line=next(line for line in body.splitlines(keepends=True)
            if line.strip()==b"parser.add_argument('--resource-review-policy')")
        for changed in (body.replace(line,line+line,1),body.replace(line,b'',1)):
            with self.subTest(duplicate=len(changed)>len(body)),self.assertRaises(ValueError):
                self.project_scratch(changed)

    def test_scheduling_policy_branch_invokes_each_projection_once(self):
        body=self.controller()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'rig').mkdir();(root/'rig/endurance-window.py').write_bytes(body)
            with patch.object(a,'policy_scheduler_projection',wraps=a.policy_scheduler_projection) as policy,\
                    patch.object(a,'scheduler_projection',wraps=a.scheduler_projection) as original:
                self.assertEqual(a.scheduling_controller({'rig/endurance-window.py':a.POLICY_CONTROLLER_SHA},root),a.POLICY_CONTROLLER_SHA)
            policy.assert_called_once_with(body)
            self.assertEqual(original.call_count,1)


class MemoryCapsule:
    def __init__(self,values):self.values=values
    def name(self,value):
        if not value.startswith('/original/'):raise ValueError('foreign path')
        return 'run/'+value[len('/original/'):]
    def obj(self,name,pin=None):
        data=self.values[name]
        if isinstance(data,bytes):
            if pin is not None and a.digest(data)!=pin:raise ValueError('pin differs')
            return a.decode(data)
        if pin is not None and a.digest(encoded(data))!=pin:raise ValueError('pin differs')
        return copy.deepcopy(data)
    def data(self,name,pin=None):
        data=self.values[name]
        if not isinstance(data,bytes):data=encoded(data)
        if pin is not None and a.digest(data)!=pin:raise ValueError('pin differs')
        return data
    def original(self,name,pin=None):return self.obj(self.name(name),pin)


class HostProducerTests(unittest.TestCase):
    def producer_bodies(self):
        rig=Path(a.__file__).parent
        bodies={name:(rig/name).read_bytes() for name in a.HOST_PRODUCERS}
        bodies['decision_session.py']=qualified_decision_body()
        current=bodies['host-bridge-firewall.py']
        start=current.index(b"    preparation = value.get('task') == 'TCP/UDP fixture preparation'\n")
        end=current.index(b" or value.get('vm') != 'bm-scale-s500'",start)
        historical=current[:start]+b"    if (value.get('task') != 'TCP/UDP functional forwarding'"+current[end:]
        self.assertEqual(a.digest(historical),a.HOST_PRODUCERS['host-bridge-firewall.py'])
        self.assertEqual(a.digest(current),a.HOST_BRIDGE_PRODUCERS[1])
        return bodies,historical

    def test_both_exact_bodies_preserve_journal_schema_and_functional_creation(self):
        bodies,historical=self.producer_bodies();current=bodies['host-bridge-firewall.py']
        def without_validator(body):
            tree=ast.parse(body);tree.body=[n for n in tree.body if not isinstance(n,ast.FunctionDef) or n.name!='validate_forwarding']
            return ast.dump(tree,include_attributes=False)
        self.assertEqual(without_validator(historical),without_validator(current))
        values,_,_,_=controlled_host_fixture();forwarding=a.decode(values['host-context/forwarding.json'])
        profile=dict(rigRoot='/fixture');host=dict(bootId=forwarding['hostNeighbors']['before']['boot'])
        for body in (historical,current):
            with self.subTest(pin=a.digest(body)),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);local=dict(bodies,**{'host-bridge-firewall.py':body})
                source={'rig/'+name:a.digest(data) for name,data in local.items()}
                for name,data in local.items():(root/name).write_bytes(data)
                identities={}
                with patch.object(a,'__file__',str(root/'resource_assessment.py')):
                    core,closed=a.host_helpers(source,identities)
                self.assertTrue(callable(closed));self.assertEqual(set(identities),set(a.HOST_PRODUCERS))
                core['validate_forwarding'](forwarding,profile,host)
                for name in a.HOST_PRODUCERS:a.checked_file(root/name,source['rig/'+name],identities,name)
                preparation=dict(forwarding,task='TCP/UDP fixture preparation',prepared=True,complete=True,
                    trafficAttempted=False,sourceClosingEqual=True,preparedClients=1000,results=[],observed=[],errors=[])
                if body==current:core['validate_forwarding'](preparation,profile,host)
                else:
                    with self.assertRaisesRegex(ValueError,'creation evidence differs'):
                        core['validate_forwarding'](preparation,profile,host)

    def test_unknown_producer_refuses_before_target_helper_read(self):
        bodies,_=self.producer_bodies();source={'rig/'+name:a.digest(data) for name,data in bodies.items()}
        source['rig/host-bridge-firewall.py']=a.digest(bodies['host-bridge-firewall.py']+b'\n# unknown successor\n')
        with patch.object(a,'checked_file') as checker,patch.object(a,'pinned_read',return_value=b'') as reader:
            with self.assertRaisesRegex(ValueError,'qualified host producer differs: host-bridge-firewall.py'):
                a.host_helpers(source,{})
        self.assertEqual(checker.call_count,1);self.assertEqual(reader.call_count,1)

    def test_qualified_terminal_sampler_and_exact_body_admission(self):
        bodies,_=self.producer_bodies();current=bodies['decision_session.py']
        self.assertEqual(a.digest(current),a.HOST_DECISION_PRODUCERS[1])
        self.assertEqual(a.HOST_DECISION_PRODUCERS[0],a.HOST_PRODUCERS['decision_session.py'])
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name,data in bodies.items():(root/name).write_bytes(data)
            source={'rig/'+name:a.digest(data) for name,data in bodies.items()}
            with patch.object(a,'__file__',str(root/'resource_assessment.py')):
                core,closed=a.host_helpers(source,{})
            self.assertTrue(callable(closed));self.assertTrue(callable(core['validate_forwarding']))
            unknown=a.digest(current+b'\n# unqualified sampler\n')
            source['rig/decision_session.py']=unknown
            with patch.object(a,'__file__',str(root/'resource_assessment.py')),\
                    patch.object(a,'checked_file',wraps=a.checked_file) as checker,\
                    patch.object(a,'pinned_read',wraps=a.pinned_read) as reader:
                with self.assertRaisesRegex(ValueError,'qualified host producer differs: decision_session.py'):
                    a.host_helpers(source,{})
            self.assertFalse(any(Path(call.args[0]).name=='decision_session.py' for call in checker.call_args_list))
            self.assertFalse(any(Path(call.args[0]).name=='decision_session.py' for call in reader.call_args_list))
            # The current producer must prove the exact historical defaults.
            successor=Path(__file__).with_name('decision_session.py').read_bytes()
            self.assertEqual(a.digest(successor),a.CURRENT_HOST_PRODUCERS['decision_session.py'])
            source['rig/decision_session.py']=a.digest(successor)
            (root/'decision_session.py').write_bytes(successor)
            with patch.object(a,'__file__',str(root/'resource_assessment.py')):
                a.host_helpers(source,{})
            for selected,loaded in ((a.HOST_DECISION_PRODUCERS[0],current),
                                    (a.HOST_DECISION_PRODUCERS[1],current+b'\n# tampered body\n')):
                with self.subTest(selected=selected):
                    source['rig/decision_session.py']=selected;(root/'decision_session.py').write_bytes(loaded)
                    with patch.object(a,'__file__',str(root/'resource_assessment.py')),self.assertRaises(ValueError):
                        a.host_helpers(source,{})
        self.assertFalse(a.number(None))

    def test_current_producers_project_whole_module_and_refuse_default_or_cleanup_drift(self):
        rig=Path(a.__file__).parent
        changes={
            'lab_session.py':[(b'self.compact_result = False',b'self.compact_result = True'),
                              (b"getattr(self, 'compact_result', False)",b"getattr(self, 'compact_result', True)")],
            'rig_runner.py':[(b'os.fsync(stream.fileno())',b'pass'),
                             (b'allow_nan=False',b'allow_nan=True')],
            'decision_session.py':[(b'max_timeout_ms=120000',b'max_timeout_ms=180000'),
                                   (b'before_spawn=None',b'before_spawn=False'),
                                   (b'before_spawn()',b'pass'),
                                   (b'start_new_session=True',b'start_new_session=False')]}
        for name,mutations in changes.items():
            body=(rig/name).read_bytes()
            self.assertEqual(a.digest(body),a.CURRENT_HOST_PRODUCERS[name])
            projected=a.producer_projection(name,body)
            self.assertEqual(a.digest(a.ast_key(projected).encode()),a.HOST_PRODUCER_PROJECTIONS[name][0])
            for before,after in mutations:
                self.assertIn(before,body)
                with self.subTest(name=name,mutation=before),self.assertRaisesRegex(ValueError,'projection differs'):
                    a.producer_projection(name,body.replace(before,after))

    def test_supported_manifest_pin_cannot_load_other_supported_or_tampered_body(self):
        bodies,historical=self.producer_bodies();current=bodies['host-bridge-firewall.py']
        for selected,loaded in ((historical,current),(current,historical),(current,current+b'\n# tampered\n')):
            with self.subTest(selected=a.digest(selected),loaded=a.digest(loaded)),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                for name,data in bodies.items():(root/name).write_bytes(loaded if name=='host-bridge-firewall.py' else data)
                source={'rig/'+name:a.digest(data) for name,data in bodies.items()}
                source['rig/host-bridge-firewall.py']=a.digest(selected)
                with patch.object(a,'__file__',str(root/'resource_assessment.py')),self.assertRaises(ValueError):
                    a.host_helpers(source,{})


def full_report():
    report=fixtures.EnduranceTests().normal_report()
    report.update(complete=False,enduranceAccepted=False,performanceAccepted=False,calibrated=False,afterFaultAcceptance=False,
        observeBudgetFailures=True,diagnosticOnly=True,observationComplete=True,overBudgetWindowCount=0,
        requestedSeconds=86400,elapsedSeconds=90000,observedSeconds=86400,
        elapsedClock='CLOCK_MONOTONIC_RAW',target='bm-scale-s500',ssh='127.0.0.1:2222',
        finishedAt='2026-10-10T12:00:00+00:00',checks=[dict(name='original gate',passed=True)])
    report['windows']=[dict(path='/original/window-'+format(i,'04d'),complete=True,
        startedElapsedSeconds=0 if i==0 else 100+i*17260,finishedElapsedSeconds=100 if i==0 else 200+i*17260) for i in range(6)]
    report['windows'][-1]['startedElapsedSeconds']=86500
    report['windows'][-1]['finishedElapsedSeconds']=86600
    return report


def child_fixture(raw=None):
    raw=window() if raw is None else raw
    raw['requestedLoad']={'sessions':500,'assignments':1000}
    for sample in raw['samples']:
        sample['sessions']['value'].update(total=500,sessions=[{'status':'up'}]*500)
        sample['assignments']['value'].update(total=1000,assignments=[{}]*500)
        sample['wanInfo']['value']['instances'][0]['bound']=1000
    raw['requestedSamples']=20
    summary=a.summarize(raw)
    result=dict(complete=True,state='passed',exitCode=0,finishedAt='closed',sourceUnchanged=True,
        elapsedClock='CLOCK_MONOTONIC_RAW',elapsedSeconds=10,
        profileUnchanged=True,inputsUnchanged=True,rawComplete=True,summaryPassed=True,
        rawSha256=a.digest(encoded(raw)),summarySha256=a.digest(encoded(summary)))
    values={'run/window-0000/raw.json':raw,'run/window-0000/result.json':result,'run/window-0000/summary.json':summary}
    event=dict(path='/original/window-0000',resultSha256=a.digest(encoded(result)))
    return MemoryCapsule(values),event


class CapsuleTests(unittest.TestCase):
    def setup_capsule(self,directory,data=b'fixed evidence'):
        root=Path(directory)/'capsule';root.mkdir();(root/'one').write_bytes(data)
        manifest=Path(directory)/'manifest.json';body=encoded({'one':dict(bytes=len(data),sha256=a.digest(data))});manifest.write_bytes(body)
        capsule=a.Capsule(root,manifest,a.digest(body),'/original');capsule.verify();return capsule

    def test_streamed_opening_and_closing_and_explicit_original_path(self):
        with tempfile.TemporaryDirectory() as directory:
            cap=self.setup_capsule(directory)
            self.assertEqual(cap.data('one'),b'fixed evidence');cap.verify()
            self.assertEqual(cap.name('/original/window-0000/raw.json'),'run/window-0000/raw.json')
            for name in ('/foreign/raw.json','/original/../foreign','/original//bad'):
                with self.subTest(name=name),self.assertRaises(ValueError):cap.name(name)

    def test_replacement_same_bytes_and_changed_bytes_both_refuse(self):
        for replace in (False,True):
            with self.subTest(replace=replace),tempfile.TemporaryDirectory() as directory:
                cap=self.setup_capsule(directory);path=cap.root/'one'
                if replace:path.unlink();path.write_bytes(b'fixed evidence')
                else:path.write_bytes(b'other evidence')
                with self.assertRaises((ValueError,OSError)):cap.verify()

    def test_hardlink_and_symlink_refuse(self):
        for kind in ('hard','symbolic'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                cap=self.setup_capsule(directory);target=cap.root/'one';outside=Path(directory)/'other';target.rename(outside)
                if kind=='hard':os.link(outside,target)
                else:target.symlink_to(outside)
                with self.assertRaises((ValueError,OSError)):cap.verify()

    def test_manifest_drift_and_missing_undeclared_reference_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            cap=self.setup_capsule(directory)
            with self.assertRaises(ValueError):cap.data('not-declared')
            with self.assertRaises(ValueError):cap.data('one','0'*64)
            cap.manifest_path.write_bytes(b'{}')
            with self.assertRaises(ValueError):cap.verify()

    def test_json_duplicate_nonfinite_and_path_traversal_refuse(self):
        for data in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":Infinity}',b'{"nested":[{"lease":1e999}]}',b'{"nested":-1e999}'):
            with self.subTest(data=data),self.assertRaises(ValueError):a.decode(data)
        for name in ('../outside','/absolute','a/../b','a\\b','a//b','a/./b'):
            with self.subTest(name=name),self.assertRaises(ValueError):a.relative(name)

    def test_declared_byte_bound_before_artifact_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'capsule';root.mkdir();manifest=Path(directory)/'m.json'
            body=encoded({'missing':dict(bytes=a.MAX_TOTAL+1,sha256='0'*64)});manifest.write_bytes(body)
            with self.assertRaisesRegex(ValueError,'aggregate'):a.Capsule(root,manifest,a.digest(body),'/original')

    def test_full_source_hash_refuses_content_drift_and_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'source';root.mkdir();(root/'one').write_bytes(b'source')
            manifest=Path(directory)/'m.json';body=encoded({'one':a.digest(b'source')});manifest.write_bytes(body)
            self.assertEqual(a.source_check(root,manifest,a.digest(body)),{'one':a.digest(b'source')})
            (root/'one').write_bytes(b'changed')
            with self.assertRaises(ValueError):a.source_check(root,manifest,a.digest(body))

    def test_unrelated_parent_changes_are_allowed_but_same_body_source_replacement_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            cap=self.setup_capsule(directory);(Path(directory)/'unrelated').write_bytes(b'other')
            cap.verify()
            root=Path(directory)/'source';root.mkdir();file=root/'one';file.write_bytes(b'fixed')
            manifest=Path(directory)/'source-manifest.json';body=encoded({'one':a.digest(b'fixed')});manifest.write_bytes(body)
            identities={};a.source_check(root,manifest,a.digest(body),identities)
            file.rename(root/'old');file.write_bytes(b'fixed')
            with self.assertRaisesRegex(ValueError,'identity'):a.source_check(root,manifest,a.digest(body),identities)

    def test_parent_replacement_during_fd_read_refuses_and_linked_ancestor_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory)/'parent';parent.mkdir();file=parent/'one';file.write_bytes(b'evidence')
            original=os.read;changed=False
            def replace(fd,count):
                nonlocal changed
                if not changed:
                    changed=True;parent.rename(Path(directory)/'old');parent.mkdir();file.write_bytes(b'evidence')
                return original(fd,count)
            with patch.object(a.os,'read',side_effect=replace),self.assertRaisesRegex(ValueError,'ancestor'):a.physical_read(file,1024)
            link=Path(directory)/'linked';link.symlink_to(parent,target_is_directory=True)
            with self.assertRaises(OSError):a.physical_read(link/'one',1024)

    def test_python_and_loaded_extensions_require_opening_and_closing_runtime_pins(self):
        names={str(Path(sys.executable).resolve())}
        names.update(str(Path(module.__file__).resolve()) for module in tuple(sys.modules.values())
            if (getattr(module,'__file__',None) or '').endswith(('.so','.pyd')))
        pins={name:a.physical_read(Path(name),a.MAX_JSON,retain=False)[2] for name in names}
        identities={};a.runtime_check(pins,identities);a.runtime_check(pins,identities)
        for bad in ({},{**pins,str(Path(sys.executable).resolve()):'0'*64}):
            with self.subTest(bad=bool(bad)),self.assertRaises(ValueError):a.runtime_check(bad,{})


class StrictReportTests(unittest.TestCase):
    def test_original_all_green_diagnostic_can_pass_structure_without_flipping_flags(self):
        report=full_report();before=copy.deepcopy(report)
        self.assertEqual(len(a.strict_report(report)),6);self.assertEqual(report,before)
        self.assertFalse(report['complete']);self.assertFalse(report['enduranceAccepted'])

    def test_short_merged_wall_clock_and_unfinished_refuse(self):
        for change in (dict(requestedSeconds=3600),dict(observedSeconds=86399),dict(elapsedSeconds=86399),
                dict(elapsedClock='wall'),dict(finishedAt=''),dict(observedSeconds=True),dict(elapsedSeconds=float('inf'))):
            with self.subTest(change=change),self.assertRaises(ValueError):a.strict_report({**full_report(),**change})

    def test_diagnostic_original_flags_and_error_are_exact(self):
        for field in ('complete','enduranceAccepted','performanceAccepted','calibrated','afterFaultAcceptance'):
            with self.subTest(field=field),self.assertRaises(ValueError):a.strict_report({**full_report(),field:True})
        for field in ('observeBudgetFailures','diagnosticOnly','observationComplete','inputsUnchanged','stateProved','continuousIdentities'):
            with self.subTest(field=field),self.assertRaises(ValueError):a.strict_report({**full_report(),field:1})
        for field in ('error','recoveryError','provenanceError','peerProfileError','publicationError'):
            with self.subTest(field=field),self.assertRaises(ValueError):a.strict_report({**full_report(),field:'retained failure'})

    def test_window_missing_reordered_overlapping_or_partial_refuses(self):
        for kind in ('missing','reorder','overlap','partial','duration'):
            report=full_report()
            if kind=='missing':report['windows'].pop(1)
            elif kind=='reorder':report['windows'][1]['path']='/original/window-9999'
            elif kind=='overlap':report['windows'][1]['startedElapsedSeconds']=50
            elif kind=='partial':report['windows'][1]['complete']=False
            else:report['windows'][-1]['startedElapsedSeconds']=86499
            with self.subTest(kind=kind),self.assertRaises(ValueError):a.strict_report(report)

    def test_load_target_fault_and_original_check_failures_refuse(self):
        for change in (dict(requestedLoad={'wan':500,'lan':999}),dict(target='bm-upgrade-acceptance'),
                dict(ssh='127.0.0.1:2223'),dict(faultInjected=False),dict(overBudgetWindowCount=True),
                dict(checks=[dict(name='failed',passed=False)]),dict(checks=[])):
            with self.subTest(change=change),self.assertRaises(ValueError):a.strict_report({**full_report(),**change})


class RawReplayTests(unittest.TestCase):
    def test_actual_original_raw_validator_passes_fixed_valid_fixture(self):
        cap,event=child_fixture();before=copy.deepcopy(cap.values)
        raw,result=a.child(cap,event,True)
        self.assertTrue(raw['complete']);self.assertTrue(result['complete']);self.assertEqual(cap.values,before)

    def test_zero_summary_does_not_hide_duration_unread_resource_or_raw_failure(self):
        for kind in ('overrun','raw','read','rss','fd','ram','missing','counter','diagnostic'):
            raw=budget_window() if kind=='overrun' else window()
            if kind=='raw':raw['complete']=False
            elif kind=='read':raw['samples'][4]['sessions']['ok']=False
            elif kind=='rss':raw['samples'][4]['binding']['value']['rssKb']=40001
            elif kind=='fd':raw['samples'][4]['processes'][0]['fdCount']=999999
            elif kind=='ram':raw['samples'][4]['memory']='MemTotal: 2097152 kB\nMemAvailable: 1 kB\n'
            elif kind=='missing':raw['samples'].pop()
            elif kind=='counter':raw['samples'][4]['binding']['value']['passTotals']['attempts']=-1
            elif kind=='diagnostic':raw['diagnosticOnly']=True
            cap,event=child_fixture(raw)
            with self.subTest(kind=kind),self.assertRaises(ValueError):a.child(cap,event,True)

    def test_child_source_exit_state_summary_pin_and_saved_summary_refuse(self):
        for kind in ('source','exit','state','summary','rawpin','summarybody'):
            cap,event=child_fixture();result=cap.values['run/window-0000/result.json']
            if kind=='source':result['sourceUnchanged']=False
            elif kind=='exit':result['exitCode']=False
            elif kind=='state':result['state']='running'
            elif kind=='summary':result['summaryPassed']=False
            elif kind=='rawpin':result['rawSha256']='0'*64
            else:
                cap.values['run/window-0000/summary.json']['pollSamples']=999
                result['summarySha256']=a.digest(encoded(cap.values['run/window-0000/summary.json']))
            event['resultSha256']=a.digest(encoded(result))
            with self.subTest(kind=kind),self.assertRaises(ValueError):a.child(cap,event,True)

    def test_gap_overrun_is_retained_even_when_each_window_passes(self):
        series=Series('normal-operation');series.add(window());series.add(window(21,gap=4000))
        self.assertFalse(series.report()['allWindowsPassed'])
        self.assertTrue(any('between measurement windows' in value for value in series.report()['problems']))

    def test_loaded_module_scope_must_match_full_frozen_installed_module(self):
        name='packages/bm-x/files/usr/share/ucode/bm/x.uc';pin='1'*64
        raw=dict(installedSourceHashes=pin+'  /usr/share/ucode/bm/x.uc\n')
        self.assertEqual(a.installed_sources(raw,{name:pin}),{'/usr/share/ucode/bm/x.uc':pin})
        for value in ('','0'*64+'  /usr/share/ucode/bm/x.uc\n',raw['installedSourceHashes']*2,raw['installedSourceHashes']+'0'*64+'  /usr/share/ucode/bm/extra.uc\n'):
            with self.subTest(value=value),self.assertRaises(ValueError):a.installed_sources(dict(installedSourceHashes=value),{name:pin})

    def test_source_growth_rule_is_unchanged_and_unknown_or_rising_not_green(self):
        for grow in (False,True):
            series=Series('normal-operation')
            for index in range(8):series.add(window(index*21,fd_increase=2 if grow and index>=6 else 0))
            metrics=series.report();self.assertEqual(metrics['resourceGrowthReviewRequired'],grow)
        short=Series('normal-operation');short.add(window())
        self.assertTrue(any(row['reviewRequired'] is None for row in short.report()['trends'].values()))


class CheckpointReplayTests(unittest.TestCase):
    def fixture(self,overrun=False):
        from activity_metrics import PassCheckpoints
        raw=window();later=budget_window(21) if overrun else window(21)
        values=[{name:copy.deepcopy(source['samples'][0][name]['value']) for name in ('pppoe','binding')} for source in (raw,later)]
        checkpoint=PassCheckpoints();outputs={}
        for label,row in zip(('initial-passes','window-0000-state-passes'),values):
            record=checkpoint.add(label,row,recovery=False);record.update(readSeconds=.1,observedAt='fixed')
            for name in ('pppoe','binding'):outputs[label+'-'+name+'-stats']=encoded(row[name])
        return dict(activityMetrics=checkpoint.report()),lambda label:outputs[label]

    def test_checkpoint_intervals_rebuild_from_original_stats_not_summary(self):
        report,output=self.fixture();self.assertEqual(a.checkpoints(report,output),['initial-passes','window-0000-state-passes'])

    def test_checkpoint_counter_drift_recovery_missing_and_typed_duration_refuse(self):
        for kind in ('drift','recovery','missing','typed'):
            report,output=self.fixture();row=report['activityMetrics']['checkpoints'][-1]
            if kind=='drift':row['passes']['binding']['outcomes']['attempts']+=1
            elif kind=='recovery':row['recovery']=True
            elif kind=='missing':output=lambda label:b'{}'
            else:row['readSeconds']=True
            with self.subTest(kind=kind),self.assertRaises((ValueError,KeyError)):a.checkpoints(report,output)

    def test_original_command_receipt_hashes_and_required_exit_are_checked(self):
        out=b'{"passTotals":{}}';err=b''
        row=dict(label='one',file='0000-one',exit=0,stdoutSha256=a.digest(out),stderrSha256=a.digest(err))
        cap=MemoryCapsule({'run/0000-one.stdout':out,'run/0000-one.stderr':err})
        output=a.run_evidence(cap,dict(runs=[row]));self.assertEqual(output('one'),out)
        for change in (dict(exit=None),dict(stdoutSha256='0'*64),dict(timedOut=True),dict(file='../outside')):
            with self.subTest(change=change),self.assertRaises(ValueError):a.run_evidence(cap,dict(runs=[{**row,**change}]))

    def test_unknown_failed_receipts_and_reordered_command_receipts_refuse(self):
        cap=MemoryCapsule({'run/0001-one.stdout':b'','run/0001-one.stderr':b'',
            'run/0000-two.stdout':b'','run/0000-two.stderr':b''})
        row=dict(label='one',file='0001-one',exit=0,stdoutSha256=a.digest(b''),stderrSha256=a.digest(b''))
        for rows in ([dict(row,exit=1)],[row,dict(row,label='two',file='0000-two')]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):a.run_evidence(cap,dict(runs=rows))

    def test_signed_artifact_nonzero_policy_is_exact_not_any_failure(self):
        names=['missing-signature','untrusted-signer','changed-manifest']+['signed-wrong-'+name for name in ('schema','identity','portable','owner','path','hash','firmware')]+['changed-'+name for name in ('luci-original.uc','luci-patched.uc','apply-luci-backport.sh')]+['linked-payload']
        artifact=dict(signatureChecksPassed=True,temporarySigningKeysRemoved=True,
            negativeCases=[dict(name=name,exit=1,passed=True,liveFileUnchanged=True) for name in names])
        self.assertEqual(len(a.artifact_negative_policy(dict(artifact=artifact),True)),14)
        for change in ('missing','extra','exit','unchanged','cleanup'):
            value=copy.deepcopy(artifact)
            if change=='missing':value['negativeCases'].pop()
            elif change=='extra':value['negativeCases'].append(dict(name='other',exit=1,passed=True,liveFileUnchanged=True))
            elif change=='exit':value['negativeCases'][0]['exit']=0
            elif change=='unchanged':value['negativeCases'][0]['liveFileUnchanged']=False
            else:value['temporarySigningKeysRemoved']=False
            with self.subTest(change=change),self.assertRaises(ValueError):a.artifact_negative_policy(dict(artifact=value),True)

    def test_child_raw_and_parent_activity_counters_form_one_ordered_chain(self):
        from test_pass_totals import totals
        def value(count):return {name:dict(value=dict(passTotals=totals([2]*count))) for name in ('pppoe','binding')}
        outputs={}
        for label,count in (('initial-passes',1),('window-0000-state-passes',21)):
            for name in ('pppoe','binding'):outputs[label+'-'+name+'-stats']=encoded(value(count)[name]['value'])
        report=dict(activities=[])
        proof=a.counter_join(report,lambda label:outputs[label],[(value(2),value(20))]);self.assertTrue(proof['allJoinedIntervalsPassed'])
        for first,last in ((value(0),value(20)),(value(2),value(22))):
            with self.subTest(first=first['binding']['value']['passTotals']['attempts']),self.assertRaises(ValueError):a.counter_join(report,lambda label:outputs[label],[(first,last)])


class ActivityScheduleTests(unittest.TestCase):
    def fixture(self):
        report=dict(windows=[dict(startedElapsedSeconds=i*1000,finishedElapsedSeconds=i*1000+20) for i in range(88)])
        rows={i:[('forwarding',{})] for i in range(87)}
        for kind,indices in (('dhcp-renew',(0,15,30,45,60,75)),('browser',(0,22,44,66))):
            for index in indices:rows[index].insert(0,(kind,{}))
        return report,rows

    def test_due_at_next_window_is_interval_censored_without_wall_conversion(self):
        report,rows=self.fixture();proof=a.activity_schedule(report,rows)
        for kind in ('dhcp-renew','browser'):
            self.assertFalse(proof[kind]['exactActivityTimesKnown'])
            for event in proof[kind]['events']:
                self.assertGreaterEqual(event['latenessUpperSeconds'],0)
                self.assertLessEqual(event['latenessUpperSeconds'],event['schedulingSpanSeconds'])
        self.assertEqual(proof['dhcp-renew']['periodSeconds'],14400)
        self.assertEqual(proof['browser']['periodSeconds'],21600)

    def test_missing_initial_definitely_early_late_and_empty_bracket_refuse(self):
        for change in ('initial','early','late','empty'):
            report,rows=self.fixture()
            if change=='initial':rows[0]=[('forwarding',{})]
            elif change=='early':rows[1].append(('dhcp-renew',{}))
            elif change=='late':rows[15]=[('forwarding',{})]
            else:report['windows'][1]['startedElapsedSeconds']=20
            with self.subTest(change=change),self.assertRaises(ValueError):a.activity_schedule(report,rows)

    def test_boundary_ambiguity_stays_bounded_and_exact_time_unknown(self):
        report,rows=self.fixture();rows[15]=[('forwarding',{})];rows[14].append(('dhcp-renew',{}))
        proof=a.activity_schedule(report,rows)
        self.assertEqual(proof['dhcp-renew']['events'][1]['window'],14)
        self.assertFalse(proof['dhcp-renew']['exactActivityTimesKnown'])

    def test_sticky_absolute_clock_and_parent_relative_windows_only_bound_origin(self):
        report=dict(windows=[dict(startedElapsedSeconds=i*1000+100,finishedElapsedSeconds=i*1000+120) for i in range(3)],
            elapsedSeconds=2500,activityMetrics=dict(checkpoints=[dict(label='initial-passes',readSeconds=.1)]))
        origin=100000;rows=[dict(label='before',complete=True,beganElapsed=origin+10,finishedElapsed=origin+20)]
        for i,window in enumerate(report['windows']):
            end=origin+window['finishedElapsedSeconds']
            rows.append(dict(label='window-'+format(i,'04d')+'-state',complete=True,beganElapsed=end+1,finishedElapsed=end+2))
            if i<2:rows.append(dict(label='window-'+format(i,'04d')+'-after-activities',complete=True,beganElapsed=end+10,finishedElapsed=end+20))
        report['stickyWitnesses']=rows;proof=a.state_clock(report)
        self.assertLessEqual(proof['feasibleOriginInterval'][0],origin);self.assertGreaterEqual(proof['feasibleOriginInterval'][1],origin)
        self.assertFalse(proof['exactOriginKnown']);self.assertFalse(proof['exactCheckpointTimesKnown'])
        for change in ('order','clock','read'):
            value=copy.deepcopy(report)
            if change=='order':value['stickyWitnesses'][1]['beganElapsed']=1
            elif change=='clock':value['stickyWitnesses'][-1]['finishedElapsed']=origin+999999
            else:value['activityMetrics']['checkpoints'][0]['readSeconds']=101
            with self.subTest(change=change),self.assertRaises(ValueError):a.state_clock(value)


class ProvenanceJoinTests(unittest.TestCase):
    def test_raw_source_and_five_epochs_join_recorded_state(self):
        import test_daemon_window as daemon_fixtures
        import test_network_window as platform_fixtures
        daemons=daemon_fixtures.processes(10);platform=platform_fixtures.processes()
        pin='1'*64;hashes=pin+'  /usr/share/ucode/bm/x.uc\n';configuration=pin+'  /etc/config/bm_agent\n'
        system=pin+'  /sbin/netifd\n';network=pin+'  /etc/init.d/network\n'
        state=dict(snapshot=dict(boot='boot\n',module=hashes,config=configuration,packages='packages',native='native\n',firmware=system,networkInit=network),daemons=daemons,platform=platform)
        raw=dict(guestBootId='boot',installedSourceHashes=hashes,configurationHashes=configuration,installedPackages='packages',nativeModuleHash='native',
            platformSourceHashes=system+network,cpuBefore=copy.deepcopy(daemons),platformLimitsBefore={row['name']:dict(processes=[copy.deepcopy(row)]) for row in platform})
        a.raw_state_join(raw,state)
        for kind in ('source','config','daemon','platform','boot','native'):
            value=copy.deepcopy(raw)
            if kind=='source':value['installedSourceHashes']='0'*64+'  /usr/share/ucode/bm/x.uc\n'
            elif kind=='config':value['configurationHashes']='0'*64+'  /etc/config/bm_agent\n'
            elif kind=='daemon':value['cpuBefore'][0]['path']='/proc/999'
            elif kind=='platform':value['platformLimitsBefore']['ubusd']['processes'][0]['path']='/proc/999'
            elif kind=='boot':value['guestBootId']='other'
            else:value['nativeModuleHash']='other'
            with self.subTest(kind=kind),self.assertRaises(ValueError):a.raw_state_join(value,state)

    def test_prior_ack_wire_is_full_unique_and_typed(self):
        raw=dict(complete=True,requested=1000,acknowledged=1000,
            clients=[dict(mac='mac'+str(i),ip='ip'+str(i),xid=i,state='bound') for i in range(1000)])
        self.assertEqual(len(a.wire_clients(raw)),1000)
        for change in ('partial','count','duplicate','xid','state'):
            value=copy.deepcopy(raw)
            if change=='partial':value['complete']=False
            elif change=='count':value['clients'].pop()
            elif change=='duplicate':value['clients'][-1]=value['clients'][0]
            elif change=='xid':value['clients'][0]['xid']=True
            else:value['clients'][0]['state']='pending'
            with self.subTest(change=change),self.assertRaises(ValueError):a.wire_clients(value)

    def test_active_partial_and_short_capsules_refuse_before_full_artifact_walk(self):
        with tempfile.TemporaryDirectory() as directory:
            request=Path(directory)/'request.json'
            config=dict(schema=1,capsuleRoot='/unit/capsule',manifest='/unit/manifest',manifestSha256='1'*64,
                originalRunRoot='/original',sourceRoot='/unit/source',sourceManifest='/unit/source-manifest',
                sourceManifestSha256='2'*64,runtimePins={},assessorSourcePins={})
            body=encoded(config);request.write_bytes(body)
            command=['/usr/bin/python3','/unit/rig/endurance-window.py','--observe-budget-failures','--operation-mode','normal-operation','--wire-clients','/unit/wire.json','--profile','/unit/profile.json']
            controller=dict(pid=123,startTime=77,uid=0,executable=command[0],argv=command,bootId='11111111-2222-3333-4444-555555555555')
            job=dict(source=dict(sha256='2'*64,scriptSha256=a.CONTROLLER_SHA),observeBudgetFailures=True,diagnosticOnly=True,
                operationMode='normal-operation',command=command,controller=controller,profileSha256='3'*64,wireSha256='4'*64)
            report={**full_report(), 'profileSha256':'3'*64,'wireSha256':'4'*64,'requestedSeconds':3600}
            closure=dict(complete=True,running=False,ownedChildrenClosed=True,unread=[],matches=[],controller=controller,
                jobSha256='5'*64,resultSha256='6'*64,exitCode=1)
            for change in ('active','partial','short'):
                closed=copy.deepcopy(closure)
                if change=='active':closed['running']=True
                elif change=='partial':closed['ownedChildrenClosed']=False
                cap=MemoryCapsule({'job.json':job,'run/result.json':report,'closure.json':closed})
                cap.manifest={name:dict(sha256=pin) for name,pin in (('job.json','5'*64),('run/result.json','6'*64),('profile.json','3'*64),('wire.json','4'*64))}
                cap.verify=lambda:(_ for _ in ()).throw(AssertionError('full artifact traversal must not occur'))
                with self.subTest(change=change),patch.object(a,'source_check',return_value={'rig/endurance-window.py':a.CONTROLLER_SHA}),patch.object(a,'runtime_check'),patch.object(a,'assessor_check'),patch.object(a,'Capsule',return_value=cap),self.assertRaises(ValueError):
                    a.assess(request,a.digest(body))


class CliIsolationTests(unittest.TestCase):
    def test_invalid_capsule_writes_separate_failed_result_and_preserves_request(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);request=root/'request.json';body=encoded({});request.write_bytes(body)
            out=root/'result';run=subprocess.run([sys.executable,str(Path(a.__file__).with_name('assess-resource-observation.py')),
                '--request',str(request),'--request-sha256',a.digest(body),'--out',str(out)],capture_output=True,timeout=5)
            self.assertEqual(run.returncode,1,run.stderr);result=json.loads((out/'result.json').read_bytes())
            self.assertFalse(result['resourceStabilityQualified']);self.assertFalse(result['enduranceAccepted'])
            self.assertEqual(request.read_bytes(),body)

    def test_linked_parent_and_existing_output_refuse_before_output_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);request=root/'request.json';body=encoded({});request.write_bytes(body)
            physical=root/'physical';physical.mkdir();linked=root/'linked';linked.symlink_to(physical,target_is_directory=True)
            existing=root/'existing';existing.mkdir()
            for out in (linked/'result',existing):
                run=subprocess.run([sys.executable,str(Path(a.__file__).with_name('assess-resource-observation.py')),
                    '--request',str(request),'--request-sha256',a.digest(body),'--out',str(out)],capture_output=True,timeout=5)
                with self.subTest(out=str(out)):self.assertEqual(run.returncode,2,run.stderr)
            self.assertEqual(list(physical.iterdir()),[]);self.assertEqual(list(existing.iterdir()),[])


def host_cohort_state(state):
    """Use the genuine creator's MAC/IP cohort in the controlled kernel map."""
    import test_host_bridge_firewall as f
    for row,identity in zip(state['inventory']['assignments'],f.fixture()[4]):
        old=f"{row['pref']}: from {row['ip']} lookup {row['table']}"
        row.update(mac=identity['mac'],ip=identity['ip'],assignedAt=123)
        new=f"{row['pref']}: from {row['ip']} lookup {row['table']}"
        lines=state['snapshot']['rules'].splitlines();assert lines.count(old)==1
        state['snapshot']['rules']='\n'.join(new if line==old else line for line in lines)
    return state


def integration_capsule(directory,*,controller_sha=None,host_context=False):
    """Entirely synthetic fixed evidence; no historical hours or VM execution."""
    import test_cold_boot as cold_fixtures
    import test_daemon_window as daemon_fixtures
    import test_network_window as platform_fixtures
    import test_topology_owned_boot as flow_fixtures
    root=Path(directory);capsule=root/'capsule';capsule.mkdir();source_root=root/'original-source';source_root.mkdir()
    source={};rig=Path(a.__file__).parent
    for file in rig.iterdir():
        if file.is_file() and file.suffix in ('.py','.uc','.sh','.mjs','.json','.template'):
            name='rig/'+file.name;target=source_root/name;target.parent.mkdir(exist_ok=True)
            body=file.read_bytes()
            target.write_bytes(body);source[name]=a.digest(body)
    for name,body in (('package-lock.json',(rig.parent/'package-lock.json').read_bytes()),
                      ('packages/bm-fixture/files/usr/share/ucode/bm/fixture.uc',b'// fixed unit module\n')):
        target=source_root/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(body);source[name]=a.digest(body)
    source_manifest=root/'source-manifest.json';source_body=encoded(source);source_manifest.write_bytes(source_body)
    values={};manifest={}
    def put(name,value):
        body=value if isinstance(value,bytes) else encoded(value);values[name]=body
        manifest[name]=dict(bytes=len(body),sha256=a.digest(body));return dict(path='/original/'+name.removeprefix('run/'),bytes=len(body),sha256=a.digest(body))
    def receipt(label,body=b'',exit=0):
        index=len(report['runs']);file=format(index,'04d')+'-'+label
        out=put('run/'+file+'.stdout',body);err=put('run/'+file+'.stderr',b'')
        report['runs'].append(dict(label=label,file=file,exit=exit,stdoutSha256=out['sha256'],stderrSha256=err['sha256']))
    state=cold_fixtures.full_state(0);state['daemons']=daemon_fixtures.processes(10);state['platform']=platform_fixtures.processes()
    if host_context:host_cohort_state(state)
    for row in state['inventory']['assignments']:row['assignedAt']=123
    module_pin=source['packages/bm-fixture/files/usr/share/ucode/bm/fixture.uc']
    state['snapshot'].update(module=module_pin+'  /usr/share/ucode/bm/fixture.uc\n',
        config='1'*64+'  /etc/config/bm_agent\n',packages='packages',native='native\n',
        firmware='1'*64+'  /sbin/netifd\n',networkInit='1'*64+'  /etc/init.d/network\n')
    report=full_report();report.update(runs=[],activities=[],stickyWitnesses=[],budgetObservations=[],toolHashes={name[4:]:pin for name,pin in source.items() if name.startswith('rig/')})
    original=b'original LuCI unit bytes';report['luciWindow']=dict(applied=True,rollbackProved=True,watchdogExited=True,watchdogFired=False,originalSha256=a.digest(original))
    names=['missing-signature','untrusted-signer','changed-manifest']+['signed-wrong-'+name for name in ('schema','identity','portable','owner','path','hash','firmware')]+['changed-'+name for name in ('luci-original.uc','luci-patched.uc','apply-luci-backport.sh')]+['linked-payload']
    report['artifact']=dict(signatureChecksPassed=True,temporarySigningKeysRemoved=True,negativeCases=[])
    for name in names:
        receipt('artifact-reject-'+name,exit=1);receipt('artifact-live-'+name,(a.digest(original)+'  /usr/share/rpcd/ucode/luci\n').encode())
        report['artifact']['negativeCases'].append(dict(name=name,exit=1,passed=True,liveFileUnchanged=True))
    profile=put('profile.json',dict(name='bm-scale-s500'));report['profileSha256']=profile['sha256']
    clients=[dict(mac=row['mac'],ip=row['ip'],xid=i,state='bound') for i,row in enumerate(state['inventory']['assignments'])]
    initial=dict(complete=True,requested=1000,acknowledged=1000,clients=clients)
    wire_row=put('wire.json',initial);report['wireSha256']=wire_row['sha256'];wire=dict(path='/fixture/initial-wire.json',sha256=wire_row['sha256'])
    checkpoint=a.PassCheckpoints();counter=0
    def capture(label):
        nonlocal counter
        from test_pass_totals import totals
        counter+=1;stats={name:dict(passTotals=totals([2]*counter),**({'pass':dict(totalMs=2)} if name=='pppoe' else {'timings':dict(totalMs=2)})) for name in ('pppoe','binding')}
        row=checkpoint.add(label,stats);row.update(observedAt='unit wall, never converted',readSeconds=.1)
        for name in ('pppoe','binding'):receipt(label+'-'+name+'-stats',encoded(stats[name]))
    def sticky(label,begin):
        opening=put('run/'+label+'-state.json',state);closing=put('run/'+label+'-sticky-closing-state.json',state)
        cache=put('run/'+label+'-sticky.stdout',cold_fixtures.persisted(state));stderr=put('run/'+label+'-sticky.stderr',b'')
        check=put('run/'+label+'-hash.stdout',(cache['sha256']+'  /etc/bm/state/wanbind-rig_clients.json\n').encode())
        command=lambda stdout:dict(state='finished',exit=0,cleanup=dict(stopped=True,errors=[],pendingPid=None),stdout=dict(stdout,truncated=False),stderr=dict(stderr,truncated=False))
        report['stickyWitnesses'].append(dict(label=label,complete=True,comparison='same-phase',beganElapsed=begin,finishedElapsed=begin+1,
            openingState=opening,closingState=closing,cacheState=cache,cacheRead=command(cache),closingHashRead=command(check),
            stickyProof=a.sticky_choices(values['run/'+label+'-sticky.stdout'],state['inventory']),kernelProof=a.traffic_proof(state,state)))
    def child_case(path,raw,latency=False):
        raw_pin=put('run/'+path+'/raw.json',raw)
        result=dict(complete=True,state='passed',exitCode=0,finishedAt='closed fixture',sourceUnchanged=True,profileUnchanged=True,
            inputsUnchanged=True,rawComplete=True,elapsedClock='CLOCK_MONOTONIC_RAW',elapsedSeconds=1,
            toolHashes=report['toolHashes'],profileSha256=report['profileSha256'],inputs=dict(wireClients=wire),rawSha256=raw_pin['sha256'])
        if latency:
            summary=put('run/'+path+'/summary.json',a.summarize(raw));result.update(summaryPassed=True,summarySha256=summary['sha256'])
        result_pin=put('run/'+path+'/result.json',result)
        return dict(path='/original/'+path,complete=True,sha256=result_pin['sha256']),raw_pin,result_pin
    origin=100000;sticky('before',origin+1);capture('initial-passes');series=a.Series('normal-operation')
    # Give the synthetic startup a positive interval for initial stats reads.
    report['windows'][0].update(startedElapsedSeconds=10)
    for index,window_row in enumerate(report['windows']):
        label='window-'+format(index,'04d');raw=fixtures.window(counter)
        counter+=20
        raw.update(guestBootId=state['snapshot']['boot'].strip(),hostContext=dict(bootId='11111111-2222-3333-4444-555555555555'),
            installedSourceHashes=state['snapshot']['module'],configurationHashes=state['snapshot']['config'],installedPackages='packages',nativeModuleHash='native',
            platformSourceHashes=state['snapshot']['firmware']+state['snapshot']['networkInit'],
            cpuBefore=state['daemons'],cpuAfter=state['daemons'])
        for row in state['platform']:
            raw['platformLimitsBefore'][row['name']]['processes']=[row];raw['platformLimitsAfter'][row['name']]['processes']=[row]
        for sample in raw['samples']:
            sample['processes']=state['daemons']
            for row in state['platform']:sample['platformProcesses'][row['name']]=[row]
        cap,_=child_fixture(raw);raw=cap.values['run/window-0000/raw.json']
        event,raw_pin,result_pin=child_case(label,raw,True);window_row['resultSha256']=result_pin['sha256']
        summary=series.add(raw);summary_pin=put('run/'+label+'/endurance-summary.json',summary)
        observation=a.duration_observation(raw);observation.update(path=event['path'],startedElapsedSeconds=window_row['startedElapsedSeconds'],
            finishedElapsedSeconds=window_row['finishedElapsedSeconds'],rawSha256=raw_pin['sha256'],resultSha256=result_pin['sha256'],summarySha256=summary_pin['sha256'])
        report['budgetObservations'].append(observation)
        sticky(label+'-state',origin+window_row['finishedElapsedSeconds']+1);capture(label+'-state-passes')
        if index==len(report['windows'])-1:break
        for kind in (['dhcp-renew']+(['browser'] if index in (0,2,4) else [])+['forwarding']):
            suffix={'dhcp-renew':'renew','browser':'browser','forwarding':'forwarding'}[kind];path=label+'-'+suffix
            capture(path+'-before')
            if kind=='dhcp-renew':
                renewed=[dict(row,previousXid=row['xid'],xid=row['xid']+10000,sentAtSeconds=1,acknowledgedAtSeconds=2) for row in clients]
                raw=dict(complete=True,input=wire,kind='DHCP unicast RENEWING through existing client namespaces',requested=1000,acknowledged=1000,renewed=1000,reusedAcknowledged=0,
                    clients=renewed,leaseBefore={row['mac']:100 for row in clients},leaseAfter={row['mac']:200 for row in clients},
                    configUnchanged=True,bootUnchanged=True,inputUnchanged=True,sourceUnchanged=True,namespaceRestored=True)
                event,raw_pin,_=child_case(path,raw);clients=renewed;wire=dict(path='/original/'+path+'/raw.json',sha256=raw_pin['sha256'])
            elif kind=='forwarding':event,_,_=child_case(path,flow_fixtures.full_forwarding(state,wire))
            else:
                result=dict(complete=True,target='bm-scale-s500',expectedClients=1000,sessionDestroyed=True,checks=[{'name':'fixed unit browser','pass':True}],profileSha256=profile['sha256'],sourceHashes={name:source[name] for name in ('rig/luci-browser.mjs','rig/luci_case.mjs','rig/http_rpc.mjs','package-lock.json')})
                pin=put('run/'+path+'/result.json',result)
                event=dict(path='/original/'+path,complete=True,sha256=pin['sha256'],childComplete=True,exitCode=0,diagnosticSeconds=1)
                for key,body in (('stdout',b''),('stderr',b''),('resultEvidence',encoded(result))):event[key]=dict(put('run/'+path+'/'+key,body),available=True,complete=True,capped=False,truncated=False)
            event['kind']=kind;report['activities'].append(event);capture(path+'-after')
        sticky(label+'-after-activities',origin+window_row['finishedElapsedSeconds']+10);capture(label+'-all-activities-after')
    report['metrics']=series.report();report['activityMetrics']=checkpoint.report();report['activityCounts']={kind:sum(e['kind']==kind for e in report['activities']) for kind in ('forwarding','dhcp-renew','browser','reconnect')}
    receipt('luci-window-watchdog-status',b'untouched\n');receipt('luci-window-watchdog-exited');receipt('luci-window-remove-lab-trust');receipt('luci-window-restored-file',original)
    put('run/luci-window-before-state.json',state);put('run/luci-window-restored-state.json',state)
    preflight=dict(complete=True,contactedRouter=False,privateFileReadable=True,profileSha256=profile['sha256'],finishedAt='closed',
        sourceSha256=source['rig/browser-preflight.mjs'],caseSha256=source['rig/luci_case.mjs'],lockSha256=source['package-lock.json'])
    pin=put('run/browser-preflight/result.json',preflight);event=dict(path='/original/browser-preflight',complete=True,childComplete=True,exitCode=0,sha256=pin['sha256'])
    for key,body in (('stdout',b''),('stderr',b''),('resultEvidence',encoded(preflight))):event[key]=dict(put('run/browser-preflight/'+key,body),available=True,complete=True,capped=False,truncated=False)
    report['browserPreflight']=event
    command=['/usr/bin/python3','/fixture/rig/endurance-window.py','--observe-budget-failures','--operation-mode','normal-operation','--wire-clients','/fixture/initial-wire.json','--profile','/fixture/profile.json']
    controller=dict(pid=123,startTime=77,uid=0,executable=command[0],argv=command,bootId='11111111-2222-3333-4444-555555555555')
    job=dict(source=dict(sha256=a.digest(source_body),scriptSha256=source['rig/endurance-window.py'] if controller_sha is None else controller_sha),observeBudgetFailures=True,diagnosticOnly=True,operationMode='normal-operation',
        command=command,controller=controller,profileSha256=profile['sha256'],wireSha256=wire_row['sha256'])
    if host_context:add_host_context_fixture(values,source,job,report,put)
    job_pin=put('job.json',job);result_pin=put('run/result.json',report)
    put('closure.json',dict(complete=True,running=False,ownedChildrenClosed=True,unread=[],matches=[],controller=controller,jobSha256=job_pin['sha256'],resultSha256=result_pin['sha256'],exitCode=1))
    for name,body in values.items():file=capsule/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(body)
    manifest_path=root/'evidence-manifest.json';manifest_body=encoded(manifest);manifest_path.write_bytes(manifest_body)
    runtime_names={str(Path(sys.executable).resolve())}|{str(Path(module.__file__).resolve()) for module in tuple(sys.modules.values()) if (getattr(module,'__file__',None) or '').endswith('.so')}
    config=dict(schema=1,capsuleRoot=str(capsule),manifest=str(manifest_path),manifestSha256=a.digest(manifest_body),originalRunRoot='/original',
        sourceRoot=str(source_root),sourceManifest=str(source_manifest),sourceManifestSha256=a.digest(source_body),
        runtimePins={name:a.physical_read(Path(name),a.MAX_JSON,retain=False)[2] for name in runtime_names},
        assessorSourcePins={name:a.digest((rig/name).read_bytes()) for name in ('resource_assessment.py','assess-resource-observation.py')})
    request=root/'request.json';body=encoded(config);request.write_bytes(body)
    return request,a.digest(body),report


def add_host_context_fixture(values,source,job,report,put,*,preparation=False):
    """Controlled emitted-schema fixture, never host/VM execution evidence."""
    import test_host_bridge_firewall as f
    h=f.h;boot='11111111-2222-3333-4444-555555555555'
    guest_boot=json.loads(values['run/before-state.json'])['snapshot']['boot'].strip()
    def native(pin):return dict(pin,identity=dict(device=1,inode=1,size=pin['bytes'],uid=0))
    def provider(path):return native(dict(path=path,bytes=1,sha256=a.digest(b'fixture executable')))
    providers={name:dict(path='/usr/sbin/'+name,resolved='/usr/sbin/'+name,pin=provider('/usr/sbin/'+name))
        for name in ('ip','iptables','iptables-save','nft')}
    profile=dict(name='bm-scale-s500',role='scale',host='127.0.0.1',port=2222,rigRoot='/fixture')
    profile_pin=put('profile.json',profile);job['profileSha256']=report['profileSha256']=profile_pin['sha256']
    # Re-pin every original child and browser receipt after this profile change.
    for event in [*report['windows'],*report['activities'],report['browserPreflight']]:
        name='run/'+event['path'].removeprefix('/original/')+'/result.json'
        result=json.loads(values[name]);result['profileSha256']=profile_pin['sha256']
        if event.get('kind') in ('forwarding','dhcp-renew'):
            wire=result['inputs']['wireClients']['path'];script='transport-vm.py' if event['kind']=='forwarding' else 'dhcp-renew-vm.py'
            result['plan']=dict(case=event['kind'],mode='maintenance',timeoutSeconds=1800,
                argv=[job['command'][0],'/fixture/rig/'+script,'--clients','1000','--wire-clients',wire,'--output',event['path']+'/raw.json'])
        pin=put(name,result)
        if 'resultSha256' in event:event['resultSha256']=pin['sha256']
        else:event['sha256']=pin['sha256']
        if event.get('kind')=='browser' or event is report['browserPreflight']:
            evidence=put('run/'+event['path'].removeprefix('/original/')+'/resultEvidence',encoded(result))
            event['resultEvidence']=dict(evidence,available=True,complete=True,capped=False,truncated=False)
    for observation,window_row in zip(report['budgetObservations'],report['windows']):
        observation['resultSha256']=window_row['resultSha256']
    links,addresses,ports,markers,selected=f.fixture()
    table=h.filter_state(f.FILTER_NATIVE_FIXTURE.encode(),h.nft_state(f.NATIVE_FIXTURE.encode()))
    baseline=dict(host=dict(bootId=boot),qemu=dict(pid=10,startTicks=20),
        topology=h.owned_topology(links,addresses,ports,markers,selected),markerPins={name:provider('/fixture/'+name) for name in markers},
        bridgeNetfilter={name:'1' for name in ('bridgeNF',*h.BRIDGES)},filter=table,nft=h.nft_state(f.NATIVE_FIXTURE.encode()))
    names=('transport-vm.py','transport_clients.py','transport_client.py','dhcp_wire.py','peer_state.py','resource_limits.py','observe.py','elapsed_clock.py','host_neighbors.py')
    forwarding=dict(task='TCP/UDP functional forwarding',vm='bm-scale-s500',ssh='127.0.0.1:2222',clients=1000,
        namespaceInventory='/fixture/work/transport-clients',hostNeighbors=dict(complete=True,before=dict(boot=boot),after=dict(boot=boot)),
        guestBootId=guest_boot,sourceSha256={name:source['rig/'+name] for name in names},selected=selected)
    if preparation:
        forwarding.update(task='TCP/UDP fixture preparation',prepared=True,complete=True,trafficAttempted=False,
            sourceClosingEqual=True,preparedClients=1000,results=[],observed=[],errors=[])
    fpin=put('host-context/forwarding.json',forwarding)
    observation=dict(phase='observe',complete=True,applied=False,active=False,needsTemporaryRules=True,toolHashes=report['toolHashes'],
        executables=providers,protectedFirewallUnchanged=True,protectedNativeFirewallUnchanged=True,before=baseline,after=baseline,
        sourceUnchanged=True,executableProvidersUnchanged=True,ownedChildClosure=dict(stopped=True,pendingChildPid=None),finishedAt='closed',
        commands=[dict(finishedAtNs=2,exit=0,timedOut=False,outputLimit=False)])
    opin=put('host-context/observation.json',observation)
    authority=dict(schema=1,sharedHostApproved=True,operationMode='normal-operation',bridges=list(h.BRIDGES),maxWindowSeconds=2365,
        profileSha256=profile_pin['sha256'],protectedObservationSha256=opin['sha256'],forwardingProofSha256=fpin['sha256'])
    apin=put('host-context/authority.json',authority)
    request=dict(schema=1,executionHold=False,operationMode='normal-operation',target=dict(name='bm-scale-s500',host='127.0.0.1',port=2222),
        profileSha256=profile_pin['sha256'],bridges=list(h.BRIDGES),maxWindowSeconds=2365,forwardingProof=fpin,protectedObservation=opin,
        authority=apin,sourceHashes=report['toolHashes'],providers=providers,python={k:v for k,v in provider(job['command'][0]).items() if k!='identity'})
    request_pin=native(put('host-context/request.json',request));job['hostForwarding']=request_pin
    job['command']+=['--host-forwarding-request',request_pin['path'],'--host-forwarding-request-sha256',request_pin['sha256']]
    report['hostForwarding']=dict(request=request_pin,perActivity=True,maxWindowSeconds=2365)
    def phase(kind,root,comment,current,observed):
        records=[];samples=[];plans=[];journal=[];used=0
        def command(label,tool,args,cap,body):
            nonlocal used
            ordinal=f'{len(records)+1:03d}-{label}'
            stdout=put('run/'+root.removeprefix('/original/')+'/'+ordinal+'.stdout',body)
            stderr=put('run/'+root.removeprefix('/original/')+'/'+ordinal+'.stderr',b'')
            records.append(dict(label=ordinal,command=[providers[tool]['path'],*args],exit=0,startedAtNs=1,finishedAtNs=2,elapsedSeconds=.01,
                maxStdoutBytes=cap,maxStderrBytes=16384,perReadTimeoutSeconds=10,stdout=stdout,stderr=stderr,timedOut=False,outputLimit=False))
            used+=len(body)
        def snapshot():
            native=f.native_fixture()
            own=[]
            for row in h.own_rows(current,comment):
                wrapper=f.native_own(row[3],100+h.BRIDGES.index(row[3]));wrapper['rule']['comment']=comment;own.append(wrapper)
            index=next(i for i,w in enumerate(native['nftables']) if w.get('rule',{}).get('chain')=='FORWARD' and w['rule']['family']=='ip' and w['rule']['table']=='filter')
            native['nftables'][index:index]=own
            lines=[':'+r[1]+' '+r[2]+' [0:0]' if r[0]=='chain' else r[0] if r[0] in ('*filter','COMMIT') else shlex.join(r) for r in current]
            assert lines[0]=='*filter' and lines[-1]=='COMMIT'
            bodies={};first=len(records)
            for label,cap in h.SNAPSHOT_READS:
                plain=label.removesuffix('-closing')
                if plain.startswith('link-dev-'):
                    b=plain[len('link-dev-'):];tool='ip';args=['-d','-j','link','show','dev',b];value=[r for r in links if r['ifname']==b]
                elif plain.startswith('link-master-'):
                    b=plain[len('link-master-'):];tool='ip';args=['-d','-j','link','show','master',b];value=[r for r in links if r.get('master')==b]
                elif plain.startswith('addr-dev-'):
                    b=plain[len('addr-dev-'):];tool='ip';args=['-j','addr','show','dev',b];value=[r for r in addresses if r['ifname']==b]
                elif plain=='nft':tool='nft';args=['--json','--handle','list','ruleset'];value=native
                elif plain=='filter':tool='iptables-save';args=['-t','filter'];value=('\n'.join(lines)+'\n').encode()
                else:tool='iptables';args=['-w','5','-t','filter','-nvL','FORWARD','--line-numbers'];value=b'Chain FORWARD (policy DROP)\n'
                body=value if isinstance(value,bytes) else encoded(value);bodies[label]=body;command(label,tool,args,cap,body)
            sizes={label:records[first+i]['stdout']['bytes'] for i,(label,cap) in enumerate(h.SNAPSHOT_READS)};samples.append(sizes)
            graph=h.nft_state(encoded(native));normalized=h.filter_state(('\n'.join(lines)+'\n').encode(),graph)
            return dict(baseline,filter=copy.deepcopy(normalized),nft=graph,nftSha256=h.digest(graph),filterSummary=h.filter_summary(normalized),
                forwardCounters=bodies['forward-counters'].decode(),readLengths=sizes)
        before=snapshot()
        if kind!='observe':
            extra=[observed['before']['readLengths'],observed['after']['readLengths']] if kind=='enable' else []
            plans.append(h.reader_projection([*samples,*extra],used,9,4))
            order=h.BRIDGES if kind=='enable' else tuple(reversed(h.BRIDGES));action='insert' if kind=='enable' else 'delete'
            for i,bridge in enumerate(order):
                opening=snapshot();plans.append(h.reader_projection([*samples,before['readLengths'],opening['readLengths']],used,2*(4-i),4-i))
                args=['-w','5','-t','filter',*(['-I','FORWARD','1'] if action=='insert' else ['-D','FORWARD']),*h.rule(bridge,comment)]
                command(action+'-'+bridge,'iptables',args,4096,b'')
                wanted=['-A','FORWARD',*h.rule(bridge,comment)]
                if action=='insert':current.insert(next(i for i,r in enumerate(current) if r[:2]==['-A','FORWARD']),wanted)
                else:current.remove(wanted)
                snapshot();journal.append(dict(action=action,bridge=bridge,argv=args,attempted=True,commandComplete=True,verified=True))
        after=snapshot();runs=[]
        for i,label in enumerate(('endurance-host-guest-identity','endurance-host-guest-closing')):
            file=f'{i:04d}-{label}';pins={channel:put('run/'+root.removeprefix('/original/')+'/'+file+'.'+channel,body)
                for channel,body in (('stdout',('bm-scale-s500\n'+guest_boot+'\n').encode()),('stderr',b''))}
            runs.append(dict(label=label,file=file,exit=0,timedOut=False,**{channel+'Sha256':pin['sha256'] for channel,pin in pins.items()}))
        result=dict(schema=1,phase=kind,complete=True,active=kind=='enable',restored=kind=='restore',applied=kind=='enable',journal=journal,
            comment=comment,forwardingProof=native(fpin),remote='/tmp/bm-rig-transition-1',checks=[dict(passed=True)],runs=runs,before=before,after=after,
            protectedFirewallUnchanged=True,protectedNativeFirewallUnchanged=True,commands=records,executables=providers,
            ownedChildClosure=dict(stopped=True,pendingChildPid=None),executableProvidersUnchanged=True,sourceUnchanged=True,finishedAt='closed')
        if kind!='observe':result['readerBudgetPlans']=plans
        pin=native(put('run/'+root.removeprefix('/original/')+'/result.json',result))
        return result,dict(path=root+'/result.json',complete=True,pin=pin)
    for i,event in enumerate(e for e in report['activities'] if e['kind'] in ('forwarding','dhcp-renew')):
        comment='bm-rig-bridge-'+f'{i+1:032x}';root=event['path']+'-host-forwarding';current=copy.deepcopy(table);phases={};observed=None
        for kind in ('observe','enable','restore'):
            result,phases[kind]=phase(kind,root+'/'+kind,comment,current,observed)
            if kind=='observe':observed=result
        activity=json.loads(values['run/'+event['path'].removeprefix('/original/')+'/result.json'])
        streams={channel:dict(put('run/'+event['path'].removeprefix('/original/')+'/business.'+channel,b''),truncated=False) for channel in ('stdout','stderr')}
        command=dict(state='finished',exit=0,cleanup=dict(stopped=True,errors=[],pendingPid=None),argv=activity['plan']['argv'],timeout=1800,
            startedAtNs=1,finishedAtNs=2,**streams)
        body=dict(schema=1,complete=False,restored=True,active=False,comment=comment,request=request_pin,phases=phases,
            child=dict(started=True,closed=True,command=command,exit=0),startedAt='opened',finishedAt='closed',maxWindowSeconds=2365,
            deathCleanupGuaranteed=False,manualFallbackRequired=False,caseComplete=True,protectedBaselineUnchanged=True,
            ownedRulesRestored=True,businessCleanupPending=False,bodyComplete=True,outerEndcapPending=True)
        publication=native(put('run/'+root.removeprefix('/original/')+'/result.json',body))
        event['hostForwarding']=dict(body,complete=True,outerEndcapPending=False,elapsedSeconds=20,publication=publication,operationClosedWithinWindow=True)
    return request_pin


def controlled_host_fixture(*,preparation=False):
    """Two controlled contexts using the actual producer's output schema."""
    rig=Path(a.__file__).parent
    source={'rig/'+file.name:a.digest(file.read_bytes()) for file in rig.iterdir()
        if file.is_file() and file.suffix in ('.py','.uc','.sh','.mjs','.json','.template')}
    values={}
    def put(name,value):
        body=value if isinstance(value,bytes) else encoded(value);values[name]=body
        return dict(path='/original/'+name.removeprefix('run/'),bytes=len(body),sha256=a.digest(body))
    import test_cold_boot as cold
    import test_daemon_window as daemon
    import test_network_window as platform
    import test_topology_owned_boot as flow
    state=host_cohort_state(cold.full_state(0));state['daemons']=daemon.processes(10);state['platform']=platform.processes()
    report=dict(toolHashes={name[4:]:pin for name,pin in source.items()},windows=[],budgetObservations=[],activities=[],stickyWitnesses=[])
    for index in range(2):
        path='/original/window-'+f'{index:04d}';pin=put('run/'+path.removeprefix('/original/')+'/result.json',{})
        report['windows'].append(dict(path=path,resultSha256=pin['sha256']))
    for label in ('before','window-0000-state','window-0000-after-activities','window-0001-state'):
        opening=put('run/'+label+'-state.json',state);closing=put('run/'+label+'-sticky-closing-state.json',state)
        cache=put('run/'+label+'-sticky.stdout',cold.persisted(state));stderr=put('run/'+label+'-sticky.stderr',b'')
        check=put('run/'+label+'-hash.stdout',(cache['sha256']+'  /etc/bm/state/wanbind-rig_clients.json\n').encode())
        command=lambda stdout:dict(state='finished',exit=0,cleanup=dict(stopped=True,errors=[],pendingPid=None),stdout=dict(stdout,truncated=False),stderr=dict(stderr,truncated=False))
        report['stickyWitnesses'].append(dict(label=label,complete=True,comparison='same-phase',beganElapsed=1,finishedElapsed=2,
            openingState=opening,closingState=closing,cacheState=cache,cacheRead=command(cache),closingHashRead=command(check),
            stickyProof=a.sticky_choices(values['run/'+label+'-sticky.stdout'],state['inventory']),kernelProof=a.traffic_proof(state,state)))
    clients=[dict(mac=row['mac'],ip=row['ip'],xid=i,state='bound') for i,row in enumerate(state['inventory']['assignments'])]
    initial=put('wire.json',dict(complete=True,requested=1000,acknowledged=1000,clients=clients));wire=dict(path='/fixture/wire.json',sha256=initial['sha256'])
    for kind,suffix in (('dhcp-renew','renew'),('forwarding','forwarding')):
        path='window-0000-'+suffix
        if kind=='dhcp-renew':
            renewed=[dict(row,previousXid=row['xid'],xid=row['xid']+10000,sentAtSeconds=1,acknowledgedAtSeconds=2) for row in clients]
            data=dict(complete=True,input=wire,kind='DHCP unicast RENEWING through existing client namespaces',requested=1000,acknowledged=1000,renewed=1000,reusedAcknowledged=0,
                clients=renewed,leaseBefore={r['mac']:100 for r in clients},leaseAfter={r['mac']:200 for r in clients},
                configUnchanged=True,bootUnchanged=True,inputUnchanged=True,sourceUnchanged=True,namespaceRestored=True)
        else:data=flow.full_forwarding(state,wire)
        raw=put('run/'+path+'/raw.json',data)
        result=dict(complete=True,exitCode=0,sourceUnchanged=True,profileUnchanged=True,inputsUnchanged=True,rawComplete=True,
            state='passed',finishedAt='closed',elapsedClock='CLOCK_MONOTONIC_RAW',elapsedSeconds=1,rawSha256=raw['sha256'],
            toolHashes=report['toolHashes'],inputs=dict(wireClients=wire))
        pin=put('run/'+path+'/result.json',result);report['activities'].append(dict(kind=kind,path='/original/'+path,complete=True,sha256=pin['sha256']))
        if kind=='dhcp-renew':wire=dict(path='/original/'+path+'/raw.json',sha256=raw['sha256'])
    pin=put('run/browser-preflight/result.json',{})
    report['browserPreflight']=dict(path='/original/browser-preflight',sha256=pin['sha256'])
    job=dict(command=['/usr/bin/python3','/fixture/rig/endurance-window.py','--wire-clients','/fixture/wire.json'],wireSha256=initial['sha256'],controller=dict(bootId='11111111-2222-3333-4444-555555555555'))
    add_host_context_fixture(values,source,job,report,put,preparation=preparation)
    return values,source,job,report


class HostContextConsumerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.fixture=controlled_host_fixture()

    def setUp(self):
        values,source,job,report=self.fixture
        self.values=values.copy();self.source=source.copy();self.job=copy.deepcopy(job);self.report=copy.deepcopy(report)
        self.cap=MemoryCapsule(self.values)

    def replay(self):
        with qualified_host_root():return a.host_contexts(self.cap,self.job,self.report,self.source)

    def republish(self,event,body):
        path=event['path']+'-host-forwarding/result.json';data=encoded(body);self.values[self.cap.name(path)]=data
        event['hostForwarding']=dict(body,complete=True,outerEndcapPending=False,elapsedSeconds=20,
            publication=dict(path=path,bytes=len(data),sha256=a.digest(data),identity=dict(device=1,inode=1,size=len(data),uid=0)),operationClosedWithinWindow=True)

    def test_controlled_exact_raw_groups_and_four_rule_inverse_pass_without_live_claim(self):
        result=self.replay();self.assertTrue(result['complete']);self.assertEqual(result['contexts'],2)
        self.assertEqual([r['kind'] for r in result['rows']],['dhcp-renew','forwarding'])
        self.assertTrue(all(r['parentACK'] and r['exactFourRestored'] for r in result['rows']))
        self.assertIn('no24h',result['scope'])

    def test_prepared_creation_replays_but_cannot_replace_actual_business_forwarding(self):
        self.values,self.source,self.job,self.report=controlled_host_fixture(preparation=True)
        self.cap=MemoryCapsule(self.values)
        result=self.replay();self.assertTrue(result['complete']);self.assertEqual(result['contexts'],2)
        event=self.report['activities'][1];self.repin_activity_raw(event,dict(complete=True))
        with self.assertRaisesRegex(ValueError,'cold forwarding scope'):self.replay()

    def test_parent_ack_unknown_late_or_changed_private_publication_refuses(self):
        original=copy.deepcopy(self.report)
        for change in (dict(complete=False),dict(complete=1),dict(bodyComplete=1),dict(outerEndcapPending=True),dict(outerEndcapPending=0),dict(elapsedSeconds=2366),
                dict(operationClosedWithinWindow=False),dict(operationClosedWithinWindow=1),dict(manualFallbackRequired=True)):
            self.report=copy.deepcopy(original);self.report['activities'][0]['hostForwarding'].update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):self.replay()

    def test_republished_business_pending_timeout_and_different_actual_argv_refuse(self):
        event=self.report['activities'][0];body=self.cap.original(event['path']+'-host-forwarding/result.json')
        for key,value in (('state','timeout'),('argv',['/unused/python']),('timeout',1801),('cleanup',dict(stopped=True,errors=[],pendingPid=99)),
                ('cleanup',dict(stopped=1,errors=[],pendingPid=None))):
            changed=copy.deepcopy(body);changed['child']['command'][key]=value;self.republish(event,changed)
            with self.subTest(key=key),self.assertRaises(ValueError):self.replay()

    def test_republished_missing_inverse_and_reordered_raw_commands_refuse(self):
        event=self.report['activities'][0];body=self.cap.original(event['path']+'-host-forwarding/result.json')
        path=body['phases']['restore']['path'];phase=self.cap.original(path)
        for kind in ('inverse','order','foreign','budget','attempted','commandComplete','verified'):
            changed=copy.deepcopy(phase)
            if kind=='inverse':changed['journal'][0]['bridge']='docker0'
            elif kind=='order':changed['commands'][0],changed['commands'][1]=changed['commands'][1],changed['commands'][0]
            elif kind=='foreign':changed['after']['nft'][1]['table']['name']='foreign-drift'
            elif kind=='budget':changed['readerBudgetPlans'][1]['usedBytes']+=1
            else:changed['journal'][0][kind]=1
            data=encoded(changed);self.values[self.cap.name(path)]=data
            newbody=copy.deepcopy(body);pin=newbody['phases']['restore']['pin'];pin.update(bytes=len(data),sha256=a.digest(data));pin['identity']['size']=len(data)
            self.republish(event,newbody)
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.replay()

    def test_mutated_raw_body_and_unknown_source_provider_refuse(self):
        event=self.report['activities'][0];body=self.cap.original(event['path']+'-host-forwarding/result.json')
        phase=self.cap.original(body['phases']['observe']['path']);path=phase['commands'][0]['stdout']['path']
        self.values[self.cap.name(path)]=b'[]'
        with self.assertRaises(ValueError):self.replay()
        self.values=self.fixture[0].copy();self.cap=MemoryCapsule(self.values);self.source['rig/host-bridge-firewall.py']='0'*64
        with self.assertRaisesRegex(ValueError,'source map|producer'):self.replay()

    def test_noncanonical_pair_or_missing_context_refuses(self):
        self.job['command'][-4]='--host-forwarding-request='+self.job['hostForwarding']['path']
        with self.assertRaises(ValueError):self.replay()
        self.job=copy.deepcopy(self.fixture[2]);self.report['activities'][0].pop('hostForwarding')
        with self.assertRaises(ValueError):self.replay()
        self.setUp();event=self.report['activities'][0];body=self.cap.original(event['path']+'-host-forwarding/result.json')
        body['request']['identity']['device']=True;self.republish(event,body)
        with self.assertRaisesRegex(ValueError,'native descriptor'):self.replay()

    def test_republished_duplicate_nonce_refuses_before_phase_replay(self):
        event=self.report['activities'][1];body=self.cap.original(event['path']+'-host-forwarding/result.json')
        body['comment']=self.report['activities'][0]['hostForwarding']['comment'];self.republish(event,body)
        with self.assertRaisesRegex(ValueError,'nonce reused'):self.replay()

    def test_repinned_untrusted_authority_and_provider_uid_refuse(self):
        original=self.fixture
        for kind in ('authority','authority-schema-bool','authority-window-float','provider'):
            self.values=original[0].copy();self.cap=MemoryCapsule(self.values);self.job=copy.deepcopy(original[2]);self.report=copy.deepcopy(original[3])
            request=json.loads(self.values['host-context/request.json'])
            if kind.startswith('authority'):
                authority=json.loads(self.values['host-context/authority.json'])
                if kind=='authority':authority['sharedHostApproved']=False
                elif kind=='authority-schema-bool':authority['schema']=True
                else:authority['maxWindowSeconds']=2365.0
                body=encoded(authority)
                self.values['host-context/authority.json']=body;request['authority'].update(bytes=len(body),sha256=a.digest(body))
            else:request['providers']['ip']['pin']['identity']['uid']=1000
            body=encoded(request);self.values['host-context/request.json']=body;pin=self.job['hostForwarding']
            pin.update(bytes=len(body),sha256=a.digest(body));pin['identity']['size']=len(body);self.job['command'][-1]=pin['sha256']
            self.report['hostForwarding']['request']=copy.deepcopy(pin)
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,'authority|provider'):self.replay()

    def repin_activity_raw(self,event,raw):
        root='run/'+event['path'].removeprefix('/original/');data=encoded(raw);self.values[root+'/raw.json']=data
        result=json.loads(self.values[root+'/result.json']);result['rawSha256']=a.digest(data)
        data=encoded(result);self.values[root+'/result.json']=data;event['sha256']=a.digest(data)

    def test_repinned_complete_only_raw_cannot_qualify_renewal_or_forwarding(self):
        for index,reason in ((0,'DHCP actual ACK'),(1,'cold forwarding scope')):
            self.setUp();event=self.report['activities'][index];raw=dict(complete=True)
            if index==0:raw['input']=self.cap.original(event['path']+'/raw.json')['input']
            self.repin_activity_raw(event,raw)
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,reason):self.replay()

    def test_repinned_previous_xid_and_prior_wire_reference_refuse(self):
        event=self.report['activities'][0];raw=self.cap.original(event['path']+'/raw.json');raw['clients'][0]['previousXid']+=1
        self.repin_activity_raw(event,raw)
        with self.assertRaisesRegex(ValueError,'previous XID'):self.replay()
        self.setUp();event=self.report['activities'][1];root='run/'+event['path'].removeprefix('/original/')
        result=json.loads(self.values[root+'/result.json']);result['inputs']['wireClients']['sha256']='0'*64
        data=encoded(result);self.values[root+'/result.json']=data;event['sha256']=a.digest(data)
        with self.assertRaisesRegex(ValueError,'current wire input'):self.replay()


class FullAssessmentTests(unittest.TestCase):
    def test_full_controlled_on_capsule_passes_all_original_resource_gates(self):
        with tempfile.TemporaryDirectory() as directory:
            request,pin,report=integration_capsule(directory,host_context=True);before=copy.deepcopy(report)
            result=isolated_host_assessment(request,pin)
            self.assertTrue(result['resourceStabilityQualified']);self.assertEqual(result['hostContexts']['contexts'],10)
            self.assertFalse(result['enduranceAccepted']);self.assertEqual(report,before)

    def test_same_finite_consumer_accepts_closed_controlled_smoke_without_24h_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            request,pin,_=integration_capsule(directory,host_context=True)
            config=json.loads(request.read_bytes());root=Path(config['capsuleRoot']);manifest=json.loads(Path(config['manifest']).read_bytes())
            def update(name,value):
                body=encoded(value);(root/name).write_bytes(body);manifest[name]=dict(bytes=len(body),sha256=a.digest(body))
            report=json.loads((root/'run/result.json').read_bytes());report.update(complete=True,requestedSeconds=300,observedSeconds=300,elapsedSeconds=300)
            update('run/result.json',report);closed=json.loads((root/'closure.json').read_bytes())
            closed.update(exitCode=0,resultSha256=manifest['run/result.json']['sha256']);update('closure.json',closed)
            body=encoded(manifest);Path(config['manifest']).write_bytes(body);config['manifestSha256']=a.digest(body)
            body=encoded(config);request.write_bytes(body)
            result=isolated_host_assessment(request,a.digest(body),smoke=True)
            self.assertTrue(result['hostContextsQualified']);self.assertFalse(result['resourceStabilityQualified'])
            self.assertFalse(result['enduranceAccepted']);self.assertFalse(result['performanceAccepted'])
    def test_current_source_with_repinned_old_job_controller_claim_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            request,pin,_=integration_capsule(directory,controller_sha=a.CONTROLLER_SHA)
            out=Path(directory)/'assessed'
            run=subprocess.run([sys.executable,str(Path(a.__file__).with_name('assess-resource-observation.py')),
                '--request',str(request),'--request-sha256',pin,'--out',str(out)],capture_output=True,timeout=45)
            self.assertEqual(run.returncode,1,run.stderr.decode()+run.stdout.decode())
            result=json.loads((out/'result.json').read_bytes())
            self.assertFalse(result['complete']);self.assertFalse(result['resourceStabilityQualified'])
            self.assertIn('job controller pin differs',result['error'])

    def test_full_fixed_synthetic_capsule_passes_all_replayed_gates_without_original_flag_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            request,pin,report=integration_capsule(directory);before=copy.deepcopy(report)
            out=Path(directory)/'assessed'
            run=subprocess.run([sys.executable,str(Path(a.__file__).with_name('assess-resource-observation.py')),
                '--request',str(request),'--request-sha256',pin,'--out',str(out)],capture_output=True,timeout=45)
            self.assertEqual(run.returncode,0,run.stderr.decode()+run.stdout.decode())
            result=json.loads((out/'result.json').read_bytes())
            self.assertTrue(result['complete']);self.assertTrue(result['resourceStabilityQualified'])
            self.assertFalse(result['enduranceAccepted']);self.assertFalse(result['performanceAccepted'])
            self.assertEqual(report,before);self.assertFalse(report['complete']);self.assertFalse(report['enduranceAccepted'])


if __name__=='__main__':unittest.main()
