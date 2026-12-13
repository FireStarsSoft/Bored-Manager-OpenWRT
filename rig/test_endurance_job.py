import copy
import json
import os
import pathlib
import runpy
import selectors
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

TOOL=runpy.run_path(str(pathlib.Path(__file__).parent/'endurance-job.py'))


@unittest.skipUnless(sys.platform=='linux','Linux process identity/pidfd required')
class EnduranceJobTests(unittest.TestCase):
    def job_inputs(self, root):
        profile=root/'profile.json';profile.write_text('{}')
        wire=root/'wire.json';wire.write_text('{}')
        proof=root/'managed.json';proof.write_text('{}')
        pin=dict(path=str(proof),sha256=TOOL['fingerprint'](proof))
        script=root/'source/rig/endurance-window.py';script.parent.mkdir(parents=True);script.write_text('controller')
        args=['start','--job',str(root/'job'),'--snapshot',str(root/'snapshot'),
            '--profile',str(profile),'--wire-clients',str(wire),'--node','node','--browser','chrome','--maintenance']
        return args,profile,script,pin

    def test_paired_peer_profile_is_validated_pinned_and_forwarded_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,profile,script,pin=self.job_inputs(root)
            loader=Mock(return_value=dict(pin=pin));api=SimpleNamespace(load_managed_profile=loader)
            command=[]
            def launch(argv,**kwargs):
                command.extend(argv);return SimpleNamespace(pid=123)
            globals_=TOOL['main'].__globals__
            with patch.dict(sys.modules,peer_profile=api),patch.dict(globals_,
                    load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                    source_snapshot=lambda unused:(script,dict(sha256='source')),
                    identity=lambda unused:dict(pid=123,argv=command)),patch.object(TOOL['os'],'geteuid',return_value=0),\
                    patch.object(TOOL['subprocess'],'Popen',side_effect=launch):
                self.assertEqual(TOOL['main'](args+['--peer-profile',pin['path'],'--peer-profile-sha256',pin['sha256']]),0)
            descriptor=json.loads((root/'job/job.json').read_text())
            self.assertEqual(descriptor['peerProfile'],pin)
            self.assertEqual(command[command.index('--peer-profile')+1],pin['path'])
            self.assertEqual(command[command.index('--peer-profile-sha256')+1],pin['sha256'])
            self.assertEqual(loader.call_args.args[:2],(pin['path'],pin['sha256']))

    def test_invalid_peer_profile_or_missing_pair_never_launches_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,profile,script,pin=self.job_inputs(root)
            globals_=TOOL['main'].__globals__
            with patch.dict(globals_,load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                    source_snapshot=lambda unused:(script,{})),patch.object(TOOL['os'],'geteuid',return_value=0),\
                    patch.object(TOOL['subprocess'],'Popen') as spawn:
                with self.assertRaises(SystemExit):TOOL['main'](args+['--peer-profile',pin['path']])
                api=SimpleNamespace(load_managed_profile=Mock(side_effect=ValueError('proof hash differs')))
                with patch.dict(sys.modules,peer_profile=api),self.assertRaisesRegex(ValueError,'hash differs'):
                    TOOL['main'](args+['--peer-profile',pin['path'],'--peer-profile-sha256','0'*64])
                spawn.assert_not_called()
                self.assertFalse((root/'job').exists())

    def test_stale_identity_refuses_to_signal_real_process_and_exact_identity_interrupts(self):
        ready_marker=b'fixture-ready\n'
        command=[sys.executable,'-c',
            "import sys,time; sys.stdout.write('fixture-ready\\n'); sys.stdout.flush(); time.sleep(30)"]
        child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:
            # Popen synchronizes exec errors, but this test additionally requires
            # actual child user-code readiness before capturing a strict identity.
            deadline=time.monotonic()+5
            ready=b''
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout,selectors.EVENT_READ)
                while ready!=ready_marker:
                    remaining=deadline-time.monotonic()
                    self.assertGreater(remaining,0,'owned fixture did not publish readiness within5s')
                    self.assertTrue(selector.select(remaining),'owned fixture readiness timed out')
                    block=os.read(child.stdout.fileno(),len(ready_marker)+1-len(ready))
                    self.assertTrue(block,'owned fixture exited before readiness')
                    ready+=block
                    self.assertTrue(ready_marker.startswith(ready),'owned fixture readiness bytes differ')
            self.assertIsNone(child.poll(),'owned fixture ended at readiness')
            expected=TOOL['identity'](child.pid);self.assertIsNotNone(expected)
            self.assertEqual(expected['argv'],command,'post-readiness actual argv differs')
            self.assertEqual(expected['executable'],str(pathlib.Path(sys.executable).resolve()),
                             'post-readiness physical executable differs')
            wrong=copy.deepcopy(expected);wrong['startTime']+=1
            with self.assertRaisesRegex(ValueError,'identity'):TOOL['interrupt'](wrong)
            self.assertIsNone(child.poll())
            TOOL['interrupt'](expected);child.wait(timeout=5)
            self.assertNotEqual(child.returncode,0)
            self.assertIsNone(TOOL['identity'](child.pid))
        finally:
            try:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill();child.wait(timeout=5)
            finally:child.stdout.close()

    def test_snapshot_requires_real_controller_bytes_and_stays_inside_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);(root/'source/rig').mkdir(parents=True)
            script=root/'source/rig/endurance-window.py';script.write_text('real bytes')
            manifest=root/'source-hashes.json'
            manifest.write_text(json.dumps({'rig/endurance-window.py':TOOL['fingerprint'](script)}))
            self.assertEqual(TOOL['source_snapshot'](root)[0],script)
            script.write_text('changed')
            with self.assertRaisesRegex(ValueError,'mismatch'):TOOL['source_snapshot'](root)
            manifest.write_text(json.dumps({'../outside.py':'0'*64}))
            with self.assertRaisesRegex(ValueError,'mismatch'):TOOL['source_snapshot'](root)


    def test_normal_job_forwards_mode_and_reports_scope_with_owned_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,profile,script,_=self.job_inputs(root);command=[]
            expected=dict(pid=123,uid=0,argv=command)
            def launch(argv,**kwargs):command.extend(argv);return SimpleNamespace(pid=123)
            globals_=TOOL['main'].__globals__
            with patch.dict(globals_,load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                    source_snapshot=lambda unused:(script,dict(sha256='source')),identity=lambda unused:expected),\
                    patch.object(TOOL['os'],'geteuid',return_value=0),patch.object(TOOL['subprocess'],'Popen',side_effect=launch):
                self.assertEqual(TOOL['main'](args+['--operation-mode','normal-operation']),0)
                descriptor=json.loads((root/'job/job.json').read_text())
                self.assertEqual(command[command.index('--operation-mode')+1],'normal-operation')
                self.assertEqual(descriptor['operationMode'],'normal-operation');self.assertIs(descriptor['afterFaultAcceptance'],False)
                self.assertIn('ordinary 24-hour',descriptor['scope'])
                status=TOOL['describe'](root/'job')
                self.assertTrue(status['running']);self.assertEqual(status['operationMode'],'normal-operation');self.assertIs(status['afterFaultAcceptance'],False)
                (root/'job/run').mkdir();result=root/'job/run/result.json'
                result.write_text(json.dumps(dict(operationMode='recovery',complete=True)))
                with self.assertRaisesRegex(ValueError,'operation mode'):TOOL['describe'](root/'job')
                result.write_text(json.dumps(dict(operationMode='normal-operation',afterFaultAcceptance=True,scope=descriptor['scope'])))
                with self.assertRaisesRegex(ValueError,'ordinary scope'):TOOL['describe'](root/'job')

    def test_unknown_job_operation_mode_refuses_before_controller_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,profile,script,_=self.job_inputs(root)
            with patch.object(TOOL['subprocess'],'Popen') as spawn:
                with self.assertRaises(SystemExit):TOOL['main'](args+['--operation-mode','unknown'])
                spawn.assert_not_called();self.assertFalse((root/'job').exists())

    def test_diagnostic_option_is_explicit_pinned_and_status_never_reports_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,profile,script,_=self.job_inputs(root);command=[]
            expected=dict(pid=123,uid=0,argv=command)
            def launch(argv,**kwargs):command.extend(argv);return SimpleNamespace(pid=123)
            with patch.dict(TOOL['main'].__globals__,load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                    source_snapshot=lambda unused:(script,{}),identity=lambda unused:expected),\
                    patch.object(TOOL['os'],'geteuid',return_value=0),patch.object(TOOL['subprocess'],'Popen',side_effect=launch):
                self.assertEqual(TOOL['main'](args+['--operation-mode','normal-operation','--observe-budget-failures']),0)
                descriptor=json.loads((root/'job/job.json').read_text())
                self.assertIs(descriptor['observeBudgetFailures'],True)
                self.assertEqual(command.count('--observe-budget-failures'),1)
                status=TOOL['describe'](root/'job');self.assertTrue(status['diagnosticOnly'])
                (root/'job/run').mkdir();result=root/'job/run/result.json'
                good=dict(operationMode='normal-operation',scope=descriptor['scope'],afterFaultAcceptance=False,
                    observeBudgetFailures=True,diagnosticOnly=True,observationComplete=True,
                    complete=False,enduranceAccepted=False,performanceAccepted=False,overBudgetWindowCount=3)
                result.write_text(json.dumps(good));status=TOOL['describe'](root/'job')
                self.assertTrue(status['observationComplete']);self.assertEqual(status['overBudgetWindowCount'],3)
                self.assertFalse(status['complete']);self.assertFalse(status['enduranceAccepted'])
                for key in ('complete','enduranceAccepted','performanceAccepted'):
                    result.write_text(json.dumps({**good,key:True}))
                    with self.subTest(key=key),self.assertRaisesRegex(ValueError,'acceptance'):TOOL['describe'](root/'job')
                result.write_text(json.dumps({**good,'observeBudgetFailures':False}))
                with self.assertRaisesRegex(ValueError,'option differs'):TOOL['describe'](root/'job')

    def test_diagnostic_option_cannot_launch_recovery_or_reconfigure_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,_,_,_=self.job_inputs(root)
            with patch.object(TOOL['subprocess'],'Popen') as spawn:
                with self.assertRaises(SystemExit):TOOL['main'](args+['--observe-budget-failures'])
                with self.assertRaises(SystemExit):TOOL['main'](['status','--job',str(root/'job'),'--observe-budget-failures'])
                spawn.assert_not_called();self.assertFalse((root/'job').exists())


    def test_prospective_launch_descriptor_status_bind_strict_and_coverage(self):
        from test_endurance import EnduranceTests
        from endurance import verdict
        for latency in (False,True):
            with self.subTest(latency=latency),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);args,profile,script,_=self.job_inputs(root);command=[]
                expected=dict(pid=123,uid=0,argv=command)
                def launch(argv,**kwargs):command.extend(argv);return SimpleNamespace(pid=123)
                with patch.dict(TOOL['main'].__globals__,load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                        source_snapshot=lambda unused:(script,{}),identity=lambda unused:expected),                        patch.object(TOOL['os'],'geteuid',return_value=0),patch.object(TOOL['subprocess'],'Popen',side_effect=launch):
                    self.assertEqual(TOOL['main'](args+['--operation-mode','normal-operation','--continue-latency-only-failures']),0)
                    descriptor=json.loads((root/'job/job.json').read_text());self.assertTrue(descriptor['continueLatencyOnlyFailures'])
                    self.assertEqual(command.count('--continue-latency-only-failures'),1)
                    report=EnduranceTests().normal_report();report.update(continueLatencyOnlyFailures=True,
                        latencyContinuationPolicy='proved-duration-only-v1',overBudgetWindowCount=int(latency),
                        budgetObservations=[dict(problems=[]) for row in report['windows']])
                    if latency:
                        problem='binding: 1 cumulative overBudget attempts in measurement window'
                        report['metrics']['problems'].append(problem);report['metrics']['allWindowsPassed']=False
                        report['budgetObservations'][0]['problems']=[problem]
                    report.update(verdict(report));report['observationComplete']=verdict({**report,'observeBudgetFailures':True})['observationComplete']
                    (root/'job/run').mkdir();result=root/'job/run/result.json';result.write_text(json.dumps(report))
                    status=TOOL['describe'](root/'job');self.assertEqual(status['enduranceAccepted'],not latency)
                    self.assertTrue(status['observationComplete']);self.assertTrue(status['continueLatencyOnlyFailures'])
                    bads=[dict(continueLatencyOnlyFailures=False),dict(latencyContinuationPolicy='unknown'),dict(diagnosticOnly=True),
                        dict(observeBudgetFailures=True),dict(observationComplete=False),dict(overBudgetWindowCount=True)]
                    if latency:bads.extend([dict(complete=True),dict(enduranceAccepted=True),dict(performanceAccepted=True)])
                    for change in bads:
                        result.write_text(json.dumps({**report,**change}))
                        with self.subTest(change=change),self.assertRaises(ValueError):TOOL['describe'](root/'job')
                    result.write_text(json.dumps(report))
                    for change in ({'latencyContinuationPolicy':'unknown'},{'continueLatencyOnlyFailures':False}):
                        (root/'job/job.json').write_text(json.dumps({**descriptor,**change}))
                        with self.subTest(descriptor=change),self.assertRaises(ValueError):TOOL['describe'](root/'job')
                    for flag in ('--continue-latency-only-failures','--continue-latency-only','--continue-latency-only-failures=true'):
                        changed=copy.deepcopy(descriptor);changed['command'].append(flag)
                        (root/'job/job.json').write_text(json.dumps(changed))
                        with self.subTest(command=flag),self.assertRaises(ValueError):TOOL['describe'](root/'job')

    def test_prospective_recovery_observe_status_and_unknown_modes_refuse_without_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,_,_,_=self.job_inputs(root)
            for extra in ([],['--operation-mode','normal-operation','--observe-budget-failures'],['--operation-mode','unknown']):
                with self.subTest(extra=extra),patch.object(TOOL['subprocess'],'Popen') as spawn:
                    with self.assertRaises(SystemExit):TOOL['main'](args+extra+['--continue-latency-only-failures'])
                    spawn.assert_not_called();self.assertFalse((root/'job').exists())
            with self.assertRaises(SystemExit):TOOL['main'](['status','--job',str(root/'job'),'--continue-latency-only-failures'])


class EnduranceJobEnvironmentTests(unittest.TestCase):
    def real_child_probe(self, continuation=False):
        """Run the real job Popen in an isolated parent; no VM/controller IO."""
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);snapshot=root/'snapshot';source=snapshot/'source/rig';source.mkdir(parents=True)
            module=source/'measured_module.py';module.write_text('VALUE = 37\n')
            script=source/'endurance-window.py'
            script.write_text("import json,os,pathlib,sys,time\nimport measured_module\n"
                "pathlib.Path(os.environ['BM_ENDURANCE_PROBE_RESULT']).write_text(json.dumps({"
                "'value':measured_module.VALUE,'sentinel':os.environ.get('BM_ENDURANCE_CHILD_SENTINEL'),"
                "'argv':sys.argv,'dontWriteBytecode':sys.dont_write_bytecode}))\ntime.sleep(.3)\n")
            manifest={str(p.relative_to(snapshot/'source')).replace('\\','/'):TOOL['fingerprint'](p) for p in (module,script)}
            (snapshot/'source-hashes.json').write_text(json.dumps(manifest))
            profile=root/'profile.json';profile.write_text(json.dumps(dict(schema=1,role='scale',name='isolated child-import fixture',host='127.0.0.1',port=2222,rigRoot=str(root/'owned-rig'))))
            wire=root/'wire.json';wire.write_text('{}')
            parent=root/'parent.py';result=root/'child.json'
            parent.write_text(r'''
import contextlib,io,json,os,pathlib,runpy,subprocess,sys
from unittest.mock import patch
tool_path,rig,snapshot,profile,wire,job,child_result=sys.argv[1:]
sys.path.insert(0,rig)
tool=runpy.run_path(tool_path)
real_popen=subprocess.Popen;children=[];commands=[]
def launch(command,**kwargs):
    child=real_popen(command,**kwargs);children.append(child);commands.append(list(command));return child
def identity(pid):
    assert len(children)==1 and children[0].pid==pid
    return {'pid':pid,'argv':commands[0]}
def bodies():
    root=pathlib.Path(snapshot)/'source'
    return {str(p.relative_to(root)):tool['fingerprint'](p) for p in root.rglob('*') if p.is_file()}
def native():
    root=pathlib.Path(snapshot)/'source'
    return {str(p.relative_to(root)):[getattr(p.stat(),k) for k in ('st_dev','st_ino','st_nlink','st_size','st_mtime_ns','st_ctime_ns')] for p in root.rglob('*.py')}
before=bodies();before_native=native();before_env=dict(os.environ)
args=['start','--job',job,'--snapshot',snapshot,'--profile',profile,'--wire-clients',wire,'--node','unused','--browser','unused','--maintenance','--operation-mode','normal-operation']
if os.environ.get('BM_TEST_CONTINUATION')=='1':args+=['--continue-latency-only-failures']
try:
    # The root/platform gate and identity persistence are controlled lifecycle
    # seams only. The exact original main builds the argv and really spawns.
    with patch.object(tool['sys'],'platform','linux'),patch.object(tool['os'],'geteuid',return_value=0,create=True),patch.dict(tool['main'].__globals__,identity=identity),patch.object(tool['subprocess'],'Popen',side_effect=launch),contextlib.redirect_stdout(io.StringIO()):
        rc=tool['main'](args)
    assert len(children)==1
    child=children[0];child_rc=child.wait(timeout=5)
    after=bodies();after_native=native();observed=json.loads(pathlib.Path(child_result).read_text())
    print(json.dumps(dict(mainReturn=rc,childReturn=child_rc,childReaped=child.poll() is not None,parentB=sys.dont_write_bytecode,sourceSetEqual=set(before)==set(after),sourceBodiesEqual=all(after.get(k)==v for k,v in before.items()),sourceNativeEqual=before_native==after_native,extraFiles=sorted(set(after)-set(before)),callerEnvironmentEqual=before_env==dict(os.environ),child=observed)))
finally:
    for child in children:
        if child.poll() is None:child.kill();child.wait(timeout=5)
''')
            # Never change os.environ in the suite: sanitize only this owned
            # test launcher's environment, so inherited settings cannot hide RED.
            environment=dict(os.environ)
            environment.pop('PYTHONDONTWRITEBYTECODE',None)
            environment.pop('PYTHONPYCACHEPREFIX',None)
            environment.update(BM_ENDURANCE_CHILD_SENTINEL='preserved-child-environment',BM_ENDURANCE_PROBE_RESULT=str(result),BM_TEST_CONTINUATION='1' if continuation else '0')
            command=[sys.executable,'-B',str(parent),TOOL['__file__'],str(pathlib.Path(__file__).parent),str(snapshot),str(profile),str(wire),str(root/'job'),str(result)]
            completed=subprocess.run(command,env=environment,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=10)
            self.assertEqual(completed.returncode,0,completed.stderr)
            return json.loads(completed.stdout)

    def test_real_prospective_child_argv_source_and_closure(self):
        value=self.real_child_probe(continuation=True)
        self.assertEqual(value['child']['argv'].count('--continue-latency-only-failures'),1)
        self.assertNotIn('--observe-budget-failures',value['child']['argv'])
        self.assertTrue(value['sourceBodiesEqual']);self.assertTrue(value['sourceNativeEqual'])
        self.assertTrue(value['childReaped']);self.assertEqual(value['childReturn'],0)
        self.assertTrue(value['child']['dontWriteBytecode']);self.assertTrue(value['callerEnvironmentEqual'])

    def test_real_initial_child_import_preserves_entire_measured_source(self):
        value=self.real_child_probe()
        self.assertTrue(value['parentB'],'-B belongs to parent and is not inherited')
        self.assertEqual((value['mainReturn'],value['childReturn']),(0,0));self.assertTrue(value['childReaped'])
        self.assertTrue(value['sourceBodiesEqual']);self.assertTrue(value['sourceNativeEqual'])
        self.assertEqual(value['extraFiles'],[],'initial child must not create source bytecode')
        self.assertTrue(value['sourceSetEqual']);self.assertTrue(value['child']['dontWriteBytecode'])

    def test_real_initial_child_keeps_other_environment_without_mutating_caller(self):
        value=self.real_child_probe()
        self.assertTrue(value['callerEnvironmentEqual'])
        self.assertEqual(value['child']['sentinel'],'preserved-child-environment')
        self.assertEqual(value['child']['value'],37);self.assertTrue(value['childReaped'])


if __name__=='__main__':unittest.main()
