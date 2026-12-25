"""Real host carrier with only its final SSH Popen seam replaced; no VM calls."""
import contextlib
import copy
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import decision_session as ds
import package_idle_upgrade as idle
import ordinary_uninstall as uninstall
import test_ordinary_uninstall as prior


class CarrierTests(unittest.TestCase):
    def owner(self, out):
        owner=prior.UninstallPolicyTests.session(self)
        owner.counter=0;owner.cleanup_mode=False;owner.cleanup_deadline=owner.deadline
        owner.row['commands']=[];owner.guard=lambda:None
        owner.vm.ssh=['unexecuted-ssh'];owner.vm.out=Path(out)
        owner.history_opening=dict(rows={},guestBoot='synthetic-local',exports={},prospective=dict(maximumSnapshotBytes=1))
        owner.history=lambda operation,*args:copy.deepcopy(owner.history_opening)
        temporal,baseline=prior.UninstallPolicyTests.temporal(self)
        owner.original=(None,baseline)
        owner.old=dict(payload={'etc/hotplug.d/dhcp/30-bm-wanbind':dict(mode=493,size=42)})
        owner.fixture_temporal=temporal
        return owner

    @contextlib.contextmanager
    def transport(self, owner, answer=None, *, launch_error=None, poll_error=None):
        real_popen=subprocess.Popen;real_killpg=os.killpg;calls=[]
        def popen(argv,**kwargs):
            if argv[0]!='unexecuted-ssh':
                return real_popen(argv,**kwargs)  # The actual compiled Node pipe.
            self.assertTrue(owner.uninstall_pending)
            intent=owner.row['ordinaryUninstall']['journal'][-1]
            self.assertFalse(intent['closed'])
            words=shlex.split(argv[-1]);code=words[-1]
            self.assertIn(', '+str(intent['options']['timeoutMs'])+');',code)
            incoming=kwargs['stdin'];program=incoming.read().decode()
            expected=json.loads(json.loads(program.splitlines()[0][18:-2]))
            self.assertEqual(expected['command'],intent['command'])
            self.assertEqual(expected['removal'],intent['kind']=='remove')
            calls.append(dict(command=intent['command'],timeoutMs=intent['options']['timeoutMs'],carrier=argv[-1]))
            if launch_error:raise launch_error
            result=answer(intent) if answer else dict(code=0,stdout='',stderr='')
            envelope=dict(complete=True,nonce=owner.token,**result)
            if intent['kind']=='remove':envelope['temporal']=owner.fixture_temporal
            kwargs['stdout'].write(json.dumps(envelope).encode());kwargs['stdout'].flush()
            kwargs['stderr'].write(b'bm-decision-command rc=0\n');kwargs['stderr'].flush()
            def poll():
                if poll_error:raise poll_error
                return 0
            return SimpleNamespace(pid=99999999,returncode=0,poll=poll,wait=lambda timeout:0)
        def killpg(pid,sig):
            if pid==99999999:raise ProcessLookupError()
            return real_killpg(pid,sig)
        with patch.object(ds.subprocess,'Popen',side_effect=popen),patch.object(ds.os,'killpg',side_effect=killpg):
            yield calls

    def assert_no_intent(self,owner):
        self.assertFalse(owner.applied);self.assertFalse(owner.row['applied'])
        self.assertFalse(owner.uninstall_pending);self.assertFalse(owner.uninstall_attempted)
        self.assertEqual(owner.row['ordinaryUninstall']['journal'],[])
        self.assertFalse(any(x['attempted'] for x in owner.dynamic_intents.values()))

    def test_strict_default_and_explicit_finite_ceiling(self):
        self.assertIn(', 120000);',ds.timed_command(['/bin/true'],120000))
        self.assertIn(', 180000);',ds.timed_command(['/bin/true'],180000,max_timeout_ms=180000))
        for value in (True,1.0,0,-1,120001,180000):
            with self.subTest(default=value),self.assertRaises(ValueError):ds.timed_command(['/bin/true'],value)
        for value in (True,180000.0,180001,0,-1):
            with self.subTest(ceiling=value),self.assertRaises(ValueError):ds.timed_command(['/bin/true'],180000,max_timeout_ms=value)
        for argv in ((),[],[''],['x\0'],['x'*1025],['x']*33,[False]):
            with self.subTest(argv=argv),self.assertRaises(ValueError):ds.timed_command(argv,1000,max_timeout_ms=180000)

    def test_invalid_options_and_real_prelaunch_constructors_fail_before_intent(self):
        remove='apk del '+' '.join("'"+n+"'" for n in uninstall.ORDER)
        for value in (True,180000.0,180001,120000,0,-1):
            with self.subTest(timeout=value),tempfile.TemporaryDirectory() as out:
                owner=self.owner(out);owner.snapshot_id='synthetic';owner.history_owned={}
                with patch.object(ds.subprocess,'Popen') as launch,self.assertRaises(ValueError):owner.module_exec(remove,dict(timeoutMs=value))
                launch.assert_not_called();self.assert_no_intent(owner)
        for failure in ('source','timed','stdin-file','output-file'):
            with self.subTest(constructor=failure),tempfile.TemporaryDirectory() as out:
                owner=self.owner(out);owner.snapshot_id='synthetic';owner.history_owned={}
                seam={'source':(idle,'source_program'),'timed':(ds,'timed_command'),
                    'stdin-file':(ds.tempfile,'TemporaryFile'),'output-file':(ds.tempfile,'TemporaryFile')}[failure]
                real=ds.tempfile.TemporaryFile;count=0
                def temp(*args,**kwargs):
                    nonlocal count
                    count+=1
                    if count==(3 if failure=='stdin-file' else 1):raise OSError('synthetic constructor failure')
                    return real(*args,**kwargs)
                effect=temp if failure.endswith('file') else OSError('synthetic constructor failure')
                with patch.object(*seam,side_effect=effect),patch.object(ds.subprocess,'Popen') as launch,self.assertRaises(OSError):
                    owner.module_exec(remove,dict(timeoutMs=180000))
                launch.assert_not_called();self.assert_no_intent(owner)

    def test_bounded_validation_and_default_idle_deadline_precede_callback(self):
        with tempfile.TemporaryDirectory() as out:
            owner=self.owner(out);called=[]
            with patch.object(ds.subprocess,'Popen') as launch:
                for kwargs in (dict(seconds=180),dict(seconds=True),dict(seconds=float('nan')),dict(cap=0),dict(cap=1<<26)):
                    with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                        owner.command('invalid',['/bin/true'],before_spawn=lambda:called.append(True),**kwargs)
                launch.assert_not_called()
            self.assertEqual(called,[])

    def test_process_creation_or_lost_closure_retains_unknown_and_owned_cleanup(self):
        remove='apk del '+' '.join("'"+n+"'" for n in uninstall.ORDER)
        for where in ('creation','running'):
            with self.subTest(where=where),tempfile.TemporaryDirectory() as out:
                owner=self.owner(out);owner.snapshot_id='synthetic';owner.history_owned={}
                error=OSError('synthetic '+where+' unknown')
                with self.transport(owner,launch_error=error if where=='creation' else None,poll_error=error if where=='running' else None),self.assertRaises(OSError):
                    owner.module_exec(remove,dict(timeoutMs=180000))
                self.assertTrue(owner.applied);self.assertTrue(owner.uninstall_pending);self.assertTrue(owner.uninstall_attempted)
                self.assertFalse(owner.row['ordinaryUninstall']['journal'][-1]['closed'])
                self.assertTrue(owner.row['commands'][-1]['cleanup']['stopped'])
                with patch.object(idle.IdleSession,'close') as original_close,self.assertRaises(ValueError):owner.close()
                original_close.assert_not_called()


class CompiledCarrierTests(unittest.TestCase):
    setUp=prior.UninstallCompiledBridgeTests.setUp
    tearDown=prior.UninstallCompiledBridgeTests.tearDown
    provider_pins=prior.UninstallCompiledBridgeTests.provider_pins
    owner=CarrierTests.owner
    transport=CarrierTests.transport

    def test_all_generated_requests_use_real_idle_timed_bounded_carrier(self):
        replies=self.replies['fullFeatureProtocol'];removed=False
        with tempfile.TemporaryDirectory(prefix='bm-real-carrier-') as out:
            owner=self.owner(out)
            owner.runtime_hashes=(self.prepared['outputs']['module.mjs']['sha256'],self.prepared['outputs']['host.mjs']['sha256'],os.environ['UNINSTALL_RUNTIME_SHA256'])
            def maps(value):
                paths={line.split(maxsplit=5)[5] for line in value.splitlines() if len(line.split(maxsplit=5))==6 and line.split(maxsplit=5)[5].startswith('/')}
                self.assertEqual(paths,{p['path'] for p in self.providers})
            owner.runtime_maps=maps
            def answer(intent):
                nonlocal removed
                command=intent['command'];kind=intent['kind']
                if command==uninstall.BOOTSTRAP:return dict(code=0,stderr='',stdout=replies['bootstrapAbsent' if removed else 'bootstrap'])
                if command in replies.get('readCommands',{}):return replies['readCommands'][command]
                if command==uninstall.NATIVE_QUERY:return replies['native']
                if kind=='snapshot':return replies['snapshot']
                if kind=='remove':
                    removed=True
                    return dict(code=0,stderr='',stdout='SYNTHETIC local removal\n'+'\n'.join(n+'.pre-deinstall' for n in ('bm-wanbind','bm-pppoe-pool','bm-agent')))
                method=shlex.split(command)[4]
                return replies['readMethods'].get(method,replies['readiness'])
            with self.transport(owner,answer) as calls:
                result=uninstall.module_pipe(owner,self.argv,Path(out)/'module',5)
            self.assertTrue(result['complete']);self.assertEqual(result['job']['state'],'done')
            self.assertEqual(len(calls),17)
            self.assertEqual([r['timeoutMs'] for r in calls if r['command'].startswith('apk del ')],[180000])
            self.assertTrue(all(r['timeoutMs']<=120000 for r in calls if not r['command'].startswith('apk del ')))
            self.assertFalse(owner.uninstall_pending);self.assertTrue(owner.uninstall_removed)
            self.assertTrue(all(r['cleanup']['stopped'] for r in owner.row['commands']))
            self.assertTrue(owner.row['ordinaryUninstall']['module']['cleanup']['stopped'])
            record=os.environ.get('UNINSTALL_CARRIER_RECORDS')
            if record:Path(record).write_text(json.dumps(dict(complete=True,requests=calls,commands=owner.row['commands'],module=owner.row['ordinaryUninstall']['module'],replyScope=replies['replyScope'],VMContacted=False),indent=2)+'\n')
