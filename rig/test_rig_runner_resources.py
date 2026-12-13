"""Local owned-Popen telemetry fixtures; no inventory, VM or network access."""
import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import decision_session as ds
import lab_session
import rig_runner as runner


class ExecuteResourcesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='rig-execute-local-')
        self.out = pathlib.Path(self.directory.name)
        self.children = []
        self.calls = []

    def tearDown(self):
        try:
            for child in self.children:
                self.assertIsNotNone(child.poll(), 'owned local child remains pending')
            (self.out/'owned-closure.json').write_text(json.dumps(
                dict(children=[dict(pid=p.pid,exit=p.returncode) for p in self.children],
                     pending=None,VMCalls=0),indent=2)+'\n')
            retained=os.environ.get('BM_EXECUTE_CASES')
            if retained:
                shutil.copytree(self.out,pathlib.Path(retained)/self._testMethodName)
        finally:
            self.directory.cleanup()

    def call(self, code, *, enabled=True, timeout=3, callback=None, **extra):
        number=len(self.calls); report={}
        output=self.out/(str(number)+'.stdout');error=self.out/(str(number)+'.stderr')
        def started(child):
            self.children.append(child)
            if callback is not None:callback(child)
        value=dict(code=None,error=None,report=report)
        self.calls.append(value)
        try:
            value['code']=runner.execute([sys.executable,'-I','-B','-c',code],output,error,
                timeout,'maintenance','scale',on_start=started,
                resource_telemetry=enabled,resource_record=report if enabled else None,**extra)
            return value
        except BaseException as failure:
            value['error']=dict(type=type(failure).__name__,message=str(failure))
            raise
        finally:
            (self.out/(str(number)+'.json')).write_text(json.dumps(value,indent=2)+'\n')

    def test_default_original_env_callback_wait_and_no_sampler(self):
        with mock.patch.object(ds,'_CommandResources',side_effect=AssertionError('default constructed telemetry')):
            value=self.call("import os;print(os.environ['RIG_TARGET']+'|'+os.environ['RIG_MODE'])",enabled=False)
        self.assertEqual(value['code'],0);self.assertEqual(value['report'],{})
        self.assertEqual((self.out/'0.stdout').read_bytes(),b'vm|maintenance\n')
        self.assertEqual(len(self.children),1)

    def test_real_exact_main_cpu_is_separate_from_waited_descendant_usage(self):
        burn="import time;end=time.monotonic()+.10\nwhile time.monotonic()<end:pass"
        code=("import subprocess,sys,time;subprocess.run([sys.executable,'-I','-B','-c',"+repr(burn)+"],check=True);"
              "end=time.monotonic()+.08\nwhile time.monotonic()<end:pass\ntime.sleep(1.05);print('owned main')")
        value=self.call(code)
        telemetry=value['report']['resourceTelemetry']
        self.assertEqual(value['code'],0);self.assertTrue(telemetry['complete'],telemetry)
        self.assertEqual(telemetry['identity']['pid'],self.children[0].pid)
        rows=[row for row in telemetry['samples'] if row['read']]
        self.assertGreaterEqual(len(rows),2)
        for row in rows:
            words=row['stat'].rsplit(')',1)[1].split()
            self.assertEqual(row['userTicks'],int(words[11]))
            self.assertEqual(row['systemTicks'],int(words[12]))
            self.assertEqual(row['startTicks'],telemetry['identity']['startTicks'])
        self.assertTrue(any(int(row['stat'].rsplit(')',1)[1].split()[13])>0 for row in rows))
        self.assertGreater(rows[-1]['userTicks']+rows[-1]['systemTicks'],0)
        self.assertIn('aggregate',telemetry['childrenRusage']['scope'])
        self.assertIn('not exact main-only',telemetry['childrenRusage']['scope'])
        self.assertIn('deltaCPUSeconds',telemetry['childrenRusage'])
        self.assertEqual(telemetry['sampleLimit'],1802);self.assertEqual(telemetry['byteLimit'],2<<20)

    def test_wnowait_final_attempt_precedes_original_wait_on_same_handle(self):
        events=[];native_exited=lab_session._spool_exited;native_sample=ds._CommandResources.sample
        native_popen=runner.subprocess.Popen
        def spawn(*args,**kwargs):
            child=native_popen(*args,**kwargs);native_wait=child.wait
            def wait(timeout=None):
                events.append(('wait',child.pid,child.returncode))
                return native_wait(timeout=timeout)
            child.wait=wait
            return child
        def exited(child):
            value=native_exited(child)
            if value:events.append(('exited',child.pid,child.returncode))
            return value
        def sample(sampler,child):
            events.append(('sample',child.pid,child.returncode))
            return native_sample(sampler,child)
        with mock.patch.object(runner.subprocess,'Popen',side_effect=spawn), \
                mock.patch.object(lab_session,'_spool_exited',side_effect=exited), \
                mock.patch.object(ds._CommandResources,'sample',autospec=True,side_effect=sample):
            value=self.call("import time;time.sleep(.08);print('done')")
        (self.out/'events.json').write_text(json.dumps(events,indent=2)+'\n')
        self.assertEqual(value['code'],0)
        terminal=next(index for index,row in enumerate(events) if row[0]=='exited')
        self.assertEqual(events[terminal+1][0],'sample')
        self.assertEqual(events[terminal+2][0],'wait')
        self.assertTrue(all(row[1]==self.children[0].pid for row in events))
        self.assertTrue(all(row[2] is None for row in events),'no sampler/observer reaped main')

    def test_native_nonzero_and_sigkill_keep_actual_return_and_unknown_cause(self):
        for code,expected in [('raise SystemExit(7)',7),
                ('import os,signal,time;time.sleep(.08);os.kill(os.getpid(),signal.SIGKILL)',-9)]:
            value=self.call(code)
            telemetry=value['report']['resourceTelemetry']
            self.assertEqual(value['code'],expected)
            self.assertEqual(telemetry['termination']['nativeReturnCode'],expected)
            self.assertEqual(telemetry['termination']['signal'],9 if expected<0 else None)
            self.assertIn('cause is unknown',telemetry['termination']['scope'])
            self.assertEqual(telemetry['identity']['pid'],self.children[-1].pid)

    def test_original_timeout_stops_owned_group_and_retains_status(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.call('import time;time.sleep(30)',timeout=.08)
        telemetry=self.calls[-1]['report']['resourceTelemetry']
        self.assertIsNotNone(self.children[-1].returncode)
        self.assertEqual(telemetry['termination']['nativeReturnCode'],self.children[-1].returncode)
        self.assertLess(telemetry['lastSampleAgeSeconds'],2)

    def test_on_start_failure_keeps_original_exception_and_owned_cleanup(self):
        def refuse(child):raise ValueError('original callback refusal')
        with self.assertRaisesRegex(ValueError,'original callback refusal'):
            self.call('import time;time.sleep(30)',callback=refuse)
        self.assertIsNotNone(self.children[-1].returncode)
        self.assertFalse(self.calls[-1]['report']['resourceTelemetry']['complete'])
        with mock.patch.object(ds,'_CommandResources',side_effect=AssertionError('default used telemetry')):
            with self.assertRaisesRegex(ValueError,'original callback refusal'):
                self.call('import time;time.sleep(30)',callback=refuse,enabled=False)
        self.assertEqual(self.calls[-1]['report'],{})

    def test_missing_proc_is_unknown_without_changing_business_exit(self):
        with mock.patch.object(ds._CommandResources,'_read',side_effect=FileNotFoundError('controlled missing proc')):
            value=self.call('import time;time.sleep(.06)')
        telemetry=value['report']['resourceTelemetry']
        self.assertEqual(value['code'],0);self.assertFalse(telemetry['complete'])
        self.assertIsNone(telemetry['identity']);self.assertFalse(telemetry['samples'][0]['read'])

    def test_same_pid_start_drift_refuses_sampling_without_adoption(self):
        native_read=ds._CommandResources._read;stat_reads=[]
        def read(path,cap):
            raw=native_read(path,cap)
            if path.name=='stat':
                stat_reads.append(raw)
                if len(stat_reads)==2:
                    prefix,tail=raw.rsplit(')',1);words=tail.split();words[19]=str(int(words[19])+1)
                    return prefix+') '+' '.join(words)
            return raw
        with mock.patch.object(ds._CommandResources,'_read',side_effect=read):
            value=self.call('import time;time.sleep(.06)')
        telemetry=value['report']['resourceTelemetry']
        self.assertEqual(value['code'],0);self.assertFalse(telemetry['complete'])
        self.assertEqual(telemetry['identity']['pid'],self.children[-1].pid)
        self.assertFalse(telemetry['samples'][0]['read'])
        self.assertTrue(any('closing drift' in error for error in telemetry['errors']))
        self.assertEqual(len(stat_reads),2,'no sampling of a later replacement')

    def test_original_sample_and_byte_caps_stop_observation_not_child(self):
        with mock.patch.object(ds._CommandResources,'MAX_BYTES',128):
            value=self.call('import time;time.sleep(.06)')
        telemetry=value['report']['resourceTelemetry']
        self.assertEqual(value['code'],0);self.assertTrue(telemetry['truncated'])
        self.assertFalse(telemetry['complete']);self.assertLessEqual(telemetry['retainedSampleBytes'],128)
        with mock.patch.object(ds._CommandResources,'MAX_SAMPLES',1):
            value=self.call('import time;time.sleep(1.08)')
        telemetry=value['report']['resourceTelemetry']
        self.assertEqual(value['code'],0);self.assertTrue(telemetry['truncated'])
        self.assertEqual(len(telemetry['samples']),1);self.assertFalse(telemetry['complete'])

    def test_opt_in_invalid_config_refuses_before_spawn(self):
        output=self.out/'never.stdout';error=self.out/'never.stderr'
        for args in [dict(resource_telemetry=1),dict(resource_telemetry=True),
                     dict(resource_telemetry=False,resource_record={}),
                     dict(resource_telemetry=True,resource_record=[],timeout=1),
                     dict(resource_telemetry=True,resource_record={},timeout=7201)]:
            call=dict(timeout=1,**{key:value for key,value in args.items() if key!='timeout'})
            call['timeout']=args.get('timeout',1)
            with self.subTest(args=args), mock.patch.object(runner.subprocess,'Popen') as popen, \
                    self.assertRaises(ValueError):
                runner.execute(['/never/launched'],output,error,mode='maintenance',role='scale',**call)
            popen.assert_not_called()
            self.assertFalse(output.exists());self.assertFalse(error.exists())

    def test_finalization_unknown_is_recorded_and_does_not_replace_original_callback(self):
        def refuse(child):raise ValueError('original primary')
        with mock.patch.object(ds._CommandResources,'finish',side_effect=OSError('controlled finalization unread')):
            with self.assertRaisesRegex(ValueError,'original primary'):
                self.call('import time;time.sleep(30)',callback=refuse)
        telemetry=self.calls[-1]['report']['resourceTelemetry']
        self.assertFalse(telemetry['complete']);self.assertIn('OSError',telemetry['finalizationError'])


if __name__=='__main__':unittest.main()
