"""Actual bounded command paths; only process/proc/resource leaves controlled."""
import contextlib
import copy
import os
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

import decision_session as ds
from resource_observer import process_identity, process_cpu


class CommandResourcesTests(unittest.TestCase):
    @contextlib.contextmanager
    def leaf(self, *, code=0, duration=1.1, missing=False, drift=False, launch_error=False,
             state='S', closing_state=None, status_state=None, missing_memory=False,
             duplicate_memory=False, closing_drift=False, raw_status=None):
        clock=types.SimpleNamespace(at=10.)
        resource=types.SimpleNamespace(RUSAGE_CHILDREN=-1,
            getrusage=lambda unused:types.SimpleNamespace(ru_utime=clock.at/10,ru_stime=clock.at/20,ru_maxrss=2048))
        controls=dict(clock=clock,kills=[],procReads=[],waits=0,spawns=0,polls=[])
        child=types.SimpleNamespace(pid=777,returncode=None)
        def poll():
            controls['polls'].append(clock.at)
            if clock.at>=10+duration:child.returncode=code
            return child.returncode
        def wait(timeout):
            controls['waits']+=1
            if child.returncode is None:child.returncode=-9
            return child.returncode
        child.poll=poll;child.wait=wait
        def spawn(argv,**kwargs):
            controls['spawns']+=1
            if launch_error:raise OSError('controlled launch refusal')
            kwargs['stdout'].write(b'owned output\n');kwargs['stdout'].flush()
            return child
        def proc(path,cap):
            controls['procReads'].append((clock.at,path.name,cap))
            if missing:raise FileNotFoundError('controlled missing owned proc')
            if path.name=='stat':
                closing=sum(name=='stat' for unused,name,unusedcap in controls['procReads'])%2==0
                words=['0']*23;words[0]=closing_state if closing and closing_state is not None else state;words[11]=str(int(clock.at*100));words[12]=str(int(clock.at*10));words[19]=str(999 if drift and clock.at>=11 or closing and closing_drift else 12345)
                return '777 (owned child) '+' '.join(words)
            if path.name=='status':
                if raw_status is not None:return raw_status
                status='Name:\towned\n'+('State:\t'+status_state+' (controlled)\n' if status_state is not None else '')
                if not missing_memory:status+='VmRSS:\t1024 kB\nVmHWM:\t2048 kB\n'
                if duplicate_memory:status+='VmRSS:\t2048 kB\nVmRSS:\t4096 kB\n'
                return status
            if path.name=='limits':return 'Limit Soft Limit Hard Limit Units\nMax cpu time 75 75 seconds\n'
            raise AssertionError('unknown proc leaf')
        posix=types.SimpleNamespace(name='posix',fstat=os.fstat,sysconf=lambda name:100,
            killpg=lambda pid,sig:controls['kills'].append((pid,sig)))
        observer=types.SimpleNamespace(process_identity=process_identity,process_cpu=process_cpu)
        with mock.patch.object(ds,'os',posix), mock.patch.object(ds,'signal',types.SimpleNamespace(SIGKILL=9)), \
             mock.patch.object(ds.subprocess,'Popen',side_effect=spawn), \
             mock.patch.object(ds.time,'monotonic',side_effect=lambda:clock.at), \
             mock.patch.object(ds.time,'sleep',side_effect=lambda seconds:setattr(clock,'at',clock.at+seconds)), \
             mock.patch.object(ds._CommandResources,'_read',side_effect=proc), \
             mock.patch.dict(sys.modules,{'resource':resource,'resource_observer':observer}):
            yield controls,child

    def call(self, *, enabled=True, record=None, callback=None, timeout=2):
        record={} if record is None else record
        value=ds.bounded_command(['/exact/owned/child'],timeout=timeout,stdout_cap=1024,
            stderr_cap=1024,record=record,on_record=callback,resource_telemetry=enabled)
        return value,record

    def test_success_retains_owned_identity_actual_sampled_cpu_memory_limits_and_wait(self):
        with self.leaf() as (leaf,child):value,record=self.call()
        r=record['resourceTelemetry'];self.assertEqual(value['stdout'],b'owned output\n')
        self.assertTrue(r['complete']);self.assertEqual(r['identity'],dict(pid=777,startTicks=12345))
        self.assertEqual(len(r['samples']),2);self.assertGreaterEqual(r['samples'][1]['monotonic']-r['samples'][0]['monotonic'],1)
        self.assertEqual(r['samples'][0]['VmRSSKiB'],1024);self.assertEqual(r['samples'][0]['VmHWMKiB'],2048)
        self.assertIn('75 75',r['samples'][0]['limits']);self.assertTrue(r['samples'][1]['CPUInterval']['read'])
        self.assertEqual(r['termination']['nativeReturnCode'],0);self.assertIsNone(r['termination']['signal'])
        self.assertEqual(leaf['waits'],1);self.assertIn('aggregate',r['childrenRusage']['scope'])

    def test_default_does_not_construct_telemetry_or_change_record_and_return_shape(self):
        with self.leaf(duration=.02),mock.patch.object(ds,'_CommandResources',side_effect=AssertionError('default used telemetry')):
            value,record=self.call(enabled=False)
        self.assertNotIn('resourceTelemetry',record)
        self.assertEqual(set(value),{'stdout','stderr','record'})
        self.assertEqual(record['cleanup'],dict(stopped=True,errors=[],pendingPid=None))

    def test_nonzero_and_native_signal_preserve_primary_and_exact_return(self):
        for code in (7,-15,-9):
            record={}
            with self.subTest(code=code),self.leaf(code=code),self.assertRaisesRegex(ValueError,'failed: exit '+str(code)):
                self.call(record=record)
            self.assertEqual(record['exit'],code);self.assertEqual(record['resourceTelemetry']['termination']['nativeReturnCode'],code)
            self.assertEqual(record['resourceTelemetry']['termination']['signal'],-code if code<0 else None)
            self.assertTrue(record['cleanup']['stopped'])

    def test_timeout_keeps_timeout_primary_and_actual_owned_kill_result(self):
        record={}
        with self.leaf(duration=99),self.assertRaises(TimeoutError):self.call(record=record,timeout=.2)
        self.assertTrue(record['error'].startswith('TimeoutError:'))
        self.assertEqual(record['exit'],-9);self.assertEqual(record['resourceTelemetry']['termination']['signal'],9)
        self.assertIn('cause is unknown',record['resourceTelemetry']['termination']['scope'])

    def test_missing_proc_is_explicit_unknown_without_later_pid_adoption(self):
        with self.leaf(missing=True) as (leaf,child):unused,record=self.call()
        r=record['resourceTelemetry'];self.assertFalse(r['complete']);self.assertIsNone(r['identity'])
        self.assertEqual(len(r['samples']),1);self.assertFalse(r['samples'][0]['read'])
        self.assertEqual(len(leaf['procReads']),1);self.assertEqual(record['exit'],0)

    def test_pid_start_drift_refuses_later_samples_and_keeps_opening_identity(self):
        with self.leaf(drift=True):unused,record=self.call()
        r=record['resourceTelemetry'];self.assertFalse(r['complete'])
        self.assertEqual(r['identity']['startTicks'],12345);self.assertIn('no process adoption',r['errors'][0])
        self.assertFalse(r['samples'][-1]['read'])

    def test_verified_owned_zombie_records_missing_memory_as_none_not_zero(self):
        for opening in ('Z','S'):
            with self.subTest(opening=opening),self.leaf(duration=.02,state=opening,closing_state='Z',status_state='Z',missing_memory=True):
                unused,record=self.call()
            r=record['resourceTelemetry'];self.assertTrue(r['complete'])
            sample=r['samples'][0];self.assertTrue(sample['read']);self.assertEqual(sample['processState'],'Z')
            self.assertIsNone(sample['VmRSSKiB']);self.assertIsNone(sample['VmHWMKiB'])
            self.assertIn('not zero',sample['memoryUnavailableReason']);self.assertIn('75 75',sample['limits'])
            self.assertEqual(process_identity(sample['closingStat']),(777,12345))
            self.assertEqual(r['termination']['nativeReturnCode'],0)
            self.assertEqual(record['cleanup'],dict(stopped=True,errors=[],pendingPid=None))

    def test_live_or_conflicting_state_missing_memory_remains_unread(self):
        for closing,status in (('S','S'),('Z','S'),('S','Z'),('Z',None)):
            with self.subTest(closing=closing,status=status),self.leaf(duration=.02,closing_state=closing,status_state=status,missing_memory=True):
                unused,record=self.call()
            r=record['resourceTelemetry'];self.assertFalse(r['complete'])
            self.assertIn('owned VmRSS unread',r['errors'][0]);self.assertFalse(r['samples'][0]['read'])
            self.assertNotIn('VmRSSKiB',r['samples'][0])

    def test_zombie_duplicate_memory_is_not_reclassified_as_unavailable(self):
        with self.leaf(duration=.02,state='Z',closing_state='Z',status_state='Z',missing_memory=True,duplicate_memory=True):
            unused,record=self.call()
        r=record['resourceTelemetry'];self.assertFalse(r['complete'])
        self.assertIn('owned VmRSS unread',r['errors'][0]);self.assertFalse(r['samples'][0]['read'])

    def test_zombie_closing_identity_drift_still_refuses_adoption(self):
        with self.leaf(duration=.02,state='Z',closing_state='Z',status_state='Z',missing_memory=True,closing_drift=True):
            unused,record=self.call()
        r=record['resourceTelemetry'];self.assertFalse(r['complete'])
        self.assertIn('owned PID/start closing drift',r['errors'][0]);self.assertEqual(r['identity']['startTicks'],12345)
        self.assertFalse(r['samples'][0]['read']);self.assertNotIn('VmRSSKiB',r['samples'][0])

    def test_malformed_or_mixed_duplicate_fields_are_not_kernel_absence(self):
        statuses=[
            'State:\tZ (zombie)\nVmRSS:\tunread kB\n',
            'State:\tZ (zombie)\nVmRSS :\t1024 kB\n',
            'State:\tZ (zombie)\nVmRSS:\t1024 kB\nVmRSS:\tunread kB\n',
            'State:\tZ (zombie)\nVmRSS:\t1024 kB\nVmHWM:\tunread kB\n',
            'State:\tZ (zombie)\nVmRSS:\n1024 kB\n',
            'State:\tZ (zombie)\nState:\tunread\n',
            'State:\nZ (malformed)\n',
            'State:\tZ (zombie)\nState Z (malformed)\n',
            'State:\tZ (zombie)\nState:\tZ (duplicate)\n',
        ]
        for status in statuses:
            with self.subTest(status=status),self.leaf(duration=.02,state='Z',closing_state='Z',raw_status=status):
                unused,record=self.call()
            r=record['resourceTelemetry'];self.assertFalse(r['complete'])
            self.assertFalse(r['samples'][0]['read']);self.assertTrue(r['errors'])
            self.assertNotIn('memoryUnavailableReason',r['samples'][0])

    def test_failed_launch_retains_no_child_unknown_and_original_error(self):
        record={}
        with self.leaf(launch_error=True),self.assertRaisesRegex(OSError,'launch refusal'):self.call(record=record)
        self.assertIsNone(record['exit']);self.assertFalse(record['resourceTelemetry']['complete'])
        self.assertEqual(record['resourceTelemetry']['samples'],[])

    def test_telemetry_finally_failure_is_secondary_to_nonzero_command(self):
        record={}
        with self.leaf(code=7),mock.patch.object(ds._CommandResources,'finish',side_effect=RuntimeError('controlled final read')):
            with self.assertRaisesRegex(ValueError,'failed: exit 7') as caught:self.call(record=record)
        self.assertIn('resource telemetry finalization failed',caught.exception.__notes__[-1])
        self.assertFalse(record['resourceTelemetry']['complete']);self.assertIn('RuntimeError',record['resourceTelemetry']['finalizationError'])

    def test_telemetry_finally_failure_on_success_is_not_silently_accepted(self):
        record={}
        with self.leaf(),mock.patch.object(ds._CommandResources,'finish',side_effect=RuntimeError('controlled final read')):
            with self.assertRaisesRegex(RuntimeError,'controlled final read'):self.call(record=record)
        self.assertTrue(record['cleanup']['stopped']);self.assertFalse(record['resourceTelemetry']['complete'])

    def test_final_journal_failure_preserves_primary_and_complete_native_record(self):
        record={}
        def publish(value):
            if value['state']=='finished':raise RuntimeError('controlled publication failure')
        with self.leaf(code=7),self.assertRaisesRegex(ValueError,'failed: exit 7') as caught:self.call(record=record,callback=publish)
        self.assertTrue(record['resourceTelemetry']['complete']);self.assertEqual(record['exit'],7)
        self.assertTrue(any('journal finalization failed' in n for n in caught.exception.__notes__))

    def test_telemetry_budget_is_bounded_and_unknown_is_not_success(self):
        with self.leaf(),mock.patch.object(ds._CommandResources,'MAX_BYTES',1):unused,record=self.call()
        r=record['resourceTelemetry'];self.assertTrue(r['truncated']);self.assertFalse(r['complete'])
        self.assertEqual(r['retainedSampleBytes'],0);self.assertEqual(record['exit'],0)

    def test_optin_argument_requires_explicit_bool_before_any_spawn(self):
        for bad in (None,0,1,'yes',{}):
            with self.subTest(value=bad),self.leaf() as (leaf,child),self.assertRaisesRegex(ValueError,'explicit bool'):
                self.call(enabled=bad)
            self.assertIsNone(child.returncode)
            self.assertEqual(leaf['spawns'],0)

    def test_initialization_failure_proves_no_child_and_preserves_publication_secondary(self):
        record={}
        def publish(value):
            if value['state']=='not-spawned':raise RuntimeError('controlled init publication')
        with self.leaf() as (leaf,child),mock.patch.object(ds,'_CommandResources',side_effect=ImportError('controlled resource initialization')):
            with self.assertRaisesRegex(ImportError,'resource initialization') as caught:self.call(record=record,callback=publish)
        self.assertEqual(leaf['spawns'],0);self.assertEqual(record['state'],'not-spawned')
        self.assertFalse(record['resourceTelemetry']['childCreated']);self.assertFalse(record['resourceTelemetry']['complete'])
        self.assertIn('initialization publication failed',caught.exception.__notes__[-1])

    def test_aggregate_rusage_unread_is_explicit_and_never_main_only_zero(self):
        with self.leaf(),mock.patch.object(ds._CommandResources,'_usage',return_value=dict(read=False,error='controlled rusage unavailable')):
            unused,record=self.call()
        r=record['resourceTelemetry'];self.assertFalse(r['complete'])
        self.assertFalse(r['childrenRusage']['before']['read']);self.assertFalse(r['childrenRusage']['after']['read'])
        self.assertNotIn('deltaCPUSeconds',r['childrenRusage']);self.assertEqual(record['exit'],0)



    def test_delayed_opening_observation_never_starts_a_fresh_timeout_budget(self):
        for location in ('proc','publication'):
            record={}
            with self.subTest(location=location),self.leaf(duration=99) as (leaf,child):
                original_read=ds._CommandResources._read;delayed=[]
                def slow_read(path,cap):
                    if not delayed:
                        delayed.append(True);leaf['clock'].at+=1
                    return original_read(path,cap)
                def publish(value):
                    if location=='publication' and value['state']=='running':leaf['clock'].at+=1
                context=mock.patch.object(ds._CommandResources,'_read',side_effect=slow_read) if location=='proc' else contextlib.nullcontext()
                with context,self.assertRaises(TimeoutError):self.call(record=record,timeout=.2,callback=publish)
                self.assertAlmostEqual(record['resourceTelemetry']['commandDeadlineMonotonic'],10.2)
                self.assertAlmostEqual(leaf['clock'].at,11.)
                self.assertEqual(leaf['polls'],[]);self.assertEqual(leaf['waits'],1)
                self.assertEqual(record['exit'],-9);self.assertTrue(record['cleanup']['stopped'])
                self.assertIn('may delay detection',record['resourceTelemetry']['deadlineScope'])

    def test_delayed_loop_sample_rechecks_original_deadline_before_poll_or_wait(self):
        record={}
        with self.leaf(duration=99) as (leaf,child):
            original_read=ds._CommandResources._read;delayed=[]
            def slow_read(path,cap):
                if leaf['clock'].at>=11 and not delayed:
                    delayed.append(leaf['clock'].at);leaf['clock'].at+=.5
                return original_read(path,cap)
            with mock.patch.object(ds._CommandResources,'_read',side_effect=slow_read),self.assertRaises(TimeoutError):
                self.call(record=record,timeout=1.2)
            self.assertEqual(len(delayed),1);self.assertLess(delayed[0],11.2)
            self.assertAlmostEqual(leaf['clock'].at,delayed[0]+.5)
            self.assertTrue(all(value<delayed[0] for value in leaf['polls']))
            self.assertAlmostEqual(record['resourceTelemetry']['commandDeadlineMonotonic'],11.2)
            self.assertEqual(leaf['waits'],1);self.assertEqual(record['exit'],-9)
            self.assertTrue(record['cleanup']['stopped'])

if __name__=='__main__':unittest.main()
