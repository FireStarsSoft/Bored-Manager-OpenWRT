"""Actual thin CLI/core and original codec/DS APIs; external process leaves controlled."""
import ast
import copy
import hashlib
import inspect
import json
import os
import pathlib
import stat
import tempfile
import types
import unittest
from unittest import mock

import decision_session as ds
import diagnose_retirement_bookkeeping as tool
import resource_observer
import test_command_resources as resource_tests
import transport_clients as codec


def full_plan(count=1000):
    slots={str(i):dict(opaque=dict(index=i,values=[i,'retained'])) for i in range(1,count+1)}
    return dict(schema=1,phase='ready-retirement-plan',complete=True,context=dict(opaque='all original context'),
        clients=slots,identities=dict(old={k:dict(index=int(k)) for k in slots},
        fresh={k:dict(index=int(k)) for k in slots},affected=[count]),markerPins={},tree={},scope='serializer fixture only')


class RetirementBookkeepingTests(unittest.TestCase):
    def bundle(self):
        root=pathlib.Path(__file__).parent
        scope=dict(pathlib=pathlib,os=os,stat=stat,hashlib=hashlib,MAX_BYTES=32 << 20)
        for name,names in [('vm_boot.py',{'regular_file'}),('host_underlay.py',{'path_no_links','read_file'})]:
            tool.selected((root/name).read_bytes(),names,scope,root/name)
        save=dict(json=json,os=os)
        tool.selected((root/'rig_runner.py').read_bytes(),{'save_json'},save,root/'rig_runner.py')
        self.guards=[]
        return dict(codec=codec,ds=ds,observer=resource_observer,read_file=scope['read_file'],
            save_json=save['save_json'],guard=lambda:self.guards.append('guard'),manifest=dict(sha256='f'*64))

    def args(self, directory, counts=None, count=1000):
        root=pathlib.Path(directory);out=root/'out';out.mkdir()
        path=root/'plan.json';raw=codec.retirement_plan_encode(full_plan(count));path.write_bytes(raw)
        return types.SimpleNamespace(out=out,plan=path,plan_sha256=hashlib.sha256(raw).hexdigest(),
                                     iterations=[1,10,100] if counts is None else counts)

    def test_actual_codec_decodes_full1000_once_then_all111_guard_and_bookkeeping_iterations(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory);bundle=self.bundle();original=codec.retirement_plan_decode
            with mock.patch.object(codec,'retirement_plan_decode',wraps=original) as decode:
                report=tool.worker(args,bundle)
            self.assertEqual(decode.call_count,1);self.assertEqual(report['fullPlanDecodes'],1)
            self.assertEqual(report['planSlots'],1000)
            self.assertEqual([(r['iterations'],r['completed']) for r in report['groups']],[(1,1),(10,10),(100,100)])
            self.assertEqual(len(self.guards),112) #111measurements plus independent source closing.
            self.assertTrue(report['sourceClosingEqual']);self.assertTrue(report['planClosingEqual'])
            self.assertIsNone(report['historicalTerminationCause'])

    def test_actual_captured_source_loader_and_original_helper_globals_execute_before_diagnosis(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);source=root/'source';(source/'rig').mkdir(parents=True)
            manifest={}
            for name in ('transport_clients.py','host_underlay.py','vm_boot.py','decision_session.py','resource_observer.py','rig_runner.py'):
                body=(pathlib.Path(__file__).parent/name).read_bytes();(source/'rig'/name).write_bytes(body)
                manifest['rig/'+name]=hashlib.sha256(body).hexdigest()
            path=root/'source-hashes.json';raw=json.dumps(manifest).encode();path.write_bytes(raw)
            with mock.patch.object(os,'O_NOFOLLOW',getattr(os,'O_NOFOLLOW',0),create=True),mock.patch.object(os,'O_NONBLOCK',getattr(os,'O_NONBLOCK',0),create=True):
                bundle=tool.source_bundle(source,path,hashlib.sha256(raw).hexdigest())
                self.assertEqual(bundle['guard'](),bundle['opening'])
                self.assertEqual(set(bundle['opening']),set(manifest))
                self.assertEqual(inspect.signature(bundle['ds'].bounded_command),inspect.signature(ds.bounded_command))
                plan=full_plan();encoded=bundle['codec'].retirement_plan_encode(plan)
                self.assertEqual(bundle['codec'].retirement_plan_decode(encoded),plan)
                path.write_bytes(b'changed manifest attachment')
                with self.assertRaisesRegex(ValueError,'manifest native/body drift'):bundle['guard']()

    def test_input_hash_refuses_before_any_decode_and_small_or1001_derivative_is_not_a1000_diagnosis(self):
        with mock.patch.object(codec,'retirement_plan_decode',side_effect=AssertionError('decode must not run')):
            with self.assertRaisesRegex(ValueError,'CLOSED plan SHA'):tool.decode_full_plan(b'{}','0'*64,codec)
        for count in (1,1001):
            raw=codec.retirement_plan_encode(full_plan(count))
            with self.subTest(count=count),self.assertRaisesRegex(ValueError,'full original1000'):
                tool.decode_full_plan(raw,hashlib.sha256(raw).hexdigest(),codec)

    def test_invalid_iteration_domain_refuses_without_guard_or_copy(self):
        bundle=self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            writer=tool.Writer(directory,bundle,1024)
            for counts in ([],[True],[0],[1000],[10,1],[1,1]):
                with self.subTest(counts=counts),self.assertRaisesRegex(ValueError,'iteration counts'):
                    tool.measure(full_plan(),counts,bundle,dict(groups=[]),writer)
            self.assertEqual(self.guards,[])

    def test_original_source_guard_actual_private_files_refuses_extra_bytecode_and_body_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);source=root/'source';(source/'rig').mkdir(parents=True);path=source/'rig/one.py';path.write_bytes(b'# frozen\n')
            manifest={'rig/one.py':hashlib.sha256(path.read_bytes()).hexdigest()}
            # Windows has no nofollow/nonblock constants; production Linux values
            # and actual kernel qualification are not claimed by this HOST fixture.
            with mock.patch.object(os,'O_NOFOLLOW',getattr(os,'O_NOFOLLOW',0),create=True),mock.patch.object(os,'O_NONBLOCK',getattr(os,'O_NONBLOCK',0),create=True):
                opening=codec._retirement_sources(source,manifest)
                self.assertEqual(codec._retirement_sources(source,manifest),opening)
                extra=source/'rig/unmanifested.pyc';extra.write_bytes(b'bytecode')
                with self.assertRaisesRegex(ValueError,'full rig membership/no bytecode or package extras'):codec._retirement_sources(source,manifest)
                extra.unlink();path.write_bytes(b'# changed\n')
                with self.assertRaisesRegex(ValueError,'source full body/FD closing'):codec._retirement_sources(source,manifest)

    def test_failed_guard_preserves_completed_prefix_and_actual_independent_source_plan_closing(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[10]);bundle=self.bundle();calls=[]
            def guard():
                calls.append(1)
                if len(calls)==3:raise TimeoutError('controlled guard refusal')
            bundle['guard']=guard
            with self.assertRaisesRegex(TimeoutError,'controlled guard refusal'):tool.worker(args,bundle)
            report=json.loads((args.out/'worker-result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertEqual(report['groups'][0]['completed'],2)
            self.assertEqual(len(calls),4);self.assertTrue(report['sourceClosingEqual']);self.assertTrue(report['planClosingEqual'])
            self.assertEqual(report['active'],dict(group=10,iteration=3,stage='source-guard'))

    def test_plan_closing_native_body_change_is_not_accepted_after_successful_iterations(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[1]);bundle=self.bundle();calls=[]
            def guard():
                calls.append(1)
                if len(calls)==2:args.plan.write_bytes(b'changed closed body')
            bundle['guard']=guard
            with self.assertRaisesRegex(ValueError,'worker closing refused'):tool.worker(args,bundle)
            report=json.loads((args.out/'worker-result.json').read_bytes())
            self.assertFalse(report['planClosingEqual']);self.assertTrue(report['sourceClosingEqual'])
            self.assertFalse(report['complete']);self.assertEqual(report['groups'][0]['completed'],1)

    def test_opening_plan_read_failure_keeps_equality_unknown_and_runs_source_closing(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[1]);bundle=self.bundle();reader=bundle['read_file'];plan_reads=[]
            def read(path,cap):
                if pathlib.Path(path)==args.plan:
                    plan_reads.append(path)
                    raise OSError('controlled opening plan failure')
                return reader(path,cap)
            bundle['read_file']=read
            with self.assertRaisesRegex(OSError,'controlled opening plan failure'):
                tool.worker(args,bundle)
            report=json.loads((args.out/'worker-result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertEqual(report['fullPlanDecodes'],0)
            self.assertEqual(report['errors'],['OSError: controlled opening plan failure'])
            self.assertIsNone(report['planClosingEqual'])
            self.assertEqual(report['planClosingUnavailable'],'opening plan identity unavailable')
            self.assertTrue(report['sourceClosingEqual']);self.assertEqual(self.guards,['guard'])
            self.assertEqual(len(plan_reads),1);self.assertEqual(report['closingErrors'],[])

    def test_writer_enforces_real_serializer_perfile_and_cumulative_before_any_second_write(self):
        bundle=self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            value=dict(opaque='retained');size=len(codec._retirement_json_bounded(value,tool.PER_ARTIFACT))
            writer=tool.Writer(directory,bundle,size)
            writer.write('one.json',value)
            with self.assertRaisesRegex(ValueError,'aggregate'):writer.write('two.json',value)
            self.assertFalse((pathlib.Path(directory)/'two.json').exists())
            with self.assertRaises(ValueError):writer.write('../unsafe.json',{})
            with mock.patch.object(tool,'PER_ARTIFACT',32),self.assertRaises(ValueError):
                tool.Writer(directory,bundle,1024).write('large.json',dict(opaque='x'*100))

    def test_supervisor_executes_actual_qualified_DS_signature_and_native_record_on_success(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[1]);bundle=self.bundle();tool.worker(args,bundle)
            caller=resource_tests.CommandResourcesTests()
            with caller.leaf(duration=.02) as (leaf,child):
                report=tool.supervise(args,bundle,['/exact/owned/child'])
            self.assertTrue(report['complete']);self.assertEqual(report['command']['exit'],0)
            self.assertEqual(leaf['waits'],1);self.assertEqual(report['worker']['fullPlanDecodes'],1)
            self.assertEqual(report['command']['resourceTelemetry']['termination']['nativeReturnCode'],0)
            inspect.signature(ds.bounded_command).bind(['/exact/owned/child'],timeout=90,stdout_cap=16384,stderr_cap=16384,
                record={},on_record=lambda r:None,out_dir=args.out,label='bookkeeping',aggregate_cap=32768,resource_telemetry=True)

    def test_supervisor_nonzero_missing_worker_and_failed_source_closing_never_claim_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[1]);bundle=self.bundle()
            bundle['guard']=mock.Mock(side_effect=ValueError('controlled final source drift'))
            with resource_tests.CommandResourcesTests().leaf(code=7,duration=.02) as (leaf,child):
                report=tool.supervise(args,bundle,['/exact/owned/child'])
            self.assertFalse(report['complete']);self.assertIn('exit 7',report['errors'][0])
            self.assertEqual(report['command']['exit'],7);self.assertEqual(leaf['waits'],1)
            self.assertFalse(report['sourceClosingEqual']);self.assertEqual(bundle['guard'].call_count,1)
            self.assertEqual(len(report['closingErrors']),2);self.assertIsNone(report['worker'])

    def test_worker_and_supervisor_publication_failures_preserve_original_primary_and_secondary(self):
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[1]);bundle=self.bundle();bundle['guard']=mock.Mock(side_effect=ValueError('original guard error'))
            original=tool.Writer.write
            def publish(writer,name,value):
                if name=='worker-result.json':raise OSError('controlled final publication')
                return original(writer,name,value)
            with mock.patch.object(tool.Writer,'write',new=publish),self.assertRaisesRegex(ValueError,'original guard error') as caught:
                tool.worker(args,bundle)
            self.assertTrue(any('worker final publication failed' in n for n in caught.exception.__notes__))
        with tempfile.TemporaryDirectory() as directory:
            args=self.args(directory,[1]);bundle=self.bundle()
            def publish(writer,name,value):
                if name=='result.json':raise OSError('controlled final publication')
                return original(writer,name,value)
            with resource_tests.CommandResourcesTests().leaf(code=7,duration=.02),mock.patch.object(tool.Writer,'write',new=publish),self.assertRaisesRegex(ValueError,'exit 7') as caught:
                tool.supervise(args,bundle,['/exact/owned/child'])
            self.assertTrue(any('supervisor final publication failed' in n for n in caught.exception.__notes__))


if __name__ == '__main__':
    unittest.main()
