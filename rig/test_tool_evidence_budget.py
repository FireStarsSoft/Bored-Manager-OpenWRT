"""Actual evidence-limit consumers; no VM or network operations."""
import ast
import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

import host_underlay as hu
import lab_session
import topology_phase_budget as policy
import test_host_bridge_firewall as existing
h=existing.h
STRICT=dict(mode='strict',samples=110,intervalSeconds=32,minimumPasses=100)

class ToolEvidenceBudgetTests(unittest.TestCase):
    def test_derived_envelope_exact96_and_all_time_product_defaults_unchanged(self):
        for variant in ('multi','mixed'):
            b=policy.lifecycle_budget(variant,STRICT)
            self.assertEqual(b['toolEvidenceBytes'],96<<20)
            self.assertEqual(b['controllerCPUSeconds'],1800);self.assertEqual(b['controllerAddressSpaceBytes'],1<<30)
            self.assertEqual(b['reference']['hostEnable'],180);self.assertEqual(b['prepare']['candidateHOSTOpening'],1800)
            self.assertEqual(b['restore']['candidateHOSTClosing'],1800)
            self.assertEqual(b['wholeWindowSeconds'],27730 if variant=='multi' else 27130)
            for wrong in (None,True,32<<20,(96<<20)+1):
                q=copy.deepcopy(b);q['toolEvidenceBytes']=wrong
                with self.subTest(variant=variant,wrong=wrong),self.assertRaises(ValueError):policy.validated_lifecycle_budget(q)

    def test_real_read_keeps_legacy32_and_explicit96_refuses_before_spawn(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=hu.ReadCommands(tmp);old.bytes=32<<20
            with patch.object(hu.subprocess,'Popen') as spawn,self.assertRaises(ValueError):old.read('old-full',['forbidden'],16)
            spawn.assert_not_called();self.assertFalse(hasattr(old,'byte_limit'))
            new=hu.ReadCommands(tmp,byte_limit=96<<20);new.bytes=32<<20
            self.assertEqual(new.read('new-room',[sys.executable,'-c','print("[]")'],16),b'[]\n')
            self.assertEqual(new.bytes,(32<<20)+3);self.assertTrue(new.close()['stopped'])
            new.bytes=(96<<20)-hu.MAX_STDERR-16
            self.assertEqual(new.read('exact-reserve',[sys.executable,'-c','pass'],16),b'')
            new.bytes+=1
            with patch.object(hu.subprocess,'Popen') as spawn,self.assertRaises(ValueError):new.read('over-reserve',['forbidden'],16)
            spawn.assert_not_called();self.assertEqual(hu.MAX_BYTES,32<<20)

    def test_real_proc_read_keeps_full_body_and_own_aggregate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'observed';p.write_text('full proc-shaped bytes\n')
            old=hu.ReadCommands(tmp);old.bytes=32<<20
            with self.assertRaises(ValueError):old.proc_read('old-proc',p)
            new=hu.ReadCommands(tmp,byte_limit=96<<20);new.bytes=32<<20
            self.assertEqual(new.proc_read('new-proc',p),p.read_bytes());self.assertEqual(new.records[0]['stdout']['bytes'],len(p.read_bytes()))
            new.bytes=(96<<20)-256*1024+1
            with patch.object(hu,'read_text') as read,self.assertRaises(ValueError):new.proc_read('over-proc',p)
            read.assert_not_called()

    def test_invalid_explicit_limits_refuse_and_default_writer_stays32(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json'
            for wrong in (False,0,-1,1.5,(96<<20)+1):
                with self.subTest(wrong=wrong),self.assertRaises(ValueError):hu.ReadCommands(tmp,byte_limit=wrong)
                with self.assertRaises(ValueError):hu.save_report(p,{},maximum=wrong)
            with patch.object(hu,'MAX_BYTES',16),self.assertRaisesRegex(ValueError,'no truncated evidence'):hu.save_report(p,dict(x='x'*100))
            self.assertFalse(p.exists())
            hu.save_report(p,dict(unicode='中文'),maximum=128)
            self.assertEqual(json.loads(p.read_bytes()),dict(unicode='中文'))
            hu.save_report(p,dict(unicode='中文'),maximum=128,compact=True)
            self.assertEqual(json.loads(p.read_bytes()),dict(unicode='中文'))

    def test_actual_parent_save_is_uncapped_by_default_and_selected_cap_is_authoritative(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm=object.__new__(lab_session.LabSession);vm.out=pathlib.Path(tmp);vm.report=dict(x='x'*200)
            with patch.object(hu,'MAX_BYTES',16):vm.save()
            before=(vm.out/'result.json').read_bytes();self.assertEqual(json.loads(before),vm.report)
            vm.result_byte_limit=64
            with self.assertRaisesRegex(ValueError,'no truncated evidence'):vm.save()
            self.assertEqual((vm.out/'result.json').read_bytes(),before)
            vm.result_byte_limit=1024;vm.save();self.assertEqual(json.loads((vm.out/'result.json').read_bytes()),vm.report)
            vm.compact_result=True;vm.save();self.assertEqual(json.loads((vm.out/'result.json').read_bytes()),vm.report)

    def test_actual_candidate_projection_uses_one_limit_for_base_extras_and_peak(self):
        core=h.candidate_core(__import__('load_topology').topology('multi'))
        op=object.__new__(h.CandidateBridgeWindow);op.core=core;op.reader=types.SimpleNamespace(bytes=6822971,deadline=10000)
        op.samples=[{label:min(cap,65536) for label,cap in core.SNAPSHOT_READS}]
        op.census_cost=1467584;op.state_cost=1621956;op.guest_cost=74680
        op.census_seconds=5;op.state_seconds=1;op.guest_seconds=.01;op.snapshot_seconds=1
        op.transaction=dict(budgetPlans=[]);op.save=Mock()
        with patch.object(h.time,'monotonic',return_value=100):
            with self.assertRaisesRegex(ValueError,'reserves insufficient'):op.require_budget(13,6)
            self.assertFalse(op.transaction['budgetPlans'][-1]['sufficient'])
            op.byte_limit=96<<20;op.require_budget(13,6);plan=op.transaction['budgetPlans'][-1]
            self.assertTrue(plan['sufficient']);self.assertEqual(plan['capBytes'],96<<20)
            op.reader.bytes=96<<20
            with self.assertRaises(ValueError):op.require_budget(13,6)
        self.assertEqual(core.MAX_BYTES,32<<20);self.assertEqual(hu.MAX_BYTES,32<<20)

    def test_actual_candidate_writer_consumes_selected_limit_without_changing_reference(self):
        op=object.__new__(h.CandidateBridgeWindow);op.out=pathlib.Path('/unused');op.report={}
        with patch.object(h,'save_report') as save:
            op.save();self.assertEqual(save.call_args.kwargs,dict(maximum=32<<20))
            op.byte_limit=96<<20;op.save();self.assertEqual(save.call_args.kwargs,dict(maximum=96<<20))
        self.assertEqual(h.MAX_BYTES,32<<20)

    def test_actual_parent_factory_binds_limit_only_for_validated_opt_in(self):
        tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes());main=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='_main')
        starts=[i for i,n in enumerate(main.body) if isinstance(n,ast.Assign) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='LabSession']
        self.assertEqual(len(starts),1);nodes=main.body[starts[0]:starts[0]+3]
        self.assertIsInstance(nodes[1],ast.If)
        for budget in (None,policy.lifecycle_budget('multi',STRICT)):
            vm=types.SimpleNamespace(save=Mock());factory=Mock(return_value=vm)
            env=dict(LabSession=factory,profile={},out=pathlib.Path('/unused'),report={},lifecycle=budget)
            exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-parent-evidence-binding','exec'),env)
            self.assertEqual(getattr(vm,'result_byte_limit',None),None if budget is None else 96<<20)
            vm.save.assert_called_once_with()

if __name__=='__main__':unittest.main()
