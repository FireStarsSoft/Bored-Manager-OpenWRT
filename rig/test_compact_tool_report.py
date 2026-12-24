"""Explicit compact parent contract; no private caller or VM dependencies."""
import ast
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import Mock,patch
import host_underlay as hu
import lab_session
from rig_runner import save_json

def selection():
    tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='tool_report_selection']
    assert len(nodes)==1
    scope={};exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-public-selection','exec'),scope)
    return scope['tool_report_selection']

class CompactToolReportTests(unittest.TestCase):
    def test_default_pretty_and_existing_compact_keep_original_writer_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json';value={'中文':['é','😀',True,None]}
            for compact in (False,True):
                save_json(p,value,compact=compact);before=p.read_bytes()
                hu.save_report(p,value,compact=compact)
                self.assertEqual(p.read_bytes(),before)
                with patch.object(hu,'save_json') as original:
                    hu.save_report(p,value,compact=compact)
                original.assert_called_once_with(p,value,compact=compact)

    def test_one_shot_requires_explicit_boolean_compact_and96_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json'
            for kwargs in (dict(one_shot=1),dict(one_shot=None),dict(one_shot=True),dict(one_shot=True,compact=True),
                dict(one_shot=True,compact=True,maximum=64),dict(one_shot=True,compact=False,maximum=96<<20)):
                with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):hu.save_report(p,{},**kwargs)
            self.assertFalse(p.exists())

    def test_actual_one_shot_calls_native_dumps_once_and_preserves_full_tree(self):
        value={'text':'中😀','order':{'b':2,'a':1},'failed':False}
        expected=(json.dumps(value,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode()
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json';original=json.dumps
            with patch.object(hu.json,'dumps',wraps=original) as encode,patch.object(hu,'save_json') as legacy:
                hu.save_report(p,value,compact=True,one_shot=True,maximum=96<<20)
            self.assertEqual(encode.call_count,1);legacy.assert_not_called()
            self.assertEqual(p.read_bytes(),expected);self.assertEqual(json.loads(expected),value)

    def test_encoded_utf8_size_including_lf_is_checked_before_publication(self):
        value={'x':'😀中文'};expected=(json.dumps(value,separators=(',',':'),ensure_ascii=False)+'\n').encode()
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json';p.write_bytes(b'prior\n')
            with patch.object(hu,'MAX_TOOL_EVIDENCE_BYTES',len(expected)):
                hu.save_report(p,value,compact=True,one_shot=True,maximum=len(expected))
            self.assertEqual(p.read_bytes(),expected)
            with patch.object(hu,'MAX_TOOL_EVIDENCE_BYTES',len(expected)-1),self.assertRaisesRegex(ValueError,'no truncated evidence'):
                hu.save_report(p,value,compact=True,one_shot=True,maximum=len(expected)-1)
            self.assertEqual(p.read_bytes(),expected);self.assertFalse(p.with_suffix('.tmp').exists())

    def test_memory_nonfinite_and_encoding_failure_never_replace_prior(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json';p.write_bytes(b'prior\n')
            with patch.object(hu.json,'dumps',side_effect=MemoryError('bounded memory refusal')):
                with self.assertRaises(MemoryError):hu.save_report(p,{},compact=True,one_shot=True,maximum=96<<20)
            for value in ({'bad':float('nan')},{'bad':'\ud800'}):
                with self.assertRaises((ValueError,UnicodeError)):hu.save_report(p,value,compact=True,one_shot=True,maximum=96<<20)
            self.assertEqual(p.read_bytes(),b'prior\n');self.assertFalse(p.with_suffix('.tmp').exists())

    def test_atomic_write_fsync_replace_and_foreign_temporary_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'result.json';p.write_bytes(b'prior\n')
            for name in ('write','fsync','replace'):
                with patch.object(hu.os,name,side_effect=OSError('original '+name)),self.assertRaisesRegex(OSError,'original '+name):
                    hu.save_report(p,{},compact=True,one_shot=True,maximum=96<<20)
                self.assertEqual(p.read_bytes(),b'prior\n');self.assertFalse(p.with_suffix('.tmp').exists())
            p.with_suffix('.tmp').write_bytes(b'foreign')
            with self.assertRaises(FileExistsError):hu.save_report(p,{},compact=True,one_shot=True,maximum=96<<20)
            self.assertEqual(p.with_suffix('.tmp').read_bytes(),b'foreign');self.assertEqual(p.read_bytes(),b'prior\n')

    def test_parent_selection_is_explicit_and_legacy_none_remains_uncapped_pretty(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm=object.__new__(lab_session.LabSession);vm.out=pathlib.Path(tmp);vm.report={'x':'x'*64}
            with patch.object(hu,'MAX_BYTES',16):vm.save()
            pretty=(vm.out/'result.json').read_bytes();self.assertIn(b'\n  ',pretty)
            vm.result_byte_limit=96<<20;vm.save();self.assertEqual((vm.out/'result.json').read_bytes(),pretty)
            vm.compact_tool_report=True;vm.save();compact=(vm.out/'result.json').read_bytes()
            self.assertNotEqual(compact,pretty);self.assertEqual(json.loads(compact),vm.report)

    def test_invalid_parent_flag_budget_or_foreign_publication_hook_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm=object.__new__(lab_session.LabSession);vm.out=pathlib.Path(tmp);vm.report={}
            for flag,limit in ((None,None),(1,96<<20),(True,None),(True,32<<20)):
                vm.compact_tool_report=flag;vm.result_byte_limit=limit
                with self.subTest(flag=flag,limit=limit),self.assertRaises(ValueError):vm.save()
            vm.compact_tool_report=True;vm.result_byte_limit=96<<20;vm._ordinary_arm_compact=object()
            with self.assertRaises(ValueError):vm.save()
            self.assertFalse((vm.out/'result.json').exists())

    def test_actual_public_selection_and_main_parent_binding_default_and_opt_in(self):
        choose=selection();self.assertEqual(choose(False,None),{})
        for flag,budget in ((True,None),(True,{}),(True,{'toolEvidenceBytes':32<<20}),(1,{'toolEvidenceBytes':96<<20})):
            with self.assertRaises(ValueError):choose(flag,budget)
        tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes());main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_main')
        starts=[i for i,n in enumerate(main.body) if isinstance(n,ast.Assign) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='LabSession']
        self.assertEqual(len(starts),1);nodes=main.body[starts[0]:starts[0]+3]
        for enabled in (False,True):
            report=choose(enabled,{'toolEvidenceBytes':96<<20});vm=type('VM',(),{'save':Mock()})()
            env=dict(LabSession=Mock(return_value=vm),profile={},out=pathlib.Path('/owned'),report=report,lifecycle={'toolEvidenceBytes':96<<20})
            exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-main-parent-codec','exec'),env)
            self.assertEqual(vm.compact_tool_report,enabled);self.assertEqual(vm.result_byte_limit,96<<20)

    def test_candidate_reference_and_per_read_limits_are_not_selected(self):
        body=pathlib.Path(__file__).with_name('host-bridge-firewall.py').read_text()
        self.assertNotIn('one_shot=',body);self.assertNotIn('compact_tool_report',body)
        self.assertEqual(hu.MAX_BYTES,32<<20);self.assertEqual(hu.MAX_TOOL_EVIDENCE_BYTES,96<<20)
        self.assertEqual(hu.READ_SECONDS,10);self.assertEqual(hu.MAX_READ,8<<20)

if __name__=='__main__':unittest.main()
