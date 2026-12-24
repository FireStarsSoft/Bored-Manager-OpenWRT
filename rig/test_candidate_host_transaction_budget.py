"""Candidate-only transaction policies; no live HOST or VM operations."""
import ast
import copy
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import topology_phase_budget as policy
import test_host_bridge_firewall as original
import test_multi_reference_rig as public

h = original.h
STRICT = dict(mode='strict', samples=110, intervalSeconds=32, minimumPasses=100)


class CandidateTransactionBudgetTests(unittest.TestCase):
    def tearDown(self):
        policy.reset_phase()

    def window(self, root, variant='multi', selected=True, whole=40000.0):
        op = object.__new__(h.CandidateBridgeWindow)
        op.out = pathlib.Path(root)
        op.core = h.candidate_core(__import__('load_topology').topology(variant))
        op.report = {}; op.save = Mock()
        op.lifecycle_budget = policy.lifecycle_budget(variant, STRICT) if selected else None
        op.whole_deadline = whole if selected else None
        return op

    def test_exact_derived_both_phase_and_whole_request_budgets(self):
        for variant in ('multi', 'mixed'):
            b = policy.lifecycle_budget(variant, STRICT)
            self.assertEqual(b['prepare']['candidateHOSTOpening'], 1800)
            self.assertEqual(b['restore']['candidateHOSTClosing'], 1800)
            self.assertEqual(b['reference']['hostEnable'], 180)
            self.assertEqual(b['controllerCPUSeconds'], 1800)
            self.assertEqual(b['phaseSeconds']['prepare'], sum(b['prepare'].values()))
            self.assertEqual(b['phaseSeconds']['restore'], sum(b['restore'].values()))
            self.assertEqual(b['windowsCallerSeconds'], b['wholeWindowSeconds']+120)
            self.assertEqual(policy.validated_lifecycle_budget(b), b)
            for section, key in [('prepare','candidateHOSTOpening'), ('restore','candidateHOSTClosing')]:
                wrong = copy.deepcopy(b); wrong[section][key] = 180
                with self.subTest(variant=variant, section=section), self.assertRaises(ValueError):
                    policy.validated_lifecycle_budget(wrong)

    def test_actual_constructor_refuses_malformed_or_expired_opt_in_before_core(self):
        class ReachedCore(Exception): pass
        args = (None,)*11
        with patch.object(h,'scale_profile'), patch.object(h.os,'geteuid',return_value=0,create=True), patch.object(h.time,'monotonic',return_value=100), patch.object(h,'candidate_core',side_effect=ReachedCore) as core:
            b = policy.lifecycle_budget('multi',STRICT)
            for kwargs in [dict(lifecycle_budget={}), dict(lifecycle_budget=b,whole_deadline=None),
                           dict(lifecycle_budget=b,whole_deadline=99), dict(lifecycle_budget=b,whole_deadline=True),
                           dict(lifecycle_budget=b,whole_deadline=float('nan')), dict(whole_deadline=1000)]:
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    h.CandidateBridgeWindow(*args,**kwargs)
            core.assert_not_called()
            for kwargs in [{}, dict(lifecycle_budget=b,whole_deadline=100+b['wholeWindowSeconds'])]:
                with self.assertRaises(ReachedCore):h.CandidateBridgeWindow(*args,**kwargs)

    def test_actual_begin_legacy_keeps180_and_opt_in_both_variants_get1800(self):
        clock = [100.0]
        with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]), tempfile.TemporaryDirectory() as tmp:
            legacy = self.window(pathlib.Path(tmp)/'legacy',selected=False);legacy.out.mkdir()
            legacy.begin('opening')
            self.assertEqual(legacy.reader.deadline,280)
            self.assertNotIn('readerBudget',legacy.transaction)
            self.assertEqual(legacy.reader.records,[])
            for variant in ('multi','mixed'):
                op = self.window(pathlib.Path(tmp)/variant,variant);op.out.mkdir()
                with policy.Phase('prepare',2000,clock=lambda:clock[0]):
                    op.begin('opening')
                    self.assertEqual(op.reader.deadline,1900)
                    self.assertEqual(op.transaction['readerBudget']['policySeconds'],1800)
                    self.assertEqual(op.transaction['readerBudget']['phase'],'prepare')
                    self.assertFalse(op.transaction['complete'])

    def test_expired_undersized_and_wrong_phase_refuse_before_reader_or_directory(self):
        clock = [100.0]
        with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]), tempfile.TemporaryDirectory() as tmp:
            for kind in ('none','short','expired','wrong','whole'):
                op=self.window(pathlib.Path(tmp)/kind,whole=1899 if kind=='whole' else 40000);op.out.mkdir()
                scope=None
                if kind!='none':
                    scope=policy.Phase('restore' if kind=='wrong' else 'prepare',1799 if kind=='short' else 2000,clock=lambda:clock[0]);scope.__enter__()
                    if kind=='expired':clock[0]=2101
                try:
                    with self.subTest(kind=kind),patch.object(op.core,'Commands') as reader,self.assertRaises((ValueError,TimeoutError)):
                        op.begin('opening')
                    reader.assert_not_called();self.assertFalse((op.out/'opening').exists())
                finally:
                    if scope is not None:scope.close(False)
                    clock[0]=100

    def test_reader_deadline_is_clamped_without_extending_live_phase_or_whole(self):
        clock=[100.0]
        with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),tempfile.TemporaryDirectory() as tmp:
            op=self.window(tmp,whole=1900)
            with policy.Phase('prepare',1800,clock=lambda:clock[0]) as phase:
                original_deadline=phase.deadline
                op.begin('opening')
                self.assertEqual(op.reader.deadline,min(1900,phase.deadline,op.whole_deadline))
                self.assertEqual(phase.deadline,original_deadline)
                clock[0]=1900
                with patch.object(subprocess,'Popen') as spawn,self.assertRaisesRegex(ValueError,'deadline reached before read'):
                    op.reader.read('next-ns-pids',['/usr/sbin/ip','netns','pids','bmr-t1c0454'],16384)
                spawn.assert_not_called();self.assertEqual(op.reader.records,[])
                clock[0]=100.0

    def test_expired_opening_does_not_block_independent_reserved_restore_or_forge_complete(self):
        clock=[100.0]
        with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),tempfile.TemporaryDirectory() as tmp:
            op=self.window(tmp)
            prepare=policy.Phase('prepare',2000,clock=lambda:clock[0]);prepare.__enter__();op.begin('opening')
            opening=op.transaction;clock[0]=2200;prepare.close(False)
            self.assertFalse(opening['complete'])
            with policy.Phase('restore',2000,clock=lambda:clock[0]):
                op.begin('closing')
                self.assertEqual(op.reader.started,2200);self.assertEqual(op.reader.deadline,4000)
                self.assertFalse(op.transaction['complete']);self.assertFalse(opening['complete'])
                self.assertEqual(op.report['opening'],opening)

    def test_actual_parent_constructor_and_admit_consume_same_derived_budget(self):
        tree=ast.parse(pathlib.Path(__file__).with_name('topology-window.py').read_bytes())
        mains=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_main']
        self.assertEqual(len(mains),1);main=mains[0]
        branches=[n for n in ast.walk(main) if isinstance(n,ast.If) and isinstance(n.test,ast.Attribute) and n.test.attr=='shared_host_bridge_approved' and any(isinstance(call,ast.Call) and isinstance(call.func,ast.Subscript) and isinstance(call.func.value,ast.Name) and call.func.value.id=='CANDIDATE_FIREWALL' and isinstance(call.func.slice,ast.Constant) and call.func.slice.value=='CandidateBridgeWindow' for call in ast.walk(n))]
        self.assertEqual(len(branches),1);branch=branches[0]
        for variant in ('multi','mixed'):
            b=policy.lifecycle_budget(variant,STRICT);clock=[100.0];window=Mock();factory=Mock(return_value=window)
            report={};vm=Mock();args=Mock(reference_whole_deadline_monotonic=100+b['wholeWindowSeconds'])
            scope=dict(args=args,lifecycle=b,profile='profile',plan='plan',host='host',clients='clients',before='before',lock=3,vm=vm,
                private=pathlib.Path('/fixture'),sticky_guard=Mock(),reader='reader',proof_paths={},report=report,
                CANDIDATE_FIREWALL={'CandidateBridgeWindow':factory},active_phase=policy.active_phase)
            with policy.Phase('prepare',b['phaseSeconds']['prepare'],clock=lambda:clock[0]) as phase:
                phase.admit=Mock(wraps=phase.admit)
                exec(compile(ast.Module(body=branch.body,type_ignores=[]),'actual-parent-candidate-permit','exec'),scope)
                self.assertEqual(factory.call_args.kwargs,dict(lifecycle_budget=b,whole_deadline=args.reference_whole_deadline_monotonic))
                phase.admit.assert_called_once_with(1800);window.enable.assert_called_once_with()

    def test_reference_owner_retains180_and_exact_inverse_with_new_derived_whole(self):
        contract=original.ReferenceBridgeWindowTests('test_enable_real_journal_and_original_reverse_inverse_under_held_lease')
        budget=policy.lifecycle_budget('multi',STRICT)
        with contract.window() as (old,events,state,ops,clock,guard):
            whole=clock[0]+budget['wholeWindowSeconds']
            deadline=h.reference_deadline(whole,lifecycle_budget=budget)
            self.assertEqual(deadline,clock[0]+2365)
            window=h.ReferenceBridgeWindow(old.profile,old.directory.parent/'new-derived',old.forwarding_pin['path'],
                old.lease,guard,approved=True,deadline=deadline,whole_deadline=whole,lifecycle_budget=budget)
            original_filter=copy.deepcopy(state['filter'])
            window.enable();window.restore(oracle_closed=True)
            self.assertTrue(window.report['complete']);self.assertTrue(window.report['restored'])
            self.assertFalse(window.report['active']);self.assertEqual(state['filter'],original_filter)
            self.assertTrue(all(op.reader.deadline<=clock[0]+180 for op in ops))

    def test_actual_public_parser_rejects_old_totals_and_reports_recomputed_policy(self):
        b=policy.lifecycle_budget('multi',STRICT)
        options=['--measure-samples','110','--interval-seconds','32','--minimum-passes','100',
            '--reference-host-bridge-approved','--reference-whole-deadline-monotonic',str(__import__('time').monotonic()+b['wholeWindowSeconds']),
            '--lifecycle-budget-json',__import__('json').dumps(b)]
        got=public.public_plan(self,options)
        self.assertEqual(got['lifecycleBudget'],b)
        old=copy.deepcopy(b);old['prepare']['candidateHOSTOpening']=180;old['restore']['candidateHOSTClosing']=180
        options[-1]=__import__('json').dumps(old)
        with self.assertRaises(SystemExit):public.public_plan(self,options)


if __name__=='__main__':unittest.main()
