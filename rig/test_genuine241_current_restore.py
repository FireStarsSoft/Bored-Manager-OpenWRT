"""Finite genuine2.4.1 restore revision wiring; local tests are not VM proof."""
import copy
import json
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import package_idle_upgrade as idle
from test_package_idle_upgrade import (Genuine241ContractTests, Genuine241NativeTests,
    SupportedCurrentRev17Tests, UiPhaseTests, genuine241_build, genuine241_reply)


class Genuine241CurrentRestoreTests(unittest.TestCase):
    @staticmethod
    def current(revision):
        return SupportedCurrentRev17Tests.current() if revision==17 else UiPhaseTests().current()

    @staticmethod
    def args(revision):
        args=UiPhaseTests().ui_args();args.ui_phase=None;args.ui_password_file=None
        args.genuine241_manifest=args.genuine241_source_manifest='/private/pinned'
        args.before_revision=args.after_revision=revision;args.genuine241_functional=False
        return args

    @staticmethod
    def profile():
        return dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,
            rigRoot='/private/bm-upgrade-acceptance')

    def test_options_support_exact16_and17_restore_targets_and_refuse_unknown_or_mixed(self):
        with patch.object(idle,'load_profile',return_value=self.profile()),patch.object(idle.os,'geteuid',return_value=0,create=True):
            for revision in (16,17):
                args=self.args(revision)
                self.assertEqual(idle.validate_genuine241_options(args),self.profile())
                self.assertEqual(idle.genuine241_restore_revision(args),revision)
            for before,after in ((14,14),(18,18),(True,True),(16,17),(17,16)):
                args=self.args(17);args.before_revision=before;args.after_revision=after
                with self.subTest(before=before,after=after),self.assertRaisesRegex(ValueError,'restore target'):
                    idle.validate_genuine241_options(args)
            for key,value in (('after_build_sha256','b'*64),('inventory_only',True),('ui_phase','reinstall'),
                    ('genuine241_manifest',None),('legacy_luci_apk','foreign'),('wan',1)):
                args=self.args(17);setattr(args,key,value)
                with self.subTest(key=key),self.assertRaises(ValueError):idle.validate_genuine241_options(args)

    def construct(self,revision,old,new,legacy=None):
        args=self.args(revision)
        def original(owner,vm,lease,passed,old,new,tools,manifest_pin,manifest):
            owner.args=passed;owner.old=old;owner.new=new;owner.row={};owner.inputs=[]
        with patch.object(idle.IdleSession,'__init__',original):
            return idle.Genuine241Session(None,None,args,old,new,{}, {}, {},legacy=legacy or genuine241_build())

    def test_owner_binds_actual_six_package_context_and_preserves_genuine_legacy_refusals(self):
        for revision in (16,17):
            old=self.current(revision);owner=self.construct(revision,old,copy.deepcopy(old))
            self.assertIs(owner.old,old);self.assertFalse(owner.row['fullHistoricalAcceptance'])
            self.assertTrue(owner.row['originalCurrentRestoreRequired'])
            for change in (lambda v:v['report'].__setitem__('sha256','0'*64),
                    lambda v:v['packages'].pop('bm-native'),
                    lambda v:v['packages']['bm-pppoe-pool'].__setitem__('sha256','0'*64),
                    lambda v:v['packages']['bm-wanbind']['info'].__setitem__('version','foreign'),
                    lambda v:v['payload'].__setitem__('foreign',{})):
                new=copy.deepcopy(old);change(new)
                with self.subTest(revision=revision,change=change),self.assertRaises(ValueError):
                    self.construct(revision,old,new)
            legacy=genuine241_build();legacy['sourceProvenance']['manifest']['sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'frozen tag context'):
                self.construct(revision,old,copy.deepcopy(old),legacy)
        old=self.current(17)
        with self.assertRaisesRegex(ValueError,'requested revision differs'):
            self.construct(16,old,copy.deepcopy(old))

    def test_generated_state_uses_actual_supported_apk_revision_without_changing_legacy_gate(self):
        for revision in (16,17):
            current=self.current(revision);before=copy.deepcopy(current)
            code=idle.genuine241_state_program(current,genuine241_build()).decode()
            self.assertEqual(code.count('agent.contractRev==='+str(revision)),1)
            self.assertEqual(code.count('function legacy241(value){'),1)
            self.assertIn("if(legacy)check(legacy241({agent:agent,pppoe:pool,binding:binding}),'legacy runtime ready')",code)
            self.assertIn("agent.native.rulesSafe===true&&agent.native.autoQualified===false",code)
            self.assertEqual(current,before)
        for revision in (14,18,True):
            current=self.current(17);current['readinessContext']['contractRevision']=revision
            with self.subTest(revision=revision),self.assertRaisesRegex(ValueError,'supported current restore revision'):
                idle.genuine241_state_program(current,genuine241_build())

    def test_candidate_phase_uses_selected_revision_and_keeps_functional_close_fence(self):
        for revision in (16,17):
            owner=Genuine241ContractTests.owner(self);owner.args=self.args(revision)
            owner.old=self.current(revision);owner.new=copy.deepcopy(owner.old)
            owner.stage_ready=owner.armed=True;owner.row={};owner.dynamic_intents={'new-first.log':{}}
            events=[];owner.provenance=lambda label:events.append(('source',label))
            owner.watchdog_check=lambda label:events.append(('watchdog',label))
            owner.command=lambda *args,**kwargs:b'new-install-complete\n'
            owner.prove_phase=lambda label,build,rev:events.append(('proof',label,build,rev))
            owner.schema_observation=lambda label:events.append(('schema',label))
            owner.retain_logs=lambda *args,**kwargs:None
            owner.apply_candidate('first')
            proof=next(e for e in events if e[0]=='proof')
            self.assertIs(proof[2],owner.new);self.assertEqual(proof[3],revision)
            owner.functional=SimpleNamespace(row=dict(restored=False,zeroLoadRestored=False))
            before=list(events)
            with self.assertRaisesRegex(ValueError,'functional cleanup'):owner.apply_candidate('first')
            self.assertEqual(events,before)

    def test_current17_failure_undo_restores_exact_original_current_and_refuses_unknown_close(self):
        owner=Genuine241ContractTests.owner(self);owner.args=self.args(17)
        owner.old=self.current(17);owner.new=copy.deepcopy(owner.old)
        owner.created=owner.armed=owner.arm_attempted=owner.applied=True;owner.directory={};owner.watchdog={}
        owner.normal_undo_attempted=False;owner.row={};events=[];owner.deadline=123;owner.cleanup_deadline=456
        owner.normal_undo_epoch=lambda:events.append('current-epoch')
        owner.rollback_serial=lambda mode:events.append(('restore',mode,owner.old))
        owner.disarm=lambda:events.append('disarm');owner.close_kit=lambda:events.append('close-kit')
        owner.snapshot=lambda *a,**k:({},{});owner.correspondence=lambda label,wanted,census:events.append(('proof',wanted))
        owner.guard=lambda:None;owner.close()
        self.assertIs(events[1][2],owner.old);self.assertEqual(owner.old['readinessContext']['contractRevision'],17)
        self.assertNotIn(owner.legacy,[e[1] for e in events if isinstance(e,tuple) and e[0]=='proof'])
        self.assertEqual((owner.deadline,owner.cleanup_deadline),(123,456));self.assertTrue(owner.row['normalUndoComplete'])
        owner.normal_undo_attempted=False
        owner.normal_undo_epoch=lambda:(_ for _ in ()).throw(ValueError('unknown direct closure'))
        before=list(events)
        with self.assertRaisesRegex(ValueError,'unknown direct closure'):owner.close()
        self.assertEqual(events,before)

    def test_original_offline_dispatch_supports17_and_refuses_mismatched_restore_before_legacy_inspection(self):
        for requested in (16,17):
            with tempfile.TemporaryDirectory() as tmp:
                args=self.args(requested);args.plan=True;args.out=str(pathlib.Path(tmp)/'plan')
                old=self.current(17)
                with patch.object(idle,'frozen_source',return_value=({},{})),patch.object(idle,'tool_pins',return_value={}),\
                     patch.object(idle,'inspect_artifacts',side_effect=[old,copy.deepcopy(old)]),\
                     patch.object(idle,'inspect_genuine241',return_value=genuine241_build()) as legacy,\
                     patch.object(idle,'LabSession',side_effect=AssertionError('offline must not contact VM')):
                    code=idle.run_idle(args,self.profile(),genuine241=True)
                report=json.loads((pathlib.Path(args.out)/'result.json').read_text())
                if requested==17:
                    self.assertEqual(code,0);self.assertTrue(report['planReady']);legacy.assert_called_once()
                    self.assertEqual(report['readinessContexts']['before']['contractRevision'],17)
                    self.assertFalse(report['complete'])
                else:
                    self.assertEqual(code,1);legacy.assert_not_called()
                    self.assertTrue(any('requested revision differs' in e for e in report['errors']))


class Genuine241CurrentRestoreNativeTests(unittest.TestCase):
    runtime=Genuine241NativeTests.runtime
    native=Genuine241NativeTests.native

    def test_real_emitted_current_guard_accepts_only_selected16_or17_and_keeps_legacy_native_unknown(self):
        prefix=idle.GUARD.split('function fence(){',1)[0]+idle.LEGACY241_READY_CHECK
        for revision in (16,17):
            code=idle.genuine241_state_program(Genuine241CurrentRestoreTests.current(revision),genuine241_build()).decode()
            guard=next(line for line in code.splitlines() if line.startswith('let legacy=agent.release'))
            def run(value):
                values='let agent='+json.dumps(value['agent'])+',pool='+json.dumps(value['pppoe'])+',binding='+json.dumps(value['binding'])+';'
                return self.native((prefix+values+guard+"print('checked\\n');").encode())
            current=dict(agent=dict(release='3.0.0',apiVersion=4,contractRev=revision,backend='ucode',
                native=dict(rulesSafe=True,autoQualified=False)),pppoe={},binding={})
            got=run(current);self.assertEqual(got.returncode,0,got.stderr)
            for change in (lambda v:v['agent'].__setitem__('contractRev',17 if revision==16 else 16),
                    lambda v:v['agent'].__setitem__('contractRev',18),
                    lambda v:v['agent'].__setitem__('contractRev',True),
                    lambda v:v['agent']['native'].__setitem__('rulesSafe',False),
                    lambda v:v['agent']['native'].__setitem__('autoQualified',True)):
                changed=copy.deepcopy(current);change(changed);got=run(changed)
                self.assertEqual(got.returncode,254,got.stderr);self.assertIn(b'current runtime contract/safety',got.stderr)
            legacy=genuine241_reply();got=run(legacy);self.assertEqual(got.returncode,0,got.stderr)
            self.assertNotIn('native',legacy['agent']);self.assertNotIn('backend',legacy['agent'])
            legacy['binding']['apiVersion']=3;got=run(legacy)
            self.assertEqual(got.returncode,254,got.stderr);self.assertIn(b'genuine2.4.1 zero binding inventory',got.stderr)
