"""Opt-in CLI routing/closure tests; no live hooks, source tracing or VM."""
import contextlib
import copy
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_owner as owner
import notify_ordinary_receivers as receivers
import notify_ordinary_capture as composite
import notify_source_capture as source
from lab_session import LabSession

RIG=Path(__file__).parent


class AllReceiverCliTests(unittest.TestCase):
    def tool(self):return runpy.run_path(str(RIG/'measure-notify-vm.py'))['main']

    def args(self,root,extra=(),*,port=2223):
        profile=root/'profile.json';profile.write_text(json.dumps(dict(schema=1,role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=port,rigRoot=str(root/'bm-upgrade-acceptance'))))
        return ['--profile',str(profile),'--out',str(root/'out'),'--mode','ordinary-actor','--maintenance','--actor-all-receivers',*extra]

    def pinned_tracer(self):
        return patch.multiple(source,verified_binary=lambda p:Path(p),read_file=lambda *a:(b'binary',dict(path='retained-strace',bytes=6,sha256=source.BINARY_SHA256)))

    def test_conflicts_refuse_before_input_reads_output_or_lease(self):
        cases=[['--mode',mode] for mode in ('passive','reconnect','backlog')]
        cases += [['--actor-preflight'],['--actor-preflight','--actor-subscriber-census'],
                  ['--actor-inspect-kit','/tmp/bm-rig-transition-123']]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);main=self.tool()
                with patch.dict(main.__globals__,receiver_source=lambda:self.fail('invalid flags read source'),target_lock=lambda *a:self.fail('invalid flags took lease')),patch.object(owner,'audit_input',side_effect=AssertionError('invalid flags read audit')),self.assertRaises(SystemExit):
                    main(self.args(root,['--plan',*flags]))
                self.assertFalse((root/'out').exists())

    def test_upgrade_exact_target_and_reviewed_mutation_audit_remain_mandatory(self):
        for port,plan in ((2222,True),(2223,False)):
            with self.subTest(port=port,plan=plan),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                with self.assertRaises((SystemExit,ValueError)):self.tool()(self.args(root,['--plan'] if plan else [],port=port))
                self.assertFalse((root/'out').exists())

    def test_offline_plan_pins_this_candidate_and_never_dispatches(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool()
            with patch.object(owner,'run_owner',side_effect=AssertionError('plan ran actor')),patch.object(receivers,'run_with_receivers',side_effect=AssertionError('plan ran lifecycle')),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('plan took lease')):
                self.assertEqual(main(self.args(root,['--plan'])),0)
            row=json.loads((root/'out/result.json').read_text())
            self.assertTrue(row['planReady']);self.assertFalse(row['applied']);self.assertTrue(row['allReceiversRequested'])
            self.assertEqual(row['receiverSource']['path'],str(RIG.parent))
            self.assertEqual(row['receiverSource']['manifest']['sha256'],main.__globals__['fingerprint'](RIG.parent.parent/'source-hashes.json'))
            self.assert_unqualified(row)

    def assert_unqualified(self,row):
        for name in ('measurementComplete','acceptance','liveReady','calibrated','globalNotifyAccepted','current500Wan1000LanAccepted','sourceComplete','peerSocketQualified','exclusiveWriterQualified','liveProfileQualified','physicalJoint8MiBCap'):
            self.assertIs(row[name],False,name)
        self.assertTrue(all(value is None for value in row['metrics'].values()))

    def actual(self,root,*,with_source=False,fault=None):
        main=self.tool();seen=[];audit={'reviewed':True};audit_pin={'path':'reviewed-audit','sha256':'a'*64};token=object();calls={'owner':0,'lifecycle':0}
        @contextlib.contextmanager
        def lease(profile):seen.append('lease');yield 42;seen.append('released')
        def make(current,tracer):seen.append(('source-factory',current,str(tracer)));return token
        def run(vm,fd,**kw):
            seen.append(('receivers',fd));self.assertEqual(fd,42);self.assertIs(kw['audit'],audit);self.assertIs(kw['audit_pin'],audit_pin)
            self.assertEqual(kw['source'],RIG.parent);self.assertEqual(kw['manifest_sha'],main.__globals__['fingerprint'](RIG.parent.parent/'source-hashes.json'))
            if with_source:self.assertIs(kw['inner_factory']('actual-owner'),token)
            else:self.assertIsNone(kw['inner_factory'])
            capture=dict(complete=True,collectionComplete=True,censored=False,ownedChildClosed=True,collectorWindowCoveredUp=True,
                jointRaw=dict(complete=True),receivers=dict(selectedCohort={role:{'completedFixtureUpFolds':{}} for role in ('agent','pppoe','wanbind')}))
            lifecycle=dict(complete=True,restored=True,namespaceClosed=True,sourceInputsUnchanged=True,
                closingRaw=dict(complete=True),watchdog=dict(stopped=True,disarmed=True))
            row=dict(complete=True,restored=True,cleanup=dict(complete=True),protocol=dict(complete=True),collector=dict(complete=True),threeReceiverCapture=capture,
                ordinaryCapture=dict(complete=True,collectionComplete=True,cleanup=dict(complete=True)))
            if fault=='collector':capture['complete']=False
            elif fault=='censored':capture['censored']=True
            elif fault=='window':capture['collectorWindowCoveredUp']=False
            elif fault=='joint':capture['jointRaw']['complete']=False
            elif fault=='cohort':del capture['receivers']['selectedCohort']['agent']
            elif fault=='lifecycle':lifecycle['complete']=False
            elif fault=='namespace':lifecycle['namespaceClosed']=False
            elif fault=='watchdog':lifecycle['watchdog']['disarmed']=False
            elif fault=='closingRaw':lifecycle['closingRaw']['complete']=False
            elif fault=='normalUndo':row['cleanup']['complete']=False
            elif fault=='source':row['ordinaryCapture']['complete']=False
            elif fault=='pre-collector':
                row.update(complete=False,error='ValueError: subscriber paired reader refused: memory read cap')
            vm.report.update(ordinaryActor=row,ordinaryReceivers=lifecycle)
            def guard(kind):
                calls[kind]+=1;seen.append(kind+'-guard')
                if fault==kind+'-guard' and calls[kind]==2:raise ValueError('after publication '+kind+' drift')
            if fault=='raise':raise ValueError('lifecycle failed after retaining rows')
            return SimpleNamespace(guard=lambda:guard('owner'),collector=(None if fault=='pre-collector' else
                SimpleNamespace(lifecycle=SimpleNamespace(guard=lambda:guard('lifecycle')))))
        flags=['--actor-hotplug-audit','audit','--actor-hotplug-audit-sha256','a'*64]
        if with_source:flags+=['--actor-source-tracer','retained-strace']
        with self.pinned_tracer(),patch.object(owner,'audit_input',return_value=(audit,audit_pin)),patch.object(owner,'run_owner',side_effect=AssertionError('opt-in bypassed lifecycle')),patch.object(receivers,'run_with_receivers',side_effect=run),patch.object(composite,'OrdinaryCapture',side_effect=make),patch.dict(main.__globals__,target_lock=lease,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),seen

    def test_explicit_lifecycle_receives_same_lease_audit_source_and_no_default_owner_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen=self.actual(Path(directory));self.assertEqual(code,0)
            self.assertEqual(seen[1],('receivers',42));self.assertEqual(seen[-1],'released')
            for name in ('complete','actorQualified','collectionComplete','receiverCollectionComplete','receiverCohortComplete','receiverNormalUndoComplete'):self.assertIs(row[name],True,name)
            self.assertNotIn('sourceCaptureRequested',row);self.assert_unqualified(row)

    def test_source_combo_wraps_existing_capture_as_inner_factory_and_stays_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen=self.actual(Path(directory),with_source=True);self.assertEqual(code,0)
            self.assertIn(('source-factory','actual-owner','retained-strace'),seen);self.assertTrue(row['sourceCollectionComplete']);self.assertTrue(row['ptraceDiagnostic']);self.assertFalse(row['tracedLatencyPerformanceAcceptance']);self.assert_unqualified(row)

    def test_collection_cohort_and_normal_undo_cannot_borrow_owner_or_inner_success(self):
        for fault in ('collector','censored','window','joint','cohort','lifecycle','namespace','watchdog','closingRaw','normalUndo','source','raise'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                code,row,seen=self.actual(Path(directory),with_source=fault=='source',fault=fault)
                self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['actorQualified']);self.assertFalse(row['collectionComplete']);self.assert_unqualified(row);self.assertEqual(seen[-1],'released')

    def test_owner_and_lifecycle_after_publication_guards_demote_and_retain_optimistic_file(self):
        for fault in ('owner-guard','lifecycle-guard'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);code,row,seen=self.actual(root,fault=fault)
                self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertIn('publicationError',row)
                for name in ('receiverCollectionComplete','receiverCohortComplete','receiverNormalUndoComplete'):self.assertFalse(row[name])
                self.assertFalse(row['ordinaryActor']['threeReceiverCapture']['complete']);self.assertTrue(row['ordinaryActor']['threeReceiverCapture']['censored']);self.assertFalse(row['ordinaryReceivers']['complete']);self.assertTrue((root/'out/unclosed-result.json').is_file());self.assert_unqualified(row)

    def test_refused_before_collector_preserves_primary_without_none_lifecycle_publication_error(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen=self.actual(Path(directory),fault='pre-collector')
            self.assertEqual(code,1)
            self.assertEqual(row['error'],'ValueError: subscriber paired reader refused: memory read cap')
            self.assertNotIn('publicationError',row)
            self.assertFalse(row['complete']);self.assertFalse(row['actorQualified'])
            self.assertFalse(row['collectionComplete']);self.assert_unqualified(row)
            self.assertNotIn('lifecycle-guard',seen)
            self.assertEqual(seen[-1],'released')

    def test_after_replace_publication_failure_demotes_all_receiver_and_source_collection(self):
        original=LabSession.save;seen=[]
        def save(vm):
            original(vm);seen.append(copy.deepcopy(vm.report))
            if len(seen)==1:raise OSError('after optimistic publication')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with patch.object(LabSession,'save',save):code,row,events=self.actual(root,with_source=True)
            self.assertEqual(code,1);self.assertTrue(seen[0]['complete']);self.assertFalse(seen[-1]['complete']);self.assertFalse(row['sourceCollectionComplete']);self.assertFalse(row['ordinaryActor']['ordinaryCapture']['complete']);self.assertTrue((root/'out/unclosed-result.json').is_file())

    def test_frozen_source_manifest_missing_or_wrong_body_refuses_before_output(self):
        for fault in ('missing','body'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);main=self.tool();candidate=root/'candidate';rig=candidate/'source/rig';rig.mkdir(parents=True)
                if fault=='body':(candidate/'source-hashes.json').write_text('{}')
                with patch.dict(main.__globals__,RIG=rig),self.assertRaises((OSError,ValueError)):
                    main(self.args(root,['--plan']))
                self.assertFalse((root/'out').exists())

    def test_plan_after_publication_manifest_drift_demotes_plan_and_preserves_prior_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool();real=main.__globals__['receiver_source'];calls=[]
            def read():
                path,pin=real();calls.append(1)
                if len(calls)>=3:pin={**pin,'sha256':'0'*64}
                return path,pin
            with patch.dict(main.__globals__,receiver_source=read):code=main(self.args(root,['--plan']))
            row=json.loads((root/'out/result.json').read_text());self.assertEqual(code,1);self.assertFalse(row['planReady']);self.assertFalse(row['complete']);self.assertTrue((root/'out/unclosed-result.json').is_file());self.assert_unqualified(row)


if __name__=='__main__':unittest.main()
