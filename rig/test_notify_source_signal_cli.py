"""Standalone read-only signal probe routing; fakes prove integration only."""
import contextlib
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_owner as owner
import notify_source_signal as probe
from lab_session import LabSession
from test_notify_ordinary_capture_cli import OrdinarySourceCliTests


class SignalProbeOwnerTests(unittest.TestCase):
    def test_invalid_combinations_refuse_before_owner_construction(self):
        cases=[dict(signal_probe=1),dict(signal_probe=True)]
        cases += [dict(signal_probe=True,preflight_only=True,**kw) for kw in
            (dict(inspect_kit='x'),dict(normal_undo=('x','y')),dict(collector_factory=lambda x:None),
             dict(subscriber_census=True),dict(audit={}),dict(audit_pin={}))]
        for kw in cases:
            with self.subTest(kw=kw),patch.object(owner,'OrdinaryOwner',side_effect=AssertionError('constructed')),self.assertRaises(ValueError):
                owner.run_owner(None,42,**kw)

    def run_case(self,*,enabled=True,fault=None):
        events=[];saved=[];made=[]
        vm=SimpleNamespace()
        def save():
            events.append('save');saved.append(copy.deepcopy(made[0].row))
            if fault=='save' and len(saved)==2:raise OSError('after replace')
        vm.save=save
        class Fake:
            def __init__(self,*a):self.row=dict(complete=False);made.append(self)
            def preflight(self):
                events.append('preflight')
                if fault=='preflight':raise ValueError('preflight')
            def close(self):
                events.append('close');self.row['complete']=not self.row.get('error')
                self.row['cleanup']=dict(complete=fault!='close')
                if fault=='close':raise ValueError('close')
                vm.save()
            def guard(self):
                events.append('guard')
                if fault=='guard':raise ValueError('guard')
        def run(current):
            events.append('probe')
            row=dict(complete=fault not in ('probe-false','probe-raises'),collectionComplete=True,trampolineQualified=fault!='probe-false',
                     legs=[dict(variant='direct',rawPins={'stdout':'retained-red'})])
            current.row['sourceSignalProbe']=row
            if fault=='probe-raises':raise ValueError('probe')
            if fault=='probe-missing':current.row.pop('sourceSignalProbe')
            return row
        kwargs=dict(preflight_only=True)
        if enabled:kwargs['signal_probe']=True
        with patch.object(owner,'OrdinaryOwner',Fake),patch.object(probe,'run_probe',side_effect=run) as call:
            if fault in ('guard','save'):
                with self.assertRaises((ValueError,OSError)):owner.run_owner(vm,42,**kwargs)
            else:owner.run_owner(vm,42,**kwargs)
        return made[0].row,events,saved,call.call_count

    def test_optin_runs_only_after_preflight_then_existing_close(self):
        row,events,saved,calls=self.run_case()
        self.assertEqual(events[:3],['preflight','probe','close']);self.assertEqual(calls,1)
        self.assertTrue(row['complete']);self.assertTrue(row['cleanup']['complete'])
        self.assertEqual(row['sourceSignalProbe']['legs'][0]['rawPins'],{'stdout':'retained-red'})

    def test_default_preflight_never_imports_or_calls_probe(self):
        row,events,saved,calls=self.run_case(enabled=False)
        self.assertEqual(calls,0);self.assertEqual(events[:2],['preflight','close'])
        self.assertNotIn('sourceSignalProbe',row);self.assertTrue(row['complete'])

    def test_probe_preflight_close_and_missing_row_fail_closed_keep_raw(self):
        for fault in ('preflight','probe-false','probe-raises','probe-missing','close'):
            with self.subTest(fault=fault):
                row,events,saved,calls=self.run_case(fault=fault)
                self.assertIn('close',events);self.assertFalse(row['complete'])
                self.assertFalse(row['sourceSignalProbe']['complete'])
                self.assertFalse(row['sourceSignalProbe']['trampolineQualified'])
                self.assertFalse(saved[-1]['complete'])
                if fault=='preflight':self.assertEqual(calls,0)
                if fault in ('probe-false','probe-raises','close'):
                    self.assertEqual(row['sourceSignalProbe']['legs'][0]['rawPins'],{'stdout':'retained-red'})
                if fault=='probe-false':self.assertTrue(row['sourceSignalProbe']['collectionComplete'])

    def test_final_guard_or_after_replace_failure_republishes_demoted_probe(self):
        for fault in ('guard','save'):
            with self.subTest(fault=fault):
                row,events,saved,calls=self.run_case(fault=fault)
                self.assertTrue(saved[0]['complete']);self.assertFalse(saved[-1]['complete'])
                for key in ('complete','collectionComplete','trampolineQualified'):self.assertFalse(row['sourceSignalProbe'][key])
                self.assertFalse(saved[-1]['sourceSignalProbe']['complete']);self.assertIn('publicationError',row)


class SignalProbeCliTests(unittest.TestCase):
    tool=OrdinarySourceCliTests.tool
    profile=OrdinarySourceCliTests.profile
    args=OrdinarySourceCliTests.args

    def test_invalid_options_refuse_before_output_probe_or_owner_io(self):
        cases=[['--mode',mode,'--actor-preflight','--actor-signal-probe','--plan'] for mode in ('passive','reconnect','backlog')]
        cases += [['--actor-signal-probe','--plan',*kw] for kw in ([],
            ['--actor-preflight','--actor-subscriber-census'],['--actor-preflight','--actor-source-tracer','missing'],
            ['--actor-preflight','--actor-inspect-kit','/tmp/bm-rig-transition-123'],
            ['--actor-preflight','--actor-hotplug-audit','x','--actor-hotplug-audit-sha256','a'*64],
            ['--actor-preflight','--actor-all-receivers'],['--actor-preflight','--seconds','9'],
            ['--actor-preflight','--section','foreign'],['--actor-preflight','--queue-samples','1'],
            ['--actor-preflight','--wire-clients','x','--wire-sha256','a'*64],
            ['--actor-preflight','--peer-profile','x','--peer-profile-sha256','a'*64])]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                with patch.object(owner,'run_owner',side_effect=AssertionError('owner')),patch.object(probe,'run_probe',side_effect=AssertionError('probe')),self.assertRaises(SystemExit):
                    self.tool()(self.args(root,flags))
                self.assertFalse((root/'out').exists())

    def test_offline_plan_names_fixed_readonly_probe_and_sealed_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool()
            with patch.object(owner,'run_owner',side_effect=AssertionError('owner')),patch.object(probe,'run_probe',side_effect=AssertionError('probe')),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('lease')):
                code=main(self.args(root,['--actor-preflight','--actor-signal-probe','--plan']))
            row=json.loads((root/'out/result.json').read_text());self.assertEqual(code,0)
            self.assertTrue(row['planReady']);self.assertTrue(row['readOnly']);self.assertTrue(row['sourceSignalProbeRequested'])
            self.assertEqual(row['case'],'ordinary-source-signal-probe-preflight');self.assertNotIn('fixtureNames',row);self.assertNotIn('bridge',row)
            for name in ('complete','collectionComplete','sourceSignalProbeComplete','sourceComplete','ptraceDiagnostic','actorQualified','acceptance','applied'):
                self.assertIs(row[name],False)
            self.assertTrue(all(v is None for v in row['metrics'].values()))
            for name in ('notify_source_signal.py','notify-source-signal.uc','notify-subscriber-census.uc','notify_ordinary_owner.py','measure-notify-vm.py'):
                self.assertIn(name,row['toolHashes'])

    def actual(self,root,*,enabled=True,proof=True,missing=False,publication=False,guard_after=False):
        main=self.tool();seen=[];saves=[];guards=[]
        @contextlib.contextmanager
        def lease(profile):yield 42
        def guard():
            guards.append(True)
            if guard_after and len(guards)==2:raise ValueError('post save guard')
        def run(vm,fd,**kwargs):
            seen.append(kwargs);self.assertTrue(kwargs['preflight_only']);self.assertNotIn('collector_factory',kwargs)
            if enabled:self.assertIs(kwargs['signal_probe'],True)
            else:self.assertNotIn('signal_probe',kwargs)
            vm.report['ordinaryActor']=dict(complete=True,applied=False,cleanup=dict(complete=True))
            if enabled and not missing:
                vm.report['ordinaryActor']['sourceSignalProbe']=dict(complete=proof,collectionComplete=True,trampolineQualified=proof,
                    legs=[dict(variant='direct',rawPins={'stdout':'retained-red'})])
            return SimpleNamespace(guard=guard)
        original=LabSession.save
        def save(vm):
            original(vm);saves.append(copy.deepcopy(vm.report))
            if publication and len(saves)==1:raise OSError('after replace')
        flags=['--actor-preflight']+(['--actor-signal-probe'] if enabled else [])
        with patch.object(owner,'run_owner',run),patch.object(LabSession,'save',save),patch.dict(main.__globals__,target_lock=lease,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),seen,saves

    def test_optin_routes_after_lease_with_unknown_acceptance_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen,saved=self.actual(Path(directory))
            self.assertEqual(code,0);self.assertTrue(row['complete']);self.assertTrue(row['sourceSignalProbeComplete'])
            self.assertTrue(row['readOnly']);self.assertTrue(row['sourceSignalProbeRequested'])
            for name in ('actorQualified','sourceComplete','ptraceDiagnostic','measurementComplete','acceptance','applied'):self.assertFalse(row[name])
            self.assertTrue(all(v is None for v in row['metrics'].values()))

    def test_default_has_no_signal_kwargs_report_fields_or_extra_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen,saved=self.actual(Path(directory),enabled=False)
            self.assertEqual(code,0);self.assertNotIn('sourceSignalProbeRequested',row);self.assertNotIn('sourceSignalProbeComplete',row)

    def test_failed_or_missing_probe_cannot_borrow_successful_owner_completion(self):
        for missing in (False,True):
            with self.subTest(missing=missing),tempfile.TemporaryDirectory() as directory:
                code,row,seen,saved=self.actual(Path(directory),proof=False,missing=missing)
                self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['collectionComplete'])
                self.assertFalse(row['sourceSignalProbeComplete']);self.assertFalse(row['ordinaryActor']['complete'])
                if not missing:
                    self.assertTrue(row['ordinaryActor']['sourceSignalProbe']['collectionComplete'])
                    self.assertEqual(row['ordinaryActor']['sourceSignalProbe']['legs'][0]['rawPins'],{'stdout':'retained-red'})

    def test_after_replace_or_after_save_guard_failure_retains_unclosed_and_demotes(self):
        for kind in ('publication','guard_after'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);code,row,seen,saved=self.actual(root,**{kind:True})
                self.assertEqual(code,1);self.assertTrue((root/'out/unclosed-result.json').is_file())
                self.assertTrue(saved[0]['complete']);self.assertFalse(saved[-1]['complete'])
                self.assertFalse(row['sourceSignalProbeComplete']);self.assertFalse(row['ordinaryActor']['sourceSignalProbe']['complete'])
                self.assertFalse(row['ordinaryActor']['sourceSignalProbe']['collectionComplete'])
                self.assertFalse(row['ordinaryActor']['sourceSignalProbe']['trampolineQualified'])


if __name__=='__main__':unittest.main()
