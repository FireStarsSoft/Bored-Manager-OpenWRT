"""Standalone owner/CLI integration. Fakes never qualify guest callbacks."""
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
import notify_source_timeout_probe as probe
from lab_session import LabSession
from test_notify_ordinary_capture_cli import OrdinarySourceCliTests


class TimeoutProbeOwnerTests(unittest.TestCase):
    def test_refuse_combinations_before_any_owner_io(self):
        cases=[dict(timeout_probe=1),dict(timeout_probe=True)]
        cases += [dict(disconnect_probe=1),dict(disconnect_probe=True),dict(disconnect_probe=True,preflight_only=True)]
        cases += [dict(timeout_probe=True,preflight_only=True,**kw) for kw in
            (dict(inspect_kit='x'),dict(normal_undo=('x','y')),dict(collector_factory=lambda x:None),
             dict(subscriber_census=True),dict(signal_probe=True),dict(audit={}),dict(audit_pin={}))]
        for kw in cases:
            with self.subTest(kw=kw),patch.object(owner,'OrdinaryOwner',side_effect=AssertionError('constructed')),self.assertRaises(ValueError):
                owner.run_owner(None,42,**kw)

    def case(self,enabled=True,fault=None,disconnect=False):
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
                self.row['cleanup']=dict(complete=fault!='close');self.row['restored']=fault!='close'
                if fault=='close':raise ValueError('close')
                vm.save()
            def guard(self):
                events.append('guard')
                if fault=='guard':raise ValueError('guard')
        def run(current,**kwargs):
            self.assertEqual(kwargs,{'disconnect':True} if disconnect else {})
            events.append('probe')
            row=dict(complete=fault not in ('probe-false','probe-raises'),collectionComplete=True,launcherQualified=fault!='probe-false',
                     legs=[dict(kind='hardwall',rawPins={'stdout':'retained'})])
            current.row['sourceTimeoutProbe']=row
            if disconnect:row['disconnectQualified']=fault!='disconnect-false'
            if fault=='probe-raises':raise ValueError('probe')
            if fault=='probe-missing':current.row.pop('sourceTimeoutProbe')
            return row
        kwargs=dict(preflight_only=True)
        if enabled:kwargs['timeout_probe']=True
        if disconnect:kwargs['disconnect_probe']=True
        with patch.object(owner,'OrdinaryOwner',Fake),patch.object(probe,'run_timeout_probe',side_effect=run) as call:
            if fault in ('guard','save'):
                with self.assertRaises((ValueError,OSError)):owner.run_owner(vm,42,**kwargs)
            else:owner.run_owner(vm,42,**kwargs)
        return made[0].row,events,saved,call.call_count

    def test_probe_between_preflight_close_and_default_untouched(self):
        row,events,saved,calls=self.case()
        self.assertEqual(events[:3],['preflight','probe','close']);self.assertEqual(calls,1)
        self.assertTrue(row['complete']);self.assertTrue(row['cleanup']['complete'])
        row,events,saved,calls=self.case(False)
        self.assertEqual(calls,0);self.assertEqual(events[:2],['preflight','close']);self.assertNotIn('sourceTimeoutProbe',row)

    def test_explicit_disconnect_owner_seam_and_failed_close_demote(self):
        for fault in (None,'disconnect-false','close','guard','save'):
            with self.subTest(fault=fault):
                row,events,saved,calls=self.case(fault=fault,disconnect=True)
                self.assertEqual(calls,1);self.assertIn('close',events)
                self.assertEqual(row['sourceTimeoutProbe']['disconnectQualified'],fault is None)

    def test_missing_failed_preflight_close_and_probe_preserve_raw_fail_closed(self):
        for fault in ('preflight','probe-false','probe-raises','probe-missing','close'):
            with self.subTest(fault=fault):
                row,events,saved,calls=self.case(fault=fault)
                self.assertIn('close',events);self.assertFalse(row['complete']);self.assertFalse(saved[-1]['complete'])
                self.assertFalse(row['sourceTimeoutProbe']['complete']);self.assertFalse(row['sourceTimeoutProbe']['launcherQualified'])
                if fault=='preflight':self.assertEqual(calls,0)
                if fault in ('probe-false','probe-raises','close'):
                    self.assertEqual(row['sourceTimeoutProbe']['legs'][0]['rawPins'],{'stdout':'retained'})
                if fault=='probe-false':self.assertTrue(row['sourceTimeoutProbe']['collectionComplete'])
                if fault=='close':self.assertFalse(row['sourceTimeoutProbe']['collectionComplete'])

    def test_publication_and_final_guard_demote_republish_component(self):
        for fault in ('guard','save'):
            with self.subTest(fault=fault):
                row,events,saved,calls=self.case(fault=fault)
                self.assertTrue(saved[0]['complete']);self.assertFalse(saved[-1]['complete'])
                for key in ('complete','collectionComplete','launcherQualified'):self.assertFalse(row['sourceTimeoutProbe'][key])
                self.assertIn('publicationError',row)


class TimeoutProbeCliTests(unittest.TestCase):
    tool=OrdinarySourceCliTests.tool
    args=OrdinarySourceCliTests.args
    profile=OrdinarySourceCliTests.profile

    def test_refuse_all_other_actor_flags_and_modes_before_io(self):
        cases=[['--mode',mode,'--actor-preflight','--actor-timeout-probe','--plan'] for mode in ('passive','reconnect','backlog')]
        cases += [['--actor-timeout-probe','--plan',*kw] for kw in ([],
            ['--actor-preflight','--actor-signal-probe'],['--actor-preflight','--actor-subscriber-census'],
            ['--actor-preflight','--actor-source-tracer','missing'],['--actor-preflight','--actor-inspect-kit','/tmp/bm-rig-transition-123'],
            ['--actor-preflight','--actor-hotplug-audit','x','--actor-hotplug-audit-sha256','a'*64],
            ['--actor-preflight','--actor-all-receivers'],['--actor-preflight','--actor-netifd-context'],
            ['--actor-preflight','--seconds','9'],['--actor-preflight','--section','foreign'],
            ['--actor-preflight','--queue-samples','1'],['--actor-preflight','--queue-probe','x'],
            ['--actor-preflight','--wire-clients','x','--wire-sha256','a'*64],
            ['--actor-preflight','--peer-profile','x','--peer-profile-sha256','a'*64])]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                with patch.object(owner,'run_owner',side_effect=AssertionError('owner')),patch.object(probe,'run_timeout_probe',side_effect=AssertionError('probe')),self.assertRaises(SystemExit):
                    self.tool()(self.args(root,flags))
                self.assertFalse((root/'out').exists())

    def test_offline_plan_no_lease_no_probe_unknown_acceptance_and_all_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool()
            with patch.object(owner,'run_owner',side_effect=AssertionError('owner')),patch.object(probe,'run_timeout_probe',side_effect=AssertionError('probe')),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('lease')):
                code=main(self.args(root,['--actor-preflight','--actor-timeout-probe','--plan']))
            r=json.loads((root/'out/result.json').read_text());self.assertEqual(code,0)
            self.assertTrue(r['planReady']);self.assertTrue(r['readOnly']);self.assertTrue(r['sourceTimeoutProbeRequested'])
            self.assertEqual(r['case'],'ordinary-source-timeout-probe-preflight');self.assertNotIn('fixtureNames',r);self.assertNotIn('bridge',r)
            self.assertEqual(r['sourceTimeoutProbeLimits']['remoteSeconds'],18);self.assertEqual(r['sourceTimeoutProbeLimits']['localSeconds'],20)
            self.assertEqual(r['sourceTimeoutProbeLimits']['legacyTransport'],dict(stdoutBytes=65536,stderrBytes=16384))
            self.assertEqual(r['sourceTimeoutProbeLimits']['ownedTransport'],dict(stdoutBytes=65536,stderrBytes=81920,sharedBytes=81920))
            for name in ('complete','collectionComplete','sourceTimeoutProbeComplete','sourceTimeoutCollectionComplete','launcherQualified',
                         'capabilityQualified','hardWallQualified','callbacksQualified','sourceComplete','ptraceDiagnostic','actorQualified','acceptance','applied'):
                self.assertIs(r[name],False)
            self.assertTrue(all(v is None for v in r['metrics'].values()))
            for name in ('notify_source_timeout_probe.py','notify-source-timeout-probe.uc','notify_source_signal.py','notify_ordinary_owner.py','measure-notify-vm.py'):
                self.assertIn(name,r['toolHashes'])

    def actual(self,root,enabled=True,proof=True,missing=False,publication=False,guard_after=False,closed=True,leg_change=None,disconnect=False):
        main=self.tool();seen=[];saves=[];guards=[]
        @contextlib.contextmanager
        def lease(profile):yield 42
        def guard():
            guards.append(True)
            if guard_after and len(guards)==2:raise ValueError('post save guard')
        def run(vm,fd,**kwargs):
            seen.append(kwargs);self.assertTrue(kwargs['preflight_only']);self.assertNotIn('collector_factory',kwargs)
            if enabled:self.assertIs(kwargs['timeout_probe'],True)
            else:self.assertNotIn('timeout_probe',kwargs)
            if disconnect:self.assertIs(kwargs['disconnect_probe'],True)
            else:self.assertNotIn('disconnect_probe',kwargs)
            vm.report['ordinaryActor']=dict(complete=True,applied=False,cleanup=dict(complete=closed),restored=closed)
            if enabled and not missing:
                vm.report['ordinaryActor']['sourceTimeoutProbe']=dict(complete=proof,collectionComplete=True,launcherQualified=proof,
                    legs=[dict(kind='capability',complete=True,inventoryComplete=True),
                          dict(kind='fixture',complete=True,proof=dict(killQualified=True),rawPins={'stdout':'retained'}),
                          dict(kind='hardwall',complete=True,proof=dict(hardWallObserved=True)),
                          dict(kind='timeout',complete=True,proof=dict(callbacksQualified=proof))])
                if disconnect:
                    vm.report['ordinaryActor']['sourceTimeoutProbe']['disconnectQualified']=proof
                    vm.report['ordinaryActor']['sourceTimeoutProbe']['legs'].append(dict(kind='disconnect',complete=True,processesClosed=True,proof=dict(prefixQualified=True,disconnectQualified=proof)))
                if leg_change:leg_change(vm.report['ordinaryActor']['sourceTimeoutProbe'])
            return SimpleNamespace(guard=guard)
        original=LabSession.save
        def save(vm):
            original(vm);saves.append(copy.deepcopy(vm.report))
            if publication and len(saves)==1:raise OSError('after replace')
        flags=['--actor-preflight']+(['--actor-timeout-probe'] if enabled else [])
        if disconnect:flags+=['--actor-disconnect-probe']
        with patch.object(owner,'run_owner',run),patch.object(LabSession,'save',save),patch.dict(main.__globals__,target_lock=lease,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),seen,saves

    def test_optin_routes_and_default_keeps_no_new_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            code,r,seen,saved=self.actual(Path(directory))
            self.assertEqual(code,0);self.assertTrue(r['sourceTimeoutProbeComplete']);self.assertTrue(r['launcherQualified'])
            self.assertTrue(r['sourceTimeoutCollectionComplete']);self.assertTrue(r['collectionComplete'])
            for name in ('capabilityQualified','hardWallQualified','callbacksQualified'):self.assertTrue(r[name])
            self.assertFalse(r['readOnly'])
            for name in ('actorQualified','sourceComplete','ptraceDiagnostic','measurementComplete','acceptance','applied'):self.assertFalse(r[name])
            self.assertTrue(all(v is None for v in r['metrics'].values()))
        with tempfile.TemporaryDirectory() as directory:
            code,r,seen,saved=self.actual(Path(directory),enabled=False)
            self.assertEqual(code,0);self.assertNotIn('sourceTimeoutProbeRequested',r);self.assertNotIn('sourceTimeoutCollectionComplete',r)

    def test_disconnect_flag_requires_timeout_preflight_and_offline_plan_is_unknown(self):
        for flags in (['--actor-disconnect-probe'],['--actor-preflight','--actor-disconnect-probe'],['--actor-timeout-probe','--actor-disconnect-probe'],['--mode','passive','--actor-disconnect-probe']):
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory,self.assertRaises(SystemExit):
                self.tool()(self.args(Path(directory),flags+['--plan']))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool()
            with patch.object(owner,'run_owner',side_effect=AssertionError('owner')),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('lease')):
                self.assertEqual(main(self.args(root,['--actor-preflight','--actor-timeout-probe','--actor-disconnect-probe','--plan'])),0)
            r=json.loads((root/'out/result.json').read_text());self.assertTrue(r['sourceDisconnectProbeRequested'])
            self.assertFalse(r['disconnectQualified']);self.assertFalse(r['sourceDisconnectProbeComplete']);self.assertFalse(r['complete']);self.assertTrue(all(v is None for v in r['metrics'].values()))
            self.assertIn('guest17s',r['pending']);self.assertNotIn('fixtureNames',r)

    def test_disconnect_kind_join_refuses_missing_duplicate_unclosed_or_false_proof(self):
        for change in (None,'missing','duplicate','prefix','proof','component','closed','typed'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                def mutate(p):
                    if change=='missing':p['legs'].pop()
                    elif change=='duplicate':p['legs'][-1]=copy.deepcopy(p['legs'][3])
                    elif change=='prefix':p['legs'][-1]['proof']['prefixQualified']=False
                    elif change=='proof':p['legs'][-1]['proof']['disconnectQualified']=False
                    elif change=='component':p['disconnectQualified']=False
                    elif change=='closed':p['legs'][-1]['processesClosed']=False
                    elif change=='typed':p['legs'][-1]['proof']['disconnectQualified']=1
                    else:p['legs'].reverse()
                code,r,seen,saved=self.actual(Path(directory),disconnect=True,leg_change=mutate)
                self.assertEqual(code,0 if change is None else 1);self.assertIs(r['disconnectQualified'],change is None)
                self.assertIs(r['sourceDisconnectProbeComplete'],change is None);self.assertFalse(r['sourceComplete'])
        for fault in ('publication','guard_after'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                code,r,seen,saved=self.actual(Path(directory),disconnect=True,**{fault:True})
                self.assertEqual(code,1);self.assertFalse(r['disconnectQualified']);self.assertFalse(r['ordinaryActor']['sourceTimeoutProbe']['disconnectQualified'])

    def test_failed_qualification_retains_physical_collection_but_missing_or_unclosed_refuses(self):
        for missing,closed in ((False,True),(True,True),(False,False)):
            with self.subTest(missing=missing,closed=closed),tempfile.TemporaryDirectory() as directory:
                code,r,seen,saved=self.actual(Path(directory),proof=False,missing=missing,closed=closed)
                self.assertEqual(code,1);self.assertFalse(r['complete']);self.assertFalse(r['sourceTimeoutProbeComplete']);self.assertFalse(r['ordinaryActor']['complete'])
                self.assertEqual(r['collectionComplete'],not missing and closed)
                if not missing:
                    self.assertTrue(r['ordinaryActor']['sourceTimeoutProbe']['collectionComplete'])
                    self.assertEqual(r['ordinaryActor']['sourceTimeoutProbe']['legs'][1]['rawPins'],{'stdout':'retained'})

    def test_publication_after_replace_and_after_save_guard_demote_every_claim(self):
        for kind in ('publication','guard_after'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);code,r,seen,saved=self.actual(root,**{kind:True})
                self.assertEqual(code,1);self.assertTrue((root/'out/unclosed-result.json').is_file())
                self.assertTrue(saved[0]['complete']);self.assertFalse(saved[-1]['complete'])
                for key in ('sourceTimeoutProbeComplete','sourceTimeoutCollectionComplete','launcherQualified','capabilityQualified','hardWallQualified','callbacksQualified'):
                    self.assertFalse(r[key])
                for key in ('complete','collectionComplete','launcherQualified'):self.assertFalse(r['ordinaryActor']['sourceTimeoutProbe'][key])

    def test_green_component_cannot_borrow_unclosed_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            code,r,seen,saved=self.actual(Path(directory),closed=False)
            self.assertEqual(code,1);self.assertFalse(r['complete']);self.assertFalse(r['launcherQualified']);self.assertFalse(r['collectionComplete'])

    def test_leg_kinds_are_unique_order_independent_and_all_proofs_required(self):
        with tempfile.TemporaryDirectory() as directory:
            code,r,seen,saved=self.actual(Path(directory),leg_change=lambda p:p['legs'].reverse())
            self.assertEqual(code,0)
            for key in ('launcherQualified','capabilityQualified','hardWallQualified','callbacksQualified'):self.assertTrue(r[key])
        def change(p,kind):
            if kind=='missing':p['legs'].pop(1)
            elif kind=='duplicate':p['legs'][1]=copy.deepcopy(p['legs'][2])
            elif kind=='wrong':p['legs'][1]['kind']='foreign'
            elif kind=='non-object':p['legs'][1]=None
            elif kind=='non-list':p['legs']=None
            elif kind=='inventory':p['legs'][0]['inventoryComplete']=False
            elif kind=='bool-complete':p['legs'][0]['complete']=1
            elif kind=='fixture':p['legs'][1]['proof']['killQualified']=False
            elif kind=='wall':p['legs'][2]['proof']['hardWallObserved']=False
            elif kind=='callback':p['legs'][3]['proof']['callbacksQualified']=False
            elif kind=='bool-proof':p['legs'][1]['proof']['killQualified']=1
            elif kind=='proof-shape':p['legs'][2]['proof']=None
            elif kind=='component':p['complete']=False
            elif kind=='launcher':p['launcherQualified']=False
        for kind in ('missing','duplicate','wrong','non-object','non-list','inventory','bool-complete','fixture','wall','callback','bool-proof','proof-shape','component','launcher'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                code,r,seen,saved=self.actual(Path(directory),leg_change=lambda p:change(p,kind))
                self.assertEqual(code,1);self.assertTrue(r['collectionComplete'])
                for key in ('complete','launcherQualified','capabilityQualified','hardWallQualified','callbacksQualified','sourceComplete'):
                    self.assertFalse(r[key])
                self.assertFalse(r['ordinaryActor']['complete']);self.assertFalse(r['ordinaryActor']['sourceTimeoutProbe']['launcherQualified'])


if __name__=='__main__':unittest.main()
