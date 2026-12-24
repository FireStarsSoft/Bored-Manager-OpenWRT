"""Ordinary OLD setup undo models and native file/PID guards; no network setup."""
import copy
import contextlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import ordinary_fixture_undo as undo
import transport_clients as tc
from test_transport_retirement import ModelIO


class UndoModel:
    def __init__(self, sixty=False):
        self.base = ModelIO()
        if sixty:
            rows = copy.deepcopy(self.base.fresh)
            for i in range(1000): rows[i]['ip'] = self.base.identities[i+1]['ip']
            old = [r['ip'] for r in rows[878:1000]]
            for i, row in enumerate(rows[878:1000]): row['ip'] = old[(i+60)%122]
            self.base.fresh = rows
        self.before = tc.prepare_ready_retirement(self.base, self.base.fresh)
        self.retired = list(range(879,939)) if sixty else [1,2]
        self.context = copy.deepcopy(self.base.context)
        self.evidence_value = dict(bound='native-model')
        self.events = []; self.fault = None; self.create_calls = 0
        self.full_client_checks = 0; self.native_checks = 0
        for index in self.retired:
            old = self.before['identities']['old'][index]
            self.base.delete(old); self.base.archive(old, self.before['markerPins'][old['namespace']])

    def guard(self):
        if self.fault == 'source': raise ValueError('source/lease drift')
    def evidence(self, before, retired):
        if self.fault == 'archive': raise ValueError('archive drift')
        return copy.deepcopy(self.evidence_value)
    def before_write(self):
        self.guard(); self.events.append('before-write')
    def absent(self, old):
        tc._retirement_need(old['index'] not in self.base.live and old['namespace'] not in self.base.values
                            and old['veth'] not in self.base.links, 'model foreign/colliding target')
    def validate(self, before, retired, completed, full):
        absent = set(retired)-set(completed)
        expected = set(range(1,1001))-absent
        tc._retirement_need(set(self.base.live)==expected, 'model native/PID membership')
        ips = set()
        for index in sorted(expected):
            old=before['identities']['old'][index];name=old['namespace']
            tc._retirement_need(self.base.values[name]==dict(identity=old,state='ready'), 'model marker body/ready drift')
            pin=completed[index]['marker'] if index in completed else before['markerPins'][name]
            tc._retirement_need(self.base.pins[name]==pin, 'model survivor/own native drift')
            rows=self.base.live[index]
            tc._retirement_need(rows[4]==[], 'model namespace PID')
            address=rows[2][1]['addr_info'][0]['local']
            tc._retirement_need(address==old['ip'] and address not in ips,'model IP collision')
            ips.add(address)
            if full:self.full_client_checks+=1
        for index in absent:self.absent(before['identities']['old'][index])
        if self.fault=='protected':raise ValueError('protected bridge/port drift')
    def capture(self, before, retired, completed):
        self.guard();self.validate(before,retired,completed,True)
        return dict(native={str(i):copy.deepcopy(self.base.live[i][0]) for i in self.base.live},
                    pins=copy.deepcopy(self.base.pins))
    def native_guard(self, before, retired, completed, opening):
        self.native_checks+=1
        if self.fault=='target-race' and self.create_calls==0:
            self.base.values[before['identities']['old'][retired[0]]['namespace']]=dict(state='creating')
        self.validate(before,retired,completed,False)
    def create_old(self, old, before, completed, opening):
        self.create_calls+=1;self.events.append(('create',old['index']))
        self.base.recreate(old)
        self.base.live[old['index']][0]['ino']+=10000
        if self.fault=='partial':raise OSError('helper failed after partial owned creation')
        if self.fault=='timeout':raise subprocess.TimeoutExpired(['fixed-helper'],15)
        self.full_client_checks+=1
        return dict(marker=copy.deepcopy(self.base.pins[old['namespace']]),
                    namespace=copy.deepcopy(self.base.live[old['index']][0]),
                    hostLink=copy.deepcopy(self.base.links[old['veth']]))


class UndoLifecycleTests(unittest.TestCase):
    def test_plan_never_calls_creation(self):
        m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired)
        self.assertTrue(p['complete']);self.assertEqual(m.create_calls,0)
        self.assertEqual(m.full_client_checks,998)

    def test_exact_sixty_old_only_and_explicit_cost_oracle(self):
        m=UndoModel(sixty=True);p=undo.prepare_undo(m,m.before,m.retired)
        m.full_client_checks=0;records=[]
        result=undo.execute_undo(m,m.before,m.retired,p,lambda r:records.append(copy.deepcopy(r)))
        self.assertTrue(result['complete']);self.assertFalse(result['currentACKAccepted'])
        self.assertEqual(result['restored'],list(range(879,939)))
        self.assertEqual(m.create_calls,60)
        # One full940 opening, immediate full check per own creation, full1000
        # closing. Per-action guards are native/PID/membership, not triangular
        # completed-own address/route subprocess dumps.
        self.assertEqual(m.full_client_checks,940+60+1000)
        self.assertEqual(m.native_checks,61)
        self.assertEqual([r['index'] for r in records[1]['actions']],[879])
        self.assertEqual(records[1]['actions'][0]['state'],'create-old-intent')
        self.assertNotEqual(m.base.live[879][0],m.before['clients'][879]['namespace'])
        for index in (1,878,939,1000):
            self.assertEqual(m.base.pins[m.before['identities']['old'][index]['namespace']],
                             m.before['markerPins'][m.before['identities']['old'][index]['namespace']])

    def test_source_archive_protected_or_pid_drift_stops_before_creation(self):
        for fault in ('source','archive','protected','pid'):
            m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired)
            if fault=='pid':m.base.live[3][4].append(123)
            else:m.fault=fault
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                undo.execute_undo(m,m.before,m.retired,p,lambda r:None)
            self.assertEqual(m.create_calls,0)

    def test_foreign_creating_and_native_drift_are_not_adopted(self):
        for fault in ('creating','native','foreign'):
            m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired)
            if fault=='creating':m.base.values['bmr-s5c0001']=dict(state='creating')
            elif fault=='native':m.base.pins['bmr-s5c0003']['inode']+=1
            else:m.base.live[1]=copy.deepcopy(m.before['clients'][1])
            with self.subTest(fault=fault),self.assertRaises((ValueError,KeyError)):
                undo.execute_undo(m,m.before,m.retired,p,lambda r:None)
            self.assertEqual(m.create_calls,0)

    def test_ip_collision_and_toctou_refuse_without_helper(self):
        m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired)
        m.base.live[3][2][1]['addr_info'][0]['local']=m.before['identities']['old'][1]['ip']
        with self.assertRaises(ValueError):undo.execute_undo(m,m.before,m.retired,p,lambda r:None)
        self.assertEqual(m.create_calls,0)
        m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired);m.fault='target-race'
        with self.assertRaises(ValueError):undo.execute_undo(m,m.before,m.retired,p,lambda r:None)
        self.assertEqual(m.create_calls,0)

    def test_partial_helper_error_or_timeout_retains_intent_and_never_replays(self):
        for fault in ('partial','timeout'):
            m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired);m.fault=fault;records=[]
            with self.subTest(fault=fault),self.assertRaises((OSError,subprocess.TimeoutExpired)):
                undo.execute_undo(m,m.before,m.retired,p,lambda r:records.append(copy.deepcopy(r)))
            self.assertEqual(m.create_calls,1);self.assertFalse(records[-1]['complete'])
            self.assertEqual(records[-1]['actions'][0]['state'],'create-old-intent')
            self.assertEqual(records[-1]['restored'],[])
            with self.assertRaises(ValueError):undo.execute_undo(m,m.before,m.retired,p,lambda r:None)
            self.assertEqual(m.create_calls,1)

    def test_changed_pinned_plan_never_enters_mutation(self):
        m=UndoModel();p=undo.prepare_undo(m,m.before,m.retired);p['retired']=[1]
        with self.assertRaises(ValueError):undo.execute_undo(m,m.before,m.retired,p,lambda r:None)
        self.assertEqual(m.create_calls,0)

    def test_default_execute_pair_and_no_bypass_flags(self):
        required=[]
        for name in ('profile','source-manifest-sha256','wire-clients','wire-clients-sha256','backup-report',
                     'backup-report-sha256','before','before-sha256','retirement-directory','out'):
            required+=['--'+name,'x']
        required+=['--retired-indices','1,2','--maintenance']
        with patch.object(tc,'fixture_cpu_limit') as apply:
            with self.assertRaises(ValueError):undo.main(required+['--execute'])
            apply.assert_not_called()
        for flag in ('--force','--resume','--adopt','--skip-ownership'):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):undo.main(required+[flag])


class UndoNativeFileAndCleanupTests(unittest.TestCase):
    def test_old_creation_consumes_shared_settling_after_ready_native_checks(self):
        model=UndoModel();old=model.before['identities']['old'][1]
        obj=undo.OldFixtureUndoIO.__new__(undo.OldFixtureUndoIO)
        obj.directory=pathlib.Path('/unused/owned-fixture-model');obj.lan=model.base.lan;obj.retired=[1]
        obj.absent=lambda identity:None
        model.before['markerPins'][old['namespace']]['native']=[0,100]
        previous=model.before['markerPins'][old['namespace']]['native'][1]
        marker=dict(native=[0,previous+1])
        obj.marker_body=lambda path:(json.dumps(dict(identity=old,state='ready')).encode(),marker)
        prior=model.before['tree']['links'][old['veth']]['ifindex']
        obj.host=lambda *unused:json.dumps([dict(ifindex=prior+1)]).encode()
        obj.bridge=SimpleNamespace(link_stamp=lambda row:row)
        tree=dict(expected='protected-model');obj.expected_tree=lambda *unused:tree
        namespace=dict(model.before['clients'][1]['namespace']);namespace['ino']+=10000
        calls=[]
        obj.settled_created_client=lambda *args:calls.append(args) or dict(namespace=namespace)
        with patch.object(tc,'ensure_client',return_value=old) as create:
            value=obj.create_old(old,model.before,{},dict())
        create.assert_called_once();self.assertEqual(calls,[(old,tree,marker)])
        self.assertEqual(value['namespace'],namespace)

    def create_evidence(self, root):
        m=UndoModel();before=copy.deepcopy(m.before);index=1;old=before['identities']['old'][index]
        live=root/'live';live.mkdir();actions=root/'actions';actions.mkdir();archive=root/'retired-markers';archive.mkdir()
        p=live/(old['namespace']+'.json');p.write_text(json.dumps(dict(identity=old,state='ready')));p.chmod(0o600)
        body,pin=tc.ReadyRetirementIO.marker_body(p);before['markerPins'][old['namespace']]=pin
        destination=archive/p.name;p.rename(destination);body,archived=tc.ReadyRetirementIO.marker_body(destination)
        action=dict(index=index,old=old,fresh=before['identities']['fresh'][index],state='retired',
                    namespace=before['clients'][index]['namespace'],archivedMarker=archived)
        (actions/'0001.json').write_text(json.dumps(action));(actions/'0001.json').chmod(0o600)
        (root/'result.json').write_text(json.dumps(dict(phase='ready-retirement',complete=False,recreatedCount=0,
            actionCount=1,retiredCount=1)));(root/'result.json').chmod(0o600)
        return before

    def test_native_archived_inode_body_and_exact_membership(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);before=self.create_evidence(root)
            value=undo.retained_evidence(root,before,[1])
            self.assertEqual(value['actions'],['0001.json']);self.assertEqual(len(value['pins']),3)
            self.assertEqual(undo.retained_evidence(root,before,[1]),value)

    def test_native_tamper_extra_symlink_hardlink_and_mode_refuse(self):
        for fault in ('action','archive','extra','symlink','hardlink','mode'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp:
                root=pathlib.Path(tmp);before=self.create_evidence(root);p=root/'retired-markers/bmr-s5c0001.json'
                if fault=='action':
                    a=json.loads((root/'actions/0001.json').read_text());a['state']='delete-intent';(root/'actions/0001.json').write_text(json.dumps(a))
                elif fault=='archive':p.write_text('{}')
                elif fault=='extra':(root/'actions/0002.json').write_text('{}')
                elif fault=='symlink':p.rename(root/'held');p.symlink_to(root/'held')
                elif fault=='hardlink':os.link(p,root/'held')
                else:p.chmod(0o666)
                with self.assertRaises((ValueError,OSError)):undo.retained_evidence(root,before,[1])

    def test_native_empty_pid_guard_and_live_matching_namespace(self):
        obj=undo.OldFixtureUndoIO.__new__(undo.OldFixtureUndoIO)
        obj.empty_process_sets({})
        actual=pathlib.Path('/proc/self/ns/net').stat()
        with self.assertRaisesRegex(ValueError,'contains a process'):
            obj.empty_process_sets({1:dict(dev=actual.st_dev,ino=actual.st_ino)})

    def test_native_process_stat_reader_caps_before_allocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/'stat';path.write_bytes(b'x'*16384)
            self.assertEqual(len(undo.OldFixtureUndoIO.process_stat(path)),16384)
            path.write_bytes(b'x'*16385)
            with self.assertRaisesRegex(ValueError,'bounded process stat'):
                undo.OldFixtureUndoIO.process_stat(path)

    def test_missing_namespace_requires_same_confirmed_zombie_generation(self):
        def raw(state='Z',start=88,pid=123):
            words=[state]+['0']*21;words[19]=str(start)
            return (str(pid)+' (fixture) '+' '.join(words)+'\n').encode()
        for label,values,namespace,passes in (
                ('stable-zombie',[raw()]*3,[FileNotFoundError(),FileNotFoundError()],True),
                ('live',[raw('R')]*2,[FileNotFoundError()],False),
                ('transition',[raw('R'),raw()],[FileNotFoundError()],False),
                ('reused',[raw(),raw(start=89)],[FileNotFoundError()],False),
                ('closing-reused',[raw(),raw(),raw(start=89)],[FileNotFoundError(),FileNotFoundError()],False),
                ('closing-live',[raw(),raw(),raw('R')],[FileNotFoundError(),FileNotFoundError()],False),
                ('wrong-pid',[raw(pid=124)]*2,[FileNotFoundError()],False),
                ('unread-stat',[b'unread',b'unread'],[FileNotFoundError()],False),
                ('namespace-reappeared',[raw()]*2,[FileNotFoundError(),SimpleNamespace(st_dev=1,st_ino=2)],False),
                ('first-stat-unread',[FileNotFoundError()],[],False)):
            with self.subTest(label=label):
                obj=undo.OldFixtureUndoIO.__new__(undo.OldFixtureUndoIO)
                proc=MagicMock();proc.name='123';proc.exists.return_value=True
                proc.__truediv__.return_value.stat.side_effect=namespace
                with patch.object(pathlib.Path,'iterdir',return_value=iter([proc])),patch.object(obj,'process_stat',side_effect=values):
                    if passes:obj.empty_process_sets({})
                    else:
                        with self.assertRaises((ValueError,OSError)):obj.empty_process_sets({})

    def test_readable_namespace_still_requires_stable_native_identity_and_empty_membership(self):
        words=['R']+['0']*21;words[19]='88';body=('123 (fixture) '+' '.join(words)+'\n').encode()
        for namespaces,natives in (({1:dict(dev=1,ino=2)},[(1,2),(1,2)]),({},[(1,2),(1,3)])):
            obj=undo.OldFixtureUndoIO.__new__(undo.OldFixtureUndoIO)
            proc=MagicMock();proc.name='123'
            proc.__truediv__.return_value.stat.side_effect=[SimpleNamespace(st_dev=d,st_ino=i) for d,i in natives]
            with patch.object(pathlib.Path,'iterdir',return_value=iter([proc])),patch.object(obj,'process_stat',return_value=body):
                with self.assertRaises(ValueError):obj.empty_process_sets(namespaces)

    def test_real_owned_zombie_missing_namespace_is_terminal_not_unread_live(self):
        obj=undo.OldFixtureUndoIO.__new__(undo.OldFixtureUndoIO)
        child=subprocess.Popen([sys.executable,'-I','-B','-c','import os;os._exit(0)'],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        proc=pathlib.Path('/proc')/str(child.pid)
        try:
            deadline=time.monotonic()+2
            while True:
                before=obj.process_stat(proc/'stat')
                if before.rsplit(b')',1)[1].split()[0]==b'Z':break
                if time.monotonic()>=deadline:self.fail('owned child did not reach captured Z within 2 seconds')
                time.sleep(.01)
            self.assertTrue(proc.exists())
            with self.assertRaises(FileNotFoundError):(proc/'ns/net').stat()
            with patch.object(pathlib.Path,'iterdir',return_value=iter([proc])):obj.empty_process_sets({})
            from resource_observer import process_identity
            after=obj.process_stat(proc/'stat')
            self.assertEqual(process_identity(before.decode()),process_identity(after.decode()))
            self.assertEqual(after.rsplit(b')',1)[1].split()[0],b'Z')
        finally:
            try:self.assertEqual(child.wait(timeout=2),0)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=2);raise
        self.assertFalse(proc.exists())

    def test_native_evidence_parent_replacement_refuses_same_file_bodies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);before=self.create_evidence(root)
            first=undo.retained_evidence(root,before,[1])
            original=root/'actions';held=root/'held';original.rename(held);original.mkdir()
            (held/'0001.json').rename(original/'0001.json');held.rmdir()
            second=undo.retained_evidence(root,before,[1])
            self.assertEqual({k:v['sha256'] for k,v in first['pins'].items()},
                             {k:v['sha256'] for k,v in second['pins'].items()})
            self.assertNotEqual(first,second)

    def test_durable_complete_waits_for_source_and_cleanup_seal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);journal=undo.UndoJournal(root)
            report=dict(schema=1,phase='ordinary-old-fixture-undo',complete=True,actions=[],restored=[])
            journal(report)
            self.assertFalse(json.loads((root/'result.json').read_text())['complete'])
            failures=[]
            reader=SimpleNamespace(cleanup_child=lambda:dict(childCleanupPending=True),child=object())
            with self.assertRaises(ValueError):tc.retirement_closing(SimpleNamespace(reader=reader),None,lambda:None,failures.append)
            self.assertFalse(json.loads((root/'result.json').read_text())['complete'])
            self.assertTrue(failures[0]['actualFinalHostCleanup']['ownedChildRemaining'])
            journal.sealed=True;journal(report)
            self.assertTrue(json.loads((root/'result.json').read_text())['complete'])

    def test_original_known_cleanup_failure_is_not_silently_passed(self):
        calls=[];failure=RuntimeError('owned command failed')
        reader=SimpleNamespace(cleanup_child=lambda:calls.append('owned-cleanup') or dict(exit=1),child=None)
        closing=tc.retirement_closing(SimpleNamespace(reader=reader),failure,lambda:calls.append('source'),calls.append)
        self.assertEqual(calls[:2],['owned-cleanup','source'])
        self.assertFalse(closing['cleanup']['ownedChildRemaining'])
        self.assertFalse(calls[2]['complete'])

    def test_indices_and_complete_before_domains_refuse_missing_mixed_or_duplicate(self):
        for raw in ('','0','1001','2,1','1,1','01','1,2,'):
            with self.subTest(raw=raw),self.assertRaises(Exception):undo.indices_argument(raw)
        self.assertEqual(undo.indices_argument('879,880'),[879,880])
        value=UndoModel().before
        value['clients'][str(1)]=value['clients'][1]
        with self.assertRaises(ValueError):undo.numbered_before(value)


if __name__ == '__main__': unittest.main()
