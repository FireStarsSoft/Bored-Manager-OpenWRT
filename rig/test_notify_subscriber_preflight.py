"""Read-only census wiring, raw-file closure and refusal tests; no guest access."""
import contextlib
import copy
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_actor as actor
import notify_ordinary_owner as owner
import notify_subscriber_census as census
from test_notify_subscriber_census import Fixture
from test_notify_ordinary_capture_cli import OrdinarySourceCliTests

RIG=Path(__file__).parent


class SubscriberPreflightTests(unittest.TestCase):
    def fixture_owner(self,root,*,fault=None):
        f=Fixture();obj=object.__new__(owner.OrdinaryOwner);events=[];saves=[]
        obj.created=obj.prepare_attempted=False;obj.collector=obj.actor_report=None
        obj.row=dict(complete=False,commands=[])
        obj.processes={name:actor.ProcessIdentity(81+i,'12345',f.sha) for i,name in enumerate(actor.DAEMONS)}
        obj.processes['ubusd']=actor.ProcessIdentity(81,'12345',f.sha)
        # Keep the other four PIDs unique when ubusd is not first in DAEMONS.
        for i,name in enumerate(n for n in actor.DAEMONS if n!='ubusd'):
            obj.processes[name]=actor.ProcessIdentity(82+i,'12345',f.sha)
        obj.before=dict(bootId=f.expected['bootId'],ubusd=dict(pid=81,startTicks='12345',binary=dict(sha256=f.sha)))
        obj.raw_baseline=dict(processes=dict(ubusd=dict(pid=81,startTicks='12345',exeSha256=f.sha)))
        fence=actor.OwnerFence('a'*32,'b'*32,f.expected['bootId'],'c'*64,'d'*64,'e'*64,'f'*64,obj.processes,1)
        def check(label):
            events.append(label)
            if fault=='closing' and label.endswith('after'):raise ValueError('closing inventory unread')
            if fault=='epoch' and label.endswith('after'):
                processes=dict(obj.processes);processes['netifd']=actor.ProcessIdentity(999,'12345',f.sha)
                return dataclasses.replace(fence,processes=processes,observed_ns=2)
            if fault=='console' and label.endswith('after'):return dataclasses.replace(fence,console_sha256='0'*64)
            return dataclasses.replace(fence,observed_ns=2 if label.endswith('after') else 1)
        obj.check=check;obj.guard=lambda:events.append('guard')
        def save():
            saves.append(copy.deepcopy(obj.row))
            if fault=='publication' and obj.row.get('subscriberCensus',{}).get('complete'):
                raise OSError('after optimistic replace')
        obj.vm=SimpleNamespace(save=save)
        def command(label,argv,data,*,cap,seconds,allow_failure):
            events.append(label)
            self.assertEqual(argv,['/usr/bin/ucode','--','-','81'])
            self.assertEqual(seconds,5);self.assertEqual(cap,3<<20);self.assertTrue(allow_failure)
            self.assertEqual(data,(RIG/'notify-subscriber-census.uc').read_bytes())
            owner.ds.timed_command(argv,5000) # Real per-argv limit, not a mock.
            rows=f.rows()
            if fault=='late':rows[-1]['finished']=[12,1]
            if fault=='closed-refusal':rows[-1].update(complete=False,error='memory read cap',identity=None)
            raw=f.raw(rows) if fault!='malformed' else b'{bad\n'
            code=1 if fault in ('nonzero','closed-refusal') else 0
            diagnostic=b'diagnostic\n' if fault=='diagnostic' else b''
            marker=f'bm-decision-command rc={code}\n'.encode()
            error=diagnostic+marker+(marker if fault=='duplicate-marker' else b'')
            record=dict(state='finished',exit=(1 if fault=='closed-refusal' else 0) if fault!='ssh-exit' else 255,remoteSystemReturns=[code],
                remoteDescendantsUnknown=False,cleanup=dict(stopped=True))
            for name,body in [('stdout',raw),('stderr',error)]:
                path=root/name;path.write_bytes(body)
                record[name]=dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),truncated=False)
            if fault=='truncated':record['stdout']['truncated']=True
            if fault=='hash':record['stdout']['sha256']='0'*64
            if fault=='unknown-child':record['remoteDescendantsUnknown']=True
            obj.row['commands'].append(record)
            if fault=='transport':raise TimeoutError('transport closed after raw retained')
            return actor.DriverCapture(raw,diagnostic,code)
        obj.command=command
        return obj,f,events,saves

    def test_paired_graph_and_physical_raw_with_exact_marker_and_real_argv_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);obj,f,events,saves=self.fixture_owner(root)
            with patch.object(census,'UBUSD_SHA256',f.sha):row=obj.subscriber_census()
            self.assertTrue(row['complete']);self.assertTrue(row['bookendsComplete']);self.assertFalse(row['censored'])
            self.assertEqual(events[0],'subscriber-before');self.assertIn('subscriber-after',events)
            self.assertEqual(row['decoded']['sampledGraph']['aggregate']['objectId'],1000)
            self.assertEqual(row['rawPins']['0-stderr']['bytes'],len(b'bm-decision-command rc=0\n'))
            self.assertEqual(row['decoded']['rawSha256'],row['rawPins']['0-stdout']['sha256'])
            self.assertEqual(obj.evidence_pins,[row['reader']])
            for key in ('sourceComplete','peerSocketQualified','exclusiveWriterQualified','continuousGraphQualified','acceptance','globalNotifyAccepted'):
                self.assertIs(row[key],False)
            self.assertIsNone(row['deliveryDrop']);self.assertIsNone(row['globalBacklog'])

    def test_failure_raw_retained_and_five_process_closing_always_attempted(self):
        for fault in ('transport','nonzero','ssh-exit','diagnostic','malformed','late','truncated','hash','unknown-child','duplicate-marker','closing','epoch','console'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                obj,f,events,saves=self.fixture_owner(Path(directory),fault=fault)
                with patch.object(census,'UBUSD_SHA256',f.sha),self.assertRaises((ValueError,TimeoutError)):
                    obj.subscriber_census()
                row=obj.row['subscriberCensus'];self.assertFalse(row['complete']);self.assertFalse(row['censusComplete']);self.assertTrue(row['censored'])
                self.assertEqual(set(row['rawPins']),{'0-stdout','0-stderr'});self.assertIn('subscriber-after',events)
                self.assertTrue(row['errors']);self.assertEqual(len(row['commands']),1)

    def test_closed_nonzero_reader_surfaces_censored_footer_instead_of_transport_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            obj,f,events,unused=self.fixture_owner(Path(directory),fault='closed-refusal')
            with patch.object(census,'UBUSD_SHA256',f.sha),self.assertRaisesRegex(ValueError,
                    'subscriber paired reader refused: reader censored/incomplete: memory read cap'):
                obj.subscriber_census()
            row=obj.row['subscriberCensus']
            self.assertFalse(row['complete']);self.assertTrue(row['censored'])
            self.assertFalse(row['decoded']['censusComplete'])
            self.assertIn('subscriber-after',events);self.assertTrue(row['bookendsComplete'])
            self.assertEqual(row['commands'][0]['remoteSystemReturns'],[1])
            self.assertIsNone(row['deliveryDrop']);self.assertIsNone(row['globalBacklog'])

    def test_wrong_owner_broker_epoch_refuses_before_reader_command(self):
        with tempfile.TemporaryDirectory() as directory:
            obj,f,events,saves=self.fixture_owner(Path(directory));obj.before['ubusd']['pid']=99
            with self.assertRaisesRegex(ValueError,'owner broker epoch'):obj.subscriber_census()
            self.assertNotIn('subscriber-census',events);self.assertIn('subscriber-after',events)
            self.assertFalse(obj.row['subscriberCensus']['complete'])

    def test_transient_first_retention_read_failure_cannot_requalify_later(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);obj,f,events,saves=self.fixture_owner(root)
            original=owner.read_file;reads=[]
            def read(path,*args,**kw):
                if Path(path)==root/'stdout':
                    reads.append(str(path))
                    if len(reads)==1:raise OSError('transient raw read')
                return original(path,*args,**kw)
            with patch.object(owner,'read_file',read),patch.object(census,'UBUSD_SHA256',f.sha),self.assertRaisesRegex(ValueError,'raw retention refused'):
                obj.subscriber_census()
            # The retained file is valid on a later independent read. That
            # cannot erase the earlier unread retention attempt in this run.
            self.assertEqual(original(root/'stdout',2<<20)[0],f.raw())
            row=obj.row['subscriberCensus'];self.assertTrue(row['errors']);self.assertFalse(row['complete'])
            self.assertFalse(row['censusComplete']);self.assertTrue(row['censored']);self.assertIn('subscriber-after',events)

    def test_mutation_or_reuse_refuses_without_another_sample(self):
        for attr,value in [('created',True),('prepare_attempted',True),('collector',object()),('actor_report',{})]:
            with self.subTest(attr=attr),tempfile.TemporaryDirectory() as directory:
                obj,f,events,saves=self.fixture_owner(Path(directory));setattr(obj,attr,value)
                with self.assertRaises(ValueError):obj.subscriber_census()
                self.assertEqual(events,[])
        with tempfile.TemporaryDirectory() as directory:
            obj,f,events,saves=self.fixture_owner(Path(directory));obj.row['subscriberCensus']={}
            with self.assertRaisesRegex(ValueError,'reused'):obj.subscriber_census()

    def test_after_replace_save_failure_demotes_and_retries_failed_record(self):
        with tempfile.TemporaryDirectory() as directory:
            obj,f,events,saves=self.fixture_owner(Path(directory),fault='publication')
            with patch.object(census,'UBUSD_SHA256',f.sha),self.assertRaisesRegex(OSError,'optimistic'):obj.subscriber_census()
            self.assertTrue(saves[-2]['subscriberCensus']['complete']);self.assertFalse(saves[-1]['subscriberCensus']['complete'])
            self.assertFalse(obj.row['subscriberCensus']['censusComplete']);self.assertTrue(obj.row['subscriberCensus']['censored'])

    def test_run_owner_readonly_seam_and_close_failure_demotes_graph(self):
        for fault in (None,'census','close','publication'):
            with self.subTest(fault=fault):
                events=[];made=[]
                class Fake:
                    def __init__(self,*args):self.row=dict(complete=False);made.append(self)
                    def preflight(self):events.append('preflight')
                    def subscriber_census(self):
                        events.append('census');self.row['subscriberCensus']=dict(complete=True,censusComplete=True,censored=False)
                        if fault=='census':raise ValueError('sample failed')
                    def close(self):
                        events.append('close');self.row['complete']=not self.row.get('error')
                        if fault=='close':raise ValueError('close failed')
                    def guard(self):
                        events.append('guard')
                        if fault=='publication':raise ValueError('final guard')
                with patch.object(owner,'OrdinaryOwner',Fake):
                    if fault=='publication':
                        with self.assertRaises(ValueError):owner.run_owner(SimpleNamespace(save=lambda:None),42,preflight_only=True,subscriber_census=True)
                    else:owner.run_owner(SimpleNamespace(save=lambda:None),42,preflight_only=True,subscriber_census=True)
                self.assertEqual(events[:3],['preflight','census','close'])
                self.assertEqual(made[0].row['subscriberCensus']['complete'],fault is None)

    def test_run_owner_bad_combinations_refuse_before_constructing(self):
        for kw in [dict(subscriber_census=1),dict(subscriber_census=True),
                   dict(subscriber_census=True,preflight_only=True,inspect_kit='x'),
                   dict(subscriber_census=True,preflight_only=True,normal_undo=('x','y')),
                   dict(subscriber_census=True,preflight_only=True,collector_factory=lambda x:None)]:
            with self.subTest(kw=kw),patch.object(owner,'OrdinaryOwner',side_effect=AssertionError('constructed')),self.assertRaises(ValueError):
                owner.run_owner(None,42,**kw)


class SubscriberPreflightCliTests(unittest.TestCase):
    tool=OrdinarySourceCliTests.tool
    profile=OrdinarySourceCliTests.profile
    args=OrdinarySourceCliTests.args

    def test_options_refuse_before_output_or_owner_io(self):
        cases=[['--mode',mode,'--actor-subscriber-census','--actor-preflight','--plan'] for mode in ('passive','reconnect','backlog')]
        cases += [['--actor-subscriber-census','--plan',*extra] for extra in [[],
            ['--actor-preflight','--actor-source-tracer','missing'],
            ['--actor-preflight','--actor-inspect-kit','/tmp/bm-rig-transition-123']]]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                with patch.object(owner,'run_owner',side_effect=AssertionError('owner invoked')),self.assertRaises(SystemExit):self.tool()(self.args(root,flags))
                self.assertFalse((root/'out').exists())

    def test_plan_is_offline_and_pins_new_consumed_sources_without_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool()
            with patch.object(owner,'run_owner',side_effect=AssertionError('owner invoked')),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('offline plan took lease')):
                code=main(self.args(root,['--actor-preflight','--actor-subscriber-census','--plan']))
            row=json.loads((root/'out/result.json').read_text());self.assertEqual(code,0)
            self.assertTrue(row['readOnly']);self.assertTrue(row['planReady']);self.assertFalse(row['ptraceDiagnostic'])
            self.assertEqual(row['subscriberCensusPhysicalSeconds'],5);self.assertEqual(row['subscriberCensusLimits']['seconds'],2)
            for key in ('complete','collectionComplete','subscriberCensusComplete','actorQualified','acceptance','sourceComplete','peerSocketQualified','exclusiveWriterQualified','continuousGraphQualified','globalNotifyAccepted'):
                self.assertIs(row[key],False)
            self.assertTrue(all(value is None for value in row['metrics'].values()))
            for name in ('notify-subscriber-census.uc','notify_subscriber_census.py','notify_ordinary_owner.py','measure-notify-vm.py'):self.assertIn(name,row['toolHashes'])

    def actual(self,root,*,enabled=True,proof=True,publication=False):
        main=self.tool();seen=[]
        @contextlib.contextmanager
        def lease(profile):yield 42
        def run(vm,fd,**kw):
            seen.append(kw);self.assertTrue(kw['preflight_only']);self.assertNotIn('collector_factory',kw)
            if enabled:self.assertIs(kw['subscriber_census'],True)
            else:self.assertNotIn('subscriber_census',kw)
            vm.report['ordinaryActor']=dict(complete=True,applied=False)
            if enabled:vm.report['ordinaryActor']['subscriberCensus']=dict(complete=proof,censusComplete=proof,censored=not proof)
            return SimpleNamespace(guard=lambda:None)
        from lab_session import LabSession
        original=LabSession.save;calls=[]
        def save(vm):
            original(vm);calls.append(copy.deepcopy(vm.report))
            if publication and len(calls)==1:raise OSError('after replace')
        flags=['--actor-preflight']+(['--actor-subscriber-census'] if enabled else [])
        with patch.object(owner,'run_owner',run),patch.object(LabSession,'save',save),patch.dict(main.__globals__,target_lock=lease,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),seen,calls

    def test_optin_collects_graph_but_never_actor_delivery_or_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen,calls=self.actual(Path(directory))
            self.assertEqual(code,0);self.assertTrue(row['subscriberCensusComplete']);self.assertTrue(row['collectionComplete'])
            self.assertFalse(row['actorQualified']);self.assertFalse(row['sourceComplete']);self.assertFalse(row['measurementComplete']);self.assertFalse(row['acceptance'])

    def test_default_readonly_preflight_has_no_new_kwargs_or_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen,calls=self.actual(Path(directory),enabled=False)
            self.assertEqual(code,0);self.assertNotIn('subscriberCensusComplete',row);self.assertFalse(row['collectionComplete'])

    def test_missing_proof_cannot_borrow_owner_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen,calls=self.actual(Path(directory),proof=False)
            self.assertEqual(code,1);self.assertFalse(row['subscriberCensusComplete']);self.assertTrue(row['ordinaryActor']['subscriberCensus']['censored'])

    def test_outer_publication_failure_preserves_unclosed_and_demotes_census(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);code,row,seen,calls=self.actual(root,publication=True)
            self.assertEqual(code,1);self.assertTrue((root/'out/unclosed-result.json').is_file())
            self.assertTrue(calls[0]['subscriberCensusComplete']);self.assertFalse(row['subscriberCensusComplete'])
            self.assertFalse(row['ordinaryActor']['subscriberCensus']['censusComplete']);self.assertTrue(row['ordinaryActor']['subscriberCensus']['censored'])


if __name__=='__main__':unittest.main()
