"""Composition boundary/real retained-byte tests, never live qualification."""
import contextlib
import copy
import json
import os
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import notify_composition as h
import notify_ordinary_owner as owner
import notify_ordinary_receivers as receivers
import notify_ordinary_capture as capture
import notify_p2_capture as p2
import notify_source_capture as source
from host_underlay import read_file
from lab_session import LabSession
from test_notify_finite_delivery import Fixture, PROCESSES, BOOT, PINS
from test_notify_finite_delivery import encode

RIG=Path(__file__).parent


class CompositionOwnerTests(unittest.TestCase):
    def test_ordinary_context_invalid_combinations_refuse_before_owner(self):
        valid=dict(ordinary_context=('exe','lib'),audit={},audit_pin={},collector_factory=lambda current:None)
        changes=[dict(ordinary_context=True),dict(ordinary_context=('exe',)),dict(ordinary_context=['exe','lib']),
            dict(preflight_only=True),dict(audit=None),dict(audit_pin=None),dict(collector_factory=None),
            dict(normal_undo=('x','y')),dict(inspect_kit='x'),dict(netifd_context=('x','y')),
            dict(netifd_context_join=True),dict(subscriber_census=True),dict(signal_probe=True),dict(timeout_probe=True)]
        for change in changes:
            with self.subTest(change=change),patch.object(owner,'OrdinaryOwner',side_effect=AssertionError('constructed')),self.assertRaises(ValueError):
                owner.run_owner(None,42,**(valid|change))

    def route(self,fault=None):
        events=[];made=[];saved=[]
        vm=SimpleNamespace(save=lambda:saved.append(copy.deepcopy(made[0].row)))
        class Fake:
            def __init__(self,*args):self.row=dict(complete=False);self.collector=None;self.sources={'notify-ordinary-actor.uc':(b'',{'sha256':'a'*64})};made.append(self)
            def preflight(self):events.append('preflight')
            def netifd_context(self,inputs,**kwargs):
                events.append(('context',inputs,kwargs));self.row['netifdContext']=dict(complete=True,collectionComplete=True,contextComplete=True,censored=False,sampledProtocolIdentityQualified=True)
                if fault=='context':raise ValueError('context failed')
                if fault=='unqualified':self.row['netifdContext']['sampledProtocolIdentityQualified']=False
                return self.row['netifdContext']
            def stage(self):events.append('stage')
            def close(self):
                events.append('close')
                if self.collector is not None:self.collector.close()
                self.row['complete']=not self.row.get('error')
                if fault=='close':raise ValueError('close failed')
            def guard(self):
                if fault=='guard':raise ValueError('final guard')
        class Collector:
            def prepare(self):
                events.append('prepare')
                if fault=='prepare':raise ValueError('prepare failed')
            def close(self):events.append('collector-close')
        def factory(current):
            events.append('factory');current.collector=Collector()
            if fault=='factory':raise ValueError('constructor after registration')
            return current.collector
        def actor(current,collector,**kwargs):events.append('actor');return dict(complete=True)
        with patch.object(owner,'OrdinaryOwner',Fake),patch.object(owner.actor,'run_ordinary_actor',side_effect=actor):
            if fault=='guard':
                with self.assertRaises(ValueError):owner.run_owner(vm,42,audit={},audit_pin={},collector_factory=factory,ordinary_context=('exe','lib'))
            else:owner.run_owner(vm,42,audit={},audit_pin={},collector_factory=factory,ordinary_context=('exe','lib'))
        return made[0].row,events

    def test_context_is_fresh_before_stage_factory_prepare_and_actor(self):
        row,events=self.route()
        self.assertEqual(events,['preflight',('context',('exe','lib'),{'join':True}),'stage','factory','prepare','actor','close','collector-close'])
        self.assertTrue(row['complete']);self.assertTrue(row['netifdContext']['ordinaryPreparation'])

    def test_context_factory_prepare_close_and_publication_failure_demote(self):
        for fault in ('context','unqualified','factory','prepare','close','guard'):
            with self.subTest(fault=fault):
                row,events=self.route(fault);self.assertIn('close',events);self.assertFalse(row['complete'])
                self.assertFalse(row['netifdContext']['sampledProtocolIdentityQualified'])
                if fault in ('context','unqualified'):self.assertNotIn('stage',events)
                if fault in ('factory','prepare'):self.assertIn('collector-close',events)

    def test_standalone_context_still_refuses_any_created_prepared_or_registered_owner(self):
        for name in ('created','prepare_attempted','collector','actor_report'):
            current=owner.OrdinaryOwner.__new__(owner.OrdinaryOwner)
            current.created=False;current.prepare_attempted=False;current.collector=None;current.actor_report=None
            setattr(current,name,True)
            with self.subTest(name=name),self.assertRaises(ValueError):current.netifd_context(('x','y'),join=True)

    def test_receiver_context_pass_through_keeps_lifecycle_finally(self):
        events=[];seen=[];token=object()
        class Lifecycle:
            def __init__(self,*args):self.actor_started=False
            def prepare(self):events.append('hooks-prepare')
            def close(self,current):events.append(('hooks-close',current))
        def run(vm,lease,**kwargs):seen.append(kwargs);events.append('owner');return token
        with patch.object(receivers,'ReceiverLifecycle',Lifecycle),patch.object(receivers,'run_owner',side_effect=run):
            self.assertIs(receivers.run_with_receivers(None,42,source='source',manifest_sha='a'*64,audit={},audit_pin={},ordinary_context=('exe','lib')),token)
        self.assertEqual(seen[0]['ordinary_context'],('exe','lib'))
        self.assertEqual(events,['hooks-prepare','owner',('hooks-close',token)])


class CompositionCliTests(unittest.TestCase):
    def tool(self):return runpy.run_path(str(RIG/'measure-notify-vm.py'))['main']

    def args(self,root,flags=()):
        profile=root/'profile.json';profile.write_text(json.dumps(dict(schema=1,role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,rigRoot=str(root/'bm-upgrade-acceptance'))))
        return ['--profile',str(profile),'--out',str(root/'out'),'--mode','ordinary-actor','--maintenance',*flags]

    def full(self):return ['--actor-all-receivers','--actor-source-tracer','tracer','--actor-p2-probe','p2','--actor-ordinary-context','--actor-netifd-executable','exe','--actor-netifd-library','lib','--actor-finite-delivery']

    def test_invalid_new_combinations_and_standalone_conflicts_refuse_before_inputs(self):
        cases=[['--actor-finite-delivery'],['--actor-p2-probe','p2'],['--actor-ordinary-context'],
            self.full()+['--actor-preflight'],self.full()+['--actor-netifd-context'],self.full()+['--actor-timeout-probe'],
            self.full()+['--actor-signal-probe'],self.full()+['--mode','passive'],
            ['--actor-netifd-context','--actor-preflight','--actor-netifd-executable','exe','--actor-netifd-library','lib','--actor-timeout-probe']]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);main=self.tool()
                with patch.object(owner,'context_inputs',side_effect=AssertionError('read inputs')),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('lease')),self.assertRaises(SystemExit):main(self.args(root,['--plan',*flags]))
                self.assertFalse((root/'out').exists())

    def execute(self,root,*,plan=False,fault=None):
        main=self.tool();events=[];current_token=object();inner_token=object();p2_token=object()
        path=root/'p2';path.write_bytes(b'P2 fixture')
        pin=read_file(path,100)[1]
        flags=[str(path) if value=='p2' else value for value in self.full()]
        if plan:flags+=['--plan']
        else:flags+=['--actor-hotplug-audit','audit','--actor-hotplug-audit-sha256','a'*64]
        @contextlib.contextmanager
        def lease(*args):events.append('lease');yield 42;events.append('released')
        def make_capture(current,tracer):events.append(('source',current,str(tracer)));return inner_token
        def make_p2(current,binary,*,inner_factory):
            events.append(('p2',current,str(binary)));self.assertIs(inner_factory(current),inner_token);return p2_token
        def run(vm,fd,**kwargs):
            self.assertEqual(fd,42);self.assertEqual(kwargs['ordinary_context'],('exe','lib'))
            self.assertIs(kwargs['pre_apply'],p2.pre_apply_capability)
            self.assertIs(kwargs['inner_factory'](current_token),p2_token)
            row=dict(complete=True,restored=True,cleanup={'complete':True},protocol={'complete':True},collector={'complete':True},
                ordinaryCapture=dict(complete=True,collectionComplete=True,cleanup={'complete':True}),
                netifdContext=dict(complete=True,contextComplete=True,sampledProtocolIdentityQualified=True,ordinaryPreparation=True),
                p2Capture=dict(complete=True,collectionComplete=True,cleanup={'complete':True},jointRaw={'complete':True}),
                threeReceiverCapture=dict(complete=True,collectionComplete=True,censored=False,ownedChildClosed=True,collectorWindowCoveredUp=True,jointRaw={'complete':True},receivers={'selectedCohort':dict.fromkeys(h.finite.ROLES,{})}))
            vm.report.update(ordinaryActor=row,ordinaryReceivers=dict(complete=True,restored=True,namespaceClosed=True,sourceInputsUnchanged=True,closingRaw={'complete':True},watchdog={'stopped':True,'disarmed':True}))
            calls=[]
            def guard():
                calls.append(1)
                if fault=='guard' and len(calls)==2:raise ValueError('after publication')
            return SimpleNamespace(row=row,guard=guard,collector=SimpleNamespace(lifecycle=SimpleNamespace(guard=lambda:None)))
        def replay(current):current.row['finiteDelivery']=dict(complete=True,finiteCandidateComplete=True,candidateDeliveryDrop=0);return current.row['finiteDelivery']
        with patch.object(owner,'context_inputs',return_value=((b'exe',{'sha256':'a'*64}),(b'lib',{'sha256':'b'*64}))),patch.object(owner,'audit_input',return_value=({},{})),patch.object(source,'verified_binary',side_effect=lambda p:Path(p)),patch.object(source,'read_file',return_value=(b'tracer',{'sha256':source.BINARY_SHA256})),patch.object(p2,'BINARY_SHA256',pin['sha256']),patch.object(p2,'BINARY_BYTES',pin['bytes']),patch.object(p2,'OrdinaryP2Capture',side_effect=make_p2),patch.object(capture,'OrdinaryCapture',side_effect=make_capture),patch.object(receivers,'run_with_receivers',side_effect=run),patch.object(h,'replay_closed',side_effect=replay),patch.dict(main.__globals__,target_lock=lease,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),events

    def test_plan_retains_every_optin_without_lease_or_factory_io(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,events=self.execute(Path(directory),plan=True)
            self.assertEqual(code,0);self.assertEqual(events,[])
            for name in ('allReceiversRequested','p2CaptureRequested','ordinaryContextRequested','finiteDeliveryRequested'):self.assertTrue(row[name])
            self.assertFalse(row['acceptance']);self.assertIsNone(row['metrics']['deliveryDrop'])

    def test_same_owner_factory_nesting_and_explicit_context_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,events=self.execute(Path(directory));self.assertEqual(code,0)
            self.assertEqual([v[0] if isinstance(v,tuple) else v for v in events],['lease','p2','source','released'])
            self.assertTrue(row['p2CollectionComplete']);self.assertTrue(row['finiteCandidateComplete'])
            self.assertFalse(row['globalNotifyAccepted']);self.assertFalse(row['measurementComplete']);self.assertIsNone(row['metrics']['deliveryDrop'])

    def test_final_guard_demotes_all_candidate_flags_and_retains_optimistic_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);code,row,events=self.execute(root,fault='guard')
            self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['finiteCandidateComplete']);self.assertIsNone(row['candidateDeliveryDrop'])
            self.assertFalse(row['p2CollectionComplete']);self.assertFalse(row['ordinaryActor']['finiteDelivery']['complete'])
            self.assertTrue((root/'out/unclosed-result.json').exists())

    def test_existing_standalone_stdout_summary_keys_and_default_shape_are_preserved(self):
        from test_notify_source_signal_cli import SignalProbeCliTests
        from test_notify_netifd_context_cli import ContextCliTests
        from test_notify_source_timeout_cli import TimeoutProbeCliTests
        cases=[(SignalProbeCliTests(),{},('sourceSignalProbeComplete','sourceComplete','acceptance')),
            (ContextCliTests(),{},('netifdContextComplete','sourceComplete','acceptance','peerSocketQualified','exclusiveWriterQualified')),
            (ContextCliTests(),{'join':True},('netifdContextComplete','sampledProtocolIdentityQualified')),
            (TimeoutProbeCliTests(),{},('sourceTimeoutProbeComplete','sourceTimeoutCollectionComplete','launcherQualified','sourceComplete','acceptance')),
            (SignalProbeCliTests(),{'enabled':False},())]
        for helper,options,keys in cases:
            with self.subTest(helper=type(helper).__name__,options=options),tempfile.TemporaryDirectory() as directory:
                summaries=[]
                with patch('builtins.print',side_effect=lambda value:summaries.append(json.loads(value))):
                    code,row,unused,saved=helper.actual(Path(directory),**options)
                self.assertEqual(code,0);self.assertEqual(len(summaries),1)
                if keys:
                    for key in keys:self.assertIn(key,summaries[0]);self.assertEqual(summaries[0][key],row[key])
                else:self.assertEqual(set(summaries[0]),{'complete','preflightOnly','actorQualified','collectionComplete','measurementComplete','error','publicationError'})


class CompositionProjectionTests(unittest.TestCase):
    def owner(self,root):
        def guard():
            for pin in current.evidence_pins:
                if read_file(pin['path'],h.finite.MAX_BYTES)[1]!=pin:raise ValueError('retained input drift')
        current=SimpleNamespace(vm=SimpleNamespace(out=root,save=lambda:None),row={},evidence_pins=[],guard=guard,
            before={'bootId':BOOT},processes=PROCESSES)
        return current

    def command(self,root,body=b'output\n',stderr=b''):
        row=dict(label='ordinary-123-driver-up',state='finished',exit=0,remoteSystemReturns=[0],remoteDescendantsUnknown=False,cleanup={'stopped':True})
        for name,value in [('stdout',body),('stderr',stderr+b'bm-decision-command rc=0\n')]:
            p=root/name;p.write_bytes(value);row[name]=dict(read_file(p,100000)[1],truncated=False)
        return row

    def source_row(self,root,raw):
        path=root/'source.raw';path.write_bytes(raw);p=PROCESSES['netifd']
        return dict(complete=True,collectionComplete=True,cleanup={'complete':True},rawPins={'trace':read_file(path,h.finite.MAX_BYTES)[1]},
            before=dict(bootId=BOOT,pid=p.pid,startTicks=p.start_ticks,exe={'sha256':p.executable_sha256},fd=5,socketInode='10100',argvSha256='a'*64,tracerPid=0))

    def test_logical_stderr_is_independently_pinned_exact_parent_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);current=self.owner(root);command=self.command(root,stderr=b'actual diagnostic\n')
            stdout,stderr=h.logical_command(current,command,'actor.stderr')
            self.assertEqual(Path(stderr['path']).read_bytes(),b'actual diagnostic\n')
            provenance=current.row['finiteProvenance']['actor.stderr'];self.assertEqual(provenance['parents'][0]['sha256'],command['stderr']['sha256'])
            self.assertNotEqual(stderr['path'],command['stderr']['path']);self.assertEqual(provenance['removedBytes'],25)
            Path(command['stderr']['path']).write_bytes(b'changed')
            with self.assertRaises(ValueError):current.guard()

    def test_transport_closure_truncation_and_marker_changes_refuse(self):
        changes=[dict(state='running'),dict(exit=1),dict(remoteSystemReturns=[-1]),dict(remoteDescendantsUnknown=True),dict(cleanup={'stopped':False})]
        for change in changes:
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                command=self.command(Path(directory));command.update(change)
                with self.assertRaises(ValueError):h.command_channels(command)
        with tempfile.TemporaryDirectory() as directory:
            command=self.command(Path(directory));command['stderr']['truncated']=True
            with self.assertRaises(ValueError):h.command_channels(command)

    def test_selected_syscalls_use_actual_router_and_full_iov_parser_with_line_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);current=self.owner(root);f=Fixture();first=f.raw['source'].splitlines(keepends=True)[0]
            unrelated=b'1.000000 close(7) = 0 <0.000001>\n'
            row=self.source_row(root,unrelated+f.raw['source'])
            spec=h.selected_source(current,row)
            self.assertEqual(Path(spec['raw']['path']).read_bytes(),f.raw['source'])
            proof=current.row['finiteProvenance']['source-selected.raw']
            self.assertEqual(proof['positions'][0]['ordinal'],2);self.assertEqual(proof['positions'][0]['sha256'],h.finite.sha(first))
            self.assertEqual(len(proof['positions']),5);self.assertEqual(len(proof['unrelated']),1)
            self.assertEqual(proof['parents'][0]['sha256'],row['rawPins']['trace']['sha256'])
            self.assertFalse(f.assess()['sourceComplete'])

    def test_selected_fd_lifecycle_unknown_short_or_foreign_only_source_refuses(self):
        raws=[b'1.000000 close(5) = 0 <0.000001>\n',b'garbage\n',b'1.000000 close(7) = 0 <0.000001>\n',Fixture().raw['source'][:-1]]
        for raw in raws:
            with self.subTest(raw=raw[:60]),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);current=self.owner(root)
                with self.assertRaises(ValueError):h.selected_source(current,self.source_row(root,raw))

    def test_parent_metadata_or_selected_owner_epoch_drift_refuses(self):
        for key,value in [('startTicks','999'),('fd',6),('tracerPid',1)]:
            with self.subTest(key=key),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);current=self.owner(root);row=self.source_row(root,Fixture().raw['source']);row['before'][key]=value
                with self.assertRaises(ValueError):h.selected_source(current,row)

    def test_replay_cannot_borrow_owner_success_or_run_before_normal_close(self):
        with tempfile.TemporaryDirectory() as directory:
            current=self.owner(Path(directory));current.vm.report={}
            with self.assertRaises(ValueError):h.replay_closed(current)
            self.assertFalse(current.row['finiteDelivery']['complete']);self.assertIsNone(current.row['finiteDelivery']['candidateDeliveryDrop'])
            self.assertNotIn('finiteProvenance',current.row)


class CompositionReplayTests(unittest.TestCase):
    """Real adapter/assessor/identity decoders on synthetic closed channels.

    Synthetic process/ELF identities are explicitly patched here. They qualify
    request wiring and retention only, never a live identity or metric.
    """
    owner=CompositionProjectionTests.owner
    source_row=CompositionProjectionTests.source_row
    def fixture(self,root):
        import test_notify_netifd_context as ctx
        import test_notify_subscriber_census as sub
        f=Fixture();sf=sub.Fixture();exe,lib,rows=ctx.fixture()
        current=self.owner(root);current.vm.report={}
        procs=dict(PROCESSES)
        procs['ubusd']=owner.actor.ProcessIdentity(81,'12345',sf.sha)
        procs['netifd']=owner.actor.ProcessIdentity(1784,'612',h.finite.sha(exe))
        current.processes=procs
        # Independent census and context fixtures have a matching aggregate.
        for index,address in enumerate(sf.clients):
            client=bytearray(sf.mem[address])
            struct.pack_into('<I',client,56,900+100*index);sf.mem[address]=bytes(client)
        request=rows[0]['request'];request.update(bootId=BOOT,fd=9,socketInode='10100')
        for row in (rows[0],rows[-1]):
            row['identity'].update(bootId=BOOT,fdLink='socket:[10100]',
                fdInfo='pos:\t0\nflags:\t02004002\nino:\t10100\n',
                socketRows=['0000000000000000: 00000002 00000000 00000000 0001 03 10100'])
        for row in rows[1:-1]:
            if row['address']=='0x500090':row['rawHex']=struct.pack('<I',900).hex()
            if row['address']==f'0x{h.finite.context.OBJECT+0x40:x}':row['rawHex']=struct.pack('<I',1000).hex()
        def put(name,body):
            path=root/name;path.write_bytes(body)
            return read_file(path,h.finite.MAX_BYTES)[1]
        def command(name,body):
            return dict(label='ordinary-100-'+name,state='finished',exit=0,remoteSystemReturns=[0],
                remoteDescendantsUnknown=False,cleanup={'stopped':True},
                stdout=dict(put(name+'.stdout',body),truncated=False),
                stderr=dict(put(name+'.stderr',b'bm-decision-command rc=0\n'),truncated=False))
        graph_command=command('subscriber-census',sf.raw())
        context_command=command('netifd-context',ctx.render(rows))
        actor_rows=[json.loads(line) for line in f.raw['up'].splitlines()]
        for row in actor_rows:
            for key in ('started','finished','monotonic'):
                if key in row:row[key]+=200
            if row.get('kind')=='resources':
                for name,p in procs.items():
                    row['processes'][name].update(pid=p.pid,
                        procStat=f'{p.pid} (ucode worker) S '+' '.join(['0']*18+[p.start_ticks]+['0']*20)+'\n')
        actor_command=command('driver-up',encode(actor_rows))
        for rows_for_role in f.receiver_rows.values():
            for row in rows_for_role:row['mono'][0]+=200
        for status in f.receiver_status.values():
            status['beganMono'][0]+=200;status['endedMono'][0]+=200
        for row in f.frames:row['guestMonotonicNs']+=200*10**9
        # This fixture has only two anonymous graph subscriptions. One selected
        # receiver matches; the remaining missing memberships must stay unknown.
        for row in f.frames:
            if row['send']==1 and row['object']==2000:row['client']=1000
        f.refresh()
        monitor=[json.loads(line) for line in f.raw['monitor'].splitlines()]
        monitor[0]['guestMonotonicNs']+=200*10**9
        monitor[-1]['guestMonotonicNs']+=200*10**9
        monitor[-1]['bytesBeforeFooter']=len(encode(monitor[:-1]))
        p2_pin=put('p2.raw',encode(monitor))
        source_row=self.source_row(root,f.raw['source'].replace(b'sendmsg(5,',b'sendmsg(9,'))
        source_row['before'].update(pid=procs['netifd'].pid,startTicks=procs['netifd'].start_ticks,
            exe={'sha256':procs['netifd'].executable_sha256},fd=9,argvSha256=request['argvSha256'])
        raw_pins={};joint={}
        for role in h.finite.ROLES:
            for channel,suffix in [('raw',''),('status','.status')]:
                pin=put(role+'-'+channel,f.raw[role+suffix])
                raw_pins[role+'-'+channel]={'local':pin};joint[role+'-'+channel]=pin
        joint.update(source=source_row['rawPins']['trace'],p2=p2_pin)
        for name in ('stdout','stderr'):
            joint['actor-'+name]=read_file(actor_command[name]['path'],h.finite.MAX_BYTES)[1]
        current.row.update(complete=True,restored=True,sourceInputsUnchanged=True,cleanup={'complete':True},
            protocol={'complete':True},commands=[actor_command],
            threeReceiverCapture=dict(complete=True,collectionComplete=True,ownedChildClosed=True,
                jointRaw={'complete':True,'pins':joint},recordingStarted=210.,recordingFinished=217.,rawPins=raw_pins),
            p2Capture=dict(complete=True,collectionComplete=True,jointRaw={'complete':True},
                cleanup={'complete':True},recordingStartedNs=210*10**9,recordingFinishedNs=217*10**9,
                stdout=p2_pin,binary={'sha256':h.finite.P2_SHA256}),
            ordinaryCapture=dict(complete=True,collectionComplete=True,jointRaw={'complete':True},
                cleanup={'complete':True},source=source_row),
            subscriberCensus=dict(complete=True,censusComplete=True,censored=False,commands=[graph_command]),
            netifdContext=dict(complete=True,ordinaryPreparation=True,sampledProtocolIdentityQualified=True,
                bookendsComplete=True,expected=request,readerCommands=[context_command],
                inputs=[put('netifd.elf',exe),put('libubus.elf',lib)],rawPins={},
                decoded={'projection':dict(localClientId=900,aggregateObjectId=1000)}))
        current.vm.report['ordinaryReceivers']=dict(complete=True,restored=True,namespaceClosed=True,
            sourceInputsUnchanged=True,closingRaw={'complete':True},watchdog={'stopped':True,'disarmed':True})
        current.collector=SimpleNamespace(lifecycle=SimpleNamespace(pins=PINS))
        saved=[]
        def save():
            saved.append(copy.deepcopy(current.row))
            (root/'result.json').write_text(json.dumps(current.row,allow_nan=False))
        current.vm.save=save
        return current,saved,sf,exe,lib

    @contextlib.contextmanager
    def identities(self,sf,exe,lib):
        with patch.object(h.finite.census,'UBUSD_SHA256',sf.sha),patch.object(h.finite.context,'UBUSD_SHA256',sf.sha),patch.object(h.finite.context,'NETIFD_SHA256',h.finite.sha(exe)),patch.object(h.finite.context,'LIBUBUS_SHA256',h.finite.sha(lib)):
            yield

    def test_full_retained_request_replays_real_assessor_and_both_identity_decoders(self):
        with tempfile.TemporaryDirectory() as directory:
            current,saved,sf,exe,lib=self.fixture(Path(directory))
            with self.identities(sf,exe,lib):proof=h.replay_closed(current)
            self.assertTrue(proof['complete'],proof['errors']);self.assertTrue(proof['sampledIdentityReplayed'])
            self.assertFalse(proof['finiteCandidateComplete']);self.assertIsNone(proof['candidateDeliveryDrop'])
            self.assertEqual(proof['deliveredCandidateObligations'],5)
            self.assertIsNone(proof['deliveryDrop']);self.assertFalse(proof['sourceComplete']);self.assertFalse(proof['globalNotifyAccepted'])
            self.assertEqual(len(saved),1);current.guard()
            request=json.loads(Path(proof['request']['path']).read_bytes())
            self.assertEqual(request['identity']['request'],current.row['netifdContext']['expected'])
            self.assertEqual(request['window']['started'],[210,0]);self.assertEqual(request['publisher']['clientId'],900)
            for name in ('actor.stderr','census.stderr','context.stderr'):
                pin=current.row['finiteProvenance'][name];self.assertEqual(Path(pin['output']['path']).read_bytes(),b'')
                self.assertTrue(pin['parents']);self.assertEqual(pin['removedBytes'],25)

    def test_real_identity_raw_or_source_epoch_drift_censors_full_replay(self):
        for kind in ('graph','context','source-epoch','raw-parent'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                current,saved,sf,exe,lib=self.fixture(Path(directory))
                if kind in ('graph','context'):
                    command=current.row['subscriberCensus']['commands'][0] if kind=='graph' else current.row['netifdContext']['readerCommands'][0]
                    path=Path(command['stdout']['path']);path.write_bytes(b'{}\n')
                    command['stdout']=dict(read_file(path,100)[1],truncated=False)
                elif kind=='source-epoch':current.row['ordinaryCapture']['source']['before']['fd']=8
                else:
                    original=current.vm.save
                    def save():
                        original();Path(current.row['ordinaryCapture']['source']['rawPins']['trace']['path']).write_bytes(b'changed')
                    current.vm.save=save
                with self.identities(sf,exe,lib),self.assertRaises(ValueError):h.replay_closed(current)
                self.assertFalse(current.row['finiteDelivery']['complete']);self.assertIsNone(current.row['finiteDelivery']['candidateDeliveryDrop'])
                self.assertFalse(current.row['complete'])
                if kind=='raw-parent':
                    self.assertTrue((Path(directory)/'unclosed-result.json').exists())
                    self.assertTrue(json.loads((Path(directory)/'unclosed-result.json').read_text())['finiteDelivery']['complete'])
                    self.assertFalse(json.loads((Path(directory)/'result.json').read_text())['finiteDelivery']['complete'])

    def test_demoted_save_failure_keeps_primary_guard_error_and_optimistic_file(self):
        with tempfile.TemporaryDirectory() as directory:
            current,saved,sf,exe,lib=self.fixture(Path(directory));original=current.vm.save
            def save():
                if saved:raise OSError('demoted save failed')
                original();Path(current.row['ordinaryCapture']['source']['rawPins']['trace']['path']).write_bytes(b'changed')
            current.vm.save=save
            with self.identities(sf,exe,lib),self.assertRaisesRegex(ValueError,'retained input drift') as caught:h.replay_closed(current)
            self.assertFalse(current.row['complete']);self.assertFalse(current.row['finiteDelivery']['complete'])
            self.assertEqual(current.row['finiteDelivery']['publicationRecoveryError'],'demoted save failed')
            self.assertTrue(any('demoted publication' in note for note in caught.exception.__notes__))
            self.assertTrue((Path(directory)/'unclosed-result.json').exists())


class SelectedPublicationTests(unittest.TestCase):
    """Real file fences with explicit fake collectors; no live metric proof."""
    def owner(self,root):
        current=SimpleNamespace(row={},before={'bootId':BOOT},processes=dict(PROCESSES),evidence_pins=[],guard=lambda:None)
        current.vm=SimpleNamespace(out=root,report={'ordinaryActor':current.row})
        current.vm.save=lambda:(root/'result.json').write_text(json.dumps(current.vm.report,allow_nan=False)+'\n')
        return current

    def test_owner_process_map_mutation_preserves_the_complete_shared_fixture(self):
        original=dict(PROCESSES)
        try:
            with tempfile.TemporaryDirectory() as directory:
                current=self.owner(Path(directory));process=current.processes['netifd']
                current.processes['netifd']=type(process)(process.pid+1000,process.start_ticks,process.executable_sha256)
                self.assertEqual(len({p.pid for p in current.processes.values()}),5)
                self.assertEqual(PROCESSES,original,'owner mutation leaked into shared daemon process fixture')
                self.assertIsNot(current.processes,PROCESSES)
        finally:
            if PROCESSES!=original:
                PROCESSES.clear();PROCESSES.update(original)

    def full_source(self,root,current):
        from test_notify_finite_delivery import FullFixture
        import notify_selected_socket as selected
        f=FullFixture();pins={}
        def file(name,key):
            destination=root/name;destination.write_bytes(f.raw[key]);pin=read_file(destination,8<<20)[1];pins[name]=pin;return pin
        raw={'trace':file('source.raw','source')}
        for name,key in (('status','source.status'),('transportStderr','transport'),('diagnostic','source.err'),('watchdog-status','watchdog'),('signal-status','signal')):raw[name]=file(name,key)
        p=PROCESSES['netifd'];before=dict(bootId=BOOT,pid=p.pid,startTicks=p.start_ticks,fd=5,socketInode='10100',tracerPid=0,exe={'sha256':p.executable_sha256})
        row=dict(complete=True,collectionComplete=True,cleanup={'complete':True},before=before,rawPins=raw,runId=f.request['source']['ledger']['runId'],
            selectedSocketLedgerRequested=True,forkDiagnosticRequested=True,selectedSocketLedgerQualified=False,
            profile=dict(fullByteFlags=list(selected.fork.profile_flags(selected.CAPTURE_PROFILE,socket_annotations=True)),syscalls=selected.CAPTURE_PROFILE,traceFdFilter=False),captureProfile=selected.CAPTURE_PROFILE,
            holderFences=[dict(label=label,raw=file(label,label),programSha256=h.finite.sha(selected.HOLDERS.encode())) for label in ('opening','closing')])
        return row,pins

    def test_selected_source_keeps_whole_trace_and_actual_holder_pins_ignoring_stored_qualifier(self):
        with tempfile.TemporaryDirectory() as directory:
            current=self.owner(Path(directory));row,pins=self.full_source(Path(directory),current)
            with patch.object(source,'route_record',side_effect=AssertionError('legacy FD filter used')):spec=h.selected_source(current,row)
            self.assertEqual(spec['raw']['sha256'],pins['source.raw']['sha256']);self.assertIn('ledger',spec)
            self.assertEqual(len(current.evidence_pins),8);self.assertIsNone(spec['ledger']['nativeProfile'])

    def test_real_paired_source_projection_and_finite_replay_keep_shared_cap_and_physical_pins(self):
        from test_notify_finite_delivery import owned_source_replay_fixture
        f,original,raw,stream=owned_source_replay_fixture(large_watch=True)
        self.assertGreater(original['transport']['bytes'],source.TRANSPORT_CAP)
        for overflow in (False,True):
            with self.subTest(overflow=overflow),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);current=self.owner(root);row,pins=self.full_source(root,current)
                current.before['bootId']=stream['boot']
                current.processes={**current.processes,'netifd':type(PROCESSES['netifd'])(stream['pid'],str(stream['start_ticks']),PROCESSES['netifd'].executable_sha256)}
                row['before'].update(bootId=stream['boot'],pid=stream['pid'],startTicks=str(stream['start_ticks']))
                for label,key in (('status','status'),('transport','transportStderr'),('diagnostic','diagnostic'),('watchdog','watchdog-status'),('signal','signal-status')):
                    path=root/('paired-'+label);path.write_bytes(f.raw[original[label]['path']]);row['rawPins'][key]=read_file(path,source.STATUS_PAIR_CAP)[1]
                row['runId']=original['runId']
                for label,fence in zip(('opening','closing'),row['holderFences']):
                    path=root/('paired-'+label);path.write_bytes(f.raw[original[label]['path']]);fence['raw']=read_file(path,65536)[1]
                total=original['status']['bytes']+original['transport']['bytes']
                with patch.object(source,'STATUS_PAIR_CAP',total-int(overflow)):
                    if overflow:
                        with self.assertRaisesRegex(ValueError,'pair cap'):h.selected_source(current,row)
                    else:
                        projected=h.selected_source(current,row)
                        self.assertEqual(projected['stream'],stream)
                        proof,ledger=h.finite.replay_selected_source(raw,projected['ledger'],h.finite.Inputs(lambda pin,cap:read_file(pin['path'],cap)[0]),projected['stream'])
                        self.assertTrue(proof['complete']);self.assertTrue(ledger['selectedSocketLedgerQualified'])
                        self.assertEqual(projected['ledger']['transport']['sha256'],row['rawPins']['transportStderr']['sha256'])
                        Path(row['rawPins']['transportStderr']['path']).write_bytes(f.raw[original['transport']['path']]+b'!')
                        with self.assertRaisesRegex(ValueError,'body differs'):h.selected_source(current,row)

    def test_selected_source_unknown_fence_profile_and_changed_physical_input_refuse(self):
        for fault in ('fence','program','profile','drift','closure'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                current=self.owner(Path(directory));row,pins=self.full_source(Path(directory),current)
                if fault=='fence':row['holderFences'][1]['label']='other'
                elif fault=='program':row['holderFences'][0]['programSha256']='f'*64
                elif fault=='profile':row['profile']['fullByteFlags'].remove('-yy')
                elif fault=='closure':row['cleanup']['complete']=False
                else:Path(pins['opening']['path']).write_bytes(b'changed')
                with self.assertRaises(ValueError):h.selected_source(current,row)

    def test_serialized_current_owner_and_selected_bool_cannot_mint_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            current=self.owner(Path(directory));current.row.update(complete=True,restored=True,sourceInputsUnchanged=True,cleanup={'complete':True})
            with self.assertRaisesRegex(ValueError,'actual owner'):h.current_selected_chain(current)
            result=dict(complete=True,finiteRelationComplete=True,selectedDeliveryMetricQualified=True,deliveryDrop=0,finiteCandidateComplete=True,candidateDeliveryDrop=0)
            current.row['finiteDelivery']=result
            with self.assertRaisesRegex(ValueError,'nonserialized'):h.verify_selected_publication(current,result)
            self.assertFalse(result['finiteRelationComplete']);self.assertIsNone(result['deliveryDrop'])

    def token(self,root):
        current=self.owner(root);path=root/'raw';path.write_bytes(b'exact retained bytes\n');pin=read_file(path,8<<20)[1]
        native=dict(nativeFormatterReplayed=True,evidencePins=[pin],deliveryDrop=None)
        current.row['selectedSocketNativeProfile']={'report':pin,'bookends':pin}
        result=dict(complete=True,finiteRelationComplete=True,finiteCandidateComplete=True,candidateDeliveryDrop=0,
            sampledIdentityReplayed=True,selectedDeliveryMetricQualified=True,deliveryDrop=0,errors=[])
        current.row['finiteDelivery']=result;current._finite_selected_publication=h._SelectedPublication(current,result,native,[pin]);current.vm.save()
        return current,result,native,path

    def test_final_publication_rechecks_real_parent_bytes_native_and_exact_saved_body(self):
        with tempfile.TemporaryDirectory() as directory:
            current,result,native,path=self.token(Path(directory))
            with patch.object(h,'current_selected_chain'),patch.object(h.finite,'native_profile',return_value=native) as replay:
                self.assertTrue(h.verify_selected_publication(current,result));self.assertEqual(replay.call_count,1)

    def test_selected_outer_attachment_after_backlog_demotion_and_final_saved_readback(self):
        import notify_named_metrics as named
        with tempfile.TemporaryDirectory() as directory:
            current,result,native,path=self.token(Path(directory))
            result['namedMetricEvidence']={'deliveryDrop':dict(value=0,intendedEvents=5,intendedObligations=15)}
            current.vm.report.update(complete=True,metrics={'deliveryDrop':None,'globalBacklog':23})
            current.vm.save();named.demote(current.vm.report)
            # A prior independent backlog attachment is preserved by selected publication.
            current.vm.report.update(sampledGlobalBacklogMetricQualified=True,globalBacklog=23)
            current.vm.report['metrics']['globalBacklog']=23
            with patch.object(h,'current_selected_chain'),patch.object(h.finite,'native_profile',return_value=native):
                h.attach_selected_publication(current,result);current.vm.save()
                self.assertTrue(h.verify_selected_report(current,result))
            self.assertEqual(current.vm.report['deliveryDrop'],0);self.assertEqual(current.vm.report['globalBacklog'],23)
            self.assertEqual(current.vm.report['metrics']['globalBacklog'],23)
            self.assertTrue(all(current.vm.report[key] is False for key in named.GENERAL))

    def test_selected_outer_late_save_raw_guard_or_metric_drift_demotes_nested_and_outer(self):
        for fault in ('saved','raw','guard','metric','evidence'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                current,result,native,path=self.token(Path(directory));result['namedMetricEvidence']={'deliveryDrop':{'value':0}}
                current.vm.report.update(complete=True,metrics={'deliveryDrop':None});current.vm.save()
                with patch.object(h,'current_selected_chain'),patch.object(h.finite,'native_profile',return_value=native):
                    h.attach_selected_publication(current,result);current.vm.save()
                    if fault=='saved':(Path(directory)/'result.json').write_text('{}\n')
                    elif fault=='raw':path.write_bytes(b'late drift')
                    elif fault=='guard':current.guard=lambda:(_ for _ in ()).throw(ValueError('late guard'))
                    elif fault=='metric':current.vm.report['metrics']['deliveryDrop']=True
                    else:current.vm.report['namedMetricEvidence']['deliveryDrop']['value']=1
                    with self.assertRaises((ValueError,KeyError)):h.verify_selected_report(current,result)
                for row in (result,current.vm.report):
                    self.assertIsNone(row['deliveryDrop']);self.assertFalse(row['selectedDeliveryMetricQualified'])
                    self.assertIsNone(row['namedMetricEvidence']['deliveryDrop']['value'])

    def test_late_parent_native_save_and_owner_faults_demote_every_finite_and_named_field(self):
        for fault in ('raw','native','saved','guard'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                current,result,native,path=self.token(Path(directory))
                if fault=='raw':path.write_bytes(b'changed\n')
                elif fault=='saved':(Path(directory)/'result.json').write_text('{"ordinaryActor":{"finiteDelivery":{}}}\n')
                elif fault=='native':native=dict(native,changed=True)
                else:current.guard=lambda:(_ for _ in ()).throw(ValueError('late owner guard'))
                with patch.object(h,'current_selected_chain'),patch.object(h.finite,'native_profile',return_value=native),self.assertRaises(ValueError):h.verify_selected_publication(current,result)
                self.assertFalse(result['complete']);self.assertFalse(result['finiteRelationComplete']);self.assertFalse(result['finiteCandidateComplete'])
                self.assertFalse(result['selectedDeliveryMetricQualified']);self.assertIsNone(result['deliveryDrop']);self.assertIsNone(result['candidateDeliveryDrop'])
                self.assertIsNone(result['namedMetricEvidence']['deliveryDrop']['value'])

    def test_other_result_or_owner_cannot_reuse_nonserialized_token(self):
        with tempfile.TemporaryDirectory() as directory:
            current,result,native,path=self.token(Path(directory));other=copy.deepcopy(result)
            with self.assertRaisesRegex(ValueError,'nonserialized'):h.verify_selected_publication(current,other,saved=False)
            self.assertIsNone(other['deliveryDrop'])

    def test_monitor_transfer_pin_and_current_epoch_are_checked_before_chunk_derivation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);current=self.owner(root);trace=root/'monitor.trace';trace.write_bytes(b'closed trace bytes\n');pin=read_file(trace,8<<20)[1]
            process=dict(pid=999,startTicks='9990',wire=dict(bootId=BOOT,socket=dict(fd=4,socketInode='12345')))
            row=dict(fullMonitorInputComplete=True,monitorInputCensored=False,cleanup={'complete':True},closingNamespace={'closed':True},
                monitorInputRaw=pin,monitorInputGuestPin=dict(bytes=pin['bytes'],sha256=pin['sha256'],dev=1,inode=2),staged={'trace':dict(dev=1,inode=2)},processProofs=[{'process':process}]*2)
            collector=SimpleNamespace(row=row,tracer=object(),process=process,remote='/tmp/bm-rig-transition-123-p2')
            receipt=dict(alignedFromBirth=True,normalExitObserved=True,provenance=[],rawSha256=pin['sha256'])
            with patch.object(h,'current_selected_chain',return_value=(collector,None)),patch.object(p2,'wire_chunks',return_value=([b'full binary prefix'],receipt),create=True) as chunks:
                spec,parent=h.monitor_input(current,row);self.assertEqual(chunks.call_args.kwargs,dict(root=collector.remote,fd=4))
                self.assertEqual(Path(spec['raw']['path']).read_bytes(),b'full binary prefix');self.assertEqual(parent,pin)
            row['monitorInputGuestPin']['inode']=3
            with patch.object(h,'current_selected_chain',return_value=(collector,None)),self.assertRaisesRegex(ValueError,'staged identity'):h.monitor_input(current,row)



class SupportedCapacityCompositionTests(unittest.TestCase):
    def test_real_projection_and_replay_validate_large_holder_bodies_and_pins(self):
        from test_notify_selected_socket import capacity_holder_fixture
        from test_notify_finite_delivery import owned_source_replay_fixture
        # Reuse the existing complete publication fixture and actual decoder.
        fixture=SelectedPublicationTests();original_processes=dict(PROCESSES)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);current=fixture.owner(root);row,pins=fixture.full_source(root,current)
            f,spec,raw,stream=owned_source_replay_fixture();current.before['bootId']=stream['boot']
            # STREAM.pid occupies the default ubusd PID; retain five distinct owner identities.
            ubusd=current.processes['ubusd']
            current.processes['ubusd']=type(ubusd)(ubusd.pid+1000,ubusd.start_ticks,ubusd.executable_sha256)
            current.processes['netifd']=type(PROCESSES['netifd'])(stream['pid'],str(stream['start_ticks']),PROCESSES['netifd'].executable_sha256)
            self.assertEqual(len({p.pid for p in current.processes.values()}),5)
            self.assertEqual(current.processes['netifd'].pid,stream['pid'])
            self.assertEqual(current.processes['netifd'].start_ticks,str(stream['start_ticks']))
            row['before'].update(bootId=stream['boot'],pid=stream['pid'],startTicks=str(stream['start_ticks']))
            for label,key in (('status','status'),('transport','transportStderr'),('diagnostic','diagnostic'),('watchdog','watchdog-status'),('signal','signal-status')):
                path=root/('cap-'+label);path.write_bytes(f.raw[spec[label]['path']]);row['rawPins'][key]=read_file(path,source.STATUS_PAIR_CAP)[1]
            row['runId']=spec['runId']
            for phase,fence in zip(('opening','closing'),row['holderFences']):
                body,context=capacity_holder_fixture(closing=phase=='closing');path=root/('cap-'+phase);path.write_bytes(body)
                fence['raw']=read_file(path,512<<10)[1];fence['programSha256']=h.finite.sha(__import__('notify_selected_socket').holder_program(context).encode())
            row['holderWatchdogContext']=context
            projected=h.selected_source(current,row)
            proof,ledger=h.finite.replay_selected_source(raw,projected['ledger'],h.finite.Inputs(lambda pin,cap:read_file(pin['path'],cap)[0]),projected['stream'])
            self.assertTrue(proof['complete']);self.assertTrue(ledger['selectedSocketLedgerQualified'])
            bad=copy.deepcopy(row);bad['holderWatchdogContext']['pid']+=1
            with self.assertRaises(ValueError):h.selected_source(current,bad)
            path=Path(row['holderFences'][0]['raw']['path']);path.write_bytes(b'x'+path.read_bytes()[1:])
            with self.assertRaises(ValueError):h.selected_source(current,row)
        self.assertEqual(PROCESSES,original_processes)

