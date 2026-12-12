"""Readonly context wiring fixtures; no guest, source or graph qualification."""
import contextlib
import copy
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import notify_netifd_context as context
import notify_ordinary_actor as actor
import notify_ordinary_capture as capture
import notify_ordinary_owner as owner
import notify_source_capture as source
import test_notify_netifd_context as fixtures
import test_notify_ordinary_capture_cli as legacy
from host_underlay import read_file
from lab_session import LabSession


class ContextInputTests(unittest.TestCase):
    def test_wrong_missing_or_nonregular_local_pair_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'wrong';p.write_bytes(b'unknown ELF')
            for exe,lib in [(p,p),(p,p.parent),(p,p.parent/'missing')]:
                with self.subTest(exe=exe,lib=lib),self.assertRaises((ValueError,OSError)):
                    owner.context_inputs(exe,lib)

    def test_real_local_fixed_elf_pair_pins_and_changed_second_read(self):
        with tempfile.TemporaryDirectory() as directory:
            exe,lib=fixtures.elf(2),fixtures.elf(3)
            ep,lp=Path(directory)/'exe',Path(directory)/'lib';ep.write_bytes(exe);lp.write_bytes(lib)
            with patch.object(context,'NETIFD_SHA256',context.sha(exe)),patch.object(context,'LIBUBUS_SHA256',context.sha(lib)):
                pair=owner.context_inputs(ep,lp)
                self.assertEqual([v[0] for v in pair],[exe,lib])
                self.assertEqual([v[1]['sha256'] for v in pair],[context.sha(exe),context.sha(lib)])
                lp.write_bytes(lib+b'changed')
                with self.assertRaises(ValueError):owner.context_inputs(ep,lp)


class ContextOwnerTests(unittest.TestCase):
    def test_invalid_combinations_refuse_before_owner_construction(self):
        cases=[dict(netifd_context=True),dict(netifd_context=('x','y')),
               dict(netifd_context=['x','y'],preflight_only=True),dict(netifd_context=('x',),preflight_only=True)]
        cases += [dict(netifd_context=('x','y'),preflight_only=True,**kw) for kw in
            (dict(inspect_kit='x'),dict(normal_undo=('x','y')),dict(collector_factory=lambda x:None),
             dict(subscriber_census=True),dict(signal_probe=True),dict(audit={}),dict(audit_pin={}))]
        for kw in cases:
            with self.subTest(kw=kw),patch.object(owner,'OrdinaryOwner',side_effect=AssertionError('constructed')),self.assertRaises(ValueError):
                owner.run_owner(None,42,**kw)

    def routed(self,*,enabled=True,fault=None,join=False):
        events=[];made=[];saved=[]
        vm=SimpleNamespace()
        def save():
            saved.append(copy.deepcopy(made[0].row))
            if fault=='save' and len(saved)==2:raise OSError('after replace')
        vm.save=save
        class Fake:
            def __init__(self,*args):self.row=dict(complete=False);made.append(self)
            def preflight(self):
                events.append('preflight')
                if fault=='preflight':raise ValueError('preflight')
            def netifd_context(self,paths,**kwargs):
                events.append(('context',paths));self.row['netifdContext']=dict(complete=True,collectionComplete=True,contextComplete=True,censored=False,rawPins={'stdout':'kept'})
                if join:
                    self.assert_join=kwargs
                    if kwargs!={'join':True}:raise AssertionError('join routing')
                    self.row['netifdContext'].update(sampledProtocolIdentityQualified=fault!='join-false',
                        decoded=dict(sampledProtocolIdentityQualified=True,brokerGraphMatched=True))
                    self.row['subscriberCensus']=dict(complete=True,censusComplete=True,censored=False)
                elif kwargs:raise AssertionError('default routing changed')
                if fault=='context':raise ValueError('context')
                if fault=='context-false':self.row['netifdContext']['contextComplete']=False
                return self.row['netifdContext']
            def close(self):
                events.append('close');self.row['complete']=not self.row.get('error')
                if fault=='close':raise ValueError('close')
                vm.save()
            def guard(self):
                if fault=='guard':raise ValueError('guard')
        kwargs=dict(preflight_only=True)
        if enabled:kwargs['netifd_context']=('x','y')
        if join:kwargs['netifd_context_join']=True
        with patch.object(owner,'OrdinaryOwner',Fake):
            if fault in ('guard','save'):
                with self.assertRaises((ValueError,OSError)):owner.run_owner(vm,42,**kwargs)
            else:owner.run_owner(vm,42,**kwargs)
        return made[0].row,events,saved

    def test_optin_and_default_preserve_preflight_close_order(self):
        row,events,saved=self.routed()
        self.assertEqual(events,['preflight',('context',('x','y')),'close']);self.assertTrue(row['complete'])
        row,events,saved=self.routed(enabled=False)
        self.assertEqual(events,['preflight','close']);self.assertNotIn('netifdContext',row)

    def test_owner_failure_or_publication_demotes_and_preserves_raw(self):
        for fault in ('preflight','context','context-false','close','guard','save'):
            with self.subTest(fault=fault):
                row,events,saved=self.routed(fault=fault)
                self.assertIn('close',events);self.assertFalse(row['complete'])
                for name in ('complete','collectionComplete','contextComplete'):self.assertFalse(row['netifdContext'][name])
                self.assertTrue(row['netifdContext']['censored'])
                if fault!='preflight':self.assertEqual(row['netifdContext']['rawPins'],{'stdout':'kept'})

    def core(self,root,fault=None,*,join=False,graph_body=None):
        current=owner.OrdinaryOwner.__new__(owner.OrdinaryOwner)
        current.created=False;current.prepare_attempted=False;current.collector=None;current.actor_report=None
        current.row=dict(commands=[],complete=False);current.run_id='a'*32
        current.before=dict(bootId=fixtures.BOOT)
        current.processes={'netifd':SimpleNamespace(key=lambda:(1784,'612',context.NETIFD_SHA256))}
        current.processes['ubusd']=SimpleNamespace(key=lambda:(1041,'575',context.UBUSD_SHA256))
        events=[];saved=[];checks=[]
        def save():
            saved.append(copy.deepcopy(current.row))
            if fault=='save' and current.row.get('netifdContext',{}).get('complete'):raise OSError('publication')
        current.vm=SimpleNamespace(hostname=context.TARGET,save=save)
        def guard():
            for pin in getattr(current,'evidence_pins',[]):
                if read_file(pin['path'],8<<20)[1]!=pin:raise ValueError('local input drift')
        current.guard=guard
        def check(label):
            events.append(label);checks.append(label)
            key=('fence',1 if fault=='fence' and len(checks)>1 else 0)
            return SimpleNamespace(key=lambda:key)
        current.check=check
        ep,lp=root/'exe',root/'lib';ep.write_bytes(b'exe');lp.write_bytes(b'lib')
        pair=((b'exe',read_file(ep,100)[1]),(b'lib',read_file(lp,100)[1]))
        endpoint=dict(pid=1784,fd=9,socketInode='999',libubus_path=context.LIB_PATH)
        before=dict(bootId=fixtures.BOOT,pid=1784,startTicks='612',exe={'sha256':context.NETIFD_SHA256},
            fd=9,socketInode='999',argvSha256='b'*64,socketRows=['x x x x 0001 03 999'],mono=[100,0],
            tracerPid=0,mapsSha256='d'*64)
        raw=b'fixture transcript\n';stderr=b'';rc=1 if fault=='reader-code' else 0
        def command(label,argv,data,**kwargs):
            events.append((label,argv,data,kwargs))
            if label!='netifd-context':
                self.assertEqual(data,source.CENSUS.encode());return b'census'
            self.assertEqual(argv[:3],['/usr/bin/ucode','--','-'])
            self.assertEqual(json.loads(argv[3])['fd'],9);self.assertTrue(argv[3].endswith('\n'))
            self.assertLessEqual(len(argv[3].encode()),1024)
            self.assertEqual(data,Path(owner.__file__).with_name('notify-netifd-context.uc').read_bytes())
            self.assertEqual(kwargs,dict(cap=65536,seconds=2,allow_failure=True))
            marker=f'bm-decision-command rc={rc}\n'.encode()
            record=dict(state='finished',exit=0,remoteSystemReturns=[rc],remoteDescendantsUnknown=False,cleanup={'stopped':True})
            for name,body in [('stdout',raw),('stderr',stderr+marker)]:
                path=root/name;path.write_bytes(body);record[name]=dict(read_file(path,65536)[1],truncated=False)
            if fault=='marker':record['stderr']['sha256']='f'*64
            if fault=='descendants':record['remoteDescendantsUnknown']=True
            if fault=='truncated':record['stdout']['truncated']=True
            current.row['commands'].append(record)
            if fault=='transport':raise TimeoutError('bounded transport')
            if fault=='input-drift':lp.write_bytes(b'changed')
            return actor.DriverCapture(raw,stderr,rc)
        current.command=command
        graph_raw=root/'graph.raw';graph_raw.write_bytes(b'fresh graph fixture\n' if graph_body is None else graph_body)
        graph_pin=read_file(graph_raw,graph_raw.stat().st_size)[1]
        graph=fixtures.graph()
        graph.update(rawSha256=graph_pin['sha256'],rawBytes=graph_pin['bytes'],started=[98,0],finished=[99,0])
        graph['identity'].update(pid=1041,startTicks='575')
        if fault=='graph-epoch':graph['identity']['startTicks']='576'
        if fault=='graph-clock':graph['finished']=[101,0]
        if fault=='graph-bool-clock':graph['finished']=[True,0]
        if fault=='graph-censored':graph.update(censusComplete=False,censored=True)
        def subscriber():
            events.append('fresh-subscriber')
            if graph_body is not None:
                current.row['commands'].append(dict(stdout=dict(path=str(graph_raw))))
            row=dict(complete=True,censusComplete=True,censored=False,bookendsComplete=True,
                beforeFence=('fence',0),afterFence=('fence',0),decoded=graph,
                expected=dict(pid=1041,bootId=fixtures.BOOT,startTicks='575',exeSha256=context.UBUSD_SHA256),
                commands=[dict(stdout=dict(path=str(graph_raw)))],rawPins={'0-stdout':graph_pin},reader={'fixture':'reader'})
            if fault=='graph-fence':row['afterFence']=('fence',1)
            if fault=='graph-missing':row.pop('decoded')
            if fault=='graph-raw':graph_raw.write_bytes(b'drift')
            current.row['subscriberCensus']=row
            return row
        current.subscriber_census=subscriber
        calls=[]
        def census_value(*args,**kwargs):
            calls.append(kwargs);value=copy.deepcopy(before)
            if fault=='socket':value['socketInode']='1000'
            if fault=='source-drift' and len(calls)>1:value['argvSha256']='c'*64
            if join and len(calls)>1:value['mono']=[104,0]
            if fault=='context-after-clock' and len(calls)>1:value['mono']=[101,0]
            return value
        def decode(raw,**kwargs):
            self.assertEqual(kwargs['returncode'],rc);self.assertEqual(kwargs['stderr'],b'')
            if join:self.assertIs(kwargs.get('graph'),graph)
            else:self.assertNotIn('graph',kwargs)
            return dict(started=[101,0],finished=[102,0],brokerGraphMatched=fault!='join-false',sampledProtocolIdentityQualified=fault!='join-false',contextComplete=fault not in ('decode','reader-code'),censored=fault in ('decode','reader-code'),
                rawSha256=context.sha(raw),rawBytes=len(raw),error='fixture refusal')
        with patch.object(owner,'context_inputs',return_value=pair),patch.object(capture,'discover',return_value=({'fixture':True},endpoint)),patch.object(source,'census_value',side_effect=census_value),patch.object(context,'decode_context',side_effect=decode):
            if fault:
                with self.assertRaises((ValueError,OSError,TimeoutError)):current.netifd_context((ep,lp),**({'join':True} if join else {}))
            else:current.netifd_context((ep,lp),**({'join':True} if join else {}))
        return current.row['netifdContext'],events,saved

    def test_component_fixed_transport_census_bookends_and_no_grants(self):
        with tempfile.TemporaryDirectory() as directory:
            row,events,saved=self.core(Path(directory))
            self.assertTrue(row['complete']);self.assertTrue(row['bookendsComplete']);self.assertTrue(row['contextComplete'])
            self.assertEqual(row['sourceCensusSha256'],'083f0d2c4bfc5b559ef9faf47a65f26bd1723f2f1cf1b8ef7b1754745f3b5efd')
            self.assertEqual(len(row['rawPins']),2)
            self.assertEqual(events[0],'netifd-context-before');self.assertEqual(events[-1],'netifd-context-after')
            for name in ('applied','acceptance','sourceComplete','peerSocketQualified','exclusiveWriterQualified','continuousGraphQualified','globalNotifyAccepted','sampledProtocolIdentityQualified'):
                self.assertIs(row[name],False)
            for name in ('deliveryDrop','globalBacklog','notifyToReceiveMs','notifyToApplyMs'):self.assertIsNone(row[name])

    def test_component_closure_transport_census_input_and_publication_failures_keep_raw(self):
        for fault in ('reader-code','marker','descendants','truncated','transport','input-drift','decode','socket','source-drift','fence','save'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                row,events,saved=self.core(Path(directory),fault)
                self.assertFalse(row['complete']);self.assertFalse(row['contextComplete']);self.assertTrue(row['censored'])
                self.assertIn('netifd-context-after',events)
                if fault!='socket':self.assertTrue(row['rawPins'])


    def test_join_uses_fresh_graph_fixed_epoch_pin_clock_and_no_global_grants(self):
        with tempfile.TemporaryDirectory() as directory:
            row,events,saved=self.core(Path(directory),join=True)
            self.assertTrue(row['sampledProtocolIdentityQualified'])
            self.assertEqual(events[:2],['netifd-context-before','fresh-subscriber'])
            self.assertEqual(row['graphBinding']['gapBeforeProjectionNs'],2*10**9)
            self.assertEqual(row['graphBinding']['finished'],[99,0])
            self.assertFalse(row['graphBinding']['atomicSnapshot']);self.assertFalse(row['graphBinding']['abaExcluded'])
            for name in ('sourceComplete','peerSocketQualified','exclusiveWriterQualified','continuousGraphQualified','globalNotifyAccepted'):
                self.assertFalse(row[name])
            self.assertIsNone(row['deliveryDrop']);self.assertIsNone(row['globalBacklog'])

    def test_join_graph_intake_exact_three_mib_and_overflow_preserve_primary(self):
        import notify_subscriber_census as subscriber
        for size,refused in ((2380213,False),(3<<20,False),((3<<20)+1,True)):
            with self.subTest(size=size),tempfile.TemporaryDirectory() as directory:
                self.assertEqual(subscriber.LIMITS['bytes'],3<<20)
                row,events,unused=self.core(Path(directory),'graph-size' if refused else None,
                    join=True,graph_body=b'x'*size)
                self.assertEqual(row['complete'],not refused)
                self.assertTrue(row['bookendsComplete'])
                self.assertIn('netifd-context-after',events)
                self.assertEqual(row['rawPins']['0-stdout']['bytes'],size)
                if refused:
                    self.assertEqual(row['errors'][0],'ValueError: input exceeds byte limit')
                    self.assertFalse(row['sampledProtocolIdentityQualified'])
                    self.assertFalse(any(isinstance(e,tuple) and e[0]=='netifd-context' for e in events))

    def test_join_missing_censored_changed_graph_epoch_clock_and_closing_refuse(self):
        for fault in ('graph-missing','graph-censored','graph-epoch','graph-fence','graph-raw','graph-clock',
                      'graph-bool-clock','context-after-clock','join-false','fence','save','source-drift'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                row,events,saved=self.core(Path(directory),fault,join=True)
                self.assertFalse(row['complete']);self.assertFalse(row['sampledProtocolIdentityQualified'])
                if row.get('decoded'):self.assertFalse(row['decoded']['sampledProtocolIdentityQualified'])

    def test_join_owner_closing_and_publication_demote_component_join(self):
        for fault in ('join-false','close','guard','save'):
            with self.subTest(fault=fault):
                row,events,saved=self.routed(join=True,fault=fault)
                self.assertFalse(row['complete']);self.assertFalse(row['netifdContext']['sampledProtocolIdentityQualified'])
                self.assertFalse(row['netifdContext']['decoded']['sampledProtocolIdentityQualified'])
                self.assertTrue(row['subscriberCensus']['censored'])

    def test_join_bad_api_arguments_refuse_before_owner(self):
        for kwargs in (dict(netifd_context_join=True),dict(netifd_context_join=1),
                dict(netifd_context_join='true',netifd_context=('x','y'),preflight_only=True)):
            with self.subTest(kwargs=kwargs),patch.object(owner,'OrdinaryOwner',side_effect=AssertionError('owner')),self.assertRaises(ValueError):
                owner.run_owner(None,42,**kwargs)


class ContextCliTests(unittest.TestCase):
    tool=legacy.OrdinarySourceCliTests.tool
    profile=legacy.OrdinarySourceCliTests.profile
    args=legacy.OrdinarySourceCliTests.args

    def flags(self):return ['--actor-preflight','--actor-netifd-context','--actor-netifd-executable','exe','--actor-netifd-library','lib']
    def pinned(self,drift=False):
        pair=((b'exe',{'sha256':context.NETIFD_SHA256}),(b'lib',{'sha256':context.LIBUBUS_SHA256}))
        return patch.object(owner,'context_inputs',side_effect=[pair,((b'exe',{'sha256':'f'*64}),pair[1])]) if drift else patch.object(owner,'context_inputs',return_value=pair)

    def test_option_conflicts_refuse_before_output_or_local_input_reads(self):
        cases=[['--actor-netifd-context'],['--actor-netifd-executable','exe'],['--actor-netifd-library','lib'],self.flags()[1:]]
        cases += [self.flags()+['--mode',mode] for mode in ('passive','reconnect','backlog')]
        cases += [self.flags()+kw for kw in (['--actor-signal-probe'],['--actor-subscriber-census'],['--actor-source-tracer','x'],
            ['--actor-inspect-kit','/tmp/bm-rig-transition-123'],['--actor-all-receivers'],
            ['--actor-hotplug-audit','x','--actor-hotplug-audit-sha256','a'*64],
            ['--seconds','9'],['--section','foreign'],['--queue-samples','1'])]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                with patch.object(owner,'context_inputs',side_effect=AssertionError('input read')),self.assertRaises(SystemExit):self.tool()(self.args(root,flags+['--plan']))
                self.assertFalse((root/'out').exists())

    def test_wrong_local_elf_refuses_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with self.assertRaises((ValueError,OSError)):self.tool()(self.args(root,self.flags()+['--plan']))
            self.assertFalse((root/'out').exists())

    def test_plan_is_offline_names_exact_inputs_and_keeps_unknown_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);main=self.tool()
            with self.pinned(),patch.object(owner,'run_owner',side_effect=AssertionError('owner')),patch.dict(main.__globals__,target_lock=lambda *args:self.fail('lock')):
                self.assertEqual(main(self.args(root,self.flags()+['--plan'])),0)
            row=json.loads((root/'out/result.json').read_text())
            self.assertEqual(row['case'],'ordinary-netifd-context-preflight');self.assertTrue(row['readOnly']);self.assertTrue(row['planReady'])
            self.assertEqual(row['netifdContextPhysicalSeconds'],2);self.assertNotIn('fixtureNames',row);self.assertNotIn('bridge',row)
            for name in ('complete','collectionComplete','netifdContextComplete','sourceComplete','ptraceDiagnostic','actorQualified','acceptance','applied'):self.assertIs(row[name],False)
            self.assertTrue(all(value is None for value in row['metrics'].values()))

    def actual(self,root,*,enabled=True,fault=None,join=False):
        main=self.tool();seen=[];saved=[];guards=[]
        @contextlib.contextmanager
        def lock(profile):yield 42
        def guard():
            guards.append(1)
            if fault=='guard' and len(guards)==2:raise ValueError('post save guard')
        def run(vm,lease,**kwargs):
            seen.append(kwargs);self.assertTrue(kwargs['preflight_only'])
            vm.report['ordinaryActor']=dict(complete=True,applied=False)
            if enabled:
                self.assertEqual(kwargs['netifd_context'],('exe','lib'))
                if fault!='missing':vm.report['ordinaryActor']['netifdContext']=dict(complete=fault!='proof',collectionComplete=True,contextComplete=fault!='proof',censored=fault=='proof',rawPins={'stdout':'kept'})
                if join and fault!='missing':
                    self.assertIs(kwargs.get('netifd_context_join'),True)
                    vm.report['ordinaryActor']['netifdContext'].update(sampledProtocolIdentityQualified=fault!='join-false',
                        decoded=dict(sampledProtocolIdentityQualified=True,brokerGraphMatched=True))
                    vm.report['ordinaryActor']['subscriberCensus']=dict(complete=True,censusComplete=True,censored=False)
                elif not join:self.assertNotIn('netifd_context_join',kwargs)
            else:self.assertNotIn('netifd_context',kwargs)
            return SimpleNamespace(guard=guard)
        original=LabSession.save
        def save(vm):
            original(vm);saved.append(copy.deepcopy(vm.report))
            if fault=='save' and len(saved)==1:raise OSError('after replace')
        flags=self.flags() if enabled else ['--actor-preflight']
        if join:flags+=['--actor-netifd-context-join']
        with self.pinned(fault=='input'),patch.object(owner,'run_owner',run),patch.object(LabSession,'save',save),patch.dict(main.__globals__,target_lock=lock,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),seen,saved

    def test_optin_routes_exact_pair_default_has_no_new_kwargs_or_fields(self):
        for enabled in (False,True):
            with self.subTest(enabled=enabled),tempfile.TemporaryDirectory() as directory:
                code,row,seen,saved=self.actual(Path(directory),enabled=enabled)
                self.assertEqual(code,0);self.assertTrue(row['complete'])
                if enabled:self.assertTrue(row['netifdContextComplete']);self.assertFalse(row['sourceComplete'])
                else:self.assertNotIn('netifdContextComplete',row)

    def test_missing_failed_proof_and_publication_demote_keep_raw(self):
        for fault in ('missing','proof','guard','save','input'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);code,row,seen,saved=self.actual(root,fault=fault)
                self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['netifdContextComplete'])
                self.assertFalse(row['ordinaryActor']['complete'])
                if fault!='missing':self.assertEqual(row['ordinaryActor']['netifdContext']['rawPins'],{'stdout':'kept'})
                if fault in ('guard','save'):
                    self.assertTrue((root/'out/unclosed-result.json').is_file());self.assertFalse(saved[-1]['netifdContextComplete'])


    def test_join_flag_requires_context_and_preserves_existing_exclusions_before_io(self):
        cases=[['--actor-netifd-context-join'],['--actor-preflight','--actor-netifd-context-join']]
        cases += [self.flags()+['--actor-netifd-context-join']+flags for flags in
            (['--actor-signal-probe'],['--actor-subscriber-census'],['--actor-all-receivers'],
             ['--actor-source-tracer','x'],['--actor-inspect-kit','/tmp/bm-rig-transition-123'])]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                with patch.object(owner,'context_inputs',side_effect=AssertionError('input')),self.assertRaises(SystemExit):
                    self.tool()(self.args(root,flags+['--plan']))
                self.assertFalse((root/'out').exists())

    def test_join_plan_offline_and_default_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with self.pinned(),patch.object(owner,'run_owner',side_effect=AssertionError('owner')):
                self.assertEqual(self.tool()(self.args(root,self.flags()+['--actor-netifd-context-join','--plan'])),0)
            row=json.loads((root/'out/result.json').read_text())
            self.assertTrue(row['netifdContextJoinRequested']);self.assertFalse(row['sampledProtocolIdentityQualified'])
            self.assertFalse(row['complete']);self.assertFalse(row['sourceComplete'])
            self.assertTrue(all(v is None for v in row['metrics'].values()))

    def test_join_cli_success_and_missing_failed_closing_publication_demotion(self):
        for fault in (None,'missing','proof','join-false','guard','save','input'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                code,row,seen,saved=self.actual(Path(directory),fault=fault,join=True)
                self.assertEqual(code,0 if fault is None else 1)
                self.assertEqual(row['sampledProtocolIdentityQualified'],fault is None)
                self.assertFalse(row['sourceComplete']);self.assertFalse(row['measurementComplete'])
                if fault is not None and fault!='missing':
                    self.assertFalse(row['ordinaryActor']['netifdContext']['decoded']['sampledProtocolIdentityQualified'])


if __name__=='__main__':unittest.main()
