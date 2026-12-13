"""Local retained-byte and physical-publication tests; never a live trace."""
import copy
import contextlib
import json
import pathlib
import os
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_source_capture as capture
from test_source_iov_witness import STREAM, syscall


class SourceCommandGuardTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        import notify_ordinary_owner as ordinary
        import notify_source_fork as fork
        import notify_selected_socket as selected
        with tempfile.TemporaryDirectory() as directory,contextlib.ExitStack() as stack:
            root=pathlib.Path(directory);events=[];version=[0];paths={}
            for name in ('binary','module','fork','selected'):
                paths[name]=root/name;paths[name].write_bytes(name.encode())
            stack.enter_context(patch.object(capture,'__file__',str(paths['module'])))
            stack.enter_context(patch.object(fork,'__file__',str(paths['fork'])))
            stack.enter_context(patch.object(selected,'__file__',str(paths['selected'])))
            owner=ordinary.OrdinaryOwner.__new__(ordinary.OrdinaryOwner)
            owner.before={'bootId':STREAM['boot']};owner.processes={'netifd':SimpleNamespace(key=lambda:(101,'1010','a'*64))}
            owner.counter=0;owner.cleanup_mode=False;owner.deadline=time.monotonic()+60
            owner.row={'commands':[]};owner.vm=SimpleNamespace(ssh=['fixture-no-dispatch'],out=root,save=lambda:None)
            owner.guard=lambda:events.append(('owner',version[0]))
            item=capture.SourceCapture.__new__(capture.SourceCapture);item.owner=owner
            item.owner_epoch=capture.owner_source_epoch(owner);item.binary=paths['binary']
            item.binary_pin=capture.read_file(item.binary,100)[1];item.source_pin=capture.read_file(paths['module'],100)[1]
            item.fork_diagnostic=True;item.selected_socket_ledger=True
            item.fork_pin=capture.read_file(paths['fork'],100)[1];item.selected_pin=capture.read_file(paths['selected'],100)[1]
            item.capture_profile=selected.CAPTURE_PROFILE
            item.row=dict(selectedSocketLedgerQualified=True,selectedSocketLedger=dict(qualifiedLedgerAvailable=True,censored=False),
                captureProfile=item.capture_profile,profile=dict(fullByteFlags=list(fork.profile_flags(item.capture_profile,socket_annotations=True)),
                    syscalls=item.capture_profile,traceFdFilter=False))
            def bounded(argv,*,record,**kwargs):
                events.append(('dispatch',version[0]));version[0]+=1
                record.update(state='finished',exit=0,remoteSystemReturns=[0],remoteDescendantsUnknown=False,
                    cleanup={'stopped':True},stdout={'truncated':False},stderr={'truncated':False})
                return dict(stdout=b'receipt',stderr=b'bm-decision-command rc=0\n')
            dispatch=stack.enter_context(patch.object(ordinary.ds,'bounded_command',side_effect=bounded))
            yield item,owner,events,version,paths,dispatch,bounded

    def test_actual_owner_command_supplies_two_uncached_full_guards_and_standalone_keeps_full_guard(self):
        with self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
            for unused in range(2):self.assertEqual(item.command('proof',['fixture'],b'data',cap=123),b'receipt')
            self.assertEqual(events,[('owner',0),('dispatch',0),('owner',1),('owner',1),('dispatch',1),('owner',2)])
            self.assertEqual([c['label'] for c in owner.row['commands']],['ordinary-001-source-proof','ordinary-002-source-proof'])
            for call in dispatch.call_args_list:
                self.assertEqual(call.kwargs['stdout_cap'],123);self.assertEqual(call.kwargs['input_bytes'],b'data')
                self.assertEqual(call.kwargs['timeout'],28)
            events.clear();item.guard();self.assertEqual(events,[('owner',2)])

    def test_physical_local_pin_and_owner_epoch_drift_at_either_bookend_refuses_and_demotes(self):
        for edge in ('opening','closing'):
            for fault in ('binary','module','fork','selected','owner-epoch'):
                with self.subTest(edge=edge,fault=fault),self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
                    def drift():
                        if fault=='owner-epoch':owner.before['bootId']='00000000-0000-0000-0000-000000000000'
                        else:paths[fault].write_bytes(b'changed physical input')
                    if edge=='opening':drift()
                    else:
                        def changed(*args,**kwargs):
                            value=bounded(*args,**kwargs);drift();return value
                        dispatch.side_effect=changed
                    with self.assertRaises(ValueError):item.command('proof',['fixture'])
                    self.assertEqual(dispatch.call_count,0 if edge=='opening' else 1)
                    self.assertFalse(item.row['selectedSocketLedgerQualified'])
                    self.assertFalse(item.row['selectedSocketLedger']['qualifiedLedgerAvailable'])
                    self.assertTrue(item.row['selectedSocketLedger']['censored'])

    def test_delegated_full_guard_failures_preserve_original_exception_and_demote(self):
        for edge in ('opening','closing'):
            for error in (ValueError('owner source drift'),KeyboardInterrupt('interrupted full guard')):
                with self.subTest(edge=edge,error=type(error).__name__),self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
                    def guard():
                        events.append(('owner',version[0]))
                        if version[0]==(0 if edge=='opening' else 1):raise error
                    owner.guard=guard
                    with self.assertRaises(type(error)) as caught:item.command('proof',['fixture'])
                    self.assertIs(caught.exception,error);self.assertEqual(dispatch.call_count,0 if edge=='opening' else 1)
                    self.assertFalse(item.row['selectedSocketLedgerQualified'])

    def test_closing_local_drift_still_refuses_before_up_and_retains_failed_ledger(self):
        with self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
            item.header={'tracerPid':201};item.began=time.monotonic();item.seconds=7;item.child=SimpleNamespace(poll=lambda:None)
            item.census=lambda *args:item.command('before-up',['fixture'])
            def changed(*args,**kwargs):
                result=bounded(*args,**kwargs);paths['binary'].write_bytes(b'drift during census');return result
            dispatch.side_effect=changed
            with self.assertRaisesRegex(ValueError,'local source/tracer drift'):item.before_up()
            self.assertEqual(events,[('owner',0),('owner',0),('dispatch',0),('owner',1)])
            self.assertFalse(item.row['selectedSocketLedgerQualified']);self.assertEqual(len(owner.row['commands']),1)

RUN='a'*32
LIB='/lib/libubus.so.20250516'
WATCHDOG=b'{"directTracerReturn":0}\n'
TRANSPORT=b'bm-decision-command rc=0\n'


class SelectedSocketCaptureSeamTests(unittest.TestCase):
    def test_opt_in_changes_only_source_profile_argv_and_defaults_remain_exact(self):
        args=['/tmp/bm-rig-transition-123-source-witness','101','5',RUN,'7','1010']
        self.assertEqual(capture.source_program(RUN,args),capture.source_program(RUN,args,selected_socket_ledger=False))
        self.assertEqual(capture.source_launch(RUN,args),capture.source_launch(RUN,args,selected_socket_ledger=False))
        old=capture.fork_supervisor().splitlines();new=capture.fork_supervisor(selected_socket_ledger=True).splitlines()
        self.assertEqual(len(old),len(new));delta=[(a,b) for a,b in zip(old,new) if a!=b]
        self.assertEqual(len(delta),1);self.assertIn("'-yy'",delta[0][1]);self.assertNotIn("'-yy'",delta[0][0])
        self.assertEqual(capture.source_program(RUN,args,fork_diagnostic=True),capture.source_program(RUN,args,fork_diagnostic=True,selected_socket_ledger=False))

    def test_ledger_boolean_and_fork_dependency_refuse_before_launch(self):
        args=['/tmp/bm-rig-transition-123-source-witness','101','5',RUN,'7','1010']
        for value,fork in ((True,False),(1,True),('true',True),(None,True)):
            with self.subTest(value=value,fork=fork),self.assertRaises(ValueError):capture.source_program(RUN,args,fork_diagnostic=fork,selected_socket_ledger=value)

    def test_holder_read_failure_precedes_source_mkdir_and_any_source_staging(self):
        item=object.__new__(capture.SourceCapture);item.attempted=False;item.selected_socket_ledger=True;item.row={}
        item.census=lambda label:dict(bootId=STREAM['boot'],pid=101,startTicks='1010',socketInode='10100')
        item.runtime_census=lambda label:{};writes=[];item.command=lambda *a,**k:writes.append(a)
        item.holder_census=lambda label:(_ for _ in ()).throw(ValueError('holder unread'))
        with self.assertRaisesRegex(ValueError,'holder unread'):item.prepare()
        self.assertEqual(writes,[]);self.assertFalse(item.attempted)

    def test_holder_raw_local_identity_is_retained_separately_from_transport(self):
        from test_notify_selected_socket import holder,encode
        from notify_selected_socket import HOLDERS,HOLDER_CAP
        with tempfile.TemporaryDirectory() as directory:
            item=object.__new__(capture.SourceCapture);item.pid=101;item.before=dict(bootId=STREAM['boot'],startTicks='1010',socketInode='10100')
            item.row={'holderFences':[]};item.owner=SimpleNamespace(vm=SimpleNamespace(out=pathlib.Path(directory)));item.save=lambda:None
            calls=[];raw=encode(holder())
            def command(*args,**kw):calls.append((args,kw));return raw
            item.command=command
            self.assertEqual(item.holder_census('opening'),raw);pin=item.row['holderFences'][0]['raw']
            self.assertEqual(pathlib.Path(pin['path']).read_bytes(),raw);self.assertIn('identity',pin)
            self.assertEqual(calls[0][1]['cap'],HOLDER_CAP);self.assertEqual(calls[0][0][2],HOLDERS.encode())


def encode(row):return (json.dumps(row,separators=(',',':'))+'\n').encode()


def status():
    return [dict(kind='header',schema=1,runId=RUN,pid=101,fd=5,startTicks='1010',tracerPid=201,tracerStartTicks='2010',mono=[50,0],seconds=9),
        dict(kind='footer',schema=1,runId=RUN,mono=[59,50000000],recordingFinished=[59,0],reportedUloopExit=0,directTracerReturn=0,
             tracerGone=True,detached=True,forced=False,complete=True,errors=[])]


def replay(raw=None,rows=None,**kw):
    return capture.replay(syscall() if raw is None else raw,b'',b''.join(map(encode,status() if rows is None else rows)),WATCHDOG,TRANSPORT,
                          stream=copy.deepcopy(STREAM),run_id=RUN,**kw)


def control(call,args,returned='0'):
    return ('1.000001 '+call+'('+args+') = '+returned+' <0.000001>\n').encode()


def census():
    stamp=dict(dev=dict(major=0,minor=30),inode=799,uid=0,gid=0,mode=0o755,nlink=1,size=10,mtime=1,ctime=1,type='file')
    pin=lambda path:dict(path=path,sha256='b'*64,identity=copy.deepcopy(stamp))
    lib=pin(LIB);lib['sha256']=capture.LIBUBUS_SHA256
    return dict(schema=1,hostname='bm-upgrade-acceptance',bootId=STREAM['boot'],pid=101,startTicks='1010',fd=5,
        socketInode='10100',fdLink='socket:[10100]',fdInfo='pos:\t0\nflags:\t02004002\nino:\t10100\n',tasks=['101'],tracerPid=0,
        exe=pin('/sbin/netifd'),argvSha256='c'*64,loadedLib=lib,mapRanges=[dict(range='1000-2000',permissions='r-xp',offset='00000000',backingSha256=capture.LIBUBUS_SHA256)],
        mapsSha256='d'*64,socketRows=['0000000000000000: 00000002 00000000 00000000 0001 03 10100'],
        runtime=[pin('/lib/libc.so'),pin('/lib/libgcc_s.so.1')],mono=[40,0])


def source_owned_fixture():
    from test_notify_source_timeout_probe import owned_fixture,owned_encode,NONCE
    value=owned_fixture('timeout');inner,receipt=term_status()
    inner[0].update(runId=NONCE,mono=[100,100000000])
    inner[1].update(runId=NONCE,mono=[107,150000000],recordingFinished=[107,100000000],launchedMono=[100,80000000])
    receipt['runId']=NONCE;inner[1]['signalReceipt']=receipt
    target=next(v for v in value if isinstance(v,dict) and v.get('kind')=='targetGate')['self']
    for index,v in enumerate(value):
        if isinstance(v,dict) and v.get('kind') in ('header','footer'):
            value[index]=dict(schema=2,kind='source',nonce=NONCE,self=copy.deepcopy(target['stat']),status=target['status'],record=inner[0 if v['kind']=='header' else 1])
        elif isinstance(v,dict) and v.get('kind')=='signal' and v['signal']=='TERM':v.update(before=[108,0],mono=[108,10000000])
        elif isinstance(v,dict) and v.get('kind') in ('watchEnd','cancelDone'):v['mono']=[108,50000000]
    return value,owned_encode(value),receipt



def source_fixture_status(raw,run,boot,*,prefix=False):
    from test_notify_source_timeout_probe import fixture_streams
    out,err=fixture_streams(raw,marker=not prefix)
    return capture.source_status(out,run,boot,stderr=err,prefix=prefix)

class SourceOwnedLauncherTests(unittest.TestCase):
    def test_actual_file_backed_arm_reads_owned_prefix_before_source_header_and_closes_local_fixture(self):
        import sys
        from test_notify_source_timeout_probe import NONCE,BOOT,owned_encode,fixture_streams
        value,unused,receipt=source_owned_fixture()
        prefix=owned_encode(value[:next(i for i,v in enumerate(value) if isinstance(v,dict) and v.get('kind')=='source' and v['record']['kind']=='footer')])
        prefix,stderr_prefix=fixture_streams(prefix)
        for invalid in (False,True):
            with self.subTest(invalid=invalid),tempfile.TemporaryDirectory() as directory:
                raw=prefix.replace(NONCE.encode(),b'b'*32) if invalid else prefix
                script='import sys,time;body=sys.stdin.buffer.read();assert 0<len(body)<=32768;sys.stdout.buffer.write('+repr(raw)+');sys.stdout.buffer.flush();sys.stderr.buffer.write('+repr(stderr_prefix)+');sys.stderr.buffer.flush();time.sleep(5)'
                root=pathlib.Path(directory);item=object.__new__(capture.SourceCapture)
                item.prepared=True;item.child=None;item.closed=False;item.remote='/tmp/bm-rig-transition-123-source-witness'
                item.pid=101;item.fd=5;item.run=NONCE;item.seconds=7;item.before=dict(startTicks='1010',bootId=BOOT)
                item.owner=SimpleNamespace(vm=SimpleNamespace(ssh=[sys.executable,'-B','-c',script],out=root),evidence_pins=[])
                item.status=root/'status';item.stderr=root/'stderr';item.row={};item.header=None
                item.save=lambda:None;item.guard=lambda:None;item.metadata=lambda label:{};item.census=lambda *args:{}
                from test_notify_source_timeout_probe import runtime_rows
                item.command=lambda *args,**kwargs:b''.join(map(encode,runtime_rows()))
                item.runtime_before=item.runtime_census('runtimeBefore')
                item.prepare_launch()
                try:
                    if invalid:
                        with self.assertRaises(ValueError):item.arm()
                    else:
                        item.arm();self.assertTrue(item.row['tracingAttached']);self.assertEqual(item.header['pid'],101)
                        self.assertEqual(item.status.read_bytes(),raw);self.assertTrue(item.row['launcherPrefix']['prefixQualified'])
                        self.assertEqual(set(item.row['launcherPrefixPins']),{'stdout','stderr'})
                        self.assertEqual(item.stderr.read_bytes(),stderr_prefix)
                        self.assertGreater(len(item.owner.evidence_pins),0)
                finally:
                    if item.child and item.child.poll() is None:
                        proof=capture.launcher.close_local_ssh(item.child,capture.launcher.local_epoch(item.child));self.assertTrue(proof['groupGone'])

    def test_current_runtime_opening_and_closing_cannot_borrow_or_ignore_changed_backing(self):
        from test_notify_source_timeout_probe import runtime_rows,NONCE,BOOT
        item=object.__new__(capture.SourceCapture);item.run=NONCE;item.before=dict(bootId=BOOT)
        item.owner=SimpleNamespace(evidence_pins=[]);item.row={};item.save=lambda:None
        rows=runtime_rows();item.command=lambda *args,**kwargs:b''.join(map(encode,rows))
        item.runtime_before=item.runtime_census('runtimeBefore')
        self.assertEqual(item.runtime_census('runtimeAfter'),item.runtime_before)
        for change in ('backing','boot','unread'):
            with self.subTest(change=change):
                changed=runtime_rows()
                if change=='backing':changed[0]['runtime']['mappings'][0]['sha256']='f'*64
                if change=='boot':changed[0]['bootId']='b'*36
                item.command=lambda *args,**kwargs:b'' if change=='unread' else b''.join(map(encode,changed))
                with self.assertRaises(ValueError):item.runtime_census('runtimeRejected')
                self.assertNotIn('runtimeRejected',item.row)

    def test_runtime_before_uses_exact_shared_script_and_physical_pins_before_staging(self):
        from test_notify_source_timeout_probe import runtime_rows,NONCE,BOOT
        for fault in ('script','module','demux','unread'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);script=root/'probe.uc';module=root/'probe.py';demux=root/'signal.py'
                script.write_bytes(capture.launcher.SCRIPT.read_bytes())
                module.write_bytes(pathlib.Path(capture.launcher.__file__).read_bytes())
                demux.write_bytes(pathlib.Path(capture.launcher.signal.__file__).read_bytes())
                with patch.object(capture.launcher,'SCRIPT',script),patch.object(capture.launcher,'__file__',str(module)),patch.object(capture.launcher.signal,'__file__',str(demux)):
                    item=object.__new__(capture.SourceCapture);item.run=NONCE;item.before=dict(bootId=BOOT)
                    item.owner=SimpleNamespace(evidence_pins=[]);item.row={};item.save=lambda:None
                    item.command=command=unittest.mock.Mock(return_value=b''.join(map(encode,runtime_rows())))
                    item.runtime_before=item.runtime_census('runtimeBefore')
                    command.assert_called_once_with('runtimeBefore',['/usr/bin/ucode','--','-',NONCE,'inventory'],script.read_bytes(),cap=65536)
                    self.assertEqual(item.owner.evidence_pins,[capture.read_file(script,16384)[1],capture.read_file(module,65536)[1],capture.read_file(demux,65536)[1]])
                    self.assertEqual(item.row['runtimeBefore'],item.runtime_before)
                    changed={'script':script,'module':module,'demux':demux,'unread':script}[fault]
                    if fault=='unread':changed.unlink()
                    else:changed.write_bytes(changed.read_bytes()+b'\n')
                    item.attempted=False;item.census=lambda label:dict(bootId=BOOT)
                    command.reset_mock()
                    with self.assertRaises((ValueError,OSError)):item.prepare()
                    command.assert_not_called();self.assertFalse(item.attempted)
                    self.assertNotIn('directory',item.row)

    def test_exact_source_body_direct_call_and_original_ssh_wall_without_new_kit(self):
        args=['/tmp/bm-rig-transition-123-source-witness','101','5',RUN,'7','1010']
        command,body=capture.source_launch(RUN,args)
        self.assertLess(len(command),1024);self.assertLessEqual(len(body),32768)
        self.assertNotIn(b'bm-decision-command',body);self.assertNotIn('timed_command',command)
        self.assertIn(b'source_main(',body);self.assertIn(b'system(',body) # retained inner tracer deadline
        self.assertIn(b',10000)',body);self.assertIn(b'17000',body);self.assertIn(b'trap cleanup EXIT',body)
        self.assertIn(b"if(wrapped)row={schema:2,kind:'source'",body)
        self.assertIn(b'function source_main(args,wrapped)',capture.source_program(RUN,args))
        got=subprocess.run(['/bin/sh','-n'],input=body,capture_output=True,timeout=3)
        self.assertEqual((got.returncode,got.stdout,got.stderr),(0,b'',b''))
        for index,bad in ((0,'/tmp/foreign'),(3,'b'*32),(4,'9'),(5,'0')):
            with self.subTest(index=index):
                value=list(args);value[index]=bad
                with self.assertRaises(ValueError):capture.source_launch(RUN,value)

    def test_positive_complete_outer_and_source_join_preserves_raw_budget_and_unknown_metrics(self):
        from test_notify_source_timeout_probe import NONCE,BOOT,owned_encode
        value,raw,receipt=source_owned_fixture();proof=source_fixture_status(raw,NONCE,BOOT)
        self.assertTrue(proof['sourceLauncherComplete']);self.assertEqual(proof['sourceTargetEpoch']['pid'],130)
        prefix=value[:next(i for i,v in enumerate(value) if isinstance(v,dict) and v.get('kind')=='source' and v['record']['kind']=='footer')]
        self.assertTrue(source_fixture_status(owned_encode(prefix),NONCE,BOOT,prefix=True)['prefixQualified'])
        from test_notify_source_timeout_probe import fixture_streams
        status,transport=fixture_streams(raw,marker=True)
        got=capture.replay(syscall(),b'',status,b'{"directTracerReturn":-15}\n',transport,stream=STREAM,run_id=NONCE,signal_status=encode(receipt),owned_launcher=True)
        self.assertTrue(got['collectionComplete']);self.assertFalse(got['sourceComplete']);self.assertIsNone(got['deliveryDrop'])
        self.assertGreaterEqual(got['encodedBytes'],len(raw))

    def test_outer_missing_duplicate_foreign_mask_bound_stop_or_unknown_cannot_hide(self):
        from test_notify_source_timeout_probe import NONCE,BOOT,owned_encode
        for change in ('missing','duplicate','foreign','mask','late','failed-parent','unknown','partial','overflow','bad-source'):
            with self.subTest(change=change):
                value,raw,receipt=source_owned_fixture();find=lambda kind:next(v for v in value if isinstance(v,dict) and v.get('kind')==kind)
                if change=='missing':value.remove(find('watchEnd'))
                elif change=='duplicate':value.append(copy.deepcopy(find('source')))
                elif change=='foreign':find('source')['self']['startTicks']='999'
                elif change=='mask':find('source')['status']=find('source')['status'].replace('SigBlk:\t0000000000000000','SigBlk:\t0000000000010000')
                elif change=='late':find('source')['record']['mono']=[109,0]
                elif change=='failed-parent':value[-1]=value[-1].replace(' 0 0 0',' 1 0 0')
                elif change=='unknown':value.append(dict(kind='unrecognized',nonce=NONCE))
                elif change=='bad-source':find('source')['record']['kind']='footer'
                raw=owned_encode(value)
                if change=='partial':raw=raw[:-1]
                if change=='overflow':raw+=b'x'*capture.STATUS_CAP
                with self.assertRaises(ValueError):source_fixture_status(raw,NONCE,BOOT)



class SourceLaunchPreparationTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self, *, fork=False, selected=False):
        import sys
        from test_notify_source_timeout_probe import NONCE,BOOT,owned_encode,fixture_streams,runtime_rows
        rows,unused,receipt=source_owned_fixture()
        prefix=owned_encode(rows[:next(i for i,v in enumerate(rows) if isinstance(v,dict) and v.get('kind')=='source' and v['record']['kind']=='footer')])
        raw,errors=fixture_streams(prefix)
        script='import sys,time;body=sys.stdin.buffer.read();assert 0<len(body)<=32768;sys.stdout.buffer.write('+repr(raw)+');sys.stdout.buffer.flush();sys.stderr.buffer.write('+repr(errors)+');sys.stderr.buffer.flush();time.sleep(5)'
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);item=object.__new__(capture.SourceCapture);events=[]
            item.prepared=True;item.attempted=False;item.arm_attempted=False;item.created=False;item.child=None;item.closed=False
            item.remote='/tmp/bm-rig-transition-123-source-witness';item.pid=101;item.fd=5;item.run=NONCE;item.seconds=7
            item.before=dict(startTicks='1010',bootId=BOOT);item.fork_diagnostic=fork;item.selected_socket_ledger=selected
            item.owner=SimpleNamespace(vm=SimpleNamespace(ssh=[sys.executable,'-B','-c',script],out=root),evidence_pins=[])
            item.status=root/'status';item.stderr=root/'stderr';item.row={};item.header=None;item.binary_body=b'fixed-tracer'
            item.save=lambda:events.append('save');item.guard=lambda:events.append('guard')
            item.metadata=lambda label:events.append('kit:'+label) or {}
            item.census=lambda label,*args:events.append('census:'+label) or dict(startTicks='1010',bootId=BOOT)
            item.command=lambda *args,**kwargs:b''.join(map(encode,runtime_rows()))
            item.runtime_before=item.runtime_census('runtimeBefore');events.clear()
            try:yield item,events
            finally:
                if item.child and item.child.poll() is None:
                    proof=capture.launcher.close_local_ssh(item.child,capture.launcher.local_epoch(item.child));self.assertTrue(proof['groupGone'])

    def test_static_preparation_matches_original_all_profiles_without_guest_reads_or_window(self):
        for fork,selected in ((False,False),(True,False),(True,True)):
            with self.subTest(fork=fork,selected=selected),self.fixture(fork=fork,selected=selected) as (item,events):
                with patch.object(capture.subprocess,'Popen') as launch:
                    item.prepare_launch()
                self.assertEqual(events,[]);launch.assert_not_called();self.assertFalse(hasattr(item,'began'))
                args=list(item.prepared_launch[0]);flags={'fork_diagnostic':True} if fork else {}
                if selected:flags['selected_socket_ledger']=True
                command,body=capture.source_launch(item.run,args,**flags)
                self.assertEqual(item.prepared_launch[2:],(command,body,capture.sha(body)))
                self.assertFalse(item.row['launchPreparation']['guestObservation'])
                self.assertLessEqual(item.row['launchPreparation']['began'],item.row['launchPreparation']['finished'])
                self.assertEqual((item.row['ownedLauncher']['ownedDeadlineSeconds'],item.row['ownedLauncher']['remoteEnvelopeSeconds'],item.row['ownedLauncher']['localEnvelopeSeconds']),(17,18,20))

    def test_file_backed_arm_uses_prepared_body_and_keeps_every_fresh_boundary(self):
        with self.fixture() as (item,events):
            item.prepare_launch();prepared=item.prepared_launch
            with patch.object(capture,'source_launch',side_effect=AssertionError('static generation inside finite window')):
                item.arm()
            self.assertEqual(item.prepared_launch,prepared)
            self.assertEqual([x for x in events if x.startswith(('census:','kit:'))],
                ['census:pre-arm','kit:pre-arm-kit','census:ready','census:before-up'])
            timing=item.row['armTiming'];self.assertEqual(timing['sourceSeconds'],7)
            self.assertEqual([x['stage'] for x in timing['milestones']],['entered','preattach-census-verified','preattach-kit-verified',
                'prepared-launch-verified','launch-dispatched','status-prefix-visible','ready-census-verified','before-up-verified'])
            self.assertEqual([x['mono'] for x in timing['milestones']],sorted(x['mono'] for x in timing['milestones']))
            self.assertTrue(item.row['tracingAttached']);self.assertFalse(item.closed)
            with self.assertRaisesRegex(ValueError,'unprepared/reused arm'):item.arm()

    def test_changed_arguments_flags_body_or_descriptor_refuse_before_dispatch(self):
        for fault in ('pid','fd','run','seconds','startTicks','remote','fork','selected','body','descriptor',
                'script','module','demuxModule','ownedDeadlineSeconds','remoteEnvelopeSeconds','localEnvelopeSeconds',
                'remoteSystemReturnsDeclared','extra','missing'):
            with self.subTest(fault=fault),self.fixture() as (item,events):
                item.prepare_launch()
                if fault=='pid':item.pid=102
                elif fault=='fd':item.fd=6
                elif fault=='run':item.run='b'*32
                elif fault=='seconds':item.seconds=8
                elif fault=='startTicks':item.before['startTicks']='1011'
                elif fault=='remote':item.remote='/tmp/bm-rig-transition-124-source-witness'
                elif fault=='fork':item.fork_diagnostic=True
                elif fault=='selected':item.selected_socket_ledger=True
                elif fault=='body':item.prepared_launch=(*item.prepared_launch[:3],item.prepared_launch[3]+b'changed',item.prepared_launch[4])
                elif fault=='descriptor':item.row['ownedLauncher']['command']='changed'
                elif fault=='extra':item.row['ownedLauncher']['extra']='unpublished'
                elif fault=='missing':item.row['ownedLauncher'].pop('script')
                else:item.row['ownedLauncher'][fault]='changed'
                with patch.object(capture.subprocess,'Popen') as launch,self.assertRaisesRegex(ValueError,'prepared launch vector/body drift'):item.arm()
                launch.assert_not_called();self.assertIsNone(item.child);self.assertFalse(item.arm_attempted)

    def test_each_consumed_launcher_pin_drift_refuses_before_dispatch(self):
        for target in (capture.launcher.SCRIPT,capture.launcher.__file__,capture.launcher.signal.__file__):
            with self.subTest(target=str(target)),self.fixture() as (item,events):
                item.prepare_launch();original=capture.read_file
                def changed(path,cap):
                    body,pin=original(path,cap)
                    if pathlib.Path(path)==pathlib.Path(target):pin=dict(pin,sha256='f'*64)
                    return body,pin
                with patch.object(capture,'read_file',side_effect=changed),patch.object(capture.subprocess,'Popen') as launch,self.assertRaisesRegex(ValueError,'prepared launcher changed before arm'):item.arm()
                launch.assert_not_called();self.assertIsNone(item.child)

    def test_prepare_compiler_failure_cannot_create_launch_and_success_precedes_monitor(self):
        for failed in (False,True):
            with self.subTest(failed=failed),self.fixture() as (item,events):
                item.prepared=False;item.runtime_census=lambda label:{};item.metadata=lambda label:{}
                error=RuntimeError('native compile refused')
                def command(label,argv,data=b'',cap=131072):
                    events.append(label)
                    if label=='empty-directory':return encode(dict(dev=1,inode=2,uid=0,gid=0,mode=448))
                    if failed and label=='compile-signal.uc':raise error
                    return b''
                item.command=command
                with patch.object(capture,'source_launch',wraps=capture.source_launch) as build,patch.object(capture.subprocess,'Popen') as launch:
                    if failed:
                        with self.assertRaises(RuntimeError) as caught:item.prepare()
                        self.assertIs(caught.exception,error);build.assert_not_called();self.assertFalse(item.prepared)
                        self.assertFalse(hasattr(item,'prepared_launch'))
                    else:
                        item.prepare();self.assertTrue(item.prepared);build.assert_called_once()
                        self.assertIn('compile-signal.uc',events);self.assertIn('ownedLauncher',item.row)
                    launch.assert_not_called();self.assertFalse(item.arm_attempted)

    def test_fresh_census_or_kit_error_keeps_original_exception_and_partial_milestones(self):
        for fault in ('census','kit'):
            with self.subTest(fault=fault),self.fixture() as (item,events):
                item.prepare_launch();error=RuntimeError('fresh '+fault+' drift')
                if fault=='census':item.census=lambda *args:(_ for _ in ()).throw(error)
                else:item.metadata=lambda *args:(_ for _ in ()).throw(error)
                with patch.object(capture.subprocess,'Popen') as launch,self.assertRaises(RuntimeError) as caught:item.arm()
                self.assertIs(caught.exception,error);launch.assert_not_called();self.assertIsNone(item.child)
                self.assertEqual([v['stage'] for v in item.row['armTiming']['milestones']],
                    ['entered'] if fault=='census' else ['entered','preattach-census-verified'])
                with self.assertRaisesRegex(ValueError,'launch preparation reused'):item.prepare_launch()


class SourcePairedStatusTests(unittest.TestCase):
    def test_paired_status_replay_cap_boundary_and_raw_errors_remain_strict(self):
        from test_notify_source_timeout_probe import NONCE,BOOT,fixture_streams
        value,raw,receipt=source_owned_fixture();out,err=fixture_streams(raw,marker=True)
        proof=capture.source_status(out,NONCE,BOOT,stderr=err)
        self.assertEqual(proof['stderrSha256'],capture.sha(err))
        total=len(out)+len(err)
        with patch.object(capture,'STATUS_PAIR_CAP',total):self.assertTrue(capture.source_status(out,NONCE,BOOT,stderr=err)['sourceLauncherComplete'])
        for stdout,stderr in ((out,err+b'error\n'),(out,err[:-1]),(out+err,b'')):
            with self.subTest(stdout=len(stdout),stderr=len(stderr)),self.assertRaises(ValueError):capture.source_status(stdout,NONCE,BOOT,stderr=stderr)
        with patch.object(capture,'STATUS_PAIR_CAP',total-1),self.assertRaisesRegex(ValueError,'shared cap'):capture.source_status(out,NONCE,BOOT,stderr=err)
        self.assertEqual(capture.TRACE_CAP+capture.STATUS_PAIR_CAP+capture.DIAGNOSTIC_CAP+capture.WATCHDOG_CAP+capture.SIGNAL_CAP,capture.MAX_BYTES)

    def test_both_prefix_pins_are_rechecked_before_final_or_cleanup_qualification(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);item=object.__new__(capture.SourceCapture);item.row={'launcherPrefixPins':{},'launcherPrefix':{}}
            for name,body in (('stdout',b'out\n'),('stderr',b'err\n')):
                path=root/name;path.write_bytes(body);item.row['launcherPrefixPins'][name]=capture.read_file(path,100)[1]
                item.row['launcherPrefix']['rawSha256' if name=='stdout' else 'stderrSha256']=capture.sha(body)
            item.verify_prefixes(b'out\nrest\n',b'err\nrest\n')
            (root/'stderr').write_bytes(b'bad\n')
            with self.assertRaises(ValueError):item.verify_prefixes(b'out\nrest\n',b'err\nrest\n')

class SourceCaptureReplayTests(unittest.TestCase):
    def test_opt_in_closed_raw_lineage_is_separate_from_descriptor_and_collection(self):
        from test_notify_source_fork import trace
        value=replay(raw=trace(),fork_diagnostic=True)
        self.assertTrue(value['collectionComplete']);self.assertTrue(value['forkDiagnostic']['taskClosureQualified'])
        self.assertFalse(value['sourceCandidateReplayComplete']);self.assertFalse(value['forkDiagnostic']['descriptorHistoryQualified'])
        self.assertEqual(value['rawSha256'],capture.sha(trace()))
        self.assertNotIn('candidates',value)

    def test_opt_in_unknown_lineage_cannot_demote_closed_raw_or_grant_semantics(self):
        value=replay(raw=b'101  1.000001 fork() = 102 <0.000001>\n',fork_diagnostic=True)
        self.assertTrue(value['collectionComplete']);self.assertFalse(value['forkDiagnostic']['taskClosureQualified'])
        self.assertIsNone(value['deliveryDrop']);self.assertFalse(value['acceptance'])

    def test_closed_nonempty_capture_still_cannot_grant_live_source_or_delivery(self):
        got=replay();self.assertTrue(got['rawClosureComplete']);self.assertTrue(got['collectionComplete'])
        self.assertTrue(got['sourceCandidateReplayComplete']);self.assertEqual(got['candidates']['candidateCount'],1)
        self.assertEqual(got['candidates']['candidates'][0]['traceOrdinal'],1)
        self.assertEqual((got['started'],got['finished'],got['seconds']),(50,59,9))
        self.assertEqual(got['encodedBytes'],len(syscall())+len(b''.join(map(encode,status())))+len(WATCHDOG)+len(TRANSPORT))
        for name in ('acceptance','sourceComplete','peerSocketQualified','exclusiveWriterQualified','liveProfileQualified'):
            self.assertIs(got[name],False,name)
        self.assertIsNone(got['deliveryDrop']);self.assertIsNone(got['globalBacklog'])

    def test_known_foreign_netlink_send_and_close_are_retained_without_ubus_adoption(self):
        foreign=control('sendmsg','9, {msg_name={sa_family=AF_NETLINK, nl_pid=0}, msg_iov=[], msg_iovlen=0}, 0','-1 EAGAIN (Resource temporarily unavailable)')
        raw=foreign+control('close','9')+syscall()
        got=replay(raw);self.assertTrue(got['collectionComplete'])
        self.assertEqual(len(got['unrelatedRecords']),2)
        self.assertEqual(got['candidates']['candidateCount'],1)
        self.assertEqual(got['candidates']['candidates'][0]['traceOrdinal'],3)
        self.assertEqual(got['rawSha256'],capture.sha(raw))

    def test_selected_failed_partial_attempts_preserve_later_whole_occurrence_and_censor(self):
        for first in (syscall(returned=-1),syscall(returned=3),syscall(returned=0)):
            with self.subTest(first=first[:32]):
                got=replay(first+syscall());self.assertFalse(got['collectionComplete']);self.assertTrue(got['rawClosureComplete'])
                self.assertEqual(got['candidates']['candidateCount'],1)
                self.assertEqual(len(got['candidates']['records']),2)
                self.assertEqual(got['candidates']['candidates'][0]['traceOrdinal'],2)
                self.assertTrue(got['candidateReplayCensored']);self.assertIsNone(got['deliveryDrop'])

    def test_selected_fd_mutations_and_task_transitions_never_resynchronize(self):
        cases=[control('close','5'),control('dup2','9, 5','5'),control('dup3','5, 9, O_CLOEXEC','9'),
            control('fcntl','5, F_DUPFD, 0','9'),control('close_range','3, 4294967295, 0'),control('connect','5, NULL, 0'),
            control('vfork','','202'),control('execve','"\\x2f", [], []')]
        for raw in cases:
            with self.subTest(raw=raw[:50]):
                got=replay(raw+syscall());self.assertFalse(got['collectionComplete']);self.assertTrue(got['rawClosureComplete'])
                self.assertEqual(len(got['lifecycleOrUnknownRecords']),1)
                self.assertEqual(got['candidates']['candidateCount'],1);self.assertFalse(got['sourceComplete'])

    def test_known_unrelated_lifecycle_does_not_expand_scope_to_all_fds(self):
        for raw in (control('dup2','8, 9','9'),control('close_range','6, 4294967295, 0'),
                    control('fcntl','9, F_GETFD','1'),control('connect','9, NULL, 0'),
                    control('socket','AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0','9')):
            with self.subTest(raw=raw):
                got=replay(raw+syscall());self.assertTrue(got['collectionComplete']);self.assertEqual(len(got['unrelatedRecords']),1)

    def test_unknown_malformed_records_keep_candidates_but_cannot_shrink_denominator(self):
        for raw in (b'unknown\n',control('close','bad'),control('sendmsg','5, ...', '3'),
                    control('close','9','0 EIO (bad)'),b'1.000001 sendmsg(5, <unfinished ...>\n'):
            with self.subTest(raw=raw):
                got=replay(raw+syscall());self.assertFalse(got['collectionComplete']);self.assertTrue(got['lifecycleOrUnknownRecords'])
                self.assertEqual(got['candidates']['candidateCount'],1)
        got=replay(b'');self.assertFalse(got['collectionComplete']);self.assertIsNone(got['deliveryDrop'])
        self.assertIsNone(got['candidates']['sourcePublished'])

    def test_failed_or_bool_closure_footer_cannot_become_clean_by_declaring_complete(self):
        changes=[('forced',True),('detached',False),('tracerGone',False),('complete',False),('directTracerReturn',True),
                 ('reportedUloopExit',True),('errors',['lost']),('recordingFinished',[60,1]),('mono',[58,0])]
        for key,value in changes:
            with self.subTest(key=key):
                rows=status();rows[1][key]=value
                with self.assertRaises(ValueError):replay(rows=rows)
        for key,value in (('pid',True),('fd',True),('seconds',True),('startTicks','other'),('mono',[True,0])):
            rows=status();rows[0][key]=value
            with self.assertRaises(ValueError):replay(rows=rows)

    def test_raw_caps_pending_records_and_watchdog_return_are_fail_closed(self):
        raw=syscall();encoded=b''.join(map(encode,status()))
        for trace,diag,meta,watch in ((raw[:-1],b'',encoded,WATCHDOG),(raw,b'warning\n',encoded,WATCHDOG),
                (raw,b'',encoded,b'{"directTracerReturn":true}\n'),(raw,b'',encoded,b'{"directTracerReturn":-1}\n'),
                (b'x'*65537+b'\n',b'',encoded,WATCHDOG),(raw,b'',encoded+b'{}\n',WATCHDOG),
                (raw,b'',encoded,b'')):
            with self.subTest(traceBytes=len(trace),watch=watch):
                with self.assertRaises((ValueError,json.JSONDecodeError)):
                    capture.replay(trace,diag,meta,watch,TRANSPORT,stream=STREAM,run_id=RUN)
        with patch.object(capture,'TRACE_CAP',len(raw)-1),self.assertRaises(ValueError):replay(raw)
        with self.assertRaises(ValueError):replay(raw*(8192-2)) # status2+watchdog1 share record budget
        without_transport=len(raw)+len(encoded)+len(WATCHDOG)
        with patch.object(capture,'Limits',return_value=capture.producer.Limits(bytes=without_transport)),self.assertRaises(ValueError):replay(raw)
        self.assertEqual(capture.TRACE_CAP+capture.STATUS_CAP+capture.DIAGNOSTIC_CAP+capture.WATCHDOG_CAP+capture.SIGNAL_CAP+capture.TRANSPORT_CAP,capture.MAX_BYTES)


def term_status():
    rows=status();rows[0]['seconds']=7
    receipt=dict(schema=1,runId=RUN,pid=201,startTicks='2010',signal='TERM',**{'return':0})
    rows[1].update(mono=[57,50000000],recordingFinished=[57,0],reportedUloopExit=1,directTracerReturn=-15,
        intentionalTerm=True,signalHelperReturn=0,signalReceipt=receipt,signalHelperPid=202,signalHelperReaped=True,watchdogReaped=True,watchdogPid=200,watchdogStartTicks='2000',launchedMono=[49,0])
    return rows,receipt


class SourceStopTests(unittest.TestCase):
    def replay_term(self,rows=None,receipt=None,raw=None,**kw):
        default_rows,default_receipt=term_status()
        return capture.replay(syscall() if raw is None else raw,b'',b''.join(map(encode,default_rows if rows is None else rows)),
            b'{"directTracerReturn":-15}\n',TRANSPORT,stream=STREAM,run_id=RUN,
            signal_status=encode(default_receipt if receipt is None else receipt),**kw)

    def test_intentional_owned_term_with_independent_success_receipt_is_candidate_only(self):
        row=self.replay_term();self.assertTrue(row['collectionComplete']);self.assertTrue(row['rawClosureComplete'])
        self.assertEqual((row['started'],row['finished'],row['seconds']),(50,57,7))
        self.assertFalse(row['sourceComplete']);self.assertFalse(row['acceptance']);self.assertIsNone(row['deliveryDrop'])

    def test_new_closed_raw_with_fork_and_signal_is_semantically_censored_not_missing(self):
        raw=syscall()+b'1791580109.490473 fork()                = 16773 <0.000097>\n'+b'1791580109.564005 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=16773, si_uid=0, si_status=0, si_utime=0, si_stime=0} ---\n'
        row=self.replay_term(raw=raw)
        self.assertTrue(row['collectionComplete']);self.assertTrue(row['rawClosureComplete'])
        self.assertFalse(row['sourceCandidateReplayComplete']);self.assertTrue(row['candidateReplayCensored'])
        self.assertEqual(len(row['lifecycleOrUnknownRecords']),2);self.assertEqual(row['rawBytes'],len(raw))
        self.assertFalse(row['sourceComplete']);self.assertFalse(row['exclusiveWriterQualified']);self.assertIsNone(row['deliveryDrop'])
        rows,receipt=term_status();rows[1]['complete']=False
        with self.assertRaises(ValueError):self.replay_term(rows=rows,raw=raw)
        with self.assertRaises(ValueError):self.replay_term(raw=b'x'*(capture.TRACE_CAP+1))
        with self.assertRaises(ValueError):self.replay_term(raw=syscall().rstrip(b'\n'))

    def test_retained_strace_alignment_is_bounded_without_hiding_fork_or_signals(self):
        samples=[b'1791580107.019863 fcntl(16, F_GETFD)    = 0 <0.000029>\n',
                 b'1791580107.020061 close(16)             = 0 <0.000015>\n',
                 b'1791580109.490473 fork()                = 16773 <0.000097>\n']
        self.assertEqual(capture.route_record(samples[0],9),('unrelated','fcntl',16))
        self.assertEqual(capture.route_record(samples[1],9),('unrelated','close',16))
        self.assertEqual(capture.route_record(samples[2],9),('unknown','fork',None))
        for space in (b' ',b'  ',b'\t',b' '*64):
            with self.subTest(space=len(space)):
                self.assertEqual(capture.route_record(b'1.000001 close(16)'+space+b'= 0 <0.000001>\n',9),('unrelated','close',16))
        for space in (b'',b' '*65,b'\r',b'\n'):
            with self.subTest(bad=space),self.assertRaises(ValueError):capture.route_record(b'1.000001 close(16)'+space+b'= 0 <0.000001>\n',9)
        signal=b'1791580109.564005 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=16773, si_uid=0, si_status=0, si_utime=0, si_stime=0} ---\n'
        with self.assertRaises(ValueError):capture.route_record(signal,9)

    def test_receipt_missing_or_any_field_mismatch_cannot_bless_signal_exit(self):
        rows,receipt=term_status()
        for key,value in [('schema',True),('runId','b'*32),('pid',202),('pid',True),('startTicks','other'),('signal','KILL'),('return',1),('return',False)]:
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):self.replay_term(receipt={**receipt,key:value})
        with self.assertRaises(ValueError):
            capture.replay(syscall(),b'',b''.join(map(encode,rows)),b'{"directTracerReturn":-15}\n',TRANSPORT,stream=STREAM,run_id=RUN)

    def test_forced_missing_callback_timeout_or_late_attach_stays_failed(self):
        changes=[('forced',True),('intentionalTerm',False),('signalHelperReturn',True),('signalHelperReturn',1),
            ('reportedUloopExit',None),('reportedUloopExit',0),('directTracerReturn',-9),('launchedMono',[47,999999999]),
            ('recordingFinished',[59,1]),('errors',['timeout']),('watchdogStartTicks','bad'),('signalHelperReaped',False),('watchdogReaped',False),('signalHelperPid',True)]
        for key,value in changes:
            with self.subTest(key=key,value=value):
                rows,receipt=term_status();rows[1][key]=value
                with self.assertRaises(ValueError):self.replay_term(rows=rows)

    def closed_item(self,root):
        item=capture.SourceCapture.__new__(capture.SourceCapture)
        item.closed=False;item.arm_attempted=True;item.attempted=True;item.created=True;item.began=capture.time.monotonic()
        item.child=SimpleNamespace(poll=lambda:1,wait=lambda **kw:None)
        item.remote='/tmp/bm-rig-transition-123-source-witness';item.row=dict(complete=False,collectionComplete=False,
            rawRetentionComplete=True,processClosureComplete=True,rawPins={})
        item.status=root/'status';item.status.write_bytes(b'failed but retained\n')
        for name,body in [('status',b'failed but retained\n'),('transportStderr',b'failed\n'),('trace',syscall()),('diagnostic',b''),('watchdog-status',b'failed\n'),('signal-status',b'failed\n')]:
            path=item.status if name=='status' else root/name;path.write_bytes(body)
            item.row['rawPins'][name]=capture.read_file(path,8<<20)[1]
        identity=dict(dev=dict(major=0,minor=30),inode=799,uid=0,gid=0,mode=0o600)
        metadata=dict(directory={**identity,'mode':0o700},files=[dict(name=name,bytes=123,sha256='b'*64,identity=copy.deepcopy(identity))
            for name in ('census.uc','diagnostic','strace','supervisor.uc','signal.uc','trace','watchdog-status','signal-status')])
        item.staged=item.final_metadata=metadata;item.metadata=lambda *a:metadata;item.census=lambda *a:census()
        item.guard=lambda:None;item.save=lambda:None;seen=[]
        item.owner=SimpleNamespace(check=lambda label:seen.append(label))
        item.process_closure=lambda raw:seen.append('fresh-process-closure')
        def command(label,argv,data,**kw):
            capture.timed_command(argv,25000);seen.append('CAS-cleanup');self.assertIn(b'signal-status',data);return b'closed\n'
        item.command=command
        return item,seen

    def test_failed_collection_can_close_exact_kit_after_all_retention_and_fresh_closure(self):
        with tempfile.TemporaryDirectory() as directory:
            item,seen=self.closed_item(pathlib.Path(directory));item.close()
            self.assertTrue(item.row['cleanup']['complete']);self.assertFalse(item.row['collectionComplete'])
            self.assertEqual(seen,['source-cleanup-five-epochs','fresh-process-closure','CAS-cleanup']);self.assertFalse(item.created)

    def test_missing_retention_process_closure_or_changed_raw_keeps_kit(self):
        for fault in ('retention','process','raw','fence'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);item,seen=self.closed_item(root)
                if fault=='retention':item.row['rawRetentionComplete']=False
                elif fault=='process':item.row['processClosureComplete']=False
                elif fault=='raw':(root/'trace').write_bytes(b'changed\n')
                else:item.owner.check=lambda label:(_ for _ in ()).throw(ValueError('five epoch drift'))
                with self.assertRaises(ValueError):item.close()
                self.assertNotIn('CAS-cleanup',seen);self.assertTrue(item.created);self.assertFalse(item.row['cleanup']['complete'])

    def test_process_closure_requires_exact_header_and_known_watchdog_before_guest_read(self):
        item=capture.SourceCapture.__new__(capture.SourceCapture);item.run=RUN;item.pid=101;item.fd=5;item.before=census();item.row={};item.save=lambda:None
        def command(label,argv,body,**kw):
            self.assertEqual(argv,['/usr/bin/ucode','--','-']);self.assertIn(b'watchdogStartTicks',body)
            return encode(dict(complete=True,pid=101,startTicks='1010',tracerGone=True,watchdogGone=True,detached=True))
        item.command=command;rows,receipt=term_status();item.process_closure(b''.join(map(encode,rows)))
        self.assertTrue(item.row['processClosureComplete'])
        for field,value in [('watchdogPid',True),('watchdogStartTicks','bad')]:
            bad=copy.deepcopy(rows);bad[1][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):item.process_closure(b''.join(map(encode,bad)))


class SourceOwnedNativeTests(unittest.TestCase):
    def test_exact_generated_source_target_compiles_with_real_fs_and_explicit_nonexecuting_loop(self):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module)
        args=['/tmp/bm-rig-transition-123-source-witness','101','5',RUN,'7','1010']
        target=capture.launcher.owned_program(capture.launcher.SCRIPT.read_bytes(),'target',target_program=capture.source_program(RUN,args))
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);(root/'uloop.uc').write_text(''.join("export function "+name+"(){die('syntax only');};\n" for name in ('init','process','timer','end','run','done')))
            script=root/'source-target.uc';script.write_bytes(target)
            got=subprocess.run([binary,'-L',module+'/*.so','-L',str(root/'*.uc'),'-c','-o',str(root/'target.ucb'),str(script)],capture_output=True,timeout=10)
            self.assertEqual((got.returncode,got.stdout),(0,b''),got.stderr.decode(errors='replace'))

    def test_exact_optional_target_runs_real_owned_watch_ready_cancel_and_reaps(self):
        from test_notify_source_timeout_probe import TimeoutNativeTests,NONCE
        binary,module,env=TimeoutNativeTests().runtime();execution=(binary,'-L',module+'/*.so','--','-')
        # Real kernel process/signals and an actual /bin/true syscall through
        # the exact optional target seam. This is not a uloop implementation.
        program=b'''function callbacks(n){let rc=system(['/bin/true']);check(rc===0,'true return');emit({schema:2,kind:'seam',nonce:n,self:process('self'),padding:sprintf('%06000d',0),return:rc,mono:clock(true)});sleep(100);};\n'''
        unused,body=capture.launcher.owned_launch(NONCE,'timeout',capture.launcher.SCRIPT.read_bytes(),execution,target_program=program)
        got=subprocess.run(['/bin/sh','-s','--',NONCE,'timeout'],input=body,capture_output=True,env=env,timeout=19)
        root=pathlib.Path(tempfile.mkdtemp(prefix='source-owned-target-native-'));(root/'stdin.sh').write_bytes(body);(root/'stdout').write_bytes(got.stdout);(root/'stderr').write_bytes(got.stderr)
        self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'))
        out,err=capture.launcher.owned_stream_records(got.stdout,got.stderr,NONCE,'timeout',seam=True)
        self.assertTrue(out and err);self.assertNotIn(b'watchReady',got.stdout)
        self.assertGreater(len(next(line for line in got.stdout.splitlines() if b'\"kind\":\"seam\"' in line or b'\"kind\": \"seam\"' in line)),4096)
        values=out+err;seam=next(v for v in values if v['kind']=='seam')
        self.assertEqual(len(seam['padding']),6000);self.assertEqual(seam['return'],0);self.assertIn('SigBlk:\t0000000000000000',seam['self']['status'])
        end=next(v for v in values if v['kind']=='watchEnd');self.assertTrue(end['cancelled']);self.assertFalse(end['forced'])
        for value in values:
            for field in ('self','parent','target'):
                item=value.get(field)
                if isinstance(item,dict):
                    stat=item.get('stat',item);p=pathlib.Path('/proc')/str(stat['pid'])/'stat'
                    if p.exists():self.assertNotEqual(capture.launcher.raw_stat(p.read_text().strip())['startTicks'],stat['startTicks'])


class SourceStopNativeTests(unittest.TestCase):
    def test_exact_supervisor_and_detached_body_compile_with_real_fs_syntax_only(self):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'retained native ucode/fs required')
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);fixture=root/'uloop.uc'
            fixture.write_text(''.join("export function "+name+"(){die('syntax only');};\n" for name in ('init','process','timer','end','run','done')))
            for name,body in [('supervisor',capture.SUPERVISOR),('signal',capture.SIGNAL_HELPER),('detached','let expected={};\n'+capture.DETACHED_PROCESSES)]:
                with self.subTest(name=name):
                    script=root/(name+'.uc');script.write_text(body)
                    got=subprocess.run([binary,'-L',str(pathlib.Path(module)/'*.so'),'-L',str(root/'*.uc'),'-c','-o',str(script)+'.ucb',str(script)],capture_output=True,timeout=10)
                    self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'));self.assertEqual(got.stdout,b'')

    def test_exact_async_child_guard_retains_real_local_term_receipt_and_refuses_epoch_drift(self):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'retained native ucode/fs required')
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);tracer=root/'strace'
            tracer.write_bytes(pathlib.Path('/bin/sleep').read_bytes());tracer.chmod(0o700)
            watchdog=subprocess.Popen([binary,'-e','exit(system('+json.dumps([str(tracer),'10'])+',10000)===0?0:1);'])
            child_pid=None
            try:
                deadline=time.monotonic()+2
                while time.monotonic()<deadline:
                    children=pathlib.Path('/proc/'+str(watchdog.pid)+'/task/'+str(watchdog.pid)+'/children').read_text().split()
                    if children:
                        child_pid=int(children[0]);break
                    time.sleep(.01)
                self.assertIsNotNone(child_pid,'test-owned watchdog child readiness')
                def ticks(pid):return pathlib.Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()[19]
                start=ticks(child_pid);watchdog_start=ticks(watchdog.pid)
                # Evaluate the exact production stop() script generator with
                # an explicit nonexecuting process factory. Only its returned
                # child argv is then run against a test-owned watchdog/sleep.
                # Native runtime/path are explicit fixture substitutions only;
                # production remains fixed /usr/bin/ucode and /tmp kit path.
                stop=capture.SUPERVISOR.split('function stop(sig){',1)[1].split('\nloop.init();',1)[0]
                code="import * as fs from 'fs';let dir="+json.dumps(str(root))+",run="+json.dumps(RUN)+",childPid="+str(child_pid)+",childStart="+json.dumps(start)+",watchdogPid="+str(watchdog.pid)+",watchdogStart="+json.dumps(watchdog_start)+";let errors=[],signalChild=null,signalPid=null,signalDone=false,signalExit=null,ownedAtSignal=false;function owned(){return true;}function settle(){}function check(ok,why){if(!ok)die(why);}let loop={process:function(p,a,e,cb){printf('%J\\n',{path:p,args:a});return {pid:function(){return 1;}};}};function stop(sig){"+stop+"\nstop('TERM');"
                got=subprocess.run([binary,'-L',str(pathlib.Path(module)/'*.so'),'-e',code],capture_output=True,timeout=10)
                self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'));argv=json.loads(got.stdout)
                self.assertEqual(argv['path'],'/usr/bin/ucode');self.assertEqual(argv['args'][0],str(root/'signal.uc'))
                self.assertLessEqual(max(map(len,argv['args'])),512)
                helper=capture.SIGNAL_HELPER.replace("=='/usr/bin/ucode'","=="+json.dumps(str(pathlib.Path(binary).resolve()))).replace("match(e.dir||'',/^\\/tmp\\/bm-rig-transition-[0-9]+-source-witness$/)","e.dir=="+json.dumps(str(root)))
                helper_path=root/'signal.uc';helper_path.write_text(helper)
                epochs=json.loads(argv['args'][1])
                for key,value in [('start','1'),('watchdogStart','1'),('watchdogPid',os.getpid())]:
                    with self.subTest(drift=key):
                        bad=json.dumps({**epochs,key:value})
                        refused=subprocess.run([binary,'-L',str(pathlib.Path(module)/'*.so'),str(helper_path),bad],capture_output=True,timeout=3)
                        self.assertNotEqual(refused.returncode,0);self.assertFalse((root/'signal-status').exists());self.assertIsNone(watchdog.poll())
                sent=subprocess.run([binary,'-L',str(pathlib.Path(module)/'*.so'),str(helper_path),argv['args'][1]],capture_output=True,timeout=3)
                self.assertEqual(sent.returncode,0,sent.stderr);self.assertEqual(watchdog.wait(timeout=3),1)
                receipt=(root/'signal-status').read_bytes();self.assertLessEqual(len(receipt),capture.SIGNAL_CAP)
                self.assertEqual(json.loads(receipt),dict(schema=1,runId=RUN,pid=child_pid,startTicks=start,signal='TERM',**{'return':0}))
            finally:
                if child_pid is not None:
                    try:os.kill(child_pid,9)
                    except ProcessLookupError:pass
                if watchdog.poll() is None:watchdog.kill();watchdog.wait(timeout=3)


class SourceCaptureCensusTests(unittest.TestCase):
    def parse(self,value):return capture.census_value(encode(value),pid=101,fd=5,libubus_path=LIB,tracer_pid=0)

    def test_fresh_loaded_backing_socket_task_projection_and_stable_clock_exclusion(self):
        one=census();self.assertEqual(self.parse(one),one)
        other=copy.deepcopy(one);other['mono']=[41,0];other['tracerPid']=201
        self.assertEqual(capture.stable_identity(one),capture.stable_identity(other))
        other['mapsSha256']='e'*64
        other['socketRows']=['0000000000000000: 00000003 00000000 00000000 0001 03 10100']
        self.assertEqual(capture.stable_identity(one),capture.stable_identity(other))
        other['socketInode']='10200';self.assertNotEqual(capture.stable_identity(one),capture.stable_identity(other))

    def test_changed_loaded_library_fd_task_process_or_bad_metadata_refused(self):
        changes=[('pid',True),('tracerPid',True),('tasks',['101','102']),('fdLink','socket:[10200]'),('startTicks','0'),
                 ('hostname','bm-scale-s500'),('socketRows',[]),('fdInfo','ino:\t10200\n')]
        for key,value in changes:
            with self.subTest(key=key):
                row=census();row[key]=value
                with self.assertRaises(ValueError):self.parse(row)
        for change in ('hash','mappedHash','inode','uidBool','mapDuplicate','mapNoExec','runtime'):
            row=census()
            if change=='hash':row['loadedLib']['sha256']='a'*64
            elif change=='mappedHash':row['mapRanges'][0]['backingSha256']='a'*64
            elif change=='inode':row['exe']['identity']['inode']=0
            elif change=='uidBool':row['loadedLib']['identity']['uid']=False
            elif change=='mapDuplicate':row['mapRanges']*=2
            elif change=='mapNoExec':row['mapRanges'][0]['permissions']='r--p'
            else:row['runtime'][0]['path']='/replacement/libc.so'
            with self.subTest(change=change),self.assertRaises(ValueError):self.parse(row)

    def test_source_epoch_is_bound_to_actor_owner_boot_pid_start_and_executable(self):
        epoch=(STREAM['boot'],101,'1010','b'*64)
        item=capture.SourceCapture.__new__(capture.SourceCapture)
        item.pid=101;item.fd=5;item.lib=LIB;item.owner_epoch=epoch;item.before=None
        item.owner=SimpleNamespace(target_context=__import__('notify_ordinary_actor').IDLE_TARGET)
        for key,value in (('bootId','22345678-1234-1234-1234-123456789abc'),('startTicks','1011'),('exeSha','c'*64)):
            row=census()
            if key=='exeSha':row['exe']['sha256']=value
            else:row[key]=value
            item.command=lambda *a,body=encode(row),**kw:body
            with self.subTest(key=key),self.assertRaises(ValueError):item.census('wrong-owner-epoch')
        owner=SimpleNamespace(before={'bootId':STREAM['boot']},processes={'netifd':SimpleNamespace(key=lambda:(101,'1010','b'*64))})
        self.assertEqual(capture.owner_source_epoch(owner),epoch)
        owner.vm=SimpleNamespace(hostname='bm-upgrade-acceptance',profile={'port':2223,'host':'127.0.0.1'},remote='/tmp/bm-rig-transition-123')
        with self.assertRaisesRegex(ValueError,'caller PID differs'):
            capture.SourceCapture(owner,'/never-read',pid=102,fd=5,libubus_path=LIB)


class SourceCaptureOwnerTests(unittest.TestCase):
    def test_final_write_after_replace_failure_demotes_and_republishes_failed_component(self):
        item=capture.SourceCapture.__new__(capture.SourceCapture);item.row={'complete':True,'collectionComplete':True}
        retained=[]
        def save():
            retained.append(copy.deepcopy(item.row))
            if len(retained)==1:raise OSError('after optimistic replace')
        item.owner=SimpleNamespace(vm=SimpleNamespace(save=save))
        with self.assertRaises(OSError):item.save()
        self.assertFalse(item.row['complete']);self.assertFalse(retained[-1]['complete']);self.assertEqual(len(retained),2)

    def test_ambiguous_launch_or_mkdir_never_deletes_unverified_namespace(self):
        for attempt,created,arm in ((True,False,False),(False,False,True)):
            item=capture.SourceCapture.__new__(capture.SourceCapture)
            item.closed=False;item.child=None;item.attempted=attempt;item.created=created;item.arm_attempted=arm
            item.remote='/tmp/bm-rig-transition-123-source-witness';item.row=dict(complete=False,collectionComplete=False)
            item.guard=lambda:None;item.save=lambda:None
            item.command=lambda *a,**k:self.fail('ambiguous namespace must not be mutated')
            with self.assertRaises(ValueError):item.close()
            self.assertEqual(item.row['cleanup']['temporaryState'],'retained-or-unread')
            self.assertFalse(item.row['cleanup']['complete'])

    def test_raw_channels_attempted_and_retained_even_when_status_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            item=capture.SourceCapture.__new__(capture.SourceCapture)
            item.finished=False;item.row={};item.began=capture.time.monotonic();item.remote='/tmp/bm-rig-transition-123-source-witness'
            item.status=pathlib.Path(directory)/'status';item.stderr=pathlib.Path(directory)/'stderr'
            item.status.write_bytes(b'invalid\n');item.stderr.write_bytes(b'bm-decision-command rc=0\n')
            item.child=SimpleNamespace(returncode=0,wait=lambda **kw:None)
            item.owner=SimpleNamespace(vm=SimpleNamespace(out=pathlib.Path(directory)))
            seen=[]
            def retrieve(name,cap):
                seen.append(name);body={'trace':syscall(),'diagnostic':b'','watchdog-status':WATCHDOG,'signal-status':b''}[name]
                path=pathlib.Path(directory)/('source-'+name+'.raw');path.write_bytes(body)
                return capture.read_file(path,cap)
            item.retrieve=retrieve;item.save=lambda:None;item.close=lambda:None
            item.before=census();item.pid=101;item.fd=5;item.run=RUN
            item.census=lambda *a:item.before
            item.metadata=lambda *a:dict(files=[dict(name=n,bytes=len(b),sha256=capture.sha(b)) for n,b in
                (('trace',syscall()),('diagnostic',b''),('watchdog-status',WATCHDOG))])
            with self.assertRaises(ValueError):item.finish()
            self.assertEqual(seen,['trace','diagnostic','watchdog-status','signal-status'])
            self.assertEqual(set(item.row['rawPins']),{'status','transportStderr','trace','diagnostic','watchdog-status','signal-status'})
            self.assertEqual((pathlib.Path(directory)/'source-trace.raw').read_bytes(),syscall())

    def test_guard_refuses_optimistic_ready_after_census_exhausts_window(self):
        item=capture.SourceCapture.__new__(capture.SourceCapture);item.guard=lambda:None
        item.header={'tracerPid':201};item.began=0;item.seconds=9
        item.child=SimpleNamespace(poll=lambda:None);item.census=lambda *a:None
        with patch.object(capture.time,'monotonic',side_effect=[8.9,9.1]),self.assertRaises(ValueError):item.before_up()

    def test_raw_transfer_uses_bounded_chunks_and_checks_final_physical_hash(self):
        for corrupt in (False,True):
            with self.subTest(corrupt=corrupt),tempfile.TemporaryDirectory() as directory:
                item=capture.SourceCapture.__new__(capture.SourceCapture)
                item.remote='/tmp/bm-rig-transition-123-source-witness'
                item.owner=SimpleNamespace(vm=SimpleNamespace(out=pathlib.Path(directory)))
                body=b'x'*(1048576+11);sizes=[]
                meta=dict(bytes=len(body),sha256=capture.sha(body),inode=123,dev=dict(major=0,minor=1),mtime=1,ctime=1)
                def command(label,argv,*a,**kw):
                    if label=='raw-pin-trace':return encode(meta)
                    offset,count=map(int,argv[-2:]);sizes.append(count)
                    chunk=body[offset:offset+count]
                    return chunk[:-1]+b'y' if corrupt and offset else chunk
                item.command=command
                if corrupt:
                    with self.assertRaises(ValueError):item.retrieve('trace',capture.TRACE_CAP)
                    self.assertTrue((pathlib.Path(directory)/'source-trace.raw').exists())
                else:
                    raw,pin=item.retrieve('trace',capture.TRACE_CAP)
                    self.assertEqual(raw,body);self.assertEqual(pin['sha256'],meta['sha256'])
                self.assertEqual(sizes,[1048576,11])

    def test_real_timed_command_accepts_six_file_cleanup_metadata_in_stdin(self):
        item=capture.SourceCapture.__new__(capture.SourceCapture)
        item.closed=False;item.child=None;item.arm_attempted=False;item.attempted=True;item.created=True
        item.remote='/tmp/bm-rig-transition-123-source-witness';item.row=dict(complete=True,collectionComplete=True)
        identity=dict(dev=dict(major=0,minor=30),inode=799,uid=0,gid=0,mode=0o600)
        metadata=dict(directory={**identity,'mode':0o700},files=[dict(name=name,bytes=123,sha256='b'*64,identity=copy.deepcopy(identity))
            for name in ('census.uc','diagnostic','strace','supervisor.uc','trace','watchdog-status')])
        self.assertGreater(len(json.dumps(metadata,separators=(',',':'))),1024)
        item.staged=metadata;item.final_metadata=metadata;item.metadata=lambda *a:metadata
        item.guard=lambda:None;item.save=lambda:None;seen=[]
        def command(label,argv,data,**kw):
            capture.timed_command(argv,25000) # Actual shared argument guard.
            seen.append((argv,data));return b'closed\n'
        item.command=command;item.close()
        self.assertTrue(item.row['cleanup']['complete']);self.assertFalse(item.created)
        self.assertEqual(seen[0][0],['/usr/bin/ucode','--','-',item.remote])
        self.assertGreater(len(seen[0][1]),1024)

    def test_wait_timeout_still_attempts_and_pins_all_available_raw_channels(self):
        with tempfile.TemporaryDirectory() as directory:
            item=capture.SourceCapture.__new__(capture.SourceCapture)
            item.finished=False;item.row={};item.began=0;item.remote='/tmp/bm-rig-transition-123-source-witness'
            item.status=pathlib.Path(directory)/'status';item.stderr=pathlib.Path(directory)/'stderr'
            item.status.write_bytes(b'partial status\n');item.stderr.write_bytes(b'')
            def wait(**kw):raise capture.subprocess.TimeoutExpired('owned transport',20)
            item.child=SimpleNamespace(returncode=None,wait=wait)
            item.owner=SimpleNamespace(vm=SimpleNamespace(out=pathlib.Path(directory)))
            seen=[]
            def retrieve(name,cap):
                seen.append(name);path=pathlib.Path(directory)/('source-'+name+'.raw');path.write_bytes(b'')
                return capture.read_file(path,cap)
            item.retrieve=retrieve;item.save=lambda:None;item.close=lambda:None
            with self.assertRaises(ValueError):item.finish()
            self.assertEqual(seen,['trace','diagnostic','watchdog-status','signal-status'])
            self.assertEqual(len(item.row['rawPins']),6)
            self.assertIn('TimeoutExpired',item.row['captureErrors'][0]);self.assertFalse(item.row['complete'])


class SelectedSocketLateFaultTests(unittest.TestCase):
    def item(self):
        from test_notify_selected_socket import replay as selected_replay
        item=object.__new__(capture.SourceCapture);item.selected_socket_ledger=True
        ledger=selected_replay();self.assertTrue(ledger['qualifiedLedgerAvailable'])
        item.row=dict(complete=True,collectionComplete=True,selectedSocketLedgerQualified=True,
            selectedSocketLedger=ledger,acceptance=False,sourceComplete=False,
            exclusiveWriterQualified=False,deliveryDrop=None,globalBacklog=None)
        item.owner=SimpleNamespace(vm=SimpleNamespace(save=lambda:None),guard=lambda:None)
        item.binary='fixture-tracer';item.binary_pin={};item.source_pin={};item.selected_pin={}
        return item,copy.deepcopy(ledger)

    def refused(self,item,original):
        self.assertIs(item.row['selectedSocketLedgerQualified'],False)
        ledger=item.row['selectedSocketLedger']
        for key in ('selectedSocketLedgerQualified','qualifiedLedgerAvailable'):self.assertIs(ledger[key],False,key)
        self.assertIs(ledger['censored'],True)
        for key in original:
            if key not in ('selectedSocketLedgerQualified','qualifiedLedgerAvailable','censored'):
                self.assertEqual(ledger[key],original[key],key)
        for key in ('acceptance','sourceComplete','exclusiveWriterQualified'):self.assertIs(item.row[key],False,key)
        self.assertIsNone(item.row['deliveryDrop']);self.assertIsNone(item.row['globalBacklog'])
        self.assertTrue(item.row['selectedSocketLedgerError'])

    def test_actual_guard_owner_and_source_pin_faults_demote_retained_finite_ledger(self):
        for fault in ('owner','source'):
            with self.subTest(fault=fault):
                item,original=self.item()
                def fail():raise ValueError('late owner drift')
                item.owner.guard=fail if fault=='owner' else lambda:None
                item.owner_epoch=(1,101);item.binary='unused';item.binary_pin={'sha256':'old'}
                with patch.object(capture,'owner_source_epoch',return_value=item.owner_epoch),patch.object(capture,'read_file',side_effect=ValueError('late source pin drift')),self.assertRaisesRegex(ValueError,'late '+fault):
                    item.guard()
                self.refused(item,original)

    def test_actual_save_fault_demotes_before_failed_publication_retry(self):
        item,original=self.item();seen=[]
        def save():
            seen.append(copy.deepcopy(item.row))
            if len(seen)==1:raise OSError('late publication write')
        item.owner.vm.save=save
        with self.assertRaisesRegex(OSError,'late publication'):item.save()
        self.assertEqual(len(seen),2);self.assertTrue(seen[0]['selectedSocketLedgerQualified'])
        self.assertFalse(seen[1]['selectedSocketLedgerQualified']);self.assertFalse(item.row['complete'])
        self.refused(item,original)

    def test_actual_close_cleanup_and_final_guard_faults_demote_without_erasing_raw(self):
        for fault in ('cleanup','guard'):
            with self.subTest(fault=fault):
                item,original=self.item();item.closed=False;item.child=None;item.arm_attempted=False
                item.attempted=True;item.created=True;item.remote='/tmp/bm-rig-transition-123-source-witness'
                item.staged={'fixture':'staged'};item.final_metadata=None
                item.metadata=lambda label:{'directory':{},'files':[]}
                def fail(*args,**kw):raise ValueError('late '+fault)
                item.command=fail if fault=='cleanup' else lambda *a,**k:b'closed\n'
                item.owner.guard=fail if fault=='guard' else lambda:None
                item.owner_epoch=(1,101)
                with patch.object(capture,'owner_source_epoch',return_value=item.owner_epoch),patch.object(capture,'read_file',return_value=(b'',{})),self.assertRaisesRegex(ValueError,'late '+fault):item.close()
                self.assertFalse(item.row['cleanup']['complete']);self.assertFalse(item.row['complete'])
                self.refused(item,original)

    def test_actual_finish_retention_fault_demotes_and_preserves_all_available_raw(self):
        with tempfile.TemporaryDirectory() as directory:
            item,original=self.item();item.finished=False;item.began=capture.time.monotonic()
            item.child=SimpleNamespace(returncode=0,wait=lambda **kw:None)
            item.status=pathlib.Path(directory)/'status';item.stderr=pathlib.Path(directory)/'stderr'
            item.status.write_bytes(b'invalid retained status\n');item.stderr.write_bytes(b'')
            def retrieve(name,cap):
                if name=='trace':raise OSError('late trace retention')
                path=pathlib.Path(directory)/name;path.write_bytes(b'');return capture.read_file(path,cap)
            item.retrieve=retrieve;item.close=lambda:None
            with self.assertRaisesRegex(ValueError,'late trace retention'):item.finish()
            self.assertEqual(set(item.row['rawPins']),{'status','transportStderr','diagnostic','watchdog-status','signal-status'})
            self.assertEqual(item.status.read_bytes(),b'invalid retained status\n')
            self.assertFalse(item.row['complete']);self.refused(item,original)

    def test_actual_finish_late_close_fault_demotes_after_real_raw_and_selected_replay(self):
        from test_notify_selected_socket import send,holder,encode as holder_encode
        from test_notify_source_timeout_probe import NONCE
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);item,unused=self.item();item.finished=False;item.began=capture.time.monotonic()
            value,statusraw,receipt=source_owned_fixture()
            from test_notify_source_timeout_probe import fixture_streams
            statusraw,transport=fixture_streams(statusraw,marker=True)
            item.status=root/'status';item.status.write_bytes(statusraw)
            item.stderr=root/'stderr';item.stderr.write_bytes(transport)
            item.row['launcherPrefix']=dict(rawSha256=capture.sha(statusraw),stderrSha256=capture.sha(transport))
            item.row['launcherPrefixPins']={}
            for name,body in (('stdout',statusraw),('stderr',transport)):
                path=root/('prefix-'+name);path.write_bytes(body);item.row['launcherPrefixPins'][name]=capture.read_file(path,capture.STATUS_PAIR_CAP)[1]
            bodies={'trace':send(),'diagnostic':b'','watchdog-status':b'{"directTracerReturn":-15}\n','signal-status':encode(receipt)}
            item.child=SimpleNamespace(returncode=0,wait=lambda **kw:None)
            item.before=census();item.pid=101;item.fd=5;item.run=NONCE;item.fork_diagnostic=True
            item.census=lambda label:item.before
            item.metadata=lambda label:{'files':[dict(name=n,bytes=len(b),sha256=capture.sha(b)) for n,b in bodies.items()]}
            def retrieve(name,cap):
                path=root/name;path.write_bytes(bodies[name]);return capture.read_file(path,cap)
            item.retrieve=retrieve;item.process_closure=lambda raw,stderr=None:None
            opening=holder();opening.update(monoBefore=[99,0],monoAfter=[99,1000])
            closing=holder(closing=True);closing.update(monoBefore=[108,0],monoAfter=[108,1000])
            item.holders_opening_raw=holder_encode(opening);item.row['holderFences']=[]
            def fence(label):
                path=root/'closing-holder';path.write_bytes(holder_encode(closing))
                item.row['holderFences'].append({'raw':capture.read_file(path,65536)[1]});return path.read_bytes()
            item.holder_census=fence
            optimistic=[]
            def close():
                optimistic.append(copy.deepcopy(item.row['selectedSocketLedger']))
                self.assertTrue(item.row['selectedSocketLedgerQualified']);raise ValueError('late selected normal close')
            item.close=close
            with self.assertRaisesRegex(ValueError,'late selected normal close'):item.finish()
            self.assertEqual(len(optimistic),1);self.refused(item,optimistic[0]);self.assertFalse(item.row['complete'])

    def test_default_save_fault_does_not_add_selected_fields(self):
        item=object.__new__(capture.SourceCapture);item.row=dict(complete=True,collectionComplete=True)
        calls=[]
        def save():
            calls.append(1)
            if len(calls)==1:raise OSError('default publication')
        item.owner=SimpleNamespace(vm=SimpleNamespace(save=save))
        with self.assertRaisesRegex(OSError,'default publication'):item.save()
        self.assertEqual(set(item.row),{'complete','collectionComplete','publicationError'})


class HolderWatchdogConsumerTests(unittest.TestCase):
    def context(self):
        import notify_p2_capture as p2
        owner='b'*32;script='#!/bin/sh\nsleep 1\n';identity=dict(dev=dict(major=0,minor=1),inode=1,uid=0,gid=0,mode=384)
        def pin(body):return dict(identity=copy.deepcopy(identity),bytes=len(body),sha256=capture.sha(body),nlink=1)
        value=dict(remote='/tmp/bm-rig-transition-1791779445726656673-receiver-witness',owner=owner,bootId=STREAM['boot'],directory={**identity,'mode':448},ownerPin=pin((owner+'\n').encode()),scriptPin=pin(script.encode()),script=script,pid=300,startTicks='3000')
        return p2.watchdog_descriptor(value)

    def contextual(self,body,context):
        from test_notify_selected_socket import encode
        row=json.loads(body);row['identities'].append([300,1,'3000',[[300,1,'3000']]])
        row['taskReads']+=2;row['statAndTextReads']+=8
        counts={k:row[k]for k in ('readBytes','statAndTextReads','fdReads','taskReads')}
        auth=dict(readBytes=100,statAndTextReads=20,fdReads=0,taskReads=0)
        row['observation']=dict(schema=1,contextSha256=capture.sha(json.dumps(context,separators=(',',':'),sort_keys=True).encode()),attempts=1,failures=[],successCounts=counts,failedCounts={k:0 for k in counts},authenticationCounts=auth,child=None)
        for key in auth:row[key]+=auth[key]
        return encode(row)

    def test_prepare_context_rejects_lease_ack_phase_and_staged_binding_drift(self):
        import notify_ordinary_owner as own
        import notify_ordinary_receivers as receivers
        import notify_ordinary_capture as ordinary
        import notify_p2_capture as p2
        context=self.context();owner=own.OrdinaryOwner.__new__(own.OrdinaryOwner)
        owner.vm=SimpleNamespace(profile={'host':'127.0.0.1','port':2223},remote=context['remote'].removesuffix('-receiver-witness'));owner.lease=object();owner.before={'bootId':context['bootId']}
        outer=receivers.ReceiverCollector.__new__(receivers.ReceiverCollector);middle=p2.OrdinaryP2Capture.__new__(p2.OrdinaryP2Capture);inner=ordinary.OrdinaryCapture.__new__(ordinary.OrdinaryCapture)
        item=capture.SourceCapture.__new__(capture.SourceCapture);item.owner=owner;item.before={'bootId':context['bootId']};item.row={};item.attempted=False;item.prepared=False;item.finished=False;item.closed=False
        outer.inner=middle;middle.inner=inner;inner.source=item;owner.collector=outer
        lifecycle=receivers.ReceiverLifecycle.__new__(receivers.ReceiverLifecycle);outer.lifecycle=lifecycle;lifecycle.collector=outer;lifecycle.parent=owner.vm;lifecycle.vm=SimpleNamespace(profile=owner.vm.profile,remote=owner.vm.remote)
        lifecycle.io=own.OrdinaryOwner.__new__(own.OrdinaryOwner);lifecycle.io.lease=owner.lease;lifecycle.io.run_id=context['owner']
        lifecycle.remote=context['remote'];lifecycle.owner=context['owner'];lifecycle.boot=context['bootId'];lifecycle.applied=True;lifecycle.armed=True;lifecycle.staging_complete=True;lifecycle.actor_started=True
        lifecycle.directory=context['directory'];lifecycle.staged_pins={'owner':context['ownerPin'],'watchdog.sh':context['scriptPin']};lifecycle.parts={'watchdog.sh':context['script']};lifecycle.script_pins={'watchdog.sh':context['scriptPin']['sha256']};lifecycle.report={'watchdog':dict(armed=True,stopped=False,seconds=1800,ack='300 3000')}
        for value in (outer,middle,inner):value.owner=owner;value.attempted=True;value.prepared=False;value.finished=False;value.closed=False
        middle.created=True;middle.staged={'fixed':'fixture'}
        self.assertEqual(item.holder_watchdog_context('opening'),context)
        for obj,key,bad in ((lifecycle.io,'lease',object()),(lifecycle,'actor_started',False),(outer,'prepared',True),(middle,'closed',True),(inner,'owner',object()),(lifecycle,'boot','0'*36)):
            with self.subTest(key=key):
                original=getattr(obj,key);setattr(obj,key,bad)
                try:
                    with self.assertRaises(ValueError):item.holder_watchdog_context('opening')
                finally:setattr(obj,key,original)
        for key,bad in (('stopped',True),('seconds',1799),('ack','301 3001')):
            original=lifecycle.report['watchdog'][key];lifecycle.report['watchdog'][key]=bad
            try:
                with self.subTest(key=key),self.assertRaises(ValueError):item.holder_watchdog_context('opening')
            finally:lifecycle.report['watchdog'][key]=original
        lifecycle.script_pins['watchdog.sh']='0'*64
        with self.assertRaises(ValueError):item.holder_watchdog_context('opening')
        lifecycle.script_pins['watchdog.sh']=context['scriptPin']['sha256']
        for value in (outer,middle,inner,item):value.prepared=True;value.finished=True
        self.assertEqual(item.holder_watchdog_context('closing'),context)
        owner.collector=None
        with self.assertRaisesRegex(ValueError,'context disappeared'):item.holder_watchdog_context('opening')
        self.assertEqual(item.row['holderWatchdogContext'],context)

    def test_context_propagates_actual_physical_projection_through_finite_ledger_replay(self):
        import notify_selected_socket as selected
        import notify_composition as composition
        from test_notify_composition import SelectedPublicationTests,PROCESSES
        from test_notify_finite_delivery import owned_source_replay_fixture
        from host_underlay import read_file
        fixture,spec,raw,stream=owned_source_replay_fixture();context=self.context();helper=SelectedPublicationTests()
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);owner=helper.owner(root);row,pins=helper.full_source(root,owner)
            trace=root/'source.raw';trace.write_bytes(raw);row['rawPins']['trace']=read_file(trace,capture.TRACE_CAP)[1]
            owner.before['bootId']=stream['boot'];owner.processes={**owner.processes,'netifd':type(PROCESSES['netifd'])(stream['pid'],str(stream['start_ticks']),PROCESSES['netifd'].executable_sha256)}
            row['before'].update(bootId=stream['boot'],pid=stream['pid'],startTicks=str(stream['start_ticks']));row['runId']=spec['runId'];row['holderWatchdogContext']=context
            for label,key in (('status','status'),('transport','transportStderr'),('diagnostic','diagnostic'),('watchdog','watchdog-status'),('signal','signal-status')):
                path=root/('paired-'+label);path.write_bytes(fixture.raw[spec[label]['path']]);row['rawPins'][key]=read_file(path,capture.STATUS_PAIR_CAP)[1]
            for label,fence in zip(('opening','closing'),row['holderFences']):
                path=root/('paired-'+label);path.write_bytes(self.contextual(fixture.raw[spec[label]['path']],context));fence['raw']=read_file(path,65536)[1];fence['programSha256']=selected.sha(selected.holder_program(context).encode())
            projected=composition.selected_source(owner,row);self.assertEqual(projected['stream'],stream);self.assertEqual(projected['ledger']['watchdogContext'],context)
            inputs=composition.finite.Inputs(lambda pin,cap:read_file(pin['path'],cap)[0])
            projected_raw=read_file(projected['raw']['path'],capture.TRACE_CAP)[0];self.assertEqual(projected_raw,raw)
            proof,ledger=composition.finite.replay_selected_source(projected_raw,projected['ledger'],inputs,projected['stream']);inputs.close()
            self.assertTrue(proof['complete']);self.assertTrue(ledger['selectedSocketLedgerQualified']);self.assertEqual(ledger['holderProgramSha256'],selected.sha(selected.holder_program(context).encode()))
            for fault in ('missing-context','wrong-context','wrong-program','unexpected-observation'):
                with self.subTest(fault=fault):
                    bad=copy.deepcopy(projected['ledger'])
                    if fault=='missing-context':bad.pop('watchdogContext')
                    elif fault=='wrong-context':bad['watchdogContext']['pid']=301
                    elif fault=='wrong-program':
                        changed=copy.deepcopy(row);changed['holderFences'][0]['programSha256']=selected.sha(selected.HOLDERS.encode())
                        with self.assertRaisesRegex(ValueError,'program pin'):composition.selected_source(owner,changed)
                        continue
                    else:bad['watchdogContext']=None
                    with self.assertRaises(ValueError):composition.finite.replay_selected_source(raw,bad,composition.finite.Inputs(lambda pin,cap:read_file(pin['path'],cap)[0]),stream)

    def test_default_program_and_contextual_counter_drift_remain_strict(self):
        import notify_selected_socket as selected
        from test_notify_selected_socket import holder,encode
        context=self.context();self.assertEqual(selected.holder_program(),selected.HOLDERS)
        self.assertEqual(selected.holder_value(encode(holder()),boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100),holder())
        good=self.contextual(encode(holder()),context)
        for change in (lambda row:row['observation'].update(attempts=2),lambda row:row.update(taskReads=4097),lambda row:row['observation']['successCounts'].update(statAndTextReads=0),lambda row:row['observation'].update(contextSha256='0'*64),lambda row:row.update(extra=True)):
            bad=json.loads(good);change(bad)
            with self.subTest(bad=bad['observation']),self.assertRaises(ValueError):selected.holder_value(encode(bad),boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context)
        with self.assertRaises(ValueError):selected.holder_value(good,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)



class SupportedCapacitySourceTests(unittest.TestCase):
    def test_holder_command_uses_context_bound_and_full_decoder(self):
        from test_notify_selected_socket import capacity_holder_fixture
        raw,context=capacity_holder_fixture()
        item=capture.SourceCapture.__new__(capture.SourceCapture)
        item.pid=101;item.before=census();item.row={'holderFences':[]};item.save=lambda:None
        item.holder_watchdog_context=lambda label:context;item.holder_context=context
        with tempfile.TemporaryDirectory() as directory:
            item.owner=SimpleNamespace(vm=SimpleNamespace(out=pathlib.Path(directory)))
            calls=[];item.command=lambda *args,**kw:calls.append((args,kw)) or raw
            self.assertEqual(item.holder_census('opening'),raw)
            self.assertEqual(calls[0][1]['cap'],512<<10)
            self.assertEqual(len(item.row['holderFences'][0]['value']['identities']),593)
            self.assertEqual(item.row['holderFences'][0]['raw']['bytes'],len(raw))

