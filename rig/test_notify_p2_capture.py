"""P2 protocol/lifecycle fixtures and real native fs; never guest delivery."""
import copy
import contextlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import notify_p2_capture as h
from test_notify_finite_delivery import Fixture, encode, encoded
from test_notify_ordinary_actor import phase_rows


class P2CommandGuardTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        import notify_ordinary_owner as ordinary
        with tempfile.TemporaryDirectory() as directory,contextlib.ExitStack() as stack:
            root=Path(directory);events=[];version=[0];paths={}
            for name in ('binary','module','dependency','tracer'):
                paths[name]=root/name;paths[name].write_bytes(name.encode())
            stack.enter_context(patch.object(h,'__file__',str(paths['module'])))
            owner=ordinary.OrdinaryOwner.__new__(ordinary.OrdinaryOwner)
            owner.counter=0;owner.cleanup_mode=False;owner.deadline=time.monotonic()+60;owner.row={'commands':[]}
            owner.vm=SimpleNamespace(ssh=['fixture-no-dispatch'],out=root,save=lambda:None,hostname='bm-upgrade-acceptance',
                profile=dict(host='127.0.0.1',port=2223),remote='/tmp/bm-rig-transition-1234567890123456789')
            owner.guard=lambda:events.append(('owner',version[0]))
            item=h.OrdinaryP2Capture.__new__(h.OrdinaryP2Capture);item.owner=owner;item.binary=paths['binary']
            item.binary_pin=h.read_file(item.binary,100)[1];item.module_pin=h.read_file(paths['module'],100)[1]
            item.tool_pins=[h.read_file(paths['dependency'],100)[1]];item.tracer=paths['tracer'];item.tracer_pin=h.read_file(item.tracer,100)[1]
            def bounded(argv,*,record,**kwargs):
                events.append(('dispatch',version[0]));version[0]+=1
                record.update(state='finished',exit=0,remoteSystemReturns=[0],remoteDescendantsUnknown=False,
                    cleanup={'stopped':True},stdout={'truncated':False},stderr={'truncated':False})
                return dict(stdout=b'receipt',stderr=b'bm-decision-command rc=0\n')
            dispatch=stack.enter_context(patch.object(ordinary.ds,'bounded_command',side_effect=bounded))
            yield item,owner,events,version,paths,dispatch,bounded

    def test_actual_owner_command_supplies_two_uncached_full_guards_and_standalone_keeps_full_guard(self):
        with self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
            for unused in range(2):self.assertEqual(item.command('proof',['fixture'],b'data',cap=123,seconds=2),b'receipt')
            self.assertEqual(events,[('owner',0),('dispatch',0),('owner',1),('owner',1),('dispatch',1),('owner',2)])
            self.assertEqual([c['label'] for c in owner.row['commands']],['ordinary-001-p2-proof','ordinary-002-p2-proof'])
            for call in dispatch.call_args_list:
                self.assertEqual(call.kwargs['stdout_cap'],123);self.assertEqual(call.kwargs['input_bytes'],b'data')
                self.assertEqual(call.kwargs['timeout'],5)
            events.clear();item.guard();self.assertEqual(events,[('owner',2)])

    def test_physical_local_pin_or_target_drift_at_either_bookend_refuses(self):
        for edge in ('opening','closing'):
            for fault in ('binary','module','dependency','tracer','target'):
                with self.subTest(edge=edge,fault=fault),self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
                    def drift():
                        if fault=='target':owner.vm.profile['port']=2222
                        else:paths[fault].write_bytes(b'changed physical input')
                    if edge=='opening':drift()
                    else:
                        def changed(*args,**kwargs):
                            value=bounded(*args,**kwargs);drift();return value
                        dispatch.side_effect=changed
                    with self.assertRaises(ValueError):item.command('proof',['fixture'])
                    self.assertEqual(dispatch.call_count,0 if edge=='opening' else 1)

    def test_delegated_full_guard_failures_preserve_original_exception(self):
        for edge in ('opening','closing'):
            for error in (ValueError('owner source drift'),KeyboardInterrupt('interrupted full guard')):
                with self.subTest(edge=edge,error=type(error).__name__),self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
                    def guard():
                        events.append(('owner',version[0]))
                        if version[0]==(0 if edge=='opening' else 1):raise error
                    owner.guard=guard
                    with self.assertRaises(type(error)) as caught:item.command('proof',['fixture'])
                    self.assertIs(caught.exception,error);self.assertEqual(dispatch.call_count,0 if edge=='opening' else 1)

    def test_closing_local_drift_refuses_before_up_without_inner_acceptance(self):
        with self.fixture() as (item,owner,events,version,paths,dispatch,bounded):
            item.ready=1;item.closed=False;item.began=time.monotonic();item.child=SimpleNamespace(poll=lambda:None)
            item.inner=SimpleNamespace(before_up=lambda:events.append(('inner-before-up',version[0])))
            item.process_proof=lambda label:item.command(label,['fixture'])
            def changed(*args,**kwargs):
                result=bounded(*args,**kwargs);paths['dependency'].write_bytes(b'drift during proof');return result
            dispatch.side_effect=changed
            with self.assertRaisesRegex(ValueError,'P2 local dependency drift'):item.before_up()
            self.assertEqual(events,[('owner',0),('owner',0),('dispatch',0),('owner',1)])
            self.assertEqual(len(owner.row['commands']),1)

def pinned_test_input(name,sha256,size):
    value=os.environ.get(name)
    if not value:raise RuntimeError(name+' must explicitly name the pinned external test input')
    body,pin=h.read_file(value,size)
    if len(body)!=size or pin['sha256']!=sha256:raise ValueError(name+' test input SHA256/size mismatch')
    return Path(pin['path'])

RETAINED=pinned_test_input('BM_RIG_P2_BINARY',h.BINARY_SHA256,h.BINARY_BYTES)
RETAINED_LIBUBUS=pinned_test_input('BM_RIG_P2_LIBUBUS',h.LIBUBUS_SHA256,28874)
NONCE='bm_n1go_'+'d'*32


def wire_text(root,body=b'\x00\x01\x02'):
    def hx(raw):return '"'+''.join('\\x%02x'%v for v in raw)+'"'
    def call(name,args,result):return '1791629030.000001 '+name+'('+args+') = '+result+' <0.000001>\n'
    argv='['+', '.join(hx(s.encode()) for s in (root+'/p2','9','1048576'))+']'
    return (call('execve',hx((root+'/p2').encode())+', '+argv+', []','0')+
        call('read','3, '+hx(b'ELF')+', 3','3')+
        call('close','3','0')+call('socket','AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0','3')+
        call('fcntl','3, F_GETFL','2')+call('fcntl','3, F_SETFL, O_RDWR|O_NONBLOCK','0')+
        call('fcntl','3, F_SETFD, FD_CLOEXEC','0')+
        call('connect','3, {sa_family=AF_UNIX, sun_path='+hx(b'/var/run/ubus/ubus.sock')+'}, 110','0')+
        call('recvmsg','3, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base='+hx(body)+', iov_len='+str(len(body))+'}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0',str(len(body)))+
        call('read','3, 0x1234, 12','-1 EAGAIN (Resource temporarily unavailable)')+
        call('close','3','0')+'1791629030.000002 exit_group(0) = ?\n1791629030.000003 +++ exited with 0 +++\n').encode()


class P2WireCaptureTests(unittest.TestCase):
    root='/tmp/bm-rig-transition-1234567890123456789-p2-witness'

    def test_full_input_profile_is_from_birth_and_has_existing_caps(self):
        argv=h.wire_argv(self.root)
        self.assertEqual(argv[0],self.root+'/strace');self.assertEqual(argv[-3:],[self.root+'/p2','9','1048576'])
        self.assertNotIn('-p',argv);self.assertNotIn('-f',argv);self.assertNotIn('-ff',argv)
        self.assertEqual(argv[argv.index('-o')+1],self.root+'/monitor.trace')
        self.assertEqual(h.WIRE_CAP,8<<20);self.assertEqual(h.ARM_SECONDS,8);self.assertEqual(h.TRANSPORT_SECONDS,15)
        for value in ('read','readv','recvmsg','recvfrom','execve','dup3','sendmsg','clone','io_uring_enter'):self.assertIn(value,h.WIRE_SYSCALLS)
        with self.assertRaises(ValueError):h.wire_argv('/tmp/foreign')

    def test_full_input_routes_only_successful_socket_epoch_bytes(self):
        raw=wire_text(self.root);chunks,receipt=h.wire_chunks(raw,root=self.root,fd=3)
        self.assertEqual(chunks,[b'\x00\x01\x02']);self.assertEqual(receipt['receivedBytes'],3)
        self.assertEqual(receipt['provenance'][0]['ordinal'],9)
        self.assertTrue(receipt['alignedFromBirth']);self.assertTrue(receipt['normalExitObserved'])
        self.assertFalse(receipt['descriptorHistoryQualified']);self.assertFalse(receipt['sourceComplete'])
        self.assertIsNone(receipt['deliveryDrop']);self.assertFalse(receipt['acceptance'])
        zero=b'1791629030.000001 read(3, "", 0) = 0 <0.000001>\n'
        body=raw.replace(b'1791629030.000001 recvmsg(',zero+b'1791629030.000001 recvmsg(')
        self.assertEqual(h.wire_chunks(body,root=self.root,fd=3)[0],chunks)
        eof=zero.replace(b'"", 0)',b'"", 12)')
        with self.assertRaises(ValueError):h.wire_chunks(raw.replace(b'1791629030.000001 recvmsg(',eof+b'1791629030.000001 recvmsg('),root=self.root,fd=3)

    def test_full_input_malformed_missing_alias_export_and_closure_refuse(self):
        raw=wire_text(self.root)
        variants={
            'wrong-fd':raw.replace(b'recvmsg(3,',b'recvmsg(4,'),
            'exec-missing':b'\n'.join(raw.split(b'\n')[1:]),
            'wrong-exec':raw.replace(b'\\x70\\x32"',b'\\x70\\x33"',1),
            'connect-missing':b'\n'.join(r for r in raw.split(b'\n') if b'connect(' not in r),
            'connect-failure':raw.replace(b'}, 110) = 0',b'}, 110) = -1 EACCES (Permission denied)'),
            'lost-exit':raw.rsplit(b'1791629030.000003',1)[0],
            'signal-exit':raw.replace(b'+++ exited with 0 +++',b'+++ killed by SIGTERM +++'),
            'partial-return':raw.replace(b'}, 0) = 3',b'}, 0) = 4'),
            'truncated-msg':raw.replace(b'msg_flags=0',b'msg_flags=MSG_TRUNC'),
            'ancillary':raw.replace(b'msg_controllen=0',b'msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3]}], msg_controllen=24'),
            'dup-alias':raw.replace(b'fcntl(3, F_GETFL) = 2',b'fcntl(3, F_DUPFD_CLOEXEC, 10) = 10'),
            'unfinished':raw.replace(b'recvmsg(3,',b'recvmsg(3, <unfinished ...>'),
            'resumed':raw.replace(b'recvmsg(3,',b'<... recvmsg resumed>'),
            'unknown-call':raw.replace(b'recvmsg(3,',b'recvmmsg(3,'),
            'non-ascii':raw+b'\xff\n',
            'pending':raw[:-1],
            'post-exit':raw+raw.splitlines(keepends=True)[1],
            'record-cap':raw.splitlines(keepends=True)[0]*8192,
            'byte-cap':b'x'*(8<<20),
        }
        for name,body in variants.items():
            with self.subTest(name=name),self.assertRaises((ValueError,UnicodeError)):h.wire_chunks(body,root=self.root,fd=3)
        for syscall,args,result in (('dup','3','4'),('dup2','4, 3','3'),('clone','NULL','999'),('socketpair','AF_UNIX, SOCK_STREAM, 0, [4, 5]','0'),
                ('close_range','3, 9, 0','0'),('io_uring_setup','1, {}','5'),('sendmsg','4, {}, 0','1')):
            extra=('1791629030.000001 '+syscall+'('+args+') = '+result+' <0.000001>\n').encode()
            body=raw.replace(b'1791629030.000001 recvmsg(',extra+b'1791629030.000001 recvmsg(')
            with self.subTest(syscall=syscall),self.assertRaises(ValueError):h.wire_chunks(body,root=self.root,fd=3)

    def test_opt_in_programs_preserve_strict_chain_and_raw_before_unlink(self):
        for fragment in ('P2 exact tracer','direct timed tracer parent','exact owned chain children','tracer mapped backing','P2 unique socket/no aliases','tracer exact output FD','closing traced chain/socket drift'):
            self.assertIn(fragment,h.TRACE_PROCESS)
        self.assertIn("'direct timed parent'",h.PROCESS)
        self.assertNotIn('wireEpoch',h.PROCESS);self.assertNotIn('monitor.trace',h.COMMON)
        self.assertIn('same(first.identities,last.identities)',h.TRACE_CLOSE);self.assertIn('closing metadata drift',h.TRACE_CLOSE)
        self.assertLess(h.TRACE_CLOSE.index('retained wire raw CAS'),h.TRACE_CLOSE.index("fs.unlink(root+'/monitor.trace')"))
        self.assertIn('gone(process.wire.timedPid,process.wire.timedStartTicks)',h.TRACE_CLOSE)
        ordinary=h.program('BODY',{},dict(pid=1))
        self.assertTrue(ordinary.startswith(h.COMMON.encode()));self.assertNotIn(b'wireSpec',ordinary)
        traced=h.program('BODY',{},dict(pid=1),wire=dict(tracerArgv='p2',timedArgv='ucode'))
        self.assertTrue(traced.startswith(h.TRACE_COMMON.encode()));self.assertIn(b'wireSpec',traced)

    def test_successful_receive_chunks_bind_full_monitor_prefix_without_metric_grant(self):
        from test_notify_monitor_wire import BOOT,HELLO,LITERAL,WINDOW,p2_raw
        capture=h.OrdinaryP2Capture.__new__(h.OrdinaryP2Capture);capture.remote=self.root
        capture.process=dict(pid=101,startTicks='200',wire=dict(bootId=BOOT,socket=dict(fd=3,socketInode='300')))
        capture.row=dict(fullMonitorInputComplete=False,monitorInputCensored=True,sourceComplete=False,deliveryDrop=None,acceptance=False)
        capture.wire_body=wire_text(self.root,HELLO+LITERAL)
        capture.decode_wire(p2_raw(),WINDOW)
        self.assertTrue(capture.row['fullMonitorInputComplete']);self.assertFalse(capture.row['monitorInputCensored'])
        binding=capture.row['monitorInputBinding'];self.assertNotIn('matches',binding)
        self.assertEqual(len(binding['matchReceipts']),1);self.assertEqual(binding['matchReceipts'][0]['guestMonotonicNs'],1100)
        self.assertEqual(binding['matchReceipts'][0]['stream']['fd'],3)
        self.assertFalse(capture.row['sourceComplete']);self.assertIsNone(capture.row['deliveryDrop']);self.assertFalse(capture.row['acceptance'])
        json.dumps(capture.row)
        for body,monitor in ((HELLO+LITERAL[:-1],p2_raw()),(HELLO+LITERAL,p2_raw().replace(b'"object":66',b'"object":67'))):
            capture.wire_body=wire_text(self.root,body);capture.row.update(fullMonitorInputComplete=False,monitorInputCensored=True)
            with self.assertRaises(ValueError):capture.decode_wire(monitor,WINDOW)
            self.assertFalse(capture.row['fullMonitorInputComplete']);self.assertTrue(capture.row['monitorInputCensored'])


def proc_fixture(pid=777,parent=778):
    identities=[]
    for current,ppid,start in ((pid,parent,'11'),(parent,0,'10')):
        identities.append(dict(pid=current,parentPid=ppid,startTicks=start,tasks=[dict(tid=current,parentPid=ppid,startTicks=start)]))
    census=dict(identities=identities,statReads=11,statBytes=1000,
        readIdentityFields=['pid','parentPid','startTicks'],
        readFences=dict(processReads=3,taskReads=2,targetClosingReads=1),rawStatTextRetained=False)
    sample=dict(census=census,children=dict(available=True,capability='read',raw=''))
    return dict(opening=sample,closing=copy.deepcopy(sample))


def transcript():
    f=Fixture();rows=[json.loads(r) for r in f.raw['monitor'].splitlines()]
    rows[0].update(seconds=9,maxBytes=h.STDOUT_CAP,pid=777)
    rows.insert(1,dict(kind='frame',sequence=0,guestMonotonicNs=10*10**9,bytes=100,client=500,peer=888,messageSequence=1,type=5,send=0,object=888,method='status',control=NONCE))
    for i,row in enumerate(rows[1:-1]):row['sequence']=i
    rows[-1].update(guestMonotonicNs=18*10**9,framesObserved=len(rows)-2,framesWritten=len(rows)-2,bytesObserved=sum(r['bytes'] for r in rows[1:-1]),bytesBeforeFooter=len(encode(rows[:-1])))
    return rows


class FakeInner:
    def __init__(self,owner):
        self.owner=owner;self.events=[]
        raw=owner.vm.out/'observer';raw.write_bytes(b'{}\n');err=owner.vm.out/'observer.err';err.write_bytes(b'bm-decision-command rc=0\n')
        self.row=dict(complete=True,clock='guest CLOCK_MONOTONIC',started=10,finished=20,seconds=10,recordingStarted=10,recordingFinished=19,rawSha256='e'*64,stdout=h.read_file(raw,100)[1],stderr=h.read_file(err,100)[1])
        owner.collector=self
    def prepare(self):self.events.append('prepare')
    def arm(self):self.events.append('arm')
    def before_up(self):self.events.append('before_up')
    def finish(self):
        self.events.append('finish')
        if self.owner.fault=='inner-finish':raise ValueError('inner primary')
        return self.row
    def close(self):
        self.events.append('close')
        if self.owner.fault=='inner-close':raise ValueError('inner close')


class FakeOwner:
    def __init__(self,root,fault=None):
        self.fault=fault;self.collector=None;self.events=[];self.row=dict(commands=[],complete=True);self.saves=0;self.inputs=[]
        self.vm=SimpleNamespace(out=root,remote='/tmp/bm-rig-transition-1234567890123456789',hostname='bm-upgrade-acceptance',profile=dict(host='127.0.0.1',port=2223),ssh=['fixture-ssh'],save=self.save)
        self.actor_report=dict(phases=[dict(phase='up',complete=True,requests=[r for r in phase_rows('up') if r['kind']=='request'])])
        self.meta=dict(directory=dict(dev=dict(major=0,minor=1),inode=10,uid=0,gid=0,mode=448),file=dict(dev=dict(major=0,minor=1),inode=11,uid=0,gid=0,mode=448),bytes=h.BINARY_BYTES,sha256=h.BINARY_SHA256)
        self.process=dict(pid=777,startTicks='11',parentPid=778,parentStartTicks='10',argv=self.vm.remote+'-p2-witness/p2\x009\x001048576\x00',exe=self.vm.remote+'-p2-witness/p2',libraries=[],maps='fixture')
    def save(self):
        self.saves+=1
        if self.fault=='publication' and self.row.get('p2Capture',{}).get('complete'):raise OSError('publication failed')
        if self.fault=='closing-raw' and self.row.get('p2Capture',{}).get('complete'):
            with (self.vm.out/'p2.stdout').open('ab') as stream:stream.write(b'changed\n')
    def guard(self):self.events.append('guard')
    def command(self,label,argv,data=b'',*,cap,seconds):
        self.guard()
        if type(data) is not bytes or len(data)>1<<20:raise ValueError('ordinary fixed stdin cap')
        self.inputs.append(dict(label=label,argv=argv,data=data,cap=cap,seconds=seconds))
        self.events.append(label)
        if self.fault==label.removeprefix('p2-'):raise ValueError(label+' failed')
        if label in ('p2-staged','p2-pre-arm'):raw=encoded(self.meta)
        elif label=='p2-before-up':raw=encoded(dict(process=self.process,mono=[10,2],procGuard=proc_fixture()))
        elif label=='p2-startup-ready':raw=encoded(dict(process=self.process,mono=[10,2],procGuard=proc_fixture()))+encoded(dict(object=h.actor.OBJECTS[0],method='status',nonce=NONCE,reply={'up':False},mono=[10,1]))
        elif label=='p2-normal-close':raw=encoded(dict(closed=True,users=dict(processes=1,fds=1,bytes=100)))
        else:raw=b''
        stem=self.vm.out/('cmd'+str(len(self.row['commands'])))
        out=stem.with_suffix('.stdout');err=stem.with_suffix('.stderr');out.write_bytes(raw);err.write_bytes(b'bm-decision-command rc=0\n')
        # Match bounded_command's retained transport schema, not read_file's
        # verified local identity schema. This exposed the ALL3 V9 mismatch.
        def transport(path,maximum):
            pin=h.read_file(path,maximum)[1]
            return {**{key:pin[key] for key in ('path','bytes','sha256')},'truncated':False}
        self.row['commands'].append(dict(label='ordinary-'+str(len(self.row['commands']))+'-'+label,stdout=transport(out,cap),stderr=transport(err,100)))
        self.guard();return raw



def synthetic_tracer(root):
    # Deterministic transport fixture, explicitly not an executable/native pin.
    path=root/'synthetic-tracer';path.write_bytes((bytes(range(256))*5403)[:1382983]+b'!')
    assert path.stat().st_size==1382984
    return path


class P2StagingTests(unittest.TestCase):
    def capture(self,root,fault=None):
        owner=FakeOwner(root,fault)
        capture=h.OrdinaryP2Capture(owner,RETAINED,inner_factory=FakeInner)
        capture.tracer=synthetic_tracer(root);capture.tracer_body,capture.tracer_pin=h.read_file(capture.tracer,2<<20)
        return capture,owner

    def test_synthetic_production_size_tracer_uses_bounded_append_and_exact_final_chunk(self):
        with tempfile.TemporaryDirectory() as directory:
            capture,owner=self.capture(Path(directory))
            with patch.object(capture,'metadata',return_value=owner.meta):capture.prepare()
            chunks=[r['data'] for r in owner.inputs if r['label']=='p2-append-tracer']
            self.assertEqual([len(b) for b in chunks],[524288,524288,334408])
            self.assertEqual(b''.join(chunks),capture.tracer.read_bytes())
            create=next(r for r in owner.inputs if r['label']=='p2-stage-tracer')
            self.assertEqual(create['data'],b'')
            path=capture.remote+'/strace'
            self.assertEqual(create['argv'],['/bin/sh','-c','set -eu; test ! -e '+path+'; test ! -L '+path+'; umask 077; : > '+path])
            mode=next(r for r in owner.inputs if r['label']=='p2-mode-tracer')
            self.assertEqual(mode['argv'],['/bin/chmod','700',path])
            self.assertTrue(all(type(r['data']) is bytes and len(r['data'])<=1<<20 for r in owner.inputs))
            self.assertTrue(all(r['cap']==4096 and r['seconds']==2 for r in owner.inputs if 'tracer' in r['label']))
            labels=[r['label'] for r in owner.inputs]
            self.assertLess(labels.index('p2-stage-tracer'),labels.index('p2-append-tracer'))
            self.assertLess(max(i for i,x in enumerate(labels) if x=='p2-append-tracer'),labels.index('p2-mode-tracer'))
            self.assertLess(labels.index('p2-mode-tracer'),labels.index('p2-stage-wire-raw'))

    def test_staging_chunk_boundaries_preserve_every_byte(self):
        # Synthetic body sizes test only the transport split, not binary identity.
        for size in (524288,524289,1<<20,(1<<20)+1):
            with self.subTest(size=size),tempfile.TemporaryDirectory() as directory:
                capture,owner=self.capture(Path(directory));body=b'x'*(size-1)+b'!';capture.tracer_body=body
                with patch.object(capture,'metadata',return_value=owner.meta):capture.prepare()
                chunks=[r['data'] for r in owner.inputs if r['label']=='p2-append-tracer']
                self.assertEqual(b''.join(chunks),body);self.assertEqual(len(chunks),(size+524287)//524288)
                self.assertTrue(all(0<len(b)<=524288 for b in chunks));self.assertEqual(chunks[-1][-1:],b'!')

    def test_owner_stdin_cap_is_enforced_by_fake_and_actual_owner(self):
        import notify_ordinary_owner
        with tempfile.TemporaryDirectory() as directory:
            owner=FakeOwner(Path(directory))
            owner.command('boundary',['fixture'],b'x'*(1<<20),cap=4096,seconds=2)
            for data in (b'x'*((1<<20)+1),'not bytes'):
                before=len(owner.inputs)
                with self.assertRaisesRegex(ValueError,'ordinary fixed stdin cap'):owner.command('oversize',['fixture'],data,cap=4096,seconds=2)
                self.assertEqual(len(owner.inputs),before)
            actual=notify_ordinary_owner.OrdinaryOwner.__new__(notify_ordinary_owner.OrdinaryOwner)
            actual.guard=lambda:None;actual.counter=0;actual.cleanup_mode=False;actual.deadline=time.monotonic()+5
            actual.row=dict(commands=[]);actual.vm=SimpleNamespace(save=lambda:self.fail('oversize must not save or dispatch'))
            with self.assertRaisesRegex(ValueError,'ordinary fixed stdin cap'):actual.command('oversize',['fixture'],b'x'*((1<<20)+1))
            self.assertEqual(actual.row['commands'],[])

    def test_partial_tracer_staging_retains_unbound_namespace(self):
        for fault in ('stage-tracer','append-tracer','mode-tracer'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                capture,owner=self.capture(Path(directory),fault)
                with patch.object(capture,'metadata') as metadata:
                    with self.assertRaises(ValueError):capture.prepare()
                    metadata.assert_not_called()
                self.assertTrue(capture.created);self.assertIsNone(capture.staged);self.assertFalse(capture.prepared)
                self.assertNotIn('prepare',capture.inner.events)
                with self.assertRaisesRegex(ValueError,'partial/unbound'):capture.close()
                self.assertFalse(capture.row['cleanup']['complete']);self.assertNotIn('p2-normal-close',owner.events)

class Child:
    pid=1234
    def __init__(self,owner,argv,**kw):
        self.owner=owner;self.argv=argv;self.kw=kw;self.returncode=None
        rows=transcript()
        if owner.fault=='no-marker':rows[1]['control']='foreign'
        if owner.fault=='bad-footer':rows[-1]['complete']=0
        rows[-1]['bytesBeforeFooter']=len(encode(rows[:-1]))
        self.rows=rows;self.footer_written=False
        kw['stdout'].write(encode(rows[:-1]));kw['stdout'].flush()
        kw['stderr'].write(b'bm-decision-command rc=0\n');kw['stderr'].flush()
    def poll(self):return self.returncode
    def wait(self,timeout):
        if self.owner.fault=='local-timeout' and self.returncode is None:raise subprocess.TimeoutExpired('fixture',timeout)
        if not self.footer_written:
            with (self.owner.vm.out/'p2.stdout').open('ab') as out:out.write(encoded(self.rows[-1]))
            self.footer_written=True
        if self.returncode is None:self.returncode=0
        return self.returncode



def recorded_timezone_arm(directory, *, traced, timed_factory=None):
    """Record production arm dispatch before any subprocess is created."""
    owner=FakeOwner(directory)
    capture=h.OrdinaryP2Capture(owner,RETAINED,inner_factory=FakeInner)
    capture.prepared=True
    if traced:capture.tracer=directory/'owned-tracer'
    recorded={};original=h.ds.timed_command
    class Recorded(Exception):pass
    def stop(argv,**kwargs):
        recorded.update(argv=argv,kwargs=kwargs,command=argv[-1],remote=capture.remote)
        raise Recorded()
    with patch.object(capture,'metadata',return_value={}),patch.object(h.subprocess,'Popen',side_effect=stop),patch.object(h.ds,'timed_command',side_effect=timed_factory or original):
        try:capture.arm()
        except Recorded:pass
        else:raise AssertionError('arm did not reach its single owned launch')
    if capture.child is not None:raise AssertionError('recording unexpectedly acquired a child')
    return recorded


class P2TimezoneLaunchTests(unittest.TestCase):
    def test_owned_full_input_timezone_is_fixed_without_argv_caps_or_host_environment_change(self):
        with tempfile.TemporaryDirectory() as directory,patch.dict(os.environ,{'TZ':':/tmp/foreign-timezone'}):
            before=dict(os.environ);row=recorded_timezone_arm(Path(directory),traced=True)
            expected='export TZ=UTC0; umask 077; ulimit -t 20 && ulimit -v 65536 && ulimit -f 8192 && exec '+h.ds.timed_command(h.wire_argv(row['remote']),h.TRANSPORT_SECONDS*1000)
            self.assertEqual(row['command'],expected)
            self.assertEqual(dict(os.environ),before);self.assertNotIn('env',row['kwargs'])
            self.assertEqual(row['kwargs']['stdin'],subprocess.DEVNULL);self.assertTrue(row['kwargs']['start_new_session'])
            argv=h.wire_argv(row['remote']);self.assertIn('-ttt',argv)
            self.assertEqual(argv[-3:],[row['remote']+'/p2','9','1048576'])
            self.assertEqual((h.WIRE_CAP,h.STDOUT_CAP,h.ARM_SECONDS,h.TRANSPORT_SECONDS),(8<<20,1<<20,8,15))

    def test_default_direct_p2_launch_remains_byteexact_and_has_no_timezone_override(self):
        with tempfile.TemporaryDirectory() as directory:
            row=recorded_timezone_arm(Path(directory),traced=False)
            expected='umask 077; ulimit -t 20 && ulimit -v 65536 && exec '+h.ds.timed_command([row['remote']+'/p2','9','1048576'],h.TRANSPORT_SECONDS*1000)
            self.assertEqual(row['command'],expected);self.assertNotIn('TZ=',row['command'])
            self.assertNotIn('strace',row['command']);self.assertNotIn('env',row['kwargs'])

class P2ProtocolTests(unittest.TestCase):
    def test_proc_receipt_full_raw_fences_typed_epochs_and_capability_refusals(self):
        good=proc_fixture();self.assertEqual(h.proc_receipt(good),good)
        missing=copy.deepcopy(good)
        for sample in missing.values():sample['children']=dict(available=False,capability='ENOENT')
        h.proc_receipt(missing)
        variants=[]
        for change in ('bool-pid','bool-ppid','missing-task','raw-missing','raw-epoch','child-permission','child-present','unknown-child','closing-ppid','closing-set','raw-cap','unknown','retention','fields','fence-bool','bytes-bool','reads-bool','missing-field'):
            bad=copy.deepcopy(good);sample=bad['closing'];row=sample['census']['identities'][0]
            if change=='bool-pid':row['pid']=True
            elif change=='bool-ppid':row['parentPid']=True
            elif change=='missing-task':row['tasks']=[]
            elif change=='raw-missing':sample['census']['statReads']-=1
            elif change=='raw-epoch':row['tasks'][0]['startTicks']='12'
            elif change=='child-permission':sample['children']=dict(available=False,capability='EACCES')
            elif change=='child-present':sample['children']['raw']='999 '
            elif change=='unknown-child':sample['children']['extra']=False
            elif change=='closing-ppid':row['parentPid']=779
            elif change=='closing-set':sample['census']['identities'].pop()
            elif change=='raw-cap':sample['census']['statBytes']=h.PROC_STAT_CAP+1
            elif change=='retention':sample['census']['rawStatTextRetained']=True
            elif change=='fields':sample['census']['readIdentityFields'].pop()
            elif change=='fence-bool':sample['census']['readFences']['targetClosingReads']=True
            elif change=='bytes-bool':sample['census']['statBytes']=True
            elif change=='reads-bool':sample['census']['statReads']=True
            elif change=='missing-field':sample['census'].pop('statBytes')
            else:bad['extra']=True
            variants.append((change,bad))
        for change,bad in variants:
            with self.subTest(change=change),self.assertRaises(ValueError):h.proc_receipt(bad)
        # Stat lengths may vary with volatile counters; full stat text is not retained.
        volatile=copy.deepcopy(good)
        volatile['closing']['census']['statBytes']+=1
        h.proc_receipt(volatile)

    def test_pre_apply_capability_uses_existing_readonly_owner_and_exact_observation_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            owner=FakeOwner(Path(directory));calls=[];value=dict(complete=True,**proc_fixture())
            owner.command=lambda label,argv,data,**kw:(calls.append((label,argv,data,kw)) or encoded(value))
            self.assertEqual(h.pre_apply_capability(owner),value)
            self.assertEqual(owner.row['p2ProcCapability'],value);self.assertEqual(owner.events,['guard','guard'])
            self.assertEqual(calls[0][0],'p2-proc-preflight');self.assertEqual(calls[0][1],['/usr/bin/ucode','--','-'])
            self.assertEqual(calls[0][2],h.PROC_PREFLIGHT);self.assertEqual(calls[0][3],dict(cap=h.PROC_PROOF_CAP,seconds=5))
            value['complete']=False
            with self.assertRaises(ValueError):h.pre_apply_capability(owner)

    def test_start_does_not_establish_readiness_and_exact_positive_marker_does(self):
        rows=transcript();head=h.startup(encoded(rows[0]))
        self.assertIsNone(h.ready_frame(encoded(rows[0]),NONCE,head))
        marker=h.ready_frame(encode(rows[:2]),NONCE,head);self.assertEqual(marker['object'],888)
        self.assertIsNone(h.ready_frame(encode(rows[:2]),'foreign',head))

    def test_ready_duplicate_wrong_route_partial_cap_and_unknown_target_refuse(self):
        rows=transcript();head=h.startup(encoded(rows[0]))
        for raw in (encode(rows[:2]+rows[1:2]),encode(rows[:1]+[dict(rows[1],send=True)]),encoded(rows[0])+b'x'*2048):
            with self.subTest(raw=raw[:30]),self.assertRaises(ValueError):h.ready_frame(raw,NONCE,head)
        for name,value in (('pid',True),('seconds',10),('maxBytes',True),('client',0),('guestMonotonicNs',0)):
            with self.subTest(name=name),self.assertRaises(ValueError):h.startup(encoded(dict(rows[0],**{name:value})))

    def test_ready_boolean_pair_route_and_typed_negatives(self):
        rows=transcript();head=h.startup(encoded(rows[0]));ingress=dict(rows[1],send=False)
        egress=dict(ingress,send=True,peer=ingress['client'],client=999,guestMonotonicNs=ingress['guestMonotonicNs']+1)
        self.assertEqual(h.ready_frame(encode([rows[0],ingress,egress]),NONCE,head),ingress)
        self.assertEqual(h.ready_frame(encode([rows[0],ingress]),NONCE,head),ingress)
        # Numeric0/1 is the explicit retained fixture schema, never truthiness.
        self.assertEqual(h.ready_frame(encode([rows[0],dict(ingress,send=0),dict(egress,send=1)]),NONCE,head)['send'],0)
        variants=[[],[egress],[ingress,ingress],[ingress,egress,egress],[egress,ingress]]
        for field,value in [('send',None),('send','false'),('send',0.0),('send',2),('type',True),('type',10),
            ('method','invoke'),('object',True),('object',0),('peer',True),('peer',777),('client',False),
            ('messageSequence',True),('guestMonotonicNs',False)]:
            variants.append([dict(ingress,**{field:value})])
        for field,value in [('send',1),('peer',888),('object',777),('messageSequence',2),('guestMonotonicNs',ingress['guestMonotonicNs']-1)]:
            variants.append([ingress,dict(egress,**{field:value})])
        variants.extend([[dict(ingress,send=True)],[{k:v for k,v in ingress.items() if k!='send'}]])
        for pair in variants[1:]:
            with self.subTest(pair=pair),self.assertRaises(ValueError):h.ready_frame(encode([rows[0],*pair]),NONCE,head)
        self.assertIsNone(h.ready_frame(encoded(rows[0]),NONCE,head))
        with self.assertRaises(ValueError):h.ready_frame(encode([rows[0],ingress])+b'x'*2048,NONCE,head)
        with self.assertRaises(ValueError):h.ready_frame(b'x'*(h.STDOUT_CAP+1),NONCE,head)
        with self.assertRaises(ValueError):h.ready_frame(encode([rows[0],ingress,dict(kind='end')]),NONCE,head)

    def test_common_half_open_window_includes_five_ordered_up_and_refuses_expiry(self):
        rows=transcript();requests=[r for r in phase_rows('up') if r['kind']=='request']
        inner=dict(complete=True,clock='guest CLOCK_MONOTONIC',started=10,finished=20,seconds=10,recordingStarted=10,recordingFinished=19)
        self.assertEqual(h.common_window(inner,rows[0],10*10**9,rows,requests),(10*10**9,18*10**9))
        for bad in (dict(inner,complete=False),dict(inner,clock='wall'),dict(inner,recordingStarted=19),dict(inner,recordingFinished=10.02)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):h.common_window(bad,rows[0],10*10**9,rows,requests)

    def test_live_prefix_is_bounded_not_closed_pin_and_links_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'live';p.write_bytes(b'first\npartial')
            self.assertEqual(h.prefix(p),b'first\npartial')
            with patch.object(h,'STDOUT_CAP',3),self.assertRaises(ValueError):h.prefix(p)
            link=p.with_name('link');link.symlink_to(p)
            with self.assertRaises(ValueError):h.prefix(link)

    def test_cleanup_uses_no_root_argv_to_avoid_own_scanner_false_positive(self):
        root='/tmp/bm-rig-transition-1234567890123456789-p2-witness'
        body=h.program(h.CLOSE,{},dict(pid=1),root=root).decode()
        self.assertIn('length(ARGV)==0',body);self.assertIn('let root="'+root+'"',body)
        with self.assertRaises(ValueError):h.program(h.CLOSE,{},None,root='/tmp/foreign')

    def test_byteexact_v10_header_and_ready_direction_pair(self):
        import base64
        raw=base64.b64decode('eyJraW5kIjoic3RhcnQiLCJndWVzdE1vbm90b25pY05zIjo4NTI0MTUyMTA2MzAwMywiY2xpZW50IjozMzc4MjI2NTkzLCJzZWNvbmRzIjo5LCJwaWQiOjIyMDkxLCJtYXhCeXRlcyI6MTA0ODU3Nn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyODE5MjQ1NzQ2LCJieXRlcyI6MTQwLCJjbGllbnQiOjI4ODI0MzY0MjMsInBlZXIiOjEyMDQyNzM2NDQsIm1lc3NhZ2VTZXF1ZW5jZSI6MiwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTIwNDI3MzY0NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjo2OCwiY29udHJvbCI6ImJtX24xZ29fZjZmNjNmMzE2MjIzNGMyN2E4OGQ2ZDAzYmIwZGU3OWEifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo1MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI4MTkyNTA1ODQsImJ5dGVzIjoxNjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6Mjg4MjQzNjQyMywibWVzc2FnZVNlcXVlbmNlIjoyLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEyMDQyNzM2NDQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6NjgsImNvbnRyb2wiOiJibV9uMWdvX2Y2ZjYzZjMxNjIyMzRjMjdhODhkNmQwM2JiMGRlNzlhIn0K')
        self.assertEqual(h.finite.sha(raw),'7699115dad22a79af7afca04be233f6483391933388e350ae265d9636ab532e1')
        rows=[json.loads(r) for r in raw.splitlines()];head=h.startup(raw.splitlines()[0])
        marker=h.ready_frame(raw,rows[1]['control'],head)
        self.assertEqual(marker,rows[1]);self.assertIs(marker['send'],False)
        self.assertIs(rows[2]['send'],True);self.assertEqual(marker['object'],1204273644)
        with self.assertRaises(ValueError):h.ready_frame(encode([rows[0],rows[2]]),rows[1]['control'],head)


class P2LifecycleTests(unittest.TestCase):
    def test_full_observation_transport_above_two_seconds_admits_within_original_capture(self):
        def run(c,owner):
            c.prepare();original=owner.command
            def delayed(label,*args,**kwargs):
                if label=='p2-startup-ready':time.sleep(2.2)
                return original(label,*args,**kwargs)
            with patch.object(owner,'command',side_effect=delayed):c.arm()
            timing=c.row['armTiming'];self.assertTrue(timing['admitted'])
            self.assertGreaterEqual(timing['admissionMono']-c.began,2.2)
            self.assertLess(timing['admissionMono'],c.began+8)
            self.assertEqual(h.SECONDS,9);self.assertEqual(h.TRANSPORT_SECONDS,15)
            c.before_up();c.close();return True
        self.assertTrue(self.exercise(operation=run))

    def test_header_still_refuses_at_two_seconds_before_extended_arm_deadline(self):
        def run(c,owner):
            c.prepare();clock=[100.0];actual=h.subprocess.Popen
            def no_header(*args,**kwargs):
                child=actual(*args,**kwargs);kwargs['stdout'].seek(0);kwargs['stdout'].truncate();kwargs['stdout'].flush();return child
            def pause(seconds):clock[0]+=0.25
            with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),patch.object(h.time,'sleep',side_effect=pause),patch.object(h.subprocess,'Popen',side_effect=no_header),self.assertRaisesRegex(ValueError,'P2 start deadline'):c.arm()
            self.assertEqual(clock[0],102.0);self.assertEqual(c.row['armTiming']['deadline'],108.0)
            self.assertNotIn('p2-startup-ready',owner.events);self.assertNotIn('arm',c.inner.events)
            # No process proof exists, so the owned namespace stays retained.
            with self.assertRaisesRegex(ValueError,'partial/unbound'):c.close()
            return True
        self.assertTrue(self.exercise(operation=run))

    def test_extended_arm_never_resets_nine_second_capture_after_inner_arm(self):
        def run(c,owner):
            c.prepare();clock=[100.0]
            c.inner.arm=lambda:clock.__setitem__(0,109.0)
            with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),self.assertRaisesRegex(ValueError,'expired after inner arm'):c.arm()
            self.assertEqual(c.began,100.0);self.assertTrue(c.row['armTiming']['refused'])
            self.assertEqual(h.SECONDS,9);self.assertNotIn('before_up',c.inner.events)
            c.close();return True
        self.assertTrue(self.exercise(operation=run))

    def test_header_parse_crossing_two_seconds_refuses_before_process_proof(self):
        for arrived in (102.0,102.1):
            with self.subTest(arrived=arrived):
                def run(c,owner):
                    c.prepare();clock=[100.0];parse=h.startup
                    def delayed_parse(raw):
                        header=parse(raw);clock[0]=arrived;return header
                    with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),patch.object(h,'startup',side_effect=delayed_parse),self.assertRaisesRegex(ValueError,'P2 start deadline'):c.arm()
                    self.assertIsNotNone(c.header);self.assertTrue(c.row['armTiming']['refused'])
                    self.assertEqual(c.row['armTiming']['deadline'],108.0)
                    self.assertNotIn('p2-startup-ready',owner.events);self.assertNotIn('arm',c.inner.events)
                    with self.assertRaisesRegex(ValueError,'partial/unbound'):c.close()
                    return True
                self.assertTrue(self.exercise(operation=run))

    @unittest.skipUnless(os.name=='posix','actual bounded transport requires POSIX')
    def test_failed_ready_preserves_negative_return_and_strict_monitor_normal_undo(self):
        # Actual bounded_command parses/reaps a harmless local failing child.
        # Only SSH/guest proof bodies are fixtures, not descendant-return parsing.
        actual_popen=subprocess.Popen;actual_killpg=os.killpg
        for fault in ('timeout','nonzero','oversize','invalid-proof','partial-proof','unclosed','guard-drift','outer-return','exit-mismatch','return-tamper','raw-tamper'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare();original=owner.command
                    def command(label,argv,data=b'',*,cap,seconds):
                        if label!='p2-startup-ready':return original(label,argv,data,cap=cap,seconds=seconds)
                        proof=dict(process=owner.process,mono=[10,2],procGuard=proc_fixture())
                        if fault=='invalid-proof':proof['procGuard']={}
                        body=encoded(proof)
                        if fault=='partial-proof':body=body[:-1]
                        inner=-1 if fault=='timeout' else 254 if fault=='oversize' else 1
                        outer=1 if fault=='outer-return' else 254
                        errors=('bm-decision-command rc='+str(inner)+'\nbm-decision-command rc='+str(outer)+'\n').encode()
                        code='import sys;sys.stdin.buffer.read();sys.stdout.buffer.write('+repr(body)+');sys.stderr.buffer.write('+repr(errors)+');sys.exit(1)'
                        name='ordinary-'+str(len(owner.row['commands']))+'-p2-startup-ready'
                        record=dict(label=name,inputBytes=len(data),inputSha256=h.hashlib.sha256(data).hexdigest())
                        owner.row['commands'].append(record)
                        try:
                            with patch.object(h.subprocess,'Popen',actual_popen),patch.object(h.os,'killpg',actual_killpg):
                                return h.ds.bounded_command([h.sys.executable,'-B','-c',code],timeout=seconds+3,stdout_cap=cap,stderr_cap=h.STDERR_CAP,input_bytes=data,record=record,on_record=lambda unused:owner.save(),out_dir=owner.vm.out,label=name)
                        except ValueError:
                            if fault=='unclosed':record['cleanup']['stopped']=False
                            if fault=='exit-mismatch':record['exit']=254
                            if fault=='return-tamper':record['remoteSystemReturns'][0]=True
                            if fault=='raw-tamper':Path(record['stderr']['path']).write_bytes(errors+b'tampered\n')
                            if fault=='guard-drift':owner.guard=lambda:(_ for _ in ()).throw(ValueError('guard drift retained'))
                            raise
                    with patch.object(owner,'command',side_effect=command),self.assertRaisesRegex(ValueError,'failed: exit 1') as caught:c.arm()
                    self.assertNotIn('arm',c.inner.events);self.assertIsNone(c.ready)
                    self.assertTrue(c.row['armTiming']['refused']);self.assertFalse(c.row['armTiming']['admitted'])
                    record=owner.row['commands'][-1]
                    self.assertEqual(record['remoteSystemReturns'],[-1,254] if fault=='timeout' else [254,254] if fault=='oversize' else [True,254] if fault=='return-tamper' else [1,1] if fault=='outer-return' else [1,254])
                    self.assertIs(record['remoteDescendantsUnknown'],fault=='timeout')
                    if fault in ('timeout','nonzero','oversize'):
                        self.assertEqual(c.process,owner.process);self.assertTrue(c.row['startupProofRetention']['complete'])
                        self.assertIs(c.row['startupProofRetention']['remoteDescendantsUnknown'],fault=='timeout')
                        c.close();self.assertTrue(c.row['cleanup']['complete'])
                    else:
                        self.assertIsNone(c.process);self.assertFalse(c.row['startupProofRetention']['complete'])
                        self.assertTrue(caught.exception.__notes__)
                        with self.assertRaises(ValueError):c.close()
                        self.assertFalse(c.row['cleanup']['complete'])
                    self.assertFalse(c.row['complete']);self.assertFalse(c.row['acceptance']);return True
                self.assertTrue(self.exercise(operation=run))

    def test_combined_transaction_keeps_original_fences_caps_and_before_up(self):
        def run(c,owner):
            c.prepare();c.arm()
            calls=[r for r in owner.inputs if r['label']=='p2-startup-ready']
            self.assertEqual(len(calls),1);call=calls[0]
            self.assertEqual((call['cap'],call['seconds']),(h.PROC_PROOF_CAP,6))
            self.assertEqual(call['argv'],['/usr/bin/ucode','--','-',c.remote])
            self.assertNotIn('p2-startup-process',owner.events);self.assertNotIn('p2-ready-status',owner.events)
            self.assertEqual(len(c.row['processProofs']),1) # READY proof; final before-UP is a separate boundary.
            self.assertEqual(c.inner.events,['prepare','arm'])
            c.before_up()
            self.assertEqual(len(c.row['processProofs']),2) # startup plus existing before-UP
            self.assertEqual(c.inner.events,['prepare','arm','before_up'])
            self.assertEqual(c.row['armTiming']['deadline'],c.began+h.ARM_SECONDS)
            self.assertEqual(c.row['armTiming']['startupDeadline'],c.began+2)
            self.assertEqual(c.row['armTiming']['startupReadySeconds'],6)
            self.assertEqual(next(r['seconds'] for r in owner.inputs if r['label']=='p2-before-up'),5)
            self.assertTrue(c.row['armTiming']['admitted']);self.assertFalse(c.row['armTiming']['refused'])
            self.assertEqual(c.row['armTiming']['prefixPolls'],1)
            self.assertLessEqual(len(c.row['armTiming']['milestones']),16)
            # Guard/command/guard remains the existing P2 wrapper contract.
            where=owner.events.index('p2-startup-ready')
            self.assertEqual(owner.events[where-1:where+2],['guard','p2-startup-ready','guard'])
            c.close();return True
        self.assertTrue(self.exercise(operation=run))

    def test_after_inner_arm_owner_drift_and_dead_child_refuse_admission(self):
        for fault in ('owner','child'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare()
                    def inner_arm():
                        c.inner.events.append('arm')
                        if fault=='owner':owner.guard=lambda:(_ for _ in ()).throw(ValueError('owner drift after inner arm'))
                        else:c.child.returncode=0
                    c.inner.arm=inner_arm
                    with self.assertRaisesRegex(ValueError,'owner drift|inactive or expired'):c.arm()
                    self.assertTrue(c.arm_attempted);self.assertTrue(c.row['armTiming']['refused'])
                    self.assertFalse(c.row['complete']);self.assertEqual(len(c.row['processProofs']),1)
                    self.assertNotIn('before_up',c.inner.events)
                    owner.guard=lambda:owner.events.append('guard');c.close();self.assertTrue(c.row['cleanup']['complete'])
                self.exercise(operation=run)

    def test_real_actor_nested_composition_checks_post_arm_drift_before_driver(self):
        self.real_actor_composition('source-drift')
        self.real_actor_composition('owner-drift')

    def test_real_clock_transport_expiry_cannot_dispatch_up_after_successful_arm(self):
        self.real_actor_composition('expired')

    def test_real_clock_live_nested_composition_dispatches_up_only_after_final_proofs(self):
        self.real_actor_composition('live')

    def real_actor_composition(self,fault):
        # Execute the real actor, P2 arm/before-UP and OrdinaryCapture arm/before-UP.
        # Guest census/SSH/collector output remain explicit local fixtures. A real
        # bounded local child supplies liveness; a real file supplies source drift.
        # This tests scheduling and refusal, never guest or delivery qualification.
        import notify_ordinary_capture as ordinary
        from test_notify_ordinary_actor import FakeOwner as ActorOwner, FakeCollector, SHA
        actual_popen=subprocess.Popen
        def run(c,owner):
            c.prepare();owner.collector=None
            inner=ordinary.OrdinaryCapture(owner,'fixture-tracer');inner.prepared=True
            source=owner.vm.out/'composition-source';source.write_bytes(b'original source identity\n')
            before=h.read_file(source,4096)[1];events=[]
            def source_check():
                events.append('source-proof')
                if h.read_file(source,4096)[1]!=before:raise ValueError('source drift after arm')
            inner.source=SimpleNamespace(row={},arm=source_check,before_up=source_check,close=lambda:None)
            inner.observer=SimpleNamespace(row={},arm=lambda:events.append('observer-arm'),before_up=lambda:events.append('observer-proof'),close=lambda:None)
            c.inner=inner;owner.collector=c;actor_owner=ActorOwner();finished=FakeCollector(actor_owner)
            child=None
            def arm():
                nonlocal child
                c.arm();self.assertTrue(c.row['armTiming']['admitted'])
                self.assertEqual(len(c.row['processProofs']),1)
                self.assertEqual(events,['observer-arm','source-proof','observer-proof'])
                child=actual_popen([h.sys.executable,'-I','-B','-c','import time;time.sleep('+('0.02' if fault=='expired' else '30')+')'],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                if fault=='expired':child.wait(timeout=3)
                elif fault=='source-drift':source.write_bytes(b'changed source identity!\n')
                elif fault=='owner-drift':owner.guard=lambda:(_ for _ in ()).throw(ValueError('owner drift after arm'))
            def before_up():
                self.assertIsNotNone(child)
                with patch.object(c.child,'poll',side_effect=child.poll):c.before_up()
                actor_owner.events.append('FINAL-PROOFS')
            began=time.monotonic()
            try:
                report=h.actor.run_ordinary_actor(actor_owner,SimpleNamespace(arm=arm,before_up=before_up,finish=finished.finish),actor_sha256=SHA)
                if fault=='live':
                    self.assertTrue(report['complete'],report['errors'])
                    self.assertLess(actor_owner.events.index('FINAL-PROOFS'),actor_owner.events.index('DRIVER-up'))
                    self.assertEqual(events[-3:],['observer-proof','source-proof','observer-proof'])
                    self.assertEqual(len(c.row['processProofs']),2)
                else:
                    self.assertFalse(report['complete']);self.assertNotIn('DRIVER-up',actor_owner.events)
                    self.assertNotIn('FINAL-PROOFS',actor_owner.events)
                    self.assertIn({'expired':'P2 monitor inactive','owner-drift':'owner drift','source-drift':'source drift'}[fault],report['errors'][0]['error'])
                self.assertTrue(report['restored']);self.assertFalse(report['acceptance']);self.assertIsNone(report['deliveryDrop'])
                self.assertLess(time.monotonic()-began,8)
            finally:
                if child is not None:
                    if child.poll() is None:child.terminate()
                    child.wait(timeout=3)
                owner.guard=lambda:owner.events.append('guard');c.close()
                self.assertTrue(c.row['cleanup']['complete'])
        self.exercise(operation=run)

    def test_real_arm_transport_deadline_distinguishes_legacy_recursive_schedule(self):
        import inspect
        import textwrap
        import notify_ordinary_capture as ordinary
        from test_notify_ordinary_actor import FakeOwner as ActorOwner, FakeCollector, SHA
        actual_popen=subprocess.Popen
        def legacy(function,module,before,after,wanted):
            body=textwrap.dedent(inspect.getsource(function))
            if function is h.OrdinaryP2Capture.arm_transaction:
                # Replay the retained historical arm body exactly, normalizing
                # only the current observation envelope and header deadline.
                for current,old in (('cap=PROC_PROOF_CAP,seconds=STARTUP_READY_SECONDS','cap=65536,seconds=2'),
                                    ('while time.monotonic()<min(end,self.began+STARTUP_SECONDS):','while time.monotonic()<end:'),
                                    ("finite.need(self.header is not None and time.monotonic()<self.began+STARTUP_SECONDS,\n        'P2 start deadline; no up permitted');mark('startup-visible')", "finite.need(self.header is not None,'P2 start deadline; no up permitted');mark('startup-visible')"),
                                    ('len(raw)<=PROC_PROOF_CAP','len(raw)<=65536')):
                    self.assertEqual(body.count(current),1);body=body.replace(current,old,1)
            self.assertEqual(body.count(before),1)
            body=body.replace(before,after,1)
            self.assertEqual(h.hashlib.sha256(body.encode()).hexdigest(),wanted)
            namespace=vars(module).copy()
            exec(compile(body,'<exact-pinned-7837-arm-method>','exec'),namespace)
            return namespace[function.__name__]
        for previous in (True,False):
            with self.subTest(legacy=previous),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);owner=FakeOwner(root);children=[];proofs=[]
                c=h.OrdinaryP2Capture(owner,RETAINED,inner_factory=FakeInner);c.prepare()
                owner.collector=None;inner=ordinary.OrdinaryCapture(owner,'fixture-tracer');inner.prepared=True
                source=root/'source-identity';source.write_bytes(b'unchanged physical source\n')
                wanted=h.read_file(source,4096)[1]
                def source_proof():
                    start=time.monotonic()
                    # Explicit local source-proof transport latency. Production
                    # windows remain7/9/10; this is not a guest census proof.
                    time.sleep(3.2)
                    self.assertEqual(h.read_file(source,4096)[1],wanted)
                    proofs.append((start,time.monotonic()))
                inner.source=SimpleNamespace(row={},arm=source_proof,before_up=source_proof,close=lambda:None)
                inner.observer=SimpleNamespace(row={},arm=lambda:None,before_up=lambda:None,close=lambda:None)
                c.inner=inner;owner.collector=c
                if previous:
                    inner.arm=legacy(ordinary.OrdinaryCapture.arm,ordinary,
                        'self.source.arm();self.observer.before_up();self.save()',
                        'self.source.arm();self.before_up();self.save()', 'd48461aed66db3b2cdcb6134a4efcea69c95fc72ed064970c6f7e5cf4f8f77f8').__get__(inner)
                    c.arm_transaction=legacy(h.OrdinaryP2Capture.arm_transaction,h,
                        "self.inner.arm();self.guard()\n    finite.need(self.ready is not None and not self.closed and self.child.poll() is None and time.monotonic()<self.began+SECONDS,'P2 inactive or expired after inner arm')\n    self.save()",
                        'self.inner.arm();self.before_up();self.save()', '08d0f9b803676a04f3f1e6492fbe222d6d4cb2e6e0787bb5a9ebe5f4e5d29f62').__get__(c)
                class TimedTransport(Child):
                    def __init__(self,fixture_owner,argv,**kw):
                        super().__init__(fixture_owner,argv,**kw)
                        # This child begins at the actual P2 transport dispatch,
                        # before either composite arm or any source proof.
                        ready=root/'transport-clock.json'
                        code="import json,time,sys,os; start=time.monotonic(); f=open(sys.argv[1]+'.tmp','x'); json.dump({'started':start,'deadline':start+9},f); f.close(); os.rename(sys.argv[1]+'.tmp',sys.argv[1]); time.sleep(max(0,start+9-time.monotonic()))"
                        self.live=actual_popen([h.sys.executable,'-I','-B','-c',code,str(ready)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                        children.append(self.live)
                        end=time.monotonic()+2
                        while time.monotonic()<end and not ready.exists():
                            if self.live.poll() is not None:break
                            time.sleep(.005)
                        self.clock=json.loads(ready.read_bytes())
                    def poll(self):return self.live.poll()
                    def wait(self,timeout):
                        self.live.wait(timeout=timeout)
                        return super().wait(timeout)
                actor_owner=ActorOwner();finish=FakeCollector(actor_owner)
                def before_up():
                    c.before_up();actor_owner.events.append('FINAL-PROOFS')
                try:
                    with patch.object(h.uuid,'uuid4',return_value=SimpleNamespace(hex='d'*32)),patch.object(h.subprocess,'Popen',side_effect=lambda a,**kw:TimedTransport(owner,a,**kw)):
                        report=h.actor.run_ordinary_actor(actor_owner,SimpleNamespace(arm=c.arm,before_up=before_up,finish=finish.finish),actor_sha256=SHA)
                    self.assertEqual(h.SECONDS,9);self.assertEqual(h.ARM_SECONDS,8)
                    self.assertTrue(report['restored']);self.assertFalse(report['acceptance']);self.assertIsNone(report['deliveryDrop'])
                    self.assertEqual(c.child.clock['deadline']-c.child.clock['started'],9)
                    self.assertGreaterEqual(proofs[0][0],c.child.clock['started'])
                    if previous:
                        self.assertFalse(report['complete']);self.assertNotIn('DRIVER-up',actor_owner.events)
                        self.assertEqual(len(proofs),3);self.assertGreaterEqual(proofs[-1][1],c.child.clock['deadline'])
                        self.assertIsNotNone(c.child.poll())
                    else:
                        self.assertTrue(report['complete'],report['errors']);self.assertEqual(len(proofs),2)
                        self.assertLess(proofs[-1][1],c.child.clock['deadline'])
                        self.assertIsNone(c.child.poll())
                        self.assertLess(actor_owner.events.index('FINAL-PROOFS'),actor_owner.events.index('DRIVER-up'))
                finally:
                    for child in children:
                        if child.poll() is None:child.terminate()
                        child.wait(timeout=3)
                    c.close();self.assertTrue(c.row['cleanup']['complete'])

    def test_transaction_invalid_proof_ready_schema_caps_and_partial_receipts_refuse(self):
        variants={
            'invalid-proof':lambda proof,ready:encoded(dict(proof,procGuard={}))+encoded(ready),
            'stale-process-proof':lambda proof,ready:encoded(dict(proof,mono=list(divmod(transcript()[0]['guestMonotonicNs']-1,10**9))))+encoded(ready),
            'wrong-pid':lambda proof,ready:encoded(dict(proof,process=dict(proof['process'],pid=778)))+encoded(ready),
            'mismatched-nonce':lambda proof,ready:encoded(proof)+encoded(dict(ready,nonce='foreign')),
            'wrong-method':lambda proof,ready:encoded(proof)+encoded(dict(ready,method='up')),
            'non-object-reply':lambda proof,ready:encoded(proof)+encoded(dict(ready,reply=None)),
            'partial-ready':lambda proof,ready:encoded(proof)+encoded(ready)[:-1],
            'extra-receipt':lambda proof,ready:encoded(proof)+encoded(ready)+b'{}\n',
            'ready-cap':lambda proof,ready:encoded(proof)+encoded(dict(ready,reply={'data':'x'*16384})),
            'joint-cap':lambda proof,ready:encoded(dict(proof,padding='x'*h.PROC_PROOF_CAP))+encoded(ready),
        }
        for name,change in variants.items():
            with self.subTest(fault=name):
                def run(c,owner):
                    c.prepare();original=owner.command
                    def altered(label,*args,**kwargs):
                        raw=original(label,*args,**kwargs)
                        if label=='p2-startup-ready':
                            proof,ready=[json.loads(r) for r in raw.splitlines()];return change(proof,ready)
                        return raw
                    with patch.object(owner,'command',side_effect=altered),self.assertRaises(ValueError):c.arm()
                    self.assertNotIn('arm',c.inner.events);self.assertTrue(c.row['armTiming']['refused'])
                    self.assertFalse(c.row['armTiming']['admitted']);self.assertLessEqual(len(c.row['armTiming']['error']),1024)
                    self.assertGreater(owner.saves,0);self.assertFalse(c.row['complete']);return True
                self.assertTrue(self.exercise(operation=run))

    def test_absolute_arm_deadline_cannot_reset_after_combined_command_or_marker(self):
        for expire in ('transaction','prefix'):
            with self.subTest(expire=expire):
                def run(c,owner):
                    c.prepare();clock=[100.0];original=owner.command;read=h.prefix
                    def command(label,*args,**kwargs):
                        raw=original(label,*args,**kwargs)
                        if label=='p2-startup-ready':clock[0]=108.0 if expire=='transaction' else 107.9
                        return raw
                    def prefix(path):
                        body=read(path)
                        if expire=='prefix':clock[0]=108.0
                        return body
                    with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),patch.object(owner,'command',side_effect=command),patch.object(h,'prefix',side_effect=prefix),self.assertRaisesRegex(ValueError,'positive monitor readiness deadline'):c.arm()
                    self.assertEqual(c.began,100.0);self.assertEqual(c.row['armTiming']['deadline'],108.0)
                    self.assertFalse(c.row['armTiming']['admitted']);self.assertTrue(c.row['armTiming']['refused'])
                    self.assertEqual(c.row['armTiming']['admissionMono'],108.0)
                    self.assertEqual(c.row['armTiming']['prefixPolls'],0 if expire=='transaction' else 1)
                    self.assertNotIn('arm',c.inner.events);c.close();self.assertTrue(c.row['cleanup']['complete']);return True
                self.assertTrue(self.exercise(operation=run))

    def test_partial_or_stale_live_marker_never_arms_inner_and_retains_timing(self):
        for fault in ('partial','stale','mismatched-route'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare();clock=[100.0];read=h.prefix
                    def altered(path):
                        rows=[json.loads(r) for r in read(path).splitlines()]
                        if fault=='partial':body=encoded(rows[0])+encoded(rows[1])[:-1]
                        else:
                            rows[1]['guestMonotonicNs']=9*10**9 if fault=='stale' else rows[1]['guestMonotonicNs']
                            if fault=='mismatched-route':rows[1]['peer']=999
                            body=encode(rows)
                        clock[0]=108.0;return body
                    with patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),patch.object(h,'prefix',side_effect=altered),self.assertRaises(ValueError):c.arm()
                    self.assertNotIn('arm',c.inner.events);self.assertTrue(c.row['armTiming']['refused'])
                    self.assertFalse(c.row['armTiming']['admitted']);self.assertEqual(c.row['armTiming']['prefixPolls'],1)
                    c.close();return True
                self.assertTrue(self.exercise(operation=run))

    def test_selected_holder_none_raw_and_absent_joint_key_independently_refuse(self):
        for fault in ('none','absent','both-absent'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare();c.arm();c.before_up()
                    path=owner.vm.out/'holder';path.write_bytes(b'{}\n');pin=h.read_file(path,65536)[1]
                    fences=[dict(label=label,raw=pin) for label in ('opening','closing')]
                    pins={'source-holders-'+label:pin for label in ('opening','closing')}
                    if fault in ('none','both-absent'):fences[1]['raw']=None
                    if fault in ('absent','both-absent'):pins.pop('source-holders-closing')
                    c.inner.row.update(selectedSocketLedgerRequested=True,source=dict(holderFences=fences),jointRaw=dict(complete=True,pins=pins))
                    try:
                        with self.assertRaisesRegex(ValueError,'P2 selected holder'):c.account_raw()
                    finally:c.close()
                    return True
                self.assertTrue(self.exercise(operation=run))

    def test_selected_outer_joint_accounts_holder_and_alias_channels_once_per_physical_file(self):
        def run(c,owner):
            c.prepare();c.arm();c.before_up();fences=[];pins={}
            for label in ('opening','closing'):
                path=owner.vm.out/('holder-'+label);path.write_bytes(encoded({'label':label}));pin=h.read_file(path,65536)[1]
                fences.append(dict(label=label,raw=pin));pins['source-holders-'+label]=pin
            pins['same-opening-file']=pins['source-holders-opening']
            c.inner.row.update(selectedSocketLedgerRequested=True,source=dict(holderFences=fences),jointRaw=dict(complete=True,pins=pins))
            row=c.finish();joint=row['jointRaw'];self.assertTrue(joint['complete'])
            unique={}
            for pin in joint['pins'].values():
                physical=h.read_file(pin['path'],8<<20)[1];identity=physical['identity']
                unique[(identity['device'],identity['inode'])]=physical['bytes']
            self.assertEqual(joint['retainedUniqueBytes'],sum(unique.values()));self.assertEqual(joint['uniqueChannels'],len(unique))
            self.assertEqual(joint['pins']['inner-source-holders-opening'],joint['pins']['inner-same-opening-file'])
            self.assertIn('inner-source-holders-closing',joint['pins']);self.assertFalse(joint['physicalJoint8MiBCap'])
            c.close();return True
        self.assertTrue(self.exercise(operation=run))

    def test_selected_holder_accounting_cannot_be_omitted_or_borrowed(self):
        for fault in ('missing','unclosed','changed'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare();c.arm();c.before_up()
                    fences=[];pins={}
                    for label in ('opening','closing'):
                        path=owner.vm.out/('holder-'+label);path.write_bytes(b'{}\n');pin=h.read_file(path,65536)[1]
                        fences.append(dict(label=label,raw=pin));pins['source-holders-'+label]=pin
                    c.inner.row.update(selectedSocketLedgerRequested=True,source=dict(holderFences=fences),jointRaw=dict(complete=True,pins=pins))
                    if fault=='missing':pins.pop('source-holders-closing')
                    elif fault=='unclosed':c.inner.row['jointRaw']['complete']=False
                    else:pins['source-holders-closing']=dict(pins['source-holders-closing'],sha256='a'*64)
                    try:
                        with self.assertRaisesRegex(ValueError,'P2 selected'):c.account_raw()
                    finally:c.close()
                    return True
                self.assertTrue(self.exercise(operation=run))

    def exercise(self,fault=None,operation=None):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);binary=root/'retained';binary.write_bytes(RETAINED.read_bytes());owner=FakeOwner(root,fault)
            c=h.OrdinaryP2Capture(owner,binary,inner_factory=FakeInner)
            def killed(pid,sig):c.child.returncode=-9
            with patch.object(h.uuid,'uuid4',return_value=SimpleNamespace(hex='d'*32)),patch.object(h.subprocess,'Popen',side_effect=lambda a,**k:Child(owner,a,**k)),patch.object(h.os,'killpg',killed):
                if operation is not None:return operation(c,owner)
                c.prepare();c.arm();c.before_up();r=c.finish();return copy.deepcopy(r),owner.events,c.inner.events

    def test_full_component_uses_original_ssh_direct_timed_native_and_normal_close(self):
        def run(c,owner):
            c.prepare();c.arm();c.before_up();row=c.finish()
            self.assertIn('fixture-ssh',c.child.argv);self.assertTrue(c.child.kw['start_new_session'])
            self.assertIn(c.remote+'/p2',c.child.argv[-1]);self.assertNotIn('timeout ',c.child.argv[-1])
            self.assertEqual(owner.collector,c);self.assertTrue(row['cleanup']['complete'])
            self.assertTrue(row['jointRaw']['complete']);self.assertGreater(len(row['jointRaw']['pins']),4)
            expected={command['label']+'-'+channel:command[channel] for command in owner.row['commands'] for channel in ('stdout','stderr')}
            self.assertEqual(row['jointRaw']['transportPins'],expected)
            for pin in row['jointRaw']['pins'].values():self.assertEqual(h.read_file(pin['path'],8<<20)[1],pin)
            self.assertFalse(row['physicalJoint8MiBCap']);self.assertIsNone(row['deliveryDrop']);self.assertFalse(row['globalNotifyAccepted'])
            self.assertEqual(c.inner.events[:2],['prepare','arm']);c.close();self.assertEqual(c.inner.events.count('close'),1)
            self.assertEqual(c.finish(),row);return row
        self.assertTrue(self.exercise(operation=run)['collectionComplete'])

    def test_missing_marker_refuses_before_inner_arm_and_no_up(self):
        def run(c,owner):
            c.prepare()
            # No busy waiting in a fixture; move only the arm host deadline.
            real=h.time.monotonic;start=real();expired=start+h.ARM_SECONDS+1
            ticks=iter([start,start,start+.1,start+.2,start+.3,start+.4,expired])
            with patch.object(h.time,'monotonic',side_effect=lambda:next(ticks,expired)),self.assertRaises(ValueError):c.arm()
            self.assertNotIn('arm',c.inner.events);c.close();self.assertTrue(c.row['cleanup']['complete'])
        self.exercise('no-marker',run)

    def test_partial_stage_and_unread_creation_receipt_retain_namespace(self):
        for fault in ('stage','mkdir'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    with self.assertRaises(ValueError):c.prepare()
                    with self.assertRaises(ValueError):c.close()
                    self.assertFalse(c.row['cleanup']['complete']);self.assertNotIn('p2-normal-close',owner.events)
                self.exercise(fault,run)

    def test_failed_p2_or_inner_finish_still_runs_both_close_paths(self):
        for fault in ('bad-footer','inner-finish','inner-close'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare();c.arm()
                    with self.assertRaises(ValueError):c.finish()
                    self.assertIn('finish',c.inner.events);self.assertIn('close',c.inner.events)
                    self.assertIn('p2-normal-close',owner.events);self.assertFalse(c.row['complete'])
                self.exercise(fault,run)

    def test_normal_close_failure_and_publication_demote(self):
        for fault in ('normal-close','publication'):
            with self.subTest(fault=fault):
                def run(c,owner):
                    c.prepare();c.arm()
                    with self.assertRaises((ValueError,OSError)):c.finish()
                    self.assertFalse(c.row['complete']);self.assertFalse(c.row['collectionComplete'])
                self.exercise(fault,run)

    def test_local_transport_kill_cannot_establish_guest_cleanup_or_success(self):
        def run(c,owner):
            c.prepare();c.arm()
            with self.assertRaises(ValueError):c.finish()
            self.assertFalse(c.row['complete']);self.assertFalse(c.row['cleanup']['complete'])
            self.assertIn('local transport hardwall',' '.join(c.row['cleanup']['errors']))
        self.exercise('local-timeout',run)

    def test_target_binary_and_registration_refusals_precede_guest_io(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);p=root/'binary';p.write_bytes(RETAINED.read_bytes())
            for port in (2222,True):
                owner=FakeOwner(root);owner.vm.profile['port']=port
                with self.subTest(port=port),self.assertRaises(ValueError):h.OrdinaryP2Capture(owner,p,inner_factory=FakeInner)
                self.assertFalse(owner.events)
            owner=FakeOwner(root);p.write_bytes(b'wrong')
            with self.assertRaises(ValueError):h.OrdinaryP2Capture(owner,p,inner_factory=FakeInner)
            self.assertFalse(owner.events)

    def test_before_up_expired_monitor_refuses(self):
        def run(c,owner):
            c.prepare();c.arm();c.child.returncode=0
            with self.assertRaises(ValueError):c.before_up()
            c.close()
        self.exercise(operation=run)

    def test_joint_cap_failure_and_closing_raw_change_never_complete(self):
        def run(c,owner):
            c.prepare();c.arm()
            with patch.object(h,'joint_account',side_effect=ValueError('joint cap')),self.assertRaises(ValueError):c.finish()
            self.assertFalse(c.row['complete']);self.assertIn('joint cap',' '.join(c.row['errors']))
        self.exercise(operation=run)
        def closing(c,owner):
            c.prepare();c.arm()
            with self.assertRaisesRegex(ValueError,'publication raw drift'):c.finish()
            self.assertFalse(c.row['complete']);self.assertFalse(c.row['collectionComplete'])
            self.assertIn('closing publication',' '.join(c.row['errors']))
        self.exercise('closing-raw',closing)


@unittest.skipUnless(os.name=='posix','actual native fs tests require POSIX')
class P2NativeTests(unittest.TestCase):
    def setUp(self):
        self.runtime=os.environ.get('UCODE_BIN');self.assertTrue(self.runtime,'actual retained UCODE_BIN required')
        self.directory=tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base=Path(self.directory.name)
        self.root=Path('/tmp')/('bm-rig-transition-'+str(time.time_ns())+'-p2-witness')
        self.root.mkdir(mode=0o700)
        self.addCleanup(lambda root=self.root:shutil.rmtree(root) if root.exists() else None)
        (self.root/'p2').write_bytes(RETAINED.read_bytes());(self.root/'p2').chmod(0o700)
    def tearDown(self):
        pass  # addCleanup owns both resources, including failed setUp paths.
    def native(self,body,args=(),prefix=''):
        p=self.base/'production.uc';p.write_bytes(prefix.encode()+body)
        argv=[self.runtime,'-L',os.environ['UCODE_FS_DIR'],str(p),*args]
        from test_sticky_trace import command
        return command(argv)
    def meta(self):
        code,out,err=self.native(h.META.encode(),[str(self.root)]);self.assertEqual(code,0,err[:4096]);return json.loads(out)


    def staging_calls(self):
        # Existing P2 preparation with synthetic tracer transport bytes; only
        # SSH and metadata responses are fixtures. Actual shell/files run below.
        owner=FakeOwner(self.base);owner.vm.remote=str(self.root).removesuffix('-p2-witness')
        capture=h.OrdinaryP2Capture(owner,RETAINED,inner_factory=FakeInner)
        capture.tracer=synthetic_tracer(self.base);capture.tracer_body,capture.tracer_pin=h.read_file(capture.tracer,2<<20)
        with patch.object(capture,'metadata',return_value=owner.meta):capture.prepare()
        return capture,owner.inputs

    def test_actual_shell_stages_synthetic_size_and_production_metadata_refuses(self):
        capture,calls=self.staging_calls();shutil.rmtree(self.root)
        for row in calls:
            self.assertLessEqual(len(row['data']),1<<20)
            if row['argv'][0]=='/usr/bin/ucode':
                code,out,error=self.native(row['data'],row['argv'][3:]);self.assertEqual(code,0,error[:4096])
            else:
                got=subprocess.run(row['argv'],input=row['data'],capture_output=True,timeout=row['seconds'])
                self.assertEqual(got.returncode,0,got.stderr[:4096]);self.assertEqual(got.stdout,b'')
        self.assertEqual((self.root/'strace').read_bytes(),capture.tracer_body)
        self.assertEqual(h.finite.sha((self.root/'strace').read_bytes()),capture.tracer_pin['sha256'])
        self.assertEqual((self.root/'strace').stat().st_size,1382984)
        self.assertEqual((self.root/'strace').stat().st_mode&0o777,0o700)
        code,out,error=self.native((h.TRACE_COMMON+"printf('%J\\n',metadata());").encode(),[str(self.root)])
        self.assertNotEqual(code,0);self.assertIn('tracer',error)
        (self.root/'strace').write_bytes((self.root/'strace').read_bytes()[:-1])
        code,out,error=self.native((h.TRACE_COMMON+"printf('%J\\n',metadata());").encode(),[str(self.root)])
        self.assertNotEqual(code,0);self.assertIn('tracer',error)

    def test_actual_shell_fresh_tracer_collision_link_and_partial_refuse(self):
        capture,calls=self.staging_calls();create=next(r for r in calls if r['label']=='p2-stage-tracer')
        path=self.root/'strace';sentinel=self.base/'foreign';sentinel.write_bytes(b'foreign preserved')
        for linked in (False,True):
            with self.subTest(linked=linked):
                if linked:path.symlink_to(sentinel)
                else:path.write_bytes(b'owned collision preserved')
                before=sentinel.read_bytes() if linked else path.read_bytes()
                got=subprocess.run(create['argv'],input=create['data'],capture_output=True,timeout=create['seconds'])
                self.assertNotEqual(got.returncode,0)
                self.assertEqual(sentinel.read_bytes() if linked else path.read_bytes(),before);path.unlink()
        got=subprocess.run(create['argv'],input=create['data'],capture_output=True,timeout=create['seconds'])
        self.assertEqual(got.returncode,0,got.stderr[:4096]);self.assertEqual(path.read_bytes(),b'')
        (self.root/'monitor.trace').write_bytes(b'');(self.root/'monitor.trace').chmod(0o600)
        code,out,error=self.native((h.TRACE_COMMON+"printf('%J\\n',metadata());").encode(),[str(self.root)])
        self.assertNotEqual(code,0);self.assertTrue(path.exists());self.assertIn('tracer',error)

    def test_native_opt_in_programs_compile_without_trace_or_namespace_execution(self):
        from test_sticky_trace import command
        fragments=[h.TRACE_COMMON+"printf('%J\\n',metadata());",
            h.program(h.TRACE_PROCESS,{},dict(pid=777),wire=dict(tracerArgv='tracer',timedArgv='ucode')).decode(),
            h.program(h.TRACE_CLOSE,{},dict(pid=777),root=str(self.root),wire=dict(tracerArgv='tracer',timedArgv='ucode'),retained={}).decode(),
            h.arm_program({},dict(pid=777),NONCE).decode(),
            h.arm_program({},dict(pid=777),NONCE,wire=dict(tracerArgv='tracer',timedArgv='ucode')).decode()]
        for index,body in enumerate(fragments):
            with self.subTest(fragment=index):
                source=self.base/('wire-compile-'+str(index)+'.uc');output=source.with_suffix('.ucb');source.write_text(body)
                code,stdout,stderr=command([self.runtime,'-L',os.environ['UCODE_FS_DIR'],'-c','-o',str(output),str(source)])
                self.assertEqual(code,0,stderr[:4096]);self.assertEqual(stdout,'');self.assertGreater(output.stat().st_size,0)

    def combined_native(self, *, refusal=False, oversized=False, timeout=False, publication_failure=None, owner_receipt=False, proof_delay=False):
        # Real ucode system()/child deadline, serialization and output ordering.
        # Only the prior process proof and ubus provider are explicit fixtures;
        # existing native fs/process/census tests still exercise those guards.
        production=h.arm_program({},dict(pid=777),NONCE).decode()
        tail=production.rsplit('\nlet readyRC=system(',1)[1]
        argv=json.loads(tail.split(',1000);if(readyRC!==0)',1)[0])
        self.assertEqual(argv[0],'/usr/bin/ucode');self.assertEqual(argv[-2:],[h.actor.OBJECTS[0],NONCE])
        provider="function connect(){return {call:function(object,method,args){return {up:false,data:"+json.dumps('x'*16384 if oversized else '')+"};},disconnect:function(){}};}"
        child=argv[2].replace("import {connect} from 'ubus';",provider,1)
        if timeout:child='while(true){}'
        argv=[self.runtime,'-e',child,*argv[-2:]]
        changed=production.rsplit('\nlet readyRC=system(',1)[0]+'\nlet readyRC=system('+json.dumps(argv,separators=(',',':'))+',1000);if(readyRC!==0)'+tail.split(',1000);if(readyRC!==0)',1)[1]
        # Fixture only the prior proof calculation, retaining production's
        # checked write/flush/close and the real captured stdout pipe.
        proof_prefix=h.PROCESS.rsplit("printf('%J\\n',",1)[0]
        proof="die('invalid full proof');" if refusal else "let now={pid:777};let procFirst={fixture:true},procLast={fixture:true};"
        if proof_delay:proof="check(system(['/bin/sleep','2.2'],3000)===0,'fixture proof delay');"+proof
        self.assertEqual(changed.count(proof_prefix),1);changed=changed.replace(proof_prefix,proof,1)
        if publication_failure is not None:
            calls={'write':'p2ProofOutput.write(p2ProofLine)','flush':'p2ProofOutput.flush()','close':'p2ProofOutput.close()'}
            self.assertIn(publication_failure,calls);call=calls[publication_failure]
            self.assertEqual(changed.count(call),1)
            # Negative injection only: the positive case uses the actual fs
            # handle, including its real write, flush and close.
            changed=changed.replace(call,'-1' if publication_failure=='write' else 'false',1)
        if owner_receipt:
            # Execute the exact existing timed_command code via argv, replacing
            # only its guest executable path with this pinned native runtime.
            path=self.base/'production.uc';path.write_bytes(changed.encode())
            child=[self.runtime,'-L',os.environ['UCODE_FS_DIR'],str(path),str(self.root)]
            outer=h.ds.shlex.split(h.ds.timed_command(child,h.STARTUP_READY_SECONDS*1000))
            self.assertEqual(outer[0],'/usr/bin/ucode');outer[0]=self.runtime
            if proof_delay:
                # Guest stdout is an SSH pipe. A direct bounded_command local
                # tempfile has independent /dev/stdout offsets and cannot model
                # proof publication followed by the READY child's stdout.
                from test_sticky_trace import command
                return command(outer)
            record={};label='native-ready-'+('delayed-proof' if proof_delay else 'timeout' if timeout else 'oversize')
            with self.assertRaisesRegex(ValueError,'failed: exit 1'):
                h.ds.bounded_command(outer,timeout=h.STARTUP_READY_SECONDS+3,stdout_cap=65536,stderr_cap=h.STDERR_CAP,
                    input_bytes=b'',record=record,out_dir=self.base,label=label)
            return record
        return self.native(changed.encode(),[str(self.root)])

    def test_native_combined_six_second_supervisor_accepts_slow_proof_and_keeps_ready_one_second(self):
        start=time.monotonic();code,out,error=self.combined_native(owner_receipt=True,proof_delay=True)
        self.assertGreaterEqual(time.monotonic()-start,2.2)
        self.assertEqual(code,0,error);self.assertEqual(error,'bm-decision-command rc=0\n')
        self.assertLessEqual(len(out.encode()),h.PROC_PROOF_CAP)
        rows=[json.loads(row) for row in out.splitlines()]
        self.assertEqual(len(rows),2);self.assertEqual(rows[1]['nonce'],NONCE)

    def test_native_combined_transaction_proof_precedes_one_bounded_ready_child(self):
        code,out,error=self.combined_native();self.assertEqual(code,0,error[:4096])
        proof,ready=[json.loads(row) for row in out.splitlines()]
        self.assertEqual(proof['process']['pid'],777);self.assertEqual(ready['nonce'],NONCE)
        self.assertEqual(ready['object'],h.actor.OBJECTS[0]);self.assertEqual(ready['method'],'status')
        self.assertLessEqual(len(out.splitlines(keepends=True)[1].encode()),16384)
        code,out,error=self.combined_native(refusal=True)
        self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('invalid full proof',error)
        code,out,error=self.combined_native(oversized=True)
        self.assertNotEqual(code,0);self.assertEqual(len(out.splitlines()),1)
        self.assertIn('P2 ready receipt cap',error);self.assertIn('ready bounded child',error)
        self.assertIn('bm-decision-command rc=254\n',error)
        for fault in ('oversize','timeout'):
            with self.subTest(actual_owner_receipt=fault):
                record=self.combined_native(oversized=fault=='oversize',timeout=fault=='timeout',owner_receipt=True)
                self.assertEqual(record['state'],'finished');self.assertEqual(record['exit'],1)
                self.assertEqual(record['cleanup'],dict(stopped=True,errors=[],pendingPid=None))
                self.assertEqual(record['remoteSystemReturns'],[-h.signal.SIGKILL,254] if fault=='timeout' else [254,254])
                self.assertTrue(all(type(rc) is int for rc in record['remoteSystemReturns']))
                self.assertEqual(record['remoteSystemReturn'],254)
                self.assertEqual(record['remoteSystemScope'],'reported-direct-children-only')
                self.assertIs(record['remoteDescendantsUnknown'],fault=='timeout')
                actual={}
                for channel,cap in (('stdout',65536),('stderr',h.STDERR_CAP)):
                    actual[channel],pin=h.read_file(record[channel]['path'],cap)
                    self.assertFalse(record[channel]['truncated'])
                    self.assertTrue(all(pin[k]==record[channel][k] for k in ('path','bytes','sha256')))
                    self.assertEqual(record[channel+'Bytes'],len(actual[channel]))
                rows=[json.loads(row) for row in actual['stdout'].splitlines()]
                self.assertEqual(len(rows),1);self.assertEqual(rows[0]['process']['pid'],777)
                self.assertNotIn(NONCE.encode(),actual['stdout'])
                markers=[int(rc) for rc in h.re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',actual['stderr'],h.re.M)]
                self.assertEqual(markers,record['remoteSystemReturns'])
                self.assertTrue(actual['stderr'].endswith(b'bm-decision-command rc=254\n'))
                self.assertIn(b'P2 ready bounded child',actual['stderr'])
                if fault=='oversize':self.assertIn(b'P2 ready receipt cap',actual['stderr'])
        for operation in ('write','flush','close'):
            with self.subTest(publication_failure=operation):
                code,out,error=self.combined_native(publication_failure=operation)
                self.assertNotEqual(code,0);self.assertIn('P2 proof publication',error)
                self.assertNotIn('ready bounded child',error);self.assertNotIn(NONCE,out)
                rows=[json.loads(row) for row in out.splitlines()]
                self.assertLessEqual(len(rows),1)
                for row in rows:self.assertEqual(set(row),{'process','mono','procGuard'})

    def test_native_combined_ready_whole_child_still_has_original_one_second_bound(self):
        began=time.monotonic();code,out,error=self.combined_native(timeout=True);elapsed=time.monotonic()-began
        self.assertNotEqual(code,0);self.assertEqual(len(out.splitlines()),1)
        self.assertIn('ready bounded child',error);self.assertLess(elapsed,3)
        returns=[int(rc) for rc in h.re.findall(r'^bm-decision-command rc=(-?[0-9]+)$',error,h.re.M)]
        self.assertEqual(len(returns),1);self.assertLess(returns[0],0)

    def test_native_traced_chain_generations_runtime_socket_alias_and_fd_refusals(self):
        # Addressed regular fs providers run the unchanged production chain.
        # This tests its guards; it does not qualify fake executable bytes.
        fake=self.base/'trace-chain';fake.mkdir();root=str(self.root)
        (self.root/'strace').write_bytes(b'private native guard fixture tracer');(self.root/'strace').chmod(0o700)
        (self.root/'monitor.trace').write_bytes(b'');(self.root/'monitor.trace').chmod(0o600)
        runtime=fake/'runtime/lib';runtime.mkdir(parents=True);(runtime/'libc.so').write_bytes(b'private native guard fixture libc')
        timed_file=fake/'ucode';timed_file.write_bytes(b'private native guard fixture timed executable')
        def stat(pid,parent,ticks):return f'{pid} (fixture) S '+' '.join([str(parent)]+['0']*17+[str(ticks)]+['0']*5)
        for pid,parent,ticks in ((777,778,11),(778,779,10),(779,0,9)):
            p=fake/'proc'/str(pid);(p/'task'/str(pid)).mkdir(parents=True)
            (p/'stat').write_text(stat(pid,parent,ticks));(p/'task'/str(pid)/'stat').write_text(stat(pid,parent,ticks))
            (p/'task'/str(pid)/'children').write_text('' if pid==777 else ('777 ' if pid==778 else '778 '))
            (p/'status').write_text('Name:\tfixture\nUid:\t0\t0\t0\t0\nTracerPid:\t'+('778' if pid==777 else '0')+'\n')
            (p/'cmdline').write_bytes(('fixture-'+str(pid)+'\0').encode());(p/'fd').mkdir();(p/'map_files').mkdir()
        p=fake/'proc/777';tp=fake/'proc/778';timed=fake/'proc/779'
        (tp/'exe').symlink_to(self.root/'strace');(timed/'exe').symlink_to(timed_file)
        (p/'fd/3').symlink_to('socket:[300]');(p/'fdinfo').mkdir();(p/'fdinfo/3').write_text('pos:\t0\nflags:\t02\n')
        (p/'net').mkdir();(p/'net/unix').write_text('Num RefCount Protocol Flags Type St Inode Path\n0000: 00000002 00000000 00000000 0001 03 300\n')
        (tp/'fd/4').symlink_to(self.root/'monitor.trace')
        (fake/'proc/sys/kernel/random').mkdir(parents=True);(fake/'proc/sys/kernel/random/boot_id').write_text('12345678-1234-1234-1234-123456789abc\n')
        (tp/'maps').write_text('70000000-70001000 r-xp 00000000 00:00 1 '+root+'/strace\n70001000-70002000 r-xp 00000000 00:00 2 /lib/libc.so\n')
        (tp/'map_files/70000000-70001000').symlink_to(self.root/'strace');(tp/'map_files/70001000-70002000').symlink_to(runtime/'libc.so')
        wrapper="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(fake))+";function redirect(p){if(p=='/proc'||substr(p,0,6)=='/proc/')return fixed+p;if(substr(p,0,5)=='/lib/')return fixed+'/runtime'+p;return p;}fs.readfile=(p,n)=>actual.readfile(redirect(p),n);for(let k in ['stat','lstat','lsdir']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}fs.readlink=p=>p=='/proc/779/exe'?'/usr/bin/ucode':actual.readlink(redirect(p));fs.popen=(cmd,mode)=>actual.popen(replace(replace(cmd,'/proc/',fixed+'/proc/'),'/lib/',fixed+'/runtime/lib/'),mode);\n"
        setup=r'''
let pid=777,parent=778,p='/proc/777',status=text(p+'/status',8192),ps=text('/proc/778/stat',8192),pc=rindex(ps,') '),parentStart='10';
let procFirst=proc_guard(pid),expected={tracer:{sha256:hash(root+'/strace')},trace:stamp(fs.lstat(root+'/monitor.trace'))},wireSpec={tracerArgv:'fixture-778\x00',timedArgv:'fixture-779\x00'};
'''
        common=h.COMMON.split('let root=ARGV[0];',1)[0]+'let root='+json.dumps(root)+';\n'
        body=(common+h.MAP_BACKING+h.PROC_GUARD+setup+h.TRACE_CHAIN+"printf('%J\\n',wireEpoch);").replace("import * as fs from 'fs';",'',1).encode()
        code,out,error=self.native(body,prefix=wrapper);self.assertEqual(code,0,error[:4096]);value=json.loads(out)
        self.assertEqual((value['tracerPid'],value['timedPid'],value['socket']['fd']),(778,779,3))
        for kind in ('tracer-argv','timed-argv','tracer-uid','tracer-traced','wrong-parent','tracer-thread','socket-alias','wrong-output','map-backing','unknown-child'):
            with self.subTest(kind=kind):
                path=None;saved=None;created=None
                if kind in ('tracer-argv','timed-argv'):
                    path=(tp if kind=='tracer-argv' else timed)/'cmdline';saved=path.read_bytes();path.write_bytes(saved+b'foreign\0')
                elif kind in ('tracer-uid','tracer-traced'):
                    path=tp/'status';saved=path.read_bytes();path.write_bytes(saved.replace(b'Uid:\t0',b'Uid:\t1') if kind=='tracer-uid' else saved.replace(b'TracerPid:\t0',b'TracerPid:\t999'))
                elif kind=='wrong-parent':
                    path=tp/'stat';saved=path.read_bytes();path.write_text(stat(778,0,10))
                elif kind=='tracer-thread':
                    created=tp/'task/888';created.mkdir();(created/'stat').write_text(stat(888,779,10))
                elif kind=='socket-alias':created=p/'fd/5';created.symlink_to('socket:[300]')
                elif kind=='wrong-output':
                    path=tp/'fd/4';saved=path.readlink();path.unlink();path.symlink_to('/dev/null')
                elif kind=='map-backing':
                    path=tp/'map_files/70000000-70001000';saved=path.readlink();path.unlink();path.symlink_to(runtime/'libc.so')
                else:
                    created=fake/'proc/888';(created/'task/888').mkdir(parents=True);(created/'stat').write_text(stat(888,778,12));(created/'task/888/stat').write_text(stat(888,778,12))
                try:
                    code,out,error=self.native(body,prefix=wrapper);self.assertNotEqual(code,0)
                finally:
                    if path is not None:
                        if path.is_symlink():path.unlink();path.symlink_to(saved)
                        else:path.write_bytes(saved)
                    if created is not None:
                        if created.is_dir():shutil.rmtree(created)
                        else:created.unlink()


    def native_tracer_map_loop(self, name):
        # Real ucode/fs executes the production loop verbatim. Only its prior
        # process census is out of scope here; existing chain tests retain it.
        fake=self.base/'diagnostic-map';fake.mkdir()
        (fake/'map_files').mkdir();(self.root/'strace').write_bytes(b'diagnostic tracer fixture')
        libc=fake/'libc.so';libc.write_bytes(b'diagnostic libc fixture')
        backing=self.root/'strace' if name==str(self.root)+'/strace' else libc
        (fake/'map_files/70000000-70001000').symlink_to(backing)
        line='70000000-70001000 r-xp 00000000 00:00 1 '+name
        start=h.TRACE_CHAIN.index('let tracerLibs={},lastRange=0,ml=')
        end=h.TRACE_CHAIN.index("check(tracerLibs[root+'/strace']",start)
        loop=h.TRACE_CHAIN[start:end]
        common=h.COMMON.split('let root=ARGV[0];',1)[0].replace("import * as fs from 'fs';",'',1)
        prefix="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let libc="+json.dumps(str(libc))+";fs.stat=p=>actual.stat(p=='/lib/libc.so'?libc:p);fs.popen=(cmd,mode)=>actual.popen(replace(cmd,'/lib/libc.so',libc),mode);\n"
        setup='let root='+json.dumps(str(self.root))+',tp='+json.dumps(str(fake))+",parent=778,parentStart='10',tm="+json.dumps(line+'\n')+';\n'
        code,out,error=self.native((common+h.MAP_BACKING+setup+loop+"printf('%J\\n',tracerLibs);").encode(),prefix=prefix)
        return code,out,error,line

    def test_native_unapproved_tracer_mapping_keeps_refusal_and_bounded_raw_diagnostic(self):
        name='/unapproved/%s-%J-%n-%%-%-mapping.so'
        code,out,error,line=self.native_tracer_map_loop(name)
        self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('P2 tracer mapped path',error)
        raw=error.splitlines()[0];row=json.loads(raw)
        self.assertEqual(row,dict(schema=1,kind='P2 tracer mapped path refusal',pid=778,startTicks='10',rangeStart='70000000',rangeEnd='70001000',pathBytes=len(name),lineBytes=len(line),pathPrefix=name,linePrefix=line,pathTruncated=False,lineTruncated=False,recordCapBytes=12288))
        self.assertLessEqual(len(raw.encode())+1,12288)

    def test_native_approved_tracer_mapping_has_no_extra_output(self):
        code,out,error,line=self.native_tracer_map_loop('/lib/libc.so')
        self.assertEqual(code,0,error[:4096]);self.assertEqual(error,'')
        row=json.loads(out)['/lib/libc.so']
        self.assertEqual(row['bytes'],len(b'diagnostic libc fixture'))
        self.assertEqual(row['sha256'],h.finite.sha(b'diagnostic libc fixture'))
        self.assertNotIn('mapped path refusal',out)

    def test_native_long_unapproved_tracer_mapping_retains_prefix_and_refusal_within_cap(self):
        # ASCII controls/quotes/backslashes exercise worst-case JSON escaping.
        name='/unapproved/'+('\x01"\\'*18000)
        code,out,error,line=self.native_tracer_map_loop(name)
        self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('P2 tracer mapped path',error)
        raw=error.splitlines()[0];row=json.loads(raw)
        self.assertEqual(row['pathPrefix'],name[:512]);self.assertEqual(row['linePrefix'],line[:1024])
        self.assertEqual((row['pathBytes'],row['lineBytes']),(len(name),len(line)))
        self.assertTrue(row['pathTruncated']);self.assertTrue(row['lineTruncated'])
        self.assertLessEqual(len(raw.encode())+1,row['recordCapBytes']);self.assertLess(len(error.encode()),h.STDERR_CAP)

    def guard_fixture(self,name='guard'):
        fake=self.base/name;fake.mkdir()
        for pid,parent,start in ((777,778,11),(778,0,10)):
            p=fake/'proc'/str(pid);(p/'task'/str(pid)).mkdir(parents=True)
            body=f'{pid} (fixture) S '+' '.join([str(parent)]+['0']*17+[str(start)]+['0']*5)
            (p/'stat').write_text(body);(p/'task'/str(pid)/'stat').write_text(body)
            (p/'task'/str(pid)/'children').write_text('')
        return fake

    def guard_body(self,fake,instrument=''):
        wrapper="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(fake))+";function redirect(p){return p=='/proc'||substr(p,0,6)=='/proc/'?fixed+p:p;}for(let k in ['lstat','lsdir']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}let readCount=0;fs.readfile=(p,n)=>{let body=actual.readfile(redirect(p),n);"+instrument+"return body;};\n"
        common=h.COMMON.split('let root=ARGV[0];',1)[0].replace("import * as fs from 'fs';",'',1)
        return (wrapper+common+h.PROC_GUARD+"let first=proc_guard(777),last=proc_guard(777);check(proc_equal(first,last),'full census closing drift');printf('%J\\n',{opening:first,closing:last});").encode()

    def test_actual_proc_preflight_full_census_before_any_guest_namespace(self):
        code,out,error=self.native(h.PROC_PREFLIGHT);self.assertEqual(code,0,error[:4096]);value=json.loads(out)
        self.assertTrue(value['complete']);h.proc_receipt({k:value[k] for k in ('opening','closing')})
        self.assertTrue(value['opening']['children']['available'])
        self.assertTrue(any(row['parentPid']==0 for row in value['opening']['census']['identities']))

    def test_native_membership_1024_boundary_keeps_full_list_and_refuses_unread_or_1025(self):
        common=h.COMMON.split('let root=ARGV[0];',1)[0].replace("import * as fs from 'fs';",'let fs={};',1)
        for count in (500,1024,1025):
            names=[str(n) for n in range(1000,1000+count)]
            for fault in ('none','unread','invalid'):
                with self.subTest(count=count,fault=fault):
                    value=None if fault=='unread' else names+(['0001'] if fault=='invalid' else [])
                    body=common+h.PROC_GUARD+'fs.lsdir=p=>'+json.dumps(value)+";printf('%J\\n',proc_names('/proc',1024));"
                    code,out,error=self.native(body.encode())
                    if count<=1024 and fault=='none':
                        self.assertEqual(code,0,error);self.assertEqual(json.loads(out),names)
                    else:self.assertNotEqual(code,0);self.assertEqual(out,'')

    def test_native_500_full_census_retains_independent_byte_and_output_limits(self):
        for count in (500,600):
            fake=self.guard_fixture('supported-'+str(count))
            for pid in range(1000,1000+count-2):
                p=fake/'proc'/str(pid);(p/'task'/str(pid)).mkdir(parents=True)
                body=f'{pid} (pppd) S '+' '.join(['0']+['0']*17+['10']+['0']*5)
                (p/'stat').write_text(body);(p/'task'/str(pid)/'stat').write_text(body)
                (p/'task'/str(pid)/'children').write_text('')
            code,out,error=self.native(self.guard_body(fake))
            self.assertEqual(code,0,error[:4096]);value=json.loads(out);h.proc_receipt(value)
            self.assertEqual(len(value['opening']['census']['identities']),count)
            self.assertLessEqual(len(out.encode()),h.PROC_PROOF_CAP)
            print('P2_SUPPORTED500_SIZE '+json.dumps(dict(processes=count,stdoutBytes=len(out.encode()),
                originalPreflightOutputCap=65536,currentProcProofCap=h.PROC_PROOF_CAP,
                cumulativeStatBytes=sum(v['census']['statBytes'] for v in value.values()))))

    def test_native_proc_proof_publication_exact_262144_and_262145_refusal(self):
        program=h.arm_program(self.meta(),dict(pid=777,startTicks=None),NONCE).decode()
        publication=program.split(';check(length(p2ProofLine)',1)[1].split('\nlet readyRC=',1)[0]
        self.assertIn("'P2 proof receipt cap'",publication)
        common=h.COMMON.split('let root=ARGV[0];',1)[0]
        for count in (262144,262145):
            body=common+'let p2ProofLine='+json.dumps('x'*count)+';check(length(p2ProofLine)'+publication
            code,out,error=self.native(body.encode())
            if count==262144:self.assertEqual(code,0,error);self.assertEqual(len(out.encode()),count)
            else:self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('P2 proof receipt cap',error)

    def test_native_full_guard_available_and_exact_enoent_keep_complete_raw_fences(self):
        for absent in (False,True):
            with self.subTest(absent=absent):
                fake=self.guard_fixture('missing' if absent else 'available')
                if absent:(fake/'proc/777/task/777/children').unlink()
                code,out,error=self.native(self.guard_body(fake));self.assertEqual(code,0,error[:4096]);value=json.loads(out);h.proc_receipt(value)
                self.assertEqual(value['opening']['children']['available'],not absent)
                self.assertEqual(len(value['opening']['census']['identities']),2)

    def test_native_census_child_thread_missing_epoch_membership_and_caps_refuse(self):
        for kind in ('child','thread-parent','task-missing','leader-missing','pid-cap','task-cap','raw-cap','children-cap','children-present','children-directory','epoch-drift','set-drift'):
            with self.subTest(kind=kind):
                fake=self.guard_fixture(kind);p=fake/'proc/777';instrument=''
                if kind=='child':
                    q=fake/'proc/999';(q/'task/999').mkdir(parents=True);body='999 (child) S '+' '.join(['777']+['0']*17+['12']+['0']*5)
                    (q/'stat').write_text(body);(q/'task/999/stat').write_text(body)
                elif kind=='thread-parent':
                    (p/'task/779').mkdir();(p/'task/779/stat').write_text('779 (thread) S '+' '.join(['777']+['0']*17+['12']+['0']*5))
                elif kind=='task-missing':(p/'task/777/stat').unlink()
                elif kind=='leader-missing':shutil.rmtree(p/'task/777');(p/'task/779').mkdir()
                elif kind=='pid-cap':
                    for n in range(1000,2023):(fake/'proc'/str(n)).mkdir()
                elif kind=='task-cap':
                    for n in range(1000,1064):(p/'task'/str(n)).mkdir()
                elif kind=='raw-cap':
                    for n in range(1000,1030):
                        q=fake/'proc'/str(n);(q/'task'/str(n)).mkdir(parents=True);body=f'{n} (fixture) S '+' '.join(['0']+['0']*17+['12']+['0']*5);body+=' 0'*((8000-len(body))//2)
                        (q/'stat').write_text(body);(q/'task'/str(n)/'stat').write_text(body)
                elif kind=='children-cap':(p/'task/777/children').write_text(' '*4097)
                elif kind=='children-present':(p/'task/777/children').write_text('999 ')
                elif kind=='children-directory':(p/'task/777/children').unlink();(p/'task/777/children').mkdir()
                elif kind=='epoch-drift':instrument="if(p=='/proc/777/stat'&&++readCount==1)actual.writefile(redirect(p),replace(body,' 11 ',' 12 '));"
                elif kind=='set-drift':instrument="if(p=='/proc/777/stat'&&++readCount==1)actual.mkdir(fixed+'/proc/999',0o700);"
                code,out,error=self.native(self.guard_body(fake,instrument));self.assertNotEqual(code,0)
                if kind=='raw-cap':self.assertIn('proc stat total cap',error)

    def test_native_stat_state_and_cpu_counter_drift_is_retained_without_identity_drift(self):
        fake=self.guard_fixture('volatile')
        instrument="if(p=='/proc/777/stat'&&++readCount==1){let c=rindex(body,') '),f=split(substr(body,c+2),' ');f[0]='R';f[11]='99';let next=substr(body,0,c+2)+join(' ',f);actual.writefile(redirect(p),next);actual.writefile(fixed+'/proc/777/task/777/stat',next);}"
        code,out,error=self.native(self.guard_body(fake,instrument));self.assertEqual(code,0,error[:4096]);value=json.loads(out);h.proc_receipt(value)
        self.assertEqual(value['opening']['census']['identities'],value['closing']['census']['identities'])
        self.assertFalse(value['closing']['census']['rawStatTextRetained'])
        self.assertIn(') R ',(fake/'proc/777/stat').read_text())
        self.assertNotEqual(value['opening']['census']['statBytes'],value['closing']['census']['statBytes'])

    def test_native_production_shaped_91_512_591_full_receipts_fit_finite_budget(self):
        receipts=[]
        for count in (91,512,591):
            fake=self.guard_fixture('production-'+str(count))
            # Real files, production-sized stat records, including a PPID0 leader.
            for pid in [777,778,*range(1000,1000+count-2)]:
                parent=778 if pid==777 else 0;start=11 if pid==777 else 10
                p=fake/'proc'/str(pid);(p/'task'/str(pid)).mkdir(parents=True,exist_ok=True)
                body=f'{pid} (fixture worker) S '+' '.join([str(parent)]+['0']*17+[str(start)]+['1234567890']*25)+'\n'
                self.assertGreaterEqual(len(body),300)
                (p/'stat').write_text(body);(p/'task'/str(pid)/'stat').write_text(body)
                (p/'task'/str(pid)/'children').write_text('')
            began=time.monotonic();code,out,error=self.native(self.guard_body(fake));elapsed=time.monotonic()-began
            row=dict(processes=count,stdoutBytes=len(out),elapsedSeconds=elapsed,exit=code)
            self.assertEqual(code,0,error[:4096]);self.assertLessEqual(len(out),h.PROC_PROOF_CAP)
            value=json.loads(out);h.proc_receipt(value)
            self.assertEqual(len(value['opening']['census']['identities']),count)
            self.assertEqual(value['opening']['census']['statReads'],count*5+1)
            row.update(statReads=[v['census']['statReads'] for v in value.values()],
                statBytes=[v['census']['statBytes'] for v in value.values()],rawStatTextRetained=False)
            receipts.append(row)
        print('P2_PROC_SIZE '+json.dumps(receipts,sort_keys=True))

    def test_native_permission_error_is_not_missing_children_fallback(self):
        # A real EACCES read as an unprivileged local uid, with byte-identical
        # retained runtime copies; never turn unread into an empty child list.
        with tempfile.TemporaryDirectory(prefix='bm-p2-permission-',dir='/tmp') as directory:
            public=Path(directory);public.chmod(0o755);fake=self.guard_fixture('permission')
            shutil.copytree(fake,public/'fixture')
            for p in (public/'fixture',*(public/'fixture').rglob('*')):p.chmod(0o755 if p.is_dir() else 0o644)
            children=public/'fixture/proc/777/task/777/children';children.chmod(0)
            runtime=public/'runtime';runtime.mkdir(mode=0o755)
            providers={'ucode':Path(self.runtime),'fs.so':Path(os.environ['UCODE_FS_DIR'])/'fs.so',
                'libucode.so.0':Path(os.environ['UCODE_FS_DIR'])/'libucode.so.0'}
            # The demoted process cannot traverse the private qualification tree.
            # Retain the actual transitive ELF providers, including json-c.
            for source in list(providers.values()):
                linked=subprocess.run(['ldd',str(source)],capture_output=True,timeout=3,check=True)
                self.assertLess(len(linked.stdout)+len(linked.stderr),65536)
                self.assertNotIn(b'not found',linked.stdout)
                for line in linked.stdout.decode().splitlines():
                    match=re.fullmatch(r'\s*(\S+) => (/\S+) \(0x[0-9a-f]+\)\s*',line)
                    direct=re.fullmatch(r'\s*(/\S+) \(0x[0-9a-f]+\)\s*',line)
                    if match:name,path=match.groups()
                    elif direct:path=direct[1];name=Path(path).name
                    else:
                        self.assertRegex(line,r'^\s*linux-vdso\.so\.[0-9]+ \(0x[0-9a-f]+\)\s*$')
                        continue
                    self.assertEqual(Path(name).name,name)
                    actual=Path(path).resolve(strict=True)
                    if name in providers:self.assertEqual(providers[name].read_bytes(),actual.read_bytes())
                    providers[name]=actual
            for name,source in providers.items():
                native=('st_dev','st_ino','st_mode','st_nlink','st_size','st_uid','st_gid','st_mtime_ns','st_ctime_ns')
                before=tuple(getattr(source.stat(),key) for key in native)
                body=source.read_bytes();(runtime/name).write_bytes(body);(runtime/name).chmod(0o755 if name=='ucode' else 0o644)
                self.assertEqual(tuple(getattr(source.stat(),key) for key in native),before)
                self.assertEqual(h.finite.sha((runtime/name).read_bytes()),h.finite.sha(body))
            script=public/'proof.uc';script.write_bytes(self.guard_body(public/'fixture'));script.chmod(0o644)
            def demote():os.setgid(65534);os.setuid(65534)
            env=dict(os.environ,LD_LIBRARY_PATH=str(runtime))
            proof=public/'error.uc';proof.write_text("import * as fs from 'fs';let body=fs.readfile(ARGV[0],4097),error=fs.error();printf('%J',{body:body,error:error});");proof.chmod(0o644)
            got=subprocess.run([str(runtime/'ucode'),'-L',str(runtime),str(proof),str(children)],capture_output=True,timeout=3,env=env,preexec_fn=demote)
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(json.loads(got.stdout),dict(body=None,error='Permission denied'))
            got=subprocess.run([str(runtime/'ucode'),'-L',str(runtime),str(script)],capture_output=True,timeout=3,env=env,preexec_fn=demote)
            self.assertNotEqual(got.returncode,0);self.assertIn(b'children capability unread',got.stderr)

    def test_actual_fs_exact_binary_metadata_and_namespace_refusals(self):
        value=self.meta();self.assertEqual(value['sha256'],h.BINARY_SHA256)
        for mutation in ('extra','mode','link','bytes'):
            with self.subTest(mutation=mutation):
                p=self.root/'p2';original=p.read_bytes()
                if mutation=='extra':(self.root/'unknown').write_bytes(b'')
                if mutation=='mode':p.chmod(0o600)
                if mutation=='link':p.unlink();p.symlink_to(RETAINED)
                if mutation=='bytes':p.write_bytes(original+b'!')
                code,out,error=self.native(h.META.encode(),[str(self.root)]);self.assertNotEqual(code,0)
                if (self.root/'unknown').exists():(self.root/'unknown').unlink()
                p.unlink();p.write_bytes(original);p.chmod(0o700)

    def test_actual_fs_complete_namespace_close_and_held_fd_refusal(self):
        value=self.meta();child=subprocess.Popen(['/bin/sleep','.2']);stat=(Path('/proc')/str(child.pid)/'stat').read_text();ticks=stat[stat.rindex(') ')+2:].split()[19];child.wait(timeout=2)
        process=dict(pid=child.pid,startTicks=ticks,parentPid=child.pid,parentStartTicks=ticks,libraries=[])
        codebody=h.program(h.CLOSE,value,process,root=str(self.root))
        with (self.root/'p2').open('rb'):
            code,out,error=self.native(codebody);self.assertNotEqual(code,0);self.assertTrue(self.root.exists())
        code,out,error=self.native(codebody);self.assertEqual(code,0,error[:4096]);self.assertTrue(json.loads(out)['closed']);self.assertFalse(self.root.exists())

    def test_native_close_distinguishes_scan_scalars_and_metadata_without_dropping_guards(self):
        # Execute exact semantic and metadata guards without filesystem removal.
        # Historical scalar-only failure remains unknown; both scans now retained.
        tail=h.CLOSE.split('let first=users(),last=users();',1)[1].split('check(fs.unlink(',1)[0]
        for branch in ('scan','metadata'):
            first=dict(processes=91,fds=901,bytes=12345,identities=[dict(pid=101,startTicks='12345',argv='fixture',exe='/usr/bin/fixture',cwd='/tmp',fds=[dict(fd='1',link='socket:[123456]')])])
            last=copy.deepcopy(first)
            if branch=='scan':last['identities'][0]['fds'][0]['link']='socket:[654321]'
            actual=dict(identity='unchanged' if branch=='scan' else 'changed')
            prefix="import * as fs from 'fs';function check(ok,why){if(!ok)die('P2 '+why);}function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}"+chr(10)
            body=prefix+'let expected={identity:"unchanged"};let first='+json.dumps(first)+';let last='+json.dumps(last)+';function metadata(){return '+json.dumps(actual)+';}'+chr(10)+tail
            code,out,error=self.native(body.encode());self.assertNotEqual(code,0)
            self.assertIn('closing '+('semantic scan' if branch=='scan' else 'metadata')+' drift',error)
            self.assertLessEqual(len(error.encode()),4096)
            if branch=='scan':
                retained=json.loads(out);self.assertEqual(retained,dict(schema=1,kind='P2 close semantic scans',opening=first,closing=last))
                self.assertEqual(first['bytes'],last['bytes']);self.assertLessEqual(len(out.encode()),1<<20)
            else:
                self.assertEqual(out,'');self.assertIn('P2 close metadata mismatch',error)

    def test_real_current_maps_canonical_backing_and_padded_counterexample(self):
        # Execute the exact production address formatter against this process's
        # actual kernel map_files entries, not a fixture filename convention.
        body=(h.COMMON+h.MAP_BACKING+r'''
let selfStat=text('/proc/self/stat',8192),selfPid=match(selfStat,/^([1-9][0-9]*) /);check(selfPid,'actual PID');let p='/proc/'+selfPid[1],exe=fs.readlink(p+'/exe'),maps=text(p+'/maps',131072),found=null;
for(let line in split(maps,'\n')){let m=match(line,/^([a-f0-9]{1,16})-([a-f0-9]{1,16}) ([r-][w-][x-][ps]) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+)( +(.*))?$/);if(m&&m[9]==exe&&found==null)found={line:line,a:int(m[1],16),b:int(m[2],16),span:m[1]+'-'+m[2]};}
check(found,'actual executable map');let canonical=sprintf('%x-%x',found.a,found.b),padded=sprintf('%016x-%016x',found.a,found.b),backing=map_backing(p,found.a,found.b);
check(canonical!=padded&&backing==p+'/map_files/'+canonical,'canonical spelling');
let names=fs.lsdir(p+'/map_files');check(type(names)=='array'&&index(names,canonical)>=0&&index(names,padded)<0,'real kernel names');
let rawLink=fs.readlink(p+'/map_files/'+padded),rawError=fs.error();check(rawLink==null&&type(rawError)=='string','literal padded refusal');
let link=fs.readlink(backing),a=fs.stat(backing),b=fs.stat(exe),sha=hash(exe);check(link==exe&&a&&b&&same(stamp(a),stamp(b))&&hash(backing)==sha,'actual loaded backing');
let equivalent=split(padded,'-');check(map_backing(p,int(equivalent[0],16),int(equivalent[1],16))==backing,'padded numeric equivalence');
check(map_backing('/proc/1',int('7fffffff00000000',16),int('7fffffff00001000',16))=='/proc/1/map_files/7fffffff00000000-7fffffff00001000','wide integer format');
printf('%J\n',{kind:'realMapCounterexample',mapLine:found.line,observedSpan:found.span,derivedPaddedSpan:padded,canonicalSpan:canonical,rawLink:rawLink,rawError:rawError,canonicalLink:link,sha256:sha});
''').encode()
        evidence=Path(tempfile.mkdtemp(prefix='p2-real-map-proof-'))
        (evidence/'production.uc').write_bytes(body)
        code,out,error=self.native(body,[str(self.root)])
        (evidence/'stdout').write_text(out);(evidence/'stderr').write_text(error)
        self.assertEqual(code,0,error[:4096]);proof=json.loads(out)
        self.assertEqual(proof['kind'],'realMapCounterexample');self.assertNotEqual(proof['derivedPaddedSpan'],proof['canonicalSpan'])
        self.assertEqual(proof['sha256'],os.environ['UCODE_SHA256']);self.assertIsNone(proof['rawLink'])
        for a,b in [('true','2'),("'1'",'2'),('1','1'),('2','1'),('-1','2'),('null','2')]:
            with self.subTest(a=a,b=b):
                code,out,error=self.native((h.COMMON+h.MAP_BACKING+f"map_backing('/proc/self',{a},{b});").encode(),[str(self.root)])
                self.assertNotEqual(code,0)

    def test_production_process_maps_regex_and_identity_execute_on_addressed_regular_fixture(self):
        value=self.meta();fake=self.base/'virtual';pid=777;parent=778
        for n in (pid,parent):(fake/'proc'/str(n)).mkdir(parents=True)
        def stat(n,ticks,ppid):return f'{n} (fixture) S '+ ' '.join([str(ppid)]+['0']*17+[str(ticks)]+['0']*5)
        p=fake/'proc/777';(p/'stat').write_text(stat(pid,11,parent));(p/'cmdline').write_bytes((str(self.root)+'/p2\x009\x001048576\x00').encode());(p/'status').write_text('Name:\tp2\nUid:\t0\t0\t0\t0\n')
        (p/'exe').symlink_to(self.root/'p2');(p/'task/777').mkdir(parents=True);(p/'task/777/children').write_text('');(p/'map_files').mkdir()
        (p/'task/777/stat').write_text(stat(pid,11,parent))
        q=fake/'proc/778';(q/'stat').write_text(stat(parent,10,1));(q/'exe').symlink_to('/usr/bin/ucode');(q/'cmdline').write_text('/usr/bin/ucode\0-e\0'+str(self.root)+'/p2')
        (q/'task/778').mkdir(parents=True);(q/'task/778/stat').write_text(stat(parent,10,1))
        names=['libubus.so.20251202','libubox.so.20260213','libblobmsg_json.so.20260213','libgcc_s.so.1','libc.so']
        lines=[]
        for i,name in enumerate(names):
            lib=fake/'runtime/lib'/name;lib.parent.mkdir(parents=True,exist_ok=True)
            lib.write_bytes(RETAINED_LIBUBUS.read_bytes() if i==0 else b'bounded fixture library')
            a=0x70000000+i*0x10000;b=a+0x1000;span=f'{a:016x}-{b:016x}';lines.append(f'{span} r--p 00000000 fe:02 {100+i} /lib/{name}\n');(p/'map_files'/f'{a:x}-{b:x}').symlink_to(lib)
        lines.append('71000000-71001000 rw-p 00000000 00:00 0 \n');(p/'maps').write_text(''.join(lines))
        # Only redirect file providers to private regular fixtures. The complete
        # production regex, hash, generation, argv and closing functions execute.
        wrapper="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(fake))+";function redirect(p){if(p=='/proc'||substr(p,0,6)=='/proc/')return fixed+p;if(substr(p,0,5)=='/lib/')return fixed+'/runtime'+p;return p;}fs.readfile=(p,n)=>actual.readfile(redirect(p),n);for(let k in ['readlink','stat','lstat','lsdir']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}fs.popen=(cmd,mode)=>actual.popen(replace(replace(cmd,'/proc/',fixed+'/proc/'),'/lib/',fixed+'/runtime/lib/'),mode);\n"
        body=h.program(h.PROCESS,value,dict(pid=pid,startTicks=None)).decode().replace("import * as fs from 'fs';",'',1).encode()
        code,out,error=self.native(body,[str(self.root)],wrapper);self.assertEqual(code,0,error[:4096]);proof=json.loads(out);self.assertEqual(proof['process']['startTicks'],'11');self.assertEqual(proof['process']['maps'],''.join(lines))
        # The complete production PROCESS (including original maps/backing and
        # exact library hashes) must also pass the genuine ENOENT route.
        (p/'task/777/children').unlink()
        code,out,error=self.native(body,[str(self.root)],wrapper);self.assertEqual(code,0,error[:4096]);missing=json.loads(out)
        self.assertFalse(missing['procGuard']['opening']['children']['available']);h.proc_receipt(missing['procGuard'])
        self.assertEqual(missing['process'],proof['process']);(p/'task/777/children').write_text('')
        for bad in ('anonymous','syntax','argv','lib','tasks','literal-padded-backing'):
            with self.subTest(bad=bad):
                saved=(p/'maps').read_text();argv=(p/'cmdline').read_bytes()
                if bad=='anonymous':(p/'maps').write_text(saved+'71001000-71002000 rw-p 00000000 00:00 0 \n\n')
                if bad=='syntax':(p/'maps').write_text(saved.replace('fe:02','baddev',1))
                if bad=='argv':(p/'cmdline').write_bytes(argv+b'foreign\0')
                if bad=='lib':(fake/'runtime/lib/libc.so').write_bytes(b'changed');bound=h.program(h.PROCESS,value,proof['process']).decode().replace("import * as fs from 'fs';",'',1).encode()
                else:bound=body
                if bad=='tasks':(p/'task/778').mkdir()
                if bad=='literal-padded-backing':(p/'map_files/70000000-70001000').rename(p/'map_files/0000000070000000-0000000070001000')
                code,out,error=self.native(bound,[str(self.root)],wrapper);self.assertNotEqual(code,0)
                (p/'maps').write_text(saved);(p/'cmdline').write_bytes(argv)
                if (p/'task/778').exists():(p/'task/778').rmdir()
                if bad=='literal-padded-backing':(p/'map_files/0000000070000000-0000000070001000').rename(p/'map_files/70000000-70001000')



    def timezone_native_command(self, directory):
        # Only the final target is a harmless local ucode fixture. Production
        # shell construction and timed ucode system()/deadline remain actual.
        import shlex
        original=h.ds.timed_command;calls=[]
        probe="let rc=system(['/bin/sh','-c','ulimit -t; ulimit -v; ulimit -f'],1000); if(rc!==0)exit(rc); printf('%J\\n',{tz:getenv('TZ')}); exit(rc);"
        def timed(argv,millis):
            calls.append(argv)
            self.assertEqual(millis,15000)
            return original([self.runtime,'-L',os.environ['UCODE_FS_DIR'],'-e',probe],millis)
        row=recorded_timezone_arm(directory,traced=True,timed_factory=timed)
        self.assertEqual(calls,[[row['remote']+'/p2','9','1048576'],h.wire_argv(row['remote'])])
        self.assertEqual(row['command'].count('exec /usr/bin/ucode -e '),1)
        # Resolve only the logical timed interpreter to the pinned test runtime;
        # this fixture does not claim the host has /usr/bin/ucode installed.
        return row['command'].replace('exec /usr/bin/ucode -e ','exec '+shlex.quote(self.runtime)+' -e ',1)

    def test_native_real_timed_ucode_inherits_fixed_timezone_and_existing_caps(self):
        from test_sticky_trace import command
        for index,ambient in enumerate((None,':/tmp/foreign-timezone','NZST-13','UTC0')):
            with self.subTest(ambient=ambient):
                directory=self.base/('timezone-'+str(index));directory.mkdir()
                body=self.timezone_native_command(directory)
                with patch.dict(os.environ,{},clear=False):
                    if ambient is None:os.environ.pop('TZ',None)
                    else:os.environ['TZ']=ambient
                    before=dict(os.environ);code,out,error=command(['/bin/sh','-c',body])
                    self.assertEqual(dict(os.environ),before)
                self.assertEqual(code,0,error[:4096]);lines=out.splitlines()
                self.assertEqual(len(lines),4,out)
                self.assertEqual(lines[:3],['20','65536','8192'])
                self.assertEqual(json.loads(lines[3]),{'tz':'UTC0'})
                self.assertEqual(error,'bm-decision-command rc=0\n')

    def test_native_timezone_export_does_not_bypass_failed_resource_limit(self):
        from test_sticky_trace import command
        directory=self.base/'timezone-failed-cap';directory.mkdir()
        body=self.timezone_native_command(directory)
        for cap in ('-t 20','-v 65536','-f 8192'):
            with self.subTest(cap=cap):
                broken=body.replace('ulimit '+cap,'ulimit '+cap.split()[0]+' invalid',1)
                self.assertNotEqual(broken,body)
                code,out,error=command(['/bin/sh','-c',broken])
                self.assertNotEqual(code,0);self.assertEqual(out,'')
                self.assertNotIn('bm-decision-command rc=',error)

    def test_native_timezone_file_mapping_still_refuses_with_same_bounded_diagnostic(self):
        code,out,error,line=self.native_tracer_map_loop('/tmp/TZ')
        self.assertNotEqual(code,0);self.assertEqual(out,'')
        self.assertIn('P2 tracer mapped path',error)
        diagnostic=json.loads(next(row for row in error.splitlines() if row.startswith('{')))
        self.assertEqual(diagnostic['pathPrefix'],'/tmp/TZ');self.assertFalse(diagnostic['pathTruncated'])
        self.assertEqual(diagnostic['recordCapBytes'],12288)



    def proc_read_native(self, path, *, read_override='', error_override='', setup=''):
        # Production ucode body, real fs by default; fault injection only supplies
        # impossible read types/errors which a real file cannot manufacture.
        wrapper="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let reads=0;fs.readfile=(p,n)=>{reads++;if(n!==8193)die('read limit changed');"+read_override+"return actual.readfile(ARGV[0],n);};"+error_override+'\n'
        common=h.COMMON.split('let root=ARGV[0];',1)[0].replace("import * as fs from 'fs';",'',1)
        body=wrapper+common+h.PROC_GUARD+setup+"let value=proc_stat('/proc/28393/stat',28393);printf('%J\\n',{value:value,reads:reads,statReads:procReads,statBytes:procBytes});"
        return self.native(body.encode(),[str(path)])

    def proc_read_diagnostic(self, error):
        lines=error.splitlines();self.assertTrue(lines,error)
        row=json.loads(lines[0]);self.assertEqual(row['kind'],'P2 proc stat read refusal')
        self.assertLessEqual(len(lines[0].encode())+1,row['recordCapBytes'])
        self.assertLess(len(error.encode()),h.STDERR_CAP)
        self.assertIn('P2 read /proc/',error)
        return row

    def test_native_proc_read_missing_preserves_immediate_errno_and_opening_phase(self):
        code,out,error=self.proc_read_native(self.base/'missing-stat')
        self.assertNotEqual(code,0);self.assertEqual(out,'');row=self.proc_read_diagnostic(error)
        self.assertEqual(row,dict(schema=1,kind='P2 proc stat read refusal',phase='opening',pid=28393,pathPrefix='/proc/28393/stat',pathBytes=16,pathTruncated=False,returnedType=None,returnedBytes=None,readErrorType='string',readErrorPrefix='No such file or directory',readErrorBytes=25,readErrorTruncated=False,openingIdentity=None,capBytes=8192,readLimitBytes=8193,recordCapBytes=4096))

    def test_native_proc_read_closing_refusal_retains_only_existing_opening_identity(self):
        fake=self.guard_fixture('diagnostic-closing')
        instrument="if(p=='/proc/778/stat'&&++readCount==4){actual.unlink(redirect(p));body=actual.readfile(redirect(p),n);}"
        code,out,error=self.native(self.guard_body(fake,instrument))
        self.assertNotEqual(code,0);self.assertEqual(out,'');row=self.proc_read_diagnostic(error)
        self.assertEqual(row['phase'],'closing');self.assertEqual(row['pid'],778)
        self.assertEqual(row['openingIdentity'],dict(pid=778,parentPid=0,startTicks='10'))
        self.assertEqual(row['readErrorPrefix'],'No such file or directory')
        self.assertIsNone(row['returnedType']);self.assertIsNone(row['returnedBytes'])

    def test_native_proc_read_captured_failure_path_does_not_invent_errno_or_identity(self):
        # V6 captured only this refusal path. A synthetic null with no errno
        # must remain unknown; it does not reconstruct V6's missing errno/body.
        code,out,error=self.proc_read_native(self.base/'unused',read_override='return null;',error_override='fs.error=()=>null;',setup="procPhase='closing';")
        self.assertNotEqual(code,0);self.assertEqual(out,'');row=self.proc_read_diagnostic(error)
        self.assertEqual(row['pathPrefix'],'/proc/28393/stat');self.assertEqual(row['phase'],'closing')
        self.assertIsNone(row['openingIdentity']);self.assertIsNone(row['readErrorType'])
        self.assertIsNone(row['readErrorPrefix']);self.assertIsNone(row['readErrorBytes'])

    def test_native_proc_read_existing_8192_cap_and_wrong_type_still_refuse(self):
        path=self.base/'oversized-stat';path.write_bytes(b'X'*9000)
        for kind in ('cap','wrong-type'):
            with self.subTest(kind=kind):
                code,out,error=self.proc_read_native(path,read_override='return 17;' if kind=='wrong-type' else '',error_override='fs.error=()=>null;' if kind=='wrong-type' else '')
                self.assertNotEqual(code,0);self.assertEqual(out,'');row=self.proc_read_diagnostic(error)
                self.assertEqual(row['capBytes'],8192);self.assertEqual(row['readLimitBytes'],8193)
                self.assertEqual(row['returnedType'],'int' if kind=='wrong-type' else 'string')
                self.assertEqual(row['returnedBytes'],None if kind=='wrong-type' else 8193)

    def test_native_proc_read_errno_prefix_is_bounded_even_with_json_escaping(self):
        value='\x01"\\'*600
        code,out,error=self.proc_read_native(self.base/'unused',read_override='return null;',error_override='fs.error=()=>'+json.dumps(value)+';')
        self.assertNotEqual(code,0);self.assertEqual(out,'');row=self.proc_read_diagnostic(error)
        self.assertEqual(row['readErrorPrefix'],value[:256]);self.assertEqual(row['readErrorBytes'],len(value))
        self.assertTrue(row['readErrorTruncated']);self.assertEqual(row['recordCapBytes'],4096)

    def test_native_proc_read_malformed_stat_keeps_original_identity_refusal(self):
        path=self.base/'malformed-stat';path.write_bytes(b'not a proc stat')
        code,out,error=self.proc_read_native(path)
        self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('P2 proc stat PID',error)
        self.assertNotIn('P2 proc stat read refusal',error)

    def test_native_proc_read_valid_stat_keeps_exact_success_shape_and_one_read(self):
        body='28393 (fixture) S '+' '.join(['778']+['0']*17+['1234']+['0']*5)
        path=self.base/'valid-stat';path.write_text(body)
        code,out,error=self.proc_read_native(path)
        self.assertEqual(code,0,error[:4096]);self.assertEqual(error,'')
        self.assertEqual(json.loads(out),dict(value=dict(pid=28393,parentPid=778,startTicks='1234'),reads=1,statReads=1,statBytes=len(body)))


    def watchdog_fixture(self,name,fault='none',processes=4):
        """Real files/ucode, fixed proc view; no VM or live-process grant."""
        fake=self.guard_fixture(name);runtime=fake/'runtime/lib';runtime.mkdir(parents=True)
        def process(pid,parent,start):
            p=fake/'proc'/str(pid);(p/'task'/str(pid)).mkdir(parents=True,exist_ok=True)
            raw=f'{pid} (fixture) S '+' '.join([str(parent)]+['0']*17+[str(start)]+['0']*5+(['1234567890']*25 if processes>4 else []))
            (p/'stat').write_text(raw);(p/'task'/str(pid)/'stat').write_text(raw);(p/'task'/str(pid)/'children').write_text('')
            return p
        wd=process(4818,0,170082);process(8158,4818 if fault!='unknown-parent' else 778,177590)
        for extra in range(1000,1000+processes-4):process(extra,0,10)
        receiver=Path('/tmp')/('bm-rig-transition-'+str(time.time_ns())+'-receiver-witness')
        receiver.mkdir(mode=0o700);self.addCleanup(lambda:shutil.rmtree(receiver) if receiver.exists() else None)
        owner='b'*32;boot='12345678-1234-1234-1234-123456789abc';script='#!/bin/sh\nset -eu\n# authenticated fixture body\n'
        (receiver/'owner').write_text(owner+'\n');(receiver/'watchdog.sh').write_text(script)
        (receiver/'watchdog.identity').write_text('4818 170082 '+owner+'\n')
        for name in ('owner','watchdog.sh','watchdog.identity'):(receiver/name).chmod(0o600)
        def stamp(p):
            s=p.lstat();return dict(dev=dict(major=os.major(s.st_dev),minor=os.minor(s.st_dev)),inode=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=s.st_mode&0o7777)
        def pin(p):return dict(identity=stamp(p),bytes=p.stat().st_size,sha256=h.finite.sha(p.read_bytes()),nlink=p.stat().st_nlink)
        context=dict(remote=str(receiver),owner=owner,bootId=boot,directory=stamp(receiver),ownerPin=pin(receiver/'owner'),
            scriptPin=pin(receiver/'watchdog.sh'),script=script,pid=4818,startTicks='170082')
        (wd/'cmdline').write_bytes(('/bin/sh\0'+str(receiver)+'/watchdog.sh\0').encode())
        (wd/'status').write_text('\nUid:\t0\t0\t0\t0\n')
        (fake/'proc/sys/kernel/random').mkdir(parents=True);(fake/'proc/sys/kernel/random/boot_id').write_text(boot+'\n')
        p=fake/'proc/777';(p/'cmdline').write_bytes((str(self.root)+'/p2\0'+'9\0'+'1048576\0').encode())
        (p/'exe').symlink_to(self.root/'p2');(p/'status').write_text('\nUid:\t0\t0\t0\t0\n')
        parent=fake/'proc/778';(parent/'cmdline').write_bytes(('/usr/bin/ucode\0-e\0'+str(self.root)+'/p2\0').encode())
        (p/'map_files').mkdir();maps=[]
        for index,name in enumerate(('libubus.so.20251202','libubox.so.20260213','libblobmsg_json.so.20260213','libgcc_s.so.1','libc.so')):
            leaf=runtime/name;leaf.write_bytes(RETAINED_LIBUBUS.read_bytes() if index==0 else ('fixture '+name).encode())
            first=0x70000000+index*0x1000;span=f'{first:x}-{first+0x1000:x}'
            (p/'map_files'/span).symlink_to(leaf);maps.append(span+' r-xp 00000000 00:00 1 /lib/'+name)
        (p/'maps').write_text('\n'.join(maps)+'\n')
        wrapper="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(fake))+",fault="+json.dumps(fault)+";let vanished=0,forcedError=null;function redirect(p){if(p=='/proc'||substr(p,0,6)=='/proc/')return fixed+p;if(substr(p,0,5)=='/lib/')return fixed+'/runtime'+p;return p;}for(let k in ['stat','lstat','lsdir']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}fs.readlink=p=>p=='/proc/778/exe'?'/usr/bin/ucode':actual.readlink(redirect(p));fs.popen=(cmd,mode)=>actual.popen(replace(replace(cmd,'/proc/',fixed+'/proc/'),'/lib/',fixed+'/runtime/lib/'),mode);fs.error=()=>{let e=forcedError;forcedError=null;return e||actual.error();};\n"
        fault_hook=r'''
function remove_child(pid){let base=fixed+'/proc/'+pid;for(let leaf in ['stat','task/'+pid+'/stat','task/'+pid+'/children'])check(actual.unlink(base+'/'+leaf)===true,'fixture unlink');check(actual.rmdir(base+'/task/'+pid)===true&&actual.rmdir(base+'/task')===true&&actual.rmdir(base)===true,'fixture rmdir');}
function add_child(pid){let base=fixed+'/proc/'+pid;check(actual.mkdir(base,0o700)&&actual.mkdir(base+'/task',0o700)&&actual.mkdir(base+'/task/'+pid,0o700),'fixture mkdir');let body=pid+' (fixture) S 4818 '+join(' ',map([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17],n=>'0'))+' 177591 0 0 0 0 0';actual.writefile(base+'/stat',body);actual.writefile(base+'/task/'+pid+'/stat',body);actual.writefile(base+'/task/'+pid+'/children','');}
fs.readfile=(p,n)=>{
 if(procPhase=='closing'&&((p=='/proc/8158/stat'&&vanished===0)||(p=='/proc/8159/stat'&&fault=='second-churn'&&vanished===1))&&fault!='none'){
  if(fault=='cap')return sprintf('%8193s','x');
  if(fault=='permission'){forcedError='Permission denied';return null;}
  if(fault=='malformed')return 'not a proc stat';
  remove_child(p=='/proc/8158/stat'?8158:8159);vanished++;
  if(fault=='total-cap')procBytes=procStatCap-1;
  if(fault=='native-epoch'){let next=replace(actual.readfile(fixed+'/proc/777/stat'),' 11 ',' 12 ');actual.writefile(fixed+'/proc/777/stat',next);actual.writefile(fixed+'/proc/777/task/777/stat',next);}
  if(fault=='library-drift')actual.writefile(fixed+'/runtime/lib/libc.so','changed but consistently mapped library');
  if(fault=='wd-epoch')actual.writefile(fixed+'/proc/4818/stat',replace(actual.readfile(fixed+'/proc/4818/stat'),' 170082 ',' 170083 '));
  if(fault=='second-churn'&&vanished===1)add_child(8159);
 }
 if(procPhase=='closing'&&fault=='target'&&p=='/proc/777/stat'){forcedError='No such file or directory';return null;}
 return actual.readfile(redirect(p),n);
};
'''
        common=h.COMMON.split('let root=ARGV[0];',1)[0].replace("import * as fs from 'fs';",'',1)
        # Full production PROCESS including binary, library backing, parent,
        # both complete censuses and final process/library checks is retained.
        body=h.program(h.PROCESS,self.meta(),dict(pid=777,startTicks=None),cohort=context).decode()
        body=body.replace("import * as fs from 'fs';",'',1)
        body=self.watchdog_fault_program(body,fault_hook)
        return context,(wrapper+body).encode()

    def watchdog_fault_program(self,program,hook):
        # Install fault closures only after their production lexical bindings.
        seam='\nfunction observation_once(){\n'
        self.assertEqual(program.count(seam),1)
        prefix=program.split(seam,1)[0]
        self.assertIn("let procBytes=0,procReads=0,procTasks=0,procPhase='opening',procOpening=null;",prefix)
        self.assertIn('function check(ok,why)',prefix)
        begin='// D215 fixture fault hook begin\n';end='// D215 fixture fault hook end\n'
        return program.replace(seam,'\n'+begin+hook+end+seam,1)

    def test_native_watchdog_full_observation_stable_and_known_child_reacquisition(self):
        for fault,attempts in (('none',1),('churn',2)):
            with self.subTest(fault=fault):
                context,body=self.watchdog_fixture(fault,fault)
                code,out,error=self.native(body,[str(self.root)])
                self.assertEqual(code,0,error[:4096]);self.assertEqual(error,'')
                row=json.loads(out);self.assertEqual(row['observation']['attempts'],attempts)
                h.observation_receipt(row['observation'],context,row['process'],row['procGuard'])
                self.assertEqual(row['procGuard']['opening']['census']['identities'],row['procGuard']['closing']['census']['identities'])
                self.assertEqual(len(row['observation']['failedDiagnostics']),attempts-1)
                if attempts==2:
                    diagnostic=json.loads(row['observation']['failedDiagnostics'][0]);self.assertEqual(diagnostic['openingIdentity'],dict(pid=8158,parentPid=4818,startTicks='177590'))
                    self.assertNotIn(8158,[p['pid'] for p in row['procGuard']['opening']['census']['identities']])
                    self.assertGreater(row['observation']['statReads'],sum(row['procGuard'][edge]['census']['statReads'] for edge in ('opening','closing')))

    def test_native_591_watchdog_retry_retains_cumulative_phase_budget_and_final_guard(self):
        context,body=self.watchdog_fixture('large-watchdog','churn',processes=591)
        self.assertIn(b'let procStatCap=4194304;',body)
        code,out,error=self.native(body,[str(self.root)])
        self.assertEqual(code,0,error[:4096]);value=json.loads(out)
        self.assertEqual(value['observation']['attempts'],2)
        self.assertGreater(value['observation']['statBytes'],h.PROC_STAT_CAP)
        self.assertLessEqual(value['observation']['statBytes'],h.PROC_WATCHDOG_STAT_CAP)
        h.observation_receipt(value['observation'],context,value['process'],value['procGuard'])
        final=sum(v['census']['statBytes'] for v in value['procGuard'].values())
        self.assertLessEqual(final,h.PROC_STAT_CAP)
        bad=copy.deepcopy(value['procGuard']);bad['opening']['census']['statBytes']=h.PROC_STAT_CAP
        bad['closing']['census']['statBytes']=1
        with self.assertRaises(ValueError):h.proc_receipt(bad)
        bad=copy.deepcopy(value['observation']);bad['statBytes']=h.PROC_WATCHDOG_STAT_CAP+1
        with self.assertRaises(ValueError):h.observation_receipt(bad,context,value['process'],value['procGuard'])

    def test_native_stat_default_and_watchdog_cap_exact_boundaries(self):
        fake=self.guard_fixture('stat-boundary');path=fake/'proc/777/stat';length=len(path.read_bytes())
        common=h.COMMON.split('let root=ARGV[0];',1)[0]
        for cap in (h.PROC_STAT_CAP,h.PROC_WATCHDOG_STAT_CAP):
            guard=h.PROC_GUARD.replace('let procStatCap=2097152;',f'let procStatCap={cap};',1)
            for extra in (0,1):
                body=common+guard+f'procBytes={cap-length+extra};let row=proc_stat('+json.dumps(str(path))+",777);printf('%J\\n',{bytes:procBytes,pid:row.pid});"
                code,out,error=self.native(body.encode())
                if extra:self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('proc stat total cap',error)
                else:self.assertEqual(code,0,error);self.assertEqual(json.loads(out),dict(bytes=cap,pid=777))

    def test_native_watchdog_target_unknown_epoch_permission_malformed_and_second_churn_refuse(self):
        for fault in ('target','unknown-parent','wd-epoch','permission','malformed','cap','second-churn','total-cap','native-epoch','library-drift'):
            with self.subTest(fault=fault):
                context,body=self.watchdog_fixture(fault,fault)
                code,out,error=self.native(body,[str(self.root)])
                self.assertNotEqual(code,0);self.assertEqual(out,'')
                self.assertNotIn('"attempts":',out)
                if fault=='second-churn':
                    lines=[json.loads(line) for line in error.splitlines() if line.startswith('{')]
                    self.assertEqual([row['pid'] for row in lines],[8158,8159])

    def test_native_watchdog_context_direct_and_traced_generated_programs_compile(self):
        from test_sticky_trace import command
        context,unused=self.watchdog_fixture('compile')
        for wire in (None,dict(tracerArgv='tracer',timedArgv='timed')):
            for arm in (False,True):
                with self.subTest(wire=wire is not None,arm=arm):
                    body=(h.arm_program({},dict(pid=777,startTicks=None),NONCE,wire=wire,cohort=context) if arm else
                        h.program(h.TRACE_PROCESS if wire else h.PROCESS,{},dict(pid=777,startTicks=None),wire=wire,cohort=context))
                    script=self.base/('compile-'+str(wire is not None)+'-'+str(arm)+'.uc');script.write_bytes(body)
                    code,out,error=command([self.runtime,'-L',os.environ['UCODE_FS_DIR'],'-c','-o','/dev/null',str(script)])
                    self.assertEqual(code,0,error[:4096])

    def test_native_watchdog_script_owner_identity_and_boot_drift_refuse_before_census(self):
        for fault in ('script','owner','identity','boot'):
            with self.subTest(fault=fault):
                context,body=self.watchdog_fixture('fence-'+fault)
                if fault=='script':Path(context['remote'],'watchdog.sh').write_text('changed')
                elif fault=='owner':Path(context['remote'],'owner').write_text('f'*32+'\n')
                elif fault=='identity':Path(context['remote'],'watchdog.identity').write_text('4818 170083 '+context['owner']+'\n')
                else:(self.base/('fence-'+fault)/'proc/sys/kernel/random/boot_id').write_text('f'*36+'\n')
                code,out,error=self.native(body,[str(self.root)])
                self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('watchdog',error)

    def test_native_watchdog_arm_never_calls_ready_after_incomplete_observation(self):
        context,body=self.watchdog_fixture('ready','second-churn')
        # Build the real arm program, with the same fixed realfs/proc adapter.
        prefix=body.decode().split('let root=ARGV[0];',1)[0]
        prefix=prefix[:prefix.index('function check(ok,why)')]
        program=h.arm_program(self.meta(),dict(pid=777,startTicks=None),NONCE,cohort=context).decode().replace("import * as fs from 'fs';",'',1)
        hook=body.decode().split('// D215 fixture fault hook begin\n',1)[1].split('// D215 fixture fault hook end\n',1)[0]
        program=self.watchdog_fault_program(program,hook)
        ready=program.index('let readyRC=system(')
        program=program[:ready]+"die('fixture READY must not be reached');\n"
        code,out,error=self.native((prefix+program).encode(),[str(self.root)])
        self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertNotIn('fixture READY must not be reached',error)

    def test_native_watchdog_reacquired_complete_proof_precedes_exact_one_real_ready_child(self):
        context,body=self.watchdog_fixture('ready-positive','churn')
        prefix=body.decode().split('let root=ARGV[0];',1)[0]
        prefix=prefix[:prefix.index('function check(ok,why)')]
        program=h.arm_program(self.meta(),dict(pid=777,startTicks=None),NONCE,cohort=context).decode().replace("import * as fs from 'fs';",'',1)
        hook=body.decode().split('// D215 fixture fault hook begin\n',1)[1].split('// D215 fixture fault hook end\n',1)[0]
        program=self.watchdog_fault_program(program,hook)
        before,tail=program.rsplit('\nlet readyRC=system(',1)
        argv=json.loads(tail.split(',1000);if(readyRC!==0)',1)[0])
        self.assertEqual(argv[0],'/usr/bin/ucode');self.assertEqual(argv[-2:],[h.actor.OBJECTS[0],NONCE])
        child=argv[2].replace("import {connect} from 'ubus';","function connect(){return {call:function(){return {up:false};},disconnect:function(){}};}",1)
        argv=[self.runtime,'-e',child,*argv[-2:]]
        program=before+'\nlet readyRC=system('+json.dumps(argv,separators=(',',':'))+',1000);if(readyRC!==0)'+tail.split(',1000);if(readyRC!==0)',1)[1]
        code,out,error=self.native((prefix+program).encode(),[str(self.root)])
        self.assertEqual(code,0,error[:4096]);self.assertEqual(error,'')
        rows=[json.loads(line) for line in out.splitlines()];self.assertEqual(len(rows),2)
        self.assertEqual(rows[0]['observation']['attempts'],2)
        h.observation_receipt(rows[0]['observation'],context,rows[0]['process'],rows[0]['procGuard'])
        self.assertEqual(rows[1]['nonce'],NONCE);self.assertEqual(rows[1]['method'],'status')
        self.assertEqual(rows[1]['reply'],dict(up=False));self.assertLessEqual(h.finite.mono(rows[0]['mono']),h.finite.mono(rows[1]['mono']))


    def membership_diagnostic(self,error):
        rows=[json.loads(line) for line in error.splitlines() if line.startswith('{')]
        self.assertEqual(len(rows),1,error[:4096])
        self.assertEqual(rows[0]['kind'],'P2 proc membership refusal')
        self.assertLessEqual(len(json.dumps(rows[0],separators=(',',':'))),12288)
        return rows[0]

    def membership_hook(self,body,action):
        seam='\nfunction observation_once(){\n'
        self.assertEqual(body.count(seam),1)
        hook="let membershipLists=0,membershipList=fs.lsdir;fs.lsdir=p=>{if(p=='/proc'&&++membershipLists===2){"+action+"}return membershipList(p);};\n"
        return body.replace(seam,'\n'+hook+seam,1)

    def test_native_membership_add_remove_replace_retains_exact_sets_and_refuses_without_retry(self):
        for fault,action,added,removed in (
            ('add','add_child(9001);',[9001],[]),
            ('remove','remove_child(8158);',[],[8158]),
            ('replace','remove_child(8158);add_child(9001);',[9001],[8158])):
            with self.subTest(fault=fault):
                context,body=self.watchdog_fixture('membership-'+fault,'none')
                body=self.membership_hook(body.decode(),action).encode()
                code,out,error=self.native(body,[str(self.root)])
                self.assertNotEqual(code,0);self.assertEqual(out,'')
                self.assertIn('P2 full proc membership drift',error)
                row=self.membership_diagnostic(error)
                self.assertEqual(row['added'],dict(count=len(added),truncated=False,pids=added))
                self.assertEqual(row['removed'],dict(count=len(removed),truncated=False,pids=removed))
                self.assertEqual(set(row['final'])-set(row['opening']),set(added))
                self.assertEqual(set(row['opening'])-set(row['final']),set(removed))
                self.assertEqual(row['openingIdentities'],dict(count=0,truncated=False,rows=[]))
                expected=[dict(pid=8158,parentPid=4818,startTicks='177590')] if removed else []
                self.assertEqual(row['completedIdentities'],dict(count=len(expected),truncated=False,rows=expected))
                self.assertNotIn('"attempts":',out)
                self.assertNotIn('P2 authenticated watchdog child disappeared',error)

    def test_native_membership_stable_output_and_all_real_fs_call_counts_match_predecessor(self):
        context,body=self.watchdog_fixture('membership-stable','none')
        seam='\nfunction observation_once(){\n'
        hook="let membershipReads=0,membershipLists=0,membershipRead=fs.readfile,membershipList=fs.lsdir;fs.readfile=(p,n)=>{membershipReads++;return membershipRead(p,n);};fs.lsdir=p=>{membershipLists++;return membershipList(p);};\n"
        body=body.decode().replace(seam,'\n'+hook+seam,1)
        body+="printf('%J\\n',{reads:membershipReads,lists:membershipLists});"
        helper=h.PROC_GUARD[h.PROC_GUARD.index('function proc_membership_diagnostic('):h.PROC_GUARD.index('function proc_census(')]
        current="let finalNames=proc_names('/proc',1024);if(!same(finalNames,names))proc_membership_diagnostic(names,finalNames,rows);check(same(finalNames,names),'full proc membership drift');"
        previous="check(same(proc_names('/proc',1024),names),'full proc membership drift');"
        self.assertEqual(body.count(current),1);self.assertEqual(body.count(helper),1)
        legacy=body.replace(current,previous,1).replace(helper,'',1)
        results=[]
        for program in (legacy,body):
            code,out,error=self.native(program.encode(),[str(self.root)])
            self.assertEqual(code,0,error[:4096]);self.assertEqual(error,'')
            rows=[json.loads(line) for line in out.splitlines()];self.assertEqual(len(rows),2)
            h.observation_receipt(rows[0]['observation'],context,rows[0]['process'],rows[0]['procGuard'])
            self.assertEqual(rows[0]['observation']['attempts'],1)
            results.append((rows[0]['procGuard'],rows[1]))
        self.assertEqual(results[0],results[1])

    def test_native_membership_maximum_numeric_sets_bound_delta_and_identity_prefixes(self):
        helper=h.PROC_GUARD[h.PROC_GUARD.index('function proc_membership_diagnostic('):h.PROC_GUARD.index('function proc_census(')]
        opening=[str(1000000+i) for i in range(512)];final=[str(2000000+i) for i in range(512)]
        identities=[dict(pid=int(pid),parentPid=4194304,startTicks='18446744073709551615') for pid in opening]
        body='let procPhase="closing",procOpening='+json.dumps(identities,separators=(',',':'))+';\n'+helper
        body+='proc_membership_diagnostic('+json.dumps(opening)+','+json.dumps(final)+',procOpening);'
        code,out,error=self.native(body.encode())
        self.assertEqual(code,0,error[:4096]);self.assertEqual(out,'')
        self.assertEqual(len(error.splitlines()),1);self.assertLessEqual(len(error.encode()),12289)
        row=self.membership_diagnostic(error)
        self.assertEqual(row['opening'],list(map(int,opening)));self.assertEqual(row['final'],list(map(int,final)))
        self.assertNotIn('recordTruncated',row)
        self.assertEqual(row['added'],dict(count=512,truncated=True,pids=list(map(int,final[:64]))))
        self.assertEqual(row['removed'],dict(count=512,truncated=True,pids=list(map(int,opening[:64]))))
        for key in ('openingIdentities','completedIdentities'):
            self.assertEqual(row[key],dict(count=512,truncated=True,rows=identities[:8]))
        self.assertIn('no fresh final identity inferred',row['identityScope'])


class P2WatchdogContextTests(unittest.TestCase):
    def context(self):
        def pin(body):return dict(identity=dict(dev=dict(major=0,minor=20),inode=2,uid=0,gid=0,mode=384),bytes=len(body),sha256=h.finite.sha(body),nlink=1)
        owner='b'*32;script='#!/bin/sh\nset -eu\n'
        return dict(remote='/tmp/bm-rig-transition-1234567890123456789-receiver-witness',owner=owner,
            bootId='12345678-1234-1234-1234-123456789abc',directory=dict(dev=dict(major=0,minor=20),inode=1,uid=0,gid=0,mode=448),
            ownerPin=pin((owner+'\n').encode()),scriptPin=pin(script.encode()),script=script,pid=4818,startTicks='170082')

    def capture(self):
        import notify_ordinary_owner as ordinary
        import notify_ordinary_receivers as receivers
        context=self.context();owner=ordinary.OrdinaryOwner.__new__(ordinary.OrdinaryOwner)
        owner.vm=SimpleNamespace(profile=dict(host='127.0.0.1',port=2223),remote=context['remote'].removesuffix('-receiver-witness'))
        owner.lease=object();owner.before=dict(bootId=context['bootId'])
        capture=h.OrdinaryP2Capture.__new__(h.OrdinaryP2Capture);capture.owner=owner;capture.row={}
        outer=receivers.ReceiverCollector.__new__(receivers.ReceiverCollector);outer.inner=capture;outer.owner=owner;outer.prepared=True
        lifecycle=receivers.ReceiverLifecycle.__new__(receivers.ReceiverLifecycle);outer.lifecycle=lifecycle;owner.collector=outer
        lifecycle.collector=outer;lifecycle.parent=owner.vm;lifecycle.vm=SimpleNamespace(profile=owner.vm.profile.copy(),remote=owner.vm.remote)
        lifecycle.io=ordinary.OrdinaryOwner.__new__(ordinary.OrdinaryOwner);lifecycle.io.lease=owner.lease;lifecycle.io.run_id=context['owner']
        lifecycle.remote=context['remote'];lifecycle.owner=context['owner'];lifecycle.boot=context['bootId'];lifecycle.directory=context['directory']
        lifecycle.applied=lifecycle.armed=lifecycle.staging_complete=True
        lifecycle.report=dict(watchdog=dict(armed=True,stopped=False,seconds=1800,ack='4818 170082'))
        lifecycle.staged_pins={'owner':context['ownerPin'],'watchdog.sh':context['scriptPin']}
        lifecycle.parts={'watchdog.sh':context['script']};lifecycle.script_pins={'watchdog.sh':context['scriptPin']['sha256']}
        return capture,outer,lifecycle,context

    def test_exact_receiver_lifecycle_binding_and_each_owner_vm_lease_ack_pin_refusal(self):
        capture,outer,lifecycle,context=self.capture();self.assertEqual(capture.watchdog_context(),context)
        for fault in ('wrapper','owner','parent','lease','profile','remote','boot','ack','stopped','script','pin'):
            with self.subTest(fault=fault):
                capture,outer,lifecycle,context=self.capture()
                if fault=='wrapper':capture.owner.collector=SimpleNamespace(inner=capture,lifecycle=lifecycle,owner=capture.owner)
                elif fault=='owner':outer.owner=object()
                elif fault=='parent':lifecycle.parent=object()
                elif fault=='lease':lifecycle.io.lease=object()
                elif fault=='profile':lifecycle.vm.profile['port']=2222
                elif fault=='remote':lifecycle.remote+='x'
                elif fault=='boot':lifecycle.boot='f'*36
                elif fault=='ack':lifecycle.report['watchdog']['ack']='4818 unknown'
                elif fault=='stopped':lifecycle.report['watchdog']['stopped']=True
                elif fault=='script':lifecycle.parts['watchdog.sh']+='changed'
                else:lifecycle.staged_pins['watchdog.sh']['nlink']=2
                with self.assertRaises(ValueError):capture.watchdog_context()

    def test_default_generated_programs_and_preflight_remain_byte_exact(self):
        expected={};process=dict(pid=777,startTicks=None)
        self.assertEqual(h.program(h.PROCESS,expected,process),h.program(h.PROCESS,expected,process,cohort=None))
        self.assertEqual(h.arm_program(expected,process,NONCE),h.arm_program(expected,process,NONCE,cohort=None))
        self.assertEqual(h.observation_program(h.PROCESS,None),h.PROCESS)
        capture,outer,lifecycle,context=self.capture();capture.owner.collector=capture
        self.assertIsNone(capture.watchdog_context());self.assertNotIn('watchdogObservationContext',capture.row)

    def test_context_descriptor_boolean_epoch_link_and_staged_hash_refuse(self):
        for fault in ('pid','start','nlink','mode','sha','bytes','extra'):
            with self.subTest(fault=fault):
                context=self.context()
                if fault=='pid':context['pid']=True
                elif fault=='start':context['startTicks']='unknown'
                elif fault=='nlink':context['scriptPin']['nlink']=True
                elif fault=='mode':context['ownerPin']['identity']['mode']=448
                elif fault=='sha':context['scriptPin']['sha256']='0'*64
                elif fault=='bytes':context['scriptPin']['bytes']+=1
                else:context['unexpected']=1
                with self.assertRaises(ValueError):h.watchdog_descriptor(context)

    def test_observation_receipt_rejects_extra_attempts_missing_diagnostic_wrong_cohort_and_counter_reset(self):
        context=self.context();guards=proc_fixture();process=dict(pid=777,parentPid=778)
        for sample in guards.values():
            sample['census']['identities'].append(dict(pid=4818,parentPid=0,startTicks='170082',tasks=[dict(tid=4818,parentPid=0,startTicks='170082')]))
            sample['census'].update(statReads=16,statBytes=1500)
        value=dict(context={k:v for k,v in context.items() if k!='script'},attempts=1,failedDiagnostics=[],statBytes=3000,statReads=32,tasks=6)
        h.observation_receipt(value,context,process,guards)
        for fault in ('attempts','bool','failure','context','bytes','reads','tasks','extra'):
            with self.subTest(fault=fault):
                changed=copy.deepcopy(value)
                if fault=='attempts':changed['attempts']=3
                elif fault=='bool':changed['attempts']=True
                elif fault=='failure':changed['attempts']=2
                elif fault=='context':changed['context']['pid']=4819
                elif fault=='bytes':changed['statBytes']=2999
                elif fault=='reads':changed['statReads']=31
                elif fault=='tasks':changed['tasks']=4097
                else:changed['unexpected']=True
                with self.assertRaises(ValueError):h.observation_receipt(changed,context,process,guards)




@unittest.skipUnless(os.name=='posix','actual native fs tests require POSIX')
class P2CloseSemanticNativeTests(unittest.TestCase):
    """Actual production scanner and comparator; fixed local proc view, no VM."""
    setUp=P2NativeTests.setUp
    tearDown=P2NativeTests.tearDown
    native=P2NativeTests.native

    def close_fixture(self, *, change=None, fault=None, processes=2, semantic=False):
        fake=self.base/'close-proc';fake.mkdir()
        def record(pid,ticks='12345',cpu='9'):
            fields=['S','1','0','0','0','0','0','0','0','0','0',cpu,'0','0','0','0','0','0','0',ticks]+['0']*30
            return str(pid)+' (fixture worker) '+' '.join(fields)+'\n'
        for pid in (101,202):
            root=fake/'proc'/str(pid);(root/'fd').mkdir(parents=True)
            (root/'stat').write_text(record(pid));(root/'cmdline').write_bytes(b'fixture\0--ordinary\0')
            (root/'exe').symlink_to('/usr/bin/fixture');(root/'cwd').symlink_to('/tmp/ordinary')
            (root/'fd/0').symlink_to('/dev/null');(root/'fd/1').symlink_to('socket:[123456]')
        for pid in range(1000,1000+processes-2):
            root=fake/'proc'/str(pid);(root/'fd').mkdir(parents=True)
            (root/'stat').write_text(record(pid));(root/'cmdline').write_bytes(b'pppd\0')
            (root/'exe').symlink_to('/usr/sbin/pppd');(root/'cwd').symlink_to('/')
        wrapper="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(fake))+",fault="+json.dumps(fault)+";function redirect(p){return p=='/proc'||substr(p,0,6)=='/proc/'?fixed+p:p;}for(let k in ['stat','lstat','lsdir','opendir']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}let statReads=0;fs.readfile=(p,n)=>{if(p=='/proc/101/stat'){statReads++;if(fault=='unread')return null;if(fault=='stat-cap')return "+json.dumps("x"*8193)+";if(fault=='in-scan-epoch'&&statReads==2)return "+json.dumps(record(101,'54321'))+";}if(p=='/proc/101/cmdline'&&fault=='cmd-cap')return "+json.dumps("x"*8193)+";return actual.readfile(redirect(p),n);};fs.readlink=p=>p=='/proc/101/fd/1'&&fault=='fd-cap'?"+json.dumps("x"*4097)+":actual.readlink(redirect(p));\n"
        common=h.COMMON.split('let root=ARGV[0];',1)[0].replace("import * as fs from 'fs';",'',1)
        scanner=h.CLOSE[h.CLOSE.index('// Refuse any remaining'):h.CLOSE.index('let finalMetadata=metadata();')]
        mutations={
            None:'',
            'volatile':"actual.writefile(fixed+'/proc/101/stat',"+json.dumps(record(101,cpu='10000'))+");",
            'reuse':"actual.writefile(fixed+'/proc/101/stat',"+json.dumps(record(101,'54321'))+");",
            'fd':"check(actual.unlink(fixed+'/proc/101/fd/1')&&actual.symlink('socket:[654321]',fixed+'/proc/101/fd/1'),'fixture FD change');",
            'argv':"actual.writefile(fixed+'/proc/101/cmdline','fixture\\x00--changed!\\x00');",
            'exe':"check(actual.unlink(fixed+'/proc/101/exe')&&actual.symlink('/usr/bin/changed',fixed+'/proc/101/exe'),'fixture exe change');",
            'cwd':"check(actual.unlink(fixed+'/proc/101/cwd')&&actual.symlink('/tmp/changed!',fixed+'/proc/101/cwd'),'fixture cwd change');",
        }
        if fault=='pid-cap':
            wrapper+="fs.lsdir=p=>p=='/proc'?"+json.dumps(["101"]*1025)+":actual.lsdir(redirect(p));\n"
        if fault in ('raw-cap','semantic-cap'):
            # Actual many regular proc records/links hit independent production caps.
            for i in range(203,603 if fault=='raw-cap' else 303):
                root=fake/'proc'/str(i);(root/'fd').mkdir(parents=True)
                (root/'stat').write_text(record(i));(root/'cmdline').write_bytes((b'\x01'*4000) if fault=='semantic-cap' else b'x'*6000)
                (root/'exe').symlink_to('/usr/bin/fixture');(root/'cwd').symlink_to('/tmp/ordinary')
        scanner=scanner.replace('let first=users(),last=users();','let first=users();'+mutations[change]+'let last=users();')
        return self.native((wrapper+common+'let root="/tmp/owned-p2-fixture";\n'+scanner+("printf('%s\\n',receipt);\n" if semantic else "printf('%J\\n',scans);\n")).encode())

    def test_native_close_volatile_stat_bytes_preserve_exact_semantic_rows(self):
        code,out,err=self.close_fixture(change='volatile');self.assertEqual(code,0,err)
        row=json.loads(out);a,b=row['opening'],row['closing']
        self.assertEqual(a['identities'],b['identities']);self.assertNotEqual(a['bytes'],b['bytes'])
        self.assertEqual((a['processes'],a['fds']),(2,4));self.assertEqual(a['identities'][0]['pid'],101)
        self.assertEqual(a['identities'][0]['startTicks'],'12345');self.assertEqual(a['identities'][0]['argv'],'fixture\0--ordinary\0')
        self.assertEqual(a['identities'][0]['fds'][1],dict(fd='1',link='socket:[123456]'))

    def test_native_close_full_1024_membership_and_1025_refusal(self):
        for count in (1024,1025):
            with self.subTest(count=count):
                code,out,error=self.close_fixture(processes=count)
                if count==1024:
                    self.assertEqual(code,0,error[:4096]);row=json.loads(out)
                    self.assertEqual(row['opening']['processes'],1024)
                    self.assertEqual(len(row['opening']['identities']),1024)
                    self.assertEqual(row['opening']['identities'],row['closing']['identities'])
                else:self.assertNotEqual(code,0);self.assertEqual(out,'');self.assertIn('proc count',error)
                shutil.rmtree(self.base/'close-proc')

    def test_native_1024_close_replays_every_real_semantic_accounting_consumer(self):
        from unittest.mock import patch
        import notify_ordinary_receivers as receivers
        from test_notify_ordinary_receivers import P2SemanticReceiptBudgetTests
        code,out,error=self.close_fixture(processes=1024,semantic=True)
        self.assertEqual(code,0,error[:4096]);raw=out.encode()
        value=receivers.p2_semantic_receipt(raw)
        self.assertEqual(value['users']['processes'],1024)
        with tempfile.TemporaryDirectory() as directory,patch.object(P2SemanticReceiptBudgetTests,'body',return_value=raw):
            item,command,pin=P2SemanticReceiptIntegrationTests().fixture(directory)
            item.account_raw();joint=item.row['jointRaw']
            self.assertEqual(joint['p2SemanticReceipts'][0]['pin'],pin)
            carried=receivers.prefix_p2_semantic_receipts(joint['p2SemanticReceipts'],'inner-')
            parent=receivers.joint_account([('inner-'+command['label']+'-stdout',pin)],p2_semantic=carried)
            self.assertEqual(parent['retainedUniqueBytes'],len(raw))
        for mutate in (lambda v:v['semanticScans']['opening'].update(processes=1025),
                       lambda v:v['semanticScans']['closing']['identities'][0].update(startTicks='changed'),
                       lambda v:v['semanticScans']['closing'].update(bytes=h.CLOSE_READ_CAP+1)):
            bad=json.loads(raw);mutate(bad)
            with self.assertRaises(ValueError):receivers.p2_semantic_receipt((json.dumps(bad)+'\n').encode())

    def test_native_close_same_count_same_length_fd_target_drift_retains_both_rows(self):
        code,out,err=self.close_fixture(change='fd');self.assertNotEqual(code,0);self.assertIn('closing semantic scan drift',err)
        row=json.loads(out);a,b=row['opening'],row['closing']
        self.assertEqual((a['processes'],a['fds'],a['bytes']),(b['processes'],b['fds'],b['bytes']))
        self.assertEqual(a['identities'][0]['fds'][1]['link'],'socket:[123456]');self.assertEqual(b['identities'][0]['fds'][1]['link'],'socket:[654321]')

    def test_native_close_same_count_same_length_pid_reuse_retains_both_epochs(self):
        code,out,err=self.close_fixture(change='reuse');self.assertNotEqual(code,0);self.assertIn('closing semantic scan drift',err)
        row=json.loads(out);a,b=row['opening'],row['closing'];self.assertEqual(a['bytes'],b['bytes'])
        self.assertEqual(a['identities'][0]['startTicks'],'12345');self.assertEqual(b['identities'][0]['startTicks'],'54321')

    def test_native_close_argv_executable_cwd_semantic_drift_refuse(self):
        for field in ('argv','exe','cwd'):
            with self.subTest(field=field):
                code,out,err=self.close_fixture(change=field);self.assertNotEqual(code,0);self.assertIn('closing semantic scan drift',err)
                row=json.loads(out);self.assertNotEqual(row['opening']['identities'][0][field],row['closing']['identities'][0][field])
                shutil.rmtree(self.base/'close-proc')

    def test_native_close_unread_and_in_scan_epoch_drift_remain_refusals(self):
        for fault,reason in (('unread','read /proc/101/stat'),('in-scan-epoch','scan epoch')):
            with self.subTest(fault=fault):
                code,out,err=self.close_fixture(fault=fault);self.assertNotEqual(code,0);self.assertIn(reason,err);self.assertEqual(out,'')
                shutil.rmtree(self.base/'close-proc')

    def test_native_close_original_read_caps_and_semantic_receipt_cap_refuse(self):
        for fault,reason in (('stat-cap','read /proc/101/stat'),('cmd-cap','read /proc/101/cmdline'),('fd-cap','FD user/unread'),('pid-cap','proc count'),('raw-cap','scan cap'),('semantic-cap','semantic scan receipt cap')):
            with self.subTest(fault=fault):
                code,out,err=self.close_fixture(fault=fault);self.assertNotEqual(code,0);self.assertIn(reason,err);self.assertEqual(out,'')
                shutil.rmtree(self.base/'close-proc')


class P2WireTransportIntegrationTests(unittest.TestCase):
    """Actual retain/account methods and files; remote transport is synthetic."""
    def fixture(self,root):
        from test_notify_ordinary_receivers import P2WireTransportBudgetTests
        body=P2WireTransportBudgetTests.trace();capture=h.OrdinaryP2Capture.__new__(h.OrdinaryP2Capture)
        capture.owner=SimpleNamespace(vm=SimpleNamespace(out=root),row=dict(commands=[]))
        capture.row={};capture.tracer=object();capture.process={};capture.child=SimpleNamespace(poll=lambda:0)
        capture.wire_retained=None;capture.remote='/tmp/bm-rig-transition-1234567890123456789-p2-witness'
        capture.staged=dict(trace=dict(inode=10,dev=1));capture.wire_spec={};calls=[]
        meta=dict(bytes=len(body),sha256=h.hashlib.sha256(body).hexdigest(),inode=10,dev=1,mtime=1,ctime=1)
        def command(label,argv,data=b'',*,cap):
            calls.append(label)
            if label=='wire-closed':return b'{"dead":true}\n'
            if label=='wire-raw-pin':return json.dumps(meta).encode()+b'\n'
            self.assertEqual(label,'wire-raw-chunk');offset,count=map(int,argv[-2:])
            self.assertEqual(count,cap);value=body[offset:offset+count]
            index=sum(c['label'].endswith('-p2-wire-raw-chunk') for c in capture.owner.row['commands'])
            path=root/('wire-'+str(index));path.write_bytes(value)
            pin=h.read_file(path,1<<20)[1]
            err=root/('wire-'+str(index)+'.stderr');err.write_bytes(b'bm-decision-command rc=0\n')
            capture.owner.row['commands'].append(dict(label=f'ordinary-{120+index:03d}-p2-wire-raw-chunk',
                stdout={**{k:pin[k] for k in ('path','bytes','sha256')},'truncated':False},stderr=h.read_file(err,100)[1]))
            return value
        capture.command=command;capture.metadata=lambda label:calls.append(label);capture.save=lambda:None
        return capture,body,calls

    def test_retain_wire_emits_exact_full_pin_chunk_receipt_and_idempotent_read(self):
        with tempfile.TemporaryDirectory() as directory:
            capture,body,calls=self.fixture(Path(directory))
            self.assertEqual(capture.retain_wire(),body);receipt=capture.row['monitorInputTransport']
            self.assertEqual(receipt['assembledPin'],capture.row['monitorInputRaw'])
            self.assertEqual([c['offset'] for c in receipt['chunks']],[0,1048576])
            self.assertEqual([c['pin']['bytes'] for c in receipt['chunks']],[1048576,165603])
            self.assertTrue(all(set(c['pin'])=={'path','bytes','sha256','identity'} for c in receipt['chunks']))
            observed=list(calls);self.assertEqual(capture.retain_wire(),body);self.assertEqual(calls,observed)

    def test_actual_account_raw_carries_receipt_and_rejects_missing_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);capture,body,_=self.fixture(root);capture.retain_wire()
            for key in ('stdout','stderr'):
                path=root/key;path.write_bytes(b'row\n');capture.row[key]=h.read_file(path,100)[1]
            observer=root/'observer';observer.write_bytes(b'inner\n')
            capture.inner=SimpleNamespace(row=dict(stdout=h.read_file(observer,100)[1],stderr=h.read_file(observer,100)[1]))
            capture.account_raw();joint=capture.row['jointRaw']
            self.assertTrue(joint['complete']);self.assertEqual(joint['p2WireTransport'],capture.row['monitorInputTransport'])
            self.assertEqual(joint['retainedUniqueBytes'],2*len(body)+2*len(b'bm-decision-command rc=0\n')+14)
            del capture.row['monitorInputTransport']
            with self.assertRaisesRegex(ValueError,'receipt missing'):capture.account_raw()

    def test_retain_wire_refuses_command_body_pin_mismatch_before_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            capture,_,_=self.fixture(Path(directory));original=capture.command
            def command(label,*args,**kwargs):
                body=original(label,*args,**kwargs)
                if label=='wire-raw-chunk':capture.owner.row['commands'][-1]['stdout']['sha256']='0'*64
                return body
            capture.command=command
            with self.assertRaisesRegex(ValueError,'retained command bytes/hash'):capture.retain_wire()
            self.assertNotIn('monitorInputTransport',capture.row)


class P2SemanticReceiptIntegrationTests(unittest.TestCase):
    def fixture(self, directory):
        from types import SimpleNamespace
        from test_notify_ordinary_receivers import P2SemanticReceiptBudgetTests
        root = Path(directory); item = h.OrdinaryP2Capture.__new__(h.OrdinaryP2Capture)
        item.tracer = None; item.staged = {}; item.process = {'pid':123,'startTicks':'456'}
        item.remote = '/tmp/bm-rig-transition-1234567890-p2-witness';item.wire_spec = None;item.wire_retained = None
        self.assertIsNotNone(h.re.fullmatch(h.ROOT_RE,item.remote))
        def pin(name,raw):
            path = root/name;path.write_bytes(raw);return h.read_file(path,h.CLOSE_CAP)[1]
        raw = P2SemanticReceiptBudgetTests().body()
        close_pin = pin('normal-close.stdout',raw); error_pin = pin('normal-close.stderr',b'bm-decision-command rc=0\n')
        item.row = dict(stdout=pin('p2',b'{}\n'),stderr=pin('p2.stderr',b'\n'),closingNamespace=json.loads(raw))
        item.inner = SimpleNamespace(row=dict(stdout=pin('inner',b'{}\n'),stderr=pin('inner.stderr',b'\n')))
        expected = h.program(h.CLOSE,item.staged,item.process,root=item.remote,wire=None,retained=None)
        def transport(p):return {**{k:p[k] for k in ('path','bytes','sha256')},'truncated':False}
        command = dict(label='ordinary-146-p2-normal-close',inputBytes=len(expected),inputSha256=h.actor.sha256(expected),
            state='finished',exit=0,remoteSystemReturns=[0],remoteDescendantsUnknown=False,
            cleanup={'stopped':True},stdout=transport(close_pin),stderr=transport(error_pin))
        item.owner = SimpleNamespace(row={'commands':[command]})
        return item,command,close_pin

    def test_production_account_raw_qualifies_exact_owned_generated_command_and_retains_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            item,command,pin = self.fixture(directory);item.account_raw()
            result = item.row['jointRaw'];name = command['label']+'-stdout'
            self.assertEqual(result['p2SemanticReceipts'][0]['pin'],pin)
            self.assertEqual(result['pins'][name],pin)
            self.assertEqual(result['transportPins'][name],command['stdout'])
            self.assertLessEqual(result['retainedUniqueBytes'],8<<20)

    def test_wrong_owned_stdin_hash_partial_command_epoch_and_namespace_receipt_refuse(self):
        for fault in ('stdin','state','exit','unknown','cleanup','namespace','missing'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                item,command,pin = self.fixture(directory)
                if fault == 'stdin':command['inputSha256'] = 'f'*64
                elif fault == 'state':command['state'] = 'running'
                elif fault == 'exit':command['exit'] = True
                elif fault == 'unknown':command['remoteDescendantsUnknown'] = True
                elif fault == 'cleanup':command['cleanup']['stopped'] = False
                elif fault == 'namespace':item.row['closingNamespace']['closed'] = False
                else:item.row.pop('closingNamespace')
                with self.assertRaises(ValueError):item.account_raw()
                self.assertNotIn('jointRaw',item.row)




class SupportedCapacityP2Tests(unittest.TestCase):
    def test_actual_close_parent_replays_generated593_proof_with_exact_command(self):
        from test_notify_ordinary_receivers import P2SemanticReceiptBudgetTests,capacity_close_fixture
        raw=capacity_close_fixture()
        with tempfile.TemporaryDirectory() as directory,patch.object(P2SemanticReceiptBudgetTests,'body',return_value=raw):
            item,command,pin=P2SemanticReceiptIntegrationTests().fixture(directory)
            item.account_raw();joint=item.row['jointRaw']
            self.assertEqual(joint['p2SemanticReceipts'][0]['pin'],pin)
            self.assertEqual(joint['transportPins'][command['label']+'-stdout'],command['stdout'])
        self.assertEqual((h.STDOUT_CAP,h.SECONDS,h.CLOSE_CAP),(1<<20,9,4<<20))

if __name__=='__main__':unittest.main()
