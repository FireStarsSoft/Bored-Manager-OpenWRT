"""Prepared finite-ledger negatives; no native/VM/ownership grant."""
import copy
import hashlib
import json
import unittest
import os
import pathlib
import socket
import tempfile
import subprocess

import notify_selected_socket as selected
from test_source_iov_witness import FRAME,STREAM,syscall
from test_notify_source_fork import line

RUN='a'*32
EPOCH={k:STREAM[k] for k in ('boot','pid','start_ticks')}


def holder(*,closing=False,count=1):
    rows=[[101,1,'1010',[[101,1,'1010']]]]
    rows.extend([200+i,0,'0',[[200+i,0,'0']]] for i in range(count-1))
    return dict(schema=1,bootId=STREAM['boot'],pid=101,startTicks='1010',socketInode='10100',identities=rows,
        holders=[dict(pid=101,tid=101,startTicks='1010',taskStartTicks='1010',fds=[5])],
        readBytes=1000*count,statAndTextReads=8*count+2,fdReads=4,taskReads=2*count,
        monoBefore=[58,0] if closing else [49,0],monoAfter=[58,1000000] if closing else [49,1000000],
        rawStatTextRetained=False,rawFdLinksRetained=False,continuousAbsenceQualified=False,
        scope='two finite full process/task/FD samples')


def encode(row):return (json.dumps(row,separators=(',',':'))+'\n').encode()


def send(*,fd=5,inode=10100,pid=101,body=FRAME,returned=None):
    raw=syscall(body,fd=fd,returned=returned)
    return str(pid).encode()+b'  '+raw.replace((str(fd)+', ').encode(),(str(fd)+'<UNIX-STREAM:['+str(inode)+'->20200,"/var/run/ubus/ubus.sock"]>, ').encode(),1)


def replay(raw=None,opening=None,closing=None,**kw):
    args=dict(root_pid=101,root_epoch=copy.deepcopy(EPOCH),run_id=RUN,selected_fd=5,socket_inode=10100,
        opening_raw=encode(holder() if opening is None else opening),closing_raw=encode(holder(closing=True) if closing is None else closing),interval=[[50,0],[57,0]])
    args.update(kw)
    return selected.replay(send() if raw is None else raw,**args)


class SelectedSocketLedgerTests(unittest.TestCase):
    def test_full_frame_root_alias_preserves_all_occurrences_and_exact_monotonic(self):
        raw=send()+send(fd=17)+send(body=FRAME[:2]+b'\x12\x35'+FRAME[4:])
        value=replay(raw);self.assertTrue(value['selectedSocketLedgerQualified'])
        self.assertEqual([r['fd'] for r in value['frames']],[5,17,5]);self.assertEqual(len(value['allWriteAttempts']),3)
        self.assertEqual(value['sourceStartMonotonicNs'],50_000_000_000);self.assertEqual(value['sourceEndMonotonicNs'],57_000_000_000)
        self.assertEqual(bytes.fromhex(value['frames'][1]['wireHex']),FRAME)
        self.assertEqual(value['frames'][1]['wireSha256'],hashlib.sha256(FRAME).hexdigest())
        for key in ('sourceComplete','exclusiveWriterQualified','descriptorHistoryQualified','continuousAbsenceQualified','acceptance','selectedIngressBijectionQualified'):self.assertIs(value[key],False,key)
        self.assertIsNone(value['deliveryDrop']);self.assertIsNone(value['globalBacklog'])

    def test_self_only_not_peer_or_same_number_discriminates_selected(self):
        other=send(inode=30000).replace(b'->20200',b'->10100')
        value=replay(other+send(fd=17));self.assertTrue(value['qualifiedLedgerAvailable'])
        self.assertFalse(value['allWriteAttempts'][0]['selected']);self.assertEqual(value['frames'][0]['fd'],17)
        self.assertFalse(selected.fd_reference('5<UNIX:[30000->10100]>')['peerQualified'])

    def test_numeric_unknown_annotation_and_malformed_self_never_become_unrelated(self):
        for annotation in ('5','5<UNIX:[0]>','5<UNIX:[10100->0]>','5<UNKNOWN:[10100]>','5<socket:[0]>','true<socket:[10100]>','1048577<socket:[10100]>'):
            with self.subTest(annotation=annotation),self.assertRaises(ValueError):selected.fd_reference(annotation)
        for raw in (b'101  '+syscall(),send().replace(b'UNIX-STREAM:[10100->20200,"/var/run/ubus/ubus.sock"]',b'UNKNOWN:[10100]')):
            self.assertFalse(replay(raw)['qualifiedLedgerAvailable'])

    def test_fallback_self_and_known_file_pipe_are_finite_classifications(self):
        for value in ('5<socket:[10100]>','5<UNIX:[10100]>','5<UNIX-STREAM:[10100->20200,"a,b\\x20c"]>'):
            with self.subTest(value=value):self.assertEqual(selected.fd_reference(value)['selfInode'],10100)
        for value in ('5</tmp/output>','5<pipe:[9]>','5<anon_inode:[eventfd]>'):
            with self.subTest(value=value):self.assertIsNone(selected.fd_reference(value)['selfInode'])

    def test_descendant_selected_write_and_inherited_alias_refuse(self):
        birth=line(101,'clone(child_stack=NULL, flags=SIGCHLD) = 102 <0.000001>')
        terminal=line(102,'+++ exited with 0 +++')
        value=replay(birth+send(pid=102,fd=17)+terminal+send());self.assertFalse(value['qualifiedLedgerAvailable'])
        self.assertEqual(value['allWriteAttempts'][0]['taskPid'],102)
        for call in ('dup(17<UNIX:[10100]>) = 18','close(17<UNIX:[10100]>) = 0'):
            self.assertFalse(replay(birth+line(102,call+' <0.000001>')+terminal+send())['qualifiedLedgerAvailable'])

    def test_all_partial_failed_zero_or_non_sendmsg_selected_forms_refuse(self):
        for n in (0,1,len(FRAME)-1,-1):
            with self.subTest(returned=n):self.assertFalse(replay(send(returned=n))['qualifiedLedgerAvailable'])
        for call in ('write(5<UNIX:[10100]>, "\\x61", 1) = 1','sendto(5<UNIX:[10100]>, "\\x61", 1, 0, NULL, 0) = 1',
                     'writev(5<UNIX:[10100]>, [], 0) = 0','splice(3<pipe:[3]>, NULL, 5<UNIX:[10100]>, NULL, 1, 0) = 1',
                     'sendfile(5<UNIX:[10100]>, 3</tmp/f>, NULL, 1) = 1'):
            with self.subTest(call=call):self.assertFalse(replay(line(101,call+' <0.000001>')+send())['qualifiedLedgerAvailable'])

    def test_other_inode_write_attempts_remain_retained_even_failed(self):
        raw=line(101,'write(9<pipe:[900]>, "\\x61", 1) = -1 EPIPE (Broken pipe) <0.000001>')+send()
        value=replay(raw);self.assertTrue(value['qualifiedLedgerAvailable']);self.assertEqual(len(value['allWriteAttempts']),2)
        self.assertEqual(value['allWriteAttempts'][0]['returnValue'],-1);self.assertFalse(value['allWriteAttempts'][0]['selected'])

    def test_root_alias_dup_and_transient_close_do_not_require_all_fd_history(self):
        raw=line(101,'dup(5<UNIX:[10100]>) = 17<UNIX:[10100]> <0.000001>')+send(fd=17)
        raw+=line(101,'close(17<UNIX:[10100]>) = 0 <0.000001>')
        self.assertTrue(replay(raw)['qualifiedLedgerAvailable'])

    def test_original_close_rebind_shared_table_async_and_unknown_operations_refuse(self):
        for call in ('close(5<UNIX:[10100]>) = 0','dup2(7<pipe:[77]>, 5<UNIX:[10100]>) = 5',
                     'fcntl(5<UNIX:[10100]>, F_SETFL, O_NONBLOCK) = 0','shutdown(17<UNIX:[10100]>, SHUT_WR) = 0',
                     'clone(child_stack=NULL, flags=CLONE_FILES|SIGCHLD) = -1 EAGAIN (Try again)',
                     'io_uring_enter(8, 1, 0, 0, NULL, 8) = 1','pidfd_getfd(9, 5, 0) = 10','unknown_new_fd_operation(5) = 0'):
            with self.subTest(call=call):self.assertFalse(replay(line(101,call+' <0.000001>')+send())['qualifiedLedgerAvailable'])

    def test_scm_rights_unknown_ancillary_truncation_flags_and_iov_shape_refuse(self):
        raw=send()
        for changed in (raw.replace(b'msg_controllen=0',b'msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[5]}], msg_controllen=24'),
                        raw.replace(b'msg_controllen=0',b'msg_controllen=1'),raw.replace(b'msg_flags=0',b'msg_flags=MSG_TRUNC'),
                        raw.replace(b'msg_iovlen=2',b'msg_iovlen=3'),raw.replace(b'iov_len=8',b'iov_len=7'),raw.replace(b'}, 0)',b'}, MSG_DONTWAIT)')):
            with self.subTest(changed=changed):self.assertFalse(replay(changed)['qualifiedLedgerAvailable'])

    def test_identical_duplicates_are_retained_never_reduced_to_selected_five(self):
        value=replay(send()+send());self.assertTrue(value['qualifiedLedgerAvailable']);self.assertEqual(len(value['frames']),2)
        self.assertEqual(value['frames'][0]['wireSha256'],value['frames'][1]['wireSha256'])
        self.assertNotEqual(value['frames'][0]['physicalOrdinals'],value['frames'][1]['physicalOrdinals'])
        self.assertFalse(value['selectedIngressBijectionQualified'])

    def test_unfinished_pairs_hashes_are_preserved_and_pending_refuses(self):
        raw=send();before,tail=raw.split(b') = ',1)
        paired=before+b' <unfinished ...>\n'+b'101  1.000002 <... sendmsg resumed>) = '+tail
        value=replay(paired);self.assertTrue(value['qualifiedLedgerAvailable']);self.assertEqual(value['frames'][0]['physicalOrdinals'],[1,2])
        self.assertFalse(replay(before+b' <unfinished ...>\n')['qualifiedLedgerAvailable'])

    def test_physical_missing_lf_and_real_capture_budget_preserve_original_fork_diagnostics(self):
        from wire_producer import MAX_RECORD_BYTES
        raw_cases=(send()[:-1],b'x'*(MAX_RECORD_BYTES+1))
        for raw in raw_cases:
            with self.subTest(bytes=len(raw)):
                upstream=selected.fork.replay(raw,root_pid=101,root_epoch=copy.deepcopy(EPOCH),run_id=RUN,selected_fd=5,socket_annotations=True)
                self.assertFalse(upstream['parserComplete']);self.assertTrue(upstream['errors']);self.assertNotIn('calls',upstream)
                value=replay(raw)
                self.assertFalse(value['qualifiedLedgerAvailable']);self.assertFalse(value['selectedSocketLedgerQualified']);self.assertTrue(value['censored'])
                self.assertEqual(value['forkErrors'],upstream['errors']);self.assertIs(value['forkParserComplete'],False);self.assertIs(value['forkCensored'],True)
                self.assertEqual(value['frames'],[]);self.assertEqual(value['allWriteAttempts'],[])
                self.assertIn('fork framing/lineage/closure incomplete',[q['reason'] for q in value['errors']]);self.assertIsNone(value['deliveryDrop']);self.assertIsNone(value['globalBacklog'])
        self.assertEqual(selected.fork.replay(raw_cases[0],root_pid=101,root_epoch=EPOCH,run_id=RUN)['errors'],['pending physical record'])
        self.assertEqual(selected.fork.replay(raw_cases[1],root_pid=101,root_epoch=EPOCH,run_id=RUN)['errors'],['encoded record byte cap exceeded'])

    def test_missing_calls_requires_explicit_incomplete_errors_and_censoring(self):
        from unittest.mock import patch
        original=selected.fork.replay(send()[:-1],root_pid=101,root_epoch=copy.deepcopy(EPOCH),run_id=RUN,selected_fd=5,socket_annotations=True)
        for change in ({'parserComplete':True},{'parserComplete':0},{'errors':[]},{'errors':None},{'errors':'pending physical record'},{'censored':False},{'censored':1}):
            with self.subTest(change=change),patch.object(selected.fork,'replay',return_value=dict(original,**change)),self.assertRaises(ValueError):replay()
        with patch.object(selected.fork,'replay',return_value=dict(original,calls=None)):
            value=replay();self.assertFalse(value['qualifiedLedgerAvailable']);self.assertEqual(value['frames'],[]);self.assertEqual(value['forkErrors'],original['errors'])

    def test_complete_upstream_missing_null_or_wrong_typed_calls_refuse_without_qualification(self):
        from unittest.mock import patch
        complete=selected.fork.replay(send(),root_pid=101,root_epoch=copy.deepcopy(EPOCH),run_id=RUN,selected_fd=5,socket_annotations=True)
        self.assertTrue(complete['parserComplete']);value=replay();self.assertTrue(value['qualifiedLedgerAvailable']);self.assertEqual(value['forkErrors'],complete['errors']);self.assertIs(value['forkCensored'],complete['censored'])
        missing=copy.deepcopy(complete);missing.pop('calls')
        with patch.object(selected.fork,'replay',return_value=missing),self.assertRaises(ValueError):replay()
        for calls in (None,{},b'',0,False,'calls'):
            with self.subTest(calls=calls),patch.object(selected.fork,'replay',return_value=dict(complete,calls=calls)),self.assertRaises(ValueError):replay()

    def test_holder_91_process_shape_fits_cap_and_unknown_fields_or_types_refuse(self):
        value=holder(count=91);self.assertLess(len(encode(value)),65536)
        self.assertEqual(selected.holder_value(encode(value),boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100),value)
        for key,new in (('schema',True),('pid',True),('readBytes',selected.HOLDER_READ_BYTES+1),('taskReads',True),('statAndTextReads',0),
                        ('holders',[]),('rawStatTextRetained',True),('monoBefore',[True,0]),('socketInode','0')):
            bad=copy.deepcopy(value);bad[key]=new
            with self.subTest(key=key),self.assertRaises(ValueError):replay(opening=bad)
        bad=copy.deepcopy(value);bad['unknown']=0
        with self.assertRaises(ValueError):replay(opening=bad)

    def test_outside_task_holder_epoch_membership_alias_and_interval_drift_refuse(self):
        for mutate in (lambda v:v['holders'].append(dict(pid=201,tid=201,startTicks='1',taskStartTicks='1',fds=[5])),
                       lambda v:v['holders'][0].update(tid=102),lambda v:v['holders'][0].update(fds=[5,17]),
                       lambda v:v.update(startTicks='1011'),lambda v:v['identities'][0][3].append([102,1,'1011']),
                       lambda v:v.update(monoBefore=[56,0])):
            bad=holder(closing=True);mutate(bad)
            with self.subTest(bad=bad),self.assertRaises(ValueError):replay(closing=bad)
        early=holder();early['monoAfter']=[50,1]
        with self.assertRaises(ValueError):replay(opening=early)

    def test_holder_missing_duplicate_bad_json_caps_and_trace_caps_refuse(self):
        for raw in (b'',b'{}\n',encode(holder())[:-1],b'x'*65537,encode(holder()).replace(b'"schema":1',b'"schema":1,"schema":1')):
            with self.subTest(raw=raw[:64]),self.assertRaises((ValueError,UnicodeError)):replay(opening_raw=raw)
        for raw in (b'x'*(8<<20|1),b'101  1.000001 getpid() = 101\n'*8193):
            with self.assertRaises(ValueError):replay(raw)

    def test_clock_uses_exact_guest_pairs_never_syscall_wall_timestamp(self):
        raw=send().replace(b'1.000001',b'9999999999.000001')
        value=replay(raw);self.assertEqual(value['sourceStartMonotonicNs'],50_000_000_000)
        for interval in ([[50.0,0],[57,0]],[[50,0],[56,999999999]],[[50,0],[60,1]],[[50,True],[57,0]]):
            with self.subTest(interval=interval),self.assertRaises(ValueError):replay(interval=interval)

    def test_holder_program_is_read_only_fixed_capped_and_all_task_fd_scoped(self):
        code=selected.HOLDERS
        for snippet in ("p+'/task/'+t+'/fd'",'holderReadCap','65536','4096',"names('/proc',1024",'FD membership drift','FD link drift','full census drift','rawFdLinksRetained:false'):
            self.assertIn(snippet,code)
        for forbidden in ('fs.unlink','fs.writefile','fs.popen','system(','fs.kill','fs.mkdir'):self.assertNotIn(forbidden,code)


@unittest.skipUnless(os.name=='posix','native ucode requires isolated Linux runner')
class SelectedSocketNativeTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.directory.name)
        self.runtime=os.environ.get('UCODE_BIN');self.assertTrue(self.runtime,'pinned real UCODE_BIN required')
    def tearDown(self):self.directory.cleanup()
    def native(self,body,args):
        path=self.root/'holders.uc';path.write_bytes(body)
        from test_sticky_trace import command
        code,out,error=command([self.runtime,'-L',os.environ['UCODE_FS_DIR'],str(path),*args])
        return code,out.encode('utf8'),error.encode('utf8')
    def test_native_helper_returns_utf8_bytes_from_decoded_command_channels(self):
        from unittest.mock import patch
        with patch('test_sticky_trace.command',return_value=(0,'{}\n','diagnostic\n')):
            code,out,error=self.native(b'print("fixture");',[])
        self.assertEqual((code,out,error),(0,b'{}\n',b'diagnostic\n'))
    def fake(self,count=91,compact=False,pid_base=200,padding=35):
        path=self.root/('proc-'+str(count));path.mkdir()
        for pid,parent,start in [(101,1,1010)]+[(pid_base+i,0,0) for i in range(count-1)]:
            p=path/str(pid);(p/'task'/str(pid)/'fd').mkdir(parents=True)
            stat=str(pid)+' (fixture) S '+' '.join([str(parent)]+['0']*17+[str(start)]+([] if compact else ['1234567890']*padding))
            (p/'stat').write_text(stat);(p/'task'/str(pid)/'stat').write_text(stat)
            (p/'task'/str(pid)/'fd'/'5').symlink_to('socket:[10100]' if pid==101 else 'pipe:[900]')
        b=path/'sys/kernel/random';b.mkdir(parents=True);(b/'boot_id').write_text(STREAM['boot']+'\n')
        return path
    def fake_body(self,path,extra=''):
        prefix="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(path))+";function redirect(p){return p=='/proc'||substr(p,0,6)=='/proc/'?fixed+substr(p,5):p;}for(let k in ['lsdir','opendir','readlink']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}fs.readfile=(p,n)=>actual.readfile(redirect(p),n);"+extra+'\n'
        return (prefix+selected.HOLDERS.replace("import * as fs from 'fs';",'',1)).encode()
    def test_native_real_proc_holder_self_inode_and_full_task_scan(self):
        left,right=socket.socketpair()
        try:
            pid=os.getpid();words=pathlib.Path('/proc/self/stat').read_text().rsplit(') ',1)[1].split();start=words[19]
            inode=os.fstat(left.fileno()).st_ino;boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            code,out,error=self.native(selected.HOLDERS.encode(),[str(pid),start,str(inode)])
            self.assertEqual(code,0,error[:4096]);value=selected.holder_value(out,boot=boot,pid=pid,start_ticks=start,socket_inode=inode)
            self.assertEqual(value['holders'][0]['fds'],[left.fileno()]);self.assertFalse(value['continuousAbsenceQualified'])
        finally:left.close();right.close()
    def test_native_production_sized_91_and_512_full_holder_receipts(self):
        path=self.fake(91);code,out,error=self.native(self.fake_body(path),['101','1010','10100'])
        self.assertEqual(code,0,error[:4096]);value=selected.holder_value(out,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)
        self.assertEqual(len(value['identities']),91);self.assertLessEqual(len(out),65536)
        path=self.fake(512);code,out,error=self.native(self.fake_body(path),['101','1010','10100'])
        self.assertEqual(code,0,error[:4096]);self.assertEqual(len(selected.holder_value(out,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)['identities']),512)
    def test_native_1024_membership_reaches_real_holder_parser_and_1025_refuses(self):
        for count in (1024,1025):
            with self.subTest(count=count):
                path=self.fake(count,compact=True)
                code,out,error=self.native(self.fake_body(path),['101','1010','10100'])
                if count==1024:
                    self.assertEqual(code,0,error[:4096])
                    value=selected.holder_value(out,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)
                    self.assertEqual(len(value['identities']),1024)
                    self.assertLessEqual(value['readBytes'],524288);self.assertLessEqual(len(out),65536)
                    bad=copy.deepcopy(value);bad['identities'].append([9999,0,'0',[[9999,0,'0']]])
                    with self.assertRaisesRegex(ValueError,'process count'):
                        selected.holder_value(encode(bad),boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)
                else:
                    self.assertNotEqual(code,0);self.assertEqual(out,b'');self.assertIn(b'name cap',error)

    def test_native_unread_fd_epoch_task_membership_and_selected_holder_negatives(self):
        for index,extra in enumerate(("fs.readlink=p=>null;", "let old=fs.readfile,n=0;fs.readfile=(p,m)=>{let v=old(p,m);if(p=='/proc/101/stat'&&++n>1)v=replace(v,'1010','1011');return v;};",
            "let old=fs.lsdir,n=0;fs.lsdir=p=>{let v=old(p);if(p=='/proc/101/task'&&++n>1)push(v,'102');return v;};")):
            with self.subTest(index=index):
                path=self.fake(2+index);code,out,error=self.native(self.fake_body(path,extra),['101','1010','10100'])
                self.assertNotEqual(code,0,error);self.assertFalse(out)
        path=self.fake(6);fd=path/'200/task/200/fd/5';fd.unlink();fd.symlink_to('socket:[10100]')
        code,out,error=self.native(self.fake_body(path),['101','1010','10100']);self.assertEqual(code,0,error[:4096])
        with self.assertRaisesRegex(ValueError,'outside'):selected.holder_value(out,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)





    def watchdog_fixture(self,fault='none',processes=6):
        """Actual ucode/fs and exact pinned lifecycle data; proc is a fixed fixture."""
        import time,shutil
        proc=self.fake(processes-2,pid_base=1000 if processes>100 else 200,padding=25 if processes>100 else 35)
        def process(pid,parent,start):
            p=proc/str(pid);(p/'task'/str(pid)/'fd').mkdir(parents=True)
            body=str(pid)+' (fixture) S '+' '.join([str(parent)]+['0']*17+[str(start)]+['0']*5)
            (p/'stat').write_text(body);(p/'task'/str(pid)/'stat').write_text(body)
            (p/'task'/str(pid)/'fd'/'5').symlink_to('pipe:[900]')
            return p
        wd=process(300,1,3000);child=process(301,300 if fault!='unknown' else 200,3010)
        if fault=='second-churn':process(302,300,3020)
        remote=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns())+'-receiver-witness')
        remote.mkdir(mode=0o700);remote.chmod(0o700);self.addCleanup(lambda:shutil.rmtree(remote)if remote.exists()else None)
        owner='b'*32;script='#!/bin/sh\nset -eu\nsleep 1\n'
        for name,body in (('owner',owner+'\n'),('watchdog.sh',script),('watchdog.identity','300 3000 '+owner+'\n')):
            (remote/name).write_text(body);(remote/name).chmod(0o600)
        def stamp(path):
            s=path.lstat();return dict(dev=dict(major=os.major(s.st_dev),minor=os.minor(s.st_dev)),inode=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=s.st_mode&0o7777)
        def pin(path):return dict(identity=stamp(path),bytes=path.stat().st_size,sha256=selected.sha(path.read_bytes()),nlink=path.stat().st_nlink)
        context=dict(remote=str(remote),owner=owner,bootId=STREAM['boot'],directory=stamp(remote),ownerPin=pin(remote/'owner'),scriptPin=pin(remote/'watchdog.sh'),script=script,pid=300,startTicks='3000')
        if fault=='root-mode':remote.chmod(0o755)
        if fault=='staged-identity':context['ownerPin']['identity']['inode']+=1
        (wd/'cmdline').write_bytes(('/bin/sh\0'+str(remote)+'/watchdog.sh\0').encode());(wd/'status').write_text('\nUid:\t0\t0\t0\t0\n')
        (wd/'task/300/children').write_text('301 ')
        for pid in (301,302)if fault=='second-churn'else (301,):
            p=proc/str(pid);(p/'cmdline').write_bytes(b'sleep\0' + b'1\0');(p/'status').write_text('\nUid:\t0\t0\t0\t0\n');(p/'exe').symlink_to('/bin/busybox')
        prefix="import * as actual from 'fs';let fs={};for(let k in keys(actual))fs[k]=actual[k];let fixed="+json.dumps(str(proc))+",fault="+json.dumps(fault)+";let gone=0,forcedError=null;function redirect(p){return p=='/proc'||substr(p,0,6)=='/proc/'?fixed+substr(p,5):p;}for(let k in ['lstat','opendir','readlink']){let fn=actual[k];fs[k]=p=>fn(redirect(p));}fs.readfile=(p,n)=>actual.readfile(redirect(p),n);fs.lsdir=p=>actual.lsdir(redirect(p));fs.error=()=>{let e=forcedError;forcedError=null;return e||actual.error();};\n"
        hook=r"""
let oldRead=fs.readfile,oldNames=fs.lsdir,oldLink=fs.readlink;
fs.lsdir=p=>{let rows=oldNames(p);if(p==='/proc'){if(fault==='second-churn')rows=filter(rows,n=>gone===0?n!=='302':n!=='301');else if(gone)rows=filter(rows,n=>n!=='301');if(gone&&fault==='unknown-membership')rows=filter(rows,n=>n!=='202');}if(holderInSample&&fault==='task'&&p==='/proc/301/task')push(rows,'999');return rows;};
fs.readlink=p=>holderInSample&&fault==='fd'&&p==='/proc/301/task/301/fd/5'?null:oldLink(p);
fs.readfile=(p,n)=>{
 if(p==='/proc/300/task/300/children'&&gone)return fault==='second-churn'&&gone===1?'302 ':'';
 if(holderInSample&&fault==='target'&&p==='/proc/101/stat'){forcedError='No such file or directory';return null;}
 if(holderInSample&&fault==='unknown-stat'&&p==='/proc/202/stat'){forcedError='No such file or directory';return null;}
 if(holderInSample&&((p==='/proc/301/stat'&&gone===0)||(p==='/proc/302/stat'&&gone===1&&fault==='second-churn'))&&holderPhase===(fault==='closing'?'closing':'opening')&&index(['none','fd','task'],fault)<0){
  if(fault==='permission'){forcedError='Permission denied';return null;}
  if(fault==='malformed')return 'not a proc stat';
  if(fault==='oversized')return sprintf('%8193s','x');
  gone++;
  if(fault==='total-cap')bytes=holderReadCap-1;
  if(fault==='read-cap')reads=32767;
  if(fault==='fd-cap')fdReads=131072;
  if(fault==='task-cap')taskReads=4096;
  forcedError='No such file or directory';return null;
 }
 let body=oldRead(p,n);
 if(gone&&fault==='wd-epoch'&&p==='/proc/300/stat')body=replace(body,' 3000 ',' 3001 ');
 if(gone&&fault==='target-epoch'&&(p==='/proc/101/stat'||p==='/proc/101/task/101/stat'))body=replace(body,' 1010 ',' 1011 ');
 if(gone&&fault==='other-epoch'&&(p==='/proc/200/stat'||p==='/proc/200/task/200/stat'))body=replace(body,' 0 0 0 0 0',' 0 0 0 0 9');
 if(fault==='child-argv'&&p==='/proc/301/cmdline')body='unowned\x001\x00';
 if(fault==='owner-token'&&p===cohort.remote+'/owner')body='c'+substr(body,1);
 if(fault==='script'&&p===cohort.remote+'/watchdog.sh')body=body+'# drift';
 return body;
};
"""
        program=selected.holder_program(context)
        seam='\nholderOnce=function(){\n';self.assertEqual(program.count(seam),1)
        prefixcode=program.split(seam,1)[0]
        self.assertIn('let holderPending=',prefixcode);self.assertIn('let holderChurn;',prefixcode)
        program=program.replace(seam,'\n'+hook+seam,1).replace("import * as fs from 'fs';",'',1)
        return context,(prefix+program).encode()

    def diagnostic_fixture(self,fault,*,processes=6,selected_reference=False,second_sample=False):
        context,program=self.watchdog_fixture('none',processes)
        proc=self.root/('proc-'+str(processes-2));p=proc/'3757'
        (p/'task/3757/fd').mkdir(parents=True)
        value='3757 (fixture) S '+' '.join(['1']+['0']*17+['37570']+['0']*5)
        (p/'stat').write_text(value);(p/'task/3757/stat').write_text(value)
        (p/'task/3757/fd/5').symlink_to('socket:[10100]'if selected_reference else'pipe:[900]')
        hook=r"""
let diagnosticFault=FAULT,diagnosticSecond=SECOND,diagnosticOpens=0,diagnosticRead=fs.readfile,diagnosticLink=fs.readlink;
fs.readfile=(p,n)=>{
 if(holderInSample&&p==='/proc/3757/stat'){
  if(holderPhase==='opening')diagnosticOpens++;
  if(holderPhase===diagnosticFault&&(!diagnosticSecond||diagnosticOpens===2)){forcedError='No such file or directory';return null;}
 }
 return diagnosticRead(p,n);
};
fs.readlink=p=>holderInSample&&diagnosticFault==='fd'&&p==='/proc/3757/task/3757/fd/5'?null:diagnosticLink(p);
""".replace('FAULT',json.dumps(fault)).replace('SECOND',json.dumps(second_sample))
        seam=b'\nholderOnce=function(){\n';self.assertEqual(program.count(seam),1)
        return context,program.replace(seam,hook.encode()+seam,1)

    def diagnostic_failure(self,program):
        code,out,error=self.native(program,['101','1010','10100'])
        self.assertNotEqual(code,0);self.assertFalse(out)
        records=[json.loads(line)for line in error.splitlines()if line.startswith(b'{')]
        diagnostic=[r for r in records if r.get('kind')=='holder census failure context']
        self.assertEqual(len(diagnostic),1)
        row=diagnostic[0];self.assertFalse(row['complete']);self.assertFalse(row['acceptance']);self.assertTrue(row['diagnosticOnly'])
        self.assertEqual(row['attempt'],1)
        self.assertLessEqual(len(encode(row)),4096);self.assertLessEqual(len(error),16384)
        self.assertEqual(records[-1]['kind'],'whole holder observation refused')
        self.assertIn(b'selected holders complete observation refused:',error)
        return row

    def test_native_unknown_closing_stat_retains_opening_identity_and_completed_fd_progress(self):
        unused,program=self.diagnostic_fixture('closing')
        row=self.diagnostic_failure(program);active=row['active']
        self.assertEqual(row['phase'],'closing');self.assertEqual(active['opening'],[3757,1,'37570'])
        self.assertEqual(active['progress'],'closing-process-task')
        self.assertEqual((active['tasksListed'],active['tasksStarted'],active['tasksCompleted']),(1,1,1))
        self.assertEqual(active['taskOpening'],[3757,1,'37570'])
        self.assertEqual((active['fdsListed'],active['fdOpeningReads'],active['fdClosingReads']),(1,1,1))
        self.assertTrue(active['fdDirectoryClosed']);self.assertTrue(active['listedTasksScanned'])
        self.assertFalse(active['selectedReferenceSeen']);self.assertFalse(row['firstSamplePresent'])
        self.assertEqual(row['readFailure'],dict(path='/proc/3757/stat',error='No such file or directory',bodyType=None,bodyBytes=None))

    def test_native_unknown_opening_stat_does_not_fabricate_identity_or_scan_completion(self):
        unused,program=self.diagnostic_fixture('opening')
        row=self.diagnostic_failure(program);active=row['active']
        self.assertEqual(active['pid'],3757);self.assertIsNone(active['opening'])
        self.assertEqual(active['progress'],'opening-process-stat')
        self.assertIsNone(active['tasksListed']);self.assertEqual(active['tasksStarted'],0)
        self.assertIsNone(active['fdsListed']);self.assertFalse(active['listedTasksScanned'])
        self.assertEqual(row['readFailure']['path'],'/proc/3757/stat')

    def test_native_large_failure_summary_is_bounded_and_selected_reference_never_becomes_success(self):
        unused,program=self.diagnostic_fixture('closing',processes=591,selected_reference=True,second_sample=True)
        row=self.diagnostic_failure(program)
        self.assertEqual(row['processCount'],592);self.assertEqual(row['completedCount'],591)
        self.assertEqual(len(row['completedTail']),4);self.assertEqual(row['omittedCompleted'],587)
        self.assertTrue(row['firstSamplePresent']);self.assertEqual(row['firstSampleProcessCount'],592)
        self.assertTrue(row['active']['selectedReferenceSeen'])
        self.assertFalse(row['fullCompletedRowsRetained']);self.assertIsNone(row['completedRowsDigest'])
        self.assertLessEqual(row['counters']['readBytes'],4194304)

    def test_native_fd_failure_retains_partial_progress_without_claiming_a_complete_scan(self):
        unused,program=self.diagnostic_fixture('fd')
        row=self.diagnostic_failure(program);active=row['active']
        self.assertEqual(active['opening'],[3757,1,'37570']);self.assertEqual(active['progress'],'fd-opening-read')
        self.assertEqual(active['fdsListed'],1);self.assertEqual(active['fdOpeningReads'],0)
        self.assertFalse(active['fdDirectoryClosed']);self.assertFalse(active['listedTasksScanned'])
        self.assertEqual(active['tasksCompleted'],0);self.assertIsNone(row['readFailure'])
        self.assertEqual(row['error'],'FD unread')

    def test_native_oversized_failure_detail_is_summarized_without_exceeding_diagnostic_cap(self):
        unused,program=self.diagnostic_fixture('closing')
        program=program.replace(b"forcedError='No such file or directory';return null;",b'forcedError='+json.dumps('x'*6000).encode()+b';return null;')
        row=self.diagnostic_failure(program)
        self.assertEqual(row['active']['opening'],[3757,1,'37570'])
        self.assertGreater(row['omittedDiagnosticBytes'],4096)
        self.assertLessEqual(len(encode(row)),4096)

    def watchdog_value(self,body,context):
        return selected.holder_value(body,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context)

    def test_native_authenticated_holder_observation_keeps_complete_original_two_samples(self):
        context,program=self.watchdog_fixture();code,out,error=self.native(program,['101','1010','10100'])
        self.assertEqual(code,0,error[:4096]);self.assertEqual(error,b'');self.assertEqual(out.count(b'\n'),1)
        value=self.watchdog_value(out,context);self.assertEqual(value['observation']['attempts'],1);self.assertEqual(value['observation']['failures'],[])
        self.assertEqual(len(value['identities']),6);self.assertEqual(value['observation']['child'],[301,300,'3010'])
        self.assertFalse(value['continuousAbsenceQualified']);self.assertGreater(value['observation']['authenticationCounts']['statAndTextReads'],0)
        with self.assertRaises(ValueError):selected.holder_value(out,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)

    def test_native_591_holder_watchdog_retry_keeps_whole_budget_and_default_receipt_fence(self):
        context,program=self.watchdog_fixture('closing',processes=591)
        self.assertIn(b'let holderReadCap=8388608;',program)
        code,out,error=self.native(program,['101','1010','10100'])
        self.assertEqual(code,0,error[:4096]);value=self.watchdog_value(out,context)
        self.assertEqual(value['observation']['attempts'],2)
        self.assertGreater(value['readBytes'],selected.HOLDER_READ_BYTES)
        self.assertLessEqual(value['readBytes'],selected.HOLDER_WATCHDOG_READ_BYTES)
        self.assertLessEqual(value['observation']['successCounts']['readBytes'],selected.HOLDER_READ_BYTES)
        base={k:v for k,v in value.items() if k!='observation'}
        with self.assertRaises(ValueError):selected.holder_value(encode(base),boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)
        for cap in (selected.HOLDER_WATCHDOG_READ_BYTES+1,True):
            bad=copy.deepcopy(value);bad['readBytes']=cap
            with self.assertRaises(ValueError):self.watchdog_value(encode(bad),context)

    def test_native_holder_intake_exact_phase_boundaries_preserve_small_output(self):
        prefix=selected.HOLDERS[:selected.HOLDERS.index('function sample()')]
        path=self.root/'one-byte';path.write_bytes(b'x')
        for cap in (selected.HOLDER_READ_BYTES,selected.HOLDER_WATCHDOG_READ_BYTES):
            program=prefix.replace('let holderReadCap=2097152;',f'let holderReadCap={cap};',1)
            for extra in (0,1):
                body=program+f'bytes={cap-1+extra};text('+json.dumps(str(path))+",1);printf('%J\\n',{bytes:bytes});"
                code,out,error=self.native(body.encode(),[])
                if extra:self.assertNotEqual(code,0);self.assertEqual(out,b'');self.assertIn(b'read bytes cap',error)
                else:self.assertEqual(code,0,error);self.assertEqual(json.loads(out),dict(bytes=cap))

    def test_native_known_initial_or_closing_stat_disappearance_reacquires_whole_observation_once(self):
        for phase in ('opening','closing'):
            with self.subTest(phase=phase):
                # Each fixed proc fixture is independent, including its native error channel.
                old=self.root;self.root=old/phase;self.root.mkdir()
                try:
                    context,program=self.watchdog_fixture(phase);code,out,error=self.native(program,['101','1010','10100'])
                    self.assertEqual(code,0,error[:4096]);self.assertEqual(error,b'');self.assertEqual(out.count(b'\n'),1)
                    value=self.watchdog_value(out,context);proof=value['observation'];self.assertEqual(proof['attempts'],2)
                    self.assertIsNone(proof['child']);self.assertEqual(len(value['identities']),5)
                    failure=proof['failures'][0];self.assertEqual(failure['phase'],phase);self.assertEqual(failure['path'],'/proc/301/stat')
                    self.assertEqual(failure['identity'],[301,300,'3010']);self.assertEqual(failure['readError'],'No such file or directory')
                    self.assertIn('301',failure['processes']);self.assertGreater(proof['failedCounts']['statAndTextReads'],0)
                    self.assertGreater(value['statAndTextReads'],proof['successCounts']['statAndTextReads'])
                    bad=copy.deepcopy(value);bad['observation']['attempts']=3
                    with self.assertRaises(ValueError):self.watchdog_value(encode(bad),context)
                finally:self.root=old

    def test_native_holder_unknown_target_permission_fd_task_malformed_and_authentication_fail_closed(self):
        expected={'unknown':b'prospective watchdog child epoch/argv/UID/exe','unknown-stat':b'read /proc/202/stat','target':b'read /proc/101/stat','permission':b'read /proc/301/stat errno=Permission denied','fd':b'FD unread','task':b'read /proc/301/task/999/stat','malformed':b'stat PID','oversized':b'read /proc/301/stat','wd-epoch':b'watchdog epoch/argv/UID','target-epoch':b'target epoch/task','unknown-membership':b'unrelated failed-observation process membership drift','child-argv':b'prospective watchdog child epoch/argv/UID/exe','owner-token':b'watchdog full pinned body','script':b'/watchdog.sh','root-mode':b'watchdog root','staged-identity':b'watchdog staged metadata'}
        for fault,cause in expected.items():
            with self.subTest(fault=fault):
                old=self.root;self.root=old/fault;self.root.mkdir()
                try:
                    context,program=self.watchdog_fixture(fault);code,out,error=self.native(program,['101','1010','10100'])
                    self.assertNotEqual(code,0);self.assertFalse(out);self.assertIn(b'selected holders',error);self.assertIn(cause,error)
                    if fault!='root-mode':self.assertNotIn(b'selected holders watchdog root',error)
                finally:self.root=old

    def test_native_second_churn_and_original_cumulative_caps_never_publish_partial_success(self):
        for fault in ('second-churn','total-cap','read-cap','fd-cap','task-cap'):
            with self.subTest(fault=fault):
                old=self.root;self.root=old/fault;self.root.mkdir()
                try:
                    context,program=self.watchdog_fixture(fault);code,out,error=self.native(program,['101','1010','10100'])
                    self.assertNotEqual(code,0);self.assertFalse(out)
                    if fault=='second-churn':
                        self.assertLessEqual(len(error),16384)
                        lines=error.splitlines();self.assertGreaterEqual(len(lines),2)
                        terminal=json.loads(lines[0]);self.assertLessEqual(len(lines[0]),8192)
                        self.assertEqual(terminal['kind'],'whole holder observation refused')
                        self.assertEqual(terminal['attempt'],2);self.assertEqual(terminal['failureCount'],1)
                        self.assertTrue(terminal['pendingPresent']);self.assertFalse(terminal['fullCensusRetained'])
                        self.assertIsNone(terminal['completedRowsDigest']);self.assertEqual(len(terminal['summaries']),2)
                        self.assertEqual([r['identity'][0] for r in terminal['summaries']],[301,302])
                        self.assertTrue(all(r['fullCensusRetained'] is False for r in terminal['summaries']))
                        self.assertFalse(any(line.lstrip().startswith(b'{') for line in lines[1:]))
                        self.assertTrue(lines[1].startswith(b'selected holders complete observation refused:'))
                    else:
                        cause={'total-cap':b'read bytes/count cap','read-cap':b'read bytes/count cap','fd-cap':b'FD read cap','task-cap':b'task cap'}[fault]
                        self.assertIn(cause,error)
                    self.assertNotIn(b'selected holders watchdog root',error)
                finally:self.root=old

    def test_real_prepare_chain_issues_context_before_source_staging_without_ready_or_up(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import notify_source_capture as source
        import notify_ordinary_owner as owner_module
        import notify_ordinary_receivers as receivers
        import notify_ordinary_capture as capture_module
        import notify_p2_capture as p2_module
        context,program=self.watchdog_fixture('opening');events=[]
        current=owner_module.OrdinaryOwner.__new__(owner_module.OrdinaryOwner)
        current.before={'bootId':context['bootId']};current.lease=object();current.row={};current.vm=SimpleNamespace(out=self.root,profile={'host':'127.0.0.1','port':2223},remote=context['remote'].removesuffix('-receiver-witness'))
        current.guard=lambda:None;current.check=lambda label:events.append(label);current.raw_baseline={'processes':{'same':'fixture'}}
        lifecycle=receivers.ReceiverLifecycle.__new__(receivers.ReceiverLifecycle);lifecycle.parent=current.vm;lifecycle.vm=SimpleNamespace(profile=current.vm.profile,remote=current.vm.remote)
        lifecycle.io=owner_module.OrdinaryOwner.__new__(owner_module.OrdinaryOwner);lifecycle.io.lease=current.lease;lifecycle.io.run_id=context['owner']
        lifecycle.remote=context['remote'];lifecycle.owner=context['owner'];lifecycle.boot=context['bootId'];lifecycle.applied=True;lifecycle.armed=True;lifecycle.staging_complete=True;lifecycle.actor_started=True
        lifecycle.report={'watchdog':dict(armed=True,stopped=False,seconds=1800,ack='300 3000')};lifecycle.directory=context['directory'];lifecycle.staged_pins={'owner':context['ownerPin'],'watchdog.sh':context['scriptPin']};lifecycle.parts={'watchdog.sh':context['script']};lifecycle.script_pins={'watchdog.sh':context['scriptPin']['sha256']}
        lifecycle.diagnostic_raw={'processes':{'same':'fixture'}};lifecycle.run_script=lambda name:events.append(name);lifecycle.statuses=lambda:{'all':{'state':'prepared'}}
        outer=receivers.ReceiverCollector.__new__(receivers.ReceiverCollector);p2=p2_module.OrdinaryP2Capture.__new__(p2_module.OrdinaryP2Capture);inner=capture_module.OrdinaryCapture.__new__(capture_module.OrdinaryCapture)
        item=source.SourceCapture.__new__(source.SourceCapture);item.owner=current;item.remote=current.vm.remote+'-source-witness';item.pid=101;item.row={'holderFences':[]};item.selected_socket_ledger=True;item.attempted=False;item.prepared=False;item.closed=False;item.finished=False
        item.census=lambda label:dict(bootId=context['bootId'],pid=101,startTicks='1010',socketInode='10100');item.runtime_census=lambda label:{};item.save=lambda:None
        outer.owner=p2.owner=inner.owner=current;outer.lifecycle=lifecycle;outer.inner=p2;p2.inner=inner;current.collector=outer;lifecycle.collector=outer
        for value in (outer,p2,inner):value.attempted=False;value.prepared=False;value.closed=False;value.finished=False;value.row={};value.save=lambda:None
        p2.remote=current.vm.remote+'-p2-witness';p2.body=b'fixture';p2.tracer=None;p2.created=False;p2.staged=None;p2.command=lambda *a,**k:events.append('p2-stage');p2.metadata=lambda label:{'fixed':'fixture'}
        inner.fork_diagnostic=True;inner.selected_socket_ledger=True;inner.tracer_path='fixture'
        def command(label,argv,data=b'',**kwargs):
            events.append(label)
            if label=='holders-opening':
                self.assertEqual(data,selected.holder_program(context).encode())
                code,out,error=self.native(program,argv[-3:]);self.assertEqual(code,0,error[:4096]);return out
            raise ValueError('fixture stop before source staging')
        item.command=command
        endpoint=dict(pid=101,fd=5,libubus_path='/lib/libubus.so',socketInode='10100')
        with patch.object(capture_module,'discover',return_value=({},endpoint)),patch.object(source,'SourceCapture',return_value=item):
            with self.assertRaisesRegex(ValueError,'fixture stop before source staging'):outer.prepare()
        self.assertEqual(item.row['holderWatchdogContext'],context);self.assertEqual(item.row['holderFences'][0]['value']['observation']['attempts'],2)
        self.assertIn('holders-opening',events);self.assertNotIn('arm',events);self.assertNotIn('driver-up',events)
        self.assertFalse(outer.prepared);self.assertFalse(p2.prepared);self.assertFalse(inner.prepared)


    def portable_watchdog_fixture(self,capability='absent',fault='none'):
        """Real ucode/fs over fixed proc files; no guest or kernel capability claim."""
        import shutil
        context,program=self.watchdog_fixture('none');proc=self.root/'proc-4'
        children=proc/'300/task/300/children'
        if capability=='absent':children.unlink()
        if fault=='empty':
            shutil.rmtree(proc/'301')
            if children.exists():children.write_text('')
        if fault=='malformed':children.write_text('not-a-pid ')
        if fault=='overcap':children.write_text('301 '*65)
        if fault=='hidden-child':
            for path in (proc/'200/stat',proc/'200/task/200/stat'):
                path.write_text(path.read_text().replace('(fixture) S 0 ','(fixture) S 300 ',1))
        if fault=='foreign-child':(proc/'301/cmdline').write_bytes(b'not-sleep\0' + b'1\0')
        if fault=='task-parent':
            path=proc/'200/task/200/stat';path.write_text(path.read_text().replace('(fixture) S 0 ','(fixture) S 300 ',1))
        hook=r'''
let portableFault=FAULT,portableNames=0,portableStats=0,portableMeta=0;
let portableLsdir=fs.lsdir,portableRead=fs.readfile,portableLstat=fs.lstat;
fs.lsdir=p=>{let rows=portableLsdir(p);if(p==='/proc'){
 portableNames++;
 if(portableFault==='membership'&&portableNames===2)rows=filter(rows,n=>n!=='200');
 if(portableFault==='name-cap')for(let i=1000;i<2025;i++)push(rows,''+i);
 if(portableFault==='read-cap')reads=32768;
 if(portableFault==='byte-cap')bytes=holderReadCap;
 }return rows;};
fs.lstat=p=>{if(p==='/proc/300/task/300/children'){
 portableMeta++;
 if(portableFault==='permission-stat'){forcedError='Permission denied';return null;}
 if(portableFault==='capability-drift'&&portableMeta>=3)return actual.lstat(redirect('/proc/300/status'));
 }return portableLstat(p);};
fs.readfile=(p,n)=>{
 if(p==='/proc/300/task/300/children'){
  if(portableFault==='permission-read'){forcedError='Permission denied';return null;}
  if(portableFault==='mixed'){forcedError=null;return '';}
 }
 let value=portableRead(p,n);
 if(p==='/proc/301/stat'&&portableFault==='epoch'&&++portableStats>2)value=replace(value,' 3010 ',' 3011 ');
 return value;
};
'''.replace('FAULT',json.dumps(fault))
        seam='\nholderOnce=function(){\n';self.assertEqual(program.count(seam.encode()),1)
        return context,program.replace(seam.encode(),('\n'+hook+seam).encode(),1)

    def test_native_children_portability_present_absent_and_proved_empty_sets(self):
        for capability in ('present','absent'):
            for fault in ('none','empty'):
                with self.subTest(capability=capability,fault=fault),tempfile.TemporaryDirectory() as directory:
                    old=self.root;self.root=pathlib.Path(directory)
                    try:
                        context,program=self.portable_watchdog_fixture(capability,fault)
                        code,out,error=self.native(program,['101','1010','10100']);self.assertEqual(code,0,error[:4096])
                        value=self.watchdog_value(out,context);proof=value['observation']
                        self.assertEqual(proof['attempts'],1);self.assertEqual(proof['failures'],[])
                        self.assertEqual(proof['child'],None if fault=='empty' else [301,300,'3010'])
                        self.assertEqual([v[:3]for v in value['identities']if v[1]==300],[] if fault=='empty' else [[301,300,'3010']])
                        self.assertGreater(proof['authenticationCounts']['statAndTextReads'],0)
                        self.assertLessEqual(value['readBytes'],524288);self.assertLessEqual(value['statAndTextReads'],10000)
                        self.assertEqual(value['taskReads'],proof['successCounts']['taskReads'])
                    finally:self.root=old

    def test_native_children_portability_capability_errors_never_become_empty(self):
        cases=(('present','malformed',b'watchdog direct child set'),('present','overcap',b'read /proc/300/task/300/children'),
            ('absent','permission-stat',b'children capability unread'),('present','permission-read',b'Permission denied'),
            ('absent','mixed',b'children capability unread'),('absent','capability-drift',b'children capability drift'))
        for capability,fault,cause in cases:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                old=self.root;self.root=pathlib.Path(directory)
                try:
                    context,program=self.portable_watchdog_fixture(capability,fault)
                    code,out,error=self.native(program,['101','1010','10100']);self.assertNotEqual(code,0);self.assertFalse(out);self.assertIn(cause,error)
                finally:self.root=old

    def test_native_children_portability_full_census_rejects_hidden_or_foreign_child(self):
        for capability in ('present','absent'):
            for fault,cause in (('hidden-child',b'watchdog direct child set'),('foreign-child',b'prospective watchdog child epoch/argv/UID/exe')):
                with self.subTest(capability=capability,fault=fault),tempfile.TemporaryDirectory() as directory:
                    old=self.root;self.root=pathlib.Path(directory)
                    try:
                        context,program=self.portable_watchdog_fixture(capability,fault)
                        code,out,error=self.native(program,['101','1010','10100']);self.assertNotEqual(code,0);self.assertFalse(out);self.assertIn(cause,error)
                    finally:self.root=old

    def test_native_children_portability_membership_epoch_and_task_drift_refuse(self):
        for fault,cause in (('membership',b'watchdog child census membership drift'),('epoch',b'watchdog child census epoch drift'),('task-parent',b'task PPID')):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                old=self.root;self.root=pathlib.Path(directory)
                try:
                    context,program=self.portable_watchdog_fixture('absent',fault)
                    code,out,error=self.native(program,['101','1010','10100']);self.assertNotEqual(code,0);self.assertFalse(out);self.assertIn(cause,error)
                finally:self.root=old

    def test_native_children_portability_original_cumulative_read_and_name_caps_refuse(self):
        for fault,cause in (('read-cap',b'read bytes/count cap'),('byte-cap',b'read bytes/count cap'),('name-cap',b'name cap')):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                old=self.root;self.root=pathlib.Path(directory)
                try:
                    context,program=self.portable_watchdog_fixture('absent',fault)
                    code,out,error=self.native(program,['101','1010','10100']);self.assertNotEqual(code,0);self.assertFalse(out);self.assertIn(cause,error)
                finally:self.root=old

    def test_children_portability_consumer_rejects_unlisted_child_in_complete_census(self):
        context,program=self.portable_watchdog_fixture('absent')
        code,out,error=self.native(program,['101','1010','10100']);self.assertEqual(code,0,error[:4096])
        value=self.watchdog_value(out,context)
        value['observation']['child']=None
        with self.assertRaisesRegex(ValueError,'direct child set'):self.watchdog_value(encode(value),context)


# Bytes from a CLOSED failed native run; local paths are replaced by same-length neutral placeholders.
# This fixture replays formatter semantics and never invents holder/native proof.
REAL_NATIVE_11023 = {'trace': {'bytes': 11023, 'sha256': '2844db0bc080fa12461e4b8530eadfd71c0b8d0e9cf7fe3adfd6d2dea3764978', 'base64': 'MyAgICAgMTc5MTYzNzI3Ni40MDcwNDEgLS0tIHN0b3BwZWQgYnkgU0lHU1RPUCAtLS0KMyAgICAgMTc5MTYzNzI3Ni40MTczMDcgLS0tIFNJR0NPTlQge3NpX3NpZ25vPVNJR0NPTlQsIHNpX2NvZGU9U0lfVVNFUiwgc2lfcGlkPTIsIHNpX3VpZD0wfSAtLS0KMyAgICAgMTc5MTYzNzI3Ni40MTczNTMgc2VuZG1zZygzPFVOSVgtU1RSRUFNOls0Njc3ODgxNC0+NDY3Nzg4MTVdPiwge21zZ19uYW1lPU5VTEwsIG1zZ19uYW1lbGVuPTAsIG1zZ19pb3Y9W3tpb3ZfYmFzZT0iXHgwMFx4MGFceDEyXHgzNFx4MDFceDAyXHgwM1x4MDQiLCBpb3ZfbGVuPTh9LCB7aW92X2Jhc2U9Ilx4MDBceDAwXHgwMFx4NTBceDAzXHgwMFx4MDBceDA4XHgwMFx4MDBceDAwXHg0Mlx4MDRceDAwXHgwMFx4MTNceDY5XHg2ZVx4NzRceDY1XHg3Mlx4NjZceDYxXHg2M1x4NjVceDJlXHg2NFx4NmZceDc3XHg2ZVx4MDBceDAwXHgwN1x4MDBceDAwXHgyOFx4ODNceDAwXHgwMFx4MTRceDAwXHgwOVx4NjlceDZlXHg3NFx4NjVceDcyXHg2Nlx4NjFceDYzXHg2NVx4MDBceDc3XHg2MVx4NmVceDAwXHg4N1x4MDBceDAwXHgwZFx4MDBceDAyXHg3NVx4NzBceDAwXHgwMFx4MDBceDAwXHgwMFx4MDBceDAwXHgwMFx4MGFceDAwXHgwMFx4MDVceDAxXHgwMFx4MDBceDAwIiwgaW92X2xlbj04MH1dLCBtc2dfaW92bGVuPTIsIG1zZ19jb250cm9sbGVuPTAsIG1zZ19mbGFncz0wfSwgMCkgPSA4OCA8MC4wMDAwMTQ+CjMgICAgIDE3OTE2MzcyNzYuNDI4MjExIGdldHNvY2tuYW1lKDU8VU5JWC1TVFJFQU06WzQ2Nzc4ODE0LT40Njc3ODgxNV0+LCB7c2FfZmFtaWx5PUFGX1VOSVh9LCBbMTI4ID0+IDJdKSA9IDAgPDAuMDAwMDAzPgozICAgICAxNzkxNjM3Mjc2LjQyODI0NCBnZXRzb2Nrb3B0KDU8VU5JWC1TVFJFQU06WzQ2Nzc4ODE0LT40Njc3ODgxNV0+LCBTT0xfU09DS0VULCBTT19UWVBFLCBbMV0sIFs0XSkgPSAwIDwwLjAwMDAwMz4KMyAgICAgMTc5MTYzNzI3Ni40MjgyNjMgZ2V0c29ja29wdCg1PFVOSVgtU1RSRUFNOls0Njc3ODgxNC0+NDY3Nzg4MTVdPiwgU09MX1NPQ0tFVCwgU09fUFJPVE9DT0wsIFswXSwgWzRdKSA9IDAgPDAuMDAwMDAyPgozICAgICAxNzkxNjM3Mjc2LjQyODI4MyBzZW5kbXNnKDU8VU5JWC1TVFJFQU06WzQ2Nzc4ODE0LT40Njc3ODgxNV0+LCB7bXNnX25hbWU9TlVMTCwgbXNnX25hbWVsZW49MCwgbXNnX2lvdj1be2lvdl9iYXNlPSJceDAwXHgwYVx4MTJceDM0XHgwMVx4MDJceDAzXHgwNCIsIGlvdl9sZW49OH0sIHtpb3ZfYmFzZT0iXHgwMFx4MDBceDAwXHg1MFx4MDNceDAwXHgwMFx4MDhceDAwXHgwMFx4MDBceDQyXHgwNFx4MDBceDAwXHgxM1x4NjlceDZlXHg3NFx4NjVceDcyXHg2Nlx4NjFceDYzXHg2NVx4MmVceDY0XHg2Zlx4NzdceDZlXHgwMFx4MDBceDA3XHgwMFx4MDBceDI4XHg4M1x4MDBceDAwXHgxNFx4MDBceDA5XHg2OVx4NmVceDc0XHg2NVx4NzJceDY2XHg2MVx4NjNceDY1XHgwMFx4NzdceDYxXHg2ZVx4MDBceDg3XHgwMFx4MDBceDBkXHgwMFx4MDJceDc1XHg3MFx4MDBceDAwXHgwMFx4MDBceDAwXHgwMFx4MDBceDAwXHgwYVx4MDBceDAwXHgwNVx4MDFceDAwXHgwMFx4MDAiLCBpb3ZfbGVuPTgwfV0sIG1zZ19pb3ZsZW49MiwgbXNnX2NvbnRyb2xsZW49MCwgbXNnX2ZsYWdzPTB9LCAwKSA9IDg4IDwwLjAwMDAwND4KMyAgICAgMTc5MTYzNzI3Ni40MjgzMTEgd3JpdGUoNzxceDcwXHg2OVx4NzBceDY1XHgzYVx4NWJceDM0XHgzNlx4MzdceDM3XHgzOFx4MzhceDMxXHgzNlx4NWQ+LCAiXHg3NVx4NmVceDcyXHg2NVx4NmNceDYxXHg3NFx4NjVceDY0XHgyZFx4NzBceDY5XHg3MFx4NjUiLCAxNCkgPSAxNCA8MC4wMDAwMDQ+CjMgICAgIDE3OTE2MzcyNzYuNDI4MzQ1IHJlY3Zmcm9tKDQ8VU5JWC1TVFJFQU06WzQ2Nzc4ODE1LT40Njc3ODgxNF0+LCAiXHgwMFx4MGFceDEyXHgzNFx4MDFceDAyXHgwM1x4MDRceDAwXHgwMFx4MDBceDUwXHgwM1x4MDBceDAwXHgwOFx4MDBceDAwXHgwMFx4NDJceDA0XHgwMFx4MDBceDEzXHg2OVx4NmVceDc0XHg2NVx4NzJceDY2XHg2MVx4NjNceDY1XHgyZVx4NjRceDZmXHg3N1x4NmVceDAwXHgwMFx4MDdceDAwXHgwMFx4MjhceDgzXHgwMFx4MDBceDE0XHgwMFx4MDlceDY5XHg2ZVx4NzRceDY1XHg3Mlx4NjZceDYxXHg2M1x4NjVceDAwXHg3N1x4NjFceDZlXHgwMFx4ODdceDAwXHgwMFx4MGRceDAwXHgwMlx4NzVceDcwXHgwMFx4MDBceDAwXHgwMFx4MDBceDAwXHgwMFx4MDBceDBhXHgwMFx4MDBceDA1XHgwMVx4MDBceDAwXHgwMFx4MDBceDBhXHgxMlx4MzRceDAxXHgwMlx4MDNceDA0XHgwMFx4MDBceDAwXHg1MFx4MDNceDAwXHgwMFx4MDhceDAwXHgwMFx4MDBceDQyXHgwNFx4MDBceDAwXHgxM1x4NjlceDZlXHg3NFx4NjVceDcyXHg2Nlx4NjFceDYzXHg2NVx4MmVceDY0XHg2Zlx4NzdceDZlXHgwMFx4MDBceDA3XHgwMFx4MDBceDI4XHg4M1x4MDBceDAwXHgxNFx4MDBceDA5XHg2OVx4NmVceDc0XHg2NVx4NzJceDY2XHg2MVx4NjNceDY1XHgwMFx4NzdceDYxXHg2ZVx4MDBceDg3XHgwMFx4MDBceDBkXHgwMFx4MDJceDc1XHg3MFx4MDBceDAwXHgwMFx4MDBceDAwXHgwMFx4MDBceDAwXHgwYVx4MDBceDAwXHgwNVx4MDFceDAwXHgwMFx4MDAiLCAxNzYsIDAsIE5VTEwsIE5VTEwpID0gMTc2IDwwLjAwMDAwND4KMyAgICAgMTc5MTYzNzI3Ni40Mjg0Nzggb3BlbmF0KEFUX0ZEQ1dEPFx4MmZceDczXHg3Mlx4NzZceDJmXHg2Mlx4NmRceDJkXHg3Mlx4NjlceDY3XHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZFx4NjZceDZmXHg3Mlx4NmJceDJkXHg2ZVx4NjFceDc0XHg2OVx4NzZceDY1XHgyZFx4NzBceDcyXHg2NVx4NzBceDJkXHg3MFx4NmNceDYxXHg2M1x4NjVceDY4XHg2Zlx4NmNceDY0XHg2NVx4NzJceDJkXHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDc4XHg3OFx4NzhceDJmXHg2M1x4NjFceDZlXHg2NFx4NjlceDY0XHg2MVx4NzRceDY1XHgyZFx4NjZceDY5XHg2ZVx4NjFceDZjXHgyZlx4NzNceDZmXHg3NVx4NzJceDYzXHg2NT4sICJceDJmXHg3Nlx4NjFceDcyXHgyZlx4NzRceDZkXHg3MFx4MmZceDYyXHg2ZFx4MmRceDcyXHg2OVx4NjdceDJkXHg3M1x4NjNceDcyXHg2MVx4NzRceDYzXHg2OFx4MmRceDMwXHgzMVx4MmZceDczXHgzNVx4MzBceDMwXHgyZFx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHg2Nlx4NmZceDcyXHg2Ylx4MmRceDZlXHg2MVx4NzRceDY5XHg3Nlx4NjVceDMxXHgzMFx4NzZceDMxXHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDczXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZFx4NjZceDZmXHg3Mlx4NmJceDJkXHg3Nlx4MzFceDJmXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDJmXHg2Nlx4NjlceDc4XHg3NFx4NzVceDcyXHg2NVx4MmRceDY2XHg2OVx4NmVceDY5XHg3M1x4NjhceDJlXHg2YVx4NzNceDZmXHg2ZSIsIE9fV1JPTkxZfE9fQ1JFQVR8T19UUlVOQ3xPX0NMT0VYRUMsIDA2NjYpID0gMTI8XHgyZlx4NzZceDYxXHg3Mlx4MmZceDc0XHg2ZFx4NzBceDJmXHg2Mlx4NmRceDJkXHg3Mlx4NjlceDY3XHgyZFx4NzNceDYzXHg3Mlx4NjFceDc0XHg2M1x4NjhceDJkXHgzMFx4MzFceDJmXHg3M1x4MzVceDMwXHgzMFx4MmRceDczXHg2NVx4NmNceDY1XHg2M1x4NzRceDY1XHg2NFx4NjZceDZmXHg3Mlx4NmJceDJkXHg2ZVx4NjFceDc0XHg2OVx4NzZceDY1XHgzMVx4MzBceDc2XHgzMVx4MmZceDY2XHg2OVx4NzhceDc0XHg3NVx4NzJceDY1XHg3M1x4MmZceDczXHg2NVx4NmNceDY1XHg2M1x4NzRceDY1XHg2NFx4MmRceDY2XHg2Zlx4NzJceDZiXHgyZFx4NzZceDMxXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDJkXHg2Nlx4NjlceDZlXHg2OVx4NzNceDY4XHgyZVx4NmFceDczXHg2Zlx4NmU+IDwwLjAwMDAyND4KMyAgICAgMTc5MTYzNzI3Ni40Mjg1NDAgZnN0YXQoMTI8XHgyZlx4NzZceDYxXHg3Mlx4MmZceDc0XHg2ZFx4NzBceDJmXHg2Mlx4NmRceDJkXHg3Mlx4NjlceDY3XHgyZFx4NzNceDYzXHg3Mlx4NjFceDc0XHg2M1x4NjhceDJkXHgzMFx4MzFceDJmXHg3M1x4MzVceDMwXHgzMFx4MmRceDczXHg2NVx4NmNceDY1XHg2M1x4NzRceDY1XHg2NFx4NjZceDZmXHg3Mlx4NmJceDJkXHg2ZVx4NjFceDc0XHg2OVx4NzZceDY1XHgzMVx4MzBceDc2XHgzMVx4MmZceDY2XHg2OVx4NzhceDc0XHg3NVx4NzJceDY1XHg3M1x4MmZceDczXHg2NVx4NmNceDY1XHg2M1x4NzRceDY1XHg2NFx4MmRceDY2XHg2Zlx4NzJceDZiXHgyZFx4NzZceDMxXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDJkXHg2Nlx4NjlceDZlXHg2OVx4NzNceDY4XHgyZVx4NmFceDczXHg2Zlx4NmU+LCB7c3RfZGV2PW1ha2VkZXYoMHg4LCAweDYwKSwgc3RfaW5vPTM0NDE0OCwgc3RfbW9kZT1TX0lGUkVHfDA2NDQsIHN0X25saW5rPTEsIHN0X3VpZD0wLCBzdF9naWQ9MCwgc3RfYmxrc2l6ZT00MDk2LCBzdF9ibG9ja3M9MCwgc3Rfc2l6ZT0wLCBzdF9hdGltZT0xNzkxNjM3Mjc2IC8qIDIwMjYtMTAtMTBUMjA6MDE6MTYuNDI3MjgxNjU1KzA3MDAgKi8sIHN0X2F0aW1lX25zZWM9NDI3MjgxNjU1LCBzdF9tdGltZT0xNzkxNjM3Mjc2IC8qIDIwMjYtMTAtMTBUMjA6MDE6MTYuNDI3MjgxNjU1KzA3MDAgKi8sIHN0X210aW1lX25zZWM9NDI3MjgxNjU1LCBzdF9jdGltZT0xNzkxNjM3Mjc2IC8qIDIwMjYtMTAtMTBUMjA6MDE6MTYuNDI3MjgxNjU1KzA3MDAgKi8sIHN0X2N0aW1lX25zZWM9NDI3MjgxNjU1fSkgPSAwIDwwLjAwMDAwMj4KMyAgICAgMTc5MTYzNzI3Ni40Mjg1NzEgaW9jdGwoMTI8XHgyZlx4NzZceDYxXHg3Mlx4MmZceDc0XHg2ZFx4NzBceDJmXHg2Mlx4NmRceDJkXHg3Mlx4NjlceDY3XHgyZFx4NzNceDYzXHg3Mlx4NjFceDc0XHg2M1x4NjhceDJkXHgzMFx4MzFceDJmXHg3M1x4MzVceDMwXHgzMFx4MmRceDczXHg2NVx4NmNceDY1XHg2M1x4NzRceDY1XHg2NFx4NjZceDZmXHg3Mlx4NmJceDJkXHg2ZVx4NjFceDc0XHg2OVx4NzZceDY1XHgzMVx4MzBceDc2XHgzMVx4MmZceDY2XHg2OVx4NzhceDc0XHg3NVx4NzJceDY1XHg3M1x4MmZceDczXHg2NVx4NmNceDY1XHg2M1x4NzRceDY1XHg2NFx4MmRceDY2XHg2Zlx4NzJceDZiXHgyZFx4NzZceDMxXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDJkXHg2Nlx4NjlceDZlXHg2OVx4NzNceDY4XHgyZVx4NmFceDczXHg2Zlx4NmU+LCBUQ0dFVFMyLCAweDdmZmQyYzRiODgxMCkgPSAtMSBFTk9UVFkgKE5vdCBhIHR0eSkgPDAuMDAwMDAzPgozICAgICAxNzkxNjM3Mjc2LjQyODU5MyBsc2VlaygxMjxceDJmXHg3Nlx4NjFceDcyXHgyZlx4NzRceDZkXHg3MFx4MmZceDYyXHg2ZFx4MmRceDcyXHg2OVx4NjdceDJkXHg3M1x4NjNceDcyXHg2MVx4NzRceDYzXHg2OFx4MmRceDMwXHgzMVx4MmZceDczXHgzNVx4MzBceDMwXHgyZFx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHg2Nlx4NmZceDcyXHg2Ylx4MmRceDZlXHg2MVx4NzRceDY5XHg3Nlx4NjVceDMxXHgzMFx4NzZceDMxXHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDczXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZFx4NjZceDZmXHg3Mlx4NmJceDJkXHg3Nlx4MzFceDJmXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDJmXHg2Nlx4NjlceDc4XHg3NFx4NzVceDcyXHg2NVx4MmRceDY2XHg2OVx4NmVceDY5XHg3M1x4NjhceDJlXHg2YVx4NzNceDZmXHg2ZT4sIDAsIFNFRUtfQ1VSKSA9IDAgPDAuMDAwMDAyPgozICAgICAxNzkxNjM3Mjc2LjQyODYxOCBsc2VlaygxMjxceDJmXHg3Nlx4NjFceDcyXHgyZlx4NzRceDZkXHg3MFx4MmZceDYyXHg2ZFx4MmRceDcyXHg2OVx4NjdceDJkXHg3M1x4NjNceDcyXHg2MVx4NzRceDYzXHg2OFx4MmRceDMwXHgzMVx4MmZceDczXHgzNVx4MzBceDMwXHgyZFx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHg2Nlx4NmZceDcyXHg2Ylx4MmRceDZlXHg2MVx4NzRceDY5XHg3Nlx4NjVceDMxXHgzMFx4NzZceDMxXHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDczXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZFx4NjZceDZmXHg3Mlx4NmJceDJkXHg3Nlx4MzFceDJmXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDJmXHg2Nlx4NjlceDc4XHg3NFx4NzVceDcyXHg2NVx4MmRceDY2XHg2OVx4NmVceDY5XHg3M1x4NjhceDJlXHg2YVx4NzNceDZmXHg2ZT4sIDAsIFNFRUtfQ1VSKSA9IDAgPDAuMDAwMDAyPgozICAgICAxNzkxNjM3Mjc2LjQyODYzNSB3cml0ZSgxMjxceDJmXHg3Nlx4NjFceDcyXHgyZlx4NzRceDZkXHg3MFx4MmZceDYyXHg2ZFx4MmRceDcyXHg2OVx4NjdceDJkXHg3M1x4NjNceDcyXHg2MVx4NzRceDYzXHg2OFx4MmRceDMwXHgzMVx4MmZceDczXHgzNVx4MzBceDMwXHgyZFx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHg2Nlx4NmZceDcyXHg2Ylx4MmRceDZlXHg2MVx4NzRceDY5XHg3Nlx4NjVceDMxXHgzMFx4NzZceDMxXHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDczXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZFx4NjZceDZmXHg3Mlx4NmJceDJkXHg3Nlx4MzFceDJmXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDJmXHg2Nlx4NjlceDc4XHg3NFx4NzVceDcyXHg2NVx4MmRceDY2XHg2OVx4NmVceDY5XHg3M1x4NjhceDJlXHg2YVx4NzNceDZmXHg2ZT4sICJceDdiXHgyMlx4NzJceDZmXHg2Zlx4NzRceDUwXHg2OVx4NjRceDIyXHgzYVx4MjBceDMzXHgyY1x4MjBceDIyXHg3Mlx4NmZceDZmXHg3NFx4NDVceDcwXHg2Zlx4NjNceDY4XHgyMlx4M2FceDIwXHg3Ylx4MjJceDcwXHg2OVx4NjRceDIyXHgzYVx4MjBceDMzXHgyY1x4MjBceDIyXHg3M1x4NzRceDYxXHg3Mlx4NzRceDU0XHg2OVx4NjNceDZiXHg3M1x4MjJceDNhXHgyMFx4MjJceDM5XHgzNVx4MzlceDM0XHgzNlx4MzhceDM2XHgyMlx4MmNceDIwXHgyMlx4NzBceDYxXHg3Mlx4NjVceDZlXHg3NFx4NTBceDY5XHg2NFx4MjJceDNhXHgyMFx4MzJceDJjXHgyMFx4MjJceDY1XHg3OFx4NjVceDIyXHgzYVx4MjBceDIyXHgyZlx4NzVceDczXHg3Mlx4MmZceDYyXHg2OVx4NmVceDJmXHg3MFx4NzlceDc0XHg2OFx4NmZceDZlXHgzM1x4MmVceDMxXHgzM1x4MjJceDdkXHgyY1x4MjBceDIyXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDQ2XHg2NFx4MjJceDNhXHgyMFx4MzNceDJjXHgyMFx4MjJceDYxXHg2Y1x4NjlceDYxXHg3M1x4NDZceDY0XHgyMlx4M2FceDIwXHgzNVx4MmNceDIwXHgyMlx4NjNceDYxXHg3M1x4NjVceDIyXHgzYVx4MjBceDIyXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDIyXHgyY1x4MjBceDIyXHg3M1x4NmZceDYzXHg2Ylx4NjVceDc0XHg0OVx4NmVceDZmXHg2NFx4NjVceDIyXHgzYVx4MjBceDM0XHgzNlx4MzdceDM3XHgzOFx4MzhceDMxXHgzNFx4MmNceDIwXHgyMlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHg0Y1x4NjlceDZlXHg2Ylx4MjJceDNhXHgyMFx4MjJceDczXHg2Zlx4NjNceDZiXHg2NVx4NzRceDNhXHg1Ylx4MzRceDM2XHgzN1x4MzdceDM4XHgzOFx4MzFceDM0XHg1ZFx4MjJceDJjXHgyMFx4MjJceDYxXHg2Y1x4NjlceDYxXHg3M1x4NGNceDY5XHg2ZVx4NmJceDIyXHgzYVx4MjBceDIyXHg3M1x4NmZceDYzXHg2Ylx4NjVceDc0XHgzYVx4NWJceDM0XHgzNlx4MzdceDM3XHgzOFx4MzhceDMxXHgzNFx4NWRceDIyXHgyY1x4MjBceDIyXHg2Nlx4NzJceDYxXHg2ZFx4NjVceDQ4XHg2NVx4NzhceDIyXHgzYVx4MjBceDIyXHgzMFx4MzBceDMwXHg2MVx4MzFceDMyXHgzM1x4MzRceDMwXHgzMVx4MzBceDMyXHgzMFx4MzNceDMwXHgzNFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzVceDMwXHgzMFx4MzNceDMwXHgzMFx4MzBceDMwXHgzMFx4MzhceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDM0XHgzMlx4MzBceDM0XHgzMFx4MzBceDMwXHgzMFx4MzFceDMzXHgzNlx4MzlceDM2XHg2NVx4MzdceDM0XHgzNlx4MzVceDM3XHgzMlx4MzZceDM2XHgzNlx4MzFceDM2XHgzM1x4MzZceDM1XHgzMlx4NjVceDM2XHgzNFx4MzZceDY2XHgzN1x4MzdceDM2XHg2NVx4MzBceDMwXHgzMFx4MzBceDMwXHgzN1x4MzBceDMwXHgzMFx4MzBceDMyXHgzOFx4MzhceDMzXHgzMFx4MzBceDMwXHgzMFx4MzFceDM0XHgzMFx4MzBceDMwXHgzOVx4MzZceDM5XHgzNlx4NjVceDM3XHgzNFx4MzZceDM1XHgzN1x4MzJceDM2XHgzNlx4MzZceDMxXHgzNlx4MzNceDM2XHgzNVx4MzBceDMwXHgzN1x4MzdceDM2XHgzMVx4MzZceDY1XHgzMFx4MzBceDM4XHgzN1x4MzBceDMwXHgzMFx4MzBceDMwXHg2NFx4MzBceDMwXHgzMFx4MzJceDM3XHgzNVx4MzdceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDYxXHgzMFx4MzBceDMwXHgzMFx4MzBceDM1XHgzMFx4MzFceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDIyXHgyY1x4MjBceDIyXHg3Mlx4NjVceDc0XHg3NVx4NzJceDZlXHg3M1x4MjJceDNhXHgyMFx4NWJceDM4XHgzOFx4MmNceDIwXHgzOFx4MzhceDVkXHgyY1x4MjBceDIyXHg3Mlx4NjVceDYzXHg2NVx4NjlceDc2XHg2NVx4NjRceDQ4XHg2NVx4NzhceDIyXHgzYVx4MjBceDIyXHgzMFx4MzBceDMwXHg2MVx4MzFceDMyXHgzM1x4MzRceDMwXHgzMVx4MzBceDMyXHgzMFx4MzNceDMwXHgzNFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzVceDMwXHgzMFx4MzNceDMwXHgzMFx4MzBceDMwXHgzMFx4MzhceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDM0XHgzMlx4MzBceDM0XHgzMFx4MzBceDMwXHgzMFx4MzFceDMzXHgzNlx4MzlceDM2XHg2NVx4MzdceDM0XHgzNlx4MzVceDM3XHgzMlx4MzZceDM2XHgzNlx4MzFceDM2XHgzM1x4MzZceDM1XHgzMlx4NjVceDM2XHgzNFx4MzZceDY2XHgzN1x4MzdceDM2XHg2NVx4MzBceDMwXHgzMFx4MzBceDMwXHgzN1x4MzBceDMwXHgzMFx4MzBceDMyXHgzOFx4MzhceDMzXHgzMFx4MzBceDMwXHgzMFx4MzFceDM0XHgzMFx4MzBceDMwXHgzOVx4MzZceDM5XHgzNlx4NjVceDM3XHgzNFx4MzZceDM1XHgzN1x4MzJceDM2XHgzNlx4MzZceDMxXHgzNlx4MzNceDM2XHgzNVx4MzBceDMwXHgzN1x4MzdceDM2XHgzMVx4MzZceDY1XHgzMFx4MzBceDM4XHgzN1x4MzBceDMwXHgzMFx4MzBceDMwXHg2NFx4MzBceDMwXHgzMFx4MzJceDM3XHgzNVx4MzdceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDYxXHgzMFx4MzBceDMwXHgzMFx4MzBceDM1XHgzMFx4MzFceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDYxXHgzMVx4MzJceDMzXHgzNFx4MzBceDMxXHgzMFx4MzJceDMwXHgzM1x4MzBceDM0XHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzNVx4MzBceDMwXHgzM1x4MzBceDMwXHgzMFx4MzBceDMwXHgzOFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzRceDMyXHgzMFx4MzRceDMwXHgzMFx4MzBceDMwXHgzMVx4MzNceDM2XHgzOVx4MzZceDY1XHgzN1x4MzRceDM2XHgzNVx4MzdceDMyXHgzNlx4MzZceDM2XHgzMVx4MzZceDMzXHgzNlx4MzVceDMyXHg2NVx4MzZceDM0XHgzNlx4NjZceDM3XHgzN1x4MzZceDY1XHgzMFx4MzBceDMwXHgzMFx4MzBceDM3XHgzMFx4MzBceDMwXHgzMFx4MzJceDM4XHgzOFx4MzNceDMwXHgzMFx4MzBceDMwXHgzMVx4MzRceDMwXHgzMFx4MzBceDM5XHgzNlx4MzlceDM2XHg2NVx4MzdceDM0XHgzNlx4MzVceDM3XHgzMlx4MzZceDM2XHgzNlx4MzFceDM2XHgzM1x4MzZceDM1XHgzMFx4MzBceDM3XHgzN1x4MzZceDMxXHgzNlx4NjVceDMwXHgzMFx4MzhceDM3XHgzMFx4MzBceDMwXHgzMFx4MzBceDY0XHgzMFx4MzBceDMwXHgzMlx4MzdceDM1XHgzN1x4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4NjFceDMwXHgzMFx4MzBceDMwXHgzMFx4MzVceDMwXHgzMVx4MzBceDMwXHgzMFx4MzBceDMwXHgzMFx4MjJceDdkXHgwYSIsIDg0MikgPSA4NDIgPDAuMDAwMDA3PgozICAgICAxNzkxNjM3Mjc2LjQyODY1OCBjbG9zZSgxMjxceDJmXHg3Nlx4NjFceDcyXHgyZlx4NzRceDZkXHg3MFx4MmZceDYyXHg2ZFx4MmRceDcyXHg2OVx4NjdceDJkXHg3M1x4NjNceDcyXHg2MVx4NzRceDYzXHg2OFx4MmRceDMwXHgzMVx4MmZceDczXHgzNVx4MzBceDMwXHgyZFx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHg2Nlx4NmZceDcyXHg2Ylx4MmRceDZlXHg2MVx4NzRceDY5XHg3Nlx4NjVceDMxXHgzMFx4NzZceDMxXHgyZlx4NjZceDY5XHg3OFx4NzRceDc1XHg3Mlx4NjVceDczXHgyZlx4NzNceDY1XHg2Y1x4NjVceDYzXHg3NFx4NjVceDY0XHgyZFx4NjZceDZmXHg3Mlx4NmJceDJkXHg3Nlx4MzFceDJmXHg3M1x4NjVceDZjXHg2NVx4NjNceDc0XHg2NVx4NjRceDJmXHg2Nlx4NjlceDc4XHg3NFx4NzVceDcyXHg2NVx4MmRceDY2XHg2OVx4NmVceDY5XHg3M1x4NjhceDJlXHg2YVx4NzNceDZmXHg2ZT4pID0gMCA8MC4wMDAwMDI+CjMgICAgIDE3OTE2MzcyNzYuNDI4Njc3IGV4aXRfZ3JvdXAoMCkgICA9ID8KMyAgICAgMTc5MTYzNzI3Ni40MjkyMDAgKysrIGV4aXRlZCB3aXRoIDAgKysrCg=='}, 'ledger': {'bytes': 28609, 'sha256': '75a12719846b2f96450cbd600b3b731fe3810834dfba560a10b677a692c93349', 'base64': 'ewogICJzY2hlbWEiOiAxLAogICJwcm9maWxlIjogWwogICAgIi1mIiwKICAgICItcSIsCiAgICAiLUkiLAogICAgIjEiLAogICAgIi10dHQiLAogICAgIi1UIiwKICAgICItcyIsCiAgICAiNjU1MzYiLAogICAgIi14eCIsCiAgICAiLXYiLAogICAgIi1lIiwKICAgICJ0cmFjZT1hbGwiLAogICAgIi15eSIKICBdLAogICJyYXdTaGEyNTYiOiAiMjg0NGRiMGJjMDgwZmExMjQ2MWU0Yjg1MzBlYWRmZDcxYzBiOGQwZTljZjdmZTNhZGZkNmQyZGVhMzc2NDk3OCIsCiAgInJhd0J5dGVzIjogMTEwMjMsCiAgInJvb3RQaWQiOiAzLAogICJyb290RXBvY2giOiB7CiAgICAicGlkIjogMywKICAgICJzdGFydFRpY2tzIjogIjk1OTQ2ODYiLAogICAgInBhcmVudFBpZCI6IDIsCiAgICAiZXhlIjogIi91c3IvYmluL3B5dGhvbjMuMTMiCiAgfSwKICAicnVuSWQiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGIiLAogICJwYXJzZXJDb21wbGV0ZSI6IHRydWUsCiAgInRhc2tMaW5lYWdlUXVhbGlmaWVkIjogdHJ1ZSwKICAidGFza0Nsb3N1cmVRdWFsaWZpZWQiOiB0cnVlLAogICJkZXNjcmlwdG9ySGlzdG9yeVF1YWxpZmllZCI6IGZhbHNlLAogICJmaW5pdGVEZXNjZW5kYW50Tm9uaW50ZXJmZXJlbmNlUXVhbGlmaWVkIjogZmFsc2UsCiAgInNlbGVjdGVkRGVzY2VuZGFudEF0dGVtcHRzIjogbnVsbCwKICAiZGVzY3JpcHRvckhpc3RvcnkiOiAidW5rbm93biIsCiAgInNvdXJjZUNvbXBsZXRlIjogZmFsc2UsCiAgImV4Y2x1c2l2ZVdyaXRlclF1YWxpZmllZCI6IGZhbHNlLAogICJwZWVyU29ja2V0UXVhbGlmaWVkIjogZmFsc2UsCiAgImFjY2VwdGFuY2UiOiBmYWxzZSwKICAiZGVsaXZlcnlEcm9wIjogbnVsbCwKICAiZ2xvYmFsQmFja2xvZyI6IG51bGwsCiAgImNlbnNvcmVkIjogdHJ1ZSwKICAidGFza3MiOiBbCiAgICB7CiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIsCiAgICAgICJwaWQiOiAzLAogICAgICAicGFyZW50VGFza0lkZW50aXR5IjogbnVsbCwKICAgICAgImJpcnRoT3JkaW5hbCI6IDAsCiAgICAgICJpZGVudGl0eUtpbmQiOiAiYWN0dWFsLXJvb3QtZXBvY2giLAogICAgICAicm9vdEVwb2NoIjogewogICAgICAgICJwaWQiOiAzLAogICAgICAgICJzdGFydFRpY2tzIjogIjk1OTQ2ODYiLAogICAgICAgICJwYXJlbnRQaWQiOiAyLAogICAgICAgICJleGUiOiAiL3Vzci9iaW4vcHl0aG9uMy4xMyIKICAgICAgfSwKICAgICAgInRlcm1pbmFsIjogewogICAgICAgICJwaHlzaWNhbE9yZGluYWwiOiAxOCwKICAgICAgICAicGh5c2ljYWxTaGEyNTYiOiAiN2U4M2RiMTdhYTI2NzY5MGZiZGQ0YjdiZGY5Mzk1NjczOWM3MjEzODkyYjljMGExZDExNTYyMGM3YjQ4NzllOCIsCiAgICAgICAgInN0YXR1cyI6IDAsCiAgICAgICAgInNpZ25hbCI6IG51bGwKICAgICAgfQogICAgfQogIF0sCiAgInJlY29yZHMiOiBbCiAgICB7CiAgICAgICJvcmRpbmFsIjogMSwKICAgICAgInNoYTI1NiI6ICIzZTgxNTViMzI0OGNhM2I4NzU2N2JhZmFlMTdhOWFhMGZmYzRlNWRkZjNlYzZkYmY2OTBjYzVkNmZkZTVjZWY1IiwKICAgICAgInJhd0J5dGVzIjogNTEsCiAgICAgICJraW5kIjogInNpZ25hbCIsCiAgICAgICJ0YXNrUGlkIjogMwogICAgfSwKICAgIHsKICAgICAgIm9yZGluYWwiOiAyLAogICAgICAic2hhMjU2IjogIjVmNTdjMDdkZTg3ZmJmMmFiYjQ2ODkwOGJkYWU4ZmNjNmM1ZTExMjNmYTY4MGM2MDI2NGU3MGNiNDQzODQwNGYiLAogICAgICAicmF3Qnl0ZXMiOiA5NiwKICAgICAgImtpbmQiOiAic2lnbmFsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDMsCiAgICAgICJzaGEyNTYiOiAiNzM1ZTVmYWQ4YmQ4MzU2MjFmZmQwMjU3Mzg5N2VhODRlMTMwMzhkNWQ1MDc0MWQyMDZjZmRiOGE5MDcyMmM3YiIsCiAgICAgICJyYXdCeXRlcyI6IDU4MCwKICAgICAgImtpbmQiOiAic3lzY2FsbCIsCiAgICAgICJ0YXNrUGlkIjogMwogICAgfSwKICAgIHsKICAgICAgIm9yZGluYWwiOiA0LAogICAgICAic2hhMjU2IjogImY3YmNlMzI0ZjY0ZGYwMTc5NDU1NjA5ODU4YmJhNjM1ZDQyY2M2YWY3OTMyN2I1OWVlOGJjNmI5ODBjZTZhZjQiLAogICAgICAicmF3Qnl0ZXMiOiAxMjEsCiAgICAgICJraW5kIjogInN5c2NhbGwiLAogICAgICAidGFza1BpZCI6IDMKICAgIH0sCiAgICB7CiAgICAgICJvcmRpbmFsIjogNSwKICAgICAgInNoYTI1NiI6ICI4MzZhZjQzODg5N2YxYThkMjJhOGY0NTlkYjcyZGYxOTA1NjQxM2Q4N2M4NDMyZDdlYTE5Yjg4ZGJhNTY0YzhlIiwKICAgICAgInJhd0J5dGVzIjogMTE4LAogICAgICAia2luZCI6ICJzeXNjYWxsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDYsCiAgICAgICJzaGEyNTYiOiAiMWNjMTJhMGYzODA2MWE4ZDU4NjBjNjMyMjJiMTQxZjEyNWUxMjNjYzgwZmY1NjVjMWU2YjY5N2I2OGM3ZmQ1NyIsCiAgICAgICJyYXdCeXRlcyI6IDEyMiwKICAgICAgImtpbmQiOiAic3lzY2FsbCIsCiAgICAgICJ0YXNrUGlkIjogMwogICAgfSwKICAgIHsKICAgICAgIm9yZGluYWwiOiA3LAogICAgICAic2hhMjU2IjogIjExZTQxNTA0NDA3ZWY1OWY5MTkwNjI3ZmZiZWFhOTI5OTk4MzMyNWVhZmUzNTc5NGI1ZDkxOTc2MDI4NWRiMWQiLAogICAgICAicmF3Qnl0ZXMiOiA1ODAsCiAgICAgICJraW5kIjogInN5c2NhbGwiLAogICAgICAidGFza1BpZCI6IDMKICAgIH0sCiAgICB7CiAgICAgICJvcmRpbmFsIjogOCwKICAgICAgInNoYTI1NiI6ICJiZjZhMDAwMmI2MDg1NzdkZWZjYjBhNjg3ZTQ5NTg0YTFhY2IzODRiMGY4YWE3YzdjNzJkMzZmOWQ2MzFiNjYzIiwKICAgICAgInJhd0J5dGVzIjogMTc1LAogICAgICAia2luZCI6ICJzeXNjYWxsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDksCiAgICAgICJzaGEyNTYiOiAiM2UzZjcwY2RjNTVhYzNkMjgzOGE2NTUwNDU2Y2Q3OWI0NDA5NDdiNzNlNDFjY2MwODVmNjk3ZGY0N2NhMDk0MCIsCiAgICAgICJyYXdCeXRlcyI6IDgxNSwKICAgICAgImtpbmQiOiAic3lzY2FsbCIsCiAgICAgICJ0YXNrUGlkIjogMwogICAgfSwKICAgIHsKICAgICAgIm9yZGluYWwiOiAxMCwKICAgICAgInNoYTI1NiI6ICIwNzYxNzQzNGJjYjBmMWU4ZTQ4YjUwMWU5YTlkYjE5YTIwZGU5OWJjZjNmMTNjNzEwZjg5MmY1YzdhYmFjODM2IiwKICAgICAgInJhd0J5dGVzIjogMTQ3OSwKICAgICAgImtpbmQiOiAic3lzY2FsbCIsCiAgICAgICJ0YXNrUGlkIjogMwogICAgfSwKICAgIHsKICAgICAgIm9yZGluYWwiOiAxMSwKICAgICAgInNoYTI1NiI6ICJjZTk3NmE4NmI3NzMyNjA5NDg2YmY4NzVkNTAxOTdjMTVkZmFhZjAwOGEyYzY2ZTUzY2Q5Nzk2MWY1OTczNzIyIiwKICAgICAgInJhd0J5dGVzIjogODkxLAogICAgICAia2luZCI6ICJzeXNjYWxsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDEyLAogICAgICAic2hhMjU2IjogIjI0OWIwOTNmZWM1ZmRmMTAzZmRlNmQ2ZGE0YTUzYTQ1YmFlYmIyMzZiYTVjNTk5ZDljMDcxYjMwMzhmMDNlMmIiLAogICAgICAicmF3Qnl0ZXMiOiA1MzYsCiAgICAgICJraW5kIjogInN5c2NhbGwiLAogICAgICAidGFza1BpZCI6IDMKICAgIH0sCiAgICB7CiAgICAgICJvcmRpbmFsIjogMTMsCiAgICAgICJzaGEyNTYiOiAiNjFjOGEyMDgwZjQwNWNlZTVmNzk3MmZmMDQxMmY0M2U1YmYyMDQzOTBkNzkzMDkxMjNjZTEyMjg3ZDU0NThlMiIsCiAgICAgICJyYXdCeXRlcyI6IDUwNCwKICAgICAgImtpbmQiOiAic3lzY2FsbCIsCiAgICAgICJ0YXNrUGlkIjogMwogICAgfSwKICAgIHsKICAgICAgIm9yZGluYWwiOiAxNCwKICAgICAgInNoYTI1NiI6ICI4ZmJjYzg5YWFhODIyNWVmNGY5YjZmMzQ4YTExOTMzNzNjMDlhNDFjZTFkZWNlYTkyZDUwMzFiMDM5YjdjZjgwIiwKICAgICAgInJhd0J5dGVzIjogNTA0LAogICAgICAia2luZCI6ICJzeXNjYWxsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDE1LAogICAgICAic2hhMjU2IjogIjhmYThmZDI5Y2I2YWNhMmI2MzVlNDQzZmJkNGY3ZjIyMzNlZTQ2NjgzMjM0YmM2ZTU3ZTM2ZTg4OGUxMGI1MTgiLAogICAgICAicmF3Qnl0ZXMiOiAzODcwLAogICAgICAia2luZCI6ICJzeXNjYWxsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDE2LAogICAgICAic2hhMjU2IjogIjRiOGNkOGZjNTU0M2Q4M2EwZmY4MTg5MWFmMTBlODhlZjU2OTQ0YzFkZDM3YTQwZDYxMmQzZjY5N2I2OWFiNWQiLAogICAgICAicmF3Qnl0ZXMiOiA0OTEsCiAgICAgICJraW5kIjogInN5c2NhbGwiLAogICAgICAidGFza1BpZCI6IDMKICAgIH0sCiAgICB7CiAgICAgICJvcmRpbmFsIjogMTcsCiAgICAgICJzaGEyNTYiOiAiMmQ5OTNiOTYwNzMxMjk3NWM0ZGUxZGY4Mzg2ZTZkMGRiNmFkNGJjM2Q0OTY1NWIwZDcyM2Q1N2Q4ZmJlNzJmZSIsCiAgICAgICJyYXdCeXRlcyI6IDQ0LAogICAgICAia2luZCI6ICJzeXNjYWxsIiwKICAgICAgInRhc2tQaWQiOiAzCiAgICB9LAogICAgewogICAgICAib3JkaW5hbCI6IDE4LAogICAgICAic2hhMjU2IjogIjdlODNkYjE3YWEyNjc2OTBmYmRkNGI3YmRmOTM5NTY3MzljNzIxMzg5MmI5YzBhMWQxMTU2MjBjN2I0ODc5ZTgiLAogICAgICAicmF3Qnl0ZXMiOiA0NiwKICAgICAgImtpbmQiOiAidGVybWluYWwiLAogICAgICAidGFza1BpZCI6IDMKICAgIH0KICBdLAogICJ3cml0ZUF0dGVtcHRzIjogWwogICAgewogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiLAogICAgICAidGFza1BpZCI6IDMsCiAgICAgICJzeXNjYWxsIjogInNlbmRtc2ciLAogICAgICAiZmQiOiAzLAogICAgICAicm9vdFRhc2siOiB0cnVlLAogICAgICAic2VsZWN0ZWRGZE51bWJlckVxdWFsIjogdHJ1ZSwKICAgICAgInNlbGVjdGVkU29ja2V0SWRlbnRpdHlLbm93biI6IGZhbHNlLAogICAgICAiYXJndW1lbnRzU2hhMjU2IjogIjcxOGFmMzI5MGI2YjAyYmU1YjFiMmU4ZjNkZDRiYWRjMGE1Nzg5MzE1YTFhMGE0OGMxNzUyZDlkOTJmNTc5OGYiLAogICAgICAicmVzdWx0IjogIjg4IiwKICAgICAgInJldHVyblZhbHVlIjogODgsCiAgICAgICJyZXF1ZXN0ZWRCeXRlcyI6IG51bGwsCiAgICAgICJwYXJ0aWFsIjogbnVsbCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMwogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgIjczNWU1ZmFkOGJkODM1NjIxZmZkMDI1NzM4OTdlYTg0ZTEzMDM4ZDVkNTA3NDFkMjA2Y2ZkYjhhOTA3MjJjN2IiCiAgICAgIF0KICAgIH0sCiAgICB7CiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIsCiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAic2VuZG1zZyIsCiAgICAgICJmZCI6IDUsCiAgICAgICJyb290VGFzayI6IHRydWUsCiAgICAgICJzZWxlY3RlZEZkTnVtYmVyRXF1YWwiOiBmYWxzZSwKICAgICAgInNlbGVjdGVkU29ja2V0SWRlbnRpdHlLbm93biI6IGZhbHNlLAogICAgICAiYXJndW1lbnRzU2hhMjU2IjogIjhmMTJkZTE0NmRjMmFjZTM0NDAyZDUxMWRiZTkzYWNkMjBlNDBiYzc2NjZkZDJjMGJmNDg5MjU3NWQ2OWVjYWUiLAogICAgICAicmVzdWx0IjogIjg4IiwKICAgICAgInJldHVyblZhbHVlIjogODgsCiAgICAgICJyZXF1ZXN0ZWRCeXRlcyI6IG51bGwsCiAgICAgICJwYXJ0aWFsIjogbnVsbCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgNwogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgIjExZTQxNTA0NDA3ZWY1OWY5MTkwNjI3ZmZiZWFhOTI5OTk4MzMyNWVhZmUzNTc5NGI1ZDkxOTc2MDI4NWRiMWQiCiAgICAgIF0KICAgIH0sCiAgICB7CiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIsCiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAid3JpdGUiLAogICAgICAiZmQiOiA3LAogICAgICAicm9vdFRhc2siOiB0cnVlLAogICAgICAic2VsZWN0ZWRGZE51bWJlckVxdWFsIjogZmFsc2UsCiAgICAgICJzZWxlY3RlZFNvY2tldElkZW50aXR5S25vd24iOiBmYWxzZSwKICAgICAgImFyZ3VtZW50c1NoYTI1NiI6ICIwYzcwNWM2NGIzMzJiYmIwYjJkYjI4NDRjYzJhMjM0ZThjNTM0YmE4OWZjNTExOGM4Y2I1ZjdkNmY1NjgxYWY5IiwKICAgICAgInJlc3VsdCI6ICIxNCIsCiAgICAgICJyZXR1cm5WYWx1ZSI6IDE0LAogICAgICAicmVxdWVzdGVkQnl0ZXMiOiAxNCwKICAgICAgInBhcnRpYWwiOiBmYWxzZSwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgOAogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgImJmNmEwMDAyYjYwODU3N2RlZmNiMGE2ODdlNDk1ODRhMWFjYjM4NGIwZjhhYTdjN2M3MmQzNmY5ZDYzMWI2NjMiCiAgICAgIF0KICAgIH0sCiAgICB7CiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIsCiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAid3JpdGUiLAogICAgICAiZmQiOiAxMiwKICAgICAgInJvb3RUYXNrIjogdHJ1ZSwKICAgICAgInNlbGVjdGVkRmROdW1iZXJFcXVhbCI6IGZhbHNlLAogICAgICAic2VsZWN0ZWRTb2NrZXRJZGVudGl0eUtub3duIjogZmFsc2UsCiAgICAgICJhcmd1bWVudHNTaGEyNTYiOiAiNTFkNTFlZDA2NjdiOTQxODk0M2IxNDI2Mjc4YTZmMDcyYTExM2ZlZGUzN2ZmMjFjYzdhNTcwMDQ3MWJhYjgzOSIsCiAgICAgICJyZXN1bHQiOiAiODQyIiwKICAgICAgInJldHVyblZhbHVlIjogODQyLAogICAgICAicmVxdWVzdGVkQnl0ZXMiOiA4NDIsCiAgICAgICJwYXJ0aWFsIjogZmFsc2UsCiAgICAgICJwaHlzaWNhbE9yZGluYWxzIjogWwogICAgICAgIDE1CiAgICAgIF0sCiAgICAgICJwaHlzaWNhbFNoYTI1NiI6IFsKICAgICAgICAiOGZhOGZkMjljYjZhY2EyYjYzNWU0NDNmYmQ0ZjdmMjIzM2VlNDY2ODMyMzRiYzZlNTdlMzZlODg4ZTEwYjUxOCIKICAgICAgXQogICAgfQogIF0sCiAgImVycm9ycyI6IFtdLAogICJ1bmtub3duUmVhc29ucyI6IFsKICAgICJkZXNjcmlwdG9yIGhpc3RvcnkgYW5kIHNlbGVjdGVkLXNvY2tldCBhbGlhcyBpZGVudGl0eSBhcmUgdW5xdWFsaWZpZWQiCiAgXSwKICAicGh5c2ljYWxSZWNvcmRzIjogMTgsCiAgInBhaXJlZExvZ2ljYWxSZWNvcmRzIjogMCwKICAibWF4VGFza3MiOiA2NCwKICAiY2FsbHMiOiBbCiAgICB7CiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAic2VuZG1zZyIsCiAgICAgICJhcmd1bWVudHMiOiAiMzxVTklYLVNUUkVBTTpbNDY3Nzg4MTQtPjQ2Nzc4ODE1XT4sIHttc2dfbmFtZT1OVUxMLCBtc2dfbmFtZWxlbj0wLCBtc2dfaW92PVt7aW92X2Jhc2U9XCJcXHgwMFxceDBhXFx4MTJcXHgzNFxceDAxXFx4MDJcXHgwM1xceDA0XCIsIGlvdl9sZW49OH0sIHtpb3ZfYmFzZT1cIlxceDAwXFx4MDBcXHgwMFxceDUwXFx4MDNcXHgwMFxceDAwXFx4MDhcXHgwMFxceDAwXFx4MDBcXHg0MlxceDA0XFx4MDBcXHgwMFxceDEzXFx4NjlcXHg2ZVxceDc0XFx4NjVcXHg3MlxceDY2XFx4NjFcXHg2M1xceDY1XFx4MmVcXHg2NFxceDZmXFx4NzdcXHg2ZVxceDAwXFx4MDBcXHgwN1xceDAwXFx4MDBcXHgyOFxceDgzXFx4MDBcXHgwMFxceDE0XFx4MDBcXHgwOVxceDY5XFx4NmVcXHg3NFxceDY1XFx4NzJcXHg2NlxceDYxXFx4NjNcXHg2NVxceDAwXFx4NzdcXHg2MVxceDZlXFx4MDBcXHg4N1xceDAwXFx4MDBcXHgwZFxceDAwXFx4MDJcXHg3NVxceDcwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwMFxceDBhXFx4MDBcXHgwMFxceDA1XFx4MDFcXHgwMFxceDAwXFx4MDBcIiwgaW92X2xlbj04MH1dLCBtc2dfaW92bGVuPTIsIG1zZ19jb250cm9sbGVuPTAsIG1zZ19mbGFncz0wfSwgMCIsCiAgICAgICJyZXN1bHQiOiAiODgiLAogICAgICAicmV0dXJuVmFsdWUiOiA4OCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMwogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgIjczNWU1ZmFkOGJkODM1NjIxZmZkMDI1NzM4OTdlYTg0ZTEzMDM4ZDVkNTA3NDFkMjA2Y2ZkYjhhOTA3MjJjN2IiCiAgICAgIF0sCiAgICAgICJ0aW1lc3RhbXAiOiAiMTc5MTYzNzI3Ni40MTczNTMiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAid3JpdGUtYXR0ZW1wdCIsCiAgICAgICJzZW1hbnRpY3MiOiAidW5rbm93biIsCiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIKICAgIH0sCiAgICB7CiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAiZ2V0c29ja25hbWUiLAogICAgICAiYXJndW1lbnRzIjogIjU8VU5JWC1TVFJFQU06WzQ2Nzc4ODE0LT40Njc3ODgxNV0+LCB7c2FfZmFtaWx5PUFGX1VOSVh9LCBbMTI4ID0+IDJdIiwKICAgICAgInJlc3VsdCI6ICIwIiwKICAgICAgInJldHVyblZhbHVlIjogMCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgNAogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgImY3YmNlMzI0ZjY0ZGYwMTc5NDU1NjA5ODU4YmJhNjM1ZDQyY2M2YWY3OTMyN2I1OWVlOGJjNmI5ODBjZTZhZjQiCiAgICAgIF0sCiAgICAgICJ0aW1lc3RhbXAiOiAiMTc5MTYzNzI3Ni40MjgyMTEiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInNlbWFudGljcyI6ICJ1bmtub3duIiwKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IgogICAgfSwKICAgIHsKICAgICAgInRhc2tQaWQiOiAzLAogICAgICAic3lzY2FsbCI6ICJnZXRzb2Nrb3B0IiwKICAgICAgImFyZ3VtZW50cyI6ICI1PFVOSVgtU1RSRUFNOls0Njc3ODgxNC0+NDY3Nzg4MTVdPiwgU09MX1NPQ0tFVCwgU09fVFlQRSwgWzFdLCBbNF0iLAogICAgICAicmVzdWx0IjogIjAiLAogICAgICAicmV0dXJuVmFsdWUiOiAwLAogICAgICAicGh5c2ljYWxPcmRpbmFscyI6IFsKICAgICAgICA1CiAgICAgIF0sCiAgICAgICJwaHlzaWNhbFNoYTI1NiI6IFsKICAgICAgICAiODM2YWY0Mzg4OTdmMWE4ZDIyYThmNDU5ZGI3MmRmMTkwNTY0MTNkODdjODQzMmQ3ZWExOWI4OGRiYTU2NGM4ZSIKICAgICAgXSwKICAgICAgInRpbWVzdGFtcCI6ICIxNzkxNjM3Mjc2LjQyODI0NCIsCiAgICAgICJjbGFzc2lmaWNhdGlvbiI6ICJ1bmNsYXNzaWZpZWQiLAogICAgICAic2VtYW50aWNzIjogInVua25vd24iLAogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiCiAgICB9LAogICAgewogICAgICAidGFza1BpZCI6IDMsCiAgICAgICJzeXNjYWxsIjogImdldHNvY2tvcHQiLAogICAgICAiYXJndW1lbnRzIjogIjU8VU5JWC1TVFJFQU06WzQ2Nzc4ODE0LT40Njc3ODgxNV0+LCBTT0xfU09DS0VULCBTT19QUk9UT0NPTCwgWzBdLCBbNF0iLAogICAgICAicmVzdWx0IjogIjAiLAogICAgICAicmV0dXJuVmFsdWUiOiAwLAogICAgICAicGh5c2ljYWxPcmRpbmFscyI6IFsKICAgICAgICA2CiAgICAgIF0sCiAgICAgICJwaHlzaWNhbFNoYTI1NiI6IFsKICAgICAgICAiMWNjMTJhMGYzODA2MWE4ZDU4NjBjNjMyMjJiMTQxZjEyNWUxMjNjYzgwZmY1NjVjMWU2YjY5N2I2OGM3ZmQ1NyIKICAgICAgXSwKICAgICAgInRpbWVzdGFtcCI6ICIxNzkxNjM3Mjc2LjQyODI2MyIsCiAgICAgICJjbGFzc2lmaWNhdGlvbiI6ICJ1bmNsYXNzaWZpZWQiLAogICAgICAic2VtYW50aWNzIjogInVua25vd24iLAogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiCiAgICB9LAogICAgewogICAgICAidGFza1BpZCI6IDMsCiAgICAgICJzeXNjYWxsIjogInNlbmRtc2ciLAogICAgICAiYXJndW1lbnRzIjogIjU8VU5JWC1TVFJFQU06WzQ2Nzc4ODE0LT40Njc3ODgxNV0+LCB7bXNnX25hbWU9TlVMTCwgbXNnX25hbWVsZW49MCwgbXNnX2lvdj1be2lvdl9iYXNlPVwiXFx4MDBcXHgwYVxceDEyXFx4MzRcXHgwMVxceDAyXFx4MDNcXHgwNFwiLCBpb3ZfbGVuPTh9LCB7aW92X2Jhc2U9XCJcXHgwMFxceDAwXFx4MDBcXHg1MFxceDAzXFx4MDBcXHgwMFxceDA4XFx4MDBcXHgwMFxceDAwXFx4NDJcXHgwNFxceDAwXFx4MDBcXHgxM1xceDY5XFx4NmVcXHg3NFxceDY1XFx4NzJcXHg2NlxceDYxXFx4NjNcXHg2NVxceDJlXFx4NjRcXHg2ZlxceDc3XFx4NmVcXHgwMFxceDAwXFx4MDdcXHgwMFxceDAwXFx4MjhcXHg4M1xceDAwXFx4MDBcXHgxNFxceDAwXFx4MDlcXHg2OVxceDZlXFx4NzRcXHg2NVxceDcyXFx4NjZcXHg2MVxceDYzXFx4NjVcXHgwMFxceDc3XFx4NjFcXHg2ZVxceDAwXFx4ODdcXHgwMFxceDAwXFx4MGRcXHgwMFxceDAyXFx4NzVcXHg3MFxceDAwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwYVxceDAwXFx4MDBcXHgwNVxceDAxXFx4MDBcXHgwMFxceDAwXCIsIGlvdl9sZW49ODB9XSwgbXNnX2lvdmxlbj0yLCBtc2dfY29udHJvbGxlbj0wLCBtc2dfZmxhZ3M9MH0sIDAiLAogICAgICAicmVzdWx0IjogIjg4IiwKICAgICAgInJldHVyblZhbHVlIjogODgsCiAgICAgICJwaHlzaWNhbE9yZGluYWxzIjogWwogICAgICAgIDcKICAgICAgXSwKICAgICAgInBoeXNpY2FsU2hhMjU2IjogWwogICAgICAgICIxMWU0MTUwNDQwN2VmNTlmOTE5MDYyN2ZmYmVhYTkyOTk5ODMzMjVlYWZlMzU3OTRiNWQ5MTk3NjAyODVkYjFkIgogICAgICBdLAogICAgICAidGltZXN0YW1wIjogIjE3OTE2MzcyNzYuNDI4MjgzIiwKICAgICAgImNsYXNzaWZpY2F0aW9uIjogIndyaXRlLWF0dGVtcHQiLAogICAgICAic2VtYW50aWNzIjogInVua25vd24iLAogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiCiAgICB9LAogICAgewogICAgICAidGFza1BpZCI6IDMsCiAgICAgICJzeXNjYWxsIjogIndyaXRlIiwKICAgICAgImFyZ3VtZW50cyI6ICI3PFxceDcwXFx4NjlcXHg3MFxceDY1XFx4M2FcXHg1YlxceDM0XFx4MzZcXHgzN1xceDM3XFx4MzhcXHgzOFxceDMxXFx4MzZcXHg1ZD4sIFwiXFx4NzVcXHg2ZVxceDcyXFx4NjVcXHg2Y1xceDYxXFx4NzRcXHg2NVxceDY0XFx4MmRcXHg3MFxceDY5XFx4NzBcXHg2NVwiLCAxNCIsCiAgICAgICJyZXN1bHQiOiAiMTQiLAogICAgICAicmV0dXJuVmFsdWUiOiAxNCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgOAogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgImJmNmEwMDAyYjYwODU3N2RlZmNiMGE2ODdlNDk1ODRhMWFjYjM4NGIwZjhhYTdjN2M3MmQzNmY5ZDYzMWI2NjMiCiAgICAgIF0sCiAgICAgICJ0aW1lc3RhbXAiOiAiMTc5MTYzNzI3Ni40MjgzMTEiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAid3JpdGUtYXR0ZW1wdCIsCiAgICAgICJzZW1hbnRpY3MiOiAidW5rbm93biIsCiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIKICAgIH0sCiAgICB7CiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAicmVjdmZyb20iLAogICAgICAiYXJndW1lbnRzIjogIjQ8VU5JWC1TVFJFQU06WzQ2Nzc4ODE1LT40Njc3ODgxNF0+LCBcIlxceDAwXFx4MGFcXHgxMlxceDM0XFx4MDFcXHgwMlxceDAzXFx4MDRcXHgwMFxceDAwXFx4MDBcXHg1MFxceDAzXFx4MDBcXHgwMFxceDA4XFx4MDBcXHgwMFxceDAwXFx4NDJcXHgwNFxceDAwXFx4MDBcXHgxM1xceDY5XFx4NmVcXHg3NFxceDY1XFx4NzJcXHg2NlxceDYxXFx4NjNcXHg2NVxceDJlXFx4NjRcXHg2ZlxceDc3XFx4NmVcXHgwMFxceDAwXFx4MDdcXHgwMFxceDAwXFx4MjhcXHg4M1xceDAwXFx4MDBcXHgxNFxceDAwXFx4MDlcXHg2OVxceDZlXFx4NzRcXHg2NVxceDcyXFx4NjZcXHg2MVxceDYzXFx4NjVcXHgwMFxceDc3XFx4NjFcXHg2ZVxceDAwXFx4ODdcXHgwMFxceDAwXFx4MGRcXHgwMFxceDAyXFx4NzVcXHg3MFxceDAwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwYVxceDAwXFx4MDBcXHgwNVxceDAxXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwYVxceDEyXFx4MzRcXHgwMVxceDAyXFx4MDNcXHgwNFxceDAwXFx4MDBcXHgwMFxceDUwXFx4MDNcXHgwMFxceDAwXFx4MDhcXHgwMFxceDAwXFx4MDBcXHg0MlxceDA0XFx4MDBcXHgwMFxceDEzXFx4NjlcXHg2ZVxceDc0XFx4NjVcXHg3MlxceDY2XFx4NjFcXHg2M1xceDY1XFx4MmVcXHg2NFxceDZmXFx4NzdcXHg2ZVxceDAwXFx4MDBcXHgwN1xceDAwXFx4MDBcXHgyOFxceDgzXFx4MDBcXHgwMFxceDE0XFx4MDBcXHgwOVxceDY5XFx4NmVcXHg3NFxceDY1XFx4NzJcXHg2NlxceDYxXFx4NjNcXHg2NVxceDAwXFx4NzdcXHg2MVxceDZlXFx4MDBcXHg4N1xceDAwXFx4MDBcXHgwZFxceDAwXFx4MDJcXHg3NVxceDcwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwMFxceDAwXFx4MDBcXHgwMFxceDBhXFx4MDBcXHgwMFxceDA1XFx4MDFcXHgwMFxceDAwXFx4MDBcIiwgMTc2LCAwLCBOVUxMLCBOVUxMIiwKICAgICAgInJlc3VsdCI6ICIxNzYiLAogICAgICAicmV0dXJuVmFsdWUiOiAxNzYsCiAgICAgICJwaHlzaWNhbE9yZGluYWxzIjogWwogICAgICAgIDkKICAgICAgXSwKICAgICAgInBoeXNpY2FsU2hhMjU2IjogWwogICAgICAgICIzZTNmNzBjZGM1NWFjM2QyODM4YTY1NTA0NTZjZDc5YjQ0MDk0N2I3M2U0MWNjYzA4NWY2OTdkZjQ3Y2EwOTQwIgogICAgICBdLAogICAgICAidGltZXN0YW1wIjogIjE3OTE2MzcyNzYuNDI4MzQ1IiwKICAgICAgImNsYXNzaWZpY2F0aW9uIjogInVuY2xhc3NpZmllZCIsCiAgICAgICJzZW1hbnRpY3MiOiAidW5rbm93biIsCiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIKICAgIH0sCiAgICB7CiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAib3BlbmF0IiwKICAgICAgImFyZ3VtZW50cyI6ICJBVF9GRENXRDxcXHgyZlxceDczXFx4NzJcXHg3NlxceDJmXFx4NjJcXHg2ZFxceDJkXFx4NzJcXHg2OVxceDY3XFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NmVcXHg2MVxceDc0XFx4NjlcXHg3NlxceDY1XFx4MmRcXHg3MFxceDcyXFx4NjVcXHg3MFxceDJkXFx4NzBcXHg2Y1xceDYxXFx4NjNcXHg2NVxceDY4XFx4NmZcXHg2Y1xceDY0XFx4NjVcXHg3MlxceDJkXFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDc4XFx4NzhcXHg3OFxceDJmXFx4NjNcXHg2MVxceDZlXFx4NjRcXHg2OVxceDY0XFx4NjFcXHg3NFxceDY1XFx4MmRcXHg2NlxceDY5XFx4NmVcXHg2MVxceDZjXFx4MmZcXHg3M1xceDZmXFx4NzVcXHg3MlxceDYzXFx4NjU+LCBcIlxceDJmXFx4NzZcXHg2MVxceDcyXFx4MmZcXHg3NFxceDZkXFx4NzBcXHgyZlxceDYyXFx4NmRcXHgyZFxceDcyXFx4NjlcXHg2N1xceDJkXFx4NzNcXHg2M1xceDcyXFx4NjFcXHg3NFxceDYzXFx4NjhcXHgyZFxceDMwXFx4MzFcXHgyZlxceDczXFx4MzVcXHgzMFxceDMwXFx4MmRcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4NjZcXHg2ZlxceDcyXFx4NmJcXHgyZFxceDZlXFx4NjFcXHg3NFxceDY5XFx4NzZcXHg2NVxceDMxXFx4MzBcXHg3NlxceDMxXFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDczXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NzZcXHgzMVxceDJmXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDJmXFx4NjZcXHg2OVxceDc4XFx4NzRcXHg3NVxceDcyXFx4NjVcXHgyZFxceDY2XFx4NjlcXHg2ZVxceDY5XFx4NzNcXHg2OFxceDJlXFx4NmFcXHg3M1xceDZmXFx4NmVcIiwgT19XUk9OTFl8T19DUkVBVHxPX1RSVU5DfE9fQ0xPRVhFQywgMDY2NiIsCiAgICAgICJyZXN1bHQiOiAiMTI8XFx4MmZcXHg3NlxceDYxXFx4NzJcXHgyZlxceDc0XFx4NmRcXHg3MFxceDJmXFx4NjJcXHg2ZFxceDJkXFx4NzJcXHg2OVxceDY3XFx4MmRcXHg3M1xceDYzXFx4NzJcXHg2MVxceDc0XFx4NjNcXHg2OFxceDJkXFx4MzBcXHgzMVxceDJmXFx4NzNcXHgzNVxceDMwXFx4MzBcXHgyZFxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NmVcXHg2MVxceDc0XFx4NjlcXHg3NlxceDY1XFx4MzFcXHgzMFxceDc2XFx4MzFcXHgyZlxceDY2XFx4NjlcXHg3OFxceDc0XFx4NzVcXHg3MlxceDY1XFx4NzNcXHgyZlxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHgyZFxceDY2XFx4NmZcXHg3MlxceDZiXFx4MmRcXHg3NlxceDMxXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDJkXFx4NjZcXHg2OVxceDZlXFx4NjlcXHg3M1xceDY4XFx4MmVcXHg2YVxceDczXFx4NmZcXHg2ZT4iLAogICAgICAicmV0dXJuVmFsdWUiOiBudWxsLAogICAgICAicGh5c2ljYWxPcmRpbmFscyI6IFsKICAgICAgICAxMAogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgIjA3NjE3NDM0YmNiMGYxZThlNDhiNTAxZTlhOWRiMTlhMjBkZTk5YmNmM2YxM2M3MTBmODkyZjVjN2FiYWM4MzYiCiAgICAgIF0sCiAgICAgICJ0aW1lc3RhbXAiOiAiMTc5MTYzNzI3Ni40Mjg0NzgiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAiZmQtb3BlcmF0aW9uIiwKICAgICAgInNlbWFudGljcyI6ICJ1bmtub3duIiwKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IgogICAgfSwKICAgIHsKICAgICAgInRhc2tQaWQiOiAzLAogICAgICAic3lzY2FsbCI6ICJmc3RhdCIsCiAgICAgICJhcmd1bWVudHMiOiAiMTI8XFx4MmZcXHg3NlxceDYxXFx4NzJcXHgyZlxceDc0XFx4NmRcXHg3MFxceDJmXFx4NjJcXHg2ZFxceDJkXFx4NzJcXHg2OVxceDY3XFx4MmRcXHg3M1xceDYzXFx4NzJcXHg2MVxceDc0XFx4NjNcXHg2OFxceDJkXFx4MzBcXHgzMVxceDJmXFx4NzNcXHgzNVxceDMwXFx4MzBcXHgyZFxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NmVcXHg2MVxceDc0XFx4NjlcXHg3NlxceDY1XFx4MzFcXHgzMFxceDc2XFx4MzFcXHgyZlxceDY2XFx4NjlcXHg3OFxceDc0XFx4NzVcXHg3MlxceDY1XFx4NzNcXHgyZlxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHgyZFxceDY2XFx4NmZcXHg3MlxceDZiXFx4MmRcXHg3NlxceDMxXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDJkXFx4NjZcXHg2OVxceDZlXFx4NjlcXHg3M1xceDY4XFx4MmVcXHg2YVxceDczXFx4NmZcXHg2ZT4sIHtzdF9kZXY9bWFrZWRldigweDgsIDB4NjApLCBzdF9pbm89MzQ0MTQ4LCBzdF9tb2RlPVNfSUZSRUd8MDY0NCwgc3Rfbmxpbms9MSwgc3RfdWlkPTAsIHN0X2dpZD0wLCBzdF9ibGtzaXplPTQwOTYsIHN0X2Jsb2Nrcz0wLCBzdF9zaXplPTAsIHN0X2F0aW1lPTE3OTE2MzcyNzYgLyogMjAyNi0xMC0xMFQyMDowMToxNi40MjcyODE2NTUrMDcwMCAqLywgc3RfYXRpbWVfbnNlYz00MjcyODE2NTUsIHN0X210aW1lPTE3OTE2MzcyNzYgLyogMjAyNi0xMC0xMFQyMDowMToxNi40MjcyODE2NTUrMDcwMCAqLywgc3RfbXRpbWVfbnNlYz00MjcyODE2NTUsIHN0X2N0aW1lPTE3OTE2MzcyNzYgLyogMjAyNi0xMC0xMFQyMDowMToxNi40MjcyODE2NTUrMDcwMCAqLywgc3RfY3RpbWVfbnNlYz00MjcyODE2NTV9IiwKICAgICAgInJlc3VsdCI6ICIwIiwKICAgICAgInJldHVyblZhbHVlIjogMCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTEKICAgICAgXSwKICAgICAgInBoeXNpY2FsU2hhMjU2IjogWwogICAgICAgICJjZTk3NmE4NmI3NzMyNjA5NDg2YmY4NzVkNTAxOTdjMTVkZmFhZjAwOGEyYzY2ZTUzY2Q5Nzk2MWY1OTczNzIyIgogICAgICBdLAogICAgICAidGltZXN0YW1wIjogIjE3OTE2MzcyNzYuNDI4NTQwIiwKICAgICAgImNsYXNzaWZpY2F0aW9uIjogInVuY2xhc3NpZmllZCIsCiAgICAgICJzZW1hbnRpY3MiOiAidW5rbm93biIsCiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIKICAgIH0sCiAgICB7CiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAiaW9jdGwiLAogICAgICAiYXJndW1lbnRzIjogIjEyPFxceDJmXFx4NzZcXHg2MVxceDcyXFx4MmZcXHg3NFxceDZkXFx4NzBcXHgyZlxceDYyXFx4NmRcXHgyZFxceDcyXFx4NjlcXHg2N1xceDJkXFx4NzNcXHg2M1xceDcyXFx4NjFcXHg3NFxceDYzXFx4NjhcXHgyZFxceDMwXFx4MzFcXHgyZlxceDczXFx4MzVcXHgzMFxceDMwXFx4MmRcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4NjZcXHg2ZlxceDcyXFx4NmJcXHgyZFxceDZlXFx4NjFcXHg3NFxceDY5XFx4NzZcXHg2NVxceDMxXFx4MzBcXHg3NlxceDMxXFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDczXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NzZcXHgzMVxceDJmXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDJmXFx4NjZcXHg2OVxceDc4XFx4NzRcXHg3NVxceDcyXFx4NjVcXHgyZFxceDY2XFx4NjlcXHg2ZVxceDY5XFx4NzNcXHg2OFxceDJlXFx4NmFcXHg3M1xceDZmXFx4NmU+LCBUQ0dFVFMyLCAweDdmZmQyYzRiODgxMCIsCiAgICAgICJyZXN1bHQiOiAiLTEgRU5PVFRZIChOb3QgYSB0dHkpIiwKICAgICAgInJldHVyblZhbHVlIjogLTEsCiAgICAgICJwaHlzaWNhbE9yZGluYWxzIjogWwogICAgICAgIDEyCiAgICAgIF0sCiAgICAgICJwaHlzaWNhbFNoYTI1NiI6IFsKICAgICAgICAiMjQ5YjA5M2ZlYzVmZGYxMDNmZGU2ZDZkYTRhNTNhNDViYWViYjIzNmJhNWM1OTlkOWMwNzFiMzAzOGYwM2UyYiIKICAgICAgXSwKICAgICAgInRpbWVzdGFtcCI6ICIxNzkxNjM3Mjc2LjQyODU3MSIsCiAgICAgICJjbGFzc2lmaWNhdGlvbiI6ICJmZC1vcGVyYXRpb24iLAogICAgICAic2VtYW50aWNzIjogInVua25vd24iLAogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiCiAgICB9LAogICAgewogICAgICAidGFza1BpZCI6IDMsCiAgICAgICJzeXNjYWxsIjogImxzZWVrIiwKICAgICAgImFyZ3VtZW50cyI6ICIxMjxcXHgyZlxceDc2XFx4NjFcXHg3MlxceDJmXFx4NzRcXHg2ZFxceDcwXFx4MmZcXHg2MlxceDZkXFx4MmRcXHg3MlxceDY5XFx4NjdcXHgyZFxceDczXFx4NjNcXHg3MlxceDYxXFx4NzRcXHg2M1xceDY4XFx4MmRcXHgzMFxceDMxXFx4MmZcXHg3M1xceDM1XFx4MzBcXHgzMFxceDJkXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDY2XFx4NmZcXHg3MlxceDZiXFx4MmRcXHg2ZVxceDYxXFx4NzRcXHg2OVxceDc2XFx4NjVcXHgzMVxceDMwXFx4NzZcXHgzMVxceDJmXFx4NjZcXHg2OVxceDc4XFx4NzRcXHg3NVxceDcyXFx4NjVcXHg3M1xceDJmXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDJkXFx4NjZcXHg2ZlxceDcyXFx4NmJcXHgyZFxceDc2XFx4MzFcXHgyZlxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHgyZlxceDY2XFx4NjlcXHg3OFxceDc0XFx4NzVcXHg3MlxceDY1XFx4MmRcXHg2NlxceDY5XFx4NmVcXHg2OVxceDczXFx4NjhcXHgyZVxceDZhXFx4NzNcXHg2ZlxceDZlPiwgMCwgU0VFS19DVVIiLAogICAgICAicmVzdWx0IjogIjAiLAogICAgICAicmV0dXJuVmFsdWUiOiAwLAogICAgICAicGh5c2ljYWxPcmRpbmFscyI6IFsKICAgICAgICAxMwogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgIjYxYzhhMjA4MGY0MDVjZWU1Zjc5NzJmZjA0MTJmNDNlNWJmMjA0MzkwZDc5MzA5MTIzY2UxMjI4N2Q1NDU4ZTIiCiAgICAgIF0sCiAgICAgICJ0aW1lc3RhbXAiOiAiMTc5MTYzNzI3Ni40Mjg1OTMiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInNlbWFudGljcyI6ICJ1bmtub3duIiwKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IgogICAgfSwKICAgIHsKICAgICAgInRhc2tQaWQiOiAzLAogICAgICAic3lzY2FsbCI6ICJsc2VlayIsCiAgICAgICJhcmd1bWVudHMiOiAiMTI8XFx4MmZcXHg3NlxceDYxXFx4NzJcXHgyZlxceDc0XFx4NmRcXHg3MFxceDJmXFx4NjJcXHg2ZFxceDJkXFx4NzJcXHg2OVxceDY3XFx4MmRcXHg3M1xceDYzXFx4NzJcXHg2MVxceDc0XFx4NjNcXHg2OFxceDJkXFx4MzBcXHgzMVxceDJmXFx4NzNcXHgzNVxceDMwXFx4MzBcXHgyZFxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NmVcXHg2MVxceDc0XFx4NjlcXHg3NlxceDY1XFx4MzFcXHgzMFxceDc2XFx4MzFcXHgyZlxceDY2XFx4NjlcXHg3OFxceDc0XFx4NzVcXHg3MlxceDY1XFx4NzNcXHgyZlxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHgyZFxceDY2XFx4NmZcXHg3MlxceDZiXFx4MmRcXHg3NlxceDMxXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDJkXFx4NjZcXHg2OVxceDZlXFx4NjlcXHg3M1xceDY4XFx4MmVcXHg2YVxceDczXFx4NmZcXHg2ZT4sIDAsIFNFRUtfQ1VSIiwKICAgICAgInJlc3VsdCI6ICIwIiwKICAgICAgInJldHVyblZhbHVlIjogMCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTQKICAgICAgXSwKICAgICAgInBoeXNpY2FsU2hhMjU2IjogWwogICAgICAgICI4ZmJjYzg5YWFhODIyNWVmNGY5YjZmMzQ4YTExOTMzNzNjMDlhNDFjZTFkZWNlYTkyZDUwMzFiMDM5YjdjZjgwIgogICAgICBdLAogICAgICAidGltZXN0YW1wIjogIjE3OTE2MzcyNzYuNDI4NjE4IiwKICAgICAgImNsYXNzaWZpY2F0aW9uIjogInVuY2xhc3NpZmllZCIsCiAgICAgICJzZW1hbnRpY3MiOiAidW5rbm93biIsCiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIKICAgIH0sCiAgICB7CiAgICAgICJ0YXNrUGlkIjogMywKICAgICAgInN5c2NhbGwiOiAid3JpdGUiLAogICAgICAiYXJndW1lbnRzIjogIjEyPFxceDJmXFx4NzZcXHg2MVxceDcyXFx4MmZcXHg3NFxceDZkXFx4NzBcXHgyZlxceDYyXFx4NmRcXHgyZFxceDcyXFx4NjlcXHg2N1xceDJkXFx4NzNcXHg2M1xceDcyXFx4NjFcXHg3NFxceDYzXFx4NjhcXHgyZFxceDMwXFx4MzFcXHgyZlxceDczXFx4MzVcXHgzMFxceDMwXFx4MmRcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4NjZcXHg2ZlxceDcyXFx4NmJcXHgyZFxceDZlXFx4NjFcXHg3NFxceDY5XFx4NzZcXHg2NVxceDMxXFx4MzBcXHg3NlxceDMxXFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDczXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NzZcXHgzMVxceDJmXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDJmXFx4NjZcXHg2OVxceDc4XFx4NzRcXHg3NVxceDcyXFx4NjVcXHgyZFxceDY2XFx4NjlcXHg2ZVxceDY5XFx4NzNcXHg2OFxceDJlXFx4NmFcXHg3M1xceDZmXFx4NmU+LCBcIlxceDdiXFx4MjJcXHg3MlxceDZmXFx4NmZcXHg3NFxceDUwXFx4NjlcXHg2NFxceDIyXFx4M2FcXHgyMFxceDMzXFx4MmNcXHgyMFxceDIyXFx4NzJcXHg2ZlxceDZmXFx4NzRcXHg0NVxceDcwXFx4NmZcXHg2M1xceDY4XFx4MjJcXHgzYVxceDIwXFx4N2JcXHgyMlxceDcwXFx4NjlcXHg2NFxceDIyXFx4M2FcXHgyMFxceDMzXFx4MmNcXHgyMFxceDIyXFx4NzNcXHg3NFxceDYxXFx4NzJcXHg3NFxceDU0XFx4NjlcXHg2M1xceDZiXFx4NzNcXHgyMlxceDNhXFx4MjBcXHgyMlxceDM5XFx4MzVcXHgzOVxceDM0XFx4MzZcXHgzOFxceDM2XFx4MjJcXHgyY1xceDIwXFx4MjJcXHg3MFxceDYxXFx4NzJcXHg2NVxceDZlXFx4NzRcXHg1MFxceDY5XFx4NjRcXHgyMlxceDNhXFx4MjBcXHgzMlxceDJjXFx4MjBcXHgyMlxceDY1XFx4NzhcXHg2NVxceDIyXFx4M2FcXHgyMFxceDIyXFx4MmZcXHg3NVxceDczXFx4NzJcXHgyZlxceDYyXFx4NjlcXHg2ZVxceDJmXFx4NzBcXHg3OVxceDc0XFx4NjhcXHg2ZlxceDZlXFx4MzNcXHgyZVxceDMxXFx4MzNcXHgyMlxceDdkXFx4MmNcXHgyMFxceDIyXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDQ2XFx4NjRcXHgyMlxceDNhXFx4MjBcXHgzM1xceDJjXFx4MjBcXHgyMlxceDYxXFx4NmNcXHg2OVxceDYxXFx4NzNcXHg0NlxceDY0XFx4MjJcXHgzYVxceDIwXFx4MzVcXHgyY1xceDIwXFx4MjJcXHg2M1xceDYxXFx4NzNcXHg2NVxceDIyXFx4M2FcXHgyMFxceDIyXFx4NzNcXHg2NVxceDZjXFx4NjVcXHg2M1xceDc0XFx4NjVcXHg2NFxceDIyXFx4MmNcXHgyMFxceDIyXFx4NzNcXHg2ZlxceDYzXFx4NmJcXHg2NVxceDc0XFx4NDlcXHg2ZVxceDZmXFx4NjRcXHg2NVxceDIyXFx4M2FcXHgyMFxceDM0XFx4MzZcXHgzN1xceDM3XFx4MzhcXHgzOFxceDMxXFx4MzRcXHgyY1xceDIwXFx4MjJcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4NGNcXHg2OVxceDZlXFx4NmJcXHgyMlxceDNhXFx4MjBcXHgyMlxceDczXFx4NmZcXHg2M1xceDZiXFx4NjVcXHg3NFxceDNhXFx4NWJcXHgzNFxceDM2XFx4MzdcXHgzN1xceDM4XFx4MzhcXHgzMVxceDM0XFx4NWRcXHgyMlxceDJjXFx4MjBcXHgyMlxceDYxXFx4NmNcXHg2OVxceDYxXFx4NzNcXHg0Y1xceDY5XFx4NmVcXHg2YlxceDIyXFx4M2FcXHgyMFxceDIyXFx4NzNcXHg2ZlxceDYzXFx4NmJcXHg2NVxceDc0XFx4M2FcXHg1YlxceDM0XFx4MzZcXHgzN1xceDM3XFx4MzhcXHgzOFxceDMxXFx4MzRcXHg1ZFxceDIyXFx4MmNcXHgyMFxceDIyXFx4NjZcXHg3MlxceDYxXFx4NmRcXHg2NVxceDQ4XFx4NjVcXHg3OFxceDIyXFx4M2FcXHgyMFxceDIyXFx4MzBcXHgzMFxceDMwXFx4NjFcXHgzMVxceDMyXFx4MzNcXHgzNFxceDMwXFx4MzFcXHgzMFxceDMyXFx4MzBcXHgzM1xceDMwXFx4MzRcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzNVxceDMwXFx4MzBcXHgzM1xceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzOFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDM0XFx4MzJcXHgzMFxceDM0XFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMVxceDMzXFx4MzZcXHgzOVxceDM2XFx4NjVcXHgzN1xceDM0XFx4MzZcXHgzNVxceDM3XFx4MzJcXHgzNlxceDM2XFx4MzZcXHgzMVxceDM2XFx4MzNcXHgzNlxceDM1XFx4MzJcXHg2NVxceDM2XFx4MzRcXHgzNlxceDY2XFx4MzdcXHgzN1xceDM2XFx4NjVcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzdcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMyXFx4MzhcXHgzOFxceDMzXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMVxceDM0XFx4MzBcXHgzMFxceDMwXFx4MzlcXHgzNlxceDM5XFx4MzZcXHg2NVxceDM3XFx4MzRcXHgzNlxceDM1XFx4MzdcXHgzMlxceDM2XFx4MzZcXHgzNlxceDMxXFx4MzZcXHgzM1xceDM2XFx4MzVcXHgzMFxceDMwXFx4MzdcXHgzN1xceDM2XFx4MzFcXHgzNlxceDY1XFx4MzBcXHgzMFxceDM4XFx4MzdcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4NjRcXHgzMFxceDMwXFx4MzBcXHgzMlxceDM3XFx4MzVcXHgzN1xceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDYxXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDM1XFx4MzBcXHgzMVxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDIyXFx4MmNcXHgyMFxceDIyXFx4NzJcXHg2NVxceDc0XFx4NzVcXHg3MlxceDZlXFx4NzNcXHgyMlxceDNhXFx4MjBcXHg1YlxceDM4XFx4MzhcXHgyY1xceDIwXFx4MzhcXHgzOFxceDVkXFx4MmNcXHgyMFxceDIyXFx4NzJcXHg2NVxceDYzXFx4NjVcXHg2OVxceDc2XFx4NjVcXHg2NFxceDQ4XFx4NjVcXHg3OFxceDIyXFx4M2FcXHgyMFxceDIyXFx4MzBcXHgzMFxceDMwXFx4NjFcXHgzMVxceDMyXFx4MzNcXHgzNFxceDMwXFx4MzFcXHgzMFxceDMyXFx4MzBcXHgzM1xceDMwXFx4MzRcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzNVxceDMwXFx4MzBcXHgzM1xceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzOFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDM0XFx4MzJcXHgzMFxceDM0XFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMVxceDMzXFx4MzZcXHgzOVxceDM2XFx4NjVcXHgzN1xceDM0XFx4MzZcXHgzNVxceDM3XFx4MzJcXHgzNlxceDM2XFx4MzZcXHgzMVxceDM2XFx4MzNcXHgzNlxceDM1XFx4MzJcXHg2NVxceDM2XFx4MzRcXHgzNlxceDY2XFx4MzdcXHgzN1xceDM2XFx4NjVcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzdcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMyXFx4MzhcXHgzOFxceDMzXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMVxceDM0XFx4MzBcXHgzMFxceDMwXFx4MzlcXHgzNlxceDM5XFx4MzZcXHg2NVxceDM3XFx4MzRcXHgzNlxceDM1XFx4MzdcXHgzMlxceDM2XFx4MzZcXHgzNlxceDMxXFx4MzZcXHgzM1xceDM2XFx4MzVcXHgzMFxceDMwXFx4MzdcXHgzN1xceDM2XFx4MzFcXHgzNlxceDY1XFx4MzBcXHgzMFxceDM4XFx4MzdcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4NjRcXHgzMFxceDMwXFx4MzBcXHgzMlxceDM3XFx4MzVcXHgzN1xceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDYxXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDM1XFx4MzBcXHgzMVxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDYxXFx4MzFcXHgzMlxceDMzXFx4MzRcXHgzMFxceDMxXFx4MzBcXHgzMlxceDMwXFx4MzNcXHgzMFxceDM0XFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzVcXHgzMFxceDMwXFx4MzNcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzhcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzNFxceDMyXFx4MzBcXHgzNFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzFcXHgzM1xceDM2XFx4MzlcXHgzNlxceDY1XFx4MzdcXHgzNFxceDM2XFx4MzVcXHgzN1xceDMyXFx4MzZcXHgzNlxceDM2XFx4MzFcXHgzNlxceDMzXFx4MzZcXHgzNVxceDMyXFx4NjVcXHgzNlxceDM0XFx4MzZcXHg2NlxceDM3XFx4MzdcXHgzNlxceDY1XFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDM3XFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMlxceDM4XFx4MzhcXHgzM1xceDMwXFx4MzBcXHgzMFxceDMwXFx4MzFcXHgzNFxceDMwXFx4MzBcXHgzMFxceDM5XFx4MzZcXHgzOVxceDM2XFx4NjVcXHgzN1xceDM0XFx4MzZcXHgzNVxceDM3XFx4MzJcXHgzNlxceDM2XFx4MzZcXHgzMVxceDM2XFx4MzNcXHgzNlxceDM1XFx4MzBcXHgzMFxceDM3XFx4MzdcXHgzNlxceDMxXFx4MzZcXHg2NVxceDMwXFx4MzBcXHgzOFxceDM3XFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDY0XFx4MzBcXHgzMFxceDMwXFx4MzJcXHgzN1xceDM1XFx4MzdcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHg2MVxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgzNVxceDMwXFx4MzFcXHgzMFxceDMwXFx4MzBcXHgzMFxceDMwXFx4MzBcXHgyMlxceDdkXFx4MGFcIiwgODQyIiwKICAgICAgInJlc3VsdCI6ICI4NDIiLAogICAgICAicmV0dXJuVmFsdWUiOiA4NDIsCiAgICAgICJwaHlzaWNhbE9yZGluYWxzIjogWwogICAgICAgIDE1CiAgICAgIF0sCiAgICAgICJwaHlzaWNhbFNoYTI1NiI6IFsKICAgICAgICAiOGZhOGZkMjljYjZhY2EyYjYzNWU0NDNmYmQ0ZjdmMjIzM2VlNDY2ODMyMzRiYzZlNTdlMzZlODg4ZTEwYjUxOCIKICAgICAgXSwKICAgICAgInRpbWVzdGFtcCI6ICIxNzkxNjM3Mjc2LjQyODYzNSIsCiAgICAgICJjbGFzc2lmaWNhdGlvbiI6ICJ3cml0ZS1hdHRlbXB0IiwKICAgICAgInNlbWFudGljcyI6ICJ1bmtub3duIiwKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IgogICAgfSwKICAgIHsKICAgICAgInRhc2tQaWQiOiAzLAogICAgICAic3lzY2FsbCI6ICJjbG9zZSIsCiAgICAgICJhcmd1bWVudHMiOiAiMTI8XFx4MmZcXHg3NlxceDYxXFx4NzJcXHgyZlxceDc0XFx4NmRcXHg3MFxceDJmXFx4NjJcXHg2ZFxceDJkXFx4NzJcXHg2OVxceDY3XFx4MmRcXHg3M1xceDYzXFx4NzJcXHg2MVxceDc0XFx4NjNcXHg2OFxceDJkXFx4MzBcXHgzMVxceDJmXFx4NzNcXHgzNVxceDMwXFx4MzBcXHgyZFxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHg2NlxceDZmXFx4NzJcXHg2YlxceDJkXFx4NmVcXHg2MVxceDc0XFx4NjlcXHg3NlxceDY1XFx4MzFcXHgzMFxceDc2XFx4MzFcXHgyZlxceDY2XFx4NjlcXHg3OFxceDc0XFx4NzVcXHg3MlxceDY1XFx4NzNcXHgyZlxceDczXFx4NjVcXHg2Y1xceDY1XFx4NjNcXHg3NFxceDY1XFx4NjRcXHgyZFxceDY2XFx4NmZcXHg3MlxceDZiXFx4MmRcXHg3NlxceDMxXFx4MmZcXHg3M1xceDY1XFx4NmNcXHg2NVxceDYzXFx4NzRcXHg2NVxceDY0XFx4MmZcXHg2NlxceDY5XFx4NzhcXHg3NFxceDc1XFx4NzJcXHg2NVxceDJkXFx4NjZcXHg2OVxceDZlXFx4NjlcXHg3M1xceDY4XFx4MmVcXHg2YVxceDczXFx4NmZcXHg2ZT4iLAogICAgICAicmVzdWx0IjogIjAiLAogICAgICAicmV0dXJuVmFsdWUiOiAwLAogICAgICAicGh5c2ljYWxPcmRpbmFscyI6IFsKICAgICAgICAxNgogICAgICBdLAogICAgICAicGh5c2ljYWxTaGEyNTYiOiBbCiAgICAgICAgIjRiOGNkOGZjNTU0M2Q4M2EwZmY4MTg5MWFmMTBlODhlZjU2OTQ0YzFkZDM3YTQwZDYxMmQzZjY5N2I2OWFiNWQiCiAgICAgIF0sCiAgICAgICJ0aW1lc3RhbXAiOiAiMTc5MTYzNzI3Ni40Mjg2NTgiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAiZmQtb3BlcmF0aW9uIiwKICAgICAgInNlbWFudGljcyI6ICJ1bmtub3duIiwKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IgogICAgfSwKICAgIHsKICAgICAgInRhc2tQaWQiOiAzLAogICAgICAic3lzY2FsbCI6ICJleGl0X2dyb3VwIiwKICAgICAgImFyZ3VtZW50cyI6ICIwIiwKICAgICAgInJlc3VsdCI6ICI/IiwKICAgICAgInJldHVyblZhbHVlIjogbnVsbCwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTcKICAgICAgXSwKICAgICAgInBoeXNpY2FsU2hhMjU2IjogWwogICAgICAgICIyZDk5M2I5NjA3MzEyOTc1YzRkZTFkZjgzODZlNmQwZGI2YWQ0YmMzZDQ5NjU1YjBkNzIzZDU3ZDhmYmU3MmZlIgogICAgICBdLAogICAgICAidGltZXN0YW1wIjogIjE3OTE2MzcyNzYuNDI4Njc3IiwKICAgICAgImNsYXNzaWZpY2F0aW9uIjogInRhc2stb3BlcmF0aW9uIiwKICAgICAgInNlbWFudGljcyI6ICJ1bmtub3duIiwKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IgogICAgfQogIF0sCiAgInVua25vd25PcGVyYXRpb25zIjogWwogICAgewogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiLAogICAgICAic3lzY2FsbCI6ICJnZXRzb2NrbmFtZSIsCiAgICAgICJjbGFzc2lmaWNhdGlvbiI6ICJ1bmNsYXNzaWZpZWQiLAogICAgICAicGh5c2ljYWxPcmRpbmFscyI6IFsKICAgICAgICA0CiAgICAgIF0KICAgIH0sCiAgICB7CiAgICAgICJ0YXNrSWRlbnRpdHkiOiAiODE1ZjdlYWFmZjljNDNhNzk5MzZkOWY2OThmMWZlMGI6cm9vdCIsCiAgICAgICJzeXNjYWxsIjogImdldHNvY2tvcHQiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgNQogICAgICBdCiAgICB9LAogICAgewogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiLAogICAgICAic3lzY2FsbCI6ICJnZXRzb2Nrb3B0IiwKICAgICAgImNsYXNzaWZpY2F0aW9uIjogInVuY2xhc3NpZmllZCIsCiAgICAgICJwaHlzaWNhbE9yZGluYWxzIjogWwogICAgICAgIDYKICAgICAgXQogICAgfSwKICAgIHsKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IiwKICAgICAgInN5c2NhbGwiOiAicmVjdmZyb20iLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgOQogICAgICBdCiAgICB9LAogICAgewogICAgICAidGFza0lkZW50aXR5IjogIjgxNWY3ZWFhZmY5YzQzYTc5OTM2ZDlmNjk4ZjFmZTBiOnJvb3QiLAogICAgICAic3lzY2FsbCI6ICJvcGVuYXQiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAiZmQtb3BlcmF0aW9uIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTAKICAgICAgXQogICAgfSwKICAgIHsKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IiwKICAgICAgInN5c2NhbGwiOiAiZnN0YXQiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTEKICAgICAgXQogICAgfSwKICAgIHsKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IiwKICAgICAgInN5c2NhbGwiOiAiaW9jdGwiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAiZmQtb3BlcmF0aW9uIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTIKICAgICAgXQogICAgfSwKICAgIHsKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IiwKICAgICAgInN5c2NhbGwiOiAibHNlZWsiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTMKICAgICAgXQogICAgfSwKICAgIHsKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IiwKICAgICAgInN5c2NhbGwiOiAibHNlZWsiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAidW5jbGFzc2lmaWVkIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTQKICAgICAgXQogICAgfSwKICAgIHsKICAgICAgInRhc2tJZGVudGl0eSI6ICI4MTVmN2VhYWZmOWM0M2E3OTkzNmQ5ZjY5OGYxZmUwYjpyb290IiwKICAgICAgInN5c2NhbGwiOiAiY2xvc2UiLAogICAgICAiY2xhc3NpZmljYXRpb24iOiAiZmQtb3BlcmF0aW9uIiwKICAgICAgInBoeXNpY2FsT3JkaW5hbHMiOiBbCiAgICAgICAgMTYKICAgICAgXQogICAgfQogIF0sCiAgImxpdmVPclVuY2xvc2VkVGFza3MiOiBbXQp9Cg=='}, 'start': {'bytes': 258, 'sha256': '51fa82324dc088c1aed719037c2d07769ead6ac13109316f2c6a93ca0a788c11', 'base64': 'eyJyb290UGlkIjogMywgInJvb3RFcG9jaCI6IHsicGlkIjogMywgInN0YXJ0VGlja3MiOiAiOTU5NDY4NiIsICJwYXJlbnRQaWQiOiAyLCAiZXhlIjogIi91c3IvYmluL3B5dGhvbjMuMTMifSwgInNlbGVjdGVkRmQiOiAzLCAiYWxpYXNGZCI6IDUsICJjYXNlIjogInNlbGVjdGVkIiwgInNvY2tldElub2RlIjogNDY3Nzg4MTQsICJzZWxlY3RlZExpbmsiOiAic29ja2V0Ols0Njc3ODgxNF0iLCAiYWxpYXNMaW5rIjogInNvY2tldDpbNDY3Nzg4MTRdIn0K'}, 'finish': {'bytes': 842, 'sha256': 'e46e81c8fd9cb7e0c9ee6db3b145eb977d266530bca14d2d810129ffced60e6e', 'base64': 'eyJyb290UGlkIjogMywgInJvb3RFcG9jaCI6IHsicGlkIjogMywgInN0YXJ0VGlja3MiOiAiOTU5NDY4NiIsICJwYXJlbnRQaWQiOiAyLCAiZXhlIjogIi91c3IvYmluL3B5dGhvbjMuMTMifSwgInNlbGVjdGVkRmQiOiAzLCAiYWxpYXNGZCI6IDUsICJjYXNlIjogInNlbGVjdGVkIiwgInNvY2tldElub2RlIjogNDY3Nzg4MTQsICJzZWxlY3RlZExpbmsiOiAic29ja2V0Ols0Njc3ODgxNF0iLCAiYWxpYXNMaW5rIjogInNvY2tldDpbNDY3Nzg4MTRdIiwgImZyYW1lSGV4IjogIjAwMGExMjM0MDEwMjAzMDQwMDAwMDA1MDAzMDAwMDA4MDAwMDAwNDIwNDAwMDAxMzY5NmU3NDY1NzI2NjYxNjM2NTJlNjQ2Zjc3NmUwMDAwMDcwMDAwMjg4MzAwMDAxNDAwMDk2OTZlNzQ2NTcyNjY2MTYzNjUwMDc3NjE2ZTAwODcwMDAwMGQwMDAyNzU3MDAwMDAwMDAwMDAwMDAwMDAwYTAwMDAwNTAxMDAwMDAwIiwgInJldHVybnMiOiBbODgsIDg4XSwgInJlY2VpdmVkSGV4IjogIjAwMGExMjM0MDEwMjAzMDQwMDAwMDA1MDAzMDAwMDA4MDAwMDAwNDIwNDAwMDAxMzY5NmU3NDY1NzI2NjYxNjM2NTJlNjQ2Zjc3NmUwMDAwMDcwMDAwMjg4MzAwMDAxNDAwMDk2OTZlNzQ2NTcyNjY2MTYzNjUwMDc3NjE2ZTAwODcwMDAwMGQwMDAyNzU3MDAwMDAwMDAwMDAwMDAwMDAwYTAwMDAwNTAxMDAwMDAwMDAwYTEyMzQwMTAyMDMwNDAwMDAwMDUwMDMwMDAwMDgwMDAwMDA0MjA0MDAwMDEzNjk2ZTc0NjU3MjY2NjE2MzY1MmU2NDZmNzc2ZTAwMDAwNzAwMDAyODgzMDAwMDE0MDAwOTY5NmU3NDY1NzI2NjYxNjM2NTAwNzc2MTZlMDA4NzAwMDAwZDAwMDI3NTcwMDAwMDAwMDAwMDAwMDAwMDBhMDAwMDA1MDEwMDAwMDAifQo='}, 'failedReport': {'bytes': 13691, 'sha256': '879e1dd61fffbc36c7b447cb482b54d2695244fb428988ca6af7fb6d0e973d5f', 'base64': 'ewogICJzY2hlbWEiOiAxLAogICJjb21wbGV0ZSI6IGZhbHNlLAogICJWTUNvbnRhY3RlZCI6IGZhbHNlLAogICJhY2NlcHRhbmNlIjogZmFsc2UsCiAgInNvdXJjZUNvbXBsZXRlIjogZmFsc2UsCiAgImV4Y2x1c2l2ZVdyaXRlclF1YWxpZmllZCI6IGZhbHNlLAogICJwZWVyU29ja2V0UXVhbGlmaWVkIjogZmFsc2UsCiAgImRlbGl2ZXJ5RHJvcCI6IG51bGwsCiAgImdsb2JhbEJhY2tsb2ciOiBudWxsLAogICJkZXNjcmlwdG9ySGlzdG9yeVF1YWxpZmllZCI6IGZhbHNlLAogICJmaW5pdGVEZXNjZW5kYW50Tm9uaW50ZXJmZXJlbmNlUXVhbGlmaWVkIjogZmFsc2UsCiAgImJpbmFyeSI6IHsKICAgICJwYXRoIjogIi92YXIvdG1wL2JtLXJpZy1zY3JhdGNoLTAxL3M1MDAtc2VsZWN0ZWRmb3JrLW5hdGl2ZTEwdjEvaW5wdXRzL3N0cmFjZSIsCiAgICAiYnl0ZXMiOiAxMzgyOTg0LAogICAgInNoYTI1NiI6ICIyZjllMmYyNWI2ODQ5ZWJiMWVmODE4OWE5Njg1YjM0YjEyNzdlMzRkNDdlZjhlNmM2OTA3NmY3ZTQ5NTA4OGVlIiwKICAgICJpZGVudGl0eSI6IHsKICAgICAgImRldmljZSI6IDIxNDQsCiAgICAgICJpbm9kZSI6IDM0NDEyNCwKICAgICAgInNpemUiOiAxMzgyOTg0LAogICAgICAidWlkIjogMAogICAgfQogIH0sCiAgInB5dGhvbiI6IHsKICAgICJwYXRoIjogIi91c3IvYmluL3B5dGhvbjMuMTMiLAogICAgImJ5dGVzIjogNjkxNTA0OCwKICAgICJzaGEyNTYiOiAiZWNmNjUxZjU0NWJjZWYwMzlkMjk1MDNhY2Y2OTVhMzg5MDNiN2U4ZTk4NjdhMWNlMDk5NGZmNjkyNGUwMjc0YiIsCiAgICAiaWRlbnRpdHkiOiB7CiAgICAgICJkZXZpY2UiOiAyMTQ0LAogICAgICAiaW5vZGUiOiAxMzg1LAogICAgICAic2l6ZSI6IDY5MTUwNDgsCiAgICAgICJ1aWQiOiAwCiAgICB9CiAgfSwKICAibW9kdWxlIjogewogICAgInBhdGgiOiAiL3Nydi9ibS1yaWcvc2VsZWN0ZWQtZm9yay1uYXRpdmUtcHJlcC1wbGFjZWhvbGRlci14eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eC9jYW5kaWRhdGUtZmluYWwvc291cmNlL3JpZy9ub3RpZnlfc291cmNlX2ZvcmtfcHJvYmUucHkiLAogICAgImJ5dGVzIjogMTgxMjMsCiAgICAic2hhMjU2IjogImUzYjQ1MDJkYmIyYTE2MGI2ZGNhNGFmODY1OTE0Y2UyMzk3ODc0YTQ1YTIzMTBmNTMxMjNhNTMxOThlNmQxZGIiLAogICAgImlkZW50aXR5IjogewogICAgICAiZGV2aWNlIjogMTYyLAogICAgICAiaW5vZGUiOiAyODE0NzQ5ODM3OTI1NjcsCiAgICAgICJzaXplIjogMTgxMjMsCiAgICAgICJ1aWQiOiAxMDAwCiAgICB9CiAgfSwKICAiZml4dHVyZVNoYTI1NiI6ICJlM2I0NTAyZGJiMmExNjBiNmRjYTRhZjg2NTkxNGNlMjM5Nzg3NGE0NWEyMzEwZjUzMTIzYTUzMTk4ZTZkMWRiIiwKICAic291cmNlUHJvdmVuYW5jZSI6IHsKICAgICJtYW5pZmVzdCI6IHsKICAgICAgInBhdGgiOiAiL3Nydi9ibS1yaWcvc2VsZWN0ZWQtZm9yay1uYXRpdmUtcHJlcC1wbGFjZWhvbGRlci14eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eC9jYW5kaWRhdGUtZmluYWwvc291cmNlLWhhc2hlcy5qc29uIiwKICAgICAgImJ5dGVzIjogMTc1MjgxLAogICAgICAic2hhMjU2IjogIjYzZDZmYzBhYzQ0M2QyODk4YWU4ODljODgyMjVjMDJkNjE3NGFhOWIyMDNhYTMyOGM4ODQ4MWY1NTVjNzAzMjAiLAogICAgICAiaWRlbnRpdHkiOiB7CiAgICAgICAgImRldmljZSI6IDE2MiwKICAgICAgICAiaW5vZGUiOiAyODE0NzQ5ODM3OTI5NTgsCiAgICAgICAgInNpemUiOiAxNzUyODEsCiAgICAgICAgInVpZCI6IDEwMDAKICAgICAgfQogICAgfSwKICAgICJuYW1lZExvYWRlZFNvdXJjZVBpbnMiOiBbCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy9ub3RpZnlfc291cmNlX2ZvcmtfcHJvYmUucHkiLAogICAgICAgICJieXRlcyI6IDE4MTIzLAogICAgICAgICJzaGEyNTYiOiAiZTNiNDUwMmRiYjJhMTYwYjZkY2E0YWY4NjU5MTRjZTIzOTc4NzRhNDVhMjMxMGY1MzEyM2E1MzE5OGU2ZDFkYiIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL2RlY2lzaW9uX3Nlc3Npb24ucHkiLAogICAgICAgICJieXRlcyI6IDQ5NzY1LAogICAgICAgICJzaGEyNTYiOiAiNTRiMjRiZTBlMzBkNTdiNTZjNjIxYjQ3MDNiMDNiZmIzZmJlNTlmOWJhYWViNzQ4YjA5OTVlNmE4M2VkNjAxMiIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL2VsYXBzZWRfY2xvY2sucHkiLAogICAgICAgICJieXRlcyI6IDE0ODIsCiAgICAgICAgInNoYTI1NiI6ICJhMWEwNDc3NjhlYWRkNTlkMjhjNWE4OGJhNWEwMzJkYjU3NmYwNDFhYTRiNTVkYmJjMjNhZWRkOGFlNTE2OGNkIgogICAgICB9LAogICAgICB7CiAgICAgICAgInJlbGF0aXZlUGF0aCI6ICJyaWcvb2JzZXJ2ZS5weSIsCiAgICAgICAgImJ5dGVzIjogNzg4MCwKICAgICAgICAic2hhMjU2IjogIjc3ZjJjOTQ2OTIyYmQ4MmVjN2M3NmU4NDU4ODUwODIxOGIwOTliODk1ZGY0YThkMmNlOTZkYWNkZGJiYjgyMzQiCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy9yaWdfY2FzZXMucHkiLAogICAgICAgICJieXRlcyI6IDExOTQzLAogICAgICAgICJzaGEyNTYiOiAiNmU2MWI4N2E5MjAyOGEwMjQ0N2I3OGMxNDUwNDdmNWRiNTNkMGJkOWFkOTk1YjQxODg4NzgyN2MyOGU5NzkwYSIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL3JpZ19ydW5uZXIucHkiLAogICAgICAgICJieXRlcyI6IDg1MjYsCiAgICAgICAgInNoYTI1NiI6ICIwY2QyNjMyYjgwYmYyMTU0ZGNkMGVhNDdlNGZiYjI5OTM2YzJjNTgzY2M5OGQ2NWMxYWVlNjBkMzFkZDE2OTBlIgogICAgICB9LAogICAgICB7CiAgICAgICAgInJlbGF0aXZlUGF0aCI6ICJyaWcvcGFzc190b3RhbHMucHkiLAogICAgICAgICJieXRlcyI6IDY5ODUsCiAgICAgICAgInNoYTI1NiI6ICI2MGZkMzY2YmQ3NzkzNzdkZjNkZmI1OGI1MWM4NDAwNGRlYjYxYTQ5ZjI0YmE5MzExODg0NTU0OWM3MzMxNzVjIgogICAgICB9LAogICAgICB7CiAgICAgICAgInJlbGF0aXZlUGF0aCI6ICJyaWcvbWVhc3VyZW1lbnRfcXVhbGl0eS5weSIsCiAgICAgICAgImJ5dGVzIjogNjQ3NCwKICAgICAgICAic2hhMjU2IjogImViNzRmOWVjZmI5ZjJkYjExN2FlNmU0ZmNiNjg3ZWQ2MmFmMjIyZWE5NmU4ZTRmYTdiZDYxZDk3ZWViNDI4OWQiCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy92bV9ib290LnB5IiwKICAgICAgICAiYnl0ZXMiOiA5MDM3LAogICAgICAgICJzaGEyNTYiOiAiNTQ2YjYxZDllMWFmOTllNTg5ZWU5ZTRlZWI5NmZlNTY0N2MwOTJhOTUwMWY0Njg1Y2MzMDg1ZmNjNGJkM2EyZiIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL2xhYl9yZXN1bWUucHkiLAogICAgICAgICJieXRlcyI6IDE0NzQzLAogICAgICAgICJzaGEyNTYiOiAiY2Y3OGEyMzc1N2FkOGE5NGZhZmI3MGU0NzQ5NmI3Y2VlNzc4NTU5YWE0NmQ2YWRkMTQwMWE2ZmYyNjg4NzNjMyIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL3BlZXJfbGlzdGVuZXIucHkiLAogICAgICAgICJieXRlcyI6IDEzMDM4LAogICAgICAgICJzaGEyNTYiOiAiZmMwZGMwMjAwNmZjOTEwNGY1YjEzMTFiNjAxZjNjZDc5Nzc3YTdhYmQyMzY0MTI5ODUzNzM0MDFhMWFhMzY0NSIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL2Zsb3dfcHJvY2Vzcy5weSIsCiAgICAgICAgImJ5dGVzIjogNTcxNywKICAgICAgICAic2hhMjU2IjogIjIwNDBiMjFhOWY2ZDA1ZjM3NDY3NWEwOWJmZjk1YmZiZTY4NDU3NTUyOGQwMTBiOWQ0MmZhNDk3MzFlYzMwMDciCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy90aHJvdWdocHV0LnB5IiwKICAgICAgICAiYnl0ZXMiOiA1MDQyLAogICAgICAgICJzaGEyNTYiOiAiMzU1MWFlMjgzNDljMmQwMTBhMjNmNWE5OTk1YjBmODY0OGQ4YTdlMzAzZmVjZGVkMDk5ZmIyMDI4YzkwMDJmNiIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL3Jlc291cmNlX29ic2VydmVyLnB5IiwKICAgICAgICAiYnl0ZXMiOiAxNTAyNiwKICAgICAgICAic2hhMjU2IjogIjA5NTZiZmY4ZjhjYmZiMjBiYmEwMjIxNWU1ZWRlMDZjOGJjOTQ5NGRjMTdlNTdjNTM4MjM1NmQxNDUwNDYwNDYiCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy9wZWVyX3Byb2Nlc3MucHkiLAogICAgICAgICJieXRlcyI6IDE2NTUzLAogICAgICAgICJzaGEyNTYiOiAiMTJkMjQwN2E2OGY5ZjAxNjBiZjFlYTFhYjc1MzllOGE3ODY2NTA2NDhhY2JiZDcwOTUzODE2ODhkZTczNDRiMCIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL3BlZXJfc3RhdGUucHkiLAogICAgICAgICJieXRlcyI6IDE0NzM2LAogICAgICAgICJzaGEyNTYiOiAiNzAxMGUzMDBjMDQ0YjE4M2IyZGNiYjJmYjk3MGI5NTIzMDBhNjViMTM1MWM4NDY1NzZlMzM1MjJmOTVhZDI0ZCIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL3BlZXJfc2Vzc2lvbnMucHkiLAogICAgICAgICJieXRlcyI6IDIyNDI2LAogICAgICAgICJzaGEyNTYiOiAiZGQ5NmI5ZmE1ZWM2MDc3N2I1MDBiYzc4YWU3ZGZiMDdkYjkzMDZlOGQ3ZTI3YmI5ZTUyZDU1YzUyYTUyMmRkMCIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL2hvc3RfdW5kZXJsYXkucHkiLAogICAgICAgICJieXRlcyI6IDI5ODYyLAogICAgICAgICJzaGEyNTYiOiAiMGRkZmM5OTdjODM4MGEzZGMxYjI5N2ZkNDk5OGYxYjI2YmM4NjU3NzM3NTczNzFmOTI4NWQ4MTMyMThiMDEyMiIKICAgICAgfSwKICAgICAgewogICAgICAgICJyZWxhdGl2ZVBhdGgiOiAicmlnL2xhYl9zZXNzaW9uLnB5IiwKICAgICAgICAiYnl0ZXMiOiAyNDM5MSwKICAgICAgICAic2hhMjU2IjogImZjZjI5YTM3YmFjMTQzMjNhN2JmZmExMmUxNjk0NjI4YjExMDRjYzAyYWMwYWM3OTFhNzJhMjE3YTg2NWQwOGMiCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy92bV90cmFjZS5weSIsCiAgICAgICAgImJ5dGVzIjogNDcyNiwKICAgICAgICAic2hhMjU2IjogImEzZDVhMzM1NjFlMTZkNjQ0OTE2NzgwNjg4ZDQ1OTlhNWUxYmJmNmZlYmU1MmEyNTNmMjE3MGY1MzVkNmE3NjgiCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy93aXJlX3Byb2R1Y2VyLnB5IiwKICAgICAgICAiYnl0ZXMiOiA2MzczMywKICAgICAgICAic2hhMjU2IjogIjVjY2E1NGViYTZhNmI3ODMzOTI3ZWI3M2Q5NzA2MTVjNjNlYjEzYmE5NTk2OGI4MTNiZjc3MDA5NGFhMDYwYTEiCiAgICAgIH0sCiAgICAgIHsKICAgICAgICAicmVsYXRpdmVQYXRoIjogInJpZy9ub3RpZnlfc291cmNlX2ZvcmsucHkiLAogICAgICAgICJieXRlcyI6IDEyOTU0LAogICAgICAgICJzaGEyNTYiOiAiZjkyZDQ3NDI4YzEyMjdlODk5Njk5MzAyMGViZGJmYWIzN2Y1MzEyZmRmNzE0YmZkZWFmNThjZDVlY2EzMTAzYyIKICAgICAgfQogICAgXSwKICAgICJmdWxsU291cmNlU2NhbiI6IGZhbHNlLAogICAgInNvdXJjZU9ubHlMb2FkZXJQcm92ZWRIZXJlIjogZmFsc2UsCiAgICAicHJlcmVxdWlzaXRlIjogInJvb3Qgc2VwYXJhdGVseSBmcm96ZW4gc291cmNlIGdhdGUgcmVxdWlyZWQiCiAgfSwKICAicHJvZmlsZSI6IFsKICAgICItZiIsCiAgICAiLXEiLAogICAgIi1JIiwKICAgICIxIiwKICAgICItdHR0IiwKICAgICItVCIsCiAgICAiLXMiLAogICAgIjY1NTM2IiwKICAgICIteHgiLAogICAgIi12IiwKICAgICItZSIsCiAgICAidHJhY2U9YWxsIiwKICAgICIteXkiCiAgXSwKICAibGltaXRzIjogewogICAgInNvdXJjZVNlY29uZHMiOiA3LAogICAgInRyYWNlclNlY29uZHMiOiAxMCwKICAgICJvd25lZFNlY29uZHMiOiAxNywKICAgICJyZW1vdGVTZWNvbmRzIjogMTgsCiAgICAibG9jYWxTZWNvbmRzIjogMjAsCiAgICAibWF4Qnl0ZXMiOiA4Mzg4NjA4LAogICAgIm1heFJlY29yZHMiOiA4MTkyLAogICAgIm1heFRhc2tzIjogNjQKICB9LAogICJydW5zIjogWwogICAgewogICAgICAiY2FzZSI6ICJzZWxlY3RlZCIsCiAgICAgICJjb21wbGV0ZSI6IGZhbHNlLAogICAgICAiZXhlY3V0aW9uIjogewogICAgICAgICJhcmd2IjogWwogICAgICAgICAgIi92YXIvdG1wL2JtLXJpZy1zY3JhdGNoLTAxL3M1MDAtc2VsZWN0ZWRmb3JrLW5hdGl2ZTEwdjEvZml4dHVyZXMvc2VsZWN0ZWQtZm9yay12MS9ydW50aW1lL2xpYmMuc28iLAogICAgICAgICAgIi0tbGlicmFyeS1wYXRoIiwKICAgICAgICAgICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2ZpeHR1cmVzL3NlbGVjdGVkLWZvcmstdjEvcnVudGltZSIsCiAgICAgICAgICAiL3Zhci90bXAvYm0tcmlnLXNjcmF0Y2gtMDEvczUwMC1zZWxlY3RlZGZvcmstbmF0aXZlMTB2MS9pbnB1dHMvc3RyYWNlIiwKICAgICAgICAgICItZiIsCiAgICAgICAgICAiLXEiLAogICAgICAgICAgIi1JIiwKICAgICAgICAgICIxIiwKICAgICAgICAgICItdHR0IiwKICAgICAgICAgICItVCIsCiAgICAgICAgICAiLXMiLAogICAgICAgICAgIjY1NTM2IiwKICAgICAgICAgICIteHgiLAogICAgICAgICAgIi12IiwKICAgICAgICAgICItZSIsCiAgICAgICAgICAidHJhY2U9YWxsIiwKICAgICAgICAgICIteXkiLAogICAgICAgICAgIi1vIiwKICAgICAgICAgICIvZGV2L3N0ZG91dCIsCiAgICAgICAgICAiLXAiLAogICAgICAgICAgIjMiCiAgICAgICAgXSwKICAgICAgICAidGltZW91dCI6IDcsCiAgICAgICAgInN0YXJ0ZWRBdE5zIjogMTc5MTYzNzI3NjQwMjE4ODk2MSwKICAgICAgICAic3RhdGUiOiAiZmluaXNoZWQiLAogICAgICAgICJwaWQiOiA0LAogICAgICAgICJmaW5pc2hlZEF0TnMiOiAxNzkxNjM3Mjc2NDMxNjE4OTgyLAogICAgICAgICJleGl0IjogMCwKICAgICAgICAiY2xlYW51cCI6IHsKICAgICAgICAgICJzdG9wcGVkIjogdHJ1ZSwKICAgICAgICAgICJlcnJvcnMiOiBbXSwKICAgICAgICAgICJwZW5kaW5nUGlkIjogbnVsbAogICAgICAgIH0sCiAgICAgICAgInN0ZG91dEJ5dGVzIjogMTEwMjMsCiAgICAgICAgInN0ZGVyckJ5dGVzIjogMCwKICAgICAgICAic3Rkb3V0IjogewogICAgICAgICAgInBhdGgiOiAiL3Zhci90bXAvYm0tcmlnLXNjcmF0Y2gtMDEvczUwMC1zZWxlY3RlZGZvcmstbmF0aXZlMTB2MS9maXh0dXJlcy9zZWxlY3RlZC1mb3JrLXYxL3NlbGVjdGVkL2NhcHR1cmUuc3Rkb3V0IiwKICAgICAgICAgICJieXRlcyI6IDExMDIzLAogICAgICAgICAgInNoYTI1NiI6ICIyODQ0ZGIwYmMwODBmYTEyNDYxZTRiODUzMGVhZGZkNzFjMGI4ZDBlOWNmN2ZlM2FkZmQ2ZDJkZWEzNzY0OTc4IiwKICAgICAgICAgICJ0cnVuY2F0ZWQiOiBmYWxzZQogICAgICAgIH0sCiAgICAgICAgInN0ZGVyciI6IHsKICAgICAgICAgICJwYXRoIjogIi92YXIvdG1wL2JtLXJpZy1zY3JhdGNoLTAxL3M1MDAtc2VsZWN0ZWRmb3JrLW5hdGl2ZTEwdjEvZml4dHVyZXMvc2VsZWN0ZWQtZm9yay12MS9zZWxlY3RlZC9jYXB0dXJlLnN0ZGVyciIsCiAgICAgICAgICAiYnl0ZXMiOiAwLAogICAgICAgICAgInNoYTI1NiI6ICJlM2IwYzQ0Mjk4ZmMxYzE0OWFmYmY0Yzg5OTZmYjkyNDI3YWU0MWU0NjQ5YjkzNGNhNDk1OTkxYjc4NTJiODU1IiwKICAgICAgICAgICJ0cnVuY2F0ZWQiOiBmYWxzZQogICAgICAgIH0KICAgICAgfSwKICAgICAgImZpeHR1cmVTdGFydCI6IHsKICAgICAgICAicGF0aCI6ICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2ZpeHR1cmVzL3NlbGVjdGVkLWZvcmstdjEvc2VsZWN0ZWQvZml4dHVyZS1zdGFydC5qc29uIiwKICAgICAgICAiYnl0ZXMiOiAyNTgsCiAgICAgICAgInNoYTI1NiI6ICI1MWZhODIzMjRkYzA4OGMxYWVkNzE5MDM3YzJkMDc3NjllYWQ2YWMxMzEwOTMxNmYyYzZhOTNjYTBhNzg4YzExIiwKICAgICAgICAiaWRlbnRpdHkiOiB7CiAgICAgICAgICAiZGV2aWNlIjogMjE0NCwKICAgICAgICAgICJpbm9kZSI6IDM0NDE0NywKICAgICAgICAgICJzaXplIjogMjU4LAogICAgICAgICAgInVpZCI6IDAKICAgICAgICB9CiAgICAgIH0sCiAgICAgICJmaXh0dXJlRXBvY2giOiB7CiAgICAgICAgInBpZCI6IDMsCiAgICAgICAgInN0YXJ0VGlja3MiOiAiOTU5NDY4NiIsCiAgICAgICAgInBhcmVudFBpZCI6IDIsCiAgICAgICAgImV4ZSI6ICIvdXNyL2Jpbi9weXRob24zLjEzIgogICAgICB9LAogICAgICAidHJhY2VyRXBvY2giOiB7CiAgICAgICAgInBpZCI6IDQsCiAgICAgICAgInN0YXJ0VGlja3MiOiAiOTU5NDY5NiIsCiAgICAgICAgInBhcmVudFBpZCI6IDIsCiAgICAgICAgImV4ZSI6ICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2ZpeHR1cmVzL3NlbGVjdGVkLWZvcmstdjEvcnVudGltZS9saWJjLnNvIgogICAgICB9LAogICAgICAib3duZWRDb250aW51ZSI6IHRydWUsCiAgICAgICJmaXh0dXJlRXhpdCI6IDAsCiAgICAgICJyYXciOiB7CiAgICAgICAgInBhdGgiOiAiL3Zhci90bXAvYm0tcmlnLXNjcmF0Y2gtMDEvczUwMC1zZWxlY3RlZGZvcmstbmF0aXZlMTB2MS9maXh0dXJlcy9zZWxlY3RlZC1mb3JrLXYxL3NlbGVjdGVkL2NhcHR1cmUuc3Rkb3V0IiwKICAgICAgICAiYnl0ZXMiOiAxMTAyMywKICAgICAgICAic2hhMjU2IjogIjI4NDRkYjBiYzA4MGZhMTI0NjFlNGI4NTMwZWFkZmQ3MWMwYjhkMGU5Y2Y3ZmUzYWRmZDZkMmRlYTM3NjQ5NzgiLAogICAgICAgICJpZGVudGl0eSI6IHsKICAgICAgICAgICJkZXZpY2UiOiAyMTQ0LAogICAgICAgICAgImlub2RlIjogMzQ0MTUyLAogICAgICAgICAgInNpemUiOiAxMTAyMywKICAgICAgICAgICJ1aWQiOiAwCiAgICAgICAgfQogICAgICB9LAogICAgICAiZGlhZ25vc3RpYyI6IHsKICAgICAgICAicGF0aCI6ICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2ZpeHR1cmVzL3NlbGVjdGVkLWZvcmstdjEvc2VsZWN0ZWQvY2FwdHVyZS5zdGRlcnIiLAogICAgICAgICJieXRlcyI6IDAsCiAgICAgICAgInNoYTI1NiI6ICJlM2IwYzQ0Mjk4ZmMxYzE0OWFmYmY0Yzg5OTZmYjkyNDI3YWU0MWU0NjQ5YjkzNGNhNDk1OTkxYjc4NTJiODU1IiwKICAgICAgICAiaWRlbnRpdHkiOiB7CiAgICAgICAgICAiZGV2aWNlIjogMjE0NCwKICAgICAgICAgICJpbm9kZSI6IDM0NDE1MywKICAgICAgICAgICJzaXplIjogMCwKICAgICAgICAgICJ1aWQiOiAwCiAgICAgICAgfQogICAgICB9LAogICAgICAibGVkZ2VyIjogewogICAgICAgICJwYXRoIjogIi92YXIvdG1wL2JtLXJpZy1zY3JhdGNoLTAxL3M1MDAtc2VsZWN0ZWRmb3JrLW5hdGl2ZTEwdjEvZml4dHVyZXMvc2VsZWN0ZWQtZm9yay12MS9zZWxlY3RlZC9sZWRnZXIuanNvbiIsCiAgICAgICAgImJ5dGVzIjogMjg2MDksCiAgICAgICAgInNoYTI1NiI6ICI3NWExMjcxOTg0NmIyZjk2NDUwY2JkNjAwYjNiNzMxZmUzODEwODM0ZGZiYTU2MGExMGI2NzdhNjkyYzkzMzQ5IiwKICAgICAgICAiaWRlbnRpdHkiOiB7CiAgICAgICAgICAiZGV2aWNlIjogMjE0NCwKICAgICAgICAgICJpbm9kZSI6IDM0NDE0NiwKICAgICAgICAgICJzaXplIjogMjg2MDksCiAgICAgICAgICAidWlkIjogMAogICAgICAgIH0KICAgICAgfSwKICAgICAgInBhcnNlckNvbXBsZXRlIjogdHJ1ZSwKICAgICAgInRhc2tMaW5lYWdlUXVhbGlmaWVkIjogdHJ1ZSwKICAgICAgInRhc2tDbG9zdXJlUXVhbGlmaWVkIjogdHJ1ZSwKICAgICAgInBoeXNpY2FsUmVjb3JkcyI6IDE4LAogICAgICAicGFpcmVkTG9naWNhbFJlY29yZHMiOiAwLAogICAgICAiZml4dHVyZUZpbmlzaCI6IHsKICAgICAgICAicGF0aCI6ICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2ZpeHR1cmVzL3NlbGVjdGVkLWZvcmstdjEvc2VsZWN0ZWQvZml4dHVyZS1maW5pc2guanNvbiIsCiAgICAgICAgImJ5dGVzIjogODQyLAogICAgICAgICJzaGEyNTYiOiAiZTQ2ZTgxYzhmZDljYjdlMGM5ZWU2ZGIzYjE0NWViOTc3ZDI2NjUzMGJjYTE0ZDJkODEwMTI5ZmZjZWQ2MGU2ZSIsCiAgICAgICAgImlkZW50aXR5IjogewogICAgICAgICAgImRldmljZSI6IDIxNDQsCiAgICAgICAgICAiaW5vZGUiOiAzNDQxNDgsCiAgICAgICAgICAic2l6ZSI6IDg0MiwKICAgICAgICAgICJ1aWQiOiAwCiAgICAgICAgfQogICAgICB9CiAgICB9CiAgXSwKICAiZXJyb3JzIjogWwogICAgIlZhbHVlRXJyb3I6IHNlbGVjdGVkIHNvY2tldCB1bnN1cHBvcnRlZCBGRCBhbm5vdGF0aW9uIgogIF0sCiAgInNlbGVjdGVkU29ja2V0Rm9ybWF0dGVyUmVxdWVzdGVkIjogdHJ1ZSwKICAic2VsZWN0ZWRTb2NrZXRMZWRnZXJRdWFsaWZpZWQiOiBmYWxzZSwKICAicnVudGltZSI6IHsKICAgICJzY2hlbWEiOiAxLAogICAgIm1vZGUiOiAib3duZWQtbXVzbCIsCiAgICAiZWxmIjogewogICAgICAiZm9ybWF0IjogIkVMRjY0IiwKICAgICAgImJ5dGVPcmRlciI6ICJsaXR0bGUiLAogICAgICAibWFjaGluZSI6ICJ4ODZfNjQiLAogICAgICAicm9sZSI6ICJ0cmFjZXIiLAogICAgICAiaW50ZXJwcmV0ZXIiOiAiL2xpYi9sZC1tdXNsLXg4Nl82NC5zby4xIiwKICAgICAgIm5lZWRlZCI6IFsKICAgICAgICAibGliZ2NjX3Muc28uMSIsCiAgICAgICAgImxpYmMuc28iCiAgICAgIF0sCiAgICAgICJhbHRlcm5hdGVMaWJyYXJ5UGF0aCI6IGZhbHNlLAogICAgICAiZGVjb2RlZEZyb21SZXRhaW5lZElucHV0Qnl0ZXMiOiB0cnVlCiAgICB9LAogICAgImxpYnJhcmllc0VMRiI6IFsKICAgICAgewogICAgICAgICJmb3JtYXQiOiAiRUxGNjQiLAogICAgICAgICJieXRlT3JkZXIiOiAibGl0dGxlIiwKICAgICAgICAibWFjaGluZSI6ICJ4ODZfNjQiLAogICAgICAgICJyb2xlIjogImxvYWRlciIsCiAgICAgICAgImludGVycHJldGVyIjogbnVsbCwKICAgICAgICAibmVlZGVkIjogW10sCiAgICAgICAgImFsdGVybmF0ZUxpYnJhcnlQYXRoIjogZmFsc2UsCiAgICAgICAgImRlY29kZWRGcm9tUmV0YWluZWRJbnB1dEJ5dGVzIjogdHJ1ZQogICAgICB9LAogICAgICB7CiAgICAgICAgImZvcm1hdCI6ICJFTEY2NCIsCiAgICAgICAgImJ5dGVPcmRlciI6ICJsaXR0bGUiLAogICAgICAgICJtYWNoaW5lIjogIng4Nl82NCIsCiAgICAgICAgInJvbGUiOiAibGliZ2NjIiwKICAgICAgICAiaW50ZXJwcmV0ZXIiOiBudWxsLAogICAgICAgICJuZWVkZWQiOiBbCiAgICAgICAgICAibGliYy5zbyIKICAgICAgICBdLAogICAgICAgICJhbHRlcm5hdGVMaWJyYXJ5UGF0aCI6IGZhbHNlLAogICAgICAgICJkZWNvZGVkRnJvbVJldGFpbmVkSW5wdXRCeXRlcyI6IHRydWUKICAgICAgfQogICAgXSwKICAgICJvcmlnaW5hbFBpbnMiOiBbCiAgICAgIHsKICAgICAgICAicGF0aCI6ICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2lucHV0cy9saWJjLnNvIiwKICAgICAgICAiYnl0ZXMiOiAzNDUyMTg0LAogICAgICAgICJzaGEyNTYiOiAiMWE0N2VkOGYxODUxNTQ5NmIzYTFlZmZjZjcwNzRjNDRmYWE0ZTA5NzJhN2ZiNGVmMWYzOGFkNTEzZmMyYTY2OSIsCiAgICAgICAgImlkZW50aXR5IjogewogICAgICAgICAgImRldmljZSI6IDIxNDQsCiAgICAgICAgICAiaW5vZGUiOiAzNDQxMjUsCiAgICAgICAgICAic2l6ZSI6IDM0NTIxODQsCiAgICAgICAgICAidWlkIjogMAogICAgICAgIH0KICAgICAgfSwKICAgICAgewogICAgICAgICJwYXRoIjogIi92YXIvdG1wL2JtLXJpZy1zY3JhdGNoLTAxL3M1MDAtc2VsZWN0ZWRmb3JrLW5hdGl2ZTEwdjEvaW5wdXRzL2xpYmdjY19zLnNvLjEiLAogICAgICAgICJieXRlcyI6IDU3NzUyMCwKICAgICAgICAic2hhMjU2IjogImJjNzBlNDgzOTgxMTBjNDM2MDY0YWY4N2Y3MDMzMDFkOTg0M2MxYzI4NDQwY2E2Zjg5NmI3MWQ1YWNmZjc3ZjQiLAogICAgICAgICJpZGVudGl0eSI6IHsKICAgICAgICAgICJkZXZpY2UiOiAyMTQ0LAogICAgICAgICAgImlub2RlIjogMzQ0MTI2LAogICAgICAgICAgInNpemUiOiA1Nzc1MjAsCiAgICAgICAgICAidWlkIjogMAogICAgICAgIH0KICAgICAgfQogICAgXSwKICAgICJjb3B5UGlucyI6IFsKICAgICAgewogICAgICAgICJwYXRoIjogIi92YXIvdG1wL2JtLXJpZy1zY3JhdGNoLTAxL3M1MDAtc2VsZWN0ZWRmb3JrLW5hdGl2ZTEwdjEvZml4dHVyZXMvc2VsZWN0ZWQtZm9yay12MS9ydW50aW1lL2xpYmMuc28iLAogICAgICAgICJieXRlcyI6IDM0NTIxODQsCiAgICAgICAgInNoYTI1NiI6ICIxYTQ3ZWQ4ZjE4NTE1NDk2YjNhMWVmZmNmNzA3NGM0NGZhYTRlMDk3MmE3ZmI0ZWYxZjM4YWQ1MTNmYzJhNjY5IiwKICAgICAgICAiaWRlbnRpdHkiOiB7CiAgICAgICAgICAiZGV2aWNlIjogMjE0NCwKICAgICAgICAgICJpbm9kZSI6IDM0NDE0MywKICAgICAgICAgICJzaXplIjogMzQ1MjE4NCwKICAgICAgICAgICJ1aWQiOiAwCiAgICAgICAgfQogICAgICB9LAogICAgICB7CiAgICAgICAgInBhdGgiOiAiL3Zhci90bXAvYm0tcmlnLXNjcmF0Y2gtMDEvczUwMC1zZWxlY3RlZGZvcmstbmF0aXZlMTB2MS9maXh0dXJlcy9zZWxlY3RlZC1mb3JrLXYxL3J1bnRpbWUvbGliZ2NjX3Muc28uMSIsCiAgICAgICAgImJ5dGVzIjogNTc3NTIwLAogICAgICAgICJzaGEyNTYiOiAiYmM3MGU0ODM5ODExMGM0MzYwNjRhZjg3ZjcwMzMwMWQ5ODQzYzFjMjg0NDBjYTZmODk2YjcxZDVhY2ZmNzdmNCIsCiAgICAgICAgImlkZW50aXR5IjogewogICAgICAgICAgImRldmljZSI6IDIxNDQsCiAgICAgICAgICAiaW5vZGUiOiAzNDQxNDQsCiAgICAgICAgICAic2l6ZSI6IDU3NzUyMCwKICAgICAgICAgICJ1aWQiOiAwCiAgICAgICAgfQogICAgICB9CiAgICBdLAogICAgImRpcmVjdG9yeSI6ICIvdmFyL3RtcC9ibS1yaWctc2NyYXRjaC0wMS9zNTAwLXNlbGVjdGVkZm9yay1uYXRpdmUxMHYxL2ZpeHR1cmVzL3NlbGVjdGVkLWZvcmstdjEvcnVudGltZSIsCiAgICAibGlicmFyeUJ5dGVzIjogNDAyOTcwNCwKICAgICJjb3B5Qnl0ZXMiOiA0MDI5NzA0LAogICAgImtub3duQ29weUJ5dGVzIjogNDAyOTcwNCwKICAgICJjb3B5Q2Vuc3VzQ29tcGxldGUiOiB0cnVlLAogICAgInVudmVyaWZpZWRDb3BpZXMiOiBbXSwKICAgICJsaWJyYXJ5U2VhcmNoU2NvcGUiOiAib3duZWQgZGlyZWN0b3J5IHdpdGggZXhhY3QgdHdvIHJlZ3VsYXIgY29waWVzIiwKICAgICJieXRlQ2FwIjogODM4ODYwOCwKICAgICJydW50aW1lQnl0ZXNDb3VudEFzQ2FwdHVyZSI6IGZhbHNlLAogICAgImxvYWRlckVudmlyb25tZW50UG9saWN5IjogInJlbW92ZSBMRF8qIHZhcmlhYmxlcyBmcm9tIG93bmVkIHRyYWNlci9maXh0dXJlIGVudmlyb25tZW50IG9ubHkiLAogICAgImNhcGFiaWxpdHlRdWFsaWZpZWQiOiBmYWxzZQogIH0sCiAgIm1hY2hpbmVFbGFwc2VkU2Vjb25kcyI6IDAuNDQ3MTkyMTc5LAogICJuYXRpdmVQcm9maWxlUXVhbGlmaWVkIjogZmFsc2UKfQo='}}


class SelectedFdHexAnnotationTests(unittest.TestCase):
    @staticmethod
    def encoded(text):return ''.join('\\x%02x'%byte for byte in text.encode('ascii'))

    def test_full_hex_non_socket_is_bounded_classification_with_original_annotation(self):
        for text in ('pipe:[46778816]','/tmp/output','anon_inode:[eventfd]','/tmp/with space'):
            encoded=self.encoded(text);value=selected.fd_reference('7<'+encoded+'>')
            self.assertEqual(value,dict(fd=7,kind='non-socket',selfInode=None,annotation=encoded,peerQualified=False))

    def test_encoded_socket_self_peer_or_unknown_never_become_non_socket(self):
        for text in ('socket:[10100]','UNIX:[10100]','UNIX-STREAM:[10100->20200]',
                     'TCP:[10100:127.0.0.1:1->127.0.0.1:2]','NETLINK:[10100:0]',
                     '10100->20200','pipe:[0]','anon_inode:[unknown value]','relative/path'):
            with self.subTest(text=text),self.assertRaises(ValueError):selected.fd_reference('5<'+self.encoded(text)+'>')

    def test_mixed_malformed_escaped_or_nonprintable_hex_refuses(self):
        for annotation in (r'\x70ipe:[9]',r'pipe:\x5b9]',r'/tmp/\x66',r'\x7',r'\xGG',r'\x70\x69\x70',
                           r'\x2f\x00',r'\x2f\x0a',r'\x2f\x1f',r'\x2f\x7f',r'\x2f\x80',r'\x2f\xff'):
            with self.subTest(annotation=annotation),self.assertRaises(ValueError):selected.fd_reference('5<'+annotation+'>')

    def test_hex_caps_checked_before_materializing_and_plain_self_unchanged(self):
        with self.assertRaises(ValueError):selected.fd_reference('5<'+r'\x2f'*2049+'>')
        with self.assertRaises(ValueError):selected.fd_reference('5<'+r'\x2f'*2048+'>') # total text >8192
        value=selected.fd_reference('5<'+self.encoded('/'+'a'*2045)+'>')
        self.assertIsNone(value['selfInode']);self.assertEqual(value['kind'],'non-socket')
        self.assertEqual(selected.fd_reference('5<UNIX-STREAM:[10100->20200]>')['selfInode'],10100)
        self.assertEqual(selected.fd_reference('5<TCP:[30000:127.0.0.1:1->127.0.0.1:2]>')['selfInode'],30000)


    def test_full_hex_unrelated_attempt_stays_retained_and_encoded_socket_refuses(self):
        pipe=self.encoded('pipe:[900]')
        raw=line(101,'write(9<'+pipe+'>, "\\x61", 1) = 1 <0.000001>')+send()
        value=replay(raw);self.assertTrue(value['qualifiedLedgerAvailable']);self.assertEqual(len(value['allWriteAttempts']),2)
        self.assertFalse(value['allWriteAttempts'][0]['selected']);self.assertIsNone(value['allWriteAttempts'][0]['selfInode'])
        unknown=raw.replace(pipe.encode(),self.encoded('socket:[900]').encode())
        refused=replay(unknown);self.assertFalse(refused['qualifiedLedgerAvailable']);self.assertEqual(len(refused['allWriteAttempts']),2)
        self.assertIsNone(refused['allWriteAttempts'][0]['selected'])

    def native_bytes(self):
        import base64
        values={}
        for name,pin in REAL_NATIVE_11023.items():
            raw=base64.b64decode(pin['base64'],validate=True)
            self.assertEqual(len(raw),pin['bytes']);self.assertEqual(hashlib.sha256(raw).hexdigest(),pin['sha256']);values[name]=raw
        return values

    def test_real_11023_byte_closed_native_full_raw_replay_without_fences_or_relabel(self):
        import notify_source_fork as fork
        import wire_producer as producer
        import ubus_wire as wire
        raw=self.native_bytes();initial=json.loads(raw['start']);finished=json.loads(raw['finish']);stored=json.loads(raw['ledger'])
        self.assertEqual(len(raw['trace']),11023);self.assertEqual(hashlib.sha256(raw['trace']).hexdigest(),'2844db0bc080fa12461e4b8530eadfd71c0b8d0e9cf7fe3adfd6d2dea3764978')
        ledger=fork.replay(raw['trace'],root_pid=initial['rootPid'],root_epoch=initial['rootEpoch'],run_id=stored['runId'],selected_fd=initial['selectedFd'],socket_annotations=True)
        self.assertEqual(ledger,stored);self.assertTrue(ledger['parserComplete']);self.assertTrue(ledger['taskClosureQualified']);self.assertEqual(ledger['physicalRecords'],18)
        frames=[];non_socket=[];attempts=[]
        for call in ledger['calls']:
            if call['syscall'] not in fork.WRITES:continue
            parts=producer._split(call['arguments']);ref=selected.fd_reference(parts[0]);attempts.append(ref)
            if ref['kind']=='non-socket':non_socket.append(ref);continue
            self.assertEqual(ref['selfInode'],initial['socketInode']);self.assertEqual(call['syscall'],'sendmsg')
            buffers,sizes=producer._buffers('sendmsg',parts)
            self.assertEqual(len(buffers),2);self.assertEqual(sizes[0],8);self.assertEqual([len(b) for b in buffers],list(sizes));self.assertEqual(call['returnValue'],sum(sizes))
            body=b''.join(buffers);wire.decode_frame(body);frames.append((ref['fd'],body.hex()))
        self.assertEqual([fd for fd,body in frames],[initial['selectedFd'],initial['aliasFd']])
        self.assertEqual([body for fd,body in frames],[finished['frameHex']]*2)
        self.assertEqual(finished['returns'],[88,88]);self.assertEqual(finished['receivedHex'],finished['frameHex']*2)
        self.assertEqual(len(attempts),4);self.assertEqual(len(non_socket),2)
        self.assertTrue(all(ref['selfInode'] is None and ref['peerQualified'] is False and ref['annotation'].startswith(r'\x') for ref in non_socket))
        failed=json.loads(raw['failedReport']);self.assertFalse(failed['complete']);self.assertFalse(failed['nativeProfileQualified']);self.assertEqual(failed['errors'],['ValueError: selected socket unsupported FD annotation'])
        self.assertEqual(failed['runs'][0]['fixtureExit'],0);self.assertEqual(failed['runs'][0]['execution']['exit'],0)
        self.assertFalse(failed['sourceComplete']);self.assertFalse(failed['acceptance']);self.assertIsNone(failed['deliveryDrop'])

    def test_failed_native_report_stays_failed_even_after_fd_formatter_can_replay(self):
        import notify_finite_delivery as finite
        report=json.loads(self.native_bytes()['failedReport'])
        with self.assertRaises(ValueError):finite.native_formatter(report,lambda pin,cap:None)


if __name__=='__main__':unittest.main()



def capacity_holder_fixture(*,closing=False,large=True):
    """Generated 593-process/8,559-FD accounting, never a runtime census."""
    from test_notify_source_capture import HolderWatchdogConsumerTests
    context=HolderWatchdogConsumerTests().context()
    row=holder(closing=closing)
    row['identities'].extend([1000+i,1,str(10000000000000000000+i),[[1000+i,1,str(10000000000000000000+i)]]] for i in range(591))
    row['taskReads']=2*592;row['statAndTextReads']=8*592+2
    row['fdReads']=4*8559
    row['readBytes']=1500000
    row['monoBefore']=[108,0] if closing else [99,0]
    row['monoAfter']=[108,1000] if closing else [99,1000]
    row=json.loads(HolderWatchdogConsumerTests().contextual(encode(row),context))
    if large:
        proof=row['observation'];proof['attempts']=2
        failed=dict(readBytes=3<<20,statAndTextReads=6000,fdReads=4*8559,taskReads=1000)
        proof['failedCounts']=failed
        proof['failures']=[dict(schema=1,kind='authenticated watchdog child stat disappearance',attempt=1,
            phase='closing',path='/proc/301/stat',readError='No such file or directory',identity=[301,300,'3010'],
            processes=[str(r[0]) for r in row['identities']]+['301'],completed=copy.deepcopy(row['identities']),
            first=dict(identities=copy.deepcopy(row['identities']),holders=copy.deepcopy(row['holders'])),
            mono=[98,0],counters=failed)]
        for key,value in failed.items():row[key]+=value
    return encode(row),context


class SupportedCapacityHolderTests(unittest.TestCase):
    def test_generated593_cumulative_wd_proof_and_default64k_are_separate(self):
        raw,context=capacity_holder_fixture();self.assertGreater(len(raw),65536)
        value=selected.holder_value(raw,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context)
        self.assertEqual(len(value['identities']),593);self.assertEqual(value['observation']['successCounts']['fdReads'],4*8559)
        self.assertGreater(value['fdReads'],65536);self.assertGreater(value['statAndTextReads'],10000)
        self.assertEqual(selected.holder_output_cap(),65536);self.assertEqual(selected.holder_output_cap(context),512<<10)
        exact=b' '*((512<<10)-len(raw))+raw
        self.assertEqual(len(exact),512<<10)
        self.assertEqual(selected.holder_value(exact,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context),value)
        self.assertEqual(selected.holder_program(),selected.HOLDERS)
        with self.assertRaises(ValueError):selected.holder_value(raw,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100)
        for key,bound in (('fdReads',131072),('statAndTextReads',32768),('readBytes',8<<20),('taskReads',4096)):
            bad=json.loads(raw);delta=bound+1-bad[key];bad[key]+=delta;bad['observation']['authenticationCounts'][key]+=delta
            with self.subTest(key=key),self.assertRaises(ValueError):selected.holder_value(encode(bad),boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context)
        with self.assertRaises(ValueError):selected.holder_value(b' '*(512<<10)+raw,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context)
        for context in (None,True,{}):
            with self.assertRaises(ValueError):selected.holder_value(raw,boot=STREAM['boot'],pid=101,start_ticks=1010,socket_inode=10100,watchdog_context=context)

