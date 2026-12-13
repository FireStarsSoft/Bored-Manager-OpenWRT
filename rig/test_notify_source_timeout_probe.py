import copy
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

import notify_source_timeout_probe as probe
from test_notify_source_signal import NONCE, BOOT, proc, snap, rows, encode


def owned(pid=120,exe='/usr/bin/ucode',parent=100,ticks='25'):
    status='Pid:\t%s\nUid:\t0\t0\t0\t0\n'%pid
    return dict(stat=proc(pid,parent,ticks),cmdline=exe+'\0'+NONCE+'\0',exe=exe,status=status)


def timeout_owned(pid,seconds,variant):
    row=owned(pid,'/bin/busybox')
    args=['/bin/busybox','timeout','-s','KILL',str(seconds)]
    args+=['/bin/sh','-s','--',NONCE,variant] if seconds==18 else ['/usr/bin/ucode','--','-',NONCE,variant]
    row['cmdline']='\0'.join(args)+'\0';return row


def wall():
    h=rows()[0];h.update(variant='hardwall',owned=[owned(),timeout_owned(119,18,'hardwall'),timeout_owned(118,1,'hardwall')])
    return [h,dict(schema=1,kind='wallReceipt',nonce=NONCE,mono=[101,0],innerReturn=137)]


def callbacks(blocked=False):
    h,f=rows('timeout',blocked,True)
    for r in (h,f):r['owned']=[owned(),timeout_owned(119,18,'timeout')]
    return [h,f]


def runtime_rows():
    paths=['/usr/bin/ucode','/usr/lib/ucode/fs.so','/usr/lib/ucode/uloop.so','/lib/libubox.so']
    def pin(path,i):
        return dict(path=path,sha256=str(i)*64,identity=dict(dev=dict(major=8,minor=1),inode=i,uid=0,gid=0,
                    mode=493,nlink=1,size=1024,mtime=100,ctime=100,type='file'))
    files={p:pin(p,i+1) for i,p in enumerate(paths)}
    maps=[];mappings=[]
    for i,(path,value) in enumerate(files.items()):
        maps.append('%x-%x r-xp 00000000 08:01 %d %s'%(4096*(i+1),4096*(i+2),i+1,path))
        mappings.append(dict(path=path,permissions='r-xp',offset='00000000',sha256=value['sha256']))
    maps.append('5000-6000 rw-p 00000000 00:00 0 ')
    r=dict(busybox=pin('/bin/busybox',5),ucode=files['/usr/bin/ucode'],files=files,mappings=mappings,maps='\n'.join(maps)+'\n')
    return [dict(schema=1,kind='runtime',nonce=NONCE,bootId=BOOT,runtime=r)]


def tool_rows():
    pin=runtime_rows()[0]['runtime']['busybox']
    values=[dict(input=p,state='absent',chain=[],missing=p) for p in probe.TOOL_PATHS]
    values[3]=dict(input='/bin/busybox',state='present',chain=[dict(path='/bin/busybox',identity=pin['identity'],target=None)],pin=pin)
    p=copy.deepcopy(pin);p['path']='/bin/kill'
    values[5]=dict(input='/bin/kill',state='present',chain=[dict(path='/bin/kill',identity=p['identity'],target=None)],pin=p)
    return [dict(schema=1,kind='tools',nonce=NONCE,bootId=BOOT,mono=[100,0],tools=values)]


def owned_fixture(mode,blocked=False):
    def clock(ns):return [100+ns//1000000000,ns%1000000000]
    def row(pid,role,parent=100,ticks='25',mask=0,exe='/usr/bin/ucode'):
        v=owned(pid,exe,parent,ticks);v['cmdline']=exe+'\0--\0-\0'+NONCE+'\0'+role+'\0'
        v['status']+='SigBlk:\t0000000000000000\nSigCgt:\t%016x\nSigIgn:\t0000000000000000\n'%mask
        return v
    parent=row(100,'',1,'10',exe='/bin/busybox');parent['cmdline']='/bin/sh\0-s\0--\0'+NONCE+'\0'+mode+'\0'
    target=row(130,'owned-signal-fixture' if mode=='fixture' else 'owned-target-'+mode,ticks='35',mask=16896 if mode=='fixture' else 512)
    sender=proc(140,100,'45');out=[]
    def obj(kind,**fields):return dict(schema=2,kind=kind,nonce=NONCE,**fields)
    def send(sig,issuer,value,role,ns,helper):
        s=proc(helper,issuer['pid'],str(helper))
        out.append('bm-owned-kill '+NONCE+' '+sig+' '+s['raw'].rstrip('\n'))
        out.append(obj('signal',role=role,signal=sig,issuer=issuer,target=value,before=clock(ns),mono=clock(ns+10000000),**{'return':0}))
    if mode=='fixture':
        out+=[obj('fixtureReady',self=target,parent=parent,mono=clock(0)),obj('fixtureSender',self=sender,target=target['stat'],begin=clock(20000000),mono=clock(40000000))]
        send('USR1',sender,target['stat'],'owned-signal-fixture',100000000,150)
        send('TERM',sender,target['stat'],'owned-signal-fixture',200000000,151)
        out+=[obj('fixtureEnd',self=target['stat'],mono=clock(1000000000),flags=['USR1','TERM']),'bm-owned-parent '+NONCE+' fixture 0 0']
        return out
    watch=row(120,'owned-watch-'+mode,mask=16384)
    watch['cmdline']+='100\0'+'100\0'+'0\0'
    out+=['bm-owned-start '+NONCE+' '+mode+' 100 100 0',obj('watchReady',mode=mode,self=watch,parent=parent,launch=clock(0),mono=clock(10000000)),
          'bm-owned-ready '+NONCE+' 120 25 100 10000000 100 20000000',obj('targetGate',mode=mode,self=target,mono=clock(30000000))]
    send('USR1',watch['stat'],target['stat'],'owned-target-'+mode,40000000,150)
    out.append(obj('targetArmed',mode=mode,self=target['stat'],mono=clock(60000000)))
    if mode=='timeout':
        h,f=rows('timeout',blocked,True)
        for v in [h['beforeInit'],f['afterInit'],f['afterLoop']]:
            v['mono']=clock(probe.mono(v['mono'])-100000000000+100000000);v['stat']=target['stat'];v['status']=v['status'].replace('Pid:\t120','Pid:\t130')
        for i,child in enumerate(f['children']):child['pid']=180+i;child['stat']=proc(180+i,130,str(80+i))
        for cb in f['callbacks']:cb['mono']=clock(probe.mono(cb['mono'])-100000000000+100000000)
        h['owned']=f['owned']=[target,watch,parent];out.extend([h,f]);endns=1200000000
    else:
        send('KILL',watch['stat'],target['stat'],'owned-target-'+mode,1080000000,151);endns=1100000000
    send('TERM',sender,watch['stat'],'owned-watch-'+mode,endns,152)
    out.append(obj('watchEnd',mode=mode,self=watch['stat'],mono=clock(endns+20000000),cancelled=True,forced=False,stopped=mode=='hardwall',target=target['stat'],armed=clock(80000000)))
    out.append(obj('cancelDone',self=sender,target=watch['stat'],mono=clock(endns+30000000)))
    out.append('bm-owned-parent '+NONCE+' '+mode+(' 137 0 0' if mode=='hardwall' else ' 0 0 0'))
    return out


def owned_encode(rows_):return b''.join((v if isinstance(v,str) else json.dumps(v)).encode()+b'\n' for v in rows_)



def fixture_streams(raw,mode='timeout',*,marker=False):
    """Route the old semantic unit transcript, not production or native output.

    Production receives two actual files. This adapter preserves old mutation
    coverage while new tests below call the paired decoder without this adapter.
    """
    out=[];err=[]
    for line in raw.splitlines(keepends=True):
        # Preserve malformed bytes on stdout for the real decoder to reject.
        try:v=json.loads(line) if line.startswith(b'{') else None
        except (ValueError,UnicodeError):v=None
        kind=v.get('kind') if type(v) is dict else None
        signal_=v.get('signal') if type(v) is dict else line.split(b' ')[2].decode() if line.startswith(b'bm-owned-kill ') else None
        watcher=kind in ('watchReady','watchEnd','fixtureSender') or (kind=='signal' or line.startswith(b'bm-owned-kill ')) and (mode=='fixture' or signal_ in ('USR1','KILL'))
        (err if watcher else out).append(line)
    return b''.join(out),b''.join(err)+(b'bm-source-watchdog rc=0\n' if marker else b'')

def decode_fixture(raw,nonce,boot,mode,**kwargs):
    out,err=fixture_streams(raw,mode)
    return probe.decode_owned(out,nonce,boot,mode,stderr=err,**kwargs)

def prefix_fixture(raw,nonce,boot,**kwargs):
    out,err=fixture_streams(raw)
    return probe.disconnect_prefix(out,nonce,boot,stderr=err,**kwargs)


def armed_prefix():
    value=owned_fixture('timeout')
    return value[:next(i for i,r in enumerate(value) if isinstance(r,dict) and r.get('kind')=='footer')]


class DisconnectPrefixTests(unittest.TestCase):
    def test_complete_prefix_is_trigger_only_and_missing_rows_stay_pending(self):
        value=armed_prefix();p=prefix_fixture(owned_encode(value),NONCE,BOOT)
        self.assertTrue(p['prefixQualified']);self.assertFalse(p['sourceComplete']);self.assertIsNone(p['deliveryDrop']);self.assertNotIn('disconnectQualified',p)
        self.assertTrue(prefix_fixture(owned_encode(value[:-1]),NONCE,BOOT) is None)
        for field in ('pidEpochs','launchMono','targetArmedMono'):self.assertIn(field,p)

    def test_header_arrival_before_arm_receipt_keeps_monotonic_prefix_binding(self):
        value=armed_prefix()
        # Streams have no total raw chronology: stdout header may be observed
        # before the stderr arm receipt, while targetArmed still precedes header.
        header=next(r for r in value if isinstance(r,dict) and r.get('kind')=='header')
        arm=next(r for r in value if isinstance(r,dict) and r.get('kind')=='signal')
        value.remove(arm);value.insert(value.index(header)+1,arm)
        p=prefix_fixture(owned_encode(value),NONCE,BOOT)
        self.assertTrue(p['prefixQualified']);self.assertEqual(p['targetArmedMono'],[100,60000000])
        self.assertFalse(p['sourceComplete']);self.assertIsNone(p['deliveryDrop'])

    def test_wrong_nonce_epoch_masks_gate_receipt_finished_and_partial_refuse(self):
        for change in ('duplicate','foreign','reused','watch-mask','target-mask','watch-parent','gate','ready','signal','return','child','boot','finished','bad-json','partial','overflow'):
            with self.subTest(change=change):
                value=armed_prefix();find=lambda kind:next(r for r in value if isinstance(r,dict) and r.get('kind')==kind)
                if change=='duplicate':value.append(copy.deepcopy(find('header')))
                if change=='foreign':find('watchReady')['nonce']='b'*32
                if change=='reused':find('targetArmed')['self']=proc(130,100,'99')
                if change=='watch-mask':find('watchReady')['self']['status']=find('watchReady')['self']['status'].replace('SigBlk:\t0000000000000000','SigBlk:\t0000000000010000')
                if change=='target-mask':find('targetGate')['self']['status']=find('targetGate')['self']['status'].replace('0000000000000200','0000000000000000')
                if change=='watch-parent':find('watchReady')['parent']['cmdline']+='foreign\0'
                if change=='gate':find('watchReady')['mono']=[100,30000001]
                if change=='ready':value[2]=value[2].replace('120 25','120 26')
                if change=='signal':find('signal')['signal']='TERM'
                if change=='return':find('signal')['return']=False
                if change=='child':value[4]=value[4].replace(' S 120 ',' S 999 ')
                if change=='boot':find('header')['bootId']='foreign'
                if change=='finished':value.append(next(r for r in owned_fixture('timeout') if isinstance(r,dict) and r.get('kind')=='footer'))
                raw=owned_encode(value)
                if change=='bad-json':raw+=b'{}\n'
                if change=='partial':raw=raw[:-1]
                if change=='overflow':raw+=b' '*probe.STDOUT_CAP
                with self.assertRaises(ValueError):prefix_fixture(raw,NONCE,BOOT)


class SourceTargetSeamTests(unittest.TestCase):
    def test_default_target_is_unchanged_and_fixed_override_has_no_new_ancestry(self):
        script=probe.SCRIPT.read_bytes();program=b'function callbacks(nonce){sleep(10);};\n'
        for mode in ('fixture','hardwall','timeout'):
            with self.subTest(mode=mode):
                self.assertEqual(probe.owned_launch(NONCE,mode,script),probe.owned_launch(NONCE,mode,script,target_program=None))
        default=probe.owned_program(script,'target')
        self.assertIn(b"loop.process('/bin/true'",default);self.assertIn(b"loop.process('/bin/sh'",default)
        # Explicit golden stdin hashes pin the default programs and fixed loader argv.
        # This generic path is an argv fixture; this method does not execute it.
        runtime='/opt/bm-rig/native'
        execution=(runtime+'/ucode','-L',runtime+'/*.so','--','-')
        for mode,digest in (('fixture','17e3382e1d0d48b0297a205049a190f97e02644ab1165539e12facb036c1b497'),('hardwall','a7a131a186158ba89a2d6a13fafdab539a33c8dd0942bd303e5ffac443d14bbc')):
            with self.subTest(retained=mode):
                body=probe.owned_launch(NONCE,mode,script,execution)[1]
                self.assertEqual(body.count(b' 1>&2'),1)
                self.assertEqual(probe.sha(body.replace(b' 1>&2',b'')),digest)
        target=probe.owned_program(script,'target',target_program=program)
        self.assertNotIn(b"loop.process('/bin/true'",target);self.assertIn(program,target);self.assertIn(b'gated(ARGV',target)
        command,body=probe.owned_launch(NONCE,'timeout',script,target_program=program)
        self.assertIn(b'17000',body);self.assertIn(b'trap cleanup EXIT',body);self.assertLess(len(command),1024)
        for bad in (b'',True,b'x'*12001):
            with self.subTest(bad=type(bad).__name__),self.assertRaises(ValueError):probe.owned_launch(NONCE,'timeout',script,target_program=bad)
        with self.assertRaises(ValueError):probe.owned_launch(NONCE,'hardwall',script,target_program=program)


class OwnedWatchdogTests(unittest.TestCase):
    def test_independent_readiness_observations_may_finish_in_either_order(self):
        for watch_ns in (10000000,20000000,20000001,29999999,30000000):
            with self.subTest(watch_ns=watch_ns):
                v=owned_fixture('hardwall');next(r for r in v if isinstance(r,dict) and r.get('kind')=='watchReady')['mono']=[100,watch_ns]
                self.assertTrue(decode_fixture(owned_encode(v),NONCE,BOOT,'hardwall')['hardWallObserved'])

    def test_readiness_launch_and_target_boundaries_remain_strict(self):
        for change in ('watch-after-target','observer-after-target','observer-prelaunch','observer-over-launch','watch-over-launch','observer-negative-duration','observer-over-duration'):
            with self.subTest(change=change):
                v=owned_fixture('hardwall');find=lambda k:next(r for r in v if isinstance(r,dict) and r.get('kind')==k)
                if change=='watch-after-target':find('watchReady')['mono']=[100,30000001]
                if change=='observer-after-target':v[2]='bm-owned-ready '+NONCE+' 120 25 100 10000000 100 30000001'
                if change=='observer-prelaunch':v[2]='bm-owned-ready '+NONCE+' 120 25 99 999999999 100 20000000'
                if change=='observer-over-launch':v[2]='bm-owned-ready '+NONCE+' 120 25 100 10000000 101 1'
                if change=='watch-over-launch':find('watchReady')['mono']=[101,1]
                if change=='observer-negative-duration':v[2]='bm-owned-ready '+NONCE+' 120 25 100 20000001 100 20000000'
                if change=='observer-over-duration':v[2]='bm-owned-ready '+NONCE+' 120 25 100 0 101 1'
                with self.assertRaises(ValueError):decode_fixture(owned_encode(v),NONCE,BOOT,'hardwall')

    def test_independent_readiness_after_observer_interval_preserves_callbacks(self):
        value=owned_fixture('timeout')
        watch=next(r for r in value if isinstance(r,dict) and r.get('kind')=='watchReady')
        target=next(r for r in value if isinstance(r,dict) and r.get('kind')=='targetGate')
        watch['mono']=[100,20000001]
        raw=owned_encode(value);parsed=decode_fixture(raw,NONCE,BOOT,'timeout')
        self.assertTrue(parsed['callbacksQualified']);self.assertFalse(parsed['sourceComplete']);self.assertIsNone(parsed['deliveryDrop'])
        self.assertEqual(watch['mono'],[100,20000001]);self.assertEqual(target['mono'],[100,30000000])
        self.assertIn(b'100 10000000 100 20000000\n',raw)

    def test_three_complete_legs_keep_metrics_unknown(self):
        for mode in ('fixture','hardwall','timeout'):
            with self.subTest(mode=mode):
                p=decode_fixture(owned_encode(owned_fixture(mode)),NONCE,BOOT,mode)
                self.assertTrue(p[{'fixture':'killQualified','hardwall':'hardWallObserved','timeout':'callbacksQualified'}[mode]])
                self.assertFalse(p['sourceComplete']);self.assertIsNone(p['deliveryDrop']);self.assertTrue(p['pidEpochs'])
    def test_blocked_callbacks_remain_physical_diagnostic_only(self):
        p=decode_fixture(owned_encode(owned_fixture('timeout',True)),NONCE,BOOT,'timeout')
        self.assertFalse(p['callbacksQualified'])
    def test_bad_readiness_epoch_signal_cancel_bounds_and_raw_refused(self):
        for change in ('missing','duplicate','ready','role','parent','mask','cgt','bool','rc','forced','cancel','late','extra','normal','nonce','child','reused'):
            with self.subTest(change=change):
                v=owned_fixture('hardwall');find=lambda k:next(x for x in v if isinstance(x,dict) and x.get('kind')==k)
                if change=='missing':v.pop(2)
                if change=='duplicate':v.append(copy.deepcopy(find('watchEnd')))
                if change=='ready':v[2]=v[2].replace('120 25','120 26')
                if change=='role':find('signal')['role']='foreign'
                if change=='parent':find('targetGate')['self']['stat']=proc(130,999,'35')
                if change=='mask':find('targetGate')['self']['status']=find('targetGate')['self']['status'].replace('SigBlk:\t0000000000000000','SigBlk:\t0000000000000200')
                if change=='cgt':find('watchReady')['self']['status']=find('watchReady')['self']['status'].replace('0000000000004000','0000000000000000')
                if change=='bool':find('watchEnd')['cancelled']=1
                if change=='rc':find('signal')['return']=False
                if change=='forced':find('watchEnd')['forced']=True
                if change=='cancel':find('cancelDone')['target']=proc(999,100,'90')
                if change=='late':find('watchEnd')['mono']=[119,0]
                if change=='extra':find('targetArmed')['extra']=1
                if change=='normal':v.append(dict(schema=2,kind='normalFinish',nonce=NONCE,mono=[101,0]))
                if change=='nonce':find('watchReady')['nonce']='b'*32
                if change=='child':v[4]=v[4].replace(' (ucode) S 120 ',' (ucode) S 999 ')
                if change=='reused':find('cancelDone')['self']=proc(140,100,'99')
                with self.assertRaises(ValueError):decode_fixture(owned_encode(v),NONCE,BOOT,'hardwall')
    def test_fixture_wrong_flags_missing_help_or_failed_signal_cannot_qualify(self):
        for change in ('flags','rc','late','duplicate','marker'):
            with self.subTest(change=change):
                v=owned_fixture('fixture')
                if change=='flags':v[-2]['flags']=['TERM']
                if change=='rc':v[3]['return']=127
                if change=='late':v[-2]['mono']=[103,0]
                if change=='duplicate':v.append(copy.deepcopy(v[0]))
                if change=='marker':v[-1]='bm-owned-parent '+NONCE+' fixture 0 1'
                with self.assertRaises(ValueError):decode_fixture(owned_encode(v),NONCE,BOOT,'fixture')
    def test_fixed_original_ssh_heredocs_caps_and_no_external_sleep(self):
        marker=b'bm-source-watchdog rc=0\n'
        for mode in ('fixture','hardwall','timeout'):
            for prefix in (b'',b'Killed\n',b'Killed\nKilled\n',b'Killed\r\n',b'warning\n'):
                with self.subTest(mode=mode,prefix=prefix):
                    self.assertEqual(probe.owned_stderr(prefix+marker,mode),prefix==b'' or (mode=='hardwall' and prefix==b'Killed\n'))
                    self.assertFalse(probe.owned_stderr(prefix+marker.replace(b'rc=0',b'rc=1'),mode))
        for mode in ('fixture','hardwall','timeout'):
            with self.subTest(mode=mode):
                cmd,body=probe.owned_launch(NONCE,mode,probe.SCRIPT.read_bytes())
                self.assertLess(len(cmd),1024);self.assertLessEqual(len(body),32768)
                self.assertNotIn(b'/bin/sleep',body);self.assertNotIn(b'system(',cmd.encode())
                self.assertIn(b'trap "" HUP PIPE',body)
                if mode!='fixture':
                    self.assertLess(body.index(b"<<'BM_OWNED_WATCH' &"),body.index(b"<<'BM_OWNED_TARGET' &"))
                    self.assertIn(b'trap cleanup EXIT',body);self.assertIn(b'wt=$4',body)



class OwnedStreamFramingTests(unittest.TestCase):
    def test_strict_paired_decode_and_large_watch_record_do_not_need_total_wire_order(self):
        value=owned_fixture('timeout')
        watch=next(v for v in value if isinstance(v,dict) and v.get('kind')=='watchReady')
        watch['self']['status']+='Name:\t'+('w'*6000)+'\n'
        out,err=fixture_streams(owned_encode(value),marker=True)
        self.assertGreater(len(err.splitlines()[0]),4096)
        proof=probe.decode_owned(out,NONCE,BOOT,'timeout',stderr=err,marker=True)
        self.assertTrue(proof['callbacksQualified']);self.assertEqual(proof['stderrSha256'],probe.sha(err))
        self.assertEqual(proof['rawSha256'],probe.sha(out));self.assertIsNone(proof['deliveryDrop'])

    def test_wrong_stream_duplicate_fragment_error_marker_and_phase_order_refuse(self):
        out,err=fixture_streams(owned_encode(owned_fixture('timeout')),marker=True)
        watch=err.splitlines(keepends=True)[0]
        self.assertTrue(watch.endswith(b'}\n'))
        fragment=watch[:-2]+watch[-1:]+err[len(watch):]
        self.assertNotEqual(fragment,err)
        with self.assertRaises(json.JSONDecodeError):json.loads(fragment.splitlines()[0])
        for name,stdout,stderr in (
            ('wrong-stream',out+watch,err[len(watch):]),
            ('duplicate',out,watch+err),('fragment',out,fragment),
            ('partial',out,err[:-1]),('trailing',out,err+b'warning\n'),
            ('raw-error',out,err.replace(watch,b'warning\n'+watch)),
            ('marker',out,err.replace(b'rc=0',b'rc=1')),
            ('order',b''.join(reversed(out.splitlines(keepends=True))),err)):
            with self.subTest(name=name),self.assertRaises((ValueError,KeyError)):
                probe.decode_owned(stdout,NONCE,BOOT,'timeout',stderr=stderr,marker=True)

    def test_live_prefix_requires_both_streams_and_rejects_stderr_error(self):
        out,err=fixture_streams(owned_encode(armed_prefix()))
        self.assertIsNone(probe.disconnect_prefix(out,NONCE,BOOT))
        proof=probe.disconnect_prefix(out,NONCE,BOOT,stderr=err)
        self.assertTrue(proof['prefixQualified']);self.assertEqual(proof['stderrSha256'],probe.sha(err))
        for body in (err+b'warning\n',err[:-1],err+err):
            with self.subTest(body=len(body)),self.assertRaises(ValueError):probe.disconnect_prefix(out,NONCE,BOOT,stderr=body)

    def test_combined_physical_record_cap_includes_final_marker_and_wait_diagnostic(self):
        out,err=fixture_streams(owned_encode(owned_fixture('fixture')),mode='fixture')
        sender=err.splitlines(keepends=True)[0]
        # This tests framing only. Repeated sender rows remain ineligible for
        # full semantic qualification even when their raw count is in bounds.
        body=sender*(31-len(out.splitlines()))+b'bm-source-watchdog rc=0\n'
        a,b=probe.owned_stream_records(out,body,NONCE,'fixture',marker=True)
        self.assertEqual(len(out.splitlines())+len(body.splitlines()),32)
        self.assertEqual(len(a)+len(b),31)
        with self.assertRaisesRegex(ValueError,'physical record cap'):
            probe.owned_stream_records(out,sender+body,NONCE,'fixture',marker=True)
        with self.assertRaises(ValueError):probe.decode_owned(out,NONCE,BOOT,'fixture',stderr=body,marker=True)
        normal_out,normal_err=fixture_streams(owned_encode(owned_fixture('hardwall')),mode='hardwall',marker=True)
        for extra in (b'Killed\n',b'Killed\nKilled\n'):
            if extra==b'Killed\n':self.assertTrue(probe.decode_owned(normal_out,NONCE,BOOT,'hardwall',stderr=extra+normal_err,marker=True)['hardWallObserved'])
            else:
                with self.assertRaises(ValueError):probe.decode_owned(normal_out,NONCE,BOOT,'hardwall',stderr=extra+normal_err,marker=True)

    def test_shared_cap_boundary_and_overflow_precede_record_parsing(self):
        out,err=fixture_streams(owned_encode(owned_fixture('timeout')),marker=True)
        total=len(out)+len(err)
        with patch.object(probe,'OWNED_TOTAL_CAP',total),patch.object(probe,'STDOUT_CAP',total):
            self.assertTrue(probe.decode_owned(out,NONCE,BOOT,'timeout',stderr=err,marker=True)['callbacksQualified'])
        with patch.object(probe,'OWNED_TOTAL_CAP',total-1),self.assertRaisesRegex(ValueError,'shared output cap'):
            probe.decode_owned(out,NONCE,BOOT,'timeout',stderr=err,marker=True)

    @unittest.skipUnless(os.name=='posix','real concurrent pipe writers require POSIX')
    def test_large_concurrent_physical_pipe_writers_remain_complete_and_strict(self):
        import decision_session as ds
        rows_=owned_fixture('timeout')
        watch=next(v for v in rows_ if isinstance(v,dict) and v.get('kind')=='watchReady')
        watch['parent']['status']+='Name:\t'+('p'*6000)+'\n'
        out,err=fixture_streams(owned_encode(rows_),marker=True)
        code='import os,sys;out='+repr(out)+';err='+repr(err)+';p=os.fork();fd,data=(2,err) if p==0 else (1,out);[(os.write(fd,data[i:i+137])) for i in range(0,len(data),137)];os._exit(0) if p==0 else os.waitpid(p,0)'
        with tempfile.TemporaryDirectory() as root:
            record={};got=ds.bounded_command([sys.executable,'-c',code],stdout_cap=probe.STDOUT_CAP,stderr_cap=probe.OWNED_TOTAL_CAP,aggregate_cap=probe.OWNED_TOTAL_CAP,timeout=3,record=record,out_dir=root,label='paired')
            self.assertEqual((got['stdout'],got['stderr']),(out,err));self.assertTrue(record['cleanup']['stopped'])
            self.assertTrue(probe.decode_owned(got['stdout'],NONCE,BOOT,'timeout',stderr=got['stderr'],marker=True)['callbacksQualified'])

class ToolInventoryTests(unittest.TestCase):
    def test_fixed_paths_absence_and_full_pin_decode(self):
        self.assertEqual(probe.decode_tools(encode(tool_rows()),NONCE,BOOT),tool_rows()[0]['tools'])
        values=tool_rows();row=values[0]['tools'][0]
        identity=copy.deepcopy(values[0]['tools'][3]['pin']['identity']);identity['type']='link'
        row['chain']=[dict(path='/usr/bin/timeout',identity=identity,target='../../bin/timeout')]
        row['missing']='/bin/timeout'
        self.assertEqual(probe.decode_tools(encode(values),NONCE,BOOT)[0]['missing'],'/bin/timeout')

    def test_malformed_duplicate_path_type_link_and_pin_refused(self):
        for change in ('count','order','bool','hash','missing','chain','owner','target','range','extra'):
            with self.subTest(change=change):
                rows_=tool_rows();v=rows_[0]['tools'];busy=v[3]
                if change=='count':v.pop()
                if change=='order':v[0],v[1]=v[1],v[0]
                if change=='bool':rows_[0]['schema']=True
                if change=='hash':busy['pin']['sha256']='x'*64
                if change=='missing':v[0]['missing']='/elsewhere'
                if change=='chain':busy['chain'][0]['path']='/elsewhere'
                if change=='owner':busy['pin']['identity']['uid']=True
                if change=='target':busy['chain'][0]['target']='$(bad)'
                if change=='range':busy['pin']['identity']['size']=True
                if change=='extra':v[0]['extra']=1
                with self.assertRaises(ValueError):probe.decode_tools(encode(rows_),NONCE,BOOT)

    def test_unread_is_retained_distinct_from_absent(self):
        r=tool_rows();r[0]['tools'][0]=dict(input=probe.TOOL_PATHS[0],state='unread',chain=[],error='parent unread')
        self.assertEqual(probe.decode_tools(encode(r),NONCE,BOOT)[0]['state'],'unread')


class TimeoutDecoderTests(unittest.TestCase):
    def test_nonzero_observed_wall_without_inventing_exit_encoding(self):
        result=probe.decode_hardwall(encode(wall()),NONCE,BOOT)
        self.assertTrue(result['hardWallObserved']);self.assertFalse(result['exitEncodingQualified'])
        self.assertEqual(result['actualWallNs'],1000000000);self.assertEqual(result['innerReturn'],137)
        for rc in (1,124,137,255):
            with self.subTest(rc=rc):
                value=wall();value[1]['innerReturn']=rc
                self.assertEqual(probe.decode_hardwall(encode(value),NONCE,BOOT)['innerReturn'],rc)

    def test_wall_missing_normalfinish_late_early_boolean_unknown_scope_refused(self):
        for change in ('normal','missing','late','early','zero','bool','nonce','boot','child','watchdog','extra'):
            with self.subTest(change=change):
                value=wall()
                if change=='normal':value.insert(1,dict(kind='normalFinish'))
                if change=='missing':value.pop()
                if change=='late':value[1]['mono']=[103,0]
                if change=='early':value[1]['mono']=[100,1]
                if change=='zero':value[1]['innerReturn']=0
                if change=='bool':value[1]['innerReturn']=True
                if change=='nonce':value[1]['nonce']='b'*32
                if change=='boot':value[0]['bootId']='other'
                if change=='child':value[0]['owned'][0]['stat']=proc(123,100,'25')
                if change=='watchdog':value[0]['owned'].pop()
                if change=='extra':value[1]['extra']=1
                with self.assertRaises(ValueError):probe.decode_hardwall(encode(value),NONCE,BOOT)

    def test_explicit_timeout_callbacks_unblocked_and_old_results_not_relabelled(self):
        result=probe.decode_callbacks(encode(callbacks()),NONCE,BOOT)
        self.assertTrue(result['callbacksQualified']);self.assertEqual(result['callbackRoles'],['exit7','true'])
        self.assertFalse(probe.decode_callbacks(encode(callbacks(True)),NONCE,BOOT)['callbacksQualified'])
        for value in (rows('direct'),rows('trampoline',False,True)):
            with self.subTest(variant=value[0]['variant']):
                with self.assertRaises(ValueError):probe.decode_callbacks(encode(value),NONCE,BOOT)

    def test_callback_identity_return_duplicate_timer_and_masks_refused(self):
        for change in ('duplicate','return','late','bool','child','timer','mask','epoch','cwd','owned'):
            with self.subTest(change=change):
                value=callbacks();f=value[1]
                if change=='duplicate':f['callbacks'][1]=copy.deepcopy(f['callbacks'][0])
                if change=='return':f['callbacks'][0]['return']=0
                if change=='late':f['callbacks'][0]['mono']=[103,0]
                if change=='bool':f['children'][0]['pid']=True
                if change=='child':f['children'][0]['stat']=proc(121,119,'26')
                if change=='timer':f['timerFired']=1
                if change=='mask':f['afterLoop']['status']=f['afterLoop']['status'].replace('SigBlk:','Broken:')
                if change=='epoch':f['afterLoop']['stat']=proc(120,100,'26')
                if change=='cwd':f['afterLoop']['cwd']='/tmp'
                if change=='owned':f['owned'][0]['stat']=proc(120,100,'27')
                with self.assertRaises(ValueError):probe.decode_callbacks(encode(value),NONCE,BOOT)

    def test_owned_schema_duplicates_root_nonce_and_exe_refused(self):
        for change in ('duplicate','root','exe','nonce','stat','status','array'):
            with self.subTest(change=change):
                value=wall();o=value[0]['owned']
                if change=='duplicate':o.append(copy.deepcopy(o[0]))
                if change=='root':o[0]['status']=o[0]['status'].replace('0\t0\t0\t0','1\t1\t1\t1')
                if change=='exe':o[0]['exe']='/other'
                if change=='nonce':o[0]['cmdline']='x\0'
                if change=='stat':o[0]['stat']['raw']='bad'
                if change=='status':o[0]['status']='bad'
                if change=='array':o[0]=[]
                with self.assertRaises(ValueError):probe.decode_hardwall(encode(value),NONCE,BOOT)

    def test_timeout_identity_requires_observed_exact_invocation_not_any_busybox(self):
        for change in ('generic','outer-seconds','inner-seconds','nonce','duplicate','missing'):
            with self.subTest(change=change):
                value=wall();o=value[0]['owned']
                if change=='generic':o[1]=owned(119,'/bin/busybox')
                if change=='outer-seconds':o[1]['cmdline']=o[1]['cmdline'].replace('\0'+'18'+'\0','\0'+'19'+'\0')
                if change=='inner-seconds':o[2]['cmdline']=o[2]['cmdline'].replace('\0'+'1'+'\0','\0'+'2'+'\0')
                if change=='nonce':o[2]['cmdline']=o[2]['cmdline'].replace(NONCE,'b'*32)
                if change=='duplicate':o.append(timeout_owned(117,18,'hardwall'))
                if change=='missing':o.pop()
                with self.assertRaises(ValueError):probe.decode_hardwall(encode(value),NONCE,BOOT)

    def test_caps_truncation_duplicate_json_float_and_nonfinite_refused(self):
        raw=encode(wall())
        for bad in (raw[:-1],raw+b'{}\n',b'x'*65537,raw.replace(b'"schema": 1',b'"schema": 1,"schema": 1',1),
                    raw.replace(b'"innerReturn": 137',b'"innerReturn": 1e999'),raw.replace(b'"innerReturn": 137',b'"innerReturn": NaN')):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):probe.decode_hardwall(bad,NONCE,BOOT)

    def test_runtime_loaded_modules_and_raw_maps_correspondence(self):
        with self.assertRaises(ValueError):probe.runtime_value(encode([dict(schema=1,kind='runtimeBackingFailure',nonce=NONCE)]),NONCE,BOOT)
        value=runtime_rows();r=probe.runtime_value(encode(value),NONCE,BOOT)
        self.assertNotIn('maps',r);self.assertEqual(len(r['files']),4)
        for change in ('path','inode','device','sha','missing','duplicate','maps','bool','symlink','module'):
            with self.subTest(change=change):
                value=runtime_rows();r=value[0]['runtime']
                if change=='path':r['mappings'][0]['path']='/other'
                if change=='inode':r['files']['/usr/bin/ucode']['identity']['inode']=5
                if change=='device':r['files']['/usr/bin/ucode']['identity']['dev']['minor']=2
                if change=='sha':r['mappings'][0]['sha256']='0'*64
                if change=='missing':r['mappings'].pop()
                if change=='duplicate':r['mappings'].append(copy.deepcopy(r['mappings'][0]))
                if change=='maps':r['maps']+='bad\n'
                if change=='bool':r['busybox']['identity']['nlink']=True
                if change=='symlink':r['busybox']['identity']['type']='link'
                if change=='module':r['files'].pop('/usr/lib/ucode/uloop.so')
                with self.assertRaises(ValueError):probe.runtime_value(encode(value),NONCE,BOOT)

    def test_capability_is_observed_not_assumed_and_keeps_return(self):
        c=types.SimpleNamespace(stdout=b'',stderr=b'BusyBox v1.37.0\nUsage: timeout [-s SIG] SECS PROG ARGS\n',exit_code=1)
        self.assertEqual(probe.capability(c)['helpReturn'],1)
        for text in (b'unknown applet',b'Usage: timeout SECS PROG',b'BusyBox timeout -s SIG PROG'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):probe.capability(types.SimpleNamespace(stdout=text,stderr=b'',exit_code=0))

    def test_short_original_ssh_command_and_owned_heredoc_both_wall_bounds(self):
        script=probe.SCRIPT.read_bytes()
        for mode in ('hardwall','timeout'):
            with self.subTest(mode=mode):
                command,body=probe.launch(NONCE,mode,script)
                self.assertIn('/bin/busybox timeout -s KILL 18 /bin/sh -s --',command)
                self.assertNotIn('system(',command);self.assertLess(len(command),1024)
                self.assertIn(script,body);self.assertIn(b"<<'BM_SOURCE_TIMEOUT_UC'",body)
                self.assertIn('bm-source-timeout rc=',command)
                self.assertEqual(b'timeout -s KILL 1 ' in body,mode=='hardwall')
                self.assertEqual(shlex.quote(probe.POST_CLOCK).encode() in body,mode=='hardwall')
        for nonce in (True,'a'*31,'$(bad)'):
            with self.subTest(nonce=nonce):
                with self.assertRaises(ValueError):probe.launch(nonce,'timeout',script)

    def test_closure_exact_epochs_nonce_and_typed_zero(self):
        epochs=[dict(pid=120,startTicks='25')]
        value=dict(schema=1,kind='closure',nonce=NONCE,closed=[dict(epochs[0],gone=True)],nonceMatches=0,mono=[102,0])
        probe.decode_closure(encode([value]),NONCE,epochs)
        for key,new in (('nonceMatches',False),('nonceMatches',1),('closed',[]),('nonce','b'*32),('schema',True)):
            with self.subTest(key=key,new=new):
                bad=copy.deepcopy(value);bad[key]=new
                with self.assertRaises(ValueError):probe.decode_closure(encode([bad]),NONCE,epochs)
        body=probe.closure_body(NONCE,epochs)
        self.assertIn(b'nonce process remains',body);self.assertIn(NONCE.encode(),body)


class Owner:
    def __init__(self,root):
        self.row=dict(commands=[],preflightComplete=True);self.run_id=NONCE;self.before=dict(bootId=BOOT)
        self.created=False;self.prepare_attempted=False;self.collector=None;self.actor_report=None
        self.evidence_pins=[];self.counter=0;self.deadline=time.monotonic()+180;self.root=Path(root)
        self.vm=types.SimpleNamespace(out=self.root,ssh=['fake-ssh'],save=self.save)
        self.calls=[];self.guards=0;self.checks=[];self.failure=None;self.publish_fail=False
    def save(self):
        if self.publish_fail and self.row.get('sourceTimeoutProbe',{}).get('complete'):
            self.publish_fail=False;raise OSError('publish refusal')
    def guard(self):self.guards+=1
    def check(self,label):
        self.checks.append(label)
        return types.SimpleNamespace(key=lambda:('drift' if self.failure=='fence' and label.endswith('closing') else 'fixed',))
    def keep(self,record,stdout,stderr,code=0):
        record.update(state='finished',exit=code,cleanup=dict(stopped=True))
        for name,body in [('stdout',stdout),('stderr',stderr)]:
            p=self.root/(record['label']+'.'+name);p.write_bytes(body)
            record[name]=dict(path=str(p),bytes=len(body),sha256=probe.sha(body),truncated=False)
    def command(self,label,argv,data,*,cap,seconds,allow_failure):
        self.counter+=1;label='ordinary-%03d-'%self.counter+label
        record=dict(label=label);self.row['commands'].append(record);self.calls.append(argv)
        rc=0;errors=b''
        if argv[-1]=='tools':
            value=tool_rows()
            if self.failure=='capability':value[0]['tools'][5]=dict(input='/bin/kill',state='absent',chain=[],missing='/bin/kill')
            if self.failure=='tools-unread':value[0]['tools'][0]=dict(input=probe.TOOL_PATHS[0],state='unread',chain=[],error='unread')
            if self.failure=='tools-drift' and 'after' in label:value[0]['tools'][3]['pin']['sha256']='a'*64
            if self.failure=='alternative':
                p=copy.deepcopy(value[0]['tools'][3]['pin']);p['path']='/usr/bin/timeout'
                value[0]['tools'][0]=dict(input=p['path'],state='present',chain=[dict(path=p['path'],identity=p['identity'],target=None)],pin=p)
            stdout=encode(value)
        elif argv[-1]=='--list':
            stdout=b'ash\nkill\nsleep\ntimeout\n'
            if self.failure in ('no-timeout','alternative'):stdout=b'ash\nkill\nsleep\n'
            if self.failure=='list-bad':stdout=b'ash\nash\n'
        elif 'timeout' in argv or argv[-1]=='--help':
            stdout=b'';errors=b'BusyBox v1.37.0\nUsage: timeout [-s SIG] SECS PROG ARGS\n';rc=1
            if self.failure=='capability':errors=b'unknown applet\n'
        elif argv[-1]=='inventory':
            value=runtime_rows()
            if self.failure=='runtime' and 'after' in label:value[0]['runtime']['busybox']['sha256']='f'*64
            stdout=encode(value)
        else:
            mode='fixture' if 'fixture' in label else 'hardwall' if 'hardwall' in label else 'timeout'
            epochs=decode_fixture(owned_encode(owned_fixture(mode,self.failure=='blocked')),NONCE,BOOT,mode)['pidEpochs']
            stdout=encode([dict(schema=1,kind='closure',nonce=NONCE,closed=[dict(e,gone=True) for e in epochs],nonceMatches=0,mono=[102,0])])
            if self.failure=='closure':stdout=stdout.replace(b'"nonceMatches": 0',b'"nonceMatches": 1')
        record.update(remoteSystemReturns=[rc],remoteDescendantsUnknown=False)
        self.keep(record,stdout,errors+('bm-decision-command rc=%d\n'%rc).encode(),0 if rc==0 else 1)
        return types.SimpleNamespace(stdout=stdout,stderr=errors,exit_code=rc)
    def transport(self,argv,**kw):
        record=kw['record'];mode='fixture' if ' fixture;' in argv[-1] else 'hardwall' if ' hardwall;' in argv[-1] else 'timeout'
        value=owned_fixture(mode,self.failure=='blocked')
        stdout,stderr=fixture_streams(owned_encode(value),mode,marker=True)
        if self.failure=='marker':stderr=b'bm-decision-command rc=0\n'
        if self.failure=='wall':stdout=stdout.replace(b'"flags": ["USR1", "TERM"]',b'"flags": []')
        self.keep(record,stdout,stderr)
        if self.failure=='truncate':record['stdout']['truncated']=True
        if self.failure=='transport':raise TimeoutError('owned transport expired')
        return dict(stdout=stdout,stderr=stderr,record=record)


@unittest.skipUnless(os.name=='posix','actual local Popen/process-group tests require POSIX')
class DisconnectLocalTests(unittest.TestCase):
    def test_actual_owned_popen_group_closes_and_foreign_session_survives(self):
        children=[subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)'],start_new_session=True) for _ in range(2)]
        try:
            first,foreign=children;identity=probe.local_epoch(first)
            with self.assertRaises(ValueError):probe.close_local_ssh(first,dict(identity,startTicks='999999999'))
            self.assertIsNone(first.poll());self.assertIsNone(foreign.poll())
            receipt=probe.close_local_ssh(first,identity);self.assertEqual(receipt['returnCode'],-9);self.assertTrue(receipt['groupGone']);self.assertIsNone(foreign.poll())
        finally:
            for child in children:
                if child.poll() is None:probe.close_local_ssh(child,probe.local_epoch(child))

    def test_real_live_file_backed_transport_retains_failed_exit_prefix_and_stderr(self):
        raw,errors=fixture_streams(owned_encode(armed_prefix()))
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);o.vm.ssh=[sys.executable,'-c','import os,time;os.write(1,'+repr(raw)+');os.write(2,'+repr(errors)+');time.sleep(5)']
            leg=dict(errors=[]);p=probe.disconnect_transport(o,leg,NONCE,probe.SCRIPT.read_bytes());record=o.row['commands'][-1]
            self.assertTrue(p['prefixQualified']);self.assertEqual(record['exit'],-9);self.assertEqual(record['error'],'IntentionalOwnedSSHDisconnect')
            self.assertTrue(record['cleanup']['stopped']);self.assertEqual(record['disconnectReceipt']['pid'],record['localEpoch']['pid'])
            self.assertEqual(Path(record['stdout']['path']).read_bytes(),raw);self.assertEqual(Path(record['stderr']['path']).read_bytes(),errors)
            self.assertEqual(Path(record['triggerStderrPrefix']['path']).read_bytes(),errors)
            self.assertEqual(Path(record['triggerPrefix']['path']).read_bytes(),raw);self.assertNotIn('remoteSystemReturns',record)
            self.assertNotIn('disconnectQualified',p);self.assertEqual(len(leg['rawPins']),4)

    def test_real_invalid_live_prefix_never_intentionally_disconnects_or_loses_raw(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);o.vm.ssh=[sys.executable,'-c','import os,time;os.write(1,b"{}\\n");time.sleep(5)'];leg=dict(errors=[])
            with self.assertRaises(ValueError):probe.disconnect_transport(o,leg,NONCE,probe.SCRIPT.read_bytes())
            record=o.row['commands'][-1];self.assertNotIn('disconnectReceipt',record);self.assertTrue(record['failureCleanup']['groupGone'])
            self.assertEqual(Path(record['stdout']['path']).read_bytes(),b'{}\n');self.assertTrue(record['cleanup']['stopped']);self.assertEqual(record['exit'],-9)

    def test_real_trigger_prefix_drift_at_publication_refuses(self):
        raw,errors=fixture_streams(owned_encode(armed_prefix()))
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);o.vm.ssh=[sys.executable,'-c','import os,time;os.write(1,'+repr(raw)+');os.write(2,'+repr(errors)+');time.sleep(5)'];leg=dict(errors=[])
            def save():
                if o.row['commands'] and o.row['commands'][-1].get('state')=='finished':
                    Path(o.row['commands'][-1]['triggerPrefix']['path']).write_bytes(b'changed\n')
            o.vm.save=save
            with self.assertRaisesRegex(ValueError,'trigger prefix changed'):probe.disconnect_transport(o,leg,NONCE,probe.SCRIPT.read_bytes())
            self.assertTrue(o.row['commands'][-1]['cleanup']['stopped']);self.assertTrue(leg['prefixProof']['prefixQualified'])

    def test_failed_transport_retains_known_prefix_epochs_for_fresh_closure(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);epochs=[dict(pid=120,startTicks='25')];now=[100000000000];row=dict(legs=[])
            o.deadline=1000
            def transport(current,leg,nonce,script):
                leg['prefixProof']=dict(prefixQualified=True,pidEpochs=epochs,observedLocalMonoNs=now[0],localStartedMonoNs=now[0])
                raise ValueError('closing source guard')
            def sleep(seconds):now[0]+=int(seconds*1000000000)+1
            def standard(current,leg,label,argv,data):
                self.assertIn(b'"pid":120',data);self.assertGreaterEqual(now[0],117000000000)
                return types.SimpleNamespace(exit_code=0,stderr=b'',stdout=encode([dict(schema=1,kind='closure',nonce=NONCE,closed=[dict(epochs[0],gone=True)],nonceMatches=0,mono=[118,0])]))
            with patch.object(probe,'disconnect_transport',side_effect=transport),patch.object(probe,'standard',side_effect=standard),patch.object(probe.time,'monotonic_ns',side_effect=lambda:now[0]),patch.object(probe.time,'monotonic',side_effect=lambda:now[0]/1000000000),patch.object(probe.time,'sleep',side_effect=sleep),self.assertRaisesRegex(ValueError,'prefix/closure failed'):
                probe.disconnect_leg(o,row,NONCE,probe.SCRIPT.read_bytes(),('fixed',))
            self.assertTrue(row['legs'][0]['processesClosed']);self.assertFalse(row['legs'][0]['complete']);self.assertNotIn('disconnectQualified',row['legs'][0]['prefixProof'])

    def test_wait_uses_receipt_upper_bound_then_fresh_nonce_and_epoch_closure(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);epochs=[dict(pid=120,startTicks='25')];now=[100000000000];events=[]
            o.deadline=1000
            def transport(current,leg,nonce,script):return dict(prefixQualified=True,pidEpochs=epochs,observedLocalMonoNs=now[0]+100000000,localStartedMonoNs=now[0])
            def sleep(seconds):events.append('wait');now[0]+=int(seconds*1000000000)+1
            def standard(current,leg,label,argv,data):
                events.append('closure');self.assertGreaterEqual(now[0],117100000000);self.assertIn(b'nonce process remains',data)
                return types.SimpleNamespace(exit_code=0,stderr=b'',stdout=encode([dict(schema=1,kind='closure',nonce=NONCE,closed=[dict(epochs[0],gone=True)],nonceMatches=0,mono=[118,0])]))
            row=dict(legs=[])
            with patch.object(probe,'disconnect_transport',side_effect=transport),patch.object(probe,'standard',side_effect=standard),patch.object(probe.time,'monotonic_ns',side_effect=lambda:now[0]),patch.object(probe.time,'monotonic',side_effect=lambda:now[0]/1000000000),patch.object(probe.time,'sleep',side_effect=sleep):
                probe.disconnect_leg(o,row,NONCE,probe.SCRIPT.read_bytes(),('fixed',))
            leg=row['legs'][0];self.assertTrue(leg['complete']);self.assertTrue(leg['proof']['disconnectQualified']);self.assertTrue(leg['processesClosed']);self.assertEqual(events[-1],'closure')
            self.assertEqual(leg['wait']['deadlineLocalMonoNs'],117100000000)


class TimeoutOwnerTests(unittest.TestCase):
    def test_optin_requires_all_three_positive_proofs_and_closing_runtime(self):
        for blocked in (False,True):
            with self.subTest(blocked=blocked),tempfile.TemporaryDirectory() as root:
                o=Owner(root);o.failure='blocked' if blocked else None
                def disconnect(current,row,nonce,script,first):
                    row['legs'].append(dict(kind='disconnect',complete=True,errors=[],processesClosed=True,proof=dict(prefixQualified=True,disconnectQualified=True)))
                with patch.object(probe.ds,'bounded_command',side_effect=o.transport),patch.object(probe,'disconnect_leg',side_effect=disconnect) as call:
                    result=probe.run_timeout_probe(o,disconnect=True)
                self.assertEqual(call.call_count,0 if blocked else 1);self.assertIs(result['disconnectQualified'],not blocked)
                self.assertEqual(result['complete'],not blocked)
                if not blocked:self.assertIn('source-timeout-closing',o.checks)
        with tempfile.TemporaryDirectory() as root,self.assertRaises(ValueError):probe.run_timeout_probe(Owner(root),disconnect=1)

    def run_owner(self,o):
        with patch.object(probe.ds,'bounded_command',side_effect=o.transport):return probe.run_timeout_probe(o)
    def test_real_file_retention_factory_order_and_all_acceptance_unknown(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);r=self.run_owner(o)
            self.assertTrue(r['complete']);self.assertTrue(r['collectionComplete']);self.assertTrue(r['launcherQualified'])
            self.assertFalse(r['readOnly']);self.assertTrue(r['diagnosticOnly']);self.assertFalse(r['applied'])
            self.assertEqual([l['kind'] for l in r['legs']],['capability','fixture','hardwall','timeout'])
            self.assertEqual(len(o.row['commands']),10);self.assertEqual(len(o.evidence_pins),3)
            self.assertEqual(o.checks[-1],'source-timeout-closing');self.assertEqual(o.guards,6)
            self.assertFalse(r['sourceComplete']);self.assertFalse(r['globalNotifyAccepted']);self.assertIsNone(r['deliveryDrop'])
            for leg in r['legs']:self.assertTrue(leg['rawPins'])
    def test_refusal_stops_later_leg_and_preserves_failed_bytes(self):
        for failure in ('capability','marker','wall','closure','truncate','transport','runtime','fence'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as root:
                o=Owner(root);o.failure=failure;r=self.run_owner(o)
                self.assertFalse(r['complete']);self.assertFalse(r['launcherQualified']);self.assertTrue(r['errors'])
                self.assertTrue(r['legs'][0]['rawPins']);self.assertEqual(o.checks[-1],'source-timeout-closing')
                if failure in ('marker','wall','closure','truncate','transport'):self.assertEqual(len(r['legs']),2)
                if failure=='capability':self.assertEqual(len(o.calls),1);self.assertEqual(len(r['legs']),1)
    def test_complete_physical_blocked_callback_is_not_green(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);o.failure='blocked';r=self.run_owner(o)
            self.assertTrue(r['collectionComplete']);self.assertFalse(r['complete']);self.assertFalse(r['launcherQualified'])
    def test_transient_first_read_cannot_disappear_on_reread(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);real=probe.read_file;failed=False
            def flaky(path,cap):
                nonlocal failed
                if str(path).endswith('.stdout') and not failed:failed=True;raise OSError('first retention refused')
                return real(path,cap)
            with patch.object(probe,'read_file',side_effect=flaky):r=self.run_owner(o)
            self.assertFalse(r['complete']);self.assertTrue(any('retention' in x for x in r['legs'][0]['errors']))
    def test_publication_demotes_and_republishes_failure(self):
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);o.publish_fail=True;r=self.run_owner(o)
            self.assertFalse(r['complete']);self.assertFalse(r['collectionComplete']);self.assertFalse(o.row['complete'])
            self.assertTrue(any('publication' in x for x in r['errors']))
    def test_not_fresh_and_insufficient_deadline_refused(self):
        for key in ('created','prepare_attempted','collector','actor_report','preflight','census','oldprobe'):
            with self.subTest(key=key),tempfile.TemporaryDirectory() as root:
                o=Owner(root)
                if key in ('created','prepare_attempted','collector','actor_report'):setattr(o,key,True)
                if key=='preflight':o.row['preflightComplete']=False
                if key=='census':o.row['subscriberCensus']={}
                if key=='oldprobe':o.row['sourceSignalProbe']={}
                with self.assertRaises(ValueError):self.run_owner(o)
                self.assertFalse(o.calls)
        with tempfile.TemporaryDirectory() as root:
            o=Owner(root);o.deadline=time.monotonic()+1;r=self.run_owner(o)
            self.assertFalse(r['complete']);self.assertEqual(len(o.row['commands']),3)

    def test_fixed_metadata_refusal_never_launches_later_runtime(self):
        for failure in ('tools-unread','tools-drift'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as root:
                o=Owner(root);o.failure=failure;r=self.run_owner(o)
                self.assertFalse(r['complete']);self.assertFalse(r['collectionComplete'])
                self.assertEqual(len(r['legs']),1);self.assertTrue(r['legs'][0]['rawPins'])
                self.assertFalse(any('timeout' in a or a[-1]=='--list' for a in o.calls))
                self.assertFalse(o.guards) # no custom transport started


class TimeoutNativeTests(unittest.TestCase):
    """Actual retained core/fs mechanics; no local uloop callback claim."""
    def runtime(self):
        exe=os.environ.get('UCODE_BIN');lib=os.environ.get('UCODE_FS_DIR')
        self.assertTrue(exe and lib,'explicit retained runtime required')
        self.assertEqual(hashlib.sha256(Path(exe).read_bytes()).hexdigest(),os.environ.get('UCODE_SHA256'))
        env=dict(os.environ);env['LD_LIBRARY_PATH']=lib
        return exe,lib,env
    def run_uc(self,body,args=(),seconds=6):
        exe,lib,env=self.runtime();directory=Path(tempfile.mkdtemp(prefix='source-timeout-native-'))
        got=subprocess.run([exe,'-L',lib+'/*.so','--','-',*args],input=body,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=seconds,env=env)
        (directory/'stdin.uc').write_bytes(body);(directory/'stdout').write_bytes(got.stdout);(directory/'stderr').write_bytes(got.stderr)
        self.assertEqual((got.returncode,got.stderr),(0,b''));return got.stdout
    def test_production_core_post_clock_receipt_executes(self):
        exe,lib,env=self.runtime()
        for rc in ('0','137'):
            with self.subTest(rc=rc):
                got=subprocess.run([exe,'-e',probe.POST_CLOCK,'--',NONCE,rc],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3,env=env)
                self.assertEqual((got.returncode,got.stderr),(0,b''));r=probe.loads(got.stdout)
                self.assertEqual(r['kind'],'wallReceipt');self.assertEqual(r['innerReturn'],int(rc));probe.mono(r['mono'])
    def test_production_script_compiles_and_shell_stdin_parses(self):
        exe,lib,env=self.runtime();directory=Path(tempfile.mkdtemp(prefix='source-timeout-compile-'))
        p=directory/'probe.uc';p.write_bytes(probe.SCRIPT.read_bytes())
        got=subprocess.run([exe,'-L',lib+'/*.so','-c','-o','/dev/null',str(p)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5,env=env)
        self.assertEqual((got.returncode,got.stdout,got.stderr),(0,b'',b''))
        for mode in ('hardwall','timeout'):
            with self.subTest(mode=mode):
                cmd,body=probe.launch(NONCE,mode,probe.SCRIPT.read_bytes())
                for text in (cmd.encode(),body):
                    got=subprocess.run(['/bin/sh','-n'],input=text,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
                    self.assertEqual((got.returncode,got.stdout,got.stderr),(0,b'',b''))
    def test_exact_entry_target_guard_real_bounded_files(self):
        exe,lib,env=self.runtime();script=probe.SCRIPT.read_bytes()
        helpers=script.split(b'function stat(')[0]
        entry=script.split(b'// ENTRY:')[1].split(b"check(fs.readlink('/proc/self/exe')")[0]
        path=b"'/proc/sys/kernel/hostname'"
        self.assertEqual(entry.count(path),1)
        directory=Path(tempfile.mkdtemp(prefix='source-timeout-target-'))
        cases=[('upgrade',b'bm-upgrade-acceptance\n',True),('scale',b'bm-scale-s500\n',True),
               ('upgrade-trim',b' \tbm-upgrade-acceptance\r\n',True),
               ('scale-trim',b' \tbm-scale-s500\r\n',True),
               ('cap128',b'bm-scale-s500'+b' '*(128-len(b'bm-scale-s500')),True),
               ('wrong',b'other-vm\n',False),('production',b'production-router\n',False),
               ('empty',b'',False),('whitespace',b' \t\n',False),
               ('partial',b'bm-scale\n',False),('prefix',b'x-bm-scale-s500\n',False),
               ('suffix',b'bm-scale-s500-extra\n',False),
               ('case-scale',b'BM-scale-s500\n',False),
               ('case-upgrade',b'BM-upgrade-acceptance\n',False),
               ('embedded-line',b'bm-scale-s500\nother\n',False),
               ('overlong',b'bm-scale-s500'+b' '*(129-len(b'bm-scale-s500')),False),
               ('unread',None,False)]
        for name,value,allowed in cases:
            with self.subTest(case=name):
                hostname=directory/(name+'.hostname')
                if value is not None:hostname.write_bytes(value)
                # Only the immutable proc pathname becomes a real local file.
                # The production check/text, argv guard, trim and predicate run unchanged.
                body=helpers+b'\n// ENTRY:'+entry.replace(path,json.dumps(str(hostname)).encode())+b"\nprint('target-admitted');\n"
                got=subprocess.run([exe,'-L',lib+'/*.so','--','-',NONCE,'inventory'],input=body,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3,env=env)
                (directory/(name+'.uc')).write_bytes(body)
                (directory/(name+'.stdout')).write_bytes(got.stdout)
                (directory/(name+'.stderr')).write_bytes(got.stderr)
                if allowed:self.assertEqual((got.returncode,got.stdout,got.stderr),(0,b'target-admitted',b''))
                else:
                    self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                    self.assertIn(b'source timeout probe '+(b'read ' if name in ('overlong','unread') else b'target'),got.stderr)
    def test_exact_production_stat_pin_and_nonce_scan_real_fs(self):
        prefix=probe.SCRIPT.read_bytes().split(b'// ENTRY:')[0]
        exe,lib,unused=self.runtime()
        body=prefix+('\nlet s=stat("self"),p=pin('+json.dumps(exe)+'),rows=owned('+json.dumps(NONCE)+');emit({stat:s,pin:p,loaded:loaded_exe(p),owned:rows});').encode()
        raw=self.run_uc(body,[NONCE]);v=probe.loads(raw)
        epoch=probe.stat(v['stat']);self.assertEqual(v['pin']['sha256'],os.environ['UCODE_SHA256'])
        self.assertEqual(v['loaded'],os.environ['UCODE_SHA256'])
        self.assertTrue(any(probe.stat(r['stat'])==epoch for r in v['owned']))
    def test_exact_closure_functions_with_real_nonce_process_red_then_green(self):
        prefix=probe.SCRIPT.read_bytes().split(b'// ENTRY:')[0]
        # Own a local sleep only. This is closure mechanics, never guest timeout
        # or actual uloop qualification. No unrelated process is signalled.
        child=subprocess.Popen(['/bin/sh','-c','sleep 2','bm-local-timeout-support',NONCE])
        try:
            raw=self.run_uc(prefix+('\nemit({rows:owned('+json.dumps(NONCE)+')});').encode())
            rows_=probe.loads(raw)['rows'];self.assertTrue(any(r['stat']['pid']==child.pid for r in rows_))
        finally:child.wait(timeout=4)
        raw=self.run_uc(prefix+('\nemit({rows:owned('+json.dumps(NONCE)+')});').encode())
        self.assertEqual(probe.loads(raw)['rows'],[])
    def test_exact_hardwall_function_survival_record_is_rejected(self):
        prefix=probe.SCRIPT.read_bytes().split(b'// ENTRY:')[0]
        # No local BusyBox/uloop semantics are assumed. Execute the unchanged
        # core sleep function and retain the normal-finish refusal case.
        raw=self.run_uc(prefix+('\nhardwall('+json.dumps(NONCE)+');').encode(),[NONCE],5)
        value=probe.records(raw);self.assertEqual(value[1]['kind'],'normalFinish')
        self.assertGreaterEqual(probe.mono(value[1]['mono'])-probe.mono(value[0]['beforeInit']['mono']),3000000000)
        with self.assertRaises(ValueError):probe.decode_hardwall(raw,NONCE,BOOT)

    def test_exact_tool_metadata_real_regular_absent_links_and_unread(self):
        prefix=probe.SCRIPT.read_bytes().split(b'// ENTRY:')[0]
        with tempfile.TemporaryDirectory(prefix='source-tool-native-') as root:
            p=Path(root);regular=p/'regular';regular.write_bytes(b'bounded retained tool fixture\n')
            link=p/'link';link.symlink_to('regular')
            previous=regular
            for i in range(1,6):
                current=p/('link'+str(i));current.symlink_to(previous.name);previous=current
            cycle=p/'cycle';cycle.symlink_to('cycle')
            paths=[regular,link,p/'missing',regular/'not-directory',p/'link4',p/'link5',cycle]
            body=prefix+('\nlet out=[];for(let p in '+json.dumps([str(x) for x in paths])+')push(out,toolmeta(p));emit({rows:out});').encode()
            rows_=probe.loads(self.run_uc(body))['rows']
            self.assertEqual([r['state'] for r in rows_],['present','present','absent','unread','present','unread','unread'])
            self.assertEqual(rows_[0]['pin']['sha256'],hashlib.sha256(regular.read_bytes()).hexdigest())
            self.assertEqual(rows_[1]['chain'][0]['target'],'regular')
            self.assertEqual(rows_[2]['missing'],str(p/'missing'))
            self.assertEqual(len(rows_[4]['chain']),5)

    def test_exact_owned_signal_fixture_and_watchdog_hardwall_real_processes(self):
        exe,lib,env=self.runtime();execution=(exe,'-L',lib+'/*.so','--','-')
        for mode in ('fixture','hardwall'):
            with self.subTest(mode=mode):
                unused,body=probe.owned_launch(NONCE,mode,probe.SCRIPT.read_bytes(),execution)
                parse=subprocess.run(['/bin/sh','-n'],input=body,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
                self.assertEqual((parse.returncode,parse.stdout,parse.stderr),(0,b'',b''))
                got=subprocess.run(['/bin/sh','-s','--',NONCE,mode],input=body,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=19)
                directory=Path(tempfile.mkdtemp(prefix='owned-watchdog-native-'))
                (directory/'stdin.sh').write_bytes(body);(directory/'stdout').write_bytes(got.stdout);(directory/'stderr').write_bytes(got.stderr)
                self.assertEqual(got.returncode,0,repr(got.stderr))
                out,err=probe.owned_stream_records(got.stdout,got.stderr,NONCE,mode)
                values=out+err
                self.assertTrue(out and err);self.assertNotIn(b'watchReady',got.stdout)
                if mode=='fixture':
                    finish=next(v for v in values if v['kind']=='fixtureEnd');self.assertEqual(finish['flags'],['USR1','TERM'])
                else:
                    end=next(v for v in values if v['kind']=='watchEnd');self.assertTrue(end['cancelled']);self.assertFalse(end['forced']);self.assertTrue(end['stopped'])
                    self.assertNotIn('normalFinish',[v['kind'] for v in values])
                self.assertTrue(all(v['return']==0 for v in values if v['kind']=='signal'))
                stats=[]
                for v in values:
                    if v['kind']=='killChild':stats.append(v['stat'])
                    if isinstance(v.get('self'),dict):stats.append(v['self'].get('stat',v['self']))
                    if isinstance(v.get('parent'),dict):stats.append(v['parent']['stat'])
                for value in stats:
                    current=Path('/proc')/str(value['pid'])/'stat'
                    if current.exists():self.assertNotEqual(probe.raw_stat(current.read_text().strip())['startTicks'],value['startTicks'])

    def test_exact_real_maps_and_map_files_zero_padding_counterexample(self):
        prefix=probe.SCRIPT.read_bytes().split(b'// ENTRY')[0]
        body=prefix+b'''
let reader=stat('self'),root='/proc/'+reader.pid,exe=fs.readlink(root+'/exe'),found=null;
for(let line in split(text(root+'/maps',65536),'\\n')) {
 let m=match(line,/^([a-f0-9]+-[a-f0-9]+) ([rwxps-]{4}) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+)( +(.*))?$/);
 if(m && m[8]==exe){found={line:line,m:m};break;}
}
check(found,'actual executable mapping required');let observed=found.m[1],parts=split(observed,'-'),span=sprintf('%016x-%016x',int(parts[0],16),int(parts[1],16)),canonical=mapped_span(span),names=fs.lsdir(root+'/map_files');
check(type(names)=='array' && index(names,canonical)>=0 && index(names,span)<0,'actual canonical map_files name');
fs.error();let rawLink=fs.readlink(root+'/map_files/'+span),rawError=fs.error();
let link=fs.readlink(root+'/map_files/'+canonical);check(rawLink===null && type(rawError)=='string' && link==exe,'actual map_files links');
let value=pin(exe);check(loaded_backing(root,reader,found.line,observed,exe,value,ARGV[0])===true,'actual loaded backing');
check(loaded_backing(root,reader,span+substr(found.line,length(observed)),span,exe,value,ARGV[0])===true,'same real mapping padded spelling');
emit({kind:'realMapCounterexample',reader:reader,mapLine:found.line,observedSpan:observed,derivedPaddedSpan:span,canonicalSpan:canonical,rawLink:rawLink,rawError:rawError,canonicalLink:link,sha256:value.sha256,
 wide:mapped_span('00007faabbcc0000-00007faabbcc1000')});
'''
        raw=self.run_uc(body,[NONCE]);value=probe.loads(raw)
        self.assertEqual(value['kind'],'realMapCounterexample');self.assertNotEqual(value['derivedPaddedSpan'],value['canonicalSpan'])
        self.assertEqual(tuple(int(v,16) for v in value['observedSpan'].split('-')),tuple(int(v,16) for v in value['derivedPaddedSpan'].split('-')))
        self.assertIsNone(value['rawLink']);self.assertTrue(value['rawError']);self.assertEqual(value['wide'],'7faabbcc0000-7faabbcc1000')
        self.assertEqual(value['sha256'],os.environ['UCODE_SHA256']);self.assertIn(value['canonicalLink'],value['mapLine'])
        for span in ('x-2','1-1','2-1','-2','0-10000000000000000','ffffffffffffffff-ffffffffffffffff'):
            with self.subTest(span=span):
                got=self.run_uc(prefix+('\\ntry{mapped_span('+json.dumps(span)+");emit({accepted:true});}catch(e){emit({accepted:false});}").replace('\\n','\n').encode())
                self.assertFalse(probe.loads(got)['accepted'])

    def test_exact_loaded_backing_failure_retains_mapping_link_hash_and_status_before_refusal(self):
        prefix=probe.SCRIPT.read_bytes().split(b'// ENTRY')[0]
        with tempfile.TemporaryDirectory(prefix='watchdog-backing-') as directory:
            root=Path(directory);maps=root/'map_files';maps.mkdir();expected=root/'expected';expected.write_bytes(b'owned backing fixture\n')
            other=root/'other';other.write_bytes(b'other backing fixture\n');span='1000-2000';backing=maps/span
            line='1000-2000 r-xp 0000 00:01 123 '+str(expected)
            for case in ('matching','wrong-link','absent','hash-mismatch'):
                with self.subTest(case=case):
                    if backing.is_symlink():backing.unlink()
                    if case!='absent':backing.symlink_to(other if case=='wrong-link' else expected)
                    suffix=('\nlet v=pin('+json.dumps(str(expected))+');'+("v.sha256='"+'0'*64+"';" if case=='hash-mismatch' else '')+
                        'try{loaded_backing('+json.dumps(str(root))+",stat('self'),"+json.dumps(line)+','+json.dumps(span)+','+
                        json.dumps(str(expected))+',v,'+json.dumps(NONCE)+");emit({kind:'accepted'});}catch(e){emit({kind:'refused',error:''+e});}")
                    raw=self.run_uc(prefix+suffix.encode());rows=[probe.loads(value) for value in raw.splitlines()]
                    if case=='matching':self.assertEqual(rows,[dict(kind='accepted')]);continue
                    self.assertEqual([r['kind'] for r in rows],['runtimeBackingFailure','refused'])
                    self.assertIn('loaded backing',rows[-1]['error']);d=rows[0]
                    self.assertEqual(d['nonce'],NONCE);self.assertEqual(d['mapLine'],line);self.assertFalse(d['mapLineTruncated'])
                    self.assertEqual(d['mapLineBytes'],len(line));self.assertEqual(d['mapPath'],str(expected));self.assertEqual(d['backingPath'],str(backing))
                    for key in ('pid','parentPid','startTicks'):self.assertEqual(d['reader'][key],d['readerAfter'][key])
                    self.assertIn('\nUid:\t0\t0\t0\t0\n',d['status']);self.assertIsNone(d['statusError'])
                    self.assertEqual(d['hashAttempted'],case=='hash-mismatch');self.assertIsNone(d['hashError'])
                    if case=='absent':
                        self.assertIsNone(d['readlink']);self.assertTrue(d['readlinkError']);self.assertIsNone(d['backingLstat']);self.assertTrue(d['backingLstatError'])
                    else:
                        self.assertEqual(d['readlink'],str(other if case=='wrong-link' else expected));self.assertIsNone(d['readlinkError'])
                        self.assertEqual(d['backingLstat']['type'],'link');self.assertIsNone(d['backingLstatError'])
                    self.assertEqual(d['backingSha256'],hashlib.sha256(expected.read_bytes()).hexdigest() if case=='hash-mismatch' else None)
                    with self.assertRaises(ValueError):probe.runtime_value(raw,NONCE,BOOT)

    def test_wrong_epoch_refuses_term_before_any_kill_real_fixture(self):
        exe,lib,env=self.runtime();execution=(exe,'-L',lib+'/*.so','--','-')
        body=probe.owned_program(probe.SCRIPT.read_bytes(),'fixture',execution)
        child=subprocess.Popen([*execution,NONCE,'owned-signal-fixture'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
        try:
            child.stdin.write(body);child.stdin.close();first=child.stdout.readline()
            self.assertEqual(probe.loads(first)['kind'],'fixtureReady')
            cancel=probe.owned_program(probe.SCRIPT.read_bytes(),'cancel',execution)
            got=subprocess.run([*execution,NONCE,'owned-signal-fixture',str(child.pid),'999999999999',str(os.getpid())],input=cancel,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3,env=env)
            self.assertNotEqual(got.returncode,0);self.assertNotIn(b'bm-owned-kill',got.stdout)
            rest=child.stdout.read();errors=child.stderr.read();child.wait(timeout=3)
            self.assertEqual((child.returncode,errors),(0,b''));self.assertEqual(probe.loads(rest)['flags'],[])
        finally:
            if child.poll() is None:child.wait(timeout=3)


if __name__=='__main__':unittest.main()
