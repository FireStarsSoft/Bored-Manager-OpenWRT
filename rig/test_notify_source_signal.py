import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import shlex
import subprocess
import types
import unittest
from unittest.mock import patch

import decision_session as ds
import notify_source_signal as signal

NONCE = 'a'*32
BOOT = '12345678-1234-1234-1234-123456789abc'


def proc(pid, parent, ticks):
    fields = ['S', str(parent)] + ['0']*17 + [ticks] + ['0']*4
    return dict(pid=pid, parentPid=parent, startTicks=ticks,
                raw=str(pid)+' (ucode) '+' '.join(fields)+'\n')


def snap(ns, blocked):
    mask = '0000000000010000' if blocked else '0000000000000000'
    status = ('Name:\tucode\nPid:\t120\nPPid:\t100\nUid:\t0\t0\t0\t0\n'
              'SigBlk:\t'+mask+'\nSigPnd:\t0000000000000000\n'
              'ShdPnd:\t0000000000000000\nSigCgt:\t0000000000010000\n')
    return dict(mono=[100+ns//1000000000, ns%1000000000], stat=proc(120,100,'25'),
                status=status, exe='/usr/bin/ucode', cwd='/root')


def rows(variant='direct', blocked=True, callbacks=False):
    head = dict(schema=1,kind='header',nonce=NONCE,variant=variant,
                hostname='bm-upgrade-acceptance',bootId=BOOT,kernelRelease='6.12.94',
                signalNumber=17,beforeInit=snap(0,blocked))
    foot = dict(schema=1,kind='footer',nonce=NONCE,variant=variant,
                afterInit=snap(1000000,blocked),afterLoop=snap(1005000000,blocked),timerFired=True,
                children=[dict(role='true',pid=121,stat=proc(121,120,'26')),
                          dict(role='exit7',pid=122,stat=proc(122,120,'26'))],callbacks=[])
    if callbacks:
        foot['callbacks']=[dict(role='exit7',return_=7,mono=[100,5000000]),
                           dict(role='true',return_=0,mono=[100,6000000])]
        for cb in foot['callbacks']: cb['return']=cb.pop('return_')
    return [head,foot]


def encode(value): return b''.join((json.dumps(row)+'\n').encode() for row in value)


class SignalDecoderTests(unittest.TestCase):
    def test_direct_red_is_complete_diagnostic_without_acceptance(self):
        result=signal.decode_probe(encode(rows()),variant='direct',nonce=NONCE,boot_id=BOOT)
        self.assertTrue(result['probeComplete']);self.assertTrue(result['redReproduced'])
        self.assertFalse(result['callbacksQualified']);self.assertFalse(result['sourceComplete'])
        self.assertFalse(result['globalNotifyAccepted']);self.assertIsNone(result['deliveryDrop'])

    def test_actual_two_callback_returns_and_unblocked_masks_needed(self):
        result=signal.decode_probe(encode(rows('trampoline',False,True)),variant='trampoline',nonce=NONCE,boot_id=BOOT)
        self.assertTrue(result['callbacksQualified']);self.assertEqual(result['callbackRoles'],['exit7','true'])
        self.assertFalse(result['redReproduced'])
        for blocked, callbacks in [(False,False),(True,True)]:
            with self.subTest(blocked=blocked,callbacks=callbacks):
                result=signal.decode_probe(encode(rows('trampoline',blocked,callbacks)),variant='trampoline',nonce=NONCE,boot_id=BOOT)
                self.assertFalse(result['callbacksQualified'])

    def test_duplicate_wrong_or_late_callbacks_refused(self):
        for kind in ('duplicate','return','late','bool','unknown','array'):
            with self.subTest(kind=kind):
                value=rows('trampoline',False,True)
                cb=value[1]['callbacks']
                if kind=='duplicate':cb[1]=copy.deepcopy(cb[0])
                if kind=='return':cb[0]['return']=0
                if kind=='late':cb[0]['mono']=[103,0]
                if kind=='bool':cb[1]['return']=False
                if kind=='unknown':cb[0]['role']='other'
                if kind=='array':cb[0]['role']=[]
                with self.assertRaises(ValueError):signal.decode_probe(encode(value),variant='trampoline',nonce=NONCE,boot_id=BOOT)

    def test_scope_schema_and_epoch_refused(self):
        mutations=[(0,'hostname','router'),(0,'bootId','other'),(0,'nonce','b'*32),
                   (0,'variant','trampoline'),(0,'schema',True),(0,'signalNumber',True),
                   (1,'timerFired',1),(1,'children',[])]
        for index,key,value in mutations:
            with self.subTest(key=key):
                data=rows();data[index][key]=value
                with self.assertRaises(ValueError):signal.decode_probe(encode(data),variant='direct',nonce=NONCE,boot_id=BOOT)
        for key,value in [('exe','/other'),('cwd','/tmp'),('mono',[105,0])]:
            with self.subTest(snapshot=key):
                data=rows();data[1]['afterLoop'][key]=value
                with self.assertRaises(ValueError):signal.decode_probe(encode(data),variant='direct',nonce=NONCE,boot_id=BOOT)

    def test_masks_must_be_retained_unique_typed_proc_fields(self):
        for replacement in ('SigBlk:\tbroken','SigBlk:\t0000000000010000\nSigBlk:\t0000000000010000',
                            'SigBlk:\t0000000000010000\nUid:\t1\t1\t1\t1'):
            with self.subTest(value=replacement):
                data=rows();data[0]['beforeInit']['status']=data[0]['beforeInit']['status'].replace('SigBlk:\t0000000000010000',replacement)
                with self.assertRaises(ValueError):signal.decode_probe(encode(data),variant='direct',nonce=NONCE,boot_id=BOOT)

    def test_child_pid_parent_and_stat_correspondence(self):
        for change in ('pid','parent','ticks','same','bool'):
            with self.subTest(change=change):
                data=rows();child=data[1]['children'][0]
                if change=='pid':child['pid']=123
                if change=='parent':child['stat']=proc(121,119,'26')
                if change=='ticks':child['stat']['startTicks']='27'
                if change=='same':child.update(pid=120,stat=proc(120,120,'26'))
                if change=='bool':child['pid']=True
                with self.assertRaises(ValueError):signal.decode_probe(encode(data),variant='direct',nonce=NONCE,boot_id=BOOT)

    def test_raw_truncation_caps_extra_records_duplicate_keys_and_nonfinite(self):
        raw=encode(rows())
        for bad in (raw[:-1],raw+b'{}\n',b'x'*65537,
                    raw.replace(b'"schema": 1',b'"schema": 1,"schema": 1',1),
                    raw.replace(b'"signalNumber": 17',b'"signalNumber": NaN',1),
                    raw.replace(b'"signalNumber": 17',b'"signalNumber": 1e999',1)):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):signal.decode_probe(bad,variant='direct',nonce=NONCE,boot_id=BOOT)

    def test_timer_lower_upper_limits_and_clock_ranges(self):
        for mono in ([100,999999999],[103,0],[101,True],[101,1000000000]):
            with self.subTest(mono=mono):
                data=rows();data[1]['afterLoop']['mono']=mono
                with self.assertRaises(ValueError):signal.decode_probe(encode(data),variant='direct',nonce=NONCE,boot_id=BOOT)

    def test_fresh_closure_exact_epochs_not_truthy_integers(self):
        epochs=[dict(pid=120,startTicks='25'),dict(pid=121,startTicks='26'),dict(pid=122,startTicks='26')]
        data=dict(schema=1,closed=[dict(v,gone=True) for v in epochs])
        signal.decode_closure((json.dumps(data)+'\n').encode(),epochs)
        for change in ('false','integer','epoch','extra','schema'):
            with self.subTest(change=change):
                value=copy.deepcopy(data)
                if change=='false':value['closed'][0]['gone']=False
                if change=='integer':value['closed'][0]['gone']=1
                if change=='epoch':value['closed'][0]['startTicks']='26'
                if change=='extra':value['closed'][0]['extra']=1
                if change=='schema':value['schema']=True
                with self.assertRaises(ValueError):signal.decode_closure((json.dumps(value)+'\n').encode(),epochs)


class FakeOwner:
    def __init__(self,root):
        self.root=Path(root);self.row=dict(commands=[],preflightComplete=True)
        self.before=dict(bootId=BOOT);self.run_id=NONCE;self.created=False;self.prepare_attempted=False
        self.collector=None;self.actor_report=None;self.evidence_pins=[];self.calls=[];self.checks=[]
        self.vm=types.SimpleNamespace(save=self.save);self.fail_publish=False;self.transport=None;self.fence_drift=False
    def save(self):
        if self.fail_publish and self.row.get('sourceSignalProbe',{}).get('complete'):
            self.fail_publish=False;raise OSError('publication failed')
    def check(self,label):
        self.checks.append(label)
        return types.SimpleNamespace(key=lambda: ('drift' if self.fence_drift and label.endswith('closing') else 'fixed',))
    def command(self,label,argv,data,*,cap,seconds,allow_failure):
        self.calls.append((label,argv,data,cap,seconds,allow_failure))
        isclose=label.endswith('closure')
        if isclose:
            epochs=json.loads(argv[-1]);stdout=(json.dumps(dict(schema=1,closed=[dict(v,gone=True) for v in epochs]))+'\n').encode()
        else:
            variant=argv[-1];stdout=encode(rows(variant,variant=='direct',variant=='trampoline'))
        rc=0;diagnostic=b'';physical=b'bm-decision-command rc=0\n'
        if self.transport=='exit' and not isclose:rc=1;physical=b'bm-decision-command rc=1\n'
        if self.transport=='stderr' and not isclose:diagnostic=b'bad\n';physical=diagnostic+physical
        if self.transport=='marker' and not isclose:physical=b'wrong marker\n'
        record=dict(state='finished',exit=0 if rc==0 else 1,remoteSystemReturns=[rc],remoteDescendantsUnknown=False,cleanup=dict(stopped=True))
        for name,body in [('stdout',stdout),('stderr',physical)]:
            path=self.root/(str(len(self.calls))+'.'+name);path.write_bytes(body)
            record[name]=dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),truncated=False)
        if self.transport=='truncated' and not isclose:record['stdout']['truncated']=True
        self.row['commands'].append(record)
        if self.transport=='raise' and not isclose:raise OSError('command refused')
        return types.SimpleNamespace(stdout=stdout,stderr=diagnostic,exit_code=rc)


class SignalOwnerTests(unittest.TestCase):
    def test_invocations_retain_timed_wrapper_and_literal_nonce(self):
        for variant in ('direct','trampoline'):
            argv=signal.invocation(variant,NONCE)
            command=ds.timed_command(argv,18000)
            self.assertIn('18000',command);self.assertTrue(all(len(v)<=1024 for v in argv))
        argv=signal.invocation('trampoline',NONCE)
        self.assertEqual(argv[2],'exec /usr/bin/ucode -- - "$1" "$2"')
        for nonce in ('$(touch /tmp/x)','a'*31,'a'*33,True):
            with self.subTest(nonce=nonce):
                with self.assertRaises(ValueError):signal.invocation('direct',nonce)

    def test_real_file_retention_and_five_epoch_bookend_adapter(self):
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);result=signal.run_probe(owner,NONCE)
            self.assertTrue(result['complete']);self.assertTrue(result['trampolineQualified'])
            self.assertEqual(len(owner.calls),4);self.assertEqual(len(owner.evidence_pins),2)
            self.assertEqual([v[4] for v in owner.calls],[18,5,18,5])
            self.assertEqual([v[3] for v in owner.calls],[65536,8192,65536,8192])
            self.assertTrue(all(v[5] for v in owner.calls));self.assertEqual(owner.calls[0][2],signal.SCRIPT.read_bytes())
            self.assertEqual(owner.checks[0],'source-signal-opening');self.assertEqual(owner.checks[-1],'source-signal-closing')
            for leg in result['legs']:self.assertEqual(len(leg['rawPins']),4);self.assertTrue(leg['processesClosed'])
            self.assertFalse(result['globalNotifyAccepted']);self.assertFalse(result['sourceComplete']);self.assertIsNone(result['deliveryDrop'])

    def test_failed_exit_stderr_marker_truncation_and_transport_preserve_raw(self):
        for failure in ('exit','stderr','marker','truncated','raise'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as root:
                owner=FakeOwner(root);owner.transport=failure;result=signal.run_probe(owner,NONCE)
                self.assertFalse(result['complete']);self.assertFalse(result['trampolineQualified'])
                self.assertTrue(result['errors']);self.assertEqual(len(result['legs'][0]['rawPins']),2)
                self.assertEqual(owner.checks[-1],'source-signal-closing')

    def test_first_read_error_cannot_be_erased_by_later_success(self):
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);original=signal.read_file;failed=False
            def flaky(path,cap):
                nonlocal failed
                if str(path).endswith('.stdout') and not failed:
                    failed=True;raise OSError('transient first retention failure')
                return original(path,cap)
            with patch.object(signal,'read_file',side_effect=flaky):result=signal.run_probe(owner,NONCE)
            self.assertFalse(result['complete']);self.assertFalse(result['trampolineQualified'])
            self.assertTrue(any('retention' in v for v in result['legs'][0]['errors']))

    def test_final_fence_drift_demotes_success(self):
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);owner.fence_drift=True;result=signal.run_probe(owner,NONCE)
            self.assertFalse(result['complete']);self.assertFalse(result['trampolineQualified'])

    def test_bounded_complete_raw_without_green_is_not_qualified(self):
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);original=owner.command
            def not_green(label,argv,data,**kwargs):
                capture=original(label,argv,data,**kwargs)
                if label=='source-signal-trampoline':
                    capture.stdout=encode(rows('trampoline',True,False))
                    record=owner.row['commands'][-1];path=Path(record['stdout']['path']);path.write_bytes(capture.stdout)
                    record['stdout'].update(bytes=len(capture.stdout),sha256=hashlib.sha256(capture.stdout).hexdigest())
                return capture
            owner.command=not_green;result=signal.run_probe(owner)
            self.assertTrue(result['collectionComplete']);self.assertFalse(result['complete']);self.assertFalse(result['trampolineQualified'])
            self.assertTrue(result['errors']);self.assertFalse(result['legs'][0]['proof']['callbacksQualified'])

    def test_publication_failure_demotes_outer_result_and_retries(self):
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);owner.fail_publish=True
            with self.assertRaises(OSError):signal.run_probe(owner,NONCE)
            self.assertFalse(owner.row['sourceSignalProbe']['complete']);self.assertFalse(owner.row['sourceSignalProbe']['trampolineQualified'])
            self.assertFalse(owner.row['complete'])

    def test_probe_requires_unused_no_actor_preflight(self):
        for attr,value in [('created',True),('prepare_attempted',True),('collector',object()),('actor_report',{})]:
            with self.subTest(attr=attr),tempfile.TemporaryDirectory() as root:
                owner=FakeOwner(root);setattr(owner,attr,value)
                with self.assertRaises(ValueError):signal.run_probe(owner,NONCE)
                self.assertFalse(owner.calls)
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);owner.row['preflightComplete']=False
            with self.assertRaises(ValueError):signal.run_probe(owner,NONCE)
            self.assertFalse(owner.calls)
        with tempfile.TemporaryDirectory() as root:
            owner=FakeOwner(root);owner.row['subscriberCensus']={}
            with self.assertRaises(ValueError):signal.run_probe(owner)
            self.assertFalse(owner.calls)


class SignalNativeSupportTests(unittest.TestCase):
    """Real core/fs only. No local actual uloop plugin or callback proof."""
    def runtime(self):
        exe=os.environ.get('UCODE_BIN');lib=os.environ.get('UCODE_FS_DIR')
        self.assertTrue(exe and lib,'explicit retained native runtime required')
        self.assertEqual(hashlib.sha256(Path(exe).read_bytes()).hexdigest(),os.environ.get('UCODE_SHA256'))
        self.assertTrue((Path(lib)/'fs.so').is_file())
        env=dict(os.environ);env['LD_LIBRARY_PATH']=lib
        return exe,lib,env

    def test_actual_core_fs_direct_and_shell_mask_only(self):
        exe,lib,env=self.runtime();directory=Path(tempfile.mkdtemp(prefix='source-signal-mask-only-'))
        # This smaller supporting program has no uloop import or callbacks.
        body=b'''import * as fs from 'fs';let s=fs.readfile('/proc/self/status',8193);let m=match(s||'',/\nSigBlk:[ \t]+([a-f0-9]{16})\n/);if(!m||length(s)>8192)die('mask read');printf('%J\\n',{mask:m[1],status:s});'''
        results=[]
        for variant in ('direct','trampoline'):
            argv=[exe,'-L',lib+'/*.so','--','-'] if variant=='direct' else [
                '/bin/sh','-c','exec "$1" -L "$2" -- -','bm-local-mask-only',exe,lib+'/*.so']
            outer=shlex.split(ds.timed_command(argv,18000));outer[0]=exe
            outer[1:1]=['-L',lib+'/*.so']
            got=subprocess.run(outer,input=body,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=21,env=env)
            (directory/(variant+'.stdout')).write_bytes(got.stdout)
            (directory/(variant+'.stderr')).write_bytes(got.stderr)
            results.append(dict(variant=variant,exit=got.returncode,stdoutSha256=signal.sha(got.stdout),
                                stderrSha256=signal.sha(got.stderr),stdout=got.stdout.decode(),stderr=got.stderr.decode()))
            self.assertEqual(got.returncode,0);self.assertEqual(got.stderr,b'bm-decision-command rc=0\n')
            value=json.loads(got.stdout);self.assertRegex(value['mask'],r'^[a-f0-9]{16}$')
            if variant=='direct':self.assertTrue(int(value['mask'],16)&(1<<16))
        report=dict(scope='actual local core/fs mask only; local shell is not guest ash; no uloop callback qualification',
                    complete=True,callbackQualified=False,results=results)
        (directory/'result.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(dict(nativeMaskOnlyFixture=str(directory),**report)))

    def test_exact_guest_body_compiles_with_real_fs_syntax_only_uloop_fixture(self):
        exe,lib,env=self.runtime();directory=Path(tempfile.mkdtemp(prefix='source-signal-syntax-only-'))
        (directory/'uloop.uc').write_text('\n'.join(
            'export function '+name+'(){die("nonexecuting syntax fixture");};'
            for name in ('init','process','timer','run','end','done'))+'\n')
        for name,body in [('probe',signal.SCRIPT.read_bytes()),('closure',signal.CLOSURE.encode())]:
            path=directory/(name+'.uc');path.write_bytes(body)
            got=subprocess.run([exe,'-L',lib+'/*.so','-L',str(directory/'*.uc'),'-c','-o','/dev/null',str(path)],
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,env=env)
            (directory/(name+'.stdout')).write_bytes(got.stdout);(directory/(name+'.stderr')).write_bytes(got.stderr)
            with self.subTest(name=name):self.assertEqual((got.returncode,got.stdout,got.stderr),(0,b'',b''))


if __name__=='__main__':unittest.main()
