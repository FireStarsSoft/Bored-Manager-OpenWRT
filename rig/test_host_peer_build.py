import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import peer_build as peer

spec = importlib.util.spec_from_file_location('build_host_peer', Path(__file__).with_name('build-host-peer.py'))
builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)


def proof():
    elf = dict(elfClass='ELF64', machine='Advanced Micro Devices X86-64', elfType='DYN (Shared object file)',
        soname='libpppoe.so', needed=['libvlan-mon.so'], runpath='/original/vlan-mon:',
        exports=[['symbol','FUNC','GLOBAL','DEFAULT']], undefined=[['dependency','FUNC','GLOBAL','DEFAULT']])
    values = {name: dict(path='/private/'+name+'.so', bytes=100, sha256=peer.MODULE_SHA256 if name=='original'
        else ('a'*64 if name=='control' else 'b'*64), elf=copy.deepcopy(elf))
        for name in ['original','control','patched','repeat']}
    results = {name: dict(exit=1 if name=='control' else 0, result=dict(failures=1 if name=='control' else 0,
        duplicateLiveSids=1 if name=='control' else 0, exactReleaseCases=64, boundaryCases=15,
        stressIterations=20000, seed=0x51494431)) for name in ['control','patched','repeat']}
    return dict(schema=1, case='host-peer-sid-build', complete=True, trialOnly=True, sourceUnchanged=True,
        peerInputsUnchanged=True, reproducible=True, peerAccess=False, vmAccess=False, installed=False,
        finishedAt='2026-10-03T00:00:00Z', source=dict(commit=peer.COMMIT,
        originalPppoeSha256=peer.SOURCE_SHA256, patchedPppoeSha256='c'*64, archiveSha256='d'*64),
        patch=dict(sha256=peer.PATCH_SHA256), peerInputs=dict(originalBuildRoot='/home/<user>/bm-rig/work/accel-ppp/build',
        moduleRelativePath=peer.MODULE, files={peer.MODULE:dict(sha256=peer.MODULE_SHA256)}), binaries=values,
        regression=dict(originalRejected=True, patchedPassed=True, repeatPassed=True, runs=results))


class HostPeerBuildTests(unittest.TestCase):
    def test_real_file_backed_stdout_and_stderr_caps(self):
        for descriptor, size, allowed in [(1,129,False),(2,65,False),(1,128,True),(2,64,True)]:
            argv=[sys.executable,'-c',f'import os;os.write({descriptor},b"x"*{size})']
            with self.subTest(descriptor=descriptor,size=size):
                if allowed:
                    body=builder.read_command(argv,stdout_limit=128,stderr_limit=64)
                    self.assertEqual(len(body),size if descriptor==1 else 0)
                else:
                    with self.assertRaisesRegex(ValueError,'output bound'):
                        builder.read_command(argv,stdout_limit=128,stderr_limit=64)
        for descriptor,size in [(1,8*1024**2+1),(2,1024**2+1)]:
            with self.subTest(defaultCap=descriptor),self.assertRaisesRegex(ValueError,'output bound'):
                builder.read_command([sys.executable,'-c',f'import os;os.write({descriptor},b"x"*{size})'])

    def test_real_timeout_retains_attempt_partial_log_and_stops_owned_child(self):
        with tempfile.TemporaryDirectory(prefix='bm-peer-timeout-') as temp:
            root=Path(temp);pidfile=root/'child-pid';log=root/'attempt.log';row=dict(label='timeout');saved=[]
            code=('import subprocess,time,pathlib;'
                  'p=subprocess.Popen(["/usr/bin/python3","-c","import time;time.sleep(30)"]);'
                  'pathlib.Path('+repr(str(pidfile))+').write_text(str(p.pid));'
                  'print("partial",flush=True);time.sleep(30)')
            with self.assertRaises(subprocess.TimeoutExpired):
                builder.logged_command([sys.executable,'-c',code],log,cwd=root,timeout=.3,row=row,
                    save=lambda:saved.append(copy.deepcopy(row)))
            self.assertEqual(saved[0]['state'],'intent');self.assertIsNone(saved[0]['pid'])
            self.assertTrue(row['timedOut']);self.assertEqual(row['state'],'failed')
            self.assertIsInstance(row['pid'],int);self.assertIsNotNone(row['exit'])
            self.assertGreaterEqual(row['seconds'],.3);self.assertEqual(log.read_text(),'partial\n')
            self.assertEqual(row['sha256'],peer.file_hash(log));self.assertEqual(row['logBytes'],8)
            self.assertTrue(row['cleanup']['leaderStopped']);self.assertEqual(row['cleanup']['errors'],[])
            self.assertFalse(row['logStable'])  # Failure retains a partial pin, no descendant-absence claim.
            child=int(pidfile.read_text());stat=Path('/proc')/str(child)/'stat'
            # A reaped child is absent; an init-owned zombie is no longer executing.
            end=time.monotonic()+1
            while stat.exists() and stat.read_text().split(') ',1)[1][0]!='Z' and time.monotonic()<end:
                time.sleep(.01)
            self.assertTrue(not stat.exists() or stat.read_text().split(') ',1)[1][0]=='Z')

    def test_interruption_and_spawn_failure_are_finalized_without_masking_primary(self):
        with tempfile.TemporaryDirectory(prefix='bm-peer-interrupt-') as temp:
            root=Path(temp);row=dict(label='interrupt');saved=[];wait=subprocess.Popen.wait;calls=0
            def interrupted(process,*args,**kwargs):
                nonlocal calls
                calls+=1
                if calls==1:raise KeyboardInterrupt('original interruption')
                return wait(process,*args,**kwargs)
            with patch.object(subprocess.Popen,'wait',interrupted),self.assertRaisesRegex(KeyboardInterrupt,'original interruption'):
                builder.logged_command([sys.executable,'-c','import time;time.sleep(30)'],root/'interrupt.log',
                    cwd=root,timeout=2,row=row,save=lambda:saved.append(copy.deepcopy(row)))
            self.assertTrue(row['interrupted']);self.assertTrue(row['cleanup']['leaderStopped'])
            self.assertIsNotNone(row['sha256']);self.assertGreater(row['seconds'],0)
            row=dict(label='spawn')
            with self.assertRaises(FileNotFoundError):
                builder.logged_command(['/nonexistent/bm-peer-test'],root/'spawn.log',cwd=root,timeout=2,
                    row=row,save=lambda:None)
            self.assertEqual(row['state'],'failed');self.assertIsNone(row['pid'])
            self.assertEqual(row['logBytes'],0);self.assertIsNotNone(row['sha256'])

    def test_exact_patch_is_pinned_and_unpinned_source_refuses(self):
        self.assertEqual(peer.file_hash(builder.PATCH), peer.PATCH_SHA256)
        for body in [b'', peer.OLD_MASK.encode(), peer.NEW_MASK.encode()]:
            with self.assertRaises(ValueError): peer.patch_source(body)

    def test_missing_or_changed_function_regions_refuse(self):
        for body in [b'', b'static void disconnect(void) {}', b'static void allocate_channel(void) {}']:
            with self.assertRaises((ValueError, UnicodeDecodeError)): peer.critical_sections(body)

    def test_closed_proof_rejects_missing_evidence_and_false_acceptance(self):
        peer.validate_proof(proof())
        for key, value in [('complete',False),('finishedAt',None),('sourceUnchanged',False),
                           ('peerInputsUnchanged',False),('reproducible',False),('peerAccess',True),
                           ('installed',True),('vmAccess',True),('trialOnly',False)]:
            row=proof();row[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):peer.validate_proof(row)
        for field in ['originalRejected','patchedPassed','repeatPassed']:
            row=proof();row['regression'][field]=False
            with self.assertRaises(ValueError):peer.validate_proof(row)

    def test_changed_abi_dependency_and_missing_coverage_refuse(self):
        for field, value in [('runpath','/foreign'),('needed',['foreign.so']),('exports',[]),('undefined',[])]:
            row=proof();row['binaries']['patched']['elf'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):peer.validate_proof(row)
        for field, value in [('exactReleaseCases',63),('boundaryCases',14),('stressIterations',19999),
                              ('duplicateLiveSids',1),('failures',1),('seed',0)]:
            row=proof();row['regression']['runs']['patched']['result'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):peer.validate_proof(row)

    def test_elf_parser_retains_versioned_symbols_and_rejects_wrong_arch(self):
        header=' Class: ELF64\n Machine: Advanced Micro Devices X86-64\n Type: DYN (Shared object file)\n'
        dynamic=' (NEEDED) Shared library: [libvlan-mon.so]\n (SONAME) Library soname: [libpppoe.so]\n (RUNPATH) Library runpath: [/original:]\n'
        symbols=' 1: 0000000000000000 0 FUNC GLOBAL DEFAULT UND free@GLIBC_2.2.5 (2)\n 2: 0000000000000001 8 FUNC GLOBAL DEFAULT 12 own\n'
        row=peer.elf_summary(header,dynamic,symbols)
        self.assertEqual(row['undefined'],[['free@GLIBC_2.2.5','FUNC','GLOBAL','DEFAULT']])
        self.assertEqual(row['exports'],[['own','FUNC','GLOBAL','DEFAULT']])
        for h,d,s in [(header.replace('ELF64','ELF32'),dynamic,symbols),(header,dynamic+' (RPATH) [bad]',symbols),
                      (header,dynamic,symbols.replace('GLOBAL','LOCAL'))]:
            with self.assertRaises(ValueError):peer.elf_summary(h,d,s)

    def test_private_work_cannot_overlap_input_peer_or_public(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'source';source.mkdir();build=root/'build';build.mkdir()
            for work,out in [(source/'new',root/'out'),(root/'new',build/'out'),(root/'same',root/'same'),
                              (root/'new',Path(__file__).parent/'new-evidence')]:
                with self.assertRaises(ValueError):builder.new_paths(source,build,work,out)
            redirect=root/'redirect';redirect.symlink_to(source,target_is_directory=True)
            with self.assertRaises(ValueError):builder.new_paths(redirect,build,root/'new',root/'out')

    @unittest.skipUnless(os.environ.get('BM_HOST_PEER_BUILD_SOURCE'), 'opt-in real pinned-source C allocator regression')
    def test_real_original_and_patched_allocator_sections(self):
        source=Path(os.environ['BM_HOST_PEER_BUILD_SOURCE'])/peer.SOURCE_FILE
        body=source.read_bytes();patched=peer.patch_source(body)
        self.assertNotEqual(body,patched)
        self.assertEqual(body.count(peer.OLD_MASK.encode()),1)
        self.assertEqual(patched.count(peer.NEW_MASK.encode()),1)
        self.assertEqual(peer.critical_sections(body)[0],peer.critical_sections(patched)[0])
        with tempfile.TemporaryDirectory(prefix='bm-peer-c-test-') as temp:
            root=Path(temp)
            for name, content in [('original',body),('patched',patched)]:
                test=root/(name+'.c');binary=root/name;test.write_bytes(peer.harness(content))
                built=subprocess.run(['/usr/bin/cc','-O3','-DNDEBUG','-fno-strict-aliasing','-D_GNU_SOURCE','-pthread',
                    str(test),'-o',str(binary)],capture_output=True,timeout=30,env=builder.ENVIRONMENT,preexec_fn=builder.limits)
                self.assertEqual(built.returncode,0,built.stderr.decode())
                value=subprocess.run([str(binary)],capture_output=True,timeout=10,env=builder.ENVIRONMENT,preexec_fn=builder.limits)
                result=json.loads(value.stdout)
                self.assertEqual(result['exactReleaseCases'],64);self.assertEqual(result['boundaryCases'],15)
                if name=='original':
                    self.assertEqual(value.returncode,1);self.assertGreater(result['duplicateLiveSids'],0)
                else:
                    self.assertEqual(value.returncode,0,result);self.assertEqual(result['failures'],0)
                    self.assertEqual(result['duplicateLiveSids'],0);self.assertEqual(result['stressIterations'],20000)


if __name__=='__main__':unittest.main()
