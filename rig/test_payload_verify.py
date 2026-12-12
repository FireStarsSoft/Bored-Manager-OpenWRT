"""Offline payload/source/witness and fail-closed controller regressions."""
import copy
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import runpy
import shlex
import tempfile
import types
import unittest
from unittest import mock

import payload_verify as p

CLI=runpy.run_path(str(pathlib.Path(__file__).with_name('verify-payload-vm.py')))
BOOT='12345678-1234-1234-1234-123456789abc'
sha=lambda body:hashlib.sha256(body).hexdigest()


class Fixture:
    def __init__(self,directory):
        self.directory=pathlib.Path(directory); self.snapshot=self.directory/'freeze'; self.source=self.snapshot/'source'
        self.source.mkdir(parents=True); self.manifest={}
        for package in p.PACKAGES:
            config=package.replace('-','_').replace('_pool','')
            root='packages/'+package
            self.add(root+'/Makefile',('define Package/'+package+'/conffiles\n/etc/config/'+config+'\nendef\n').encode())
            self.add(root+'/files/etc/config/'+config,('config '+config+'\n').encode())
            self.add(root+'/files/etc/init.d/'+package,b'#!/bin/sh\n')
            self.add(root+'/files/usr/share/ucode/bm/'+package+'.uc',b'// source\n')
        self.add('packages/bm-agent/files/usr/share/bm/keys/README.md',b'source only\n')
        self.add('packages/bm-agent/files/usr/share/bm/migrations/.gitkeep',b'')
        for writer in ('support-boundary-window.py','host-peer.py','host_peer.py','scale_state.py','lab_session.py','rig_runner.py'):
            self.add('rig/'+writer,('pinned writer '+writer+'\n').encode())
        self.add('rig/collect-packages.py',(p.RIG/'collect-packages.py').read_bytes())
        self.seal()
        self.profile=dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(self.directory/'owned-rig'))
        self.profile_path=self.directory/'profile.json'; self.profile_path.write_text(json.dumps(self.profile))
        self.profile_sha=sha(self.profile_path.read_bytes())
    def add(self,name,body):
        file=self.source/name; file.parent.mkdir(parents=True,exist_ok=True); file.write_bytes(body); self.manifest[name]=sha(body)
    def seal(self):
        self.mp=self.snapshot/'source-hashes.json'; self.mp.write_text(json.dumps(self.manifest))
        self.ms=sha(self.mp.read_bytes());self.rp=self.snapshot/'result.json'
        self.rp.write_text(json.dumps(dict(schema=1,complete=True,files=len(self.manifest),manifestSha256=self.ms,
            sourceTree=str(self.source),finishedAt='2026-10-05T00:00:00Z')));self.rs=sha(self.rp.read_bytes())
    def plan(self):return p.source_plan(self.mp,self.ms,self.rp,self.rs)
    def witness(self,kind='boundary'):
        directory=self.directory/kind;directory.mkdir()
        config={n:'1'*64 for n in p.CONFIGS};config.update({n:'2'*64 for n in p.CONFFILES})
        text=''.join(config[n]+'  '+n+'\n' for n in sorted(config));boot=BOOT+'\n'
        prefix='exact-restored-0' if kind=='boundary' else 'patched-after-flows-0'
        state=directory/(prefix+'-state.json');state.write_text(json.dumps(dict(snapshot=dict(boot=boot,config=text))))
        statepin=dict(path=str(state),bytes=state.stat().st_size,sha256=sha(state.read_bytes()))
        writers=('support-boundary-window.py','scale_state.py','lab_session.py','rig_runner.py') if kind=='boundary' else ('host-peer.py','host_peer.py','scale_state.py','rig_runner.py')
        value=dict(schema=1,complete=True,inputsUnchanged=True,finishedAt='2026-10-05T00:00:00Z',
            target='bm-scale-s500',ssh='127.0.0.1:2222',toolHashes={n:self.manifest['rig/'+n] for n in writers})
        rows=[]
        for i,(field,body) in enumerate((('boot',boot.encode()),('config',text.encode()))):
            name=f'{i:04d}-{prefix}-{field}' if kind=='boundary' else 'workload-'+str(i)
            artifact=directory/(name+'.stdout');artifact.write_bytes(body)
            row=dict(label=prefix+'-'+field,exit=0)
            if kind=='boundary':row.update(file=name,stdoutSha256=sha(body))
            else:
                row['stdout']=dict(path=str(artifact),bytes=len(body),sha256=sha(body))
                row.update(read=True,cleanup=dict(stopped=True))
            rows.append(row)
        if kind=='boundary':value.update(case='support-boundary',restored=True,boundaryProved=True,staticClientRestored=True,
            emergencyUsed=False,profileSha256=self.profile_sha,runs=rows)
        else:value.update(case='host-peer-config-controller',state='closed',phase='activate',managedActive=True,sourceUnchanged=True,
            workloadVerified=True,recoveryPending=False,inputs={'profile':{'sha256':self.profile_sha}},
            workload={'patched-after-flows':dict(complete=True,state=statepin)},workloadReads=rows)
        parent=directory/'result.json';parent.write_text(json.dumps(value))
        return parent,state,value
    def load_witness(self,parent,state):
        return p.baseline(self.plan(),self.profile,parent,sha(parent.read_bytes()),state,sha(state.read_bytes()),self.profile_sha)


def observation(expected):
    before={};hashes={};listings={}
    for i,(name,want) in enumerate(expected.items()):
        if 'paths' in want:
            body=''.join(x+'\n' for x in want['paths']).encode();listings[name]=body;hashes[name]=sha(body);size=len(body)
        else:hashes[name]=want['sha256'];size=want['bytes']
        before[name]=dict(path=name,parents=True,kind='file',mode=want['mode'],uid=0,gid=0,bytes=size,
                          inode=i+1,nlink=1,mtime=1,ctime=1,target=None)
    return before,copy.deepcopy(before),hashes,listings


class SourceTests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.f=Fixture(self.temp.name)
    def test_complete_source_defaults_metadata_and_source_only_exemptions(self):
        plan=self.f.plan();self.assertEqual(len(plan['files']),18)
        self.assertEqual(len(plan['coverage']['sourceOnlyExcluded']),2)
        self.assertEqual(plan['coverage']['packages'],list(p.PACKAGES))
        path='/etc/config/bm_agent';self.assertEqual(plan['files'][path]['mode'],0o600)
        args=observation(plan['files']);self.assertTrue(p.compare(plan['files'],*args,{})['matched'])
    def test_source_bytes_file_set_pin_and_unsealed_refusals(self):
        for fault in ('bytes','extra','seal','pin'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temp:
                f=Fixture(temp)
                if fault=='bytes':(f.source/'packages/bm-agent/files/etc/config/bm_agent').write_bytes(b'bad')
                elif fault=='extra':(f.source/'packages/bm-agent/files/extra').write_bytes(b'bad')
                elif fault=='seal':
                    r=json.loads(f.rp.read_text());r['complete']=False;f.rp.write_text(json.dumps(r));f.rs=sha(f.rp.read_bytes())
                else:f.ms='0'*64
                with self.assertRaises(ValueError):f.plan()
    def test_dotdot_redirect_and_unsafe_source_manifest_refused(self):
        with self.assertRaisesRegex(ValueError,'unsafe local'):p.record(self.f.source/'..'/'result.json')
        self.f.manifest['../foreign']='1'*64;self.f.seal()
        with self.assertRaisesRegex(ValueError,'unsafe source'):self.f.plan()
        target=self.f.directory/'link'
        try:target.symlink_to(self.f.mp)
        except OSError:self.skipTest('platform lacks symlink creation permission')
        with self.assertRaisesRegex(ValueError,'redirected'):p.record(target)
    def test_input_caps_duplicate_hash_and_guest_paths_fail_closed(self):
        with self.assertRaisesRegex(ValueError,'oversized'):p.record(self.f.mp,4)
        for raw in ('', '0'*64+'  /etc/config/network\n'+'0'*64+'  /etc/config/network\n', 'bad'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):p.hash_rows(raw)
        for path in ('/etc/../secret','/etc//config','/tmp/a;id','relative'):
            with self.subTest(path=path),self.assertRaises(ValueError):p.safe_guest_path(path)
    def test_closed_boundary_and_peer_raw_linkage(self):
        for kind in ('boundary','peer'):
            parent,state,_=self.f.witness(kind);value=self.f.load_witness(parent,state)
            self.assertEqual(value['guestBootId'],BOOT);self.assertEqual(set(value['configs']),set(p.CONFIGS))
            self.assertGreaterEqual(len(value['inputs']),8)
    def test_baseline_parent_flags_writer_raw_state_and_profile_drift(self):
        for fault in ('open','emergency','writer','raw','state','profile','missing'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temp:
                f=Fixture(temp);parent,state,value=f.witness()
                if fault=='open':value['complete']=False
                elif fault=='emergency':value['emergencyUsed']=True
                elif fault=='writer':value['toolHashes']['scale_state.py']='0'*64
                elif fault=='profile':value['profileSha256']='0'*64
                elif fault=='missing':value['runs'].pop()
                elif fault=='raw':(parent.parent/(value['runs'][0]['file']+'.stdout')).write_bytes(b'changed')
                else:state.write_text(json.dumps(dict(snapshot=dict(boot=BOOT+'\n',config='bad'))))
                parent.write_text(json.dumps(value))
                with self.assertRaises(ValueError):f.load_witness(parent,state)
    def test_peer_state_hash_path_and_boot_config_must_be_linked(self):
        parent,state,value=self.f.witness('peer');value['workload']['patched-after-flows']['state']['sha256']='0'*64
        parent.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError,'linkage'):self.f.load_witness(parent,state)
    def test_peer_complete_looking_open_or_missing_state_refused(self):
        for marker in (None,'running','open'):
            with self.subTest(state=marker),tempfile.TemporaryDirectory() as temp:
                f=Fixture(temp);parent,state,value=f.witness('peer')
                if marker is None:value.pop('state')
                else:value['state']=marker
                parent.write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError,'closed peer workload'):f.load_witness(parent,state)
    def test_safe_drive_mapping_is_explicit_and_bidirectional(self):
        for value in ('X:/owned/source',r'X:\owned\source',r'x:\owned/source'):
            with self.subTest(value=value):
                self.assertEqual(p.local_path_text(value,'posix'),'/mnt/x/owned/source')
                self.assertEqual(p.local_path_text(value,'nt'),'X:/owned/source')
        self.assertEqual(p.local_path_text('/mnt/x/owned/source','nt'),'X:/owned/source')
        self.assertEqual(p.local_path_text('/mnt/x','nt'),'X:/')
        self.assertEqual(p.local_path_text('/tmp/owned/source','posix'),'/tmp/owned/source')
    def test_unc_drive_relative_dotdot_control_and_foreign_root_refused(self):
        values=(r'\\server\share\source','//server/share/source',r'\\?\X:\source',r'\\.\pipe\source',
            r'\rooted-without-drive','X:relative','X:/owned/../other',r'X:\owned\..\other',
            '/mnt/x/owned/../other',r'/mnt/x/owned\..\other','X:/file:stream','',None,'/tmp/a\x00b','/tmp/a\nb')
        for host in ('nt','posix'):
            for value in values:
                with self.subTest(host=host,value=value),self.assertRaises(ValueError):p.local_path_text(value,host)
        with self.assertRaises(ValueError):p.local_path_text('/home/foreign/source','nt')
        with self.assertRaises(ValueError):p.local_path_text('/mnt/x/file:stream','nt')
        with self.assertRaises(ValueError):p.local_path_text(r'/tmp/a\b','posix')
    def test_mapped_path_still_rejects_symlink_and_reparse_components(self):
        link=self.f.directory/'redirected';link.symlink_to(self.f.source,target_is_directory=True)
        native=str(link/'rig'/'collect-packages.py')
        if os.name=='nt':alternate=p.local_path_text(native,'posix')
        elif re.match(r'^/mnt/[a-z](?:/|$)',native):alternate=p.local_path_text(native,'nt')
        else:alternate=native
        with self.assertRaisesRegex(ValueError,'redirected'):p.record(alternate)


class CompareTests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.f=Fixture(self.temp.name);self.files=self.f.plan()['files']
    def test_exact_override_not_arbitrary_config_or_wrong_mode(self):
        args=observation(self.files);args[2]['/etc/config/bm_agent']='2'*64
        self.assertFalse(p.compare(self.files,*args,{})['matched'])
        result=p.compare(self.files,*args,{'/etc/config/bm_agent':'2'*64})
        self.assertTrue(result['matched']);self.assertEqual(len(result['modifiedConffiles']),1)
        args[0]['/etc/config/bm_agent']['mode']=0o644;args[1]['/etc/config/bm_agent']['mode']=0o644
        self.assertFalse(p.compare(self.files,*args,{'/etc/config/bm_agent':'2'*64})['matched'])
    def test_missing_bytes_type_symlink_parent_inode_owner_and_midread_drift(self):
        path='/etc/init.d/bm-agent'
        for field,value in [('kind','link'),('parents',False),('mode',0o644),('uid',1),('gid',1),('nlink',2),('bytes',99)]:
            with self.subTest(field=field):
                args=observation(self.files);args[0][path][field]=value;args[1][path][field]=value
                self.assertFalse(p.compare(self.files,*args,{})['matched'])
        args=observation(self.files);args[1][path]['inode']+=1
        self.assertFalse(p.compare(self.files,*args,{})['matched'])
        args=observation(self.files);args[2].pop(path)
        result=p.compare(self.files,*args,{});self.assertFalse(result['readComplete']);self.assertFalse(result['matched'])
    def test_list_duplicate_missing_foreign_and_raw_hash_mismatch(self):
        path='/lib/apk/packages/bm-agent.list'
        valid=''.join(x+'\n' for x in self.files[path]['paths']).encode()
        for body in (b'',b'/secret\n',('/etc/config/bm_agent\n'*3).encode(),valid.replace(b'\n',b'\v'),valid[:-1]):
            args=observation(self.files);args[3][path]=body;args[2][path]=sha(body)
            for rows in args[:2]:rows[path]['bytes']=len(body)
            self.assertFalse(p.compare(self.files,*args,{})['matched'])
        args=observation(self.files);args[2][path]='0'*64
        self.assertFalse(p.compare(self.files,*args,{})['matched'])
    def test_metadata_bounds_and_no_unsafe_shell_path(self):
        with self.assertRaisesRegex(ValueError,'cap'):p.metadata_rows(b'x'*65537,['/x'])
        with self.assertRaisesRegex(ValueError,'rows'):p.metadata_rows(b'{}\n{}\n',['/x'])
        with self.assertRaises(ValueError):p.metadata_command(['/x']*17)
        cmd=p.metadata_command(['/etc/init.d/bm-agent']);self.assertIn('/usr/bin/ucode -e',cmd)
        self.assertNotIn('writefile',cmd);self.assertNotIn('system(',cmd)
        row=observation(self.files)[0]['/etc/init.d/bm-agent']
        for field,value in [('gid',False),('uid',None),('inode',0),('parents',1),('target','unexpected')]:
            with self.subTest(field=field):
                changed={**row,field:value}
                with self.assertRaisesRegex(ValueError,'metadata'):
                    p.metadata_rows((json.dumps(changed)+'\n').encode(),[changed['path']])


class FakeVM:
    def __init__(self,plan,out):
        self.out=pathlib.Path(out);self.hostname='bm-scale-s500';self.report={};self.files=plan['files']
        self.before,self.after,self.hashes,self.lists=observation(self.files)
        self.config={n:'1'*64 for n in p.CONFIGS};self.config.update({n:self.files[n]['sha256'] for n in p.CONFFILES})
        self.calls=[];self.primary=False;self.drift=False;self.on_read=None
        self.cleanup_save_error=None;self.save_calls=0
    def save(self):
        self.save_calls+=1
        if 'identityErrors' in self.report and self.cleanup_save_error:raise self.cleanup_save_error
    def read(self,label,command):
        self.calls.append(label)
        if self.on_read:self.on_read(label)
        if self.primary and label.endswith('-hashes'):raise RuntimeError('primary hash read')
        if label=='after-boot' and self.drift:raise RuntimeError('after read failed')
        if command=='ubus -t 10 call system board':return json.dumps(dict(hostname=self.hostname,model='QEMU',release={'target':'x86/64'})).encode()
        if label.endswith('-boot'):return (BOOT+'\n').encode()
        if label.endswith('-config'):return ''.join(self.config[n]+'  '+n+'\n' for n in p.CONFIGS).encode()
        argv=shlex.split(command)
        if argv[0]=='/usr/bin/ucode':
            names=argv[argv.index('--')+1:];return ''.join(json.dumps(self.before[n])+'\n' for n in names).encode()
        if argv[0]=='sha256sum':return ''.join(self.hashes[n]+'  '+n+'\n' for n in argv[1:]).encode()
        if argv[0]=='cat':return self.lists[argv[1]]
        raise AssertionError(command)


class ControllerTests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.f=Fixture(self.temp.name)
    def test_success_and_first_error_retained_with_failure_fences(self):
        plan=self.f.plan();vm=FakeVM(plan,self.f.directory)
        with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT):p.verify(vm,plan,identity=lambda vm:{'pid':7})
        self.assertTrue(vm.report['payload']['matched']);self.assertIn('after-config',vm.calls)
        self.assertTrue(vm.report['payload']['closingReadComplete'])
        self.assertEqual(set(vm.report['fileMetadataClosing']),set(plan['files']))
        self.assertEqual(vm.report['observedHashes'],vm.report['closingHashes'])
        self.assertEqual(vm.report['observedFileLists'],vm.report['closingFileLists'])
        vm=FakeVM(plan,self.f.directory);vm.primary=True;vm.drift=True
        with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT),self.assertRaisesRegex(RuntimeError,'primary hash'):
            p.verify(vm,plan,identity=lambda vm:{'pid':7})
        self.assertIn('after read failed',str(vm.report['identityErrors']));self.assertIn('after-config',vm.calls)
    def test_cleanup_save_failure_preserves_primary_and_all_identity_fences(self):
        plan=self.f.plan()
        for error in (OSError('cleanup disk failure'),KeyboardInterrupt('cleanup interrupted')):
            with self.subTest(error=type(error).__name__):
                vm=FakeVM(plan,self.f.directory);vm.primary=True;vm.drift=True;vm.report['complete']=True
                vm.cleanup_save_error=error;identity=mock.Mock(return_value={'pid':7})
                with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT) as host_read,self.assertRaisesRegex(RuntimeError,'primary hash'):
                    p.verify(vm,plan,identity=identity)
                self.assertEqual(identity.call_count,2);self.assertEqual(host_read.call_count,2)
                self.assertIn('after-boot',vm.calls);self.assertIn('after-config',vm.calls)
                self.assertIn('after read failed',str(vm.report['identityErrors']))
                self.assertIn('cleanup',str(vm.report['evidenceSaveErrors']));self.assertFalse(vm.report['complete'])
    def test_cleanup_save_only_or_identity_failure_never_complete(self):
        plan=self.f.plan()
        for drift in (False,True):
            with self.subTest(drift=drift):
                vm=FakeVM(plan,self.f.directory);vm.drift=drift;vm.report['complete']=True
                vm.cleanup_save_error=OSError('cleanup disk failure')
                expected=ValueError if drift else OSError
                message='after read failed' if drift else 'cleanup disk failure'
                with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT),self.assertRaisesRegex(expected,message):
                    p.verify(vm,plan,identity=lambda vm:{'pid':7})
                self.assertFalse(vm.report['complete']);self.assertIn('after-config',vm.calls)
                self.assertEqual(vm.save_calls,3);self.assertIn('cleanup disk failure',str(vm.report['evidenceSaveErrors']))
    def test_closing_sweep_refuses_earlier_batch_metadata_hash_and_list_drift(self):
        plan=self.f.plan()
        for fault in ('metadata','same-tick-bytes','same-tick-list-order'):
            with self.subTest(fault=fault):
                vm=FakeVM(plan,self.f.directory)
                path='/lib/apk/packages/bm-agent.list' if fault=='same-tick-list-order' else '/etc/init.d/bm-agent'
                original=copy.deepcopy(vm.before[path])
                def change(label):
                    if label!='batch-1-metadata-before':return
                    self.assertIn(path,vm.report.get('fileMetadataBefore',vm.before))
                    if fault=='metadata':vm.before[path]['ctime']+=1
                    elif fault=='same-tick-bytes':vm.hashes[path]='0'*64
                    else:
                        vm.lists[path]=b'\n'.join(reversed(vm.lists[path].splitlines()))+b'\n'
                        vm.hashes[path]=sha(vm.lists[path])
                vm.on_read=change
                with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT),self.assertRaisesRegex(ValueError,'payload differs'):
                    p.verify(vm,plan,identity=lambda vm:{'pid':7})
                self.assertTrue(vm.report['payload']['closingReadComplete']);self.assertFalse(vm.report['payload']['matched'])
                self.assertEqual(vm.report['fileMetadataBefore'][path],original)
                self.assertIn('changed before closing',str(vm.report['payload']['errors']))
                self.assertIn('after-config',vm.calls)
                if fault!='metadata':self.assertEqual(vm.report['fileMetadataClosing'][path],original)
    def test_closing_read_failure_retains_partial_raw_proof_and_final_fences(self):
        plan=self.f.plan();vm=FakeVM(plan,self.f.directory)
        def failure(label):
            if label=='closing-0-hashes':raise RuntimeError('closing hash read failed')
        vm.on_read=failure
        with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT),self.assertRaisesRegex(RuntimeError,'closing hash read failed'):
            p.verify(vm,plan,identity=lambda vm:{'pid':7})
        self.assertFalse(vm.report['payload']['closingReadComplete']);self.assertFalse(vm.report['payload']['matched'])
        self.assertTrue(vm.report['observedHashes']);self.assertTrue(vm.report['fileMetadataClosing'])
        self.assertIn('after-config',vm.calls)
    def test_stale_baseline_and_generation_drift_refuse(self):
        plan=self.f.plan();vm=FakeVM(plan,self.f.directory)
        baseline=dict(guestBootId='87654321-1234-1234-1234-123456789abc',configs=vm.config)
        with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT),self.assertRaisesRegex(ValueError,'baseline boot'):
            p.verify(vm,plan,baseline,identity=lambda vm:{'pid':7})
        vm=FakeVM(plan,self.f.directory)
        with mock.patch.object(pathlib.Path,'read_text',return_value=BOOT),self.assertRaisesRegex(ValueError,'identity changed'):
            p.verify(vm,plan,identity=mock.Mock(side_effect=[{'pid':7},{'pid':8}]))
    def test_plan_no_vm_or_lock_and_paired_baseline_and_router_refusal(self):
        out=self.f.directory/'plan'
        args=['--profile',str(self.f.profile_path),'--profile-sha256',self.f.profile_sha,
            '--source-manifest',str(self.f.mp),'--source-manifest-sha256',self.f.ms,
            '--source-report',str(self.f.rp),'--source-report-sha256',self.f.rs,'--out',str(out),'--plan']
        with mock.patch.dict(CLI['main'].__globals__,PayloadSession=mock.Mock(side_effect=AssertionError('VM contact')),
                target_lock=mock.Mock(side_effect=AssertionError('lock/host contact'))):
            self.assertEqual(CLI['main'](args),0)
        value=json.loads((out/'result.json').read_text());self.assertTrue(value['planReady']);self.assertFalse(value['payloadVerified']);self.assertFalse(value['acceptance'])
        with self.assertRaises(SystemExit):CLI['main'](args+['--config-baseline','/x'])
        with self.assertRaises(ValueError):p.profile_check({**self.f.profile,'role':'router'})
    def test_session_uses_existing_bounded_reader_and_explicit_caps(self):
        vm=object.__new__(p.PayloadSession);vm.ssh=['ssh'];vm.deadline=10**20;vm.out=self.f.directory;vm.report={'runs':[]};vm.save=lambda:None
        def run(argv,**kw):
            self.assertEqual(kw['stdout_cap'],65536);self.assertEqual(kw['stderr_cap'],16384)
            kw['record']['cleanup']={'stopped':True};return dict(stdout=b'ok',stderr=b'')
        with mock.patch.object(p,'bounded_command',side_effect=run):self.assertEqual(vm.run('read','cat /x').stdout,b'ok')


class CLIFinalizationTests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.f=Fixture(self.temp.name)
    def run_cli(self,*,provenance_field=None,provenance_stage='final',primary=False,save_failure=False):
        out=self.f.directory/('cli-'+str(len(list(self.f.directory.glob('cli-*')))))
        args=['--profile',str(self.f.profile_path),'--profile-sha256',self.f.profile_sha,
            '--source-manifest',str(self.f.mp),'--source-manifest-sha256',self.f.ms,
            '--source-report',str(self.f.rp),'--source-report-sha256',self.f.rs,'--out',str(out)]
        held=False; events=[]; saved=[]; captured={}; counts=dict(inputs=0,tools=0)
        @contextlib.contextmanager
        def lease(profile):
            nonlocal held
            held=True;events.append('lock-enter')
            try:yield
            finally:held=False;events.append('lock-exit')
        def session(profile,directory,report):
            self.assertTrue(held);captured['report']=report
            return types.SimpleNamespace(report=report)
        def verify(vm,plan,config):
            self.assertTrue(held);events.append('verify')
            if primary:raise RuntimeError('primary payload read failure')
        def check(field):
            counts[field]+=1
            n=counts[field]-(1 if field=='tools' else 0)
            if n:
                events.append(field+('-leased' if held else '-final'))
                if field==provenance_field and n==(1 if provenance_stage=='leased' else 2):
                    raise OSError(provenance_stage+' '+field+' read failure')
            return {'writer':'1'*64} if field=='tools' else True
        def save(path,report):
            saved.append(copy.deepcopy(report));events.append('save-leased' if held else 'save-unleased')
            if save_failure and len(saved)>1:raise OSError('publication disk failure')
            p.save_report(path,report)
        stream=io.StringIO()
        with mock.patch.dict(CLI['main'].__globals__,
                os=types.SimpleNamespace(name='posix',geteuid=lambda:0,path=os.path),
                PayloadSession=session,target_lock=lease,verify=verify,
                inputs_unchanged=lambda _:check('inputs'),tool_pins=lambda:check('tools'),save_report=save),contextlib.redirect_stdout(stream):
            code=CLI['main'](args)
        return code,captured['report'],json.loads(stream.getvalue()),events,counts,saved
    def test_actual_main_provenance_exceptions_clear_fresh_flags_and_complete(self):
        for stage in ('leased','final'):
            for field in ('inputs','tools'):
                with self.subTest(stage=stage,field=field):
                    code,report,output,events,counts,_=self.run_cli(provenance_field=field,provenance_stage=stage)
                    self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(output['complete'])
                    self.assertIn(stage+' '+field+' read failure',report['provenanceError'])
                    self.assertIn(stage+' '+field+' read failure',output['provenanceError'])
                    if stage=='final':
                        self.assertIs(report['inputsUnchanged'],False);self.assertIs(report['toolSourcesUnchanged'],False)
                    self.assertEqual(counts,dict(inputs=2,tools=3))
                    self.assertIn('inputs-leased',events);self.assertIn('tools-leased',events)
                    self.assertIn('inputs-final',events);self.assertIn('tools-final',events)
    def test_actual_main_primary_retained_across_leased_and_final_save_failure(self):
        code,report,output,events,counts,saved=self.run_cli(primary=True,save_failure=True)
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(output['complete'])
        self.assertEqual(report['error'],'RuntimeError: primary payload read failure')
        self.assertEqual(output['error'],report['error'])
        self.assertEqual(len(report['evidenceSaveErrors']),2)
        self.assertIn('leased',report['evidenceSaveErrors'][0]);self.assertIn('final',report['evidenceSaveErrors'][1])
        self.assertEqual(output['evidenceSaveErrors'],report['evidenceSaveErrors'])
        self.assertEqual(counts,dict(inputs=2,tools=3));self.assertEqual(len(saved),3)
        self.assertIn('lock-exit',events);self.assertLess(events.index('save-leased'),events.index('lock-exit'))
    def test_actual_main_save_failure_without_primary_still_returns_failed_output(self):
        code,report,output,events,counts,_=self.run_cli(save_failure=True)
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(output['complete'])
        self.assertEqual(len(output['evidenceSaveErrors']),2)
        self.assertIn('publication disk failure',str(output['evidenceSaveErrors']))
        self.assertIn('lock-exit',events);self.assertEqual(counts,dict(inputs=2,tools=3))
    @unittest.skipUnless(os.name=='posix','requires real POSIX reading a physically Windows-sealed frozen source')
    def test_actual_main_windows_sealed_source_on_posix_without_vm_contact(self):
        configured=os.environ.get('BM_TEST_WINDOWS_SNAPSHOT')
        directory=pathlib.Path(configured) if configured is not None else p.RIG.parent.parent
        if configured is None:
            if not (directory/'source-hashes.json').is_file():self.skipTest('requires a physical freeze-source snapshot')
            if not re.match(r'^/mnt/[a-z]/',directory.as_posix()):self.skipTest('requires a mounted Windows drive')
        def mounted_snapshot(value):
            root=pathlib.Path(value)
            self.assertTrue(root.is_absolute(),'absolute Windows snapshot required')
            self.assertEqual(root.as_posix(),value,'normalized Windows snapshot required')
            self.assertNotIn('..',root.parts)
            match=re.match(r'^(/mnt/[a-z])/',root.as_posix())
            self.assertIsNotNone(match,'mounted Windows snapshot required')
            self.assertTrue(root.is_dir(),'existing snapshot directory required')
            for ancestor in (root,*root.parents):
                self.assertFalse(ancestor.is_symlink(),'physical snapshot ancestry required')
            manifest=root/'source-hashes.json'
            self.assertTrue(manifest.is_file(),'physical sealed snapshot required')
            self.assertFalse(manifest.is_symlink(),'physical sealed manifest required')
            with open('/proc/self/mountinfo','rb') as stream:mountinfo=stream.read((1<<20)+1)
            self.assertLessEqual(len(mountinfo),1<<20,'bounded mount evidence')
            mounted=[]
            for line in mountinfo.decode('utf-8').splitlines():
                left,separator,right=line.partition(' - ')
                if separator and len(left.split())>=5 and len(right.split())>=3:
                    point=left.split()[4]
                    if point==match[1]:mounted.append(right.split()[0])
            self.assertEqual(len(mounted),1,'one actual Windows drive mount required')
            self.assertIn(mounted[0],('9p','drvfs'),'actual Windows filesystem required')
            return root
        directory=mounted_snapshot(configured if configured is not None else directory.as_posix())
        for invalid in ('relative-snapshot','/tmp/not-a-windows-snapshot',directory.as_posix()+'/../snapshot'):
            with self.subTest(invalidSnapshot=invalid),self.assertRaises(AssertionError):mounted_snapshot(invalid)
        # Own small physical fixture beside the snapshot, never inside the sealed source.
        with tempfile.TemporaryDirectory(prefix='payload-path-',dir=directory.parent) as temp:
            f=Fixture(temp);mount=re.fullmatch(r'/mnt/([a-z])/(.*)',f.source.as_posix())
            self.assertEqual(mounted_snapshot(f.snapshot.as_posix()),f.snapshot)
            with self.assertRaisesRegex(AssertionError,'physical sealed snapshot required'):
                mounted_snapshot(f.directory.as_posix())
            self.assertIsNotNone(mount)
            value=json.loads(f.rp.read_text());value['sourceTree']=mount[1].upper()+':\\'+mount[2].replace('/','\\')
            f.rp.write_text(json.dumps(value));f.rs=sha(f.rp.read_bytes())
            out=f.directory/'windows-sealed-cli-plan';stream=io.StringIO()
            args=['--profile',str(f.profile_path),'--profile-sha256',f.profile_sha,
                '--source-manifest',str(f.mp),'--source-manifest-sha256',f.ms,
                '--source-report',str(f.rp),'--source-report-sha256',f.rs,'--out',str(out),'--plan']
            with mock.patch.dict(CLI['main'].__globals__,PayloadSession=mock.Mock(side_effect=AssertionError('VM contact')),
                    target_lock=mock.Mock(side_effect=AssertionError('host lock contact'))),contextlib.redirect_stdout(stream):
                self.assertEqual(CLI['main'](args),0)
            result=json.loads((out/'result.json').read_text())
            self.assertTrue(result['complete']);self.assertTrue(result['planReady']);self.assertFalse(result['payloadVerified'])
            self.assertFalse(result['acceptance']);self.assertEqual(len(result['expectedFiles']),18)
            self.assertEqual(sha(f.mp.read_bytes()),f.ms);self.assertEqual(sha(f.rp.read_bytes()),f.rs)


if __name__=='__main__':unittest.main()
