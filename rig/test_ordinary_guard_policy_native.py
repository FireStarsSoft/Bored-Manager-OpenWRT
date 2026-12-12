"""Real isolated UCI+filesystem; explicit fake RPC only, never host/guest bus."""
import copy
import hashlib
import json
import os
import shlex
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest

import ordinary_guard_policy as guard
from package_idle_upgrade import CONFIG_RESTORE, source_program, scanner_source

RUNTIME = Path(os.environ.get('GUARD_UCI_RUNTIME', '/missing-explicit-guard-uci-runtime'))
RUNTIME_PINS = {
    'ucode':'70cfafc78e1126bc12a6421217e7dbc78845c51d6ce81c35356d66989376c6df',
    'fs.so':'ba293baa0350803d1b5da0d2c50c26215546c756fde24bd189e15f4608ede5b8',
    'uci.so':'13c94e15bfcce3e60c1050d5cb3acedd1b679ccc29ab3ec455760748609e2b2a',
    'libc.so':'1a47ed8f18515496b3a1effcf7074c44faa4e0972a7fb4ef1f38ad513fc2a669',
    'libucode.so.20230711':'56d2d1dc5800ce892b7aa9dfac08844cd2541897f673d954dcaae73b76411f11',
    'libjson-c.so.5':'ffeb179a4d68ff30d793935f0c2ad0c6a5ec202cb714fb79b282a65881552dd0',
    'libgcc_s.so.1':'bc70e48398110c436064af87f703301d9843c1c28440ca6f896b71d5acff77f4',
    'libuci.so.20250120':'7db48103c8d1780dc5e0185e323647c431add2ae311a5bad1735163dea257d96',
    'libubox.so.20260213':'83632f8d8c59608601611aa27a9e3ebf07bbf948f6e46ba0fc51257548f52aba'}
PREFIX = scanner_source().split('function fence(){', 1)[0] + '\nfunction fence(){}\n'
PACKAGES = ['network', 'firewall', 'dhcp', 'bm_agent', 'bm_pppoe', 'bm_wanbind']


def native_stamp(path):
    s = path.stat()
    return dict(type='directory' if stat.S_ISDIR(s.st_mode) else 'file',
        dev=dict(major=os.major(s.st_dev), minor=os.minor(s.st_dev)), inode=s.st_ino,
        uid=s.st_uid, gid=s.st_gid, mode=stat.S_IMODE(s.st_mode), nlink=s.st_nlink,
        size=s.st_size, mtime=int(s.st_mtime), ctime=int(s.st_ctime))


def raw_row(path):
    body = path.read_bytes()
    return dict(identity=native_stamp(path), sha256=guard.sha(body), bytes=len(body))


def write(path, body, mode=0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(body); path.chmod(mode)


BUS = r'''import * as fs from 'fs';import * as uci from 'uci';
function put(p,b){let f=fs.open(p,'w',0600);if(!f||f.write(b)!==length(b)||f.flush()!==true||f.close()!==true)die('fake RPC fixture write');fs.chmod(p,0600);}
function mkdir(p){if(!fs.lstat(p)&&fs.mkdir(p,0700)!==true)die('fake RPC fixture mkdir');}
function cursor(){return uci.cursor(ROOT+'/config',ROOT+'/save',ROOT+'/override');}
function settings(){let m=cursor().get_all('bm_pppoe').main;return {enabled:m.enabled=='1',counter_interval:int(m.counter_interval),redial_after:int(m.redial_after),redial_batch:int(m.redial_batch)};}
function event(m,a){let p=ROOT+'/events.json',v=json(fs.readfile(p));push(v,{method:m,args:a});put(p,sprintf('%J',v));}
let armed=null;
export function connect(unused,timeout){return {error:()=>null,disconnect:()=>true,call:(object,method,args)=>{
 event(method,args);
 if(method=='settings_get')return settings();
 if(method=='reload')return {ok:true,pools:0,enabled:true};
 if(method=='guard_status')return armed?{armed:true,...armed}:{armed:false};
 if(object=='service')return {'bm-guard':{instances:armed?{one:{running:true,pid:4242}}:{}}};
 if(method=='settings_set'){
  let c=cursor(),policy=c.get_all('bm_agent').main.guard,g={armed:false};
  if(policy!='off'){
   let collision=FAULT=='reply-collision',id=collision?trim(fs.readfile(ROOT+'/collision-id')):''+time()+'-guard-settings-set',dir=ROOT+'/snapshots/'+id;
   if(!collision){mkdir(dir);mkdir(dir+'/uci');
   for(let name in ['network','firewall','dhcp','bm_agent','bm_pppoe','bm_wanbind'])put(dir+'/uci/'+name+'.uci',fs.readfile(ROOT+'/config/'+name));
   put(dir+'/meta.json',sprintf('%J',{id:id,reason:'guard-settings_set',baseline:false,packages:['network','firewall','dhcp','bm_agent','bm_pppoe','bm_wanbind']}));put(dir+'/rules.txt','original rules');put(dir+'/routes.txt','original routes');}
   armed={snapshot:id,deadline:time()+120,armedAt:time(),reason:'settings_set'};put(ROOT+'/state/guard.json',sprintf('%J',armed));
   mkdir(ROOT+'/proc/4242');put(ROOT+'/proc/4242/cmdline','/bin/sh\x00/usr/libexec/bm/guard-timer.sh\x00');g={armed:true,snapshot:FAULT=='reused-id'?'baseline':id,deadline:armed.deadline};
   if(FAULT=='postwrite-snapshot')put(dir+'/uci/bm_pppoe.uci','not the pre-write export');
  }
  if(c.set('bm_pppoe','main','counter_interval',''+args.counter_interval)!==true||c.save('bm_pppoe')!==true)die('genuine isolated UCI save');
  let committing=cursor();committing.get_all('bm_pppoe');if(committing.commit('bm_pppoe')!==true)die('genuine isolated fresh cursor commit');
  if(FAULT=='foreign-config'){let bad=cursor();bad.set('network','main','foreign','1');bad.commit('network');}
  if(FAULT=='foreign-history-body')put(ROOT+'/snapshots/legacy-rollback-a/meta.json','changed foreign body');
  if(FAULT=='foreign-history-native')fs.chmod(ROOT+'/snapshots/legacy-rollback-a/meta.json',0644);
  return {ok:true,settings:settings(),guard:g};
 }
 if(method=='guard_confirm'){
  let id=armed.snapshot;if(FAULT!='record-retained')fs.unlink(ROOT+'/state/guard.json');
  fs.unlink(ROOT+'/proc/4242/cmdline');fs.rmdir(ROOT+'/proc/4242');armed=null;return {ok:true,snapshot:FAULT=='wrong-confirm-id'?'baseline':id};
 }
 if(method=='config_delete'){
  let p=ROOT+'/snapshots/'+args.id;
  for(let name in fs.lsdir(p+'/uci'))fs.unlink(p+'/uci/'+name);fs.rmdir(p+'/uci');
  for(let name in fs.lsdir(p))fs.unlink(p+'/'+name);fs.rmdir(p);return {ok:true};
 }
 return {ok:false,reason:'unsupported explicit fake RPC'};
}};};
'''


class OrdinaryGuardNativeTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(os.environ.get('GUARD_UCI_RUNTIME'),'mandatory qualified --guard-uci-runtime / GUARD_UCI_RUNTIME prerequisite')
        self.assertTrue(os.environ.get('GUARD_CASE_RECORDS'),'mandatory private GUARD_CASE_RECORDS output prerequisite')
        self.provider_opening={name:guard.sha((RUNTIME/name).read_bytes()) for name in RUNTIME_PINS}
        self.assertEqual(self.provider_opening,RUNTIME_PINS,'exact complete SDK musl/UCI ABI bundle')

    def tearDown(self):
        if hasattr(self,'provider_opening'):
            self.assertEqual({name:guard.sha((RUNTIME/name).read_bytes()) for name in RUNTIME_PINS},self.provider_opening,'physical native provider closing bodies')

    def runtime(self):
        self.assertEqual(os.getuid(), 0, 'native private fixtures run as root to match exact UID guards')
        return [str(RUNTIME/'libc.so'), '--library-path', str(RUNTIME), str(RUNTIME/'ucode'),
                '-L', str(RUNTIME/'*.so'), '-L', str(Path(guard.__file__).resolve().parents[1]/'packages/bm-agent/files/usr/share/ucode/*.uc')]

    def run_code(self, code, modules, cap=5):
        number=getattr(self,'native_counter',0)+1;self.native_counter=number
        case_dir=Path(os.environ['GUARD_CASE_RECORDS']);case_dir.mkdir(mode=0o700,exist_ok=True)
        stem=self.id().split('.')[-1]+'-'+str(number)
        (case_dir/(stem+'.uc')).write_bytes(code)
        argv=[*self.runtime(), '-L', str(modules/'*.uc'), '--', '-'];got=None
        try:
            got=subprocess.run(argv,input=code,capture_output=True,timeout=cap,
                env={**os.environ,'LD_LIBRARY_PATH':str(RUNTIME)})
        except subprocess.TimeoutExpired as error:
            (case_dir/(stem+'.stderr')).write_bytes(error.stderr or b'')
            (case_dir/(stem+'.stdout')).write_bytes(error.stdout or b'')
            (case_dir/(stem+'.json')).write_text(json.dumps(dict(complete=False,timeout=True,argv=argv,seconds=cap)))
            raise
        (case_dir/(stem+'.stderr')).write_bytes(got.stderr);(case_dir/(stem+'.stdout')).write_bytes(got.stdout)
        (case_dir/(stem+'.json')).write_text(json.dumps(dict(complete=True,exit=got.returncode,argv=argv,seconds=cap)))
        return got

    def fixture(self, directory, fault='', preview_fault=None, initial_delta=False, history_roots=(), missing_save=False):
        root=Path(directory);config=root/'config';kit=root/'kit';modules=root/'modules'
        self.assertTrue(root.resolve().is_relative_to('/tmp'),'UCI lock/save scratch is genuine Linux /tmp')
        for d in (config,kit,modules,root/'save',root/'override',root/'state',root/'proc'):
            d.mkdir(mode=0o700)
        bodies={}
        for name in PACKAGES:
            body="config settings 'main'\n\toption enabled '1'\n"
            if name=='bm_agent':body+="\toption native '0'\n"
            if name=='bm_pppoe':body+="\toption counter_interval '5'\n\toption redial_after '120'\n\toption redial_batch '20'\n"
            write(config/name,body);bodies[name]=body
        write(root/'events.json','[]')
        if initial_delta:write(root/'save/bm_pppoe','')
        baseline=root/'snapshots/baseline';(baseline/'uci').mkdir(parents=True,mode=0o700)
        baseline.chmod(0o700);baseline.parent.chmod(0o700)
        for name in PACKAGES:write(baseline/'uci'/(name+'.uci'),bodies[name])
        write(baseline/'meta.json',json.dumps(dict(id='baseline',baseline=True,packages=PACKAGES)))
        write(baseline/'rules.txt','original baseline rules');write(baseline/'routes.txt','original baseline routes')
        # Six synthetic trees have the observed bounded shape, never private history bodies/names.
        for name in history_roots:
            old=root/'snapshots'/name; (old/'uci').mkdir(parents=True,mode=0o700);old.chmod(0o700)
            for package in PACKAGES:write(old/'uci'/(package+'.uci'),'old '+name+' '+package+'\n')
            write(old/'meta.json',json.dumps(dict(id=name,baseline=False,packages=PACKAGES)))
            write(old/'rules.txt','old rules '+name);write(old/'routes.txt','old routes '+name)
        if fault=='reply-collision':
            collision=str(int(time.time())+60)+'-guard-settings-set'
            old=root/'snapshots'/collision;(old/'uci').mkdir(parents=True,mode=0o700);old.chmod(0o700)
            write(old/'meta.json','original collision history');write(root/'collision-id',collision)
        write(modules/'guard_test_ubus.uc','const ROOT='+json.dumps(str(root))+';const FAULT='+json.dumps(fault)+';\n'+BUS)
        write(modules/'guard_test_export.uc',"import * as fs from 'fs';export function exportPackage(name){return fs.readfile("+json.dumps(str(config))+"+'/'+name);};\n")
        original={};originalRows={}
        for name in PACKAGES:
            row=raw_row(config/name);original[name]=dict(sha256=row['sha256'],mode=0o600,size=row['bytes'],uid=0,gid=0,nlink=1,type='file')
            originalRows[name]=dict(path='/etc/config/'+name,identity=row['identity'],sha256=row['sha256'])
        directory={k:native_stamp(kit)[k] for k in ('dev','inode','uid','gid','mode')}
        expected=dict(path=str(kit),directory=directory,nonce='a'*32,original=original,
            originalRows=originalRows,originalBodies={n:bodies[n] for n in guard.MUTABLE})
        # Replace exact path literals, without changing the real cursor with explicit preview dirs.
        preview=(Path(guard.__file__).with_name('ordinary_guard_preview.uc')).read_text()
        preview=self.bind(preview,root)
        preview=preview.replace('previewUci.cursor()', 'previewUci.cursor('+','.join(json.dumps(str(root/p)) for p in ('config','save','override'))+')')
        self.assertNotIn('previewUci.cursor()',preview)
        preview=preview.replace("from 'ubus';","from 'guard_test_ubus';")
        if preview_fault:
            marker='let deltaNames=fs.lsdir(scratch+\'/save\');'
            self.assertEqual(preview.count(marker),1)
            if preview_fault=='unknown':inject="let f=fs.open(scratch+'/save/foreign','wx',0600);check(f&&f.close()===true,'fixture foreign delta');"
            elif preview_fault=='nonempty':inject="let f=fs.open(scratch+'/save/bm_agent','w');check(f&&f.write('foreign')===7&&f.close()===true,'fixture nonempty delta');"
            elif preview_fault=='symlink':inject="check(fs.unlink(scratch+'/save/bm_agent')===true&&fs.symlink("+json.dumps(str(config/'network'))+",scratch+'/save/bm_agent')===true,'fixture linked delta');"
            else:inject=''
            preview=preview.replace(marker,inject+'\n'+marker)
            if preview_fault=='stale':
                marker='for(let row in deltaRows){'
                self.assertEqual(preview.count(marker),1)
                preview=preview.replace(marker,"check(fs.chmod(scratch+'/save/bm_agent',0644)===true,'fixture changed native delta');\n"+marker)
        got=self.run_code(source_program(expected,PREFIX+preview),modules)
        if preview_fault:return root,got
        self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'))
        value=json.loads(got.stdout);self.assertFalse((kit/'guard-preview').exists())
        originalExpected=dict(original=original,allowed={n:[v] for n,v in original.items()},
            backup=str(kit/'config.tar.gz'),backupSha256='',directory={k:native_stamp(config)[k] for k in ('type','dev','inode','uid','gid','mode')})
        context=guard.declared_bridge(originalExpected,value)
        # Original CONFIG_RESTORE uses tar-C-/; specialize only the fixture root and archive names.
        # Keep exact algorithm, but archive members use config/<name> in this fixture.
        with tarfile.open(kit/'config.tar.gz','w:gz') as archive:
            for name in PACKAGES:archive.add(config/name,arcname='config/'+name)
        context['backupSha256']=guard.sha((kit/'config.tar.gz').read_bytes())
        restore=CONFIG_RESTORE.replace("'/etc/config", "'"+str(config)).replace("'/bin/tar -C / -xzf '","'/bin/tar -C "+str(root)+" -xzf '")
        write(kit/'config.uc',source_program(context,restore).decode())
        if missing_save:(root/'save').rmdir()
        expected.update(operation='inspect',policy=None,preview=value,config=context,known=None,
            kitRows={n:raw_row(kit/n) for n in ('config.tar.gz','config.uc')})
        inspected=self.phase(root,modules,expected)
        self.assertEqual(inspected.returncode,0,inspected.stderr.decode(errors='replace'))
        opened=json.loads(inspected.stdout)
        expected.update(operation='phase',policy='auto',history=copy.deepcopy(opened['opening']['history']),known=opened['closing'])
        return root,modules,expected,bodies

    def bind(self, code, root):
        for old,new in [('/etc/config',root/'config'),('/etc/bm/snapshots',root/'snapshots'),
                        ('/etc/bm/state',root/'state'),('/tmp/.uci',root/'save'),('/var/run/uci',root/'override'),('/proc',root/'proc')]:
            code=code.replace(old,str(new))
        return code

    def phase(self, root, modules, expected):
        code=self.bind(Path(guard.__file__).with_name('ordinary_guard_operation.uc').read_text(),root)
        code=code.replace('guardUci.cursor()', 'guardUci.cursor('+','.join(json.dumps(str(root/p)) for p in ('config','save','override'))+')')
        self.assertNotIn('guardUci.cursor()',code)
        code=code.replace("from 'ubus';","from 'guard_test_ubus';").replace("from 'bm.api.uci_text';","from 'guard_test_export';")
        command=shlex.join([str(RUNTIME/'libc.so'),'--library-path',str(RUNTIME),str(RUNTIME/'ucode'),'-L',str(RUNTIME/'*.so')])
        code=code.replace("'/usr/bin/ucode '",json.dumps(command+' '))
        return self.run_code(source_program(expected,PREFIX+code),modules)

    def test_genuine_preview_uses_distinct_linux_dirs_savedelta_and_exact_bodies(self):
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory)
            self.assertEqual(expected['preview']['beforeSettings']['counter_interval'],5)
            self.assertEqual(expected['preview']['wanted'],6)
            self.assertFalse((root/'kit/guard-preview').exists())
            for name,body in bodies.items():self.assertEqual((root/'config'/name).read_text(),body)

    def test_real_fs_empty_delta_cleanup_refuses_unknown_nonempty_symlink_and_stale_native(self):
        for fault in ('unknown','nonempty','symlink','stale'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
                root,got=self.fixture(directory,preview_fault=fault)
                self.assertNotEqual(got.returncode,0,got.stdout)
                self.assertTrue((root/'kit/guard-preview').is_dir(),'unknown cleanup retains its own diagnostic namespace')

    def test_real_uci_three_policy_bodies_then_real_fs_original_restore(self):
        for policy in guard.POLICIES:
            with self.subTest(policy=policy),tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
                root,modules,expected,bodies=self.fixture(directory,initial_delta=policy=='off',missing_save=policy=='absent');expected['policy']=policy
                got=self.phase(root,modules,expected)
                self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'))
                value=json.loads(got.stdout);self.assertTrue(value['restored'])
                self.assertNotIn('guard',value['detail']['request'])
                self.assertEqual(value['detail']['reply']['guard']['armed'],policy!='off')
                for name,body in bodies.items():self.assertEqual((root/'config'/name).read_text(),body)
                self.assertEqual([p.name for p in (root/'snapshots').iterdir()],['baseline'])
                self.assertEqual((root/'save/bm_pppoe').exists(),policy=='off')
                if policy=='absent':self.assertFalse((root/'save').exists())

    def test_reused_id_foreign_body_postwrite_snapshot_and_retained_record_refuse(self):
        for fault in ('reused-id','foreign-config','postwrite-snapshot','record-retained'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
                root,modules,expected,bodies=self.fixture(directory,fault)
                got=self.phase(root,modules,expected)
                self.assertNotEqual(got.returncode,0,got.stdout)
                events=json.loads((root/'events.json').read_text())
                self.assertFalse(any(e['method']=='config_delete' for e in events))

    def test_foreign_history_drift_and_stale_native_config_are_refused_before_rpc_write(self):
        for fault in ('history','native'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
                root,modules,expected,bodies=self.fixture(directory)
                if fault=='history':write(root/'snapshots/unowned/meta.json','foreign')
                else:
                    write(root/'config/network',(root/'config/network').read_text()+'\n')
                got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
                events=json.loads((root/'events.json').read_text())
                self.assertFalse(any(e['method']=='settings_set' for e in events))

    def test_six_original_trees_survive_all_policies_with_one_immutable_baseline(self):
        names=('legacy-restore-a','legacy-restore-b','legacy-rollback-a','legacy-rollback-b','legacy-rollback-c')
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory,history_roots=names)
            baseline=copy.deepcopy(expected['history']);self.assertEqual(len(baseline['rows']),67)
            original={p:raw_row(p) for p in (root/'snapshots').rglob('*') if p.is_file()}
            for policy in guard.POLICIES:
                expected['policy']=policy;got=self.phase(root,modules,expected)
                self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'))
                value=json.loads(got.stdout);expected['known']=value['closing']
                self.assertEqual(expected['history'],baseline,'never rebase original history')
                self.assertEqual({p:raw_row(p) for p in (root/'snapshots').rglob('*') if p.is_file()},original)
                self.assertEqual(sorted(p.name for p in (root/'snapshots').iterdir()),sorted(['baseline',*names]))
                if policy!='off':
                    self.assertEqual(value['detail']['retention']['plan']['remove'],['0-guard-rig-retention-reserve'])
                    deleted=[e['args']['id'] for e in json.loads((root/'events.json').read_text()) if e['method']=='config_delete']
                    self.assertEqual(deleted[-1],value['detail']['owned']['id'])
                    self.assertNotIn(deleted[-1],['baseline',*names])

    def test_foreign_body_native_and_reply_collision_never_confirm_or_delete(self):
        for fault in ('foreign-history-body','foreign-history-native','reply-collision'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
                root,modules,expected,bodies=self.fixture(directory,fault,history_roots=('legacy-rollback-a',))
                before={p:raw_row(p) for p in (root/'snapshots').rglob('*') if p.is_file()}
                got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
                events=json.loads((root/'events.json').read_text())
                self.assertFalse(any(e['method'] in ('guard_confirm','config_delete') for e in events))
                if fault=='reply-collision':
                    self.assertEqual({p:raw_row(p) for p in (root/'snapshots').rglob('*') if p.is_file()},before)

    def test_unexplained_root_timestamp_drift_refuses_before_settings_write(self):
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory)
            p=root/'snapshots';s=p.stat();os.utime(p,(s.st_atime,s.st_mtime+10))
            got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
            self.assertFalse(any(e['method']=='settings_set' for e in json.loads((root/'events.json').read_text())))

    def test_mutation_requires_full_last_acknowledged_state(self):
        for operation in ('phase','restore'):
            for missing in (False,True):
                with self.subTest(operation=operation,missing=missing),tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
                    root,modules,expected,bodies=self.fixture(directory)
                    before={p:raw_row(p) for p in (root/'config').iterdir()}
                    expected['operation']=operation
                    if missing:del expected['known']
                    else:expected['known']=None
                    got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
                    self.assertEqual({p:raw_row(p) for p in (root/'config').iterdir()},before)
                    self.assertFalse(any(e['method'] in ('settings_set','guard_confirm','config_delete','reload') for e in json.loads((root/'events.json').read_text())))

    def test_wrong_confirm_snapshot_never_authorizes_delete(self):
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory,'wrong-confirm-id',history_roots=('legacy-rollback-a',))
            got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
            self.assertFalse(any(e['method']=='config_delete' for e in json.loads((root/'events.json').read_text())))

    def test_history_node_budget_refuses_before_any_policy_write(self):
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory,history_roots=tuple('legacy-'+str(n) for n in range(10)))
            before=raw_row(root/'config/bm_agent')
            got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
            self.assertIn(b'bounded capacity',got.stderr)
            self.assertEqual(raw_row(root/'config/bm_agent'),before)
            self.assertFalse(any(e['method']=='settings_set' for e in json.loads((root/'events.json').read_text())))

    def test_guard_class_retention_refuses_before_touching_six_original_trees(self):
        names=('1700000001-before-restore-a','1700000002-before-restore-b',
               '1700000003-guard-rollback','1700000004-guard-rollback','1700000005-guard-rollback')
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory,history_roots=names)
            self.assertEqual(len(expected['history']['rows']),67)
            before={p:raw_row(p) for p in (root/'snapshots').rglob('*') if p.is_file()}
            config=raw_row(root/'config/bm_agent')
            got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
            self.assertIn(b'retention',got.stderr)
            self.assertEqual(raw_row(root/'config/bm_agent'),config)
            self.assertEqual({p:raw_row(p) for p in (root/'snapshots').rglob('*') if p.is_file()},before)
            self.assertFalse(any(e['method'] in ('settings_set','guard_confirm','config_delete','reload') for e in json.loads((root/'events.json').read_text())))

    def test_shared_byte_budget_reserve_refuses_even_below_guard_count_limit(self):
        with tempfile.TemporaryDirectory(prefix='ordinary-guard-',dir='/tmp') as directory:
            root,modules,expected,bodies=self.fixture(directory,history_roots=('1700000003-guard-rollback',))
            before=raw_row(root/'config/bm_agent')
            got=self.phase(root,modules,expected);self.assertNotEqual(got.returncode,0)
            self.assertIn(b'retention',got.stderr)
            self.assertEqual(raw_row(root/'config/bm_agent'),before)
            self.assertFalse(any(e['method'] in ('settings_set','guard_confirm','config_delete','reload') for e in json.loads((root/'events.json').read_text())))


if __name__=='__main__':unittest.main()
