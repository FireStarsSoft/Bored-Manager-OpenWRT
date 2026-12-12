"""Pinned history FILE models and existing isolated real-ucode history fixture."""
import copy,hashlib,json,os,stat,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
import ordinary_uninstall as owner
import package_idle_upgrade as idle
import test_ordinary_uninstall as retained
from test_ordinary_guard_policy_native import write

ROOT='/etc/bm/snapshots'

def model():
    ident=dict(type='directory',dev=dict(major=1,minor=2),inode=1,uid=0,gid=0,mode=0o700,nlink=3,size=4096,mtime=1,ctime=1)
    body=json.dumps(dict(id='baseline',baseline=True))
    leaf={**ident,'type':'file','inode':3,'mode':0o600,'nlink':1,'size':len(body)}
    rows={ROOT:dict(identity=ident,names=['baseline']),ROOT+'/baseline':dict(identity={**ident,'inode':2,'nlink':2},names=['meta.json']),ROOT+'/baseline/meta.json':dict(identity=leaf,body=body,sha256=hashlib.sha256(body.encode()).hexdigest())}
    return dict(schema=1,complete=True,operation='inventory',guestBoot='12345678-1234-1234-1234-123456789012',rows=rows)

class HistoryFileTests(unittest.TestCase):
    def load(self,value,raw=None,wrong=False):
        b=raw if raw is not None else json.dumps(value).encode();pin=dict(path='/owned/history.json',bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
        engine=SimpleNamespace(read_file=lambda p,cap:(b,pin),decode=lambda b:json.loads(b))
        args=SimpleNamespace(uninstall_history_baseline=pin['path'],uninstall_history_baseline_sha256=('0'*64 if wrong else pin['sha256']))
        return owner.history_baseline(args,engine)
    def test_default_is_still_baseline_only_and_valid_full_native_body_file_is_pinned(self):
        self.assertEqual(owner.history_baseline(SimpleNamespace(),None),(None,None))
        value=model();got,pin=self.load(value);self.assertEqual(got,value);self.assertEqual(pin['path'],'/owned/history.json')
    def test_missing_changed_duplicate_native_or_outside_rows_refuse(self):
        mutations=[lambda v:v.update(complete=False),lambda v:v['rows'].pop(ROOT+'/baseline/meta.json'),
          lambda v:v['rows'][ROOT+'/baseline/meta.json'].update(body='changed'),
          lambda v:v['rows'][ROOT+'/baseline/meta.json']['identity'].update(type='symlink'),
          lambda v:v['rows'][ROOT+'/baseline/meta.json']['identity'].update(nlink=2),
          lambda v:v['rows'][ROOT+'/baseline/meta.json']['identity'].pop('ctime'),
          lambda v:v['rows'].__setitem__(ROOT+'/../escape',v['rows'][ROOT+'/baseline/meta.json']),
          lambda v:v['rows'][ROOT]['names'].append('unknown')]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                v=model();mutate(v)
                with self.assertRaises((ValueError,KeyError)):self.load(v)
        with self.assertRaises(ValueError):self.load(model(),wrong=True)
        raw=json.dumps(model()).encode().replace(b'{',b'{"schema":1,',1)
        with self.assertRaises(ValueError):self.load(model(),raw=raw)
    def test_legacy_prewrite_drift_never_rebaselines_or_invokes_snapshot(self):
        case=retained.UninstallPolicyTests();session=case.session();session.history_foreign=None
        original=dict(rows={'known':'native'},guestBoot='boot',exports={},prospective=dict(maximumSnapshotBytes=100))
        session.history_opening=copy.deepcopy(original);session.history=lambda op: {**copy.deepcopy(original),'rows':{'changed':'native'}}
        calls=[]
        def command_after_guard(*args,**kwargs):
            kwargs['before_spawn']()
            calls.append(args)
            raise AssertionError('snapshot command must not launch after pre-write drift')
        session.command=command_after_guard
        command='ubus -S call bm.agent config_snapshot '+"'{\"reason\":\"before-uninstall\"}'"
        with self.assertRaises(ValueError):session.module_exec(command,dict(timeoutMs=30000))
        self.assertEqual(calls,[]);self.assertFalse(session.uninstall_pending);self.assertEqual(session.history_opening,original)

class HistoryNativeTests(unittest.TestCase):
    setUp=retained.UninstallNativeTests.setUp
    tearDown=retained.UninstallNativeTests.tearDown
    runtime=retained.UninstallNativeTests.runtime
    run_code=retained.UninstallNativeTests.run_code
    def fixture(self,d,foreign=2,unknown=False):
        root=Path(d);modules=root/'modules';modules.mkdir(mode=0o700);tree=root/'snapshots';tree.mkdir(mode=0o700)
        packages=['network','firewall','dhcp','bm_agent','bm_pppoe','bm_wanbind']
        for name in packages:write(root/'config'/name,'package '+name+'\n')
        for name in ['baseline']+[str(100+n)+'-before-restore-fixture' for n in range(foreign)]:
            p=tree/name;(p/'uci').mkdir(parents=True,mode=0o700);p.chmod(0o700)
            write(p/'meta.json',json.dumps(dict(id=name,at=100,reason='before-restore',baseline=name=='baseline',packages=packages)))
            write(p/'rules.txt','rules');write(p/'routes.txt','routes')
            for n in packages:write(p/'uci'/(n+'.uci'),'retained '+n)
        write(modules/'uninstall_test_export.uc',"import * as fs from 'fs';export function exportPackage(n){return fs.readfile("+json.dumps(str(root/'config')+'/')+"+n);};\n")
        write(modules/'uninstall_test_rtnl.uc',"export function allRules(){return "+('null' if unknown else '[]')+";};export function routes(){return [];};\n")
        write(modules/'uninstall_test_bus.uc',"import * as fs from 'fs';export function connect(){return {error:()=>null,disconnect:()=>true,call:(o,m,a)=>{let p="+json.dumps(str(tree)+'/')+"+a.id;for(let n in fs.lsdir(p+'/uci'))fs.unlink(p+'/uci/'+n);fs.rmdir(p+'/uci');for(let n in fs.lsdir(p))fs.unlink(p+'/'+n);fs.rmdir(p);return {ok:true};}};};\n")
        source=(owner.HERE/'ordinary_uninstall_history.uc').read_text().replace("from 'ubus';","from 'uninstall_test_bus';").replace("from 'bm.api.uci_text';","from 'uninstall_test_export';").replace("from 'bm.api.rtnl';","from 'uninstall_test_rtnl';").replace("'/etc/bm/snapshots'",json.dumps(str(tree)))
        return root,tree,modules,source,packages
    def call(self,source,modules,expected):return self.run_code(idle.source_program(expected,source),modules)
    def test_real_pinned_three_roots_preserve_full_foreign_rows_through_own_delete(self):
        with tempfile.TemporaryDirectory(prefix='bm-uninstall-pinned-',dir='/tmp') as d:
            root,tree,modules,source,packages=self.fixture(d)
            e=dict(nonce='a'*32,operation='inventory',foreign=None,baseline=None,owned=None,snapshot=None)
            got=self.call(source,modules,e);self.assertEqual(got.returncode,0,got.stderr.decode());baseline=json.loads(got.stdout)
            e.update(operation='opening',foreign=baseline);got=self.call(source,modules,e);self.assertEqual(got.returncode,0,got.stderr.decode());opening=json.loads(got.stdout)
            own=tree/'123-before-uninstall';(own/'uci').mkdir(parents=True,mode=0o700);own.chmod(0o700)
            write(own/'meta.json',json.dumps(dict(id=own.name,at=int(time.time()),reason='before-uninstall',baseline=False,packages=packages)))
            write(own/'rules.txt','rules');write(own/'routes.txt','routes')
            for n,b in opening['exports'].items():write(own/'uci'/(n+'.uci'),b)
            e.update(operation='owned',baseline=opening,snapshot=own.name);got=self.call(source,modules,e);self.assertEqual(got.returncode,0,got.stderr.decode());owned=json.loads(got.stdout)
            e.update(operation='delete',owned=owned);got=self.call(source,modules,e);self.assertEqual(got.returncode,0,got.stderr.decode());closed=json.loads(got.stdout)
            self.assertEqual(closed['rows'][str(tree)]['names'],opening['rows'][str(tree)]['names'])
            for p,row in opening['rows'].items():
                if p!=str(tree):self.assertEqual(closed['rows'][p],row)
            self.assertFalse(own.exists())
    def test_real_foreign_drift_unknown_and_count_budget_refuse_before_snapshot(self):
        for fault in ['body','native','extra','missing','symlink','unknown-kernel','count-budget']:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='bm-uninstall-refusal-',dir='/tmp') as d:
                root,tree,modules,source,packages=self.fixture(d,foreign=10 if fault=='count-budget' else 2,unknown=fault=='unknown-kernel')
                e=dict(nonce='a'*32,operation='inventory',foreign=None,baseline=None,owned=None,snapshot=None)
                got=self.call(source,modules,e)
                if fault in ('unknown-kernel','count-budget'):
                    self.assertNotEqual(got.returncode,0);self.assertNotIn('before-uninstall',' '.join(p.name for p in tree.iterdir()));continue
                self.assertEqual(got.returncode,0,got.stderr.decode());e.update(operation='opening',foreign=json.loads(got.stdout));leaf=tree/'100-before-restore-fixture/meta.json'
                if fault=='body':leaf.write_text(leaf.read_text()+' ')
                if fault=='native':leaf.chmod(0o644)
                if fault=='extra':(tree/'unknown').mkdir(mode=0o700)
                if fault=='missing':leaf.unlink()
                if fault=='symlink':leaf.unlink();leaf.symlink_to(tree/'baseline/meta.json')
                got=self.call(source,modules,e);self.assertNotEqual(got.returncode,0);self.assertTrue((tree/'baseline').exists())
    def test_real_canonical_shared_byte_budget_marks_foreign_prune(self):
        with tempfile.TemporaryDirectory(prefix='bm-uninstall-plan-',dir='/tmp') as d:
            root,tree,modules,source,packages=self.fixture(d,foreign=0)
            code=b"import * as shape from 'bm.agent.model.snapshot_meta';let p=shape.prunePlan([{id:'100-manual',at:100,size:1000000,baseline:false},{id:'200-before-uninstall',at:200,size:1500000,baseline:false}],2500000);if(length(p.remove)!==1||p.remove[0]!=='100-manual')die('real shared budget oracle');print('canonical-budget-refusal');"
            got=self.run_code(code,modules);self.assertEqual(got.returncode,0,got.stderr.decode())

if __name__=='__main__':unittest.main()
