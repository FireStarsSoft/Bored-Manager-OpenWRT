"""Fixed app-uninstall owner regressions; local fixtures never contact a VM."""
import copy
import json
import os
from pathlib import Path
import shlex
import hashlib
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import ordinary_uninstall as uninstall
import package_idle_upgrade as idle
import test_ordinary_guard_policy_native as native
from test_ordinary_guard_policy_native import native_stamp, raw_row, write


class UninstallPolicyTests(unittest.TestCase):
    def test_exclusive_entrypoint_rejects_conflicting_flags_before_owner_validation(self):
        base=dict(idle_upgrade=True,inventory_only=False,ordinary_guard_policy=False,ui_phase=None,
            signature_check_inputs=None,signed_negative_inputs=None,genuine241_manifest=None,genuine241_functional=False,
            legacy_luci_apk=None,before_build_sha256='a'*64,after_build_sha256='a'*64,before_revision=17,after_revision=17,
            uninstall_translation_manifest='translation',uninstall_translation_source_manifest='source',uninstall_node='node',
            uninstall_node_sha256='b'*64,uninstall_node_providers='providers',uninstall_node_providers_sha256='c'*64,
            uninstall_runtime='runtime',uninstall_runtime_sha256='d'*64)
        engine=SimpleNamespace(hash_value=lambda value:None,validate_options=lambda args:'original owner profile')
        self.assertEqual(uninstall.validate_options(SimpleNamespace(**base),engine),'original owner profile')
        for name,value in (('inventory_only',True),('ordinary_guard_policy',True),('signed_negative_part','first5'),
                ('legacy_luci_sha256','e'*64),('ui_http_port',1),('uninstall_runtime',None),('after_revision',16)):
            bad={**base,name:value}
            with self.subTest(name=name),self.assertRaises(ValueError):uninstall.validate_options(SimpleNamespace(**bad),engine)

    def session(self):
        owner=object.__new__(uninstall.session_type(idle))
        owner.idle=idle;owner.row=dict(applied=False,ordinaryUninstall=dict(journal=[]));owner.vm=SimpleNamespace(save=lambda:None,remote='/tmp/owned')
        owner.uninstall_pending=False;owner.uninstall_attempted=False;owner.uninstall_removed=False;owner.snapshot_id=None;owner.history_owned=None;owner.history_foreign=None
        owner.removal_names=set(uninstall.ORDER);owner.dynamic_intents={n:dict(attempted=False) for n in uninstall.DYNAMIC}
        owner.deadline=time.monotonic()+600;owner.applied=False;owner.directory={};owner.token='a'*32
        owner.staged_metadata={'guard.uc':{},'uninstall-observer.uc':{}}
        owner.metadata=lambda label:None
        return owner

    def test_real_owner_refuses_remove_before_snapshot_and_retains_unknown_ack(self):
        owner=self.session();commands=[]
        owner.command=lambda *args,**kwargs:commands.append(args)
        removal='apk del '+' '.join("'"+n+"'" for n in uninstall.ORDER)
        with self.assertRaises(ValueError):owner.module_exec(removal,dict(timeoutMs=180000))
        self.assertEqual(commands,[]);self.assertFalse(owner.applied)
        def lost(*args,**kwargs):
            kwargs['before_spawn']()
            raise TimeoutError('owned fixture lost acknowledgement')
        owner.command=lost
        with self.assertRaises(TimeoutError):owner.module_exec(uninstall.NATIVE_QUERY,dict(timeoutMs=10000))
        self.assertTrue(owner.uninstall_pending);self.assertFalse(owner.row['ordinaryUninstall']['journal'][-1]['closed'])
        with patch.object(idle.IdleSession,'close') as original_close:
            with self.assertRaises(ValueError):owner.close()
            original_close.assert_not_called()
        snapshot="ubus -S call bm.agent config_snapshot '{\"reason\":\"before-uninstall\"}'"
        for body,history_error in (('not JSON',False),('[]',False),('{"ok":true,"id":"123-before-uninstall"}',True)):
            with self.subTest(body=body,history_error=history_error):
                owner=self.session()
                def command(*args,**kwargs):
                    kwargs['before_spawn']()
                    return json.dumps(dict(complete=True,nonce=owner.token,code=0,stdout=body,stderr='')).encode()
                owner.command=command
                owner.history_opening=dict(rows={},guestBoot='fixture',exports={},prospective=dict(maximumSnapshotBytes=1))
                def history(operation,*args):
                    if operation=='opening':return copy.deepcopy(owner.history_opening)
                    raise ValueError('unknown actual snapshot history')
                owner.history=history
                with self.assertRaises(ValueError):owner.module_exec(snapshot,dict(timeoutMs=30000))
                self.assertTrue(owner.uninstall_pending)
                with patch.object(idle.IdleSession,'close') as original_close:
                    with self.assertRaises(ValueError):owner.close()
                    original_close.assert_not_called()

    def test_real_owner_normal_undo_admits_only_acknowledged_complete_removal(self):
        owner=self.session();owner.uninstall_removed=True;owner.uninstall_attempted=True
        owner.command=lambda *args,**kwargs:json.dumps(dict(packages=[],nativePresent=False)).encode()
        owner.normal_undo_epoch();self.assertEqual(owner.row['ordinaryUninstall']['normalUndoRemovedEpoch']['packages'],[])
        for response,pending in ((dict(packages=['bm-agent'],nativePresent=False),False),(dict(packages=[],nativePresent=True),False),(dict(packages=[],nativePresent=False),True)):
            owner.uninstall_pending=pending;owner.command=lambda *args,**kwargs:json.dumps(response).encode()
            with self.subTest(response=response,pending=pending),self.assertRaises(ValueError):owner.normal_undo_epoch()

    def test_only_exact_unchanged_owned_default_configs_can_be_absent(self):
        row=dict(sha256='a'*64,size=1,mode=384,uid=0,gid=0)
        originals={n:copy.deepcopy(row) for n in ('network','bm_agent','bm_pppoe','bm_wanbind')}
        known={p:[dict(payload={'etc/config/'+n:copy.deepcopy(row)})] for p,n in
            (('bm-agent','bm_agent'),('bm-pppoe-pool','bm_pppoe'),('bm-wanbind','bm_wanbind'))}
        self.assertEqual(uninstall.removable_default_configs(known,originals),['bm_agent','bm_pppoe','bm_wanbind'])
        originals['bm_pppoe']['sha256']='b'*64;known['bm-wanbind'].append(dict(payload={}))
        self.assertEqual(uninstall.removable_default_configs(known,originals),['bm_agent'])

    def test_only_exact_product_transport_commands_are_admitted(self):
        names=set(uninstall.ORDER)
        for command, options, kind in ((uninstall.BOOTSTRAP, {'timeoutMs':10000}, 'read'),
                (uninstall.NATIVE_QUERY, {'timeoutMs':10000}, 'read'),
                (uninstall.TRANSLATION_QUERY, {'timeoutMs':10000}, 'read'),
                ('apk del '+' '.join("'"+n+"'" for n in uninstall.ORDER), {'timeoutMs':180000}, 'remove'),
                ("ubus -S call bm.agent config_snapshot '{\"reason\":\"before-uninstall\"}'", {'timeoutMs':30000}, 'snapshot')):
            self.assertEqual(uninstall.command_kind(command,options,names),kind)
        for command, options in ((uninstall.NATIVE_QUERY+'; true',{'timeoutMs':10000}),
                (uninstall.TRANSLATION_QUERY,{'timeoutMs':180000}),
                ("apk info --no-network --exists 'other-package' >/dev/null",{'timeoutMs':10000}),
                (uninstall.NATIVE_QUERY,{'timeoutMs':10000,'stdin':'x'}),
                ("apk del 'bm-agent'",{'timeoutMs':180000}),
                ("ubus -S call bm.agent config_delete '{\"id\":\"baseline\"}'",{'timeoutMs':30000}),
                ("ubus -S call bm.wanbind assignments '{\"instance\":\"\",\"offset\":false,\"limit\":500}'",{'timeoutMs':30000})):
            with self.subTest(command=command), self.assertRaises(ValueError):
                uninstall.command_kind(command,options,names)

    def temporal(self):
        roles=('netifd','ubusd','bm-agent','bm-pppoe','bm-wanbind')
        baseline=dict(processes={n:{'pid':i+10} for i,n in enumerate(roles)},
            planes={n:n for n in ('rules4','rules6','routes4','routes6','linkDetails','nft')})
        sample={n:baseline['planes'][k] for n,k in (('rules4','rules4'),('rules6','rules6'),
            ('routes4','routes4'),('routes6','routes6'),('links','linkDetails'),('nft','nft'))}
        sample.update(mono=1.,publishers={n:baseline['processes'][n] for n in roles[:2]},
            services={n:{'instances':{'one':{'running':True,'pid':baseline['processes'][n]['pid']}}} for n in roles[2:]},
            hook=dict(type='file',mode=493,size=42))
        last=copy.deepcopy(sample);last.update(mono=2.,services={},hook=None)
        return dict(complete=True,closed=True,records=[dict(kind='ready',sample=sample),dict(kind='closed',sample=last)]),baseline

    def test_captured_first_page_defaults_and_strict_siblings_use_real_validator(self):
        # Actual closed module frame 7 / exec 6. No validator substitution.
        captured="ubus -S call bm.wanbind assignments '{\"instance\":\"\",\"limit\":500}'"
        self.assertEqual(uninstall.command_kind(captured,{'timeoutMs':30000},set(uninstall.ORDER)),'read')
        for method,filters in [('assignments',{'instance':''}),('bindings',{'id':'','source':''})]:
            for offset in (None,0):
                args={**filters,'limit':500}
                if offset is not None:args['offset']=offset
                command='ubus -S call bm.wanbind '+method+' '+shlex.quote(json.dumps(args))
                self.assertEqual(uninstall.command_kind(command,{'timeoutMs':30000},set(uninstall.ORDER)),'read')
            siblings=[{**filters,'limit':500,'offset':v} for v in (False,0.0,1,-1,500,'0',None)]
            siblings += [{**filters,'limit':v} for v in (True,500.0,499,501)]
            siblings += [{**filters,'limit':500,'extra':0},{**filters,'limit':500, next(iter(filters)):'foreign'}]
            siblings += [{k:v for k,v in {**filters,'limit':500}.items() if k!=missing} for missing in (*filters,'limit')]
            for args in siblings:
                command='ubus -S call bm.wanbind '+method+' '+shlex.quote(json.dumps(args))
                with self.subTest(method=method,args=args),self.assertRaises(ValueError):
                    uninstall.command_kind(command,{'timeoutMs':30000},set(uninstall.ORDER))
            with self.assertRaises(ValueError):uninstall.command_kind(captured,{'timeoutMs':30001},set(uninstall.ORDER))
        for args in (None,[],True,0,''):
            command='ubus -S call bm.wanbind assignments '+shlex.quote(json.dumps(args))
            with self.subTest(nonobject=args),self.assertRaises(ValueError):
                uninstall.command_kind(command,{'timeoutMs':30000},set(uninstall.ORDER))

    def test_temporal_actual_samples_and_prerm_are_separate_bounded_evidence(self):
        value,baseline=self.temporal()
        transcript='\n'.join(n+'.pre-deinstall' for n in ('bm-wanbind','bm-pppoe-pool','bm-agent'))
        got=uninstall.temporal_assessment(value,baseline,transcript,dict(mode=493,size=42))
        self.assertTrue(got['packagePrermInvocationsObserved']);self.assertFalse(got['continuousAbsenceProved'])
        self.assertFalse(uninstall.temporal_assessment(value,baseline,'',dict(mode=493,size=42))['packagePrermInvocationsObserved'])
        for change in ('kernel','publisher','stale-service','partial-observer','time'):
            bad=copy.deepcopy(value)
            if change=='kernel':bad['records'][-1]['sample']['nft']='changed'
            elif change=='publisher':bad['records'][-1]['sample']['publishers']={}
            elif change=='stale-service':bad['records'][-1]['sample']['services']={'bm-agent':{'instances':{'one':{'running':False,'pid':14}}}}
            elif change=='partial-observer':bad['closed']=False
            else:bad['records'][-1]['sample']['mono']=float('nan')
            with self.subTest(change=change),self.assertRaises(ValueError):
                uninstall.temporal_assessment(bad,baseline,transcript,dict(mode=493,size=42))

    def owner(self):
        row={'ordinaryUninstall':{}}
        return SimpleNamespace(row=row,vm=SimpleNamespace(save=lambda:None),deadline=time.monotonic()+5,
            idle=SimpleNamespace(hash_value=lambda value:uninstall.require(value=='a'*64,'fixed hash')),
            removal_names=set(uninstall.ORDER),runtime_maps=lambda value:uninstall.require(value=='maps','maps'),
            runtime_hashes=('a'*64,'b'*64,'c'*64),
            module_exec=lambda command,options:dict(code=0,stdout='',stderr=''))

    def test_pipe_joins_frames_and_reaps_its_local_child(self):
        code="import json,sys;print(json.dumps(dict(kind='ready',moduleSha256='a'*64,hostSha256='b'*64,runtimeSha256='c'*64,nativeMapsOpening='maps')),flush=True);sys.stdin.readline();print(json.dumps(dict(kind='exec',id=1,command="+repr(uninstall.NATIVE_QUERY)+",options=dict(timeoutMs=10000))),flush=True);sys.stdin.readline();print(json.dumps(dict(kind='result',value=dict(complete=True),nativeMapsClosing='maps')),flush=True)"
        with tempfile.TemporaryDirectory(prefix='bm-uninstall-pipe-',dir='/tmp') as d:
            owner=self.owner();self.assertTrue(uninstall.module_pipe(owner,[sys.executable,'-B','-c',code],Path(d)/'run',3)['complete'])
            self.assertEqual(owner.row['ordinaryUninstall']['module']['cleanup'],dict(stopped=True,errors=[],pendingPid=None))

    def test_pipe_refuses_partial_duplicate_unknown_and_timeout_frames_and_reaps(self):
        for label,body in (('partial',"print('{',end='',flush=True)"),
                ('duplicate',"print('{\"kind\":\"ready\",\"moduleSha256\":\"'+('a'*64)+'\",\"nativeMapsOpening\":\"maps\"}',flush=True);print('{\"kind\":\"ready\",\"moduleSha256\":\"'+('a'*64)+'\",\"nativeMapsOpening\":\"maps\"}',flush=True)"),
                ('unknown',"print('{\"kind\":\"other\"}',flush=True)"),('timeout',"import time;time.sleep(10)")):
            with self.subTest(label=label),tempfile.TemporaryDirectory(prefix='bm-uninstall-pipe-',dir='/tmp') as d:
                owner=self.owner()
                with self.assertRaises(ValueError):uninstall.module_pipe(owner,[sys.executable,'-B','-c',body],Path(d)/'run',.2)
                self.assertTrue(owner.row['ordinaryUninstall']['module']['cleanup']['stopped'])


class UninstallCompiledBridgeTests(unittest.TestCase):
    def setUp(self):
        for name in ('UNINSTALL_NODE','UNINSTALL_NODE_SHA256','UNINSTALL_RUNTIME','UNINSTALL_RUNTIME_SHA256','UNINSTALL_LOCAL_REPLIES','UNINSTALL_NODE_PROVIDERS','UNINSTALL_NODE_PROVIDERS_SHA256'):
            self.assertTrue(os.environ.get(name),'mandatory exact prepared actual module/Node local test prerequisite '+name)
        self.node=Path(os.environ['UNINSTALL_NODE']);self.runtime=Path(os.environ['UNINSTALL_RUNTIME'])
        self.assertEqual(hashlib.sha256(self.node.read_bytes()).hexdigest(),os.environ['UNINSTALL_NODE_SHA256'])
        self.assertEqual(hashlib.sha256(self.runtime.read_bytes()).hexdigest(),os.environ['UNINSTALL_RUNTIME_SHA256'])
        self.prepared=json.loads(self.runtime.read_text());self.assertTrue(self.prepared['complete'])
        manifest=uninstall.HERE.parent.parent/'source-hashes.json'
        self.assertTrue(manifest.is_file(),'actual prepared module test runs from the frozen source')
        if hashlib.sha256(manifest.read_bytes()).hexdigest()!=self.prepared['sourceManifestSha256']:
            # A rig-only carrier regression can reuse the exact compiled product
            # only after proving every non-rig, non-document source pin equal.
            prior=Path(os.environ['UNINSTALL_RUNTIME_SOURCE_MANIFEST'])
            self.assertEqual(hashlib.sha256(prior.read_bytes()).hexdigest(),self.prepared['sourceManifestSha256'])
            consumed=lambda p:{k:v for k,v in json.loads(p.read_text()).items() if not k.startswith('rig/') and not k.endswith('.md')}
            self.assertEqual(consumed(manifest),consumed(prior),'unchanged compiled product/compiler inputs')
        self.assertEqual(self.prepared['opening'],self.prepared['closing'])
        self.assertEqual(self.prepared['providerOpening'],self.prepared['providerClosing'])
        provider=Path(os.environ['UNINSTALL_NODE_PROVIDERS'])
        self.assertEqual(hashlib.sha256(provider.read_bytes()).hexdigest(),os.environ['UNINSTALL_NODE_PROVIDERS_SHA256'])
        receipt=json.loads(provider.read_text())
        self.assertTrue(receipt['complete']);self.assertEqual(receipt['providerOpening'],receipt['providerClosing'])
        self.providers=receipt['providerOpening'];self.assertEqual(len(self.providers),8)
        self.provider_opening=self.provider_pins();self.assertEqual(self.provider_opening,self.providers)
        self.replies=json.loads(Path(os.environ['UNINSTALL_LOCAL_REPLIES']).read_text())
        self.argv=[str(self.node),'--max-old-space-size=256',str(uninstall.HERE/'ordinary-uninstall-module.mjs'),
            '--runtime',str(self.runtime),'--runtime-sha256',os.environ['UNINSTALL_RUNTIME_SHA256'],'--seconds','5']

    def provider_pins(self):
        return [dict(path=p['path'],bytes=Path(p['path']).stat().st_size,
            sha256=hashlib.sha256(Path(p['path']).read_bytes()).hexdigest()) for p in self.providers]

    def tearDown(self):
        if hasattr(self,'provider_opening'):self.assertEqual(self.provider_pins(),self.provider_opening,'actual Node ABI provider closing bodies')

    def test_actual_compiled_module_uses_fixed_pipe_and_real_three_item_job(self):
        protocols=[('retained-agent-only',self.replies)]
        if 'fullFeatureProtocol' in self.replies:
            protocols.append(('full-feature-protocol',self.replies['fullFeatureProtocol']))
        for label,replies in protocols:
            with self.subTest(protocol=label):
                owner=UninstallPolicyTests.owner(self);owner.removal_names=set(replies.get('removalNames',['bm-agent']))
                owner.runtime_hashes=(self.prepared['outputs']['module.mjs']['sha256'],self.prepared['outputs']['host.mjs']['sha256'],os.environ['UNINSTALL_RUNTIME_SHA256'])
                def maps(value):
                    uninstall.require(type(value) is str and len(value.encode())<=65536,'bounded actual POSIX Node mapping')
                    paths={line.split(maxsplit=5)[5] for line in value.splitlines() if len(line.split(maxsplit=5))==6 and line.split(maxsplit=5)[5].startswith('/')}
                    self.assertEqual(paths,{p['path'] for p in self.providers},'actual mapped Node ABI set')
                owner.runtime_maps=maps
                commands=[];removed=False
                def transport(command,options):
                    nonlocal removed
                    commands.append(command)
                    kind=uninstall.command_kind(command,options,owner.removal_names)
                    if command==uninstall.BOOTSTRAP:return dict(code=0,stderr='',stdout=replies['bootstrapAbsent' if removed else 'bootstrap'])
                    if command==uninstall.NATIVE_QUERY:return replies.get('native',dict(code=1,stderr='',stdout=''))
                    if kind=='snapshot':return replies['snapshot']
                    if kind=='remove':removed=True;return dict(code=0,stdout='explicit synthetic local removal only',stderr='')
                    if command in replies.get('readCommands',{}):return replies['readCommands'][command]
                    method=shlex.split(command)[4]
                    if method in replies.get('readMethods',{}):return replies['readMethods'][method]
                    return replies['readiness']
                owner.module_exec=transport
                with tempfile.TemporaryDirectory(prefix='bm-uninstall-actual-module-',dir='/tmp') as d:
                    result=uninstall.module_pipe(owner,self.argv,Path(d)/'run',5)
                    self.assertTrue(result['complete']);self.assertEqual(result['job']['state'],'done')
                    self.assertEqual([r['status'] for r in result['job']['items']],['ok','ok','ok'])
                    remove="apk del "+' '.join("'"+n+"'" for n in uninstall.ORDER if n in owner.removal_names)
                    self.assertLess(next(i for i,c in enumerate(commands) if 'config_snapshot' in c),commands.index(remove))
                    self.assertTrue(owner.row['ordinaryUninstall']['module']['cleanup']['stopped'])
                    if label=='full-feature-protocol':
                        for command in replies['expectedReadCommands']:self.assertIn(command,commands)
                        for method in replies['expectedReadMethods']:
                            self.assertTrue(any(c.startswith('ubus -S call bm.wanbind '+method+' ') for c in commands))
                        self.assertTrue(removed)
                        record=Path(os.environ['UNINSTALL_PROTOCOL_RECORDS'])
                        record.write_text(json.dumps(dict(complete=True,commands=commands,job=result['job'],closure=owner.row['ordinaryUninstall']['module'],replyScope=replies['replyScope']),indent=2)+'\n')

    def test_actual_jsonl_rejects_unknown_id_and_malformed_result_then_closes(self):
        for frame in ({'id':999,'result':{'code':0,'stdout':'','stderr':''}},
                {'id':1,'result':{'code':False,'stdout':'','stderr':''}}, {'kind':'begin','extra':True}):
            with self.subTest(frame=frame):
                got=subprocess.run(self.argv,input=(json.dumps(dict(kind='begin'))+'\n'+json.dumps(frame)+'\n').encode(),capture_output=True,timeout=7)
                self.assertEqual(got.returncode,1,'natural bridge failure exit, without signal termination')
                rows=[json.loads(line) for line in got.stdout.splitlines()]
                self.assertTrue(any(row.get('kind')=='failed' for row in rows))
                self.assertEqual(rows[-1]['kind'],'failed')
                self.assertEqual(got.stderr,b'')
                self.assertFalse(any(row.get('kind')=='result' for row in rows))


class UninstallNativeTests(unittest.TestCase):
    def test_state_derivative_retains_dynamic_guard_and_removed_idle_null(self):
        source=uninstall.state_source(idle).decode()
        self.assertIn('lanCount=scaleLanCount(binding);',source)
        self.assertIn('lanCount:bmPresent?lanCount:null',source)
        self.assertIn("}else check(!scale,'removed epoch is idle only');",source)
        self.assertNotIn('lanCount:binding?binding.core.bindings:null',source)
        fragment="function check(ok,why){if(!ok)die(why);}"+source[
            source.index('}else check(!scale,'):source.index('let interfaces=command(')].split('}else ',1)[1]
        for scale,accepted in ((False,True),(True,False)):
            program='let scale='+json.dumps(scale)+';'+fragment+"let bmPresent=false,lanCount=null;printf('%J\\n',{lanCount:bmPresent?lanCount:null});"
            got=subprocess.run([*self.runtime(),'-e',program],capture_output=True,timeout=5)
            self.assertEqual(got.returncode==0,accepted,got.stderr)
            if accepted:self.assertIsNone(json.loads(got.stdout)['lanCount'])

    # Reuse the already mandatory real SDK/fs runtime, source and result retention.
    setUp=native.OrdinaryGuardNativeTests.setUp
    tearDown=native.OrdinaryGuardNativeTests.tearDown
    runtime=native.OrdinaryGuardNativeTests.runtime
    def run_code(self,*args,**kwargs):
        previous=os.umask(0o077)
        try:return native.OrdinaryGuardNativeTests.run_code(self,*args,**kwargs)
        finally:os.umask(previous)

    def fixture(self,d):
        root=Path(d);kit=root/'kit';modules=root/'modules';kit.mkdir(mode=0o700);modules.mkdir(mode=0o700)
        write(kit/'guard.uc',"print('{}');\n")
        expected=dict(path=str(kit),nonce='a'*32,directory={k:native_stamp(kit)[k] for k in ('dev','inode','uid','gid','mode')},
            guard=self.scanner_row(kit/'guard.uc'),removal=False,command="printf 'native stdout'; printf 'native stderr' >&2; exit 7")
        return kit,modules,expected

    def scanner_row(self,path):
        row=raw_row(path)
        row['identity']={k:row['identity'][k] for k in ('dev','inode','uid','gid','mode','nlink','size','mtime','ctime','type')}
        return row

    def code(self,expected):
        source=(uninstall.HERE/'ordinary_uninstall_exec.uc').read_text()
        runtime=' '.join(shlex.quote(p) for p in self.runtime())
        source=source.replace("'/usr/bin/ucode '+",json.dumps(runtime+' ')+ '+')
        source=source.replace("'(set -C; exec /usr/bin/ucode '+",json.dumps('(set -C; exec '+runtime+' ')+'+')
        self.assertNotIn('/usr/bin/ucode',source,'every native fixture child uses the qualified SDK runtime')
        return idle.source_program(expected,source)

    def test_native_exec_preserves_real_return_channels_and_cleans_only_its_leaf(self):
        with tempfile.TemporaryDirectory(prefix='bm-uninstall-native-',dir='/tmp') as d:
            kit,modules,expected=self.fixture(d)
            # An explicit subshell preserves the bridge's return sentinel.
            expected['command']="(printf 'native stdout'; printf 'native stderr' >&2; exit 7)"
            got=self.run_code(self.code(expected),modules)
            self.assertEqual(got.returncode,0,got.stderr.decode());value=json.loads(got.stdout)
            self.assertEqual((value['code'],value['stdout'],value['stderr']),(7,'native stdout','native stderr'))
            self.assertEqual(sorted(p.name for p in kit.iterdir()),['guard.uc'])

    def test_native_removed_epoch_keeps_foreign_db_and_config_and_refuses_partial_packages(self):
        for fault in ('','partial-package','foreign-db','foreign-config','modified-owned-absent'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='bm-uninstall-epoch-',dir='/tmp') as d:
                kit,modules,unused=self.fixture(d);root=Path(d);config=root/'config';config.mkdir(mode=0o700)
                originals={};payloads={}
                for name,body in (('network','foreign original'),('bm_agent','default'),('bm_pppoe','modified'),('bm_wanbind','default')):
                    write(config/name,body)
                    originals[name]=dict(sha256=hashlib.sha256(body.encode()).hexdigest(),size=len(body),mode=384,uid=0,gid=0)
                    payloads[name]=dict(sha256=hashlib.sha256(b'default').hexdigest(),size=7,mode=384,uid=0,gid=0)
                (config/'bm_agent').unlink();(config/'bm_wanbind').unlink()
                if fault=='modified-owned-absent':(config/'bm_pppoe').unlink()
                if fault=='foreign-config':write(config/'network','changed')
                foreign='P:foreign\nV:1\nA:noarch\nC:X1'+'f'*40+'\n\n'
                translation='P:'+uninstall.TRANSLATION+'\nV:2.4.1\nA:noarch\nC:X1'+'2'*40+'\n\n'
                db=root/'installed';write(db,foreign if fault!='foreign-db' else foreign.replace('V:1','V:2'))
                if fault=='partial-package':write(db,foreign+'P:bm-agent\nV:3.0.0-r1\nA:noarch\nC:X1'+'1'*40+'\n\n')
                known={n:[dict(version='3.0.0-r1',arch='noarch',ids=['X1'+'1'*40],payload={})] for n in idle.NAMES}
                for p,n in (('bm-agent','bm_agent'),('bm-pppoe-pool','bm_pppoe'),('bm-wanbind','bm_wanbind')):
                    known[p][0]['payload']={'etc/config/'+n:payloads[n]}
                baseline={n:{} for n in ('planes','hotplug','volatile','interfaces','links','bridge','statuses','children','activeJobs')}
                baseline.update(processes=dict(netifd={},ubusd={}),backend='ucode',guardArmed=False,wanCount=0,lanCount=0)
                state=copy.deepcopy(baseline);state.update(bootId='b'*36,hostname='bm-upgrade-acceptance',backend=None,guardArmed=None,wanCount=None,lanCount=None)
                write(kit/'state.uc','printf(\'%s\','+json.dumps(json.dumps(state))+');')
                write(root/'proc/sys/kernel/hostname','bm-upgrade-acceptance');write(root/'proc/sys/kernel/random/boot_id','b'*36)
                expected=dict(path=str(kit),boot='b'*36,directory={k:native_stamp(kit)[k] for k in ('type','dev','inode','uid','gid','mode')},
                    known=known,foreign={uninstall.TRANSLATION:translation,'foreign':foreign},foreignFiles=[],paths=[],required=sorted(idle.NAMES),
                    baseline=baseline,publishers={},firmware=[],hotplug=[],artifacts={},dbIdentity=native_stamp(db))
                asset=dict(packages={uninstall.TRANSLATION:dict(info=dict(version='2.4.1',arch='noarch',hashes='2'*40),payload={})})
                context=dict(original=originals,directory={k:native_stamp(config)[k] for k in ('type','dev','inode','uid','gid','mode')})
                source=uninstall.phase_guard(idle,expected,asset,context).decode()
                for old,new in (("'/etc/config'",str(config)),("'/etc/config/'",str(config)+'/'),
                    ("'/lib/apk/db/installed'",str(db)),("'/proc/sys/kernel/hostname'",str(root/'proc/sys/kernel/hostname')),
                    ("'/proc/sys/kernel/random/boot_id'",str(root/'proc/sys/kernel/random/boot_id'))):source=source.replace(old,json.dumps(new))
                source=source.replace("'/usr/bin/ucode '+",json.dumps(' '.join(shlex.quote(p) for p in self.runtime())+' ')+'+')
                got=self.run_code(source.encode(),modules)
                if fault:self.assertNotEqual(got.returncode,0,fault)
                else:
                    self.assertEqual(got.returncode,0,got.stderr.decode());self.assertEqual(json.loads(got.stdout),dict(nativePresent=False,packages=[]))

    def test_native_exec_refuses_stale_source_and_foreign_stderr_without_execution(self):
        for fault in ('stale','foreign','symlink'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='bm-uninstall-native-',dir='/tmp') as d:
                kit,modules,expected=self.fixture(d);marker=kit/'must-not-execute'
                expected['command']='touch '+shlex.quote(str(marker))
                if fault=='stale':write(kit/'guard.uc',"print('changed');\n")
                elif fault=='foreign':write(kit/'uninstall-exec.stderr','foreign')
                else:(kit/'uninstall-exec.stderr').symlink_to(kit/'guard.uc')
                got=self.run_code(self.code(expected),modules)
                self.assertNotEqual(got.returncode,0);self.assertFalse(marker.exists())
                if fault=='foreign':self.assertEqual((kit/'uninstall-exec.stderr').read_text(),'foreign')
                if fault=='symlink':self.assertTrue((kit/'uninstall-exec.stderr').is_symlink())

    def test_native_exec_observer_is_ready_before_command_and_closed_after(self):
        with tempfile.TemporaryDirectory(prefix='bm-uninstall-native-',dir='/tmp') as d:
            kit,modules,expected=self.fixture(d);stop=str(kit/'uninstall-observe.stop')
            observer="import * as fs from 'fs';function emit(k){let f=fs.open("+json.dumps(str(kit/'uninstall-observe.log'))+",'a');let s=sprintf('%J\\n',{kind:k,nonce:"+json.dumps('a'*32)+",sample:{actualFixture:true}});if(!f||f.write(s)!==length(s)||f.flush()!==true||f.close()!==true)die('fixture log');}\nemit('ready');for(let i=0;i<30;i++){if(fs.lstat("+json.dumps(stop)+")){emit('closed');exit(0);}sleep(10);}die('fixture timeout');\n"
            write(kit/'uninstall-observer.uc',observer);expected.update(removal=True,observer=self.scanner_row(kit/'uninstall-observer.uc'),command="printf 'ordinary fixture removal'")
            got=self.run_code(self.code(expected),modules)
            self.assertEqual(got.returncode,0,got.stderr.decode());value=json.loads(got.stdout)
            self.assertEqual([r['kind'] for r in value['temporal']['records']],['ready','closed'])
            self.assertTrue(value['temporal']['closed']);self.assertEqual(value['stdout'],'ordinary fixture removal')

    def test_native_observer_uses_real_clock_and_actual_fixture_publisher_hashes(self):
        for fault in ('','uid'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='bm-uninstall-observer-',dir='/tmp') as d:
                root=Path(d);kit=root/'kit';modules=root/'modules';kit.mkdir(mode=0o700);modules.mkdir(mode=0o700)
                boot='1'*36;write(root/'proc/sys/kernel/random/boot_id',boot)
                publishers={}
                for pid,name in ((11,'netifd'),(12,'ubusd')):
                    exe=root/name;write(exe,name,0o700);p=root/'proc'/str(pid);p.mkdir(mode=0o700)
                    write(p/'stat',str(pid)+' ('+name+') '+' '.join(['S']+['0']*18+['123']+['0']*3))
                    write(p/'status','Name: '+name+'\nUid:\t0\t0\t0\t0\n');write(p/'cmdline',name+'\x00')
                    (p/'exe').symlink_to(exe)
                    publishers[name]=dict(pid=pid,startTicks='123',exe=str(exe),exeSha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                        argvSha256=hashlib.sha256((p/'cmdline').read_bytes()).hexdigest(),uids=[0]*4,hotplug=False)
                if fault:write(root/'proc/11/status','Name: netifd\nUid:\t1\t1\t1\t1\n')
                write(kit/'uninstall-observe.log','');write(kit/'uninstall-observe.stop','a'*32+'\n')
                write(modules/'uninstall_test_bus.uc',"export function connect(){return {call:()=>({}),error:()=>null,disconnect:()=>true};};\n")
                source=(uninstall.HERE/'ordinary_uninstall_observer.uc').read_text().replace("from 'ubus';","from 'uninstall_test_bus';")
                source=source.replace("'/proc/'",json.dumps(str(root/'proc')+'/'))
                source=source.replace("'/proc/sys/kernel/random/boot_id'",json.dumps(str(root/'proc/sys/kernel/random/boot_id')))
                # Fixed explicit local command fixtures; no host ip/nft/bus read.
                for command in ('ip -4 rule show','ip -6 rule show','ip -4 route show table all','ip -6 route show table all','ip -o link show','nft -s list ruleset'):
                    source=source.replace("'"+command+"'",json.dumps('printf '+shlex.quote(command)))
                source=source.replace("'/etc/hotplug.d/dhcp/30-bm-wanbind'",json.dumps(str(root/'absent-hook')))
                expected=dict(path=str(kit),nonce='a'*32,boot=boot,publishers=publishers)
                got=self.run_code(idle.source_program(expected,source),modules)
                if fault:self.assertNotEqual(got.returncode,0)
                else:
                    self.assertEqual(got.returncode,0,got.stderr.decode())
                    rows=[json.loads(line) for line in (kit/'uninstall-observe.log').read_text().splitlines()]
                    self.assertEqual([r['kind'] for r in rows],['ready','closed'])
                    self.assertIsInstance(rows[0]['sample']['mono'],(int,float))
                    self.assertEqual(rows[0]['sample']['publishers'],publishers)

    def test_native_history_deletes_only_own_id_and_refuses_baseline_export_or_foreign_drift(self):
        packages=['network','firewall','dhcp','bm_agent','bm_pppoe','bm_wanbind']
        for fault in ('','baseline','export','foreign'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='bm-uninstall-history-',dir='/tmp') as d:
                root=Path(d);modules=root/'modules';modules.mkdir(mode=0o700)
                history=root/'snapshots';base=history/'baseline';(base/'uci').mkdir(parents=True,mode=0o700)
                history.chmod(0o700);base.chmod(0o700)
                write(base/'meta.json',json.dumps(dict(id='baseline',baseline=True)))
                for name in packages:write(root/'config'/name,'package '+name+'\n')
                write(modules/'uninstall_test_export.uc',"import * as fs from 'fs';export function exportPackage(n){return fs.readfile("+json.dumps(str(root/'config')+'/')+"+n);};\n")
                bus="import * as fs from 'fs';export function connect(){return {error:()=>null,disconnect:()=>true,call:(o,m,a)=>{let p="+json.dumps(str(history)+'/')+"+a.id;for(let n in fs.lsdir(p+'/uci'))fs.unlink(p+'/uci/'+n);fs.rmdir(p+'/uci');for(let n in fs.lsdir(p))fs.unlink(p+'/'+n);fs.rmdir(p);return {ok:true};}};};\n"
                write(modules/'uninstall_test_bus.uc',bus)
                source=(uninstall.HERE/'ordinary_uninstall_history.uc').read_text().replace("from 'ubus';","from 'uninstall_test_bus';").replace("from 'bm.api.uci_text';","from 'uninstall_test_export';")
                write(modules/'uninstall_test_rtnl.uc',"export function allRules(){return [];};export function routes(){return [];};\n")
                source=source.replace("from 'bm.api.rtnl';","from 'uninstall_test_rtnl';")
                source=source.replace("'/etc/bm/snapshots'",json.dumps(str(history)))
                expected=dict(nonce='a'*32,operation='opening',baseline=None,owned=None,snapshot=None)
                got=self.run_code(idle.source_program(expected,source),modules)
                self.assertEqual(got.returncode,0,got.stderr.decode());opening=json.loads(got.stdout)
                own=history/'123-before-uninstall';(own/'uci').mkdir(parents=True,mode=0o700);own.chmod(0o700)
                write(own/'meta.json',json.dumps(dict(id=own.name,at=int(time.time()),reason='before-uninstall',baseline=False,packages=packages)))
                write(own/'rules.txt','original rules');write(own/'routes.txt','original routes')
                for name,body in opening['exports'].items():write(own/'uci'/(name+'.uci'),body)
                expected.update(operation='owned',baseline=opening,snapshot=own.name)
                got=self.run_code(idle.source_program(expected,source),modules)
                self.assertEqual(got.returncode,0,got.stderr.decode());expected.update(operation='delete',owned=json.loads(got.stdout))
                if fault=='baseline':write(base/'meta.json',json.dumps(dict(id='baseline',baseline=True,changed=True)))
                if fault=='export':write(own/'uci/network.uci','post-write export')
                if fault=='foreign':write(history/'foreign/meta.json','foreign')
                got=self.run_code(idle.source_program(expected,source),modules)
                if fault:
                    self.assertNotEqual(got.returncode,0);self.assertTrue(own.exists());self.assertTrue(base.exists())
                else:
                    self.assertEqual(got.returncode,0,got.stderr.decode());self.assertEqual(sorted(p.name for p in history.iterdir()),['baseline'])


if __name__=='__main__':unittest.main()
