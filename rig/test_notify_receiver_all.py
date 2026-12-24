"""Opt-in three-receiver component; no VM, cohort delivery or global grant."""
import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import notify_receiver_trace as h
import notify_receiver_window as window
from test_sticky_trace import command

ROOT=Path(__file__).resolve().parents[1]
RUN='a'*32
PINS=dict(base='b'*64,variant='c'*64,template='d'*64)
BOOT='11111111-2222-3333-4444-555555555555'
REMOTE='/tmp/bm-rig-transition-1234567890-receiver-witness'

def encoded(value):return (json.dumps(value,separators=(',',':'),allow_nan=False)+'\n').encode()

def fixture(role='agent',second=100,pid=321,padding=0,count=1):
    generation=dict(bootId=BOOT,pid=pid,startTicks=str(123+pid),role=role,
        argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/'+h.ALL_ROLES[role]+'.uc',''])
    rows=[dict(kind='header',schema=1,runId=RUN,pins=PINS,generation=generation,clock='CLOCK_MONOTONIC',
        limits=copy.deepcopy(h.ALL_RECEIVER_LIMITS),mono=[second,0],scope='all actual callbacks; callback-to-fold only')]
    calls=0
    for token in range(1,count+1):
        source=dict(type='interface.update',data=dict(interface='r5101',padding='x'*padding),info=dict(object=dict(id=123)))
        normalized=dict(name='r5101',up=True);event=dict(event='update',iface=normalized)
        def stage(name,phase,call,parent,payload):
            rows.append(dict(kind='stage',sequence=len(rows),mono=[second,len(rows)],stage=name,phase=phase,
                token=token,call=call,parent=parent,payload=payload))
        callback,normal,fold=calls+1,calls+2,calls+3
        stage('callback','enter',callback,None,source);stage('normalize','enter',normal,callback,source)
        stage('normalize','accepted',normal,callback,normalized)
        fold_stage={'agent':'agent-fold','pppoe':'ppp-fold','wanbind':'wanbind-fold'}[role]
        stage(fold_stage,'enter',fold,normal,event);stage(fold_stage,'exit',fold,normal,dict(value=True))
        stage('normalize','exit',normal,callback,dict(value=None));stage('callback','exit',callback,None,dict(value=None))
        calls+=3
    attempts=len(rows)-1
    rows.append(dict(kind='footer',schema=1,runId=RUN,pins=PINS,generation=generation,mono=[second+10,0],
        complete=True,attempted=attempts,stored=attempts,outstanding=0,errors=[]))
    raw=b''.join(map(encoded,rows))
    status=dict(schema=1,diagnostic=True,acceptance=False,runId=RUN,pins=PINS,generation=generation,
        clock='CLOCK_MONOTONIC',limits=copy.deepcopy(h.ALL_RECEIVER_LIMITS),state='window-end',complete=True,
        beganMono=[second,0],endedMono=[second+10,0],attempted=attempts,stored=attempts,bytes=len(raw),outstanding=0,errors=[])
    return rows,status,generation

def collection():
    captures={};generations={}
    for index,role in enumerate(h.ALL_ROLES):
        rows,status,generation=fixture(role,pid=321+index)
        captures[role]=dict(raw=b''.join(map(encoded,rows)),status=encoded(status));generations[role]=generation
    return captures,generations

def frozen_source(directory):
    source=Path(directory)/'frozen/source';source.mkdir(parents=True)
    for name in h.ALL_HOOKS:
        target=source/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(h.regular(ROOT/name))
    manifest=encoded(h.ALL_HOOKS);(source.parent/'source-hashes.json').write_bytes(manifest)
    return source,h.sha(manifest)

def all_build(source,out,pin):
    return h.build(source,out,pin,all_receivers=True,receiver_target=h.ALL_RECEIVER_TARGET,receiver_root=REMOTE+'/notify-receiver')

class AllReceiverParserTests(unittest.TestCase):
    def test_agent_exact_lineage_and_three_role_component_keep_unknown_metrics_null(self):
        rows,status,generation=fixture();proof=h.analyze(b''.join(map(encoded,rows)),encoded(status),RUN,PINS,generation,all_receivers=True)
        self.assertEqual(proof['callbacks'],1);self.assertEqual(proof['linkedFoldExits'],1)
        self.assertEqual(proof['links'][0]['stage'],'agent-fold')
        captures,generations=collection();before=copy.deepcopy((captures,generations))
        combined=h.analyze_all(captures,RUN,PINS,generations)
        self.assertEqual(set(combined['receivers']),set(h.ALL_ROLES));self.assertEqual(combined['rawRecords'],30)
        self.assertTrue(combined['collectionComplete']);self.assertFalse(combined['measurementComplete'])
        self.assertTrue(all(v is None for v in combined['metrics'].values()));self.assertEqual((captures,generations),before)

    def test_agent_and_new_budget_require_explicit_opt_in(self):
        rows,status,generation=fixture();raw=b''.join(map(encoded,rows))
        with self.assertRaises(ValueError):h.analyze(raw,encoded(status),RUN,PINS,generation)
        with self.assertRaises(ValueError):h.capture_limits(h.ALL_RECEIVER_LIMITS)
        for value in (0,1,None,'true'):
            with self.subTest(value=value),self.assertRaises(ValueError):h.analyze(raw,encoded(status),RUN,PINS,generation,all_receivers=value)
        for limits in (h.LIMITS,h.PAIRED_LIMITS,{**h.ALL_RECEIVER_LIMITS,'seconds':10.0}):
            with self.subTest(limits=limits),self.assertRaises(ValueError):h.analyze(raw,encoded(status),RUN,PINS,generation,all_receivers=True,limits=limits)

    def test_missing_extra_duplicate_pid_foreign_boot_and_role_census_refuse(self):
        for kind in ('missing','extra','duplicate-pid','foreign-boot','role'):
            with self.subTest(kind=kind):
                captures,generations=collection()
                if kind=='missing':captures.pop('agent')
                elif kind=='extra':captures['foreign']=captures['agent']
                elif kind=='role':generations['agent']['role']='pppoe'
                else:
                    rows,status,generation=fixture('agent',pid=322 if kind=='duplicate-pid' else 321)
                    if kind=='foreign-boot':
                        generation['bootId']='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
                    captures['agent']=dict(raw=b''.join(map(encoded,rows)),status=encoded(status));generations['agent']=generation
                with self.assertRaises(ValueError):h.analyze_all(captures,RUN,PINS,generations)

    def test_agent_wrong_stage_parent_payload_filter_exception_and_identity_refuse(self):
        changes=[lambda r,s,g:r[4].update(stage='wanbind-fold'),lambda r,s,g:r[4].update(parent=1),
            lambda r,s,g:r[4]['payload']['iface'].update(name='foreign'),lambda r,s,g:r[3].update(phase='filtered'),
            lambda r,s,g:r[2]['payload']['info']['object'].update(id=123.0),lambda r,s,g:r.pop(5),
            lambda r,s,g:g.update(pid=True),lambda r,s,g:g['argv'].__setitem__(3,'/usr/share/bm/pppoed.uc'),
            lambda r,s,g:s.update(outstanding=1),lambda r,s,g:r[4].update(mono=[110,0])]
        for index,change in enumerate(changes):
            with self.subTest(index=index):
                rows,status,generation=copy.deepcopy(fixture());change(rows,status,generation)
                raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
                with self.assertRaises(ValueError):h.analyze(raw,encoded(status),RUN,PINS,generation,all_receivers=True)

    def test_nonoverlapping_closed_windows_refuse_and_common_window_is_explicit(self):
        captures,generations=collection()
        rows,status,generation=fixture('agent',second=110)
        captures['agent']=dict(raw=b''.join(map(encoded,rows)),status=encoded(status));generations['agent']=generation
        with self.assertRaisesRegex(ValueError,'intersection'):h.analyze_all(captures,RUN,PINS,generations)
        rows,status,generation=fixture('agent',second=101)
        captures['agent']=dict(raw=b''.join(map(encoded,rows)),status=encoded(status));generations['agent']=generation
        proof=h.analyze_all(captures,RUN,PINS,generations)
        self.assertEqual(proof['recordingStarted'],[101,0]);self.assertEqual(proof['recordingFinished'],[110,0])

    def test_status_bytes_are_reserved_inside_three_component_cap(self):
        captures={};generations={}
        for index,role in enumerate(h.ALL_ROLES):
            rows,status,generation=fixture(role,pid=321+index,count=20)
            base=len(b''.join(map(encoded,rows)))
            padding=(h.ALL_RECEIVER_LIMITS['bytes']-100-base)//40
            rows,status,generation=fixture(role,pid=321+index,count=20,padding=padding)
            raw=b''.join(map(encoded,rows));self.assertLess(len(raw),h.ALL_RECEIVER_LIMITS['bytes'])
            h.analyze(raw,encoded(status),RUN,PINS,generation,all_receivers=True)
            captures[role]=dict(raw=raw,status=encoded(status));generations[role]=generation
        with self.assertRaisesRegex(ValueError,'component raw budget'):h.analyze_all(captures,RUN,PINS,generations)

    def test_late_footer_does_not_extend_recording_overlap_or_reported_recording_end(self):
        captures={};generations={}
        for index,(role,second) in enumerate(zip(h.ALL_ROLES,(100,111,112))):
            rows,status,generation=fixture(role,second=second,pid=321+index)
            rows[-1]['mono']=[second+15,0];status['endedMono']=[second+15,0]
            raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
            h.analyze(raw,encoded(status),RUN,PINS,generation,all_receivers=True)
            captures[role]=dict(raw=raw,status=encoded(status));generations[role]=generation
        with self.assertRaisesRegex(ValueError,'intersection'):h.analyze_all(captures,RUN,PINS,generations)
        for index,role in enumerate(h.ALL_ROLES):
            rows,status,generation=fixture(role,second=100+index,pid=321+index)
            rows[-1]['mono']=[115+index,0];status['endedMono']=[115+index,0]
            raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
            captures[role]=dict(raw=raw,status=encoded(status));generations[role]=generation
        proof=h.analyze_all(captures,RUN,PINS,generations)
        self.assertEqual(proof['recordingStarted'],[102,0]);self.assertEqual(proof['recordingFinished'],[110,0])

class AllReceiverGeneratorTests(unittest.TestCase):
    def test_exact_agent_source_transform_preserves_default_four_module_behavior(self):
        self.assertEqual(len(h.HOOKS),4);self.assertEqual(len(h.hook_sources(True)),5)
        for name in h.HOOKS:
            body=h.regular(ROOT/name)
            self.assertEqual(h.transform(name,body),h.transform(name,body,all_receivers=True))
        body=h.regular(ROOT/h.AGENT_HOOK)
        with self.assertRaises(ValueError):h.transform(h.AGENT_HOOK,body)
        changed,patches=h.transform(h.AGENT_HOOK,body,all_receivers=True)
        self.assertEqual(changed,h.IMPORT.encode()+h.apply_patch(body,patches));self.assertEqual(len(patches),1)
        self.assertIn(b'agent-fold',changed);self.assertNotIn(b'catch',patches[0]['new'].encode())
        with self.assertRaises(ValueError):h.transform(h.AGENT_HOOK,body+b'\n',all_receivers=True)

    def test_generated_variant_binds_five_originals_three_roles_target_root_and_caps(self):
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory);out=Path(directory)/'all';result=all_build(source,out,pin)
            self.assertTrue(result['sourceUnchanged']);self.assertFalse(result['installed']);self.assertFalse(result['acceptance'])
            self.assertEqual(set(result['outputs']),set(h.ALL_HOOKS)|{h.HELPER});self.assertEqual(len(result['restoreAllowlist']),6)
            self.assertEqual(result['limits'],h.ALL_RECEIVER_LIMITS);self.assertEqual(result['receiverRoles'],h.ALL_ROLES)
            helper=h.regular(out/'source'/h.HELPER)
            self.assertIn(b"{agent:'agentd.uc',pppoe:'pppoed.uc',wanbind:'wanbindd.uc'}",helper)
            self.assertIn(b"!='bm-upgrade-acceptance'",helper);self.assertIn(b'validateAllArm(arm.roles);',helper)
            self.assertIn(b'records: 2048, bytes: 2097152',helper);self.assertIn(b'compositor',result['lifecycle']['bounds'].encode())
            other=h.build(source,Path(directory)/'other',pin,all_receivers=True,receiver_target=h.ALL_RECEIVER_TARGET,
                receiver_root=REMOTE.replace('1234567890','1234567891')+'/notify-receiver')
            self.assertNotEqual(result['variantSha256'],other['variantSha256'])
            scale=h.build(source,Path(directory)/'scale',pin,all_receivers=True,receiver_target='bm-scale-s500',
                receiver_root=REMOTE+'/notify-receiver')
            self.assertEqual(scale['receiverTarget'],'bm-scale-s500')
            self.assertNotEqual(scale['variantSha256'],result['variantSha256'])
            self.assertIn(b"!='bm-scale-s500'",h.regular(Path(directory)/'scale/source'/h.HELPER))
            default=h.build(source,Path(directory)/'default',pin)
            self.assertEqual(len(default['outputs']),5);self.assertNotIn('allReceivers',default)
            self.assertIn(b"!='bm-scale-s500'",h.regular(Path(directory)/'default/source'/h.HELPER))

    def test_invalid_opt_in_target_root_boolean_paired_and_original_source_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory)
            base=dict(all_receivers=True,receiver_target=h.ALL_RECEIVER_TARGET,receiver_root=REMOTE+'/notify-receiver')
            cases=[dict(all_receivers=1),dict(all_receivers=None),dict(receiver_target='unknown-target'),dict(receiver_target=None),
                dict(paired=True),dict(receiver_root=REMOTE.replace('-receiver-witness','')+'/notify-receiver'),
                dict(receiver_root=REMOTE+'-source-witness/notify-receiver'),dict(receiver_root=REMOTE+'/../notify-receiver'),
                dict(receiver_root=REMOTE+'/notify-receiver/'),dict(all_receivers=False)]
            for index,change in enumerate(cases):
                out=Path(directory)/str(index)
                with self.subTest(change=change),self.assertRaises(ValueError):h.build(source,out,pin,**{**base,**change})
                self.assertFalse(out.exists())
            target=source/h.AGENT_HOOK;target.write_bytes(target.read_bytes()+b'\n')
            with self.assertRaises(ValueError):all_build(source,Path(directory)/'changed',pin)

    def test_opt_in_scripts_reuse_identity_pinned_undo_and_only_three_named_restarts(self):
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory);variant=all_build(source,Path(directory)/'all',pin)
            originals={name:dict(sha256=sha,metadata='1:1:'+str(i+1)+':0:644:1:100') for i,(name,sha) in enumerate(h.ALL_HOOKS.items())}
            config={p:'a'*64 for p in window.ds.CONFIGS};firmware={p:'b'*64 for p in window.ds.FIRMWARE}
            parts=window.scripts(REMOTE,BOOT,RUN,originals,variant,config,firmware,all_receivers=True)
            for label in ('apply.sh','restore.sh'):
                text=parts[label];self.assertIn('= bm-upgrade-acceptance ]',text)
                self.assertEqual(text.count('PKG_UPGRADE=1 '),3)
                for service in ('bm-agent','bm-pppoe','bm-wanbind'):
                    self.assertEqual(text.count('PKG_UPGRADE=1 '+window.ds.timed_command(['/etc/init.d/'+service,'restart'],20000)+'\n'),1)
                for name in h.ALL_HOOKS:self.assertIn('/'+name.split('/files/',1)[1],text)
                self.assertIn('source.lock',text);self.assertIn('candidate-4.identity',text)
                self.assertNotIn('/etc/init.d/netifd',text);self.assertNotIn('/etc/init.d/ubus',text)
                self.assertIn('restored-4.identity',parts['restore.sh'])
            scale=h.build(source,Path(directory)/'scale',pin,all_receivers=True,receiver_target='bm-scale-s500',
                receiver_root=REMOTE+'/notify-receiver')
            scale_parts=window.scripts(REMOTE,BOOT,RUN,originals,scale,config,firmware,all_receivers=True)
            self.assertIn('= bm-scale-s500 ]',scale_parts['apply.sh'])
            self.assertIn('= bm-scale-s500 ]',scale_parts['restore.sh'])
            self.assertIn('i" -lt 1800',parts['watchdog.sh']);self.assertIn('module-restored-workload-unverified',parts['restore.sh'])
            for all_receivers,remote in ((False,REMOTE),(True,REMOTE.replace('-receiver-witness','')),(1,REMOTE)):
                with self.subTest(all_receivers=all_receivers,remote=remote),self.assertRaises(ValueError):
                    window.scripts(remote,BOOT,RUN,originals,variant,config,firmware,all_receivers=all_receivers)
            for key,value in (('receiverTarget','bm-scale-s500'),('receiverRoles',{'pppoe':'pppoed','wanbind':'wanbindd'}),('limits',h.LIMITS),('allReceivers',1)):
                changed={**variant,key:value}
                with self.subTest(key=key),self.assertRaises(ValueError):window.scripts(REMOTE,BOOT,RUN,originals,changed,config,firmware,all_receivers=True)

    def test_cli_requires_explicit_fixed_profile_and_remains_offline(self):
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory);out=Path(directory)/'cli'
            argv=[os.sys.executable,'-B',str(ROOT/'rig/build-notify-receiver-trace.py'),'--source',str(source),'--manifest-sha256',pin,'--out',str(out)]
            got=subprocess.run(argv+['--all-receivers'],capture_output=True,timeout=10)
            self.assertNotEqual(got.returncode,0);self.assertFalse(out.exists())
            got=subprocess.run(argv+['--all-receivers','--receiver-root',REMOTE+'/notify-receiver','--receiver-target',h.ALL_RECEIVER_TARGET],capture_output=True,timeout=10)
            self.assertEqual(got.returncode,0,got.stderr);self.assertFalse(json.loads(got.stdout)['installed'])

class AllReceiverRealUcodeTests(unittest.TestCase):
    def runtime(self):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode')
        self.assertTrue(runtime,'actual UCODE_BIN is mandatory; this class has no skip')
        if os.environ.get('UCODE_SHA256'):self.assertEqual(h.sha(h.regular(runtime)),os.environ['UCODE_SHA256'])
        return runtime

    def execute(self,code,share=None):
        runtime=self.runtime()
        with tempfile.TemporaryDirectory() as directory:
            script=Path(directory)/'actual.uc';script.write_text(code)
            argv=[runtime,'-R','-S']
            if share:argv+=['-L',str(share/'*.uc')]
            argv+=['-L',str(ROOT/'packages/ci/fakes/*.uc'),'-L',str(ROOT/'packages/bm-agent/files/usr/share/ucode/*.uc'),
                '-L',str(ROOT/'packages/ci/stubs/*.uc'),str(script)]
            exit_code,out,error=command(argv)
        self.assertEqual(exit_code,0,error[:4096]);self.assertFalse(error);return json.loads(out)

    def test_exact_three_role_arm_validator_executes_and_rejects_partial_duplicate_typed_drift(self):
        template=h.regular(Path(h.__file__).with_name('notify-receiver-trace.uc.template')).decode()
        function=h.fragment(template,'export function validateAllArm(roles) {','\n};').replace('export function','function',1)
        valid={role:dict(pid=321+i,startTicks=str(123+i)) for i,role in enumerate(h.ALL_ROLES)}
        rows=[valid]
        for kind in ('missing','extra','duplicate','boolpid','numericstart','extra-generation'):
            row=copy.deepcopy(valid)
            if kind=='missing':row.pop('agent')
            elif kind=='extra':row['foreign']=row['agent']
            elif kind=='duplicate':row['agent']['pid']=row['pppoe']['pid']
            elif kind=='boolpid':row['agent']['pid']=True
            elif kind=='numericstart':row['agent']['startTicks']=123
            else:row['agent']['unknown']=False
            rows.append(row)
        value=self.execute(function+'\nlet rows='+json.dumps(rows)+";let out=[];for(let row in rows){try{push(out,validateAllArm(row));}catch(e){push(out,false);}}printf('%J\\n',out);")
        self.assertEqual(value,[True]+[False]*6)

    def test_exact_generated_owned_root_target_generation_and_three_arm_guards_execute(self):
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory);variant=all_build(source,Path(directory)/'all',pin)
            helper=h.regular(Path(directory)/'all/source'/h.HELPER).decode()
        identity=h.fragment(helper,'function identity(path,kind,mode,old) {','\n}')
        owned=h.fragment(helper,'export function openOwned() {','\n};').replace('export function','function',1)
        validator=h.fragment(helper,'export function validateAllArm(roles) {','\n};').replace('export function','function',1)
        pins=dict(base=variant['baseManifestSha256'],variant=variant['variantSha256'],template=variant['templateSha256'])
        changes=['valid','root-owner','parent-link','control-mode','uid','argv','hostname','boot','source','run',
            'missing-agent','extra-role','duplicate-pid','numeric-start','own-start','arm-source','control-drift']
        code='const RECEIVER_ROOT='+json.dumps(REMOTE+'/notify-receiver')+';const PINS='+json.dumps(pins)+';\n'+validator+'\n'+"""
function probe(role,change) {
 let root=RECEIVER_ROOT,parent=substr(root,0,length(root)-length('/notify-receiver')),boot='"""+BOOT+"""';
 let roles={agent:{pid:321,startTicks:'444'},pppoe:{pid:322,startTicks:'445'},wanbind:{pid:323,startTicks:'446'}};
 let current=roles[role],daemon={agent:'agentd.uc',pppoe:'pppoed.uc',wanbind:'wanbindd.uc'}[role];
 let files={},stats={},sequence=1;
 function put(path,body,mode,kind) {files[path]=body;stats[path]={type:kind||'file',uid:0,mode:mode,nlink:1,inode:sequence++,dev:1};}
 put('/tmp','',0o1777,'directory');put(parent,'',0o700,'directory');put(root,'',0o700,'directory');
 put(root+'/control.json',sprintf('%J',{schema:1,runId:'"""+RUN+"""',bootId:boot,baseSha256:PINS.base,variantSha256:PINS.variant,templateSha256:PINS.template}),0o600);
 files['/proc/sys/kernel/random/boot_id']=boot+'\\n';files['/proc/sys/kernel/hostname']='bm-upgrade-acceptance\\n';
 files['/proc/self/status']='Name:ucode\\nUid:\\t0\\t0\\t0\\t0\\n';
 files['/proc/self/stat']=''+current.pid+' (ucode) S '+join(' ',[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,current.startTicks])+' 0\\n';
 files['/proc/self/cmdline']=join('\\x00',['/usr/bin/ucode','-R','-S','/usr/share/bm/'+daemon,'']);
 let getenv=(key)=>'/foreign';
 let fs={lstat:path=>stats[path],readfile:(path,maximum)=>files[path]===null?null:substr(files[path],0,maximum),
  open:function(path,flags,mode){if(stats[path])return null;put(path,'',mode);return {write:function(v){files[path]+=v;return length(v);},flush:()=>true,close:()=>true};},
  rename:function(from,to){files[to]=files[from];stats[to]=stats[from];delete files[from];delete stats[from];return true;}};
 if(change=='root-owner')stats[root].uid=1;
 if(change=='parent-link')stats[parent].type='link';
 if(change=='control-mode')stats[root+'/control.json'].mode=0o644;
 if(change=='uid')files['/proc/self/status']='\\nUid: 1 1 1 1\\n';
 if(change=='argv')files['/proc/self/cmdline']+='foreign';
 if(change=='hostname')files['/proc/sys/kernel/hostname']='bm-scale-s500\\n';
 if(change=='boot')files['/proc/sys/kernel/random/boot_id']='bad';
 if(change=='source')files[root+'/control.json']=replace(files[root+'/control.json'],PINS.variant,'f'+substr(PINS.variant,1));
 if(change=='run')files[root+'/control.json']=replace(files[root+'/control.json'],'"""+RUN+"""','bad');
 if(change=='missing-agent')delete roles.agent;
 if(change=='extra-role')roles.foreign={pid:324,startTicks:'447'};
 if(change=='duplicate-pid')roles.pppoe.pid=roles.agent.pid;
 if(change=='numeric-start')roles.agent.startTicks=444;
 if(change=='own-start')roles[role].startTicks='999';
 let arm={schema:1,runId:'"""+RUN+"""',bootId:boot,variantSha256:PINS.variant,seconds:10,roles:roles};
 if(change=='arm-source')arm.variantSha256='f'+substr(PINS.variant,1);
 put(root+'/arm.json',sprintf('%J',arm),0o600);
"""+identity+'\n'+owned+"""
 try {
  let io=openOwned();let armed=io.armed();
  if(change=='control-drift')files[root+'/control.json']+=' ';
  return {accepted:armed && io.guard()===true && io.generation.role==role,role:io.generation.role};
 }catch(e){return {accepted:false,error:''+e};}
}
let out=[];for(let role in ['agent','pppoe','wanbind'])for(let change in """+json.dumps(changes)+""")push(out,{role:role,change:change,result:probe(role,change)});
printf('%J\\n',out);
"""
        value=self.execute(code)
        self.assertEqual(len(value),3*len(changes))
        for row in value:
            with self.subTest(role=row['role'],change=row['change']):
                self.assertEqual(row['result']['accepted'],row['change']=='valid',row)
                if row['change']=='valid':self.assertEqual(row['result']['role'],row['role'])

    def test_all_six_generated_modules_compile_without_execution_and_bad_syntax_refuses(self):
        runtime=self.runtime()
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory);variant=all_build(source,Path(directory)/'all',pin)
            share=Path(directory)/'share';share.mkdir();modules={}
            for name in variant['outputs']:
                relative=name.split('/files/usr/share/ucode/',1)[1]
                path=share/relative;path.parent.mkdir(parents=True,exist_ok=True)
                body=h.regular(Path(directory)/'all/source'/name);path.write_bytes(body)
                modules[relative[:-3].replace('/','.')]=(path,body)
            dependencies=['-L',str(share/'*.uc')]
            if os.environ.get('UCODE_FS_DIR'):dependencies+=['-L',str(Path(os.environ['UCODE_FS_DIR'])/'*.so')]
            for relative in ('packages/ci/fakes/*.uc','packages/ci/stubs/*.uc',
                    'packages/bm-agent/files/usr/share/ucode/*.uc',
                    'packages/bm-pppoe-pool/files/usr/share/ucode/*.uc',
                    'packages/bm-wanbind/files/usr/share/ucode/*.uc'):
                dependencies+=['-L',str(ROOT/relative)]
            index=0
            for mode in ('exact','no-execution','bad-syntax'):
                for name,(path,body) in modules.items():
                    with self.subTest(mode=mode,module=name):
                        suffix=(b'\nprint("forbidden-top-level-execution\\n"); die("compile executed");\n' if mode=='no-execution'
                            else b'\nexport function invalidSyntax( {\n' if mode=='bad-syntax' else b'')
                        path.write_bytes(body+suffix)
                        entry=Path(directory)/('entry-'+str(index)+'.uc');entry.write_text("import * as subject from '"+name+"';\n")
                        output=Path(directory)/('compiled-'+str(index)+'.ucb');index+=1
                        code,out,error=command([runtime,'-R','-S',*dependencies,'-c','-o',str(output),str(entry)])
                        path.write_bytes(body)
                        if mode=='bad-syntax':
                            self.assertNotEqual(code,0);self.assertIn('Syntax error',error)
                            self.assertEqual(output.stat().st_size if output.exists() else 0,0)
                        else:
                            self.assertEqual(code,0,error[:4096]);self.assertEqual(out,'');self.assertEqual(error,'')
                            self.assertGreater(output.stat().st_size,0)

    def agent_probe(self,original=False,reject=False,throw=False):
        with tempfile.TemporaryDirectory() as directory:
            source,pin=frozen_source(directory);variant=all_build(source,Path(directory)/'all',pin)
            share=Path(directory)/'share';(share/'bm').mkdir(parents=True)
            (share/'bm/notify_receiver_trace.uc').write_bytes(h.regular(Path(directory)/'all/source'/h.HELPER))
            values={name:h.regular(ROOT/name) if original else h.transform(name,h.regular(ROOT/name),all_receivers=True)[0] for name in h.ALL_HOOKS}
            ubus=values[h.PREFIX+'bm/api/ubus.uc'];netifd=values[h.PREFIX+'bm/api/netifd.uc'];agent=values[h.AGENT_HOOK]
            functions='function rawFactory(onNotify) {\n'+h.fragment(ubus,'\tlet notified = function(message) {','\n\t};')+'\nreturn notified;}\n'
            functions+='function normalizedFactory(cb) {\n'+h.fragment(netifd,'\tlet onNotify = function(message) {','\n\t};')+'\nreturn onNotify;}\n'
            functions+=h.fragment(agent,'export function fold(event) {','\n};').replace('export function','function',1)+'\n'
            generation=fixture()[2]
            script="""import * as receiverTrace from 'bm.notify_receiver_trace';
import * as netifd from 'bm.api.netifd';
let seconds=100,tick=0,lines=[];let counts={notifies:0,folds:0,dropped:0};let rejoinState={how:'waiting'};let kept=[];
let generation="""+json.dumps(generation)+""";
let io={runId:'"""+RUN+"""',generation:generation,clock:()=>[seconds,++tick],guard:()=>true,armed:()=>false,
 write:function(v){push(lines,v);return true;},status:()=>true,close:()=>true};
let writer=receiverTrace.useProbe(io);writer.arm();
function objectOr(v){return type(v)=='object'?v:{};}
function text(v){return type(v)=='string'?v:'';}
function bounded(v){return """+('null' if reject else 'v')+""";}
function keep(v){"""+("die('business exception');" if throw else 'push(kept,v);')+"""}
let normalise=netifd.normalise;function err(v){}
"""+functions+"""
let returned=null,raised=null;let callback=rawFactory(normalizedFactory(function(event){returned=fold(event);}));
let message={type:'interface.update',data:{interface:'r5101',up:true,pending:false,autostart:true,uptime:40,'ipv4-address':[{address:'203.0.113.1',mask:32}]},info:{object:{id:123}}};
try{callback(message);}catch(e){raised=''+e;}
seconds=110;writer.poll();printf('%J\\n',{returned:returned,raised:raised,kept:kept,counts:counts,rejoin:rejoinState,raw:join('',lines),status:writer.status()});
"""
            value=self.execute(script,share)
            return value,variant

    def test_exact_generated_callback_normalizer_agent_fold_preserve_business_returns_and_state(self):
        for rejected in (False,True):
            with self.subTest(rejected=rejected):
                original,_=self.agent_probe(original=True,reject=rejected);variant,build=self.agent_probe(reject=rejected)
                for key in ('returned','raised','kept','counts','rejoin'):self.assertEqual(variant[key],original[key])
                self.assertEqual(variant['returned'],not rejected);self.assertEqual(variant['rejoin']['how'],'new_obj_cb')
                self.assertTrue(variant['status']['complete'])
                pins=dict(base=build['baseManifestSha256'],variant=build['variantSha256'],template=build['templateSha256'])
                proof=h.analyze(variant['raw'].encode(),encoded(variant['status']),RUN,pins,fixture()[2],all_receivers=True)
                self.assertEqual(proof['callbacks'],1);self.assertEqual(proof['linkedFoldExits'],1)

    def test_exact_generated_business_exception_is_not_caught_and_capture_refuses_completion(self):
        original,_=self.agent_probe(original=True,throw=True);variant,build=self.agent_probe(throw=True)
        self.assertEqual(variant['raised'],original['raised']);self.assertIn('business exception',variant['raised'])
        for key in ('returned','kept','counts','rejoin'):self.assertEqual(variant[key],original[key])
        self.assertFalse(variant['status']['complete']);self.assertGreater(variant['status']['outstanding'],0)
        pins=dict(base=build['baseManifestSha256'],variant=build['variantSha256'],template=build['templateSha256'])
        with self.assertRaises(ValueError):h.analyze(variant['raw'].encode(),encoded(variant['status']),RUN,pins,fixture()[2],all_receivers=True)

if __name__=='__main__':unittest.main()
