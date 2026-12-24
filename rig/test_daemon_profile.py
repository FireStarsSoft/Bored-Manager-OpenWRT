import copy
import hashlib
import json
import os
import pathlib
import runpy
import subprocess
import tempfile
import unittest
import types

from daemon_profile import context, instance, adoption, validate_rows, validate_attribution, attribution_helper, PHASES, LOG_LIMIT
from decision_session import bounded_command


class DaemonProfileTests(unittest.TestCase):
    def test_default_generated_bytes_match_pinned_legacy_bodies(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        expected={'pass.uc':'735ee92a241739b1e609e34fbaee352f0c317845b0d3c63a0405660411029348',
            'reconcile.uc':'3502dbdb64a809ef04a8ec2f7ced02928e3bbce0bfe6d368ba81bc98c848e18a',
            'reconcile_adopt.uc':'3e8d1670c2753240506351a7178b9aac8e500979f75ae8914b758d80ccf515d4'}
        for make,name in [(context,'pass.uc'),(instance,'reconcile.uc'),(adoption,'reconcile_adopt.uc')]:
            source=(root/name).read_text();generated=make(source,'/tmp/bm-rig-transition-1')
            self.assertEqual(hashlib.sha256(generated.encode()).hexdigest(),expected[name])
            self.assertEqual(generated,make(source,'/tmp/bm-rig-transition-1',attribution=False))

    @unittest.skipUnless(os.environ.get('UCODE_BIN'), 'real ucode required; supplied by check-local-tests.mjs')
    def test_generated_code_compiles_with_real_interpreter_before_any_vm_write(self):
        root=pathlib.Path(__file__).parent.parent
        paths=[root/'packages/ci/stubs/*.uc']+sorted((root/'packages').glob('*/files/usr/share/ucode'))
        args=[os.environ['UCODE_BIN'],'-R','-S']
        for path in paths:args+=['-L',str(path) if str(path).endswith('*.uc') else str(path/'*.uc')]
        if os.environ.get('UCODE_FS_DIR'):args+=['-L',os.environ['UCODE_FS_DIR']+'/*.so']
        with tempfile.TemporaryDirectory(prefix='bm-profile-compile-') as tmp:
            for make,name in [(context,'pass.uc'),(instance,'reconcile.uc'),(adoption,'reconcile_adopt.uc')]:
                source=(root/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'/name).read_text()
                output=pathlib.Path(tmp)/name;output.write_text(make(source,'/tmp/bm-rig-transition-1'))
                driver=pathlib.Path(tmp)/'driver.uc'
                driver.write_text("import * as candidate from '"+str(output)+"'; print('profile-module-ready');")
                got=subprocess.run(args+[str(driver)],capture_output=True,text=True,timeout=30)
                self.assertEqual(got.returncode,0,got.stderr)
                self.assertEqual(got.stderr,'')
                self.assertEqual(got.stdout,'profile-module-ready')

    def test_instrumentation_refuses_changed_or_repeated_anchors(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        for make,name in [(context,'pass.uc'),(instance,'reconcile.uc'),(adoption,'reconcile_adopt.uc')]:
            source=(root/name).read_text();out=make(source,'/tmp/bm-rig-transition-1')
            self.assertIn('rigFinish(true)',out)
            with self.assertRaises(ValueError):make(out,'/tmp/bm-rig-transition-1')
            with self.assertRaises(ValueError):make(source,'/etc/bm')
        source=(root/'reconcile.uc').read_text()
        with self.assertRaises(ValueError):instance(source+'\nengine.persist(st, now, false);','/tmp/bm-rig-transition-1')

    def test_missing_calls_unread_and_reset_counters_are_not_passed(self):
        row=dict(schema=1,kind='context',sequence=1,read=True,totalMs=20,userTicks=1,systemTicks=0,
            phases=[dict(phase='rules',ms=15,userTicks=1,systemTicks=0)])
        self.assertEqual(validate_rows([row],'context')['samples'],1)
        for changed in [{**row,'read':False},{**row,'totalMs':float('nan')},{**row,'userTicks':-1},{**row,'phases':[]}]:
            with self.assertRaises(ValueError):validate_rows([changed],'context')
        with self.assertRaises(ValueError):validate_rows([row,{**row,'sequence':3}],'context')
        with self.assertRaises(ValueError):validate_rows([row,row],'context')
        startup={**row,'read':False,'phases':[]}
        self.assertEqual(validate_rows([startup,{**row,'sequence':3}],'context',True)['unrecordedCalls'],1)

    def test_proof_and_unread_return_anchors_refuse_missing_or_duplicated_source(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        anchors=[
            (instance,'reconcile.uc','let taken = adoptCtl.adopt(st, present, pool, mine, now, adoptionProof);'),
            (instance,'reconcile.uc','return { ok: false, read: false, deferred: true, reason: identity.reason };'),
            (adoption,'reconcile_adopt.uc','export function adopt(st, present, pool, current, now, proof) {'),
            (adoption,'reconcile_adopt.uc','if (identity.read !== true)\n\t\treturn { read: false, deferred: true, reason: identity.reason, adopted: 0, removed: 0 };'),
        ]
        for make,name,anchor in anchors:
            source=(root/name).read_text()
            for changed in [source.replace(anchor,''),source+'\n'+anchor]:
                with self.subTest(name=name,anchor=anchor), self.assertRaises(ValueError):
                    make(changed,'/tmp/bm-rig-transition-1')

    @unittest.skipUnless(os.environ.get('UCODE_BIN'), 'real ucode required; supplied by check-local-tests.mjs')
    def test_actual_proof_call_sites_and_early_deferrals_preserve_unread_result(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        decorated=instance((root/'reconcile.uc').read_text(),'/tmp/bm-rig-transition-1')
        owner=adoption((root/'reconcile_adopt.uc').read_text(),'/tmp/bm-rig-transition-1')
        # Execute the exact generated call/early-return seams. The full modules
        # (including the remaining reconciliation logic) have a separate real
        # interpreter compile test; these spies witness the passed proof/read.
        preflight='let adoptionProof ='+decorated.split('let adoptionProof =',1)[1].split('\tst.lanCidr =',1)[0]
        call=next(line.strip() for line in decorated.splitlines() if line.strip().startswith('let taken ='))
        prefix=owner[owner.index('export function adopt('):owner.index('\tlet byTable = identity.byTable;')]
        prefix=prefix.replace('export function adopt(','function ownedAdopt(',1)
        code=r'''
let finished=[], proofs=[];
function rigStart(){};
function rigFinish(read){push(finished,read);};
function tableIdentity(st,present,pool,proof){
 if(proof.network.tag!='captured' || proof.effectiveWans[0]!='WAN1' || proof.lanCidr!='10.9.0.1/24')
  die('proof argument lost');
 push(proofs,proof.network.read);
 return {read:proof.network.read,reason:'snapshot unread',byTable:{}};
};
PREFIX
 return {adopted:0,removed:0,proof};
};
let adoptCtl={tableIdentity,adopt:ownedAdopt};
let st={}, present=[], pool=[], mine={}, now=1, list=['WAN1'], lanCidr='10.9.0.1/24',ctx={};
function run(read){
 ctx.network={read,tag:'captured'};
 PREFLIGHT
 CALL
 return taken;
};
let healthy=run(true), deferred=run(false);
let direct=ownedAdopt(st,present,pool,mine,now,{network:ctx.network,effectiveWans:list,lanCidr});
if(healthy.proof.network.read!==true || deferred.read!==false || deferred.deferred!==true ||
 direct.read!==false || direct.adopted!==0 || direct.removed!==0 || st.readReason!='snapshot unread')
 die('diagnostic changed deferred result');
printf('%J',{finished,proofs,deferred,direct});
'''.replace('PREFIX',prefix).replace('PREFLIGHT',preflight).replace('CALL',call)
        got=bounded_command([os.environ['UCODE_BIN'],'-R','-S','-e',code],
                            timeout=10,stdout_cap=4096,stderr_cap=4096)
        result=json.loads(got['stdout'])
        self.assertEqual(result['finished'],[False,False])
        self.assertEqual(result['proofs'],[True,True,False,False])
        self.assertEqual(result['deferred'],dict(ok=False,read=False,deferred=True,reason='snapshot unread'))
        self.assertEqual(result['direct'],dict(read=False,deferred=True,reason='snapshot unread',adopted=0,removed=0))
        self.assertEqual(got['stderr'],b'')


RUN='a'*32
EPOCH=dict(bootId='01234567-89ab-cdef-0123-456789abcdef',pid=123,startTicks='456')


def attribution_fixture():
    logs={kind:[] for kind in PHASES}
    def span(kind,ident,start,end,parent=None,instance='',ordinal=0,children=()):
        row=dict(schema=2,runId=RUN,kind=kind,stage='enter',sequence=1,callSequence=1,id=ident,
            parentPassId='pass-1' if parent else None,parentSpanId=parent,ordinal=ordinal,instanceId=instance,**EPOCH,
            startedMs=start,finishedMs=start,totalMs=0,userTicks=0,systemTicks=0,read=None,outcome='pending',children=[],phases=[],timings=None,timingsComplete=False,
            cpuUserTicks=0,cpuSystemTicks=0,startedUserTicks=0,startedSystemTicks=0)
        final={**copy.deepcopy(row),'stage':'exit','sequence':2,'finishedMs':end,'totalMs':end-start,'read':True,'outcome':'ok','children':list(children)}
        if kind=='pass':
            final['timings']={name:0 for name in ('configMs','dumpMs','classifyMs','localMs','instancesMs','directMs','totalMs')};final['timingsComplete']=True
        size=(end-start)/len(PHASES[kind]);at=start
        for name in PHASES[kind]:
            to=at+size;final['phases'].append(dict(phase=name,startedMs=at,finishedMs=min(to,end),userTicks=0,systemTicks=0));at=to
        logs[kind]=[row,final]
    span('pass','pass-1',10,90,children=('pass-1-context-1','pass-1-instance-1'))
    span('context','pass-1-context-1',20,30,'pass-1',ordinal=1)
    span('instance','pass-1-instance-1',40,80,'pass-1','rig_multi1',1,('pass-1-instance-1-adopt-1',))
    span('adopt','pass-1-instance-1-adopt-1',50,60,'pass-1-instance-1','rig_multi1',1)
    return logs


def encode_logs(logs):return {kind:b''.join(json.dumps(r,separators=(',',':')).encode()+b'\n' for r in rows) for kind,rows in logs.items()}


class AttributionJoinTests(unittest.TestCase):
    def proof(self,logs=None,**kwargs):return validate_attribution(encode_logs(attribution_fixture() if logs is None else logs),
        run_id=RUN,epoch=EPOCH,window=(0,100),**kwargs)

    def test_explicit_complete_parent_instance_adoption_join_is_diagnostic_only(self):
        value=self.proof();self.assertEqual(value['samples'],1);self.assertEqual(value['records'],8)
        self.assertFalse(value['acceptance']);self.assertFalse(value['performanceAccepted']);self.assertFalse(value['enduranceAccepted'])
        self.assertEqual(value['spans'][2]['instanceId'],'rig_multi1')

    def test_pending_unread_error_gap_restart_and_owner_drift_refuse(self):
        mutations=[lambda v:v['context'].pop(),lambda v:v['instance'][1].update(read=None),lambda v:v['adopt'][1].update(outcome='error'),
            lambda v:v['context'][1].update(sequence=3),lambda v:v['pass'][1].update(startTicks='457'),
            lambda v:v['adopt'][1].update(instanceId='rig_multi2'),lambda v:v['instance'][0].update(parentPassId='pass-2'),
            lambda v:v['pass'][1]['children'].pop(),lambda v:v['context'][1]['phases'].pop(),
            lambda v:v['instance'][1]['phases'][5].update(phase='refreshDevices')]
        for i,change in enumerate(mutations):
            value=attribution_fixture();change(value)
            with self.subTest(case=i),self.assertRaises(ValueError):self.proof(value)

    def test_crossing_pass_does_not_manufacture_a_sample(self):
        with self.assertRaisesRegex(ValueError,'no wholly'):validate_attribution(encode_logs(attribution_fixture()),run_id=RUN,epoch=EPOCH,window=(11,100))

    def test_orphan_overlap_and_wrong_parent_do_not_get_time_inferred(self):
        for kind in ('context','instance','adopt'):
            logs=attribution_fixture()
            for row in logs[kind]:row.update(parentPassId=None,parentSpanId=None)
            parent='instance' if kind=='adopt' else 'pass';logs[parent][1]['children'].remove(logs[kind][0]['id'])
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.proof(logs)

    def test_raw_caps_partial_json_duplicate_keys_and_nonfinite_refuse(self):
        raw=encode_logs(attribution_fixture())
        for changed in [raw['pass'][:-1],b'x'*(LOG_LIMIT+1),raw['pass'].replace(b'"schema":2',b'"schema":2,"schema":2',1),
                        raw['pass'].replace(b'"totalMs":0',b'"totalMs":1e999',1)]:
            with self.subTest(bytes=len(changed)),self.assertRaises((ValueError,json.JSONDecodeError)):
                validate_attribution({**raw,'pass':changed},run_id=RUN,epoch=EPOCH,window=(0,100))

    def test_bad_epoch_window_bool_and_run_refuse(self):
        for epoch,window,run in [(None,(0,100),RUN),({**EPOCH,'pid':True},(0,100),RUN),(EPOCH,None,RUN),
            (EPOCH,(0,False),RUN),(EPOCH,(0,100),'x')]:
            with self.subTest(epoch=epoch,window=window),self.assertRaises(ValueError):
                validate_attribution(encode_logs(attribution_fixture()),run_id=run,epoch=epoch,window=window)

    def test_two_passes_multiple_instances_and_adoptions_keep_explicit_ownership(self):
        logs=attribution_fixture()
        for kind in ('instance','adopt'):
            extra=copy.deepcopy(logs[kind])
            for row in extra:
                for key in ('id','parentSpanId'):
                    if row[key]:row[key]=row[key].replace('instance-1','instance-2')
                row['children']=[v.replace('instance-1','instance-2') for v in row['children']]
                row['instanceId']='rig_multi2';row['callSequence']=2;row['sequence']+=2
                if kind=='instance':row['ordinal']=2
                delta=35 if kind=='adopt' else 41
                for key in ('startedMs','finishedMs'):row[key]+=delta
                for phase in row['phases']:
                    phase['startedMs']+=delta;phase['finishedMs']+=delta
            logs[kind]+=extra
        # The second instance fits after the first, inside the same parent.
        logs['pass'][1]['children'].append('pass-1-instance-2')
        logs['pass'][1].update(finishedMs=130,totalMs=120)
        logs['instance'][2]['startedMs']=81
        for kind,rows in list(logs.items()):
            extra=copy.deepcopy(rows)
            for row in extra:
                for key in ('id','parentPassId','parentSpanId'):
                    if row[key]:row[key]=row[key].replace('pass-1','pass-2')
                row['children']=[v.replace('pass-1','pass-2') for v in row['children']]
                row['callSequence']+=len(rows)//2;row['sequence']+=len(rows)
                for key in ('startedMs','finishedMs'):row[key]+=200
                for phase in row['phases']:
                    phase['startedMs']+=200;phase['finishedMs']+=200
            logs[kind]+=extra
        result=validate_attribution(encode_logs(logs),run_id=RUN,epoch=EPOCH,window=(0,400),expected_instances=['rig_multi1','rig_multi2'])
        self.assertEqual(result['samples'],2);self.assertEqual(len(result['spans']),12)
        for kind in ('instance','adopt'):
            broken=copy.deepcopy(logs)
            for row in broken[kind][:2]:row['parentPassId']='pass-2'
            with self.subTest(kind=kind),self.assertRaises(ValueError):validate_attribution(encode_logs(broken),run_id=RUN,epoch=EPOCH,window=(0,400))

    def test_same_intervals_wrong_parent_and_unknown_reads_cannot_join(self):
        for mutate in [lambda v:v['adopt'][0].update(parentSpanId='pass-1'),
            lambda v:v['instance'][1].update(read=None,outcome='early-return'),
            lambda v:v['pass'][1].update(timings=None),
            lambda v:v['pass'][1].update(userTicks=True),
            lambda v:v['adopt'][1]['phases'][0].update(userTicks=1)]:
            logs=attribution_fixture();mutate(logs)
            with self.assertRaises(ValueError):self.proof(logs)
        with self.assertRaisesRegex(ValueError,'current instances'):
            validate_attribution(encode_logs(attribution_fixture()),run_id=RUN,epoch=EPOCH,window=(0,100),expected_instances=['wrong'])

    def test_outside_orphan_is_retained_and_same_time_does_not_attach(self):
        logs=attribution_fixture();orphan=copy.deepcopy(logs['adopt'])
        for row in orphan:
            row.update(id='orphan-adopt-2',parentPassId=None,parentSpanId=None,callSequence=2,ordinal=0)
            row['sequence']+=2;row['startedMs']+=100;row['finishedMs']+=100
            for phase in row['phases']:phase['startedMs']+=100;phase['finishedMs']+=100
        logs['adopt']+=orphan
        result=self.proof(logs);self.assertEqual(result['retainedLedger'],[{'id':'orphan-adopt-2','reason':'orphan'}])
        for row in logs['adopt'][2:]:
            row['startedMs']-=100;row['finishedMs']-=100
            for phase in row['phases']:phase['startedMs']-=100;phase['finishedMs']-=100
        with self.assertRaises(ValueError):self.proof(logs)

    def test_opt_in_generators_keep_tokens_out_of_product_context_and_guard_returns(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        for make,name in [(context,'pass.uc'),(instance,'reconcile.uc'),(adoption,'reconcile_adopt.uc')]:
            source=(root/name).read_text();value=make(source,'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN)
            self.assertIn('schema:2',value);self.assertNotIn('ctx.rig',value);self.assertNotIn('st.rig',value)
            with self.assertRaises(ValueError):make(value,'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN)
        self.assertIn("if (present === null) {\n\t\trigEnd",instance((root/'reconcile.uc').read_text(),'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN))


class AttributionNativeTests(unittest.TestCase):
    def args(self):
        if not os.environ.get('UCODE_BIN'):self.fail('actual retained ucode runtime required')
        root=pathlib.Path(__file__).parent.parent
        args=[os.environ['UCODE_BIN'],'-R','-S']
        if os.environ.get('UCODE_FS_DIR'):args+=['-L',os.environ['UCODE_FS_DIR']+'/*.so']
        for path in [root/'packages/ci/stubs/*.uc']+sorted((root/'packages').glob('*/files/usr/share/ucode')):
            args+=['-L',str(path) if str(path).endswith('*.uc') else str(path/'*.uc')]
        return args

    def test_full_three_generated_modules_compile_with_real_interpreter(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        with tempfile.TemporaryDirectory() as tmp:
            for make,name in [(context,'pass.uc'),(instance,'reconcile.uc'),(adoption,'reconcile_adopt.uc')]:
                with self.subTest(module=name):
                    out=pathlib.Path(tmp)/name;out.write_text(make((root/name).read_text(),'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN))
                    driver=pathlib.Path(tmp)/'driver.uc';driver.write_text("import * as m from '"+str(out)+"'; print('ready');")
                    got=bounded_command(self.args()+[str(driver)],timeout=15,stdout_cap=4096,stderr_cap=8192)
                    self.assertEqual(got['stdout'],b'ready');self.assertEqual(got['stderr'],b'')

    def test_full_generated_modules_execute_existing_business_probe_with_native_logs(self):
        """Existing product probe fakes router IO; proc/log IO is actual fs.so."""
        import time,shutil
        root=pathlib.Path(__file__).parent.parent
        remote=pathlib.Path('/tmp/bm-rig-transition-'+str(time.monotonic_ns()));remote.mkdir(mode=0o700)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp=pathlib.Path(tmp);fake=tmp/'fakes';shutil.copytree(root/'packages/ci/fakes',fake)
                shutil.copyfile(pathlib.Path(os.environ['UCODE_FS_DIR'])/'fs.so',fake/'nativefs.so')
                fs=(fake/'fs.uc').read_text()
                fs="import * as rigNative from 'nativefs';\nfunction rigPath(p){return p=='/proc/self/stat' || p=='/proc/sys/kernel/random/boot_id' || index(p,'"+str(remote)+"/')==0;};\n"+fs
                for signature,args in [('readfile(path, limit)','path'),('writefile(path, data, limit)','path,data'),
                    ('stat(path)','path'),('lstat(path)','path')]:
                    name=signature.split('(')[0];anchor='export function '+signature+' {'
                    self.assertEqual(fs.count(anchor),1)
                    fs=fs.replace(anchor,anchor+'\n if(rigPath(path))return rigNative.'+name+'('+args+');')
                fs=fs.replace('export function open(path, mode, perm) { return null; };',
                    'export function open(path, mode, perm) { return rigPath(path) ? rigNative.open(path,mode) : null; };')
                (fake/'fs.uc').write_text(fs)
                ctl=tmp/'bm/wanbind/ctl';ctl.mkdir(parents=True)
                original=root/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
                for make,name in [(context,'pass.uc'),(instance,'reconcile.uc'),(adoption,'reconcile_adopt.uc')]:
                    (ctl/name).write_text(make((original/name).read_text(),str(remote),attribution=True,run_id=RUN))
                args=[os.environ['UCODE_BIN'],'-R','-S','-L',str(tmp/'*.uc'),'-L',str(fake/'*.uc'),'-L',str(fake/'*.so')]
                for path in sorted((root/'packages').glob('*/files/usr/share/ucode')):args+=['-L',str(path/'*.uc')]
                args+=['-L',str(root/'packages/ci/stubs/*.uc')]
                evidence=pathlib.Path(tempfile.mkdtemp(prefix='bm-profile-business-evidence-'))
                try:
                    got=bounded_command(args+[str(root/'packages/ci/probes/wanbind-service.uc')],timeout=30,
                        stdout_cap=512*1024,stderr_cap=128*1024,out_dir=evidence,label='business-probe')
                except Exception as error:
                    error.add_note('retained local output: '+str(evidence))
                    for channel in ('stdout','stderr'):
                        file=evidence/('business-probe.'+channel)
                        if file.is_file():error.add_note(channel+' tail: '+repr(file.read_bytes()[-2048:]))
                    raise
                self.assertIn(b'bm-probe-ok',got['stdout']);self.assertNotIn(b'WRONG',got['stdout'])
                self.assertTrue(all(line.startswith(b'bm-agent: ') for line in got['stderr'].splitlines() if line))
                self.assertFalse((remote/'profile-error').exists());self.assertFalse((remote/'profile-full').exists())
                rows={kind:[json.loads(line) for line in (remote/(kind+'.jsonl')).read_bytes().splitlines()] for kind in PHASES}
                for kind,values in rows.items():
                    self.assertTrue(values,kind)
                    self.assertEqual(len(values)%2,0,kind)
                    for entry,terminal in zip(values[::2],values[1::2]):
                        self.assertEqual(entry['stage'],'enter');self.assertEqual(terminal['stage'],'exit')
                        self.assertEqual(entry['id'],terminal['id']);self.assertEqual(entry['pid'],terminal['pid'])
                passes=[r for r in rows['pass'] if r['stage']=='exit' and r['outcome']=='ok']
                self.assertTrue(passes)
                instances={r['id']:r for r in rows['instance'] if r['stage']=='exit'}
                adoptions={r['id']:r for r in rows['adopt'] if r['stage']=='exit'}
                complete=[p for p in passes if any(c in instances and instances[c]['children'] for c in p['children'])]
                self.assertTrue(complete)
                for parent in complete:
                    for ident in parent['children']:
                        if ident not in instances:continue
                        span=instances[ident];self.assertEqual(span['parentPassId'],parent['id'])
                        if span['outcome']=='ok':self.assertEqual([v['phase'] for v in span['phases']],PHASES['instance'])
                        for child in span['children']:
                            self.assertEqual(adoptions[child]['parentPassId'],parent['id'])
                            self.assertEqual(adoptions[child]['parentSpanId'],ident)
                epochs={(r['bootId'],r['pid'],r['startTicks']) for values in rows.values() for r in values}
                self.assertEqual(len(epochs),1)
        finally:shutil.rmtree(remote)

    def test_exact_generated_identity_deferrals_preserve_unread_and_proof_arguments(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl'
        decorated=instance((root/'reconcile.uc').read_text(),'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN)
        owned=adoption((root/'reconcile_adopt.uc').read_text(),'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN)
        preflight='let adoptionProof ='+decorated.split('let adoptionProof =',1)[1].split('\tst.lanCidr =',1)[0]
        call=next(line.strip() for line in decorated.splitlines() if line.strip().startswith('let taken ='))
        prefix=owned[owned.index('export function adopt('):owned.index('\tlet byTable = identity.byTable;')].replace('export function adopt(','function ownedAdopt(',1)
        code="""
let finished=[],proofs=[],marks=[],rigSpan={},st={instance:{id:'rig_one'}},present=[],pool=[],mine={},now=1,list=['WAN1'],lanCidr='10.9.0.1/24',ctx={};
function rigBegin(){return {};};function rigChild(){return {id:'child'};};
function rigMark(span,name){push(marks,name);};function rigEnd(span,read,outcome){push(finished,{read,outcome});};
function tableIdentity(st,present,pool,proof){
 if(proof.network.tag!='captured' || proof.effectiveWans[0]!='WAN1' || proof.lanCidr!=lanCidr)die('proof lost');
 push(proofs,proof.network.read);return {read:proof.network.read,reason:'snapshot unread',byTable:{}};
};
PREFIX return {adopted:0,removed:0,proof};};
let adoptCtl={tableIdentity,adopt:ownedAdopt};
function run(read){ctx.network={read,tag:'captured'};PREFLIGHT CALL return taken;};
let healthy=run(true),deferred=run(false),direct=ownedAdopt(st,present,pool,mine,now,{network:ctx.network,effectiveWans:list,lanCidr});
printf('%J',{healthyRead:healthy.proof.network.read,deferred,direct,finished,proofs,marks});
""".replace('PREFIX',prefix).replace('PREFLIGHT',preflight).replace('CALL',call)
        got=bounded_command(self.args()+['-e',code],timeout=10,stdout_cap=8192,stderr_cap=4096)
        row=json.loads(got['stdout']);self.assertTrue(row['healthyRead'])
        self.assertEqual(row['deferred'],dict(ok=False,read=False,deferred=True,reason='snapshot unread'))
        self.assertEqual(row['direct'],dict(read=False,deferred=True,reason='snapshot unread',adopted=0,removed=0))
        self.assertEqual(row['finished'],[dict(read=False,outcome='unread')]*2);self.assertEqual(row['proofs'],[True,True,False,False])
        self.assertEqual(row['marks'],['before-tableIdentity','tableIdentity']*4)

    def test_exact_helper_local_tokens_actual_epoch_full_writes_and_cap(self):
        import time,shutil
        remote=pathlib.Path('/tmp/bm-rig-transition-'+str(time.monotonic_ns()));remote.mkdir(mode=0o700)
        try:
            helper=attribution_helper(str(remote),RUN)
            code=helper+"""
let parent=rigBegin('pass',null,'',0),child=rigBegin('context',rigChild(parent,'context','',1),'',0);
rigEnd(child,true,'ok');rigEnd(parent,true,'ok');
printf('%J',rigCPU());
"""
            got=bounded_command(self.args()+['-e',code],timeout=10,stdout_cap=4096,stderr_cap=4096)
            epoch=json.loads(got['stdout']);rows=[json.loads(line) for line in (remote/'pass.jsonl').read_bytes().splitlines()]
            self.assertEqual(rows[0]['pid'],epoch['pid']);self.assertEqual(rows[0]['startTicks'],epoch['startTicks'])
            self.assertEqual(rows[1]['children'],['pass-1-context-1']);self.assertEqual(rows[1]['stage'],'exit')
            (remote/'pass.jsonl').write_bytes(b'\0'*(LOG_LIMIT-1))
            bounded_command(self.args()+['-e',helper+"rigStore('pass',{value:'overflow'});"],timeout=10,stdout_cap=4096,stderr_cap=4096)
            self.assertEqual((remote/'pass.jsonl').stat().st_size,LOG_LIMIT-1);self.assertTrue((remote/'profile-full').is_file())
        finally:shutil.rmtree(remote)

    def test_physical_exact_cap_and_terminal_reservation(self):
        import time,shutil
        remote=pathlib.Path('/tmp/bm-rig-transition-'+str(time.monotonic_ns()));remote.mkdir(mode=0o700)
        try:
            helper=attribution_helper(str(remote),RUN);body=b'{ "value": "boundary" }\n'
            path=remote/'pass.jsonl';path.write_bytes(b'\0'*(LOG_LIMIT-len(body)))
            bounded_command(self.args()+['-e',helper+"rigStore('pass',{value:'boundary'});"],timeout=10,stdout_cap=4096,stderr_cap=4096)
            self.assertEqual(path.stat().st_size,LOG_LIMIT);self.assertFalse((remote/'profile-full').exists())
            bounded_command(self.args()+['-e',helper+"rigStore('pass',{value:'boundary'});"],timeout=10,stdout_cap=4096,stderr_cap=4096)
            self.assertEqual(path.stat().st_size,LOG_LIMIT);self.assertTrue((remote/'profile-full').exists())
            (remote/'profile-full').unlink();path.write_bytes(b'\0'*(LOG_LIMIT-65536))
            bounded_command(self.args()+['-e',helper+"rigBegin('pass',null,'',0);"],timeout=10,stdout_cap=4096,stderr_cap=4096)
            self.assertEqual(path.stat().st_size,LOG_LIMIT-65536);self.assertTrue((remote/'profile-full').exists())
        finally:shutil.rmtree(remote)

    def test_generated_safety_expression_keeps_short_circuit_and_exact_brackets(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/reconcile.uc'
        value=instance(root.read_text(),'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN)
        block=value.split("rigMark(rigSpan,'before-safetyWrites');",1)[1].split("rigMark(rigSpan,'safetyWrites');",1)[0]
        code="""
let marks=[],calls=[],rigSpan={},st={instance:{lan:'LAN'}},lanCidr='10.1.1.1/24',list=[],scope=[],present=[];
let permit=false,wans={lanDevice:()=>{push(calls,'device');return 'eth0';}},rules={
 unreachableDefault:()=>{push(calls,'unreachable');return permit;},installCatchAll:()=>{push(calls,'catchall');return true;}};
function test(){BLOCK return safe;};
let refused=test();permit=true;let allowed=test();printf('%J',{refused,allowed,calls});
""".replace('BLOCK',block)
        got=bounded_command(self.args()+['-e',code],timeout=10,stdout_cap=4096,stderr_cap=4096)
        self.assertEqual(json.loads(got['stdout']),dict(refused=False,allowed=True,calls=['device','unreachable','device','unreachable','catchall']))

    def test_bounded_native_raw_reader_retains_bytes_and_refuses_metadata_or_size(self):
        import time,shutil
        remote=pathlib.Path('/tmp/bm-rig-transition-'+str(time.monotonic_ns()));remote.mkdir(mode=0o700)
        api=runpy.run_path(str(pathlib.Path(__file__).with_name('profile-daemon-vm.py')))
        try:
            with tempfile.TemporaryDirectory() as tmp:
                vm=types.SimpleNamespace(remote=str(remote),out=pathlib.Path(tmp))
                def run(label,command,data,**kwargs):
                    got=subprocess.run(self.args()+['-'],input=data,capture_output=True,timeout=10)
                    self.assertLessEqual(len(got.stdout),LOG_LIMIT)
                    return got
                vm.run=run;path=remote/'pass.jsonl';path.write_bytes(b'raw evidence\n');path.chmod(0o600)
                self.assertEqual(api['read_attribution_log'](vm,'pass'),b'raw evidence\n')
                self.assertEqual((vm.out/'pass.jsonl').read_bytes(),b'raw evidence\n')
                for mutation in ('oversize','symlink','hardlink'):
                    path.unlink();path.write_bytes(b'raw evidence\n');path.chmod(0o600)
                    if mutation=='oversize':path.write_bytes(b'x'*(LOG_LIMIT+1))
                    elif mutation=='symlink':path.unlink();path.symlink_to(remote/'absent')
                    else:os.link(path,remote/'linked')
                    with self.subTest(mutation=mutation),self.assertRaisesRegex(ValueError,'raw read refused'):
                        api['read_attribution_log'](vm,'pass')
                    self.assertEqual((vm.out/'pass.jsonl').read_bytes(),b'')
        finally:shutil.rmtree(remote)

    def test_native_log_reader_requires_actual_inode_and_refuses_closing_inode_only_drift(self):
        import time,shutil
        remote=pathlib.Path('/tmp/bm-rig-transition-'+str(time.monotonic_ns()));remote.mkdir(mode=0o700)
        api=runpy.run_path(str(pathlib.Path(__file__).with_name('profile-daemon-vm.py')))
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path=remote/'pass.jsonl';path.write_bytes(b'raw inode evidence\n');path.chmod(0o600)
                receipt=bounded_command(self.args()+['-e',"import {lstat} from 'fs';printf('%J',lstat(ARGV[0]));",'--',str(path)],
                    timeout=10,stdout_cap=4096,stderr_cap=4096)
                metadata=json.loads(receipt['stdout'])
                self.assertIs(type(metadata['inode']),int);self.assertGreater(metadata['inode'],0)
                self.assertEqual(metadata['inode'],path.stat().st_ino)
                self.assertNotIn('ino',metadata)
                vm=types.SimpleNamespace(remote=str(remote),out=pathlib.Path(tmp))
                for mutation in ('closing-inode','missing-inode'):
                    def run(label,command,data,**kwargs):
                        original=b"import { open,lstat } from 'fs';"
                        injected=("import {open,lstat as nativeLstat} from 'fs';let reads=0;"
                            "function lstat(p){let s=nativeLstat(p);reads++;"
                            +( "if(reads==2)s.inode++;" if mutation=='closing-inode' else "delete s.inode;" )
                            +"return s;}").encode()
                        self.assertEqual(data.count(original),1)
                        return subprocess.run(self.args()+['-'],input=data.replace(original,injected),capture_output=True,timeout=10)
                    vm.run=run
                    with self.subTest(mutation=mutation),self.assertRaisesRegex(ValueError,'raw read refused'):
                        api['read_attribution_log'](vm,'pass')
                    # The closing-only swap retains the raw bytes before refusing identity drift.
                    self.assertEqual((vm.out/'pass.jsonl').read_bytes(),b'raw inode evidence\n' if mutation=='closing-inode' else b'')
        finally:shutil.rmtree(remote)

    def test_exact_unbraced_product_guard_remains_conditional_after_instrumentation(self):
        root=pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/reconcile.uc'
        value=instance(root.read_text(),'/tmp/bm-rig-transition-1',attribution=True,run_id=RUN)
        begin=value.index('\tif (present === null)',value.index('export function run('));end=value.index('\n\tlet lanCidr',begin)
        body=value[begin:end]
        code="let calls=[];function rigEnd(span,read,outcome){push(calls,outcome);};let rigSpan={};function test(present){"+body+"return {ok:true};};printf('%J',{missing:test(null),valid:test([]),calls});"
        got=bounded_command(self.args()+['-e',code],timeout=10,stdout_cap=4096,stderr_cap=4096)
        row=json.loads(got['stdout']);self.assertFalse(row['missing']['ok']);self.assertTrue(row['valid']['ok']);self.assertEqual(row['calls'],['early-return'])




class PPPPhaseGeneratorTests(unittest.TestCase):
    def source(self):
        return (pathlib.Path(__file__).parent.parent/'packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/live.uc').read_text()

    def test_exact_anchors_opt_in_and_original_business_call_order(self):
        from daemon_profile import ppp_pass
        original=self.source();value=ppp_pass(original,'/tmp/bm-rig-transition-1',RUN)
        self.assertEqual(value.count('function runPass(pppSpan)'),1)
        calls=['if (configStale())','pools.carrierMacOf(st.pool.carrier, null)','meter(now);','watchdog(now);','traceSessions(st);']
        body=value.split('function runPass(pppSpan)',1)[1].split('export function pass()',1)[0]
        self.assertEqual([body.index(c) for c in calls],sorted(body.index(c) for c in calls))
        self.assertIn('let pppEnded=millis();\n\tlet pppOutcome=',value)
        self.assertIn('totals.record(state.passTotals, started, pppEnded, pppOutcome);',value)
        for source,path,run in [(value,'/tmp/bm-rig-transition-1',RUN),(original,'/etc/profile',RUN),
                (original,'/tmp/bm-rig-transition-1','bad'),(original.replace('meter(now);','meterOther(now);'),'/tmp/bm-rig-transition-1',RUN)]:
            with self.subTest(path=path,run=run),self.assertRaises(ValueError):ppp_pass(source,path,run)
        for call in calls:
            for mutation,source in [('missing',original.replace(call,'')),
                    ('duplicate',original.replace(call,call+call))]:
                with self.subTest(call=call,mutation=mutation),self.assertRaises(ValueError):
                    ppp_pass(source,'/tmp/bm-rig-transition-1',RUN)
        source=original.replace('meter(now);','PPP_SWAP;').replace('watchdog(now);','meter(now);').replace('PPP_SWAP;','watchdog(now);')
        with self.assertRaises(ValueError):ppp_pass(source,'/tmp/bm-rig-transition-1',RUN)


@unittest.skipUnless(os.name=='posix' and os.environ.get('UCODE_BIN') and os.environ.get('UCODE_FS_DIR'),
    'real POSIX ucode/fs supplied by check-local-tests.mjs')
class PPPPhaseNativeTests(unittest.TestCase):
    def args(self):
        return AttributionNativeTests.args(self)

    def command(self,argv,**limits):
        # Keep existing owned bounded child cleanup and preserve its capped
        # native stderr on refusal, instead of hiding the compiler/runtime cause.
        with tempfile.TemporaryDirectory(prefix='bm-ppp-native-command-') as logs:
            try:return bounded_command(argv,out_dir=logs,label='native',**limits)
            except Exception as error:
                path=pathlib.Path(logs)/'native.stderr'
                if path.is_file():error.add_note('native stderr: '+path.read_bytes()[:8192].decode('utf-8','replace'))
                raise

    def native(self,action,*,prefill=None,validate=True):
        import time,shutil
        from daemon_profile import ppp_pass,validate_ppp_attribution
        root=pathlib.Path(__file__).parent.parent
        remote=pathlib.Path('/tmp/bm-rig-transition-'+str(time.monotonic_ns()));remote.mkdir(mode=0o700)
        try:
            path=remote/'ppp.jsonl'
            path.write_bytes(b'' if prefill is None else prefill);path.chmod(0o600)
            source=(root/'packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/live.uc').read_text()
            generated=ppp_pass(source,str(remote),RUN)
            # Execute exact generated helper/runPass/pass and shipped totals with
            # controlled router inputs; clocks, proc, logs and delays are real.
            helper=generated[generated.index('import { millis as rigClock }'):generated.index('function runPass(pppSpan)')]
            body=generated[generated.index('function runPass(pppSpan)'):generated.index('// Timers.')]
            body=body.replace('export function pass()','function pass()',1)
            prelude=r"""
import * as totals from 'bm.lib.pass_totals';
import { millis } from 'bm.lib.clock';
let state={pass:{configMs:0,dumpMs:0,counterMs:0,watchdogMs:0,totalMs:0,dumpEntries:0,configReads:0},
 passTotals:totals.create(7),ticks:0,lastPassMs:0,folded:0,complete:true};
let delayed='',delayMs=0,fail='',nested=false,inNested=false,invokeNested=null,events=[],st={carrierMac:'',pool:{carrier:'eth0'}};
function phase(name){
 push(events,name);
 if(delayed==name){let end=millis()+delayMs;while(millis()<end){};}
 if(fail==name)die('injected-'+name);
}
function each(){return [st];};function configStale(){phase('configCarrier');return false;};
let network={readState:()=>null,stateOf:()=>null};function observeWritten(st,value){};
let pools={carrierMacOf:()=> '02:00:00:00:00:01'};
function meter(now){phase('meter');if(nested && !inNested){inNested=true;invokeNested();inNested=false;}};
function watchdog(now){phase('watchdog');};function traceSessions(value){phase('traceTail');};
function configurationRead(){return true;};
"""
            got=self.command(self.args()+['-e',prelude+helper+body+'invokeNested=pass;'+action+
                "printf('%J',{epoch:rigCPU(),events,ticks:state.ticks});"],timeout=15,stdout_cap=65536,stderr_cap=8192)
            self.assertEqual(got['stderr'],b'');receipt=json.loads(got['stdout']);cpu=receipt['epoch']
            raw=path.read_bytes();markers={p.name:p.read_bytes() for p in remote.iterdir() if p.name!='ppp.jsonl'}
            epoch={k:cpu[k] for k in ('bootId','pid','startTicks')}
            rows=[json.loads(x) for x in raw.splitlines()] if prefill is None else []
            report=validate_ppp_attribution(raw,run_id=RUN,epoch=epoch,
                window=(min(r['startedMs'] for r in rows),max(r['finishedMs'] for r in rows))) if rows and validate else None
            return raw,receipt,report,markers
        finally:shutil.rmtree(remote)

    def test_real_generated_module_compiles_before_any_switch(self):
        from daemon_profile import ppp_pass
        root=pathlib.Path(__file__).parent.parent
        source=(root/'packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/live.uc').read_text()
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/'ppp.uc';path.write_text(ppp_pass(source,'/tmp/bm-rig-transition-1',RUN))
            driver=pathlib.Path(tmp)/'driver.uc'
            driver.write_text("import * as candidate from '"+str(path)+"';print('ppp-profile-module-ready');")
            got=self.command(self.args()+[str(driver)],timeout=15,stdout_cap=4096,stderr_cap=8192)
            self.assertEqual(got['stdout'],b'ppp-profile-module-ready');self.assertEqual(got['stderr'],b'')

    def test_real_delayed_meter_and_trace_tail_overrun_retain_every_call(self):
        raw,receipt,report,markers=self.native("delayed='meter';delayMs=80;pass();delayed='traceTail';delayMs=3050;pass();delayed='';pass();")
        self.assertEqual(markers,{})
        self.assertEqual(report['samples'],3);self.assertEqual(len(report['overBudget']),1)
        first=report['calls'][0];slow=report['calls'][1]
        self.assertGreaterEqual(next(p for p in first['phases'] if p['phase']=='meter')['finishedMs']-
            next(p for p in first['phases'] if p['phase']=='meter')['startedMs'],80)
        tail=next(p for p in slow['phases'] if p['phase']=='traceTail')
        self.assertGreaterEqual(tail['finishedMs']-tail['startedMs'],3050)
        self.assertLess(report['calls'][2]['totalMs'],3000)
        self.assertEqual(slow['passTotals']['attempts'],2);self.assertEqual(slow['passTotals']['overBudget'],1)
        self.assertEqual(report['calls'][2]['passTotals']['attempts'],3)
        self.assertFalse(report['performanceAccepted']);self.assertIn('CLK_TCK not inferred',report['cpuUnit'])

    def test_real_error_terminal_retains_partial_stage_and_later_success(self):
        raw,receipt,report,markers=self.native("delayed='meter';delayMs=1;fail='watchdog';try{pass();}catch(e){}fail='';pass();")
        self.assertEqual(markers,{});self.assertEqual(len(report['failedCalls']),1)
        error=report['failedCalls'][0]
        self.assertEqual([p['phase'] for p in error['phases']],['configCarrier','meter','watchdog'])
        self.assertEqual(error['outcome'],'error');self.assertIsNone(error['read']);self.assertFalse(error['timingsComplete'])
        self.assertEqual(error['errorMessage'],'injected-watchdog')
        self.assertEqual(error['passTotals']['errors'],1);self.assertEqual(report['calls'][-1]['passTotals']['completed'],1)
        self.assertEqual(report['allClosedCalls'],2)
        rows=[json.loads(line) for line in raw.splitlines()]
        window=(min(row['startedMs'] for row in rows),max(row['finishedMs'] for row in rows))
        self.assertGreater(window[1],window[0],'real delayed meter gives a positive observed millisecond window')
        from daemon_profile import validate_ppp_attribution
        epoch={key:receipt['epoch'][key] for key in ('bootId','pid','startTicks')}
        with self.assertRaisesRegex(ValueError,'PPP profile input/epoch/window unread'):
            validate_ppp_attribution(raw,run_id=RUN,epoch=epoch,window=(window[0],window[0]))

    def test_real_reentrant_passes_keep_distinct_nested_tokens_and_counters(self):
        raw,receipt,report,markers=self.native("delayed='meter';delayMs=1;nested=true;pass();")
        self.assertEqual(markers,{});rows=[json.loads(line) for line in raw.splitlines()]
        window=(min(row['startedMs'] for row in rows),max(row['finishedMs'] for row in rows))
        self.assertGreater(window[1],window[0],'real delayed meter gives a positive observed reentrant millisecond window')
        self.assertEqual([(r['id'],r['stage']) for r in rows],[('ppp-1','enter'),('ppp-2','enter'),('ppp-2','exit'),('ppp-1','exit')])
        inner,outer=report['calls'];self.assertEqual(inner['parentId'],outer['id']);self.assertIsNone(outer['parentId'])
        self.assertGreaterEqual(outer['totalMs'],inner['totalMs']);self.assertEqual(outer['passTotals']['attempts'],2)
        self.assertEqual(outer['ticks'],2);self.assertTrue(report['nestedDurationsInclusive'])

    def test_real_log_overflow_refuses_entry_and_retains_unqualified_terminal(self):
        from daemon_profile import validate_ppp_attribution
        raw,receipt,report,markers=self.native('pass();',prefill=b'\0'*(LOG_LIMIT-65536))
        self.assertGreater(len(raw),LOG_LIMIT-65536);self.assertLessEqual(len(raw),LOG_LIMIT)
        self.assertEqual(raw[:LOG_LIMIT-65536],b'\0'*(LOG_LIMIT-65536))
        self.assertEqual(json.loads(raw[LOG_LIMIT-65536:])['stage'],'exit')
        self.assertIn('profile-full',markers);self.assertIsNone(report)
        with self.assertRaises(ValueError):validate_ppp_attribution(raw,run_id=RUN,
            epoch={k:receipt['epoch'][k] for k in ('bootId','pid','startTicks')},window=(1,2))

    def test_actual_native_rows_refuse_epoch_missing_terminal_duplicate_keys_and_phase_drift(self):
        from daemon_profile import validate_ppp_attribution
        raw,receipt,report,markers=self.native("delayed='meter';delayMs=2;pass();")
        rows=[json.loads(x) for x in raw.splitlines()];epoch={k:receipt['epoch'][k] for k in ('bootId','pid','startTicks')}
        window=(rows[0]['startedMs'],rows[-1]['finishedMs'])
        self.assertGreater(window[1],window[0],'real delayed pass provides a positive observed millisecond window')
        for mutation in ('epoch','missing','phase','cpu','generation','duplicate','partial','bool-call'):
            changed=copy.deepcopy(rows)
            if mutation=='epoch':changed[-1]['startTicks']=str(int(epoch['startTicks'])+1)
            elif mutation=='missing':changed.pop()
            elif mutation=='phase':changed[-1]['phases'][1]['phase']='watchdog'
            elif mutation=='cpu':changed[-1]['userTicks']+=1
            elif mutation=='generation':changed[-1]['passTotals']['generation']+=1
            elif mutation=='bool-call':changed[-1]['callSequence']=True
            data=b''.join((json.dumps(r)+'\n').encode() for r in changed)
            if mutation=='duplicate':data=data.replace(b'"schema": 3',b'"schema": 3, "schema": 3',1)
            if mutation=='partial':data=data[:-1]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):validate_ppp_attribution(data,run_id=RUN,epoch=epoch,window=window)
        # The initial snapshot may contain prior real passes. Chronological
        # entries cannot add counters; each (also nested) exit adds one only.
        baseline=copy.deepcopy(rows)
        for row in baseline:
            totals=row['passTotals']
            for key in ('attempts','completed','samples'):totals[key]+=10
            totals['histogram']['0']=totals['histogram'].get('0',0)+10
            totals['read']=True
            if totals['maxMs'] is None:totals['maxMs']=0
        data=b''.join((json.dumps(r)+'\n').encode() for r in baseline)
        self.assertEqual(validate_ppp_attribution(data,run_id=RUN,epoch=epoch,window=window)['allClosedCalls'],1)
        raw2,receipt2,report2,markers2=self.native("delayed='meter';delayMs=2;pass();pass();")
        rows2=[json.loads(x) for x in raw2.splitlines()]
        epoch2={k:receipt2['epoch'][k] for k in ('bootId','pid','startTicks')}
        window2=(rows2[0]['startedMs'],rows2[-1]['finishedMs'])
        self.assertGreater(window2[1],window2[0],'both real delayed passes retain a positive observed window')
        self.assertEqual(report2['allClosedCalls'],2);self.assertEqual(markers2,{})
        for mutation in ('phantom-exit','phantom-entry','wrong-outcome','scalar-total','wrong-bucket','wrong-max'):
            changed=copy.deepcopy(rows2)
            selected=[changed[-1]] if mutation!='phantom-entry' else changed[2:]
            for row in selected:
                totals=row['passTotals']
                if mutation=='wrong-outcome':
                    totals['completed']-=1;totals['unread']+=1
                elif mutation=='scalar-total':totals['totalMs']+=9000
                elif mutation=='wrong-max':totals['maxMs']+=1
                elif mutation=='wrong-bucket':
                    previous=changed[-2]['passTotals']['histogram']
                    bucket=next(k for k,count in totals['histogram'].items() if count>previous.get(k,0))
                    totals['histogram'][bucket]-=1
                    if totals['histogram'][bucket]==0:del totals['histogram'][bucket]
                    other=str((int(bucket)+1)%3001)
                    totals['histogram'][other]=totals['histogram'].get(other,0)+1
                else:
                    for key in ('attempts','completed','samples'):totals[key]+=1
                    bucket=next(iter(totals['histogram']))
                    totals['histogram'][bucket]+=1
            data=b''.join((json.dumps(r)+'\n').encode() for r in changed)
            with self.subTest(counterMutation=mutation),self.assertRaises(ValueError):
                validate_ppp_attribution(data,run_id=RUN,epoch=epoch2,window=window2)

    def test_real_native_epoch_guard_refuses_terminal_after_span_epoch_change(self):
        from daemon_profile import validate_ppp_attribution
        raw,receipt,report,markers=self.native("let span=pppBegin();span.cpu.startTicks='0';let refused=false;try{pppEnd(span,'ok');}catch(e){refused=true;}if(!refused)die('epoch accepted');",validate=False)
        rows=[json.loads(line) for line in raw.splitlines()]
        self.assertEqual([r['stage'] for r in rows],['enter']);self.assertIsNone(report)
        epoch={k:receipt['epoch'][k] for k in ('bootId','pid','startTicks')}
        with self.assertRaisesRegex(ValueError,'incomplete'):validate_ppp_attribution(raw,run_id=RUN,epoch=epoch,
            window=(rows[0]['startedMs'],rows[0]['finishedMs']+1))


if __name__=='__main__':unittest.main()
