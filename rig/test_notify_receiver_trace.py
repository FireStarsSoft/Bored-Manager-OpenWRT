"""Exact generated functions and real ucode; local fixtures never prove VM delivery."""
import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import notify_receiver_trace as h
from test_sticky_trace import command

ROOT=Path(__file__).resolve().parents[1]
RUN='a'*32
PINS=dict(base='b'*64,variant='c'*64,template='d'*64)
GEN=dict(bootId='11111111-2222-3333-4444-555555555555',pid=321,startTicks='123',role='pppoe',argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/pppoed.uc',''])

def encoded(value):return (json.dumps(value,separators=(',',':'),allow_nan=False)+'\n').encode()

def fixture():
    source=dict(type='interface.update',data=dict(interface='r5101'),info=dict(object=dict(id=123)))
    normalized=dict(name='r5101',up=True); event=dict(event='update',iface=normalized)
    rows=[dict(kind='header',schema=1,runId=RUN,pins=PINS,generation=GEN,clock='CLOCK_MONOTONIC',limits=h.LIMITS,mono=[100,0],scope='all actual callbacks; callback-to-fold only')]
    def row(stage,phase,call,parent,payload):
        rows.append(dict(kind='stage',sequence=len(rows),mono=[100,len(rows)],stage=stage,phase=phase,token=1,call=call,parent=parent,payload=payload))
    row('callback','enter',1,None,source);row('normalize','enter',2,1,source)
    row('normalize','accepted',2,1,normalized);row('ppp-fold','enter',3,2,event)
    row('ppp-observe','enter',4,3,normalized);row('ppp-observe','exit',4,3,dict(value=True))
    row('ppp-fold','exit',3,2,dict(value=True));row('normalize','exit',2,1,dict(value=None));row('callback','exit',1,None,dict(value=None))
    rows.append(dict(kind='footer',schema=1,runId=RUN,pins=PINS,generation=GEN,mono=[110,0],complete=True,attempted=9,stored=9,outstanding=0,errors=[]))
    raw=b''.join(map(encoded,rows))
    status=dict(schema=1,diagnostic=True,acceptance=False,runId=RUN,pins=PINS,generation=GEN,clock='CLOCK_MONOTONIC',limits=h.LIMITS,state='window-end',complete=True,beganMono=[100,0],endedMono=[110,0],attempted=9,stored=9,bytes=len(raw),outstanding=0,errors=[])
    return rows,status

class ReceiverParserTests(unittest.TestCase):
    def test_terminal_types_limits_and_fixed_status_schema_refuse_numeric_equivalents(self):
        changes=[lambda r,s:s.update(outstanding=False),lambda r,s:r[-1].update(outstanding=0.0),
            lambda r,s:s['limits'].update(seconds=10.0),lambda r,s:s.update(bytes=float(s['bytes'])),
            lambda r,s:s.update(attempted=9.0),lambda r,s:r[-1].update(stored=9.0),
            lambda r,s:s.update(diagnostic=1),lambda r,s:s.update(acceptance=0),
            lambda r,s:s.pop('diagnostic'),lambda r,s:s.update(unknown=0),
            lambda r,s:r[-1].update(unknown=0),lambda r,s:s.update(beganMono=[100.0,0])]
        for index,change in enumerate(changes):
            with self.subTest(case=index):
                rows,status=copy.deepcopy(fixture());status['limits']=copy.deepcopy(status['limits']);change(rows,status)
                raw=b''.join(map(encoded,rows))
                if index!=3:status['bytes']=len(raw)
                with self.assertRaises(ValueError):h.analyze(raw,encoded(status),RUN,PINS,GEN)

    def test_normalize_input_must_equal_exact_captured_callback_payload(self):
        for change in ('foreign','numeric-equivalent','missing'):
            with self.subTest(change=change):
                rows,status=copy.deepcopy(fixture());rows[2]['payload']=copy.deepcopy(rows[1]['payload'])
                if change=='foreign':rows[2]['payload']={'foreign':'x'}
                elif change=='numeric-equivalent':rows[2]['payload']['info']['object']['id']=123.0
                else:rows[2]['payload'].pop('info')
                raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
                with self.assertRaisesRegex(ValueError,'normalize parent/payload lineage'):h.analyze(raw,encoded(status),RUN,PINS,GEN)

    def test_actual_stage_lineage_counts_only_callback_to_fold_and_unknown_metrics_stay_null(self):
        rows,status=fixture();raw=b''.join(map(encoded,rows));before=copy.deepcopy(rows)
        proof=h.analyze(raw,encoded(status),RUN,PINS,GEN)
        self.assertEqual(proof['callbacks'],1);self.assertEqual(proof['linkedFoldExits'],2)
        self.assertEqual(proof['links'][0]['foldDurationNs'],1)
        self.assertTrue(all(v is None for v in proof['metrics'].values()))
        self.assertFalse(proof['measurementComplete']);self.assertEqual(rows,before)

    def test_source_generation_clock_census_short_window_and_cleanup_failure_refuse(self):
        changes=[lambda r,s:r[0].update(runId='f'*32),lambda r,s:s.update(complete=False),
            lambda r,s:s.update(errors=['write']),lambda r,s:s.update(outstanding=1),
            lambda r,s:r[-1].update(mono=[109,0]),lambda r,s:r[3].update(sequence=4),
            lambda r,s:r[3].update(mono=[99,0]),lambda r,s:r[2].update(mono=[100,0.5]),
            lambda r,s:r[0]['generation'].update(pid=True),lambda r,s:s.update(stored=True),
            lambda r,s:r[0]['limits'].update(seconds=10.0)]
        for change in changes:
            with self.subTest(change=change):
                rows,status=copy.deepcopy(fixture());change(rows,status)
                with self.assertRaises(ValueError):h.analyze(b''.join(map(encoded,rows)),encoded(status),RUN,PINS,GEN)

    def test_orphan_duplicate_gap_filtered_fold_and_wrong_normalized_identity_refuse(self):
        changes=[lambda r:r[4].update(parent=None),lambda r:r[5].update(call=7),
            lambda r:r[3].update(phase='filtered'),lambda r:r[4]['payload']['iface'].update(name='foreign'),
            lambda r:r[1]['payload']['info']['object'].update(id=True),lambda r:r[6].update(phase='enter'),
            lambda r:r[4].update(stage='wanbind-fold'),lambda r:r[1]['payload'].update(type='different')]
        for change in changes:
            with self.subTest(change=change):
                rows,status=copy.deepcopy(fixture());change(rows)
                raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
                with self.assertRaises(ValueError):h.analyze(raw,encoded(status),RUN,PINS,GEN)

    def test_malformed_duplicate_json_unterminated_and_cap_never_return_zero_metrics(self):
        rows,status=fixture();raw=b''.join(map(encoded,rows))
        for bad in (b'',raw[:-1],raw.replace(b'"schema":1',b'"schema":1,"schema":1',1),b'x'*(h.LIMITS['bytes']+1),raw.replace(b'true',b'NaN',1)):
            with self.subTest(size=len(bad)):
                with self.assertRaises(ValueError):h.analyze(bad,encoded(status),RUN,PINS,GEN)

class ReceiverGeneratorTests(unittest.TestCase):
    def publication_drift(self,phase,kind):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'frozen/source';source.mkdir(parents=True)
            for name in h.HOOKS:
                target=source/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(h.regular(ROOT/name))
            manifest=encoded(h.HOOKS);(source.parent/'source-hashes.json').write_bytes(manifest)
            tools=root/'tools/rig';tools.mkdir(parents=True)
            for name in ('notify_receiver_trace.py','notify-receiver-trace.uc.template','build-notify-receiver-trace.py'):
                (tools/name).write_bytes(h.regular(Path(h.__file__).with_name(name)))
            target={'source':source/next(iter(h.HOOKS)), 'manifest':source.parent/'source-hashes.json',
                'template':tools/'notify-receiver-trace.uc.template','helper':tools/'notify_receiver_trace.py',
                'cli':tools/'build-notify-receiver-trace.py','absence':source/h.HELPER}[kind]
            out=root/'generated';real_open=Path.open;trigger=out/('result.json' if phase=='result' else 'source/'+next(iter(h.HOOKS)))
            class MutatingPublication:
                def __init__(self,file):self.file=file
                def __enter__(self):return self.file.__enter__()
                def __exit__(self,*args):
                    answer=self.file.__exit__(*args)
                    target.parent.mkdir(parents=True,exist_ok=True)
                    with real_open(target,'ab') as changed:changed.write(b'\npublication drift\n')
                    return answer
            def intercepted(path,*args,**kwargs):
                file=real_open(path,*args,**kwargs)
                return MutatingPublication(file) if path==trigger and args and args[0] in ('x','xb') else file
            with patch.object(h,'__file__',str(tools/'notify_receiver_trace.py')),patch.object(Path,'open',intercepted):
                with self.assertRaisesRegex(ValueError,'closing'):
                    h.build(source,out,h.sha(manifest))
            failed=json.loads((out/'result.json').read_bytes())
            self.assertFalse(failed['complete']);self.assertFalse(failed['sourceUnchanged']);self.assertIn('closing',failed['error'])
            self.assertEqual((out/'unclosed-result.json').exists(),phase=='result')
            self.assertTrue((out/'source'/next(iter(h.HOOKS))).is_file())

    def test_source_and_tools_drift_during_body_publication_cannot_close(self):
        for kind in ('source','manifest','template','helper','cli','absence'):
            with self.subTest(kind=kind):self.publication_drift('body',kind)

    def test_source_and_tools_drift_during_result_publication_retains_failed_verdict(self):
        for kind in ('source','manifest','template','helper','cli','absence'):
            with self.subTest(kind=kind):self.publication_drift('result',kind)

    def test_exact_four_original_functions_and_only_owned_restore_paths(self):
        for name,digest in h.HOOKS.items():
            body=h.regular(ROOT/name);changed,steps=h.transform(name,body)
            self.assertEqual(h.sha(body),digest);self.assertTrue(changed.startswith(h.IMPORT.encode()))
            self.assertEqual(changed[len(h.IMPORT):],h.apply_patch(body,steps))
            self.assertNotIn(b'catch',b''.join(step['new'].encode() for step in steps if 'catch' not in step['old']))
        with self.assertRaises(ValueError):h.transform(next(iter(h.HOOKS)),b'foreign')

    def test_generator_new_output_source_closing_and_manifest_refusals(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)/'frozen';source=base/'source';source.mkdir(parents=True)
            for name in h.HOOKS:
                target=source/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(h.regular(ROOT/name))
            manifest=encoded(h.HOOKS);(base/'source-hashes.json').write_bytes(manifest)
            out=Path(directory)/'generated';result=h.build(source,out,h.sha(manifest))
            self.assertEqual(len(result['restoreAllowlist']),5);self.assertTrue(result['sourceUnchanged'])
            self.assertFalse(result['installed']);self.assertFalse(result['acceptance'])
            self.assertTrue(result['restoreAllowlist'][-1]['originalAbsent'])
            for name,row in result['outputs'].items():self.assertEqual(h.sha(h.regular(out/'source'/name)),row['sha256'])
            for bad_out,bad_sha in ((out,h.sha(manifest)),(source/'bad',h.sha(manifest)),(Path(directory)/'bad','f'*64)):
                with self.assertRaises(ValueError):h.build(source,bad_out,bad_sha)

    def test_manifest_same_name_source_body_and_helper_collision_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'source';source.mkdir();manifest=encoded(h.HOOKS)
            (source.parent/'source-hashes.json').write_bytes(manifest)
            for name in h.HOOKS:
                path=source/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(h.regular(ROOT/name))
            first=source/next(iter(h.HOOKS));first.write_bytes(first.read_bytes()+b'\n')
            with self.assertRaises(ValueError):h.build(source,Path(directory)/'changed',h.sha(manifest))
            first.write_bytes(h.regular(ROOT/next(iter(h.HOOKS))))
            helper=source/h.HELPER;helper.parent.mkdir(parents=True,exist_ok=True);helper.write_bytes(b'old')
            with self.assertRaises(ValueError):h.build(source,Path(directory)/'collision',h.sha(manifest))

    def test_sealed_run_root_binds_variant_and_preserves_default_generator(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'frozen/source';source.mkdir(parents=True);manifest=encoded(h.HOOKS)
            (source.parent/'source-hashes.json').write_bytes(manifest)
            for name in h.HOOKS:
                target=source/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(h.regular(ROOT/name))
            default=h.build(source,Path(directory)/'default',h.sha(manifest))
            one=h.build(source,Path(directory)/'one',h.sha(manifest),receiver_root='/tmp/bm-rig-transition-1234567890/notify-receiver')
            two=h.build(source,Path(directory)/'two',h.sha(manifest),receiver_root='/tmp/bm-rig-transition-1234567891/notify-receiver')
            self.assertIsNone(default['receiverRoot']);self.assertIn(b'const RECEIVER_ROOT = null;',h.regular(Path(directory)/'default/source'/h.HELPER))
            self.assertNotEqual(one['variantSha256'],two['variantSha256']);self.assertNotEqual(one['outputs'][h.HELPER]['sha256'],two['outputs'][h.HELPER]['sha256'])
            self.assertEqual({k:v for k,v in one['outputs'].items() if k!=h.HELPER},{k:v for k,v in default['outputs'].items() if k!=h.HELPER})
            for index,root in enumerate(('',True,'/tmp/bm-rig-transition-1/notify-receiver','/tmp/bm-rig-transition-1234567890/../notify-receiver','/tmp/bm-rig-transition-1234567890/notify-receiver/')):
                out=Path(directory)/('bad-'+str(index))
                with self.subTest(root=root),self.assertRaises(ValueError):h.build(source,out,h.sha(manifest),receiver_root=root)
                self.assertFalse(out.exists())

# No extra opt-in skip in the actual full POSIX gate; runtime missing is an error.
@unittest.skipUnless(os.name=='posix','real ucode receiver regressions are mandatory in full POSIX gate')
class ReceiverRealUcodeTests(unittest.TestCase):
    def test_exact_producer_root_selection_uses_sealed_constant_not_receiver_environment(self):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(runtime,'actual UCODE_BIN required')
        source=h.regular(Path(h.__file__).with_name('notify-receiver-trace.uc.template')).decode()
        first=" let root=RECEIVER_ROOT===null ? getenv('BM_NOTIFY_RECEIVER_ROOT') : RECEIVER_ROOT;"
        last=" die('receiver root');"
        self.assertEqual(source.count(first),1);start=source.index(first);end=source.index(last,start)+len(last);fragment=source[start:end]
        values=[dict(sealed=None,env=None,root=None),dict(sealed=None,env='/tmp/bm-rig-transition-123/notify-receiver',root='/tmp/bm-rig-transition-123/notify-receiver'),
            dict(sealed='/tmp/bm-rig-transition-1234567890/notify-receiver',env='/foreign',root='/tmp/bm-rig-transition-1234567890/notify-receiver')]
        for bad in ('/foreign','/tmp/bm-rig-transition-x/notify-receiver','/tmp/bm-rig-transition-123/../notify-receiver','/tmp/bm-rig-transition-123/notify-receiver/'):
            values.append(dict(sealed=bad,env='/tmp/bm-rig-transition-123/notify-receiver',refused=True))
        script='let rows='+json.dumps(values)+';let results=[];for(let row in rows){let RECEIVER_ROOT=row.sealed;let getenv=(key)=>row.env;function probe(){'+fragment+"\nreturn root;}try{push(results,{root:probe()});}catch(e){push(results,{refused:true});}}printf('%J\\n',results);"
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'actual-root.uc';path.write_text(script);code,out,error=command([runtime,str(path)])
        self.assertEqual(code,0,error[:4096]);self.assertFalse(error);actual=json.loads(out)
        self.assertEqual(actual,[{'refused':True} if row.get('refused') else {'root':row['root']} for row in values])

    def run_probe(self,extra='',fault='',role='pppoe',original=False,limits=None):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(runtime,'actual UCODE_BIN required')
        if os.environ.get('UCODE_SHA256'):self.assertEqual(h.sha(h.regular(runtime)),os.environ['UCODE_SHA256'])
        with tempfile.TemporaryDirectory() as directory:
            scratch=Path(directory);share=scratch/'share';(share/'bm').mkdir(parents=True)
            template=h.regular(Path(h.__file__).with_name('notify-receiver-trace.uc.template')).decode()
            for key,val in (('@BASE_SHA@',PINS['base']),('@VARIANT_SHA@',PINS['variant']),('@TEMPLATE_SHA@',PINS['template']),('@RECEIVER_ROOT@','null')):template=template.replace(key,val)
            (share/'bm/notify_receiver_trace.uc').write_text(template)
            values={}
            for name in h.HOOKS:
                body=h.regular(ROOT/name);values[name]=body if original else h.transform(name,body)[0]
            ubus=next(v for n,v in values.items() if n.endswith('/api/ubus.uc'))
            net=next(v for n,v in values.items() if n.endswith('/api/netifd.uc'))
            ppp=next(v for n,v in values.items() if n.endswith('/pppoe/ctl/live.uc'))
            wan=next(v for n,v in values.items() if n.endswith('/wanbind/ctl/wans.uc'))
            # Execute EXACT generated function bodies; only fake their dependencies.
            functions='function rawFactory(onNotify) {\n'+h.fragment(ubus,'\tlet notified = function(message) {','\n\t};')+'\nreturn notified; }\n'
            functions+='function normalizedFactory(cb) {\n'+h.fragment(net,'\tlet onNotify = function(message) {','\n\t};')+'\nreturn onNotify; }\n'
            functions+=h.fragment(ppp,'function foldOne(one, now) {','\n}')+'\n'
            functions+=h.fragment(ppp,'export function fold(event) {','\n};').replace('export function fold','function pppFold',1)+'\n'
            functions+=h.fragment(wan,'export function fold(event) {','\n};').replace('export function fold','function wanFold',1)+'\n'
            script="""
import * as receiverTrace from 'bm.notify_receiver_trace';
import * as netifd from 'bm.api.netifd';
let tick=0, seconds=100, lines=[], metas=[], actions=[], reject=false, metaReject=false, closeReject=false, drift=false;
let generation="""+json.dumps({**GEN,'role':role,'argv':['/usr/bin/ucode','-R','-S','/usr/share/bm/'+('pppoed.uc' if role=='pppoe' else 'wanbindd.uc'),'']})+""";
let io={runId:'"""+RUN+"""',generation:generation,clock:()=>[seconds,++tick],guard:()=>!drift,armed:()=>false,
 write:function(line){if(reject)return false;push(lines,line);return true;},
 status:function(meta){push(metas,json(sprintf('%J',meta)));return !metaReject;},close:()=>!closeReject};
let writer=receiverTrace.useProbe(io,"""+json.dumps(limits)+""");writer.arm();
let counts={notifies:0}, state={bySection:{r5101:{}},counts:{folds:0,notifies:0},folded:0,rejoin:{how:'ready'},store:{},onFold:null};
let sentinel={same:'reference'}, observeCalls=0;
let sessionsModel={observe:function(st,value,now){observeCalls++;push(actions,value);return sentinel;}};
let model={fold:function(st,one){push(actions,one);return sentinel;}};
function objectOr(v){return type(v)=='object'?v:{};}
function text(v){return type(v)=='string'?v:'';}
function number(v,fallback){return type(v) in ['int','double']?v:fallback;}
function lastErrorOf(one){return null;}
function entry(name){return null;}
function err(message){push(actions,{error:message});}
let normalise=netifd.normalise;
"""+functions+fault+"""
let result=null,raised=null;
let cb=function(event){result="""+('pppFold' if role=='pppoe' else 'wanFold')+"""(event);};
let raw=rawFactory(normalizedFactory(cb));
let payload={type:'interface.update',data:{interface:'r5101',up:true,pending:false,autostart:true,uptime:40,
 'ipv4-address':[{address:'203.0.113.1',mask:32}]},info:{object:{id:123}}};
try { raw(payload); } catch(e) { raised={type:e.type,message:e.message,text:''+e}; }
"""+extra+"""
seconds=110;writer.poll();
printf('%J\\n',{raw:join('',lines),status:writer.status(),actions:actions,resultSame:result===sentinel,observeCalls:observeCalls,payload:payload,raised:raised});
"""
            path=scratch/'probe.uc';path.write_text(script)
            argv=[runtime,'-R','-S','-L',str(share/'*.uc'),'-L',str(ROOT/'packages/ci/fakes/*.uc')]
            for package in ('bm-agent','bm-pppoe-pool','bm-wanbind'):argv+=['-L',str(ROOT/('packages/'+package+'/files/usr/share/ucode/*.uc'))]
            argv+=['-L',str(ROOT/'packages/ci/stubs/*.uc'),str(path)]
            code,out,error=command(argv);self.assertEqual(code,0,error[:4096]);self.assertFalse(error)
            value=json.loads(out);return value

    def test_generated_actual_ppp_and_wanbind_functions_preserve_actions_reference_and_exact_latency(self):
        for role in ('pppoe','wanbind'):
            with self.subTest(role=role):
                original=self.run_probe(role=role,original=True);variant=self.run_probe(role=role)
                self.assertEqual(variant['actions'],original['actions']);self.assertTrue(variant['resultSame'])
                self.assertEqual(variant['payload'],original['payload'])
                proof=h.analyze(variant['raw'].encode(),encoded(variant['status']),RUN,PINS,variant['status']['generation'])
                self.assertEqual(proof['callbacks'],1);self.assertGreater(proof['linkedFoldExits'],0)
                self.assertTrue(all(link['foldDurationNs']>0 for link in proof['links']))
                self.assertEqual(variant['observeCalls'],1 if role=='pppoe' else 0)

    def test_generated_filters_refusal_false_fold_and_nested_callback_tokens_are_explicit(self):
        extra="raw({type:'ignored',data:{},info:{object:{id:123}}}); raw({type:'interface.down',data:{},info:{object:{id:123}}}); raw({type:'interface.update',data:{interface:'foreign'},info:{object:{id:123}}});"
        value=self.run_probe(extra=extra)
        proof=h.analyze(value['raw'].encode(),encoded(value['status']),RUN,PINS,GEN)
        self.assertEqual(proof['callbacks'],4);self.assertEqual(proof['linkedFoldExits'],4)
        rows=[json.loads(v) for v in value['raw'].splitlines()]
        self.assertEqual({v['phase'] for v in rows if v.get('stage')=='normalize'},{'enter','exit','accepted','filtered','refused'})
        nested="let nestedDone=false;state.onFold=function(){if(!nestedDone){nestedDone=true;raw(payload);}};raw(payload);"
        bad=self.run_probe(extra=nested,role='wanbind');self.assertFalse(bad['status']['complete'])

    def test_actual_writer_identity_clock_sink_close_and_business_exception_never_change_business_result(self):
        faults=("reject=true;","metaReject=true;","drift=true;","closeReject=true;","seconds=99;", "sessionsModel.observe=function(){observeCalls++;die('original business exception');};")
        for fault in faults:
            with self.subTest(fault=fault):
                if 'business exception' in fault:
                    # Catch only OUTSIDE exact business functions, just as the caller would.
                    original=self.run_probe(fault=fault,original=True);value=self.run_probe(fault=fault)
                    self.assertEqual(value['raised']['message'],original['raised']['message'])
                    self.assertEqual(value['raised']['type'],original['raised']['type'])
                    self.assertIn('original business exception',value['raised']['text'])
                    self.assertFalse(value['status']['complete']);self.assertGreater(value['status']['outstanding'],0)
                    self.assertEqual(value['observeCalls'],original['observeCalls'])
                    with self.assertRaises(ValueError):h.analyze(value['raw'].encode(),encoded(value['status']),RUN,PINS,GEN)
                else:
                    value=self.run_probe(fault=fault)
                    self.assertFalse(value['status']['complete']);self.assertTrue(value['resultSame'])
                    with self.assertRaises(ValueError):h.analyze(value['raw'].encode(),encoded(value['status']),RUN,PINS,GEN)
        for limits in (dict(records=8),dict(bytes=500),dict(recordBytes=256)):
            with self.subTest(limits=limits):
                value=self.run_probe(limits=limits)
                self.assertFalse(value['status']['complete']);self.assertTrue(value['resultSame'])
                self.assertEqual(value['observeCalls'],1)
        oversized=self.run_probe(extra="let large='x';for(let n=0;n<17;n++)large+=large;payload.data.large=large;raw(payload);")
        self.assertGreater(len(oversized['payload']['data']['large']),h.LIMITS['recordBytes'])
        self.assertFalse(oversized['status']['complete']);self.assertTrue(oversized['resultSame'])
        self.assertEqual(oversized['observeCalls'],2)

    def test_actual_writer_stage_payloads_refuse_bool_number_and_int_float_substitutions(self):
        # Begin with complete traces emitted by the real writer and exact business bodies.
        # Only one captured stage payload changes; producer census and metadata stay pinned.
        for role in ('pppoe','wanbind'):
            value=self.run_probe(role=role)
            generation=value['status']['generation'];raw=value['raw'].encode()
            proof=h.analyze(raw,encoded(value['status']),RUN,PINS,generation)
            self.assertTrue(proof['collectionComplete']);self.assertFalse(proof['measurementComplete'])
            self.assertTrue(all(metric is None for metric in proof['metrics'].values()))
            stages=('ppp-fold','ppp-observe') if role=='pppoe' else ('wanbind-fold',)
            for stage in stages:
                for field in ('up','uptime'):
                    with self.subTest(role=role,stage=stage,field=field):
                        rows=[json.loads(line) for line in value['raw'].splitlines()]
                        entries=[row for row in rows if row.get('stage')==stage and row.get('phase')=='enter']
                        self.assertEqual(len(entries),1)
                        payload=entries[0]['payload'] if stage=='ppp-observe' else entries[0]['payload']['iface']
                        self.assertIs(payload['up'],True);self.assertIs(type(payload['uptime']),int)
                        self.assertGreater(payload['uptime'],0)
                        if field=='up':payload[field]=1
                        else:payload[field]=float(payload[field])
                        changed=b''.join(map(encoded,rows));status=copy.deepcopy(value['status']);status['bytes']=len(changed)
                        self.assertTrue(status['complete'])
                        reason='receiver observe parent/data' if stage=='ppp-observe' else 'receiver raw-normalized-fold lineage'
                        with self.assertRaisesRegex(ValueError,reason):h.analyze(changed,encoded(status),RUN,PINS,generation)

    def test_exact_owned_guard_and_prepared_timer_fragment_execute_not_just_compile(self):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(runtime,'actual UCODE_BIN required')
        source=h.regular(Path(h.__file__).with_name('notify-receiver-trace.uc.template')).decode()
        identity=h.fragment(source,'function identity(path,kind,mode,old) {','\n}')
        owned=h.fragment(source,'export function openOwned() {','\n};').replace('export function','function',1)
        make=h.fragment(source,'export function make(io, given) {','\n};').replace('export function','function',1)
        mono=h.fragment(source,'function mono(one) {','; }')
        elapsed=h.fragment(source,'function elapsed(a, b) {','; }')
        bounded=h.fragment(source,'function bounded(value) {','\n}')
        prepared=h.fragment(source,'export function prepare() {','\n};').replace('export function','function',1)
        script="const RECEIVER_ROOT=null;const PINS="+json.dumps(PINS)+";const LIMITS="+json.dumps(h.LIMITS)+";\n"+mono+'\n'+elapsed+'\n'+bounded+"""
function guarded(change) {
 let root='/tmp/bm-rig-transition-123/notify-receiver',boot='"""+GEN['bootId']+"""';
 let files={},stats={},sequence=1;
 function put(path,body,mode,kind) { files[path]=body;stats[path]={type:kind||'file',uid:0,mode:mode,nlink:1,inode:sequence++,dev:1}; }
 put('/tmp','',0o1777,'directory');put('/tmp/bm-rig-transition-123','',0o700,'directory');put(root,'',0o700,'directory');
 put(root+'/control.json',sprintf('%J',{schema:1,runId:'"""+RUN+"""',bootId:boot,baseSha256:PINS.base,variantSha256:PINS.variant,templateSha256:PINS.template}),0o600);
 files['/proc/sys/kernel/random/boot_id']=boot+'\\n';files['/proc/sys/kernel/hostname']='bm-scale-s500\\n';
 files['/proc/self/status']='Name:ucode\\nUid:\\t0\\t0\\t0\\t0\\n';
 files['/proc/self/stat']='321 (ucode) S '+join(' ',[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,123])+' 0\\n';
 files['/proc/self/cmdline']=join('\\x00',['/usr/bin/ucode','-R','-S','/usr/share/bm/pppoed.uc','']);
 let getenv=(key)=>root;
 let fs={lstat:path=>stats[path],readfile:(path,maximum)=>files[path]===null?null:substr(files[path],0,maximum),
  open:function(path,flags,mode){if(stats[path])return null;put(path,'',mode);return {write:function(v){files[path]+=v;return length(v);},flush:()=>true,close:()=>true};},
  rename:function(from,to){files[to]=files[from];stats[to]=stats[from];delete files[from];delete stats[from];return true;}};
 if(change=='root')stats[root].uid=1;
 if(change=='parent')stats['/tmp/bm-rig-transition-123'].type='link';
 if(change=='mode')stats[root+'/control.json'].mode=0o644;
 if(change=='owner')files['/proc/self/status']='\\nUid: 1 1 1 1\\n';
 if(change=='argv')files['/proc/self/cmdline']+='foreign';
 if(change=='boot')files['/proc/sys/kernel/random/boot_id']='bad';
 if(change=='source')files[root+'/control.json']=replace(files[root+'/control.json'],PINS.variant,'f'+substr(PINS.variant,1));
 if(change=='run')files[root+'/control.json']=replace(files[root+'/control.json'],'"""+RUN+"""','bad');
"""+identity+'\n'+owned+"""
 try {
  let io=openOwned();let guarded=io.guard(),clockValid=mono(io.clock());
  files[root+'/control.json']+=' ';let driftRefused=io.guard()===false;
  return {accepted:true,guarded:guarded,driftRefused:driftRefused,clockValid:clockValid};
 }catch(e){return {accepted:false};}
}
function timed(rearmFail,timerFail) {
 let writer=null,attempted=false,timer=null,cb=null,seconds=100,tick=0,lines=[];
 let loop={timer:function(ms,fn){cb=fn;return timerFail?null:{set:()=>!rearmFail};}};
 let io={runId:'"""+RUN+"""',generation:"""+json.dumps(GEN)+""",clock:()=>[seconds,++tick],guard:()=>true,armed:()=>true,
  write:function(line){push(lines,line);return true;},status:()=>true,close:()=>true};
 function openOwned(){return io;}
"""+make+'\n'+prepared+"""
 prepare();if(cb && !timerFail){cb();seconds=109;cb();seconds=110;cb();}
 return writer.status();
}
let guards=[];for(let change in ['valid','root','parent','mode','owner','argv','boot','source','run'])push(guards,guarded(change));
printf('%J\\n',{guards:guards,normal:timed(false,false),rearm:timed(true,false),timer:timed(false,true)});
"""
        with tempfile.TemporaryDirectory() as directory:
            file=Path(directory)/'guard-timer.uc';file.write_text(script)
            code,out,error=command([runtime,str(file)])
        self.assertEqual(code,0,error[:4096]);self.assertFalse(error);value=json.loads(out)
        self.assertEqual(value['guards'][0],dict(accepted=True,guarded=True,driftRefused=True,clockValid=True))
        self.assertTrue(all(row==dict(accepted=False) for row in value['guards'][1:]))
        self.assertTrue(value['normal']['complete']);self.assertEqual(value['normal']['state'],'window-end')
        self.assertFalse(value['rearm']['complete']);self.assertFalse(value['timer']['complete'])

if __name__=='__main__':unittest.main()
