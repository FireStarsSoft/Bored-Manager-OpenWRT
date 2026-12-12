"""Offline exact-source/real-ucode regressions; no bus, VM or peer access."""
import hashlib
import json
import os
import re
from pathlib import Path
import selectors
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import sticky_trace as h
import decision_session as ds

ROOT = Path(__file__).resolve().parents[1]


def template():
    raw = h.regular(ROOT / 'rig/sticky-trace.uc.template').decode()
    for token in ['@BASE_SHA@', '@PATCH_SHA@', '@TEMPLATE_SHA@']:
        raw = raw.replace(token, 'a' * 64)
    return raw


def command(argv):
    """Drain bounded pipes before allocating output; kill only this test child."""
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    collected = {child.stdout: bytearray(), child.stderr: bytearray()}
    try:
        with selectors.DefaultSelector() as poll:
            for pipe in collected:
                os.set_blocking(pipe.fileno(), False)
                poll.register(pipe, selectors.EVENT_READ)
            end = time.monotonic() + 10
            while poll.get_map():
                if time.monotonic() >= end:
                    raise RuntimeError('test child timeout')
                for key, _ in poll.select(.05):
                    data = os.read(key.fd, 16384)
                    if not data:
                        poll.unregister(key.fileobj)
                        continue
                    if sum(map(len, collected.values())) + len(data) > 2 * 1024 * 1024:
                        raise RuntimeError('test child output cap')
                    collected[key.fileobj].extend(data)
            code = child.wait(timeout=1)
            return code, bytes(collected[child.stdout]).decode(), bytes(collected[child.stderr]).decode()
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=1)
        child.stdout.close()
        child.stderr.close()


IO = """
let rows = [], statuses = [], tick = 100, reject = false, metaReject = false, closeReject = false;
let io = { generation: {bootId:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',pid:123,startTicks:'456',sourceClass:'offline-probe'},
 clock:()=>[tick,0],wall:()=>2000,write:function(line){if(reject) return false; push(rows,json(line)); return true;},
 status:function(meta){push(statuses,json(sprintf('%J',meta))); return !metaReject;},
 close:()=>!closeReject,stopRequested:()=>false };
"""

SCENARIOS = """
import {seed} from 'fs';
import * as rtnl from 'rtnl';
import * as engine from 'bm.wanbind.ctl.engine';
import * as reconcile from 'bm.wanbind.ctl.reconcile';
import * as adopt from 'bm.wanbind.ctl.reconcile_adopt';
import * as model from 'bm.wanbind.model.wans';
const A='aa:bb:cc:00:00:01', B='aa:bb:cc:00:00:02';
let serial=0, actions=[];
function facts(age) {
 let st=model.store();
 model.setList(st,[{name:'lan',proto:'static',device:'br-lan',up:true,pending:false,ipv4:{addr:'10.9.0.1',mask:24},uptime:900,table:null,errorCode:''},
  {name:'WAN1',proto:'pppoe',device:'eth1.10',up:true,pending:false,ipv4:{addr:'203.0.113.10',mask:32},uptime:900,table:10010,errorCode:''},
  {name:'WAN2',proto:'pppoe',device:'eth1.11',up:true,pending:false,ipv4:{addr:'203.0.113.11',mask:32},uptime:age,table:10011,errorCode:''}],'fixture');
 model.setComplete(st,true); return st;
}
function state(f) {
 let id='traceprobe'+(++serial), sticky={}; sticky[A]='WAN2';
 seed('/etc/bm/state/wanbind-'+id+'.json',sprintf('%J',{schema:1,sticky:sticky,assignedAt:{},held:{}}));
 let st=engine.create({id:id,lan:'lan',carrier:'eth1',enabled:true,sticky:true,remap:true,clientsPerWan:1,
  wanWarnUptime:5,wanErrorGrace:20,releaseGrace:120,rangeFrom:'',rangeTo:'',rulePrefBase:20000,catchAllPref:30000,catchAllTable:253});
 rtnl.setRules([]); rtnl.setRulesReadable(true);
 reconcile.run(st,{facts:f,present:[],leases:{},reserved:{},reservedWans:{},now:1000}); return st;
}
function lease(st,mac,ip){return reconcile.lease(st,{action:'add',mac:mac,ip:ip,host:'x'},{now:2000});}
function save(label,st,result){push(actions,json(sprintf('%J',{label:label,result:result,sticky:st.sticky[A],device:st.devices[A],
 rules:rtnl.kernelRules(),assigns:st.assigns,releases:st.releases,reason:st.lastReason,refresh:st.allocationRefresh})));}
let f=facts(0), st=state(f);save('young',st,lease(st,A,'10.9.0.11'));
f=facts(20);st=state(f);engine.seen(st,B,'10.9.0.12','',1).prefer='WAN2';lease(st,B,'10.9.0.12');save('full',st,lease(st,A,'10.9.0.11'));
f=facts(20);st=state(f);model.setComplete(f,false);save('unknown',st,lease(st,A,'10.9.0.11'));
f=facts(0);st=state(f);model.fold(f,{...model.entry(f,'WAN1'),up:false});save('stale',st,lease(st,A,'10.9.0.11'));
f=facts(20);st=state(f);lease(st,A,'10.9.0.11');model.fold(f,{...model.entry(f,'WAN2'),up:false});
adopt.errorTimers(st,f.list,1000);save('remap19',st,adopt.remap(st,f.list,1019));
save('remap20',st,adopt.remap(st,f.list,1020));save('rebind',st,engine.bind(st,A,st.tables,{now:1020,avoid:'WAN2'}));
f=facts(20);st=state(f);engine.seen(st,A,'10.9.0.11','',1);
save('adopt',st,adopt.adopt(st,[{pref:20000,cidr:'10.9.0.11/32',table:10010}],f.list,{},2000));
"""


class BuilderTests(unittest.TestCase):
    def fixture(self, root):
        base = root / 'base'; base.mkdir()
        hashes = {}
        for index in range(5):
            name = 'fixture/' + str(index)
            target = base / 'source' / name; target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(b'x'); hashes[name] = h.sha(b'x')
        for name in h.HOOK_HASHES:
            target = base / 'source' / name; target.parent.mkdir(parents=True,exist_ok=True)
            data = h.regular(ROOT / name); target.write_bytes(data); hashes[name] = h.sha(data)
        raw = (json.dumps(hashes,indent=2)+'\n').encode(); (base/'source-hashes.json').write_bytes(raw)
        report = json.dumps({'schema':1,'complete':True,'manifestSha256':h.sha(raw),'files':len(hashes)}).encode()
        (base/'result.json').write_bytes(report)
        return base, h.sha(raw), h.sha(report)

    def test_successful_private_variant_exact_four_file_delta(self):
        with tempfile.TemporaryDirectory(prefix='bm-trace-build-') as directory:
            root = Path(directory); base, manifest, report = self.fixture(root)
            result = h.build(base,root/'new',manifest,report)
            self.assertTrue(result['complete'],result.get('error'))
            self.assertTrue(result['sourceUnchanged'])
            self.assertEqual(result['files'],9)
            self.assertEqual(set(result['delta']), set(h.HOOK_HASHES)|{h.HELPER})
            self.assertFalse(result['installed']); self.assertFalse(result['acceptance'])
            self.assertEqual(h.sha((root/'new/source-hashes.json').read_bytes()),result['manifestSha256'])
            original = json.loads((base/'source-hashes.json').read_bytes())
            variant = json.loads((root/'new/source-hashes.json').read_bytes())
            for name in set(original)-set(h.HOOK_HASHES): self.assertEqual(variant[name],original[name])

    def test_checksum_cap_and_mid_copy_drift_remain_incomplete(self):
        with tempfile.TemporaryDirectory(prefix='bm-trace-failure-') as directory:
            root = Path(directory); base, manifest, report = self.fixture(root)
            with mock.patch.object(h,'MAX_FILES',2000):
                (base/'source/fixture/0').write_bytes(b'bad')
                result = h.build(base,root/'bad-hash',manifest,report)
                self.assertFalse(result['complete'])
                self.assertIn('checksum',result['error'])
                (base/'source/fixture/0').write_bytes(b'x')
                with mock.patch.object(h,'MAX_TOTAL',10): result=h.build(base,root/'cap',manifest,report)
                self.assertFalse(result['complete']); self.assertIn('cap',result['error'])
                original = h.regular; reads = 0
                def drift(path,limit=h.MAX_FILE):
                    nonlocal reads
                    data = original(path,limit)
                    if Path(path) == base/'source/fixture/0':
                        reads += 1
                        if reads == 2: return b'changed'
                    return data
                with mock.patch.object(h,'regular',side_effect=drift): result=h.build(base,root/'drift',manifest,report)
                self.assertFalse(result['complete']); self.assertIn('changed',result['error'])
                self.assertFalse((root/'drift/source-hashes.json').exists())

    def test_sealed_count_bound_and_source_pin_drift(self):
        with tempfile.TemporaryDirectory(prefix='bm-trace-manifest-') as directory:
            root=Path(directory);base,manifest,report=self.fixture(root)
            with mock.patch.object(h,'MAX_FILES',7), self.assertRaises(ValueError): h.build(base,root/'rows',manifest,report)
            hashes=json.loads((base/'source-hashes.json').read_bytes()); hashes[next(iter(h.HOOK_HASHES))]='a'*64
            raw=json.dumps(hashes).encode();(base/'source-hashes.json').write_bytes(raw)
            meta=json.dumps({'schema':1,'complete':True,'manifestSha256':h.sha(raw),'files':len(hashes)}).encode()
            (base/'result.json').write_bytes(meta)
            with self.assertRaises(ValueError):h.build(base,root/'drift',h.sha(raw),h.sha(meta))
            self.assertFalse((root/'drift').exists())

    def test_hook_pins_and_exact_patch_anchors(self):
        patch = json.loads(h.regular(ROOT / 'rig/sticky-decision-trace.patch.json'))
        self.assertEqual(set(patch), set(h.HOOK_HASHES))
        for name, digest in h.HOOK_HASHES.items():
            data = h.regular(ROOT / name)
            self.assertEqual(h.sha(data), digest)
            changed = h.apply_patch(data, patch[name])
            self.assertNotEqual(changed, data)
            with self.assertRaises(ValueError):
                h.apply_patch(changed, patch[name])

    def test_explicit_evidence_hash_mismatch_refused(self):
        with tempfile.TemporaryDirectory(prefix='bm-trace-evidence-') as directory:
            root = Path(directory); base, manifest, report = self.fixture(root)
            for pins in [('a'*64,report),(manifest,'b'*64)]:
                with self.subTest(pins=pins), self.assertRaises(ValueError): h.build(base,root/'new',*pins)
            self.assertFalse((root/'new').exists())

    def test_unsafe_dependency_paths(self):
        for name in ['/a', '../a', 'a/../b', 'a//b', 'a\\b', 'node_modules/a', 'a/.git/x']:
            with self.subTest(name=name), self.assertRaises(ValueError):
                h.manifest_path(name)

    def test_regular_size_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory(prefix='bm-trace-input-') as directory:
            path = Path(directory) / 'a'; path.write_bytes(b'12345')
            with self.assertRaises(ValueError): h.regular(path, 4)
            if os.name == 'posix':
                link = Path(directory) / 'link'; link.symlink_to(path)
                with self.assertRaises(ValueError): h.regular(link)

    def test_no_base_or_public_output(self):
        for out in [ROOT, ROOT / 'child', ROOT / 'diagnostic']:
            with self.subTest(out=out), self.assertRaises(ValueError): h.build(ROOT, out, 'a'*64, 'b'*64)

    def test_unapproved_pin_refused_without_output(self):
        with tempfile.TemporaryDirectory(prefix='bm-trace-refuse-') as directory:
            out = Path(directory) / 'new'
            with self.assertRaises(ValueError): h.build(ROOT, out, 'not-a-pin', 'b'*64)
            self.assertFalse(out.exists())


@unittest.skipUnless(os.name == 'posix' and os.environ.get('UCODE_BIN'), 'pinned real ucode supplied by rig runner')
class RealUcodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runtime = os.environ['UCODE_BIN']
        cls.runtime_sha = h.sha(h.regular(cls.runtime))
        if os.environ.get('UCODE_SHA256') and cls.runtime_sha != os.environ['UCODE_SHA256']:
            raise AssertionError('interpreter differs from approved runtime')
        cls.temp = tempfile.TemporaryDirectory(prefix='bm-sticky-trace-')
        cls.scratch = Path(cls.temp.name)
        cls.overlay = cls.scratch / 'share'
        patch = json.loads(h.regular(ROOT / 'rig/sticky-decision-trace.patch.json'))
        for name in h.HOOK_HASHES:
            target = cls.overlay / Path(name).relative_to('packages/bm-wanbind/files/usr/share/ucode')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(h.apply_patch(h.regular(ROOT / name), patch[name]))
        (cls.overlay / 'bm/wanbind/ctl/decision_trace.uc').write_text(template())

    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()

    def run_ucode(self, body, variant=True, real_fs=False):
        path = self.scratch / 'probe.uc'; path.write_text(body)
        args = [self.runtime, '-R', '-S']
        if variant: args += ['-L', str(self.overlay / '*.uc')]
        if real_fs:
            fake = self.scratch / 'real-modules'; fake.mkdir(exist_ok=True)
            (fake / 'uloop.uc').write_text('export function timer(ms,cb){return null;};\n')
            args += ['-L', os.environ['UCODE_FS_DIR'] + '/*.so', '-L', str(fake / '*.uc')]
        else: args += ['-L', str(ROOT / 'packages/ci/fakes/*.uc')]
        for package in ['bm-agent', 'bm-pppoe', 'bm-wanbind']:
            args += ['-L', str(ROOT / ('packages/' + package + '/files/usr/share/ucode/*.uc'))]
        args += ['-L', str(ROOT / 'packages/ci/stubs/*.uc'), str(path)]
        code, out, error = command(args)
        self.assertEqual(code, 0, error[:2000])
        return out

    def scenario(self, variant=True, fault=''):
        prefix = "import * as trace from 'bm.wanbind.ctl.decision_trace';\n" + IO + "let writer=trace.useProbe(io);\n" + fault if variant else ''
        end = "writer.stop('sealed'); print(sprintf('%J',{actions:actions,rows:rows,status:writer.status()}));" if variant else "print(sprintf('%J',{actions:actions}));"
        return json.loads(self.run_ucode(prefix + SCENARIOS + end, variant))

    def test_real_original_and_variant_actions_equal(self):
        original, variant = self.scenario(False), self.scenario()
        self.assertEqual(original['actions'], variant['actions'])
        self.assertTrue(variant['status']['complete'])
        self.assertGreater(variant['status']['stored'], 8)

    def test_saved_fallback_and_unknown_stale_inputs(self):
        rows = [r for r in self.scenario()['rows'] if r['kind'] == 'bind']
        young = rows[0]
        self.assertEqual((young['branch'], young['origin'], young['stickyBefore'], young['result']), ('fallback','lease','WAN2','WAN1'))
        self.assertEqual(young['stickySource'], 'saved-state')
        self.assertEqual(young['wans'][0]['state'], 'warning')
        full = next(r for r in rows if r['stickyBefore']=='WAN2' and r['wans'][0]['load']==1 and r['result']=='WAN1')
        self.assertFalse(full['wans'][0]['room'])
        unknown = next(r for r in rows if r['facts']['complete'] is False)
        self.assertIsNone(unknown['result'])
        stale = next(r for r in rows if r['refresh'] is True)
        self.assertEqual(stale['branch'], 'fallback')
        self.assertEqual(stale['selectedInput']['state'], 'error')

    def test_grace_boundary_remap_correlation_and_adopt(self):
        value = self.scenario(); rows = value['rows']
        remaps = [r for r in rows if r['kind']=='bound-error-remap']
        self.assertEqual(len(remaps), 1)
        record = remaps[0]
        actions = {r['label']:r for r in value['actions']}
        self.assertEqual(actions['remap19']['result'],0)
        self.assertEqual(actions['remap19']['device']['wan'],'WAN2')
        self.assertEqual(actions['remap20']['result'],1)
        self.assertNotIn('wan',actions['remap20']['device'])
        self.assertEqual((record['policyNow'],record['grace'],record['wans'][0]['errorSince']), (1020,20,1000))
        self.assertEqual(record['rule'],dict(pref=20000,table=10011,cidr='10.9.0.11/32'))
        self.assertEqual(record['ruleSource'],'cached-adopted-device')
        rebound = next(r for r in rows if r.get('causeSequence')==record['sequence'])
        self.assertEqual((rebound['branch'], rebound['avoid'],rebound['result']), ('fallback','WAN2','WAN1'))
        adopted = next(r for r in rows if r['kind']=='kernel-sticky-adopt')
        self.assertEqual((adopted['stickyBefore'],adopted['selected'],adopted['rule']['table']), ('WAN2','WAN1',10010))

    def adoption_scenario(self, variant=True, fault=''):
        prefix = "import * as trace from 'bm.wanbind.ctl.decision_trace';\n" + IO + "let writer=trace.useProbe(io);\n" + fault if variant else ''
        setup = SCENARIOS[:SCENARIOS.index('let f=facts(0)')]
        body = """
let f=facts(20),st=state(f);lease(st,A,'10.9.0.11');
let rule={pref:st.devices[A].pref,cidr:'10.9.0.11/32',table:st.devices[A].table};
model.fold(f,{...model.entry(f,'WAN2'),up:false,table:null});
let proof={network:{read:true,sections:[{type:'interface',name:'WAN2',options:{ip4table:'10011'}}]}};
for(let i=0;i<20;i++)save('retained'+i,st,adopt.adopt(st,[rule],f.list,{},2010+i,proof));
save('missing',st,adopt.adopt(st,[],f.list,{},2040,proof));
f=facts(20);st=state(f);lease(st,A,'10.9.0.11');
let stray={pref:st.devices[A].pref,cidr:'10.9.0.11/32',table:10999};
rtnl.setRules([{priority:stray.pref,src:stray.cidr,table:stray.table}]);save('stray',st,adopt.adopt(st,[stray],f.list,{},2050));
f=facts(20);st=state(f);engine.seen(st,A,'10.9.0.11','',1);engine.seen(st,B,'10.9.0.12','',1);
let crowded=[{pref:20000,cidr:'10.9.0.11/32',table:10010},{pref:20001,cidr:'10.9.0.12/32',table:10010}];
rtnl.setRules(map(crowded,(one)=>({priority:one.pref,src:one.cidr,table:one.table})));save('crowded',st,adopt.adopt(st,crowded,f.list,{},2060));
"""
        end = "writer.stop('sealed');print(sprintf('%J',{actions:actions,rows:rows,status:writer.status()}));" if variant else "print(sprintf('%J',{actions:actions}));"
        return json.loads(self.run_ucode(prefix+setup+body+end,variant))

    def test_real_retained_table_loss_missing_and_stray_rule_context(self):
        original,value=self.adoption_scenario(False),self.adoption_scenario()
        self.assertEqual(value['actions'],original['actions'])
        self.assertTrue(value['status']['complete'])
        retained=[a for a in value['actions'] if a['label'].startswith('retained')]
        self.assertEqual(len(retained),20)
        self.assertTrue(all(a['device']['wan']=='WAN2' and a['result']['adopted']==1 for a in retained))
        # Repeated successful adoption on a down, untabled WAN emits no issue.
        losses=[r for r in value['rows'] if r['kind']=='kernel-ownership-loss']
        self.assertEqual(len(losses),1)
        missing=losses[0]
        self.assertEqual((missing['boundBefore'],missing['boundAfter'],missing['ownedRuleObserved']),('WAN2',None,False))
        self.assertEqual(missing['rejectReason'],'no-scoped-rule-in-pass')
        self.assertEqual(missing['previousRule'],dict(pref=20000,cidr='10.9.0.11/32',table=10011))
        self.assertIsNone(missing['rule']);self.assertFalse(missing['removeAttempted'])
        strays=[r for r in value['rows'] if r['kind']=='kernel-rule-stray']
        self.assertEqual(len(strays),2)
        absent,capacity=strays
        self.assertEqual((absent['boundBefore'],absent['rule']['table'],absent['resolvedWan'],absent['rejectReason']),('WAN2',10999,None,'no-table-owner'))
        self.assertEqual(absent['previousRule']['table'],10011)
        self.assertTrue(absent['ownedRuleObserved']);self.assertTrue(absent['removeAttempted']);self.assertTrue(absent['removeResult'])
        self.assertEqual((capacity['mac'],capacity['resolvedWan'],capacity['rejectReason']),( 'aa:bb:cc:00:00:02','WAN1','capacity'))
        self.assertTrue(capacity['removeResult'])

    def test_adoption_observer_failures_caps_and_copy_do_not_change_actions(self):
        original=self.adoption_scenario(False)['actions']
        for fault in ['reject=true;',"io.write=function(line){let row=json(line);if(row.kind=='kernel-rule-stray')die('stray-write');push(rows,row);return true;};"]:
            with self.subTest(fault=fault):
                value=self.adoption_scenario(fault=fault)
                self.assertEqual(value['actions'],original)
                self.assertFalse(value['status']['complete'])
        setup=SCENARIOS[:SCENARIOS.index('let f=facts(0)')]
        prefix="import * as trace from 'bm.wanbind.ctl.decision_trace';\n"+IO+"let writer=trace.useProbe(io);\n"
        body="""
let f=facts(20),st=state(f);engine.seen(st,A,'10.9.0.11','',1);
let one={pref:20000,cidr:'10.9.0.11/32',table:10999};
trace.adoptionBegin(st,2000);trace.adoptionReject(st,A,null,2000,one,'no-table-owner');
one.table=77;trace.adoptionStray(st,{pref:20000,cidr:'10.9.0.11/32',table:10999},2001,false);
trace.adoptionEnd(st,[],{},2001);writer.stop('sealed');print(sprintf('%J',{rows:rows,status:writer.status()}));
"""
        value=json.loads(self.run_ucode(prefix+setup+body))
        row=next(r for r in value['rows'] if r['kind']=='kernel-rule-stray')
        self.assertEqual(row['rule']['table'],10999);self.assertFalse(row['removeResult'])
        body="""
let f=facts(20),st=state(f);for(let i=0;i<1001;i++)st.devices[sprintf('aa:bb:cc:%02x:%02x:%02x',i/65536,i/256%256,i%256)]={wan:'WAN2',ip:'10.9.0.11',pref:20000,table:10011};
trace.adoptionBegin(st,2000);print(sprintf('%J',writer.status()));
"""
        status=json.loads(self.run_ucode(prefix+setup+body))
        self.assertEqual(status['state'],'adoption-client-cap');self.assertFalse(status['complete'])

    def test_duplicate_stray_context_and_rule_count_cap(self):
        setup=SCENARIOS[:SCENARIOS.index('let f=facts(0)')]
        prefix="import * as trace from 'bm.wanbind.ctl.decision_trace';\n"+IO+"let writer=trace.useProbe(io);\n"
        body="""
let f=facts(20),st=state(f),one={pref:20000,cidr:'10.9.0.11/32',table:10999};
engine.seen(st,A,'10.9.0.11','',1);trace.adoptionBegin(st,2000);
trace.adoptionReject(st,A,null,2000,one,'no-table-owner');trace.adoptionReject(st,A,null,2001,one,'no-table-owner');
trace.adoptionStray(st,one,2002,true);trace.adoptionStray(st,one,2003,false);
trace.adoptionEnd(st,[one,one],{},2003);writer.stop('sealed');print(sprintf('%J',{rows:rows,status:writer.status()}));
"""
        value=json.loads(self.run_ucode(prefix+setup+body))
        strays=[r for r in value['rows'] if r['kind']=='kernel-rule-stray']
        self.assertEqual([r['policyNow'] for r in strays],[2000,2001])
        self.assertEqual([r['removeResult'] for r in strays],[True,False])
        self.assertTrue(value['status']['complete'])
        body="""
let f=facts(20),st=state(f),one={pref:20000,cidr:'10.9.0.11/32',table:10999};
trace.adoptionBegin(st,2000);for(let i=0;i<1001;i++)trace.adoptionReject(st,A,null,2000,one,'no-table-owner');
print(sprintf('%J',writer.status()));
"""
        status=json.loads(self.run_ucode(prefix+setup+body))
        self.assertEqual(status['state'],'adoption-rule-cap');self.assertFalse(status['complete'])

    def test_real_adoption_failure_output_decodes_as_incomplete_with_rows(self):
        setup=SCENARIOS[:SCENARIOS.index('let f=facts(0)')]
        boot='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        directory=ds.trace_commands(boot,123,'456')['directory']
        prefix="import * as trace from 'bm.wanbind.ctl.decision_trace';\n"+IO+"""
let rawLines=[];io.write=function(line){push(rawLines,line);push(rows,json(line));return true;};
io.generation.sourceClass='diagnostic-variant';
"""+"io.generation.directory="+json.dumps(directory)+";let writer=trace.useProbe(io);\n"
        common="let f=facts(20),st=state(f),one={pref:20000,cidr:'10.9.0.11/32',table:10999};\n"
        cases={
            'adoption-client-cap':"for(let i=0;i<1001;i++)st.devices['client'+i]={wan:'WAN2',ip:'10.9.0.11',pref:20000,table:10011};trace.adoptionBegin(st,2000);",
            'adoption-rule-cap':"trace.adoptionBegin(st,2000);for(let i=0;i<1001;i++)trace.adoptionReject(st,A,null,2000,one,'no-table-owner');",
            'adoption-context-missing':"trace.adoptionBegin(st,2000);trace.adoptionStray(st,one,2000,false);",
            'adoption-context-unfinished':"trace.adoptionBegin(st,2000);trace.adoptionReject(st,A,null,2000,one,'no-table-owner');trace.adoptionEnd(st,[],{},2000);",
        }
        for state,body in cases.items():
            with self.subTest(state=state):
                value=json.loads(self.run_ucode(prefix+setup+common+body+"print(sprintf('%J',{raw:join('',rawLines),status:writer.status()}));"))
                # Decode the exact strings emitted by the real template writer,
                # not a Python-reserialized imitation of its records/counters.
                raw=value['raw'].encode();status=value['status']
                summary=ds.trace_summary(json.dumps(status).encode(),raw,boot,123,'456',dict(base='a'*64,patch='a'*64,template='a'*64))
                self.assertEqual(summary['status']['state'],state)
                self.assertFalse(summary['complete']);self.assertFalse(summary['acceptance'])
                self.assertGreater(summary['records'],0)
                self.assertEqual(summary['records'],status['stored'])
                self.assertEqual(len(raw),status['bytes'])
                self.assertEqual(summary['recordsSha256'],h.sha(raw))
                with self.assertRaisesRegex(ValueError,'correspondence'):
                    ds.trace_summary(json.dumps(status).encode(),b'',boot,123,'456',dict(base='a'*64,patch='a'*64,template='a'*64))
                status['complete']=True
                with self.assertRaisesRegex(ValueError,'verdict'):
                    ds.trace_summary(json.dumps(status).encode(),raw,boot,123,'456',dict(base='a'*64,patch='a'*64,template='a'*64))

    def test_real_product_actions_equal_when_observer_autoactivation_disabled(self):
        original=json.loads(self.run_ucode(SCENARIOS+"print(sprintf('%J',{actions:actions}));",False))
        # Fake fs provides no matching hostname/daemon identity; patched hooks
        # therefore execute with the normal observer-off path, not a mock sink.
        off=json.loads(self.run_ucode(SCENARIOS+"print(sprintf('%J',{actions:actions}));"))
        self.assertEqual(original['actions'],off['actions'])

    def test_sink_errors_never_change_product_actions(self):
        original = self.scenario(False)['actions']
        for fault in ['reject=true;', 'metaReject=true;', 'closeReject=true;',
            "io.write=function(line){let row=json(line);if(row.kind=='bind')die('bind-write');push(rows,row);return true;};",
            "io.status=function(meta){return meta.stored<2;};"]:
            with self.subTest(fault=fault):
                value = self.scenario(fault=fault)
                self.assertEqual(value['actions'], original)
                self.assertFalse(value['status']['complete'])

    def sink(self, body):
        return json.loads(self.run_ucode("import * as trace from 'bm.wanbind.ctl.decision_trace';\n" + IO + body))

    def test_record_byte_time_caps_and_oversize_before_serialization(self):
        cases = [
            ("let s=trace.make(io,{records:1});s.emit({kind:'a'});s.emit({kind:'b'});", 'capacity',1),
            ("let s=trace.make(io,{bytes:1});s.emit({kind:'a'});", 'capacity',0),
            ("let s=trace.make(io,{seconds:1});tick++;s.poll();", 'time-cap',0),
            ("let s=trace.make(io);s.emit({kind:'a',large:join('',map([1,2,3],()=>sprintf('%0200d',1)))});", 'record-cap',0),
            ("let s=trace.make(io,{recordBytes:1});s.emit({kind:'a'});", 'record-cap',0),
        ]
        for body, state, stored in cases:
            with self.subTest(state=state,body=body):
                value = self.sink(body+"print(sprintf('%J',s.status()));")
                self.assertEqual(value['state'],state)
                self.assertEqual(value['stored'],stored)
                self.assertFalse(value['complete'])

    def test_malformed_limits_and_writer_exception(self):
        value = self.sink("let refused=0;for(let x in [{records:0},{bytes:8388609},{extra:1}]){try{trace.make(io,x);}catch(e){refused++;}} io.write=()=>die('injected');let s=trace.make(io);s.emit({kind:'x'});print(sprintf('%J',{refused:refused,status:s.status()}));")
        self.assertEqual(value['refused'],3)
        self.assertEqual(value['status']['writeErrors'],1)
        self.assertEqual(value['status']['dropped'],1)

    def test_existing_sticky_probe_unchanged_with_active_sink(self):
        probe = h.regular(ROOT / 'packages/ci/probes/wanbind/sticky_facts.uc').decode()
        original = self.run_ucode(probe,False)
        variant = self.run_ucode("import * as trace from 'bm.wanbind.ctl.decision_trace';\n" + IO + 'trace.useProbe(io);\n' + probe)
        # The existing probe prints its real wall-clock assertion value.
        self.assertEqual(re.sub(r'\b[0-9]{10}\b','WALL',original), re.sub(r'\b[0-9]{10}\b','WALL',variant))

    def test_snapshot_holder_cap_and_copy_before_mutation(self):
        body = """
let f=facts(20),st=state(f);engine.seen(st,A,'10.9.0.11','',1);
st.wanOwners.WAN2={};for(let i=0;i<129;i++)st.wanOwners.WAN2[sprintf('aa:bb:cc:00:%02x:%02x',i/256,i%256)]=true;
trace.begin(st,A,{now:2000},'probe');model.entry(f,'WAN2').up=false;trace.finish(st,A,null);
writer.stop('sealed');print(sprintf('%J',{actions:[],rows:rows,status:writer.status()}));
"""
        prefix = "import * as trace from 'bm.wanbind.ctl.decision_trace';\n" + IO + "let writer=trace.useProbe(io);\n"
        setup = SCENARIOS[:SCENARIOS.index('let f=facts(0)')]
        value = json.loads(self.run_ucode(prefix+setup+body))
        record = next(r for r in value['rows'] if r['kind']=='bind')
        self.assertTrue(record['wans'][0]['up'])
        self.assertEqual(len(record['wans'][0]['holders']),128)
        self.assertEqual(record['wans'][0]['holderCount'],129)
        self.assertTrue(record['snapshotIncomplete'])
        self.assertFalse(value['status']['complete'])

    def test_owned_writer_identity_stop_and_collision_guards(self):
        # A minimal exact fs fixture models inode/owner/link metadata; the
        # underlying native fs method return values are tested separately.
        directory = self.scratch/'guard-modules'; directory.mkdir(exist_ok=True)
        (directory/'fs.uc').write_text("""
let files={},attrs={},counter=10;
export function seed(p,s){files[p]=s;};
export function attr(p,s){attrs[p]=s;};
export function readfile(p,n){return files[p]==null?null:substr(files[p],0,n);};
export function lstat(p){return attrs[p];};
export function mkdir(p,m){if(attrs[p])return null;attrs[p]={type:'directory',uid:0,mode:m,inode:counter++,dev:{major:0,minor:1}};return true;};
export function open(p,m,perm){if(attrs[p])return null;files[p]='';attrs[p]={type:'file',uid:0,mode:perm,inode:counter++,dev:{major:0,minor:1},nlink:1};return {write:function(s){files[p]+=s;return length(s);},flush:()=>true,close:()=>true};};
export function rename(a,b){files[b]=files[a];attrs[b]=attrs[a];delete files[a];delete attrs[a];return true;};
""")
        (directory/'uloop.uc').write_text('export function timer(ms,cb){return null;};')
        body = """
import * as fs from 'fs';import * as trace from 'bm.wanbind.ctl.decision_trace';
fs.seed('/proc/sys/kernel/hostname','foreign');let disabled=trace.openOwned()===null;
fs.seed('/proc/sys/kernel/hostname','bm-scale-s500');fs.seed('/proc/self/cmdline','/usr/bin/ucode\x00-R\x00-S\x00/usr/share/bm/wanbindd.uc\x00');
fs.seed('/proc/sys/kernel/random/boot_id','aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
fs.seed('/proc/self/status','Name: x\nUid:\t0\t0\t0\t0\n');
let fields=['S'];for(let i=1;i<19;i++)push(fields,'0');push(fields,'456');fs.seed('/proc/self/stat','123 (test) '+join(' ',fields));
fs.attr('/tmp',{type:'directory',uid:0});let owned=trace.openOwned(),dir=owned.generation.directory;
let s=trace.make(owned);s.emit({kind:'probe'});fs.seed(dir+'/stop','aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:123:456\n');
fs.attr(dir+'/stop',{type:'file',uid:0,mode:0o600,nlink:1});s.poll();let sealed=s.status();
let collision=false;try{trace.openOwned();}catch(e){collision=true;}
fs.attr(dir,{type:'link',uid:0,mode:0o700});let replaced=false;try{owned.stopRequested();}catch(e){replaced=true;}
print(sprintf('%J',{disabled:disabled,sealed:sealed,collision:collision,replaced:replaced}));
"""
        # Avoid Python converting escape sequences intended for ucode.
        body = body.replace('\x00','\\x00').replace("'Name: x\nUid:\t0\t0\t0\t0\n'", "'Name: x\\nUid:\\t0\\t0\\t0\\t0\\n'")
        body = body.replace('123:456\n\'', '123:456\\n\'')
        path = self.scratch/'guard.uc'; path.write_text(body)
        args=[self.runtime,'-R','-S','-L',str(directory/'*.uc'),'-L',str(self.overlay/'*.uc'),
              '-L',str(ROOT/'packages/bm-wanbind/files/usr/share/ucode/*.uc'),
              '-L',str(ROOT/'packages/bm-agent/files/usr/share/ucode/*.uc'),str(path)]
        code,out,error=command(args);self.assertEqual(code,0,error[:2000])
        value=json.loads(out)
        self.assertTrue(value['disabled']);self.assertTrue(value['collision']);self.assertTrue(value['replaced'])
        self.assertTrue(value['sealed']['complete']);self.assertEqual(value['sealed']['stored'],1)

    def test_real_fs_and_monotonic_api_on_owned_scratch_only(self):
        path = str(self.scratch / 'fs-api')
        body = "import * as fs from 'fs';let path="+json.dumps(path)+";let before=clock(true);let made=fs.mkdir(path,0o700);let f=fs.open(path+'/a','wx',0o600);let wrote=f.write('abc');let flushed=f.flush();let closed=f.close();let exclusive=fs.open(path+'/a','wx',0o600);let renamed=fs.rename(path+'/a',path+'/b');let st=fs.lstat(path+'/b');let after=clock(true);print(sprintf('%J',{made:made,wrote:wrote,flushed:flushed,closed:closed,exclusive:exclusive,renamed:renamed,st:st,before:before,after:after,read:fs.readfile(path+'/b',2)}));"
        value = json.loads(self.run_ucode(body,False,True))
        self.assertEqual([value[k] for k in ['made','wrote','flushed','closed','exclusive','renamed','read']], [True,3,True,True,None,True,'ab'])
        self.assertEqual((value['st']['type'],value['st']['mode'],value['st']['uid'],value['st']['nlink']), ('file',0o600,0,1))
        self.assertIsInstance(value['st']['inode'],int)
        self.assertIn('major',value['st']['dev'])
        self.assertGreaterEqual(value['after'],value['before'])
