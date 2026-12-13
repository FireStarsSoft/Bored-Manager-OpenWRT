"""Two-target contract regressions; HOST models are not VM workload proof."""
import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import time
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_actor as actor
import notify_ordinary_owner as owner
import notify_finite_delivery as finite
import notify_ordinary_receivers as receivers
import host_peer as hp
import notify_receiver_window as window
import test_notify_ordinary_actor as actor_fixture
import test_notify_ordinary_owner as owner_fixture
import test_notify_finite_delivery as delivery_fixture


class ScaleTargetTests(unittest.TestCase):
    def test_historical_constructor_call_shape_and_explicit_scale_forwarding(self):
        events=[];vm=SimpleNamespace(save=lambda:events.append('save'));lease=object()
        audit=object();audit_pin=object();scale=({'reference':True},{'wire':True})
        class Legacy:
            def __init__(self,a,b,c,d):
                self.row={'complete':True}
                events.append(('legacy',a,b,c,d))
            def preflight(self):events.append('preflight')
            def close(self):events.append('close')
            def guard(self):events.append('guard')
        class Scale(Legacy):
            def __init__(self,a,b,c,d,*,scale):
                self.row={'complete':True}
                events.append(('scale',a,b,c,d,scale))
        with patch.object(owner,'OrdinaryOwner',Legacy):
            row=owner.run_owner(vm,lease,audit=audit,audit_pin=audit_pin,preflight_only=True)
        self.assertTrue(row.row['complete'])
        self.assertEqual(events,[('legacy',vm,lease,audit,audit_pin),'preflight','close','guard','save'])
        events.clear()
        with patch.object(owner,'OrdinaryOwner',Scale):
            row=owner.run_owner(vm,lease,audit=audit,audit_pin=audit_pin,preflight_only=True,scale=scale)
        self.assertTrue(row.row['complete'])
        self.assertEqual(events,[('scale',vm,lease,audit,audit_pin,scale),'preflight','close','guard','save'])

    def test_closed_typed_profiles_preserve_default_and_refuse_cross_target_and_production(self):
        self.assertIs(actor.target_context(),actor.IDLE_TARGET)
        for context in (actor.IDLE_TARGET,actor.SCALE_TARGET):
            profile=context.document();profile.pop('wan');profile.pop('lan')
            self.assertIs(actor.target_context(profile),context)
            for field,value in (('name','unknown'),('host','192.0.2.1'),('port',True),('port',2224),('role','production')):
                wrong={**profile,field:value}
                with self.subTest(context=context,field=field),self.assertRaises(ValueError):actor.target_context(wrong)
        for port,wan,lan in ((True,500,1000),(2222,True,1000),(2222,500,True),(2223,500,1000)):
            with self.subTest(port=port,wan=wan,lan=lan),self.assertRaises(ValueError):
                actor.OrdinaryTarget('bm-scale-s500','127.0.0.1',port,'scale',wan,lan).key()

    def test_owner_fence_default_tuple_stays_exact_and_scale_target_cannot_mix(self):
        old=actor_fixture.FakeOwner().fence
        expected=(old.run_id,old.lease_id,old.boot_id,old.source_sha256,old.actor_sha256,
                  old.console_sha256,old.backup_sha256,tuple((n,old.processes[n].key()) for n in actor.DAEMONS))
        self.assertEqual(old.key(),expected)
        scale=replace(old,target='bm-scale-s500',port=2222)
        self.assertEqual(scale.key(),expected+(actor.SCALE_TARGET.key(),))
        for field,value in (('target','bm-upgrade-acceptance'),('host','192.0.2.1'),('port',2223),('port',True)):
            with self.subTest(field=field),self.assertRaises(ValueError):replace(scale,**{field:value}).key()

    def test_scale_state_requires_explicit_full_counts_and_all_existing_safety_guards(self):
        good=replace(actor_fixture.baseline(),wan_count=500,lan_count=1000)
        with self.assertRaises(ValueError):good.validate()
        good.validate(actor.SCALE_TARGET)
        for fields in (dict(wan_count=499),dict(lan_count=999),dict(wan_count=True),dict(backend='native'),
                       dict(guard_armed=True),dict(active_jobs=('foreign',)),dict(reads_complete=False)):
            with self.subTest(fields=fields),self.assertRaises(ValueError):replace(good,**fields).validate(actor.SCALE_TARGET)

    def test_complete_projection_refuses_wrong_target_counts_and_foreign_plane_mutation(self):
        value=owner_fixture.raw_state();value.update(hostname='bm-scale-s500',wanCount=500,lanCount=1000)
        encode=lambda v:json.dumps(v).encode()
        with self.assertRaises(ValueError):owner.state_value(encode(value),owner_fixture.census())
        state,unused,actual=owner.state_value(encode(value),owner_fixture.census(),target_context=actor.SCALE_TARGET)
        self.assertEqual(actual,value);self.assertEqual((state.wan_count,state.lan_count),(500,1000))
        for change in (lambda v:v.__setitem__('hostname','bm-upgrade-acceptance'),lambda v:v.__setitem__('wanCount',499),
                       lambda v:v.__setitem__('lanCount',999),lambda v:v['planes'].pop('routes4'),
                       lambda v:v['planes'].__setitem__('nft','bad\0plane'),lambda v:v.__setitem__('activeJobs',[{'pid':12}])):
            wrong=copy.deepcopy(value);change(wrong)
            with self.subTest(change=change),self.assertRaises(ValueError):
                owner.state_value(encode(wrong),owner_fixture.census(),target_context=actor.SCALE_TARGET)

    def test_original_actor_full_order_and_normal_undo_preserve_scale_baseline(self):
        old=actor_fixture.FakeOwner();old_report=actor.run_ordinary_actor(old,actor_fixture.FakeCollector(old),actor_sha256=actor_fixture.SHA)
        scale=actor_fixture.FakeOwner();scale.target_context=actor.SCALE_TARGET
        scale.original=replace(scale.original,wan_count=500,lan_count=1000,
            objects=tuple(sorted(scale.original.objects+tuple('network.interface.r'+str(i) for i in range(500)))),
            links=tuple(sorted(scale.original.links+tuple('pppoe-r'+str(i) for i in range(500)))))
        scale.current=scale.original;scale.fence=replace(scale.fence,target='bm-scale-s500',port=2222)
        report=actor.run_ordinary_actor(scale,actor_fixture.FakeCollector(scale),actor_sha256=actor_fixture.SHA)
        self.assertTrue(report['complete'],report['errors']);self.assertTrue(report['restored'])
        self.assertEqual(scale.current.volatile,scale.original.volatile);self.assertEqual(scale.current.links,scale.original.links)
        self.assertEqual(scale.events,old.events)
        normalized={**report,'target':old_report['target'],'ssh':old_report['ssh']};normalized.pop('targetContext')
        self.assertEqual(normalized,old_report)

    def test_partial_arm_and_cross_leg_target_refusal_keep_ordered_normal_undo(self):
        for fault in ('arm','expired','finish'):
            item=actor_fixture.FakeOwner();item.target_context=actor.SCALE_TARGET
            item.original=replace(item.original,wan_count=500,lan_count=1000);item.current=item.original
            item.fence=replace(item.fence,target='bm-scale-s500',port=2222)
            result=actor.run_ordinary_actor(item,actor_fixture.FakeCollector(item,fault),actor_sha256=actor_fixture.SHA)
            self.assertFalse(result['complete']);self.assertTrue(result['restored'],result['errors'])
        item=actor_fixture.FakeOwner();item.target_context=actor.SCALE_TARGET
        result=actor.run_ordinary_actor(item,actor_fixture.FakeCollector(item),actor_sha256=actor_fixture.SHA)
        self.assertFalse(result['complete']);self.assertFalse(item.mutated)

    def test_finite_target_join_requires_exact_document_on_each_scale_subleg(self):
        doc=actor.SCALE_TARGET.document();finite.target_join({'targetContext':doc},actor.SCALE_TARGET)
        for field,value in (('name','bm-upgrade-acceptance'),('host','192.0.2.1'),('port',2223),('wan',499),('lan',999)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                finite.target_join({'targetContext':{**doc,field:value}},actor.SCALE_TARGET)
        for value in ({},{'targetContext':None},{'targetContext':{**doc,'unknown':True}}):
            with self.subTest(value=value),self.assertRaises(ValueError):finite.target_join(value,actor.SCALE_TARGET)
        self.assertEqual(finite.target_keys(actor.IDLE_TARGET),())

    def test_legacy_finite_fixture_is_unchanged_but_scale_cannot_omit_actual_identity(self):
        fixture=delivery_fixture.Fixture();load=lambda spec,cap:fixture.raw[spec['path']]
        old=finite.assess(fixture.request,load)
        self.assertTrue(old['complete'],old['errors']);self.assertNotIn('targetContext',old)
        request=copy.deepcopy(fixture.request);request['target']=actor.SCALE_TARGET.wire();request['targetContext']=actor.SCALE_TARGET.document()
        for leg in (request['publisher'],request['actor'],request['source'],request['monitor'],*request['receivers'].values()):
            leg['targetContext']=actor.SCALE_TARGET.document()
        result=finite.assess(request,load)
        self.assertFalse(result['complete']);self.assertIsNone(result['deliveryDrop'])


class ScaleFunctionalBoundaryTests(unittest.TestCase):
    """Exercise actual lifecycle composition with local modeled transport."""
    def exercise(self,*,fail_state=False,fail_cleanup=False):
        events=[];lease=object()
        with tempfile.TemporaryDirectory() as directory:
            item=receivers.ReceiverLifecycle.__new__(receivers.ReceiverLifecycle)
            item.scale=({},{});item.target_context=actor.SCALE_TARGET;item.out=Path(directory)
            item.io=SimpleNamespace(deadline=time.monotonic()+240,cleanup_deadline=time.monotonic()+480)
            item.report=dict(mappingPolicy=hp.strict_context(),mappingPolicyWitness=None)
            item.profile=dict(rigRoot=directory);item.lease=lease
            item.loaded=dict(descriptor=dict(guestBootId=actor_fixture.BOOT),report=dict(activePeer={'identity':'model'}))
            item.wire_pin=dict(path=directory+'/wire',sha256='a'*64)
            item.guard=lambda label=None:events.append(('guard',label));item.save=lambda:events.append(('save',None))
            reference={'kind':'full-reference'};after={'kind':'full-after'}
            class Host:
                bytes=0
                def __init__(self,out,*,seconds):events.append(('host-bound',seconds))
                def close(self):events.append(('host-close',None));return {'stopped':True}
            class Workload:
                def __init__(self,profile,vm,report,save,host,actual_lease,baseline,wire):
                    self.report=report;report['workload']={};self.io=SimpleNamespace(deadline=time.monotonic()+900,cleanup=self.cleanup)
                    self.baseline=None;self.trial=None
                    if actual_lease is not lease or baseline is not reference or wire is not item.wire_pin:raise AssertionError('lost original lease/input')
                def cleanup(self):
                    events.append(('workload-close',None));return dict(stopped=not fail_cleanup,errors=[])
                def state(self,label,before,seconds,reserve):
                    self.trial.guard();events.append(('state',(label,seconds,reserve)))
                    if fail_state:raise ValueError('first state refusal')
                    return reference
                def flows(self,label,reserve):
                    self.trial.guard();events.append(('full-flows',(label,reserve)))
                    self.report['workload'].update({'before-after-flows':{'state':{'path':'after','sha256':'b'*64}},
                        'beforeForwarding':{'raw':{'path':'flow','sha256':'c'*64}}})
            def loaded(path,sha):return (after if path=='after' else {'full-flow-model':True}),{}
            with patch.object(hp,'BoundedConsole',return_value=SimpleNamespace(out=Path(directory))),patch.object(hp,'ReadCommands',Host),\
                 patch.object(hp,'FunctionalWorkload',Workload),patch.object(hp,'peer_capture',return_value=SimpleNamespace()),\
                 patch.object(hp,'pinned_workload_json',side_effect=loaded),patch('cold_boot.forwarding_proof',return_value={'full':True}),\
                 patch('cold_boot.traffic_proof',return_value={'full':True}):
                if fail_state or fail_cleanup:
                    with self.assertRaises(ValueError) as caught:item.functional('scale-before',reference)
                    if fail_state:self.assertEqual(str(caught.exception),'first state refusal')
                    self.assertIsNone(item.report.get('scaleWorkloadBefore'))
                else:
                    self.assertEqual(item.functional('scale-before',reference),after)
                    self.assertTrue(item.report['scaleWorkloadBefore'])
            self.assertIn(('workload-close',None),events);self.assertIn(('host-close',None),events)
            self.assertEqual([e for e in events if e[0]=='state'],[('state',('before',60,0))])
            if not fail_state:self.assertEqual([e for e in events if e[0]=='full-flows'],[('full-flows',('before',0))])
            return events

    def test_same_original_lease_full_state_flow_bounds_and_closed_children_before_return(self):
        events=self.exercise();self.assertLess(events.index(('workload-close',None)),events.index(('host-close',None)))

    def test_partial_functional_failure_retains_first_error_and_refuses_unclosed_children(self):
        self.exercise(fail_state=True,fail_cleanup=True);self.exercise(fail_cleanup=True)


class ScaleProjectionNativeTests(unittest.TestCase):
    """Actual ucode+fs on synthetic owned files; no live kernel/topology claim."""
    source=Path(__file__).with_name('notify-ordinary-state.uc')

    def runtime(self):
        binary=os.environ.get('UCODE_BIN');modules=os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary,'actual pinned UCODE_BIN required');self.assertTrue(modules,'actual native fs provider required')
        return [binary,'-L',modules+'/*.so']

    def helpers(self,root):
        text=self.source.read_text()
        basic=text[text.index('function check('):text.index('let host=')]
        links=text[text.index('function fullScaleLinks(raw)'):text.index('\nif(!scale){',text.index('function fullScaleLinks(raw)'))]
        encoded=text[text.index('function scaleEncoded('):text.index("\nif(!scale)printf",text.index('function scaleEncoded('))]
        self.assertGreaterEqual(links.count('/sys/class/net'),3)
        links=links.replace('/sys/class/net',root.as_posix())
        fixture_fill="function repeat(s,n){let out='';while(n>0){if(n%2)out+=s;n=int(n/2);if(n>0)s+=s;}return out;}\n"
        return "import * as fs from 'fs';\n"+fixture_fill+basic+links+'\n'+encoded+'\n'

    def run_native(self,program):
        import resource
        def bounds():
            resource.setrlimit(resource.RLIMIT_AS,(64<<20,64<<20))
            resource.setrlimit(resource.RLIMIT_CPU,(20,20))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        return subprocess.run([*self.runtime(),'--','-'],input=program.encode(),capture_output=True,timeout=10,preexec_fn=bounds)

    @staticmethod
    def tree(root,rows):
        for index,name,parent in rows:
            item=root/name;item.mkdir();(item/'ifindex').write_text(str(index)+'\n');(item/'iflink').write_text(str(parent)+'\n')

    def test_real_full_membership_over_old_idle_cap_and_parent_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);rows=[(1,'lo',1)]+[(i,'wan'+str(i),1) for i in range(2,1006)];self.tree(root,rows)
            raw='1: lo: <LOOPBACK> '+('x'*110)+'\n'+''.join(f'{i}: {name}@lo: <UP> '+('x'*110)+'\n' for i,name,parent in rows[1:])
            self.assertGreater(len(raw.encode()),65536)
            got=self.run_native(self.helpers(root)+f"let rows=fullScaleLinks({json.dumps(raw)});printf('%d\\n',length(rows));")
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'1005\n')

    def test_real_link_byte_boundary_and_every_malformed_duplicate_membership_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);self.tree(root,[(1,'lo',1)])
            head='1: lo: ';raw=head+'x'*(262144-len(head)-1)+'\n'
            cases=[(raw,True),(raw+'x',False),(raw[:-1],False),('1: lo: x\n1: lo: x\n',False),
                   ('1: lo: x\n2: lo: x\n',False),('bad\n',False),('1: lo@if2: x\n',False),('1: missing: x\n',False)]
            for value,accepted in cases:
                got=self.run_native(self.helpers(root)+f"fullScaleLinks({json.dumps(value)});print('accepted\\n');")
                with self.subTest(bytes=len(value),accepted=accepted):
                    self.assertEqual(got.returncode==0,accepted,got.stderr)
            (root/'unknown').mkdir()
            got=self.run_native(self.helpers(root)+"fullScaleLinks('1: lo: x\\n');")
            self.assertNotEqual(got.returncode,0)

    def test_real_encoded_utf8_escaping_boundary_and_raw_aggregate_refuse_before_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);program=self.helpers(root)
            empty=self.run_native(program+"printf('%J\\n',{v:''});")
            self.assertEqual(empty.returncode,0,empty.stderr);self.assertEqual(len(empty.stdout),12)
            self.assertEqual(json.loads(empty.stdout),{'v':''})
            # Independent native receipt99af8ea9 pins12-byte UTF8+LF envelope.
            for size,accepted in ((2097152-12,True),(2097152-11,False)):
                got=self.run_native(program+f"printf('%s',scaleEncoded({{v:repeat('x',{size})}},0));")
                with self.subTest(size=size):self.assertEqual(got.returncode==0,accepted,got.stderr)
                if accepted:self.assertEqual(len(got.stdout),2097152)
                else:self.assertEqual(got.stdout,b'')
            for expression,raw in (("{v:repeat('\\\"',1048576)}",1048576),("{v:'small'}",2097153),("{v:'small'}",True)):
                literal='true' if raw is True else str(raw)
                got=self.run_native(program+f"printf('%s',scaleEncoded({expression},{literal}));")
                self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
            got=self.run_native(program+"let v={v:repeat('é',1000)},raw=1000;printf('%s',scaleEncoded(v,raw));")
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(json.loads(got.stdout),{'v':'é'*1000})

    def test_real_command_eof_overflow_and_full_closing_membership_parent_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'sys';root.mkdir();self.tree(root,[(1,'lo',1)])
            data=Path(directory)/'link-raw';head='1: lo: ';raw=head+'x'*(262144-len(head)-1)+'\n'
            data.write_text(raw)
            got=self.run_native(self.helpers(root)+f"let raw=command({json.dumps('/bin/cat '+data.as_posix())},262144);let rows=fullScaleLinks(raw);fullScaleLinksClosed(raw,raw,rows,['lo']);print('closed\\n');")
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'closed\n')
            data.write_text(raw+'x')
            got=self.run_native(self.helpers(root)+f"command({json.dumps('/bin/cat '+data.as_posix())},262144);print('unexpected\\n');")
            self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
            base="let raw='1: lo: x\\n',rows=fullScaleLinks(raw);"
            mutations=("let f=fs.open("+json.dumps((root/'lo/iflink').as_posix())+",'w');check(f.write('2\\n')==2&&f.close()===true,'fixture');",
                       "check(fs.mkdir("+json.dumps((root/'unknown').as_posix())+"),'fixture mkdir');")
            for mutation in mutations:
                (root/'lo/iflink').write_text('1\n')
                got=self.run_native(self.helpers(root)+base+mutation+"fullScaleLinksClosed(raw,raw,rows,['lo']);")
                self.assertNotEqual(got.returncode,0)

    def test_actual_state_compiles_with_nonexecuting_host_ubus_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'ubus.uc').write_text("export function connect() { die('syntax only'); };\n")
            got=subprocess.run([*self.runtime(),'-L',str(root/'*.uc'),'-c','-o',str(root/'state.ucb'),str(self.source)],capture_output=True,timeout=10)
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'')
