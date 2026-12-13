"""Concrete owner/parser/CLI regressions; local fixtures do not qualify a VM."""
import ast
import contextlib
import copy
import io
import json
import os
import pathlib
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_owner as owner
import notify_ordinary_actor as actor
from test_sampled_ubusd_queue import census, BOOT
from test_notify_measurement import capture, encode, RUN, SHA

RIG = pathlib.Path(__file__).parent


def raw_state():
    identity = copy.deepcopy(census()['configs'][0]['identity'])
    processes = {}
    for index, name in enumerate(actor.DAEMONS):
        processes[name] = dict(pid=100+index,startTicks='123',exe='/sbin/'+name if name in ('netifd','ubusd') else '/usr/bin/ucode',
            exeSha256='1'*64,argvSha256='2'*64,uids=[81 if name=='ubusd' else 0]*4,hotplug=False)
    processes['ubusd'].update(pid=1038,startTicks=str(2**63+123),exeSha256=owner.UBUSD_SHA256)
    return dict(schema=1,hostname='bm-upgrade-acceptance',bootId=BOOT,processes=processes,
        interfaces='network.interface.lan\nnetwork.interface.loopback\n',links=['eth0','lo'],bridge=None,statuses={},
        volatile=dict(exists=False,body='',mode=None,uid=None,gid=None,identity=None),
        hotplug=[dict(path=path,identity=copy.deepcopy(identity),body='body '+path+'\n',sha256=actor.sha256(('body '+path+'\n').encode())) for path in owner.HOTPLUG_PATHS],
        children=[],activeJobs=[],planes=dict(rules4='rules4',rules6='rules6',routes4='routes4',routes6='routes6',
            addresses='addresses',nft='nft',linkDetails='1: lo: <LOOPBACK>\n',firewall="package firewall\nconfig zone\n option name 'lan'\n list network 'lan'\n"),
        mono=[100,0],backend='ucode',guardArmed=False,wanCount=0,lanCount=0)


def parsed(value=None, audit=None):
    return owner.state_value(json.dumps(value or raw_state()).encode(),census(),audit)


def audit_value():
    return dict(schema=1,target='bm-upgrade-acceptance',paths={row['path']:row['sha256'] for row in raw_state()['hotplug']},
                behaviors={name:True for name in owner.AUDIT_BEHAVIORS})


def backup_bytes(members=None):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w:gz') as stream:
        for name,body,kind in members or [('etc/config/network',b'config interface loopback\n',tarfile.REGTYPE)]:
            entry=tarfile.TarInfo(name);entry.size=len(body);entry.type=kind
            if kind==tarfile.SYMTYPE:entry.linkname='/etc/passwd'
            stream.addfile(entry,io.BytesIO(body))
    return out.getvalue()


class OrdinaryProjectionTests(unittest.TestCase):
    def test_complete_idle_projection_retains_exact_three_bodies_and_five_epochs(self):
        state,processes,raw=parsed(audit=audit_value())
        self.assertEqual(set(processes),set(actor.DAEMONS));self.assertEqual(state.wan_count,state.lan_count)
        self.assertEqual(len(raw['hotplug']),3);self.assertTrue(state.reads_complete)
        self.assertEqual(state.volatile,actor.VolatileState(False));self.assertEqual(state.firewall_fixture_matches,())
        self.assertEqual(processes['ubusd'].start_ticks,str(2**63+123))

    def test_identity_missing_planes_quiet_workload_unknowns_and_foreign_jobs_refuse(self):
        changes=[lambda x:x.__setitem__('schema',True),lambda x:x.__setitem__('hostname','bm-scale-s500'),
            lambda x:x.__setitem__('bootId','0'*36),lambda x:x['processes'].pop('netifd'),
            lambda x:x['processes']['ubusd'].__setitem__('pid',1039),lambda x:x['processes']['bm-agent'].__setitem__('exe','/bin/sh'),
            lambda x:x['processes']['bm-agent'].__setitem__('uids',[1]*4),lambda x:x['planes'].pop('nft'),
            lambda x:x.__setitem__('backend','bmfast'),lambda x:x.__setitem__('guardArmed',True),
            lambda x:x.__setitem__('wanCount',1),lambda x:x.__setitem__('lanCount',None),
            lambda x:x.__setitem__('activeJobs',[dict(pid=5)]),lambda x:x['links'].append('lo')]
        for change in changes:
            with self.subTest(change=change),self.assertRaises((ValueError,TypeError)):
                value=raw_state();change(value);parsed(value)

    def test_exact_hotplug_body_identity_pin_and_audit_mismatch_refuse(self):
        for change in (lambda x:x['hotplug'].pop(),lambda x:x['hotplug'][0].__setitem__('body','changed'),
                       lambda x:x['hotplug'][0]['identity'].__setitem__('nlink',2),
                       lambda x:x['hotplug'].__setitem__(1,copy.deepcopy(x['hotplug'][0]))):
            with self.subTest(change=change),self.assertRaises(ValueError):
                value=raw_state();change(value);parsed(value)
        audit=audit_value();audit['paths'][owner.HOTPLUG_PATHS[0]]='0'*64
        with self.assertRaisesRegex(ValueError,'reviewed audit'):parsed(audit=audit)

    def test_real_netifd_create_false_then_explicit_up_autostart_true(self):
        for up in (False,True):
            value=raw_state();name=actor.NAMES[0]
            value['interfaces']+='network.interface.'+name+'\n';value['links'].append(actor.BRIDGE)
            value['bridge']=dict(ifindex=12,kind='bridge',ports=[],master=None,addresses='',routes4='',routes6='')
            status=dict(up=up,pending=False,available=True,dynamic=True,autostart=up,data={},proto='none',device=actor.BRIDGE)
            if up:
                status['l3_device']=actor.BRIDGE
                status.update({key:[] for key in ('ipv4-address','ipv6-address','ipv6-prefix','ipv6-prefix-assignment','route','dns-server','dns-search','neighbors')})
                status['inactive']={key:[] for key in ('ipv4-address','ipv6-address','route','dns-server','dns-search','neighbors')}
            value['statuses'][name]=status
            state,unused,raw=parsed(value);state.fixtures[name].validate(up)
            status['autostart']=not up
            with self.assertRaises(ValueError):
                state,unused,raw=parsed(value);state.fixtures[name].validate(up)
            for key,mutation in (('route',[{'target':'default'}]),('data',{'zone':'wan'})):
                with self.subTest(up=up,key=key),self.assertRaises(ValueError):
                    status['autostart']=up;present=key in status;original=status.get(key);status[key]=mutation
                    try:parsed(value)
                    finally:
                        if present:status[key]=original
                        else:status.pop(key)

    def test_actual_v5_native_down_eight_key_projection_and_malformed_present_fields(self):
        # Exact status projection from actual059 raw SHA5df7babb...918c175a.
        native={'up':False,'pending':False,'available':True,'autostart':False,'dynamic':True,'proto':'none','device':'bm-n1g','data':{}}
        value=raw_state();value['links'].append(actor.BRIDGE);value['bridge']=dict(ifindex=4,kind='bridge',ports=[],master=None,addresses='',routes4='',routes6='')
        value['interfaces']+=''.join(name+'\n' for name in actor.OBJECTS);value['statuses']={name:copy.deepcopy(native) for name in actor.NAMES}
        state,unused,raw=parsed(value)
        for fixture in state.fixtures.values():fixture.validate(False)
        for key,bad in [('route',[]),('route',[{'target':'default'}]),('ipv4-address',None),('inactive',{}),('data',{'zone':'wan'}),('pending',0),('available',False),('device','eth0'),('up',None)]:
            with self.subTest(key=key,bad=bad),self.assertRaises(ValueError):
                changed=copy.deepcopy(value);changed['statuses'][actor.NAMES[0]][key]=bad;parsed(changed)
        changed=copy.deepcopy(value);changed['statuses'][actor.NAMES[0]].pop('available')
        with self.assertRaises(ValueError):parsed(changed)

    def test_bridge_addresses_ports_routes_and_master_refuse(self):
        row=dict(ifindex=12,kind='bridge',ports=[],master=None,addresses='',routes4='',routes6='')
        for key,mutation in (('addresses','inet6 fe80::1'),('ports',['eth0']),('routes4','default'),('master','br-lan'),('kind','veth')):
            with self.subTest(key=key),self.assertRaises(ValueError):
                value=raw_state();value['links'].append(actor.BRIDGE);value['bridge']={**row,key:mutation};parsed(value)

    def test_firewall_wildcard_plus_direct_network_device_and_zone_names_refuse(self):
        for key,pattern in (('name','bmg01_001'),('network','bmg01_005'),('device','bm-n1g'),('device','bm+'),('network','bmg*'),('network','bmg01_00[1-5]')):
            with self.subTest(key=key):
                text="package firewall\nconfig zone\n list "+key+" '"+pattern+"'\n"
                self.assertEqual(owner.firewall_matches(text),(pattern,))
                value=raw_state();value['planes']['firewall']=text
                with self.assertRaises(ValueError):parsed(value)
        for text in ('',"config zone\n","package firewall\n option device 'x'\n","package firewall\nconfig zone\n option device 'unterminated"):
            with self.subTest(text=text),self.assertRaises(ValueError):owner.firewall_matches(text)

    def test_audit_input_requires_exact_body_review_booleans_schema_and_sha(self):
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'audit.json'
            for change in (None,lambda x:x['paths'].pop(owner.HOTPLUG_PATHS[0]),lambda x:x['behaviors'].__setitem__(owner.AUDIT_BEHAVIORS[0],1),
                           lambda x:x.__setitem__('target','bm-scale-s500'),lambda x:x.__setitem__('schema',True)):
                value=audit_value()
                if change:change(value)
                path.write_text(json.dumps(value));sha=actor.sha256(path.read_bytes())
                if change:
                    with self.subTest(change=change),self.assertRaises(ValueError):owner.audit_input(path,sha)
                else:self.assertEqual(owner.audit_input(path,sha)[0],value)
            with self.assertRaises(ValueError):owner.audit_input(path,'0'*64)

    def test_configuration_backup_verifies_every_exact_member_and_rejects_link_extra_duplicate_or_changed(self):
        current=census();current['configs'][0]['sha256']=actor.sha256(b'config interface loopback\n')
        raw=backup_bytes();self.assertEqual(owner.verify_backup(raw,current),actor.sha256(raw))
        for members in ([('etc/config/network',b'foreign',tarfile.REGTYPE)],
                [('etc/config/network',b'',tarfile.SYMTYPE)],[('etc/passwd',b'root',tarfile.REGTYPE)],
                [('etc/config/network',b'x',tarfile.REGTYPE)]*2):
            with self.subTest(members=members),self.assertRaises(ValueError):owner.verify_backup(backup_bytes(members),current)

    def test_explicit_upgrade_header_and_real_clock_required_default_scale_header_refused(self):
        header=capture()[0];header['target']='bm-upgrade-acceptance'
        self.assertEqual(owner.observer_header(json.dumps(header).encode(),RUN,SHA,BOOT),header)
        for change in (lambda x:x.pop('target'),lambda x:x.__setitem__('target','bm-scale-s500'),lambda x:x.__setitem__('target','other'),
                       lambda x:x['generation'].__setitem__('bootId','0'*36),lambda x:x.__setitem__('seconds',True),
                       lambda x:x.__setitem__('mono',[1,1.0])):
            with self.subTest(change=change),self.assertRaises(ValueError):
                row=copy.deepcopy(header);change(row);owner.observer_header(json.dumps(row).encode(),RUN,SHA,BOOT)


class OrdinaryOwnerTests(unittest.TestCase):
    def test_driver_capture_uses_phase_specific_resource_budget(self):
        from test_notify_ordinary_actor import PROCESSES
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.processes=PROCESSES
            obj.staged={'source':'unchanged'};obj.metadata=lambda label:obj.staged
            calls=[];obj.command=lambda *args,**kw:calls.append((args,kw))
            for phase in ('resources','create','up','status','remove','cleanup'):
                obj.run_driver(phase,timeout_seconds=10)
                self.assertEqual(calls[-1][1],dict(cap=actor.driver_phase_bytes(phase),seconds=10,allow_failure=True))

    @unittest.skipUnless(os.name=='posix','owned transport requires POSIX')
    def test_resource_overflow_preserves_runner_primary_and_sentinel(self):
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
            obj.deadline=time.monotonic()+8;obj.cleanup_deadline=obj.deadline
            cap=actor.driver_phase_bytes('resources')
            obj.vm.ssh=[sys.executable,'-c',f'import sys;sys.stdout.buffer.write(b"x"*{cap+1})']
            with self.assertRaisesRegex(ValueError,'output exceeds bound'):
                obj.command('driver-resources',['/bin/true'],cap=cap,allow_failure=True,seconds=2)
            row=obj.row['commands'][0]
            # DS truncated means omitted bytes, not output-limit acceptance.
            # A complete cap+1 sentinel is untruncated but still over budget.
            self.assertFalse(row['stdout']['truncated']);self.assertEqual(row['stdout']['bytes'],cap+1)
            self.assertEqual(row['stdoutBytes'],cap+1)
            self.assertEqual(pathlib.Path(row['stdout']['path']).stat().st_size,cap+1)
            self.assertTrue(row['cleanup']['stopped']);self.assertIsNone(row['cleanup']['pendingPid'])

    def bare(self,root):
        obj=owner.OrdinaryOwner.__new__(owner.OrdinaryOwner)
        obj.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1',out=root,save=lambda:None,hostname='bm-upgrade-acceptance')
        obj.row=dict(preflightComplete=False,applied=False,compileJournal=[]);obj.console_pin=obj.backup_pin=None
        obj.run_id='a'*32;obj.raw_baseline=None;obj.actor_report=None;obj.created=False;obj.prepare_attempted=False
        obj.collector=None;obj.guard=lambda:None;obj.cleanup_mode=False;obj.sources={};obj.staged=None
        return obj

    def test_guard_rechecks_same_lease_sources_host_qemu_and_owned_vm(self):
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));events=[]
            obj.profile=dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223)
            obj.vm.profile=dict(obj.profile);obj.lease=42
            obj.tools={'source':'a'};obj.host={'host':'b'};obj.qemu={'pid':5};obj.inputs={};obj.sources={};obj.audit_pin=None
            obj.vm.ownership=lambda:events.append('ownership')
            with patch.object(owner,'verify_target_lock',side_effect=lambda profile,fd:events.append(('lease',fd))),\
                    patch.object(owner,'source_hashes',return_value=obj.tools),patch.object(owner,'host_identity',return_value=obj.host),\
                    patch.object(owner,'qemu_epoch',return_value=obj.qemu):
                owner.OrdinaryOwner.guard(obj);self.assertEqual(events,[('lease',42),'ownership'])
                for name in ('source_hashes','host_identity','qemu_epoch'):
                    with self.subTest(name=name),patch.object(owner,name,return_value={}),self.assertRaises(ValueError):owner.OrdinaryOwner.guard(obj)
                with patch.object(owner,'verify_target_lock',side_effect=ValueError('lease lost')),self.assertRaisesRegex(ValueError,'lease lost'):owner.OrdinaryOwner.guard(obj)

    def test_readonly_preflight_retains_three_bodies_console_and_verified_backup_no_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);obj=self.bare(root);events=[];current=census()
            current['configs'][0]['sha256']=actor.sha256(b'config interface loopback\n')
            obj.audit=None;obj.census=lambda label:(events.append(label),current)[1]
            obj.projection=lambda label,unused:(events.append(label),parsed())[1]
            def console(command,label,**kw):
                events.append('console');(root/(label+'.console')).write_bytes(('BM_ORDINARY_'+obj.run_id).encode())
                self.assertEqual(kw,dict(seconds=10,max_bytes=16384))
            obj.vm.console=console
            def command(label,argv,*args,**kw):
                events.append(label);self.assertEqual(argv,['/bin/tar','-C','/','-czf','-','etc/config']);return backup_bytes()
            obj.command=command;obj.preflight()
            self.assertTrue(obj.row['preflightComplete']);self.assertFalse(obj.row['applied'])
            self.assertFalse(obj.row['hotplugAuditQualified']);self.assertEqual(len(obj.row['rawBaseline']['hotplug']),3)
            self.assertTrue((root/'ordinary-configuration-backup.tar.gz').is_file())
            self.assertEqual(events,['preflight-census','preflight-state','console','configuration-backup','preflight-closing-census'])

    def test_native_compile_all_three_precedes_any_bridge_and_resources(self):
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.audit=audit_value();obj.directory=None;obj.processes={};events=[];files=[]
            obj.sources={name:(b'source '+name.encode(),dict(sha256=actor.sha256(b'source '+name.encode()))) for name in
                ('notify-ordinary-actor.uc','notify-observer.uc','notify-ordinary-restore.uc')}
            def command(label,argv,data=b'',**kw):
                events.append(label);owner.ds.timed_command(argv,1000)
                if label.startswith('stage-'):
                    name=label[6:]+'.uc';files.append(dict(name=name,sha256=actor.sha256(data)))
                if label.startswith('compile-'):files.append(dict(name=label[8:]+'.ucb',sha256='1'*64))
                return b''
            obj.command=command;obj.metadata=lambda label:dict(directory={'inode':5},files=copy.deepcopy(files))
            obj.compile_helper=lambda name:events.append('compile-'+name)
            obj.run_driver=lambda phase,**kw:(events.append('driver-'+phase),b'raw')[1]
            with patch.object(actor,'parse_driver_phase',return_value=None):obj.stage()
            self.assertEqual([e for e in events if e.startswith('compile-')],['compile-actor','compile-observer','compile-restore'])
            self.assertEqual(events[-1],'driver-resources');self.assertFalse(obj.row['applied'])
            obj.audit=None
            with self.assertRaisesRegex(ValueError,'reviewed'):obj.stage()

    def test_native_compile_receipts_normalize_mode_and_only_proved_successful_partial_is_owned(self):
        for fault in (None,'chmod','compile','absence','epoch'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.directory=dict(dev=dict(major=0,minor=1),inode=12,uid=0,gid=0,mode=0o700)
                identity=dict(dev=dict(major=0,minor=1),inode=13,uid=0,gid=0,mode=0o600)
                source=dict(name='actor.uc',identity=identity,bytes=123,sha256='a'*64)
                initial=dict(directory=obj.directory,files=[source]);obj.staged=copy.deepcopy(initial)
                expected=dict(directory=obj.directory,source={key:source[key] for key in ('identity','bytes','sha256')})
                output=dict(identity={**identity,'inode':14,'mode':0o644},bytes=42,sha256='b'*64)
                intent=dict(kind='compile-intent',name='actor',directory=obj.directory,source=expected['source'],outputAbsent=True)
                receipt=dict(kind='compile-output',name='actor',directory=obj.directory,source=expected['source'],compilerReturn=0,output=output)
                final=dict(kind='compile-complete',name='actor',output={**output,'identity':{**output['identity'],'mode':0o600}})
                rows=[intent,receipt,final];exitcode=0;errors=b''
                if fault=='compile':rows=[intent];exitcode=255;errors=b'compiler failed'
                if fault=='chmod':rows=[intent,receipt];exitcode=255;errors=b'chmod failed'
                if fault=='absence':rows[0]={**intent,'outputAbsent':False}
                obj.metadata=lambda label:copy.deepcopy(obj.staged)
                def fence(label):
                    if fault=='epoch' and label.endswith('creation-fence'):raise ValueError('five-daemon epoch drift')
                obj.check=fence
                def command(label,argv,data=b'',**kw):
                    owner.ds.timed_command(argv,12000);self.assertEqual(data,owner.COMPILE.encode())
                    self.assertEqual(json.loads(argv[-1]),expected)
                    return actor.DriverCapture(b''.join((json.dumps(row)+'\n').encode() for row in rows),errors,exitcode)
                obj.command=command
                if fault:
                    with self.assertRaises(ValueError):obj.compile_helper('actor')
                else:obj.compile_helper('actor')
                proved=fault in (None,'chmod');self.assertEqual(obj.row['compileJournal'][0]['creationProved'],proved)
                self.assertEqual(obj.row['compileJournal'][0]['normalized'],fault is None)
                if proved:
                    self.assertEqual(obj.staged['files'][1]['identity']['mode'],0o600 if fault is None else 0o644)
                else:self.assertEqual(obj.staged,initial)

    def test_actual_inspected_0700_compiler_output_is_proved_then_normalized_0600(self):
        # Independent typed compiler receipts exercise 0700-to-0600 normalization.
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.directory=dict(dev=dict(major=0,minor=42),inode=101,uid=0,gid=0,mode=0o700)
            source=dict(name='actor.uc',identity=dict(obj.directory,inode=102,mode=0o600),bytes=123,sha256='1'*64)
            obj.staged=dict(directory=obj.directory,files=[source]);obj.metadata=lambda label:copy.deepcopy(obj.staged);obj.check=lambda label:None
            expected=dict(directory=obj.directory,source={key:source[key] for key in ('identity','bytes','sha256')})
            output=dict(identity=dict(obj.directory,inode=103,mode=0o700),bytes=456,sha256='2'*64)
            rows=[dict(kind='compile-intent',name='actor',**expected,outputAbsent=True),
                  dict(kind='compile-output',name='actor',**expected,compilerReturn=0,output=output),
                  dict(kind='compile-complete',name='actor',output={**output,'identity':{**output['identity'],'mode':0o600}})]
            obj.command=lambda *args,**kw:actor.DriverCapture(b''.join((json.dumps(row)+'\n').encode() for row in rows),b'',0)
            obj.compile_helper('actor')
            self.assertEqual(obj.row['compileJournal'][0]['creationReceipt']['output']['identity']['mode'],0o700)
            self.assertTrue(obj.row['compileJournal'][0]['creationProved']);self.assertTrue(obj.row['compileJournal'][0]['normalized'])
            self.assertEqual(obj.staged['files'][1]['identity']['mode'],0o600)

    def test_retained_kit_inspection_only_records_facts_and_never_adopts_old_files(self):
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.before=dict(bootId=BOOT);seen=[]
            obj.sources={'notify-ordinary-kit-inspect.uc':(b'fixed inspected script',{})}
            row=dict(schema=1,hostname='bm-upgrade-acceptance',bootId=BOOT,path='/tmp/bm-rig-transition-123',
                directory=dict(mode=0o700),files=[dict(name='actor.ucb',mode=0o644)],adoptionsAllowed=False)
            obj.check=lambda label:seen.append(label)
            obj.command=lambda label,argv,data,**kw:(seen.append((argv,data)),json.dumps(row).encode())[1]
            self.assertEqual(obj.inspect_kit(row['path']),row)
            self.assertIsNone(obj.staged);self.assertFalse(obj.created);self.assertFalse(obj.row['applied'])
            self.assertEqual(seen[0],'inspect-kit-before');self.assertEqual(seen[-1],'inspect-kit-after')
            with self.assertRaises(ValueError):obj.inspect_kit('/etc/config')

    def test_close_refuses_ambiguous_prepare_or_unrestored_fixture_and_never_deletes(self):
        for ambiguous in (False,True):
            with self.subTest(ambiguous=ambiguous),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.prepare_attempted=True;obj.created=not ambiguous
                obj.actor_report=dict(restored=False);obj.census=lambda label:None
                obj.command=lambda *args,**kw:self.fail('must not delete unproved owned state')
                with self.assertRaises(ValueError):obj.close()
                self.assertFalse(obj.row['cleanup']['complete']);self.assertFalse(obj.row['complete'])

    def test_close_exact_owned_kit_uses_bounded_stdin_metadata_not_oversize_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.created=obj.prepare_attempted=True;obj.row['preflightComplete']=True
            obj.staged=dict(directory=dict(inode=5),files=[dict(name='actor.uc',sha256='1'*64,bytes=4,identity=dict(inode=6))])
            obj.metadata=lambda label:copy.deepcopy(obj.staged);obj.census=lambda label:None;seen=[]
            def command(label,argv,data=b'',**kw):
                owner.ds.timed_command(argv,1000);seen.append((label,argv,data));return b'closed\n'
            obj.command=command;obj.close()
            self.assertTrue(obj.row['cleanup']['complete']);self.assertTrue(obj.row['complete'])
            self.assertEqual(seen[0][1],['/usr/bin/ucode','--','-',obj.vm.remote])
            self.assertIn(b'"actor.uc"',seen[0][2]);self.assertNotIn(b'EXPECTED_KIT',seen[0][2])

    def test_real_run_owner_finally_closes_on_preflight_compile_actor_and_cleanup_fault(self):
        for fault in ('preflight','stage','actor','close',None):
            with self.subTest(fault=fault):
                events=[]
                class Fake:
                    def __init__(self,vm,*args):
                        self.row=dict(complete=False);self.sources={'notify-ordinary-actor.uc':(b'',dict(sha256=SHA))};self.collector=None
                    def preflight(self):
                        events.append('preflight')
                        if fault=='preflight':raise ValueError('preflight failed')
                    def stage(self):
                        events.append('stage')
                        if fault=='stage':raise ValueError('compile failed')
                    def close(self):
                        events.append('close');self.row['complete']=not self.row.get('error')
                        if fault=='close':raise ValueError('close failed')
                    def guard(self):events.append('guard')
                def protocol(*args,**kw):
                    events.append('actor')
                    return dict(complete=fault!='actor')
                with patch.object(owner,'OrdinaryOwner',Fake),patch.object(owner,'OrdinaryCollector',lambda obj:object()),patch.object(actor,'run_ordinary_actor',protocol):
                    result=owner.run_owner(SimpleNamespace(save=lambda:None),42)
                self.assertIn('close',events);self.assertEqual(result.row['complete'],fault is None)
                if fault=='stage':self.assertNotIn('actor',events)

    def test_collector_factory_assigned_before_prepare_and_close_and_publication_fail_closed(self):
        for fault in (None,'constructor','factory','prepare','collector-close','publication'):
            with self.subTest(fault=fault):
                events=[];made=[]
                class Fake:
                    def __init__(self,*args):
                        if fault=='constructor':raise ValueError('owner constructor failed before mutation')
                        self.row=dict(complete=False);self.sources={'notify-ordinary-actor.uc':(b'',dict(sha256=SHA))};self.collector=None;made.append(self)
                    def preflight(self):events.append('preflight')
                    def stage(self):events.append('stage')
                    def close(self):
                        events.append('owner-close')
                        if self.collector is not None:self.collector.close()
                        self.row['complete']=not self.row.get('error')
                    def guard(self):
                        events.append('guard')
                        if fault=='publication':raise ValueError('publication fence failed')
                class Collector:
                    def prepare(self):
                        self_assigned=made[0].collector is self;events.append('prepare');assert self_assigned
                        if fault=='prepare':raise ValueError('prepare failed')
                    def close(self):
                        events.append('collector-close')
                        if fault=='collector-close':raise ValueError('collector close failed')
                def factory(obj):
                    events.append('factory')
                    if fault=='factory':raise ValueError('factory failed')
                    return Collector()
                def protocol(obj,collector,**kw):events.append('actor');return dict(complete=True)
                with patch.object(owner,'OrdinaryOwner',Fake),patch.object(actor,'run_ordinary_actor',protocol):
                    if fault in ('constructor','publication'):
                        with self.assertRaises(ValueError):owner.run_owner(SimpleNamespace(save=lambda:None),42,collector_factory=factory)
                    else:owner.run_owner(SimpleNamespace(save=lambda:None),42,collector_factory=factory)
                if fault=='constructor':self.assertEqual(events,[]);continue
                self.assertEqual(made[0].row['complete'],fault is None)
                if fault=='factory':self.assertNotIn('prepare',events)
                else:self.assertIn('collector-close',events)
                if fault=='prepare':self.assertNotIn('actor',events)
                if fault=='publication':self.assertFalse(made[0].row['protocol']['complete'])

    @unittest.skipUnless(os.name=='posix','owned bounded transport requires POSIX')
    def test_actual_bounded_local_transport_retains_nonzero_rpc_error_without_accepting_timeout(self):
        for rc in (0,4,-1):
            with self.subTest(rc=rc),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                obj.deadline=time.monotonic()+5;obj.cleanup_deadline=obj.deadline
                source="import sys;sys.stdout.write('rpc');sys.stderr.write('bm-decision-command rc="+str(rc)+"\\n');sys.exit("+str(0 if rc==0 else 1)+")"
                obj.vm.ssh=[sys.executable,'-c',source]
                if rc<0:
                    with self.assertRaisesRegex(ValueError,'closure incomplete'):obj.command('test',['/bin/true'],allow_failure=True,seconds=1)
                else:
                    got=obj.command('test',['/bin/true'],allow_failure=True,seconds=1)
                    self.assertEqual(got,actor.DriverCapture(b'rpc',b'',rc))
                row=obj.row['commands'][0];self.assertEqual(row['state'],'finished');self.assertTrue(row['cleanup']['stopped'])
                self.assertTrue(pathlib.Path(row['stdout']['path']).is_file())

    def test_actual_runtime_stderr_not_found_warning_still_refuses_successful_command(self):
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
            obj.deadline=time.monotonic()+5;obj.cleanup_deadline=obj.deadline
            source="import sys;sys.stdout.write('removed\\n');sys.stderr.write('Command failed: Not found\\nbm-decision-command rc=0\\n')"
            obj.vm.ssh=[sys.executable,'-c',source]
            with self.assertRaisesRegex(ValueError,'command failed/stderr'):obj.command('test',['/bin/true'],seconds=1)
            row=obj.row['commands'][0];self.assertEqual(row['exit'],0);self.assertEqual(row['stderr']['bytes'],51)

    @unittest.skipUnless(os.name=='posix','owned bounded transport requires POSIX')
    def test_declared_three_nested_returns_preserve_raw_and_default_duplicate_refusal(self):
        marker=b'bm-decision-command rc=0\n'
        cases=[('declared',marker*4,3,True),('default',marker*4,0,False),
            ('missing',marker*3,3,False),('extra',marker*5,3,False),
            ('inner-failed',b'bm-decision-command rc=4\n'+marker*3,3,False),
            ('inner-unknown',b'bm-decision-command rc=-1\n'+marker*3,3,False),
            ('outer-failed',marker*3+b'bm-decision-command rc=4\n',3,False),
            ('outer-unknown',marker*3+b'bm-decision-command rc=-1\n',3,False),
            ('malformed',marker*3+b'bm-decision-command rc=false\n',3,False),
            ('suffix',marker*4+b'noise\n',3,False),('single',marker,0,True)]
        for name,raw,nested,accepted in cases:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                obj.deadline=time.monotonic()+5;obj.cleanup_deadline=obj.deadline
                obj.vm.ssh=[sys.executable,'-c',"import sys;sys.stdout.buffer.write(b'body');sys.stderr.buffer.write("+repr(raw)+")"]
                if accepted:
                    got=obj.command('test',['/bin/true'],allow_failure=True,seconds=1,expected_nested_returns=nested)
                    self.assertEqual(got,actor.DriverCapture(b'body',marker*nested,0))
                else:
                    with self.assertRaises(ValueError):
                        obj.command('test',['/bin/true'],allow_failure=True,seconds=1,expected_nested_returns=nested)
                row=obj.row['commands'][0];self.assertEqual(row['state'],'finished');self.assertTrue(row['cleanup']['stopped'])
                self.assertEqual(pathlib.Path(row['stderr']['path']).read_bytes(),raw)
                self.assertEqual(row['stderr']['sha256'],actor.sha256(raw));self.assertFalse(row['stderr']['truncated'])

    def test_nested_contract_typed_bounds_and_closure_receipts_refuse(self):
        for nested,allow in [(True,True),(False,True),(-1,True),(1,True),(2,True),(4,True),('3',True),(3,False),(3,1)]:
            with self.subTest(nested=nested,allow=allow),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                with patch.object(owner.ds,'bounded_command') as bounded:
                    with self.assertRaisesRegex(ValueError,'fixed nested return contract'):
                        obj.command('test',['/bin/true'],allow_failure=allow,expected_nested_returns=nested)
                    bounded.assert_not_called();self.assertEqual(obj.row['commands'],[])
        for fault in ('stdout-truncated','stderr-truncated','cleanup-pending','child-unknown','bool-return','missing-returns','transport-failed'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                obj.deadline=time.monotonic()+5;obj.cleanup_deadline=obj.deadline
                obj.vm.ssh=['local-fixture-never-executed']
                def bounded(argv,**kwargs):
                    row=kwargs['record'];row.update(state='finished',exit=0,remoteSystemReturns=[0]*4,remoteDescendantsUnknown=False,
                        cleanup=dict(stopped=True),stdout=dict(truncated=False),stderr=dict(truncated=False))
                    if fault.endswith('-truncated'):row[fault.split('-')[0]]['truncated']=True
                    elif fault=='cleanup-pending':row['cleanup']['stopped']=False
                    elif fault=='child-unknown':row['remoteDescendantsUnknown']=True
                    elif fault=='bool-return':row['remoteSystemReturns'][0]=False
                    elif fault=='transport-failed':row.update(exit=-9,error='TimeoutError: deadline')
                    else:row.pop('remoteSystemReturns')
                    return dict(stdout=b'',stderr=b'bm-decision-command rc=0\n'*4)
                with patch.object(owner.ds,'bounded_command',bounded),self.assertRaisesRegex(ValueError,'closure incomplete'):
                    obj.command('test',['/bin/true'],allow_failure=True,expected_nested_returns=3)

    @unittest.skipUnless(os.name=='posix','owned bounded transport requires POSIX')
    def test_nested_markers_do_not_mask_local_transport_timeout(self):
        raw=b'bm-decision-command rc=0\n'*4
        with tempfile.TemporaryDirectory() as directory:
            obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
            obj.deadline=time.monotonic()+.2;obj.cleanup_deadline=obj.deadline
            obj.vm.ssh=[sys.executable,'-c',"import sys,time;sys.stderr.buffer.write("+repr(raw)+");sys.stderr.flush();time.sleep(5)"]
            with self.assertRaisesRegex(ValueError,'closure incomplete'):
                obj.command('test',['/bin/true'],allow_failure=True,seconds=1,expected_nested_returns=3)
            row=obj.row['commands'][0];self.assertIn('deadline',row['error']);self.assertNotEqual(row['exit'],0)
            self.assertEqual(pathlib.Path(row['stderr']['path']).read_bytes(),raw);self.assertTrue(row['cleanup']['stopped'])


    def test_hard_output_is_exact_bool_and_only_true_is_forwarded(self):
        for value in (False, True):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                obj.deadline=time.monotonic()+5;obj.cleanup_deadline=obj.deadline
                obj.vm.ssh=['local-fixture-never-executed'];calls=[]
                def bounded(argv,**kwargs):
                    calls.append(kwargs)
                    kwargs['record'].update(state='finished',exit=0,remoteSystemReturns=[0],
                        remoteDescendantsUnknown=False,cleanup=dict(stopped=True),
                        stdout=dict(truncated=False),stderr=dict(truncated=False))
                    return dict(stdout=b'body',stderr=b'bm-decision-command rc=0\n')
                with patch.object(owner.ds,'bounded_command',bounded):
                    self.assertEqual(obj.command('hard',['/bin/true'],hard_output=value),b'body')
                self.assertEqual(calls[0].get('hard_output'),True if value else None)
                self.assertEqual('hard_output' in calls[0],value)
                self.assertNotIn('aggregate_cap',calls[0])
                self.assertEqual(calls[0]['stderr_cap'],16384)
        for value in (0,1,None,'true'):
            with self.subTest(value=value),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                with patch.object(owner.ds,'bounded_command') as bounded, self.assertRaisesRegex(ValueError,'explicit bool'):
                    obj.command('hard',['/bin/true'],hard_output=value)
                bounded.assert_not_called();self.assertEqual(obj.counter,0)
                self.assertEqual(obj.row['commands'],[])

    @unittest.skipUnless(os.name=='posix','owned hard transport requires POSIX')
    def test_hard_output_actual_local_transport_preserves_direct_return_contract(self):
        for rc in (0,4):
            with self.subTest(rc=rc),tempfile.TemporaryDirectory() as directory:
                obj=self.bare(pathlib.Path(directory));obj.counter=0;obj.row['commands']=[]
                obj.deadline=time.monotonic()+5;obj.cleanup_deadline=obj.deadline
                obj.vm.ssh=[sys.executable,'-c',
                    'import sys;sys.stdout.write("rpc");sys.stderr.write("bm-decision-command rc='+str(rc)+'\\n");sys.exit('+str(0 if rc==0 else 1)+')']
                got=obj.command('hard',['/bin/true'],hard_output=True,allow_failure=True,seconds=1)
                self.assertEqual(got,actor.DriverCapture(b'rpc',b'',rc))
                row=obj.row['commands'][0]
                self.assertTrue(row['cleanup']['stopped'])
                self.assertFalse(row['stdout']['truncated'])
                self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(),b'rpc')


class OrdinaryCollectorTests(unittest.TestCase):
    def test_actual_analyzer_requires_nonquiet_all_five_up_receipts_and_keeps_drop_unknown(self):
        for missing in (False,True):
            with self.subTest(missing=missing),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);rows=capture(5);rows[0]['target']='bm-upgrade-acceptance'
                for row,name in zip(rows[1:-1],actor.NAMES):row['payload']['data']['interface']=name
                if missing:rows[1]['payload']['data']['up']=False
                fake=SimpleNamespace(vm=SimpleNamespace(out=root,save=lambda:None),row={},before=dict(bootId=BOOT),
                    guard=lambda:None,sources={'notify-observer.uc':(b'',dict(sha256=SHA))})
                collector=owner.OrdinaryCollector(fake);collector.run=RUN;collector.began=time.monotonic()
                collector.child=SimpleNamespace(wait=lambda **kw:None,returncode=0);collector.close=lambda:None
                collector.stdout.write_bytes(encode(rows));collector.stderr.write_bytes(b'bm-decision-command rc=0\n')
                if missing:
                    with self.assertRaisesRegex(ValueError,'quiet'):collector.finish()
                    self.assertFalse(collector.row['complete'])
                else:
                    proof=collector.finish();self.assertTrue(proof['complete']);self.assertIsNone(proof['deliveryDrop'])
                    self.assertEqual(proof['observedFixtureUpCounts'],{name:1 for name in actor.NAMES})
                    self.assertFalse(proof['proof']['measurementComplete'])


class OrdinaryCliTests(unittest.TestCase):
    def tool(self):return runpy.run_path(str(RIG/'measure-notify-vm.py'))['main']
    def profile(self,root,role='upgrade'):
        path=root/'profile.json';name,port,base=('bm-upgrade-acceptance',2223,'bm-upgrade-acceptance') if role=='upgrade' else ('bm-scale-s500',2222,'bm-rig')
        path.write_text(json.dumps(dict(schema=1,role=role,name=name,host='127.0.0.1',port=port,rigRoot=str(root/base))))
        return path

    def test_offline_upgrade_plan_has_no_lease_vm_or_host_contact_and_no_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=self.profile(root);out=root/'out';main=self.tool()
            with patch.dict(main.__globals__,target_lock=lambda *args:self.fail('offline lease contact')),patch.object(owner,'host_identity',side_effect=AssertionError('host contact')):
                code=main(['--profile',str(profile),'--out',str(out),'--mode','ordinary-actor','--maintenance','--plan'])
            row=json.loads((out/'result.json').read_text());self.assertEqual(code,0)
            self.assertEqual((row['target'],row['ssh']),('bm-upgrade-acceptance','127.0.0.1:2223'))
            self.assertTrue(row['planReady']);self.assertFalse(row['complete']);self.assertFalse(row['actorQualified'])
            self.assertFalse(row['measurementComplete']);self.assertTrue(all(x is None for x in row['metrics'].values()))

    def test_conflicting_flags_missing_audit_and_scale_or_unlisted_target_refuse_before_output(self):
        for role,flags in (('upgrade',[]),('scale',['--plan']),('upgrade',['--plan','--seconds','9']),
                           ('upgrade',['--plan','--queue-samples','31']),('upgrade',['--plan','--actor-hotplug-audit','missing']),
                           ('upgrade',['--plan','--wire-clients','x','--wire-sha256','y'])):
            with self.subTest(role=role,flags=flags),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);profile=self.profile(root,role);out=root/'out'
                with self.assertRaises((ValueError,SystemExit,FileNotFoundError)):
                    self.tool()(['--profile',str(profile),'--out',str(out),'--mode','ordinary-actor','--maintenance',*flags])
                self.assertFalse(out.exists())
        profile=dict(role='upgrade',name='unlisted',host='127.0.0.1',port=2223,rigRoot='/tmp/bm-upgrade-acceptance')
        with self.assertRaises(ValueError):owner.exact_target(profile)

    def test_readonly_actual_cli_keeps_actor_false_and_demotes_failed_final_publication_fence(self):
        for fault in (None,'guard'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);profile=self.profile(root);out=root/'out';main=self.tool();events=[]
                @contextlib.contextmanager
                def lease(profile):events.append('lease');yield 42;events.append('released')
                def run(vm,fd,**kw):
                    events.append('preflight');self.assertTrue(kw['preflight_only']);self.assertEqual(fd,42)
                    vm.report['ordinaryActor']=dict(complete=True,applied=False,preflightComplete=True)
                    vm.save()
                    def guard():
                        events.append('guard')
                        if fault:raise ValueError('closing fence failed')
                    return SimpleNamespace(guard=guard)
                with patch.object(owner,'run_owner',run),patch.dict(main.__globals__,target_lock=lease,
                        os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
                    code=main(['--profile',str(profile),'--out',str(out),'--mode','ordinary-actor','--maintenance','--actor-preflight'])
                row=json.loads((out/'result.json').read_text());self.assertEqual(events[-1],'released')
                self.assertEqual(code,0 if fault is None else 1);self.assertFalse(row['actorQualified']);self.assertFalse(row['measurementComplete'])
                if fault:self.assertFalse(row['ordinaryActor']['complete']);self.assertTrue((out/'unclosed-result.json').is_file())

class OrdinaryGuestSyntaxTests(unittest.TestCase):
    def runtime(self):
        binary=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(binary,'actual pinned UCODE_BIN required')
        args=[binary]
        if os.environ.get('UCODE_FS_DIR'):args+=['-L',os.environ['UCODE_FS_DIR']+'/*.so']
        return args

    def test_exact_guest_sources_and_fixed_inline_fragments_compile_syntax_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            # Nonexecuting import fixture on the host; actual guest native ubus
            # and uloop must compile before mutation in OrdinaryOwner.stage().
            (root/'ubus.uc').write_text("export function connect(){die('syntax only');};\n")
            (root/'uloop.uc').write_text("export function init(){}; export function timer(){}; export function end(){}; export function run(){}; export function done(){};\n")
            args=[*self.runtime(),'-L',str(root)+'/*.uc']
            sources=[(name,(RIG/name).read_text()) for name in ('notify-ordinary-actor.uc','notify-ordinary-state.uc','notify-ordinary-restore.uc','notify-observer.uc','notify-ordinary-kit-inspect.uc')]
            sources.append(('compile-wrapper',owner.COMPILE))
            tree=ast.parse(pathlib.Path(owner.__file__).read_text())
            for node in ast.walk(tree):
                if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='code' for t in node.targets) and isinstance(node.value,ast.Constant):
                    sources.append(('inline-'+str(node.lineno),node.value.value.replace('EXPECTED_KIT','{"directory":{},"files":[]}')))
            self.assertGreaterEqual(len(sources),9)
            for index,(name,source) in enumerate(sources):
                path=root/(str(index)+'.uc');path.write_text(source)
                got=subprocess.run([*args,'-c','-o',str(path)+'.ucb',str(path)],capture_output=True,timeout=10)
                self.assertEqual(got.returncode,0,(name,got.stderr))

    def test_observer_default_and_explicit_whitelist_run_on_actual_ucode(self):
        text=(RIG/'notify-observer.uc').read_text();prefix=text[text.index('let run ='):text.index('let boot =')]
        program=prefix+"print(target+'\\n');"
        for target,expected in ((None,'bm-scale-s500'),('bm-scale-s500','bm-scale-s500'),('bm-upgrade-acceptance','bm-upgrade-acceptance'),('unlisted',None),('',None)):
            with self.subTest(target=target):
                env={**os.environ,'BM_NOTIFY_RUN':RUN,'BM_NOTIFY_SHA':SHA,'BM_NOTIFY_SECONDS':'10'};env.pop('BM_NOTIFY_TARGET',None)
                if target is not None:env['BM_NOTIFY_TARGET']=target
                got=subprocess.run([*self.runtime(),'-e',program],env=env,capture_output=True,timeout=5)
                self.assertEqual(got.returncode==0,expected is not None)
                if expected:self.assertEqual(got.stdout,(expected+'\n').encode())

    def test_both_exact_broad_absence_fragments_execute_with_strict_rc_lines_loopback_and_no_fixture(self):
        tree=ast.parse(pathlib.Path(owner.__file__).read_text())
        code=next(node.value.value for node in ast.walk(tree) if isinstance(node,ast.Assign)
            and isinstance(node.value,ast.Constant) and isinstance(node.value.value,str)
            and 'ordinary bridge delete CAS' in node.value.value)
        fragment=code[code.index('let f=fs.popen'):code.index('let root=')]
        restore=(RIG/'notify-ordinary-restore.uc').read_text()
        self.assertEqual(fragment,restore[restore.index('let f=fs.popen'):restore.index('if(e.exists)')])
        prefix="""let input=json(getenv('BM_ABSENCE_FIXTURE')),reads=0;
let fs={popen:function(command,mode){if(command!="ubus -t 5 list 'network.interface.*'"||mode!='r')die('probe command differs');return {read:function(){return reads++?input.extra:input.body;},close:function(){return input.rc;}};}};
"""
        cases=[('network.interface.loopback\n',0,None,True),('network.interface.lan\nnetwork.interface.loopback\n',0,None,True),
            ('',0,None,False),('network.interface.loopback',0,None,False),('network.interface.lan\n',0,None,False),
            ('network.interface.loopback\nnetwork.interface.loopback\n',0,None,False),
            ('network.interface.loopback\nnetwork.interface.bmg01_001\n',0,None,False),
            ('network.interface.loopback\nnetwork.interface.bmg-foreign\n',0,None,False),
            ('network.interface.loopback\n\n',0,None,False),('network.interface.loopback\ninvalid line\n',0,None,False),
            ('network.interface.loopback\n',4,None,False),('network.interface.loopback\n',0,'x',False),
            (None,0,None,False),('network.interface.loopback\n'+'a'*32768,0,None,False)]
        for body,rc,extra,ok in cases:
            with self.subTest(body=repr(body)[:80],rc=rc,extra=extra):
                env={**os.environ,'BM_ABSENCE_FIXTURE':json.dumps(dict(body=body,rc=rc,extra=extra))}
                got=subprocess.run([*self.runtime(),'-e',prefix+fragment+"print('absent\\n');"],env=env,capture_output=True,timeout=5)
                self.assertEqual(got.returncode==0,ok,got.stderr)
                if ok:self.assertEqual(got.stdout,b'absent\n');self.assertEqual(got.stderr,b'')



class OrdinaryDynamicClientNativeTests(unittest.TestCase):
    runtime=OrdinaryGuestSyntaxTests.runtime

    def binding(self):
        # The dynamic-instance RPC shape: core counts explicit direct bindings.
        return dict(read=True,complete=True,core=dict(ready=True,bindings=0),
            instances=[dict(id='rig_clients',enabled=True,ready=True,lan='lan',carrier='eth2',
                sticky=True,remap=True,clientsPerWan=2,lanCidr='10.10.0.0/21',cidrs=['10.10.0.0/21'],
                range=None,bound=1000,devices=1000,carrying=500,seats=1000,waiting=0,held=0,free=0,reason='')],
            configured=[dict(id='rig_clients',enabled=True,usable=True,lan='lan',carrier='eth2',sticky=True,
                remap=True,clientsPerWan=2,rangeFrom='',rangeTo='')])

    def count(self,binding):
        source=(RIG/'notify-ordinary-state.uc').read_text()
        check=source[source.index('function check('):source.index('function text(')]
        helper=source[source.index('function scaleLanCount('):source.index("let scale=host==")]
        program=check+helper+"printf('%J\\n',scaleLanCount(json(getenv('BM_DYNAMIC_BINDING'))));"
        return subprocess.run([*self.runtime(),'-e',program],capture_output=True,timeout=5,
            env={**os.environ,'BM_DYNAMIC_BINDING':json.dumps(binding)})

    def test_real_ucode_dynamic_1000_with_zero_direct_bindings_and_same_export(self):
        value=self.binding();got=self.count(value)
        self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'1000\n')
        source=(RIG/'notify-ordinary-state.uc').read_text()
        self.assertIn('lanCount=scaleLanCount(binding);',source)
        self.assertIn('pool.sessions===500&&lanCount===1000',source)
        self.assertIn('lanCount:lanCount}',source)
        self.assertIn('binding.core.bindings===0',source)  # Idle-only domain remains strict.

    def address_file(self,path,cap):
        source=(RIG/'notify-ordinary-state.uc').read_text()
        check=source[source.index('function check('):source.index('function text(')]
        command=source[source.index('function command('):source.index('function metadata(')]
        program="import * as fs from 'fs';\n"+check+command+"let v=command("+json.dumps('/bin/cat '+str(path))+','+str(cap)+");printf('%d\\n',length(v));"
        return subprocess.run([*self.runtime(),'-e',program],capture_output=True,timeout=5)

    def test_real_ucode_scale_address_pipe_limit_retains_idle_and_shared_caps(self):
        source=(RIG/'notify-ordinary-state.uc').read_text()
        self.assertIn("addresses:command('ip -o address show',65536)",source)
        self.assertIn("addresses:plane('ip -o address show',262144)",source)
        self.assertIn("rawPlaneBytes<=2097152",source)
        self.assertIn("rawPlaneBytes+length(encoded)<=4194304",source)
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'addresses'
            path.write_bytes(b'x'*117855)  # Retained full500-WAN address-body size.
            got=self.address_file(path,262144)
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'117855\n')
            got=self.address_file(path,65536);self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
            path.write_bytes(b'x'*262144)
            got=self.address_file(path,262144)
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'262144\n')
            path.write_bytes(b'x'*262145)
            got=self.address_file(path,262144);self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')

    def test_real_ucode_partial_unread_missing_and_direct_count_cannot_hide_clients(self):
        cases=[]
        for value in (None,False,[],0):
            bad=self.binding();bad['core']=value;cases.append(bad)
        bad=self.binding();del bad['core'];cases.append(bad)
        for key in ('read','complete'):
            for value in (False,None,1,'true'):
                bad=self.binding();bad[key]=value;cases.append(bad)
        for key,value in (('bound',999),('bound',None),('bound','1000'),('devices',999),('carrying',499),
                ('ready',False),('waiting',1),('held',1),('free',1),('clientsPerWan',1),('sticky',False)):
            bad=self.binding();bad['instances'][0][key]=value;bad['core']['bindings']=1000;cases.append(bad)
        bad=self.binding();del bad['instances'][0]['bound'];cases.append(bad)
        for key in ('instances','configured'):
            for value in (None,[],[{},{}]):
                bad=self.binding();bad[key]=value;cases.append(bad)
        for key,value in (('id','foreign'),('usable',False),('carrier','eth3'),('rangeFrom','10.10.0.2')):
            bad=self.binding();bad['configured'][0][key]=value;cases.append(bad)
        for value in cases:
            with self.subTest(value=value):
                got=self.count(value);self.assertNotEqual(got.returncode,0)
                self.assertEqual(got.stdout,b'');self.assertIn(b'ordinary state: scale ',got.stderr)


class OrdinaryProcessStatNativeTests(unittest.TestCase):
    runtime=OrdinaryGuestSyntaxTests.runtime

    def stat_body(self,pid='123',comm='worker',state='S',ppid='42'):
        fields=[state,ppid]+['0']*48;fields[19]='12345'
        return pid+' ('+comm+') '+' '.join(fields)+'\n'

    def parse_stat(self,body,pid='123'):
        source=(RIG/'notify-ordinary-state.uc').read_text()
        check=source[source.index('function check('):source.index('function same(')]
        helper=source[source.index('function processStat('):source.index('function proc(')]
        program=check+helper+"let input=json(getenv('BM_STAT_FIXTURE'));printf('%J\\n',processStat(input.body,input.pid));"
        got=subprocess.run([*self.runtime(),'-e',program],env={**os.environ,'BM_STAT_FIXTURE':json.dumps(dict(body=body,pid=pid))},capture_output=True,timeout=5)
        self.assertLessEqual(len(got.stdout)+len(got.stderr),8192)
        return got

    def test_real_ucode_final_delimiter_all_linux_states_and_multiline_comm(self):
        for state in 'RSDZTtXxKWPI':
            for comm in ('worker','space name','nested (worker) end','line\nworker','embedded ) R 99 (tail'):
                with self.subTest(state=state,comm=comm):
                    got=self.parse_stat(self.stat_body(comm=comm,state=state))
                    self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stderr,b'')
                    self.assertEqual(json.loads(got.stdout),dict(pid=123,state=state,ppid=42))
        for pid,ppid in (('1','0'),('4194304','4194304')):
            with self.subTest(pid=pid,ppid=ppid):
                got=self.parse_stat(self.stat_body(pid=pid,ppid=ppid),pid)
                self.assertEqual(got.returncode,0,got.stderr)
                self.assertEqual(json.loads(got.stdout),dict(pid=int(pid),state='S',ppid=int(ppid)))

    def test_real_ucode_malformed_pid_state_parent_truncation_and_caps_refuse(self):
        body=self.stat_body()
        cases=[(None,'123'),('', '123'),('123 worker S 42','123'),(body,'124'),(body,'0123'),
            (self.stat_body(pid='4194305'),'4194305'),(self.stat_body(state='Q'),'123'),
            (self.stat_body(state='SS'),'123'),(self.stat_body(ppid='-1'),'123'),
            (self.stat_body(ppid='x'),'123'),(self.stat_body(ppid='042'),'123'),
            (self.stat_body(ppid='4194305'),'123'),('123 (worker) S 42\n','123'),
            (body.replace('12345','bad'),'123'),(body+'x'*8193,'123')]
        for value,pid in cases:
            with self.subTest(pid=pid,value=repr(value)[:100]):
                got=self.parse_stat(value,pid);self.assertNotEqual(got.returncode,0)
                self.assertEqual(got.stdout,b'');self.assertIn(b'process stat malformed',got.stderr)

    def test_real_ucode_diagnostic_is_bounded_nonsecret_and_census_keeps_owned_epoch(self):
        secret='secret-command-and-comm-729ec8'
        got=self.parse_stat(self.stat_body(comm=secret,state='Q'))
        self.assertNotEqual(got.returncode,0);self.assertNotIn(secret.encode(),got.stdout+got.stderr)
        self.assertIn(b'pid=123 bytes=',got.stderr);self.assertIn(b'delimiter=',got.stderr);self.assertIn(b'state=Q',got.stderr)
        self.assertLess(len(got.stderr),4096)
        source=(RIG/'notify-ordinary-state.uc').read_text()
        self.assertIn("if(stat==null){check(!fs.lstat('/proc/'+pid),'process stat unread');continue;}",source)
        self.assertIn("check(length(stat)<=8192,'process stat capped');let parsed=processStat(stat,pid);",source)
        self.assertIn('if(parsed.ppid==processes.netifd.pid)push(children,proc(parsed.pid,null));',source)
        self.assertIn('length(procNames)<=32768',source)

class BeforeUpSourceTransactionTests(unittest.TestCase):
    """Actual source reads/owner guards and local children; no VM safety grant."""
    def fixture(self, directory):
        import rig_runner
        import notify_p2_capture as p2
        import notify_ordinary_capture as composite
        import notify_source_capture as source
        import notify_ordinary_receivers as receivers
        from test_notify_p2_capture import P2WatchdogContextTests
        root = pathlib.Path(directory); source_root = root/'sources'; source_root.mkdir()
        (source_root/'tool.py').write_bytes(b'original source\n')
        for key in ('profilePath','identity','knownHosts'): (root/key).write_bytes((key+'\n').encode())
        capture, outer, lifecycle, context = P2WatchdogContextTests().capture()
        parent = capture.owner; io_owner = lifecycle.io
        profile = dict(name='bm-upgrade-acceptance',role='upgrade',host='127.0.0.1',port=2223,
            **{key:str(root/key) for key in ('profilePath','identity','knownHosts')})
        parent.profile = dict(profile); parent.vm.profile = dict(profile); parent.vm.hostname = profile['name']
        lifecycle.vm.profile = dict(profile); lifecycle.vm.hostname = profile['name']
        lifecycle.root = lifecycle.remote+'/notify-receiver'
        lifecycle.parts['verify-diagnostic.sh'] = '#!/bin/sh\nset -eu\ntrue\n'
        lifecycle.script_pins['verify-diagnostic.sh'] = actor.sha256(lifecycle.parts['verify-diagnostic.sh'].encode())
        lifecycle.receivers = {role:dict(role=role,pid=800+i,startTicks=str(900+i)) for i,role in enumerate(receivers.ALL_ROLES)}
        lifecycle.local_pins = []
        lifecycle.report['closingRaw'] = {'pins':{}}
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(rig_runner,'RIG',source_root))
        stack.enter_context(patch.object(owner,'verify_target_lock',lambda *args:None))
        stack.enter_context(patch.object(owner,'host_identity',lambda:{'host':'fixed'}))
        stack.enter_context(patch.object(owner,'qemu_epoch',lambda profile:{'pid':123,'start':'456'}))
        observations = []
        real_hashes = rig_runner.source_hashes
        def observed_hashes():
            value = real_hashes(); observations.append(dict(value)); return value
        stack.enter_context(patch.object(owner,'source_hashes',observed_hashes))
        for index,o in enumerate((parent,io_owner)):
            o.profile = dict(profile); o.vm = parent.vm if o is parent else lifecycle.vm
            o.vm.profile = dict(profile); o.vm.out = root/str(index); o.vm.out.mkdir()
            o.vm.save = lambda:None; o.vm.ownership = lambda:None
            o.vm.ssh = [sys.executable,'-B','-c',
                "import sys,hashlib,json;b=sys.stdin.buffer.read();print(json.dumps({'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}));sys.stderr.write('bm-decision-command rc=0\\n')"]
            o.host = {'host':'fixed'}; o.qemu = {'pid':123,'start':'456'}; o.tools = observed_hashes()
            o.inputs = {key:owner.read_file(profile[key],1<<20)[1] for key in ('profilePath','identity','knownHosts')}
            o.sources = {name:owner.read_file(RIG/name,65536) for name in
                ('notify-ordinary-actor.uc','notify-observer.uc','notify-ordinary-state.uc','notify-ordinary-restore.uc','notify-ordinary-kit-inspect.uc')}
            o.audit_pin = None; o.console_pin = None; o.backup_pin = None; o.evidence_pins = []
            o.counter = 0; o.row = {'commands':[]}; o.cleanup_mode = False
            o.deadline = time.monotonic()+30; o.cleanup_deadline = o.deadline+30
        lifecycle.parent = parent.vm; io_owner.lease = parent.lease
        capture.remote = parent.vm.remote+'-p2-witness'; capture.tracer = None; capture.wire_spec = None
        capture.staged = {}; capture.process = dict(pid=777,startTicks='11'); capture.header = {'pid':777}
        capture.ready = {'kind':'ready'}; capture.closed = False; capture.began = time.monotonic()
        inner = composite.OrdinaryCapture.__new__(composite.OrdinaryCapture)
        inner.owner = parent; inner.arm_attempted = True; inner.closed = False; inner.selected_socket_ledger = True
        src = source.SourceCapture.__new__(source.SourceCapture)
        src.owner = parent; src.pid = 1781; src.fd = 9; src.lib = '/lib/libubus.so'; src.selected_socket_ledger = True
        src.header = {'tracerPid':5050}; src.began = time.monotonic(); src.seconds = 7
        observer = owner.OrdinaryCollector.__new__(owner.OrdinaryCollector)
        observer.owner = parent; observer.header = {}; observer.began = time.monotonic()
        child = subprocess.Popen([sys.executable,'-B','-c','import sys;sys.stdin.buffer.read(1)'],stdin=subprocess.PIPE)
        def close_child():
            if child.poll() is None: child.communicate(b'x',timeout=3)
            else: child.wait(timeout=3)
        self.addCleanup(close_child)
        capture.child = src.child = observer.child = child
        inner.source = src; inner.observer = observer; capture.inner = inner
        outer.began = time.monotonic(); outer.closed = False
        observations.clear()
        return parent,io_owner,outer,source_root,observations,child

    def exercise(self, transaction, *, transport=False):
        for o,label,argv,data,cap,seconds,allow_failure,nested in transaction.vectors:
            if transport:
                raw=o.command(label,list(argv),data,cap=cap,seconds=seconds,allow_failure=allow_failure,
                    expected_nested_returns=nested)
                body=raw.stdout if allow_failure else raw
                self.assertEqual(json.loads(body),dict(bytes=len(data),sha256=actor.sha256(data)))
            else:
                o.guard();transaction.dispatch(o,label,list(argv),data,cap,seconds,allow_failure,nested);o.guard()

    def test_real_eight_bounded_stdin_transports_share_only_two_source_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,io_owner,outer,root,observations,child=self.fixture(directory)
            with parent.up_proof_transaction(outer.before_up) as transaction:
                self.exercise(transaction,transport=True)
            self.assertEqual(len(observations),2)
            self.assertEqual([v[1] for v in transaction.vectors],['actor-up-before-fence','actor-up-before-publisher',
                'receiver-before-up-fence','receiver-before-up-publisher','receivers-verify-diagnostic.sh',
                'p2-before-up','source-before-up','receivers-status-snapshot'])
            self.assertEqual(len(parent.row['commands'])+len(io_owner.row['commands']),8)
            self.assertEqual(next(v[5] for v in transaction.vectors if v[1]=='p2-before-up'),5)
            self.assertTrue(all(r['remoteDescendantsUnknown'] is False and r['cleanup']['stopped'] is True
                for o in (parent,io_owner) for r in o.row['commands']))
            parent.guard();self.assertEqual(len(observations),3)
            transaction.admit_up();self.assertIsNone(parent._up_admission)

    def test_real_p2_before_up_method_matches_exact_owner_dispatch_and_transport_tuple(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,io_owner,outer,root,observations,child=self.fixture(directory)
            with parent.up_proof_transaction(outer.before_up) as transaction:
                for o,label,argv,data,cap,seconds,allow,nested in transaction.vectors:
                    if label!='p2-before-up':
                        transaction.dispatch(o,label,list(argv),data,cap,seconds,allow,nested);continue
                    # Only the physical P2 input pins and guest reply validation
                    # are fixtures. The production method builds its real stdin
                    # and calls the actual exact owner dispatch/transport path.
                    with patch.object(transaction.p2,'local_guard'),patch.object(transaction.p2,'record_process_proof',side_effect=lambda row:row):
                        receipt=transaction.p2.process_proof('before-up')
                    self.assertEqual(receipt,dict(bytes=len(data),sha256=actor.sha256(data)))
                    self.assertEqual((cap,seconds),(262144,5))
            self.assertEqual(len(parent.row['commands']),1)
            self.assertEqual(parent.row['commands'][0]['remoteSystemReturns'],[0])
            self.assertTrue(parent.row['commands'][0]['cleanup']['stopped'])
            transaction.admit_up()

    def test_default_and_alternate_collector_guards_still_read_source_on_every_call(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,io_owner,outer,root,observations,child=self.fixture(directory)
            parent.guard();parent.guard();self.assertEqual(len(observations),2)
            with parent.up_proof_transaction(lambda:None):parent.guard();parent.guard()
            self.assertEqual(len(observations),4)
            (root/'tool.py').write_bytes(b'changed source\n')
            with self.assertRaisesRegex(ValueError,'profile/source drift'):parent.guard()

    def test_actual_source_body_addition_and_deletion_refuse_closing_before_up(self):
        for fault in ('body','addition','deletion'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,io_owner,outer,root,observations,child=self.fixture(directory)
                with self.assertRaisesRegex(ValueError,'closing source census drift'):
                    with parent.up_proof_transaction(outer.before_up) as transaction:
                        self.exercise(transaction)
                        if fault=='body':(root/'tool.py').write_bytes(b'changed\n')
                        elif fault=='addition':(root/'extra.uc').write_bytes(b'new\n')
                        else:(root/'tool.py').unlink()
                self.assertIsNone(getattr(parent,'_up_admission',None))
                self.assertIsNone(parent._up_source_transaction);self.assertIsNone(io_owner._up_source_transaction)

    def test_reorder_extra_argv_stdin_caps_time_and_typed_flags_refuse_before_transport(self):
        for fault in ('reorder','label','argv','stdin','cap','seconds','allow','nested','bool-cap'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,io_owner,outer,root,observations,child=self.fixture(directory)
                with self.assertRaisesRegex(ValueError,'fixed (before-UP command/order|nested return contract)'):
                    with parent.up_proof_transaction(outer.before_up) as transaction:
                        o,label,argv,data,cap,seconds,allow,nested=transaction.vectors[1 if fault=='reorder' else 0]
                        if fault=='label':label+='-extra'
                        elif fault=='argv':argv=(*argv,'extra')
                        elif fault=='stdin':data+=b'\n'
                        elif fault=='cap':cap+=1
                        elif fault=='seconds':seconds+=1
                        elif fault=='allow':allow=True
                        elif fault=='nested':nested=3
                        elif fault=='bool-cap':cap=True
                        o.command(label,list(argv),data,cap=cap,seconds=seconds,allow_failure=allow,expected_nested_returns=nested)
                self.assertEqual(parent.row['commands'],[]);self.assertEqual(io_owner.row['commands'],[])

    def test_missing_extra_nested_partial_and_exception_clear_both_owners(self):
        for fault in ('missing','extra','nested','partial','exception'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,io_owner,outer,root,observations,child=self.fixture(directory)
                with self.assertRaises((ValueError,RuntimeError)):
                    with parent.up_proof_transaction(outer.before_up) as transaction:
                        if fault=='missing':continue
                        if fault=='nested':
                            with parent.up_proof_transaction(outer.before_up):pass
                        elif fault=='exception':raise RuntimeError('original proof failure')
                        elif fault=='partial':
                            o,label,argv,data,cap,seconds,allow,nested=transaction.vectors[0]
                            transaction.dispatch(o,label,list(argv),data,cap,seconds,allow,nested)
                        else:
                            self.exercise(transaction)
                            o,label,argv,data,cap,seconds,allow,nested=transaction.vectors[-1]
                            transaction.dispatch(o,label,list(argv),data,cap,seconds,allow,nested)
                self.assertIsNone(parent._up_source_transaction);self.assertIsNone(io_owner._up_source_transaction)
                before=len(observations);parent.guard();self.assertEqual(len(observations),before+1)

    def test_host_qemu_input_and_lease_drift_are_not_cached_by_source_transaction(self):
        for fault in ('host','qemu','input','lease'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,io_owner,outer,root,observations,child=self.fixture(directory)
                with self.assertRaises(ValueError):
                    with parent.up_proof_transaction(outer.before_up):
                        if fault=='host':
                            with patch.object(owner,'host_identity',lambda:{'host':'changed'}):parent.guard()
                        elif fault=='qemu':
                            with patch.object(owner,'qemu_epoch',lambda profile:{'pid':999}):io_owner.guard()
                        elif fault=='input':pathlib.Path(parent.profile['identity']).write_bytes(b'changed\n');parent.guard()
                        else:io_owner.lease=object();io_owner.guard()
                self.assertEqual(parent.row['commands'],[])

    def test_real_child_exit_and_real_clock_expiry_reject_before_driver_transport(self):
        for fault in ('child','clock'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,io_owner,outer,root,observations,child=self.fixture(directory)
                with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
                if fault=='child':child.communicate(b'x',timeout=3);self.assertIsNotNone(child.poll())
                else:transaction.p2.began=time.monotonic()-10;self.assertIsNone(child.poll())
                with patch.object(owner.ds,'bounded_command',side_effect=AssertionError('driver transport must not start')):
                    with self.assertRaisesRegex(ValueError,'finite collectors expired'):
                        parent.command('driver-up',['/bin/true'],cap=actor.MAX_BYTES,seconds=10,allow_failure=True)
                self.assertIsNone(parent._up_admission)
                self.assertGreaterEqual(len(observations),3) # Original mutation command guard was uncached.

    def test_actor_caller_keeps_transaction_exit_and_before_up_failure_before_driver(self):
        from test_notify_ordinary_actor import FakeOwner,FakeCollector
        for fault in (None,'before','exit'):
            with self.subTest(fault=fault):
                events=[]
                class IO(FakeOwner):
                    @contextlib.contextmanager
                    def up_proof_transaction(self,callback):
                        events.append('entry');yield
                        if fault=='exit':raise ValueError('closing source drift')
                        events.append('exit')
                    def run_driver(self,phase,**kw):
                        if phase=='up':self_test.assertEqual(events,['entry','proof','exit'])
                        return super().run_driver(phase,**kw)
                class Capture(FakeCollector):
                    def before_up(self):
                        events.append('proof')
                        if fault=='before':raise ValueError('original before-UP predicate')
                        super().before_up()
                self_test=self;io_owner=IO();collector=Capture(io_owner)
                result=actor.run_ordinary_actor(io_owner,collector,actor_sha256='b'*64)
                self.assertEqual('DRIVER-up' in io_owner.events,fault is None)
                if fault is not None:self.assertFalse(result['complete'])


class BeforeUpPublicationJournalTests(unittest.TestCase):
    """Real local files/fsync/children only; no guest timing or VM grant."""
    def fixture(self, directory):
        from lab_session import LabSession
        values = BeforeUpSourceTransactionTests.fixture(self,directory)
        parent,io_owner,outer,root,observations,child = values
        old_parent = parent.vm
        for o in (parent,io_owner):
            vm = LabSession.__new__(LabSession)
            vm.__dict__.update(o.vm.__dict__)
            vm.__dict__.pop('save',None);vm.__dict__.pop('ownership',None)
            vm.report = dict(checks=[],runs=[],ordinaryActor=o.row)
            # The existing owner fixture supplies fixed host/lease/source
            # inputs. These two real LabSession.check callbacks exercise the
            # publication seam; they do not authenticate a local QEMU.
            vm.ownership = lambda vm=vm:(vm.check('owned QEMU process',True),vm.check('reference VM CPUs and RAM',True))
            o.vm = vm
        outer.lifecycle.parent = parent.vm;outer.lifecycle.vm = io_owner.vm
        parent.vm.report['ordinaryReceivers'] = io_owner.vm.report
        return values

    def exercise(self, transaction):
        BeforeUpSourceTransactionTests.exercise(self,transaction,transport=True)

    def test_real_detached_fsync_events_reconstruct_eight_commands_and_closing_publications(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child = self.fixture(directory)
            original_fsync = os.fsync
            with patch.object(owner.os,'fsync',wraps=original_fsync) as sync:
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    self.exercise(transaction)
                    journal=transaction.publication
                    rows=[json.loads(v) for v in journal.path.read_bytes().splitlines()]
                    self.assertEqual([v['sequence'] for v in rows],list(range(len(rows))))
                    command=next(v for v in reversed(rows) if v['kind']=='command')
                    self.assertEqual(command['command'],7);self.assertEqual(command['value']['state'],'finished')
                    self.assertEqual([(v['kind'],v['value']['name'],v['value']['passed']) for v in rows[-2:]],
                        [('check','owned QEMU process',True),('check','reference VM CPUs and RAM',True)])
                    last=command['value'];self.assertEqual(last,parent.row['commands'][-1] if command['session']==0 else other.row['commands'][-1])
                    last['localOnly']='detached';self.assertNotIn(b'localOnly',journal.path.read_bytes())
                self.assertTrue(journal.closed and journal.complete and journal.closing_published)
                self.assertGreaterEqual(sync.call_count,journal.count+5)
            self.assertEqual(len(observations),2)
            body,pin=owner.read_file(journal.path,1<<20)
            self.assertEqual(pin,parent.row['upPublicationJournal']);self.assertEqual(len(body),journal.size)
            self.assertEqual(journal.count,70) # 36 real check callbacks +32 record callbacks +bookends.
            self.assertEqual(parent.row['upPublication']['rawAccounting']['retainedUniqueBytes'],len(body))
            self.assertEqual(parent.row['upPublication']['rawAccounting']['records'],70)
            for vm in (parent.vm,other.vm):
                self.assertIsNone(vm._ordinary_up_publication)
                saved=json.loads((vm.out/'result.json').read_bytes())['ordinaryActor']
                current=copy.deepcopy(parent.row if vm is parent.vm else other.row)
                if vm is parent.vm:current['upPublication'].pop('closingSnapshots')
                self.assertEqual(saved,current)
                self.assertTrue((vm.out/'ordinary-before-up-opening.json').is_file())
                self.assertTrue((vm.out/'ordinary-before-up-closing.json').is_file())
            # Original uncached UP guard/intent occur after the journal range.
            parent.guard();parent.row['commands'].append({'label':'outside-transaction'})
            transaction.admit_up();self.assertTrue(transaction.admitted)

    def test_same_size_body_native_identity_symlink_raw_and_report_tamper_refuse_admission(self):
        for fault in ('body','identity','symlink','stdout','check','command','pin','opening','closing','mode','hardlink','mtime','ctime','gid','directory'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
                journal=transaction.publication
                if fault=='body':
                    body=journal.path.read_bytes();journal.path.write_bytes(body.replace(b'"passed":true',b'"passed":null',1))
                elif fault=='identity':
                    body=journal.path.read_bytes();saved=journal.path.lstat()
                    retained=journal.path.with_suffix('.retained');journal.path.rename(retained);journal.path.write_bytes(body)
                    self.assertEqual(retained.lstat().st_ino,saved.st_ino)
                    self.assertNotEqual((journal.path.lstat().st_dev,journal.path.lstat().st_ino),(saved.st_dev,saved.st_ino))
                elif fault=='symlink':
                    body=journal.path.read_bytes();other_path=journal.path.with_suffix('.other');other_path.write_bytes(body)
                    journal.path.unlink();journal.path.symlink_to(other_path)
                elif fault=='stdout':
                    path=pathlib.Path(parent.row['commands'][0]['stdout']['path']);body=path.read_bytes();path.write_bytes(b'x'*len(body))
                elif fault=='check':parent.vm.report['checks'][0]['passed']=False
                elif fault=='command':parent.row['commands'][0]['inputBytes']+=1
                elif fault=='pin':parent.row.pop('upPublicationJournal')
                elif fault=='mode':journal.path.chmod(0o640)
                elif fault=='hardlink':
                    os.link(journal.path,journal.path.with_suffix('.extra'));self.assertEqual(journal.path.lstat().st_nlink,2)
                elif fault=='mtime':
                    saved=journal.path.stat();os.utime(journal.path,ns=(saved.st_atime_ns,saved.st_mtime_ns+1_000_000))
                    self.assertNotEqual(journal.path.stat().st_mtime_ns,saved.st_mtime_ns)
                elif fault=='ctime':
                    saved=journal.path.stat();journal.path.chmod(0o640);journal.path.chmod(0o600)
                    self.assertEqual(journal.path.stat().st_mode,saved.st_mode)
                    self.assertEqual(journal.path.stat().st_mtime_ns,saved.st_mtime_ns)
                    self.assertNotEqual(journal.path.stat().st_ctime_ns,saved.st_ctime_ns)
                elif fault=='gid':
                    saved=journal.path.stat();os.chown(journal.path,-1,saved.st_gid+1)
                    self.assertNotEqual(journal.path.stat().st_gid,saved.st_gid)
                elif fault=='directory':parent.vm.out.chmod((parent.vm.out.stat().st_mode&0o777)^0o020)
                else:
                    path=pathlib.Path((journal.opening if fault=='opening' else journal.closing_snapshots)[0]['path'])
                    body=path.read_bytes();path.write_bytes(b'x'*len(body))
                if fault in ('identity','mode','hardlink','mtime','ctime','gid','directory'):
                    with self.assertRaisesRegex(ValueError,'closed native (stamp|ancestry) drift'):journal.admission()
                else:
                    with self.assertRaises((ValueError,OSError)):journal.admission()
                self.assertFalse(transaction.admitted)

    def test_retained_reader_rejects_sequence_state_schema_checks_and_missing_command(self):
        for fault in ('sequence','state','schema','check','missing','duplicate-key','nonobject'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
                journal=transaction.publication;rows=[json.loads(v) for v in journal.path.read_bytes().splitlines()]
                if fault=='sequence':rows[2]['sequence']=1
                elif fault=='state':next(v for v in rows if v['kind']=='command')['value']['state']='finished'
                elif fault=='schema':rows[1]['extra']=None
                elif fault=='check':next(v for v in rows if v['kind']=='check')['value']['passed']=0
                elif fault=='missing':
                    rows=[v for v in rows if v.get('command')!=7]
                    for i,v in enumerate(rows):v['sequence']=i
                body=b''.join(journal.encoded(v) for v in rows)
                if fault=='duplicate-key':body=body.replace(b'"schema":1',b'"schema":1,"schema":1',1)
                elif fault=='nonobject':body=b'[]\n'+b'\n'.join(body.splitlines()[1:])+b'\n'
                journal.path.write_bytes(body);journal.size=len(body);journal.count=len(body.splitlines())
                journal.digest=owner.hashlib.sha256(body);pin=owner.read_file(journal.path,1<<20)[1]
                with self.assertRaises(ValueError):journal.validate(pin,True)

    def test_short_writes_complete_before_callback_and_zero_write_refuses_before_child(self):
        for fault in ('short','zero'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                real_write=os.write;calls=[]
                def write(fd,body):
                    calls.append(len(body))
                    return 0 if fault=='zero' else real_write(fd,body[:7])
                if fault=='short':
                    with parent.up_proof_transaction(outer.before_up) as transaction:
                        with patch.object(owner.os,'write',side_effect=write):self.exercise(transaction)
                    transaction.publication.admission();self.assertGreater(len(calls),32)
                else:
                    with self.assertRaisesRegex(OSError,'incomplete write'):
                        with parent.up_proof_transaction(outer.before_up) as transaction:
                            with patch.object(owner.os,'write',side_effect=write),patch.object(owner.ds,'bounded_command') as spawn:
                                vector=transaction.vectors[0];vector[0].command(vector[1],list(vector[2]),vector[3])
                    spawn.assert_not_called()
                    self.assertFalse(parent.row['upPublication']['complete'])
                self.assertIsNone(parent.vm._ordinary_up_publication);self.assertIsNone(other.vm._ordinary_up_publication)

    def test_fsync_error_preserves_first_refusal_removes_hooks_and_publishes_failed_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child=self.fixture(directory)
            with self.assertRaisesRegex(OSError,'actual journal fsync refused'):
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    with patch.object(owner.os,'fsync',side_effect=OSError('actual journal fsync refused')):
                        parent.vm.check('owned QEMU process',True)
            self.assertFalse(parent.row['upPublication']['complete'])
            for vm in (parent.vm,other.vm):
                self.assertIsNone(vm._ordinary_up_publication);self.assertTrue((vm.out/'result.json').is_file())
            self.assertIsNone(transaction.publication.fd);self.assertIsNone(getattr(parent,'_up_admission',None))

        for fault in ('second-opening','closing-snapshot','closing-fsync'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                original_snapshot=owner._UpPublicationJournal.snapshot
                def snapshot(publication,vm,phase):
                    if vm is other.vm and ((fault=='second-opening' and phase=='opening')
                            or (fault!='second-opening' and phase=='closing')):
                        if fault=='closing-fsync':
                            with patch.object(owner.os,'fsync',side_effect=OSError('specific '+fault)):
                                return original_snapshot(publication,vm,phase)
                        original_snapshot(publication,vm,phase)
                        raise OSError('specific '+fault)
                    return original_snapshot(publication,vm,phase)
                transaction=parent.up_proof_transaction(outer.before_up)
                with patch.object(owner._UpPublicationJournal,'snapshot',autospec=True,side_effect=snapshot):
                    with self.assertRaisesRegex(OSError,'specific '+fault):
                        with transaction:self.exercise(transaction)
                self.assertIsNone(getattr(parent,'_up_source_transaction',None))
                self.assertIsNone(getattr(other,'_up_source_transaction',None))
                self.assertIsNone(getattr(parent,'_up_admission',None))
                if fault=='second-opening':
                    self.assertIsNone(transaction.publication)
                    self.assertFalse((parent.vm.out/'ordinary-before-up-publication.jsonl').exists())
                else:
                    self.assertIsNone(transaction.publication.fd)
                    self.assertFalse(transaction.publication.closing_published)
                    self.assertIsNotNone(transaction.publication.pin)
                for o in (parent,other):
                    self.assertIsNone(getattr(o.vm,'_ordinary_up_publication',None))
                    # Same original default guard/save publication path used
                    # by owner finalization; no fault recovery controller.
                    o.guard();o.vm.save()
                    paths=[o.vm.out/'result.json',*o.vm.out.glob('ordinary-before-up-*.json')]
                    for path in paths:
                        self.assertEqual(path.lstat().st_nlink,1)
                        body,observed=owner.read_file(path,32<<20)
                        self.assertEqual(observed['bytes'],len(body));self.assertIsInstance(json.loads(body),dict)

    def test_original_exception_wins_over_journal_and_other_snapshot_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child=self.fixture(directory)
            stack=contextlib.ExitStack();self.addCleanup(stack.close)
            with self.assertRaisesRegex(RuntimeError,'original predicate') as caught:
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    stack.enter_context(patch.object(transaction.publication,'append',side_effect=OSError('journal closing fault')))
                    stack.enter_context(patch.object(other.vm,'save',side_effect=OSError('second snapshot fault')))
                    raise RuntimeError('original predicate')
            self.assertIn('journal closing fault',' '.join(caught.exception.__notes__))
            self.assertIn('second snapshot fault',' '.join(caught.exception.__notes__))
            self.assertTrue((parent.vm.out/'result.json').is_file())
            self.assertIsNone(transaction.publication.fd);self.assertFalse(parent.row['upPublication']['complete'])
            self.assertIsNone(parent.vm._ordinary_up_publication);self.assertIsNone(other.vm._ordinary_up_publication)

    def test_exact_event_record_total_byte_bounds_refuse_without_budget_expansion(self):
        for fault in ('event','records','total'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                with self.assertRaisesRegex(ValueError,'event/physical byte bound'):
                    with parent.up_proof_transaction(outer.before_up) as transaction:
                        journal=transaction.publication
                        if fault=='event':journal.append('check',0,dict(name='x'*65536,passed=True))
                        elif fault=='records':
                            for unused in range(128):parent.vm.check('owned QEMU process',True)
                        else:
                            for unused in range(32):journal.append('check',0,dict(name='x'*60000,passed=True))
                self.assertFalse(transaction.publication.complete);self.assertLessEqual(transaction.publication.path.stat().st_size,1<<20)
            self.assertEqual((owner._UpPublicationJournal.MAX_EVENTS,owner._UpPublicationJournal.MAX_EVENT,owner._UpPublicationJournal.MAX_BYTES),(128,65536,1<<20))

    def test_nested_reused_foreign_hooks_and_native_directory_drift_refuse(self):
        for fault in ('nested','reused','hook','directory'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                if fault=='reused':
                    with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
                    with self.assertRaisesRegex(ValueError,'nested/reused'):transaction.__enter__()
                    continue
                with self.assertRaises((ValueError,OSError)):
                    with parent.up_proof_transaction(outer.before_up) as transaction:
                        if fault=='nested':
                            with parent.up_proof_transaction(outer.before_up):pass
                        elif fault=='hook':
                            other.vm._ordinary_up_publication=object();parent.guard()
                        else:
                            parent.vm.out.chmod(0o777);parent.guard()
                self.assertFalse(transaction.publication.complete)
                self.assertIsNone(getattr(parent,'_up_admission',None))

    def test_real_failed_child_finished_raw_prefix_is_durable_without_up_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child=self.fixture(directory)
            parent.vm.ssh=[sys.executable,'-B','-c',"import sys;sys.stdout.write('failed raw\\n');sys.stderr.write('bm-decision-command rc=2\\n');sys.exit(2)"]
            with self.assertRaisesRegex(ValueError,'failed: exit 2'):
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    vector=transaction.vectors[0];vector[0].command(vector[1],list(vector[2]),vector[3])
            row=parent.row['commands'][0]
            self.assertEqual(row['state'],'finished');self.assertEqual(row['exit'],2);self.assertTrue(row['cleanup']['stopped'])
            self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(),b'failed raw\n')
            body=transaction.publication.path.read_bytes();self.assertIn(b'"state":"finished"',body)
            self.assertFalse(transaction.publication.complete);self.assertFalse(parent.row['upPublication']['complete'])

    def test_each_original_finite_window_and_actual_child_exit_still_refuse_driver(self):
        for fault in ('p2','source','observer','receiver','child'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
                if fault=='child':child.communicate(b'x',timeout=3)
                else:getattr(transaction,dict(p2='p2',source='source',observer='observer',receiver='collector')[fault]).began=time.monotonic()-11
                with patch.object(owner.ds,'bounded_command',side_effect=AssertionError('UP must not dispatch')) as spawn:
                    with self.assertRaisesRegex(ValueError,'finite collectors expired'):
                        parent.command('driver-up',['/bin/true'],cap=actor.MAX_BYTES,seconds=10,allow_failure=True)
                    spawn.assert_not_called()

    def test_real_large_report_has_no_full_publication_inside_eight_read_region(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child=self.fixture(directory)
            parent.vm.report['retainedPriorEvidence']='x'*(6<<20)
            begin=time.monotonic()
            with parent.up_proof_transaction(outer.before_up) as transaction:
                with patch.object(parent.vm,'save',wraps=parent.vm.save) as first,patch.object(other.vm,'save',wraps=other.vm.save) as second:
                    local_begin=time.monotonic();self.exercise(transaction);local_end=time.monotonic()
                    first.assert_not_called();second.assert_not_called()
            end=time.monotonic();journal=transaction.publication
            self.assertLess(journal.size,1<<20);self.assertGreater((parent.vm.out/'result.json').stat().st_size,6<<20)
            # Same local monotonic clock only. Timing is emitted for root's
            # bounded machine receipt; it cannot grant guest 7/9/10s coverage.
            print(json.dumps(dict(scope='local-publication-only',regionSeconds=local_end-local_begin,
                totalSeconds=end-begin,events=journal.count,journalBytes=journal.size,fullRegionPublications=0)),file=sys.stderr)
            transaction.admit_up()

    def test_existing_joint_account_charges_journal_physical_bytes_and_record_limits(self):
        from notify_ordinary_receivers import joint_account
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child=self.fixture(directory)
            with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
            pin=parent.row['upPublicationJournal'];result=joint_account([('journal',pin)])
            self.assertEqual(result['retainedUniqueBytes'],pin['bytes']);self.assertEqual(result['records'],transaction.publication.count)
            path=pathlib.Path(directory)/'other.raw';path.write_bytes((b'"'+b'x'*65533+b'"\n')*128)
            extra=owner.read_file(path,8<<20)[1]
            with self.assertRaisesRegex(ValueError,'joint8MiB/8192/record bound'):
                joint_account([('other',extra),('journal',pin)])
            # Exercise the actual parent finish path after a deliberately
            # incomplete receiver leg. Its existing finally still accounts
            # the journal once; no fabricated command or acceptance follows.
            inner=dict(complete=False,jointRaw=dict(pins={}))
            outer.inner=SimpleNamespace(row=inner,finish=lambda:inner)
            outer.row={};outer.finished=False;outer.began=None;outer.lifecycle.receivers={}
            outer.save=lambda:None;outer.close=lambda:None
            with self.assertRaises(ValueError):outer.finish()
            self.assertEqual(outer.row['jointRaw']['pins']['before-up-publication'],pin)
            self.assertEqual(outer.row['jointRaw']['retainedUniqueBytes'],pin['bytes'])
            self.assertFalse(outer.row['complete'])

    def test_existing_or_symlink_journal_is_never_adopted_and_missing_raw_refuses(self):
        for fault in ('existing','symlink','missing-raw'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                path=parent.vm.out/'ordinary-before-up-publication.jsonl'
                if fault!='missing-raw':
                    existing=parent.vm.out/'external';existing.write_bytes(b'preserved\n')
                    if fault=='existing':path.write_bytes(b'preserved\n')
                    else:path.symlink_to(existing)
                    with self.assertRaises(OSError):
                        with parent.up_proof_transaction(outer.before_up):pass
                    self.assertEqual(path.read_bytes(),b'preserved\n');self.assertEqual(parent.row['commands'],[])
                    self.assertIsNone(getattr(parent.vm,'_ordinary_up_publication',None))
                else:
                    with parent.up_proof_transaction(outer.before_up) as transaction:self.exercise(transaction)
                    pathlib.Path(parent.row['commands'][0]['stdout']['path']).unlink()
                    with self.assertRaises((ValueError,OSError)):transaction.publication.admission()




if __name__=='__main__':unittest.main()
class PreArmPublicationLifecycleTests(unittest.TestCase):
    """Real reserved files and original bounded local transports, not VM timing."""
    def fixture(self, directory):
        values = BeforeUpPublicationJournalTests.fixture(self,directory)
        parent,other,outer,root,observations,child = values
        outer.prepared = True; outer.began = None; outer.closed = False
        outer.inner.began = None; outer.inner.child = None
        return values

    def armed(self, parent, other, outer, child):
        outer.inner.began = time.monotonic(); outer.inner.child = child
        outer.began = time.monotonic()
        # Original lifecycle commands retain their ordinary full publication.
        parent.command('lifecycle-read',['/bin/true'],b'lifecycle')
        other.guard(); parent.vm.save(); other.vm.save()

    def test_prearm_reservation_current_lifecycle_and_eight_reads_preserve_admission(self):
        from lab_session import LabSession
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child = self.fixture(directory)
            with parent.prepare_up_publication(outer.before_up) as prepared:
                self.assertIsNone(outer.inner.child)
                self.assertEqual(prepared.path.stat().st_size,0)
                self.assertTrue(all(pathlib.Path(pin['path']).is_file() for pin in prepared.baseline))
                self.armed(parent,other,outer,child)
                transaction = parent.up_proof_transaction(outer.before_up)
                with patch.object(LabSession,'save',side_effect=AssertionError('entry must consume current publication')):
                    transaction.__enter__()
                    BeforeUpSourceTransactionTests.exercise(self,transaction,transport=True)
                transaction.__exit__(None,None,None)
                journal = transaction.publication
                self.assertTrue(prepared.consumed and prepared.closed and prepared.fd is None)
                self.assertEqual(len(journal.lifecycle),2)
                self.assertEqual(journal.lifecycle[0]['commands'],[0,1])
                self.assertEqual(journal.lifecycle[0]['current'],journal.opening[0])
                self.assertIn('not UP proof',journal.lifecycle[0]['scope'])
                self.assertEqual(transaction.index,8)
                parent.guard(); transaction.admit_up(); self.assertTrue(transaction.admitted)
            self.assertIsNone(parent._up_publication_preparation)

    def test_partial_arm_failure_closes_reserved_fd_and_preserves_original_default_publication(self):
        for failure in ('before-arm','partial-arm'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child = self.fixture(directory)
                with self.assertRaisesRegex(OSError,'arm fault'):
                    with parent.prepare_up_publication(outer.before_up) as prepared:
                        reserved = prepared.fd
                        if failure == 'partial-arm': self.armed(parent,other,outer,child)
                        raise OSError('arm fault')
                self.assertIsNone(prepared.fd); self.assertTrue(prepared.closed)
                with self.assertRaises(OSError): os.fstat(reserved)
                self.assertTrue(prepared.path.is_file()); self.assertEqual(prepared.path.read_bytes(),b'')
                self.assertIsNone(parent._up_publication_preparation)
                for o in (parent,other):
                    self.assertIsNone(getattr(o.vm,'_ordinary_up_publication',None))
                    o.guard(); o.vm.save()
                    self.assertEqual(json.loads((o.vm.out/'result.json').read_bytes()),o.vm.report)

    def test_unpublished_current_report_baseline_tamper_foreign_chain_and_reuse_refuse(self):
        for fault in ('unpublished','baseline','foreign','reuse'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child = self.fixture(directory)
                with parent.prepare_up_publication(outer.before_up) as prepared:
                    self.armed(parent,other,outer,child)
                    if fault == 'unpublished': parent.vm.report['unpublished'] = True
                    elif fault == 'baseline': pathlib.Path(prepared.baseline[0]['path']).write_bytes(b'{}\n')
                    elif fault == 'foreign': other.lease = object()
                    else:
                        with self.assertRaisesRegex(ValueError,'reused'): prepared.__enter__()
                        continue
                    with self.assertRaises(ValueError):
                        with parent.up_proof_transaction(outer.before_up): pass
                    self.assertIsNone(getattr(parent,'_up_admission',None))
                    self.assertIsNone(getattr(parent,'_up_source_transaction',None))
                    if fault == 'foreign': other.lease = parent.lease

    def test_prearm_baseline_drift_after_transaction_refuses_original_up_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child = self.fixture(directory)
            with parent.prepare_up_publication(outer.before_up) as prepared:
                self.armed(parent,other,outer,child)
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    BeforeUpSourceTransactionTests.exercise(self,transaction,transport=True)
                pathlib.Path(prepared.baseline[1]['path']).write_bytes(b'changed\n')
                with patch.object(owner.ds,'bounded_command',side_effect=AssertionError('no UP transport')):
                    with self.assertRaises(ValueError):
                        parent.command('driver-up',['/bin/true'],cap=actor.MAX_BYTES,seconds=10,allow_failure=True)

    def test_original_actor_reserves_before_arm_and_releases_on_partial_arm_before_cleanup(self):
        from test_notify_ordinary_actor import FakeOwner,FakeCollector
        for failure in (False,True):
            with self.subTest(partial_arm=failure):
                events = []
                class IO(FakeOwner):
                    @contextlib.contextmanager
                    def prepare_up_publication(self, callback):
                        events.append('reserve')
                        try: yield
                        finally: events.append('release')
                    @contextlib.contextmanager
                    def up_proof_transaction(self, callback):
                        events.append('entry'); yield; events.append('exit')
                    def run_driver(self, phase, **kwargs):
                        events.append('driver-'+phase)
                        return super().run_driver(phase,**kwargs)
                class Capture(FakeCollector):
                    def arm(self):
                        events.append('arm'); super().arm()
                        if failure: raise OSError('partial arm fault')
                    def before_up(self):
                        events.append('fresh-proof'); super().before_up()
                current = IO(); result = actor.run_ordinary_actor(current,Capture(current),actor_sha256='b'*64)
                self.assertLess(events.index('reserve'),events.index('arm'))
                self.assertLess(events.index('release'),events.index('driver-cleanup'))
                self.assertTrue(result['restored'])
                if failure:
                    self.assertNotIn('driver-up',events); self.assertFalse(result['complete'])
                else:
                    self.assertLess(events.index('arm'),events.index('entry'))
                    self.assertLess(events.index('fresh-proof'),events.index('exit'))
                    self.assertLess(events.index('exit'),events.index('driver-up'))
                    self.assertLess(events.index('driver-up'),events.index('release'))


    def test_first_entry_report_and_ancestry_drift_close_fd_but_active_reentry_does_not(self):
        for fault in ('report','ancestry','active-reentry'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child = self.fixture(directory)
                prepared = parent.prepare_up_publication(outer.before_up); reserved = prepared.fd
                if fault == 'active-reentry':
                    with prepared:
                        with self.assertRaisesRegex(ValueError,'reused'):prepared.__enter__()
                        self.assertEqual(os.fstat(reserved).st_size,0)
                    with self.assertRaises(OSError):os.fstat(reserved)
                    continue
                if fault == 'report':parent.vm.report = dict(parent.vm.report)
                else:
                    original = parent.vm.out.with_name('retained-out')
                    parent.vm.out.rename(original);parent.vm.out.mkdir()
                with self.assertRaises(ValueError):prepared.__enter__()
                self.assertIsNone(prepared.fd);self.assertTrue(prepared.closed)
                with self.assertRaises(OSError):os.fstat(reserved)
                self.assertIsNone(getattr(parent,'_up_publication_preparation',None))



class CurrentPublicationJSONCorrespondenceTests(unittest.TestCase):
    """Original local LabSession writer plus real nested OwnerFence tuples."""
    fixture = PreArmPublicationLifecycleTests.fixture
    armed = PreArmPublicationLifecycleTests.armed

    def add_real_fences(self, parent, other):
        processes={name:actor.ProcessIdentity(300+i,str(400+i),SHA) for i,name in enumerate(actor.DAEMONS)}
        fence=actor.OwnerFence('a'*32,'b'*32,BOOT,SHA,SHA,SHA,SHA,processes,1)
        for o in (parent,other):
            for key in ('subscriberCensus','netifdContext'):
                o.row[key]=dict(beforeFence=fence.key(),afterFence=fence.key())
            o.vm.save()
            saved=json.loads((o.vm.out/'result.json').read_bytes())
            self.assertIsInstance(o.row['subscriberCensus']['beforeFence'],tuple)
            self.assertIsInstance(o.row['subscriberCensus']['beforeFence'][-1],tuple)
            self.assertIsInstance(saved['ordinaryActor']['subscriberCensus']['beforeFence'],list)
            self.assertNotEqual(saved,o.vm.report)
            self.assertEqual(saved,json.loads(json.dumps(o.vm.report,ensure_ascii=False,allow_nan=False)))

    def test_real_writer_nested_owner_fences_pass_all_eight_fresh_proofs(self):
        with tempfile.TemporaryDirectory() as directory:
            parent,other,outer,root,observations,child=self.fixture(directory)
            self.add_real_fences(parent,other)
            parent.vm.report['unicodeEvidence']='kiá»ƒm chá»©ng'
            with parent.prepare_up_publication(outer.before_up) as prepared:
                self.armed(parent,other,outer,child)
                with parent.up_proof_transaction(outer.before_up) as transaction:
                    BeforeUpSourceTransactionTests.exercise(self,transaction,transport=True)
                self.assertEqual(transaction.index,8)
                self.assertTrue(transaction.publication.complete)
                self.assertEqual(len(transaction.publication.lifecycle),2)
                parent.guard();transaction.admit_up();self.assertTrue(transaction.admitted)
            self.assertIsNone(prepared.fd);self.assertTrue(prepared.closed)
            self.assertNotIn('upPublicationLifecycleFailure',parent.row)

    def test_live_value_unknown_missing_nonfinite_and_nonjson_faults_refuse(self):
        for fault in ('fence-value','unknown','missing','nonfinite','nonjson'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                self.add_real_fences(parent,other)
                with parent.prepare_up_publication(outer.before_up) as prepared:
                    self.armed(parent,other,outer,child)
                    if fault=='fence-value':
                        value=list(parent.row['subscriberCensus']['beforeFence']);value[0]='c'*32
                        parent.row['subscriberCensus']['beforeFence']=tuple(value)
                    elif fault=='unknown':parent.vm.report['unknown-current-value']=True
                    elif fault=='missing':del parent.row['subscriberCensus']['afterFence']
                    elif fault=='nonfinite':parent.vm.report['nonfinite-current-value']=float('nan')
                    else:parent.vm.report['nonjson-current-value']=object()
                    with self.assertRaisesRegex(ValueError,'ordinary publication current'):
                        with parent.up_proof_transaction(outer.before_up):pass
                    diagnostic=parent.row['upPublicationLifecycleFailure']
                    self.assertEqual(diagnostic['session'],0)
                    self.assertLess(len(json.dumps(diagnostic)),256)
                    if fault in ('nonfinite','nonjson'):
                        self.assertEqual(diagnostic['stage'],'live-json')
                        parent.vm.report.pop('nonfinite-current-value',None)
                        parent.vm.report.pop('nonjson-current-value',None)
                    else:
                        self.assertEqual(diagnostic['stage'],'correspondence')
                        self.assertFalse(diagnostic['currentReportEqual'])
                    self.assertEqual(prepared.path.read_bytes(),b'')
                    self.assertIsNone(getattr(parent,'_up_admission',None))
                self.assertIsNone(prepared.fd)

    def test_real_republished_changed_check_and_command_prefixes_still_refuse(self):
        for fault in ('check','command'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                self.add_real_fences(parent,other)
                parent.command('baseline-read',['/bin/true'],b'baseline')
                with parent.prepare_up_publication(outer.before_up) as prepared:
                    self.armed(parent,other,outer,child)
                    if fault=='check':parent.vm.report['checks'][0]['passed']=False
                    else:parent.row['commands'][0]['inputBytes']+=1
                    parent.vm.save()
                    with self.assertRaisesRegex(ValueError,'current lifecycle publication differs'):
                        with parent.up_proof_transaction(outer.before_up):pass
                    diagnostic=parent.row['upPublicationLifecycleFailure']
                    self.assertTrue(diagnostic['currentReportEqual'])
                    self.assertFalse(diagnostic['baselineChecksEqual' if fault=='check' else 'baselineCommandsEqual'])
                    self.assertEqual(prepared.path.read_bytes(),b'')
                    self.assertIsNone(getattr(parent,'_up_admission',None))

    def test_original_report_session_lease_and_ancestry_identities_still_refuse(self):
        for fault in ('report','session','lease','ancestry'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                self.add_real_fences(parent,other)
                prepared=parent.prepare_up_publication(outer.before_up);reserved=prepared.fd
                with prepared:
                    self.armed(parent,other,outer,child)
                    original_report=parent.vm.report;original_vm=other.vm;original_lease=other.lease
                    retained=parent.vm.out.with_name('preserved-original')
                    if fault=='report':parent.vm.report=dict(original_report)
                    elif fault=='session':other.vm=copy.copy(original_vm)
                    elif fault=='lease':other.lease=object()
                    else:
                        parent.vm.out.rename(retained);parent.vm.out.mkdir()
                    try:
                        # Refusal must occur at entry, never be supplied by the
                        # independent preparation-exit guard after this block.
                        with self.assertRaisesRegex(ValueError,
                                'ordinary (publication pre-arm identity drift|publication directory identity drift|before-UP owner/lease/source correspondence)'):
                            with parent.up_proof_transaction(outer.before_up):pass
                        self.assertEqual(os.fstat(reserved).st_size,0)
                        journal=(retained if fault=='ancestry' else parent.vm.out)/'ordinary-before-up-publication.jsonl'
                        self.assertEqual(journal.read_bytes(),b'')
                        self.assertIsNone(getattr(parent,'_up_admission',None))
                        self.assertIsNone(getattr(parent,'_up_source_transaction',None))
                        self.assertIsNone(getattr(other,'_up_source_transaction',None))
                        self.assertIsNone(getattr(parent.vm,'_ordinary_up_publication',None))
                        self.assertIsNone(getattr(other.vm,'_ordinary_up_publication',None))
                    finally:
                        # Restore the exact fixture identity so normal exit
                        # succeeds independently and cannot mask entry failure.
                        parent.vm.report=original_report;other.vm=original_vm;other.lease=original_lease
                        if fault=='ancestry':parent.vm.out.rmdir();retained.rename(parent.vm.out)
                    prepared.guard();self.assertEqual(prepared.fd,reserved)
                self.assertIsNone(prepared.fd);self.assertTrue(prepared.closed)
                with self.assertRaises(OSError):os.fstat(reserved)
                self.assertIsNone(getattr(parent,'_up_admission',None))

    def test_partial_stale_unknown_missing_and_changed_saved_body_refuse(self):
        for fault in ('partial','stale','unknown','missing','fence-value'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                parent,other,outer,root,observations,child=self.fixture(directory)
                self.add_real_fences(parent,other)
                with parent.prepare_up_publication(outer.before_up) as prepared:
                    self.armed(parent,other,outer,child)
                    path=parent.vm.out/'result.json';saved=json.loads(path.read_bytes())
                    if fault=='partial':path.write_bytes(b'{"checks":')
                    elif fault=='stale':path.write_bytes(pathlib.Path(prepared.baseline[0]['path']).read_bytes())
                    else:
                        if fault=='unknown':saved['unknown-saved-value']=True
                        elif fault=='missing':del saved['ordinaryActor']['subscriberCensus']['afterFence']
                        else:saved['ordinaryActor']['subscriberCensus']['beforeFence'][0]='d'*32
                        path.write_text(json.dumps(saved,ensure_ascii=False,allow_nan=False)+'\n')
                    with self.assertRaises(ValueError):
                        with parent.up_proof_transaction(outer.before_up):pass
                    self.assertEqual(prepared.path.read_bytes(),b'')
                    self.assertIsNone(getattr(parent,'_up_admission',None))
                self.assertIsNone(prepared.fd)
