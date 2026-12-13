"""Bounded three-role composition fixtures; no VM or delivery qualification."""
import copy
import json
import os
import pathlib
import shutil
import subprocess
import sys
import shlex
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_receivers as h
import test_notify_ordinary_owner as owner_tests
from test_notify_receiver_all import fixture, encoded, RUN, PINS, BOOT
from test_notify_ordinary_owner import raw_state, parsed

def collection():
    captures={};generations={};processes=raw_state()['processes']
    for index,role in enumerate(h.ALL_ROLES):
        rows,status,gen=fixture(role,pid=321+index,count=5)
        for row in rows[1:-1]:
            name=h.actor.NAMES[row['token']-1];payload=row['payload']
            if row['stage'] in ('callback','normalize') and row['phase']=='enter':payload['data'].update(interface=name,up=True)
            elif row['stage']=='normalize' and row['phase']=='accepted':payload['name']=name
            elif row['stage']==h.FOLD[role] and row['phase']=='enter':payload['iface']['name']=name
        raw=b''.join(map(encoded,rows));status['bytes']=len(raw)
        captures[role]=dict(raw=raw,status=encoded(status));generations[role]=gen
        processes[h.ROLE_SERVICE[role]].update(pid=gen['pid'],startTicks=gen['startTicks'],argvSha256=h.actor.sha256('\0'.join(gen['argv']).encode()))
    return captures,generations,processes

def requests(second=101):
    return [dict(interface=name,object='network.interface.'+name,method='up',accepted=True,
        started=second+index*.1,finished=second+index*.1+.01) for index,name in enumerate(h.actor.NAMES)]

class Inner:
    def __init__(self,owner,events=None):
        self.owner=owner;self.events=[] if events is None else events
        self.row=dict(complete=True,clock='guest CLOCK_MONOTONIC',seconds=10,started=100,finished=110.1,rawSha256='c'*64)
    def prepare(self):self.events.append('inner-prepare')
    def arm(self):self.events.append('inner-arm')
    def before_up(self):self.events.append('inner-before-up')
    def finish(self):self.events.append('inner-finish');return self.row
    def close(self):self.events.append('inner-close')

class Fixtures:
    def owner(self,root):
        captures,gens,processes=collection();events=[]
        vm=SimpleNamespace(out=pathlib.Path(root),report=dict(complete=True),save=lambda:events.append('owner-save'))
        owner=SimpleNamespace(collector=None,row=dict(commands=[],complete=True),vm=vm,
            raw_baseline=dict(processes=processes),actor_report=dict(phases=[dict(phase='up',complete=True,requests=requests())]),
            check=lambda label:events.append('owner-check:'+label),guard=lambda:events.append('owner-guard'))
        return owner,events,captures,gens,processes
    def lifecycle(self,root):
        owner,events,captures,gens,processes=self.owner(root)
        lifecycle=SimpleNamespace(owner=RUN,boot=BOOT,pins=PINS,receivers=gens,collector=None,
            diagnostic_raw=dict(processes=processes),root='/tmp/bm-rig-transition-1234567890-receiver-witness/notify-receiver',
            save=lambda:events.append('lifecycle-save'),run_script=lambda name:events.append(name),
            statuses=lambda:{role:json.loads(row['status']) for role,row in captures.items()},put=lambda path,body:events.append(('put',path,json.loads(body))))
        lifecycle.stem=lambda role,gen:lifecycle.root+'/'+role+'-'+str(gen['pid'])+'-'+gen['startTicks']
        def read(path,cap):
            for role,gen in gens.items():
                for field,suffix in (('raw','.jsonl'),('status','.status.json')):
                    if path==lifecycle.stem(role,gen)+suffix:
                        body=captures[role][field];dest=pathlib.Path(root)/(role+'-'+field);dest.write_bytes(body)
                        return body,dict(remote=dict(path=path,sha256=h.actor.sha256(body),bytes=len(body)),local=h.read_file(dest,cap)[1])
            raise ValueError('fixture unknown path')
        lifecycle.read=read
        return owner,lifecycle,events,captures,gens,processes

class ReceiverProofTests(unittest.TestCase):
    def test_exact_three_epochs_and_positive_completed_five_noop_folds(self):
        captures,gens,processes=collection();proof=h.analyze_all(captures,RUN,PINS,gens)
        self.assertEqual(set(proof['receivers']),set(h.ALL_ROLES))
        for role in h.ALL_ROLES:
            self.assertEqual(h.generation(gens[role],role,BOOT,processes[h.ROLE_SERVICE[role]]),gens[role])
            self.assertEqual(h.cohort(captures[role]['raw'],role)['completedFixtureUpFolds'],dict.fromkeys(h.actor.NAMES,1))
            rows=[json.loads(line) for line in captures[role]['raw'].splitlines()]
            for row in rows:
                if row.get('stage')==h.FOLD[role] and row.get('phase')=='exit':row['payload']['value']=False
            self.assertIn('no-op false',h.cohort(b''.join(map(encoded,rows)),role)['scope'])

    def test_wrong_epoch_argv_role_and_missing_completed_cohort_refuse(self):
        captures,gens,processes=collection()
        for key,value in (('bootId','0'*36),('pid',322),('pid',True),('startTicks','0'),('role','foreign'),('argv',['/bin/sh'])):
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                gen=copy.deepcopy(gens['agent']);gen[key]=value;h.generation(gen,'agent',BOOT,processes['bm-agent'])
        rows=[json.loads(line) for line in captures['agent']['raw'].splitlines()]
        for row in rows:
            if row.get('token')==1 and row.get('stage')=='agent-fold' and row.get('phase')=='exit':row['phase']='enter'
        with self.assertRaisesRegex(ValueError,'unread'):h.cohort(b''.join(map(encoded,rows)),'agent')

    def test_exact_prepared_active_footer_status_and_bad_shapes_refuse(self):
        captures,gens,processes=collection();closed=json.loads(captures['agent']['status'])
        h.status_context(closed,'agent',BOOT,RUN,PINS,processes['bm-agent'])
        prepared={**closed,'state':'prepared','complete':False,'beganMono':None,'endedMono':None,'attempted':0,'stored':0,'bytes':0,'outstanding':0}
        h.status_context(prepared,'agent',BOOT,RUN,PINS,processes['bm-agent'])
        active={**closed,'state':'active','complete':False,'endedMono':None}
        h.status_context(active,'agent',BOOT,RUN,PINS,processes['bm-agent'])
        for key,value in (('schema',True),('state','failed'),('complete',False),('attempted',True),('errors',['overflow']),('outstanding',1),('endedMono',[116,0]),('beganMono',[True,0]),('extra',1)):
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):h.status_context({**closed,key:value},'agent',BOOT,RUN,PINS,processes['bm-agent'])
        with self.assertRaises(ValueError):h.status_context({**prepared,'bytes':1},'agent',BOOT,RUN,PINS,processes['bm-agent'])

    def test_common_recording_bound_is_half_open_and_all_five_brackets_required(self):
        h.covered(requests(),100,110)
        for kind in ('end','early','missing','extra','duplicate','order','quiet','object','method'):
            rows=requests()
            if kind=='end':rows[-1].update(started=110,finished=110)
            elif kind=='early':rows[0].update(started=99)
            elif kind=='missing':rows.pop()
            elif kind=='extra':rows.append(rows[-1])
            elif kind=='duplicate':rows[-1]=rows[0]
            elif kind=='order':rows[1].update(started=100,finished=100.01)
            elif kind=='quiet':rows[0]['accepted']=False
            else:rows[0][kind]='foreign'
            with self.subTest(kind=kind),self.assertRaises(ValueError):h.covered(rows,100,110)

    def test_restart_keeps_publishers_and_executable_identity_and_changes_each_receiver(self):
        old=raw_state()['processes'];new=copy.deepcopy(old)
        for name in h.ROLE_SERVICE.values():new[name]['pid']+=1000
        h.restarted(old,new)
        for name in h.actor.DAEMONS:
            bad=copy.deepcopy(new)
            if name in h.ROLE_SERVICE.values():bad[name]=old[name]
            else:bad[name]['pid']+=1
            with self.subTest(name=name),self.assertRaises(ValueError):h.restarted(old,bad)
        bad=copy.deepcopy(new);bad['bm-agent']['exeSha256']='f'*64
        with self.assertRaises(ValueError):h.restarted(old,bad)

    def test_full_original_planes_and_volatile_metadata_are_preserved(self):
        state,unused,raw=parsed();h.baseline(state,raw,state,raw)
        for key in ('planes','volatile','hotplug'):
            changed=copy.deepcopy(raw);changed[key]={'changed':True}
            with self.subTest(key=key),self.assertRaises(ValueError):h.baseline(state,changed,state,raw)

class JointBudgetTests(unittest.TestCase):
    def test_large_driver_resources_are_typed_and_parent_replayed_without_raising_trace_cap(self):
        from test_notify_ordinary_actor import DriverResourceBudgetTests,encode
        body=encode(DriverResourceBudgetTests().loaded('up'))
        self.assertGreater(max(map(len,body.splitlines())),65536)
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'driver';path.write_bytes(body);pin=h.read_file(path,2<<20)[1]
            first=h.joint_account([('actor-up-stdout',pin)])
            self.assertEqual(first['retainedUniqueBytes'],len(body));self.assertEqual(first['records'],8)
            parent=h.joint_account([('capture-'+name,p) for name,p in first['pins'].items()])
            self.assertEqual(parent['retainedUniqueBytes'],len(body));self.assertEqual(parent['records'],8)
            with self.assertRaisesRegex(ValueError,'record bound refused'):
                h.joint_account([('trace',pin)])
            rows=DriverResourceBudgetTests().loaded('up');rows[1]['padding']='x'*32768
            path.write_bytes(encode(rows));bad=h.read_file(path,2<<20)[1]
            with self.assertRaises(ValueError):h.joint_account([('actor-up-stdout',bad)])
            path.write_bytes(body[:-1]);bad=h.read_file(path,2<<20)[1]
            with self.assertRaises(ValueError):h.joint_account([('actor-up-stdout',bad)])

    @staticmethod
    def transport(path):
        pin=h.read_file(path,9<<20)[1]
        return {**{key:pin[key] for key in ('path','bytes','sha256')},'truncated':False}

    @unittest.skipUnless(os.name=='posix','real bounded command transport requires POSIX')
    def test_real_command_transport_normalizes_with_verified_alias_and_retains_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);command={}
            h.ds.bounded_command([sys.executable,'-B','-c',"import sys;sys.stdout.write('raw\\n');sys.stderr.write('bm-decision-command rc=0\\n')"],
                timeout=2,out_dir=root,label='joint-p2',record=command)
            self.assertEqual(command['exit'],0);self.assertTrue(command['cleanup']['stopped'])
            before=copy.deepcopy(command);verified=h.read_file(command['stdout']['path'])[1]
            row=h.joint_account([('command-out',command['stdout']),('command-err',command['stderr']),('verified-alias',verified)])
            self.assertEqual(row['transportPins'],{'command-out':before['stdout'],'command-err':before['stderr']})
            self.assertEqual(command,before);self.assertEqual(row['uniqueChannels'],2)
            self.assertEqual(row['records'],2);self.assertEqual(row['pins']['command-out'],verified)
            for pin in row['pins'].values():self.assertEqual(h.read_file(pin['path'],8<<20)[1],pin)
            # A parent receives verified pins; original transport proof stays
            # in the child's transportPins and owner command journal.
            parent=h.joint_account(list(row['pins'].items()))
            self.assertEqual(parent['pins'],row['pins']);self.assertNotIn('transportPins',parent)

    def test_transport_exact_schema_types_truncation_missing_and_unknown_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'raw';path.write_bytes(b'raw\n');pin=self.transport(path)
            variants=[None,{}, {**pin,'extra':0}, {key:value for key,value in pin.items() if key!='truncated'},
                {**pin,'identity':h.read_file(path)[1]['identity']}, {**pin,'path':None}, {**pin,'path':''},
                {**pin,'bytes':True}, {**pin,'bytes':-1}, {**pin,'bytes':(8<<20)+1}, {**pin,'bytes':4.0},
                {**pin,'sha256':False}, {**pin,'sha256':'A'*64}, {**pin,'sha256':'a'*63},
                *({**pin,'truncated':value} for value in (True,0,1,None,'false')),
                {**pin,'path':str(path.with_name('missing'))}, {**pin,'sha256':'0'*64}, {**pin,'bytes':3}]
            for index,value in enumerate(variants):
                with self.subTest(case=index),self.assertRaises((ValueError,OSError)):h.joint_account([('raw',value)])
            with self.assertRaises(ValueError):h.joint_account([('raw',pin),('raw',pin)])

    def test_verified_identity_is_strict_and_transport_does_not_claim_historical_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'raw';path.write_bytes(b'raw\n');verified=h.read_file(path)[1];transport=self.transport(path)
            for key in verified['identity']:
                for value in (True,-1,1.0):
                    bad=copy.deepcopy(verified);bad['identity'][key]=value
                    with self.subTest(key=key,value=value),self.assertRaises(ValueError):h.joint_account([('verified',bad)])
            for identity in (None,{}, {**verified['identity'],'extra':1}):
                with self.subTest(identity=identity),self.assertRaises(ValueError):h.joint_account([('verified',{**verified,'identity':identity})])
            replacement=path.with_name('replacement');replacement.write_bytes(path.read_bytes());os.replace(replacement,path)
            current=h.read_file(path)[1];self.assertNotEqual(current['identity']['inode'],verified['identity']['inode'])
            with self.assertRaises(ValueError):h.joint_account([('historical',verified)])
            row=h.joint_account([('transport',transport)])
            self.assertEqual(row['pins']['transport'],current);self.assertEqual(row['transportPins']['transport'],transport)
            self.assertNotIn('identity',row['transportPins']['transport'])

    def test_real_identity_swap_or_content_drift_during_aggregate_interval_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'raw';original=h.read_file
            for kind in ('inode','content'):
                path.write_bytes(b'raw\n');pin=self.transport(path);calls=[]
                def read(current,cap):
                    body,receipt=original(current,cap);calls.append(receipt)
                    if len(calls)==1:
                        if kind=='inode':
                            replacement=path.with_name('replacement');replacement.write_bytes(body);os.replace(replacement,path)
                        else:path.write_bytes(b'new\n')
                    return body,receipt
                with self.subTest(kind=kind),patch.object(h,'read_file',side_effect=read),self.assertRaisesRegex(ValueError,'closing changed'):
                    h.joint_account([('transport',pin)])
                self.assertEqual(len(calls),2)

    def test_transport_pending_record_and_joint_unique_byte_limits_remain_strict(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);path=root/'raw'
            for body in (b'pending',b'x'*65536+b'\n',b'\n'*8193,(b'x'*1023+b'\n')*8192+b'\n'):
                path.write_bytes(body)
                with self.subTest(bytes=len(body)),self.assertRaises(ValueError):h.joint_account([('transport',self.transport(path))])
            # Each file is below 8MiB and every record below 64KiB, but the
            # combined physical content exceeds the unchanged joint byte cap.
            first=root/'first';second=root/'second';first.write_bytes((b'x'*2047+b'\n')*2048);second.write_bytes(first.read_bytes()+b'\n')
            with self.assertRaises(ValueError):h.joint_account([('first',self.transport(first)),('second',self.transport(second))])

    def test_dedupe_same_physical_channel_and_count_every_distinct_raw_status_and_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);first=root/'first';first.write_bytes(b'raw\n');second=root/'second';second.write_bytes(b'status\n')
            one=h.read_file(first)[1];two=h.read_file(second)[1]
            row=h.joint_account([('source-observer',one),('observer-alias',one),('receiver',two)])
            self.assertEqual((row['retainedUniqueBytes'],row['records'],row['uniqueChannels']),(11,2,2));self.assertFalse(row['physicalJoint8MiBCap'])
            self.assertEqual(len(row['pins']),3)

    def test_changed_raw_conflicting_alias_long_record_pending_and_joint_limits_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'raw'
            for body in (b'pending',b'x'*65536+b'\n',b'\n'*8193,(b'x'*1023+b'\n')*8192+b'\n'):
                with self.subTest(bytes=len(body)):
                    path.write_bytes(body);pin=h.read_file(path,9<<20)[1]
                    with self.assertRaises(ValueError):h.joint_account([('raw',pin)])
            path.write_bytes(b'one\n');pin=h.read_file(path)[1];path.write_bytes(b'two\n')
            with self.assertRaises(ValueError):h.joint_account([('changed',pin)])
            with self.assertRaises(ValueError):h.joint_account([('missing',None)])

def status_packet(root,captures,gens):
    def stamp(size,directory=False):
        value=dict(dev=dict(major=0,minor=1),inode=2,uid=0,gid=0,mode=0o700 if directory else 0o600)
        if not directory:value.update(nlink=1,size=size,mtime=1,ctime=1)
        return value
    ancestors=[dict(path='/'+ '/'.join(root.split('/')[1:i]),identity=stamp(4096,True)) for i in range(2,len(root.split('/'))+1)]
    files=[];bodies=[]
    for role in h.ALL_ROLES:
        gen=gens[role];body=captures[role]['status'];identity=stamp(len(body))
        files.append(dict(role=role,path=root+'/'+role+'-'+str(gen['pid'])+'-'+gen['startTicks']+'.status.json',
            bytes=len(body),sha256=h.actor.sha256(body),opening=identity,closing=copy.deepcopy(identity)))
        bodies.append(body)
    return dict(schema=1,ancestors=dict(opening=ancestors,closing=copy.deepcopy(ancestors)),files=files),bodies

def packet_bytes(header,bodies):return encoded(header)+b''.join(bodies)

class ReceiverStatusSnapshotTests(unittest.TestCase,Fixtures):
    def snapshot(self,directory):
        unused,fixture,events,captures,gens,processes=self.lifecycle(directory)
        item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle)
        for name in ('root','owner','boot','pins','receivers','diagnostic_raw'):setattr(item,name,getattr(fixture,name))
        item.out=pathlib.Path(directory);item.report={};item.io=SimpleNamespace(counter=17)
        item.save=lambda:events.append('saved');seen=[]
        header,bodies=status_packet(item.root,captures,gens)
        def command(*args,**kwargs):seen.append((args,kwargs));return packet_bytes(header,bodies)
        item.command=command
        return item,header,bodies,captures,events,seen

    def test_one_fixed_bounded_transaction_keeps_three_validators_and_exact_raw_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            item,header,bodies,captures,events,seen=self.snapshot(directory)
            found=item.statuses()
            self.assertEqual(found,{role:json.loads(captures[role]['status']) for role in h.ALL_ROLES})
            self.assertEqual(len(seen),1);args,kwargs=seen[0]
            self.assertEqual(args[0],'status-snapshot');self.assertEqual(args[1][:4],['/usr/bin/ucode','--','-',item.root])
            self.assertEqual(args[2],h.STATUS_SNAPSHOT.encode());self.assertEqual(kwargs,dict(cap=3*16384+16384))
            self.assertEqual(json.loads(args[1][4]),[{k:item.receivers[role][k] for k in ('role','pid','startTicks')} for role in h.ALL_ROLES])
            h.ds.timed_command(args[1],20000)
            receipt=item.report['statusSnapshot'];self.assertTrue(receipt['complete']);self.assertEqual(events,['saved'])
            for role,body in zip(h.ALL_ROLES,bodies):
                pin=receipt['pins'][role]['local'];self.assertEqual(pathlib.Path(pin['path']).read_bytes(),body)
                self.assertEqual(h.read_file(pin['path'],h.STATUS_CAP)[1],pin)
                self.assertEqual(receipt['pins'][role]['remote'],header['files'][list(h.ALL_ROLES).index(role)])

    def test_unknown_duplicate_partial_drift_and_typed_metadata_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            item,header,bodies,*_=self.snapshot(directory)
            paths={row['role']:row['path'] for row in header['files']}
            for kind in ('extra','schema-bool','file-missing','file-fourth','file-duplicate','role','path','size-bool','hash','inode','ancestor','ancestor-duplicate','ancestor-extra','ancestor-inode','ancestor-dev-bool','mode','uid','dev-bool','extra-identity','trailing','partial','metadata-duplicate','metadata-oversize'):
                value=copy.deepcopy(header);tail=list(bodies)
                if kind=='extra':value['extra']=0
                elif kind=='schema-bool':value['schema']=True
                elif kind=='file-missing':value['files'].pop()
                elif kind=='file-fourth':value['files'].append(copy.deepcopy(value['files'][0]))
                elif kind=='file-duplicate':value['files'][1]=value['files'][0]
                elif kind=='role':value['files'][0]['role']='foreign'
                elif kind=='path':value['files'][0]['path']='/etc/passwd'
                elif kind=='size-bool':value['files'][0]['bytes']=True
                elif kind=='hash':value['files'][0]['sha256']='0'*64
                elif kind=='inode':value['files'][0]['closing']['inode']+=1
                elif kind=='ancestor':value['ancestors']['closing'][0]['identity']['mode']+=1
                elif kind=='ancestor-duplicate':value['ancestors']['opening'][1]=value['ancestors']['opening'][0];value['ancestors']['closing']=copy.deepcopy(value['ancestors']['opening'])
                elif kind=='ancestor-extra':
                    value['ancestors']['opening'][0]['identity']['nlink']=2;value['ancestors']['closing']=copy.deepcopy(value['ancestors']['opening'])
                elif kind=='ancestor-inode':value['ancestors']['closing'][0]['identity']['inode']+=1
                elif kind=='ancestor-dev-bool':
                    value['ancestors']['opening'][0]['identity']['dev']['major']=True;value['ancestors']['closing']=copy.deepcopy(value['ancestors']['opening'])
                elif kind in ('mode','uid','dev-bool','extra-identity'):
                    identity=value['files'][0]['opening']
                    if kind=='mode':identity['mode']=0o777
                    elif kind=='uid':identity['uid']=1
                    elif kind=='dev-bool':identity['dev']['major']=True
                    else:identity['extra']=1
                    value['files'][0]['closing']=copy.deepcopy(identity)
                raw=packet_bytes(value,tail)
                if kind=='trailing':raw+=b'x'
                elif kind=='partial':raw=raw[:-1]
                elif kind=='metadata-duplicate':raw=raw.replace(b'"schema":1',b'"schema":1,"schema":1',1)
                elif kind=='metadata-oversize':raw=b' '*h.STATUS_METADATA_CAP+raw
                with self.subTest(kind=kind),self.assertRaises(ValueError):h.status_snapshot(raw,item.root,paths)
            with self.assertRaises(ValueError):h.status_snapshot(b'x'*(h.STATUS_SNAPSHOT_CAP+1),item.root,paths)

    def test_status_context_wrong_boot_run_pins_generation_limits_and_duplicate_body_refuse(self):
        for kind in ('boot','run','pins','pid','limits','state','partial','duplicate'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                item,header,bodies,*_=self.snapshot(directory);status=json.loads(bodies[0])
                if kind=='boot':status['generation']['bootId']='0'*36
                elif kind=='run':status['runId']='0'*32
                elif kind=='pins':status['pins']['variant']='0'*64
                elif kind=='pid':status['generation']['pid']+=1
                elif kind=='limits':status['limits']['seconds']=11
                elif kind=='state':status['state']='unknown'
                body=encoded(status)
                if kind=='partial':body=body[:-2]
                elif kind=='duplicate':body=body.replace(b'"schema":1',b'"schema":1,"schema":1',1)
                bodies[0]=body;header['files'][0].update(bytes=len(body),sha256=h.actor.sha256(body))
                for key in ('opening','closing'):header['files'][0][key]['size']=len(body)
                with self.assertRaises(ValueError):item.statuses()
                self.assertNotIn('statusSnapshot',item.report)

    def test_unknown_root_missing_role_or_generation_refuses_before_dispatch(self):
        for kind in ('root','missing','role','epoch'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                item,*rest=self.snapshot(directory);seen=rest[-1]
                if kind=='root':item.root='/tmp/foreign'
                elif kind=='missing':item.receivers.pop('wanbind')
                elif kind=='role':item.receivers['agent']['role']='wanbind'
                else:item.receivers['agent']['startTicks']='changed'
                with self.assertRaises(ValueError):item.statuses()
                self.assertEqual(seen,[])

    def test_local_retention_or_publication_failure_remains_failure_without_completion(self):
        for kind in ('pin','save'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                item,*_=self.snapshot(directory)
                if kind=='save':
                    item.save=lambda:(_ for _ in ()).throw(OSError('publication refused'))
                    with self.assertRaisesRegex(OSError,'publication refused'):item.statuses()
                else:
                    original=h.read_file
                    def wrong(path,cap):
                        body,pin=original(path,cap);return body,{**pin,'sha256':'0'*64}
                    with patch.object(h,'read_file',side_effect=wrong),self.assertRaisesRegex(ValueError,'retained body pin'):item.statuses()

class ReceiverStatusSnapshotNativeTests(unittest.TestCase):
    def runtime(self):
        binary=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(binary,'actual pinned UCODE_BIN required')
        return [binary,*(['-L',os.environ['UCODE_FS_DIR']+'/*.so'] if os.environ.get('UCODE_FS_DIR') else [])]

    def stage(self,directory):
        root=pathlib.Path(directory)/'owned'/ 'notify-receiver';root.mkdir(parents=True,mode=0o700)
        root.parent.chmod(0o700);captures,gens,processes=collection();paths={}
        for role in h.ALL_ROLES:
            gen=gens[role];path=root/(role+'-'+str(gen['pid'])+'-'+gen['startTicks']+'.status.json')
            path.write_bytes(captures[role]['status']);path.chmod(0o600);paths[role]=str(path)
        return root,captures,gens,processes,paths

    def run_snapshot(self,root,gens,inject='',*,fixture_root=True,fourth=False):
        code=h.STATUS_SNAPSHOT
        seam=r"match(root,/^\/tmp\/bm-rig-transition-[0-9]{10,20}-receiver-witness\/notify-receiver$/)"
        self.assertEqual(code.count(seam),1)
        # Native fixture specializes only the exact private root predicate.
        # Production still accepts only its fixed guest namespace.
        if fixture_root:code=code.replace(seam,'root=='+json.dumps(str(root)))
        if inject:
            seam='for(let i=0;i<3;i++){let row=files[i]';self.assertEqual(code.count(seam),1)
            code=code.replace(seam,inject+'\n'+seam)
        specs=[{k:gens[role][k] for k in ('role','pid','startTicks')} for role in h.ALL_ROLES]
        if fourth:specs.append(copy.deepcopy(specs[0]))
        return subprocess.run([*self.runtime(),'--','-',str(root),json.dumps(specs,separators=(',',':'))],
            input=code.encode(),capture_output=True,timeout=10)

    def test_actual_fs_three_bodies_exact_at_all_three_file_16k_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root,captures,gens,processes,paths=self.stage(directory)
            for value in paths.values():
                path=pathlib.Path(value);path.write_bytes(path.read_bytes()+b' '*(16384-path.stat().st_size))
            got=self.run_snapshot(root,gens);self.assertEqual(got.returncode,0,got.stderr)
            rows,receipt=h.status_snapshot(got.stdout,str(root),paths)
            self.assertEqual([len(rows[role][0]) for role in h.ALL_ROLES],[16384]*3)
            self.assertLessEqual(len(got.stdout),h.STATUS_SNAPSHOT_CAP);self.assertGreater(len(got.stdout),3*16384)
            self.assertEqual(receipt['ancestors']['opening'],receipt['ancestors']['closing'])
            for role,(body,status,remote) in rows.items():
                self.assertEqual(body,pathlib.Path(paths[role]).read_bytes());self.assertEqual(remote['opening'],remote['closing'])
                h.status_context(status,role,BOOT,RUN,PINS,processes[h.ROLE_SERVICE[role]])
            refused=self.run_snapshot(root,gens,fixture_root=False);self.assertNotEqual(refused.returncode,0)

    def test_actual_fs_missing_symlink_mode_per_file_fourth_generation_and_ancestor_refuse(self):
        for kind in ('missing','symlink','mode','oversize','fourth','ancestor-link'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root,unused,gens,unused,paths=self.stage(directory);path=pathlib.Path(paths['agent'])
                if kind=='missing':path.unlink()
                elif kind=='symlink':path.unlink();path.symlink_to(paths['pppoe'])
                elif kind=='mode':path.chmod(0o666)
                elif kind=='oversize':path.write_bytes(b'x'*16385)
                elif kind=='ancestor-link':
                    other=root.with_name('actual');root.rename(other);root.symlink_to(other,target_is_directory=True)
                got=self.run_snapshot(root,gens,fourth=kind=='fourth');self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')

    def test_actual_fs_changed_body_inode_and_ancestor_during_snapshot_refuse(self):
        for kind in ('body','inode','ancestor','ancestor-replacement'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root,unused,gens,unused,paths=self.stage(directory);path=pathlib.Path(paths['agent']);q=json.dumps(str(path))
                if kind=='body':inject="let f=fs.open("+q+",'w');check(f&&f.write('changed')===7&&f.flush()===true&&f.close()===true,'fixture write');"
                elif kind=='inode':
                    replacement=path.with_name('replacement');replacement.write_bytes(path.read_bytes());replacement.chmod(0o600)
                    inject='check(fs.rename('+json.dumps(str(replacement))+','+q+")===true,'fixture rename');"
                elif kind=='ancestor':inject='check(fs.chmod('+json.dumps(str(root))+",0o755)===true,'fixture chmod');"
                else:
                    other=root.with_name('old-owned-root')
                    inject='check(fs.rename('+json.dumps(str(root))+','+json.dumps(str(other))+")===true,'fixture root rename');"
                    inject+='check(fs.mkdir('+json.dumps(str(root))+",0o700)===true,'fixture root replacement');"
                    for value in paths.values():
                        inject+='check(fs.rename('+json.dumps(str(other/pathlib.Path(value).name))+','+json.dumps(value)+")===true,'fixture file transfer');"
                got=self.run_snapshot(root,gens,inject);self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')

    def test_actual_fs_unrelated_sibling_mkdir_and_removal_keep_stable_ancestor_snapshot(self):
        for kind in ('mkdir','remove'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root,unused,gens,processes,paths=self.stage(directory);sibling=root.parent/'unrelated-sibling'
                if kind=='remove':sibling.mkdir(mode=0o700)
                before=root.parent.stat().st_nlink
                operation='mkdir' if kind=='mkdir' else 'rmdir'
                arguments=json.dumps(str(sibling))+(',0o700' if kind=='mkdir' else '')
                inject='check(fs.'+operation+'('+arguments+")===true,'fixture sibling change');"
                got=self.run_snapshot(root,gens,inject);self.assertEqual(got.returncode,0,got.stderr)
                self.assertEqual(root.parent.stat().st_nlink-before,1 if kind=='mkdir' else -1)
                rows,receipt=h.status_snapshot(got.stdout,str(root),paths)
                self.assertEqual(receipt['ancestors']['opening'],receipt['ancestors']['closing'])
                for role,(body,status,remote) in rows.items():
                    self.assertEqual(body,pathlib.Path(paths[role]).read_bytes());self.assertEqual(remote['opening'],remote['closing'])
                    h.status_context(status,role,BOOT,RUN,PINS,processes[h.ROLE_SERVICE[role]])

class ReceiverCollectorTests(unittest.TestCase,Fixtures):
    def test_inner_factory_registers_before_its_io_and_wrapper_before_prepare(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory)
            def factory(current):
                self.assertIsNone(current.collector);inner=Inner(current,events);current.collector=inner
                events.append('factory-registered');return inner
            item=h.ReceiverCollector(owner,lifecycle,factory);self.assertIs(owner.collector,item)
            for role in lifecycle.receivers:
                lifecycle.statuses=lambda:{name:dict(state='prepared') for name in lifecycle.receivers}
            item.prepare();self.assertTrue(item.prepared);self.assertIn('inner-prepare',events)

    def test_constructor_failure_keeps_registered_inner_for_owner_finally(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory)
            def factory(current):current.collector=Inner(current,events);raise ValueError('constructor IO failure')
            with self.assertRaisesRegex(ValueError,'constructor'):h.ReceiverCollector(owner,lifecycle,factory)
            self.assertIsInstance(owner.collector,Inner);owner.collector.close();self.assertIn('inner-close',events)

    def test_prepare_failure_closes_inner_and_refuses_stale_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events))
            owner.raw_baseline=copy.deepcopy(owner.raw_baseline);owner.raw_baseline['processes']['bm-agent']['pid']+=1
            with self.assertRaisesRegex(ValueError,'refresh'):item.prepare()
            item.close();self.assertIn('inner-close',events);self.assertTrue(item.row['ownedChildClosed'])

    def test_arm_uses_exact_three_generations_and_before_up_refuses_closed_sinks(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events));item.prepared=True
            lifecycle.statuses=lambda:{role:dict(state='active') for role in lifecycle.receivers}
            item.arm();arm=next(event[2] for event in events if isinstance(event,tuple))
            self.assertEqual(set(arm['roles']),set(h.ALL_ROLES));self.assertEqual(arm['seconds'],10)
            item.before_up();lifecycle.statuses=lambda:{role:dict(state='window-end') for role in lifecycle.receivers}
            with self.assertRaisesRegex(ValueError,'no longer'):item.before_up()

    def test_full_three_role_finish_retains_six_channels_and_actual_five_cohort(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events));item.began=time.monotonic()
            inner=pathlib.Path(directory)/'observer';inner.write_bytes(b'observer\n');transport=pathlib.Path(directory)/'transport';transport.write_bytes(b'rc0\n')
            item.inner.row.update(stdout=h.read_file(inner)[1],stderr=h.read_file(transport)[1])
            proof=item.finish();self.assertTrue(proof['complete']);self.assertTrue(proof['ownedChildClosed']);self.assertEqual(len(proof['rawPins']),6)
            self.assertEqual(proof['recordingFinished'],110);self.assertEqual(proof['jointRaw']['uniqueChannels'],8)
            self.assertEqual(set(proof['receivers']['selectedCohort']),set(h.ALL_ROLES));self.assertFalse(proof['acceptance'])

    def test_driver_up_command_transport_is_accounted_with_verified_parent_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events));item.began=time.monotonic()
            inner=pathlib.Path(directory)/'observer';inner.write_bytes(b'observer\n');err=pathlib.Path(directory)/'transport';err.write_bytes(b'rc0\n')
            item.inner.row.update(stdout=h.read_file(inner)[1],stderr=h.read_file(err)[1])
            from test_notify_ordinary_actor import phase_rows,encode
            out=pathlib.Path(directory)/'driver.stdout';out.write_bytes(encode(phase_rows('up')));error=pathlib.Path(directory)/'driver.stderr';error.write_bytes(b'bm-decision-command rc=0\n')
            command=dict(label='ordinary-001-driver-up',stdout=JointBudgetTests.transport(out),stderr=JointBudgetTests.transport(error))
            owner.row['commands'].append(command);proof=item.finish();self.assertTrue(proof['complete'])
            self.assertEqual(len(proof['jointRaw']['transportPins']),2);self.assertEqual(proof['jointRaw']['uniqueChannels'],10)
            parent=h.joint_account(list(proof['jointRaw']['pins'].items()));self.assertTrue(parent['complete'])
            for pin in parent['pins'].values():self.assertEqual(h.read_file(pin['path'],8<<20)[1],pin)

    def test_late_up_outside_recording_but_inside_footer_refuses_and_retains_all_raw(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,captures,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events));item.began=time.monotonic()
            for role,row in captures.items():
                rows=[json.loads(line) for line in row['raw'].splitlines()];status=json.loads(row['status']);rows[-1]['mono']=[115,0];status['endedMono']=[115,0]
                row['raw']=b''.join(map(encoded,rows));status['bytes']=len(row['raw']);row['status']=encoded(status)
            owner.actor_report['phases'][0]['requests']=requests(112)
            item.inner.row.update(started=105,finished=115,recordingStarted=105,recordingFinished=115,jointRaw=dict(pins={}))
            with self.assertRaisesRegex(ValueError,'half-open'):item.finish()
            self.assertEqual(len(item.row['rawPins']),6);self.assertFalse(item.row['complete']);self.assertIn('inner-close',events)

    def test_inner_and_one_receiver_failure_still_retains_other_five_channels_and_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events));item.began=time.monotonic()
            item.inner.finish=lambda:(_ for _ in ()).throw(ValueError('source failed'))
            original=lifecycle.read
            def read(path,cap):
                if '/agent-' in path and path.endswith('.jsonl'):raise ValueError('raw transfer failed')
                return original(path,cap)
            lifecycle.read=read
            with self.assertRaises(ValueError):item.finish()
            self.assertEqual(len(item.row['rawPins']),5);self.assertTrue(item.row['ownedChildClosed']);self.assertFalse(item.row['complete'])

    def test_close_failure_and_publication_failure_demote_saved_success(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,lifecycle,events,*_=self.lifecycle(directory);item=h.ReceiverCollector(owner,lifecycle,lambda current:Inner(current,events))
            item.inner.close=lambda:(_ for _ in ()).throw(ValueError('child remains'))
            with self.assertRaisesRegex(ValueError,'child remains'):item.close()
            with self.assertRaisesRegex(ValueError,'previous'):item.close()
            item.row.update(complete=True,collectionComplete=True,censored=False);owner.row['protocol']=dict(complete=True)
            writes=[]
            def save():
                writes.append(copy.deepcopy(item.row))
                if len(writes)==1:raise OSError('disk')
            owner.vm.save=save
            with self.assertRaises(OSError):item.save()
            self.assertFalse(writes[-1]['complete']);self.assertTrue(writes[-1]['censored']);self.assertFalse(owner.row['protocol']['complete'])

class ReceiverLifecycleTests(unittest.TestCase,Fixtures):
    def test_pre_apply_capability_runs_after_readonly_preflight_before_build_or_guest_write(self):
        for fail in (True,False):
            with self.subTest(fail=fail):
                events=[];item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle)
                item.io=SimpleNamespace(preflight=lambda:events.append('readonly-preflight'),baseline_state=SimpleNamespace(active_jobs=[]),raw_baseline={},before={'bootId':'boot'},row={})
                item.report={};item.source='source';item.out=pathlib.Path('/unused');item.manifest_sha='a'*64;item.root='/unused'
                # All guest command/upload/apply entry points stay unreachable
                # on capability refusal, including mkdir and watchdog arming.
                def guest_write(*a,**kw):events.append('guest-write');raise AssertionError('guest write before capability')
                item.shell=guest_write;item.put=guest_write;item.command=guest_write;item.run_script=guest_write
                item.io.command=guest_write
                def capability(current):
                    self.assertIs(current,item.io);events.append('capability')
                    if fail:raise ValueError('capability refused')
                def build(*a,**kw):events.append('local-build');raise ValueError('fixture stops before staging')
                with patch.object(h,'build',side_effect=build),self.assertRaises(ValueError):item.prepare(pre_apply=capability)
                self.assertEqual(events,['readonly-preflight','capability']+([] if fail else ['local-build']))

    def test_optional_pre_apply_callback_passes_through_and_failure_keeps_finally(self):
        events=[];callback=lambda current:None
        class Lifecycle:
            def __init__(self,*a):self.actor_started=False
            def prepare(self,pre_apply=None):
                self.assertion=pre_apply is callback;events.append(('callback',self.assertion));raise ValueError('preflight refused')
            def close(self,current):events.append(('close',current))
        with patch.object(h,'ReceiverLifecycle',Lifecycle),patch.object(h,'run_owner',side_effect=AssertionError('actor ran')),self.assertRaisesRegex(ValueError,'preflight refused'):
            h.run_with_receivers(None,42,source='source',manifest_sha='a'*64,audit={},audit_pin={},pre_apply=callback)
        self.assertEqual(events,[('callback',True),('close',None)])

    @unittest.skipUnless(os.name=='posix','owned bounded transport requires POSIX')
    def test_real_owner_four_returns_reach_receiver_and_noise_still_refuses(self):
        marker=b'bm-decision-command rc=0\n'
        for nested,raw,accepted in [(3,marker*4,True),(0,marker,True),(0,marker*4,False),
                (3,b'warning\n'+marker*4,False),(3,marker*4+b'warning\n',False)]:
            with self.subTest(nested=nested,raw=raw),tempfile.TemporaryDirectory() as directory:
                io=owner_tests.OrdinaryOwnerTests().bare(pathlib.Path(directory));io.counter=0;io.row['commands']=[]
                io.deadline=time.monotonic()+5;io.cleanup_deadline=io.deadline
                io.vm.ssh=[sys.executable,'-c',"import sys;sys.stdout.buffer.write(b'body');sys.stderr.buffer.write("+repr(raw)+")"]
                item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle);item.io=io;item.guard=lambda:None;item.save=lambda:None
                if accepted:self.assertEqual(item.command('test',['/bin/true'],nested=nested,seconds=1),b'body')
                else:
                    with self.assertRaises(ValueError):item.command('test',['/bin/true'],nested=nested,seconds=1)
                row=io.row['commands'][0];self.assertEqual(pathlib.Path(row['stderr']['path']).read_bytes(),raw)
                self.assertEqual(row['stderr']['sha256'],h.actor.sha256(raw));self.assertTrue(row['cleanup']['stopped'])

    def test_only_apply_restore_declare_three_nested_script_returns(self):
        item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle);item.script_pins={name:'a'*64 for name in ('apply.sh','restore.sh','verify-original.sh','arm.sh')}
        item.remote='/tmp/bm-rig-transition-1234567890-receiver-witness';item.script_fence=lambda:'fence\n';seen=[]
        item.shell=lambda name,code,**kwargs:seen.append((name,kwargs['nested']))
        for name in item.script_pins:item.run_script(name)
        self.assertEqual(seen,[('apply.sh',3),('restore.sh',3),('verify-original.sh',0),('arm.sh',0)])

    @unittest.skipUnless(os.name=='posix','native nested wrappers require POSIX')
    def test_native_three_timed_wrappers_plus_outer_preserve_exact_four_returns(self):
        binary=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(binary,'actual pinned UCODE_BIN required')
        def native_timed(argv):
            code=h.ds.timed_command(argv,3000)
            self.assertTrue(code.startswith('/usr/bin/ucode '))
            return shlex.quote(binary)+code[len('/usr/bin/ucode'):]
        script='set -eu\n'+''.join(native_timed(['/bin/true'])+'\n' for _ in range(3))
        with tempfile.TemporaryDirectory() as directory:
            io=owner_tests.OrdinaryOwnerTests().bare(pathlib.Path(directory));io.counter=0;io.row['commands']=[]
            io.deadline=time.monotonic()+8;io.cleanup_deadline=io.deadline
            io.vm.ssh=['/bin/sh','-c',native_timed(['/bin/sh','-s','--'])]
            item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle);item.io=io;item.guard=lambda:None;item.save=lambda:None
            self.assertEqual(item.shell('native-nested',script,nested=3,seconds=4),b'')
            row=io.row['commands'][0];self.assertEqual(row['remoteSystemReturns'],[0,0,0,0])
            self.assertEqual(pathlib.Path(row['stderr']['path']).read_bytes(),b'bm-decision-command rc=0\n'*4)
            self.assertTrue(row['cleanup']['stopped']);self.assertFalse(row['remoteDescendantsUnknown'])

    def test_large_fixed_shell_and_namespace_context_use_stdin_with_real_timed_argv_guard(self):
        item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle);seen=[]
        def command(label,argv,data=b'',**kwargs):
            h.ds.timed_command(argv,1000);seen.append((argv,data));return b''
        item.command=command;item.shell('large-fence','true\n'*1000)
        self.assertEqual(seen[0][0],['/bin/sh','-s','--']);self.assertEqual(len(seen[0][1]),5000)
        program=h.namespace_program({'dev':{'major':0,'minor':1},'inode':3,'uid':0,'gid':0,'mode':448},['owned-'+str(i) for i in range(64)],{'directories':{},'files':[{'name':'owned-'+str(i),'sha256':'a'*64} for i in range(64)]})
        self.assertNotIn('ARGV[1]',program);self.assertNotIn('ARGV[2]',program);self.assertNotIn('ARGV[3]',program)
        h.ds.timed_command(['/usr/bin/ucode','--','-','/tmp/bm-rig-transition-1234567890-receiver-witness'],1000)
        self.assertGreater(len(program),1024);self.assertLess(len(h.PUT_CODE),1024)

    def shell_lifecycle(self,directory):
        owner,fixture,events,*_=self.lifecycle(directory);item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle)
        item.io=SimpleNamespace(cleanup_mode=False,cleanup_deadline=time.monotonic()+100)
        item.actor_started=True;item.applied=True;item.armed=True;item.created=True;item.create_attempted=True;item.staging_complete=True
        item.parent=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890');item.remote=item.parent.remote+'-receiver-witness'
        item.original_state,unused,item.original_raw=parsed();item.diagnostic_raw=copy.deepcopy(item.original_raw)
        for name in h.ROLE_SERVICE.values():item.diagnostic_raw['processes'][name]['pid']+=1000
        item.report=dict(restored=False,watchdog=dict(stopped=False));item.save=lambda:events.append('save')
        item.script_pins={'restore.sh':'a'*64}
        item.stable=lambda label,expected:(events.append('stable:'+label) or (item.original_state,None,item.diagnostic_raw))
        item.shell=lambda label,code:events.append(label);item.guard=lambda:events.append('guard');item.script_fence=lambda:'fence\n'
        item.run_script=lambda name:events.append(name);item.clean_namespace=lambda:events.append('namespace-remove');item.retain_product=lambda:events.append('retain-six')
        restored=copy.deepcopy(item.original_raw)
        for name in h.ROLE_SERVICE.values():restored['processes'][name]['pid']+=2000
        item.read_state=lambda label:(events.append('read:'+label) or (item.original_state,None,restored))
        def console(command,*args,**kwargs):
            self.assertLess(len(command),1024);self.assertNotIn('set -eu',command);self.assertIn('a'*64,command)
            events.append('console-restore')
        item.vm=SimpleNamespace(console=console)
        owner.row=dict(restored=True,cleanup=dict(complete=True))
        return item,owner,events

    def test_owner_close_then_full_baseline_restore_restart_disarm_retain_remove_order(self):
        with tempfile.TemporaryDirectory() as directory:
            item,owner,events=self.shell_lifecycle(directory);item.close(owner)
            sequence=['stable:actor-closed-baseline','actor-kit-absent','verify-diagnostic.sh','restore-script-fence','console-restore','verify-original.sh','read:original-after','disarm.sh','retain-six','verify-original.sh','stable:original-before-namespace-close','namespace-remove','stable:original-after-namespace-close']
            self.assertEqual([event for event in events if event in sequence],sequence);self.assertTrue(item.report['complete']);self.assertTrue(item.report['restored'])

    def test_incomplete_actor_or_unknown_creation_never_restarts_or_unlinks(self):
        for kind in ('actor','creation','staging','raw'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                item,owner,events=self.shell_lifecycle(directory)
                if kind=='actor':owner.row['cleanup']['complete']=False
                elif kind=='creation':item.created=False
                elif kind=='staging':item.staging_complete=False
                else:item.retain_product=lambda:(_ for _ in ()).throw(ValueError('unread raw'))
                with self.assertRaises(ValueError):item.close(owner)
                self.assertNotIn('namespace-remove',events);self.assertTrue(item.report['pending']);self.assertFalse(item.report['complete'])
                if kind in ('actor','creation'):self.assertNotIn('console-restore',events)

    def test_after_restore_all_six_raw_channels_are_attempted_and_prior_pin_drift_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            owner,fixture,events,captures,gens,_=self.lifecycle(directory);item=h.ReceiverLifecycle.__new__(h.ReceiverLifecycle)
            item.receivers=gens;item.report={};item.collector=None;item.stem=fixture.stem;item.save=lambda:None;item.read=fixture.read
            item.retain_product();self.assertTrue(item.report['closingRaw']['complete']);self.assertEqual(len(item.report['closingRaw']['pins']),6)
            item.collector=SimpleNamespace(row=dict(rawPins=copy.deepcopy(item.report['closingRaw']['pins'])))
            item.collector.row['rawPins']['agent-raw']['remote']['sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'unread'):item.retain_product()
            self.assertEqual(len(item.report['closingRaw']['pins']),6);self.assertFalse(item.report['closingRaw']['complete'])

    def test_outer_seam_prepares_before_fresh_actor_and_restores_after_owner_close(self):
        events=[];vm=SimpleNamespace(report={},save=lambda:events.append('parent-save'))
        lifecycle=SimpleNamespace(actor_started=False,prepare=lambda:events.append('hooks-prepared'),close=lambda owner:events.append('hooks-restored'))
        owner=SimpleNamespace(row=dict(complete=True))
        def run(current,lease,**kwargs):
            self.assertTrue(lifecycle.actor_started);self.assertEqual(kwargs['audit'],'audit');events.extend(['fresh-owner-preflight','actor-owner-closed']);return owner
        with patch.object(h,'ReceiverLifecycle',return_value=lifecycle),patch.object(h,'run_owner',side_effect=run):
            result=h.run_with_receivers(vm,'lease',source='frozen',manifest_sha='a'*64,audit='audit',audit_pin='pin')
        self.assertIs(result,owner);self.assertEqual(events,['hooks-prepared','fresh-owner-preflight','actor-owner-closed','hooks-restored'])

    def test_outer_finally_restores_even_when_actor_raises_and_close_failure_demotes(self):
        for prepare_error,actor_error,close_error in ((True,False,False),(False,True,False),(False,False,True)):
            with self.subTest(prepare_error=prepare_error,actor_error=actor_error,close_error=close_error):
                events=[];vm=SimpleNamespace(report=dict(complete=True),save=lambda:events.append('save'));owner=SimpleNamespace(row=dict(complete=True))
                def prepare():
                    if prepare_error:raise ValueError('prepare')
                def run(*args,**kw):
                    if actor_error:raise ValueError('actor')
                    return owner
                def close(current):
                    events.append('outer-close')
                    if close_error:raise ValueError('close')
                lifecycle=SimpleNamespace(actor_started=False,prepare=prepare,close=close)
                with patch.object(h,'ReceiverLifecycle',return_value=lifecycle),patch.object(h,'run_owner',side_effect=run),self.assertRaises(ValueError):
                    h.run_with_receivers(vm,'lease',source='frozen',manifest_sha='a'*64,audit='audit',audit_pin='pin')
                self.assertIn('outer-close',events)
                if close_error:self.assertFalse(vm.report['complete']);self.assertFalse(owner.row['complete'])

class ReceiverNamespaceNativeTests(unittest.TestCase):
    def runtime(self):
        binary=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(binary,'actual pinned UCODE_BIN required')
        return [binary,*(['-L',os.environ['UCODE_FS_DIR']+'/*.so'] if os.environ.get('UCODE_FS_DIR') else [])]
    def run_code(self,code,root,stamp,allowed,*extra):
        census=json.loads(extra[0]) if extra else None;program=h.namespace_program(stamp,allowed,census)
        h.ds.timed_command(['/usr/bin/ucode','--','-',str(root)],10000)
        return subprocess.run([*self.runtime(),'--','-',str(root)],input=program.encode(),capture_output=True,timeout=10)
    def stage(self,directory):
        root=pathlib.Path(directory)/'kit';root.mkdir(mode=0o700)
        for name in ('compile-libs','compile-libs/bm','notify-receiver'):(root/name).mkdir(mode=0o700)
        for name in ('owner','notify-receiver/agent-321-444.jsonl','compile-libs/bm/notify_receiver_trace.uc'):
            (root/name).write_bytes(b'retained\n');(root/name).chmod(0o600)
        code="import * as fs from 'fs';let s=fs.lstat(ARGV[0]);printf('%J',{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode});"
        got=subprocess.run([*self.runtime(),'-e',code,'--',str(root)],capture_output=True,timeout=5);self.assertEqual(got.returncode,0,got.stderr)
        return root,json.loads(got.stdout),['owner','notify-receiver/agent-321-444.jsonl','compile-libs/bm/notify_receiver_trace.uc']
    def test_actual_fs_two_censuses_exact_known_file_cleanup_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            root,stamp,allowed=self.stage(directory);got=self.run_code(h.NAMESPACE_CENSUS,root,stamp,allowed)
            self.assertEqual(got.returncode,0,got.stderr);census=json.loads(got.stdout)
            self.assertEqual(len(census['files']),3);self.assertEqual(len(census['directories']),4)
            closed=self.run_code(h.NAMESPACE_REMOVE,root,stamp,allowed,json.dumps(census,separators=(',',':')))
            self.assertEqual(closed.returncode,0,closed.stderr);self.assertEqual(closed.stdout,b'closed\n');self.assertFalse(root.exists())
    def test_actual_fs_changed_hash_inode_unknown_name_directory_or_symlink_refuse_without_unlink(self):
        for kind in ('hash','inode','unknown','directory','symlink','root-mode'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root,stamp,allowed=self.stage(directory);got=self.run_code(h.NAMESPACE_CENSUS,root,stamp,allowed);self.assertEqual(got.returncode,0,got.stderr)
                if kind=='hash':(root/'owner').write_bytes(b'changed!\n')
                elif kind=='inode':(root/'new').write_bytes(b'retained\n');(root/'new').chmod(0o600);(root/'new').replace(root/'owner')
                elif kind=='unknown':(root/'unknown').write_bytes(b'x')
                elif kind=='directory':(root/'other').mkdir(mode=0o700)
                elif kind=='symlink':(root/'owner').unlink();(root/'owner').symlink_to('/etc/passwd')
                else:root.chmod(0o755)
                closed=self.run_code(h.NAMESPACE_REMOVE,root,stamp,allowed,json.dumps(json.loads(got.stdout),separators=(',',':')))
                self.assertNotEqual(closed.returncode,0);self.assertTrue((root/'compile-libs/bm/notify_receiver_trace.uc').is_file());self.assertTrue(root.is_dir())

    def test_actual_fs_staging_exact_bytes_without_newline_and_exclusive_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)/'kit';root.mkdir(mode=0o700);path=root/'control.json';body=b'{"bytes":"exact"}'
            argv=['/usr/bin/ucode','-e',h.PUT_CODE,'--',str(path),str(root),h.actor.sha256(body)];h.ds.timed_command(argv,10000)
            got=subprocess.run([*self.runtime(),*argv[1:]],input=body,capture_output=True,timeout=10)
            self.assertEqual(got.returncode,0,got.stderr);pin=json.loads(got.stdout);self.assertEqual(pin['bytes'],len(body));self.assertEqual(pin['identity']['mode'],384)
            self.assertEqual(path.read_bytes(),body)
            duplicate=subprocess.run([*self.runtime(),*argv[1:]],input=b'changed',capture_output=True,timeout=10)
            self.assertNotEqual(duplicate.returncode,0);self.assertEqual(path.read_bytes(),body)

class P2WireTransportBudgetTests(unittest.TestCase):
    """Real local files and original reader/budget; no VM or delivery claim."""
    @staticmethod
    def trace():
        prefix=(b'x'*1023+b'\n')*1023+b'a'*507+b'\n'
        body=prefix+b'b'*999+b'\n'
        remaining=1214179-len(body)
        body+=(b'c'*1023+b'\n')*(remaining//1024)
        remainder=remaining%1024
        if remainder:body+=b'd'*(remainder-1)+b'\n'
        return body

    def files(self,root,body=None):
        body=self.trace() if body is None else body
        path=root/'trace';path.write_bytes(body);pin=h.read_file(path,8<<20)[1]
        pins=[('p2-monitor',pin)];chunks=[]
        for index,offset in enumerate(range(0,len(body),1<<20)):
            path=root/('chunk-'+str(index));path.write_bytes(body[offset:offset+(1<<20)])
            full=h.read_file(path,1<<20)[1];name=f'ordinary-{120+index:03d}-p2-wire-raw-chunk-stdout'
            pins.append((name,{**{k:full[k] for k in ('path','bytes','sha256')},'truncated':False}))
            chunks.append(dict(channel=name,offset=offset,pin=full))
            err=root/('stderr-'+str(index));err.write_bytes(b'bm-decision-command rc=0\n')
            pins.append((name.removesuffix('stdout')+'stderr',h.read_file(err,1024)[1]))
        return pins,dict(schema=1,kind='P2 monitor wire transport',assembled='p2-monitor',assembledPin=pin,chunks=chunks)

    def test_observed_split_516_pending_keeps_all_physical_bytes_and_records(self):
        with tempfile.TemporaryDirectory() as directory:
            pins,receipt=self.files(pathlib.Path(directory));body=self.trace()
            self.assertEqual(len(body),1214179);self.assertEqual(len(body[:1<<20]),1048576)
            self.assertEqual(len(body[1<<20:]),165603)
            self.assertEqual(len(body[:1<<20].rsplit(b'\n',1)[1]),516)
            with self.assertRaisesRegex(ValueError,'record bound refused'):h.joint_account(pins)
            result=h.joint_account(pins,p2_wire=receipt)
            self.assertTrue(result['complete']);self.assertEqual(result['p2WireTransport'],receipt)
            self.assertEqual(result['retainedUniqueBytes'],sum(p['bytes'] for _,p in pins))
            self.assertEqual(result['records'],2*body.count(b'\n')+2)
            self.assertEqual(result['maxBytes'],8<<20);self.assertEqual(result['maxRecords'],8192)

    def test_exact_membership_order_offset_schema_and_command_sequence_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            pins,receipt=self.files(pathlib.Path(directory))
            variants=[]
            value=copy.deepcopy(receipt);value['chunks'].pop();variants.append((pins,value))
            value=copy.deepcopy(receipt);value['chunks'].reverse();variants.append((pins,value))
            value=copy.deepcopy(receipt);value['chunks'][1]['offset']+=1;variants.append((pins,value))
            value=copy.deepcopy(receipt);value['chunks'][0]['offset']=False;variants.append((pins,value))
            value=copy.deepcopy(receipt);value['schema']=True;variants.append((pins,value))
            value=copy.deepcopy(receipt);value['extra']=None;variants.append((pins,value))
            swapped=list(pins);swapped[1],swapped[3]=swapped[3],swapped[1];variants.append((swapped,receipt))
            value=copy.deepcopy(receipt);value['chunks'][1]['channel']='ordinary-123-p2-wire-raw-chunk-stdout'
            renamed=[(value['chunks'][1]['channel'] if n==receipt['chunks'][1]['channel'] else n,p) for n,p in pins]
            variants.append((renamed,value))
            for current,value in variants:
                with self.subTest(receipt=value):
                    with self.assertRaises((ValueError,KeyError)):h.joint_account(current,p2_wire=value)

    def test_full_chunk_hash_identity_and_assembled_correspondence_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            pins,receipt=self.files(pathlib.Path(directory));path=pathlib.Path(receipt['chunks'][1]['pin']['path'])
            original=path.read_bytes();path.write_bytes(b'Z'+original[1:])
            with self.assertRaises(ValueError):h.joint_account(pins,p2_wire=receipt)
            changed=h.read_file(path,1<<20)[1];value=copy.deepcopy(receipt);value['chunks'][1]['pin']=changed
            changed_pins=[(n,changed if n==value['chunks'][1]['channel'] else p) for n,p in pins]
            with self.assertRaisesRegex(ValueError,'assembled bytes'):h.joint_account(changed_pins,p2_wire=value)
            path.write_bytes(original);original_pin=h.read_file(path,1<<20)[1]
            value['chunks'][1]['pin']=original_pin
            good_pins=[(n,original_pin if n==value['chunks'][1]['channel'] else p) for n,p in pins]
            replacement=path.with_suffix('.replacement');replacement.write_bytes(original);os.replace(replacement,path)
            with self.assertRaisesRegex(ValueError,'identity'):h.joint_account(good_pins,p2_wire=value)

    def test_no_final_lf_and_unrelated_partial_channel_never_bridge(self):
        for body in (self.trace()[:-1],self.trace()):
            with self.subTest(finalLF=body.endswith(b'\n')),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);pins,receipt=self.files(root,body)
                if body.endswith(b'\n'):
                    other=root/'unrelated';other.write_bytes(b'unfinished')
                    pins.insert(2,('unrelated',h.read_file(other,100)[1]))
                with self.assertRaisesRegex(ValueError,'record bound refused'):h.joint_account(pins,p2_wire=receipt)

    def test_physical_joint_byte_record_and_line_caps_remain_strict(self):
        bodies=((b'x'*65535+b'\n')*64+b'\n',b'x\n'*4097,b'x'*65536+b'\n')
        for body in bodies:
            with self.subTest(bytes=len(body)),tempfile.TemporaryDirectory() as directory:
                pins,receipt=self.files(pathlib.Path(directory),body)
                with self.assertRaisesRegex(ValueError,'record bound refused'):h.joint_account(pins,p2_wire=receipt)

    def test_parent_receipt_rebases_only_channel_names_and_reaccounts_full_files(self):
        with tempfile.TemporaryDirectory() as directory:
            pins,receipt=self.files(pathlib.Path(directory));child=h.joint_account(pins,p2_wire=receipt)
            parent=[('inner-'+n,p) for n,p in child['pins'].items()]
            carried=h.prefix_p2_wire_transport(child['p2WireTransport'],'inner-')
            result=h.joint_account(parent,p2_wire=carried)
            self.assertEqual(result['retainedUniqueBytes'],child['retainedUniqueBytes'])
            self.assertEqual(result['records'],child['records']);self.assertEqual(receipt['assembled'],'p2-monitor')
            self.assertEqual(carried['assembledPin'],receipt['assembledPin'])
            with self.assertRaises(ValueError):h.joint_account(parent,p2_wire=receipt)
            with self.assertRaises(ValueError):h.prefix_p2_wire_transport(receipt,'arbitrary-')

    def test_chunk_alias_and_between_validation_accounting_inode_swap_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            pins,receipt=self.files(pathlib.Path(directory))
            alias=[pins[0],('alias',receipt['chunks'][0]['pin'])]+pins[1:]
            with self.assertRaises(ValueError):h.joint_account(alias,p2_wire=receipt)
            original=h.p2_wire_transport
            def changed(current,proof):
                result=original(current,proof);path=pathlib.Path(proof['chunks'][0]['pin']['path'])
                replacement=path.with_suffix('.new');replacement.write_bytes(path.read_bytes());os.replace(replacement,path)
                return result
            with patch.object(h,'p2_wire_transport',side_effect=changed),self.assertRaisesRegex(ValueError,'accounting identity'):
                h.joint_account(pins,p2_wire=receipt)


class P2SemanticReceiptBudgetTests(unittest.TestCase):
    """Full physical receipt accounting; neither frame nor live acceptance."""
    def body(self):
        selected = os.environ.get('BM_RIG_D272_SEMANTIC_RECEIPT')
        if selected:
            raw = pathlib.Path(selected).read_bytes()
            self.assertEqual(len(raw),124542)
            self.assertEqual(h.actor.sha256(raw),'41e2bce5a7336e868b57cfa7cb4db609af523f6821388df9ead8fcf19e87d053')
            return raw
        rows = [dict(pid=100+i,startTicks=str(1000+i),argv='x'*3900,exe='/bin/unit',cwd='/tmp',
            fds=[dict(fd='0',link='/dev/null')]) for i in range(16)]
        scan = dict(processes=len(rows),fds=len(rows),bytes=100000,identities=rows)
        return (json.dumps(dict(closed=True,users={k:scan[k] for k in ('processes','fds','bytes')},
            semanticScans=dict(schema=1,kind='P2 close semantic scans',opening=scan,closing=copy.deepcopy(scan))),
            separators=(',',':'))+'\n').encode()

    def retained(self, root, body=None):
        raw = self.body() if body is None else body
        path = pathlib.Path(root)/'normal-close.stdout'; path.write_bytes(raw)
        pin = h.read_file(path,1<<20)[1]; name = 'ordinary-146-p2-normal-close-stdout'
        receipt = dict(schema=1,kind='P2 normal-close semantic receipt',channel=name,pin=pin)
        return raw,pin,name,[receipt]

    def test_real_retained_receipt_is_one_bounded_record_with_all_bytes_and_parent_pin(self):
        with tempfile.TemporaryDirectory() as root:
            raw,pin,name,receipt = self.retained(root)
            self.assertGreater(len(raw),65536); self.assertEqual(raw.count(b'\n'),1)
            h.p2_semantic_receipt(raw)
            result = h.joint_account([(name,pin)],p2_semantic=receipt)
            self.assertEqual((result['retainedUniqueBytes'],result['records']),(len(raw),raw.count(b'\n')))
            self.assertEqual(result['p2SemanticReceipts'],receipt)
            prefixed = h.prefix_p2_semantic_receipts(receipt,'inner-')
            parent = h.joint_account([('inner-'+name,pin)],p2_semantic=prefixed)
            self.assertEqual(parent['pins']['inner-'+name],pin)
            self.assertEqual(parent['retainedUniqueBytes'],len(raw))
            self.assertEqual(receipt[0]['channel'],name)

    def test_wrong_schema_nonfinite_duplicate_key_counter_and_full_identity_drift_refuse(self):
        raw = self.body(); original = json.loads(raw)
        def close(value): value['closed'] = False
        def extra(value): value['extra'] = True
        def schema(value): value['semanticScans']['schema'] = True
        def count(value): value['semanticScans']['opening']['fds'] += 1
        def fd(value): value['semanticScans']['closing']['identities'][0]['fds'][0]['link'] = '/foreign'
        def identity(value): value['semanticScans']['closing']['identities'][0]['startTicks'] += '1'
        for change in (close,extra,schema,count,fd,identity):
            value = copy.deepcopy(original); change(value)
            with self.subTest(change=change.__name__),self.assertRaises(ValueError):
                h.p2_semantic_receipt((json.dumps(value)+'\n').encode())
        duplicate,hits = h.re.subn(rb'("closed"\s*:\s*)true',rb'\1true,"closed":true',raw,count=1)
        self.assertEqual(hits,1);self.assertNotEqual(duplicate,raw)
        for fault,body in (('missing-lf',raw[:-1]),('extra-lf',raw+b'\n'),('duplicate-key',duplicate),
                ('nonfinite',b'{"closed":NaN}\n'),('oversize',b'x'*(1<<20)+b'\n')):
            with self.subTest(fault=fault,bytes=len(body)),self.assertRaises(ValueError):h.p2_semantic_receipt(body)

    def test_trace_limit_untrusted_suffix_alias_missing_and_changed_physical_pin_stay_refused(self):
        with tempfile.TemporaryDirectory() as root:
            raw,pin,name,receipt = self.retained(root)
            with self.assertRaises(ValueError): h.joint_account([(name,pin)])
            for channel in ('foreign-normal-close-stdout',name+'-alias','inner-inner-'+name):
                bad = copy.deepcopy(receipt); bad[0]['channel'] = channel
                with self.subTest(channel=channel),self.assertRaises(ValueError):
                    h.joint_account([(channel,pin)],p2_semantic=bad)
            for pins in ([],[(name,pin),('alias',pin)],[('alias',pin),(name,pin)]):
                with self.subTest(channels=len(pins)),self.assertRaises(ValueError):h.joint_account(pins,p2_semantic=receipt)
            bad = copy.deepcopy(receipt); bad[0]['pin']['identity']['inode'] += 1
            with self.assertRaises(ValueError):h.joint_account([(name,pin)],p2_semantic=bad)
            # Exact semantic mode never grants a larger record to another lane.
            path = pathlib.Path(root)/'trace'; path.write_bytes(b'x'*65536+b'\n')
            with self.assertRaises(ValueError):
                h.joint_account([(name,pin),('trace',h.read_file(path)[1])],p2_semantic=receipt)

    def test_original_total_and_record_caps_include_receipt_and_transport_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            raw,pin,name,receipt = self.retained(root); path = pathlib.Path(root)/'trace'
            path.write_bytes(b'\n'*8191)
            result = h.joint_account([('trace',h.read_file(path)[1]),(name,pin)],p2_semantic=receipt)
            self.assertEqual(result['records'],8192)
            path.write_bytes(b'\n'*8192)
            with self.assertRaises(ValueError):
                h.joint_account([('trace',h.read_file(path)[1]),(name,pin)],p2_semantic=receipt)
            size = (8<<20)-len(raw)+1; line = b'x'*4095+b'\n'
            full,tail = divmod(size,len(line))
            path.write_bytes(line*full+(b'x'*(tail-1)+b'\n' if tail else b''))
            self.assertEqual(path.stat().st_size,size)
            with self.assertRaises(ValueError):
                h.joint_account([('trace',h.read_file(path)[1]),(name,pin)],p2_semantic=receipt)

    def test_full_receipt_identity_swap_and_closing_body_drift_refuse(self):
        for fault in ('identity','body'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as root:
                raw,pin,name,receipt = self.retained(root); original = h.read_file; calls = []
                def read(path,cap):
                    body,current = original(path,cap); calls.append(current)
                    if len(calls) == 1:
                        target = pathlib.Path(path)
                        if fault == 'identity':
                            replacement = target.with_suffix('.replacement');replacement.write_bytes(body);os.replace(replacement,target)
                        else:
                            changed,hits = h.re.subn(rb'("closed"\s*:\s*)true',rb'\1null',body,count=1)
                            self.assertEqual(hits,1);self.assertNotEqual(changed,body)
                            self.assertEqual(len(changed),len(body));target.write_bytes(changed)
                    return body,current
                with patch.object(h,'read_file',side_effect=read),self.assertRaises(ValueError):
                    h.joint_account([(name,pin)],p2_semantic=receipt)



import notify_ordinary_capture as ordinary
import notify_p2_capture as p2
import notify_source_capture as capture
import notify_selected_socket as selected
receivers=h
from test_notify_selected_socket import holder,encode
from unittest.mock import patch
import subprocess
from types import SimpleNamespace
class SupportedCapacityParentTests(unittest.TestCase):
    def setUp(self):
        blocker=patch.object(subprocess,'Popen',side_effect=AssertionError('no process dispatch inside HOST cases'))
        blocker.start();self.addCleanup(blocker.stop)

    def pinfile(self,path,body):
        path.write_bytes(body);return receivers.read_file(path,8<<20)[1]

    def wire(self,wd=True,large=True):
        from test_notify_selected_socket import capacity_holder_fixture
        raw,context=capacity_holder_fixture(large=large)
        if not wd:
            context=None;raw=encode(holder())
            if large:raw=b' '*70000+raw
        value=json.loads(raw);epoch={key:value[key] for key in ('bootId','pid','startTicks','socketInode')}
        return raw,context,epoch

    def source_row(self,root,wd=True,large=True):
        body,context,epoch=self.wire(wd,large)
        row=dict(before=epoch,selectedSocketLedgerRequested=True,holderFences=[])
        if wd:row['holderWatchdogContext']=context
        for phase in ('opening','closing'):
            pin=self.pinfile(root/('holder-'+phase),body)
            # A forged oversized default receipt must reach the parent's own
            # unchanged64K read guard, rather than stop only in this fixture.
            value=selected.holder_value(body.lstrip(b' ') if not wd else body,boot=epoch['bootId'],pid=epoch['pid'],start_ticks=epoch['startTicks'],socket_inode=epoch['socketInode'],watchdog_context=context)
            row['holderFences'].append(dict(label=phase,raw=pin,value=value,programSha256=selected.sha(selected.holder_program(context).encode())))
        return row,context

    def nested(self,root,wd=True,large=True):
        row,context=self.source_row(root,wd,large)
        source=SimpleNamespace(row=row,holder_context=context,status=root/'source-status',stderr=root/'source-transport')
        row['rawPins']={}
        for name,path in [('status',source.status),('transportStderr',source.stderr)]+[(n,root/('source-'+n+'.raw')) for n in ('trace','diagnostic','watchdog-status','signal-status')]:
            row['rawPins'][name]=self.pinfile(path,b'{}\n')
        observer=SimpleNamespace(stdout=root/'observer',stderr=root/'observer-transport',row={})
        observer.row.update(stdout=self.pinfile(observer.stdout,b'{}\n'),stderr=self.pinfile(observer.stderr,b'{}\n'))
        item=ordinary.OrdinaryCapture.__new__(ordinary.OrdinaryCapture)
        item.source=source;item.observer=observer;item.owner=SimpleNamespace(vm=SimpleNamespace(out=root));item.selected_socket_ledger=True;item.save=lambda:None
        item.row=dict(source=row,selectedSocketLedgerRequested=True,complete=True,clock='guest CLOCK_MONOTONIC',seconds=10,started=100,finished=110.1,rawSha256='c'*64)
        item.account_raw()
        middle=p2.OrdinaryP2Capture.__new__(p2.OrdinaryP2Capture)
        middle.row=dict(stdout=self.pinfile(root/'p2',b'{}\n'),stderr=self.pinfile(root/'p2-transport',b'{}\n'))
        middle.tracer=None;middle.inner=item;middle.owner=SimpleNamespace(row={'commands':[]})
        middle.account_raw()
        middle.row.update(inner=item.row,complete=True,clock='guest CLOCK_MONOTONIC',seconds=10,started=100,finished=110.1,rawSha256='c'*64)
        middle.finish=lambda:middle.row;middle.close=lambda:None
        return item,middle

    def test_real_three_parent_methods_charge_all_large_holder_bytes_and_one_record(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);item,middle=self.nested(root)
            first=item.row['jointRaw'];second=middle.row['jointRaw']
            self.assertTrue(first['complete']);self.assertTrue(second['complete'])
            self.assertEqual(first['accountedBytes'],sum(p['bytes'] for p in first['pins'].values()))
            self.assertEqual(first['records'],10)
            self.assertEqual([r['channel'] for r in second['holderSemanticReceipts']],['inner-source-holders-opening','inner-source-holders-closing'])
            owner,lifecycle,events,*unused=Fixtures().lifecycle(root)
            middle.owner=owner
            outer=receivers.ReceiverCollector(owner,lifecycle,lambda current:middle)
            outer.began=time.monotonic();result=outer.finish()
            self.assertTrue(result['complete']);self.assertTrue(result['ownedChildClosed'])
            joint=result['jointRaw'];self.assertEqual([r['channel'] for r in joint['holderSemanticReceipts']],['inner-inner-source-holders-opening','inner-inner-source-holders-closing'])
            self.assertEqual(joint['retainedUniqueBytes'],sum(p['bytes'] for p in joint['pins'].values()))
            self.assertEqual(joint['records'],first['records']+2+sum(len(c['raw'].splitlines())+len(c['status'].splitlines()) for c in unused[0].values()))

    def test_default_nonwd_small_uses_original_generic_records_and_large_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            item,middle=self.nested(pathlib.Path(directory),wd=False,large=False)
            self.assertNotIn('holderSemanticReceipts',item.row['jointRaw']);self.assertNotIn('holderSemanticReceipts',middle.row['jointRaw'])
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):self.nested(pathlib.Path(directory),wd=False,large=True)

    def test_typed_channel_source_program_phase_context_and_pin_forgery_refuse(self):
        for fault in ('channel','phase','source','program','context','bytes','hash','extra','default','schema-bool','source-bool','raw-body'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                row,context=self.source_row(pathlib.Path(directory));typed=receivers.source_holder_semantic_receipts(row)
                pins=[(r['channel'],r['pin']) for r in typed];bad=copy.deepcopy(typed)
                if fault=='channel':bad[0]['channel']='foreign-opening'
                elif fault=='phase':bad[0]['phase']='closing'
                elif fault=='source':bad[0]['source']['pid']+=1
                elif fault=='program':bad[0]['programSha256']='0'*64
                elif fault=='context':bad[0]['watchdogContext']['pid']+=1
                elif fault=='bytes':bad[0]['pin']['bytes']+=1
                elif fault=='hash':bad[0]['pin']['sha256']='0'*64
                elif fault=='extra':bad[0]['extra']=True
                elif fault=='default':bad[0]['watchdogContext']=None
                elif fault=='schema-bool':bad[0]['schema']=True
                elif fault=='source-bool':bad[0]['source']['pid']=True
                else:
                    path=pathlib.Path(bad[0]['pin']['path']);path.write_bytes(b'x'+path.read_bytes()[1:])
                with self.assertRaises((ValueError,KeyError,TypeError)):receivers.joint_account(pins,holder_semantic=bad)

    def test_constructor_requires_actual_source_fence_value_and_generated_program(self):
        for fault in ('source','fence-value','program','label','context'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                row,unused=self.source_row(pathlib.Path(directory))
                if fault=='source':row['before']['socketInode']='999'
                elif fault=='fence-value':row['holderFences'][0]['value']['pid']+=1
                elif fault=='program':row['holderFences'][0]['programSha256']='0'*64
                elif fault=='label':row['holderFences'][0]['label']='closing'
                else:row['holderWatchdogContext']=True
                with self.assertRaises((ValueError,KeyError,TypeError)):receivers.source_holder_semantic_receipts(row)

    def test_p2_rederives_source_and_rejects_changed_carried_metadata(self):
        for fault in ('metadata','context','phase'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                item,middle=self.nested(pathlib.Path(directory))
                if fault=='metadata':item.row['jointRaw']['holderSemanticReceipts'][0]['source']['pid']+=1
                elif fault=='context':item.source.holder_context={}
                else:item.source.row['holderFences'][0]['label']='closing'
                with self.assertRaises((ValueError,KeyError,TypeError)):middle.account_raw()

    def test_holder_aliases_and_untyped_filename_never_waive_generic64k(self):
        with tempfile.TemporaryDirectory() as directory:
            row,unused=self.source_row(pathlib.Path(directory));typed=receivers.source_holder_semantic_receipts(row)
            pins=[(r['channel'],r['pin']) for r in typed]
            with self.assertRaises(ValueError):receivers.joint_account(pins)
            for alias in ([('trace',pins[0][1])]+pins,pins+[('trace',pins[0][1])]):
                with self.assertRaises(ValueError):receivers.joint_account(alias,holder_semantic=typed)
            bad=copy.deepcopy(typed);bad[1]['pin']=bad[0]['pin']
            with self.assertRaises(ValueError):receivers.joint_account([(r['channel'],r['pin']) for r in bad],holder_semantic=bad)

    def test_receiver_rederives_source_and_refuses_forged_parent_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);item,middle=self.nested(root)
            middle.row['jointRaw']['holderSemanticReceipts'][0]['programSha256']='0'*64
            owner,lifecycle,events,*unused=Fixtures().lifecycle(root);middle.owner=owner
            outer=receivers.ReceiverCollector(owner,lifecycle,lambda current:middle);outer.began=time.monotonic()
            with self.assertRaisesRegex(ValueError,'typed inner metadata drift'):outer.finish()
            self.assertFalse(outer.row['complete']);self.assertNotIn('jointRaw',outer.row)

    def test_full_byte_and_record_aggregate_limits_remain_strict(self):
        for fault in ('bytes','records'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);row,unused=self.source_row(root);typed=receivers.source_holder_semantic_receipts(row)
                body=(b'x'*65535+b'\n')*128 if fault=='bytes' else b'{}\n'*8192
                extra=self.pinfile(root/'many-records',body)
                with self.assertRaises(ValueError):receivers.joint_account([('trace',extra)]+[(r['channel'],r['pin']) for r in typed],holder_semantic=typed)

def capacity_close_fixture():
    """593 artificial identities and exactly8,559 synthetic descriptor links."""
    rows=[];left=8559
    for i in range(593):
        count=15 if i<257 else 14;left-=count
        fds=sorted((dict(fd=str(n),link='socket:['+str(700000+i*32+n)+']'+('x'*34)) for n in range(count)),key=lambda r:r['fd'])
        rows.append(dict(pid=1000+i,startTicks=str(100000+i),argv='/usr/bin/generated-worker\0--fixture\0'+'a'*180,
            exe='/usr/bin/generated-worker',cwd='/tmp/artificial-fixture',fds=fds))
    assert left==0
    scan=dict(processes=593,fds=8559,bytes=1500000,identities=rows)
    return encode(dict(closed=True,users={k:scan[k] for k in ('processes','fds','bytes')},
        semanticScans=dict(schema=1,kind='P2 close semantic scans',opening=scan,closing=copy.deepcopy(scan))))


class SupportedCapacityCloseTests(unittest.TestCase):
    def test_full_nested_publication_retains_three_close_aliases_within32mib(self):
        from test_notify_p2_capture import P2SemanticReceiptIntegrationTests
        from lab_session import LabSession
        raw=capacity_close_fixture();value=json.loads(raw)
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);item,middle=SupportedCapacityParentTests().nested(root)
            with patch.object(P2SemanticReceiptBudgetTests,'body',return_value=raw):
                bound,command,pin=P2SemanticReceiptIntegrationTests().fixture(directory)
            for key in ('staged','process','remote','wire_spec','wire_retained'):setattr(middle,key,getattr(bound,key))
            middle.row['closingNamespace']=value;middle.owner.row['commands']=[command];middle.account_raw()
            middle.row['inner']=item.row
            owner,lifecycle,events,*unused=Fixtures().lifecycle(root);middle.owner=owner;owner.row['commands']=[command]
            outer=receivers.ReceiverCollector(owner,lifecycle,lambda current:middle);outer.began=time.monotonic();outerrow=outer.finish()
            self.assertTrue(outerrow['complete']);self.assertTrue(outerrow['ownedChildClosed'])
            out=root/'publication';out.mkdir();vm=LabSession.__new__(LabSession);vm.out=out;vm.compact_result=False
            vm.report=dict(ordinaryActor=dict(p2Capture=middle.row,threeReceiverCapture=dict(inner=middle.row),protocol=dict(collector=outerrow)))
            vm.save();published,pp=h.read_file(out/'result.json',32<<20);loaded=json.loads(published)
            actor=loaded['ordinaryActor']
            for found in (actor['p2Capture']['closingNamespace'],actor['threeReceiverCapture']['inner']['closingNamespace'],actor['protocol']['collector']['inner']['closingNamespace']):
                self.assertEqual(found,value)
            self.assertLess(len(published),32<<20)
            large=root/'too-large-report'
            with large.open('wb') as f:f.truncate((32<<20)+1)
            with self.assertRaises(ValueError):h.read_file(large,32<<20)

    def test_generated593_8559_close_full_semantics_and_accounting(self):
        raw=capacity_close_fixture();self.assertGreater(len(raw),1<<20);self.assertLess(len(raw),4<<20)
        value=h.p2_semantic_receipt(raw);self.assertEqual(value['users']['fds'],8559)
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);path=root/'close';path.write_bytes(raw);pin=h.read_file(path,4<<20)[1]
            name='ordinary-146-p2-normal-close-stdout';typed=[dict(schema=1,kind='P2 normal-close semantic receipt',channel=name,pin=pin)]
            joint=h.joint_account([(name,pin)],p2_semantic=typed)
            self.assertEqual((joint['retainedUniqueBytes'],joint['records']),(len(raw),1))
            with self.assertRaises(ValueError):h.joint_account([(name,pin)])
            with self.assertRaises(ValueError):h.joint_account([(name,pin),('alias',pin)],p2_semantic=typed)
        for fault in ('scan','identities','epoch','schema','users','FD'):
            bad=copy.deepcopy(value)
            if fault=='scan':bad['semanticScans']['opening']['bytes']=(2<<20)+1
            elif fault=='identities':
                for scan in bad['semanticScans'].values():
                    if isinstance(scan,dict):
                        for row in scan['identities']:row['argv']='a'*2000
            elif fault=='epoch':bad['semanticScans']['closing']['identities'][0]['startTicks']='999'
            elif fault=='schema':bad['semanticScans']['schema']=True
            elif fault=='users':bad['users']['fds']+=1
            else:bad['semanticScans']['closing']['identities'][0]['fds'][0]['link']='changed'
            if fault=='identities':
                body=encode(bad);self.assertLess(len(body),4<<20)
                self.assertGreater(len(json.dumps(bad['semanticScans']['opening']['identities'],separators=(',',':')).encode()),1<<20)
                with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'scan counters/retention bound'):h.p2_semantic_receipt(body)
            else:
                with self.subTest(fault=fault),self.assertRaises(ValueError):h.p2_semantic_receipt(encode(bad))
        for fault,bad in (('physical-cap',b' '*(4<<20)+b'\n'),('missing-lf',raw[:-1]),('extra-lf',raw+b'\n'),('duplicate-key',raw.replace(b'{',b'{"closed":true,',1))):
            with self.subTest(fault=fault),self.assertRaises(ValueError):h.p2_semantic_receipt(bad)

if __name__=='__main__':unittest.main()
