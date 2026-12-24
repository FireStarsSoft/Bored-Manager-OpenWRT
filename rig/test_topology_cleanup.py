import copy
import ipaddress
import pathlib
import runpy
import json
import os
import stat
import tempfile
import types
import unittest
from unittest.mock import patch

from load_topology import topology
from transport_clients import client_identity

TOOL = runpy.run_path(str(pathlib.Path(__file__).with_name('topology-cleanup.py')))


class TopologyCleanupTests(unittest.TestCase):
    def test_unfinished_or_failed_guest_restoration_refuses_host_cleanup(self):
        value = dict(case='topology-window', target='bm-scale-s500', ssh='127.0.0.1:2222',
            variant='multi', finishedAt='finished', restored=True, inputsUnchanged=True,
            hostRecoveryError='cleanup failed', watchdog=dict(exitReason='disarmed', fired=False))
        self.assertEqual(TOOL['finished_guest'](value), topology('multi'))
        for key, bad in [('restored',False),('inputsUnchanged',False),('finishedAt',None),
                         ('ssh','192.0.2.1:22'),('recoveryError','failed'),('hostRecoveryError',None),
                         ('watchdog',dict(exitReason='controller-exited',fired=True))]:
            with self.subTest(key=key), self.assertRaises(ValueError): TOOL['finished_guest']({**value,key:bad})

    def test_leaf_names_and_client_identities_cannot_redirect_cleanup(self):
        plan = topology('multi'); value = dict(schema=1,prepared=True,restored=False,clients=[],leaves={})
        for lan in plan['lans']:
            subnet = ipaddress.ip_interface(lan['gateway']+'/22')
            for row in lan['clients']:
                identity = client_identity(dict(mac=row['mac'],ip=row['address']),subnet,lan)
                value['clients'].append(dict(identity={**identity,'lan':lan['name']},state='ready',hostIndex=row['index']+10,clientIndex=2))
                value['leaves'][identity['bridge']] = {k:dict(name=identity[k],index=9000+i) for i,k in enumerate(['bridge','uplink','downlink'])}
                value['leaves'][identity['bridge']]['rootBridge'] = identity['rootBridge']
        self.assertEqual(TOOL['client_journal'](plan,value),value)
        for kind in ['name','index','state','leaf','extra']:
            bad=copy.deepcopy(value)
            if kind=='name': bad['clients'][0]['identity']['veth']='eth0'
            if kind=='index': bad['clients'][0]['hostIndex']=0
            if kind=='state': bad['clients'][0]['state']='intent'
            if kind=='leaf': bad['leaves']['bmr-t1l1']['bridge']['name']='unrelated'
            if kind=='extra': bad['leaves']['unrelated']={}
            with self.subTest(kind=kind),self.assertRaises(ValueError): TOOL['client_journal'](plan,bad)

    def test_host_journal_can_resume_only_monotonic_removal_of_same_objects(self):
        original=dict(prepared=True,restored=False,actions=[dict(name='owned',ifindex=42,state='created')])
        restored=copy.deepcopy(original);restored['actions'][0]['state']='restored';restored['restored']=True
        self.assertEqual(TOOL['host_journal'](original,restored),restored)
        for kind in ['index','name','length','earlyFlag','intent']:
            bad=copy.deepcopy(restored)
            if kind=='index':bad['actions'][0]['ifindex']=43
            if kind=='name':bad['actions'][0]['name']='foreign'
            if kind=='length':bad['actions']=[]
            if kind=='earlyFlag':bad['actions'][0]['state']='created'
            if kind=='intent':bad['actions'][0]['state']='intent'
            with self.subTest(kind=kind),self.assertRaises(ValueError):TOOL['host_journal'](original,bad)


def upgrade_journal():
    from test_upgrade_fixture import profile,clients
    from upgrade_fixture import environment,topology_plan,selected_clients
    env=environment(profile());plan=topology_plan(env)
    owner=dict(host=dict(bootId='11111111-2222-3333-4444-555555555555',kernel='test-kernel',
                        networkNamespace='net:[100]'),
        process=dict(pid=700,parent=1,start='123',argv=['python3','original-controller']),group=700,session=700,
        source=dict(path='/frozen/source/rig/topology_clients.py',bytes=100,sha256='1'*64,identity={}))
    result=dict(schema=1,prepared=True,restored=False,creationOwner=owner,clients=[],leaves={})
    for i,row in enumerate(selected_clients(clients(),env)):
        result['clients'].append(dict(identity=row,state='ready',hostIndex=20+i,clientIndex=30+i,
            namespaceIdentity=dict(dev=4,inode=900+i,mode=stat.S_IFREG|0o444,uid=0,gid=0)))
        result['leaves'][row['bridge']]={key:dict(name=row[key],index=100+i*3+j)
            for j,key in enumerate(('bridge','uplink','downlink'))}
        result['leaves'][row['bridge']]['rootBridge']=row['rootBridge']
    return env,plan,result


def guest_proof():
    import package_idle_upgrade as idle
    from test_sampled_ubusd_queue import census
    from test_notify_ordinary_owner import raw_state
    from test_package_idle_upgrade import build,genuine241_build
    env,_,_=upgrade_journal();raws={};c=census();s=raw_state();before=build(True)
    original=dict(census=copy.deepcopy(c),state=copy.deepcopy(s),complete=True)
    watchdog=dict(pid=800,startTicks='555',token='a'*32,closed=True,alive=False)
    correspondence=dict(complete=True,installedDB={'verified':'DB'},packages={'verified':'six'},
        foreignRecordHashes={'verified':'foreign'},translationFiles={'verified':'translations'},
        payload={'verified':'287'},nativePresent=True)
    row=dict(original=original,watchdog=watchdog,commands=[],restored=True,normalUndoComplete=True,
        cleanupComplete=True,sourceInputsUnchanged=True,foreignPackagesPreserved=True,kitClosed=True,
        retainedCandidate=False,**{'normal-undo-closing':correspondence})
    failed=dict(case='genuine241-current-package-transition',target=env['name'],ssh='127.0.0.1:2223',
        fullHistoricalAcceptance=False,remote='/tmp/bm-rig-transition-1234567890123',
        sourceManifest=dict(sha256='f'*64),builds=dict(before=before),genuineLegacy=genuine241_build(),
        idlePackage=copy.deepcopy(row))
    def raw(body,name):
        pin=dict(path=name,bytes=len(body),sha256=idle.sha(body),identity={'fixture':name})
        raws[name]=(body,pin);return {**pin,'truncated':False}
    for kind,body,source in (('census',json.dumps(c).encode(),idle.CENSUS.encode()),
            ('state',json.dumps(s).encode(),(idle.RIG/'notify-ordinary-state.uc').read_bytes())):
        row['commands'].append(dict(label='idle-999-normal-undo-closing-'+kind,state='finished',exit=0,
            cleanup=dict(stopped=True,errors=[],pendingPid=None),remoteSystemReturns=[0],
            remoteDescendantsUnknown=False,inputSha256=idle.sha(source),
            stdout=raw(body,kind+'-stdout'),stderr=raw(b'bm-decision-command rc=0\n',kind+'-stderr')))
    closed={**copy.deepcopy(failed),'idlePackage':row}
    return env,failed,closed,raws,lambda path,cap:copy.deepcopy(raws[path])


class UpgradeCleanupProofTests(unittest.TestCase):
    def watchdog(self):
        import package_idle_upgrade as idle
        from test_upgrade_volatile import volatile
        from upgrade_fixture import canonical
        from upgrade_volatile import restored_epoch,PREFIX
        env,failed,closed,raws,read=guest_proof()
        old=volatile();before=volatile(old['body']+"network.rig241_lan.up='1'\n",inode=90,clock=11)
        after=volatile(inode=90,clock=13)
        epoch=restored_epoch(old,before,after,['rig241_lan'],intent_time=12)
        failed['idlePackage']['original']['state']['volatile']=old
        closed['idlePackage']['original']=copy.deepcopy(failed['idlePackage']['original'])
        def raw(body,name):
            pin=dict(path=name,bytes=len(body),sha256=idle.sha(body),identity={'fixture':name})
            raws[name]=(body,pin);return {**pin,'truncated':False}
        state=json.loads(raws['state-stdout'][0]);state['volatile']=after
        closed['idlePackage']['commands'][1]['stdout']=raw(json.dumps(state).encode(),'watchdog-state-stdout')
        for command in closed['idlePackage']['commands']:
            command['label']=command['label'].replace('normal-undo-closing','watchdog-current-restored')
        closed['case']='genuine241-watchdog-readonly-closure'
        closed['idlePackage']['watchdog-current-restored']=closed['idlePackage'].pop('normal-undo-closing')
        for flag in ('restored','normalUndoComplete','cleanupComplete','kitClosed'):
            closed['idlePackage'].pop(flag)  # A dead parent's success is not fabricated.
        identity={k:failed['idlePackage']['watchdog'][k] for k in ('pid','startTicks','token')}
        policy=dict(schema=1,nonce=identity['token'],originalVolatile=old)
        policy['policySha256']=idle.sha(canonical(policy))
        expected=dict(path=failed['remote'],boot=state['bootId'],fixture=policy)
        programs={name:(idle.source_program(expected,idle.GUARD) if name=='guard.uc' else ('fixed '+name).encode())
            for name in ('watchdog.sh','restore.sh','restore-body.sh','guard.uc','config.uc','state.uc','ready.uc')}
        failed['idlePackage']['stagedPins']={name:dict(sha256=idle.sha(body)) for name,body in programs.items()}
        journal=b''
        durable={k:epoch[k] for k in ('original','before','after','intentTime')}
        durable['configRows']=copy.deepcopy(failed['idlePackage']['original']['census']['configs'])
        for event,value in (('declare',{}),('volatile-restored',durable)):
            row=dict(schema=1,seq=journal.count(b'\n'),nonce=identity['token'],boot=state['bootId'],
                policySha256=policy['policySha256'],previousBytes=len(journal),event=event,value=value)
            journal+=(PREFIX+json.dumps(row,separators=(',',':'))+'\n').encode()
        log=b'functional-cleanup-begin\nfunctional-cleanup-complete\nbm-decision-command rc=0\nfunctional-cleanup-end\n'
        log+=b'bm-decision-command rc=0\n'*8+b'configuration-restored\npost-restart-ready old\nold-install-complete\n'
        process_expected=dict(path=failed['remote'],ownerPath=failed['remote'],boot=state['bootId'],
                              processes=state['processes'],helpers=[])
        command=dict(state='finished',exit=0,cleanup=dict(stopped=True,errors=[],pendingPid=None),
            remoteSystemReturns=[0],remoteDescendantsUnknown=False,inputSha256=idle.sha(idle.process_program(process_expected)),
            stdout=raw(b'{"processes":91,"fdCount":925}','watchdog-process-stdout'),
            stderr=raw(b'bm-decision-command rc=0\n','watchdog-process-stderr'))
        closed['watchdogCompletion']=dict(identity=identity,
            identityBody=raw((str(identity['pid'])+' '+identity['startTicks']+' '+identity['token']+'\n').encode(),'identity'),
            programs={name:raw(body,name) for name,body in programs.items()},oldUndoLog=raw(log,'oldUndoLog'),
            journal=raw(journal,'journal'),policySha256=policy['policySha256'],processClosure=command)
        return env,failed,closed,raws,read

    def test_source_bound_watchdog_completion_uses_fresh_final_phase_without_parent_success(self):
        env,failed,closed,raws,read=self.watchdog()
        proof=TOOL['upgrade_guest_closure'](failed,closed,env,read_raw=read)
        self.assertTrue(proof['watchdogCompletion']);self.assertEqual(len(proof['rawInputs']),16)
        self.assertNotEqual(proof['phase']['state']['volatile']['identity']['inode'],
                            failed['idlePackage']['original']['state']['volatile']['identity']['inode'])
        self.assertNotIn('kitClosed',closed['idlePackage'])

    def test_watchdog_proof_requires_all_original_source_identity_and_full_process_closure(self):
        env,failed,closed,raws,read=self.watchdog()
        changes=(lambda v:v['watchdogCompletion']['identity'].update(pid=801),
            lambda v:v['watchdogCompletion']['programs'].pop('config.uc'),
            lambda v:v['watchdogCompletion']['programs']['guard.uc'].update(sha256='0'*64),
            lambda v:v['watchdogCompletion'].update(policySha256='0'*64),
            lambda v:v['watchdogCompletion']['processClosure'].update(inputSha256='0'*64),
            lambda v:v['watchdogCompletion']['processClosure'].update(remoteDescendantsUnknown=True),
            lambda v:v['watchdogCompletion']['processClosure']['stdout'].update(truncated=True))
        for change in changes:
            bad=copy.deepcopy(closed);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):
                TOOL['upgrade_guest_closure'](failed,bad,env,read_raw=read)

    def test_watchdog_mixed_partial_journal_and_incomplete_serial_undo_refuse(self):
        import package_idle_upgrade as idle
        for name,mutate in (('journal',lambda b:b[:-1]),('journal',lambda b:b'foreign\n'+b),
                ('oldUndoLog',lambda b:b.replace(b'old-install-complete\n',b'')),
                ('oldUndoLog',lambda b:b.replace(b'bm-decision-command rc=0\n',b'bm-decision-command rc=1\n',1))):
            env,failed,closed,raws,read=self.watchdog();body,pin=raws[name];body=mutate(body)
            raws[name]=(body,{**pin,'bytes':len(body),'sha256':idle.sha(body)})
            closed['watchdogCompletion'][name].update(bytes=len(body),sha256=idle.sha(body))
            with self.subTest(name=name),self.assertRaises(ValueError):
                TOOL['upgrade_guest_closure'](failed,closed,env,read_raw=read)

    def test_watchdog_restored_journal_must_prove_full_original_config_and_honest_epoch(self):
        import package_idle_upgrade as idle
        from upgrade_volatile import PREFIX
        for fault in ('missingConfig','duplicateConfig','foreignConfig','wrongEpoch','extraField'):
            env,failed,closed,raws,read=self.watchdog()
            records=[json.loads(line[len(PREFIX):]) for line in raws['journal'][0].decode().splitlines()]
            value=records[-1]['value']
            if fault=='missingConfig':value['configRows']=[]
            if fault=='duplicateConfig':value['configRows'].append(copy.deepcopy(value['configRows'][0]))
            if fault=='foreignConfig':value['configRows'][0]['sha256']='0'*64
            if fault=='wrongEpoch':value['intentTime']=999
            if fault=='extraField':value['adoptCurrent']=True
            body=b''
            for row in records:
                row['previousBytes']=len(body);body+=(PREFIX+json.dumps(row,separators=(',',':'))+'\n').encode()
            pin={**raws['journal'][1],'bytes':len(body),'sha256':idle.sha(body)};raws['journal']=(body,pin)
            closed['watchdogCompletion']['journal'].update(bytes=len(body),sha256=pin['sha256'])
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                TOOL['upgrade_guest_closure'](failed,closed,env,read_raw=read)

    def test_exact_two_original_ready_clients_require_creation_time_authority(self):
        env,plan,journal=upgrade_journal();self.assertEqual(TOOL['client_journal'](plan,journal,upgrade_fixture=env),journal)
        changes=(lambda v:v.pop('creationOwner'),lambda v:v['clients'].pop(),
            lambda v:v['clients'][0].update(state='intent'),
            lambda v:v['clients'][0]['namespaceIdentity'].update(inode=True),
            lambda v:v['clients'][0].pop('namespaceIdentity'),
            lambda v:v['clients'][0]['identity'].update(namespace='bmr-s5c0001'),
            lambda v:v['creationOwner']['process'].update(start=123),
            lambda v:v['creationOwner'].update(group=False),
            lambda v:v['leaves'].update(foreign={}))
        for change in changes:
            bad=copy.deepcopy(journal);change(bad)
            with self.subTest(change=change),self.assertRaises((ValueError,KeyError)):
                TOOL['client_journal'](plan,bad,upgrade_fixture=env)

    def test_unknown_target_and_scale_topology_cannot_select_upgrade_cleanup(self):
        env,plan,journal=upgrade_journal()
        for changed in ({**env,'port':2222},{**env,'name':'production'}, {**env,'role':'scale'}):
            with self.subTest(env=changed),self.assertRaises(ValueError):
                TOOL['client_journal'](plan,journal,upgrade_fixture=changed)
        with self.assertRaises(ValueError):TOOL['client_journal'](topology('multi'),journal,upgrade_fixture=env)

    def test_creator_source_and_actual_original_optin_output_are_bound(self):
        _,_,journal=upgrade_journal();owner=journal['creationOwner'];source=owner['source']
        owner['process']['argv']=['python3','/frozen/source/rig/package-transition.py',
            '--genuine241-functional','--out','/original/failure']
        self.assertEqual(TOOL['upgrade_creator_source'](journal,'/original/failure',source),source)
        for change in (lambda v:v['creationOwner']['source'].update(sha256='0'*64),
            lambda v:v['creationOwner']['process']['argv'].remove('--genuine241-functional'),
            lambda v:v['creationOwner']['process']['argv'].__setitem__(-1,'/unrelated/failure'),
            lambda v:v['creationOwner']['process']['argv'].__setitem__(1,'/foreign/rig/package-transition.py'),
            lambda v:v['creationOwner']['process']['argv'].extend(['--out','/extra'])):
            bad=copy.deepcopy(journal);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):
                TOOL['upgrade_creator_source'](bad,'/original/failure',source)

    def test_final_raw_observers_and_original_oracle_prove_guest_not_summary_flags(self):
        env,failed,closed,raws,read=guest_proof()
        result=TOOL['upgrade_guest_closure'](failed,closed,env,read_raw=read)
        self.assertEqual(result['phase'],failed['idlePackage']['original'])
        self.assertEqual(len(result['rawInputs']),4);self.assertFalse(result['watchdogCompletion'])
        self.assertEqual(result['build']['nativePresent'],True)
        bad=copy.deepcopy(closed);bad['idlePackage']['commands']=[]
        with self.assertRaisesRegex(ValueError,'one genuine final'):
            TOOL['upgrade_guest_closure'](failed,bad,env,read_raw=read)

    def test_final_raw_remote_closure_source_and_exact_body_are_mandatory(self):
        env,failed,closed,raws,read=guest_proof()
        changes=(lambda v:v['idlePackage']['commands'][0].update(exit=1),
            lambda v:v['idlePackage']['commands'][0].update(remoteDescendantsUnknown=True),
            lambda v:v['idlePackage']['commands'][0].update(inputSha256='0'*64),
            lambda v:v['idlePackage']['commands'][0]['stdout'].update(truncated=True),
            lambda v:v['idlePackage']['commands'][0]['stdout'].update(sha256='0'*64),
            lambda v:v['idlePackage']['commands'][0]['cleanup'].update(stopped=False),
            lambda v:v['idlePackage']['commands'].append(copy.deepcopy(v['idlePackage']['commands'][0])))
        for change in changes:
            bad=copy.deepcopy(closed);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):
                TOOL['upgrade_guest_closure'](failed,bad,env,read_raw=read)
        raws['state-stderr']=(b'foreign output\n',{**raws['state-stderr'][1]})
        with self.assertRaisesRegex(ValueError,'stderr differs'):
            TOOL['upgrade_guest_closure'](failed,closed,env,read_raw=read)

    def test_borrowed_transaction_incomplete_undo_and_wrong_old_packages_refuse(self):
        env,failed,closed,raws,read=guest_proof()
        changes=(lambda v:v.update(remote='/tmp/bm-rig-transition-9999999999999'),
            lambda v:v['idlePackage']['watchdog'].update(token='b'*32),
            lambda v:v['idlePackage'].update(kitClosed=False),
            lambda v:v['idlePackage'].update(normalUndoComplete=False),
            lambda v:v['idlePackage']['original']['state'].update(wanCount=1),
            lambda v:v['builds']['before']['packages']['bm-agent']['info'].update(version='3.0.1-r1'),
            lambda v:v['idlePackage']['normal-undo-closing'].pop('payload'))
        for change in changes:
            bad=copy.deepcopy(closed);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):
                TOOL['upgrade_guest_closure'](failed,bad,env,read_raw=read)

    def test_final_real_state_parser_and_full_baseline_refuse_live_load_or_drift(self):
        import package_idle_upgrade as idle
        env,failed,closed,raws,read=guest_proof()
        changes=(lambda v:v.update(wanCount=2),lambda v:v.update(activeJobs=[{'id':'unknown'}]),
            lambda v:v['planes'].update(nft='foreign'),lambda v:v['processes']['netifd'].update(pid=900),
            lambda v:v['hotplug'][0].update(body='foreign'))
        for change in changes:
            bad=copy.deepcopy(closed);state=json.loads(raws['state-stdout'][0]);change(state)
            body=json.dumps(state).encode();pin={**raws['state-stdout'][1],'bytes':len(body),'sha256':idle.sha(body)}
            changed={**raws,'state-stdout':(body,pin)}
            bad['idlePackage']['commands'][1]['stdout'].update(bytes=len(body),sha256=pin['sha256'])
            with self.subTest(change=change),self.assertRaises(ValueError):
                TOOL['upgrade_guest_closure'](failed,bad,env,read_raw=lambda path,cap:changed[path])

    def test_missing_ready_resources_refuse_before_any_ensure_or_mutator(self):
        import transport_clients as tc
        env,plan,journal=upgrade_journal();reads=types.SimpleNamespace(tool=lambda name:'ip')
        with tempfile.TemporaryDirectory() as directory,patch.object(tc,'link',return_value=None),\
                patch.object(tc,'ensure_client',side_effect=AssertionError('must not create')) as ensure:
            with self.assertRaisesRegex(ValueError,'missing ready'):
                TOOL['upgrade_ready_resources'](plan,journal,directory,env,reads)
            ensure.assert_not_called()

    def resource_fixture(self):
        env,plan,journal=upgrade_journal();markers={};links={};members={};values={}
        for entry in journal['clients']:
            row=entry['identity'];ns=row['namespace']
            markers[ns+'.json']={'identity':row,'state':'ready'}
            links[row['veth']]=dict(ifindex=entry['hostIndex'],link_index=entry['clientIndex'],master=row['bridge'])
            members.setdefault(row['bridge'],[row['downlink']]).append(row['veth'])
            values[ns]=dict(links=[dict(ifname='lo',ifindex=1,flags=['UP']),dict(ifname='eth0',
                ifindex=entry['clientIndex'],link_index=entry['hostIndex'],address=row['mac'],
                flags=['UP'],linkinfo=dict(info_kind='veth'))],
                addresses=[dict(ifname='lo',addr_info=[dict(family='inet',local='127.0.0.1',prefixlen=8)]),
                    dict(ifname='eth0',addr_info=[dict(family='inet',local=row['ip'],prefixlen=row['prefix'])])],
                routes4=[dict(dst='default',dev='eth0',gateway=row['gateway']),dict(
                    dst=str(ipaddress.ip_interface(row['ip']+'/'+str(row['prefix'])).network),dev='eth0',protocol='kernel')],
                routes6=[],pids=b'')
        for bridge,leaf in journal['leaves'].items():
            row={key:leaf[key]['name'] for key in ('bridge','uplink','downlink')};row['rootBridge']=leaf['rootBridge']
            markers[bridge+'.json']={'identity':row,'state':'ready'}
            for key in ('bridge','uplink','downlink'):
                links[leaf[key]['name']]=dict(ifindex=leaf[key]['index'])
            links[row['uplink']]['master']=leaf['rootBridge'];links[row['downlink']]['master']=bridge
        class Path:
            def __init__(self,*parts):self.path=pathlib.PurePosixPath(*(str(p) for p in parts))
            def __str__(self):return str(self.path)
            def __truediv__(self,name):return Path(self.path/name)
            @property
            def name(self):return self.path.name
            def exists(self):return self.name in {e['identity']['namespace'] for e in journal['clients']} or self.name in markers
            def is_dir(self):return self.name=='bridge'
            def iterdir(self):
                if self.name=='brif':return iter(Path(p) for p in members[self.path.parent.name])
                return iter(Path(name) for name in ('ownership.json',*markers))
            def lstat(self):return types.SimpleNamespace(st_dev=1,st_ino=42,st_mode=stat.S_IFREG|0o600,
                st_uid=0,st_gid=0,st_nlink=1,st_size=100,st_mtime_ns=1,st_ctime_ns=1)
        def read_file(path,cap):
            body=json.dumps(markers[path.name]).encode()
            return body,dict(path=str(path),bytes=len(body),sha256='a'*64,identity={'inode':42})
        def read(label,argv,cap):
            name=next((e['identity']['namespace'] for e in journal['clients'] if e['identity']['namespace'] in argv),None)
            key=label.removeprefix(name+'-')
            return values[name][key] if key=='pids' else json.dumps(values[name][key]).encode()
        reads=types.SimpleNamespace(tool=lambda name:'ip',read=read)
        return env,plan,journal,markers,links,members,values,Path,read_file,reads

    def ready_resources(self,fixture):
        import host_underlay,topology_clients,transport_clients
        env,plan,journal,markers,links,members,values,Path,read_file,reads=fixture
        function=TOOL['upgrade_ready_resources']
        with patch.dict(function.__globals__,pathlib=types.SimpleNamespace(Path=Path)),\
                patch.object(host_underlay,'read_file',side_effect=read_file),\
                patch.object(topology_clients,'upgrade_namespace_identity',side_effect=lambda name:next(
                    e['namespaceIdentity'] for e in journal['clients'] if e['identity']['namespace']==name)),\
                patch.object(transport_clients,'link',side_effect=lambda name:links.get(name)):
            return function(plan,journal,'/owned/clients',env,reads)

    def test_full_ready_native_tuple_markers_routes_and_leaf_membership_close_before_restore(self):
        fixture=self.resource_fixture();result=self.ready_resources(fixture)
        self.assertTrue(result['complete']);self.assertEqual(len(result['clients']),2)
        self.assertEqual(len(result['markerPins']),3)

    def test_replaced_link_foreign_route_pid_marker_or_leaf_member_refuses_ready_gate(self):
        for kind in ('link','route','pid','marker','leaf','IPv6'):
            fixture=self.resource_fixture();env,plan,journal,markers,links,members,values,*_=fixture
            row=journal['clients'][0]['identity'];ns=row['namespace']
            if kind=='link':links[row['veth']]['link_index']+=1
            if kind=='route':values[ns]['routes4'].append(dict(dst='203.0.113.0/24',dev='eth0',protocol='static'))
            if kind=='pid':values[ns]['pids']=b'123\n'
            if kind=='marker':markers[ns+'.json']['identity']={**row,'ip':'10.241.0.199'}
            if kind=='leaf':members[row['bridge']].append('foreign-port')
            if kind=='IPv6':values[ns]['routes6'].append(dict(dst='default',dev='eth0',protocol='static'))
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.ready_resources(fixture)

    def test_physical_journal_owner_mode_hardlink_and_closing_drift_refuse(self):
        import host_underlay
        fixture=self.resource_fixture();Base=fixture[-3];journal=fixture[2]
        for fault in (None,'owner','writable','hardlink','drift'):
            reads=[]
            class Path(Base):
                def __truediv__(self,name):return Path(self.path/name)
                def lstat(self):
                    row=super().lstat();row.st_mode=(stat.S_IFDIR|0o700) if self.name=='clients' else stat.S_IFREG|0o600
                    if fault=='owner':row.st_uid=1000
                    if fault=='writable':row.st_mode|=0o020
                    if fault=='hardlink' and self.name=='ownership.json':row.st_nlink=2
                    if fault=='drift' and reads and self.name=='ownership.json':row.st_ino+=1
                    return row
            def read(path,cap):
                reads.append(path);body=json.dumps(journal).encode()
                return body,dict(path=str(path),bytes=len(body),sha256='a'*64,identity={'inode':42})
            function=TOOL['upgrade_journal_file']
            with patch.dict(function.__globals__,pathlib=types.SimpleNamespace(Path=Path)),\
                    patch.object(host_underlay,'read_file',side_effect=read):
                if fault is None:self.assertEqual(function('/owned/clients')[0],journal)
                else:
                    with self.subTest(fault=fault),self.assertRaises(ValueError):function('/owned/clients')

    def test_prepare_captures_native_namespace_before_ready_and_retains_intent_on_drift(self):
        import topology_clients as clients
        env,plan,journal=upgrade_journal();selected=[row['identity'] for row in journal['clients']]
        native=journal['clients'][0]['namespaceIdentity'];calls=[]
        with tempfile.TemporaryDirectory() as directory:
            owner=clients.TopologyClients(plan,pathlib.Path(directory)/'clients',upgrade_fixture=env)
            owner.save=lambda:calls.append(copy.deepcopy(owner.report))
            with patch.object(clients,'upgrade_creation_owner',return_value=journal['creationOwner']),\
                    patch.object(clients,'ensure_client',side_effect=lambda row,*a,**k:row),\
                    patch.object(clients,'link',side_effect=lambda name,*a:None if name.startswith('bmr241v') and not a else {'ifindex':32}),\
                    patch.object(clients,'upgrade_namespace_identity',side_effect=[native,{**native,'inode':999}]):
                # The host index read must be present only after ensure_client.
                with patch.object(clients,'link',side_effect=[None,{'ifindex':20},{'ifindex':30}]):
                    with self.assertRaisesRegex(ValueError,'before ready publication'):owner.prepare(selected)
            self.assertEqual(owner.report['clients'][0]['state'],'intent')
            self.assertTrue(all(not row['clients'] or row['clients'][0]['state']=='intent' for row in calls))

    def proc_fixture(self,root,*,kernel=False):
        path=root/'2';(path/'ns').mkdir(parents=True);(path/'fd').mkdir()
        (path/'cmdline').write_bytes(b'' if kernel else b'other\0')
        # fields following ')' start with state,ppid,pgrp,session.
        (path/'stat').write_text('2 (other) S 1 2 2 '+'0 '*20)
        (path/'status').write_text('Kthread:\t1\n' if kernel else 'Kthread:\t0\n')
        (path/'fd/3').write_bytes(b'ordinary-file')
        identities={900:dict(pid=900,parent=0,start='1',argv=['observer']),
                    2:dict(pid=2,parent=1,start='2',argv=[] if kernel else ['other'])}
        return path,identities

    def census(self,root,identities,*,ns=(9,9),fd=(9,10),cwd='/unrelated',clock=lambda:0,generation=False):
        import flow_process,host_underlay
        _,_,journal=upgrade_journal()
        def native(path,*a,**k):
            pair=ns if pathlib.Path(path).as_posix().endswith('ns/net') else fd
            return types.SimpleNamespace(st_dev=pair[0],st_ino=pair[1])
        observed={}
        def identity(proc,pid):
            observed[pid]=observed.get(pid,0)+1;row=copy.deepcopy(identities[pid])
            if generation and pid==2 and observed[pid]>1:row['start']='changed'
            return row
        with patch.object(flow_process,'identity',side_effect=identity),\
                patch.object(host_underlay,'host_identity',return_value=journal['creationOwner']['host']),\
                patch.object(os,'getpid',return_value=900),patch.object(os,'stat',side_effect=native),\
                patch.object(os,'readlink',side_effect=FileNotFoundError() if cwd is None else lambda p:cwd):
            return TOOL['upgrade_namespace_census'](journal,'/owned/failed/upgrade241-clients',proc=root,clock=clock)

    def test_full_proc_census_detects_detached_namespace_fd_and_current_namespace(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,ids=self.proc_fixture(root)
            self.assertTrue(self.census(root,ids)['complete'])
            for options in ({'fd':(4,900)},{'ns':(4,901)}):
                with self.subTest(options=options),self.assertRaisesRegex(ValueError,'closure unresolved'):
                    self.census(root,ids,**options)

    def test_observer_ancestor_namespace_fds_are_scanned_and_live_creator_is_not_exempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);path,ids=self.proc_fixture(root)
            ancestor=root/'900';(ancestor/'fd').mkdir(parents=True);(ancestor/'ns').mkdir()
            (ancestor/'cmdline').write_bytes(b'observer\0');(ancestor/'stat').write_text('900 (observer) S 0 900 900 '+'0 '*20)
            (ancestor/'fd/4').write_bytes(b'owned namespace handle')
            self.assertTrue(self.census(root,ids)['complete'])
            with self.assertRaisesRegex(ValueError,'closure unresolved'):self.census(root,ids,fd=(4,900))
            ids[900]=dict(pid=700,parent=0,start='123',argv=['original-controller'])
            with self.assertRaisesRegex(ValueError,'creator is still'):self.census(root,ids)

    def test_creator_related_child_and_unknown_live_read_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);path,ids=self.proc_fixture(root)
            for argv in (['ip','netns','exec','bmr241c0001','python3'],['ssh','-p','2223','root@127.0.0.1'],
                    ['python3','/owned/failed/child.py']):
                ids[2]['argv']=argv
                with self.subTest(argv=argv),self.assertRaisesRegex(ValueError,'closure unresolved'):self.census(root,ids)
            ids[2]['argv']=['other']
            with self.assertRaisesRegex(ValueError,'closure unresolved'):self.census(root,ids,cwd=None)
            with self.assertRaisesRegex(ValueError,'closure unresolved'):self.census(root,ids,cwd='/owned/failed')

    def test_kernel_thread_missing_cwd_is_distinct_from_unread_userspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,ids=self.proc_fixture(root,kernel=True)
            self.assertTrue(self.census(root,ids,cwd=None)['complete'])

    def test_census_deadline_and_process_generation_change_never_report_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,ids=self.proc_fixture(root)
            ticks=iter([0,21,21,21])
            with self.assertRaisesRegex(ValueError,'bound'):self.census(root,ids,clock=lambda:next(ticks))
            with self.assertRaisesRegex(ValueError,'closure unresolved'):self.census(root,ids,generation=True)


if __name__ == '__main__': unittest.main()
