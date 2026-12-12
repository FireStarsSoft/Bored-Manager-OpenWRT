"""Synthetic managed profile proofs and owned-file transitions; no live rig calls."""
import contextlib
import copy
import hashlib
import io
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

import host_peer as h
import peer_profile as p
from rig_cases import load_profile,plan_case
import test_host_peer as th
from test_host_peer import FunctionalFixtures,BOOT,cli,put


def json_file(path,value):
    path=pathlib.Path(path)
    put(path,json.dumps(value,separators=(',',':')).encode())
    return h.read_file(path)[1]


def state_file(path,value):
    """ReferenceState bytes with FunctionalWorkload.state's actual full pin."""
    json_file(path,value)
    return h.file_record(path,h.WORKLOAD_BYTES)


def fixture_path(root,path):
    """Refuse a mutation target outside this test's private temporary fixture."""
    value=pathlib.Path(path).resolve()
    if not value.is_relative_to(pathlib.Path(root).resolve()):
        raise AssertionError('fixture mutation escaped temporary root: '+str(value))
    return value


def flow_files(directory,state,wire_pin):
    directory.mkdir(parents=True,exist_ok=True)
    raw=dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',clients=1000,errors=[],
        guestBootId=state['snapshot']['boot'].strip(),selected=state['inventory']['assignments'],
        results=[dict(exit=0) for _ in range(1000)],observed=[{} for _ in range(2000)],
        dhcpEvidence=dict(path=wire_pin['path'],sha256=wire_pin['sha256']))
    raw_pin=json_file(directory/'raw.json',raw)
    result_pin=json_file(directory/'result.json',dict(complete=True,rawSha256=raw_pin['sha256']))
    return dict(complete=True,result=result_pin,raw=raw_pin,flows=2000,mappingUnchanged=True)


@contextlib.contextmanager
def managed_fixture(directory):
    """Reusable real-loader fixture for endurance integration; all artifacts local."""
    directory=pathlib.Path(directory)
    with th.UnitCacheTests().staged(str(directory/'peer')) as (trial,profile,report,descriptor,original,module,_):
        work,vm,state,wire=FunctionalFixtures().functional(str(directory/'state'))
        profile_pin=json_file(directory/'profile.json',profile)
        profile=load_profile(profile_pin['path'])
        plan=descriptor['unitCachePlan']
        with (mock.patch.object(p,'ORIGINAL_CONFIG',plan['originalSha256']),
              mock.patch.object(p,'MANAGED_CONFIG',plan['candidateSha256']),
              mock.patch.object(p,'ORIGINAL_MODULE',module['sha256'])):
            wire_pin=json_file(directory/'wire.json',wire)
            kernel=h.kernel_proof(state['snapshot'],state['snapshot'],state['inventory'],state['inventory'],require_recreated=False,allow_remap=False)
            def stage(label,value):
                return dict(complete=True,state=json_file(directory/(label+'-state.json'),value),kernelProof=kernel,
                    stickyProof=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True))
            qualification=dict(schema=1,case=h.trial_case(h.CONFIG_TRIAL),trialMode=h.CONFIG_TRIAL,
                phase='trial',state='closed',target=profile['name'],ssh='127.0.0.1:2222',complete=True,coldCycles=3,
                verifyWorkload=True,workloadVerified=True,originalFileRestored=True,originalServerReady=True,
                originalConfigRestored=True,originalModuleUnchanged=True,sourceUnchanged=True,inputsUnchanged=True,
                recoveryPending=False,moduleChanged=False,moduleRecord=module,unitCachePlan=plan,
                inputs=dict(profile=profile_pin),watchdogCleanup=dict(disarmed=True,stopped=True,exit=0),
                workload={label:stage('qualification-'+label,state) for label in ('before','patched','original')})
            qualification['workload']['beforeForwarding']=flow_files(directory/'qualification-before',state,wire_pin)
            qualification['workload']['originalForwarding']=flow_files(directory/'qualification-original',state,wire_pin)
            cold_dir=directory/'cold';cold_dir.mkdir()
            cold=dict(case='cold-boots',complete=True,restored=True,inputsUnchanged=True,target=profile['name'],
                ssh='127.0.0.1:2222',requestedCycles=3,requestedLoad=dict(wan=500,lan=1000),
                profileSha256=profile_pin['sha256'],cycles=[],children=[])
            for number in range(4):
                cold_state=copy.deepcopy(state)
                guest=BOOT if number==0 else f'{number:08x}-bbbb-cccc-dddd-eeeeeeeeeeee'
                cold_state['snapshot']['boot']=guest+'\n'
                label='forwarding-before' if number==0 else 'forwarding-cycle-'+str(number)
                flow=flow_files(cold_dir/label,cold_state,wire_pin)
                cold['children'].append(dict(label=label,complete=True,exit=0,rawSha256=flow['raw']['sha256'],
                    plan=dict(case='forwarding',requestedLoad=dict(wanInterfaces=500,lanClientIps=1000),target=dict(name=profile['name']))))
                if number:
                    prior=BOOT if number==1 else f'{number-1:08x}-bbbb-cccc-dddd-eeeeeeeeeeee'
                    cold['cycles'].append(dict(cycle=number,complete=True,poweredOff=True,newQemu=True,guestBootId=guest,
                        proof=dict(previousBootId=prior,guestBootId=guest,kernelProof=kernel),
                        transitionReadiness=dict(ready=True,identity=dict(pid=56,start='124',configSha256=plan['candidateSha256'])),
                        finalState=json_file(cold_dir/('cycle-'+str(number)+'-state.json'),cold_state)))
            qualification['coldTrial']=dict(result=json_file(cold_dir/'result.json',cold),complete=True,restored=True)
            qualification_pin=json_file(directory/'qualification.json',qualification)
            descriptor.update(managedProfile=True,verifyWorkload=True,profileSha256=profile_pin['sha256'])
            descriptor['journalPath']=str(directory/'activation.json')
            descriptor['workloadSshPrefix']=['fixture-ssh']
            descriptor['workloadFlowArgv']=[plan_case('forwarding',profile,dict(wan=500,lan=1000,maintenance=True,wire_clients=wire_pin['path']),
                directory/('forwarding-'+label)/'raw.json')['argv'] for label in ('before','patched','original')]
            report.update(schema=1,phase='activate',managedProfile=True,managedActive=False,activationPrepared=False,
                target=profile['name'],ssh='127.0.0.1:2222',state='running',complete=False,workloadVerified=False,
                sourceUnchanged=True,inputsUnchanged=True,coldCycles=0,moduleChanged=False,verifyWorkload=True,
                controller=dict(pid=999999,start=123),inputs=dict(profile=profile_pin,qualification=qualification_pin,
                    unitCacheConfig=h.read_file(descriptor['backup']['path'])[1],wireClients=wire_pin,
                    build=descriptor['buildProof']),workload=dict(patchedWorkloadVerified=False,pending=True))
            descriptor_pin=json_file(pathlib.Path(descriptor['private'])/'descriptor.json',descriptor)
            report['descriptor']=descriptor_pin
            journal=directory/'activation.json'
            trial.save=lambda:json_file(journal,report)
            trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
            def start(_):
                peer=dict(pid=56,start='124',argv=descriptor['peerArgv'],configSha256=plan['candidateSha256'])
                report['activePeer']=peer
                trial.event(dict(state='owned-peer-identified',peer=peer))
                trial.capture.identity.return_value=peer
            trial.start=mock.Mock(side_effect=start)
            def before():
                report['workload']['before']=stage('before',state)
                report['workload']['beforeForwarding']=flow_files(directory/'forwarding-before',state,wire_pin)
            def patched():
                report['workload']['patched']=stage('patched',state)
                report['workload']['patched-after-flows']=stage('patched-after-flows',state)
                report['workload']['patchedForwarding']=flow_files(directory/'forwarding-patched',state,wire_pin)
                report['workload']['patchedWorkloadVerified']=True
            trial.activate(before=before,patched=patched)
            if report.get('activationPrepared') is not True:
                raise AssertionError('managed fixture activation failed: '+str({key:report.get(key) for key in
                    ('error','rollbackError','recoveryPending','originalFileRestored','originalServerReady')}))
            report.update(managedActive=True,complete=True,state='closed',
                childCleanupBeforeUnlock=dict(stopped=True),workloadChildCleanupBeforeUnlock=dict(stopped=True),
                watchdogCleanup=dict(stopped=True,disarmed=True,exit=0))
            activation_pin=json_file(journal,report)
            private=pathlib.Path(descriptor['private'])
            (private/'disarm').write_text(descriptor_pin['sha256']+'\n')
            json_file(private/'watchdog.json',dict(complete=True,fired=False,recoveryPending=False,exitReason='disarmed',descriptor=descriptor_pin))
            yield dict(trial=trial,profile=profile,report=report,descriptor=descriptor,original=original,module=module,
                state=state,wire=wire,wirePin=wire_pin,qualification=qualification,qualificationPin=qualification_pin,
                activationPin=activation_pin,journal=journal,directory=directory)


class ProfileProofTests(unittest.TestCase):
    def test_real_loader_and_generation_guard_support_bytes_and_string_boot(self):
        with tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
            with mock.patch.object(h,'host_identity',side_effect=AssertionError('offline loader contacted host')):
                loaded=p.load_managed_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
            self.assertEqual(loaded['pin'],f['activationPin'])
            for body in (BOOT+'\n',(BOOT+'\n').encode()):
                vm=mock.Mock(profile=f['profile']);vm.read.return_value=body
                with mock.patch('rig_runner.verify_target_lock'),mock.patch.object(h,'loaded_module',return_value=dict(file=f['module'])):
                    proof=p.PeerProfileGuard(vm,loaded,9).verify('window-1')
                self.assertEqual(proof['guestBootId'],BOOT);json.dumps(proof)
                self.assertEqual(proof['peerPid'],56)

    def test_strict_loader_refuses_incomplete_unknown_and_corrupt_artifacts(self):
        for fault in ('running','complete','workload','drift','unknown-inode','flow','state'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
                r=f['report']
                if fault=='running':r['state']='running'
                elif fault=='complete':r['complete']=False
                elif fault=='workload':r['workload']['patchedWorkloadVerified']=False
                elif fault=='drift':r['inputsUnchanged']=False
                elif fault=='unknown-inode':r['configRecord']['inode']+=1
                else:
                    pin=r['workload']['patchedForwarding']['raw'] if fault=='flow' else r['workload']['patched-after-flows']['state']
                    pathlib.Path(pin['path']).write_bytes(b'corrupt')
                pin=json_file(f['journal'],r)
                with self.assertRaises(ValueError):p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])

    def test_qualification_refuses_failed_cycle_missing_flow_changed_config_and_hash(self):
        for fault in ('complete','cycle','flow','config','hash'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
                r=f['qualification'];pin=f['qualificationPin']
                if fault=='complete':r['complete']=False
                elif fault=='config':r['unitCachePlan']['candidateSha256']='f'*64
                elif fault=='cycle':
                    c,c_pin=p._linked(r['coldTrial']['result']);c['cycles'][1]['complete']=False
                    r['coldTrial']['result']=json_file(c_pin['path'],c)
                elif fault=='flow':pathlib.Path(r['workload']['beforeForwarding']['raw']['path']).write_bytes(b'corrupt')
                pin=json_file(pin['path'],r)
                digest='f'*64 if fault=='hash' else pin['sha256']
                with self.assertRaises(ValueError):p.load_qualification(pin['path'],digest,f['profile'])

    def test_guard_rejects_host_vm_peer_guest_config_module_backup_and_slot_drift(self):
        for fault in ('host','vm','peer','guest','invalid-guest','config','module','backup','slot'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
                loaded=p.load_managed_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
                vm=mock.Mock(profile=f['profile']);vm.read.return_value=(BOOT+'\n').encode()
                guard=p.PeerProfileGuard(vm,loaded,9)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch('rig_runner.verify_target_lock'))
                    stack.enter_context(mock.patch.object(h,'loaded_module',return_value=dict(file=f['module'])))
                    if fault=='host':stack.enter_context(mock.patch.object(h,'host_identity',return_value={'foreign':True}))
                    elif fault=='vm':stack.enter_context(mock.patch.object(h.vm_boot,'capture',return_value={'foreign':True}))
                    elif fault=='peer':f['trial'].capture.identity.return_value=dict(pid=57,start='124')
                    elif fault=='guest':vm.read.return_value='bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee\n'
                    elif fault=='invalid-guest':vm.read.return_value=b'not-a-boot\n'
                    else:
                        path={'config':f['report']['configRecord']['path'],'module':f['module']['path'],
                            'backup':f['descriptor']['backup']['path'],'slot':f['descriptor']['slot']['path']}[fault]
                        pathlib.Path(path).write_bytes(b'foreign')
                    with self.assertRaises(ValueError):guard.verify('boundary')

    def test_failed_final_save_journal_only_supports_explicit_rollback_and_keeps_unknown_refusal(self):
        with tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
            # This is the durable snapshot before the final CLOSED save. The
            # independent watchdog has already sealed its disarm result.
            r=f['report'];r.pop('watchdogCleanup');r.update(state='running',complete=False)
            pin=json_file(f['journal'],r)
            with self.assertRaises(ValueError):p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])
            loaded=p.load_rollback_profile(pin['path'],pin['sha256'],f['profile'])
            self.assertTrue(loaded['recoveryOnly'])
            r['activePeer']=dict(pid=777,start='888')
            pin=json_file(f['journal'],r)
            with self.assertRaises(ValueError):p.load_rollback_profile(pin['path'],pin['sha256'],f['profile'])

    def test_explicit_rollback_new_journal_preserves_activation_and_original_inode(self):
        with tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
            loaded=p.load_rollback_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
            original_bytes=pathlib.Path(f['activationPin']['path']).read_bytes()
            report=copy.deepcopy(f['report']);report.update(phase='rollback',managedActive=False)
            journal=pathlib.Path(d)/'rollback/result.json';journal.parent.mkdir()
            save=lambda:json_file(journal,report)
            vm=mock.Mock()
            with mock.patch.object(h,'controller_alive',return_value=False):
                descriptor=p.stage_rollback(f['profile'],loaded,report,save,vm,journal)
            h.validate_descriptor(descriptor,report['descriptor'],f['profile'],report['inputs']['profile'])
            h.validate_journal(report,descriptor,report['descriptor'])
            trial=h.Trial(f['profile'],descriptor,report,mock.Mock(),save)
            try:
                trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
                trial.start=mock.Mock(side_effect=lambda _:report.update(activePeer=dict(pid=57,start='125')))
                trial.restore()
            finally:trial.close()
            self.assertTrue(report['originalFileRestored'])
            self.assertTrue(h.same_object(h.file_record(f['original']['path']),f['original']))
            self.assertEqual(pathlib.Path(f['activationPin']['path']).read_bytes(),original_bytes)
            self.assertNotEqual(descriptor['private'],f['descriptor']['private'])

    def test_rollback_refuses_alive_controller_undisarmed_watchdog_or_descriptor_changes(self):
        for fault in ('alive','watchdog','descriptor'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
                loaded=p.load_rollback_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
                report=copy.deepcopy(f['report']);report['phase']='rollback'
                journal=pathlib.Path(d)/'rollback/result.json';journal.parent.mkdir()
                save=lambda:json_file(journal,report)
                if fault=='watchdog':(pathlib.Path(f['descriptor']['private'])/'disarm').write_text('foreign')
                with mock.patch.object(h,'controller_alive',return_value=fault=='alive'):
                    if fault in ('alive','watchdog'):
                        with self.assertRaises(ValueError):p.stage_rollback(f['profile'],loaded,report,save,mock.Mock(),journal)
                    else:
                        descriptor=p.stage_rollback(f['profile'],loaded,report,save,mock.Mock(),journal)
                        descriptor['initialPeer']=dict(pid=777,start='1')
                        with self.assertRaises(ValueError):h.validate_descriptor(descriptor,report['descriptor'],f['profile'],report['inputs']['profile'])


def configured_state(value, *, remap=True):
    from mapping_policy import capture_witness
    state = copy.deepcopy(value)
    info = state['infos']['wanbind']
    info.update(read=True, complete=True, auditing=None)
    info['instances'][0].update(sticky=True, remap=remap, clientsPerWan=2, lan='lan', carrier='eth2')
    manual = dict(ok=True, read=True, complete=True, auditing=None,
        bindings=[], filtered=True, capped=False, total=0, filteredCount=0,
        offset=0, limit=1, counts=dict(manual=0, derived=1000))
    state['mappingPolicyWitness'] = capture_witness(json.dumps(info), json.dumps(manual),
        state['snapshot']['config'], state['snapshot']['config'])
    return state


def moved_state(value):
    state = copy.deepcopy(value)
    a, b = state['inventory']['assignments'][:2]
    fields = ('wan', 'table', 'wanIp')
    left, right = ({k: row[k] for k in fields} for row in (a, b))
    for row, change in ((a, right), (b, left)):
        state['snapshot']['rules'] = state['snapshot']['rules'].replace(
            f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}',
            f'{row["pref"]}: from {row["ip"]} lookup {change["table"]}')
        row.update(change)
    return state


def configured_flow_files(directory, state, ready_pin, wire_pin, context):
    flow = flow_files(directory, state, wire_pin)
    raw = json.loads(pathlib.Path(flow['raw']['path']).read_bytes())
    selected, observed = [], []
    for number, row in enumerate(state['inventory']['assignments']):
        token = b'BMS5'+bytes(16)+number.to_bytes(4, 'big')
        selected.append(dict(row, token=token.hex()))
        for protocol in ('tcp', 'udp'):
            observed.append(dict(protocol=protocol, token=(token+protocol[0].encode()).hex(),
                source=[row['wanIp'], 10000+number], client=row['ip'], wan=row['wan']))
    raw.update(selected=selected, observed=observed)
    flow['raw'] = json_file(flow['raw']['path'], raw)
    flow['result'] = json_file(flow['result']['path'], dict(complete=True, rawSha256=flow['raw']['sha256']))
    flow.update(readyState=ready_pin, mappingPolicy=context)
    return flow


def seal_activation(f):
    descriptor_pin = json_file(pathlib.Path(f['descriptor']['private'])/'descriptor.json', f['descriptor'])
    f['report']['descriptor'] = descriptor_pin
    f['activationPin'] = json_file(f['journal'], f['report'])
    private = pathlib.Path(f['descriptor']['private'])
    put(private/'disarm', (descriptor_pin['sha256']+'\n').encode())
    json_file(private/'watchdog.json', dict(complete=True, fired=False, recoveryPending=False,
        exitReason='disarmed', descriptor=descriptor_pin))
    return f['activationPin']


@contextlib.contextmanager
def configured_fixture(directory, *, remap=True):
    from mapping_policy import kernel_transition
    with managed_fixture(directory) as f:
        root = pathlib.Path(directory)
        reference = copy.deepcopy(f['state'])
        before = configured_state(reference, remap=remap)
        ready = moved_state(before)
        context = before['mappingPolicyWitness']['context']
        # The recorded source is separately sealed, as required for normal rollback.
        rig = root/'configured/source/rig'
        for name in ('host_peer.py', 'transport-vm.py', 'mapping_policy.py'):
            put(rig/name, (h.RIG/name).read_bytes())
        pins = {name: h.read_file(rig/name)[1]['sha256'] for name in ('host_peer.py', 'transport-vm.py', 'mapping_policy.py')}
        json_file(rig.parent.parent/'source-hashes.json', {'rig/'+name: digest for name, digest in pins.items()})
        f['report']['toolHashes'] = pins
        f['descriptor']['toolHashes'] = pins
        for argv in f['descriptor']['workloadFlowArgv']:
            argv[1] = str(rig/'transport-vm.py')
        for target in (f['report'], f['descriptor']):
            target.update(mappingPolicy=context, mappingPolicyWitness=before['mappingPolicyWitness'])
        f['report']['inputs']['before'] = json_file(root/'strict-reference-state.json', reference)
        workload = f['report']['workload']
        states = {}
        for label, value, previous, comparison, initial in (
                ('before', before, reference, 'initial-strict', True),
                ('before-after-flows', before, before, 'same-phase', False),
                ('patched', ready, before, 'cross-outage', False),
                ('patched-after-flows', ready, ready, 'same-phase', False)):
            proof = kernel_transition(previous, value, context, cross_outage=comparison=='cross-outage',
                initial_reference=initial) if remap or label!='patched' else h.kernel_proof(
                    previous['snapshot'], value['snapshot'], previous['inventory'], value['inventory'],
                    require_recreated=False, allow_remap=True)
            pin = state_file(root/(label+'-state.json'), value)
            workload[label] = dict(complete=True, state=pin, kernelProof=proof, comparison=comparison,
                stickyProof=dict(activeChoices=1000, storedChoices=1000, allActiveClientsPersisted=True))
            states[label] = (value, pin)
        for label in ('before', 'patched'):
            value, pin = states[label]
            workload[label+'Forwarding'] = configured_flow_files(root/('forwarding-'+label), value, pin, f['wirePin'], context)
        seal_activation(f)
        f.update(context=context, states=states, before=before, ready=ready, sourceRig=rig)
        yield f


@contextlib.contextmanager
def configured_rollback_fixture(directory):
    """Actual normal slot restore; configured moves occur only across the outage."""
    from mapping_policy import kernel_transition
    with configured_fixture(directory) as f:
        loaded = p.load_managed_profile(f['activationPin']['path'], f['activationPin']['sha256'], f['profile'])
        report = copy.deepcopy(f['report']);report.update(phase='rollback', managedActive=False)
        root = pathlib.Path(directory);journal = root/'configured-rollback/result.json';journal.parent.mkdir()
        wire_pin = json_file(root/'renewed-wire.json', dict(f['wire'], renewedForNormalRollback=True))
        first = copy.deepcopy(f['ready']);original = moved_state(first)
        report['inputs'].update(peerProfile=f['activationPin'], wireClients=wire_pin,
            before=json_file(root/'current-reference-state.json', first))
        save = lambda: json_file(journal, report)
        pins = f['descriptor']['toolHashes']
        with (mock.patch.object(h, 'source_pins', return_value=pins), mock.patch.object(h, 'RIG', f['sourceRig']),
              mock.patch('rig_cases.RIG', f['sourceRig']), mock.patch.object(h, 'controller_alive', return_value=False)):
            descriptor = p.stage_rollback(f['profile'], loaded, report, save, mock.Mock(), journal)
            trial = h.Trial(f['profile'], descriptor, report, mock.Mock(), save)
            try:
                trial.stop_active = mock.Mock(side_effect=lambda: report.update(activePeer=None))
                def start(_):
                    peer = dict(pid=57, parent=123, start='125', argv=descriptor['peerArgv'],
                        configSha256=f['original']['sha256'])
                    report['activePeer'] = peer
                    trial.event(dict(state='owned-peer-identified', peer=peer))
                trial.start = mock.Mock(side_effect=start)
                trial.restore()
            finally:trial.close()
        workload = {};states = {}
        for label, value, previous, comparison in (
                ('before', first, first, 'initial-strict'),
                ('before-after-flows', first, first, 'same-phase'),
                ('original', original, first, 'cross-outage'),
                ('original-after-flows', original, original, 'same-phase')):
            pin = state_file(journal.parent/(label+'-0-state.json'), value)
            workload[label] = dict(complete=True, state=pin, comparison=comparison,
                kernelProof=kernel_transition(previous, value, f['context'], cross_outage=comparison=='cross-outage'),
                stickyProof=dict(activeChoices=1000, storedChoices=1000, allActiveClientsPersisted=True))
            states[label] = (value, pin)
        for label, value in (('before', first), ('original', original)):
            workload[label+'Forwarding'] = configured_flow_files(journal.parent/('forwarding-'+label),
                value, states[label][1], wire_pin, f['context'])
        workload.update(originalWorkloadRestored=True, pending=False)
        boot_pin = put(journal.parent/'workload-1.stdout', (BOOT+'\n').encode())
        report.update(workload=workload, workloadReads=[dict(label='original-after-flows-0-boot', exit=0, stdout=boot_pin)],
            state='closed', complete=True, workloadVerified=True, sourceUnchanged=True, inputsUnchanged=True,
            watchdogCleanup=dict(stopped=True, disarmed=True, exit=0), childCleanupBeforeUnlock=dict(stopped=True),
            workloadChildCleanupBeforeUnlock=dict(stopped=True))
        pin = json_file(journal, report)
        yield dict(f=f, loaded=loaded, report=report, descriptor=descriptor, pin=pin, journal=journal, states=states)


@contextlib.contextmanager
def configured_topology_grant_fixture(directory):
    """Actual same-process mint and sealed source/serial/ACK; no external I/O."""
    import topology_owned_boot as owned
    from rig_runner import target_lock
    from topology_switch import PACKAGES, switch_script
    from load_topology import topology
    from cold_boot import restored_proof
    from test_topology_owned_boot import NEW, RESTORED, SHUTDOWN, BANNER
    source_pins=h.source_pins
    with configured_fixture(directory) as f:
        loaded=p.load_managed_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
        state=moved_state(loaded['baseline']);state['snapshot']['boot']=RESTORED+'\n'
        ready=copy.deepcopy(state)
        # Healthy synthetic sessions include both observed numeric rate fields.
        for row in ready['inventory']['sessions']:row.update(uptime=10,rxBps=0,txBps=0)
        for row in state['inventory']['sessions']:row.update(uptime=25,rxBps=0,txBps=0)
        wire=dict(f['wire'],guestBootId=RESTORED,reusedAcknowledged=0,newAcknowledged=1000)
        wire['clients']=[dict(row,xid=row['xid']+10000) for row in wire['clients']]
        out=pathlib.Path(directory)/'configured-topology';out.mkdir()
        wp=json_file(out/'original-ACK.json',wire)
        sp=json_file(out/'original-after-state.json',state);rp=json_file(out/'original-ready-state.json',ready)
        flow=configured_flow_files(out/'forwarding-original',ready,rp,wp,f['context'])
        raw=json.loads(pathlib.Path(flow['raw']['path']).read_bytes())
        old=h.scale_profile(f['profile'])/'recovery/topology-1234/guard';old.mkdir(parents=True)
        backup=put(old.parent/'backup.tar',b'exact configured topology backup')
        remote='/root/bm-rig-topology-1234'
        kit=dict(schema=1,target='bm-scale-s500',ssh='127.0.0.1:2222',remote=remote,
            backupSha256=backup['sha256'],originalHashes={n:'1'*64 for n in PACKAGES},
            candidateHashes={n:'2'*64 for n in PACKAGES})
        kit['switchSha256']=owned.digest(switch_script(remote,backup['sha256'],kit['originalHashes'],kit['candidateHashes']).encode())
        json_file(old.parent/'kit.json',kit)
        owner=owned.TopologyOwnedBoot.__new__(owned.TopologyOwnedBoot)
        owner.vm=mock.Mock(profile=f['profile'],out=out,report={});owner.loaded=copy.deepcopy(loaded)
        owner.source=owned.source_hashes();owner.controller=(os.getpid(),h.process_start(os.getpid()))
        owner.kit,owner.guard_directory=kit,old;owner.initial_boot=loaded['descriptor']['guestBootId']
        owner.current_boot,owner.state=RESTORED,'original-observed';owner.plan=topology('multi')
        owner.mapping_policy=f['context'];owner.verify=mock.Mock(return_value=dict(verified=True))
        owner.steps=[];owner.checks=[];bodies=[];offset=0
        for phase,previous,boot,nonce in (('candidate',owner.initial_boot,NEW,'a'*64),('original',NEW,RESTORED,'c'*64)):
            mark=('BM_TOPOLOGY_OWNED:'+phase+':'+nonce+':'+previous+':'+kit['switchSha256']).encode()
            body=mark+b'\r\n'+SHUTDOWN+BANNER+b'root prompt\r\n';bodies.append(body)
            owner.steps.append(dict(phase=phase,previousBootId=previous,guestBootId=boot,nonce=nonce,
                receipt=mark,offset=offset,tailOffset=0,tail=b''));offset+=len(body)
        serial=h.scale_profile(f['profile'])/'work/console.log';serial.write_bytes(b''.join(bodies))
        owner.serial=serial;record=serial.stat();owner.serial_identity=(record.st_dev,record.st_ino)
        owner.serial_fd=os.open(serial,os.O_RDONLY);owner._slice=mock.Mock(return_value=bodies[-1])
        try:
            owner._qualify(state,raw,[wire],recovery_proof=restored_proof(loaded['baseline'],state,mapping_policy=f['context']))
            owner.steps[-1]['qualification']['currentReader']='ReferenceState'
            owner.original_qualification=dict(state=state,forwarding=raw,statePath=sp['path'],wirePath=wp['path'],
                readyState=ready,readyStatePath=rp['path'])
            with mock.patch.object(h,'source_pins',source_pins),target_lock(f['profile']) as lease:
                owner.lease=lease
                grant_pin=owner.mint_rollback(f['profile'],loaded,lease)
                grant=json.loads(pathlib.Path(grant_pin['path']).read_bytes())
                chain=dict(grant=grant_pin,activationSource=p._activation_source(loaded),
                    controllerSource=dict(rig=str(h.RIG),toolHashes=h.source_pins()))
                yield dict(f=f,loaded=loaded,owner=owner,chain=chain,grant=grant,grantPin=grant_pin,
                    ready=ready,readyPin=rp,state=state,statePin=sp,wirePin=wp)
        finally:os.close(owner.serial_fd)


class ConfiguredProfileTests(unittest.TestCase):
    def test_kernel_summary_remap_permission_is_explicit_and_never_applies_to_traffic(self):
        context = dict(schema=1, mode='configured', wan=500, lan=1000, configSha256='a'*64,
            allocationPolicy=dict(sticky=True, remap=True, clientsPerWan=2, manualBindings=0,
                source='bm.wanbind info and source=manual bindings; configuration hashes fenced'))
        proof = dict(wanCount=500, lanCount=1000, remapAllowed=True,
            movedClients=[dict(ip='10.10.0.1', mac='02:42:00:00:00:01', **{'from': 'r5101', 'to': 'r5102'})],
            clientIdentitiesUnchanged=True, foreignRuleOrderUnchanged=True,
            unrelatedRoutesUnchanged=True, nonPppLinksUnchanged=True)
        p._kernel(proof, context, cross_outage=True)
        for options in ({}, {'context': context}, {'context': dict(schema=1, mode='strict'), 'cross_outage': True}):
            with self.assertRaises(ValueError):p._kernel(proof, **options)

    def test_configured_loader_reconstructs_moves_and_frozen_current_2000_flows_without_live_reads(self):
        with tempfile.TemporaryDirectory() as d, configured_fixture(d) as f:
            with mock.patch.object(h, 'host_identity', side_effect=AssertionError('offline loader read host')):
                loaded = p.load_managed_profile(f['activationPin']['path'], f['activationPin']['sha256'], f['profile'])
            self.assertEqual(loaded['mappingPolicy'], f['context'])
            self.assertEqual(loaded['baseline']['inventory'], f['ready']['inventory'])
            self.assertEqual(len(f['report']['workload']['patched']['kernelProof']['movedClients']), 2)
            self.assertEqual(f['report']['workload']['patched-after-flows']['kernelProof']['movedClients'], [])
            self.assertEqual(f['qualification']['workload']['patched']['kernelProof']['movedClients'], [])
            for label in ('before','patched'):
                pin=f['report']['workload'][label]['state']
                self.assertEqual(pin,h.file_record(pin['path'],h.WORKLOAD_BYTES))
                self.assertEqual(f['report']['workload'][label+'Forwarding']['readyState'],pin)

    def test_legacy_default_still_refuses_actual_moves_even_with_a_forged_zero_move_summary(self):
        with tempfile.TemporaryDirectory() as d, configured_fixture(d) as f:
            for target in (f['report'], f['descriptor']):
                target.pop('mappingPolicy');target.pop('mappingPolicyWitness')
            row = f['report']['workload']['patched']['kernelProof']
            row.update(remapAllowed=False, movedClients=[])
            pin = seal_activation(f)
            with self.assertRaisesRegex(ValueError, 'identities/WANs/tables'):
                p.load_managed_profile(pin['path'], pin['sha256'], f['profile'])

    def test_configured_permission_never_promotes_failed_activation_or_remap_false(self):
        for fault in ('failed', 'pending', 'remap-false'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d, configured_fixture(d, remap=fault!='remap-false') as f:
                if fault == 'failed':f['report'].update(complete=False, error='retained unread assignments')
                if fault == 'pending':f['report']['workload']['pending'] = True
                pin = seal_activation(f)
                with self.assertRaises(ValueError):p.load_managed_profile(pin['path'], pin['sha256'], f['profile'])

    def test_closed_configured_normal_rollback_is_a_fresh_prepare_witness_only_after_full_current_phase_proof(self):
        with tempfile.TemporaryDirectory() as d, configured_rollback_fixture(d) as x:
            f = x['f'];activation_bytes = pathlib.Path(f['activationPin']['path']).read_bytes()
            witness = p.restored_rollback_witness(x['pin']['path'], x['pin']['sha256'], f['profile'])
            self.assertEqual(witness['mappingPolicy'], f['context'])
            self.assertFalse(witness['remapTimingVerified'])
            self.assertEqual(witness['strictProof']['mappingPolicy'], f['context'])
            self.assertFalse(witness['strictProof']['remapTimingVerified'])
            self.assertEqual(len(witness['strictProof']['kernelProof']['movedClients']), 2)
            self.assertTrue(witness['strictProof']['sameGuestBoot'])
            self.assertEqual(witness['guestBootId'], BOOT)
            self.assertEqual(witness['state'], x['states']['original-after-flows'][1])
            self.assertEqual(pathlib.Path(f['activationPin']['path']).read_bytes(), activation_bytes)
            self.assertTrue(h.same_object(h.file_record(f['original']['path']), f['original']))
            for label in ('before','original'):
                state_pin=x['report']['workload'][label]['state']
                self.assertEqual(state_pin,h.file_record(state_pin['path'],h.WORKLOAD_BYTES))
                self.assertEqual(x['report']['workload'][label+'Forwarding']['readyState'],state_pin)

    def test_full_producer_state_pins_reject_forged_identity_permission_and_unknown_metadata(self):
        for label in ('before','patched'):
            for fault in ('inode','uid','gid','mode','device','bool','partial','extra','ready-only'):
                with self.subTest(label=label,fault=fault),tempfile.TemporaryDirectory() as d,configured_fixture(d) as f:
                    row=f['report']['workload'][label];pin=copy.deepcopy(row['state'])
                    if fault in ('inode','uid','device'):
                        pin[fault]+=1;pin['identity'][fault]+=1
                    elif fault=='gid':pin['gid']+=1
                    elif fault=='mode':pin['mode']^=0o100
                    elif fault=='bool':pin['uid']=False;pin['identity']['uid']=False
                    elif fault=='partial':pin.pop('mode')
                    elif fault=='extra':pin['unrecognizedMetadata']=True
                    else:pin['mode']^=0o100
                    f['report']['workload'][label+'Forwarding']['readyState']=pin
                    if fault!='ready-only':row['state']=pin
                    sealed=seal_activation(f)
                    with self.assertRaises(ValueError):p.load_managed_profile(sealed['path'],sealed['sha256'],f['profile'])

    def test_basic_read_file_producer_pins_remain_exact_for_activation_and_normal_rollback(self):
        with tempfile.TemporaryDirectory() as d,configured_fixture(d) as f:
            for label in ('before','before-after-flows','patched','patched-after-flows'):
                row=f['report']['workload'][label];row['state']=h.read_file(row['state']['path'],h.WORKLOAD_BYTES)[1]
            for label in ('before','patched'):
                f['report']['workload'][label+'Forwarding']['readyState']=f['report']['workload'][label]['state']
            sealed=seal_activation(f)
            loaded=p.load_managed_profile(sealed['path'],sealed['sha256'],f['profile'])
            self.assertEqual(loaded['baselinePin'],f['report']['workload']['patched-after-flows']['state'])
        with tempfile.TemporaryDirectory() as d,configured_rollback_fixture(d) as x:
            for label in ('before','before-after-flows','original','original-after-flows'):
                row=x['report']['workload'][label];row['state']=h.read_file(row['state']['path'],h.WORKLOAD_BYTES)[1]
            for label in ('before','original'):
                x['report']['workload'][label+'Forwarding']['readyState']=x['report']['workload'][label]['state']
            sealed=json_file(x['journal'],x['report'])
            witness=p.restored_rollback_witness(sealed['path'],sealed['sha256'],x['f']['profile'])
            self.assertEqual(witness['state'],x['report']['workload']['original-after-flows']['state'])

    def test_full_producer_state_pin_detects_physical_replacement_and_permission_change(self):
        for fault in ('replacement','permission'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,configured_fixture(d) as f:
                pin=f['report']['workload']['before']['state'];path=fixture_path(d,pin['path'])
                if fault=='permission':path.chmod(pin['mode']^0o100)
                else:
                    replacement=path.with_name(path.name+'.replacement')
                    put(replacement,path.read_bytes());replacement.chmod(pin['mode']);os.replace(replacement,path)
                with self.assertRaises(ValueError):p.load_managed_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])

    def test_normal_rollback_full_state_pins_reject_metadata_and_ready_reference_drift(self):
        for fault in ('inode','uid','mode','ready-only','physical-permission'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,configured_rollback_fixture(d) as x:
                row=x['report']['workload']['original'];pin=copy.deepcopy(row['state'])
                if fault=='physical-permission':fixture_path(d,pin['path']).chmod(pin['mode']^0o100)
                else:
                    key='mode' if fault=='ready-only' else fault
                    pin[key]=pin[key]^0o100 if key=='mode' else pin[key]+1
                    if key in ('inode','uid'):pin['identity'][key]=pin[key]
                    x['report']['workload']['originalForwarding']['readyState']=pin
                    if fault!='ready-only':row['state']=pin
                sealed=json_file(x['journal'],x['report'])
                with self.assertRaises(ValueError):p.restored_rollback_witness(sealed['path'],sealed['sha256'],x['f']['profile'])

    def test_configured_rollback_drift_and_post_ready_changes_never_become_current_witness(self):
        for fault in ('failed', 'policy', 'foreign', 'traffic-change', 'ready-state', 'flow-source', 'boot'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d, configured_rollback_fixture(d) as x:
                report = x['report'];row = report['workload']['original-after-flows']
                if fault=='failed':report.update(complete=False, error='retained recovery failure')
                elif fault=='policy':report['mappingPolicy']['allocationPolicy']['remap'] = False
                elif fault=='ready-state':report['workload']['originalForwarding']['readyState'] = report['workload']['before']['state']
                elif fault=='flow-source':
                    flow = report['workload']['originalForwarding'];raw = json.loads(pathlib.Path(flow['raw']['path']).read_bytes())
                    raw['observed'][-1]['source'][0] = '192.0.2.1'
                    flow['raw'] = json_file(flow['raw']['path'], raw)
                    flow['result'] = json_file(flow['result']['path'], dict(complete=True, rawSha256=flow['raw']['sha256']))
                else:
                    state = json.loads(pathlib.Path(row['state']['path']).read_bytes())
                    if fault=='foreign':state['snapshot']['rules'] += '\n32001: from 192.0.2.9 lookup 103'
                    elif fault=='traffic-change':state = moved_state(state)
                    elif fault=='boot':state['snapshot']['boot'] = 'bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee\n'
                    row['state'] = json_file(row['state']['path'], state)
                pin = json_file(x['journal'], report)
                with self.assertRaises(ValueError):p.restored_rollback_witness(pin['path'], pin['sha256'], x['f']['profile'])

    def test_configured_profile_cannot_reuse_legacy_emergency_manual_bridge(self):
        with self.assertRaisesRegex(ValueError, 'legacy emergency'):
            p.load_owned_reboot_chain({'mappingPolicy': {'schema': 1, 'mode': 'configured'},
                'descriptor': {'guestBootId': BOOT}}, [{'emergency': {}, 'recovery': {}}], {})

    def test_actual_configured_owned_topology_grant_is_policy_fenced_and_keeps_current_phase_fixed(self):
        with tempfile.TemporaryDirectory() as d,configured_topology_grant_fixture(d) as x:
            original=pathlib.Path(x['f']['activationPin']['path']).read_bytes()
            checked=p._topology_recovery(x['chain'],x['loaded'],x['f']['profile'],current_source=True)
            self.assertEqual(checked['statePin'],x['statePin'])
            self.assertIn(x['readyPin'],checked['rawPins'])
            self.assertEqual(checked['grant']['mappingPolicy'],x['f']['context'])
            self.assertEqual(checked['grant']['qualification']['flows'],2000)
            self.assertTrue(checked['controllerSource']['toolHashes'])
            self.assertEqual(checked['controllerSource']['toolHashes']['mapping_policy.py'],
                h.read_file(h.RIG/'mapping_policy.py')[1]['sha256'])
            self.assertEqual(pathlib.Path(x['f']['activationPin']['path']).read_bytes(),original)
            self.assertEqual(x['ready']['inventory']['sessions'][0]['uptime'],10)
            self.assertEqual(x['state']['inventory']['sessions'][0]['uptime'],25)

    def test_configured_owned_grant_rejects_mixed_policy_missing_ready_phase_ack_source_and_flow_drift(self):
        for fault in ('policy','witness','ready-pin','phase-change','ack-reuse','source','flow-source','qualification'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,configured_topology_grant_fixture(d) as x:
                grant=x['grant'];chain=copy.deepcopy(x['chain'])
                if fault=='policy':grant['mappingPolicy']=dict(schema=1,mode='strict')
                elif fault=='witness':grant.pop('mappingPolicyWitness')
                elif fault=='ready-pin':grant.pop('readyState')
                elif fault=='phase-change':
                    grant['readyState']=json_file(x['readyPin']['path'],moved_state(x['ready']))
                elif fault=='ack-reuse':
                    wire=json.loads(pathlib.Path(x['wirePin']['path']).read_bytes());wire['reusedAcknowledged']=1
                    grant['wire']=json_file(x['wirePin']['path'],wire)
                elif fault=='source':grant['source']['toolHashes']['mapping_policy.py']='f'*64
                elif fault=='flow-source':
                    grant['forwarding']['observed'][-1]['source'][0]='192.0.2.1'
                    grant['qualification']['forwardingSha256']=hashlib.sha256(json.dumps(grant['forwarding'],sort_keys=True).encode()).hexdigest()
                else:grant['qualification']['mappingPolicy']=dict(schema=1,mode='strict')
                chain['grant']=json_file(x['grantPin']['path'],grant)
                with self.assertRaises(ValueError):p._topology_recovery(chain,x['loaded'],x['f']['profile'],current_source=True)

    def test_context_raw_source_config_and_phase_metadata_drift_refuse(self):
        for fault in ('missing-context', 'mixed-context', 'raw', 'unread', 'manual', 'config', 'source', 'comparison', 'ready-pin', 'summary'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d, configured_fixture(d) as f:
                report = f['report'];row = report['workload']['patched']
                if fault == 'missing-context':report.pop('mappingPolicy')
                elif fault == 'mixed-context':report['mappingPolicy'] = dict(schema=1, mode='strict')
                elif fault == 'raw':report['mappingPolicyWitness']['manualBindings']['sha256'] = 'f'*64
                elif fault in ('unread', 'manual'):
                    witness = row['state'];state = json.loads(pathlib.Path(witness['path']).read_bytes())
                    key = 'info' if fault=='unread' else 'manualBindings'
                    body = json.loads(state['mappingPolicyWitness'][key]['raw'])
                    if fault=='unread':body['complete'] = False
                    else:body['counts']['manual'] = 1
                    raw = json.dumps(body)
                    state['mappingPolicyWitness'][key] = dict(raw=raw, bytes=len(raw.encode()), sha256=hashlib.sha256(raw.encode()).hexdigest())
                    row['state'] = json_file(witness['path'], state)
                elif fault=='config':
                    state = json.loads(pathlib.Path(row['state']['path']).read_bytes());state['snapshot']['config'] += 'changed\n'
                    row['state'] = json_file(row['state']['path'], state)
                elif fault=='source':report['toolHashes']['mapping_policy.py'] = 'f'*64
                elif fault=='comparison':row['comparison'] = 'same-phase'
                elif fault=='ready-pin':report['workload']['patchedForwarding']['readyState'] = report['workload']['before']['state']
                elif fault=='summary':row['kernelProof']['movedClients'] = []
                pin = seal_activation(f)
                with self.assertRaises(ValueError):p.load_managed_profile(pin['path'], pin['sha256'], f['profile'])

    def test_current_mapping_kernel_and_real_source_token_oracle_remain_strict(self):
        for fault in ('capacity', 'foreign-rule', 'stale-rule', 'current-ip', 'flow-move', 'pref-swap', 'wrong-source', 'duplicate-token', 'ack'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d, configured_fixture(d) as f:
                row = f['report']['workload']['patched-after-flows']
                if fault in ('wrong-source', 'duplicate-token', 'ack'):
                    flow = f['report']['workload']['patchedForwarding']
                    raw = json.loads(pathlib.Path(flow['raw']['path']).read_bytes())
                    if fault=='wrong-source':raw['observed'][-1]['source'][0] = '192.0.2.1'
                    elif fault=='duplicate-token':raw['observed'][-1] = raw['observed'][0]
                    else:raw['dhcpEvidence']['sha256'] = 'f'*64
                    flow['raw'] = json_file(flow['raw']['path'], raw)
                    flow['result'] = json_file(flow['result']['path'], dict(complete=True, rawSha256=flow['raw']['sha256']))
                else:
                    state = json.loads(pathlib.Path(row['state']['path']).read_bytes())
                    if fault=='flow-move':state = moved_state(state)
                    elif fault=='pref-swap':
                        a, b = state['inventory']['assignments'][:2]
                        a['pref'], b['pref'] = b['pref'], a['pref']
                    elif fault=='capacity':state['inventory']['assignments'][3].update(wan=state['inventory']['assignments'][0]['wan'])
                    elif fault=='foreign-rule':state['snapshot']['rules'] += '\n32000: from 192.0.2.99 lookup 102'
                    elif fault=='stale-rule':state['snapshot']['rules'] += '\n20001: from 10.10.7.249 lookup 10101'
                    elif fault=='current-ip':state['inventory']['assignments'][-1]['wanIp'] = '192.0.2.1'
                    row['state'] = json_file(row['state']['path'], state)
                pin = seal_activation(f)
                with self.assertRaises(ValueError):p.load_managed_profile(pin['path'], pin['sha256'], f['profile'])


class ActivationTests(unittest.TestCase):
    def test_controller_disarm_failure_rolls_back_and_lock_or_publication_failure_has_explicit_recovery(self):
        for fault in ('none','disarm','lock-exit','final-save'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
                directory=pathlib.Path(d);out=directory/'controller'
                build_pin=json_file(directory/'build.json',f['descriptor']['buildProofValue'])
                config_pin=h.read_file(f['descriptor']['backup']['path'])[1]
                prior=dict(case=h.trial_case(h.CONFIG_TRIAL),trialMode=h.CONFIG_TRIAL,phase='prepare',state='closed',
                    complete=True,sourceUnchanged=True,inputsUnchanged=True,toolHashes={},unitCachePlan=f['descriptor']['unitCachePlan'],
                    inputs=dict(build=build_pin,unitCacheConfig=config_pin),preparation={})
                prep_pin=json_file(directory/'prepare.json',prior)
                state_pin=json_file(directory/'before.json',f['state'])
                argv=['--phase','activate','--profile',f['profile']['profilePath'],'--unit-cache-500','--verify-workload',
                    '--build-proof',build_pin['path'],'--build-sha256',build_pin['sha256'],
                    '--unit-cache-config',config_pin['path'],'--unit-cache-config-sha256',config_pin['sha256'],
                    '--qualification-proof',f['qualificationPin']['path'],'--qualification-sha256',f['qualificationPin']['sha256'],
                    '--prepare-proof',prep_pin['path'],'--prepare-sha256',prep_pin['sha256'],
                    '--before',state_pin['path'],'--before-sha256',state_pin['sha256'],
                    '--wire-clients',f['wirePin']['path'],'--wire-sha256',f['wirePin']['sha256'],'--out',str(out)]
                holder={};reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
                trial=mock.Mock();guard=mock.Mock();functional=mock.Mock()
                functional.io=mock.Mock(records=[],bytes=0,extra_bytes=0,deadline=900)
                functional.io.cleanup.return_value=dict(stopped=True)
                @contextlib.contextmanager
                def lock(_):
                    yield 9
                    if fault=='lock-exit':raise RuntimeError('after successful active publication')
                def stage(profile,prepared,build,bpin,report,save,vm,journal):
                    holder['report']=report
                    descriptor=copy.deepcopy(f['descriptor']);descriptor['journalPath']=str(journal)
                    descriptor['buildProof']=build_pin
                    descriptor_pin=json_file(pathlib.Path(descriptor['private'])/'descriptor.json',descriptor)
                    report.update({key:copy.deepcopy(f['report'][key]) for key in
                        ('moduleRecord','configRecord','slotRecord','activePeer','private','events')})
                    report['descriptor']=descriptor_pin
                    old=pathlib.Path(descriptor['private'])
                    (old/'disarm').write_text(descriptor_pin['sha256']+'\n')
                    json_file(old/'watchdog.json',dict(complete=True,fired=False,recoveryPending=False,exitReason='disarmed',descriptor=descriptor_pin))
                    return descriptor
                def factory(profile,vm,report,save,host_reader,lease,reference,wire):
                    report['workload']=copy.deepcopy(f['report']['workload']);return functional
                def activate(**callbacks):
                    callbacks['before']();callbacks['patched']()
                    holder['report'].update(activationPrepared=True,originalModuleUnchanged=True,workloadVerified=True)
                def restore():
                    holder['report'].update(managedActive=False,originalFileRestored=True,originalServerReady=True,recoveryPending=False)
                trial.activate.side_effect=activate;trial.restore.side_effect=restore
                guard.disarm.side_effect=[dict(stopped=False,disarmed=True,cleanupPending=True),dict(stopped=True,exit=0,disarmed=True)] if fault=='disarm' else None
                guard.disarm.return_value=dict(stopped=True,exit=0,disarmed=True)
                real_save=cli.save_report
                def save(path,report):
                    if fault=='final-save' and report.get('state')=='closed':raise OSError('final report publication failed')
                    real_save(path,report)
                with (mock.patch.object(cli,'validate_build',return_value=dict(originalSha256=f['module']['sha256'])),mock.patch.object(cli,'source_pins',return_value={}),
                      mock.patch.object(cli,'target_lock',side_effect=lock),mock.patch.object(cli,'verify_target_lock'),
                      mock.patch.object(cli,'ReadCommands',return_value=reader),mock.patch.object(cli,'BoundedConsole'),
                      mock.patch.object(cli,'stage_trial',side_effect=stage),mock.patch.object(cli,'Trial',return_value=trial),
                      mock.patch.object(cli,'FunctionalWorkload',side_effect=factory),mock.patch.object(h,'process_start',return_value=123),
                      mock.patch.object(cli,'WatchdogChild',return_value=guard),mock.patch.object(cli,'save_report',side_effect=save),
                      contextlib.redirect_stdout(io.StringIO())):
                    if fault=='final-save':
                        with self.assertRaisesRegex(OSError,'publication'):cli.main(argv)
                    else:self.assertEqual(cli.main(argv),0 if fault=='none' else 1)
                body,pin=h.read_file(out/'result.json');report=h.decode(body)
                if fault=='disarm':
                    self.assertFalse(report['managedActive']);trial.restore.assert_called_once()
                elif fault in ('lock-exit','final-save'):
                    if fault=='lock-exit':self.assertTrue(report['recoveryPending'])
                    else:self.assertEqual(report['state'],'running')
                    with self.assertRaises(ValueError):p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])
                    loaded=p.load_rollback_profile(pin['path'],pin['sha256'],f['profile'])
                    self.assertTrue(loaded['recoveryOnly'])
                else:
                    self.assertTrue(report['managedActive']);self.assertTrue(report['complete'])
                    trial.restore.assert_not_called()
                    p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])

    def test_actual_activation_retains_exact_original_inode_until_explicit_restore(self):
        with tempfile.TemporaryDirectory() as d,managed_fixture(d) as f:
            self.assertTrue(f['report']['activationPrepared']);self.assertTrue(f['report']['managedActive'])
            self.assertNotIn('slotRetired',f['report'])
            self.assertTrue(h.same_object(h.file_record(f['descriptor']['slot']['path']),f['original']))
            self.assertEqual(h.file_record(f['original']['path'])['sha256'],f['descriptor']['unitCachePlan']['candidateSha256'])
            self.assertTrue(h.same_object(h.file_record(f['module']['path']),f['module']))

    def test_workload_error_or_interruption_restores_instead_of_publishing_active(self):
        for error in (ValueError('bad full workload'),KeyboardInterrupt('interrupted full workload')):
            with self.subTest(error=type(error).__name__),tempfile.TemporaryDirectory() as d:
                with th.UnitCacheTests().staged(d) as (trial,_,report,descriptor,original,module,_):
                    descriptor.update(managedProfile=True,verifyWorkload=True)
                    trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
                    trial.start=mock.Mock(side_effect=lambda _:report.update(activePeer=dict(pid=56,start='124')))
                    trial.activate(before=lambda:None,patched=mock.Mock(side_effect=error))
                    self.assertFalse(report['managedActive']);self.assertFalse(report['complete'])
                    self.assertTrue(report['originalFileRestored']);self.assertIn(str(error),report['error'])
                    self.assertTrue(h.same_object(h.file_record(original['path']),original))
                    self.assertTrue(h.same_object(h.file_record(module['path']),module))

    def test_cli_rejects_unqualified_nonfunctional_or_cold_managed_modes_before_io(self):
        for args in (['--phase','activate'],['--phase','rollback','--unit-cache-500'],
                ['--phase','activate','--unit-cache-500','--verify-workload','--cold-cycles','3'],
                ['--phase','activate','--unit-cache-500','--verify-workload']):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
                cli.main(args+['--profile','/never-read'])
            self.assertEqual(error.exception.code,2)


@contextlib.contextmanager
def owned_reboot_fixture(directory):
    """Actual loaders/raw pages and atomic restore, with local owned identities."""
    with managed_fixture(directory) as f:
        root=pathlib.Path(directory);oldrig=root/'frozen/source/rig'
        oldsource=put(oldrig/'host_peer.py',b'old frozen controller\n')
        oldpins={'host_peer.py':h.read_file(oldsource['path'])[1]['sha256']}
        transport=put(oldrig/'transport-vm.py',b'old frozen transport controller\n')
        oldpins['transport-vm.py']=h.read_file(transport['path'])[1]['sha256']
        json_file(oldrig.parent.parent/'source-hashes.json',{'rig/'+name:digest for name,digest in oldpins.items()})
        for argv in f['descriptor']['workloadFlowArgv']:argv[1]=str(oldrig/'transport-vm.py')
        profile_file=put(oldrig/'profiles/scale.json',pathlib.Path(f['report']['inputs']['profile']['path']).read_bytes())
        profile_pin=h.read_file(profile_file['path'])[1]
        f['profile']=load_profile(profile_pin['path'])
        f['report']['inputs']['profile']=profile_pin
        build_pin=json_file(root/'build.json',f['descriptor']['buildProofValue'])
        f['report']['inputs']['build']=build_pin;f['descriptor']['buildProof']=build_pin
        f['report']['toolHashes']=oldpins
        f['descriptor'].update(profileSha256=profile_pin['sha256'],toolHashes=oldpins)
        descriptor_pin=json_file(pathlib.Path(f['descriptor']['private'])/'descriptor.json',f['descriptor'])
        f['report']['descriptor']=descriptor_pin
        f['activationPin']=json_file(f['journal'],f['report'])
        private=pathlib.Path(f['descriptor']['private'])
        put(private/'disarm',(descriptor_pin['sha256']+'\n').encode())
        json_file(private/'watchdog.json',dict(complete=True,fired=False,recoveryPending=False,exitReason='disarmed',descriptor=descriptor_pin))
        loaded=p.load_rollback_profile(f['activationPin']['path'],f['activationPin']['sha256'],f['profile'])
        state=copy.deepcopy(f['state']);state['snapshot']['boot']='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee\n'
        recovery_dir=root/'recovered';recovery_dir.mkdir()
        wire={**f['wire'],'guestBootId':state['snapshot']['boot'].strip()}
        wire_pin=json_file(recovery_dir/'dhcp.json',wire)
        state_pin=json_file(recovery_dir/'after-0-state.json',state)
        from cold_boot import restored_proof
        forward=flow_files(recovery_dir/'forwarding',state,wire_pin)
        recovery=dict(schema=1,case='manual-lab-mapping-recovery',target=f['profile']['name'],ssh='127.0.0.1:2222',
            complete=True,acceptance=False,inputsUnchanged=True,profileSha256=profile_pin['sha256'],
            referenceSha256=loaded['baselinePin']['sha256'],wireSha256=wire_pin['sha256'],plan=[],events=[],runs=[],
            proof=restored_proof(f['state'],state),stickyAfter=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True),
            forwarding=dict(complete=True,sha256=forward['result']['sha256']))
        values={**state['snapshot']}
        for field,count in (('sessions',500),('assignments',1000)):
            for offset in range(0,count,500):
                values[field+'-'+str(offset)]=json.dumps(dict(total=count,offset=offset,limit=500,capped=offset+500<count,
                    read=True,complete=True,**{field:state['inventory'][field][offset:offset+500],
                        'filtered' if field=='sessions' else 'filteredCount':count}))
        for suffix,body in values.items():
            label='after-0-'+suffix;name=f'{len(recovery["runs"]):04d}-'+label
            pin=put(recovery_dir/(name+'.stdout'),body.encode())
            recovery['runs'].append(dict(label=label,file=name,exit=0,stdoutSha256=pin['sha256']))
        emergency_dir=root/'emergency';emergency_dir.mkdir();remote='/tmp/bm-rig-transition-1234567890'
        from support_boundary import recovery_script
        script=recovery_script(remote,BOOT,'a'*64)
        emergency=dict(schema=1,case='support-boundary',target=f['profile']['name'],ssh='127.0.0.1:2222',
            complete=False,error='retained boundary failure',emergencyUsed=True,inputsUnchanged=True,finishedAt='closed',
            profileSha256=profile_pin['sha256'],wireSha256=f['wirePin']['sha256'],toolHashes=oldpins,
            remote=remote,privateBackup=dict(sha256='a'*64),checks=[dict(name=name,passed=True) for name in
                ('emergency-restore root console prompt','emergency-restore console completed')],runs=[])
        for label,body in [('before-0-boot',(BOOT+'\n').encode()),('hash-switch.sh',(hashlib.sha256(script.encode()).hexdigest()+'  '+remote+'/switch.sh\n').encode())]:
            name=f'{len(emergency["runs"]):04d}-'+label;pin=put(emergency_dir/(name+'.stdout'),body)
            emergency['runs'].append(dict(label=label,file=name,exit=0,stdoutSha256=pin['sha256']))
        put(emergency_dir/'emergency-restore.console',('touch '+remote+'/disarm; s\r\r\nh '+remote+'/switch.sh original\nbackup.tar: OK\nBM_1234567890_emergency-restore:0\n').encode())
        epin=json_file(emergency_dir/'result.json',emergency);rpin=json_file(recovery_dir/'result.json',recovery)
        yield dict(f=f,loaded=loaded,state=state,statePin=state_pin,wirePin=wire_pin,emergency=emergency,epin=epin,
            recovery=recovery,rpin=rpin,oldsource=oldsource,newpins={'host_peer.py':'b'*64})


@contextlib.contextmanager
def restored_rollback_fixture(directory,*,owned_reboot=True):
    """Actual owned slot restore, sealed states/flows and separate frozen sources."""
    with owned_reboot_fixture(directory) as x:
        f=x['f'];root=pathlib.Path(directory)
        reboot=p.load_owned_reboot_chain(x['loaded'],[dict(emergency=x['epin'],recovery=x['rpin'])],f['profile']) if owned_reboot else None
        state=x['state'] if owned_reboot else f['state']
        wire_pin=x['wirePin'] if owned_reboot else json_file(root/'renewed-wire.json',dict(f['wire'],renewedForNormalRollback=True))
        before_pin=x['statePin'] if owned_reboot else json_file(root/'normal-before-state.json',state)
        if owned_reboot:
            newrig=root/'rollback-source/rig';source=put(newrig/'host_peer.py',b'new rollback controller\n')
            pins={'host_peer.py':h.read_file(source['path'])[1]['sha256']}
        else:
            newrig=pathlib.Path(p._activation_source(x['loaded'])['rig']);pins=f['report']['toolHashes']
        report=copy.deepcopy(f['report']);report.update(phase='rollback',toolHashes=pins,managedActive=False)
        report['inputs'].update(before=before_pin,wireClients=wire_pin,peerProfile=f['activationPin'])
        journal=root/'rollback/result.json';journal.parent.mkdir();save=lambda:json_file(journal,report)
        with (mock.patch.object(h,'source_pins',return_value=pins),mock.patch.object(h,'RIG',newrig),
              mock.patch('rig_cases.RIG',newrig),mock.patch.object(h,'controller_alive',return_value=False)):
            descriptor=p.stage_rollback(f['profile'],x['loaded'],report,save,mock.Mock(),journal,owned_reboot=reboot)
            for argv in descriptor['workloadFlowArgv']:fixture_path(root,argv[1])
            trial=h.Trial(f['profile'],descriptor,report,mock.Mock(),save)
            try:
                trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
                def start(_):
                    peer=dict(pid=57,parent=123,start='125',argv=descriptor['peerArgv'],configSha256=f['original']['sha256'])
                    report['activePeer']=peer;trial.event(dict(state='owned-peer-identified',peer=peer))
                trial.start=mock.Mock(side_effect=start);trial.restore()
            finally:trial.close()
        kernel=h.kernel_proof(state['snapshot'],state['snapshot'],state['inventory'],state['inventory'],require_recreated=False,allow_remap=False)
        workload={}
        for label in ('before','original','original-after-flows'):
            workload[label]=dict(complete=True,state=json_file(journal.parent/(label+'-0-state.json'),state),
                kernelProof=kernel,stickyProof=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True))
        workload.update(originalForwarding=flow_files(journal.parent/'forwarding-original',state,wire_pin),
            originalWorkloadRestored=True,pending=False)
        boot_pin=h.read_file(put(journal.parent/'workload-1.stdout',(state['snapshot']['boot'].strip()+'\n').encode())['path'])[1]
        report.update(workload=workload,workloadReads=[dict(label='original-after-flows-0-boot',exit=0,stdout=boot_pin)],
            state='closed',complete=True,workloadVerified=True,sourceUnchanged=True,inputsUnchanged=True,
            watchdogCleanup=dict(stopped=True,disarmed=True,exit=0),childCleanupBeforeUnlock=dict(stopped=True),
            workloadChildCleanupBeforeUnlock=dict(stopped=True))
        pin=json_file(journal,report)
        yield dict(x=x,report=report,pin=pin,descriptor=descriptor)


class FreshPrepareTests(unittest.TestCase):
    def test_fixture_mutations_refuse_public_or_foreign_paths(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(fixture_path(d,pathlib.Path(d)/'local'),pathlib.Path(d)/'local')
            with self.assertRaises(AssertionError):fixture_path(d,pathlib.Path(h.RIG)/'transport-vm.py')

    def test_normal_rollback_uses_exact_same_boot_source_and_renewed_ack_without_cold_chain(self):
        with tempfile.TemporaryDirectory() as d,restored_rollback_fixture(d,owned_reboot=False) as f:
            activation=f['x']['f'];activation_bytes=pathlib.Path(activation['activationPin']['path']).read_bytes()
            with (mock.patch.object(p,'load_owned_reboot_chain',side_effect=AssertionError('normal rollback invented reboot chain')),
                  mock.patch('cold_boot.restored_proof',side_effect=AssertionError('normal rollback claimed cold proof'))):
                w=p.restored_rollback_witness(f['pin']['path'],f['pin']['sha256'],activation['profile'])
            self.assertNotIn('ownedRebootRecovery',f['descriptor'])
            self.assertEqual(w['guestBootId'],BOOT)
            self.assertTrue(w['strictProof']['sameGuestBoot'])
            self.assertEqual(w['strictProof']['previousBootId'],w['strictProof']['guestBootId'])
            self.assertEqual(w['wireProof'],f['report']['inputs']['wireClients'])
            self.assertNotEqual(w['wireProof'],activation['wirePin'])
            self.assertEqual(w['controllerSource'],p._activation_source(f['x']['loaded']))
            self.assertIn(f['x']['loaded']['descriptorPin'],w['rawPins'])
            self.assertIn(f['x']['loaded']['baselinePin'],w['rawPins'])
            self.assertEqual(w['peerIdentity'],f['report']['activePeer'])
            self.assertEqual(pathlib.Path(activation['activationPin']['path']).read_bytes(),activation_bytes)

    def test_normal_rollback_refuses_common_cleanup_identity_raw_and_new_lineage_faults(self):
        faults=('pending','watchdog','child','workload-child','config','module','slot','peer','flow','boot-raw',
            'state','activation','source','manifest','descriptor-boot','host','vm','null-chain','flow-argv',
            'wire-argv','before-input','wire-input','stale-wire','stable','mapping','input-stable','input-mapping',
            'input-boot','wire-boot','descriptor-extra','tool-hash')
        for fault in faults:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,restored_rollback_fixture(d,owned_reboot=False) as f:
                r=f['report'];descriptor=f['descriptor'];activation=f['x']['f']
                targets=[r['slotRetired']['path'],r['descriptor']['path'],f['pin']['path'],
                    r['inputs']['before']['path'],r['inputs']['wireClients']['path'],
                    r['workload']['originalForwarding']['raw']['path'],r['workload']['originalForwarding']['result']['path'],
                    r['workloadReads'][0]['stdout']['path'],r['workload']['original-after-flows']['state']['path'],
                    descriptor['workloadFlowArgv'][0][1],
                    pathlib.Path(descriptor['workloadFlowArgv'][0][1]).parent.parent.parent/'source-hashes.json']
                for target in targets:fixture_path(d,target)
                if fault=='pending':r['recoveryPending']=True
                elif fault=='watchdog':r['watchdogCleanup']['disarmed']=False
                elif fault=='child':r['childCleanupBeforeUnlock']['stopped']=False
                elif fault=='workload-child':r['workloadChildCleanupBeforeUnlock']['stopped']=False
                elif fault=='config':r['configRecord']['inode']+=1
                elif fault=='module':r['moduleRecord']['inode']+=1
                elif fault=='slot':pathlib.Path(r['slotRetired']['path']).write_bytes(b'foreign')
                elif fault=='peer':r['activePeer']=dict(r['activePeer'],start='unrecorded')
                elif fault=='flow':pathlib.Path(r['workload']['originalForwarding']['raw']['path']).write_bytes(b'corrupt')
                elif fault=='boot-raw':pathlib.Path(r['workloadReads'][0]['stdout']['path']).write_bytes(b'foreign\n')
                elif fault=='state':r['workload']['original-after-flows']['kernelProof']['foreignRuleOrderUnchanged']=False
                elif fault=='activation':descriptor['managedRollback']['activation']['sha256']='0'*64
                elif fault=='source':pathlib.Path(descriptor['workloadFlowArgv'][0][1]).write_bytes(b'foreign controller')
                elif fault=='manifest':json_file(pathlib.Path(descriptor['workloadFlowArgv'][0][1]).parent.parent.parent/'source-hashes.json',{})
                elif fault=='descriptor-boot':descriptor['guestBootId']='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee'
                elif fault=='host':descriptor['hostIdentity']={'foreign':True}
                elif fault=='vm':descriptor['vmIdentity']={'foreign':True}
                elif fault=='null-chain':descriptor['ownedRebootRecovery']=None
                elif fault=='flow-argv':descriptor['workloadFlowArgv'][2][-1]=str(pathlib.Path(d)/'foreign/raw.json')
                elif fault=='wire-argv':
                    argv=descriptor['workloadFlowArgv'][2];argv[argv.index('--wire-clients')+1]=activation['wirePin']['path']
                elif fault=='before-input':r['inputs']['before']['sha256']='0'*64
                elif fault=='wire-input':r['inputs']['wireClients']['sha256']='0'*64
                elif fault in ('input-stable','input-mapping','input-boot'):
                    value=json.loads(pathlib.Path(r['inputs']['before']['path']).read_text())
                    if fault=='input-stable':value['snapshot']['packages']='foreign packages'
                    elif fault=='input-boot':value['snapshot']['boot']='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee\n'
                    else:value['inventory']['assignments'][0]['wan']='foreign-wan'
                    r['inputs']['before']=json_file(r['inputs']['before']['path'],value)
                elif fault=='wire-boot':
                    value=json.loads(pathlib.Path(r['inputs']['wireClients']['path']).read_text())
                    value['guestBootId']='ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee'
                    r['inputs']['wireClients']=json_file(r['inputs']['wireClients']['path'],value)
                elif fault=='descriptor-extra':descriptor['foreignMutationPin']='foreign'
                elif fault=='tool-hash':descriptor['toolHashes']['host_peer.py']='0'*64;r['toolHashes']=descriptor['toolHashes']
                elif fault=='stale-wire':
                    flow=r['workload']['originalForwarding'];raw=json.loads(pathlib.Path(flow['raw']['path']).read_text())
                    raw['dhcpEvidence']=dict(path=activation['wirePin']['path'],sha256=activation['wirePin']['sha256'])
                    flow['raw']=json_file(flow['raw']['path'],raw)
                    flow['result']=json_file(flow['result']['path'],dict(complete=True,rawSha256=flow['raw']['sha256']))
                else:
                    row=r['workload']['original-after-flows'];state=json.loads(pathlib.Path(row['state']['path']).read_text())
                    if fault=='stable':state['snapshot']['packages']='foreign packages'
                    else:state['inventory']['assignments'][0]['wan']='foreign-wan'
                    row['state']=json_file(row['state']['path'],state)
                r['descriptor']=json_file(r['descriptor']['path'],descriptor)
                pin=json_file(f['pin']['path'],r)
                with self.assertRaises(ValueError):p.restored_rollback_witness(pin['path'],pin['sha256'],activation['profile'])

    def test_actual_restored_witness_keeps_current_state_and_historical_sources(self):
        with tempfile.TemporaryDirectory() as d,restored_rollback_fixture(d) as f:
            profile=f['x']['f']['profile'];w=p.restored_rollback_witness(f['pin']['path'],f['pin']['sha256'],profile)
            self.assertEqual(w['guestBootId'],f['x']['state']['snapshot']['boot'].strip())
            self.assertEqual(w['state'],f['report']['workload']['original-after-flows']['state'])
            self.assertIn('not a new cold',w['scope'])
            # Existing cold/image proof remains historical, rather than overriding
            # the independently restored current boot selected by this opt-in.
            args,_,_=th.RecoveryTests().completed(str(pathlib.Path(d)/'historical'))
            with mock.patch.object(p,'restored_rollback_witness',return_value=w):
                result=h.recovery_inputs(*args,current_rollback=w)
            self.assertEqual(result['guestBootId'],w['guestBootId']);self.assertEqual(result['currentRollbackWitness'],w)
            self.assertEqual(result['currentColdWitness']['latestCycle'],1);self.assertTrue(result['coldComplete'])

    def test_failed_drifted_unlinked_or_unrestored_witness_refused(self):
        for fault in ('pending','watchdog','source','slot','config','flow','boot','state','lineage'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,restored_rollback_fixture(d) as f:
                r=f['report']
                if fault=='pending':r['recoveryPending']=True
                elif fault=='watchdog':r['watchdogCleanup']['stopped']=False
                elif fault=='source':pathlib.Path(f['descriptor']['ownedRebootRecovery']['controllerSource']['rig'],'host_peer.py').write_bytes(b'drift')
                elif fault=='slot':pathlib.Path(r['slotRetired']['path']).write_bytes(b'foreign')
                elif fault=='config':r['configRecord']['inode']+=1
                elif fault=='flow':pathlib.Path(r['workload']['originalForwarding']['raw']['path']).write_bytes(b'corrupt')
                elif fault=='boot':pathlib.Path(r['workloadReads'][0]['stdout']['path']).write_bytes((BOOT+'\n').encode())
                elif fault=='state':r['workload']['original-after-flows']['kernelProof']['movedClients']=['foreign']
                elif fault=='lineage':f['descriptor']['managedRollback']['activation']['sha256']='0'*64;r['descriptor']=json_file(r['descriptor']['path'],f['descriptor'])
                pin=json_file(f['pin']['path'],r)
                with self.assertRaises(ValueError):p.restored_rollback_witness(pin['path'],pin['sha256'],f['x']['f']['profile'])

    def test_prepare_parent_reparenting_only_same_owned_generation(self):
        peer=dict(pid=57,parent=123,start='125',argv=['owned'],configSha256='a'*64)
        self.assertTrue(h.restored_peer_identity(peer,peer));self.assertTrue(h.restored_peer_identity(dict(peer,parent=1),peer))
        for change in (dict(parent=999),dict(pid=58,parent=1),dict(start='126',parent=1),dict(configSha256='b'*64,parent=1)):
            self.assertFalse(h.restored_peer_identity(dict(peer,**change),peer))

    def test_prepare_witness_identity_and_independent_console_before_staging(self):
        with tempfile.TemporaryDirectory() as d:
            root,profile,build=th.fixture(d);put(root/'work/accel-ppp.conf',b'original config')
            config=h.file_record(root/'work/accel-ppp.conf');module={}
            peer=dict(pid=57,parent=1,start='125',bootId='host',configSha256='a'*64)
            witness=dict(rollback=dict(path='/closed',sha256='a'*64),hostIdentity=dict(bootId='host'),vmIdentity={},
                peerIdentity=dict(peer,parent=123),moduleRecord=module,configRecord=config)
            recovery=dict(guestBootId=BOOT,currentRollbackWitness=witness)
            capture=mock.Mock();capture.identity.return_value=peer
            for fault in ('none','host','peer','module','console'):
                vm=mock.Mock();vm.console.side_effect=ValueError('console') if fault=='console' else None
                with (mock.patch.object(p,'restored_rollback_witness',return_value=witness),
                      mock.patch.object(h,'host_identity',return_value=dict(bootId='foreign' if fault=='host' else 'host')),
                      mock.patch.object(h.vm_boot,'capture',return_value={}),mock.patch.object(h,'peer_capture',return_value=capture),
                      mock.patch.object(h,'check_build_tree',return_value={}),mock.patch.object(h,'read_configured_listeners'),
                      mock.patch.object(h,'loaded_module',return_value=dict(file={'foreign':True} if fault=='module' else module)),
                      mock.patch.object(h,'same_object',side_effect=lambda a,b:a==b)):
                    capture.identity.return_value=dict(peer,pid=58) if fault=='peer' else peer
                    if fault=='none':self.assertTrue(h.prepare_report(profile,{'sha256':'a'*64},build,{},recovery,vm,mock.Mock())['consoleVerified'])
                    else:
                        with self.assertRaises(ValueError):h.prepare_report(profile,{},build,{},recovery,vm,mock.Mock())
                    if fault in ('host','peer','module'):vm.console.assert_not_called()
                    else:vm.console.assert_called_once()

    def test_cli_partial_or_nonprepare_current_witness_refuses_before_io(self):
        for phase,extra in (('prepare',['--current-owned-rollback','/missing']),('plan',['--current-owned-rollback','/missing','--current-owned-rollback-sha256','a'*64])):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
                cli.main(['--phase',phase,'--profile','/never-read']+extra)
            self.assertEqual(error.exception.code,2)


class OwnedRebootTests(unittest.TestCase):
    def test_source_follows_sealed_controller_argv_instead_of_historical_profile(self):
        for fault in ('none','different-root','missing-argv','wrong-script','missing-hash','bytes','manifest'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
                loaded=copy.deepcopy(x['loaded']);descriptor=loaded['descriptor']
                # The unchanged, sealed profile can live in an older snapshot.
                loaded['report']['inputs']['profile']['path']=str(pathlib.Path(d)/'historical/source/rig/profiles/scale.json')
                root=pathlib.Path(descriptor['workloadFlowArgv'][0][1]).parent
                if fault=='different-root':descriptor['workloadFlowArgv'][1][1]=str(pathlib.Path(d)/'foreign/source/rig/transport-vm.py')
                elif fault=='missing-argv':descriptor['workloadFlowArgv']=[]
                elif fault=='wrong-script':descriptor['workloadFlowArgv'][0][1]=str(root/'host_peer.py')
                elif fault=='missing-hash':descriptor['toolHashes'].pop('transport-vm.py')
                elif fault=='bytes':(root/'transport-vm.py').write_bytes(b'foreign')
                elif fault=='manifest':json_file(root.parent.parent/'source-hashes.json',{'rig/'+name:'0'*64 for name in descriptor['toolHashes']})
                if fault=='none':self.assertEqual(p._activation_source(loaded),dict(rig=str(root),toolHashes=descriptor['toolHashes']))
                else:
                    with self.assertRaises(ValueError):p._activation_source(loaded)

    def load(self,x):
        return p.load_owned_reboot(x['loaded'],x['epin']['path'],x['epin']['sha256'],
            x['rpin']['path'],x['rpin']['sha256'],x['f']['profile'])

    def test_real_chain_loader_and_atomic_original_restore_with_separate_sources(self):
        with tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
            reboot=self.load(x);f=x['f'];activation=pathlib.Path(f['activationPin']['path']).read_bytes()
            report=copy.deepcopy(f['report']);report.update(phase='rollback',toolHashes=x['newpins'],managedActive=False)
            report['inputs'].update(before=x['statePin'],wireClients=x['wirePin'])
            journal=pathlib.Path(d)/'rollback/result.json';journal.parent.mkdir();save=lambda:json_file(journal,report)
            with mock.patch.object(h,'source_pins',return_value=x['newpins']),mock.patch.object(h,'controller_alive',return_value=False):
                descriptor=p.stage_rollback(f['profile'],x['loaded'],report,save,mock.Mock(),journal,owned_reboot=reboot)
                h.validate_descriptor(descriptor,report['descriptor'],f['profile'],report['inputs']['profile'])
                h.validate_journal(report,descriptor,report['descriptor'])
                self.assertNotEqual(descriptor['toolHashes'],f['descriptor']['toolHashes'])
                self.assertEqual(descriptor['guestBootId'],reboot['guestBootId'])
                trial=h.Trial(f['profile'],descriptor,report,mock.Mock(),save)
                try:
                    trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
                    trial.start=mock.Mock(side_effect=lambda _:report.update(activePeer=dict(pid=57,start='125')))
                    trial.restore()
                    self.assertTrue(report['originalFileRestored']);self.assertTrue(report['originalServerReady'])
                    self.assertTrue(h.same_object(h.file_record(f['original']['path']),f['original']))
                    self.assertTrue(h.same_object(h.file_record(f['module']['path']),f['module']))
                finally:trial.close()
            self.assertEqual(pathlib.Path(f['activationPin']['path']).read_bytes(),activation)

    def test_rejects_missing_chain_repair_script_console_raw_flow_and_source(self):
        for fault in ('emergency','reference','repair','script','console','marker','raw','flow','source','state'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
                if fault=='emergency':x['emergency']['emergencyUsed']=False
                elif fault=='reference':x['recovery']['referenceSha256']='0'*64
                elif fault=='repair':x['recovery']['events']=[dict(action='pin')]
                elif fault=='script':x['emergency']['privateBackup']['sha256']='c'*64
                elif fault=='console':(pathlib.Path(x['epin']['path']).parent/'emergency-restore.console').write_bytes(b'unknown')
                elif fault=='marker':
                    path=pathlib.Path(x['epin']['path']).parent/'emergency-restore.console'
                    path.write_bytes(path.read_bytes().replace(b'emergency-restore:0',b'emergency-restore:1'))
                elif fault=='raw':x['recovery']['runs'][0]['stdoutSha256']='0'*64
                elif fault=='flow':x['recovery']['forwarding']['complete']=False
                elif fault=='source':pathlib.Path(x['oldsource']['path']).write_bytes(b'changed source')
                elif fault=='state':
                    state=copy.deepcopy(x['state']);state['inventory']['assignments'][0]['wan']='foreign'
                    json_file(x['statePin']['path'],state)
                x['epin']=json_file(x['epin']['path'],x['emergency']);x['rpin']=json_file(x['rpin']['path'],x['recovery'])
                with self.assertRaises(ValueError):self.load(x)

    def test_guard_requires_fresh_console_and_all_exact_owned_identities(self):
        for fault in ('none','guest','host','peer','module','console'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
                reboot=self.load(x);f=x['f'];vm=mock.Mock(profile=f['profile']);vm.read.return_value=(reboot['guestBootId']+'\n').encode()
                if fault=='guest':vm.read.return_value=(BOOT+'\n').encode()
                if fault=='console':vm.console.side_effect=ValueError('console unavailable')
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch('rig_runner.verify_target_lock'))
                    stack.enter_context(mock.patch.object(h,'loaded_module',return_value=dict(file={} if fault=='module' else f['module'])))
                    if fault=='host':stack.enter_context(mock.patch.object(h,'host_identity',return_value=dict(foreign=True)))
                    if fault=='peer':f['trial'].capture.identity.return_value=dict(pid=777,start='1')
                    if fault=='none':
                        proof=p.verify_owned_reboot(vm,x['loaded'],reboot,9,'recovery');self.assertEqual(proof['guestBootId'],reboot['guestBootId'])
                        vm.console.assert_called_once()
                        with self.assertRaisesRegex(ValueError,'guest boot changed'):p.PeerProfileGuard(vm,x['loaded'],9).verify('ordinary')
                    else:
                        with self.assertRaises(ValueError):p.verify_owned_reboot(vm,x['loaded'],reboot,9,'recovery')

    def test_recovery_descriptor_refuses_unproved_boot_source_and_mutation_changes(self):
        for fault in ('boot','source','peer','slot','proof','controller-source'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
                reboot=self.load(x);f=x['f'];report=copy.deepcopy(f['report']);report.update(phase='rollback',toolHashes=x['newpins'])
                report['inputs'].update(wireClients=x['wirePin'],before=x['statePin']);journal=pathlib.Path(d)/'rollback/result.json';journal.parent.mkdir()
                save=lambda:json_file(journal,report)
                with mock.patch.object(h,'source_pins',return_value=x['newpins']),mock.patch.object(h,'controller_alive',return_value=False):
                    descriptor=p.stage_rollback(f['profile'],x['loaded'],report,save,mock.Mock(),journal,owned_reboot=reboot)
                    if fault=='boot':descriptor['guestBootId']=BOOT
                    elif fault=='source':descriptor['toolHashes']={}
                    elif fault=='peer':descriptor['initialPeer']={}
                    elif fault=='slot':descriptor['slot']['sha256']='0'*64
                    elif fault=='proof':descriptor['ownedRebootRecovery']['activationSource']['toolHashes']={}
                    else:descriptor['ownedRebootRecovery']['controllerSource']['rig']='/foreign'
                    with self.assertRaises(ValueError):h.validate_descriptor(descriptor,report['descriptor'],f['profile'],report['inputs']['profile'])

    def test_cli_partial_or_nonrollback_reboot_inputs_refuse_before_io(self):
        for extra in (['--owned-reboot-emergency','/missing'],['--owned-reboot-emergency','/missing','--owned-reboot-emergency-sha256','a'*64]):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
                cli.main(['--phase','plan','--profile','/never-read']+extra)
            self.assertEqual(error.exception.code,2)

    def test_actual_cli_recovery_console_failure_never_stages_or_starts_trial(self):
        with tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
            f=x['f'];vm=mock.Mock(profile=f['profile']);vm.read.return_value=x['state']['snapshot']['boot'].encode()
            vm.console.side_effect=ValueError('fresh console unavailable')
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
            args=['--phase','rollback','--profile',f['report']['inputs']['profile']['path'],
                '--unit-cache-500','--verify-workload','--out',str(pathlib.Path(d)/'cli-rollback'),
                '--peer-profile',f['activationPin']['path'],'--peer-profile-sha256',f['activationPin']['sha256'],
                '--before',x['statePin']['path'],'--before-sha256',x['statePin']['sha256'],
                '--wire-clients',x['wirePin']['path'],'--wire-sha256',x['wirePin']['sha256'],
                '--owned-reboot-emergency',x['epin']['path'],'--owned-reboot-emergency-sha256',x['epin']['sha256'],
                '--owned-reboot-recovery',x['rpin']['path'],'--owned-reboot-recovery-sha256',x['rpin']['sha256']]
            with (mock.patch.object(cli,'validate_build',return_value=dict(originalSha256=f['module']['sha256'])),
                    mock.patch.object(cli,'source_pins',return_value={}),mock.patch.object(cli,'target_lock',return_value=contextlib.nullcontext(9)),
                    mock.patch.object(cli,'verify_target_lock'),mock.patch('rig_runner.verify_target_lock'),
                    mock.patch.object(h,'loaded_module',return_value=dict(file=f['module'])),
                    mock.patch.object(cli,'ReadCommands',return_value=reader),mock.patch.object(cli,'BoundedConsole',return_value=vm),
                    mock.patch.object(p,'stage_rollback') as stage,mock.patch.object(cli,'Trial') as trial,contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(args),1)
            stage.assert_not_called();trial.assert_not_called();vm.console.assert_called_once()
            report=json.loads((pathlib.Path(d)/'cli-rollback/result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertIn('fresh console unavailable',report['error'])
            self.assertTrue(report['inputsUnchanged']);self.assertTrue(report['sourceUnchanged'])

    def test_bounded_second_third_chain_requires_predecessor_boot_wire_and_strict_reference(self):
        for fault in ('none','boot','wire','reference','repeat','limit'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,owned_reboot_fixture(d) as x:
                steps=[dict(emergency=x['epin'],recovery=x['rpin'])];prior=self.load(x)
                for number in (2,3):
                    directory=pathlib.Path(d)/('step-'+str(number));directory.mkdir()
                    emergency=copy.deepcopy(x['emergency']);recovery=copy.deepcopy(x['recovery'])
                    if number==2:emergency.update(error=None,recoveryError='retained cleanup failure')
                    remote='/tmp/bm-rig-transition-'+str(1234567890+number);emergency.update(remote=remote,wireSha256=prior['wirePin']['sha256'])
                    from support_boundary import recovery_script
                    script=recovery_script(remote,prior['guestBootId'],'a'*64)
                    oldboot=prior['guestBootId'] if fault!='boot' else BOOT
                    for row in emergency['runs']:
                        body=((oldboot+'\n') if row['label']=='before-0-boot' else
                            hashlib.sha256(script.encode()).hexdigest()+'  '+remote+'/switch.sh\n').encode()
                        record=put(directory/(row['file']+'.stdout'),body);row['stdoutSha256']=record['sha256']
                    put(directory/'emergency-restore.console',('touch '+remote+'/disarm; sh '+remote+'/switch.sh original\nbackup.tar: OK\nBM_'+remote.rsplit('-',1)[1]+'_emergency-restore:0\n').encode())
                    state=copy.deepcopy(prior['state']);state['snapshot']['boot']=f'{number:08x}-aaaa-bbbb-cccc-dddddddddddd\n'
                    if fault=='repeat':state['snapshot']['boot']=BOOT+'\n'
                    state_pin=json_file(directory/'after-0-state.json',state)
                    wire=copy.deepcopy(x['f']['wire']);wire['guestBootId']=state['snapshot']['boot'].strip()
                    wire_pin=json_file(directory/'dhcp.json',wire)
                    flow=flow_files(directory/'forwarding',state,wire_pin)
                    from cold_boot import restored_proof
                    recovery.update(referenceSha256=prior['statePin']['sha256'],wireSha256=wire_pin['sha256'],
                        proof=restored_proof(prior['state'],state),forwarding=dict(complete=True,sha256=flow['result']['sha256']))
                    for row in recovery['runs']:
                        oldbody=(pathlib.Path(x['rpin']['path']).parent/(row['file']+'.stdout')).read_bytes()
                        body=state['snapshot']['boot'].encode() if row['label']=='after-0-boot' else oldbody
                        row['stdoutSha256']=put(directory/(row['file']+'.stdout'),body)['sha256']
                    if fault=='wire':emergency['wireSha256']=x['f']['wirePin']['sha256']
                    if fault=='reference':recovery['referenceSha256']='0'*64
                    epin=json_file(directory/'emergency.json',emergency);rpin=json_file(directory/'result.json',recovery)
                    steps.append(dict(emergency=epin,recovery=rpin))
                    if fault!='none':break
                    prior=p.load_owned_reboot_chain(x['loaded'],steps,x['f']['profile'])
                if fault=='limit':steps*=2
                if fault=='none':
                    self.assertEqual(len(prior['steps']),3);self.assertEqual(prior['activationProof']['kernelProof']['movedClients'],[])
                    self.assertEqual(len(prior['rawPins']),24)
                else:
                    with self.assertRaises(ValueError):p.load_owned_reboot_chain(x['loaded'],steps,x['f']['profile'])


if __name__=='__main__':unittest.main()


@contextlib.contextmanager
def current_fixture(directory, *, original_profile=False):
    """Real private files and ordinary undo pair; process/VM boundaries synthetic."""
    directory=pathlib.Path(directory);root,profile,build=th.fixture(directory/'peer')
    source=directory/'retained-original.conf';original=put(source,th.CONFIG_BODY)
    candidate,plan=h.unit_cache_config(th.CONFIG_BODY)
    config=put(root/'work/accel-ppp.conf',th.CONFIG_BODY if original_profile else candidate);pathlib.Path(config['path']).chmod(0o640)
    config=h.file_record(config['path']);module=h.file_record(root/'work/accel-ppp/build'/h.MODULE)
    host=dict(bootId=BOOT);qemu=dict(pid=888,start='111');peer=dict(pid=55,start='123',bootId=BOOT,
        argv=['owned','-c',config['path']],configSha256=plan['originalSha256'] if original_profile else plan['candidateSha256'])
    capture=mock.Mock();capture.identity.return_value=peer
    capture.identity_source.exe=root/'work/accel-ppp/build/accel-pppd/accel-pppd'
    capture.cli=root/'work/accel-ppp/build/accel-cmd/accel-cmd'
    profile_pin=json_file(directory/'profile.json',profile);profile=load_profile(profile_pin['path'])
    build_pin=json_file(directory/'build.json',build)
    config_backup=put(root/'recovery/config.tar',b'fixture guest config backup')
    image_backup=put(root/'recovery/stopped.img',b'fixture stopped image')
    window_pin=json_file(directory/'four-rules.json',dict(schema=1,phase='enable',complete=True,active=True,
        sourceUnchanged=True,protectedFirewallUnchanged=True,protectedNativeFirewallUnchanged=True,
        operationGuestBootId=BOOT,before=dict(host=host),journal=[{} for _ in range(4)]))
    request=dict(schema=1,case=h.CURRENT_PEER_CASE+'-request',target=profile['name'],ssh='127.0.0.1:2222',
        rootApproved=True,currentJobsReviewed=True,noActiveJobs=True,hostIdentity=host,vmIdentity=qemu,
        peerIdentity=peer,guestBootId=BOOT,originalConfig=original,forwardingWindow=window_pin,
        configBackup=h.bounded_hash(config_backup['path'],h.MAX_FILE),
        stoppedImageBackup=h.bounded_hash(image_backup['path'],h.MAX_IMAGE))
    request_pin=json_file(directory/'request.json',request)
    work,unused_vm,state,wire=FunctionalFixtures().functional(str(directory/'state'))
    reference_pin=json_file(directory/'reference.json',state);wire_pin=json_file(directory/'wire.json',wire)
    journal=directory/'qualification/result.json';journal.parent.mkdir()
    report=dict(schema=1,case=h.CURRENT_PEER_CASE,phase='qualify-current',trialMode=h.CONFIG_TRIAL,state='running',
        complete=False,acceptance=False,coldAccepted=False,coldCycles=0,moduleChanged=False,peerRestarted=False,
        liveConfigWritten=False,moduleWritten=False,readOnlyPeer=True,managedProfile=True,workloadVerified=False,
        verifyWorkload=True,originalModuleUnchanged=False,sourceUnchanged=False,inputsUnchanged=False,
        recoveryPending=False,target=profile['name'],ssh='127.0.0.1:2222',toolHashes={},
        controller=dict(pid=999999,start=123),inputs=dict(profile=profile_pin,build=build_pin,before=reference_pin,
            wireClients=wire_pin,currentRequest=request_pin,unitCacheConfig=original,forwardingWindow=window_pin))
    if original_profile:
        request['case']=h.CURRENT_ORIGINAL_CASE+'-request'
        request_pin=json_file(directory/'request.json',request)
        report.update(case=h.CURRENT_ORIGINAL_CASE,phase='qualify-original',profileKind='current-original',managedProfile=False)
        report.pop('trialMode')
        report['inputs'].pop('unitCacheConfig')
        report['inputs'].update(originalConfig=original,currentRequest=request_pin)
    save=lambda:json_file(journal,report)
    vm=mock.Mock(profile=profile,out=journal.parent,ssh=['fixture-ssh']);vm.read.return_value=(BOOT+'\n').encode()
    with (mock.patch.object(p,'ORIGINAL_CONFIG',plan['originalSha256']),
          mock.patch.object(p,'MANAGED_CONFIG',plan['candidateSha256']),
          mock.patch.object(p,'ORIGINAL_MODULE',module['sha256']),
          mock.patch.object(h,'host_identity',return_value=host),mock.patch.object(h.vm_boot,'capture',return_value=qemu),
          mock.patch.object(h.vm_boot,'image_openers',return_value=[]),mock.patch.object(h,'peer_capture',return_value=capture),
          mock.patch.object(h,'loaded_module',return_value=dict(file=module)),mock.patch.object(h,'source_pins',return_value={}),
          mock.patch.object(h,'read_configured_listeners')):
        yield dict(root=root,profile=profile,request=request,requestPin=request_pin,build=build,buildPin=build_pin,
            report=report,save=save,vm=vm,journal=journal,original=original,config=config,module=module,
            capture=capture,reference=state,wirePin=wire_pin,directory=directory)


def close_current_fixture(f):
    report=f['report'];state=f['reference']
    kernel=h.kernel_proof(state['snapshot'],state['snapshot'],state['inventory'],state['inventory'],
        require_recreated=False,allow_remap=False)
    def stage(label):
        return dict(complete=True,state=state_file(f['directory']/(label+'-state.json'),state),kernelProof=kernel,
            stickyProof=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True))
    report['workload']=dict(currentWorkloadVerified=True,pending=False,
        before=stage('before'),**{'before-after-flows':stage('after')},
        beforeForwarding=flow_files(f['directory']/'forwarding-before',state,f['wirePin']))
    report.update(complete=True,state='closed',workloadVerified=True,originalModuleUnchanged=True,
        sourceUnchanged=True,inputsUnchanged=True,childCleanupBeforeUnlock=dict(stopped=True),
        workloadChildCleanupBeforeUnlock=dict(stopped=True))
    return json_file(f['journal'],report)


@unittest.skipUnless(os.name=='posix','real ordinary undo slot requires POSIX file metadata')
class CurrentQualificationTests(unittest.TestCase):
    def stage(self,f):
        return h.stage_current_peer(f['profile'],f['request'],f['requestPin'],f['build'],f['buildPin'],
            f['report'],f['save'],f['vm'],mock.Mock(),f['journal'])

    def test_current_staging_preserves_live_peer_config_module_and_creates_fresh_original_inode(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
            with mock.patch.object(h,'exchange_at',side_effect=AssertionError('live exchange forbidden')),\
                    mock.patch.object(h,'pidfd_stop',side_effect=AssertionError('peer signal forbidden')):
                descriptor=self.stage(f)
            report=f['report'];slot=h.file_record(descriptor['slot']['path'])
            self.assertEqual(h.file_record(f['config']['path']),f['config'])
            self.assertEqual(h.file_record(f['module']['path']),f['module'])
            self.assertEqual(h.file_record(f['original']['path']),f['original'])
            self.assertNotEqual(slot['inode'],f['original']['inode']);self.assertNotEqual(slot['inode'],f['config']['inode'])
            self.assertEqual(pathlib.Path(slot['path']).read_bytes(),th.CONFIG_BODY)
            self.assertTrue(h.same_object(slot,descriptor['originalConfig']))
            self.assertTrue(h.same_object(f['config'],descriptor['slot']))
            trial=h.Trial(f['profile'],descriptor,report,mock.Mock(),f['save'])
            try:trial.guard()
            finally:trial.close()

    def test_real_guard_and_ordinary_restore_use_fresh_pair_without_historical_slot_adoption(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
            descriptor=self.stage(f);report=f['report']
            trial=h.Trial(f['profile'],descriptor,report,mock.Mock(),f['save'])
            try:
                trial.guard();trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
                trial.start=mock.Mock(side_effect=lambda _:report.update(activePeer=dict(pid=56,start='124')))
                with mock.patch.object(h,'require_absent'):trial.restore()
                self.assertTrue(report['originalFileRestored']);self.assertTrue(report['originalServerReady'])
                self.assertEqual(pathlib.Path(f['config']['path']).read_bytes(),th.CONFIG_BODY)
                self.assertEqual(h.file_record(f['module']['path']),f['module'])
                self.assertEqual(h.file_record(f['original']['path']),f['original'])
                self.assertEqual(report['slotRetired']['sha256'],descriptor['unitCachePlan']['candidateSha256'])
            finally:trial.close()

    def test_request_drift_wrong_original_or_live_config_refuses_before_any_fresh_slot(self):
        for fault in ('approval','jobs','host','peer','original','live','window'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
                if fault=='approval':f['request']['rootApproved']=False
                if fault=='jobs':f['request']['noActiveJobs']=False
                if fault=='host':f['request']['hostIdentity']={'bootId':'other'}
                if fault=='peer':f['request']['peerIdentity']=dict(f['request']['peerIdentity'],start='999')
                if fault=='original':pathlib.Path(f['original']['path']).write_bytes(th.CONFIG_BODY+b'# changed\n')
                if fault=='live':pathlib.Path(f['config']['path']).write_bytes(th.CONFIG_BODY)
                if fault=='window':pathlib.Path(f['request']['forwardingWindow']['path']).write_bytes(b'{}')
                with self.assertRaises(ValueError):self.stage(f)
                self.assertEqual(list((f['root']/'work').glob('.bm-peer-trial-*.slot')),[])
                f['vm'].console.assert_not_called()

    def test_new_profile_loader_accepts_full_current_only_and_old_cold_loader_rejects_it(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
            self.stage(f);pin=close_current_fixture(f)
            with mock.patch.object(h,'host_identity',side_effect=AssertionError('offline loader called live host')):
                loaded=p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])
                rollback=p.load_rollback_profile(pin['path'],pin['sha256'],f['profile'])
                self.assertEqual(loaded,rollback);self.assertTrue(loaded['currentQualification'])
                with self.assertRaises(ValueError):p.load_qualification(pin['path'],pin['sha256'],f['profile'])
                with self.assertRaises(ValueError):p._load_profile(pin['path'],pin['sha256'],f['profile'])
            self.assertEqual(loaded['baseline']['snapshot']['boot'].strip(),BOOT)
            self.assertFalse(loaded['recoveryOnly']);self.assertEqual(f['report']['workload']['beforeForwarding']['flows'],2000)

    def test_current_loader_refuses_incomplete_flow_provenance_or_forged_undo_pair(self):
        for fault in ('closed','readonly','restarted','cleanup','flows','slot','input','cold','window-shape'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
                self.stage(f);close_current_fixture(f);report=f['report']
                if fault=='closed':report['state']='running'
                if fault=='readonly':report['readOnlyPeer']=False
                if fault=='restarted':report['peerRestarted']=True
                if fault=='cleanup':report['childCleanupBeforeUnlock']['stopped']=False
                if fault=='flows':report['workload']['beforeForwarding']['flows']=1999
                if fault=='slot':report['slotRecord']['inode']+=1
                if fault=='input':pathlib.Path(f['original']['path']).write_bytes(b'foreign')
                if fault=='cold':report['coldAccepted']=True
                if fault=='window-shape':
                    window=h.decode(pathlib.Path(f['request']['forwardingWindow']['path']).read_bytes())
                    window['journal']={str(i):{} for i in range(4)}
                    wp=json_file(f['directory']/'wrong-shape-window.json',window)
                    request=copy.deepcopy(f['request']);request['forwardingWindow']=wp
                    rp=json_file(f['directory']/'wrong-shape-request.json',request)
                    report['inputs'].update(currentRequest=rp,forwardingWindow=wp)
                    descriptor=h.decode(pathlib.Path(report['descriptor']['path']).read_bytes())
                    descriptor['currentQualification']['request']=rp
                    report['descriptor']=json_file(report['descriptor']['path'],descriptor)
                pin=json_file(f['journal'],report)
                with self.assertRaises(ValueError):p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])

    def test_current_normal_undo_staging_requires_ended_controller_and_fresh_rollback_descriptor(self):
        with tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
            self.stage(f);pin=close_current_fixture(f);loaded=p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])
            report=dict(mappingPolicy=loaded['report'].get('mappingPolicy',{'mode':'strict'}),inputs=f['report']['inputs'])
            # Strict context is inherited via the original helper, never synthesized from live state.
            report.pop('mappingPolicy')
            journal=f['directory']/'rollback/result.json';journal.parent.mkdir()
            save=lambda:json_file(journal,report)
            with mock.patch.object(h,'controller_alive',return_value=True),self.assertRaises(ValueError):
                p.stage_rollback(f['profile'],loaded,report,save,f['vm'],journal)
            with mock.patch.object(h,'controller_alive',return_value=False):
                descriptor=p.stage_rollback(f['profile'],loaded,report,save,f['vm'],journal)
            self.assertEqual(descriptor['managedRollback']['activation'],pin)
            self.assertEqual(descriptor['slot'],loaded['descriptor']['slot'])
            self.assertNotEqual(descriptor['private'],loaded['descriptor']['private'])
            self.assertFalse((pathlib.Path(loaded['descriptor']['private'])/'watchdog.json').exists())
            self.assertFalse((pathlib.Path(loaded['descriptor']['private'])/'disarm').exists())

    def test_current_guard_refuses_changed_peer_boot_or_physical_original_slot(self):
        for fault in ('none','peer','boot','slot'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d,current_fixture(d) as f:
                descriptor=self.stage(f);pin=close_current_fixture(f)
                loaded=p.load_managed_profile(pin['path'],pin['sha256'],f['profile'])
                vm=mock.Mock(profile=f['profile']);vm.read.return_value=BOOT+'\n'
                if fault=='peer':f['capture'].identity.return_value=dict(f['report']['activePeer'],start='999')
                if fault=='boot':vm.read.return_value='11111111-bbbb-cccc-dddd-eeeeeeeeeeee\n'
                if fault=='slot':pathlib.Path(descriptor['slot']['path']).write_bytes(b'changed original')
                with mock.patch('rig_runner.verify_target_lock'):
                    guard=p.PeerProfileGuard(vm,loaded,9)
                    if fault=='none':self.assertTrue(guard.verify('current')['verified'])
                    else:
                        with self.assertRaises(ValueError):guard.verify('current')


    def test_cli_new_phase_dispatch_is_explicit_and_old_plan_rejects_current_request(self):
        with mock.patch.object(h,'qualify_current',return_value=7) as qualified:
            result=cli.main(['--phase','qualify-current','--profile','/fixture/profile.json',
                '--current-request','/fixture/request.json','--current-request-sha256','a'*64])
        self.assertEqual(result,7);qualified.assert_called_once()
        self.assertEqual(qualified.call_args.args[0].phase,'qualify-current')
        with mock.patch.object(h,'qualify_current',side_effect=AssertionError('wrong phase dispatch')),\
                contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            cli.main(['--phase','plan','--profile','/fixture/profile.json','--current-request','/fixture/request.json'])


@contextlib.contextmanager
def current_real_map_fixture(directory):
    """Synthetic process-map input; real module parser, physical files and O_EXCL raw reader."""
    import host_underlay as underlay
    real_loaded=h.loaded_module
    with current_fixture(directory) as f:
        maps=f['directory']/'current-peer.maps'
        module=f['module'];device=module['device']
        line='1000-2000 r--p 00000000 %02x:%02x %s %s\n' % (
            os.major(device),os.minor(device),module['inode'],module['path'])
        maps.write_text(line)
        rawdir=f['directory']/'real-host-reads';rawdir.mkdir()
        reader=h.ReadCommands(rawdir,seconds=180)
        original_read=underlay.read_text
        def read_map(path):
            if pathlib.Path(path)==pathlib.Path('/proc')/str(f['request']['peerIdentity']['pid'])/'maps':
                return original_read(maps)
            return original_read(path)
        with mock.patch.object(h,'loaded_module',real_loaded),mock.patch.object(underlay,'read_text',side_effect=read_map):
            try:yield f,reader,maps,rawdir
            finally:
                if not reader.close()['stopped']:raise AssertionError('owned reader remains pending')


@unittest.skipUnless(os.name=='posix','real process-map file metadata requires POSIX')
class CurrentReadLabelTests(unittest.TestCase):
    def test_real_staging_and_final_boundary_retain_four_distinct_maps_bodies(self):
        with tempfile.TemporaryDirectory() as d,current_real_map_fixture(d) as (f,reader,maps,rawdir):
            descriptor=h.stage_current_peer(f['profile'],f['request'],f['requestPin'],f['build'],f['buildPin'],
                f['report'],f['save'],f['vm'],reader,f['journal'])
            final=h.current_peer_boundary(f['profile'],f['request'],reader,label='current-peer-qualified')
            self.assertEqual(final['config'],f['report']['configRecord'])
            labels=['current-peer-stage-opening-maps','current-peer-stage-console-maps',
                    'current-peer-stage-slot-maps','current-peer-qualified-maps']
            self.assertEqual([r['label'] for r in reader.records],labels)
            for r,label in zip(reader.records,labels):
                self.assertTrue(r['read']);self.assertNotIn('readError',r)
                self.assertEqual((rawdir/(label+'.stdout')).read_bytes(),maps.read_bytes())
                self.assertEqual(r['stdout']['sha256'],hashlib.sha256(maps.read_bytes()).hexdigest())
            self.assertEqual(len(list(rawdir.iterdir())),4)
            self.assertEqual(h.file_record(f['config']['path']),f['config'])
            self.assertEqual(h.file_record(f['module']['path']),f['module'])
            self.assertNotEqual(descriptor['slot']['inode'],f['original']['inode'])

    def test_unchanged_single_default_label_keeps_exclusive_duplicate_refusal(self):
        with tempfile.TemporaryDirectory() as d,current_real_map_fixture(d) as (f,reader,maps,rawdir):
            h.current_peer_boundary(f['profile'],f['request'],reader)
            retained=(rawdir/'current-peer-maps.stdout').read_bytes()
            with self.assertRaises(FileExistsError):h.current_peer_boundary(f['profile'],f['request'],reader)
            self.assertEqual((rawdir/'current-peer-maps.stdout').read_bytes(),retained)
            self.assertEqual(len(list(rawdir.iterdir())),1)
            self.assertTrue(reader.records[0]['read']);self.assertFalse(reader.records[1]['read'])
            self.assertIn('FileExistsError',reader.records[1]['readError'])

    def test_unique_later_label_still_rereads_and_refuses_changed_mapped_inode(self):
        with tempfile.TemporaryDirectory() as d,current_real_map_fixture(d) as (f,reader,maps,rawdir):
            h.current_peer_boundary(f['profile'],f['request'],reader,label='before')
            fields=maps.read_text().split(maxsplit=5);fields[4]=str(int(fields[4])+1)
            changed=' '.join(fields);maps.write_text(changed)
            with self.assertRaisesRegex(ValueError,'inode/device differs'):
                h.current_peer_boundary(f['profile'],f['request'],reader,label='after')
            self.assertNotEqual((rawdir/'before-maps.stdout').read_bytes(),(rawdir/'after-maps.stdout').read_bytes())
            self.assertTrue(reader.records[-1]['read'])
            self.assertEqual(h.file_record(f['config']['path']),f['config'])
            self.assertEqual(list((f['root']/'work').glob('.bm-peer-trial-*.slot')),[])



class CurrentOriginalReadinessBoundaryTests(unittest.TestCase):
    def test_new_cli_flag_is_prepare_strict_original_only_before_any_input(self):
        invalid=[['--phase','plan'],['--phase','prepare'],['--phase','qualify-current','--unit-cache-500'],
            ['--phase','prepare','--unit-cache-500','--mapping-policy','configured'],
            ['--phase','prepare','--unit-cache-500','--current-owned-rollback','/missing','--current-owned-rollback-sha256','a'*64],
            ['--phase','prepare','--unit-cache-500','--cold-cycles','1'],
            ['--phase','prepare','--unit-cache-500','--verify-workload'],
            ['--phase','activate','--unit-cache-500','--verify-workload']]
        for argv in invalid:
            with (self.subTest(argv=argv),mock.patch.object(cli,'read_file',side_effect=AssertionError('input was read')),
                  contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error):
                cli.main(argv+['--profile','/never-read','--current-original-readiness'])
            self.assertEqual(error.exception.code,2)

    def test_actual_activate_keeps_full_before_gate_before_stop_or_exchange(self):
        for failure in (None,'readiness','forwarding'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as d:
                with th.UnitCacheTests().staged(d) as (trial,profile,report,descriptor,original,module,_):
                    descriptor.update(managedProfile=True,verifyWorkload=True)
                    report['workload']=dict(patchedWorkloadVerified=False)
                    events=[];original_exchange=trial.exchange
                    def state(label,reference,seconds):
                        events.append('full-'+label)
                        self.assertEqual(label,'before');self.assertEqual(seconds,60)
                        self.assertTrue(h.same_object(h.file_record(original['path']),original))
                        if failure=='readiness':raise ValueError('full readiness refused')
                        return {'ready':True}
                    def flows(label):
                        events.append('2000-flows-'+label)
                        self.assertTrue(h.same_object(h.file_record(original['path']),original))
                        if failure=='forwarding':raise ValueError('full forwarding refused')
                    work=object.__new__(h.FunctionalWorkload);work.reference={};work.state=state;work.flows=flows
                    def stop():events.append('stop');report['activePeer']=None
                    def start(_):report['activePeer']=trial.capture.identity.return_value
                    def exchange(digest):events.append('exchange');return original_exchange(digest)
                    trial.stop_active=stop;trial.start=start;trial.exchange=exchange
                    trial.readiness=mock.Mock()
                    def patched():report['workload']['patchedWorkloadVerified']=True
                    trial.activate(before=work.before,patched=patched)
                    if failure is None:
                        self.assertEqual(events[:4],['full-before','2000-flows-before','stop','exchange'])
                        self.assertTrue(report['activationPrepared'])
                        trial.restore()
                    else:
                        self.assertNotIn('stop',events);self.assertNotIn('exchange',events)
                        self.assertFalse(report['complete']);self.assertIn('refused',report['error'])
                        self.assertTrue(report['originalFileRestored'])
                    self.assertTrue(h.same_object(h.file_record(original['path']),original))
                    self.assertTrue(h.same_object(h.file_record(module['path']),module))
