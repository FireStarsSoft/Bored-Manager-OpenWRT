"""Fixed managed scale-peer profile; immutable activation and explicit rollback.

The loader is offline. The guard only reads the owned host/peer and guest boot;
it neither adopts a replacement generation nor changes the endurance oracle.
"""
import copy
import datetime as dt
import pathlib
import re
import time

ORIGINAL_CONFIG = 'd8ee5522541a5307d0d7c37619e17c3d3a3dadc81fff6e7f91aa8c67c78dec9c'
MANAGED_CONFIG = '49d20e6899cd01572c55ce24389fbe42314eb1da453d13a127052ed1946c7fcb'
ORIGINAL_MODULE = '800b4cbfd2575578c111831ccaebf60b5f6380465908c13e1e4d6af41b19435b'
MAX_REPORT = 32 * 1024**2


def _helper():
    # host_peer uses these primitives too; avoid a module-import cycle.
    import host_peer
    return host_peer


def _json(path, digest, maximum=MAX_REPORT):
    h = _helper()
    if not re.fullmatch(r'[0-9a-f]{64}', digest or ''):
        raise ValueError('exact managed-profile SHA256 required')
    body, pin = h.read_file(path, maximum)
    if pin['sha256'] != digest:
        raise ValueError('managed-profile input checksum mismatch')
    return h.decode(body), pin


def _linked(pin, maximum=MAX_REPORT):
    if not isinstance(pin, dict):
        raise ValueError('managed-profile artifact pin missing')
    value, actual = _json(pin.get('path'), pin.get('sha256'), maximum)
    if actual['bytes'] != pin.get('bytes', actual['bytes']):
        raise ValueError('managed-profile artifact size differs')
    return value, actual


def fixed_plan(plan, module):
    if (not isinstance(plan, dict) or plan.get('trialMode') != 'unit-cache-500'
            or plan.get('unitCache') != 500 or plan.get('threadCount') != 4
            or plan.get('lcpEchoInterval') != 30 or plan.get('lcpEchoFailure') != 3
            or plan.get('lcpEchoTimeout') != 'absent; unchanged default'
            or plan.get('originalSha256') != ORIGINAL_CONFIG
            or plan.get('candidateSha256') != MANAGED_CONFIG
            or plan.get('otherBytesUnchanged') is not True
            or plan.get('moduleChanged') is not False or module != ORIGINAL_MODULE):
        raise ValueError('only the qualified fixed unit-cache500 profile is supported')


def _mapping_context(report, descriptor):
    """An explicit sealed policy never changes legacy report eligibility."""
    from mapping_policy import strict_context, validate_context, validate_witness
    if 'mappingPolicy' not in report and 'mappingPolicy' not in descriptor:
        if 'mappingPolicyWitness' in report or 'mappingPolicyWitness' in descriptor:
            raise ValueError('managed-profile policy witness lacks its context')
        return strict_context()
    context = validate_context(descriptor.get('mappingPolicy', strict_context()))
    if validate_context(report.get('mappingPolicy', strict_context())) != context:
        raise ValueError('managed-profile report/descriptor mapping policy differs')
    if context['mode'] == 'configured':
        witness = descriptor.get('mappingPolicyWitness')
        if report.get('mappingPolicyWitness') != witness:
            raise ValueError('managed-profile allocation witness differs from descriptor')
        validate_witness(witness, context)
        h = _helper()
        if descriptor.get('toolHashes', {}).get('mapping_policy.py') != h.read_file(h.RIG/'mapping_policy.py', 1024**2)[1]['sha256']:
            raise ValueError('managed-profile mapping-policy source differs')
    elif 'mappingPolicyWitness' in report or 'mappingPolicyWitness' in descriptor:
        raise ValueError('strict managed profile cannot carry a configured witness')
    return context


def _kernel(proof, context=None, *, cross_outage=False):
    allowed = False
    if context is not None:
        from mapping_policy import validate_context
        context = validate_context(context)
        allowed = context['mode'] == 'configured' and cross_outage and context['allocationPolicy']['remap']
    if (not isinstance(proof, dict) or proof.get('wanCount') != 500 or proof.get('lanCount') != 1000
            or proof.get('remapAllowed') is not allowed
            or not isinstance(proof.get('movedClients'), list) or len(proof['movedClients']) > 1000
            or (not allowed and proof['movedClients'] != [])
            or any(proof.get(key) is not True for key in ('clientIdentitiesUnchanged',
                'foreignRuleOrderUnchanged', 'unrelatedRoutesUnchanged', 'nonPppLinksUnchanged'))):
        raise ValueError('managed profile lacks strict 500/1000 kernel/mapping proof')


def _state_pin_schema(pin):
    """Keep every recorded field; basic and file_record pins have exact shapes."""
    basic={'path','bytes','sha256','identity'}
    full=basic|{'device','inode','mode','uid','gid'}
    if (not isinstance(pin,dict) or set(pin) not in (basic,full)
            or not isinstance(pin.get('path'),str) or not pin['path']
            or type(pin.get('bytes')) is not int or pin['bytes']<=0
            or not isinstance(pin.get('sha256'),str) or not re.fullmatch('[0-9a-f]{64}',pin['sha256'])):
        raise ValueError('configured state file pin shape unread')
    identity=pin['identity']
    if (not isinstance(identity,dict) or set(identity)!={'device','inode','size','uid'}
            or any(type(value) is not int or value<0 for value in identity.values())
            or identity['inode']<=0 or identity['size']!=pin['bytes']):
        raise ValueError('configured state file identity unread')
    if set(pin)==full and (any(type(pin[key]) is not int or pin[key]<0 for key in ('device','inode','mode','uid','gid'))
            or pin['inode']<=0 or pin['mode']>0o7777
            or any(pin[key]!=identity[key] for key in ('device','inode','uid'))):
        raise ValueError('configured state file metadata unread')


def _configured_state(pin):
    """Decode bounded bytes and retain the physical producer's exact metadata."""
    _state_pin_schema(pin)
    h=_helper();state,read_pin=_linked(pin,h.WORKLOAD_BYTES)
    actual=h.file_record(pin['path'],h.WORKLOAD_BYTES)
    _state_pin_schema(actual)
    if (any(actual.get(key)!=value for key,value in pin.items())
            or any(actual.get(key)!=value for key,value in read_pin.items())):
        raise ValueError('configured state file identity/metadata changed')
    return state,{key:actual[key] for key in pin}


def _configured_stage(workload, label, context, before, *, comparison, initial_reference=False):
    """Reconstruct a configured witness, including its actual current kernel."""
    from mapping_policy import kernel_transition
    row = workload.get(label, {})
    if (row.get('complete') is not True or row.get('comparison') != comparison
            or row.get('stickyProof') != dict(activeChoices=1000, storedChoices=1000, allActiveClientsPersisted=True)):
        raise ValueError('managed configured state/phase/sticky proof incomplete: '+label)
    state, pin = _configured_state(row.get('state'))
    _stable_state(before, state)
    proof = kernel_transition(before, state, context,
        cross_outage=comparison == 'cross-outage', initial_reference=initial_reference)
    if row.get('kernelProof') != proof:
        raise ValueError('managed configured kernel proof differs from raw state: '+label)
    _kernel(proof, context, cross_outage=comparison == 'cross-outage')
    return state, pin


def _stable_state(before, after):
    for key in ('boot', 'config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers'):
        if not before.get('snapshot', {}).get(key) or before['snapshot'][key] != after.get('snapshot', {}).get(key):
            raise ValueError('managed-profile changed/unread stable field: '+key)


def _configured_flow(workload, label, context, ready, ready_pin, after, wire_pin):
    """Traffic uses one frozen ready map; outage permission ends before traffic."""
    witness = workload.get(label+'Forwarding', {})
    _state_pin_schema(witness.get('readyState'))
    if witness.get('readyState') != ready_pin or witness.get('mappingPolicy') != context:
        raise ValueError('managed forwarding ready-phase policy/state differs')
    raw = _flow(witness)
    wire, actual_wire = _linked(wire_pin, _helper().WORKLOAD_BYTES)
    if (raw.get('dhcpEvidence') != dict(path=actual_wire['path'], sha256=actual_wire['sha256'])
            or _helper().workload_inputs(ready, wire)['guestBootId'] != ready['snapshot']['boot'].strip()):
        raise ValueError('managed forwarding ready-phase ACK/boot differs')
    key = lambda row: tuple(row[k] for k in ('ip', 'mac', 'wan', 'table'))
    selected = raw.get('selected')
    if (raw.get('guestBootId') != ready['snapshot']['boot'].strip()
            or not isinstance(selected, list) or len(selected) != 1000
            or any(not isinstance(row, dict) or any(k not in row for k in ('ip', 'mac', 'wan', 'table')) for row in selected)
            or sorted(map(key, selected)) != sorted(map(key, ready['inventory']['assignments']))):
        raise ValueError('managed forwarding differs from frozen current ready map')
    from mapping_policy import kernel_transition
    _kernel(kernel_transition(ready, after, context), context)
    _topology_forwarding(raw, ready, {'name': 'bm-scale-s500'}, actual_wire)
    return raw


def _flow(witness):
    h = _helper()
    if (not isinstance(witness, dict) or witness.get('complete') is not True
            or witness.get('flows') != 2000 or witness.get('mappingUnchanged') is not True):
        raise ValueError('managed profile lacks complete 2000-flow witness')
    result, _ = _linked(witness.get('result'), h.WORKLOAD_BYTES)
    raw, _ = _linked(witness.get('raw'), h.WORKLOAD_BYTES)
    if (result.get('complete') is not True or result.get('rawSha256') != witness['raw']['sha256']
            or raw.get('complete') is not True or raw.get('vm') != 'bm-scale-s500'
            or raw.get('ssh') != '127.0.0.1:2222' or raw.get('clients') != 1000
            or raw.get('errors') != [] or not isinstance(raw.get('results'), list)
            or len(raw['results']) != 1000 or any(row.get('exit') != 0 for row in raw['results'])
            or not isinstance(raw.get('observed'), list) or len(raw['observed']) != 2000):
        raise ValueError('managed-profile forwarding raw scope or completion differs')
    return raw


def load_qualification(path, digest, profile):
    """Pin the CLOSED original-binary config trial and its three strict cold cycles."""
    h = _helper(); h.scale_profile(profile)
    report, pin = _json(path, digest)
    if (report.get('case') != h.trial_case(h.CONFIG_TRIAL) or report.get('trialMode') != h.CONFIG_TRIAL
            or report.get('phase') != 'trial' or report.get('state') != 'closed'
            or report.get('target') != profile['name'] or report.get('ssh') != '127.0.0.1:2222'
            or report.get('complete') is not True or report.get('coldCycles') != 3
            or any(report.get(key) is not True for key in ('workloadVerified', 'verifyWorkload',
                'originalFileRestored', 'originalServerReady', 'originalConfigRestored',
                'originalModuleUnchanged', 'sourceUnchanged', 'inputsUnchanged'))
            or report.get('recoveryPending') is not False or report.get('moduleChanged') is not False
            or any(report.get(key) for key in ('error', 'rollbackError', 'provenanceError'))
            or report.get('watchdogCleanup', {}).get('disarmed') is not True
            or report.get('watchdogCleanup', {}).get('stopped') is not True
            or report.get('watchdogCleanup', {}).get('exit') != 0):
        raise ValueError('CLOSED restored successful three-cold config qualification required')
    fixed_plan(report.get('unitCachePlan'), report.get('moduleRecord', {}).get('sha256'))
    cold, cold_pin = _linked(report.get('coldTrial', {}).get('result'), h.WORKLOAD_BYTES)
    if (cold.get('case') != 'cold-boots' or cold.get('complete') is not True or cold.get('restored') is not True
            or cold.get('inputsUnchanged') is not True or cold.get('target') != profile['name']
            or cold.get('ssh') != '127.0.0.1:2222' or cold.get('requestedCycles') != 3
            or cold.get('requestedLoad') != dict(wan=500, lan=1000)
            or cold.get('profileSha256') != report.get('inputs', {}).get('profile', {}).get('sha256')
            or not isinstance(cold.get('cycles'), list) or len(cold['cycles']) != 3
            or cold.get('error') or cold.get('recoveryError')):
        raise ValueError('linked three-cold qualification is incomplete or unrelated')
    candidate_state,_=_linked(report.get('workload',{}).get('patched',{}).get('state'),h.WORKLOAD_BYTES)
    previous=candidate_state['snapshot']['boot'].strip()
    peer=None
    for number, row in enumerate(cold['cycles'], 1):
        guest=row.get('guestBootId','');proof=row.get('proof',{})
        readiness=row.get('transitionReadiness',{})
        if (row.get('cycle') != number or row.get('complete') is not True
                or row.get('poweredOff') is not True or row.get('newQemu') is not True
                or not re.fullmatch(h.BOOT_PATTERN,guest) or guest==previous
                or proof.get('previousBootId')!=previous or proof.get('guestBootId')!=guest
                or readiness.get('ready') is not True
                or readiness.get('identity',{}).get('configSha256')!=MANAGED_CONFIG):
            raise ValueError('qualification cold cycle is incomplete')
        if peer is not None and readiness['identity']!=peer:raise ValueError('qualification peer generation changed across cold cycles')
        peer=readiness['identity'];previous=guest
        _kernel(proof.get('kernelProof'))
        state,_=_linked(row.get('finalState'),h.WORKLOAD_BYTES)
        before={**candidate_state['snapshot'],'boot':state.get('snapshot',{}).get('boot')}
        if state.get('snapshot',{}).get('boot','').strip()!=guest:raise ValueError('qualification cycle full-state boot differs')
        for key in ('config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
            if candidate_state['snapshot'].get(key)!=state['snapshot'].get(key):raise ValueError('qualification changed stable '+key)
        h.kernel_proof(before,state['snapshot'],candidate_state['inventory'],state['inventory'],require_recreated=False,allow_remap=False)
        h.cold_forward_witness(cold, cold_pin, 'forwarding-cycle-'+str(number), guest)
    for label in ('before','patched','original'):
        stage=report.get('workload',{}).get(label,{})
        if stage.get('complete') is not True:
            raise ValueError('qualification full workload stage incomplete')
        _kernel(stage.get('kernelProof'))
        _linked(stage.get('state'),h.WORKLOAD_BYTES)
    _flow(report.get('workload', {}).get('beforeForwarding'))
    _flow(report.get('workload', {}).get('originalForwarding'))
    # The composed cold controller's before+all three cycle flow runs exercise
    # the candidate; there is no redundant standalone patchedForwarding field.
    h.cold_forward_witness(cold,cold_pin,'forwarding-before',candidate_state['snapshot']['boot'].strip())
    return dict(pin=pin, report=report, coldPin=cold_pin)


def _load_profile(path, sha256, profile, *, recovery=False):
    """Recovery may read the last durable pre-final journal; identity stays exact."""
    h = _helper(); h.scale_profile(profile)
    report, pin = _json(path, sha256)
    if (report.get('schema') != 1 or report.get('case') != h.trial_case(h.CONFIG_TRIAL)
            or report.get('trialMode') != h.CONFIG_TRIAL or report.get('phase') != 'activate'
            or report.get('state') not in (('closed','running') if recovery else ('closed',)) or report.get('target') != profile['name']
            or report.get('ssh') != '127.0.0.1:2222'
            or any(report.get(key) is not True for key in ('managedActive', 'workloadVerified',
                'verifyWorkload', 'originalModuleUnchanged'))
            or (not recovery and (any(report.get(key) is not True for key in
                ('complete','sourceUnchanged','inputsUnchanged')) or report.get('recoveryPending') is not False))
            or report.get('coldCycles') != 0
            or report.get('moduleChanged') is not False or report.get('slotRetired')
            or (not recovery and (any(report.get(key) for key in ('error', 'rollbackError', 'provenanceError'))
                or report.get('watchdogCleanup', {}).get('disarmed') is not True
                or report.get('watchdogCleanup', {}).get('stopped') is not True
                or report.get('watchdogCleanup', {}).get('exit') != 0))
            or any(report.get(key, {}).get('stopped') is not True for key in
                ('childCleanupBeforeUnlock', 'workloadChildCleanupBeforeUnlock'))):
        raise ValueError('CLOSED verified managed-active profile required')
    descriptor, descriptor_pin = _linked(report.get('descriptor'))
    h.validate_journal(report, descriptor, descriptor_pin)
    context = _mapping_context(report, descriptor)
    root=h.scale_profile(profile);private=h.path_no_links(descriptor.get('private'))
    if (private.parent!=root/'recovery' or not re.fullmatch(r'peer-trial-[0-9]+',private.name)
            or descriptor_pin['path']!=str(private/'descriptor.json') or descriptor.get('journalPath')!=pin['path']
            or h.path_no_links(descriptor.get('configPath'))!=root/'work/accel-ppp.conf'
            or h.path_no_links(descriptor.get('module'))!=root/'work/accel-ppp/build'/h.MODULE
            or h.path_no_links(descriptor.get('slot',{}).get('path'))!=root/'work'/('.bm-peer-trial-'+private.name+'.slot')
            or h.path_no_links(descriptor.get('backup',{}).get('path'))!=private/'original-accel-ppp.conf'
            or h.path_no_links(descriptor.get('candidateConfig',{}).get('path'))!=private/'candidate-accel-ppp.conf'):
        raise ValueError('managed activation descriptor paths differ from the fixed owned fixture')
    if (descriptor.get('schema')!=1 or descriptor.get('case')!=h.trial_case(h.CONFIG_TRIAL,'trial-descriptor')
            or descriptor.get('trialMode')!=h.CONFIG_TRIAL or descriptor.get('target')!=profile['name']
            or descriptor.get('ssh')!='127.0.0.1:2222' or descriptor.get('managedRollback')
            or descriptor.get('managedProfile') is not True or descriptor.get('verifyWorkload') is not True
            or descriptor.get('coldCycles') or descriptor.get('profileSha256') != report['inputs']['profile']['sha256']
            or descriptor.get('toolHashes') != report.get('toolHashes')
            or not h.same_object(report.get('configRecord', {}), descriptor.get('slot', {}))
            or not h.same_object(report.get('slotRecord', {}), descriptor.get('originalConfig', {}))
            or not h.same_object(report.get('moduleRecord', {}), descriptor.get('originalModule', {}))
            or report.get('activePeer', {}).get('configSha256') != MANAGED_CONFIG
            or report.get('activePeer', {}).get('argv') != descriptor.get('peerArgv')):
        raise ValueError('managed-active descriptor/generation/staged inode proof differs')
    fixed_plan(descriptor.get('unitCachePlan'), descriptor.get('originalModule', {}).get('sha256'))
    qualification = report.get('inputs', {}).get('qualification', {})
    if not recovery:load_qualification(qualification.get('path'), qualification.get('sha256'), profile)
    workload = report.get('workload', {})
    if workload.get('patchedWorkloadVerified') is not True or workload.get('pending') is not False:
        raise ValueError('managed profile workload remains pending')
    for label in ('before', 'patched', 'patched-after-flows') if context['mode'] == 'strict' else ():
        row = workload.get(label, {})
        if row.get('complete') is not True:
            raise ValueError('managed-profile full state witness incomplete')
        _kernel(row.get('kernelProof'))
        if row.get('stickyProof') != dict(activeChoices=1000, storedChoices=1000, allActiveClientsPersisted=True):
            raise ValueError('managed-profile sticky witness incomplete')
        _linked(row.get('state'), h.WORKLOAD_BYTES)
    if context['mode'] == 'configured':
        from mapping_policy import state_context
        reference, _ = _linked(report.get('inputs', {}).get('before'), h.WORKLOAD_BYTES)
        before, before_pin = _configured_stage(workload, 'before', context, reference,
            comparison='initial-strict', initial_reference=state_context(reference)['mode'] == 'strict')
        before_after, _ = _configured_stage(workload, 'before-after-flows', context, before, comparison='same-phase')
        wire_pin = report.get('inputs', {}).get('wireClients')
        _configured_flow(workload, 'before', context, before, before_pin, before_after, wire_pin)
        ready, ready_pin = _configured_stage(workload, 'patched', context, before, comparison='cross-outage')
        baseline, baseline_pin = _configured_stage(workload, 'patched-after-flows', context, ready, comparison='same-phase')
        raw = _configured_flow(workload, 'patched', context, ready, ready_pin, baseline, wire_pin)
    else:
        raw = _flow(workload.get('patchedForwarding'))
        baseline, baseline_pin = _linked(workload['patched-after-flows']['state'], h.WORKLOAD_BYTES)
    if baseline.get('snapshot', {}).get('boot', '').strip() != descriptor.get('guestBootId') or raw.get('guestBootId') != descriptor.get('guestBootId'):
        raise ValueError('managed profile workload boot differs')
    # Pin target/profile bytes as well as its public identity fields.
    actual_profile = h.read_file(report['inputs']['profile']['path'], 1024**2)[1]
    from rig_cases import load_profile
    if actual_profile != report['inputs']['profile'] or load_profile(actual_profile['path']) != profile:
        raise ValueError('managed-profile target/profile input differs')
    before, _ = _linked(workload['before']['state'], h.WORKLOAD_BYTES)
    for key in ('boot','config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
        if not before.get('snapshot',{}).get(key) or before['snapshot'][key] != baseline.get('snapshot',{}).get(key):
            raise ValueError('managed-profile full-state stable field differs: '+key)
    if context['mode'] == 'configured':
        from mapping_policy import kernel_transition
        _kernel(kernel_transition(before, baseline, context, cross_outage=True), context, cross_outage=True)
    else:
        h.kernel_proof(before['snapshot'], baseline['snapshot'], before['inventory'], baseline['inventory'],
            require_recreated=False, allow_remap=False)
    selected = raw.get('selected')
    key = lambda row: tuple(row[k] for k in ('ip','mac','wan','table'))
    if not isinstance(selected,list) or sorted(map(key,selected)) != sorted(map(key,baseline['inventory']['assignments'])):
        raise ValueError('managed-profile forwarding mapping differs from full state')
    return dict(pin=pin, report=report, descriptor=descriptor, descriptorPin=descriptor_pin,
        baseline=baseline, baselinePin=baseline_pin, recoveryOnly=recovery,
        **({'mappingPolicy': context} if context['mode'] == 'configured' else {}))


def load_managed_profile(path, sha256, profile):
    """Offline load of immutable CLOSED activation for endurance; no live adoption."""
    value,_=_json(path,sha256)
    if value.get('case')==_helper().CURRENT_PEER_CASE:return _load_current_profile(path,sha256,profile)
    return _load_profile(path,sha256,profile)


def load_ordinary_profile(path, sha256, profile):
    """Explicit ordinary-only union; legacy managed/fault loaders stay strict."""
    value,_=_json(path,sha256)
    if value.get('case')==_helper().CURRENT_ORIGINAL_CASE:
        return _load_original_profile(path,sha256,profile)
    return load_managed_profile(path,sha256,profile)


def load_rollback_profile(path, sha256, profile):
    """Explicit rollback only, also for a failed final-save's last durable journal.

    Full activation preparation/workload and exact staged inode/generation proof
    are still required. Runtime staging proves the previous controller ended and
    the short transition watchdog is already disarmed before any new mutation.
    """
    value,_=_json(path,sha256)
    if value.get('case')==_helper().CURRENT_PEER_CASE:return _load_current_profile(path,sha256,profile)
    return _load_profile(path,sha256,profile,recovery=True)


class PeerProfileGuard:
    """Exact read-only boundary guard. A changed peer/QEMU/boot is never adopted."""
    def __init__(self, vm, loaded, lock_descriptor):
        self.vm, self.loaded, self.lease = vm, copy.deepcopy(loaded), lock_descriptor

    def _host_check(self, label):
        h = _helper()
        from rig_runner import verify_target_lock
        profile = self.vm.profile
        verify_target_lock(profile, self.lease)
        loaded = self.loaded; expected = loaded['report']; descriptor = loaded['descriptor']
        root = h.scale_profile(profile)
        def host_check():
            if _json(loaded['pin']['path'], loaded['pin']['sha256'])[1] != loaded['pin']:
                raise ValueError('managed activation proof changed')
            if h.host_identity() != descriptor['hostIdentity'] or h.vm_boot.capture(root) != descriptor['vmIdentity']:
                raise ValueError('managed peer host/QEMU identity changed')
            if h.peer_capture(root).identity(full=True) != expected['activePeer']:
                raise ValueError('managed peer generation/config/CLI/listener changed')
            for key, maximum in (('configRecord', h.MAX_CONFIG), ('moduleRecord', h.MAX_MODULE)):
                if not h.same_object(h.file_record(expected[key]['path'], maximum), expected[key]):
                    raise ValueError('managed peer config/module inode or bytes changed')
            if not h.same_object(h.file_record(descriptor['slot']['path'], h.MAX_CONFIG), expected['slotRecord']):
                raise ValueError('managed peer original rollback inode changed')
            if not h.same_object(h.file_record(descriptor['backup']['path'],h.MAX_CONFIG),descriptor['backup']):
                raise ValueError('managed peer original backup changed')
            from types import SimpleNamespace
            maps_reader=SimpleNamespace(proc_read=lambda _label,path:h.read_text(path).encode())
            mapped=h.loaded_module(expected['activePeer'],pathlib.Path(expected['moduleRecord']['path']),maps_reader,label+'-maps')
            if not h.same_object(mapped['file'],expected['moduleRecord']):
                raise ValueError('managed peer loaded original module differs')
        host_check()

    def verify_host(self, label):
        """Identity bracket only; never grants a boot or workload continuation."""
        self._host_check(label)
        return dict(label=label, verified=True, pin=self.loaded['pin'],
                    scope='host/QEMU/peer/config/module/backup identity only; guest boot and workload unproved')

    def verify(self, label):
        h = _helper()
        loaded = self.loaded; expected = loaded['report']; descriptor = loaded['descriptor']
        began = dict(wall=dt.datetime.now(dt.timezone.utc).isoformat(), monotonic=time.monotonic())
        self._host_check(label)
        boot = self.vm.read(label+'-peer-profile-boot', 'cat /proc/sys/kernel/random/boot_id')
        if isinstance(boot,bytes):boot=boot.decode('ascii',errors='strict')
        if not isinstance(boot,str) or not re.fullmatch(h.BOOT_PATTERN,boot.strip()):
            raise ValueError('managed peer guest boot unread')
        boot=boot.strip()
        if boot != descriptor['guestBootId']:
            raise ValueError('managed peer guest boot changed')
        self._host_check(label)
        return dict(label=label, pin=loaded['pin'], verified=True, guestBootId=boot,
            peerPid=expected['activePeer']['pid'], peerStart=expected['activePeer']['start'],
            configSha256=expected['configRecord']['sha256'], moduleSha256=expected['moduleRecord']['sha256'],
            began=began, ended=dict(wall=dt.datetime.now(dt.timezone.utc).isoformat(), monotonic=time.monotonic()),
        scope='sequential identity brackets; no simultaneous snapshot or workload acceptance')


class OrdinaryPeerProfileGuard(PeerProfileGuard):
    """The ordinary original kind has no managed slot, restart or recovery grant."""
    def _host_check(self, label):
        if not self.loaded.get('ordinaryOriginal'):
            return super()._host_check(label)
        from rig_runner import verify_target_lock
        from types import SimpleNamespace
        h=_helper();loaded=self.loaded;report=loaded['report'];descriptor=loaded['descriptor']
        verify_target_lock(self.vm.profile,self.lease)
        if (_json(loaded['pin']['path'],loaded['pin']['sha256'])[1]!=loaded['pin']
                or _linked(report['descriptor'])[1]!=loaded['descriptorPin']):
            raise ValueError('ordinary original qualification proof changed')
        root=h.scale_profile(self.vm.profile)
        if (h.host_identity()!=descriptor['hostIdentity'] or h.vm_boot.capture(root)!=descriptor['vmIdentity']
                or h.peer_capture(root).identity(full=True)!=report['activePeer']):
            raise ValueError('ordinary original host/QEMU/peer generation changed')
        for key,maximum in (('configRecord',h.MAX_CONFIG),('moduleRecord',h.MAX_MODULE)):
            if not h.same_object(h.file_record(report[key]['path'],maximum),report[key]):
                raise ValueError('ordinary original config/module changed')
        for key,maximum in (('configBackup',h.MAX_CONFIG),('moduleBackup',h.MAX_MODULE)):
            pin=descriptor['normalUndo'][key]
            if not h.same_object(h.file_record(pin['path'],maximum),pin):
                raise ValueError('ordinary original undo copy changed')
        mapped=h.loaded_module(report['activePeer'],pathlib.Path(report['moduleRecord']['path']),
            SimpleNamespace(proc_read=lambda _label,path:h.read_text(path).encode()),label+'-maps')
        if not h.same_object(mapped['file'],report['moduleRecord']):
            raise ValueError('ordinary original loaded module changed')


def _activation_source(loaded):
    """Use the sealed controller argv, independently of the profile's location."""
    h=_helper()
    descriptor=loaded['descriptor'];rows=descriptor.get('workloadFlowArgv')
    if (not isinstance(rows,list) or len(rows)!=3 or any(not isinstance(row,list) or not 2<=len(row)<=128
            or any(not isinstance(arg,str) for arg in row) for row in rows)):
        raise ValueError('activation recorded controller argv unread')
    scripts=[h.path_no_links(row[1]) for row in rows]
    if (any(script!=scripts[0] for script in scripts) or scripts[0].name!='transport-vm.py'
            or scripts[0].parent.name!='rig' or scripts[0].parent.parent.name!='source'):
        raise ValueError('activation recorded controller source paths differ')
    root=scripts[0].parent;pins=descriptor['toolHashes']
    if 'transport-vm.py' not in pins:raise ValueError('activation forwarding controller hash missing')
    source=_recorded_source(root,pins)
    manifest=h.decode(h.read_file(root.parent.parent/'source-hashes.json',8*1024**2)[0])
    if not isinstance(manifest,dict) or any(manifest.get('rig/'+name)!=digest for name,digest in pins.items()):
        raise ValueError('activation controller tools differ from frozen source manifest')
    return source


def _recorded_source(root,pins):
    h=_helper();root=h.path_no_links(root)
    if not isinstance(pins,dict) or not pins:
        raise ValueError('activation controller source pins unread')
    for name,digest in pins.items():
        if not re.fullmatch(r'[a-zA-Z0-9_-]+\.(py|uc)',name) or not re.fullmatch(r'[0-9a-f]{64}',digest or ''):
            raise ValueError('activation controller source name/hash invalid')
        if h.read_file(root/name,1024**2)[1]['sha256']!=digest:
            raise ValueError('activation frozen controller source changed: '+name)
    return dict(rig=str(root),toolHashes=copy.deepcopy(pins))


def restored_rollback_witness(path,sha256,profile):
    """CLOSED strict rollback is a current prepare witness, never a new cold pass."""
    h=_helper();report,pin=_json(path,sha256)
    required=('complete','workloadVerified','verifyWorkload','originalFileRestored','originalServerReady',
        'originalConfigRestored','originalModuleUnchanged','sourceUnchanged','inputsUnchanged')
    if (report.get('schema')!=1 or report.get('case')!=h.trial_case(h.CONFIG_TRIAL)
            or report.get('trialMode')!=h.CONFIG_TRIAL or report.get('phase')!='rollback' or report.get('state')!='closed'
            or report.get('target')!=profile['name'] or report.get('ssh')!='127.0.0.1:2222'
            or any(report.get(key) is not True for key in required) or report.get('recoveryPending') is not False
            or report.get('moduleChanged') is not False or report.get('coldCycles')!=0
            or any(report.get(key) for key in ('error','rollbackError','provenanceError','watchdogCleanupError',
                'trialCleanupError','workloadCleanupError','cleanupError','cleanupErrorBeforeUnlock'))
            or any(report.get('watchdogCleanup',{}).get(key) is not True for key in ('stopped','disarmed'))
            or report.get('watchdogCleanup',{}).get('exit')!=0
            or any(report.get(key,{}).get('stopped') is not True for key in ('childCleanupBeforeUnlock','workloadChildCleanupBeforeUnlock'))):
        raise ValueError('CLOSED fully restored owned rollback required for fresh preparation')
    descriptor,dpin=_linked(report.get('descriptor'));h.validate_journal(report,descriptor,dpin)
    activation=report.get('inputs',{}).get('peerProfile',{})
    loaded=load_managed_profile(activation.get('path'),activation.get('sha256'),profile)
    context = _mapping_context(report, descriptor)
    if context != loaded.get('mappingPolicy', {'schema': 1, 'mode': 'strict'}):
        raise ValueError('restored rollback mapping policy differs from activation')
    if descriptor.get('managedRollback')!=dict(activation=loaded['pin'],descriptor=loaded['descriptorPin']):
        raise ValueError('restored rollback activation lineage differs')
    original=loaded['descriptor'];permitted={'private','journalPath','managedRollback','workloadFlowArgv'}
    owned_reboot='ownedRebootRecovery' in descriptor
    owned_topology='ownedTopologyRecovery' in descriptor
    if owned_topology:
        if owned_reboot:raise ValueError('ambiguous restored rollback boot lineage')
        topology=_topology_recovery(descriptor['ownedTopologyRecovery'],loaded,profile)
        permitted|={'guestBootId','toolHashes','ownedTopologyRecovery'}
        actual_source=topology['controllerSource'];guest_boot=topology['guestBootId']
        wire_pin_expected=topology['wirePin'];lineage_raw_pins=topology['rawPins']+_topology_transfer_closed(report,descriptor,dpin,topology)
    elif owned_reboot:
        chain=descriptor.get('ownedRebootRecovery',{})
        if not isinstance(chain,dict):raise ValueError('restored rollback owned reboot lineage unread')
        reboot=load_owned_reboot_chain(loaded,chain.get('steps'),profile)
        source=chain.get('controllerSource',{})
        actual_source=_recorded_source(source.get('rig'),descriptor.get('toolHashes'))
        if chain!=dict(emergency=reboot['emergency'],recovery=reboot['recovery'],steps=reboot['steps'],
                activationSource=reboot['activationSource'],controllerSource=actual_source,state=reboot['statePin'],wire=reboot['wirePin']):
            raise ValueError('restored rollback boot/source provenance differs')
        permitted|={'guestBootId','toolHashes','ownedRebootRecovery'}
        guest_boot=reboot['guestBootId'];wire_pin_expected=reboot['wirePin'];lineage_raw_pins=reboot['rawPins']
    else:
        # Ordinary rollback does not rebase the activation's boot or controller.
        # Its renewed ACK/reference inputs are pinned independently on that boot.
        actual_source=_activation_source(dict(descriptor=descriptor))
        if actual_source!=_activation_source(loaded):
            raise ValueError('normal rollback controller source differs from activation')
        guest_boot=original['guestBootId']
        reference,reference_pin=_linked(report.get('inputs',{}).get('before'),h.WORKLOAD_BYTES)
        wire,wire_pin_expected=_linked(report.get('inputs',{}).get('wireClients'),h.WORKLOAD_BYTES)
        if h.workload_inputs(reference,wire)['guestBootId']!=guest_boot:
            raise ValueError('normal rollback reference/ACK boot differs from activation')
        expected=copy.deepcopy(original['workloadFlowArgv'])
        for label,argv in zip(('before','patched','original'),expected):
            for flag,value in (('--wire-clients',wire_pin_expected['path']),
                    ('--output',str(pathlib.Path(pin['path']).parent/('forwarding-'+label)/'raw.json'))):
                if argv.count(flag)!=1 or argv.index(flag)+1>=len(argv):
                    raise ValueError('normal rollback sealed forwarding argv unread')
                argv[argv.index(flag)+1]=value
        if descriptor.get('workloadFlowArgv')!=expected:
            raise ValueError('normal rollback forwarding argv differs from pinned workload')
        lineage_raw_pins=[loaded['descriptorPin'],loaded['baselinePin'],reference_pin,wire_pin_expected]
    if ({k:v for k,v in descriptor.items() if k not in permitted}!={k:v for k,v in original.items() if k not in permitted}
            or descriptor.get('guestBootId')!=guest_boot):
        raise ValueError('restored rollback changed immutable activation pins')
    root=h.scale_profile(profile);private=h.path_no_links(descriptor.get('private'))
    retired=report.get('slotRetired',{})
    if (private.parent!=root/'recovery' or not re.fullmatch(r'peer-profile-rollback-[0-9]+',private.name)
            or dpin['path']!=str(private/'descriptor.json') or descriptor.get('journalPath')!=pin['path']
            or retired.get('path')!=str(private/'retained-slot.conf') or pathlib.Path(descriptor['slot']['path']).exists()
            or not h.same_object(h.file_record(retired.get('path'),h.MAX_CONFIG),retired)
            or not h.same_object(retired,descriptor['slot'])
            or not h.same_object(report.get('configRecord',{}),descriptor['originalConfig'])
            or not h.same_object(report.get('moduleRecord',{}),descriptor['originalModule'])
            or report.get('activePeer',{}).get('configSha256')!=ORIGINAL_CONFIG
            or report.get('activePeer',{}).get('argv')!=descriptor['peerArgv']):
        raise ValueError('restored original config/module/peer/retired slot differs')
    workload=report.get('workload',{})
    if workload.get('originalWorkloadRestored') is not True or workload.get('pending') is not False:
        raise ValueError('restored rollback workload is pending')
    states={};raw_pins=[pin,dpin,loaded['pin'],*lineage_raw_pins]
    if context['mode'] == 'configured':
        from mapping_policy import state_context
        reference, reference_pin = _linked(report.get('inputs', {}).get('before'), h.WORKLOAD_BYTES)
        first, first_pin = _configured_stage(workload, 'before', context, reference,
            comparison='initial-strict', initial_reference=state_context(reference)['mode'] == 'strict')
        first_after, first_after_pin = _configured_stage(workload, 'before-after-flows', context, first, comparison='same-phase')
        wire_pin = report.get('inputs', {}).get('wireClients')
        _configured_flow(workload, 'before', context, first, first_pin, first_after, wire_pin)
        ready, ready_pin = _configured_stage(workload, 'original', context, first, comparison='cross-outage')
        after, after_pin = _configured_stage(workload, 'original-after-flows', context, ready, comparison='same-phase')
        _configured_flow(workload, 'original', context, ready, ready_pin, after, wire_pin)
        states.update(before=(first, first_pin), original=(ready, ready_pin), **{'original-after-flows': (after, after_pin)})
        raw_pins.extend([reference_pin, first_pin, first_after_pin, ready_pin, after_pin])
        if any(value[0]['snapshot']['boot'].strip() != guest_boot for value in states.values()):
            raise ValueError('restored rollback configured state boot differs')
    for label in ('before','original','original-after-flows') if context['mode'] == 'strict' else ():
        row=workload.get(label,{})
        if row.get('complete') is not True:raise ValueError('restored rollback full state incomplete')
        _kernel(row.get('kernelProof'))
        if row.get('stickyProof')!=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True):
            raise ValueError('restored rollback sticky proof differs')
        state,sp=_linked(row.get('state'),h.WORKLOAD_BYTES);states[label]=(state,sp);raw_pins.append(sp)
        if state.get('snapshot',{}).get('boot','').strip()!=guest_boot:
            raise ValueError('restored rollback full-state boot differs')
        before=states['before'][0]
        for key in ('boot','config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
            if not before['snapshot'].get(key) or before['snapshot'][key]!=state['snapshot'].get(key):
                raise ValueError('restored rollback changed/unread '+key)
        h.kernel_proof(before['snapshot'],state['snapshot'],before['inventory'],state['inventory'],require_recreated=False,allow_remap=False)
    state,state_pin=states['original-after-flows']
    if owned_reboot or owned_topology:
        from cold_boot import restored_proof
        rooted=restored_proof(loaded['baseline'],state,
            **({'mapping_policy': context} if context['mode'] == 'configured' else {}))
    else:
        stable=('config','packages','firmware','module','luci','native','networkInit','nft','publishers')
        for key in stable:
            if not loaded['baseline']['snapshot'].get(key) or loaded['baseline']['snapshot'][key]!=state['snapshot'].get(key):
                raise ValueError('normal rollback changed/unread activation '+key)
        if context['mode'] == 'configured':
            from mapping_policy import kernel_transition
            kernel = kernel_transition(loaded['baseline'], state, context, cross_outage=True)
        else:
            kernel = h.kernel_proof(loaded['baseline']['snapshot'],state['snapshot'],loaded['baseline']['inventory'],
                state['inventory'],require_recreated=False,allow_remap=False)
        rooted=dict(previousBootId=guest_boot,guestBootId=guest_boot,sameGuestBoot=True,stableFields=list(stable),kernelProof=kernel)
        for key in ('boot',*stable):
            if reference['snapshot'].get(key)!=states['before'][0]['snapshot'].get(key):
                raise ValueError('normal rollback input reference differs from before '+key)
        if context['mode'] == 'strict':
            _kernel(h.kernel_proof(reference['snapshot'],states['before'][0]['snapshot'],reference['inventory'],
                states['before'][0]['inventory'],require_recreated=False,allow_remap=False))
    _kernel(rooted['kernelProof'], context, cross_outage=context['mode'] == 'configured')
    if context['mode'] == 'configured':
        rooted.update(mappingPolicy=context, remapTimingVerified=False)
    flow=workload.get('originalForwarding',{});raw=_flow(flow)
    key=lambda row:tuple(row[k] for k in ('ip','mac','wan','table'))
    if (flow.get('result',{}).get('path')!=str(pathlib.Path(pin['path']).parent/'forwarding-original/result.json')
            or raw.get('guestBootId')!=guest_boot
            or sorted(map(key,raw.get('selected',[])))!=sorted(map(key,state['inventory']['assignments']))):
        raise ValueError('restored rollback final forwarding mapping/boot differs')
    dhcp=raw.get('dhcpEvidence',{});wire,wp=_json(dhcp.get('path'),dhcp.get('sha256'),h.WORKLOAD_BYTES)
    if wp!=wire_pin_expected:raise ValueError('restored rollback ACK differs from pinned rollback lineage')
    if owned_topology:_topology_forwarding(raw,state,profile,wp)
    _,flow_pin=_linked(flow['result'],h.WORKLOAD_BYTES);_,flow_raw_pin=_linked(flow['raw'],h.WORKLOAD_BYTES)
    h.workload_inputs(state,wire);raw_pins.extend([flow_pin,flow_raw_pin,wp])
    label=pathlib.Path(state_pin['path']).name.removesuffix('-state.json')+'-boot'
    records=report.get('workloadReads',[])
    if not isinstance(records,list) or len(records)>4096:raise ValueError('restored rollback boot records unread')
    matches=[row for row in records if isinstance(row,dict) and row.get('label')==label]
    if len(matches)!=1 or matches[0].get('exit')!=0 or matches[0].get('error'):
        raise ValueError('restored rollback final boot raw missing/failed')
    bp=matches[0].get('stdout',{});body,boot_pin=h.read_file(bp.get('path'),128)
    if (boot_pin['sha256']!=bp.get('sha256') or boot_pin['bytes']!=bp.get('bytes')
            or pathlib.Path(boot_pin['path']).parent!=pathlib.Path(pin['path']).parent
            or not re.fullmatch(r'workload-[0-9]+\.stdout',pathlib.Path(boot_pin['path']).name)
            or body.decode('ascii').strip()!=guest_boot):
        raise ValueError('restored rollback final boot raw differs')
    raw_pins.append(boot_pin)
    return dict(rollback=pin,descriptor=dpin,activation=loaded['pin'],controllerSource=actual_source,
        guestBootId=guest_boot,bootRaw=boot_pin,state=state_pin,strictProof=rooted,
        forwardingRaw=flow_raw_pin,forwardingResult=flow_pin,wireProof=wp,rawPins=raw_pins,
        hostIdentity=descriptor['hostIdentity'],vmIdentity=descriptor['vmIdentity'],peerIdentity=report['activePeer'],
        configRecord=report['configRecord'],moduleRecord=report['moduleRecord'],
        scope='CLOSED owned rollback current workload witness; historical cold/image qualification unchanged; not a new cold pass',
        **({'mappingPolicy': context, 'mappingPolicyWitness': state['mappingPolicyWitness'],
            'remapTimingVerified': False} if context['mode'] == 'configured' else {}))


def _closed_raw(report,pin,label,maximum):
    h=_helper();rows=report.get('runs')
    if not isinstance(rows,list) or len(rows)>4096:
        raise ValueError('owned reboot raw run table unread')
    matches=[row for row in rows if isinstance(row,dict) and row.get('label')==label]
    if len(matches)!=1:raise ValueError('owned reboot raw missing/ambiguous: '+label)
    row=matches[0];name=row.get('file','')
    if row.get('exit')!=0 or not re.fullmatch(r'[0-9]{4}-'+re.escape(label),name):
        raise ValueError('owned reboot raw command failed: '+label)
    body,actual=h.read_file(pathlib.Path(pin['path']).parent/(name+'.stdout'),maximum)
    if actual['sha256']!=row.get('stdoutSha256'):
        raise ValueError('owned reboot raw checksum differs: '+label)
    return body,actual


def _load_owned_reboot_pair(loaded,emergency_path,emergency_sha256,recovery_path,recovery_sha256,profile,previous=None):
    """Only the controller-owned emergency restore plus independent strict recovery.

    This does not publish a new active profile or relax the ordinary guard. It
    supplies an explicit boot/source bridge solely for returning the owned slot.
    """
    if loaded.get('mappingPolicy', {'schema': 1, 'mode': 'strict'})['mode'] != 'strict':
        raise ValueError('legacy emergency manual-recovery bridge requires strict mapping profile')
    h=_helper();emergency,epin=_json(emergency_path,emergency_sha256)
    recovery,rpin=_json(recovery_path,recovery_sha256)
    baseline=loaded['baseline'] if previous is None else previous['state']
    old=loaded['descriptor']['guestBootId'] if previous is None else previous['guestBootId']
    old_wire=loaded['report']['inputs']['wireClients'] if previous is None else previous['wirePin']
    profile_sha=loaded['report']['inputs']['profile']['sha256']
    if (emergency.get('schema')!=1 or emergency.get('case')!='support-boundary'
            or emergency.get('target')!=profile['name'] or emergency.get('ssh')!='127.0.0.1:2222'
            or emergency.get('complete') is not False or not (emergency.get('error') or emergency.get('recoveryError'))
            or emergency.get('emergencyUsed') is not True or emergency.get('emergencyConsoleError')
            or emergency.get('inputsUnchanged') is not True or not emergency.get('finishedAt')
            or emergency.get('profileSha256')!=profile_sha
            or emergency.get('wireSha256')!=old_wire['sha256']
            or not isinstance(emergency.get('toolHashes'),dict)):
        raise ValueError('closed owned emergency restore required')
    boot,boot_pin=_closed_raw(emergency,epin,'before-0-boot',128)
    if boot.decode('ascii').strip()!=old:raise ValueError('emergency did not begin in activation guest boot')
    remote=emergency.get('remote');backup=emergency.get('privateBackup',{})
    from support_boundary import recovery_script
    script=recovery_script(remote,old,backup.get('sha256'))
    import hashlib
    script_sha=hashlib.sha256(script.encode()).hexdigest()
    hashes,hash_pin=_closed_raw(emergency,epin,'hash-switch.sh',1024)
    if hashes.decode('ascii')!=script_sha+'  '+remote+'/switch.sh\n':
        raise ValueError('emergency script is not the exact boot/backup-pinned restore')
    console,console_pin=h.read_file(pathlib.Path(epin['path']).parent/'emergency-restore.console',1024**2)
    # The serial terminal inserts CR CR LF at its column wrap, including inside
    # 'sh'. Preserve the raw artifact; normalize only that known visual wrap.
    rendered=console.replace(b'\r\r\n',b'').replace(b'\r\n',b'\n')
    marker=('BM_'+remote.rsplit('-',1)[1]+'_emergency-restore:0\n').encode()
    checks=emergency.get('checks',[])
    if (not isinstance(checks,list) or len(checks)>4096
            or any(sum(row.get('name')==name and row.get('passed') is True for row in checks)!=1
                   for name in ('emergency-restore root console prompt','emergency-restore console completed'))
            or ('touch '+remote+'/disarm; sh '+remote+'/switch.sh original').encode() not in rendered
            or b'backup.tar: OK' not in rendered or marker not in rendered):
        raise ValueError('owned emergency console restoration unread')
    if (recovery.get('schema')!=1 or recovery.get('case')!='manual-lab-mapping-recovery'
            or recovery.get('target')!=profile['name'] or recovery.get('ssh')!='127.0.0.1:2222'
            or recovery.get('complete') is not True or recovery.get('acceptance') is not False
            or recovery.get('inputsUnchanged') is not True or recovery.get('error')
            or recovery.get('plan')!=[] or recovery.get('events')!=[]
            or recovery.get('profileSha256')!=profile_sha):
        raise ValueError('closed strict recovery from the activation mapping, without repair, required')
    reference_sha=recovery.get('referenceSha256')
    if reference_sha==loaded['baselinePin']['sha256']:baseline=loaded['baseline']
    elif previous is None or reference_sha!=previous['statePin']['sha256']:
        raise ValueError('recovery reference is outside the explicit activation/recovered chain')
    state_body,state_pin=h.read_file(pathlib.Path(rpin['path']).parent/'after-0-state.json',h.WORKLOAD_BYTES)
    state=h.decode(state_body)
    # Reconstruct the state from report-pinned raw replies, rather than trusting
    # an unlinked state JSON supplied alongside an otherwise closed report.
    decoded,raw_boot_pin=h.closed_cold_state(recovery,rpin,'after-0')
    if any(decoded[key]!=state.get(key) for key in ('snapshot','inventory')):
        raise ValueError('recovery state differs from sealed raw responses')
    from cold_boot import restored_proof
    proof=restored_proof(baseline,state);_kernel(proof['kernelProof'])
    rooted=restored_proof(loaded['baseline'],state);_kernel(rooted['kernelProof'])
    if recovery.get('proof')!=proof or recovery.get('stickyAfter')!=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True):
        raise ValueError('owned reboot recovery proof/sticky differs')
    directory=pathlib.Path(rpin['path']).parent/'forwarding'
    flow_result,flow_pin=_json(directory/'result.json',recovery.get('forwarding',{}).get('sha256'),h.WORKLOAD_BYTES)
    raw,raw_pin=_json(directory/'raw.json',flow_result.get('rawSha256'),h.WORKLOAD_BYTES)
    _flow(dict(complete=recovery.get('forwarding',{}).get('complete'),flows=2000,mappingUnchanged=True,result=flow_pin,raw=raw_pin))
    key=lambda row:tuple(row[k] for k in ('ip','mac','wan','table'))
    dhcp=raw.get('dhcpEvidence',{});wire,wire_pin=_json(dhcp.get('path'),dhcp.get('sha256'),h.WORKLOAD_BYTES)
    if (raw.get('guestBootId')!=proof['guestBootId'] or recovery.get('wireSha256')!=wire_pin['sha256']
            or sorted(map(key,raw.get('selected',[])))!=sorted(map(key,state['inventory']['assignments']))):
        raise ValueError('owned reboot forwarding mapping/boot/ACK differs')
    h.workload_inputs(state,wire)
    return dict(emergency=epin,recovery=rpin,state=state,statePin=state_pin,wirePin=wire_pin,
        guestBootId=proof['guestBootId'],proof=proof,activationProof=rooted,activationSource=_activation_source(loaded),
        rawPins=([] if previous is None else previous['rawPins'])+[boot_pin,hash_pin,console_pin,raw_boot_pin,flow_pin,raw_pin,state_pin,wire_pin],
        scope='explicit owned reboot rollback only; original failed test remains failed; no active-profile adoption')


def load_owned_reboot_chain(loaded,steps,profile):
    """At most three explicit closed emergency/recovery pairs, rooted at activation."""
    if not isinstance(steps,list) or not 1<=len(steps)<=3:
        raise ValueError('owned reboot chain requires one to three explicit pairs')
    previous=None;boots={loaded['descriptor']['guestBootId']};pins=[]
    for step in steps:
        if not isinstance(step,dict) or set(step)!={'emergency','recovery'}:
            raise ValueError('owned reboot chain pair invalid')
        ep=step['emergency'];rp=step['recovery']
        if not isinstance(ep,dict) or not isinstance(rp,dict):raise ValueError('owned reboot chain pins missing')
        previous=_load_owned_reboot_pair(loaded,ep.get('path'),ep.get('sha256'),rp.get('path'),rp.get('sha256'),profile,previous)
        if previous['guestBootId'] in boots:raise ValueError('owned reboot chain repeated/foreign boot')
        boots.add(previous['guestBootId']);pins.append(dict(emergency=previous['emergency'],recovery=previous['recovery']))
    previous['steps']=pins
    return previous


def load_owned_reboot(loaded,emergency_path,emergency_sha256,recovery_path,recovery_sha256,profile):
    return load_owned_reboot_chain(loaded,[dict(emergency=dict(path=str(emergency_path),sha256=emergency_sha256),
        recovery=dict(path=str(recovery_path),sha256=recovery_sha256))],profile)


def verify_owned_reboot(vm,loaded,reboot,lease,label):
    """Reuse all exact host/map/slot checks; only the proved boot is substituted."""
    checked=load_owned_reboot_chain(loaded,reboot['steps'],vm.profile)
    if checked!=reboot:raise ValueError('owned reboot proof changed')
    guarded=copy.deepcopy(loaded);guarded['descriptor']['guestBootId']=checked['guestBootId']
    proof=PeerProfileGuard(vm,guarded,lease).verify(label)
    vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+checked['guestBootId'],label+'-console')
    PeerProfileGuard(vm,guarded,lease).verify(label+'-after-console')
    proof.update(ownedRebootRecovery=dict(emergency=checked['emergency'],recovery=checked['recovery']),
        scope=checked['scope'])
    return proof


def _topology_forwarding(raw,state,profile,wire_pin):
    """The same full source/token oracle applies to grant and final closure."""
    from flow_batch import VERIFY
    selected=raw.get('selected',[]);fields=('ip','mac','wan','wanIp','table')
    key=lambda row:tuple(row[k] for k in fields)
    if (raw.get('complete') is not True or raw.get('guestBootId')!=state['snapshot']['boot'].strip()
            or raw.get('errors')!=[] or raw.get('vm')!=profile['name'] or raw.get('ssh')!='127.0.0.1:2222'
            or raw.get('clients')!=1000 or len(selected)!=1000 or len(raw.get('results',[]))!=1000
            or any(r.get('exit')!=0 for r in raw['results'])
            or any(any(k not in row for k in fields) for row in selected)
            or sorted(map(key,selected))!=sorted(map(key,state['inventory']['assignments']))
            or raw.get('dhcpEvidence')!=dict(path=wire_pin['path'],sha256=wire_pin['sha256'])):
        raise ValueError('owned topology full forwarding/current provenance differs')
    expected={}
    for row in selected:
        token=bytes.fromhex(row.get('token',''))
        if len(token)!=24 or not token.startswith(b'BMS5'):raise ValueError('owned topology flow token differs')
        for protocol in ('tcp','udp'):expected[(protocol,(token+protocol[0].encode()).hex())]=row
    if len(expected)!=2000:raise ValueError('owned topology duplicate forwarding tokens')
    VERIFY(raw.get('observed',[]),expected)


def _topology_current_serial(grant,profile):
    """Read the same live serial inode/contiguous phase chain, without adoption."""
    import os
    import stat
    from topology_owned_boot import MAX_SERIAL,serial_transition
    h=_helper();live=grant['serialLive'];path=h.path_no_links(live['path'])
    if path!=h.scale_profile(profile)/'work/console.log':raise ValueError('owned topology live serial path differs')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        start=os.fstat(fd);named=path.stat();stamp=(live['device'],live['inode'])
        if (not stat.S_ISREG(start.st_mode) or (start.st_dev,start.st_ino)!=stamp
                or (named.st_dev,named.st_ino)!=stamp or start.st_size<live['originalOffset']
                or start.st_size-live['originalOffset']>MAX_SERIAL):
            raise ValueError('owned topology live serial replaced/truncated/bounded')
        tail=bytes.fromhex(live['tail'])
        if os.pread(fd,len(tail),live['tailOffset'])!=tail:raise ValueError('owned topology live serial prefix changed')
        candidate,candidate_pin=h.read_file(grant['steps'][0]['serial']['path'],MAX_SERIAL)
        if candidate_pin!=grant['steps'][0]['serial']:raise ValueError('owned topology candidate sealed serial changed')
        if os.pread(fd,len(candidate),live['firstOffset'])!=candidate:raise ValueError('owned topology candidate serial closure changed')
        original,original_pin=h.read_file(grant['steps'][1]['serial']['path'],MAX_SERIAL)
        if original_pin!=grant['steps'][1]['serial']:raise ValueError('owned topology original sealed serial changed')
        body=os.pread(fd,start.st_size-live['originalOffset'],live['originalOffset'])
        closing=os.fstat(fd)
        named=path.stat()
        if (len(body)!=start.st_size-live['originalOffset'] or closing.st_size!=start.st_size or not body.startswith(original)
                or (named.st_dev,named.st_ino)!=stamp):
            raise ValueError('owned topology live serial discontinuous/unread during closing check')
        step=grant['steps'][1]
        receipt=('BM_TOPOLOGY_OWNED:original:'+step['nonce']+':'+step['previousBootId']+':'+grant['kitValue']['switchSha256']).encode()
        serial_transition(body,receipt)
        return body
    finally:os.close(fd)


def topology_rollback_boundary(vm,descriptor,profile,lease):
    """Normal rollback's closing fence; a consumed owner is never re-entered.

    Independent death recovery deliberately does not call this guest fence.
    It may restore only exact host objects and can never produce a closed grant.
    """
    import os
    from rig_runner import verify_target_lock,source_hashes
    h=_helper();grant,_=_linked(descriptor['ownedTopologyRecovery']['grant'])
    kit,_=_linked(grant['kit']);grant=dict(grant,kitValue=kit)
    verify_target_lock(profile,lease);lock=os.fstat(lease)
    if grant['lock']!=dict(device=lock.st_dev,inode=lock.st_ino):raise ValueError('owned topology closing lease differs')
    def host():
        if (grant['source']!=dict(rig=str(h.RIG),toolHashes=source_hashes())
                or h.source_pins()!=descriptor['toolHashes'] or h.host_identity()!=descriptor['hostIdentity']
                or h.vm_boot.capture(h.scale_profile(profile))!=descriptor['vmIdentity']):
            raise ValueError('owned topology closing host/QEMU/source differs')
    host();_topology_current_serial(grant,profile)
    boot=descriptor['guestBootId'];label='topology-rollback-closing'
    checks=['test "$(cat /proc/sys/kernel/random/boot_id)" = '+boot]
    for name,digest in kit['originalHashes'].items():
        checks.extend(['test ! -L /etc/config/'+name,
            'test "$(sha256sum /etc/config/'+name+' | cut -d\' \' -f1)" = '+digest])
    checks.extend(['test "$(cat /proc/sys/kernel/random/boot_id)" = '+boot,
        'printf \'BM_TOPOLOGY_ROLLBACK_BOOT:%s\\n\' "$(cat /proc/sys/kernel/random/boot_id)"'])
    vm.console(' &&\n'.join(checks),label)
    console,cp=h.read_file(vm.out/(label+'.console'),1024**2)
    _topology_console_closure(console,boot)
    body=_topology_current_serial(grant,profile);host();verify_target_lock(profile,lease)
    path=vm.out/(label+'-serial.bin')
    with path.open('xb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
    serial_pin=h.read_file(path,32*1024**2)[1]
    return dict(guestBootId=boot,console=cp,serial=serial_pin,serialLive=grant['serialLive'])


def _topology_console_closure(body,boot):
    boots=re.findall(rb'(?m)^BM_TOPOLOGY_ROLLBACK_BOOT:([^\r\n]+)\r?$',body)
    completed=re.findall(rb'(?m)^BM_[0-9]+_topology-rollback-closing:([0-9]+)\r?$',body)
    if boots!=[boot.encode()] or completed!=[b'0']:raise ValueError('owned topology closing console boot/completion unread or differs')


def _topology_recovery(chain,loaded,profile,*,current_source=False):
    """Validate the sealed runtime-minted rollback lineage, never adopt a boot."""
    h=_helper()
    if not isinstance(chain,dict) or set(chain)!={'grant','activationSource','controllerSource'}:
        raise ValueError('owned topology rollback lineage unread')
    grant,gpin=_linked(chain['grant'])
    activation_source=_activation_source(loaded)
    controller_source=_recorded_source(chain['controllerSource'].get('rig'),chain['controllerSource'].get('toolHashes'))
    source=grant.get('source',{});source_root=h.path_no_links(source.get('rig'));source_pins=source.get('toolHashes')
    if not isinstance(source_pins,dict) or not source_pins:raise ValueError('owned topology full rig source unread')
    names={path.name for path in source_root.iterdir() if path.is_file() and path.suffix in ('.py','.uc','.sh','.mjs','.json','.template')}
    if set(source_pins)!=names:raise ValueError('owned topology full rig source set differs')
    for name,digest in source_pins.items():
        if (not re.fullmatch(r'[a-zA-Z0-9_.-]+\.(py|uc|sh|mjs|json|template)',name)
                or not re.fullmatch(r'[0-9a-f]{64}',digest or '')
                or h.read_file(source_root/name,1024**2)[1]['sha256']!=digest):
            raise ValueError('owned topology frozen rig source changed: '+str(name))
    source=dict(rig=str(source_root),toolHashes=source_pins)
    if (chain['activationSource']!=activation_source or chain['controllerSource']!=controller_source
            or source['rig']!=controller_source['rig']
            or any(source['toolHashes'].get(name)!=value for name,value in controller_source['toolHashes'].items())
            or (current_source and controller_source!=dict(rig=str(h.RIG),toolHashes=h.source_pins()))
            or grant.get('schema')!=1 or grant.get('kind')!='owned-topology-rollback'
            or grant.get('activation')!=loaded['pin'] or grant.get('descriptor')!=loaded['descriptorPin']
            or grant.get('initialBootId')!=loaded['descriptor']['guestBootId']):
        raise ValueError('owned topology rollback source/activation differs')
    from topology_owned_boot import BOOT,MAX_SERIAL,serial_transition
    steps=grant.get('steps');previous=grant['initialBootId'];boots={previous};nonces=set();raw_pins=[gpin]
    if not isinstance(steps,list) or len(steps)!=2:raise ValueError('owned topology requires both observed phase closures')
    kit,kpin=_linked(grant.get('kit'));from topology_switch import validate_kit
    validate_kit(kit)
    backup,bpin=h.read_file(grant.get('backup',{}).get('path'))
    if bpin!=grant.get('backup') or bpin['sha256']!=kit['backupSha256']:
        raise ValueError('owned topology backup changed')
    for phase,step in zip(('candidate','original'),steps):
        nonce=step.get('nonce','');boot=step.get('guestBootId','')
        if (step.get('phase')!=phase or step.get('previousBootId')!=previous or not BOOT.fullmatch(boot)
                or boot in boots or not re.fullmatch('[0-9a-f]{64}',nonce) or nonce in nonces
                or type(step.get('offset')) is not int or step['offset']<0):
            raise ValueError('owned topology serial phase/nonce/boot chain differs')
        body,pin=h.read_file(step.get('serial',{}).get('path'),MAX_SERIAL)
        if pin!=step.get('serial'):raise ValueError('owned topology sealed serial changed')
        receipt=('BM_TOPOLOGY_OWNED:'+phase+':'+nonce+':'+previous+':'+kit['switchSha256']).encode()
        serial_transition(body,receipt);raw_pins.append(pin)
        previous=boot;boots.add(boot);nonces.add(nonce)
    if (steps[1]['offset']!=steps[0]['offset']+steps[0]['serial']['bytes'] or grant.get('guestBootId')!=previous
            or grant.get('oldDirectory')!=str(pathlib.Path(kpin['path']).parent/'guard')):
        raise ValueError('owned topology serial closure offsets/recovery directory differ')
    live=grant.get('serialLive',{})
    if (set(live)!={'path','device','inode','firstOffset','originalOffset','tailOffset','tail'}
            or live['path']!=str(h.scale_profile(profile)/'work/console.log')
            or any(type(live[k]) is not int or live[k]<0 for k in ('device','inode','firstOffset','originalOffset','tailOffset'))
            or live['firstOffset']!=steps[0]['offset'] or live['originalOffset']!=steps[1]['offset']
            or not isinstance(live['tail'],str) or not re.fullmatch(r'(?:[0-9a-f]{2}){0,4096}',live['tail'])
            or live['tailOffset']+len(live['tail'])//2!=live['firstOffset']):
        raise ValueError('owned topology sealed live serial identity differs')
    private=h.path_no_links(grant['oldDirectory']).parent
    controller=grant.get('controller',{});lock=grant.get('lock',{})
    if (private.parent!=h.scale_profile(profile)/'recovery' or not re.fullmatch('topology-[0-9]+',private.name)
            or any(type(controller.get(k)) is not int or controller[k]<=0 for k in ('pid','start'))
            or set(lock)!={'device','inode'} or any(type(v) is not int or v<0 for v in lock.values())):
        raise ValueError('owned topology controller/lease/recovery scope differs')
    state,sp=_linked(grant.get('state'),h.WORKLOAD_BYTES);wire,wp=_linked(grant.get('wire'),h.WORKLOAD_BYTES)
    if (h.workload_inputs(state,wire)['guestBootId']!=previous or wire.get('reusedAcknowledged')!=0
            or wire.get('acknowledged')!=1000 or wire.get('requested')!=1000):
        raise ValueError('owned topology current full state/fresh ACK differs')
    context = loaded.get('mappingPolicy', {'schema': 1, 'mode': 'strict'})
    if context['mode'] == 'configured':
        from mapping_policy import state_context, validate_witness, kernel_transition
        qualification = grant.get('qualification', {})
        if (grant.get('mappingPolicy') != context or qualification.get('mappingPolicy') != context
                or grant.get('mappingPolicyWitness') != state.get('mappingPolicyWitness')
                or qualification.get('mappingPolicyWitness') != state.get('mappingPolicyWitness')):
            raise ValueError('owned topology configured allocation grant differs')
        state_context(state, context);validate_witness(grant['mappingPolicyWitness'], context)
        ready, ready_pin = _linked(grant.get('readyState'), h.WORKLOAD_BYTES)
        state_context(ready, context);_stable_state(ready, state)
        _kernel(kernel_transition(ready, state, context), context)
        from cold_boot import restored_proof
        proof = restored_proof(loaded['baseline'], state, mapping_policy=context)
        _kernel(proof['kernelProof'], context, cross_outage=True)
        raw_pins.append(ready_pin)
    else:
        if (grant.get('mappingPolicy', context) != context or grant.get('mappingPolicyWitness') is not None
                or grant.get('qualification', {}).get('mappingPolicy', context) != context
                or grant.get('qualification', {}).get('mappingPolicyWitness') is not None):
            raise ValueError('strict topology grant cannot carry configured policy')
        from cold_boot import restored_proof
        proof=restored_proof(loaded['baseline'],state);_kernel(proof['kernelProof'])
    from lab_session import digest
    import json
    qualification=grant.get('qualification',{})
    if (any(qualification.get(k)!=v for k,v in dict(clients=1000,flows=2000,freshAcknowledged=1000,
            kernel=True,mapping=True,forwarding=True,currentReader='ReferenceState').items())
            or qualification.get('stateSha256')!=digest(json.dumps(state,sort_keys=True).encode())
            or qualification.get('dhcpSha256')!=[digest(json.dumps(wire,sort_keys=True).encode())]
            or qualification.get('forwardingSha256')!=digest(json.dumps(grant.get('forwarding'),sort_keys=True).encode())):
        raise ValueError('owned topology concrete qualification hashes differ')
    _topology_forwarding(grant.get('forwarding',{}),state,profile,wp)
    raw_pins.extend([kpin,bpin,sp,wp])
    return dict(grant=grant,grantPin=gpin,guestBootId=previous,state=state,statePin=sp,wirePin=wp,
        activationSource=activation_source,controllerSource=controller_source,rawPins=raw_pins)


def _topology_transfer_closed(report,descriptor,dpin,topology):
    h=_helper();handoff=report.get('topologyHandoff',{})
    ready,rp=_linked(handoff.get('armed'));transfer,tp=_linked(handoff.get('transfer'))
    old,op=_linked(handoff.get('oldWatchdogPin'))
    grant=topology['grant'];controller=grant.get('controller')
    if (ready.get('transfer')!=tp or transfer.get('grant')!=topology['grantPin']
            or transfer.get('newDescriptor')!=dpin or transfer.get('controller')!=controller
            or transfer.get('oldDirectory')!=grant['oldDirectory'] or transfer.get('oldKit')!=grant['kit']
            or transfer.get('source')!=grant['source']['toolHashes']
            or ready.get('watchdog',{}).get('descriptor')!=dpin
            or ready['watchdog'].get('controller')!=dict(pid=controller['pid'],startTime=controller['start'])
            or ready['watchdog'].get('armed') is not True or ready['watchdog'].get('fired') is not False
            or ready['watchdog'].get('complete') is not False or old!=handoff.get('oldWatchdog')
            or old.get('complete') is not True or old.get('fired') is not False or old.get('exitReason')!='disarmed'
            or old.get('transfer',{}).get('sha256')!=rp['sha256'] or old['transfer'].get('descriptor')!=dpin
            or op['path']!=str(pathlib.Path(grant['oldDirectory'])/'watchdog.json')
            or report.get('recoveryOnly') or report.get('topologyTransferFailed')):
        raise ValueError('owned topology transfer/old watchdog closure differs')
    if (tp['path']!=str(pathlib.Path(descriptor['private'])/'topology-transfer.json')
            or rp['path']!=str(pathlib.Path(descriptor['private'])/'topology-transfer-armed.json')):
        raise ValueError('owned topology sealed transfer paths differ')
    closing=report.get('topologyCleanupBoundary',{})
    console,cp=h.read_file(closing.get('console',{}).get('path'),1024**2)
    serial,sp=h.read_file(closing.get('serial',{}).get('path'),32*1024**2)
    if (cp!=closing.get('console') or sp!=closing.get('serial') or closing.get('serialLive')!=grant['serialLive']
            or closing.get('guestBootId')!=descriptor['guestBootId']
            or cp['path']!=str(pathlib.Path(descriptor['journalPath']).parent/'topology-rollback-closing.console')
            or sp['path']!=str(pathlib.Path(descriptor['journalPath']).parent/'topology-rollback-closing-serial.bin')):
        raise ValueError('owned topology closing fence provenance differs')
    _topology_console_closure(console,descriptor['guestBootId'])
    from topology_owned_boot import MAX_SERIAL,serial_transition
    step=grant['steps'][1];original=h.read_file(step['serial']['path'],MAX_SERIAL)[0]
    kit,_=_linked(grant['kit'])
    receipt=('BM_TOPOLOGY_OWNED:original:'+step['nonce']+':'+step['previousBootId']+':'+kit['switchSha256']).encode()
    if not serial.startswith(original):raise ValueError('owned topology closing serial prefix changed')
    serial_transition(serial,receipt)
    return [rp,tp,op,cp,sp]


def stage_rollback(profile, loaded, report, save, vm, journal, *, owned_reboot=None, owned_topology=None, lease=None):
    """A new journal/watchdog directory reuses only the immutable activation pair."""
    h = _helper(); root = h.scale_profile(profile)
    original = loaded['descriptor']
    _mapping_context(report, original)
    # The activation is immutable; no current generation or changed object is adopted.
    if owned_reboot is None and owned_topology is None and loaded['report'].get('toolHashes') != h.source_pins():
        raise ValueError('rollback must use the exact activation controller source')
    controller=loaded['report'].get('controller',{})
    if h.controller_alive(controller.get('pid'),controller.get('start')):
        raise ValueError('activation controller is still alive')
    private_old=pathlib.Path(original['private'])
    if original.get('currentQualification') is not None:
        checked=_load_current_profile(loaded['pin']['path'],loaded['pin']['sha256'],profile)
        if checked!=loaded:raise ValueError('current qualification proof changed before ordinary undo')
        # This phase never restarted/swapped the peer and never armed a peer
        # transition watchdog. The existing NEW rollback watchdog is mandatory.
    else:
        token,_=h.read_file(private_old/'disarm',1024)
        watch=h.decode(h.read_file(private_old/'watchdog.json',1024**2)[0])
        if (token!=(loaded['descriptorPin']['sha256']+'\n').encode()
                or watch.get('descriptor',{}).get('sha256')!=loaded['descriptorPin']['sha256']
                or watch.get('complete') is not True or watch.get('exitReason')!='disarmed'
                or watch.get('fired') is not False or watch.get('recoveryPending') is not False):
            raise ValueError('activation transition watchdog is not proved disarmed')
    boot=original['guestBootId'] if owned_reboot is None else owned_reboot['guestBootId']
    topology_chain=None
    if owned_topology is not None:
        from topology_owned_boot import TopologyOwnedBoot
        if type(owned_topology) is not TopologyOwnedBoot or owned_reboot is not None:
            raise ValueError('same-process topology rollback owner required')
        grant=owned_topology.mint_rollback(profile,loaded,lease)
        topology_chain=dict(grant=grant,activationSource=_activation_source(loaded),
            controllerSource=dict(rig=str(h.RIG),toolHashes=h.source_pins()))
        checked=_topology_recovery(topology_chain,loaded,profile,current_source=True)
        if report['inputs']['before']!=checked['statePin'] or report['inputs']['wireClients']!=checked['wirePin']:
            raise ValueError('owned topology rollback must use exact qualified current inputs')
        boot=checked['guestBootId']
    if owned_reboot is not None:
        checked=load_owned_reboot_chain(loaded,owned_reboot['steps'],profile)
        if checked!=owned_reboot:raise ValueError('owned reboot staging proof changed')
    vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+boot, 'peer-profile-rollback-console')
    private = h.path_no_links(root/'recovery'/('peer-profile-rollback-'+str(time.time_ns())))
    private.mkdir(parents=True, mode=0o700, exist_ok=False)
    descriptor = copy.deepcopy(original)
    descriptor.update(private=str(private), journalPath=str(h.path_no_links(journal)),
        managedRollback=dict(activation=loaded['pin'], descriptor=loaded['descriptorPin']))
    if owned_reboot is not None:
        descriptor.update(guestBootId=boot,toolHashes=h.source_pins(),ownedRebootRecovery=dict(
            emergency=owned_reboot['emergency'],recovery=owned_reboot['recovery'],
            steps=owned_reboot['steps'],activationSource=owned_reboot['activationSource'],
            controllerSource=dict(rig=str(h.RIG),toolHashes=h.source_pins()),state=owned_reboot['statePin'],wire=owned_reboot['wirePin']))
    if topology_chain is not None:
        descriptor.update(guestBootId=boot,toolHashes=h.source_pins(),ownedTopologyRecovery=topology_chain)
    from rig_cases import plan_case
    options=dict(wan=500,lan=1000,maintenance=True,wire_clients=report['inputs']['wireClients']['path'])
    descriptor['workloadFlowArgv']=[plan_case('forwarding',profile,options,
        pathlib.Path(journal).parent/('forwarding-'+label)/'raw.json')['argv'] for label in ('before','patched','original')]
    h.save_report(private/'descriptor.json', descriptor)
    active=loaded['report']
    report.update(descriptor=h.file_record(private/'descriptor.json'), private=str(private),
        moduleRecord=copy.deepcopy(active['moduleRecord']), configRecord=copy.deepcopy(active['configRecord']),
        slotRecord=copy.deepcopy(active['slotRecord']), activePeer=copy.deepcopy(active['activePeer']),
        events=copy.deepcopy(active.get('events',[])), recoveryPending=False)
    save()
    return descriptor


def validate_rollback_descriptor(value, pin, profile, profile_pin):
    """Permit only explicit new journal/watchdog paths; all mutation pins stay fixed."""
    h = _helper(); root = h.scale_profile(profile)
    link=value.get('managedRollback',{})
    activation=link.get('activation',{})
    loaded=load_rollback_profile(activation.get('path'),activation.get('sha256'),profile)
    if link.get('descriptor') != loaded['descriptorPin']:
        raise ValueError('rollback activation descriptor pin differs')
    original=loaded['descriptor']
    reboot=None
    topology=None
    if value.get('ownedTopologyRecovery') is not None:
        if value.get('ownedRebootRecovery') is not None:raise ValueError('ambiguous rollback boot lineage')
        topology=_topology_recovery(value['ownedTopologyRecovery'],loaded,profile,current_source=True)
        if value.get('guestBootId')!=topology['guestBootId'] or value.get('toolHashes')!=h.source_pins():
            raise ValueError('owned topology descriptor boot/source differs')
    if value.get('ownedRebootRecovery') is not None:
        chain=value['ownedRebootRecovery']
        reboot=load_owned_reboot_chain(loaded,chain.get('steps'),profile)
        if chain!=dict(emergency=reboot['emergency'],recovery=reboot['recovery'],steps=reboot['steps'],activationSource=reboot['activationSource'],
                controllerSource=dict(rig=str(h.RIG),toolHashes=h.source_pins()),
                state=reboot['statePin'],wire=reboot['wirePin']):
            raise ValueError('owned reboot rollback provenance changed')
        if value.get('guestBootId')!=reboot['guestBootId'] or value.get('toolHashes')!=h.source_pins():
            raise ValueError('owned reboot new boot/controller source differs')
    h.validate_descriptor(original,loaded['descriptorPin'],profile,profile_pin,
        **({'activation_source':(topology or reboot)['activationSource']['rig']} if topology or reboot else {}))
    private=h.path_no_links(value.get('private'))
    journal=h.path_no_links(value.get('journalPath'))
    if (private.parent!=root/'recovery' or not re.fullmatch(r'peer-profile-rollback-[0-9]+',private.name)
            or pin['path']!=str(private/'descriptor.json') or journal.name!='result.json'
            or journal.is_relative_to(h.RIG.parent) or journal==pathlib.Path(loaded['pin']['path'])):
        raise ValueError('rollback journal/watchdog paths differ from the owned new fixture')
    permitted={'private','journalPath','managedRollback','workloadFlowArgv'}
    if reboot is not None:permitted|={'guestBootId','toolHashes','ownedRebootRecovery'}
    if topology is not None:permitted|={'guestBootId','toolHashes','ownedTopologyRecovery'}
    if {k:v for k,v in value.items() if k not in permitted}!={k:v for k,v in original.items() if k not in permitted}:
        raise ValueError('rollback changed immutable activation mutation/identity pins')
    from rig_cases import plan_case
    report=h.decode(h.read_file(journal,MAX_REPORT)[0])
    wire=report.get('inputs',{}).get('wireClients',{})
    if reboot is not None and (wire!=reboot['wirePin'] or report.get('inputs',{}).get('before')!=reboot['statePin']):
        raise ValueError('owned reboot rollback current workload/ACK pins differ')
    if topology is not None and (wire!=topology['wirePin'] or report.get('inputs',{}).get('before')!=topology['statePin']):
        raise ValueError('owned topology rollback current workload/ACK pins differ')
    h.read_file(wire.get('path'),h.WORKLOAD_BYTES)
    options=dict(wan=500,lan=1000,maintenance=True,wire_clients=wire['path'])
    expected=[plan_case('forwarding',profile,options,journal.parent/('forwarding-'+label)/'raw.json')['argv']
        for label in ('before','patched','original')]
    if value.get('workloadFlowArgv')!=expected:
        raise ValueError('rollback forwarding argv differs from the fresh pinned workload')
    return private


def _load_current_profile(path, digest, profile):
    """Distinct CLOSED ordinary qualification; never a cold/activation substitute."""
    h=_helper();root=h.scale_profile(profile);report,pin=_json(path,digest)
    if (report.get('schema')!=1 or report.get('case')!=h.CURRENT_PEER_CASE or report.get('phase')!='qualify-current'
            or report.get('state')!='closed' or report.get('target')!=profile['name'] or report.get('ssh')!='127.0.0.1:2222'
            or report.get('trialMode')!=h.CONFIG_TRIAL or report.get('coldCycles')!=0
            or any(report.get(k) is not True for k in ('complete','sourceUnchanged','inputsUnchanged','verifyWorkload',
                'workloadVerified','originalModuleUnchanged','normalUndoReady','readOnlyPeer','consoleVerified'))
            or any(report.get(k) is not False for k in ('moduleChanged','peerRestarted','liveConfigWritten',
                'moduleWritten','coldAccepted','recoveryPending','acceptance'))
            or any(report.get(k) for k in ('error','provenanceError','slotRetired')) or report.get('events')!=[]
            or any(report.get(k,{}).get('stopped') is not True or report[k].get('errors') for k in
                ('childCleanupBeforeUnlock','workloadChildCleanupBeforeUnlock'))):
        raise ValueError('CLOSED read-only current-peer qualification required')
    descriptor,dpin=_linked(report.get('descriptor'));inputs=report.get('inputs',{})
    request,rpin=_linked(inputs.get('currentRequest'));h.current_request(request,profile)
    provenance=descriptor.get('currentQualification',{})
    private=h.path_no_links(descriptor.get('private'))
    if (private.parent!=root/'recovery' or not re.fullmatch(r'peer-trial-[0-9]+',private.name)
            or dpin['path']!=str(private/'descriptor.json') or descriptor.get('journalPath')!=pin['path']
            or descriptor.get('schema')!=1 or descriptor.get('case')!=h.trial_case(h.CONFIG_TRIAL,'trial-descriptor')
            or descriptor.get('trialMode')!=h.CONFIG_TRIAL or descriptor.get('target')!=profile['name']
            or descriptor.get('ssh')!='127.0.0.1:2222' or descriptor.get('maxSeconds')!=h.MAX_SECONDS
            or descriptor.get('managedProfile') is not True or descriptor.get('verifyWorkload') is not True
            or descriptor.get('moduleChanged') is not False or descriptor.get('coldCycles')!=0
            or descriptor.get('managedRollback') or descriptor.get('toolHashes')!=report.get('toolHashes')
            or descriptor.get('profileSha256')!=inputs.get('profile',{}).get('sha256')
            or provenance!=dict(case=h.CURRENT_PEER_CASE,request=rpin,originalInput=request['originalConfig'],
                peerUnchanged=True,coldQualification=False)
            or descriptor.get('hostIdentity')!=request['hostIdentity'] or descriptor.get('vmIdentity')!=request['vmIdentity']
            or descriptor.get('guestBootId')!=request['guestBootId'] or report.get('activePeer')!=request['peerIdentity']
            or descriptor.get('initialPeer')!=report['activePeer'] or descriptor.get('peerArgv')!=report['activePeer'].get('argv')
            or h.path_no_links(descriptor.get('configPath'))!=root/'work/accel-ppp.conf'
            or h.path_no_links(descriptor.get('module'))!=root/'work/accel-ppp/build'/h.MODULE
            or descriptor.get('slot',{}).get('path')!=str(root/'work'/('.bm-peer-trial-'+private.name+'.slot'))
            or descriptor.get('backup',{}).get('path')!=str(private/'original-accel-ppp.conf')
            or descriptor.get('candidateConfig',{}).get('path')!=str(private/'candidate-accel-ppp.conf')
            or not h.same_object(report.get('configRecord',{}),descriptor.get('slot',{}))
            or report['configRecord']['path']!=descriptor['configPath']
            or not h.same_object(report.get('slotRecord',{}),descriptor.get('originalConfig',{}))
            or report['slotRecord']['path']!=descriptor['slot']['path']
            or not h.same_object(report.get('moduleRecord',{}),descriptor.get('originalModule',{}))
            or not h.same_object(descriptor.get('candidateModule',{}),descriptor.get('originalModule',{}))
            or not h.same_object(descriptor.get('fixedFiles',{}).get('config',{}),descriptor.get('originalConfig',{}))):
        raise ValueError('current-peer descriptor/fresh normal-undo pair differs')
    fixed_plan(descriptor.get('unitCachePlan'),descriptor.get('originalModule',{}).get('sha256'))
    original,op=h.read_file(request['originalConfig']['path'],h.MAX_CONFIG)
    candidate,plan=h.unit_cache_config(original)
    if (not h.verify_input_pin(request['originalConfig'],h.MAX_CONFIG) or op['sha256']!=ORIGINAL_CONFIG
            or inputs.get('unitCacheConfig')!=request['originalConfig'] or descriptor.get('unitCachePlan')!=plan
            or report.get('unitCachePlan')!=plan or report['configRecord']['sha256']!=MANAGED_CONFIG
            or report['slotRecord']['sha256']!=ORIGINAL_CONFIG
            or h.same_object(report['slotRecord'],request['originalConfig'])
            or h.read_file(descriptor['backup']['path'],h.MAX_CONFIG)[0]!=original
            or not h.same_object(h.file_record(descriptor['backup']['path'],h.MAX_CONFIG),descriptor['backup'])
            or h.read_file(descriptor['candidateConfig']['path'],h.MAX_CONFIG)[0]!=candidate
            or not h.same_object(h.file_record(descriptor['candidateConfig']['path'],h.MAX_CONFIG),descriptor['candidateConfig'])
            or any(report['slotRecord'][k]!=report['configRecord'][k] for k in ('mode','uid','gid'))):
        raise ValueError('current-peer original-body derivation/backup/fresh slot differs')
    window,_=_linked(inputs.get('forwardingWindow'))
    if (inputs['forwardingWindow']!=request['forwardingWindow'] or window.get('phase')!='enable'
            or any(window.get(k) is not True for k in ('complete','active','sourceUnchanged',
                'protectedFirewallUnchanged','protectedNativeFirewallUnchanged'))
            or window.get('operationGuestBootId')!=descriptor['guestBootId']
            or window.get('before',{}).get('host')!=descriptor['hostIdentity']
            or not isinstance(window.get('journal'),list) or len(window['journal'])!=4):
        raise ValueError('current-peer root-owned forwarding provenance differs')
    if h.read_file(inputs['profile']['path'],1024**2)[1]!=inputs['profile']:
        raise ValueError('current-peer profile body changed')
    from rig_cases import load_profile
    if load_profile(inputs['profile']['path'])!=profile:raise ValueError('current-peer profile differs')
    baseline,bpin=_current_workload(report,descriptor,inputs)
    return dict(pin=pin,report=report,descriptor=descriptor,descriptorPin=dpin,
        baseline=baseline,baselinePin=bpin,recoveryOnly=False,currentQualification=True)


def _current_workload(report,descriptor,inputs):
    """Shared unchanged current kernel/sticky/ACK/2000-flow validator."""
    h=_helper()
    build,bpin=_linked(inputs.get('build'))
    if descriptor.get('buildProof')!=bpin or descriptor.get('buildProofValue')!=build:
        raise ValueError('current-peer build proof differs')
    workload=report.get('workload',{})
    if workload.get('currentWorkloadVerified') is not True or workload.get('pending') is not False:
        raise ValueError('current-peer full workload pending')
    states=[]
    for label in ('before','before-after-flows'):
        row=workload.get(label,{})
        if row.get('complete') is not True or row.get('stickyProof')!=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True):
            raise ValueError('current-peer kernel/sticky witness incomplete')
        _kernel(row.get('kernelProof'));states.append(_linked(row.get('state'),h.WORKLOAD_BYTES))
    before=states[0][0];baseline,bpin=states[1];raw=_flow(workload.get('beforeForwarding'))
    reference,_=_linked(inputs.get('before'),h.WORKLOAD_BYTES)
    wire,_=_linked(inputs.get('wireClients'),h.WORKLOAD_BYTES);h.workload_inputs(reference,wire)
    for state in (reference,before,baseline):
        if state.get('snapshot',{}).get('boot','').strip()!=descriptor['guestBootId']:
            raise ValueError('current-peer state boot differs')
        for key in ('boot','config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
            if not reference['snapshot'].get(key) or state['snapshot'].get(key)!=reference['snapshot'][key]:
                raise ValueError('current-peer stable full-state field differs: '+key)
    h.kernel_proof(reference['snapshot'],before['snapshot'],reference['inventory'],before['inventory'],require_recreated=False,allow_remap=False)
    h.kernel_proof(before['snapshot'],baseline['snapshot'],before['inventory'],baseline['inventory'],require_recreated=False,allow_remap=False)
    key=lambda row:tuple(row[k] for k in ('ip','mac','wan','table'))
    if (raw.get('guestBootId')!=descriptor['guestBootId']
            or raw.get('dhcpEvidence')!=dict(path=inputs['wireClients']['path'],sha256=inputs['wireClients']['sha256'])
            or not isinstance(raw.get('selected'),list) or len(raw['selected'])!=1000
            or sorted(map(key,raw['selected']))!=sorted(map(key,baseline['inventory']['assignments']))):
        raise ValueError('current-peer forwarding/current mapping/ACK differs')
    return baseline,bpin


def _load_original_profile(path,digest,profile):
    """Offline original admission: recompute full raw workload and independent undo."""
    h=_helper();root=h.scale_profile(profile);report,pin=_json(path,digest)
    if (report.get('schema')!=1 or report.get('case')!=h.CURRENT_ORIGINAL_CASE
            or report.get('phase')!='qualify-original' or report.get('profileKind')!='current-original'
            or report.get('state')!='closed' or report.get('target')!=profile['name']
            or report.get('ssh')!='127.0.0.1:2222' or report.get('coldCycles')!=0
            or any(report.get(k) is not True for k in ('complete','sourceUnchanged','inputsUnchanged',
                'verifyWorkload','workloadVerified','originalModuleUnchanged','normalUndoReady','readOnlyPeer','consoleVerified'))
            or any(report.get(k) is not False for k in ('managedProfile','moduleChanged','peerRestarted',
                'liveConfigWritten','moduleWritten','coldAccepted','recoveryPending','acceptance'))
            or any(report.get(k) for k in ('error','provenanceError','cleanupError','slotRetired'))
            or report.get('events')!=[]
            or any(report.get(k,{}).get('stopped') is not True or report[k].get('errors') for k in
                ('childCleanupBeforeUnlock','workloadChildCleanupBeforeUnlock'))):
        raise ValueError('CLOSED ordinary original qualification required')
    descriptor,dpin=_linked(report.get('descriptor'));inputs=report.get('inputs',{})
    request,rpin=_linked(inputs.get('currentRequest'));h.current_request(request,profile,original=True)
    private=h.path_no_links(descriptor.get('private'))
    if (private.parent!=root/'recovery' or not re.fullmatch(r'peer-original-[0-9]+',private.name)
            or dpin['path']!=str(private/'descriptor.json') or descriptor.get('journalPath')!=pin['path']
            or descriptor.get('schema')!=1 or descriptor.get('case')!=h.CURRENT_ORIGINAL_CASE+'-descriptor'
            or descriptor.get('profileKind')!='current-original' or descriptor.get('managedProfile') is not False
            or descriptor.get('liveConfigWritten') is not False or descriptor.get('moduleWritten') is not False
            or descriptor.get('coldCycles')!=0 or descriptor.get('target')!=profile['name']
            or descriptor.get('ssh')!='127.0.0.1:2222'
            or descriptor.get('hostIdentity')!=request['hostIdentity'] or descriptor.get('vmIdentity')!=request['vmIdentity']
            or descriptor.get('guestBootId')!=request['guestBootId'] or descriptor.get('initialPeer')!=request['peerIdentity']
            or report.get('activePeer')!=request['peerIdentity'] or descriptor.get('toolHashes')!=report.get('toolHashes')
            or descriptor.get('profileSha256')!=inputs.get('profile',{}).get('sha256')
            or descriptor.get('currentQualification')!=dict(case=h.CURRENT_ORIGINAL_CASE,request=rpin,
                originalInput=request['originalConfig'],peerUnchanged=True,coldQualification=False)):
        raise ValueError('ordinary original descriptor/identity differs')
    expected_paths=dict(configRecord=root/'work/accel-ppp.conf',moduleRecord=root/'work/accel-ppp/build'/h.MODULE)
    for key,wanted in (('configRecord',ORIGINAL_CONFIG),('moduleRecord',ORIGINAL_MODULE)):
        row=report.get(key,{})
        if (descriptor.get(key)!=row or row.get('path')!=str(expected_paths[key]) or row.get('sha256')!=wanted
                or not h.verify_input_pin(row,h.MAX_CONFIG if key=='configRecord' else h.MAX_MODULE)):
            raise ValueError('ordinary original physical config/module differs')
    undo=descriptor.get('normalUndo')
    if not isinstance(undo,dict) or set(undo)!={'configBackup','moduleBackup'}:
        raise ValueError('ordinary original independent undo pair required')
    for key,record,name,maximum in (('configBackup','configRecord','original-accel-ppp.conf',h.MAX_CONFIG),
            ('moduleBackup','moduleRecord','original-libpppoe.so',h.MAX_MODULE)):
        saved=undo[key];live=report[record]
        if (saved.get('path')!=str(private/name) or not h.verify_input_pin(saved,maximum)
                or h.same_object(saved,live) or saved.get('inode')==live.get('inode')
                or any(saved.get(k)!=live.get(k) for k in ('bytes','sha256','mode','uid','gid'))):
            raise ValueError('ordinary original undo copy identity/content differs')
    if (inputs.get('originalConfig')!=request['originalConfig']
            or not h.verify_input_pin(request['originalConfig'],h.MAX_CONFIG)
            or h.read_file(inputs['profile']['path'],1024**2)[1]!=inputs['profile']):
        raise ValueError('ordinary original immutable input changed')
    from rig_cases import load_profile
    if load_profile(inputs['profile']['path'])!=profile:raise ValueError('ordinary original profile differs')
    window,_=_linked(inputs.get('forwardingWindow'))
    if (inputs['forwardingWindow']!=request['forwardingWindow'] or window.get('phase')!='enable'
            or any(window.get(k) is not True for k in ('complete','active','sourceUnchanged',
                'protectedFirewallUnchanged','protectedNativeFirewallUnchanged'))
            or window.get('operationGuestBootId')!=descriptor['guestBootId']
            or window.get('before',{}).get('host')!=descriptor['hostIdentity']
            or not isinstance(window.get('journal'),list) or len(window['journal'])!=4):
        raise ValueError('ordinary original root-owned forwarding provenance differs')
    baseline,bpin=_current_workload(report,descriptor,inputs)
    return dict(pin=pin,report=report,descriptor=descriptor,descriptorPin=dpin,baseline=baseline,
        baselinePin=bpin,recoveryOnly=False,currentQualification=True,ordinaryOriginal=True)
