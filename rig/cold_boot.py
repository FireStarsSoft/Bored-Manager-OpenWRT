"""State and stopped-image proofs for the reference VM's cold-boot test."""
import copy
import hashlib
import math
import os
import pathlib
import re
import runpy
import shutil

import vm_boot
from network_recovery import kernel_proof, lines, reference_inventory
from mapping_policy import kernel_transition, strict_context, validate_context, validate_witness
from reconnect_proof import recovery_script as validate_identity


def sticky_proof(saved, inventory):
    reference_inventory(inventory)
    if (not isinstance(saved, dict) or type(saved.get('schema')) is not int or saved['schema'] != 1
            or any(not isinstance(saved.get(key), dict) for key in ['sticky', 'assignedAt', 'held'])):
        raise ValueError('persisted binding state is unread or has an unsupported schema')
    for row in inventory['assignments']:
        mac = row['mac']
        if (saved['sticky'].get(mac) != row['wan'] or mac in saved['held']
                or type(saved['assignedAt'].get(mac)) is not int or saved['assignedAt'][mac] <= 0):
            raise ValueError('active client sticky choice or assignment time is not persisted: '+mac)
    return {'activeChoices': len(inventory['assignments']), 'storedChoices': len(saved['sticky']), 'allActiveClientsPersisted': True}


def poweroff_script(remote, boot, config_hash):
    validate_identity(remote, boot, config_hash, 'r5101')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
[ "$(uci -q get bm_agent.main.native)" = 0 ]
pending=$(uci changes)
[ -z "$pending" ]
case "${{1:-verify}}" in
verify) exit 0;;
poweroff) sync; poweroff;;
*) exit 1;;
esac
'''


def upgrade_poweroff_command(profile, boot, config_hash):
    """Schedule only the idle management upgrade guest; the ACK is not exit proof.

    No remote file is staged. The caller must hold the live owner/frame through
    before_send, then observe this exact QEMU exit without a force-kill fallback.
    SCALE's separate staged-script protocol remains unchanged.
    """
    if (type(profile) is not dict or type(profile.get('port')) is not int or
            tuple(profile.get(k) for k in ('role', 'name', 'host', 'port')) !=
            ('upgrade', 'bm-upgrade-acceptance', '127.0.0.1', 2223) or
            'dataPlane' in profile or type(boot) is not str or type(config_hash) is not str or
            not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot) or
            not re.fullmatch(r'[0-9a-f]{64}', config_hash)):
        raise ValueError('explicit idle management-only upgrade identity required')
    # The same literal pipeline is captured under the live full-config census.
    # Recheck it after the delay, immediately before sync/poweroff. A refusal
    # leaves the guest running; it never licenses a kill or a second attempt.
    body = f'''set -eu
[ "$(cat /proc/sys/kernel/hostname)" = bm-upgrade-acceptance ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = {boot} ]
[ "$(sha256sum /etc/config/* | sha256sum | cut -d ' ' -f 1)" = {config_hash} ]
[ "$(uci -q get bm_agent.main.native)" = 0 ]
[ -z "$(uci changes)" ]
sync
poweroff'''
    import shlex
    return '((sleep 2; /bin/sh -c '+shlex.quote(body)+') </dev/null >/dev/null 2>&1 &)'


def backup_stopped_image(spec, destination, *, proc_root=pathlib.Path('/proc')):
    """Copy a stopped image to a new private file, never overwrite the source."""
    root = vm_boot.validate(spec)
    if ((root/'work/qemu.pid').exists() and vm_boot.process(root, proc_root) is not None):
        raise ValueError('image backup requires the reference QEMU to have exited')
    source = root/'work/openwrt.img'
    destination = pathlib.Path(destination)
    if (not destination.is_absolute() or destination.resolve() != destination
            or not destination.is_relative_to(root/'recovery') or destination.exists()
            or not destination.parent.is_dir()):
        raise ValueError('image backup requires a new file in the private recovery directory')
    if vm_boot.image_openers(source, proc_root): raise ValueError('image still open before backup')
    disk = os.statvfs(destination.parent)
    if disk.f_bavail*disk.f_frsize < source.stat().st_size + 64*1024*1024:
        raise ValueError('insufficient free space for a verified image backup')
    before = vm_boot.file_hash(source)
    with source.open('rb') as src, destination.open('xb') as dst:
        os.fchmod(dst.fileno(), 0o600)
        shutil.copyfileobj(src, dst, length=1024*1024)
        dst.flush(); os.fsync(dst.fileno())
    after, copied = vm_boot.file_hash(source), vm_boot.file_hash(destination)
    vm_boot.validate(spec)
    if before != after or copied != before or vm_boot.image_openers(source, proc_root):
        raise ValueError('stopped image changed or its backup differs; retain both for inspection')
    return {'path': str(destination), 'sourceSha256': before, 'backupSha256': copied,
            'bytes': destination.stat().st_size, 'sourceUnchanged': True, 'noOpeners': True}


def restored_proof(before, after, *, mapping_policy=None):
    old, new = before['snapshot'], after['snapshot']
    boots = [state['boot'].strip() for state in [old, new]]
    if boots[0] == boots[1] or any(not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', b) for b in boots):
        raise ValueError('cold boot requires a different, readable guest boot ID')
    stable = ['config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers']
    for key in stable:
        if not old[key] or old[key] != new[key]: raise ValueError('cold boot changed '+key)
    context = strict_context() if mapping_policy is None else validate_context(mapping_policy)
    proof = kernel_transition(before, after, context, cross_outage=True)
    result = {'previousBootId': boots[0], 'guestBootId': boots[1], 'stableFields': stable, 'kernelProof': proof}
    if context['mode'] == 'configured':
        result.update(mappingPolicy=context, mappingPolicyWitness=copy.deepcopy(after['mappingPolicyWitness']))
    return result


def traffic_proof(before, after, *, mapping_policy=None):
    """Freeze a ready phase through its traffic; no outage remap is allowed."""
    context = strict_context() if mapping_policy is None else validate_context(mapping_policy)
    for key in ('boot', 'config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers'):
        if not before['snapshot'].get(key) or before['snapshot'][key] != after['snapshot'].get(key):
            raise ValueError('cold traffic changed/unread '+key)
    left, right = copy.deepcopy(before['inventory']), copy.deepcopy(after['inventory'])
    if len(left.get('sessions', [])) != len(right.get('sessions', [])):
        raise ValueError('cold traffic WAN count changed')
    for old, new in zip(left['sessions'], right['sessions']):
        # The API always publishes both rates as numbers. Traffic may change
        # them; missing/null/nonfinite telemetry is unread, never a zero rate.
        for key in ('rxBps','txBps'):
            for row in (old,new):
                value=row.get(key)
                valid=type(value) in (int,float) and value>=0
                if valid:
                    try:valid=math.isfinite(value)
                    except OverflowError:valid=False
                if not valid:
                    raise ValueError('cold traffic WAN rate unread/invalid: '+key)
                del row[key]
        if 'uptime' in old or 'uptime' in new:
            if (type(old.get('uptime')) is not int or type(new.get('uptime')) is not int
                    or old['uptime'] < 0 or new['uptime'] < old['uptime']):
                raise ValueError('cold traffic WAN uptime unread or decreased')
            del old['uptime']; del new['uptime']
    if left != right:
        raise ValueError('cold traffic ready mapping/identity changed')
    return kernel_transition(before, after, context, cross_outage=False)


def forwarding_proof(raw, ready, wire_pin):
    """Replay the existing source/token oracle against the frozen ready map."""
    reference_inventory(ready['inventory'])
    assignments = ready['inventory']['assignments']; count = len(assignments)
    if (not isinstance(raw, dict) or raw.get('complete') is not True
            or raw.get('vm') != 'bm-scale-s500' or raw.get('ssh') != '127.0.0.1:2222'
            or raw.get('guestBootId') != ready['snapshot']['boot'].strip()
            or raw.get('clients') != count or raw.get('errors') != []
            or raw.get('dhcpEvidence') != wire_pin
            or not isinstance(raw.get('results'), list) or len(raw['results']) != count
            or any(not isinstance(row, dict) or row.get('exit') != 0 for row in raw['results'])
            or not isinstance(raw.get('selected'), list) or len(raw['selected']) != count
            or not isinstance(raw.get('observed'), list) or len(raw['observed']) != 2*count):
        raise ValueError('cold forwarding scope/completion/current ACK differs')
    try:
        key = lambda row: tuple(row[field] for field in ('ip','mac','wan','wanIp','table'))
        if sorted(map(key, raw['selected'])) != sorted(map(key, assignments)):
            raise ValueError('cold forwarding differs from ready current mapping')
        expected = {}
        for row in raw['selected']:
            token = bytes.fromhex(row['token'])
            if len(token) != 24 or token[:4] != b'BMS5':
                raise ValueError('cold forwarding transaction token unread')
            for protocol in ('tcp','udp'):
                expected[(protocol, (token+protocol[0].encode()).hex())] = row
        if len(expected) != 2*count: raise ValueError('cold forwarding transaction tokens duplicate')
        verifier = runpy.run_path(str(pathlib.Path(__file__).with_name('transport-vm.py')))['verify_observations']
        verifier(raw['observed'], expected)
    except (KeyError, TypeError, IndexError) as error:
        raise ValueError('cold forwarding source/token records unread') from error
    return dict(clients=count, flows=2*count, currentMappingVerified=True, allFlowsVerified=True)


def baseline_proof(before, after):
    """Record a NEW baseline, never treat a failed network restart as restored.

    A normal cold boot discards volatile kernel rules. Only the observed
    duplicate main/default defaults may disappear here; every other rule and
    the full workload still pass the ordinary cold-boot oracle. Raw snapshots
    remain untouched. This helper never executes a kernel write.
    """
    defaults = ['0: from all lookup local', '32766: from all lookup main', '32767: from all lookup default']
    old, new = lines(before['snapshot']['rules']), lines(after['snapshot']['rules'])
    if [old.count(row) for row in defaults] != [1, 2, 2] or [new.count(row) for row in defaults] != [1, 1, 1]:
        raise ValueError('baseline transition requires exactly the recorded duplicate main/default rules')
    normalized, seen = [], set()
    for row in old:
        if row in defaults and row in seen: continue
        normalized.append(row); seen.add(row)
    comparison = copy.deepcopy(before)
    comparison['snapshot']['rules'] = '\n'.join(normalized)+'\n'
    proof = restored_proof(comparison, after)
    proof.update(baselineTransition=True, networkRecoveryAccepted=False,
                 discardedOnColdBoot=defaults[1:],
                 originalRulesSha256=hashlib.sha256(before['snapshot']['rules'].encode()).hexdigest(),
                 newRulesSha256=hashlib.sha256(after['snapshot']['rules'].encode()).hexdigest())
    return proof


def baseline_completed(report):
    if (report.get('case') != 'baseline-after-failed-network-restart'
            or report.get('requestedCycles') != 1 or report.get('baselineReady') is not True
            or report.get('networkRecoveryAccepted') is not False
            or report.get('restored') is not False or not report.get('priorFailure')):
        return False
    if not all(row.get('proof', {}).get('baselineTransition') is True
               and row.get('proof', {}).get('networkRecoveryAccepted') is False for row in report.get('cycles', [])):
        return False
    # Reuse the mechanical boot/backup/DHCP/forwarding requirements. This is
    # deliberately a separate completion verdict, not a cold-boot acceptance.
    return completed({**report, 'case': 'cold-boots', 'restored': True})


def completed(report):
    count, cycles = report.get('requestedCycles'), report.get('cycles', [])
    if (report.get('case', 'cold-boots') != 'cold-boots'
            or type(count) is not int or not 1 <= count <= 3 or len(cycles) != count
            or report.get('restored') is not True or report.get('inputsUnchanged') is not True
            or any(report.get(key) for key in ['error', 'recoveryError', 'provenanceError', 'watchdogError', 'watchdogRecoveryPending'])):
        return False
    context = strict_context()
    try:
        if report.get('mappingPolicyMode') == 'configured' or 'mappingPolicy' in report:
            context = validate_context(report.get('mappingPolicy'))
            if context['mode'] != 'configured': return False
            validate_witness(report.get('mappingPolicyWitness'), context)
        elif 'mappingPolicyWitness' in report:
            return False
    except (ValueError, TypeError, KeyError):
        return False
    # Historical reports retain their mechanical completion domain. Every new
    # producer declares this contract; malformed presence never becomes legacy.
    if 'trafficClosureVersion' in report:
        if type(report['trafficClosureVersion']) is not int or report['trafficClosureVersion'] != 1:
            return False
        try:
            wan, lan = report['requestedLoad']['wan'], report['requestedLoad']['lan']
            for child in report['children']:
                for key in ('readyState','state','stickyRaw','bootRaw'):
                    pin = child[key]
                    if (not isinstance(pin,dict) or set(pin) != {'path','sha256'}
                            or not isinstance(pin['path'],str) or not pin['path']
                            or not re.fullmatch(r'[0-9a-f]{64}',pin['sha256'])): return False
                proof = child['trafficProof']; sticky = child['stickyProof']; flows = child['forwardingProof']
                if (proof.get('wanCount') != wan or proof.get('lanCount') != lan
                        or proof.get('remapAllowed') is not False or proof.get('movedClients') != []
                        or sticky.get('activeChoices') != lan or sticky.get('allActiveClientsPersisted') is not True
                        or flows != dict(clients=lan,flows=2*lan,currentMappingVerified=True,allFlowsVerified=True)):
                    return False
            if report.get('initialState') != report['children'][0]['state']: return False
            if any(not row.get('finalState') for row in cycles): return False
        except (ValueError, TypeError, KeyError, IndexError): return False
    elif any(isinstance(child,dict) and any(key in child for key in ('stickyRaw','bootRaw','forwardingProof'))
             for child in report.get('children',[])):
        return False
    for row in cycles:
        proof = row.get('proof', {})
        if (row.get('complete') is not True or row.get('poweredOff') is not True or row.get('newQemu') is not True
                or row.get('dhcpRenewed') != report.get('requestedLoad', {}).get('lan')
                or row.get('backup', {}).get('sourceUnchanged') is not True
                or row.get('backup', {}).get('noOpeners') is not True
                or proof.get('kernelProof', {}).get('wanCount') != report.get('requestedLoad', {}).get('wan')
                or proof.get('kernelProof', {}).get('lanCount') != report.get('requestedLoad', {}).get('lan')
                or proof.get('previousBootId') == proof.get('guestBootId')
                or row.get('watchdogFired') is not False or row.get('watchdogExited') is not True):
            return False
        if context['mode'] == 'configured':
            try:
                if proof.get('mappingPolicy') != context: return False
                validate_witness(proof.get('mappingPolicyWitness'), context)
            except (ValueError, TypeError, KeyError): return False
    if context['mode'] == 'configured':
        for child in report.get('children', []):
            try:
                if (child.get('mappingPolicy') != context or not child.get('readyState') or not child.get('state')
                        or child.get('trafficProof', {}).get('remapAllowed') is not False
                        or child['trafficProof'].get('movedClients') != []
                        or child['trafficProof'].get('wanCount') != 500 or child['trafficProof'].get('lanCount') != 1000):
                    return False
                validate_witness(child.get('mappingPolicyWitness'), context)
            except (ValueError, TypeError, KeyError): return False
    return ([child.get('label') for child in report.get('children', [])]
            == ['forwarding-before']+['forwarding-cycle-'+str(i) for i in range(1, count+1)]
            and all(child.get('complete') is True for child in report['children']))
