"""Read-only, current per-instance DHCP persistence brackets for multi/mixed.

Direct clients use the existing exact manual-binding and kernel oracle. They
have no WANbind sticky timestamp and are never counted as persisted clients.
"""
import copy
import hashlib
import json
import math
import re
import time
from collections import Counter

from decision_session import bounded_command
from elapsed_clock import clock_name, now
from host_underlay import MAX_READ, MAX_STDERR, decode, read_file
from load_topology import topology
from network_recovery import lines, link_rows, vlan_rows
from rig_runner import source_hashes
from topology_switch import PACKAGES

CONFIG_PATHS = ['/etc/config/'+name for name in sorted(PACKAGES)]
CONFIG_READ = ' && '.join('test ! -L '+path+' && test -f '+path for path in CONFIG_PATHS)+\
    ' && sha256sum '+' '.join(CONFIG_PATHS)


def exact(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False, separators=(',', ':')) == json.dumps(
        right, sort_keys=True, allow_nan=False, separators=(',', ':'))


def publication_status(plan, state, caches):
    """Setup-only matching subset; no pending observation is a sticky proof."""
    from topology_state import inventory_proof, kernel_proof
    if plan != topology(plan.get('variant')) or plan['variant'] not in ('multi', 'mixed'):
        raise ValueError('publication readiness requires exact multi/mixed topology')
    selected = inventory_proof(plan, state['infos'], state['sessions'], state['assignments'],
        state['bindings'], state['ordinary'], state['clients'])
    if not exact(selected, state['clients']) or not exact(
            kernel_proof(plan, state['sessions'], selected, state['state']), state['kernel']):
        raise ValueError('publication readiness current inventory/kernel differs')
    instances = {lan['instance']: lan for lan in plan['lans'] if lan['dhcpClients']}
    if not isinstance(caches, dict) or set(caches) != set(instances):
        raise ValueError('publication readiness cache instance set differs')
    counts = {}; missing_total = 0
    for name, lan in instances.items():
        raw = caches[name]
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_READ:
            raise ValueError('publication readiness cache unread or exceeds bound: '+name)
        saved = decode(raw)
        if (not isinstance(saved, dict) or set(saved) != {'schema', 'sticky', 'assignedAt', 'held'}
                or type(saved['schema']) is not int or saved['schema'] != 1
                or any(not isinstance(saved[k], dict) for k in ('sticky', 'assignedAt', 'held'))):
            raise ValueError('publication readiness cache schema unread: '+name)
        rows = state['assignments'][name]
        by_mac = {row['mac']: row for row in rows}
        expected = {client['mac'] for client in lan['clients'] if client['method'] == 'dhcp'}
        keys = set(saved['sticky'])
        if (len(rows) != lan['dhcpClients'] or len(by_mac) != len(rows) or set(by_mac) != expected
                or keys != set(saved['assignedAt']) or not keys <= expected or saved['held']):
            raise ValueError('publication readiness cohort/holds differ: '+name)
        for mac, row in by_mac.items():
            if type(row.get('assignedAt')) is not int or row['assignedAt'] <= 0:
                raise ValueError('publication readiness current timestamp unread: '+mac)
            if mac in keys and (type(saved['sticky'][mac]) is not str
                    or type(saved['assignedAt'][mac]) is not int or saved['assignedAt'][mac] <= 0
                    or saved['sticky'][mac] != row['wan'] or saved['assignedAt'][mac] != row['assignedAt']):
                raise ValueError('publication readiness current choice/time differs: '+mac)
        missing = sorted(expected-keys); missing_total += len(missing)
        counts[name] = dict(expected=len(expected), stored=len(keys), missing=missing)
    ready = missing_total == 0
    status = dict(ready=ready, pending=not ready, missingClients=missing_total, instances=counts)
    if ready: status['proof'] = current_choices(plan, state, caches)
    return status


def await_publication(reader, baseline, deadline, guard):
    """Read-only setup readiness inside the caller's remaining preparation timer.

    The caller supplies the original 180-second monotonic deadline and wraps
    this call in its existing in-process timer. Mandatory capture is separate.
    """
    if (reader.verify_sticky is not False or reader.sticky_witnesses or not callable(guard)
            or type(deadline) not in (int, float) or not math.isfinite(deadline)):
        raise ValueError('explicit setup-only publication readiness required')
    vm, plan = reader.vm, reader.plan
    if plan != topology(plan.get('variant')) or plan['variant'] not in ('multi', 'mixed'):
        raise ValueError('publication readiness requires exact multi/mixed topology')
    first = time.monotonic()
    if type(first) not in (int, float) or not math.isfinite(first) or not 0 < deadline-first <= 180:
        raise ValueError('positive remaining original preparation deadline required')
    if 'topologyPublicationReadiness' in vm.report:
        raise ValueError('publication readiness already attempted')
    row = dict(phase='setup', complete=False, ready=False, functionalCredit=False,
        performanceCredit=False, deadline=deadline, attempts=[], checkpoints=[],
        scope='bounded preparation observations; mandatory sticky proof remains separate')
    vm.report['topologyPublicationReadiness'] = row
    last_mono, last_raw, clock = first, None, clock_name()
    initial_config = None; previous_keys = {}; pins = []

    def checkpoint(label):
        nonlocal last_mono, last_raw
        mono, raw = time.monotonic(), now()
        if (clock_name() != clock or any(type(value) not in (int, float) or not math.isfinite(value)
                for value in (mono, raw)) or mono < last_mono or last_raw is not None and raw < last_raw):
            raise ValueError('publication readiness elapsed clock changed or unread')
        last_mono, last_raw = mono, raw
        remaining = deadline-mono
        row['checkpoints'].append(dict(label=label, clock=clock, elapsed=raw,
            adjustedMonotonic=mono, remainingSeconds=remaining))
        if remaining <= 0: raise TimeoutError('publication readiness preparation deadline')
        return remaining

    def fence(label):
        checkpoint(label+'-before'); guard(label); checkpoint(label+'-after')

    def publish(label):
        checkpoint(label+'-save-before'); vm.save(); checkpoint(label+'-save-after')

    def state_read(label, attempt):
        fence(label+'-before-state')
        state = reader._read(label)
        checkpoint(label+'-after-state')
        body, pin = read_file(vm.out/(label+'-state.json'), MAX_READ)
        if not exact(decode(body), state): raise ValueError('publication readiness state artifact differs')
        pins.append(pin); attempt.setdefault('statePins', []).append(pin)
        same_phase(plan, baseline, state); fence(label+'-after-state')
        return state

    def command(label, script, cap, attempt):
        fence(label+'-before-command')
        record = attempt.setdefault('commands', {}).setdefault(label, {})
        raw = bounded_command([*vm.ssh, script], timeout=min(20, checkpoint(label+'-spawn')),
            stdout_cap=cap, stderr_cap=MAX_STDERR, record=record,
            on_record=lambda unused: publish(label), out_dir=vm.out, label=label)
        checkpoint(label+'-after-command')
        if raw['stderr'] or record.get('cleanup', {}).get('stopped') is not True:
            raise ValueError('publication readiness command stderr/cleanup incomplete')
        for key, maximum in (('stdout', cap), ('stderr', MAX_STDERR)):
            body, pin = read_file(record[key]['path'], maximum)
            if (body != raw[key] or record[key].get('truncated') is not False
                    or any(pin[k] != record[key][k] for k in ('path', 'bytes', 'sha256'))):
                raise ValueError('publication readiness command artifact differs')
            pins.append(pin); attempt.setdefault('retainedPins', []).append(pin)
            checkpoint(label+'-'+key+'-retained')
        fence(label+'-after-command')
        return raw['stdout']

    try:
        fence('publication-setup-opening'); publish('publication-opening')
        for index in range(37):
            prefix='topology-publication-'+str(index)
            attempt=dict(index=index, ready=False); row['attempts'].append(attempt)
            config=command(prefix+'-config-before', CONFIG_READ, 2048, attempt)
            lines=config.decode().splitlines()
            if (len(lines) != len(CONFIG_PATHS) or any(not re.fullmatch(
                    '[0-9a-f]{64}  '+re.escape(path), line) for path, line in zip(CONFIG_PATHS, lines))):
                raise ValueError('publication readiness exact configurations unread')
            if initial_config is not None and config != initial_config:
                raise ValueError('publication readiness configuration changed')
            initial_config=config
            opening=state_read(prefix+'-opening', attempt)
            caches={}
            for lan in plan['lans']:
                name=lan['instance']
                if not lan['dhcpClients']: continue
                path='/etc/bm/state/wanbind-'+name+'.json'
                caches[name]=command(prefix+'-'+name,
                    'test ! -L '+path+' && test -f '+path+' && cat '+path, MAX_READ, attempt)
            status=publication_status(plan, opening, caches)
            closing=state_read(prefix+'-closing', attempt)
            same_phase(plan, opening, closing)
            if command(prefix+'-config-after', CONFIG_READ, 2048, attempt) != config:
                raise ValueError('publication readiness configuration changed')
            for name, item in status['instances'].items():
                keys=set(decode(caches[name])['sticky'])
                if not previous_keys.get(name, set()) <= keys:
                    raise ValueError('publication readiness persisted cohort regressed: '+name)
                previous_keys[name]=keys
            attempt.update(status); fence(prefix+'-closing'); publish(prefix)
            if status['ready']:
                for pin in pins:
                    checkpoint('publication-retained-before')
                    if read_file(pin['path'], MAX_READ)[1] != pin:
                        raise ValueError('publication readiness retained artifact changed')
                    checkpoint('publication-retained-after')
                fence('publication-setup-closing')
                row.update(complete=True, ready=True, retainedPins=pins)
                publish('publication-ready')
                for pin in pins:
                    checkpoint('publication-published-retained-before')
                    if read_file(pin['path'], MAX_READ)[1] != pin:
                        raise ValueError('publication readiness retained artifact changed after save')
                    checkpoint('publication-published-retained-after')
                fence('publication-setup-published'); return closing
            # Wait only after a proved matching subset, with no ready credit.
            delay=min(5, checkpoint(prefix+'-pending'))
            fence(prefix+'-pending-wait'); time.sleep(delay); checkpoint(prefix+'-after-wait')
        raise TimeoutError('publication readiness preparation attempt bound')
    except (Exception, KeyboardInterrupt) as error:
        row.update(complete=False, ready=False, error=type(error).__name__+': '+str(error))
        try: vm.save()
        except Exception as save_error:
            row['publicationError']=type(save_error).__name__+': '+str(save_error)
            error.add_note('publication readiness evidence save failed: '+str(save_error))
        raise


def current_choices(plan, state, caches):
    """Validate all exact DHCP IP/MAC/WAN/time tuples, including the last row."""
    from topology_state import inventory_proof, kernel_proof
    if plan != topology(plan.get('variant')) or plan['variant'] not in ('multi', 'mixed'):
        raise ValueError('sticky proof requires exact multi/mixed topology')
    selected = inventory_proof(plan, state['infos'], state['sessions'], state['assignments'],
        state['bindings'], state['ordinary'], state['clients'])
    if not exact(selected, state['clients']): raise ValueError('topology sticky selected clients differ')
    kernel = kernel_proof(plan, state['sessions'], selected, state['state'])
    if not exact(kernel, state['kernel']): raise ValueError('topology sticky stored kernel differs')
    instances = {lan['instance']: lan for lan in plan['lans'] if lan['dhcpClients']}
    if not isinstance(caches, dict) or set(caches) != set(instances):
        raise ValueError('topology sticky cache instance set differs')
    by_mac = {row['mac']: row for row in selected}
    proofs = {}
    for name, lan in instances.items():
        raw = caches[name]
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_READ:
            raise ValueError('topology sticky bytes unread or exceed bound: '+name)
        saved = decode(raw)
        if (not isinstance(saved, dict) or set(saved) != {'schema', 'sticky', 'assignedAt', 'held'}
                or type(saved['schema']) is not int or saved['schema'] != 1
                or any(not isinstance(saved[k], dict) for k in ('sticky', 'assignedAt', 'held'))):
            raise ValueError('topology sticky schema unread: '+name)
        rows = state['assignments'][name]
        macs = {client['mac'] for client in lan['clients'] if client['method'] == 'dhcp'}
        if (len(rows) != lan['dhcpClients'] or {row.get('mac') for row in rows} != macs
                or len(macs) != len(rows) or set(saved['sticky']) != macs
                or set(saved['assignedAt']) != macs or saved['held']):
            raise ValueError('topology sticky cohort/holds differ: '+name)
        cohort = []
        for row in rows:
            mac = row['mac']; selected_row = by_mac[mac]
            if (any(row.get(k) != selected_row.get(k) for k in ('ip', 'wan', 'wanIp', 'table', 'pref'))
                    or selected_row['method'] != 'dhcp' or selected_row['lan'] != lan['name']
                    or type(row.get('assignedAt')) is not int or row['assignedAt'] <= 0
                    or type(saved['assignedAt'][mac]) is not int or saved['assignedAt'][mac] <= 0
                    or saved['assignedAt'][mac] != row['assignedAt'] or saved['sticky'][mac] != row['wan']):
                raise ValueError('topology sticky current choice/time differs: '+mac)
            cohort.append(tuple(row[k] for k in ('ip', 'mac', 'wan', 'assignedAt')))
        proofs[name] = dict(clients=len(rows), assignedAtMatches=len(rows),
            cohortSha256=hashlib.sha256(json.dumps(sorted(cohort), separators=(',', ':')).encode()).hexdigest())
    return dict(complete=True, wan=plan['expected']['wan'], lan=len(selected),
        persistedDhcp=sum(p['clients'] for p in proofs.values()),
        manualDirect=sum(row['method'] == 'static' for row in selected), instances=proofs,
        kernel=kernel, scope='DHCP persisted tuples; direct clients exact existing manual binding/config/kernel proof')


def same_phase(plan, before, after):
    """All semantic state stays exact; only typed age/rate telemetry may advance."""
    from topology_state import inventory_proof, kernel_proof
    for state in (before, after):
        selected = inventory_proof(plan, state['infos'], state['sessions'], state['assignments'],
            state['bindings'], state['ordinary'], state['clients'])
        if not exact(selected, state['clients']): raise ValueError('topology sticky selected clients differ')
        proof = kernel_proof(plan, state['sessions'], state['clients'], state['state'])
        if not exact(proof, state['kernel']): raise ValueError('topology sticky kernel artifact differs')
    for key in ('boot', 'clients', 'assignments', 'bindings', 'kernel'):
        if not exact(before[key], after[key]): raise ValueError('topology sticky same-phase '+key+' changed')
    ordinary_stable(before['ordinary'], after['ordinary'])
    left, right = copy.deepcopy(before['sessions']), copy.deepcopy(after['sessions'])
    if len(left) != len(right): raise ValueError('topology sticky session count changed')
    for old, new in zip(left, right):
        for row in (old, new):
            if (not isinstance(row.get('mac'), str) or (row['mac'] != '' and not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', row['mac']))
                    or type(row.get('uptime')) is not int or row['uptime'] < 0):
                raise ValueError('topology sticky session MAC/age unread')
        for key in ('rxBps', 'txBps'):
            for row in (old, new):
                rate = row.get(key)
                valid = type(rate) in (int, float) and rate >= 0
                if valid:
                    try: valid = math.isfinite(rate)
                    except OverflowError: valid = False
                if not valid: raise ValueError('topology sticky session telemetry unread: '+key)
                del row[key]
        if 'uptime' in old or 'uptime' in new:
            if (type(old.get('uptime')) is not int or type(new.get('uptime')) is not int
                    or old['uptime'] < 0 or new['uptime'] < old['uptime']):
                raise ValueError('topology sticky session age decreased or unread')
            del old['uptime']; del new['uptime']
    if not exact(left, right): raise ValueError('topology sticky session identity/generation changed')
    # Full rules/routes and device generations, including the non-owned scope.
    if (Counter(lines(before['state']['rules'])) != Counter(lines(after['state']['rules']))
            or before['kernel']['nonOwnedRules'] != after['kernel']['nonOwnedRules']
            or Counter(lines(before['state']['routes'])) != Counter(lines(after['state']['routes']))
            or not exact(link_rows(before['state']['links']), link_rows(after['state']['links']))
            or not exact(vlan_rows(before['state']['vlans']), vlan_rows(after['state']['vlans']))):
        raise ValueError('topology sticky full kernel/foreign scope changed')
    return dict(complete=True, sameBoot=True, sameMapping=True, foreignPreserved=True)


def ordinary_stable(before, after):
    """Ordinary WAN age can advance; every other observed field stays exact."""
    if not isinstance(before, dict) or not isinstance(after, dict) or set(before) != set(after):
        raise ValueError('topology sticky ordinary WAN set changed or unread')
    for name in before:
        old, new = copy.deepcopy(before[name]), copy.deepcopy(after[name])
        if (not isinstance(old, dict) or not isinstance(new, dict)
                or type(old.get('uptime')) is not int or type(new.get('uptime')) is not int
                or old['uptime'] < 0 or new['uptime'] < old['uptime']):
            raise ValueError('topology sticky ordinary WAN age decreased or unread: '+name)
        del old['uptime']; del new['uptime']
        if not exact(old, new):
            raise ValueError('topology sticky ordinary WAN identity/state changed: '+name)
    return True


def retained_complete(reader, labels=None):
    """Final retained-artifact/source fence; no imported report grants readiness."""
    rows = reader.sticky_witnesses
    if not rows or any(row.get('complete') is not True for row in rows):
        raise ValueError('topology sticky witnesses missing or incomplete')
    actual = [row.get('label') for row in rows]
    if len(actual) != len(set(actual)) or labels is not None and actual != list(labels):
        raise ValueError('topology sticky required state boundaries differ')
    for row in rows:
        if row['toolHashes'] != source_hashes(): raise ValueError('topology sticky source changed')
        for pin in row['retainedPins']:
            if read_file(pin['path'], MAX_READ)[1] != pin:
                raise ValueError('topology sticky retained artifact changed')
    return True


def capture(reader, label):
    """Sequential bounded config/state/cache/state/hash/config bracket, no retry."""
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,60}', label): raise ValueError('safe topology sticky label required')
    vm, plan = reader.vm, reader.plan
    row = dict(label=label, complete=False, beganElapsed=now(), toolHashes=source_hashes(),
        cacheReads={}, closingHashReads={}, boundaryReads={}, retainedPins=[], scope='sequential current brackets, not simultaneous snapshot')
    reader.sticky_witnesses.append(row)
    vm.report.setdefault('topologyStickyWitnesses', []).append(row)

    def guard(phase):
        reader.sticky_guard(label+'-sticky-'+phase)
        if row['toolHashes'] != source_hashes(): raise ValueError('topology sticky source changed')

    def state_pin(name, state):
        body, pin = read_file(vm.out/(name+'-state.json'), MAX_READ)
        if not exact(decode(body), state): raise ValueError('topology sticky state artifact differs')
        row['retainedPins'].append(pin)
        return pin

    def read_command(name, script, cap, records):
        guard(name+'-before')
        record = records.setdefault(name, {})
        raw = bounded_command([*vm.ssh, script], timeout=20,
            stdout_cap=cap, stderr_cap=MAX_STDERR,
            record=record, on_record=lambda unused: vm.save(), out_dir=vm.out,
            label=label+'-sticky-'+name)
        if raw['stderr'] or record.get('cleanup', {}).get('stopped') is not True:
            raise ValueError('topology sticky command stderr/cleanup incomplete')
        for key, limit in (('stdout', cap), ('stderr', MAX_STDERR)):
            body, pin = read_file(record[key]['path'], limit)
            if (body != raw[key] or record[key].get('truncated') is not False
                    or any(pin[k] != record[key][k] for k in ('path', 'bytes', 'sha256'))):
                raise ValueError('topology sticky command artifact differs')
            row['retainedPins'].append(pin)
        guard(name+'-after')
        return raw['stdout']

    def command(name, path, hashing=False):
        return read_command(name+('-hash' if hashing else ''),
            'test ! -L '+path+' && test -f '+path+' && '+('sha256sum ' if hashing else 'cat ')+path,
            1024 if hashing else MAX_READ, row['closingHashReads'] if hashing else row['cacheReads'])

    try:
        vm.save(); guard('before')
        config = read_command('config-before', CONFIG_READ, 2048, row['boundaryReads'])
        config_rows = config.decode().splitlines()
        if (len(config_rows) != len(CONFIG_PATHS) or any(
                not re.fullmatch('[0-9a-f]{64}  '+re.escape(path), line)
                for path, line in zip(CONFIG_PATHS, config_rows))):
            raise ValueError('topology sticky exact six configurations unread')
        opening_label = label+'-sticky-opening'
        before = reader._read(opening_label); row['openingState'] = state_pin(opening_label, before)
        guard('opening')
        paths = {lan['instance']: '/etc/bm/state/wanbind-'+lan['instance']+'.json'
                 for lan in plan['lans'] if lan['dhcpClients']}
        caches = {name: command(name, path) for name, path in paths.items()}
        proof = current_choices(plan, before, caches)
        after = reader._read(label); row['closingState'] = state_pin(label, after)
        guard('closing')
        transition = same_phase(plan, before, after)
        if not exact(proof, current_choices(plan, after, caches)):
            raise ValueError('topology sticky closing cohort differs')
        for name, path in paths.items():
            if command(name, path, True) != (hashlib.sha256(caches[name]).hexdigest()+'  '+path+'\n').encode():
                raise ValueError('topology sticky cache changed or closing hash unread: '+name)
        if read_command('config-after', CONFIG_READ, 2048, row['boundaryReads']) != config:
            raise ValueError('topology sticky configuration changed')
        boot = read_command('boot-after', 'cat /proc/sys/kernel/random/boot_id', 128, row['boundaryReads'])
        if boot.decode().strip() != after['boot']:
            raise ValueError('topology sticky boot changed at closing boundary')
        row['configSha256'] = hashlib.sha256(config).hexdigest()
        guard('final')
        for pin in row['retainedPins']:
            if read_file(pin['path'], MAX_READ)[1] != pin: raise ValueError('topology sticky retained artifact changed')
        row.update(complete=True, proof=proof, transition=transition, finishedElapsed=now())
        vm.save()
        return after
    except (Exception, KeyboardInterrupt) as error:
        row.update(complete=False, error=type(error).__name__+': '+str(error))
        try: vm.save()
        except Exception as save_error:
            row['publicationError'] = type(save_error).__name__+': '+str(save_error)
            error.add_note('topology sticky publication failed: '+str(save_error))
        raise
