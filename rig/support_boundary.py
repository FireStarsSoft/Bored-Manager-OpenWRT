"""One reversible extra WAN/static client at the router-wide support boundary."""
import datetime as dt
import hashlib
import json
import math
import re
import stat
import time
from collections import Counter


POOL = dict(id='rig_boundary', prefix='rxb', mode='multi', carrier='eth2',
            carrier_mode='direct', mac_mode='inherit', username='rig', password='rigpass',
            table_base=15000, zone='bmwanpool', members=[{'vlan': 1}])
BINDING = dict(id='rig_boundary_client', name='Boundary static client 1001', enabled=True,
               ip='10.10.7.250', wan='rxb1', lan='lan', when_down='hold', pref=19999, table=15001)
CLIENT = dict(mac='02:42:39:00:03:e9', ip='10.10.7.250')

# Only the pinned reference workload's management/LAN interfaces are observed.
# Each short serial command is acknowledged separately; these reads are not
# simultaneous and never render or apply a firewall ruleset.
APPLIED_READS = {
    'clock-start': 'clock',
    'input': 'input',
    'lan': 'management-status',
    'wan': 'management-status',
    'management': 'management',
    'clock-end': 'clock',
}
APPLIED_LIMITS = dict(commands=6, commandSeconds=15, consoleBytes=128*1024, payloadBytes=64*1024)
APPLIED_PHASES = ['before', 'settled', 'failure', 'restored']


def applied_command(name, console_command):
    if name not in APPLIED_READS: raise ValueError('unknown applied firewall read')
    command = console_command([APPLIED_READS[name]])
    # Reuse the fixed diagnostic command/marker builder. These exact, checked
    # substitutions add LAN status, numeric UTC time and component exit
    # propagation; changes to its source are refused rather than guessed.
    if name.startswith('clock-'): old, new = 'date -u; cat', 'date -u +%s && cat'
    elif name == 'input': old, new = 'nft list chain inet fw4 input', 'nft -s list chain inet fw4 input'
    elif name == 'lan': old, new = 'network.interface.wan status', 'network.interface.lan status'
    elif name == 'management':
        old, new = ('ip -4 addr show dev eth0; ip -4 addr show dev eth1; ip -4 route show table main',
                    'ip -4 addr show dev eth1 && ip -4 route show table main')
    else: return command
    if command.count(old) != 1: raise ValueError('existing console diagnostic command differs')
    return command.replace(old,new,1)


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value: raise ValueError('duplicate status field')
        value[key] = item
    return value


def applied_summary(blocks, expected_boot, input_branches):
    """Summarize acknowledged raw commands; printed fw4 input is never used."""
    summary = dict(read=False, healthy=False, sameBoot=None, uptimeOrdered=None,
        clocks={}, network={}, input=dict(read=False, counts=None), errors=[])
    readable = {}
    for name in APPLIED_READS:
        block = blocks.get(name)
        if not isinstance(block, dict) or block.get('captureError') or block.get('exit') != 0:
            summary['errors'].append(name+': command was not successfully captured')
            continue
        raw = block.get('raw')
        if not isinstance(raw, str) or len(raw.encode()) > APPLIED_LIMITS['payloadBytes']:
            summary['errors'].append(name+': payload unread or over limit')
            continue
        readable[name] = raw
    for name in ['clock-start', 'clock-end']:
        try:
            lines = readable[name].strip().splitlines()
            uptime = lines[1].split()
            if (len(lines) != 3 or not re.fullmatch(r'[1-9][0-9]{0,11}', lines[0])
                    or len(uptime) != 2 or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', lines[2])):
                raise ValueError('invalid clock bracket')
            values = [float(item) for item in uptime]
            if any(not math.isfinite(item) or item < 0 for item in values): raise ValueError('invalid uptime')
            summary['clocks'][name] = dict(wallEpochSeconds=int(lines[0]),
                procUptimeSeconds=values[0], bootId=lines[2])
        except (KeyError, ValueError, IndexError):
            summary['errors'].append(name+': clock bracket unread')
    if len(summary['clocks']) == 2:
        start, end = summary['clocks']['clock-start'], summary['clocks']['clock-end']
        summary['sameBoot'] = start['bootId'] == end['bootId'] == expected_boot
        summary['uptimeOrdered'] = end['procUptimeSeconds'] >= start['procUptimeSeconds']
        if not summary['sameBoot']: summary['errors'].append('guest boot differs from the reference')
        if not summary['uptimeOrdered']: summary['errors'].append('guest uptime bracket reversed')
    for name, device in [('lan', 'br-lan'), ('wan', 'eth1')]:
        try:
            value = json.loads(readable[name], object_pairs_hook=_unique_object)
            if (not isinstance(value, dict) or type(value.get('up')) is not bool
                    or any(value.get(key) is not None and not isinstance(value[key], str) for key in ['device','l3_device'])
                    or any(value.get(key) is not None and type(value[key]) is not bool for key in ['pending','available'])):
                raise ValueError('invalid network status')
            summary['network'][name] = dict(read=True, **{key:value.get(key)
                for key in ['up', 'pending', 'available', 'device', 'l3_device']})
            summary['network'][name]['expectedDevice'] = device
        except (KeyError, ValueError, RecursionError):
            summary['network'][name] = dict(read=False, up=None, device=None, l3_device=None, expectedDevice=device)
            summary['errors'].append(name+': network status unread')
    if 'input' in readable:
        parsed = input_branches(readable['input'])
        if parsed.get('read') is True:
            counts = {name:sum(bool(re.match(r'^iifname "'+re.escape(device)+r'" jump input_'+name+r'(?:\s|$)', line))
                for line in parsed['lines']) for name, device in [('lan','br-lan'), ('wan','eth1')]}
            summary['input'] = dict(read=True, counts=counts, branches=parsed['lines'])
        else: summary['errors'].append('input: applied chain unread')
    summary['managementRead'] = bool(readable.get('management', '').strip())
    if not summary['managementRead']: summary['errors'].append('management: address/route evidence unread')
    summary['read'] = not summary['errors'] and len(readable) == len(APPLIED_READS)
    summary['healthy'] = (summary['read'] and summary['input']['read']
        and summary['input']['counts'] == dict(lan=1, wan=1)
        and all(row['up'] is True and row['device'] == row['expectedDevice']
                and row['l3_device'] == row['expectedDevice'] for row in summary['network'].values()))
    return summary


def observe_applied(vm, phase, expected_boot, console_command, console_results, input_branches, require_healthy=True):
    """The caller owns the target lock. Keep partial failures before raising."""
    if phase not in APPLIED_PHASES: raise ValueError('unknown applied firewall phase')
    observations = vm.report.setdefault('appliedFirewall', dict(schema=1, limits=APPLIED_LIMITS.copy(),
        scope='sequential applied input and reference management observations; brackets are not simultaneous', observations={}))
    if phase in observations['observations']: raise ValueError('duplicate applied firewall phase')
    sample = dict(startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), hostMonotonicStart=time.monotonic(),
        expectedBootId=expected_boot, commands={}, complete=False)
    observations['observations'][phase] = sample
    blocks = {}; interrupted = None
    vm.save()
    for name in APPLIED_READS:
        label = 'applied-'+phase+'-'+name
        path = vm.out/(label+'.console')
        entry = dict(file=path.name, startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
            hostMonotonicStart=time.monotonic(), exit=None, sha256=None, bytes=None)
        sample['commands'][name] = entry
        try:
            vm.console(applied_command(name,console_command), label, seconds=APPLIED_LIMITS['commandSeconds'],
                max_bytes=APPLIED_LIMITS['consoleBytes'])
        except (Exception, KeyboardInterrupt) as error:
            entry['captureError'] = type(error).__name__+': '+str(error)
            if getattr(error,'capture_limit_exceeded',False): entry['truncated'] = True
            if isinstance(error, KeyboardInterrupt): interrupted = error
        try:
            info = path.lstat(); entry['bytes'] = info.st_size
            if not stat.S_ISREG(info.st_mode) or info.st_size > APPLIED_LIMITS['consoleBytes']:
                raise ValueError('console artifact is not a bounded regular file')
            with path.open('rb') as stream: body = stream.read(APPLIED_LIMITS['consoleBytes']+1)
            if len(body) > APPLIED_LIMITS['consoleBytes']: raise ValueError('console artifact grew over limit')
            entry['sha256'] = hashlib.sha256(body).hexdigest()
            marker = APPLIED_READS[name]
            block = console_results(body.decode(), [marker])[marker]
            entry['exit'] = block['exit']; blocks[name] = {**block, **({'captureError':entry['captureError']} if 'captureError' in entry else {})}
        except (Exception, KeyboardInterrupt) as error:
            entry.setdefault('captureError', type(error).__name__+': '+str(error))
            if isinstance(error, KeyboardInterrupt): interrupted = error
        entry.update(finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(), hostMonotonicEnd=time.monotonic())
        vm.save()
        if interrupted is not None: break
    sample.update(summary=applied_summary(blocks, expected_boot, input_branches),
        finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(), hostMonotonicEnd=time.monotonic())
    sample['complete'] = len(sample['commands']) == len(APPLIED_READS) and sample['summary']['read']
    vm.save()
    if interrupted is not None: raise interrupted
    if require_healthy: vm.check('applied firewall '+phase+' has readable reference LAN/WAN branches', sample['summary']['healthy'])
    return sample


def applied_proved(report):
    value = report.get('appliedFirewall')
    if not isinstance(value, dict) or type(value.get('schema')) is not int or value['schema'] != 1: return False
    observations = value.get('observations')
    if not isinstance(observations, dict): return False
    return all(isinstance(observations.get(phase), dict) and observations[phase].get('complete') is True
        and isinstance(observations[phase].get('summary'), dict) and observations[phase]['summary'].get('healthy') is True
        for phase in ['before', 'settled', 'restored'])


def fixture(mode):
    if mode not in ['direct', 'vlan']: raise ValueError('unknown boundary carrier mode')
    slot = 1 if mode == 'direct' else 601
    return ({**POOL, 'carrier_mode': mode, 'members': [{'vlan': slot}]},
            {**BINDING, 'wan': 'rxb'+str(slot), 'table': POOL['table_base']+slot})


def accepted_warning(reply):
    if (reply.get('ok') is not True or not isinstance(reply.get('findings'), list)
            or not any(one.get('level') == 'warning' and one.get('label') == 'support'
                       for one in reply['findings'])
            or any(one.get('level') == 'error' for one in reply['findings'])):
        raise ValueError('support boundary must be accepted with an explicit warning')


def reconnect_scope(allow, spec, maintenance):
    if type(allow) is not bool or (allow and (spec.get('carrier_mode') != 'direct'
            or spec.get('mac_mode') != 'inherit' or maintenance is not True)):
        raise ValueError('reference reconnect requires explicit direct/inherit maintenance')


def unchanged_reference(before, sessions, assignments, *, allow_reconnect=False):
    """The one added WAN cannot silently redistribute any existing client."""
    if type(allow_reconnect) is not bool:
        raise ValueError('unknown reference reconnect policy')
    if allow_reconnect:
        import ipaddress
        from reconnect_proof import mappings
        if len(before['sessions']) != 500 or len(before['assignments']) != 1000:
            raise ValueError('reference reconnect requires exact 500 WAN/1000 client baseline')
        fields = ['section','pool','device','vlan','mac','table']
        old = {row['section']: tuple(row.get(k) for k in fields) for row in before['sessions']}
        rows = {row['section']: tuple(row.get(k) for k in fields) for row in sessions}
        if (len(old) != 500 or len(rows) != len(sessions) or set(rows)-set(old) not in [set(),{BINDING['wan']}]
                or any(rows.get(key) != value for key,value in old.items())):
            raise ValueError('reference WAN identity changed or duplicated')
        addresses = [str(ipaddress.IPv4Address(row['ip'])) for row in sessions]
        if len(set(addresses)) != len(addresses):
            raise ValueError('duplicate current PPP address')
        current = dict(sessions=[row for row in sessions if row['section'] in old], assignments=assignments)
        if len(assignments) != 1000 or mappings(before) != mappings(current):
            raise ValueError('an existing DHCP client mapping changed')
        fields = ['ip','mac','wan','wanStatus','table']
        if Counter(tuple(row.get(k) for k in fields) for row in before['assignments']) != Counter(
                tuple(row.get(k) for k in fields) for row in assignments):
            raise ValueError('an existing DHCP client mapping changed')
        if Counter(row['pref'] for row in before['assignments']) != Counter(row['pref'] for row in assignments):
            raise ValueError('the reference client priority set changed')
        return
    fields = ['section','pool','device','table','ip','status']
    old = {row['section']: tuple(row.get(k) for k in fields) for row in before['sessions']}
    rows = {row['section']: tuple(row.get(k) for k in fields) for row in sessions}
    if len(rows) != len(sessions) or any(rows.get(key) != value for key,value in old.items()):
        raise ValueError('an existing WAN changed or a session was duplicated')
    fields = ['ip','mac','wan','wanIp','wanStatus','table','pref']
    identity = lambda values: Counter(tuple(row.get(k) for k in fields) for row in values)
    if identity(before['assignments']) != identity(assignments):
        raise ValueError('an existing DHCP client mapping changed')


def reference_reconnect_kernel(before, after, before_inventory, after_inventory):
    """Prove priority reuse without changing any non-client rule precedence."""
    from network_recovery import kernel_proof
    unchanged_reference(before_inventory,after_inventory['sessions'],after_inventory['assignments'],allow_reconnect=True)
    proof=kernel_proof(before,after,before_inventory,after_inventory,require_recreated=False,allow_remap=False)
    old={row['ip']:row['pref'] for row in before_inventory['assignments']}
    new={row['ip']:row['pref'] for row in after_inventory['assignments']}
    changed=[ip for ip in old if old[ip]!=new[ip]]
    if not changed:
        return dict(proof,clientPrioritySetUnchanged=True,changedClientPriorities=0,nonClientPrecedenceUnchanged=True)
    # The kernel proof has already required each owned /32 exactly once and
    # preserved foreign bytes/order. Only ordinary lookup rules are eligible
    # for this conservative precedence proof; goto and unknown selectors fail.
    lookup=re.compile(r'^([0-9]+): from (all|[0-9./]+)(?: to (all|[0-9./]+))?(?: iif ([A-Za-z0-9_.:-]+))? lookup ([A-Za-z0-9_.-]+)$')
    anchors=[]
    for state,inventory in [(before,before_inventory),(after,after_inventory)]:
        clients={f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}' for row in inventory['assignments']}
        sessions=inventory['sessions']
        owned={line for row in sessions for line in [f'10000: from {row["ip"]} lookup {row["table"]}',
            f'20000: from all to {row["ip"]} lookup {row["table"]}']}
        for row in sessions:
            indices=re.findall(r'^([1-9][0-9]*): pppoe-'+re.escape(row['section'])+r': ',state['links'],re.M)
            if len(indices)!=1:raise ValueError('reference PPP kernel ifindex unread')
            owned.add(f'{90000+int(indices[0])}: from all iif lo lookup {row["table"]}')
        for line in state['rules'].splitlines():
            line=' '.join(line.split())
            if not line or line in clients:continue
            match=lookup.fullmatch(line)
            if match is None:raise ValueError('unknown non-client kernel rule selector or action')
            import ipaddress
            for selector in match.group(2,3):
                if selector not in [None,'all']:
                    ipaddress.IPv4Network(selector,strict=False)
            anchors.append((int(match.group(1)),line not in owned))
    for ip in old:
        low,high=sorted((old[ip],new[ip]))
        for pref,foreign in anchors:
            # Foreign ties are refused even on an unchanged client. Known
            # netifd anchors must not be crossed or tied by a changed client.
            if low<=pref<=high and (foreign or ip in changed):
                raise ValueError('client priority crosses or ties a non-client kernel rule')
    return dict(proof,clientPrioritySetUnchanged=True,changedClientPriorities=len(changed),nonClientPrecedenceUnchanged=True)


def cleanup_pool_args(before, sessions, assignments, pool, manual, spec=POOL, binding=BINDING, *, allow_reconnect=False):
    if allow_reconnect and (spec.get('carrier_mode') != 'direct' or spec.get('mac_mode') != 'inherit'):
        raise ValueError('reference reconnect is only for direct/inherit fixture')
    unchanged_reference(before,sessions,assignments,allow_reconnect=allow_reconnect)
    expected={k:spec[k] for k in ['id','mode','prefix','carrier','carrier_mode','mac_mode','username','zone','table_base']}
    expected.update(hasPassword=True,members=1,memberList=[dict(vlan=spec['members'][0]['vlan'],username='')])
    if (any(pool.get(k)!=v for k,v in expected.items()) or manual.get('total')!=0
            or manual.get('bindings')!=[] or manual.get('capped') is not False
            or any(row.get('wan')==binding['wan'] for row in assignments)):
        raise ValueError('cannot force cleanup of a changed or referenced fixture pool')
    return dict(id=spec['id'],guard='off',force=True)


def _added_rows(after, session, binding):
    if (session.get('section') != binding['wan'] or session.get('pool') != POOL['id']
            or session.get('table') != binding['table'] or session.get('status') != 'up'):
        raise ValueError('unexpected added WAN')
    import ipaddress
    ip = str(ipaddress.IPv4Address(session['ip'])); device = 'pppoe-'+binding['wan']; table = binding['table']
    indices = re.findall(r'^([1-9][0-9]*): '+re.escape(device)+r': ', after['links'], re.M)
    if len(indices) != 1: raise ValueError('added WAN kernel ifindex unread')
    expected_rules = Counter([
        f'10000: from {ip} lookup {table}', f'20000: from all to {ip} lookup {table}',
        f'{90000+int(indices[0])}: from all iif lo lookup {table}',
        f'{binding["pref"]}: from {binding["ip"]} lookup {table}',
    ])
    expected_routes = Counter([
        f'default via 10.64.0.1 dev {device} table {table} metric {table}',
        f'10.64.0.1 dev {device} scope link src {ip}',
        f'local {ip} dev {device} table local scope host src {ip}',
    ])
    return expected_rules, expected_routes


def added_kernel(before, after, session, binding=BINDING):
    """Independent kernel oracle: accept exactly this WAN and direct rule."""
    expected_rules, expected_routes = _added_rows(after, session, binding)
    lines = lambda text: Counter(' '.join(line.split()) for line in text.splitlines() if line.strip())
    for field, extra in [('rules',expected_rules),('routes',expected_routes)]:
        if lines(after[field]) != lines(before[field])+extra:
            raise ValueError('kernel '+field+' differ from exact added WAN/direct binding')
    return dict(addedRules=4,addedRoutes=3,originalRulesPreserved=True,originalRoutesPreserved=True)


def boundary_kernel(before, after, before_inventory, sessions, assignments, binding=BINDING, *, allow_reconnect=False, binding_present=True):
    """Account for the exact fixture before reusing the strict reference proof."""
    unchanged_reference(before_inventory,sessions,assignments,allow_reconnect=allow_reconnect)
    added = [row for row in sessions if row['section'] == binding['wan']]
    if len(added) != 1:
        raise ValueError('one exact extra WAN required')
    if not allow_reconnect:
        if binding_present is not True:raise ValueError('cleanup kernel projection requires explicit reference reconnect')
        return added_kernel(before,after,added[0],binding)
    if binding != BINDING or type(binding_present) is not bool:
        raise ValueError('reference reconnect is only for the direct/inherit fixture')
    from network_recovery import kernel_proof, link_rows
    links = link_rows(after['links'])
    device = 'pppoe-'+binding['wan']
    link = links.get(device, {})
    if (not re.search(r'^<[^>]*\bUP\b[^>]*>',link.get('body','')) or 'link/ppp' not in link.get('body','')):
        raise ValueError('added PPP kernel link is not up')
    extra_rules, extra_routes = _added_rows(after,added[0],binding)
    if not binding_present:
        manual=f'{binding["pref"]}: from {binding["ip"]} lookup {binding["table"]}'
        if manual in [' '.join(line.split()) for line in after['rules'].splitlines()]:
            raise ValueError('static fixture kernel rule remains after unbind')
        del extra_rules[manual]
    projected = dict(after)
    for field,extra in [('rules',extra_rules),('routes',extra_routes)]:
        rows = [' '.join(line.split()) for line in after[field].splitlines() if line.strip()]
        if any(Counter(rows)[row] != 1 for row in extra):
            raise ValueError('added kernel '+field+' missing or duplicated before projection')
        selected = set(extra)
        projected[field] = '\n'.join(row for row in rows if row not in selected)+'\n'
    projected['links'] = '\n'.join(line for line in after['links'].splitlines()
        if not re.match(r'^[1-9][0-9]*: '+re.escape(device)+r': ',line))+'\n'
    reference = dict(sessions=[row for row in sessions if row['section'] != binding['wan']],assignments=assignments)
    proof = reference_reconnect_kernel(before,projected,before_inventory,reference)
    lines=lambda text:Counter(' '.join(line.split()) for line in text.splitlines() if line.strip())
    if any(lines(after[key])!=lines(projected[key])+extra for key,extra in [('rules',extra_rules),('routes',extra_routes)]):
        raise ValueError('kernel differs from exact fixture projection')
    return dict(referenceReconnectAllowed=True,reference=proof,
        added=dict(addedRules=sum(extra_rules.values()),addedRoutes=sum(extra_routes.values()),
                   basis='current reference kernel, after exact fixture projection'))


def support_counts(reply, wan, lan):
    value = reply.get('support')
    if (reply.get('ok') is not True or not isinstance(value, dict) or value.get('read') is not True
            or value.get('profile') != 'router-500-wan-1000-lan-ip'
            or value.get('scope') != 'router' or value.get('policy') != 'warning'
            or value.get('state') != ('exceeded' if wan > 500 or lan > 1000 else 'within')):
        raise ValueError('router-wide support state is unread or incorrect')
    for key, count, limit in [('wan', wan, 500), ('lan', lan, 1000)]:
        metric = value.get(key, {})
        if (metric.get('limit') != limit or metric.get('configuredRead') is not True
                or metric.get('activeRead') is not True
                or any(type(metric.get(field)) is not int or metric[field] != count
                       for field in ['configured', 'active', 'knownConfigured', 'knownActive'])):
            raise ValueError('support metric differs: '+key)
    return value


def recovery_script(remote, boot, backup_hash):
    if (not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote)
            or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
            or not re.fullmatch('[0-9a-f]{64}', backup_hash)):
        raise ValueError('exact temporary directory, boot and backup hash required')
    return f'''#!/bin/sh
set -eu
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
cd '{remote}'
echo '{backup_hash}  backup.tar' | sha256sum -c -
case "${{1:-verify}}" in
verify) exit 0;;
original)
echo used > emergency-used
/etc/init.d/bm-wanbind stop
/etc/init.d/bm-pppoe stop
tar -C /etc -xf backup.tar
sync
reboot
;;
*) exit 1;;
esac
'''
