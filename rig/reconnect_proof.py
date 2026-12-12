"""Bounded reference-WAN reconnect proofs; never erase foreign kernel state."""
from collections import Counter
import ipaddress
import re


def selected_session(rows, section):
    if not re.fullmatch(r'r5[0-9]{3}', section) or not 101 <= int(section[2:]) <= 600:
        raise ValueError('section must be one owned reference WAN r5101..r5600')
    found = [row for row in rows if row.get('section') == section]
    if len(found) != 1:
        raise ValueError('selected WAN missing or duplicated')
    row = found[0]
    vlan = int(section[2:])
    if (row.get('pool') != 'rig500' or row.get('device') != f'eth2.{vlan}'
            or row.get('vlan') != vlan or row.get('table') != 10000+vlan
            or row.get('status') != 'up' or row.get('autostart') is not True):
        raise ValueError('selected WAN is not an enabled connected reference member')
    ipaddress.IPv4Address(row['ip'])
    return row


def acknowledged(reply, action, section):
    if (reply.get('ok') is not True or reply.get('action') != action
            or reply.get('pool') != 'rig500' or reply.get('sections') != [section]
            or reply.get('skipped') != []):
        raise ValueError('action was not fully acknowledged; inspect state, never replay down')


def mappings(inventory):
    sessions, assignments = inventory['sessions'], inventory['assignments']
    names = {row['section']: row for row in sessions}
    if len(names) != len(sessions) or len({row['ip'] for row in sessions}) != len(sessions):
        raise ValueError('duplicate WAN identity or address')
    ips, macs, prefs = set(), set(), set()
    result = []
    for row in assignments:
        wan = names.get(row.get('wan'), {})
        if (row['ip'] in ips or row['mac'] in macs or row.get('wanStatus') != 'bound'
                or wan.get('status') != 'up' or row.get('wanIp') != wan.get('ip')
                or row.get('table') != wan.get('table') or type(row.get('pref')) is not int
                or not 20000 <= row['pref'] < 30000 or row['pref'] in prefs):
            raise ValueError('incomplete, duplicate or incorrectly mapped client')
        ips.add(row['ip']); macs.add(row['mac']); prefs.add(row['pref'])
        result.append((row['ip'], row['mac'], row['wan'], row['table']))
    return sorted(result)


def kernel_proof(before, after, before_inventory, after_inventory, section):
    """Check netifd's address/loopback policies and each client against kernel.

    PPP source/destination selectors are disjoint /32s. Their insertion order
    can change on reconnect. The selected link's loopback policy uses its new
    kernel ifindex. Other rules retain their bytes and relative order. Binding
    priorities may reuse holes, but only on this WAN and without a higher peak.
    """
    old = selected_session(before_inventory['sessions'], section)
    new = selected_session(after_inventory['sessions'], section)
    if mappings(before_inventory) != mappings(after_inventory):
        raise ValueError('client identities/WANs/tables changed')
    if any(old[k] != new[k] for k in ['section', 'table', 'device', 'vlan', 'pool']):
        raise ValueError('reconnect changed WAN identity')
    device, table = 'pppoe-'+old['section'], old['table']
    lines = lambda text: [' '.join(line.split()) for line in text.splitlines() if line.strip()]
    def routes(text, address):
        expected = [f'default via 10.64.0.1 dev {device} table {table} metric {table}',
                    f'10.64.0.1 dev {device} scope link src {address}',
                    f'local {address} dev {device} table local scope host src {address}']
        items = Counter(lines(text))
        for entry in expected:
            if items[entry] != 1:
                raise ValueError('selected WAN kernel route missing or duplicated')
            del items[entry]
        return items
    if routes(before['routes'], old['ip']) != routes(after['routes'], new['ip']):
        raise ValueError('unrelated route entries changed')
    other_wans = lambda inv: sorted((r['section'], r['ip'], r['table']) for r in inv['sessions'] if r['section'] != section)
    if other_wans(before_inventory) != other_wans(after_inventory):
        raise ValueError('unrelated WAN changed')
    other_prefs = lambda inv: sorted((r['ip'], r['pref']) for r in inv['assignments'] if r['wan'] != section)
    if other_prefs(before_inventory) != other_prefs(after_inventory):
        raise ValueError('unrelated binding priority changed')
    peaks = [max(r['pref'] for r in inv['assignments']) for inv in [before_inventory, after_inventory]]
    if peaks[1] > peaks[0]:
        raise ValueError('binding priority peak grew despite unchanged client count')

    def foreign(state, inv):
        indices = re.findall(r'^([1-9][0-9]*): '+re.escape(device)+r': ', state['links'], re.M)
        if len(indices) != 1:
            raise ValueError('selected PPP kernel ifindex missing or duplicated')
        clients = {r['ip'] for r in inv['assignments']}
        if clients & {r['ip'] for r in inv['sessions']}:
            raise ValueError('PPP and LAN selectors overlap')
        expected = [f'{90000+int(indices[0])}: from all iif lo lookup {table}']
        for row in inv['sessions']:
            expected += [f'10000: from {row["ip"]} lookup {row["table"]}',
                         f'20000: from all to {row["ip"]} lookup {row["table"]}']
        for row in inv['assignments']:
            expected.append(f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}')
        items = lines(state['rules']); counts = Counter(items)
        if any(counts[entry] != 1 for entry in expected) or len(set(expected)) != len(expected):
            raise ValueError('netifd or client kernel rules missing, duplicated or incorrect')
        selected = set(expected)
        return [entry for entry in items if entry not in selected], int(indices[0])

    left, old_index = foreign(before, before_inventory)
    right, new_index = foreign(after, after_inventory)
    if left != right:
        raise ValueError('foreign rule bytes/order changed or stale owned rule remains')
    return {'ruleCount': len(lines(after['rules'])), 'routeCount': len(lines(after['routes'])),
            'foreignRuleOrderUnchanged': True, 'otherRouteEntriesUnchanged': True,
            'bindingPriorityPeakBefore': peaks[0], 'bindingPriorityPeakAfter': peaks[1],
            'selectedIfindexBefore': old_index, 'selectedIfindexAfter': new_index,
            'selectedWanAddressBefore': old['ip'], 'selectedWanAddressAfter': new['ip']}


def recovery_script(remote, boot, config_hash, section):
    if (not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote)
            or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
            or not re.fullmatch(r'[0-9a-f]{64}', config_hash)
            or not re.fullmatch(r'r5[0-9]{3}', section) or not 101 <= int(section[2:]) <= 600):
        raise ValueError('unverified reconnect recovery identity')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -x 9
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
[ "$(uci -q get network.{section}.proto)" = pppoe ]
[ "$(uci -q get network.{section}.auto)" != 0 ]
# Up is the only recovery action; it neither redials an up WAN nor writes UCI.
ubus -t 15 call network.interface.{section} up '{{}}'
'''
