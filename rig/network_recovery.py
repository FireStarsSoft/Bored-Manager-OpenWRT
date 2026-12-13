"""Kernel and process proofs for the one-pool scale VM's network restart."""
from collections import Counter
import ipaddress
import re

from measurement_quality import process_identity, process_problem
from reconnect_proof import mappings, recovery_script as validate_identity, selected_session


def allocation_policy(info, manual_bindings, lan_count):
    rows = info.get('instances', [])
    counts = manual_bindings.get('counts', {})
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError('reference requires one automatic instance')
    instance = rows[0]
    if (instance.get('id') != 'rig_clients' or instance.get('sticky') is not True
            or type(instance.get('remap')) is not bool or instance.get('clientsPerWan') != 2
            or instance.get('lan') != 'lan' or instance.get('carrier') != 'eth2'
            or manual_bindings.get('ok') is False or manual_bindings.get('bindings') != []
            or manual_bindings.get('filtered') is not True or manual_bindings.get('capped') is not False
            or any(type(manual_bindings.get(k)) is not int or manual_bindings[k] != 0 for k in ['total', 'filteredCount', 'offset'])
            or manual_bindings.get('limit') != 1 or type(counts.get('manual')) is not int or counts['manual'] != 0
            or type(counts.get('derived')) is not int or counts['derived'] != lan_count):
        raise ValueError('reference automatic binding policy/empty manual scope unverified')
    return {'sticky': True, 'remap': instance['remap'], 'clientsPerWan': 2, 'manualBindings': 0,
            'source': 'bm.wanbind info and source=manual bindings; configuration hashes fenced'}


def platform_identities(rows):
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError('expected exactly one netifd and one ubusd')
    result = {}
    for row in rows:
        name = row.get('name')
        argv = (row.get('cmdline') or '').split()
        if (name not in ['netifd', 'ubusd'] or name in result or not argv
                or argv[0] != '/sbin/'+name or process_problem(row)
                or not re.fullmatch(r'/proc/[1-9][0-9]*', row.get('path', ''))):
            raise ValueError('platform process identity/resources unread or ambiguous')
        result[name] = process_identity(row)
    if len(set(result.values())) != 2:
        raise ValueError('platform process identities overlap')
    return result


def netifd_restarted(before, after):
    old, new = platform_identities(before), platform_identities(after)
    if old['netifd'] == new['netifd']:
        raise ValueError('netifd did not restart')
    if old['ubusd'] != new['ubusd']:
        raise ValueError('ubusd unexpectedly restarted')
    return {name: {'before': old[name], 'after': new[name]} for name in old}


def lines(text):
    return [' '.join(row.split()) for row in text.splitlines() if row.strip()]


def link_rows(text):
    rows, indices = {}, set()
    for line in text.splitlines():
        if not line.strip():
            continue
        hit = re.match(r'^([1-9][0-9]*): ([^: ]+): (.+)$', line)
        if not hit:
            raise ValueError('kernel link record unread')
        index, full, body = int(hit[1]), hit[2], ' '.join(hit[3].split())
        name, _, parent = full.partition('@')
        if name in rows or index in indices:
            raise ValueError('duplicate kernel link name or ifindex')
        rows[name] = {'index': index, 'parent': parent, 'body': body}
        indices.add(index)
    return rows


def vlan_rows(text):
    """Read the kernel VLAN table without requiring iproute2's optional -d."""
    records = [line.strip() for line in text.splitlines() if line.strip()]
    if (len(records) < 2 or ' '.join(records[0].split()) != 'VLAN Dev name | VLAN ID'
            or records[1] != 'Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD'):
        raise ValueError('kernel VLAN table header unread')
    rows = {}
    for record in records[2:]:
        hit = re.fullmatch(r'([A-Za-z0-9_.-]+)\s*\|\s*([0-9]+)\s*\|\s*([A-Za-z0-9_.-]+)', record)
        if not hit or hit[1] in rows or not 1 <= int(hit[2]) <= 4094:
            raise ValueError('kernel VLAN table missing fields, duplicate or invalid tag')
        rows[hit[1]] = (int(hit[2]), hit[3])
    return rows


def reference_inventory(inventory, *, upgrade_fixture=None):
    if upgrade_fixture is not None:
        from upgrade_fixture import legacy_sessions,legacy_assignments
        sessions=legacy_sessions(inventory['sessionPage'],inventory['stats'],upgrade_fixture)
        if sessions!=inventory['sessions']:
            raise ValueError('legacy kernel inventory must retain the actual validated session page')
        chosen=legacy_assignments(dict(assignments=inventory['assignments']),inventory['bindingInfo'],
            sessions,inventory['clients'],upgrade_fixture)
        return sorted((row['ip'],row['mac'],row['wan'],row['table']) for row in chosen)
    sessions = inventory['sessions']
    if not isinstance(sessions, list) or not 1 <= len(sessions) <= 500:
        raise ValueError('reference workload scope is empty or exceeded')
    for row in sessions:
        selected_session(sessions, row['section'])
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', row.get('mac', '')):
            raise ValueError('reference WAN MAC unread')
    # Several dialing WANs can all have an empty address. Check readiness
    # before duplicate identities so that absence is never called a collision.
    result = mappings(inventory)
    if not 1 <= len(result) <= 1000:
        raise ValueError('reference workload scope is empty or exceeded')
    for row in inventory['assignments']:
        ipaddress.IPv4Address(row['ip'])
    if {r['ip'] for r in sessions} & {r['ip'] for r in inventory['assignments']}:
        raise ValueError('PPP and client selectors overlap')
    return result


def kernel_proof(before, after, before_inventory, after_inventory, *, require_recreated=True,
                 allow_remap=False, clients_per_wan=2, upgrade_fixture=None):
    """Permit exact netifd-owned PPP changes, preserving everything else.

    Every source/destination selector is a disjoint /32. A new PPP ifindex
    changes its loopback rule priority. Client MAC/IP identities remain stable;
    a configured remap may move them to another eligible WAN with free capacity.
    Each rule must match that assignment. Foreign rules retain relative order; unrelated
    routes and non-PPP link attributes must remain unchanged.
    """
    peer='10.64.0.1';capacity=2
    if upgrade_fixture is not None:
        from upgrade_fixture import validate_environment
        value=validate_environment(upgrade_fixture);peer=value['peerAddress'];capacity=1
        if require_recreated is not False or allow_remap is not False:
            raise ValueError('upgrade forwarding does not request reconnect/remap acceptance')
    if type(allow_remap) is not bool or type(clients_per_wan) is not int or clients_per_wan != capacity:
        raise ValueError('unknown reference allocation policy')
    if upgrade_fixture is None:
        old_clients,new_clients=reference_inventory(before_inventory),reference_inventory(after_inventory)
    else:
        old_clients=reference_inventory(before_inventory,upgrade_fixture=upgrade_fixture)
        new_clients=reference_inventory(after_inventory,upgrade_fixture=upgrade_fixture)
    if [(r[0], r[1]) for r in old_clients] != [(r[0], r[1]) for r in new_clients]:
        raise ValueError('client identities changed')
    moved = [{'ip': a[0], 'mac': a[1], 'from': a[2], 'to': b[2]} for a, b in zip(old_clients, new_clients) if a[2:] != b[2:]]
    if moved and not allow_remap:
        raise ValueError('client identities/WANs/tables changed')
    if any(count > clients_per_wan for inv in [before_inventory, after_inventory]
           for count in Counter(row['wan'] for row in inv['assignments']).values()):
        raise ValueError('reference WAN client capacity exceeded')
    identity = lambda inv: sorted(tuple(r[k] for k in ['section', 'table', 'device', 'vlan', 'pool', 'mac'])
                                 for r in inv['sessions'])
    if identity(before_inventory) != identity(after_inventory):
        raise ValueError('reference WAN identity changed')
    peaks = [max(r['pref'] for r in inv['assignments']) for inv in [before_inventory, after_inventory]]
    if peaks[1] > peaks[0]:
        raise ValueError('binding priority peak grew despite unchanged client count')

    def owned(state, inventory):
        links = link_rows(state['links'])
        vlans = vlan_rows(state['vlans'])
        expected_rules, expected_routes, ppp_indices = [], [], {}
        for row in inventory['sessions']:
            section, address, table = row['section'], row['ip'], row['table']
            device = 'pppoe-'+section
            ppp, vlan = links.get(device, {}), links.get(row['device'], {})
            if (not ppp or not re.search(r'^<[^>]*\bUP\b[^>]*>', ppp['body'])
                    or 'link/ppp' not in ppp['body'] or vlan.get('parent') != 'eth2'
                    or vlans.get(row['device']) != (row['vlan'], 'eth2')
                    or not re.search(r'\blink/ether '+re.escape(row['mac'])+r'\b', vlan.get('body', ''))):
                raise ValueError('PPP or VLAN kernel identity/up state mismatches inventory')
            ppp_indices[device] = ppp['index']
            expected_rules += [f'10000: from {address} lookup {table}',
                               f'20000: from all to {address} lookup {table}',
                               f'{90000+ppp["index"]}: from all iif lo lookup {table}']
            expected_routes += [f'default via {peer} dev {device} table {table} metric {table}',
                                f'{peer} dev {device} scope link src {address}',
                                f'local {address} dev {device} table local scope host src {address}']
        expected_rules += [f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}'
                           for row in inventory['assignments']]
        actual_rules, actual_routes = lines(state['rules']), Counter(lines(state['routes']))
        rule_counts = Counter(actual_rules)
        if (len(set(expected_rules)) != len(expected_rules)
                or any(rule_counts[row] != 1 for row in expected_rules)):
            raise ValueError('owned kernel rule missing, duplicated or incorrect')
        for row in expected_routes:
            if actual_routes[row] != 1:
                raise ValueError('owned kernel route missing, duplicated or incorrect')
            del actual_routes[row]
        selected = set(expected_rules)
        # Non-PPP ifindices may change when netifd recreates VLANs/bridges.
        # Their names, parents and ordinary link attributes still must match;
        # the separate /proc kernel table proves VLAN tags and parent devices.
        other_links = {name: (row['parent'], row['body']) for name, row in links.items() if name not in ppp_indices}
        return [row for row in actual_rules if row not in selected], actual_routes, other_links, ppp_indices, vlans

    left, right = owned(before, before_inventory), owned(after, after_inventory)
    if left[0] != right[0]:
        raise ValueError('foreign rule order changed or stale owned rule remains')
    if left[1] != right[1]:
        raise ValueError('unrelated routes changed or stale PPP route remains')
    if left[2] != right[2]:
        raise ValueError('non-PPP kernel link attributes changed')
    if left[4] != right[4]:
        raise ValueError('kernel VLAN tags or parent devices changed')
    changed = sum(index != right[3][name] for name, index in left[3].items())
    if require_recreated and changed != len(left[3]):
        raise ValueError('not every reference PPP link was recreated')
    return dict(ruleCount=len(lines(after['rules'])), routeCount=len(lines(after['routes'])),
                wanCount=len(right[3]), lanCount=len(after_inventory['assignments']),
                recreatedPppLinks=changed, foreignRuleOrderUnchanged=True, unrelatedRoutesUnchanged=True,
                nonPppLinksUnchanged=True, bindingPriorityPeakBefore=peaks[0], bindingPriorityPeakAfter=peaks[1],
                remapAllowed=allow_remap, movedClients=moved, clientIdentitiesUnchanged=True, clientsPerWan=clients_per_wan)


def network_script(remote, boot, config_hash):
    validate_identity(remote, boot, config_hash, 'r5101')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -n 9
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
[ "$(uci -q get bm_agent.main.native)" = 0 ]
pending=$(uci changes)
[ -z "$pending" ]
mode=${{1:-verify}}
case "$mode" in verify) exit 0;; restart|recover) ;; *) exit 1;; esac
# Keep the installed init script, service triggers, limits and firewall intact.
failed=0
/etc/init.d/network restart || failed=1
if [ "$mode" = recover ]; then
    for service in bm-agent bm-pppoe bm-wanbind; do
        if ! /etc/init.d/$service running; then
            PKG_UPGRADE=1 /etc/init.d/$service start || failed=1
        fi
    done
fi
exit "$failed"
'''
