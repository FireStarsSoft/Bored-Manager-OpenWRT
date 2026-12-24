"""Exact intermediate candidate cohorts; the original restore stays 500/1000.

These oracle fixtures exercise complete rows, real parser rule/route formats
and transport tokens. They never execute a target or claim live qualification.
"""
import copy
import json
import pathlib
import runpy
import tempfile
import unittest
from unittest import mock

from dhcp_wire import verify_topology_acks
from load_topology import load_plan, topology, VARIANTS
from test_topology_state import fixture
from test_network_window import workload as reference_workload
from topology_recipe import recipe, verify_notices
from topology_state import inventory_proof, kernel_proof, removed_reference, TopologyState
from topology_owned_boot import TopologyOwnedBoot

BOOT = '00000000-0000-4000-8000-000000000002'
STAGES = [('single-50', 50, 100), ('single-250', 250, 500)]


def kernel_state(plan, sessions, clients):
    rules = ['0: from all lookup local', '32766: from all lookup main',
             '32767: from all lookup default']
    routes, links = [], []
    vlans = ['VLAN Dev name | VLAN ID', 'Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD']
    for pool in plan['pools']:
        vlans.append(f"{pool['carrier']} | {pool['carrier'].split('.')[-1]} | eth2")
    for lan in plan['lans']:
        vlans.append(f"{lan['device']} | {lan['vlan']} | br-lan")
    for index, row in enumerate(sessions, 100):
        name, table, ip = 'pppoe-' + row['section'], row['table'], row['ip']
        links.append(f'{index}: {name}: <POINTOPOINT,UP> mtu 1492 link/ppp')
        rules.extend([f'10000: from {ip} lookup {table}', f'20000: from all to {ip} lookup {table}',
                      f'{90000+index}: from all iif lo lookup {table}'])
        routes.extend([f'default via 10.64.0.1 dev {name} table {table} metric {table}',
                       f'local {ip} dev {name} table local scope host src {ip}'])
    rules.extend(f"{row['pref']}: from {row['ip']} lookup {row['table']}" for row in clients)
    return {key: '\n'.join(rows) for key, rows in
            dict(rules=rules, routes=routes, links=links, vlans=vlans).items()}


def original_reference():
    snapshot, inventory = reference_workload(0, wan=500, lan=1000)
    snapshot['boot'] = BOOT + '\n'
    return dict(snapshot=snapshot, inventory=inventory)


def flows(clients):
    selected = [{**row, 'token': (b'BMS5' + b'a' * 16 + index.to_bytes(4, 'big')).hex()}
                for index, row in enumerate(clients)]
    observed = [dict(protocol=protocol, token=(bytes.fromhex(row['token']) + protocol[0].encode()).hex(),
                     source=[row['wanIp'], 1234], client=row['ip'], wan=row['wan'])
                for row in selected for protocol in ('tcp', 'udp')]
    return dict(complete=True, selected=selected, observed=observed)


def owner(plan, phase='candidate'):
    value = TopologyOwnedBoot.__new__(TopologyOwnedBoot)
    value.plan, value.current_boot = plan, BOOT
    value.steps, value.state = [dict(phase=phase)], phase + '-observed'
    value.verify, value._publish = mock.Mock(), mock.Mock()
    return value


class StagedTopologyTests(unittest.TestCase):
    def test_fixed_stage_plans_declare_every_single_pool_wan_and_dhcp_client(self):
        self.assertEqual(VARIANTS[-2:], ('single-50', 'single-250'))
        for variant, wan, lan in STAGES:
            with self.subTest(variant=variant):
                plan = topology(variant)
                self.assertEqual(plan['expected'], dict(wan=wan, lan=lan, pppoe=wan,
                                                       ordinary=0, dhcp=lan, static=0))
                self.assertEqual(plan['restorationReference'], dict(wan=500, lan=1000))
                self.assertEqual(len(plan['pools']), 1)
                self.assertEqual(len(plan['lans']), 1)
                self.assertEqual(plan['logicalPppCarriers'], 1)
                self.assertFalse(plan['expectedWarning'])
                self.assertEqual(plan['pools'][0]['members'], [{'vlan': i} for i in range(1, wan+1)])
                self.assertEqual(len(plan['wanNames']), wan)
                self.assertEqual(len({row['mac'] for row in plan['lans'][0]['clients']}), lan)
                self.assertEqual(plan['lans'][0]['clientsPerWan'], 2)
                rendered = recipe(plan)
                self.assertEqual(len(rendered['dns']), 1)
                self.assertEqual(len(rendered['binder']), 1)
                self.assertEqual(rendered['dhcp'][0]['options']['limit'], str(lan))
                self.assertEqual(rendered['expected'], plan['expected'])

    def test_forged_counts_members_clients_carrier_and_target_cannot_be_loaded_or_rendered(self):
        changes = [lambda p: p['expected'].update(wan=49), lambda p: p['pools'][0]['members'].pop(),
                   lambda p: p['lans'][0]['clients'].pop(), lambda p: p['pools'][0].update(carrier='eth0'),
                   lambda p: p.update(ssh='127.0.0.1:2223'),
                   lambda p: p['restorationReference'].update(lan=100)]
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'topology.json'
            for variant, _, _ in STAGES:
                good = topology(variant)
                path.write_text(json.dumps(good))
                self.assertEqual(load_plan(path), good)
                for change in changes:
                    bad = copy.deepcopy(good); change(bad); path.write_text(json.dumps(bad))
                    with self.subTest(variant=variant, change=change), self.assertRaises(ValueError):
                        load_plan(path)
                    with self.assertRaises(ValueError): recipe(bad)

    def test_exact_original_removal_and_stage_addition_notices_remain_required(self):
        for variant, wan, _ in STAGES:
            plan = topology(variant)
            logs = ['bm-agent: notice pool rig500: removed 500 interface(s)',
                    f'bm-agent: notice pool rig_multi1: {wan} interface(s) added, 0 removed, 0 rewritten']
            raw = ('\n'.join(logs) + '\n').encode()
            verify_notices(raw, dict(logs=logs), plan)
            for body in [raw.replace(b'removed 500', b'removed 50'), raw + b'Runtime error\n',
                         raw + raw, b'']:
                with self.subTest(variant=variant, body=body), self.assertRaises(ValueError):
                    verify_notices(body, dict(logs=logs), plan)

    def test_complete_stage_inventory_and_actual_kernel_rules_cover_all_clients(self):
        for variant, wan, lan in STAGES:
            args = fixture(variant); selected = inventory_proof(*args)
            proof = kernel_proof(args[0], args[2], selected, kernel_state(args[0], args[2], selected), original=original_reference())
            self.assertTrue(proof['complete'])
            self.assertEqual((proof['wanCount'], proof['lanCount'], proof['ownedRules']), (wan, lan, wan*3+lan))
            self.assertEqual(len(selected), lan)
            self.assertEqual(len({row['ip'] for row in selected}), lan)
            # Actual ACK allocation order differs from declaration order.
            self.assertEqual(selected[0]['ip'], args[6][0]['ip'])

    def test_inventory_refuses_extra_original_rows_duplicates_unread_and_wrong_wan_fields(self):
        changes = [lambda a: a[2].append(copy.deepcopy(a[2][0])), lambda a: a[2].pop(),
                   lambda a: a[1]['wanbind']['instances'].append(dict(id='rig_clients', bound=1000, waiting=0)),
                   lambda a: a[1]['wanbind'].update(read=False), lambda a: a[4].pop(),
                   lambda a: a[3]['rig_multi1'][0].update(wan='r5101'),
                   lambda a: a[3]['rig_multi1'][0].update(wanIp='10.64.255.255'),
                   lambda a: a[3]['rig_multi1'][0].update(table=10600),
                   lambda a: a[6][0].update(mac=a[6][1]['mac'])]
        for variant, _, _ in STAGES:
            for change in changes:
                args = fixture(variant); change(args)
                with self.subTest(variant=variant, change=change), self.assertRaises(ValueError):
                    inventory_proof(*args)

    def test_kernel_refuses_missing_duplicate_wrong_route_and_stale_original_owned_rows(self):
        for variant, _, _ in STAGES:
            args = fixture(variant); selected = inventory_proof(*args)
            original = original_reference()
            good = kernel_state(args[0], args[2], selected)
            # Choose owned rows from the independent current/original inventories.
            client = selected[-1]
            owned_rule = f'{client["pref"]}: from {client["ip"]} lookup {client["table"]}'
            session = args[2][0]
            route = (f'default via 10.64.0.1 dev pppoe-{session["section"]} '
                     f'table {session["table"]} metric {session["table"]}')
            old_session = original['inventory']['sessions'][-1]
            old_rule = f'10000: from {old_session["ip"]} lookup {old_session["table"]}'
            old_device = 'pppoe-' + old_session['section']
            lan = args[0]['lans'][0]
            vlan = f'{lan["device"]} | {lan["vlan"]}'
            self.assertEqual(good['rules'].splitlines().count(owned_rule), 1)
            self.assertEqual(good['routes'].splitlines().count(route), 1)
            self.assertEqual(original['snapshot']['rules'].splitlines().count(old_rule), 1)
            self.assertNotIn(old_rule, good['rules'].splitlines())
            self.assertIn(vlan, good['vlans'])
            changes = [
                ('missing-current-owned-client-rule', 'owned kernel rule',
                 lambda s: s.update(rules='\n'.join(row for row in s['rules'].splitlines() if row != owned_rule))),
                ('duplicate-current-owned-client-rule', 'owned kernel rule',
                 lambda s: s.update(rules=s['rules']+'\n'+owned_rule)),
                ('wrong-current-PPP-default-device', 'WAN default route',
                 lambda s: s.update(routes=s['routes'].replace(route, route.replace('dev pppoe-'+session['section'], 'dev eth0'), 1))),
                ('remaining-original-owned-PPP-rule', 'removed original owned tuple',
                 lambda s: s.update(rules=s['rules']+'\n'+old_rule)),
                ('remaining-original-PPP-link', 'removed original PPP device',
                 lambda s: s.update(links=s['links']+f'\n900: {old_device}: <POINTOPOINT,UP> mtu 1492 link/ppp')),
                ('remaining-original-PPP-local-route', 'removed original PPP device',
                 lambda s: s.update(routes=s['routes']+f'\nlocal {old_session["ip"]} dev {old_device} table local scope host src {old_session["ip"]}')),
                ('wrong-current-LAN-VLAN', 'LAN VLAN',
                 lambda s: s.update(vlans=s['vlans'].replace(vlan, f'{lan["device"]} | {lan["vlan"]+1}', 1)))]
            # Foreign tuples, including one sharing an original table, remain visible.
            foreign = ['40000: from 192.0.2.1 lookup 30000',
                       '41000: from 192.0.2.2 lookup 10600']
            good['rules'] += '\n' + '\n'.join(foreign)
            proof = kernel_proof(args[0], args[2], selected, good, original=original)
            for row in foreign: self.assertIn(row, proof['nonOwnedRules'])
            for case, reason, change in changes:
                with self.subTest(variant=variant, case=case):
                    bad = copy.deepcopy(good); change(bad)
                    self.assertNotEqual(bad, good, 'mutation must change the real fixture')
                    for row in foreign: self.assertIn(row, bad['rules'].splitlines())
                    with self.assertRaisesRegex(ValueError, reason):
                        kernel_proof(args[0], args[2], selected, bad, original=original)

    def test_absence_ownership_uses_exact_current_original_tuples_not_foreign_table_intervals(self):
        original = original_reference()
        owned = removed_reference(original)
        self.assertEqual(len(owned['devices']), 500)
        self.assertEqual(len(owned['rules']), 2500)
        for variant, _, _ in STAGES:
            args = fixture(variant); selected = inventory_proof(*args)
            state = kernel_state(args[0], args[2], selected)
            state['rules'] += '\n41000: from 192.0.2.2 lookup 10600'
            proof = kernel_proof(args[0], args[2], selected, state, original=original)
            self.assertIn('41000: from 192.0.2.2 lookup 10600', proof['nonOwnedRules'])
            self.assertEqual(proof['removedOriginalReference']['ownershipSha256'], owned['sha256'])
            old_client = original['inventory']['assignments'][-1]
            state['rules'] += f'\n{old_client["pref"]}: from {old_client["ip"]} lookup {old_client["table"]}'
            with self.assertRaisesRegex(ValueError, 'owned tuple'):
                kernel_proof(args[0], args[2], selected, state, original=original)

    def test_stage_reader_requires_full_valid_original_kernel_and_detaches_mutable_reference(self):
        for variant, _, _ in STAGES:
            plan = topology(variant)
            with self.assertRaises(ValueError): TopologyState(mock.Mock(), plan, {})
            good = original_reference(); reader = TopologyState(mock.Mock(), plan, {}, original=good)
            good['inventory']['sessions'].pop()
            self.assertEqual(len(reader.original['inventory']['sessions']), 500)
            for change in [lambda v: v['inventory']['sessions'].pop(),
                           lambda v: v['inventory']['assignments'].pop(),
                           lambda v: v['inventory']['sessions'][0].update(pool='foreign'),
                           lambda v: v['snapshot'].update(rules=''),
                           lambda v: v['snapshot'].update(routes='')]:
                bad = original_reference(); change(bad)
                with self.subTest(variant=variant, change=change), self.assertRaises(ValueError):
                    TopologyState(mock.Mock(), plan, {}, original=bad)

    def test_current_stage_ack_cohort_refuses_missing_foreign_duplicate_and_unbound_clients(self):
        for variant, _, lan_count in STAGES:
            lan = topology(variant)['lans'][0]
            rows = [dict(state='bound', mac=row['mac'], hostname=row['hostname'], ip=row['address'])
                    for row in lan['clients']]
            verify_topology_acks(rows, lan)
            self.assertEqual(len(rows), lan_count)
            for change in [lambda r: r.pop(), lambda r: r.append(copy.deepcopy(r[0])),
                           lambda r: r[0].update(mac='02:42:39:ff:ff:ff'),
                           lambda r: r[0].update(ip=r[1]['ip']), lambda r: r[0].update(state='offered')]:
                bad = copy.deepcopy(rows); change(bad)
                with self.subTest(variant=variant, change=change), self.assertRaises(ValueError):
                    verify_topology_acks(bad, lan)

    def test_owned_candidate_qualification_validates_every_tcp_udp_token_and_wan_source(self):
        for variant, wan, lan in STAGES:
            args = fixture(variant); clients = inventory_proof(*args)
            state = dict(boot=BOOT, clients=clients, kernel=kernel_proof(args[0], args[2], clients,
                                                                     kernel_state(args[0], args[2], clients), original=original_reference()))
            traffic = flows(clients)
            dhcp = [dict(complete=True, guestBootId=BOOT, requested=lan, acknowledged=lan, reusedAcknowledged=0)]
            value = owner(args[0]); value._qualify(state, traffic, dhcp)
            self.assertEqual(value.state, 'candidate-qualified')
            self.assertEqual(value.steps[0]['qualification']['flows'], lan*2)
            for change in [lambda f: f['observed'].pop(),
                           lambda f: f['observed'][0].update(source=['192.0.2.1', 1234]),
                           lambda f: f['observed'][0].update(protocol='icmp'),
                           lambda f: f['observed'][0].update(token='00'*25),
                           lambda f: f['selected'][0].update(wan='r5101')]:
                bad = copy.deepcopy(traffic); change(bad); value = owner(args[0])
                with self.subTest(variant=variant, change=change), self.assertRaises(ValueError):
                    value._qualify(state, bad, dhcp)
                self.assertEqual(value.state, 'candidate-observed')

    def test_stage_controller_and_standalone_measurement_refuse_missing_owner_before_output(self):
        rig = pathlib.Path(__file__).parent
        controller = runpy.run_path(str(rig / 'topology-window.py'))['main']
        measurement = runpy.run_path(str(rig / 'measure-topology-vm.py'))['main']
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); plan = topology('single-50')
            topology_path = root / 'topology.json'; topology_path.write_text(json.dumps(plan))
            out = root / 'not-created'
            with mock.patch.dict(controller.__globals__, {
                    'load_profile': mock.Mock(return_value={'role':'scale'}),
                    'prepared': mock.Mock(return_value=(plan, {}))}):
                with self.assertRaises(SystemExit):
                    controller(['--profile', str(root/'absent-profile'), '--prepared', str(root),
                                '--wire-clients', str(root/'absent-wire'), '--maintenance', '--plan',
                                '--out', str(out)])
                self.assertFalse(out.exists())
            for reference in [None, original_reference()]:
                with mock.patch.dict(measurement.__globals__, {
                        'load_profile': mock.Mock(return_value={'role':'scale'})}):
                    with self.subTest(reference=reference is not None), self.assertRaises(SystemExit):
                        measurement(['--profile', str(root/'absent-profile'), '--topology', str(topology_path),
                                     '--wire-directory', str(root/'absent-wire'), '--out', str(out)],
                                    original_reference=reference)
                    self.assertFalse(out.exists())

    def test_original_qualification_cannot_use_the_intermediate_candidate_cohort(self):
        for variant, wan, lan in STAGES:
            args = fixture(variant); clients = inventory_proof(*args)
            value = owner(args[0], 'original')
            state = dict(snapshot=dict(boot=BOOT), inventory=dict(assignments=clients))
            proof = dict(guestBootId=BOOT, kernelProof=dict(wanCount=wan, lanCount=lan,
                         movedClients=[], clientIdentitiesUnchanged=True))
            dhcp = [dict(complete=True, guestBootId=BOOT, requested=lan, acknowledged=lan, reusedAcknowledged=0)]
            with self.assertRaises(ValueError): value._qualify(state, flows(clients), dhcp, recovery_proof=proof)
            self.assertEqual(value.state, 'original-observed')


if __name__ == '__main__': unittest.main()
