import copy
import json
import ipaddress
import pathlib
import tempfile
import unittest

from load_topology import load_plan, topology, validate
from transport_clients import client_identity
from transport_client import source_address


class LoadTopologyTests(unittest.TestCase):
    def test_transport_endpoints_require_matching_lab_lan_and_fixed_peer(self):
        for group in [1,2,3]:
            spec=dict(ip=f'10.{30+group}.0.100',topologyLan=f'rig_lan{group}',peer='10.64.0.1')
            self.assertEqual(str(source_address(spec)),spec['ip'])
            for bad in [{**spec,'topologyLan':'eth0'},{**spec,'ip':'192.0.2.1'},{**spec,'peer':'192.0.2.1'},
                        {**spec,'ip':f'10.{30+group}.0.1'},{**spec,'ip':f'10.{30+group}.3.255'}]:
                with self.assertRaises(ValueError):source_address(bad)
        with self.assertRaises(ValueError):source_address(dict(ip='10.31.0.100',peer='10.64.0.1'))

    def test_dhcp_uses_actual_ack_address_but_static_binding_keeps_its_exact_address(self):
        plan=topology('mixed'); lan=plan['lans'][0]
        subnet=ipaddress.ip_interface(lan['gateway']+'/22')
        row=dict(mac=lan['clients'][0]['mac'],ip=lan['clients'][599]['address'])
        self.assertEqual(client_identity(row,subnet,lan)['ip'],row['ip'])
        for ip in ['10.31.0.99','10.31.2.188','10.32.0.100']:
            with self.assertRaises(ValueError):client_identity({**row,'ip':ip},subnet,lan)
        lan=plan['lans'][2];subnet=ipaddress.ip_interface(lan['gateway']+'/22')
        row=dict(mac=lan['clients'][0]['mac'],ip=lan['clients'][1]['address'])
        with self.assertRaises(ValueError):client_identity(row,subnet,lan)

    def test_real_client_stack_identities_are_separate_from_legacy_and_other_lans(self):
        for variant in ['multi', 'mixed', 'over-support']:
            plan = topology(variant); names = set(); counts = {}
            for lan in plan['lans']:
                subnet = ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix']))
                for client in lan['clients']:
                    row = dict(mac=client['mac'], ip=client['address'])
                    identity = client_identity(row, subnet, lan)
                    self.assertNotIn(identity['namespace'], names)
                    names.add(identity['namespace'])
                    self.assertFalse(identity['namespace'].startswith('bmr-s5c'))
                    self.assertEqual(identity['rootBridge'], lan['bridge'])
                    self.assertLessEqual(len(identity['veth']), 15)
                    counts[identity['bridge']] = counts.get(identity['bridge'], 0)+1
                wrong = dict(mac=plan['lans'][0]['clients'][0]['mac'], ip='192.0.2.1')
                with self.assertRaises(ValueError): client_identity(wrong, subnet, lan)
                with self.assertRaises(ValueError): client_identity(row, subnet, {**lan, 'bridge':'eth0'})
            self.assertEqual(len(names), plan['expected']['lan'])
            self.assertLessEqual(max(counts.values()), 300)

    def test_plan_cannot_substitute_an_external_interface_or_target(self):
        with tempfile.TemporaryDirectory() as directory:
            file=pathlib.Path(directory)/'topology.json'
            plan=topology('multi');file.write_text(json.dumps(plan))
            self.assertEqual(load_plan(file),plan)
            plan['lans'][0]['bridge']='eth0';file.write_text(json.dumps(plan))
            with self.assertRaises(ValueError):load_plan(file)

    def test_all_client_identities_and_whole_router_counts_are_explicit(self):
        for name, ppp, ordinary, dhcp, static in [('multi',500,0,1000,0),('mixed',480,20,800,200),('over-support',501,0,1001,0)]:
            value=topology(name)
            self.assertEqual(value['expected'],dict(wan=ppp+ordinary,lan=dhcp+static,pppoe=ppp,ordinary=ordinary,dhcp=dhcp,static=static))
            self.assertEqual(len({c['address'] for lan in value['lans'] for c in lan['clients']}),dhcp+static)
            self.assertTrue(all(len(p['members'])<=500 for p in value['pools']))
            self.assertEqual(value['expectedWarning'],name=='over-support')
            self.assertEqual(value['physicalWanWires'],1)

    def test_wrong_target_collision_underprovisioning_and_orphan_direct_are_refused(self):
        value=topology('mixed')
        mutations=[lambda v:v.update(ssh='192.0.2.1:22'),
            lambda v:v['pools'][1].update(prefix=v['pools'][0]['prefix']),
            lambda v:v['pools'][1].update(table_base=v['pools'][0]['table_base']),
            lambda v:v['lans'][1]['clients'][0].update(mac=v['lans'][0]['clients'][0]['mac']),
            lambda v:v['lans'][1]['clients'][0].update(address=v['lans'][0]['clients'][0]['address']),
            lambda v:v['lans'][1].update(clientsPerWan=1),
            lambda v:v['lans'][2]['clients'][0].update(directWan='not-in-the-workload'),
            lambda v:v['lans'][2]['clients'][0].update(address='192.0.2.1'),
            lambda v:v.update(expectedWarning=True)]
        for index,mutate in enumerate(mutations):
            wrong=copy.deepcopy(value);mutate(wrong)
            with self.subTest(index=index),self.assertRaises(ValueError):validate(wrong)


if __name__=='__main__':unittest.main()
