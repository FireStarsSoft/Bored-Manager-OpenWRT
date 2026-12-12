import copy
import unittest

from load_topology import topology
from topology_state import inventory_proof, kernel_proof


def fixture(variant):
    plan=topology(variant)
    infos=dict(agent=dict(interfaces=dict(complete=True),backend='ucode',guard=dict(armed=False),
               native=dict(compatible=True,rulesSafe=True,autoQualified=False)),pppoe=dict(read=True,complete=True),
               wanbind=dict(read=True,complete=True,instances=[]))
    sessions=[];ip=1
    for pool in plan['pools']:
        for member in pool['members']:
            sessions.append(dict(section=pool['prefix']+str(member['vlan']),pool=pool['id'],vlan=member['vlan'],
                device=pool['carrier'],table=pool['table_base']+member['vlan'],status='up',ip=f'10.64.{ip//256}.{ip%256}'))
            ip+=1
    assignments={};bindings=[];clients=[];static_index=0
    for group,lan in enumerate(plan['lans'],1):
        available=[w for w in sessions if w['device']==lan['carrier']]
        if lan['dhcpClients']:
            infos['wanbind']['instances'].append(dict(id=lan['instance'],bound=lan['dhcpClients'],waiting=0))
            assignments[lan['instance']]=[]
        for i,c in enumerate(lan['clients']):
            # Different ACK allocation order from the plan is intentional.
            ip=lan['clients'][-i-1]['address'] if c['method']=='dhcp' else c['address']
            clients.append(dict(mac=c['mac'],ip=ip))
            if c['method']=='dhcp':
                wan=available[i%len(available)]
                row=dict(ip=ip,mac=c['mac'],wan=wan['section'],wanIp=wan['ip'],wanStatus='bound',table=wan['table'],pref=20000+(group-1)*11000+i)
                assignments[lan['instance']].append(row)
                bindings.append({**row,'id':lan['instance']+'-'+ip,'source':lan['instance']})
            else:
                wan=next(w for w in plan['ordinaryWans'] if w['name']==c['directWan'])
                bindings.append(dict(id=f'rig_static{c["index"]:04d}',source='manual',ip=ip,wan=wan['name'],
                                     table=wan['table'],pref=19000+static_index,lan=lan['name']))
                static_index+=1
    ordinary={w['name']:dict(up=True,proto='static',l3_device=w['device'],
               **{'ipv4-address':[dict(address=w['address'],mask=w['prefix'])]}) for w in plan['ordinaryWans']}
    return [plan,infos,sessions,assignments,bindings,ordinary,clients]


class TopologyStateTests(unittest.TestCase):
    def test_kernel_requires_each_actual_rule_route_and_vlan_and_rejects_stale_owned_rules(self):
        args=fixture('multi');plan=args[0];sessions=args[2];clients=inventory_proof(*args)
        rules=['0: from all lookup local','32766: from all lookup main','32767: from all lookup default'];routes=[];links=[]
        vlans=['VLAN Dev name | VLAN ID','Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD',
               'eth2.101 | 101 | eth2','eth2.102 | 102 | eth2','br-lan.31 | 31 | br-lan','br-lan.32 | 32 | br-lan']
        for index,row in enumerate(sessions,100):
            name='pppoe-'+row['section'];table=row['table'];address=row['ip']
            links.append(f'{index}: {name}: <POINTOPOINT,UP> mtu 1492 link/ppp')
            rules += [f'10000: from {address} lookup {table}',f'20000: from all to {address} lookup {table}',f'{90000+index}: from all iif lo lookup {table}']
            routes += [f'default via 10.64.0.1 dev {name} table {table} metric {table}',f'local {address} dev {name} table local scope host src {address}']
        rules += [f'{c["pref"]}: from {c["ip"]} lookup {c["table"]}' for c in clients]
        state={k:'\n'.join(v) for k,v in dict(rules=rules,routes=routes,links=links,vlans=vlans).items()}
        self.assertTrue(kernel_proof(plan,sessions,clients,state)['complete'])
        for change in [lambda s:s.update(rules=s['rules']+'\n'+rules[-1]),
                       lambda s:s.update(rules=s['rules']+'\n25000: from 10.31.3.1 lookup 10001'),
                       lambda s:s.update(routes=s['routes'].replace('dev pppoe-rm11 table 10001','dev pppoe-rm21 table 10001')),
                       lambda s:s.update(routes=s['routes']+'\n'+routes[0]),
                       lambda s:s.update(vlans=s['vlans'].replace('br-lan.31 | 31','br-lan.31 | 32'))]:
            bad=copy.deepcopy(state);change(bad)
            with self.assertRaises(ValueError):kernel_proof(plan,sessions,clients,bad)

    def test_actual_dhcp_and_static_mapping_at_all_three_topologies(self):
        for name in ['multi','mixed','over-support']:
            args=fixture(name);selected=inventory_proof(*args)
            self.assertEqual(len(selected),args[0]['expected']['lan'])
            self.assertEqual(sum(c['method']=='static' for c in selected),args[0]['expected']['static'])
            self.assertEqual(selected[0]['ip'],args[6][0]['ip'])

    def test_cross_pool_stale_unread_missing_duplicate_and_static_mismatch_are_not_accepted(self):
        mutations=[lambda a:a[1]['wanbind'].update(read=False),
            lambda a:a[1]['agent']['native'].update(autoQualified=True),
            lambda a:a[2].pop(),lambda a:a[2].append(a[2][0]),
            lambda a:a[3]['rig_multi1'][0].update(wan='rm21'),
            lambda a:a[3]['rig_multi1'][0].update(wanIp='10.64.255.255'),
            lambda a:a[4].pop(),lambda a:a[4][-1].update(wan='rn0001'),
            lambda a:a[5]['rn0001'].update(up=False),
            lambda a:a[6][0].update(ip='10.31.0.99'),lambda a:a[6][0].update(mac=a[6][1]['mac'])]
        for i,mutate in enumerate(mutations):
            args=fixture('mixed');mutate(args)
            with self.subTest(case=i),self.assertRaises(ValueError):inventory_proof(*args)


if __name__=='__main__':unittest.main()
