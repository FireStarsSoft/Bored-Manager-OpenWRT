"""Pure descriptor/legacy evidence tests; no host network or VM operations."""
import copy
import ipaddress
import unittest
from unittest.mock import patch

from lab_resume import upgrade_argv
import upgrade_fixture as f


def profile():
    return dict(role='upgrade', name='bm-upgrade-acceptance', host='127.0.0.1', port=2223,
                rigRoot='/home/rig/bm-upgrade-acceptance', dataPlane=f.KIND)


def sessions():
    rows = [dict(section='r241%d' % vlan, pool='rig241', device='eth2.%d' % vlan,
                 vlan=vlan, table=10000+vlan, status='up', autostart=True,
                 mac='02:11:22:33:44:%02x' % index, ip='10.241.64.%d' % (index+2),uptime=5,rxBps=0,txBps=0)
            for index, vlan in enumerate((101, 102))]
    return dict(sessions=rows, limit=500, offset=0, total=2, truncated=False, blind=None)


def clients():
    return [dict(mac='02:42:39:00:00:01', ip='10.241.0.100'),
            dict(mac='02:42:39:00:00:02', ip='10.241.0.101')]


def binding_info():
    return dict(name='bm-wanbind', release='2.4.1', apiVersion=2,
                netifd=dict(ok=True), netlink=dict(unverified=0),
                core=dict(ready=True, bindings=0, bound=0, held=0, fallback=0, stranded=0,
                          shadowed=0, waiting=0, disabled=0, refused=0, unverified=0),
                configured=[dict(id='rig241_clients')],
                instances=[dict(id='rig241_clients',ready=True,enabled=True,sticky=True,remap=False,
                    lan='rig241_lan',carrier='eth2',bound=2,clientsPerWan=1,carrying=2,waiting=0,held=0,devices=2)])


def assignments():
    return dict(assignments=[dict(instance='rig241_clients', mac=row['mac'], ip=row['ip'],
                                 wan=wan['section'], pref=20000+i, table=wan['table'])
                             for i, (row, wan) in enumerate(zip(clients(), sessions()['sessions']))])


class UpgradeFixtureTests(unittest.TestCase):
    def test_existing_namespace_api_adds_only_explicit_upgrade_mode(self):
        import transport_clients as tc
        env=f.environment(profile());lan=ipaddress.ip_interface(f.LAN);row=clients()[0]
        self.assertEqual(tc.client_identity(row,lan,upgrade_fixture=env),f.client_identity(row,lan,env))
        old=tc.client_identity(dict(mac=row['mac'],ip='10.10.0.100'),ipaddress.ip_interface('10.10.0.1/21'))
        self.assertEqual(old['schema'],1);self.assertEqual(old['namespace'],'bmr-s5c0001')
        for options in (dict(boundary=True),dict(topology_lan={})):
            with self.assertRaises(ValueError):tc.client_identity(row,lan,upgrade_fixture=env,**options)
        with self.assertRaises(ValueError):tc.client_identity(dict(mac='02:42:39:00:00:03',ip='10.241.0.102'),lan,upgrade_fixture=env)

    def test_transport_child_endpoint_requires_complete_opt_in(self):
        from transport_client import source_address
        env=f.environment(profile());spec=dict(ip='10.241.0.100',peer=f.PEER,topologyLan='rig241_lan',upgradeFixture=env)
        self.assertEqual(str(source_address(spec)),'10.241.0.100')
        for key,wrong in [('peer','10.64.0.1'),('ip','10.10.0.100'),('topologyLan','rig_lan1')]:
            bad=copy.deepcopy(spec);bad[key]=wrong
            with self.subTest(key=key),self.assertRaises(ValueError):source_address(bad)
        bad=copy.deepcopy(spec);del bad['upgradeFixture']
        with self.assertRaises(ValueError):source_address(bad)
        self.assertEqual(str(source_address(dict(ip='10.10.0.100',peer='10.64.0.1'))),'10.10.0.100')

    def test_actual_dhcp_evidence_stays_bound_to_endpoint_boot_and_current_lease(self):
        from dhcp_wire import verified_clients
        env=f.environment(profile());lan=ipaddress.ip_interface(f.LAN)
        rows=[dict(row,state='bound',offer=row['ip'],xid=i+1,leaseSeconds=3600,serverMac='52:54:00:42:24:01')
              for i,row in enumerate(clients())]
        proof=dict(complete=True,ssh='127.0.0.1:2223',requested=2,acknowledged=2,lan=f.LAN,
                   guestBootId='boot',environmentSha256=f.environment_sha(env),clients=rows)
        leases={(row['mac'],row['ip']) for row in rows}
        self.assertEqual(verified_clients(proof,lan,'boot',2,leases,upgrade_fixture=env),rows)
        with self.assertRaises(ValueError):verified_clients(proof,lan,'boot',2,leases)
        for key,wrong in [('ssh','127.0.0.1:2222'),('guestBootId','old'),('complete',False),('environmentSha256','0'*64)]:
            bad=copy.deepcopy(proof);bad[key]=wrong
            with self.subTest(key=key),self.assertRaises(ValueError):verified_clients(bad,lan,'boot',2,leases,upgrade_fixture=env)
        with self.assertRaises(ValueError):verified_clients(proof,lan,'boot',2,set(),upgrade_fixture=env)

    def test_peer_kernel_uses_declared_ppp_gateway_and_real_return_routes(self):
        from peer_state import validate_peer_kernel
        env=f.environment(profile());ips=['10.241.64.2','10.241.64.3']
        peers=[dict(ifname='ppp%d'%i,username='rig',type='pppoe',state='active',ip=ip) for i,ip in enumerate(ips)]
        addresses=[dict(ifname='ppp%d'%i,flags=['UP'],addr_info=[dict(local=f.PEER,address=ip,prefixlen=32)]) for i,ip in enumerate(ips)]
        routes=[dict(dev='ppp%d'%i,dst=ip) for i,ip in enumerate(ips)]
        validate_peer_kernel(peers,addresses,routes,ips,upgrade_fixture=env)
        with self.assertRaises(ValueError):validate_peer_kernel(peers,addresses,routes,ips)
        bad=copy.deepcopy(addresses);bad[0]['addr_info'][0]['local']='10.64.0.1'
        with self.assertRaises(ValueError):validate_peer_kernel(peers,bad,routes,ips,upgrade_fixture=env)
        with self.assertRaises(ValueError):validate_peer_kernel(peers,addresses,routes[1:],ips,upgrade_fixture=env)

    def test_original_kernel_rule_route_oracle_handles_two_legacy_wans_without_wire_fabrication(self):
        from network_recovery import kernel_proof
        env=f.environment(profile());page=sessions();rows=page['sessions']
        inv=dict(sessions=rows,sessionPage=page,assignments=assignments()['assignments'],
                 stats=dict(sessions=2,queueDepth=0),bindingInfo=binding_info(),clients=clients())
        links='1: lo: <LOOPBACK,UP> mtu 65536 link/loopback 00:00:00:00:00:00\n2: eth2: <UP> mtu 1500 link/ether 52:54:00:42:24:02\n'
        rules=['0: from all lookup local'];routes=[]
        for i,row in enumerate(rows):
            device='pppoe-'+row['section'];index=100+i
            links+='%d: %s@eth2: <UP> mtu 1500 link/ether %s\n'%(10+i,row['device'],row['mac'])
            links+='%d: %s: <POINTOPOINT,UP> mtu 1492 link/ppp\n'%(index,device)
            rules += ['10000: from %s lookup %d'%(row['ip'],row['table']),
                      '20000: from all to %s lookup %d'%(row['ip'],row['table']),
                      '%d: from all iif lo lookup %d'%(90000+index,row['table'])]
            routes += ['default via %s dev %s table %d metric %d'%(f.PEER,device,row['table'],row['table']),
                       '%s dev %s scope link src %s'%(f.PEER,device,row['ip']),
                       'local %s dev %s table local scope host src %s'%(row['ip'],device,row['ip'])]
        rules += ['%d: from %s lookup %d'%(row['pref'],row['ip'],row['table']) for row in inv['assignments']]
        rules+=['32766: from all lookup main']
        state=dict(links=links,rules='\n'.join(rules),routes='\n'.join(routes),
            vlans='VLAN Dev name | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\neth2.101 | 101 | eth2\neth2.102 | 102 | eth2\n')
        result=kernel_proof(state,state,inv,inv,require_recreated=False,clients_per_wan=1,upgrade_fixture=env)
        self.assertEqual((result['wanCount'],result['lanCount']),(2,2))
        self.assertNotIn('wanStatus',inv['assignments'][0])
        for key,wrong in [('rules',state['rules']+'\n'+rules[1]),('routes',state['routes'].replace(f.PEER,'10.64.0.1')),
                          ('vlans',state['vlans'].replace('eth2.101 | 101','eth2.101 | 999'))]:
            bad=copy.deepcopy(state);bad[key]=wrong
            with self.subTest(key=key),self.assertRaises(ValueError):kernel_proof(state,bad,inv,inv,
                require_recreated=False,clients_per_wan=1,upgrade_fixture=env)

    def test_upgrade_link_and_peer_plan_never_include_scale_or_unlisted_vlan(self):
        env=f.environment(profile());plan=f.host_link_plan(env)
        self.assertEqual([r['name'] for r in plan],['bmr241-lan','bmr241-tap0','bmr241-wan','bmr241-tap1','bmr241-wan.101','bmr241-wan.102'])
        import pathlib
        text=f.peer_config(pathlib.Path(f.__file__).with_name('accel-ppp.conf.tmpl').read_text(),env)
        listeners=[r for r in text.splitlines() if r.startswith('interface=')]
        self.assertEqual(listeners,['interface=bmr241-wan.101','interface=bmr241-wan.102'])
        self.assertIn('gw-ip-address=10.241.64.1',text);self.assertIn('tcp=127.0.0.1:2431',text)
        self.assertNotIn('interface=re:',text)

    def test_peer_allocator_range_only_emits_addresses_accepted_by_legacy_oracle(self):
        import itertools
        import pathlib
        env=f.environment(profile())
        template=pathlib.Path(f.__file__).with_name('accel-ppp.conf.tmpl').read_text()
        text=f.peer_config(template,env)
        pool=text.split('[ip-pool]\n',1)[1].split('\n[',1)[0]
        ranges=[line for line in pool.splitlines() if line[:1].isdigit()]
        self.assertEqual(ranges,['10.241.64.2-6'])
        first,last=ranges[0].split('-')
        addresses=[str(ipaddress.IPv4Address(first)+offset)
                   for offset in range(int(last)-int(first.rsplit('.',1)[1])+1)]
        self.assertEqual(addresses,['10.241.64.%d' % n for n in range(2,7)])
        for pair in itertools.permutations(addresses,2):
            reply=sessions()
            for row,address in zip(reply['sessions'],pair):row['ip']=address
            with self.subTest(pair=pair):
                self.assertEqual(f.legacy_sessions(reply,dict(sessions=2,queueDepth=0),env),reply['sessions'])
        self.assertEqual(env['peerPool'],'10.241.64.2/29')
        self.assertIn('\n10.64.0.2/19\n',template)

    def test_peer_allocator_fix_preserves_old_endpoint_and_distinctness_refusals(self):
        env=f.environment(profile())
        for pair in [('10.241.64.6','10.241.64.7'),
                     ('10.241.64.0','10.241.64.2'),
                     ('10.241.64.1','10.241.64.2'),
                     ('10.241.64.8','10.241.64.2'),
                     ('10.241.64.2','10.241.64.2')]:
            reply=sessions()
            for row,address in zip(reply['sessions'],pair):row['ip']=address
            with self.subTest(pair=pair),self.assertRaisesRegex(ValueError,'distinct declared peer-pool address'):
                f.legacy_sessions(reply,dict(sessions=2,queueDepth=0),env)

    def test_target_is_exact_named_upgrade_environment(self):
        value = f.environment(profile())
        self.assertEqual(f.validate_environment(value), value)
        self.assertEqual(value['wanCount'], 2)
        for key, wrong in [('role', 'scale'), ('host', '192.0.2.1'), ('port', 2222),
                           ('port', True), ('name', 'anything'), ('dataPlane', None),
                           ('rigRoot', '/home/rig/bm-rig'), ('rigRoot', '/home/../bm-upgrade-acceptance')]:
            p = profile(); p[key] = wrong
            with self.subTest(key=key, wrong=wrong), self.assertRaises(ValueError):
                f.environment(p)

    def test_environment_canonical_binding_refuses_unknown_and_bool_substitution(self):
        good = f.environment(profile()); self.assertEqual(len(f.environment_sha(good)), 64)
        for key, wrong in [('window', True), ('clientCount', 2.0), ('peerCliPort', 2001),
                           ('pool', 'rig500'), ('peerAddress', '10.64.0.1'), ('unknown', 'x')]:
            bad = copy.deepcopy(good); bad[key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                f.validate_environment(bad)
        bad = copy.deepcopy(good); bad['bridges']['lan'] = 'bmr-lan'
        with self.assertRaises(ValueError): f.validate_environment(bad)

    def test_default_launcher_unchanged_and_only_two_disjoint_nics_appended(self):
        value = f.environment(profile()); original = upgrade_argv(value['rigRoot'])
        before = list(original); wired = f.qemu_argv(original, value)
        self.assertEqual(original, before)
        self.assertEqual(wired[:len(original)], original)
        self.assertEqual(original.count('-netdev'), 1)
        self.assertEqual(wired.count('-netdev'), 3)
        self.assertIn('tap,id=upgrade241-lan,ifname=bmr241-tap0,script=no,downscript=no', wired)
        self.assertIn('tap,id=upgrade241-wan,ifname=bmr241-tap1,script=no,downscript=no', wired)
        for wrong in [original+['-netdev', 'tap,id=foreign'],
                      [v.replace('2223-:22', '2222-:22') for v in original],
                      [v.replace('openwrt.img', 'other.img') for v in original]]:
            with self.assertRaises(ValueError): f.qemu_argv(wrong, value)

    def test_client_identity_has_separate_owned_names_and_actual_lease_ip(self):
        env = f.environment(profile()); lan = ipaddress.ip_interface(f.LAN)
        a, b = [f.client_identity(row, lan, env) for row in clients()]
        self.assertEqual((a['namespace'], b['namespace']), ('bmr241c0001', 'bmr241c0002'))
        self.assertEqual(a['rootBridge'], 'bmr241-lan')
        self.assertEqual(a['ip'], '10.241.0.100')
        for row in [dict(mac='02:42:39:00:00:03', ip='10.241.0.100'),
                    dict(clients()[0], ip='10.10.0.100'), dict(clients()[0], ip='10.241.0.1')]:
            with self.assertRaises(ValueError): f.client_identity(row, lan, env)

    def test_original_pool_generator_and_exact_instance_configuration(self):
        import runpy
        import pathlib
        factory = runpy.run_path(str(pathlib.Path(__file__).with_name('load-vm.py')))['pool_spec']
        env = f.environment(profile()); value = f.pool_spec(factory, env)
        original = factory(2, 101)
        self.assertEqual({k:v for k,v in value.items() if k not in ('id','prefix','zone','lan_forward')},
                         {k:v for k,v in original.items() if k not in ('id','prefix','zone','guard')})
        self.assertNotIn('guard',value)
        self.assertEqual(original['guard'],'off')
        self.assertEqual(factory(2,101),original)
        self.assertEqual((value['id'], value['prefix']), ('rig241', 'r241'))
        self.assertEqual((value['zone'],value['lan_forward']),('rig241wan',False))
        self.assertEqual(f.instance_spec(env)['clients_per_wan'], 1)

    def test_legacy_pool_projection_refuses_unknown_factory_shape_types_and_defaults(self):
        import pathlib,runpy
        factory=runpy.run_path(str(pathlib.Path(__file__).with_name('load-vm.py')))['pool_spec']
        original=factory(2,101);env=f.environment(profile())
        changes=[dict(guard='auto'),dict(guard=False),dict(mode='direct'),dict(table_base=True),
            dict(username=1),dict(members=[{'vlan':101}]),dict(carrier='eth0'),dict(prefix='foreign'),
            dict(unknown='foreign')]
        for edit in changes:
            bad={**original,**edit}
            with self.subTest(edit=edit),self.assertRaises(ValueError):f.pool_spec(lambda *a:bad,env)
            self.assertEqual(bad,{**original,**edit})
        missing=copy.deepcopy(original);del missing['guard']
        with self.assertRaises(ValueError):f.pool_spec(lambda *a:missing,env)

    def test_legacy_identity_does_not_fabricate_backend_or_contract_revision(self):
        agent = dict(name='bm-agent', release='2.4.1', apiVersion=3, schema=3, dataSchema=3,
                     guard=dict(armed=False))
        ppp = dict(name='bm-pppoe-pool', release='2.4.1', apiVersion=4)
        binding = dict(name='bm-wanbind', release='2.4.1', apiVersion=2)
        f.legacy_identity(agent, ppp, binding)
        for wrong in [dict(agent, backend='ucode'), dict(agent, apiVersion=True),
                      dict(agent, guard=dict(armed=0)), dict(agent, release='3.0.0')]:
            with self.assertRaises(ValueError): f.legacy_identity(wrong, ppp, binding)

    def test_actual_legacy_page_schema_is_not_a_modern_page(self):
        env = f.environment(profile()); reply = sessions(); original = copy.deepcopy(reply)
        result = f.legacy_sessions(reply, dict(sessions=2, queueDepth=0), env)
        self.assertEqual(result, reply['sessions']); self.assertEqual(reply, original)
        self.assertNotIn('read', reply); self.assertNotIn('complete', reply)
        for mutate in [lambda v:v.update(read=True), lambda v:v.update(total=True),
                       lambda v:v.update(truncated=True), lambda v:v.update(blind={'reason':'unread'}),
                       lambda v:v['sessions'].pop(), lambda v:v['sessions'][1].update(ip=v['sessions'][0]['ip']),
                       lambda v:v['sessions'][0].update(pool='rig500'),
                       lambda v:v['sessions'][0].update(ip='10.241.64.0')]:
            bad = sessions(); mutate(bad)
            with self.assertRaises(ValueError): f.legacy_sessions(bad, dict(sessions=2,queueDepth=0),env)

    def test_legacy_assignment_mapping_uses_real_core_and_independent_wan_rows(self):
        env = f.environment(profile()); raw = assignments(); before = copy.deepcopy(raw)
        selected = f.legacy_assignments(raw, binding_info(), sessions()['sessions'], clients(), env)
        self.assertEqual(raw, before)
        self.assertEqual({r['wanIp'] for r in selected}, {'10.241.64.2','10.241.64.3'})
        self.assertTrue(all('wanStatus' not in r for r in raw['assignments']))
        for change in ['missing', 'foreign-ip', 'same-wan', 'table', 'pref', 'core-held', 'unverified-bool']:
            raw = assignments(); info = binding_info()
            if change=='missing': raw['assignments'].pop()
            elif change=='foreign-ip': raw['assignments'][0]['ip']='10.241.0.103'
            elif change=='same-wan': raw['assignments'][1]['wan']=raw['assignments'][0]['wan']
            elif change=='table': raw['assignments'][0]['table']=10102
            elif change=='pref': raw['assignments'][0]['pref']=True
            elif change=='core-held': info['core']['held']=1
            else: info['netlink']['unverified']=False
            with self.subTest(change=change), self.assertRaises(ValueError):
                f.legacy_assignments(raw, info, sessions()['sessions'], clients(), env)

    def test_instance_only_mapping_refuses_unread_or_foreign_direct_core(self):
        env=f.environment(profile())
        for core in (None,[],{},dict(binding_info()['core'],ready=1),
                     dict(binding_info()['core'],bindings=2,bound=2)):
            info=binding_info();info['core']=core
            with self.subTest(core=core),self.assertRaises(ValueError):
                f.legacy_assignments(assignments(),info,sessions()['sessions'],clients(),env)
        for key in ('bindings','bound','held','fallback','stranded','shadowed','waiting','disabled','refused','unverified'):
            for value in (None,False,'0',1):
                info=binding_info();info['core'][key]=value
                with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                    f.legacy_assignments(assignments(),info,sessions()['sessions'],clients(),env)
            info=binding_info();del info['core'][key]
            with self.subTest(missing=key),self.assertRaises(ValueError):
                f.legacy_assignments(assignments(),info,sessions()['sessions'],clients(),env)

    def test_zero_direct_core_does_not_substitute_for_two_owned_instance_clients(self):
        env=f.environment(profile())
        for mutate in (lambda v:v.update(instances=[]),lambda v:v['instances'].append(copy.deepcopy(v['instances'][0])),
            lambda v:v['instances'][0].update(id='foreign'),lambda v:v['instances'][0].update(bound=1),
            lambda v:v['instances'][0].update(bound=True),lambda v:v['instances'][0].update(carrying=1),
            lambda v:v['instances'][0].update(waiting=1),lambda v:v['instances'][0].update(devices=3),
            lambda v:v.update(configured=[])):
            info=binding_info();mutate(info)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):
                f.legacy_assignments(assignments(),info,sessions()['sessions'],clients(),env)
        for raw in ({'assignments':[]},{'assignments':None},{'assignments':[assignments()['assignments'][0]]}):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                f.legacy_assignments(raw,binding_info(),sessions()['sessions'],clients(),env)


if __name__ == '__main__':
    unittest.main()
