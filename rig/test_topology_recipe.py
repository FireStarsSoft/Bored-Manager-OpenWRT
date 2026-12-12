import copy
import unittest
from load_topology import topology
from topology_recipe import recipe, verify_notices


class RecipeTests(unittest.TestCase):
    def test_captured_notices_do_not_mask_exceptions_or_errors(self):
        plan=topology('multi')
        logs=['bm-agent: notice pool rig500: removed 500 interface(s)',
            'bm-agent: notice pool rig_multi1: 250 interface(s) added, 0 removed, 0 rewritten',
            'bm-agent: notice pool rig_multi2: 250 interface(s) added, 0 removed, 0 rewritten']
        stderr=('\n'.join(logs)+'\n').encode();verify_notices(stderr,dict(logs=logs),plan)
        for changed in [stderr+b'Runtime error\n',b'',stderr.replace(b'notice',b'error',1)]:
            with self.assertRaises(ValueError):verify_notices(changed,dict(logs=logs),plan)
        with self.assertRaises(ValueError):verify_notices(stderr,dict(logs=logs+['other']),plan)

    def test_plain_wan_routes_and_static_client_bindings_share_the_declared_identities(self):
        plan=topology('mixed');result=recipe(plan)
        ordinary={r['name']:r['options'] for r in result['network'] if r['type']=='interface' and r['name'].startswith('rn')}
        self.assertEqual(len(ordinary),20)
        bindings=[r for r in result['binder'] if r['type']=='direct']
        self.assertEqual(len(bindings),200)
        self.assertEqual({int(r['options']['pref']) for r in bindings},set(range(19000,19200)))
        for row in bindings:
            client=next(c for c in plan['lans'][2]['clients'] if c['address']==row['options']['ip'])
            self.assertEqual(row['options']['wan'],client['directWan'])
            self.assertEqual(row['options']['lan'],'rig_lan3')
            self.assertIn('ip4table',ordinary[row['options']['wan']])
            self.assertEqual(row['options']['table'],ordinary[row['options']['wan']]['ip4table'])

    def test_instances_use_separate_rule_bands_and_dnsmasq_files(self):
        for name in ['multi','mixed','over-support']:
            result=recipe(topology(name))
            rows=[r['options'] for r in result['binder'] if r['type']=='instance']
            self.assertLess(int(rows[0]['catch_all_pref']),int(rows[1]['rule_pref_base']))
            self.assertEqual(len({r['options']['leasefile'] for r in result['dns']}),2)
            for dns in result['dns']:
                dhcp=next(r for r in result['dhcp'] if r['options'].get('instance')==dns['name'])
                self.assertIn(dhcp['options']['interface'],dns['options']['interface'])
            self.assertNotIn('wan',{r['name'] for r in result['network']})
            self.assertNotIn('lan',{r['name'] for r in result['network']})

    def test_changed_network_or_external_target_cannot_be_rendered(self):
        plan=topology('multi');bad=copy.deepcopy(plan);bad['ssh']='192.0.2.1:22'
        with self.assertRaises(ValueError):recipe(bad)
        bad=copy.deepcopy(plan);bad['pools'][0]['carrier']='eth1'
        with self.assertRaises(ValueError):recipe(bad)


if __name__=='__main__':unittest.main()
