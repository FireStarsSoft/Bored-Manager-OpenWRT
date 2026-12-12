import json
import pathlib
import runpy
import unittest

from direct_load import pool_spec, validate_previous, payload_args


class DirectLoadTests(unittest.TestCase):
    def test_payload_requests_match_actual_ubus_contract(self):
        contract = json.loads((pathlib.Path(__file__).resolve().parent.parent/'packages/contract/bm.pppoe.json').read_text())
        for method in ['pool_check','pool_create','pool_set']:
            args = payload_args(method,'rig_direct1','/tmp/bm-pool.Abc123')
            declared = contract['methods'][method]
            self.assertLessEqual(set(args),set(declared['args']))
            self.assertLessEqual(set(declared['required']),set(args))
            self.assertEqual(args['source'],'/tmp/bm-pool.Abc123')
            self.assertEqual(args.get('guard'),'off' if declared['guard']=='arm' else None)
        with self.assertRaises(ValueError): payload_args('pool_delete','rig_direct1','/tmp/bm-pool.Abc123')

    def test_six_pools_do_not_reuse_slots_tables_or_names(self):
        specs = [pool_spec(n,500) for n in range(1,7)]
        slots = [m['vlan'] for s in specs for m in s['members']]
        self.assertEqual(slots,list(range(1,3001)))
        tables = [s['table_base']+m['vlan'] for s in specs for m in s['members']]
        self.assertEqual(tables,list(range(14001,17001)))
        self.assertFalse(set(tables)&set(range(10101,12101)))
        names = ['pppoe-'+s['prefix']+str(m['vlan']) for s in specs for m in s['members']]
        self.assertEqual(len(set(names)),3000)
        self.assertLessEqual(max(map(len,names)),15)
        for spec in specs:
            self.assertEqual((spec['carrier'],spec['carrier_mode'],spec['mac_mode']),('eth2','direct','inherit'))

    def test_growth_refuses_replay_shrinking_or_changed_identity(self):
        spec = pool_spec(2,10)
        validate_previous(None,spec,0)
        previous = {'id':'rig_direct2','prefix':'rd2','mode':'multi','carrier':'eth2',
                    'carrierMode':'direct','macMode':'inherit','tableBase':14000,'zone':'bmwanpool',
                    'credentialsMatch':True,'slots':[501]}
        validate_previous(previous,spec,1)
        for key,value in [('carrier','eth1'),('macMode','auto'),('tableBase',14500),
                          ('slots',[1]),('credentialsMatch',False)]:
            with self.assertRaises(ValueError): validate_previous({**previous,key:value},spec,1)
        for before,count in [(None,1),(previous,0),(previous,10),(previous,11)]:
            with self.assertRaises(ValueError): validate_previous(before,spec,count)
        for group,count in [(0,1),(7,1),(1,0),(1,501),(True,1),(1,True)]:
            with self.assertRaises(ValueError): pool_spec(group,count)

    def test_direct_loader_refuses_other_targets_or_observation(self):
        require = runpy.run_path(str(pathlib.Path(__file__).with_name('load-direct-vm.py')))['require_vm']
        for environment in [{},{'RIG_TARGET':'router','RIG_MODE':'maintenance'},
                            {'RIG_TARGET':'vm','RIG_MODE':'observe'}]:
            with self.assertRaises(ValueError): require(environment)
        require({'RIG_TARGET':'vm','RIG_MODE':'maintenance'})


if __name__=='__main__': unittest.main()
