import copy
import os
import pathlib
import runpy
import sys
import unittest

HERE=pathlib.Path(__file__).parent
RIG=pathlib.Path(os.environ.get('BM_NOTIFY_TEST_RIG',str(HERE)))
if str(RIG) not in sys.path:sys.path.insert(0,str(RIG))
TOOL=runpy.run_path(str(HERE/'notify-converge-vm.py'))

def runtime():
    return {'pppoe':{'sessions':500,'redials':2,'live':{'subscribed':True,'detached':False}},
            'processes':{name:[[index+1,1000]] for index,name in enumerate(TOOL['PROCESS_NAMES'])},
            'sessions':{'r'+str(i):{'up':True,'l3Device':'pppoe-r'+str(i),'uptime':10} for i in range(5101,5601)}}

class NotifyConvergeTests(unittest.TestCase):
    def test_schedule_is_reproducible_and_only_owns_ten_auxiliary_interfaces(self):
        plan=TOOL['event_plan'](42);self.assertEqual(plan,TOOL['event_plan'](42));self.assertNotEqual(plan,TOOL['event_plan'](43))
        self.assertEqual(len(plan),24);self.assertEqual([r['kind'] for r in plan[-4:]],['burst-up','burst-down','reload','delete'])
        state=dict.fromkeys(TOOL['NAMES'],False)
        for event in plan[:20]:
            self.assertEqual(len(event['targets']),1)
            for name,value in event['targets'].items():
                self.assertIn(name,TOOL['NAMES']);self.assertIs(value,not state[name]);state[name]=value
        for bad in (-1,2**32,True):
            with self.assertRaises(ValueError):TOOL['event_plan'](bad)

    def test_truth_is_not_invented_for_missing_status_or_multiple_addresses(self):
        self.assertEqual(TOOL['truth_value']({'up':False,'ipv4-address':[]}),{'up':False,'l3Device':'','ipv4':None})
        for bad in (None,{}, {'up':0},{'up':True,'ipv4-address':[{},{}]}):
            with self.assertRaises(ValueError):TOOL['truth_value'](bad)

    def test_exact_name_readable_views_and_both_ipv4_wire_shapes(self):
        truth=TOOL['truth_value']({'up':True,'l3_device':'br-bmn0','ipv4-address':[{'address':'198.18.200.1','mask':32}]})
        common={'name':'bmn0','up':True,'l3Device':'br-bmn0'}
        for field,address in (('interfaces','198.18.200.1/32'),('wans',{'addr':'198.18.200.1','mask':32})):
            row={**common,'ipv4':address};reply={'read':True,field:[{**row,'name':'bmn00'},row]}
            self.assertTrue(TOOL['view_matches'](reply,field,'bmn0',truth))
            for altered in ({'read':False},{field:[{**row,'name':'bmn00'}]},
                            {field:[{**row,'read':False}]},{field:[{**row,'up':False}]},
                            {field:[{**row,'l3Device':'wrong'}]},{field:[row,row]}):
                self.assertFalse(TOOL['view_matches']({**reply,**altered},field,'bmn0',truth))

    def test_deletion_requires_readable_absence_and_uses_exact_names(self):
        value={'agent':{'read':True,'interfaces':[{'name':'bmn00'}]},'binding':{'read':True,'wans':[]}}
        self.assertTrue(TOOL['views_absent'](value,['bmn0']))
        value['binding']['read']=False;self.assertFalse(TOOL['views_absent'](value,['bmn0']))
        value['binding']={'read':True,'wans':[{'name':'bmn0'}]};self.assertFalse(TOOL['views_absent'](value,['bmn0']))

    def test_down_wan_null_device_is_absent_but_missing_field_is_unread(self):
        truth={'up':False,'l3Device':'','ipv4':None}
        row={'name':'bmn0','up':False,'l3Device':None,'ipv4':None}
        self.assertTrue(TOOL['view_matches']({'read':True,'wans':[row]},'wans','bmn0',truth))
        del row['l3Device']
        self.assertFalse(TOOL['view_matches']({'read':True,'wans':[row]},'wans','bmn0',truth))

    def test_convergence_keeps_conservative_truth_interval_and_rejects_bad_time(self):
        self.assertAlmostEqual(TOOL['convergence_ms'](1,3.5),2500)
        for pair in ((2,1),(None,1),(True,2)):
            with self.assertRaises(ValueError):TOOL['convergence_ms'](*pair)

    def test_reconnect_redial_restart_sticky_and_missing_processes_fail(self):
        before=runtime();mapping={'m'+str(i):'r'+str(5101+i//2) for i in range(1000)}
        self.assertEqual(TOOL['invariants'](before,copy.deepcopy(before),mapping,dict(mapping)),[])
        for kind in ('redial','pid','uptime','device','subscription','sessions','processes'):
            after=copy.deepcopy(before)
            if kind=='redial':after['pppoe']['redials']+=1
            elif kind=='pid':after['processes']['netifd'][0][0]+=99
            elif kind=='uptime':after['sessions']['r5101']['uptime']=0
            elif kind=='device':after['sessions']['r5101']['l3Device']='replacement'
            elif kind=='subscription':after['pppoe']['live']['detached']=True
            elif kind=='sessions':after['pppoe']['sessions']=499
            else:after['processes']={}
            self.assertTrue(TOOL['invariants'](before,after,mapping,mapping),kind)
        moved=dict(mapping);moved['m0']='r5600';self.assertTrue(TOOL['invariants'](before,before,mapping,moved))

    def test_cleanup_checks_original_uci_bytes_and_rules_independently(self):
        sha='a'*64;fn=TOOL['cleanup_errors']
        self.assertEqual(fn(b'uci',b'uci',sha,sha,b'rules',b'rules'),[])
        self.assertEqual(len(fn(b'uci',b'changed',sha,'b'*64,b'rules',b'changed')),3)
        self.assertEqual(len(fn(b'',b'',None,None,b'',b'')),3)

if __name__=='__main__':unittest.main()
