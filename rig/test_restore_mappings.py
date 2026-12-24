import copy
import pathlib
import runpy
import unittest

from test_network_window import workload

TOOL=runpy.run_path(str(pathlib.Path(__file__).with_name('restore-mappings.py')))


class MappingRecoveryTests(unittest.TestCase):
    def test_only_different_clients_are_planned_and_foreign_identity_is_refused(self):
        _,before=workload();current=copy.deepcopy(before)
        for index in [0,1]:
            wan=current['sessions'][1-index]
            current['assignments'][index].update(wan=wan['section'],table=wan['table'],wanIp=wan['ip'])
        plan=TOOL['restore_plan'](before,current)
        self.assertEqual({r['mac'] for r in plan},{r['mac'] for r in before['assignments'][:2]})
        self.assertEqual(TOOL['restore_plan'](before,before),[])
        current['assignments'][0]['ip']='10.10.7.251'
        with self.assertRaises(ValueError):TOOL['restore_plan'](before,current)

    def test_all_needed_seats_are_freed_before_pin_and_unknown_hold_is_recovered(self):
        plan=[dict(mac='a',wan='one'),dict(mac='b',wan='two')];calls=[];events=[]
        def call(method,body):
            calls.append((method,body['mac']))
            return dict(ok=True,mac=body['mac'],wan=body.get('wan'),evicted=None)
        TOOL['restore_choices'](plan,call,events)
        self.assertEqual(calls,[('unassign','a'),('unassign','b'),('pin','a'),('pin','b')])
        calls.clear()
        def uncertain(method,body):
            reply=call(method,body)
            if method=='unassign' and body['mac']=='b':raise TimeoutError('lost acknowledgement')
            return reply
        with self.assertRaisesRegex(ValueError,'lost acknowledgement'):TOOL['restore_choices'](plan,uncertain,[])
        self.assertEqual(calls[-2:],[('pin','a'),('pin','b')])
        def wrong(method,body):
            return {**call(method,body),'evicted':'someone'}
        with self.assertRaisesRegex(ValueError,'exact free seat'):TOOL['restore_choices'](plan,wrong,[])


if __name__=='__main__':unittest.main()
