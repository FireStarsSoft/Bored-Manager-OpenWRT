import pathlib
import runpy
import unittest
import copy
import datetime as dt

from test_pass_observer import fixture

TOOL=runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-observer.py')))


class ContextTests(unittest.TestCase):
    def test_resource_windows_cover_rpc_delay_and_keep_missing_host_context_incomplete(self):
        windows=[[10]*(i+1) if i<7 else [10]*7+[4001]+[10]*(i-7) for i in range(11)]
        guest=fixture(windows)
        def stat(t):
            fields=['S']+['0']*24;fields[11]=str(t*10);fields[12]=str(t*2);fields[19]='7'
            return '42 (task) '+' '.join(fields)
        def cpu(t):return 'cpu '+str(t*20)+' 0 '+str(t*10)+' '+str(t*70)+' 0 0 0 0'
        for i,row in enumerate(guest[1:-1]):
            t=i+(4 if i>7 else 0);row.update(at=100+t,monotonicMs=t*1000,cpu=cpu(100+t),observerMs=4000 if i==7 else 5)
            for p in row['processes']:p.update(stat=stat(100+t),status='VmRSS: 1000 kB\n')
        host=[dict(at=dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(),monotonic=t,
                   cpu=cpu(t),qemuStat=stat(t),pressure=None) for t in range(90,125)]
        got=TOOL['context'](guest,host)
        self.assertTrue(got['complete']);self.assertEqual(len(got['resourceContext']),2)
        event=got['resourceContext'][0]
        self.assertGreaterEqual(event['guestWindow']['cpuReadIntervalMs'],12000)
        self.assertFalse(event['causalAttribution']);self.assertFalse(event['hostPressure']['read'])
        self.assertFalse(TOOL['context'](guest,host[:12])['complete'])
        broken=copy.deepcopy(host);broken[1]['monotonic']=0
        with self.assertRaises(ValueError):TOOL['context'](guest,broken)

    def test_cpu_identity_and_missing_pressure_do_not_become_zero(self):
        def stat(user,system,start=7):
            fields=['S']+['0']*24
            fields[11]=str(user);fields[12]=str(system);fields[19]=str(start)
            return '42 (name with ) char) '+' '.join(fields)
        got=TOOL['proc_delta'](stat(10,20),stat(20,35))
        self.assertEqual(got['delta']['user'],10);self.assertEqual(got['delta']['system'],15)
        for changed in [stat(20,35,8),stat(9,20)]:
            with self.assertRaises(ValueError):TOOL['proc_delta'](stat(10,20),changed)
        self.assertFalse(TOOL['pressure_delta'](None,None)['read'])
        self.assertEqual(TOOL['pressure_delta']('some avg10=1 total=10','some avg10=2 total=30')['someStallMicroseconds'],20)
        self.assertEqual(TOOL['pressure_delta']({'cpu':'some avg10=1 total=10'},
            {'cpu':'some avg10=2 total=30'})['someStallMicroseconds'],20)
        with self.assertRaises(ValueError):TOOL['pressure_delta']('some total=30','some total=10')


if __name__=='__main__':unittest.main()
