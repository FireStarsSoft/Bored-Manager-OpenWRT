import copy
import unittest

from pass_observer import analyze
from test_pass_totals import totals


def fixture(windows):
    boot='11111111-2222-3333-4444-555555555555';paths=['/proc/10','/proc/20','/proc/30']
    rows=[dict(kind='header',schema=1,boot=boot,processes=paths)]
    for index,window in enumerate(windows):
        rows.append(dict(kind='sample',index=index,at=100+index,monotonicMs=index*1000,cpu='cpu 1',memory='MemAvailable: 1000000',
            observerMs=5,processes=[dict(path=p,stat='present',status='present',fd=10) for p in paths],
            **{name:dict(ms=2,value=dict(passTotals=totals(window),**{key:dict(totalMs=window[-1],dumpMs=window[-1]-1)}))
               for name,key in [('pppoe','pass'),('binding','timings')]}))
    return rows+[dict(kind='footer',stopped=True,boot=boot,samples=len(windows))]


class ObserverTests(unittest.TestCase):
    def test_one_slow_pass_is_exact_but_a_missed_interval_does_not_mislabel_fast_phases(self):
        value=analyze(fixture([[10],[10,4001],[10,4001,4500,20]]))
        self.assertTrue(value['collectionComplete']);self.assertEqual(len(value['events']),4)
        self.assertEqual(value['events'][0]['exactSinglePassMs'],4001)
        self.assertEqual(value['events'][0]['phases']['dumpMs'],4000)
        self.assertIsNone(value['events'][2]['exactSinglePassMs']);self.assertIsNone(value['events'][2]['phases'])

    def test_truncation_reboot_clock_and_missing_stats_never_make_clean_collection(self):
        rows=fixture([[10],[10,20]])
        self.assertEqual(analyze(rows)['events'],[])
        for bad in [rows[:-1],rows+[rows[-1]],rows[:1]+rows[2:]]:
            with self.assertRaises(ValueError):analyze(bad)
        bad=copy.deepcopy(rows);bad[-1]['boot']='aaaaaaaa-2222-3333-4444-555555555555'
        with self.assertRaises(ValueError):analyze(bad)
        bad=copy.deepcopy(rows);bad[2]['monotonicMs']=0
        with self.assertRaises(ValueError):analyze(bad)
        for change in [dict(pppoe=dict(error='timeout')),dict(processes=[])]:
            bad=copy.deepcopy(rows);bad[2].update(change)
            self.assertFalse(analyze(bad)['collectionComplete'])


if __name__=='__main__':unittest.main()
