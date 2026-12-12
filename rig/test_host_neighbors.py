import copy
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import host_neighbors as neighbors
from flow_batch import run_batch


OLD=dict(gc_thresh1=128,gc_thresh2=512,gc_thresh3=1024)


def sample():
    return dict(boot='boot-a',kernel='wsl-fixture',netNamespace=1,limits=OLD.copy(),
                counters=dict(entriesMax=10,table_fulls=2,forced_gc_runs=3,unresolved_discards=0))


class NeighborTests(unittest.TestCase):
    def test_traffic_prerequisite_reserves_shared_host_headroom_without_writes(self):
        state=sample()
        self.assertEqual(neighbors.preflight(state,100)['requiredBelowGcThreshold2'],174)
        with self.assertRaisesRegex(ValueError,'no automatic changes'):neighbors.preflight(state,1000)
        state['limits']=neighbors.TARGET.copy()
        self.assertEqual(neighbors.preflight(state,1001)['possibleClientEntries'],1001)
        state['counters']['entriesMax']=3100
        with self.assertRaisesRegex(ValueError,'headroom'):neighbors.preflight(state,1000)
        for clients in [-1,True,None,1002]:
            with self.assertRaises(ValueError):neighbors.preflight(sample(),clients)
        state['counters']['entriesMax']=None
        with self.assertRaisesRegex(ValueError,'unread'):neighbors.preflight(state,0)

    def test_watch_keeps_global_deltas_and_never_promotes_a_failed_flow(self):
        before=sample();after=copy.deepcopy(before);after['counters']['forced_gc_runs']+=4
        report=dict(complete=False,error='payload mismatch');saved=[]
        with patch.object(neighbors,'snapshot',side_effect=[before,after]):
            watch=neighbors.NeighborWatch(report,1,lambda:saved.append(copy.deepcopy(report)))
            watch.start();self.assertTrue(watch.finish())
        self.assertFalse(report['complete']);self.assertEqual(report['error'],'payload mismatch')
        self.assertEqual(report['hostNeighbors']['delta']['forced_gc_runs'],4)
        self.assertEqual(len(saved),2)

    def test_watch_invalidates_green_traffic_for_overflow_read_failure_or_changed_context(self):
        before=sample()
        cases=[]
        for counter in ['table_fulls','unresolved_discards']:
            after=copy.deepcopy(before);after['counters'][counter]+=1;cases.append(after)
        for key in ['boot','kernel','netNamespace','limits']:
            cases.append({**before,key:'changed'})
        cases.append(PermissionError('unread counters'))
        for after in cases:
            with self.subTest(after=after),patch.object(neighbors,'snapshot',side_effect=[before,after]):
                report=dict(complete=False);watch=neighbors.NeighborWatch(report,1,lambda:None)
                watch.start();report['complete']=True
                self.assertFalse(watch.finish());self.assertFalse(report['complete'])
                self.assertIn('afterError',report['hostNeighbors']);self.assertIn('error',report)

    def test_refused_batch_does_not_open_listeners_or_send_client_traffic(self):
        clients=[dict(ip=f'10.10.{i//250}.{i%250+2}',index=i+1,wan='ppp1') for i in range(1000)]
        with patch.object(neighbors,'snapshot',side_effect=[sample(),sample()]), \
                patch('flow_batch.socket.socket') as sock,patch('flow_batch.subprocess.run') as run:
            report=run_batch(clients,{},lambda:None)
        self.assertFalse(report['complete']);self.assertIn('headroom',report['error'])
        sock.assert_not_called();run.assert_not_called()
        self.assertIn('after',report['hostNeighbors'])

    def test_missing_before_snapshot_never_becomes_a_zero_baseline(self):
        with patch.object(neighbors,'snapshot',side_effect=[PermissionError('unread baseline'),sample()]):
            report=dict(complete=False);watch=neighbors.NeighborWatch(report,1,lambda:None)
            with self.assertRaises(PermissionError):watch.start()
            self.assertFalse(watch.finish())
        self.assertNotIn('before',report['hostNeighbors']);self.assertNotIn('delta',report['hostNeighbors'])

    def test_global_gauge_is_not_summed_and_cpu_overflows_are_summed(self):
        text='entries forced_gc_runs table_fulls unresolved_discards\n0400 a 3 0\n0401 b 4 1\n'
        self.assertEqual(neighbors.counters(text),dict(entriesMin=1024,entriesMax=1025,
            forced_gc_runs=21,table_fulls=7,unresolved_discards=1))
        for bad in ['',text.splitlines()[0],text+'0 0\n',text.replace(' a ',' zz ')]:
            with self.assertRaises(ValueError): neighbors.counters(bad)

    def test_proposal_only_raises_and_delta_rejects_changed_context(self):
        self.assertEqual(neighbors.proposed(OLD),neighbors.TARGET)
        high=dict(gc_thresh1=4096,gc_thresh2=8192,gc_thresh3=16384)
        self.assertEqual(neighbors.proposed(high),high)
        before=sample(); after=copy.deepcopy(before); after['counters']['table_fulls']+=8
        self.assertEqual(neighbors.compare(before,after)['table_fulls'],8)
        for key in ['boot','kernel','netNamespace','limits']:
            bad=copy.deepcopy(after); bad[key]='different'
            with self.assertRaises(ValueError): neighbors.compare(before,bad)
        after['counters']['table_fulls']=1
        with self.assertRaises(ValueError): neighbors.compare(before,after)

    def test_write_order_keeps_thresholds_ordered_in_both_directions(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(neighbors,'SYS',pathlib.Path(directory)):
            for key,value in OLD.items(): (neighbors.SYS/key).write_text(str(value))
            journal=[]; states=[]
            neighbors.replace(OLD,neighbors.TARGET,journal,lambda: states.append(neighbors.ordered(neighbors.values())))
            self.assertEqual([r['key'] for r in journal],list(reversed(neighbors.KEYS)))
            self.assertEqual(neighbors.values(),neighbors.TARGET)
            journal=[]
            neighbors.replace(neighbors.TARGET,OLD,journal,lambda: states.append(neighbors.ordered(neighbors.values())))
            self.assertEqual([r['key'] for r in journal],list(neighbors.KEYS))
            self.assertEqual(neighbors.values(),OLD)

    def test_restore_requires_same_host_owned_values_and_idle_global_table(self):
        before=sample(); activation=dict(before=before,proposed=neighbors.TARGET)
        current=copy.deepcopy(before); current['limits']=neighbors.TARGET.copy()
        neighbors.restore_allowed(current,activation)
        # A partly interrupted enable/restore may recover only exact old/new values.
        current['limits']['gc_thresh1']=OLD['gc_thresh1']
        neighbors.restore_allowed(current,activation)
        for change in [dict(boot='new-boot'),dict(netNamespace=2),
                       dict(limits={**current['limits'],'gc_thresh3':9000}),
                       dict(counters={**current['counters'],'entriesMax':512})]:
            with self.assertRaises(ValueError): neighbors.restore_allowed({**current,**change},activation)

    def test_concurrent_change_is_never_overwritten_and_partial_write_is_journaled(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(neighbors,'SYS',pathlib.Path(directory)):
            for key,value in OLD.items(): (neighbors.SYS/key).write_text(str(value))
            journal=[]
            def concurrent():
                if journal and journal[-1]['written']:
                    (neighbors.SYS/'gc_thresh2').write_text('900')
            with self.assertRaisesRegex(ValueError,'concurrent'):
                neighbors.replace(OLD,neighbors.TARGET,journal,concurrent)
            self.assertEqual(neighbors.values()['gc_thresh2'],900)
            self.assertEqual(journal,[dict(key='gc_thresh3',before=1024,after=8192,written=True)])
