import copy
import json
import pathlib
import runpy
import tempfile
import unittest
from pass_totals import validate, aggregate_window, distribution
from measurement_quality import quality_problems
from test_measurement_quality import record, process


def totals(durations, outcomes=None, generation=0):
    value = dict(schema=1, clock='monotonic', budgetMs=3000, generation=generation,
                 attempts=len(durations), completed=0, unread=0, errors=0, clockErrors=0,
                 samples=0, totalMs=0, overBudget=0, histogram={}, maxMs=None)
    for ms, outcome in zip(durations, outcomes or ['completed'] * len(durations)):
        value[outcome] += 1
        if ms is None:
            value['clockErrors'] += 1
            continue
        value['samples'] += 1
        value['totalMs'] += ms
        value['maxMs'] = ms if value['maxMs'] is None else max(ms, value['maxMs'])
        value['overBudget'] += ms > 3000
        key = str(min(ms, 3001))
        value['histogram'][key] = value['histogram'].get(key, 0) + 1
    value['read'] = value['samples'] > 0 and value['clockErrors'] == 0
    return value


def window(*values):
    return {'samples': [{'pppoe': {'value': {'passTotals': v}}} for v in values]}


class PassTotalsTests(unittest.TestCase):
    def test_all_intervening_samples_and_exact_rank_without_expansion(self):
        first = totals([9999])  # Startup is preserved but outside this window.
        last = totals([9999] + list(range(1, 101)))
        result = aggregate_window(window(first, last), 'pppoe')
        self.assertEqual(result['samples'], 100)
        self.assertEqual((result['firstAttempt'], result['lastAttempt']), (1, 101))
        self.assertEqual(result['overBudget'], 0)
        answer = distribution(result)
        self.assertEqual((answer['min'], answer['median'], answer['p95'], answer['max']), (1, 50.5, 95, 100))
        result.update(samples=1000000000, histogram={'17': 1000000000})
        self.assertEqual(distribution(result)['p95'], 17)

    def test_overrun_between_polls_cannot_be_hidden_by_the_last_fast_pass(self):
        result = aggregate_window(window(totals([1]), totals([1, 7500, 2])), 'pppoe')
        self.assertEqual((result['overBudget'], result['maxUpperBoundMs']), (1, 7500))
        self.assertEqual(distribution(result)['max'], 7500)
        result = aggregate_window(window(totals([9999]), totals([9999, 7500, 2])), 'pppoe')
        answer = distribution(result)
        self.assertIsNone(answer['max'])  # A historical maximum is not this window's maximum.
        self.assertEqual(answer['maxUpperBoundMs'], 9999)
        self.assertIsNone(answer['median'])
        self.assertTrue(answer['overflowBucketCensored'])

    def test_malformed_counter_duration_histogram_and_identity_fail(self):
        good = totals([0, 2, 3000, 9000, None], ['completed', 'completed', 'unread', 'errors', 'completed'])
        self.assertIs(validate(good), good)
        changes = [dict(attempts=6), dict(completed=0), dict(samples=3), dict(read=True),
                   dict(clockErrors=0), dict(overBudget=0), dict(maxMs=8000), dict(totalMs=4),
                   dict(generation=True), dict(schema=True), dict(clock='wall'), dict(budgetMs=3001),
                   dict(histogram={'01': 4}), dict(histogram={'3002': 4}), dict(histogram={'0': True}),
                   dict(histogram={}), dict(totalMs=float('nan')), dict(totalMs=float('inf'))]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate({**good, **change})
        self.assertIs(validate(totals([]))['read'], False)
        self.assertEqual(validate(totals([3000]))['overBudget'], 0)

    def test_reset_missing_reversed_and_impossible_delta_are_rejected(self):
        first = totals([1, 5000])
        for last in [None, totals([1]), totals([1, 5000, 3], generation=1),
                     totals([1, 1, 5000]), totals([2, 5000, 3])]:
            # All lifetime shapes except None are valid in isolation.
            if last is not None: validate(last)
            if last == totals([1, 1, 5000]):
                # A valid extension is accepted even when histogram order changes.
                self.assertEqual(aggregate_window(window(first, last), 'pppoe')['samples'], 1)
                continue
            with self.subTest(last=last), self.assertRaises(ValueError):
                aggregate_window(window(first, last), 'pppoe')
        # Both snapshots are internally valid, but the maximum cannot increase
        # without a new overflow sample.
        with self.assertRaises(ValueError):
            aggregate_window(window(totals([5000]), totals([6000, 1])), 'pppoe')
        with self.assertRaises(ValueError):aggregate_window(window(first), 'pppoe')

    def test_errors_unread_bad_clock_between_polls_fail_the_quality_gate(self):
        base = record()
        base['schema'] = 4
        for i, sample in enumerate(base['samples']):
            sample['pppoe']['value']['passTotals'] = totals([1] * (i + 1))
            sample['binding']['value'].update(ticks=i+1, passTotals=totals([2] * (i + 1)))
        self.assertEqual(quality_problems(base, 3), [])
        for field, ms in [('errors', 1), ('unread', 1), ('completed', None), ('completed', 3001)]:
            value = copy.deepcopy(base)
            for i in [2, 3]:
                value['samples'][i]['pppoe']['value']['passTotals'] = totals([1] * (i + 1) + [ms],
                                                                          ['completed'] * (i + 1) + [field])
            wanted = field if field != 'completed' else ('clockErrors' if ms is None else 'overBudget')
            self.assertTrue(any(wanted in error for error in quality_problems(value)))
        del base['samples'][2]['pppoe']['value']['passTotals']
        self.assertTrue(any('aggregate' in error for error in quality_problems(base)))

    def test_changed_cached_aggregate_is_not_accepted(self):
        first = totals([5000, 6000])
        last = {**first, 'totalMs': 12000, 'maxMs': 6000}
        validate(last)  # Plausible lifetime sum, impossible without a new pass.
        with self.assertRaisesRegex(ValueError, 'delta'):
            aggregate_window(window(first, last), 'pppoe')
        result = aggregate_window(window(first, copy.deepcopy(first)), 'pppoe')
        self.assertEqual(result['samples'], 0)
        self.assertIsNone(distribution(result)['max'])

    def test_summary_reports_all_attempts_and_refuses_overlap_or_hidden_errors(self):
        from test_rig_tools import measured
        summarize = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-measurements.py')))['summarize']
        value = measured()
        value.update(target='vm', minimumPasses=0, board={'model':'fixture'},
                     hostContext=dict(kernel='test', machine='x86_64', bootId='host', cpuModel='fixture',
                                      availableCpuIds=[0,1], memoryTotalKiB=2097152), guestBootId='guest',
                     cpuStatBefore='cpu 1 0 0 0 0 0 0 0\n', cpuStatAfter='cpu 2 0 0 0 0 0 0 0\n')
        for index, sample in enumerate(value['samples']):
            for name in ['dump','sessions','assignments','wanInfo','agent','pppoe','binding','links']:
                sample.setdefault(name, {'value':{}}).update(ms=1, bytes=10)
            for name in ['agent','pppoe','binding']:
                sample[name]['value']['rssKb']=1000
            sample['binding']['value']['ticks']=index+1
            for name in ['pppoe','binding']:
                sample[name]['value']['passTotals']=totals([1]+[2]*(index*40))
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'run.json'
            path.write_text(json.dumps(value))
            result=summarize([path])
            self.assertEqual(result['passes']['pppoe']['samples'],760)
            self.assertEqual(result['observedPasses']['pppoe']['samples'],19)
            self.assertEqual(result['passes']['pppoe']['p95'],2)
            with self.assertRaisesRegex(ValueError,'overlapping'):summarize([path,path])
            for index in range(2,20):
                value['samples'][index]['pppoe']['value']['passTotals']=totals([1]+[2]*(index*40)+[7500])
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError,'overBudget'):summarize([path])


if __name__ == '__main__': unittest.main()
