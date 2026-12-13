import copy
import unittest

from activity_metrics import PassCheckpoints
from test_pass_totals import totals


def values(durations, outcomes=None):
    return {name: {'passTotals': totals(durations, outcomes)} for name in ['pppoe', 'binding']}


class ActivityMetricsTests(unittest.TestCase):
    def test_retains_slow_pass_before_fast_last_pass_and_labels_interval(self):
        metrics = PassCheckpoints()
        metrics.add('before-renew', values([20]))
        row = metrics.add('after-renew', values([20, 3501, 15]))
        self.assertEqual(row['passes']['binding']['outcomes']['overBudget'], 1)
        self.assertEqual(row['passes']['binding']['distribution']['max'], 3501)
        self.assertIn('after-renew: binding 1 overBudget', metrics.report()['problems'])
        metrics.add('after-forwarding', values([20, 3501, 15, 30]))
        self.assertFalse(metrics.rows[-1]['problems'])
        self.assertTrue(metrics.report()['problems'])

    def test_recovery_only_exempts_unread_in_that_interval(self):
        metrics = PassCheckpoints()
        metrics.add('start', values([10]))
        row = metrics.add('reconnect', values([10, 4000], ['completed', 'unread']), recovery=True)
        self.assertEqual(row['passes']['pppoe']['outcomes']['unread'], 1)
        self.assertEqual(row['problems'], ['reconnect: pppoe 1 overBudget', 'reconnect: binding 1 overBudget'])
        row = metrics.add('browser', values([10, 4000, 50], ['completed', 'unread', 'unread']))
        self.assertIn('browser: pppoe 1 unread', row['problems'])

    def test_read_reset_reverse_and_input_mutation_cannot_create_a_pass(self):
        for kind in ['missing', 'generation', 'reverse']:
            metrics = PassCheckpoints()
            first = values([10, 20]); metrics.add('first', first)
            first['pppoe']['passTotals']['attempts'] = -1
            bad = values([10, 20, 30])
            if kind == 'missing': bad['binding'].pop('passTotals')
            if kind == 'generation': bad['binding']['passTotals']['generation'] += 1
            if kind == 'reverse': bad = values([10])
            before = copy.deepcopy(metrics.report())
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                metrics.add('bad', bad)
            self.assertEqual(metrics.report(), before)


if __name__ == '__main__': unittest.main()
