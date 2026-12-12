"""Cumulative pass boundaries around VM activities; never reset daemon counters."""
import copy
import datetime as dt

from elapsed_clock import now
from pass_totals import aggregate_window, distribution, validate


class PassCheckpoints:
    def __init__(self):
        self.previous = None
        self.rows = []
        self.problems = []

    def add(self, label, values, *, recovery=False):
        if type(recovery) is not bool:
            raise ValueError('recovery interval must be explicit')
        row = dict(label=label, recovery=recovery, passes={}, problems=[])
        current = {}
        for name in ['pppoe', 'binding']:
            value = validate(values[name].get('passTotals'))
            current[name] = {'value': {'passTotals': copy.deepcopy(value)}}
            if self.previous is not None:
                delta = aggregate_window({'samples': [self.previous, current]}, name)
                row['passes'][name] = {
                    'outcomes': {key: delta[key] for key in ['attempts', 'completed', 'unread', 'errors', 'clockErrors', 'overBudget']},
                    'distribution': distribution(delta),
                    'lastPass': copy.deepcopy(values[name].get('pass' if name == 'pppoe' else 'timings')),
                }
                for key in ['unread', 'errors', 'clockErrors', 'overBudget']:
                    if delta[key] and not (key == 'unread' and recovery):
                        row['problems'].append(f'{label}: {name} {delta[key]} {key}')
        self.previous = current
        self.rows.append(row)
        self.problems.extend(row['problems'])
        return row

    def capture(self, vm, label, *, recovery=False):
        began = now()
        values = {name: vm.call(label+'-'+name+'-stats', obj, 'stats')
                  for name, obj in [('pppoe', 'bm.pppoe'), ('binding', 'bm.wanbind')]}
        row = self.add(label, values, recovery=recovery)
        row.update(observedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                   readSeconds=now()-began)
        vm.report['activityMetrics'] = self.report()
        vm.save()
        return row

    def report(self):
        return dict(checkpoints=self.rows, problems=list(dict.fromkeys(self.problems)),
                    scope='Intervals locate completed passes; they do not prove a causal bottleneck.')
