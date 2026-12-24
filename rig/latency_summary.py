"""Describe successful AND failed latency windows without hiding bad samples."""
import math
import pathlib
import re
import runpy
import statistics

from measurement_quality import new_passes, memory_values, process_identity, quality_problems
from pass_totals import aggregate_window, distribution as pass_distribution, BUDGET_MS


def distribution(values):
    # Missing, boolean and nonfinite values are never converted to zero.
    values = list(values)
    valid = sorted(v for v in values if type(v) in (int, float) and math.isfinite(v) and v >= 0)
    return {'samples': len(valid), 'missing': len(values) - len(valid),
            'median': statistics.median(valid) if valid else None,
            'p95': valid[math.ceil(len(valid) * .95) - 1] if len(valid) >= 20 else None,
            'min': valid[0] if valid else None, 'max': valid[-1] if valid else None}


def cpu_summary(record):
    def total(raw):
        line = raw.splitlines()[0].split()
        if line[0] != 'cpu' or len(line) < 9:
            raise ValueError('CPU total unread')
        # guest and guest_nice already contribute to user/nice.
        return sum(int(x) for x in line[1:9])
    def ticks(row):
        fields = row['stat'].rsplit(')', 1)[1].split()
        return int(fields[11]) + int(fields[12])
    total_ticks = total(record['cpuStatAfter']) - total(record['cpuStatBefore'])
    if total_ticks <= 0:
        raise ValueError('CPU observation interval is not positive')
    before = {process_identity(row): row for row in record['cpuBefore']}
    after = {process_identity(row): row for row in record['cpuAfter']}
    if set(before) != set(after) or len(before) != 3:
        raise ValueError('daemon identity changed or missing while reading CPU')
    result = {}
    for key, row in after.items():
        name = re.search(r'/bm/(agentd|pppoed|wanbindd)\.uc', row['cmdline'])
        delta = ticks(row) - ticks(before[key])
        if not name or delta < 0 or name[1] in result:
            raise ValueError('daemon CPU counter or name is invalid')
        result[name[1]] = 100 * delta / total_ticks
    return {'percentOfAllVmCpus': result}


def summarize(record):
    if not isinstance(record, dict):
        raise ValueError('latency input must be one raw measurement object')
    result = {'schema': 1, 'kind': 'one prepared workload latency window', 'passed': False,
              'diagnosticOnly': record.get('diagnosticOnly') is True,
              'calibrated': False, 'ssh': record.get('ssh'), 'load': record.get('requestedLoad'),
              'backend': record.get('expectedBackend'), 'guestBootId': record.get('guestBootId'),
              'board': record.get('board'), 'hostContext': record.get('hostContext'),
              'passBudgetMs': BUDGET_MS, 'pollSamples': len(record.get('samples', [])),
              'passes': {}, 'rpcMs': {}, 'rpcBytes': {}, 'resources': {}, 'problems': list(record.get('problems') or []),
              'missingMeasurements': record.get('missingMeasurements', []),
              'notes': ['LAN means client IPs, not router netifd interfaces.',
                        'A single window does not prove A/B, endurance, recovery or production acceptance.',
                        'CPU is a share of all VM CPUs; RSS/FD are observed values, not unobserved peaks.',
                        'The first cached pass is excluded. p95 needs at least 20 valid independent samples.',
                        'Cumulative schema 4 retains intervening failures and overruns; overflow durations can be censored.']}
    errors = result['problems']
    if result['diagnosticOnly']:
        result['kind'] = 'diagnostic latency window; observer overhead included; not performance acceptance'
    if record.get('complete') is not True:
        errors.append('raw measurement did not complete successfully')
    if record.get('error'):
        errors.append(str(record['error']))
    def attempt(label, callback):
        try:
            return callback()
        except (ValueError, TypeError, KeyError, AttributeError, IndexError) as error:
            errors.append(f'{label}: {error}')
            return None
    # Re-evaluate the original checks, rather than trusting an edited complete flag.
    def validate():
        load = record['requestedLoad']
        check = runpy.run_path(str(pathlib.Path(__file__).with_name('measure-vm.py')))['problems']
        instances=None
        if 'topology' in record:
            from load_topology import topology
            plan=record['topology']
            if plan!=topology(plan.get('variant')):raise ValueError('declared measurement topology differs')
            instances={lan['instance']:lan['dhcpClients'] for lan in plan['lans'] if lan['dhcpClients']}
            if (load.get('sessions')!=plan['expected']['pppoe'] or load.get('assignments')!=plan['expected']['dhcp']
                    or load.get('wan')!=plan['expected']['wan'] or load.get('lan')!=plan['expected']['lan']):
                raise ValueError('measurement topology totals differ')
        return check(record, load['sessions'], load['assignments'], record['expectedBackend'], record['requestedSamples'],instances)
    errors.extend(attempt('measurement gates', validate) or [])
    errors.extend(attempt('resource/pass gates', lambda: quality_problems(record, record.get('minimumPasses', 0))) or [])
    samples = record.get('samples', [])
    for name in ['pppoe', 'binding']:
        observed = attempt(name + ' observed passes', lambda: new_passes(record, name))
        row = {'observed': distribution(p['ms'] for p in observed[0]) if observed else None,
               'allAttempts': None, 'outcomes': None}
        if observed:
            errors.extend(observed[1])
        if record.get('schema', 0) >= 4:
            window = attempt(name + ' cumulative passes', lambda: aggregate_window(record, name))
            if window:
                row['allAttempts'] = pass_distribution(window)
                row['outcomes'] = {k: window[k] for k in ['attempts', 'completed', 'unread', 'errors', 'clockErrors', 'overBudget']}
                row['attemptRange'] = [window['firstAttempt'], window['lastAttempt']]
                row['overrunIntervals'] = []
                for index in range(1, len(samples)):
                    delta = aggregate_window({'samples': samples[index-1:index+1]}, name)
                    if delta['overBudget']:
                        row['overrunIntervals'].append({'afterPoll': index - 1, 'throughPoll': index,
                                                       'count': delta['overBudget']})
        else:
            errors.append(name + ': schema 4 cumulative counters missing; intervening passes are unknown')
        result['passes'][name] = row
    for name in ['dump', 'sessions', 'assignments', 'wanInfo', 'agent', 'pppoe', 'binding', 'links']:
        replies = [s.get(name) or {} for s in samples]
        result['rpcMs'][name] = distribution(r.get('ms') if r.get('ok') is True else None for r in replies)
        result['rpcBytes'][name] = distribution(r.get('bytes') if r.get('ok') is True else None for r in replies)
    rss, fd = {}, {}
    for sample in samples:
        processes = sample.get('processes', []) + [r for rows in sample.get('platformProcesses', {}).values() for r in rows]
        for row in processes:
            label = row.get('cmdline', 'unread')
            value = re.search(r'^VmRSS:\s+(\d+)\s+kB$', row.get('status') or '', re.M)
            rss.setdefault(label, []).append(int(value[1]) if value else None)
            fd.setdefault(label, []).append(row.get('fdCount'))
    result['resources']['rssKiB'] = {k: distribution(v) for k, v in rss.items()}
    result['resources']['fd'] = {k: distribution(v) for k, v in fd.items()}
    memory = [attempt(f'poll {index} RAM', lambda s=s: memory_values(s.get('memory'))) for index, s in enumerate(samples)]
    result['resources']['ramAvailableKiB'] = distribution(m['MemAvailable'] if m else None for m in memory)
    result['resources']['ramRequiredKiB'] = distribution(max(m['MemTotal'] * .15, 65536) if m else None for m in memory)
    result['resources']['cpu'] = attempt('CPU', lambda: cpu_summary(record))
    result['problems'] = list(dict.fromkeys(errors))
    result['passed'] = not result['problems']
    return result
