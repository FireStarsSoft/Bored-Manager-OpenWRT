#!/usr/bin/env python3
"""Summarize verified VM runs; preserve sample counts and missing measurements."""
import argparse
import hashlib
import json
import pathlib
import re
from measurement_context import validate_context
from measurement_quality import new_passes, memory_values, process_identity
from pass_totals import aggregate_window, distribution as aggregate_distribution, COUNTERS
from latency_summary import distribution, summarize as validate_window


def cpu_total(stat):
    # guest and guest_nice are already included in user/nice. Do not count twice.
    return sum(int(value) for value in stat.splitlines()[0].split()[1:9])


def process_ticks(stat):
    fields = stat.rsplit(')', 1)[1].split()  # first field is state (field 3)
    return int(fields[11]) + int(fields[12])  # utime + stime


def summarize(paths):
    if not paths:
        raise ValueError('at least one measurement is required')
    records = []
    for path in paths:
        raw = pathlib.Path(path).read_bytes()
        record = json.loads(raw)
        if not isinstance(record, dict) or record.get('complete') is not True or record.get('problems') or record.get('error'):
            raise ValueError(f'{path}: not a verified complete measurement')
        validate_context(record, records[0][1] if records else None)
        if records and any(record.get(key) != records[0][1].get(key) for key in
                           ['schema', 'requestedLoad', 'requestedSamples', 'board', 'installedSourceHashes', 'measurementSourceSha256',
                            'measurementRunnerSha256', 'measurementDependencyHashes', 'configurationHashes', 'platformSourceHashes',
                            'kernelLimitsBefore', 'missingMeasurements', 'intervalSeconds', 'minimumPasses']):
            raise ValueError('runs differ in load, machine, installed source or measurement code')
        if records and any(record.get(key) != records[0][1].get(key) for key in
                           ['expectedBackend', 'nativeModuleHash', 'installedPackages']):
            raise ValueError('runs differ in backend or installed artifacts')
        platform = lambda item: {name: [(p.get('path'), p.get('limits')) for p in scope.get('processes', [])]
                                 for name, scope in item.get('platformLimitsBefore', {}).items()}
        if records and platform(record) != platform(records[0][1]):
            raise ValueError('runs differ in platform process identities or resource limits')
        records.append(({'file': str(path), 'sha256': hashlib.sha256(raw).hexdigest()}, record))
    for source, record in records:
        schema = record.get('schema', 1)
        if type(schema) is not int or schema not in [1, 2, 3, 4]:
            raise ValueError('unsupported measurement schema')
        if schema == 4:
            try:
                checked = validate_window(record)
            except (KeyError, TypeError, AttributeError, IndexError) as error:
                raise ValueError(source['file'] + ': malformed current measurement') from error
            if not checked['passed']:
                raise ValueError(source['file'] + ': failed measurement gates: ' + '; '.join(checked['problems']))
    samples = [sample for _, record in records for sample in record['samples']]
    result = {
        'schema': 1, 'target': records[0][1]['target'], 'calibrated': False,
        'qualified': False,
        'verification': 'current window gates re-evaluated' if records[0][1].get('schema') == 4 else 'legacy diagnostic only; not current acceptance',
        'runs': len(records), 'sources': [source for source, _ in records],
        'samplesPerRun': records[0][1].get('requestedSamples',20),
        'load': records[0][1]['requestedLoad'], 'board': records[0][1]['board'],
        'backend': records[0][1].get('expectedBackend', records[0][1]['agent']['backend']),
        'hostContext': records[0][1]['hostContext'], 'guestBootId': records[0][1]['guestBootId'],
        'platformLimits': records[0][1].get('platformLimitsBefore'),
        'kernelLimits': records[0][1].get('kernelLimitsBefore'),
        'platformSourceHashes': records[0][1].get('platformSourceHashes'),
        'configurationHashes': records[0][1].get('configurationHashes'),
        'measurementDependencyHashes': records[0][1].get('measurementDependencyHashes'),
        'missingMeasurements': records[0][1].get('missingMeasurements', []),
        'summarySourceSha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        'rpcMs': {}, 'rpcBytes': {}, 'daemonRssKiB': {}, 'cpu': [], 'passes': {},
        'observedFd': {}, 'memoryReserveKiB': None,
        'notes': [
            'p95 uses nearest rank and is null with fewer than 20 samples.',
            'Pass timings are deduplicated by daemon pass counter/time; repeated polling is not an independent pass.',
            'Maximum pass time is the maximum observed sample; polling alone cannot exclude overruns between samples.',
            'CPU is a share of all VM CPUs over each run; no assumed CLK_TCK.',
            'RSS is observed current RSS, not the peak of all allocations between samples.',
            'Isolated test VM results are not production-router calibration.',
        ],
    }
    for name in ['dump', 'sessions', 'assignments', 'wanInfo', 'agent', 'pppoe', 'binding', 'links']:
        result['rpcMs'][name] = distribution([sample[name].get('ms') for sample in samples])
        if name != 'links':
            result['rpcBytes'][name] = distribution([sample[name].get('bytes') for sample in samples])
    for name in ['agent', 'pppoe', 'binding']:
        result['daemonRssKiB'][name] = distribution([sample[name]['value'].get('rssKb') for sample in samples])
    for _, record in records:
        total = cpu_total(record['cpuStatAfter']) - cpu_total(record['cpuStatBefore'])
        if total <= 0:
            raise ValueError('non-positive total CPU interval')
        before = {row['path']: row for row in record['cpuBefore']}
        cpu = {}
        for row in record['cpuAfter']:
            name = re.search(r'/bm/(agentd|pppoed|wanbindd)\.uc', row['cmdline']).group(1)
            delta = process_ticks(row['stat']) - process_ticks(before[row['path']]['stat'])
            if delta < 0:
                raise ValueError('process CPU counter went backwards')
            cpu[name] = 100 * delta / total
        result['cpu'].append({'percentOfAllVmCpus': cpu})
    for name in ['pppoe', 'binding']:
        seen, values = set(), []
        for _, record in records:
            if record.get('schema', 1) >= 2:
                observed, errors = new_passes(record, name)
                if errors:
                    raise ValueError('; '.join(errors))
                for row in observed:
                    processes = tuple(process_identity(p) for p in record['cpuBefore']) if record.get('schema', 1) >= 3 else tuple(p['path'] for p in record['cpuBefore'])
                    key = (processes, row['key'])
                    if key not in seen:
                        seen.add(key)
                        values.append(row['ms'])
                continue
            for sample in record['samples']:
                value = sample[name]['value']
                key = (tuple(row['path'] for row in record['cpuBefore']),
                       value.get('ticks') if name == 'pppoe' else value.get('pass', {}).get('at'))
                if key in seen:
                    continue
                seen.add(key)
                values.append(value.get('pass' if name == 'pppoe' else 'timings', {}).get('totalMs'))
        result['passes'][name] = distribution(values)
        if records[0][1].get('schema', 1) >= 4:
            result.setdefault('observedPasses', {})[name] = result['passes'][name]
            ranges, hist = {}, {}
            combined = {k: 0 for k in COUNTERS}
            for _, record in records:
                window = aggregate_window(record, name)
                if any(window[k] for k in ['unread', 'errors', 'clockErrors', 'overBudget']):
                    raise ValueError(f'{name}: failed cumulative pass gate')
                identity = (tuple(process_identity(p) for p in record['cpuBefore']), window['generation'])
                for first, last in ranges.get(identity, []):
                    if window['firstAttempt'] < last and window['lastAttempt'] > first:
                        raise ValueError(f'{name}: overlapping cumulative pass windows')
                ranges.setdefault(identity, []).append((window['firstAttempt'], window['lastAttempt']))
                for k in COUNTERS:
                    combined[k] += window[k]
                for k, count in window['histogram'].items():
                    hist[k] = hist.get(k, 0) + count
            combined.update(histogram=hist, newLifetimeMaximum=False, maxUpperBoundMs=None)
            result.setdefault('passTotals', {})[name] = combined
            result['passes'][name] = aggregate_distribution(combined)
    if all(record.get('schema', 1) >= 2 for _, record in records):
        result['memoryReserveKiB'] = distribution([memory_values(s['memory'])['MemAvailable'] for s in samples])
        grouped = {}
        for sample in samples:
            rows = sample['processes'] + [row for group in sample['platformProcesses'].values() for row in group]
            for row in rows:
                grouped.setdefault(row['cmdline'], []).append(row['fdCount'])
        result['observedFd'] = {name: distribution(values) for name, values in grouped.items()}
        result['notes'].append('The first cached pass of each run is excluded. Schema 3 uses ticks for both daemons; schema 2 uses binding wall time. Reported time is observation time, not execution time. Unobserved passes are not inferred.')
    if records[0][1].get('schema', 1) >= 4:
        result['notes'] = [note for note in result['notes'] if not note.startswith('Maximum pass time')]
        result['notes'].append('Schema 4 pass distributions use every cumulative timed attempt between the first and last snapshots. observedPasses retains the separately deduplicated polling observations. All error, unread, clock-failure and over-budget deltas must be zero; reset and overlapping windows are rejected. Exact millisecond histograms require no expansion to one row per pass.')
    else:
        result['notes'].append('Legacy schemas remain readable for historical diagnostics. Their old complete flag does not satisfy current workload, resource and cumulative-pass acceptance.')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('runs', nargs='+')
    args = parser.parse_args()
    print(json.dumps(summarize(args.runs), indent=2))
