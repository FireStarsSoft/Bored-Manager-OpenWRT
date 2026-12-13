"""Validate bounded daemon counters and retain every pass between observations.

Buckets 0..3000 are exact milliseconds; 3001 is a censored overflow bucket.
Never infer an exact quantile/maximum from that bucket. The first snapshot is
the boundary, so startup history remains raw without entering this window.
"""
import math
import re

BUDGET_MS = 3000
COUNTERS = ('attempts', 'completed', 'unread', 'errors', 'clockErrors',
            'samples', 'totalMs', 'overBudget')


def validate(value):
    if (not isinstance(value, dict) or value.get('schema') != 1
            or type(value.get('schema')) is not int or value.get('clock') != 'monotonic'
            or type(value.get('budgetMs')) is not int or value['budgetMs'] != BUDGET_MS
            or type(value.get('generation')) is not int or value['generation'] < 0):
        raise ValueError('pass aggregate identity/clock/budget unread')
    if any(type(value.get(k)) is not int or value[k] < 0 for k in COUNTERS):
        raise ValueError('pass aggregate counters unread')
    histogram = value.get('histogram')
    if (not isinstance(histogram, dict) or len(histogram) > BUDGET_MS + 2
            or any(not re.fullmatch(r'0|[1-9][0-9]*', k) or int(k) > BUDGET_MS + 1
                   or type(v) is not int or v <= 0 for k, v in histogram.items())):
        raise ValueError('pass histogram unread')
    if (value['attempts'] != sum(value[k] for k in ['completed', 'unread', 'errors'])
            or value['attempts'] != value['samples'] + value['clockErrors']
            or value['samples'] != sum(histogram.values())
            or value['overBudget'] != histogram.get(str(BUDGET_MS + 1), 0)):
        raise ValueError('pass aggregate counters disagree')
    if value.get('read') is not (value['samples'] > 0 and value['clockErrors'] == 0):
        raise ValueError('pass aggregate read state disagrees')
    maximum = value.get('maxMs')
    if not histogram:
        if maximum is not None or value['totalMs'] != 0:
            raise ValueError('empty pass aggregate has durations')
        return value
    if type(maximum) is not int or maximum < 0:
        raise ValueError('pass maximum unread')
    largest = max(map(int, histogram))
    exact_sum = sum(int(k) * v for k, v in histogram.items() if int(k) <= BUDGET_MS)
    over = value['overBudget']
    if (over == 0 and (maximum != largest or value['totalMs'] != exact_sum)
            or over and (maximum <= BUDGET_MS
                         or not exact_sum + maximum + (over - 1) * (BUDGET_MS + 1)
                         <= value['totalMs'] <= exact_sum + over * maximum)):
        raise ValueError('pass durations disagree with histogram')
    return value


def aggregate_window(record, name):
    """Return validated deltas, failing closed on missing/reset/reversed data."""
    previous, first = None, None
    for index, sample in enumerate(record.get('samples', [])):
        try:
            value = validate((sample.get(name, {}).get('value') or {}).get('passTotals'))
            if previous is not None:
                if value['generation'] != previous['generation']:
                    raise ValueError('pass aggregate reset during window')
                if (any(value[k] < previous[k] for k in COUNTERS)
                        or any(value['histogram'].get(k, 0) < v for k, v in previous['histogram'].items())
                        or previous['maxMs'] is not None and value['maxMs'] < previous['maxMs']):
                    raise ValueError('pass aggregate went backwards')
                # Validate each increment independently. Plausible lifetime
                # counters must not hide an impossible delta between polls.
                delta = {k: value[k] - previous[k] for k in COUNTERS}
                hist = {k: v - previous['histogram'].get(k, 0) for k, v in value['histogram'].items()
                        if v != previous['histogram'].get(k, 0)}
                if (delta['samples'] != sum(hist.values())
                        or delta['attempts'] != sum(delta[k] for k in ['completed', 'unread', 'errors'])
                        or delta['attempts'] != delta['samples'] + delta['clockErrors']
                        or delta['overBudget'] != hist.get(str(BUDGET_MS + 1), 0)):
                    raise ValueError('pass aggregate delta disagrees')
                lower = sum(int(k) * v for k, v in hist.items())
                upper = lower + delta['overBudget'] * ((value['maxMs'] or 0) - BUDGET_MS - 1)
                if not lower <= delta['totalMs'] <= upper:
                    raise ValueError('pass aggregate duration delta disagrees')
                if value['maxMs'] != previous['maxMs']:
                    if not hist or min(value['maxMs'], BUDGET_MS + 1) != max(map(int, hist)):
                        raise ValueError('pass aggregate maximum changed without a sample')
                    if delta['overBudget'] and delta['totalMs'] < lower + value['maxMs'] - BUDGET_MS - 1:
                        raise ValueError('pass aggregate maximum exceeds duration delta')
        except (ValueError, TypeError) as error:
            raise ValueError(f'{name} sample {index}: {error}') from error
        if first is None:
            first = value
        previous = value
    if first is None or len(record['samples']) < 2:
        raise ValueError(f'{name}: pass aggregate has fewer than two boundaries')
    delta = {k: previous[k] - first[k] for k in COUNTERS}
    hist = {k: v - first['histogram'].get(k, 0) for k, v in previous['histogram'].items()
            if v != first['histogram'].get(k, 0)}
    return {**delta, 'generation': first['generation'], 'histogram': hist,
            'firstAttempt': first['attempts'], 'lastAttempt': previous['attempts'],
            'maxUpperBoundMs': previous['maxMs'] if delta['samples'] else None,
            'newLifetimeMaximum': previous['maxMs'] != first['maxMs']}


def distribution(window):
    """No expansion to one item per pass, even for a multi-day observation."""
    counts = sorted((int(k), v) for k, v in window['histogram'].items())
    size = window['samples']
    def rank(n):
        cumulative = 0
        for ms, count in counts:
            cumulative += count
            if cumulative >= n:
                return ms if ms <= BUDGET_MS else None
        return None
    middle = [rank((size + 1) // 2), rank(size // 2 + 1)] if size else []
    maximum = rank(size) if size else None
    if window['overBudget'] and window['newLifetimeMaximum']:
        maximum = window['maxUpperBoundMs']
    return {'samples': size, 'min': rank(1) if size else None,
            'median': sum(middle) / 2 if middle and None not in middle else None,
            'p95': rank(math.ceil(size * .95)) if size >= 20 else None,
            'max': maximum, 'overBudget': window['overBudget'],
            'overflowBucketCensored': window['overBudget'] > 0,
            'maxUpperBoundMs': window['maxUpperBoundMs'] if window['overBudget'] else maximum}
