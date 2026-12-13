"""Host elapsed time independent of Linux's frequency-adjusted system clock.

Wall timestamps still identify when a run happened. They must not determine
packet pacing or measurement duration. Guest ucode timings have their own clock.
"""
import math
import sys
import time


def clock_name():
    return 'Windows performance counter' if sys.platform == 'win32' else 'CLOCK_MONOTONIC_RAW'


def now():
    if sys.platform == 'win32':
        return time.perf_counter()
    if not hasattr(time, 'CLOCK_MONOTONIC_RAW'):
        raise RuntimeError('Host elapsed measurements require CLOCK_MONOTONIC_RAW or Windows performance counter')
    return time.clock_gettime(time.CLOCK_MONOTONIC_RAW)


def snapshot():
    return {'clock': clock_name(), 'elapsed': now(),
            'adjustedMonotonic': time.monotonic(), 'wall': time.time()}


def interval(before, after=None):
    after = snapshot() if after is None else after
    if before['clock'] != after['clock']:
        raise ValueError('Host elapsed clock changed')
    deltas = {key: after[key] - before[key] for key in ['elapsed', 'adjustedMonotonic', 'wall']}
    if not all(math.isfinite(value) for value in deltas.values()) or deltas['elapsed'] < 0:
        raise ValueError('Invalid host clock interval')
    return {'clock': before['clock'], 'elapsedSeconds': deltas['elapsed'],
            'adjustedMonotonicSeconds': deltas['adjustedMonotonic'],
            'wallSeconds': deltas['wall'], 'before': before, 'after': after}
