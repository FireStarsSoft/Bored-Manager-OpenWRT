"""Validate raw process observations and count new passes without cached repeats."""
import math
import re
from pass_totals import aggregate_window


def process_identity(row):
    raw = row.get('stat')
    if not isinstance(raw, str) or ')' not in raw:
        raise ValueError('process stat unread')
    fields = raw.rsplit(')', 1)[1].split()
    if len(fields) < 20 or not fields[19].isdigit():
        raise ValueError('process start time unread')
    return row.get('path'), int(fields[19])


def process_problem(row):
    try:
        process_identity(row)
    except ValueError as error:
        return str(error)
    count = row.get('fdCount')
    limit = re.search(r'^Max open files\s+(\d+)\s+', row.get('limits') or '', re.M)
    if type(count) is not int or count < 0 or not limit:
        return 'FD count or soft limit unread'
    if count >= int(limit[1]):
        return 'FD count reached soft limit'
    if not re.search(r'^VmRSS:\s+\d+\s+kB$', row.get('status') or '', re.M):
        return 'process RSS unread'
    return None


def memory_values(raw):
    values = {key: int(value) for key, value in re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)\s+kB$', raw or '', re.M)}
    if set(values) != {'MemTotal', 'MemAvailable'} or not 0 <= values['MemAvailable'] <= values['MemTotal'] or values['MemTotal'] == 0:
        raise ValueError('memory reserve unread')
    return values


def new_passes(record, name):
    """Exclude the first cached pass; a timestamp/counter must move forward.

    These are observed passes. Gaps are retained, never filled by interpolation.
    Schema 3 uses both daemons' ticks. Binding's wall-clock timestamp has only
    second resolution and cannot distinguish coalesced passes in one second.
    Schema 2 keeps its historical timestamp identity; observation time must
    never be described as the pass execution time.
    """
    seen, rows, errors = {}, [], []
    last_key = None
    for index, sample in enumerate(record.get('samples', [])):
        value = sample.get(name, {}).get('value') or {}
        counter_identity = name == 'pppoe' or record.get('schema', 1) >= 3
        key = value.get('ticks') if counter_identity else value.get('pass', {}).get('at')
        duration = value.get('pass' if name == 'pppoe' else 'timings', {}).get('totalMs')
        if type(key) is not int or key <= 0 or type(duration) not in (int, float) or not math.isfinite(duration) or duration < 0:
            errors.append(f'{name} sample {index}: pass identity/duration unread')
            continue
        if last_key is not None and key < last_key:
            errors.append(f'{name} sample {index}: pass identity went backwards')
        last_key = key
        if key in seen:
            if seen[key] != duration:
                errors.append(f'{name} sample {index}: cached pass duration changed')
            continue
        seen[key] = duration
        # The first response can predate this measurement (e.g. setup traffic).
        if len(seen) == 1:
            continue
        if not counter_identity and key < record.get('at', 0):
            continue
        rows.append({'key': key, 'observedAt': sample.get('at'), 'ms': duration})
    return rows, errors


def quality_problems(record, minimum_passes=0):
    errors = []
    expected = {row['path']: process_identity(row) for row in record.get('cpuBefore', [])}
    platform = {row['path']: process_identity(row) for scope in record.get('platformLimitsBefore', {}).values()
                for row in scope.get('processes', [])}
    for label, rows in [('before', record.get('cpuBefore', [])), ('after', record.get('cpuAfter', []))]:
        for row in rows:
            problem = process_problem(row)
            if problem:
                errors.append(f'{label}: {problem}')
            elif process_identity(row) != expected.get(row.get('path')):
                errors.append(f'{label}: process restarted')
    for index, sample in enumerate(record.get('samples', [])):
        rows = sample.get('processes', [])
        # Keep the existing rig/verify.sh bm-wanbind RSS gate unchanged.
        rss = (sample.get('binding', {}).get('value') or {}).get('rssKb')
        if type(rss) is not int or rss < 0:
            errors.append(f'sample {index}: binding RSS unread')
        elif rss > 40000:
            errors.append(f'sample {index}: binding RSS exceeds 40000 KiB')
        other = [row for group in sample.get('platformProcesses', {}).values() for row in group]
        for label, actual, identities in [('daemon', rows, expected), ('platform', other, platform)]:
            if not identities or len(actual) != len(identities) or {row.get('path') for row in actual} != set(identities):
                errors.append(f'sample {index}: {label} process scope incomplete')
            for row in actual:
                problem = process_problem(row)
                if problem:
                    errors.append(f'sample {index}: {label} {row.get("path")}: {problem}')
                elif process_identity(row) != identities.get(row.get('path')):
                    errors.append(f'sample {index}: {label} process restarted')
        try:
            memory = memory_values(sample.get('memory'))
            if memory['MemAvailable'] < max(memory['MemTotal'] * .15, 64 * 1024):
                errors.append(f'sample {index}: memory reserve below max(15%, 64 MiB)')
        except ValueError as error:
            errors.append(f'sample {index}: {error}')
    for name in ['pppoe', 'binding']:
        passes, missing = new_passes(record, name)
        errors.extend(missing)
        if len(passes) < minimum_passes:
            errors.append(f'{name}: {len(passes)} new observed passes, requires {minimum_passes}')
        for row in passes:
            if row['ms'] > 3000:
                errors.append(f'{name} pass {row["key"]}: {row["ms"]} ms exceeds 3000 ms')
        if record.get('schema', 1) >= 4:
            try:
                window = aggregate_window(record, name)
                for field in ['unread', 'errors', 'clockErrors', 'overBudget']:
                    if window[field]:
                        errors.append(f'{name}: {window[field]} cumulative {field} attempts in measurement window')
                if window['samples'] < len(passes):
                    errors.append(f'{name}: cumulative passes omit observed passes')
            except ValueError as error:
                errors.append(str(error))
    return errors
