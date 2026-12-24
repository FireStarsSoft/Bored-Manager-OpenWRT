"""Host and guest identities required for comparable measurements."""
import os
import pathlib
import platform


def host_context():
    cpu = pathlib.Path('/proc/cpuinfo').read_text()
    memory = pathlib.Path('/proc/meminfo').read_text()
    return {'kernel': platform.release(), 'machine': platform.machine(),
            'bootId': pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'cpuModel': next(line.split(':', 1)[1].strip() for line in cpu.splitlines() if line.startswith('model name')),
            'availableCpuIds': sorted(os.sched_getaffinity(0)),
            'memoryTotalKiB': int(next(line.split()[1] for line in memory.splitlines() if line.startswith('MemTotal:')))}


def validate_context(record, reference=None):
    context = record.get('hostContext')
    if not isinstance(context, dict) or not all(context.get(key) for key in
            ['kernel', 'machine', 'bootId', 'cpuModel', 'availableCpuIds', 'memoryTotalKiB']):
        raise ValueError('host measurement context is missing')
    if not record.get('guestBootId'):
        raise ValueError('guest boot identity is missing')
    if reference is not None and any(record[key] != reference.get(key) for key in ['hostContext', 'guestBootId']):
        raise ValueError('runs have different host context or guest boot identity')
