"""Bounded throughput diagnostics; missing/reset counters never become zero."""
import datetime as dt
import json
import math
import os
import pathlib
import re
import signal
import subprocess
import threading
import time

from rig_cases import RIG
from rig_runner import fingerprint, save_json
from throughput import cpu_load
from elapsed_clock import now, clock_name

MAX_BYTES = 32 * 1024**2


def read_optional(path):
    try:
        return pathlib.Path(path).read_text()
    except OSError:
        return None


def cpu_intervals(before, after):
    def rows(raw):
        if not isinstance(raw, str):
            raise ValueError('CPU counters unread')
        result = {}
        for line in raw.splitlines():
            name = line.split()[0] if line.split() else ''
            if re.fullmatch(r'cpu[0-9]*', name):
                if name in result:
                    raise ValueError('duplicate CPU identity')
                result[name] = 'cpu ' + line.split(None, 1)[1]
        if 'cpu' not in result or len(result) < 2:
            raise ValueError('per-CPU counters unread')
        return result
    a, b = rows(before), rows(after)
    if set(a) != set(b):
        raise ValueError('online CPU identities changed')
    result = {}
    for key in a:
        measured = cpu_load(a[key], b[key])
        result[key] = dict(percentBusy=measured['percentBusyOfAllCpus'],
                           percentSoftirq=measured['percentSoftirqOfAllCpus'],
                           percentSteal=measured['percentStealOfAllCpus'],
                           scope='all online CPUs' if key == 'cpu' else 'logical CPU ' + key[3:],
                           timing='mean over this sample interval, not an instantaneous peak')
    return result


def softnet_delta(before, after):
    # Linux net/core/net-procfs.c: first 3 counters, backlog [11], CPU ID [12].
    # Accept the known 13/15-column layouts; retain unknown layouts as unread.
    def rows(raw):
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError('softnet counters unread')
        result = {}
        for line in raw.splitlines():
            fields = line.split()
            if len(fields) not in (13, 15) or any(not re.fullmatch(r'[0-9a-fA-F]{8}', v) for v in fields):
                raise ValueError('unknown softnet layout')
            values = [int(v, 16) for v in fields]
            cpu = values[12]
            if cpu in result:
                raise ValueError('duplicate softnet CPU')
            result[cpu] = values
        return result
    a, b = rows(before), rows(after)
    if set(a) != set(b):
        raise ValueError('softnet CPU identities changed')
    result = {}
    for cpu in a:
        if len(a[cpu]) != len(b[cpu]):
            raise ValueError('softnet layout changed')
        delta = [b[cpu][i] - a[cpu][i] for i in range(3)]
        if min(delta) < 0:
            raise ValueError('softnet counter reset or wrap; no inferred delta')
        result[str(cpu)] = dict(zip(['processed', 'dropped', 'timeSqueeze'], delta),
                               backlogBefore=a[cpu][11], backlogAfter=b[cpu][11])
    return result


def pressure_delta(before, after):
    result = {}
    for resource in ['cpu', 'memory', 'io']:
        a = re.search(r'^some .*\btotal=([0-9]+)$', (before or {}).get(resource) or '', re.M)
        b = re.search(r'^some .*\btotal=([0-9]+)$', (after or {}).get(resource) or '', re.M)
        if not a or not b:
            result[resource] = dict(read=False, reason='pressure unavailable')
        elif int(b[1]) < int(a[1]):
            result[resource] = dict(read=False, reason='pressure counter reset')
        else:
            result[resource] = dict(read=True, someStallMicroseconds=int(b[1]) - int(a[1]))
    return result


def process_identity(raw):
    if not isinstance(raw, str) or ')' not in raw:
        raise ValueError('process stat unread')
    pid = raw.split(' ', 1)[0]
    words = raw.rsplit(')', 1)[1].split()
    if not pid.isdigit() or len(words) < 22:
        raise ValueError('process identity unread')
    return int(pid), int(words[19])


def process_cpu(before, after, elapsed_ms, ticks_per_second):
    if process_identity(before) != process_identity(after):
        raise ValueError('process/thread identity changed')
    if (type(ticks_per_second) is not int or ticks_per_second <= 0
            or not math.isfinite(elapsed_ms) or elapsed_ms <= 0):
        raise ValueError('process clock/tick frequency unread')
    a, b = [raw.rsplit(')', 1)[1].split() for raw in (before, after)]
    delta = [int(b[i]) - int(a[i]) for i in (11, 12)]  # utime/stime, fields 14/15
    if min(delta) < 0:
        raise ValueError('process CPU counter reset')
    return dict(read=True, userTicks=delta[0], systemTicks=delta[1],
                percentOfOneCpu=sum(delta) * 100000 / (ticks_per_second * elapsed_ms),
                scope='one logical CPU; multithreaded process may exceed 100%; do not add parent and threads')


def host_sample(pids):
    start = now()
    value = dict(kind='sample', at=dt.datetime.now(dt.timezone.utc).isoformat(),
                 monotonicMs=start * 1000, elapsedClock=clock_name(), ticksPerSecond=os.sysconf('SC_CLK_TCK'),
                 cpu=read_optional('/proc/stat'),
                 memory=read_optional('/proc/meminfo'), softnet=read_optional('/proc/net/softnet_stat'),
                 netdev=read_optional('/proc/net/dev'),
                 pressure={name: read_optional('/proc/pressure/' + name) for name in ['cpu', 'memory', 'io']},
                 processes={})
    for name, pid in pids.items():
        root = pathlib.Path('/proc') / str(pid)
        # Keep per-thread raw counters; do not sum process + thread CPU twice.
        value['processes'][name] = dict(stat=read_optional(root / 'stat'),
            threads={path.name: dict(stat=read_optional(path / 'stat'), schedstat=read_optional(path / 'schedstat'))
                     for path in sorted((root / 'task').glob('[0-9]*'))})
    value['observerMs'] = (now() - start) * 1000
    return value


def analyze(rows, *, guest):
    if guest:
        if len(rows) < 4 or rows[0].get('kind') != 'header' or rows[-1].get('kind') != 'footer':
            raise ValueError('guest observer truncated')
        if rows[0].get('schema') != 1 or not rows[0].get('boot') or rows[0]['boot'] != rows[-1].get('boot'):
            raise ValueError('guest boot/schema changed')
        samples = rows[1:-1]
        if rows[-1].get('stopped') is not True or rows[-1].get('samples') != len(samples):
            raise ValueError('guest observer expired or sample count differs')
    else:
        samples = rows
    if len(samples) < 2:
        raise ValueError('fewer than two resource observations')
    intervals = []
    for index, (left, right) in enumerate(zip(samples, samples[1:])):
        if (left.get('kind') != 'sample' or right.get('kind') != 'sample'
                or (guest and (left.get('index') != index or right.get('index') != index + 1))):
            raise ValueError('resource observations missing or reordered')
        elapsed = right['monotonicMs'] - left['monotonicMs']
        if not math.isfinite(elapsed) or elapsed <= 0:
            raise ValueError('resource clock not increasing')
        row = dict(index=index, elapsedMs=elapsed, pressure=pressure_delta(left.get('pressure'), right.get('pressure')))
        for name, fn, field in [('cpu', cpu_intervals, 'cpu'), ('softnet', softnet_delta, 'softnet')]:
            try:
                row[name] = dict(read=True, values=fn(left.get(field), right.get(field)))
            except (ValueError, TypeError, IndexError) as error:
                row[name] = dict(read=False, reason=str(error))
        if not guest:
            if (left.get('elapsedClock') != 'CLOCK_MONOTONIC_RAW'
                    or right.get('elapsedClock') != left['elapsedClock']):
                raise ValueError('host elapsed clock missing or changed')
            ticks = left.get('ticksPerSecond')
            if type(ticks) is not int or ticks <= 0 or right.get('ticksPerSecond') != ticks:
                raise ValueError('host process tick frequency missing or changed')
            if set(left['processes']) != set(right['processes']):
                raise ValueError('host process scope changed')
            row['processes'] = {}
            for name in left['processes']:
                a, b = left['processes'][name], right['processes'][name]
                if process_identity(a['stat']) != process_identity(b['stat']):
                    raise ValueError('owned ' + name + ' process restarted')
                def measured(old, new):
                    try:
                        return process_cpu(old, new, elapsed, ticks)
                    except (ValueError, TypeError, IndexError) as error:
                        return dict(read=False, reason=str(error))
                threads = {}
                for tid in set(a.get('threads', {})) | set(b.get('threads', {})):
                    threads[tid] = measured(a.get('threads', {}).get(tid, {}).get('stat'),
                                            b.get('threads', {}).get(tid, {}).get('stat'))
                row['processes'][name] = dict(cpu=measured(a['stat'], b['stat']), threads=threads)
        intervals.append(row)
    return dict(collectionComplete=True, acceptance=False, samples=len(samples), intervals=intervals,
                maxGapMs=max(row['elapsedMs'] for row in intervals),
                maxObserverMs=max(row['observerMs'] for row in samples),
                scope='interval context, not instantaneous peaks or causal attribution; missing metrics remain unread')


def output_limit():
    import resource
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BYTES, MAX_BYTES))


class ResourceCapture:
    """Compose inside throughput-vm's target lock; never acquire a second lock."""
    file_prefix = 'resources-'
    guest_script = 'resource-observer.uc'
    stop_environment = 'BM_RIG_RESOURCE_STOP'
    guest_seconds = 120
    host_samples = 125

    def __init__(self, vm, directory, peer_pid, repeat):
        if vm.profile['role'] != 'scale' or not 1 <= repeat <= 3:
            raise ValueError('resource capture is only for scale throughput rounds')
        self.vm, self.directory = vm, pathlib.Path(directory)
        self.marker = vm.remote + '/resource-stop-' + str(repeat)
        self.pids = dict(qemu=int((vm.root / 'work/qemu.pid').read_text()), peer=peer_pid)
        self.stop = threading.Event()
        self.errors, self.files = [], []
        self.process = self.thread = None
        self.finished = None

    def file(self, name):
        return self.directory / (self.file_prefix + name)

    def sample_host(self):
        return host_sample(self.pids)

    def analyze_guest(self, rows):
        return analyze(rows, guest=True)

    def poll_host(self):
        try:
            with self.file('host.jsonl').open('xb') as stream:
                for _ in range(self.host_samples):
                    body = (json.dumps(self.sample_host()) + '\n').encode()
                    if stream.tell() + len(body) > MAX_BYTES:
                        raise ValueError('host resource output exceeded byte bound')
                    stream.write(body)
                    stream.flush()
                    if self.stop.wait(1):
                        return
                raise ValueError('host resource observer expired')
        except Exception as error:
            self.errors.append(str(error))

    def validate_owner(self):
        self.vm.ownership()
        peer = pathlib.Path('/proc') / str(self.pids['peer']) / 'cmdline'
        argv = peer.read_bytes().split(b'\0')
        if (not argv[0].endswith(b'/accel-pppd')
                or str(self.vm.root / 'work/accel-ppp.conf').encode() not in argv):
            raise ValueError('owned throughput peer changed before resource capture')

    def start(self):
        self.validate_owner()
        self.vm.run('resource-stage', 'umask 077; mkdir -p ' + self.vm.remote)
        self.files = [self.file(name).open('xb') for name in ['guest.jsonl', 'guest.stderr']]
        self.process = subprocess.Popen(self.vm.ssh + [self.stop_environment + '=' + self.marker + ' ucode -'],
            stdin=subprocess.PIPE, stdout=self.files[0], stderr=self.files[1], start_new_session=True, preexec_fn=output_limit)
        self.process.stdin.write((RIG / self.guest_script).read_bytes())
        self.process.stdin.close()
        self.thread = threading.Thread(target=self.poll_host)
        self.thread.start()
        deadline = now() + 10
        while self.file('guest.jsonl').stat().st_size == 0:
            if self.process.poll() is not None or now() > deadline:
                raise ValueError('guest resource observer did not start')
            time.sleep(.1)

    def finish(self):
        if self.finished is not None:
            return self.finished
        result = dict(complete=False, acceptance=False, maximumBytesPerFile=MAX_BYTES, guestDeadlineSeconds=self.guest_seconds)
        try:
            if self.process is not None:
                self.vm.run('resource-stop', 'touch ' + self.marker, timeout=15)
                result['exitCode'] = self.process.wait(timeout=10)
                if result['exitCode'] != 0:
                    raise ValueError('guest resource observer failed')
        except Exception as error:
            self.errors.append(str(error))
        finally:
            if self.process is not None and self.process.poll() is None:
                os.killpg(self.process.pid, signal.SIGTERM)
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.wait(timeout=5)
            self.stop.set()
            if self.thread is not None:
                self.thread.join(timeout=5)
                if self.thread.is_alive():
                    self.errors.append('host observer has not exited')
            for stream in self.files:
                stream.close()
        for name in ['guest', 'host']:
            path = self.file(name + '.jsonl')
            try:
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                result[name] = self.analyze_guest(rows) if name == 'guest' else analyze(rows, guest=False)
                if result[name].get('collectionComplete') is not True:
                    raise ValueError('observation is incomplete')
                result[name]['sha256'] = fingerprint(path)
            except (OSError, ValueError, KeyError, TypeError) as error:
                self.errors.append(name + ': ' + str(error))
        result['errors'] = list(self.errors)
        result['complete'] = not self.errors and result.get('exitCode') == 0
        save_json(self.file('summary.json'), result)
        self.finished = result
        return result
