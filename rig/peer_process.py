"""Bounded passive /proc evidence for the isolated rig's existing PPPoE peer.

Kernel wait stacks describe sampled waits, not userspace queues or causality.
No signals, ptrace, subprocesses, sockets or peer configuration changes.
"""
import hashlib
import json
import math
import os
import pathlib
import re
import stat
import threading
import time

from elapsed_clock import now, clock_name
from flow_process import identity
from resource_observer import process_identity, process_cpu, softnet_delta, pressure_delta

MAX_BYTES = 32 * 1024**2
MAX_SECONDS = 1800
MAX_READ = 256 * 1024
MAX_THREADS = 64
INTERVAL = 1
MAX_GAP = 1.5


def read_text(path):
    with pathlib.Path(path).open('rb') as stream:
        data = stream.read(MAX_READ + 1)
    if len(data) > MAX_READ: raise ValueError('proc/config read exceeds byte limit')
    return data.decode()


def stamp(path):
    value = pathlib.Path(path).stat()
    if not stat.S_ISREG(value.st_mode): raise ValueError('expected regular owned file')
    return [value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns]


def file_hash(path, maximum):
    before = stamp(path)
    if before[2] > maximum: raise ValueError('owned input exceeds byte limit')
    digest = hashlib.sha256()
    with pathlib.Path(path).open('rb') as stream:
        count = 0
        for block in iter(lambda: stream.read(65536), b''):
            count += len(block)
            if count > maximum: raise ValueError('owned input grew beyond byte limit')
            digest.update(block)
    if stamp(path) != before or count != before[2]: raise ValueError('owned input changed while hashing')
    return digest.hexdigest()


def cpu_counters(raw):
    rows = {}
    for line in (raw or '').splitlines():
        fields = line.split()
        if fields and re.fullmatch(r'cpu[0-9]*', fields[0]):
            if fields[0] in rows or len(fields) < 9: raise ValueError('host CPU counters unread')
            rows[fields[0]] = [int(value) for value in fields[1:9]]
            if min(rows[fields[0]]) < 0: raise ValueError('host CPU counters invalid')
    if 'cpu' not in rows or len(rows) < 2: raise ValueError('host per-CPU counters unread')
    return rows


class PeerProcessCapture:
    def __init__(self, output, work, seconds=MAX_SECONDS, *, proc='/proc'):
        if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
            raise ValueError('peer capture duration must be 1..1800 seconds')
        self.output, self.work, self.proc = pathlib.Path(output), pathlib.Path(work), pathlib.Path(proc)
        if (not self.work.is_absolute() or self.work.resolve() != self.work
                or self.work.name != 'work' or self.work.parent.name != 'bm-rig'):
            raise ValueError('peer work must belong to the isolated bm-rig root')
        self.exe = self.work/'accel-ppp/build/accel-pppd/accel-pppd'
        self.config, self.pidfile = self.work/'accel-ppp.conf', self.work/'accel-pppd.pid'
        for path in [self.exe, self.config, self.pidfile]:
            if path.resolve() != path or path.is_symlink(): raise ValueError('owned peer input path is redirected')
        self.seconds, self.stop = seconds, threading.Event()
        self.thread = self.stream = None
        self.finished = False
        self.previous = None
        self.report = dict(complete=False, acceptance=False, diagnosticOnly=True, maxBytes=MAX_BYTES,
            maxSeconds=seconds, intervalSeconds=INTERVAL, maximumGapSeconds=MAX_GAP, maxThreads=MAX_THREADS,
            clock=clock_name(), samples=0, bytes=0, gaps=0, errorCount=0, errors=[],
            scope='owned isolated PPPoE peer and host proc counters; sampled kernel waits, no causality/absence proof')

    def error(self, error):
        self.report['errorCount'] += 1
        if len(self.report['errors']) < 100: self.report['errors'].append(type(error).__name__ + ': ' + str(error)[:1024])

    def peer_identity(self, full=False):
        for path in [self.exe, self.config, self.pidfile]:
            if path.resolve() != path or path.is_symlink(): raise ValueError('owned peer input path is redirected')
        raw_pid = read_text(self.pidfile).strip()
        if not re.fullmatch(r'[1-9][0-9]{0,9}', raw_pid): raise ValueError('invalid owned peer pidfile')
        pid = int(raw_pid)
        expected_argv = [str(self.exe), '-d', '-c', str(self.config), '-p', str(self.pidfile)]
        value = identity(self.proc, pid)
        if value['argv'] != expected_argv: raise ValueError('owned peer command differs')
        if process_identity(read_text(self.proc/str(pid)/'stat'))[0] != pid:
            raise ValueError('owned peer stat PID differs')
        if (self.proc/str(pid)/'exe').resolve() != self.exe: raise ValueError('owned peer executable differs')
        executable = stamp(self.exe)
        if stamp(self.proc/str(pid)/'exe') != executable: raise ValueError('peer executable inode differs')
        value.update(bootId=read_text(self.proc/'sys/kernel/random/boot_id').strip(),
            executable=executable, config=stamp(self.config), pidfile=stamp(self.pidfile))
        if not value['bootId']: raise ValueError('host boot identity unread')
        if full:
            value.update(exeSha256=file_hash(self.exe, 128 * 1024**2), configSha256=file_hash(self.config, MAX_READ))
            interfaces = re.findall(r'^\s*interface=(\S+)\s*$', read_text(self.config), re.M)
            if not interfaces or any(not re.fullmatch(r'bmr-wan(?:\.[0-9]+)?', name) for name in interfaces):
                raise ValueError('peer listeners are outside the private rig links')
        return value

    def checked_identity(self):
        current = self.peer_identity()
        if current != self.expected: raise ValueError('owned peer/host/input identity changed')

    def sample(self):
        self.checked_identity()
        base = self.proc/str(self.expected['pid'])
        started = now()
        if not math.isfinite(started) or started < self.started: raise ValueError('peer sample elapsed clock invalid')
        row = dict(observedAtNs=time.time_ns(), elapsedSeconds=started-self.started, errors=[],
            clock=clock_name(), ticksPerSecond=os.sysconf('SC_CLK_TCK'))

        def read(path):
            try: return read_text(path)
            except Exception as error:
                row['errors'].append(str(path.relative_to(self.proc)) + ': ' + type(error).__name__ + ': ' + str(error)[:512])
                return None

        row.update(cpu=read(self.proc/'stat'), memory=read(self.proc/'meminfo'), softnet=read(self.proc/'net/softnet_stat'),
            pressure={name: read(self.proc/'pressure'/name) for name in ['cpu', 'memory', 'io']},
            stat=read(base/'stat'), limits=read(base/'limits'), threads=[])
        tids = sorted((base/'task').iterdir(), key=lambda path: int(path.name))
        if len(tids) > MAX_THREADS: raise ValueError('peer thread count exceeds 64; no truncated sample')
        for task in tids:
            item = dict(tid=int(task.name), **{name: read(task/name) for name in ['stat','schedstat','wchan','stack']})
            row['threads'].append(item)
            try:
                if process_identity(item['stat']) != process_identity(read(task/'stat')):
                    raise ValueError('peer thread identity changed during sample')
            except Exception as error: row['errors'].append(type(error).__name__ + ': ' + str(error))
        fd_count = 0
        for _ in (base/'fd').iterdir():
            fd_count += 1
            if fd_count > 65536: raise ValueError('FD inventory exceeds bounded count')
        row['fdCount'] = fd_count  # Names/targets/contents intentionally never retained or opened.
        try:
            current_cpu = cpu_counters(row['cpu']); softnet_delta(row['softnet'], row['softnet'])
            for resource, result in pressure_delta(row['pressure'], row['pressure']).items():
                if not result['read']: raise ValueError(resource + ' pressure unread')
            if self.previous is not None:
                previous_cpu = cpu_counters(self.previous['cpu'])
                if (set(previous_cpu) != set(current_cpu) or any(b < a for name in current_cpu
                        for a,b in zip(previous_cpu[name], current_cpu[name]))):
                    raise ValueError('host CPU counters reset/identity changed')
                softnet_delta(self.previous['softnet'], row['softnet'])
                if any(not result['read'] for result in pressure_delta(self.previous['pressure'], row['pressure']).values()):
                    raise ValueError('host pressure counters unread/reset')
        except Exception as error: row['errors'].append(type(error).__name__ + ': ' + str(error))
        if self.previous is not None:
            row['intervalSeconds'] = started-self.previous['at']
            if row['intervalSeconds'] <= 0 or row['intervalSeconds'] > MAX_GAP:
                self.report['gaps'] += 1; row['errors'].append('sample clock interval/gap exceeds bound')
            try:
                process_cpu(self.previous['stat'], row['stat'], row['intervalSeconds']*1000, row['ticksPerSecond'])
                old_threads = {item['tid']: item for item in self.previous['threads']}
                if set(old_threads) != {item['tid'] for item in row['threads']}: raise ValueError('peer thread set changed')
                for item in row['threads']:
                    process_cpu(old_threads[item['tid']]['stat'], item['stat'], row['intervalSeconds']*1000, row['ticksPerSecond'])
                    before, after = [list(map(int, record['schedstat'].split())) for record in [old_threads[item['tid']], item]]
                    if len(before) != 3 or len(after) != 3 or any(b < a for a,b in zip(before,after)):
                        raise ValueError('peer thread schedstat unread/reset')
            except Exception as error: row['errors'].append(type(error).__name__ + ': ' + str(error))
        for item in row['threads']:
            try:
                if process_identity(item['stat'])[0] != item['tid']: raise ValueError('peer thread identity differs')
                if len(item['schedstat'].split()) != 3 or any(int(v) < 0 for v in item['schedstat'].split()):
                    raise ValueError('peer thread schedstat unread')
            except Exception as error: row['errors'].append(type(error).__name__ + ': ' + str(error))
        self.checked_identity()
        row['observerMs'] = (now()-started)*1000
        if not math.isfinite(row['observerMs']) or row['observerMs'] < 0:
            row['errors'].append('peer observation elapsed clock invalid'); row['observerMs'] = None
        self.previous = dict(at=started, stat=row['stat'], threads=row['threads'],
            cpu=row['cpu'], softnet=row['softnet'], pressure=row['pressure'])
        return row

    def start(self):
        if self.thread is not None or self.stream is not None or self.finished: raise ValueError('peer capture already started/closed')
        try:
            pinned = self.peer_identity(full=True)
            self.expected = {key:value for key,value in pinned.items() if key not in ['exeSha256','configSha256']}
            self.report['identity'] = pinned
            fd = os.open(self.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try: self.stream = os.fdopen(fd, 'wb')
            except BaseException:
                try: os.close(fd)
                except BaseException as cleanup: self.error(cleanup)
                raise
            opened = os.fstat(self.stream.fileno()); self.output_identity = (opened.st_dev, opened.st_ino)
            self.checked_identity()
            self.started = now(); self.report['startedAtNs'] = time.time_ns()
            if not math.isfinite(self.started): raise ValueError('peer start elapsed clock invalid')
            # Required reads must succeed before the caller can power off its VM.
            row = self.sample()
            if not self.write_row(row): raise ValueError('initial peer sample exceeds capture byte limit')
            if row['errors']: raise ValueError('initial peer proc sample incomplete')
            self.thread = threading.Thread(target=self._read, daemon=True); self.thread.start()
            return self
        except BaseException as error:
            self.error(error); self.report['endReason'] = 'start-error'; self.stop.set()
            try: self.finish()
            except BaseException as cleanup:
                self.error(cleanup); self.finished = True
            raise

    def write_row(self, row):
        body = (json.dumps(row, separators=(',', ':'))+'\n').encode()
        if self.report['bytes']+len(body) > MAX_BYTES: self.report['endReason'] = 'byte-limit'; return False
        self.stream.write(body); self.stream.flush()
        self.report['samples'] += 1; self.report['bytes'] += len(body)
        for error in row['errors']: self.error(ValueError(error))
        return True

    def _read(self):
        due = self.started+INTERVAL
        try:
            while not self.stop.is_set():
                if self.stop.wait(max(0, due-now())): break
                current = now()
                if current-self.started >= self.seconds: self.report['endReason'] = 'time-limit'; return
                row = self.sample()
                if not self.write_row(row): return
                due += INTERVAL
                if now() > due+MAX_GAP: due = now()  # Retain the measured gap; never generate catch-up samples.
            self.report['endReason'] = 'controller-stop'
        except BaseException as error:
            self.error(error); self.report['endReason'] = 'read-error'

    def finish(self):
        """Best-effort idempotent finish, including after partial startup."""
        if self.finished: return self.report
        try: self.stop.set()
        except BaseException as error: self.error(error)
        try:
            if self.thread is not None: self.thread.join(timeout=2)
        except BaseException as error: self.error(error)
        self.report['stopped'] = False
        try: self.report['stopped'] = self.thread is None or not self.thread.is_alive()
        except BaseException as error: self.error(error)
        if not self.report['stopped']: self.error(ValueError('peer observer did not stop'))
        try:
            if hasattr(self, 'started'):
                current = now()
                elapsed = current-self.started
                self.report['elapsedSeconds'] = elapsed if math.isfinite(elapsed) else None
                if not math.isfinite(elapsed) or elapsed < 0 or elapsed >= self.seconds:
                    self.error(ValueError('peer capture clock/time limit reached'))
                if self.previous is not None and current-self.previous['at'] > MAX_GAP:
                    self.report['gaps'] += 1; self.error(ValueError('gap before peer capture finish exceeds bound'))
        except BaseException as error:
            self.report['elapsedSeconds'] = None; self.error(error)
        try:
            if self.stream is not None: self.stream.close()
        except BaseException as error: self.error(error)
        try:
            self.report['identityUnchanged'] = hasattr(self, 'expected') and self.peer_identity(full=True) == self.report['identity']
            if not self.report['identityUnchanged']: raise ValueError('peer final identity/hash changed')
        except BaseException as error: self.error(error)
        try:
            if not hasattr(self, 'output_identity'): raise ValueError('peer artifact was not created')
            actual = self.output.lstat()
            if (self.output.is_symlink() or not stat.S_ISREG(actual.st_mode)
                    or (actual.st_dev, actual.st_ino) != self.output_identity or actual.st_size != self.report['bytes']):
                raise ValueError('peer artifact identity/bytes changed')
            self.report['artifact'] = dict(file=self.output.name, bytes=actual.st_size, sha256=file_hash(self.output, MAX_BYTES))
        except BaseException as error: self.error(error)
        try: self.report['finishedAtNs'] = time.time_ns()
        except BaseException as error:
            self.report['finishedAtNs'] = None; self.error(error)
        self.report['complete'] = (self.report['stopped'] and self.report.get('identityUnchanged') is True
            and self.report['samples'] > 0 and self.report.get('endReason') == 'controller-stop' and not self.report['errorCount'])
        self.finished = True
        return self.report
