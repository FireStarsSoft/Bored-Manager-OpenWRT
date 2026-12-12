"""Offline APK correspondence and same-boot lab recovery script generation.

No VM access, installation, signing or workload verdict occurs in this module.
The outer controller must pin these generated scripts, stage APKs after prepare,
arm the independent watchdog before installing, and retain every failed result.
"""
import hashlib
import contextlib
import json
import math
import os
import pathlib
import re
import shlex
import signal
import stat
import subprocess
import tempfile
import time

NAMES = {'bm-agent', 'bm-wanbind', 'bm-pppoe-pool', 'bm-ui', 'luci-app-bm', 'bm-native'}
PREFIX = 'usr/share/ucode/bm/wanbind/ctl/'
MODIFIED = {PREFIX + n for n in ('engine.uc', 'reconcile_adopt.uc', 'reconcile.uc')}
ADDED = PREFIX + 'decision_trace.uc'
REGISTRY = 'lib/apk/packages/bm-wanbind.list'
CONFIGS = {'/etc/config/' + n for n in ('network', 'firewall', 'dhcp', 'bm_agent', 'bm_pppoe', 'bm_wanbind')}
FIRMWARE = {'/sbin/netifd', '/sbin/ubusd', '/sbin/fw4', '/usr/share/ucode/fw4.uc',
            '/usr/lib/ucode/rtnl.so', '/etc/init.d/dnsmasq', '/lib/functions/network.sh'}
STICKY = '/etc/bm/state/wanbind-rig_clients.json'
MAX_JSON, MAX_APK, MAX_FILES = 8 << 20, 32 << 20, 10000
TRACE_LIMITS = {'records': 8192, 'bytes': 8388608, 'recordBytes': 65536, 'seconds': 1800,
                'holders': 128, 'textBytes': 128, 'snapshotWans': 4, 'clients': 1000,
                'wanTimers': 1000, 'metadataBytes': 16384}


def sha(body):
    return hashlib.sha256(body).hexdigest()


def pin(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('unread SHA256 pin')
    return value


def timed_command(argv, timeout_ms, *, max_timeout_ms=120000):
    """Pinned ucode system bounds only its direct child; signal leaves descendants unknown."""
    if type(max_timeout_ms) is not int or not 0 < max_timeout_ms <= 180000 or not isinstance(argv, list) or not 0 < len(argv) <= 32 or any(not isinstance(x, str) or not x or len(x) > 1024 or '\0' in x for x in argv) or type(timeout_ms) is not int or not 0 < timeout_ms <= max_timeout_ms:
        raise ValueError('bounded direct argv/deadline required')
    code = f'let rc = system({json.dumps(argv)}, {timeout_ms}); warn(sprintf("bm-decision-command rc=%J\\n", rc)); exit(rc === 0 ? 0 : 1);'
    return '/usr/bin/ucode -e ' + shlex.quote(code)


def bounded_lock(seconds=10):
    """BusyBox flock has no -w; try only nonblocking acquisitions on owned FD9."""
    if type(seconds) is not int or not 1 <= seconds <= 10:
        raise ValueError('lock deadline must be 1..10 seconds')
    return f'''lock_wait=0
while ! flock -n -x 9; do
  if [ "$lock_wait" -ge {seconds} ]; then
    printf '%s\\n' 'bm-decision lock acquisition failed within {seconds}s' >&2
    exit 1
  fi
  sleep 1
  lock_wait=$((lock_wait + 1))
done
'''


def stat_command(path, fmt, kind='file'):
    """Checked lstat, not CLI stat; literal paths or two owned shell variables."""
    formats = {'%u:%a': ('%d:%o', 's.uid,s.mode'),
               '%u:%a:%h': ('%d:%o:%d', 's.uid,s.mode,s.nlink'),
               '%a': ('%o', 's.mode'), '%s': ('%d', 's.size'),
               '%d:%i:%u:%a': ('%d:%d:%d:%o', 'dev,s.inode,s.uid,s.mode')}
    if fmt not in formats or kind not in ('file', 'directory'):
        raise ValueError('unsupported metadata format/type')
    if path in ('$lock', '$dir'):
        argument = '"'+path+'"'
    elif isinstance(path, str) and len(path) <= 1024 and path.startswith('/') and all(re.fullmatch('[A-Za-z0-9_.-]+', p) and p not in ('.','..') for p in path.split('/')[1:]):
        argument = shlex.quote(path)
    else:
        raise ValueError('bounded absolute metadata path required')
    printing, fields = formats[fmt]
    code = "import { lstat } from 'fs'; let s=lstat(ARGV[0]); "
    code += "if (!s || s.type!="+json.dumps(kind)+" || type(s.mode)!='int' || s.mode<0 || s.mode>4095 || type(s.uid)!='int' || s.uid<0 || type(s.nlink)!='int' || s.nlink<1 || type(s.size)!='int' || s.size<0) exit(1); "
    if fmt == '%d:%i:%u:%a':
        # Linux makedev, preserving the old stat -c %d decimal identity protocol.
        code += "if (type(s.inode)!='int' || s.inode<=0 || type(s.dev?.major)!='int' || type(s.dev?.minor)!='int' || s.dev.major<0 || s.dev.minor<0 || s.dev.major>0xffffffff || s.dev.minor>0xffffffff) exit(1); let dev=((s.dev.major&0xfff)<<8)|(s.dev.minor&0xff)|((s.dev.major&~0xfff)<<32)|((s.dev.minor&~0xff)<<12); if(dev<0 || dev>0x7fffffffffffffff) exit(1); "
    code += 'printf('+json.dumps(printing+'\n')+','+fields+');'
    return '/usr/bin/ucode -e '+shlex.quote(code)+' -- '+argument


def capability_preflight(inventory=True):
    """Read-only command inventory and flag/API probes; caller bounds transport."""
    if type(inventory) is not bool:
        raise ValueError('boolean capability inventory required')
    commands = 'id cat flock sha256sum cut sed tr head wc sync cp mkdir rm sleep apk ucode'
    body = 'set -eu\n[ -x /bin/sh ] && [ -x /usr/bin/ucode ] && [ -x /bin/true ]\n'
    body += 'for tool in '+commands+'; do\n  location=$(command -v "$tool") || { printf "missing command: %s\\n" "$tool" >&2; exit 1; }\n'
    if inventory:
        body += '  printf "command %s %s\\n" "$tool" "$location" >&2\n'
    body += 'done\n'
    body += '[ "$(id -u)" = 0 ]\n'+stat_command('/proc/sys/kernel/hostname','%s')+' >/dev/null\n'
    body += '[ "$(printf abc | head -c 2)" = ab ]\n[ "$(printf a:b | cut -d : -f2)" = b ]\n[ "$(printf abc | sed s/a/x/ | tr c z)" = xbz ]\n'
    body += '[ "$(printf ab | wc -c | tr -d " ")" = 2 ]\n'
    body += '[ "$(printf "" | sha256sum | cut -d " " -f1)" = '+sha(b'')+' ]\nsleep 0\n'
    body += timed_command(['/bin/true'],1000)+'\n'
    body += timed_command(['apk','add','--no-scripts','--no-network','--wait','10','--version'],1000)+' >/dev/null\n'
    if inventory:
        body += 'printf "%s\\n" metadata-fs-lstat-ok required-command-probes-ok >&2\n'
    return body


def installed_version_command(name, version='3.0.0-r1'):
    """Read-only exact installed dependency query; info -v is descriptive."""
    if name not in NAMES or not isinstance(version, str) or len(version)>32 or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+',version):
        raise ValueError('known package and bounded exact version required')
    requirement=name+'='+version
    return 'apk info --no-network --exists '+shlex.quote(requirement)+" >/dev/null || { printf '%s\\n' "+shlex.quote('installed package requirement missing or wrong version: '+requirement)+' >&2; exit 1; }'


def read_regular(path, limit):
    path = pathlib.Path(path).absolute()
    for part in (path, *path.parents):
        if part.is_symlink() or getattr(part.lstat(), 'st_file_attributes', 0) & 0x400:
            raise ValueError('symlink input refused')
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError('nonregular or oversized input')
    with path.open('rb') as stream:
        body = stream.read(limit + 1)
    after = path.stat()
    if len(body) > limit or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError('input changed or exceeds bound')
    return body


def decode(body):
    if len(body) > MAX_JSON:
        raise ValueError('JSON exceeds bound')

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    return json.loads(body, object_pairs_hook=unique)


class _CommandResources:
    """Opt-in sampled evidence for this exact Popen child; never a second reaper."""
    MAX_BYTES = 2 << 20
    MAX_SAMPLES = 1802

    def __init__(self, record):
        import resource
        from resource_observer import process_identity, process_cpu
        self.resource = resource
        self.process_identity, self.process_cpu = process_identity, process_cpu
        self.last_attempt = None
        self.identity = None
        self.previous = None
        self.used = 0
        self.stopped = False
        self.value = dict(schema=1, complete=False, scope='sampled exact owned child; no continuous or universal process observation',
            intervalSeconds=1, byteLimit=self.MAX_BYTES, sampleLimit=self.MAX_SAMPLES,
            identity=None, samples=[], errors=[], truncated=False,
            termination=None, childrenRusage=dict(scope='supervisor RUSAGE_CHILDREN before/after aggregate; includes reaped descendants, not exact main-only CPU or RSS'))
        record['resourceTelemetry'] = self.value
        self.value['childrenRusage']['before'] = self._usage()

    def _usage(self):
        try:
            value = self.resource.getrusage(self.resource.RUSAGE_CHILDREN)
            result = dict(userSeconds=value.ru_utime, systemSeconds=value.ru_stime,
                          maxRSSNative=value.ru_maxrss)
            if not all(type(x) in (int,float) and math.isfinite(x) and x >= 0 for x in result.values()):
                raise ValueError('aggregate resource counters unread')
            return dict(read=True, maxRSSUnits='platform-native ru_maxrss units; KiB on Linux', **result)
        except (KeyboardInterrupt, SystemExit, TimeoutError):
            raise
        except Exception as error:
            return dict(read=False, error=type(error).__name__+': '+str(error)[:256])

    @staticmethod
    def _read(path, cap):
        with path.open('rb') as stream:
            body = stream.read(cap+1)
        if len(body) > cap:
            raise ValueError('owned proc read exceeds bound')
        return body.decode('utf-8','strict')

    def sample(self, child):
        at = time.monotonic()
        if self.stopped or self.last_attempt is not None and at-self.last_attempt < 1:
            return
        self.last_attempt = at
        row = dict(monotonic=at, pid=child.pid, read=False, stat=None, status=None, limits=None)
        try:
            root = pathlib.Path('/proc')/str(child.pid)
            row['stat'] = self._read(root/'stat',8192)
            identity = self.process_identity(row['stat'])
            if identity[0] != child.pid or self.identity is not None and identity != self.identity:
                self.stopped = True
                raise ValueError('owned PID/start changed; no process adoption')
            if self.identity is None:
                self.identity = identity
                self.value['identity'] = dict(pid=identity[0], startTicks=identity[1])
            row['status'] = self._read(root/'status',16384)
            row['limits'] = self._read(root/'limits',8192)
            closing_stat = self._read(root/'stat',8192)
            if self.process_identity(closing_stat) != self.identity:
                self.stopped = True
                raise ValueError('owned PID/start closing drift')
            words = row['stat'].rsplit(')',1)[1].split()
            closing_words = closing_stat.rsplit(')',1)[1].split()
            state_lines = re.findall(r'^State(?=[:\s]|$).*$',row['status'],re.M)
            status_states = re.findall(r'^State:[ \t]+([A-Za-z])(?:[ \t].*)?$',row['status'],re.M)
            zombie = closing_words[0] == 'Z' and len(state_lines) == 1 and status_states == ['Z']
            user,system = int(words[11]),int(words[12])
            ticks = os.sysconf('SC_CLK_TCK')
            if type(ticks) is not int or ticks <= 0 or min(user,system) < 0:
                raise ValueError('owned CPU counters unread')
            memory = {}
            for name in ('VmRSS','VmHWM'):
                field_lines = re.findall(r'^'+name+r'(?=[:\s]|$).*$',row['status'],re.M)
                found = re.findall(r'^'+name+r':[ \t]+([0-9]+) kB$',row['status'],re.M)
                if len(field_lines) != 1 or len(found) != 1:
                    if not field_lines and zombie:
                        memory[name+'KiB'] = None
                        continue
                    raise ValueError('owned '+name+' unread')
                memory[name+'KiB'] = int(found[0])
            if zombie:
                row.update(processState='Z', closingStat=closing_stat)
                if any(value is None for value in memory.values()):
                    row['memoryUnavailableReason'] = 'kernel omitted memory counters for verified owned zombie; not zero'
            row.update(read=True, startTicks=self.identity[1], userTicks=user,
                       systemTicks=system, ticksPerSecond=ticks, **memory)
            if self.previous is not None:
                row['CPUInterval'] = self.process_cpu(self.previous['stat'],row['stat'],
                    (at-self.previous['monotonic'])*1000,ticks)
            self.previous = row
        except (KeyboardInterrupt, SystemExit, TimeoutError):
            raise
        except Exception as error:
            row['read'] = False
            row['error'] = type(error).__name__+': '+str(error)[:256]
            self.value['errors'].append(row['error'])
            # Never bind a later reused PID if opening identity was unread.
            if self.identity is None:
                self.stopped = True
        size = len(json.dumps(row,separators=(',',':'),ensure_ascii=True).encode())
        if len(self.value['samples']) >= self.MAX_SAMPLES or self.used+size > self.MAX_BYTES:
            self.value.update(truncated=True, stopReason='bounded telemetry sample/byte budget')
            self.stopped = True
            return
        self.value['samples'].append(row)
        self.used += size

    def finish(self, child):
        code = child.returncode if child is not None else None
        self.value['termination'] = dict(nativeReturnCode=code,
            signal=-code if type(code) is int and code < 0 else None,
            scope='actual Popen wait result; signal cause is unknown')
        usage = self.value['childrenRusage']
        usage['after'] = self._usage()
        if usage['before']['read'] and usage['after']['read']:
            user = usage['after']['userSeconds']-usage['before']['userSeconds']
            system = usage['after']['systemSeconds']-usage['before']['systemSeconds']
            if min(user,system) >= 0:
                usage['deltaCPUSeconds'] = dict(user=user,system=system)
            else:
                usage['error'] = 'aggregate CPU counter reset; no delta inferred'
        self.value.update(retainedSampleBytes=self.used,
            lastSampleAgeSeconds=None if self.last_attempt is None else max(0,time.monotonic()-self.last_attempt),
            complete=bool(self.value['samples']) and not self.value['errors'] and
                not self.value['truncated'] and type(code) is int and
                usage['before']['read'] and usage['after']['read'] and 'error' not in usage)


def _hard_output_command(argv, timeout, stdout_cap, stderr_cap, input_bytes,
                         record, on_record, out_dir, label, aggregate_cap,
                         resource_telemetry, before_spawn):
    """Opt-in owned PIPE sinks; one shared retained overflow byte, never drain."""
    import selectors

    context = label
    record = record if record is not None else {}
    record.update(argv=list(argv), timeout=timeout, startedAtNs=time.time_ns(), state='spawn-intent')
    publish = lambda: on_record(record) if on_record else None
    child = incoming = selector = resources = None
    sinks, pipes = {}, {}
    counts = {'stdout': 0, 'stderr': 0}
    read_counts = dict(counts)
    eof = {'stdout': False, 'stderr': False}
    bodies = {}
    caps = {'stdout': stdout_cap, 'stderr': stderr_cap}
    primary, primary_tb = None, None
    secondaries, cleanup, attempts = [], [], []
    poisoned, detector = False, None
    known_nonzero = False

    def failure(where, error):
        nonlocal primary, primary_tb
        if primary is None:
            primary, primary_tb = error, error.__traceback__
        else:
            secondaries.append({'operation': where, 'type': type(error).__name__,
                                'message': str(error)[:512]})

    def attempt(where, action):
        # Each owned operation is attempted once, even if another close fails.
        attempts.append(where)
        try:
            return action()
        except BaseException as error:
            failure(where, error)
            return None

    def seal(name):
        fd, target = sinks[name]
        os.fsync(fd)
        native = os.fstat(fd)
        if not stat.S_ISREG(native.st_mode) or native.st_size != counts[name]:
            raise ValueError(context + ' output seal size/type changed')
        os.lseek(fd, 0, os.SEEK_SET)
        body = os.read(fd, counts[name] + 1)
        closing = os.fstat(fd)
        path_closing = target.lstat()
        if (not stat.S_ISREG(path_closing.st_mode)
                or (closing.st_dev, closing.st_ino, closing.st_size, closing.st_mtime_ns)
                != (path_closing.st_dev, path_closing.st_ino, path_closing.st_size, path_closing.st_mtime_ns)
                or len(body) != counts[name]
                or (native.st_dev, native.st_ino, native.st_size, native.st_mtime_ns)
                != (closing.st_dev, closing.st_ino, closing.st_size, closing.st_mtime_ns)):
            raise ValueError(context + ' output seal changed')
        bodies[name] = body
        record[name] = {'path': str(target), 'bytes': len(body), 'sha256': sha(body),
                        'truncated': not eof[name] or poisoned}

    try:
        end = time.monotonic() + timeout
        publish()
        if resource_telemetry:
            resources = _CommandResources(record)
            resources.value.update(commandDeadlineMonotonic=end,
                deadlineScope='original command budget; synchronous observation may delay detection, never renews the deadline')
        for name in ('stdout', 'stderr'):
            target = pathlib.Path(out_dir) / (label + '.' + name)
            fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            sinks[name] = (fd, target)
        incoming = tempfile.TemporaryFile()
        if input_bytes is not None:
            returned = incoming.write(input_bytes)
            if returned != len(input_bytes):
                raise OSError('hard output stdin short write')
        incoming.seek(0)
        selector = selectors.DefaultSelector()
        if time.monotonic() >= end:
            raise TimeoutError(context + ' deadline')
        if before_spawn is not None:
            before_spawn()
        if time.monotonic() >= end:
            raise TimeoutError(context + ' deadline')
        child = subprocess.Popen(argv, stdin=incoming, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
        # Retain both returned handles before any registration/callback can fail.
        pipes.update(stdout=child.stdout, stderr=child.stderr)
        record.update(pid=child.pid, state='running')
        for name, pipe in pipes.items():
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        publish()
        while not all(eof.values()):
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(context + ' deadline')
            if resources is not None:
                resources.sample(child)
                if time.monotonic() >= end:
                    raise TimeoutError(context + ' deadline')
            events = selector.select(min(.01, max(0, end - time.monotonic())))
            for key, _ in events:
                if time.monotonic() >= end:
                    raise TimeoutError(context + ' deadline')
                name = key.data
                stream_left = caps[name] - read_counts[name]
                aggregate_left = (aggregate_cap - sum(read_counts.values())
                                  if aggregate_cap is not None else stream_left)
                # Data remaining plus ONE detector is checked before every read.
                request = min(65536, stream_left + 1, aggregate_left + 1)
                if request <= 0 or detector is not None or poisoned:
                    raise ValueError(context + ' output collector poisoned')
                try:
                    body = os.read(key.fileobj.fileno(), request)
                except BlockingIOError:
                    continue
                read_counts[name] += len(body)
                if not body:
                    eof[name] = True
                    selector.unregister(key.fileobj)
                if time.monotonic() >= end:
                    raise TimeoutError(context + ' deadline')
                if not body:
                    continue
                overflow = len(body) > stream_left or len(body) > aggregate_left
                if overflow:
                    detector = name
                if (len(body) > caps[name] + 1 - counts[name]
                        or aggregate_cap is not None
                        and len(body) > aggregate_cap + 1 - sum(counts.values())):
                    raise ValueError(context + ' output prewrite bound')
                try:
                    returned = os.write(sinks[name][0], body)
                except BaseException:
                    poisoned = True
                    raise
                if type(returned) is not int or not 0 <= returned <= len(body):
                    poisoned = True
                    raise OSError(context + ' output write count unknown')
                counts[name] += returned
                if returned != len(body):
                    poisoned = True
                    raise OSError(context + ' output short write')
                if overflow:
                    raise ValueError(context + (' aggregate output exceeds bound'
                        if aggregate_cap is not None and sum(read_counts.values()) > aggregate_cap
                        else ' output exceeds bound'))
        # EOF is distinct from process exit; neither renews the deadline.
        while child.poll() is None:
            if time.monotonic() >= end:
                raise TimeoutError(context + ' deadline')
            if resources is not None:
                resources.sample(child)
            time.sleep(min(.01, max(0, end - time.monotonic())))
        if time.monotonic() >= end:
            raise TimeoutError(context + ' deadline')
        if child.returncode != 0:
            known_nonzero = True
            raise ValueError(context + ' failed: exit ' + str(child.returncode))
    except BaseException as error:
        failure('command', error)
    finally:
        if child is not None:
            def stop():
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            prior = primary
            before = len(secondaries)
            attempt('process-group-stop', stop)
            if primary is not prior or len(secondaries) != before:
                cleanup.append('owned process-group stop failed')
            prior = primary
            before = len(secondaries)
            attempt('process-reap', lambda: child.wait(timeout=3))
            if primary is not prior or len(secondaries) != before:
                cleanup.append('owned child reaping pending')
        if selector is not None:
            attempt('selector-close', selector.close)
        for name, pipe in pipes.items():
            attempt(name + '-pipe-close', pipe.close)
        if incoming is not None:
            attempt('stdin-close', incoming.close)
        if resources is not None:
            attempt('resource-finalization', lambda: resources.finish(child))
        for name in ('stdout', 'stderr'):
            if name in sinks:
                attempt(name + '-seal', lambda name=name: seal(name))
        for name, (fd, _) in sinks.items():
            attempt(name + '-sink-close', lambda fd=fd: os.close(fd))
        record.update(state='finished', finishedAtNs=time.time_ns(),
            exit=child.returncode if child is not None else None,
            cleanup={'stopped': not cleanup, 'errors': cleanup,
                     'pendingPid': child.pid if cleanup and child is not None else None},
            stdoutBytes=counts['stdout'], stderrBytes=counts['stderr'])
        returns = [int(rc) for rc in re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',
                                                bodies.get('stderr', b''), re.M)]
        if returns:
            record.update(remoteSystemReturns=returns, remoteSystemReturn=returns[-1],
                remoteDescendantsUnknown=any(rc < 0 for rc in returns),
                remoteSystemScope='reported-direct-children-only')
        if primary is not None:
            record['error'] = type(primary).__name__ + ': ' + str(primary)[:512]
            record['hardOutput'] = {'readBytes': read_counts, 'writtenBytes': counts,
                'eof': eof, 'detectorStream': detector, 'writePoisoned': poisoned,
                'unreadTail': 'UNKNOWN' if not all(eof.values()) else 'EOF',
                'secondaryErrors': secondaries, 'closingAttempts': attempts}
            # Owner allow_failure may accept a known nonzero command, but never
            # a transport/callback/closing failure as complete retained output.
            if not (known_nonzero and not secondaries and all(eof.values()) and len(bodies) == 2):
                for name in sinks:
                    if name in record:
                        record[name]['truncated'] = True
        attempt('record-publication', publish)
    if primary is not None:
        # Publication can itself be the first failure after otherwise clean EOF.
        record['error'] = type(primary).__name__ + ': ' + str(primary)[:512]
        record['hardOutput'] = {'readBytes': read_counts, 'writtenBytes': counts,
            'eof': eof, 'detectorStream': detector, 'writePoisoned': poisoned,
            'unexposedWriteBytes': 'UNKNOWN' if poisoned else 0,
            'unreadTail': 'UNKNOWN' if not all(eof.values()) else 'EOF',
            'secondaryErrors': secondaries, 'closingAttempts': attempts}
        if secondaries or not all(eof.values()) or len(bodies) != 2 or not known_nonzero:
            for name in sinks:
                if name in record:
                    record[name]['truncated'] = True
        for secondary in secondaries:
            primary.add_note(secondary['operation'] + ': ' + secondary['type'] + ': ' + secondary['message'])
        raise primary.with_traceback(primary_tb)
    return {'stdout': bodies['stdout'], 'stderr': bodies['stderr'], 'record': record}


def bounded_command(argv, timeout=30, stdout_cap=MAX_JSON, stderr_cap=16384,
                    input_bytes=None, record=None, on_record=None, out_dir=None, label=None, aggregate_cap=None, *, resource_telemetry=False, before_spawn=None, hard_output=False):
    """Private file-backed output; bound reads before JSON, reap owned process group.

    Polling limits output retention but is not a filesystem quota. A fast writer
    can overshoot the disk cap between polls; its bytes are never loaded in full.
    """
    if os.name != 'posix':
        raise ValueError('APK inspection requires POSIX owned-process cleanup')
    if not 0 < timeout <= 1800 or not 0 < stdout_cap <= 32 << 20 or not 0 < stderr_cap <= 1 << 20:
        raise ValueError('invalid command caps/deadline')
    if aggregate_cap is not None and (type(aggregate_cap) is not int or not 0 < aggregate_cap <= stdout_cap + stderr_cap):
        raise ValueError('invalid aggregate output cap')
    if input_bytes is not None and (not isinstance(input_bytes, bytes) or len(input_bytes) > MAX_APK):
        raise ValueError('stdin exceeds bound')
    if (label is not None or out_dir is not None) and (not isinstance(label, str) or not re.fullmatch('[A-Za-z0-9_.-]{1,100}', label)):
        raise ValueError('safe artifact label required')
    if type(resource_telemetry) is not bool:
        raise ValueError('resource telemetry must be an explicit bool')
    if before_spawn is not None and not callable(before_spawn):
        raise ValueError('pre-spawn callback must be callable')
    if type(hard_output) is not bool:
        raise ValueError('hard output must be an explicit bool')
    if hard_output:
        if out_dir is None or not pathlib.Path(out_dir).is_dir() or label is None:
            raise ValueError('hard output requires an existing output directory and safe label')
        return _hard_output_command(argv, timeout, stdout_cap, stderr_cap, input_bytes,
            record, on_record, out_dir, label, aggregate_cap, resource_telemetry, before_spawn)
    context = label or pathlib.Path(argv[0]).name
    record = record if record is not None else {}
    record.update(argv=list(argv), timeout=timeout, startedAtNs=time.time_ns(), state='spawn-intent')
    publish = lambda: on_record(record) if on_record else None
    publish()
    resources = None
    if resource_telemetry:
        try:
            resources = _CommandResources(record)
        except BaseException as error:
            record.setdefault('resourceTelemetry', {}).update(complete=False,
                initializationError=type(error).__name__+': '+str(error)[:256],
                termination=None, childCreated=False)
            record.update(state='not-spawned', finishedAtNs=time.time_ns())
            try: publish()
            except BaseException as secondary:
                error.add_note('resource initialization publication failed: '+str(secondary))
            raise
    with contextlib.ExitStack() as stack:
        out, err = (stack.enter_context(tempfile.TemporaryFile()) for _ in range(2))
        incoming = stack.enter_context(tempfile.TemporaryFile())
        if input_bytes is not None:
            incoming.write(input_bytes)
        incoming.seek(0)
        child, primary = None, None
        try:
            # All local validation and stdin/file construction precede intent.
            # Once this callback runs, process creation may occur and unknown
            # outcomes retain the caller's conservative pending state.
            if before_spawn is not None:
                before_spawn()
            child = subprocess.Popen(argv, stdin=incoming, stdout=out, stderr=err, start_new_session=True)
            record.update(pid=child.pid, state='running')
            if resources is not None:
                end = time.monotonic() + timeout
                resources.value.update(commandDeadlineMonotonic=end, deadlineScope='original command budget; synchronous observation may delay detection, never renews the deadline')
                if time.monotonic() >= end: raise TimeoutError(context + ' deadline')
                resources.sample(child)
                if time.monotonic() >= end: raise TimeoutError(context + ' deadline')
            publish()
            if resources is None: end = time.monotonic() + timeout
            while True:
                if os.fstat(out.fileno()).st_size > stdout_cap or os.fstat(err.fileno()).st_size > stderr_cap:
                    raise ValueError(context + ' output exceeds bound')
                if aggregate_cap is not None and os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > aggregate_cap:
                    raise ValueError(context + ' aggregate output exceeds bound')
                if resources is not None:
                    if time.monotonic() >= end: raise TimeoutError(context + ' deadline')
                    resources.sample(child)
                    if time.monotonic() >= end: raise TimeoutError(context + ' deadline')
                code = child.poll()
                if code is not None:
                    break
                if time.monotonic() >= end:
                    raise TimeoutError(context + ' deadline')
                time.sleep(.01)
            out.seek(0)
            err.seek(0)
            body, errors = out.read(stdout_cap + 1), err.read(stderr_cap + 1)
            if len(body) > stdout_cap or len(errors) > stderr_cap:
                raise ValueError(context + ' output exceeds bound')
            if aggregate_cap is not None and len(body) + len(errors) > aggregate_cap:
                raise ValueError(context + ' aggregate output exceeds bound')
            if code != 0:
                raise ValueError(context + ' failed: exit ' + str(code))
            return {'stdout': body, 'stderr': errors, 'record': record}
        except BaseException as error:
            primary = error
            record.update(error=type(error).__name__ + ': ' + str(error)[:512])
            raise
        finally:
            cleanup = []
            if child is not None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError as error:
                    cleanup.append(str(error))
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    cleanup.append('owned child reaping pending')
            record.update(state='finished', finishedAtNs=time.time_ns(), exit=child.returncode if child else None,
                          cleanup={'stopped': not cleanup, 'errors': cleanup, 'pendingPid': child.pid if cleanup else None},
                          stdoutBytes=os.fstat(out.fileno()).st_size, stderrBytes=os.fstat(err.fileno()).st_size)
            telemetry_final_error = None
            if resources is not None:
                try: resources.finish(child)
                except BaseException as error:
                    telemetry_final_error = error
                    record['resourceTelemetry'].update(complete=False, finalizationError=type(error).__name__+': '+str(error)[:256])
            err.seek(0)
            returns = [int(rc) for rc in re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$', err.read(stderr_cap + 1), re.M)]
            if returns:
                record.update(remoteSystemReturns=returns, remoteSystemReturn=returns[-1],
                              remoteDescendantsUnknown=any(rc < 0 for rc in returns),
                              remoteSystemScope='reported-direct-children-only')
            if out_dir is not None:
                try:
                    for name, stream, cap in (('stdout', out, stdout_cap), ('stderr', err, stderr_cap)):
                        stream.seek(0)
                        prefix = stream.read(cap + 1)
                        target = pathlib.Path(out_dir) / (label + '.' + name)
                        with target.open('xb') as saved:
                            saved.write(prefix)
                        record[name] = {'path': str(target), 'bytes': len(prefix), 'sha256': sha(prefix),
                                        'truncated': len(prefix) < os.fstat(stream.fileno()).st_size}
                except BaseException as error:
                    record['artifactError'] = str(error)[:512]
                    if primary is not None:
                        primary.add_note('artifact retention failed: ' + str(error))
            try:
                publish()
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note('journal finalization failed: ' + str(error))
            if cleanup:
                if primary is None:
                    raise RuntimeError('command cleanup failed: ' + '; '.join(cleanup))
                primary.add_note('command cleanup failed: ' + '; '.join(cleanup))
            if primary is None and record.get('artifactError'):
                raise RuntimeError('artifact retention failed: ' + record['artifactError'])
            if telemetry_final_error is not None:
                if primary is None: raise telemetry_final_error
                primary.add_note('resource telemetry finalization failed: '+str(telemetry_final_error))


def bounded_dump(argv, timeout=30, stdout_cap=MAX_JSON, stderr_cap=16384):
    return bounded_command(argv, timeout, stdout_cap, stderr_cap)['stdout']


def payload_paths(meta):
    result = {}
    directories = meta.get('paths') if isinstance(meta, dict) else None
    if not isinstance(directories, list) or len(directories) > MAX_FILES:
        raise ValueError('unread APK paths')
    seen_dirs = set()
    for directory in directories:
        if not isinstance(directory, dict) or not isinstance(directory.get('name', ''), str) or not isinstance(directory.get('files', []), list):
            raise ValueError('malformed APK directory')
        parent = directory.get('name', '')
        if parent in seen_dirs:
            raise ValueError('duplicate APK directory')
        seen_dirs.add(parent)
        parts = parent.split('/') if parent else []
        if any(not re.fullmatch(r'[A-Za-z0-9_+.@~-]+', p) or p in ('.', '..') for p in parts):
            raise ValueError('unsafe APK path')
        for item in directory.get('files', []):
            if not isinstance(item, dict) or not isinstance(item.get('name', ''), str) or not isinstance(item.get('acl'), dict):
                raise ValueError('malformed APK file')
            name = item.get('name', '')
            if not re.fullmatch(r'[A-Za-z0-9_+.@~-]+', name) or name in ('.', '..') or 'target' in item:
                raise ValueError('APK symlink or unsafe filename')
            path = '/'.join(parts + [name])
            mode = item.get('acl', {}).get('mode')
            if path in result or type(mode) is not int or not 0 <= mode <= 0o777:
                raise ValueError('duplicate path or unsupported file mode')
            size = item.get('size')
            if type(size) is not int or not 0 <= size <= 128 << 20:
                raise ValueError('unread APK file size')
            result[path] = {'sha256': pin(item.get('hash')), 'mode': mode, 'acl': item['acl'], 'size': size,
                            'metadata': {k: v for k, v in item.items() if k not in ('hash', 'size', 'acl')}}
            if len(result) > MAX_FILES:
                raise ValueError('too many payload files')
    if set(result) & seen_dirs or any('/'.join(p.split('/')[:i]) in result for p in seen_dirs for i in range(1, len(p.split('/')))):
        raise ValueError('APK file/directory collision')
    return result


def extract_registry(package, apk_tool, timeout=30):
    """Extract locally, never install; metadata paths/expansion must be bounded first."""
    files = package['payload']
    if REGISTRY not in files or files[REGISTRY]['size'] > 65536 or any(row['size'] > 16 << 20 for row in files.values()) or sum(row['size'] for row in files.values()) > 128 << 20:
        raise ValueError('APK declared extraction size bound')
    with tempfile.TemporaryDirectory(prefix='bm-decision-apk-') as root:
        bounded_dump([str(apk_tool), 'extract', '--allow-untrusted', '--no-chown',
                      '--destination', root, package['file']], timeout=timeout)
        body = read_regular(pathlib.Path(root) / REGISTRY, 65536)
    if len(body) != files[REGISTRY]['size'] or sha(body) != files[REGISTRY]['sha256']:
        raise ValueError('extracted registry pin mismatch')
    return {'text': body.decode('ascii'), 'sha256': sha(body), 'bytes': len(body)}


def inspect_build(report_path, report_sha256, apk_tool, apk_tool_sha256, timeout_seconds=180):
    """Read one sealed six-APK build; all input/output bytes bounded before JSON."""
    if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 180:
        raise ValueError('APK inspection deadline bound')
    end = time.monotonic() + timeout_seconds

    def remaining():
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError('APK inspection aggregate deadline')
        return min(30, left)

    raw = read_regular(report_path, 1 << 20)
    if sha(raw) != pin(report_sha256):
        raise ValueError('build report pin mismatch')
    report = decode(raw)
    if not isinstance(report, dict) or report.get('complete') is not True or report.get('sourceDrift') != [] or report.get('manifestUnchanged') is not True or report.get('installed') is not False or report.get('target') not in ('x86', 'x86/64'):
        raise ValueError('complete unchanged x86 build required')
    rows = report.get('apks')
    if not isinstance(rows, list) or len(rows) != 6:
        raise ValueError('exact six APKs required')
    if sha(read_regular(apk_tool, 32 << 20)) != pin(apk_tool_sha256):
        raise ValueError('APK tool pin mismatch')
    packages, payload, total = {}, {}, 0
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('malformed APK report row')
        name = row.get('file', '')
        if not re.fullmatch(r'[A-Za-z0-9_.+~-]+\.apk', name):
            raise ValueError('unsafe APK filename')
        path = pathlib.Path(report_path).absolute().parent / 'apks' / name
        body = read_regular(path, MAX_APK)
        total += len(body)
        if total > 128 << 20 or sha(body) != pin(row.get('sha256')):
            raise ValueError('APK byte cap or pin mismatch')
        meta = decode(bounded_dump([str(apk_tool), 'adbdump', '--format', 'json', str(path)], timeout=remaining()))
        # Recheck after the tool used its input paths.
        if sha(read_regular(path, MAX_APK)) != sha(body) or sha(read_regular(apk_tool, 32 << 20)) != apk_tool_sha256:
            raise ValueError('APK/tool changed during inspection')
        info = meta.get('info') if isinstance(meta, dict) else None
        if not isinstance(info, dict) or not {'name', 'version', 'arch'} <= set(info):
            raise ValueError('unread APK metadata')
        package = info['name']
        if package not in NAMES or package in packages or info['version'] != '3.0.0-r1':
            raise ValueError('unexpected package/version')
        if info['arch'] not in (['x86_64'] if package == 'bm-native' else ['all', 'noarch']):
            raise ValueError('unexpected architecture')
        files = payload_paths(meta)
        if any(row['size'] > 16 << 20 for row in files.values()) or sum(row['size'] for row in files.values()) > 128 << 20:
            raise ValueError('APK declared expansion size bound')
        if set(files) & set(payload) or len(files) + len(payload) > MAX_FILES:
            raise ValueError('overlapping/oversized payload')
        payload.update(files)
        if sum(row['size'] for row in payload.values()) > 128 << 20:
            raise ValueError('build aggregate expansion size bound')
        packages[package] = {'file': str(path), 'sha256': sha(body), 'info': info, 'payload': files,
                             'metadata': {k: v for k, v in meta.items() if k not in ('info', 'paths')},
                             'directories': {x.get('name', ''): {k: v for k, v in x.items() if k != 'files'} for x in meta['paths']}}
        if package == 'bm-wanbind':
            packages[package]['registry'] = extract_registry(packages[package], apk_tool, timeout=remaining())
            if sha(read_regular(path, MAX_APK)) != sha(body):
                raise ValueError('APK changed during registry extraction')
    if set(packages) != NAMES:
        raise ValueError('package set mismatch')
    if sha(read_regular(report_path, 1 << 20)) != sha(raw) or sha(read_regular(apk_tool, 32 << 20)) != apk_tool_sha256:
        raise ValueError('build report/tool changed during inspection')
    remaining()
    return {'schema': 1, 'reportSha256': sha(raw), 'sourceManifestSha256': pin(report.get('sourceManifestSha256')),
            'packages': packages, 'payload': payload}


def verify_variant(checked, variant_report_path, variant_report_sha256,
                   base_manifest_path, base_manifest_sha256, original_manifest_path, original_manifest_sha256,
                   timeout_seconds=90):
    """Link sealed builds to pinned manifests and exact four source payload hashes.

    Candidate/base may differ only under rig/; all product/probe inputs match.
    The variant source files themselves are rehashed, bounded by 128 MiB/2000 rows.
    """
    if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 90:
        raise ValueError('source validation deadline bound')
    end = time.monotonic() + timeout_seconds
    raw = read_regular(variant_report_path, 16384)
    if sha(raw) != pin(variant_report_sha256):
        raise ValueError('variant report pin mismatch')
    report = decode(raw)
    if any(report.get(k) is not v for k, v in {'complete': True, 'sourceUnchanged': True,
            'diagnostic': True, 'acceptance': False, 'vmAccess': False, 'installed': False}.items()) or report.get('case') != 'sticky-decision-trace-build':
        raise ValueError('closed offline diagnostic variant required')
    manifests = []
    for path, expected in ((original_manifest_path, original_manifest_sha256),
                           (base_manifest_path, base_manifest_sha256),
                           (pathlib.Path(variant_report_path).parent / 'source-hashes.json', report.get('manifestSha256'))):
        body = read_regular(path, 512 << 10)
        if sha(body) != pin(expected):
            raise ValueError('source manifest pin mismatch')
        manifest = decode(body)
        if not isinstance(manifest, dict) or not 0 < len(manifest) <= 2000:
            raise ValueError('manifest row bound')
        for name, h in manifest.items():
            if not isinstance(name, str) or len(name) > 512 or any(p in ('', '.', '..', 'node_modules', '.git') for p in name.split('/')) or '\\' in name or name.startswith('/'):
                raise ValueError('unsafe source manifest path')
            pin(h)
        manifests.append(manifest)
    original, base, variant = manifests
    if checked['original']['sourceManifestSha256'] != original_manifest_sha256 or checked['diagnosticBuild']['sourceManifestSha256'] != report['manifestSha256'] or report['baseManifestSha256'] != base_manifest_sha256:
        raise ValueError('build/source manifest correspondence failed')
    if {k: v for k, v in original.items() if not k.startswith('rig/')} != {k: v for k, v in base.items() if not k.startswith('rig/')}:
        raise ValueError('base product/probe differs from candidate')
    src = lambda p: 'packages/bm-wanbind/files/' + p
    if set(variant) - set(base) != {src(ADDED)} or set(base) - set(variant) or {k for k in base if base[k] != variant[k]} != {src(p) for p in MODIFIED}:
        raise ValueError('variant source delta mismatch')
    expected_delta = {src(p): {'before': base.get(src(p)), 'after': variant[src(p)]} for p in MODIFIED | {ADDED}}
    if report.get('delta') != expected_delta or report.get('files') != len(variant):
        raise ValueError('variant delta declaration mismatch')
    correspondence(checked['original'], checked['diagnosticBuild'])
    total = 0
    for name, h in variant.items():
        body = read_regular(pathlib.Path(variant_report_path).parent / 'source' / name, 16 << 20)
        total += len(body)
        if total > 128 << 20 or time.monotonic() > end or sha(body) != h:
            raise ValueError('variant source hash/cap/deadline')
    for p in MODIFIED | {ADDED}:
        if checked['diagnosticBuild']['payload'][p]['sha256'] != variant[src(p)] or (p in MODIFIED and checked['original']['payload'][p]['sha256'] != base[src(p)]):
            raise ValueError('source/APK payload correspondence failed')
    return {'variantReportSha256': sha(raw), 'baseManifestSha256': base_manifest_sha256,
            'originalManifestSha256': original_manifest_sha256, 'manifestSha256': report['manifestSha256'],
            'delta': expected_delta, 'diagnostic': True, 'acceptance': False}


def trace_commands(boot, pid, start):
    """Fixed-generation bounded transport commands; raw evidence remains distinct.

    Read status before/after records, require terminal state in the caller, and
    retain even incomplete/error generations. No absence conclusion from missing
    generations. A stop request requires the current daemon's PID/start identity.
    """
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot) or type(pid) is not int or not 0 < pid <= 1 << 22 or not isinstance(start, str) or not re.fullmatch('[0-9]{1,20}', start):
        raise ValueError('trace generation identity unread')
    directory = f'/tmp/bm-rig-decision-{boot}-{pid}-{start}'
    guard = f'''set -eu
umask 077
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = {boot} ]
[ -d {directory} ] && [ ! -L {directory} ]
[ "$({stat_command(directory,'%u:%a',kind='directory')})" = 0:700 ]
'''
    result = {'directory': directory}
    for label, file, cap in [('status', 'status.json', 16384), ('records', 'records.jsonl', 8 << 20)]:
        path = directory + '/' + file
        result[label] = guard + f'''[ -f {path} ] && [ ! -L {path} ]
[ "$({stat_command(path,'%u:%a:%h')})" = 0:600:1 ]
[ "$({stat_command(path,'%s')})" -le {cap} ]
head -c {cap+1} {path}
'''
    result['stop'] = guard + f'''[ "$(sed 's/.*) //' /proc/{pid}/stat | cut -d ' ' -f20)" = {start} ]
[ ! -e {directory}/stop ] && [ ! -L {directory}/stop ]
(set -C; printf '%s\\n' {boot}:{pid}:{start} > {directory}/stop)
'''
    result['identity'] = guard + '\n'.join(stat_command(path,'%d:%i:%u:%a',kind=kind) for path,kind in
        ((directory,'directory'),(directory+'/records.jsonl','file'),(directory+'/status.json','file'))) + '\n'
    return result


def trace_discovery(boot, raw=None):
    """Return a bounded enumeration command, or parse its fixed same-boot names."""
    trace_commands(boot, 1, '1')
    prefix = '/tmp/bm-rig-decision-' + boot + '-'
    if raw is None:
        return f'''set -eu
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = {boot} ]
count=0
for dir in {prefix}*; do
  [ -e "$dir" ] || [ -L "$dir" ] || continue
  count=$((count+1)); [ "$count" -le 128 ] || exit 1
  [ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
  [ "$({stat_command('$dir','%u:%a',kind='directory')})" = 0:700 ] || exit 1
  printf '%s\\n' "$dir"
done
'''
    if not isinstance(raw, bytes) or len(raw) > 16384:
        raise ValueError('trace enumeration byte bound')
    paths = raw.decode('ascii').splitlines()
    if len(paths) > 128 or len(set(paths)) != len(paths):
        raise ValueError('trace enumeration row/duplicate bound')
    result = []
    for path in paths:
        match = re.fullmatch(re.escape(prefix) + r'([0-9]{1,7})-([0-9]{1,20})', path)
        if not match:
            raise ValueError('foreign trace generation path')
        result.append(trace_commands(boot, int(match[1]), match[2]))
    return result


def trace_summary(status_bytes, records_bytes, boot, pid, start, source_pins):
    """Validate sealed raw correspondence; error/cap termination remains failed."""
    commands = trace_commands(boot, pid, start)
    if len(status_bytes) > 16384 or len(records_bytes) > 8 << 20:
        raise ValueError('trace artifact byte bound')
    status = decode(status_bytes)
    expected = {'bootId': boot, 'pid': pid, 'startTicks': start, 'directory': commands['directory'], 'sourceClass': 'diagnostic-variant'}
    if status.get('schema') != 1 or status.get('diagnostic') is not True or status.get('acceptance') is not False or status.get('generation') != expected or status.get('pins') != source_pins:
        raise ValueError('trace schema/generation/source mismatch')
    if status.get('clock') != 'CLOCK_MONOTONIC' or status.get('policyClock') != 'caller ctx.now (wall seconds)' or status.get('limits') != TRACE_LIMITS:
        raise ValueError('trace clock/limits mismatch')

    def numeric(value):
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1 << 53:
            raise ValueError('trace timestamp unread')
        return value

    def monotonic(value):
        if not isinstance(value, list) or len(value) != 2 or any(type(v) is not int for v in value) or not 0 <= value[1] < 1000000000:
            raise ValueError('trace monotonic timestamp unread')
        numeric(value[0])
        return value[0] * 1000000000 + value[1]

    began, ended = monotonic(status.get('beganMono')), monotonic(status.get('endedMono'))
    began_wall, ended_wall = numeric(status.get('beganWall')), numeric(status.get('endedWall'))
    if ended < began or ended_wall < began_wall:
        raise ValueError('trace timestamp window reversed')
    if set(source_pins) != {'base', 'patch', 'template'}:
        raise ValueError('trace source pin shape')
    for value in source_pins.values():
        pin(value)
    counters = ('attempted', 'stored', 'bytes', 'dropped', 'snapshotIncomplete', 'oversize', 'writeErrors', 'metadataErrors', 'cleanupErrors')
    if any(type(status.get(k)) is not int or status[k] < 0 or status[k] > 1 << 40 for k in counters):
        raise ValueError('unread trace counters')
    rows = records_bytes.splitlines(keepends=True)
    if len(rows) > 8192 or len(rows) != status['stored'] or len(records_bytes) != status['bytes'] or status['attempted'] != status['stored'] + status['dropped']:
        raise ValueError('trace raw/count correspondence')
    previous, previous_mono = 0, began
    for raw in rows:
        if len(raw) > 65536 or not raw.endswith(b'\n'):
            raise ValueError('trace row byte/termination bound')
        row = decode(raw)
        sequence = row.get('sequence')
        if row.get('schema') != 1 or row.get('generation') != f'{boot}:{pid}:{start}' or type(sequence) is not int or not previous < sequence <= status['attempted']:
            raise ValueError('trace sequence/generation mismatch')
        now, wall = monotonic(row.get('mono')), numeric(row.get('wall'))
        if not previous_mono <= now <= ended or not began_wall <= wall <= ended_wall:
            raise ValueError('trace row timestamp outside window')
        previous_mono = now
        previous = sequence
    states = {'sealed', 'time-cap', 'record-cap', 'capacity', 'error', 'metadata-error', 'timer-error',
              'context-cap', 'cause-cap', 'timer-row-cap', 'source-client-cap', 'saved-client-cap', 'snapshot-error',
              'adoption-client-cap', 'adoption-rule-cap', 'adoption-context-missing', 'adoption-context-unfinished'}
    if status.get('state') not in states or status.get('endedMono') is None or status.get('endedWall') is None:
        raise ValueError('trace generation not terminal')
    complete = status['state'] == 'sealed' and all(status[k] == 0 for k in counters[3:] if k != 'oversize') and status['oversize'] == 0 and status.get('lastError') is None
    if complete and ended - began > TRACE_LIMITS['seconds'] * 1000000000:
        raise ValueError('trace sealed duration exceeds bound')
    if status.get('complete') is not complete:
        raise ValueError('trace complete verdict inconsistent')
    return {'diagnostic': True, 'acceptance': False, 'complete': complete, 'status': status,
            'records': len(rows), 'statusSha256': sha(status_bytes), 'recordsSha256': sha(records_bytes)}


def correspondence(original, diagnostic):
    """Exact three modified files + one new helper; five other APKs identical."""
    for inventory in (original, diagnostic):
        if set(inventory['packages']) != NAMES:
            raise ValueError('package set mismatch')
    metadata_delta = {}
    for name in NAMES:
        a, b = original['packages'][name], diagnostic['packages'][name]
        if a.get('metadata') != b.get('metadata') or a.get('directories') != b.get('directories'):
            raise ValueError('APK scripts/triggers/directory metadata changed')
        mutable = {'build-time', 'installed-size', 'hashes'} if name == 'bm-wanbind' else set()
        if {k: v for k, v in a['info'].items() if k not in mutable} != {k: v for k, v in b['info'].items() if k not in mutable}:
            raise ValueError('package metadata changed')
        for key in mutable:
            if (key in a['info']) != (key in b['info']):
                raise ValueError('package metadata shape changed')
            if key in a['info']:
                valid = (all(isinstance(x['info'][key], str) and re.fullmatch('[a-f0-9]{40}', x['info'][key]) for x in (a, b))
                         if key == 'hashes' else all(type(x['info'][key]) is int and 0 <= x['info'][key] <= 1 << 40 for x in (a, b)))
                if not valid:
                    raise ValueError('invalid build size/time metadata')
                if a['info'][key] != b['info'][key]:
                    metadata_delta[key] = [a['info'][key], b['info'][key]]
        if name != 'bm-wanbind' and (a['sha256'] != b['sha256'] or a['payload'] != b['payload']):
            raise ValueError('other package/native changed')
    a, b = original['payload'], diagnostic['payload']
    if not MODIFIED <= set(original['packages']['bm-wanbind']['payload']) or not (MODIFIED | {ADDED}) <= set(diagnostic['packages']['bm-wanbind']['payload']):
        raise ValueError('trace delta is not owned by bm-wanbind')
    if set(b) - set(a) != {ADDED} or set(a) - set(b):
        raise ValueError('unexpected added/removed payload')
    changed = {p for p in a if a[p] != b[p]}
    if changed != MODIFIED | {REGISTRY} or any({k: v for k, v in a[p].items() if k not in ('sha256', 'size')} !=
                                 {k: v for k, v in b[p].items() if k not in ('sha256', 'size')} for p in MODIFIED | {REGISTRY}):
        raise ValueError('unexpected payload delta/mode')
    if b[ADDED]['mode'] != 0o644 or any(b[ADDED]['acl'] != a[p]['acl'] or
            {k: v for k, v in b[ADDED].get('metadata', {}).items() if k != 'name'} !=
            {k: v for k, v in a[p].get('metadata', {}).items() if k != 'name'} for p in MODIFIED):
        raise ValueError('trace helper must be nonexecutable mode 0644')
    if original['packages']['bm-wanbind']['sha256'] == diagnostic['packages']['bm-wanbind']['sha256']:
        raise ValueError('diagnostic APK has no byte delta')
    registries = []
    for inventory in (original, diagnostic):
        package = inventory['packages']['bm-wanbind']
        registry = package.get('registry', {})
        text = registry.get('text')
        if not isinstance(text, str) or len(text) > 65536 or not text.endswith('\n'):
            raise ValueError('registry proof unread')
        raw = text.encode('ascii')
        lines = text.splitlines(keepends=True)
        generated = {REGISTRY, 'lib/apk/packages/bm-wanbind.conffiles', 'lib/apk/packages/bm-wanbind.conffiles_static'}
        wanted = {'/'+p+'\n' for p in package['payload'] if p not in generated}
        if len(lines) != len(set(lines)) or set(lines) != wanted or registry.get('sha256') != sha(raw) or registry.get('bytes') != len(raw) or package['payload'][REGISTRY]['sha256'] != sha(raw) or package['payload'][REGISTRY]['size'] != len(raw):
            raise ValueError('registry payload/hash/size correspondence')
        registries.append((raw, lines))
    added_line = '/'+ADDED+'\n'
    if added_line in registries[0][1] or registries[1][1].count(added_line) != 1 or ''.join(x for x in registries[1][1] if x != added_line).encode() != registries[0][0]:
        raise ValueError('registry is not exact ordered helper-line addition')
    derived = {'path': REGISTRY, 'before': {'sha256': sha(registries[0][0]), 'bytes': len(registries[0][0])},
               'after': {'sha256': sha(registries[1][0]), 'bytes': len(registries[1][0])},
               'addedLine': added_line, 'orderPreserved': True}
    return {'schema': 1, 'diagnostic': True, 'acceptance': False,
            'original': original, 'diagnosticBuild': diagnostic, 'modified': sorted(MODIFIED), 'added': ADDED,
            'metadataDelta': metadata_delta, 'derivedRegistry': derived}


def scripts(pins, checked):
    """Generate prepare/verify/restore/collect scripts and a watchdog command.

    Pins: fixed target/host/port, UUID boot, numeric taskId, six config hashes,
    seven firmware hashes, sticky hash. Stage original.apk and these scripts only
    after exclusive prepare. Caller must verify staged script hashes independently.
    Package rollback does not restore sticky, mappings, kernel state or acceptance.
    """
    if (pins.get('target'), pins.get('host'), pins.get('port')) != ('bm-scale-s500', '127.0.0.1', 2222):
        raise ValueError('fixed scale profile required')
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', pins.get('boot', '')):
        raise ValueError('boot UUID required')
    if not re.fullmatch(r'[0-9]{10,20}', pins.get('taskId', '')):
        raise ValueError('numeric unique task identity required')
    if set(pins.get('config', {})) != CONFIGS or set(pins.get('firmware', {})) != FIRMWARE:
        raise ValueError('exact config/firmware pins required')
    correspondence(checked['original'], checked['diagnosticBuild'])
    for value in [*pins['config'].values(), *pins['firmware'].values(), pins.get('stickySha256')]:
        pin(value)
    remote = '/tmp/bm-sticky-decision-' + pins['taskId']
    marker = sha(json.dumps({'pins': pins, 'original': checked['original']['reportSha256'],
                             'diagnostic': checked['diagnosticBuild']['reportSha256']}, sort_keys=True).encode())
    q = shlex.quote

    def checks(files):
        return '\n'.join(f'[ -f {q(p)} ] && [ ! -L {q(p)} ] || exit 1\n[ "$(sha256sum {q(p)} | cut -d " " -f1)" = {q(pin(h))} ] || exit 1'
                         for p, h in sorted(files.items()))

    common = f'''#!/bin/sh
set -eu
umask 077
[ "$(id -u)" = 0 ]
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = {q(pins['boot'])} ]
{capability_preflight(False)}
lock=/tmp/bm-sticky-decision.lock
[ ! -L "$lock" ]
if [ -e "$lock" ]; then [ -f "$lock" ] && [ "$({stat_command('$lock','%u:%a')})" = 0:600 ]; fi
exec 9>"$lock"
{bounded_lock()}
{checks(pins['firmware'])}
{checks(pins['config'])}
'''
    owner = f'''[ -d {q(remote)} ] && [ ! -L {q(remote)} ]
[ "$({stat_command(remote,'%u:%a',kind='directory')})" = 0:700 ]
[ -f {q(remote+'/owner')} ] && [ ! -L {q(remote+'/owner')} ]
[ "$(cat {q(remote+'/owner')})" = {q(marker)} ]
'''

    def verify(inventory):
        files = {'/' + p: row['sha256'] for p, row in inventory['payload'].items() if '/' + p not in CONFIGS}
        body = checks(files) + '\n'
        body += '\n'.join(f'[ "$({stat_command("/"+p,"%a")})" = {q(format(row["mode"], "o"))} ] || exit 1'
                          for p, row in sorted(inventory['payload'].items()) if '/' + p not in CONFIGS) + '\n'
        if ADDED not in inventory['payload']:
            body += f'[ ! -e /{ADDED} ] && [ ! -L /{ADDED} ] || exit 1\n'
        else:
            body += f'[ "$({stat_command("/"+ADDED,"%u:%a:%h")})" = 0:644:1 ] || exit 1\n'
        for name in sorted(NAMES):
            body += installed_version_command(name)+'\n'
        return body

    original, diagnostic = checked['original'], checked['diagnosticBuild']
    prepare = common + verify(original) + checks({STICKY: pins['stickySha256']}) + f'''
mkdir {q(remote)}
printf '%s\\n' {q(marker)} > {q(remote+'/owner')}
mkdir {q(remote+'/config')}
'''
    for p, h in sorted(pins['config'].items()):
        dest = remote + '/config/' + pathlib.PurePosixPath(p).name
        prepare += f'cp {q(p)} {q(dest)}\n' + checks({p: h, dest: h}) + '\n'
    prepare += f'cp {q(STICKY)} {q(remote+"/sticky.before.json")}\n' + checks({STICKY: pins['stickySha256'], remote+'/sticky.before.json': pins['stickySha256']}) + '\nsync\n'
    original_apk = remote + '/original.apk'
    recovery_files = {original_apk: original['packages']['bm-wanbind']['sha256'],
                      remote+'/sticky.before.json': pins['stickySha256'],
                      **{remote+'/config/'+pathlib.PurePosixPath(p).name: h for p, h in pins['config'].items()}}
    intent = remote + '/install.intent'
    intent_value = marker + ':diagnostic-install'
    restore = common + owner + checks({original_apk: original['packages']['bm-wanbind']['sha256']}) + '\n'
    restore += checks(recovery_files) + '\n'
    restore += f'''[ -d {q(remote+'/config')} ] && [ ! -L {q(remote+'/config')} ]
[ ! -L {q(remote+'/restore.state')} ]
if [ -e {q(remote+'/restore.state')} ]; then
  case "$(cat {q(remote+'/restore.state')})" in restore-intent|module-restored-workload-unverified) :;; *) exit 1;; esac
fi
'''
    # Known partial installation is recoverable only with our durable intent.
    replaceable = MODIFIED | {REGISTRY}
    unchanged = dict(original, payload={p: row for p, row in original['payload'].items() if p not in replaceable})
    mixture = checks({intent: sha((intent_value+'\n').encode())}) + '\n'
    mixture += verify(unchanged).replace(f'[ ! -e /{ADDED} ] && [ ! -L /{ADDED} ] || exit 1\n', '')
    for p in sorted(replaceable):
        path = '/' + p
        a, b = original['payload'][p], diagnostic['payload'][p]
        mixture += f'''[ -f {path} ] && [ ! -L {path} ] || exit 1
[ "$({stat_command(path,'%a')})" = {format(a['mode'], 'o')} ] || exit 1
hash=$(sha256sum {path} | cut -d ' ' -f1)
[ "$hash" = {a['sha256']} ] || [ "$hash" = {b['sha256']} ] || exit 1
'''
    mixture += f'if [ -e /{ADDED} ] || [ -L /{ADDED} ]; then\n' + checks({'/'+ADDED: diagnostic['payload'][ADDED]['sha256']}) + f'\n[ "$({stat_command("/"+ADDED,"%u:%a:%h")})" = 0:644:1 ] || exit 1\nfi\n'
    restore += '(\n' + verify(original) + ') || (\n' + verify(diagnostic) + ') || (\n' + mixture + ') || exit 1\n'
    restore += f"printf '%s\\n' restore-intent > {q(remote+'/restore.state')}\nsync\n"
    restore += timed_command(['apk', 'add', '--no-scripts', '--no-network', '--wait', '10', '--allow-untrusted', '--force-reinstall', original_apk], 120000) + '\n'
    helper = '/' + ADDED
    restore += f'if [ -e {helper} ] || [ -L {helper} ]; then\n'
    restore += checks({intent: sha((intent_value+'\n').encode()), helper: diagnostic['payload'][ADDED]['sha256']}) + '\n'
    restore += f'''[ "$({stat_command(helper,'%u:%a:%h')})" = 0:644:1 ] || exit 1
rm -- {helper}
fi
'''
    restore += checks(pins['config']) + '\n' + verify(original)
    restore += 'PKG_UPGRADE=1 ' + timed_command(['/etc/init.d/bm-wanbind', 'restart'], 20000) + '\n'
    restore += f"printf '%s\\n' module-restored-workload-unverified > {q(remote+'/restore.state')}\nsync\n"
    # Bounded evidence reads, never a claim that the active sticky still matches.
    collect = common + owner + f'''[ -f {q(STICKY)} ] && [ ! -L {q(STICKY)} ]
[ "$({stat_command(STICKY,'%s')})" -le 2097152 ]
sha256sum {q(STICKY)}
head -c 2097153 {q(STICKY)}
'''
    generated = {'prepare.sh': prepare, 'verify-original.sh': common + owner + verify(original),
                 'verify-diagnostic.sh': common + owner + verify(diagnostic), 'restore.sh': restore,
                 'collect-sticky.sh': collect}
    install = common + owner + verify(original) + checks({**recovery_files,
                remote+'/diagnostic.apk': diagnostic['packages']['bm-wanbind']['sha256'],
                remote+'/restore.sh': sha(restore.encode())}) + f'''
[ ! -e {q(intent)} ] && [ ! -L {q(intent)} ]
[ -f {q(remote+'/watchdog.identity')} ] && [ ! -L {q(remote+'/watchdog.identity')} ]
read pid start token < {q(remote+'/watchdog.identity')}
case "$pid:$start" in *[!0-9:]*|:*) exit 1;; esac
[ "$token" = {q(marker)} ]
[ "$(sed 's/.*) //' /proc/$pid/stat | cut -d ' ' -f20)" = "$start" ]
[ "$(tr '\\000' '\\n' < /proc/$pid/cmdline)" = "$(printf '/bin/sh\\n%s' {q(remote+'/watchdog.sh')})" ]
[ ! -e {q(remote+'/watchdog.disarm')} ] && [ ! -L {q(remote+'/watchdog.disarm')} ]
(set -C; printf '%s\\n' {q(intent_value)} > {q(intent)})
sync
{timed_command(['apk', 'add', '--no-scripts', '--no-network', '--wait', '10', '--allow-untrusted', '--force-reinstall', remote+'/diagnostic.apk'], 120000)}
'''
    install += checks(pins['config']) + '\n' + verify(diagnostic)
    install += 'PKG_UPGRADE=1 ' + timed_command(['/etc/init.d/bm-wanbind', 'restart'], 20000) + '\n'
    generated['install.sh'] = install
    # APK v3 --no-scripts suppresses unchanged hooks that otherwise spawn a
    # delayed restart and reload dnsmasq; only our bounded daemon restart runs.
    if any(len(body.encode()) > 2 << 20 for body in generated.values()):
        raise ValueError('generated script exceeds bound')
    restore_pin = sha(restore.encode())
    identity = f'''[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = {q(pins['boot'])} ]
{owner}'''
    watchdog = '#!/bin/sh\nset -eu\numask 077\nexec 9>&-\n' + identity + f'''[ ! -e {q(remote+'/watchdog.identity')} ] && [ ! -L {q(remote+'/watchdog.identity')} ]
start=$(sed 's/.*) //' /proc/$$/stat | cut -d ' ' -f20)
printf '%s %s %s\\n' "$$" "$start" {q(marker)} > {q(remote+'/watchdog.identity')}
i=0
while [ "$i" -lt 1800 ]; do
  if [ -f {q(remote+'/watchdog.disarm')} ] && [ ! -L {q(remote+'/watchdog.disarm')} ]; then
    [ "$(cat {q(remote+'/watchdog.disarm')})" = {q(marker)} ] || exit 1
    exit 0
  fi
  sleep 1
  i=$((i + 1))
done
'''
    watchdog += checks({remote+'/restore.sh': restore_pin}) + f'\nexec /bin/sh {q(remote+"/restore.sh")}\n'
    generated['watchdog.sh'] = watchdog
    arm = common + owner + verify(original) + checks({remote+'/watchdog.sh': sha(watchdog.encode()), remote+'/restore.sh': restore_pin,
                 original_apk: original['packages']['bm-wanbind']['sha256'], remote+'/sticky.before.json': pins['stickySha256'],
                 **{remote+'/config/'+pathlib.PurePosixPath(p).name: h for p, h in pins['config'].items()}}) + f'''
[ ! -e {q(remote+'/watchdog.identity')} ] && [ ! -L {q(remote+'/watchdog.identity')} ]
[ ! -e {q(remote+'/watchdog.disarm')} ] && [ ! -L {q(remote+'/watchdog.disarm')} ]
[ ! -e {q(remote+'/watchdog.log')} ] && [ ! -L {q(remote+'/watchdog.log')} ]
(set -C; trap '' HUP; exec /bin/sh {q(remote+'/watchdog.sh')} </dev/null >{q(remote+'/watchdog.log')} 2>&1) &
child=$!
i=0
while [ "$i" -lt 3 ]; do
  if [ -f {q(remote+'/watchdog.identity')} ]; then
    read pid start token < {q(remote+'/watchdog.identity')}
    [ "$pid" = "$child" ] && [ "$token" = {q(marker)} ]
    [ "$(sed 's/.*) //' /proc/$pid/stat | cut -d ' ' -f20)" = "$start" ]
    [ "$(tr '\\000' '\\n' < /proc/$pid/cmdline)" = "$(printf '/bin/sh\\n%s' {q(remote+'/watchdog.sh')})" ]
    printf '%s %s\\n' "$pid" "$start"
    exit 0
  fi
  sleep 1
  i=$((i + 1))
done
exit 1
'''
    generated['arm-watchdog.sh'] = arm
    generated['disarm-watchdog.sh'] = common + owner + f'''[ -f {q(remote+'/watchdog.identity')} ] && [ ! -L {q(remote+'/watchdog.identity')} ]
read pid start token < {q(remote+'/watchdog.identity')}
case "$pid:$start" in *[!0-9:]*|:*) exit 1;; esac
[ "$token" = {q(marker)} ]
if [ -e "/proc/$pid/stat" ]; then
  [ "$(sed 's/.*) //' /proc/$pid/stat | cut -d ' ' -f20)" = "$start" ]
  [ "$(tr '\\000' '\\n' < /proc/$pid/cmdline)" = "$(printf '/bin/sh\\n%s' {q(remote+'/watchdog.sh')})" ]
fi
[ ! -L {q(remote+'/watchdog.disarm')} ]
if [ -e {q(remote+'/watchdog.disarm')} ]; then
  [ "$(cat {q(remote+'/watchdog.disarm')})" = {q(marker)} ]
else
  (set -C; printf '%s\\n' {q(marker)} > {q(remote+'/watchdog.disarm')})
fi
i=0
while [ "$i" -lt 5 ]; do
  if [ ! -e "/proc/$pid/stat" ]; then printf '%s\\n' owned-watchdog-stopped; exit 0; fi
  current=$(sed 's/.*) //' /proc/$pid/stat | cut -d ' ' -f20)
  [ "$current" = "$start" ] || exit 1
  [ "$(tr '\\000' '\\n' < /proc/$pid/cmdline)" = "$(printf '/bin/sh\\n%s' {q(remote+'/watchdog.sh')})" ] || exit 1
  sleep 1
  i=$((i + 1))
done
exit 1
'''
    if any(len(body.encode()) > 2 << 20 for body in generated.values()):
        raise ValueError('generated script exceeds bound')
    command = checks({remote+'/arm-watchdog.sh': sha(arm.encode())}) + f'\n/bin/sh {q(remote+"/arm-watchdog.sh")}\n'
    return {'schema': 1, 'diagnostic': True, 'acceptance': False, 'workloadRestored': False,
            'remote': remote, 'owner': marker, 'scripts': generated,
            'scriptSha256': {n: sha(b.encode()) for n, b in generated.items()},
            'watchdogCommand': command, 'watchdogSeconds': 1800,
            'remoteCommandBounds': {'apkMilliseconds': 120000, 'restartMilliseconds': 20000,
                                    'directChildOnly': True, 'unknownDescendantsOnSignal': True}}
