"""Bounded host-only CLI evidence for the rig's already running PPPoE peer.

Session identities are observations, not proof of packet handling or causality.
Only the pinned accel-cmd child receives cleanup signals; the peer is read-only.
"""
import base64
import hashlib
import json
import math
import os
import pathlib
import re
import selectors
import stat
import subprocess
import threading
import time
import zlib

from elapsed_clock import now, clock_name
from peer_process import PeerProcessCapture, file_hash, stamp
from peer_state import parse_sessions

MAX_BYTES = 32 * 1024**2
MAX_SECONDS = 1800
MAX_STDOUT = 256 * 1024
MAX_STDERR = 16 * 1024
MAX_ROWS = 2000
MAX_TABLE_BYTES = 2 * 1024**2
MAX_TCP_BYTES = 4 * 1024**2
INTERVAL = 5
MAX_GAP = 6
READ_TIMEOUT = 3
# Reserve the worst bounded serialized table/error row before issuing a read.
# An exhausted artifact therefore never discards an already observed sample.
MAX_SAMPLE_BYTES = 4*((MAX_TABLE_BYTES+1026)//3) + 4*((MAX_STDOUT+MAX_STDERR+2)//3) + 65536


def checked_columns(columns):
    if (not isinstance(columns, list) or not 1 <= len(columns) <= 32
            or any(not isinstance(key, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', key) for key in columns)
            or len(set(columns)) != len(columns)
            or not {'ifname','username','calling-sid','ip','type','state','uptime'} <= set(columns)):
        raise ValueError('peer session columns unread/duplicated or required fields missing')


def session_table(raw):
    """Retain every parsed column/cell, including empty tables and transitions."""
    text = raw.decode()
    columns = [part.strip() for part in text.splitlines()[0].split('|')] if text.splitlines() else []
    checked_columns(columns)
    rows = parse_sessions(text)
    if len(rows) > MAX_ROWS: raise ValueError('peer session rows exceed bound; no truncated table')
    values = [[row[key] for key in columns] for row in rows]
    if any(len(cell) > 512 for row in values for cell in row):
        raise ValueError('peer session cell exceeds bound')
    body = json.dumps(values, separators=(',', ':')).encode()
    if len(body) > MAX_TABLE_BYTES: raise ValueError('peer session table exceeds decoded byte bound')
    return dict(columns=columns, rows=len(rows), encoding='zlib-base64-json-rows',
                data=base64.b64encode(zlib.compress(body)).decode(), decodedBytes=len(body),
                decodedSha256=hashlib.sha256(body).hexdigest())


def decode_session_table(table):
    """Offline bounded decoder returning the same dictionaries as parse_sessions."""
    if not isinstance(table, dict): raise ValueError('peer session table metadata unread')
    columns = table.get('columns'); checked_columns(columns)
    count, size, data, digest = [table.get(key) for key in ['rows','decodedBytes','data','decodedSha256']]
    if (table.get('encoding') != 'zlib-base64-json-rows' or type(count) is not int or not 0 <= count <= MAX_ROWS
            or type(size) is not int or not 0 <= size <= MAX_TABLE_BYTES or not isinstance(data, str)
            or len(data) > 4*((MAX_TABLE_BYTES+1026)//3)
            or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
        raise ValueError('peer session table encoding/count/size/hash invalid')
    try:
        compressed = base64.b64decode(data, validate=True)
        if len(compressed) > MAX_TABLE_BYTES+1024: raise ValueError('compressed peer table exceeds bound')
        decoder = zlib.decompressobj(); body = decoder.decompress(compressed, MAX_TABLE_BYTES+1)
        if len(body) > MAX_TABLE_BYTES or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError('peer session decompression incomplete/over-limit/trailing data')
        if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
            raise ValueError('peer session decoded bytes/hash mismatch')
        rows = json.loads(body)
    except (ValueError, zlib.error, UnicodeError, RecursionError) as error:
        raise ValueError('peer session table decode failed: '+str(error)) from error
    if (not isinstance(rows, list) or len(rows) != count or any(not isinstance(row, list)
            or len(row) != len(columns) or any(not isinstance(cell, str) or len(cell) > 512 for cell in row) for row in rows)):
        raise ValueError('peer session decoded rows/count/cells invalid')
    return [dict(zip(columns, row)) for row in rows]


class PeerSessionCapture:
    def __init__(self, output, work, seconds=MAX_SECONDS, *, proc='/proc'):
        self.identity_source = PeerProcessCapture(output, work, seconds=seconds, proc=proc)
        self.output, self.work, self.proc = pathlib.Path(output), pathlib.Path(work), pathlib.Path(proc)
        self.cli = self.work/'accel-ppp/build/accel-cmd/accel-cmd'
        self.argv = [str(self.cli), '-4', '-n', '-H', '127.0.0.1', '-p', '2001',
                     '-t', '1500ms', 'show', 'sessions']
        self.seconds, self.stop = seconds, threading.Event()
        self.thread = self.stream = self.child = None
        self.finished = False
        self.previous = None
        self.report = dict(schema=1, complete=False, acceptance=False, diagnosticOnly=True,
            maxBytes=MAX_BYTES, maxSeconds=seconds, intervalSeconds=INTERVAL, maximumGapSeconds=MAX_GAP,
            perReadTimeoutSeconds=READ_TIMEOUT, maxStdoutBytes=MAX_STDOUT, maxStderrBytes=MAX_STDERR,
            maxRows=MAX_ROWS, maxDecodedTableBytes=MAX_TABLE_BYTES, samples=0, bytes=0,
            maxTcpInventoryBytes=MAX_TCP_BYTES, reservedSampleBytes=MAX_SAMPLE_BYTES,
            gaps=0, errorCount=0, errors=[], clock=clock_name(), command=self.argv,
            tableEncoding='zlib-base64-json-rows', phases=dict(
                baseline='synchronous before controller poweroff',
                background='every five seconds through controller verification/recovery/cleanup'),
            scope='owned isolated peer session identities; host-only read; no causality/absence/acceptance proof')

    def error(self, error):
        self.report['errorCount'] += 1
        if len(self.report['errors']) < 100:
            self.report['errors'].append(type(error).__name__+': '+str(error)[:1024])

    def listener_identity(self, pid):
        base = self.proc/str(pid)
        namespace = os.readlink(base/'ns/net')
        # DHCP can temporarily setns() in the controller's main thread while
        # this sampler and its CLI child remain in their original namespace.
        # /proc/self follows the process leader; compare the executing thread.
        if namespace != os.readlink(self.proc/'thread-self/ns/net'):
            raise ValueError('peer CLI listener is in another network namespace')
        rows = []
        with (base/'net/tcp').open('rb') as stream: raw = stream.read(MAX_TCP_BYTES+1)
        if len(raw) > MAX_TCP_BYTES: raise ValueError('peer TCP ownership inventory exceeds byte bound')
        lines = raw.decode().splitlines()
        if not lines or not lines[0].split()[:2] == ['sl', 'local_address']:
            raise ValueError('peer TCP ownership header unread')
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 10: raise ValueError('peer TCP inventory unread')
            if fields[1] == '0100007F:07D1' and fields[3] == '0A':
                if fields[2] != '00000000:0000' or not fields[9].isdigit() or int(fields[9]) <= 0:
                    raise ValueError('peer CLI listener identity unread')
                rows.append(fields[9])
        if len(rows) != 1: raise ValueError('fixed loopback 2001 listener missing/ambiguous')
        owned = False
        for count, entry in enumerate((base/'fd').iterdir(), 1):
            if count > 65536: raise ValueError('peer FD ownership inventory exceeds bound')
            try: target = os.readlink(entry)
            except FileNotFoundError: continue  # A changing session FD cannot hide the required listener.
            if target == 'socket:['+rows[0]+']': owned = True
        if not owned: raise ValueError('loopback 2001 listener is not owned by pinned peer')
        return dict(inode=rows[0], networkNamespace=namespace, endpoint='127.0.0.1:2001')

    def identity(self, full=False):
        value = self.identity_source.peer_identity(full=full)
        if self.cli.resolve() != self.cli or self.cli.is_symlink():
            raise ValueError('owned peer CLI path redirected')
        value['cli'] = stamp(self.cli)
        value['listener'] = self.listener_identity(value['pid'])
        if full: value['cliSha256'] = file_hash(self.cli, 128 * 1024**2)
        return value

    def checked_identity(self):
        if self.identity() != self.expected: raise ValueError('peer/CLI/listener/host identity changed')

    def cleanup_child(self):
        """Retain a failed owned handle so finish can retry bounded cleanup."""
        child = self.child
        if child is None: return dict(exit=None)
        result = dict(pid=child.pid, exit=None)
        errors = []
        try:
            if child.poll() is None: child.kill()  # Only this collector's accel-cmd child.
        except BaseException as error: errors.append(type(error).__name__+': '+str(error)[:512])
        try: result['exit'] = child.wait(timeout=1)
        except BaseException as error: errors.append(type(error).__name__+': '+str(error)[:512])
        for name in ['stdout', 'stderr']:
            stream = getattr(child, name, None)
            if stream is not None:
                try: stream.close()
                except BaseException as error: errors.append(type(error).__name__+': '+str(error)[:512])
        if result['exit'] is not None:
            self.child = None
            self.report.pop('pendingChildPid', None)
        else:
            result['childCleanupPending'] = True
            self.report['pendingChildPid'] = child.pid
        if errors:
            result['cleanupErrors'] = errors
            result['cleanupError'] = '; '.join(errors)
        return result

    def read_cli(self):
        """Drain nonblocking pipes within independent time/output limits."""
        result = dict(exit=None, timedOut=False, outputLimit=False, stdout=b'', stderr=b'')
        selector = None
        try:
            if self.child is not None: raise ValueError('owned CLI child cleanup still pending')
            if self.stop.is_set(): raise ValueError('peer session capture is stopping')
            self.child = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
            selector = selectors.DefaultSelector()
            for name in ['stdout', 'stderr']:
                stream = getattr(self.child, name)
                os.set_blocking(stream.fileno(), False); selector.register(stream, selectors.EVENT_READ, name)
            deadline = now()+READ_TIMEOUT
            if hasattr(self, 'started'): deadline = min(deadline, self.started+self.seconds)
            while selector.get_map() or self.child.poll() is None:
                remaining = deadline-now()
                if not math.isfinite(remaining) or remaining <= 0:
                    result['timedOut'] = True; break
                for key, _ in selector.select(min(.1, remaining)):
                    data = os.read(key.fileobj.fileno(), 65536)
                    if not data:
                        selector.unregister(key.fileobj); continue
                    name = key.data; limit = MAX_STDOUT if name == 'stdout' else MAX_STDERR
                    room = limit-len(result[name]); result[name] += data[:room]
                    if len(data) > room:
                        result['outputLimit'] = True; break
                if result['outputLimit']: break
        except BaseException as error:
            result['readError'] = type(error).__name__+': '+str(error)[:512]
            if isinstance(error, KeyboardInterrupt): raise
        finally:
            if selector is not None:
                try: selector.close()
                except BaseException as error: result['cleanupError'] = type(error).__name__+': '+str(error)[:512]
            cleanup = self.cleanup_child()
            if result.get('cleanupError'):
                errors = [result['cleanupError']]+cleanup.get('cleanupErrors', [])
                cleanup.update(cleanupErrors=errors, cleanupError='; '.join(errors))
            result.update(cleanup)
        return result

    def sample(self):
        started = now()
        row = dict(observedAtNs=time.time_ns(), at=started, elapsedSeconds=started-self.started,
                   clock=clock_name(), phase='baseline' if not self.report['samples'] else 'background',
                   errors=[], identityVerified=False, read=False)
        if not math.isfinite(started) or started < self.started:
            raise ValueError('peer session sample elapsed clock invalid')
        if self.previous is not None:
            row['intervalSeconds'] = started-self.previous
            if row['intervalSeconds'] <= 0 or row['intervalSeconds'] > MAX_GAP:
                self.report['gaps'] += 1; row['errors'].append('peer session sampling interval/gap exceeds bound')
        self.previous = started
        try:
            self.checked_identity(); row['identityVerified'] = True
            result = dict(self.read_cli())
            raw, stderr = result.pop('stdout'), result.pop('stderr')
            row['cli'] = dict(**result, stdoutBytes=len(raw), stdoutSha256=hashlib.sha256(raw).hexdigest(),
                              stderrBytes=len(stderr), stderrBase64=base64.b64encode(stderr).decode())
            if result.get('readError') or result.get('cleanupError') or result['timedOut'] or result['outputLimit'] or result['exit'] != 0 or stderr:
                row['cli']['stdoutBase64'] = base64.b64encode(raw).decode()
                raise ValueError('peer CLI read incomplete: exit/timeout/output/stderr/read/cleanup')
            try: row['sessions'] = session_table(raw)
            except Exception:
                row['cli']['stdoutBase64'] = base64.b64encode(raw).decode(); raise
            row['read'] = True
        except Exception as error:
            row['errors'].append(type(error).__name__+': '+str(error)[:512])
        if row['identityVerified']:
            try: self.checked_identity()
            except Exception as error:
                row['identityVerified'] = False; row['read'] = False
                row['errors'].append(type(error).__name__+': '+str(error)[:512])
        row['finishedAtNs'] = time.time_ns(); row['finishedElapsedSeconds'] = now()
        row['observerMs'] = (row['finishedElapsedSeconds']-started)*1000
        if not math.isfinite(row['observerMs']) or row['observerMs'] < 0:
            row['observerMs'] = None; row['errors'].append('peer CLI observation elapsed clock invalid')
        return row

    def write_row(self, row):
        body = (json.dumps(row, separators=(',', ':'))+'\n').encode()
        if len(body) > MAX_SAMPLE_BYTES or self.report['bytes']+len(body) > MAX_BYTES:
            raise ValueError('peer session row exceeds reserved byte bound')
        self.stream.write(body); self.stream.flush()
        self.report['samples'] += 1; self.report['bytes'] += len(body)
        for error in row['errors']: self.error(ValueError(error))
        return True

    def room_for_sample(self):
        if self.report['bytes']+MAX_SAMPLE_BYTES <= MAX_BYTES: return True
        self.report['endReason'] = 'byte-limit'
        self.error(ValueError('peer session byte reserve exhausted before next CLI read'))
        return False

    def start(self):
        if self.thread is not None or self.stream is not None or self.finished: raise ValueError('peer sessions capture already started/closed')
        try:
            pinned = self.identity(full=True)
            self.expected = {k:v for k,v in pinned.items() if k not in ['exeSha256','configSha256','cliSha256']}
            self.report['identity'] = pinned
            self.report['sourceSha256'] = file_hash(pathlib.Path(__file__), 1024**2)
            fd = os.open(self.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try: self.stream = os.fdopen(fd, 'wb')
            except BaseException:
                os.close(fd); raise
            opened = os.fstat(self.stream.fileno()); self.output_identity = (opened.st_dev, opened.st_ino)
            self.started = now(); self.report['startedAtNs'] = time.time_ns()
            self.report['startedElapsedSeconds'] = self.started
            if not math.isfinite(self.started): raise ValueError('peer sessions start elapsed clock invalid')
            if not self.room_for_sample(): raise ValueError('initial peer sessions sample exceeds capture limit')
            row = self.sample(); self.write_row(row)
            if row['errors']: raise ValueError('initial peer sessions sample incomplete')
            self.thread = threading.Thread(target=self._read, daemon=True); self.thread.start()
            return self
        except BaseException as error:
            self.error(error); self.report['endReason'] = 'start-error'; self.stop.set()
            try: self.finish()
            except BaseException as cleanup: self.error(cleanup)
            raise

    def _read(self):
        due = self.started+INTERVAL
        try:
            while not self.stop.is_set():
                if self.stop.wait(max(0, due-now())): break
                if now()-self.started >= self.seconds: self.report['endReason'] = 'time-limit'; return
                if not self.room_for_sample(): return
                row = self.sample(); self.write_row(row)
                if not row['identityVerified'] or row.get('cli', {}).get('childCleanupPending'):
                    self.report['endReason'] = 'read-error'; return
                due += INTERVAL
                if now() > due+MAX_GAP: due = now()  # Keep real gaps; no fabricated catch-up samples.
            self.report['endReason'] = 'controller-stop'
        except BaseException as error:
            self.error(error); self.report['endReason'] = 'read-error'

    def finish(self):
        if self.finished: return self.report
        try:
            self.stop.set()
            if self.thread is not None: self.thread.join(timeout=READ_TIMEOUT+2)
        except BaseException as error: self.error(error)
        self.report['stopped'] = self.thread is None or not self.thread.is_alive()
        if not self.report['stopped']:
            self.error(ValueError('peer sessions observer did not stop'))
            try:
                if self.child is not None and self.child.poll() is None: self.child.kill()
                self.thread.join(timeout=2)
                self.report['stopped'] = not self.thread.is_alive()
            except BaseException as error: self.error(error)
        if not self.report['stopped']:
            # The writer still owns its stream. A later finish can retry cleanup;
            # no finalized checksum is published while it could still change.
            self.report['complete'] = False
            self.report.pop('artifact', None)
            self.report['finishedAtNs'] = time.time_ns()
            if self.child is not None: self.report['pendingChildPid'] = self.child.pid
            return self.report
        try:
            cleanup = self.cleanup_child()
            for error in cleanup.get('cleanupErrors', []): self.error(ValueError(error))
            self.report['ownedChildCleaned'] = self.child is None
        except BaseException as error: self.error(error)
        try:
            if hasattr(self, 'started'):
                elapsed = now()-self.started; self.report['elapsedSeconds'] = elapsed
                if not math.isfinite(elapsed) or elapsed < 0 or elapsed >= self.seconds:
                    raise ValueError('peer sessions clock/time limit reached')
                if self.previous is not None and now()-self.previous > MAX_GAP:
                    self.report['gaps'] += 1; raise ValueError('gap before peer sessions finish exceeds bound')
        except BaseException as error: self.error(error)
        try:
            if self.stream is not None and self.report['stopped']: self.stream.close()
        except BaseException as error: self.error(error)
        try:
            self.report['finalIdentity'] = self.identity(full=True)
            self.report['identityUnchanged'] = hasattr(self, 'expected') and self.report['finalIdentity'] == self.report['identity']
            if not self.report['identityUnchanged']: raise ValueError('peer sessions final identity/hash changed')
        except BaseException as error: self.error(error)
        try:
            self.report['sourceUnchanged'] = file_hash(pathlib.Path(__file__), 1024**2) == self.report.get('sourceSha256')
            if not self.report['sourceUnchanged']: raise ValueError('peer sessions observer source changed')
        except BaseException as error: self.error(error)
        try:
            if not hasattr(self, 'output_identity'): raise ValueError('peer sessions artifact was not created')
            actual = self.output.lstat()
            if (self.output.is_symlink() or not stat.S_ISREG(actual.st_mode)
                    or (actual.st_dev, actual.st_ino) != self.output_identity or actual.st_size != self.report['bytes']):
                raise ValueError('peer sessions artifact identity/bytes changed')
            self.report['artifact'] = dict(file=self.output.name, bytes=actual.st_size,
                                          sha256=file_hash(self.output, MAX_BYTES))
        except BaseException as error: self.error(error)
        self.report['finishedAtNs'] = time.time_ns()
        self.report['finishedElapsedSeconds'] = now()
        if (not math.isfinite(self.report['finishedElapsedSeconds'])
                or hasattr(self, 'started') and self.report['finishedElapsedSeconds'] < self.started):
            self.error(ValueError('peer sessions final elapsed clock invalid'))
        self.report['complete'] = (self.report['stopped'] and self.report.get('identityUnchanged') is True
            and self.child is None and self.report['samples'] > 0
            and self.report.get('endReason') == 'controller-stop' and not self.report['errorCount'])
        self.finished = self.child is None
        return self.report
