"""Owned scale/upgrade VM SSH/serial operations with raw recovery evidence."""
import hashlib
import json
import pathlib
import re
import select
import shlex
import socket
import subprocess
import time
from topology_phase_budget import command_timeout

from observe import ssh_args
from rig_runner import save_json


def digest(body):
    return hashlib.sha256(body).hexdigest()


class ConsoleCaptureLimit(ValueError):
    """A bounded prefix remains usable as incomplete serial evidence."""
    capture_limit_exceeded = True

    def __init__(self, body):
        super().__init__('serial capture exceeds byte limit')
        self.body = body


class LabSession:
    def __init__(self, profile, out, report):
        targets = {'scale': (2222, 'bm-scale-s500', 'console-control.sock', b'2048'),
                   'upgrade': (2223, 'bm-upgrade-acceptance', 'console.sock', b'1024')}
        expected = targets.get(profile['role'])
        if not expected or (profile['host'], profile['port']) != ('127.0.0.1', expected[0]):
            raise ValueError('this recovery case requires an identified isolated lab VM :2222 or :2223')
        self.profile, self.out, self.report = profile, pathlib.Path(out), report
        self.root = pathlib.Path(profile['rigRoot'])
        self.hostname, self.ram = expected[1], expected[3]
        self.serial = self.root / 'work' / expected[2]
        self.stamp = str(time.time_ns())
        self.compact_result = False
        self.compact_tool_report = False
        self.remote = '/tmp/bm-rig-transition-' + self.stamp
        self.ssh = ssh_args('vm', '127.0.0.1', expected[0], profile['identity'], profile['knownHosts'])
        self.report.update(remote=self.remote, checks=[], runs=[])

    def save(self):
        preparation = getattr(self, '_ordinary_arm_compact', None)
        selected = getattr(self, 'compact_tool_report', False)
        if type(selected) is not bool: raise ValueError('explicit compact TOOL parent boolean required')
        if selected and (preparation is not None or getattr(self, 'result_byte_limit', None) != 96 << 20):
            raise ValueError('compact TOOL parent requires its explicit96MiB budget and no foreign publication hook')
        if preparation is None:
            maximum = getattr(self, 'result_byte_limit', None)
            if maximum is None:
                save_json(self.out / 'result.json', self.report, compact=getattr(self, 'compact_result', False))
            else:
                from host_underlay import save_report
                if selected:
                    save_report(self.out / 'result.json', self.report, maximum=maximum, compact=True, one_shot=True)
                else:
                    save_report(self.out / 'result.json', self.report, maximum=maximum,
                                compact=getattr(self, 'compact_result', False))
        else:
            from notify_ordinary_owner import _UpPublicationPreparation
            if type(preparation) is not _UpPublicationPreparation:
                raise ValueError('ordinary compact publication foreign hook')
            preparation.compact_guard(self)
            save_json(self.out / 'result.json', self.report, compact=True)

    def check(self, name, ok):
        self.report['checks'].append({'name': name, 'passed': bool(ok)})
        publication = getattr(self, '_ordinary_up_publication', None)
        if publication is None: self.save()
        else:
            from notify_ordinary_owner import _UpPublicationJournal
            if type(publication) is not _UpPublicationJournal:
                raise ValueError('ordinary publication foreign check hook')
            publication.check(self, self.report['checks'][-1])
        if not ok:
            raise RuntimeError(name)

    def evidence_paths(self, label):
        """Exact next run channels, also usable for pre-write reservations."""
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', label):
            raise ValueError('invalid evidence label')
        file = f'{len(self.report["runs"]):04d}-{label}'
        return {channel: self.out / (file + '.' + channel) for channel in ('stdout', 'stderr')}

    def run(self, label, command, data=b'', timeout=60, expected=0):
        timeout = command_timeout(timeout)
        paths = self.evidence_paths(label)
        file = paths['stdout'].name.removesuffix('.stdout')
        try:
            timeout = command_timeout(timeout)
            value = subprocess.run(self.ssh + [command], input=data, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            paths['stdout'].write_bytes(error.stdout or b'')
            paths['stderr'].write_bytes(error.stderr or b'')
            self.report['runs'].append({'label': label, 'file': file, 'exit': None, 'timedOut': True})
            self.save()
            raise
        paths['stdout'].write_bytes(value.stdout)
        paths['stderr'].write_bytes(value.stderr)
        self.report['runs'].append({'label': label, 'file': file, 'exit': value.returncode,
                                    'stdoutSha256': digest(value.stdout), 'stderrSha256': digest(value.stderr)})
        self.save()
        if expected is not None:
            self.check(label + ' exit', value.returncode == expected)
        return value

    def read(self, label, command):
        return self.run(label, command).stdout

    def call(self, label, obj, method='info', body=None):
        return json.loads(self.read(label, 'ubus -t 15 call ' + obj + ' ' + method + ' ' + shlex.quote(json.dumps(body or {}))))

    def upload(self, name, body):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name):
            raise ValueError('invalid temporary artifact name')
        self.run('upload-' + name, 'cat > ' + self.remote + '/' + name, body)
        self.check('uploaded ' + name, self.read('hash-' + name, 'sha256sum ' + self.remote + '/' + name).decode().split()[0] == digest(body))

    def ownership(self):
        pid = int((self.root / 'work/qemu.pid').read_text())
        argv = pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        self.check('owned QEMU process', b'qemu-system' in argv[0] and any(str(self.root / 'work/openwrt.img').encode() in part for part in argv)
                   and any(str(self.serial).encode() in part for part in argv))
        self.check('reference VM CPUs and RAM', argv[argv.index(b'-m')+1] == self.ram and argv[argv.index(b'-smp')+1] == b'2')

    @staticmethod
    def receive(stream, seconds, max_bytes=None):
        if max_bytes is not None and (type(max_bytes) is not int or not 0 <= max_bytes <= 32*1024*1024):
            raise ValueError('invalid optional serial byte limit')
        end, body = time.monotonic() + seconds, b''
        while time.monotonic() < end:
            ready, _, _ = select.select([stream], [], [], max(0, end-time.monotonic()))
            if not ready:
                break
            remaining = None if max_bytes is None else max_bytes-len(body)
            part = stream.recv(65536 if remaining is None else min(65536,remaining+1))
            if not part:
                break
            if remaining is not None and len(part) > remaining:
                raise ConsoleCaptureLimit(body+part[:remaining])
            body += part
        return body

    def console(self, command, label, seconds=180, max_bytes=None, *, before_send=None):
        seconds = command_timeout(seconds)
        if max_bytes is not None and (type(max_bytes) is not int or not 1 <= max_bytes <= 32*1024*1024):
            raise ValueError('invalid optional serial byte limit')
        if before_send is not None and not callable(before_send):
            raise ValueError('console before-send fence must be callable')
        self.ownership()
        marker = 'BM_' + self.stamp + '_' + label
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(3)
            stream.connect(str(self.serial))
            stream.sendall(b'\r')
            try:
                body = self.receive(stream, 1) if max_bytes is None else self.receive(stream, 1, max_bytes)
            except ConsoleCaptureLimit as error:
                (self.out / (label + '.console')).write_bytes(error.body)
                raise
            self.check(label + ' root console prompt', re.search(rb'root@'+re.escape(self.hostname.encode())+rb':[^\r\n]*#\s*$', body) is not None)
            if before_send is not None:before_send()
            seconds = command_timeout(seconds)
            stream.sendall((command + "; bm_rc=$?; printf '\\n" + marker + ":%s\\n' \"$bm_rc\"\r").encode())
            end, code = time.monotonic() + seconds, None
            while time.monotonic() < end:
                try:
                    body += self.receive(stream, 1) if max_bytes is None else self.receive(stream, 1, max_bytes-len(body))
                except ConsoleCaptureLimit as error:
                    body += error.body
                    (self.out / (label + '.console')).write_bytes(body)
                    raise
                (self.out / (label + '.console')).write_bytes(body)
                hit = re.search(rb'(?:^|\n)' + marker.encode() + rb':(\d+)\r?\n', body)
                if hit:
                    code = int(hit[1])
                    break
            self.check(label + ' console completed', code == 0)


SPOOL_STDOUT_CAP = 64 * 1024**2
SPOOL_STDERR_CAP = 1024**2


def _spool_identity(row):
    return {name: getattr(row, name) for name in ('st_dev', 'st_ino', 'st_mode',
        'st_nlink', 'st_size', 'st_uid', 'st_gid', 'st_mtime_ns', 'st_ctime_ns')}


def _spool_parents(path):
    import os
    import stat
    path = pathlib.Path(path).absolute()
    if path != path.resolve(strict=True):
        raise ValueError('spooled output parent alias')
    result = {}
    for parent in (path, *path.parents):
        row = parent.lstat()
        if not stat.S_ISDIR(row.st_mode) or parent.is_symlink():
            raise ValueError('spooled output linked/non-directory ancestry')
        result[str(parent)] = (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid)
    return result


def _spool_pin(path, cap, deadline):
    import os
    import stat
    if time.monotonic() >= deadline:
        raise TimeoutError('spooled file closing deadline')
    path = pathlib.Path(path).absolute()
    parents = _spool_parents(path.parent)
    row = path.lstat()
    if not stat.S_ISREG(row.st_mode) or row.st_nlink != 1 or row.st_size > cap:
        raise ValueError('spooled file regular/single-link/byte bound')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        start = _spool_identity(os.fstat(fd))
        if start != _spool_identity(row):
            raise ValueError('spooled file path/FD differs')
        total = 0; hasher = hashlib.sha256()
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError('spooled file hashing deadline')
            block = os.read(fd, min(65536, cap-total+1))
            if not block:break
            total += len(block)
            if total > cap:raise ValueError('spooled file exceeds byte bound')
            hasher.update(block)
        if (total != row.st_size or _spool_identity(os.fstat(fd)) != start
                or _spool_identity(path.lstat()) != start or _spool_parents(path.parent) != parents):
            raise ValueError('spooled file identity changed')
        if time.monotonic() >= deadline:raise TimeoutError('spooled file final deadline')
        return dict(path=str(path), bytes=total, sha256=hasher.hexdigest(), identity=start, parents=parents)
    finally:os.close(fd)


class FileCapture:
    """Pins only, never stdout bytes; decoding still allocates the full JSON graph."""
    def __init__(self, record, deadline):
        if (record.get('spooled') is not True or record.get('complete') is not True
                or record.get('timedOut') or record.get('outputLimit') or record.get('childCleanupPending')
                or record.get('childClosed') is not True
                or record.get('sessionClosed') is not True or record.get('processGroupClosed') is not True
                or any(record.get(name+'Truncated') is not False for name in ('stdout','stderr'))):
            raise ValueError('spooled capture is incomplete')
        self.returncode = record['exit']
        self.stdout = dict(record['stdout']);self.stderr = dict(record['stderr'])
        self.deadline = deadline

    def verify(self):
        for pin, cap in ((self.stdout, SPOOL_STDOUT_CAP), (self.stderr, SPOOL_STDERR_CAP)):
            if _spool_pin(pin['path'], cap, self.deadline) != pin:
                raise ValueError('spooled capture bytes/identity changed')

    def load_json(self):
        """File-byte bounded, not a bounded-memory streaming JSON parser."""
        import os
        self.verify()
        if self.stderr['bytes']:
            raise ValueError('spooled collector emitted a diagnostic')
        fd = os.open(self.stdout['path'], os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            if _spool_identity(os.fstat(stream.fileno())) != self.stdout['identity']:
                raise ValueError('spooled JSON FD changed')
            value = json.load(stream)
            if _spool_identity(os.fstat(stream.fileno())) != self.stdout['identity']:
                raise ValueError('spooled JSON FD changed during parse')
        self.verify()
        if not isinstance(value, dict):raise ValueError('collector JSON must be one object')
        return value


def _run_spooled(self, label, command, data=b'', timeout=60, expected=0):
    timeout = command_timeout(timeout)
    """Opt-in fixed measurement transport; existing LabSession.run stays unchanged."""
    import math
    import os
    import selectors
    import signal
    if (os.name != 'posix' or not re.fullmatch(r'[A-Za-z0-9_.-]+', label)
            or type(data) is not bytes or len(data) > 1024**2
            or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 7620):
        raise ValueError('spooled POSIX label/input/deadline invalid')
    if not all(hasattr(os,name) for name in ('waitid','WNOWAIT','pidfd_open')) or not hasattr(signal,'pidfd_send_signal'):
        raise ValueError('spooled Linux owned-session identity APIs required')
    begin = time.monotonic();deadline = begin+timeout
    parents = _spool_parents(self.out)
    file = f'{len(self.report["runs"]):04d}-{label}'
    record = dict(label=label, file=file, exit=None, spooled=True, complete=False,
        timedOut=False, outputLimit=False, childCleanupPending=False,
        stdoutCap=SPOOL_STDOUT_CAP, stderrCap=SPOOL_STDERR_CAP, inputBytes=len(data),
        startedMonotonic=begin, deadlineMonotonic=deadline)
    collector_checkpoint(record,'capture-opening')
    outputs={};child=None;selector=None;first=None;input_offset=0
    try:
        for name,cap in (('stdout',SPOOL_STDOUT_CAP),('stderr',SPOOL_STDERR_CAP)):
            path=self.out/(file+'.'+name)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            outputs[name]=dict(fd=fd,path=path,bytes=0,hash=hashlib.sha256(),cap=cap,eof=False,truncated=False)
        if _spool_parents(self.out)!=parents:raise ValueError('spooled output ancestry changed before child')
        child=subprocess.Popen(self.ssh+[command],stdin=subprocess.PIPE if data else subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,close_fds=True)
        record['childPid']=child.pid;selector=selectors.DefaultSelector()
        for name in outputs:
            pipe=getattr(child,name);os.set_blocking(pipe.fileno(),False)
            selector.register(pipe,selectors.EVENT_READ,name)
        if data:
            os.set_blocking(child.stdin.fileno(),False);selector.register(child.stdin,selectors.EVENT_WRITE,'stdin')
        while selector.get_map() or not _spool_exited(child):
            remaining=deadline-time.monotonic()
            if not math.isfinite(remaining) or remaining<=0:
                record['timedOut']=True
                raise subprocess.TimeoutExpired(self.ssh+[command],timeout)
            for key,_ in selector.select(min(.1,remaining)):
                if key.data=='stdin':
                    count=os.write(key.fileobj.fileno(),data[input_offset:input_offset+65536]);input_offset+=count
                    if input_offset==len(data):selector.unregister(key.fileobj);key.fileobj.close()
                    continue
                output=outputs[key.data];block=os.read(key.fileobj.fileno(),65536)
                if not block:
                    output['eof']=True;selector.unregister(key.fileobj);key.fileobj.close();continue
                room=output['cap']-output['bytes'];body=block[:room]
                at=0
                while at<len(body):
                    count=os.write(output['fd'],body[at:])
                    if count<=0:raise OSError('spooled output write made no progress')
                    at+=count
                output['hash'].update(body);output['bytes']+=len(body)
                if len(block)>room:
                    output['truncated']=True;record['outputLimit']=True
                    raise ValueError('spooled '+key.data+' exceeds byte cap; retained prefix only')
        members=_spool_session(child.pid,deadline)
        record['closingSessionMembers']=members
        if any(row['pid']!=child.pid for row in members):
            raise ValueError('spooled owned session has residual descendants')
        record['exit']=child.wait(timeout=max(.001,deadline-time.monotonic()))
        record['sessionClosed']=True;record['processGroupClosed']=True
        if input_offset!=len(data):raise ValueError('spooled input incomplete')
        if not all(row['eof'] for row in outputs.values()):raise ValueError('spooled pipe closure incomplete')
        if time.monotonic()>=deadline:raise TimeoutError('spooled capture closing deadline')
        record['complete']=True
    except BaseException as error:
        first=error;record['complete']=False;record['captureError']=type(error).__name__+': '+str(error)
    finally:
        if selector is not None:selector.close()
        if child is not None:
            try:
                if first is not None or child.returncode is None:
                    record['sessionClosed']=_spool_stop_session(child,time.monotonic()+10)
                    record['processGroupClosed']=record['sessionClosed']
                    if not record['sessionClosed']:
                        raise ValueError('spooled owned session cleanup remains pending')
                record['exit']=child.returncode
                for name in ('stdin','stdout','stderr'):
                    pipe=getattr(child,name,None)
                    if pipe is not None and not pipe.closed:pipe.close()
                record['childClosed']=child.poll() is not None
            except BaseException as error:
                record['complete']=False;record['childCleanupPending']=True
                record['childClosed']=child.returncode is not None
                record.setdefault('sessionClosed',False);record.setdefault('processGroupClosed',False)
                for name in ('stdin','stdout','stderr'):
                    pipe=getattr(child,name,None)
                    if pipe is not None and not pipe.closed:pipe.close()
                record['cleanupError']=type(error).__name__+': '+str(error)
                if first is None:first=error
        for name,row in outputs.items():
            try:
                os.fsync(row['fd']);written=_spool_identity(os.fstat(row['fd']))
                os.close(row['fd']);row['fd']=None
                # Failure prefixes remain physical evidence but never complete/full raw.
                pin=_spool_pin(row['path'],row['cap'],max(deadline,time.monotonic()+5) if first is not None else deadline)
                if (pin['bytes']!=row['bytes'] or pin['sha256']!=row['hash'].hexdigest()
                        or pin['identity']!=written):raise ValueError('spooled written bytes/FD identity changed')
                record[name]=pin;record[name+'Truncated']=row['truncated'] or not row['eof']
            except BaseException as error:
                record['complete']=False;record[name+'Truncated']=True
                record.setdefault('publicationError',type(error).__name__+': '+str(error))
                if first is None:first=error
            finally:
                if row['fd'] is not None:os.close(row['fd'])
        try:
            if _spool_parents(self.out)!=parents:raise ValueError('spooled closing output ancestry changed')
        except BaseException as error:
            record['complete']=False
            record.setdefault('publicationError',type(error).__name__+': '+str(error))
            if first is None:first=error
        record['finishedMonotonic']=time.monotonic();record['elapsedSeconds']=record['finishedMonotonic']-begin
        if record['finishedMonotonic']>=deadline:
            record['complete']=False;record['timedOut']=True
            if first is None:first=TimeoutError('spooled final deadline')
        collector_checkpoint(record,'capture-closed')
        self.report['runs'].append(record)
        try:self.save()
        except BaseException as error:
            record['complete']=False
            record.setdefault('publicationError',type(error).__name__+': '+str(error))
            if first is None:first=error
    if first is not None:raise first
    capture=FileCapture(record,deadline)
    try:capture.verify()
    except BaseException as error:
        record['complete']=False;record['publicationError']=type(error).__name__+': '+str(error)
        if isinstance(error,TimeoutError):record['timedOut']=True
        try:self.save()
        except BaseException as secondary:
            record['secondaryPublicationError']=type(secondary).__name__+': '+str(secondary)
        raise
    if expected is not None:self.check(label+' exit',capture.returncode==expected)
    return capture


LabSession.run_spooled = _run_spooled


def collector_host_memory():
    """Small host-only observation; unavailable fields remain null, never zero."""
    result=dict(monotonic=time.monotonic(),VmSize=None,VmPeak=None,VmRSS=None,Threads=None,
        memoryUnit='KiB',scope='current Linux host collector process; not guest usage')
    try:
        with open('/proc/self/status','rb') as stream:body=stream.read(65537)
        if len(body)>65536:raise ValueError('host status byte bound')
        values={}
        for line in body.decode('ascii').splitlines():
            key,_,value=line.partition(':')
            if key not in ('VmSize','VmPeak','VmRSS','Threads'):continue
            parts=value.split()
            if (key in values or not parts or not parts[0].isdigit()
                    or (parts[1:]!=['kB'] if key!='Threads' else len(parts)!=1)):
                raise ValueError('host status metric unread/duplicate/type')
            values[key]=int(parts[0])
        if set(values)!=set(('VmSize','VmPeak','VmRSS','Threads')):
            raise ValueError('host status required fields missing')
        result.update(values)
    except Exception as error:
        result['error']=type(error).__name__+': '+str(error)
    return result


def collector_checkpoint(result, phase):
    result.setdefault('collectorHostMemory',[]).append(dict(phase=phase,**collector_host_memory()))



def _spool_proc(pid):
    import os
    with open('/proc/'+str(pid)+'/stat','rb') as stream:raw=stream.read(4097)
    if len(raw)>4096:raise ValueError('spooled owned process row exceeds bound')
    fields=raw.rsplit(b')',1)[1].split()
    if len(fields)<20:raise ValueError('spooled owned process row unread')
    return dict(pid=pid,state=fields[0].decode('ascii'),group=int(fields[2]),session=int(fields[3]),start=int(fields[19]))


def _spool_session(sid, deadline):
    """Bounded actual session census, including alternate groups; unread fails."""
    import os
    end=min(deadline,time.monotonic()+5);members=[]
    with os.scandir('/proc') as paths:
        for count,path in enumerate(paths,1):
            if count>65536 or time.monotonic()>=end:
                raise TimeoutError('spooled owned session census bound')
            if not path.name.isdigit():continue
            try:row=_spool_proc(int(path.name))
            except (FileNotFoundError,ProcessLookupError):continue
            if row['session']==sid:members.append(row)
            if len(members)>128:raise ValueError('spooled owned session member bound')
    if time.monotonic()>=end:raise TimeoutError('spooled owned session census closing deadline')
    return members


def _spool_exited(child):
    import os
    # WNOWAIT retains the exact leader PID until closure census and signals.
    return os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None


def _spool_stop_session(child, deadline):
    import os
    import signal
    # Never signal a recycled numeric PID/group after reaping the leader.
    if child.returncode is None:
        first=None
        try:members=_spool_session(child.pid,deadline)
        except Exception as error:
            first=error
            # The unreaped direct Popen child still reserves its PID. An unread
            # session forbids closure, but not terminating this proved leader.
            members=[_spool_proc(child.pid)]
        try:
            for row in members:
                if time.monotonic()>=deadline:raise TimeoutError('spooled owned child cleanup deadline')
                try:fd=os.pidfd_open(row['pid'])
                except ProcessLookupError:continue
                try:
                    try:now=_spool_proc(row['pid'])
                    except (FileNotFoundError,ProcessLookupError):continue
                    if now['start']!=row['start'] or now['session']!=child.pid:
                        raise ValueError('spooled owned session member generation changed')
                    signal.pidfd_send_signal(fd,signal.SIGKILL)
                finally:os.close(fd)
        finally:child.wait(timeout=max(.001,min(5,deadline-time.monotonic())))
        if first is not None:raise first
    # Closed means no surviving session row, not just an exited leader.
    # A still-unreaped orphan or unread census remains explicitly pending.
    return not _spool_session(child.pid,deadline)
