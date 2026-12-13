"""Bounded read-only preparation for the fixed scale rig's historical underlay.

This module has no link mutator. A current manifest is evidence for review,
not a retrospective ifindex ownership claim or a recovery/acceptance proof.
"""
import contextlib
import hashlib
import json
import math
import os
import pathlib
import re
import selectors
import shutil
import stat
import subprocess
import time

from lab_resume import underlay_vlans
from peer_listener import listeners
from peer_process import file_hash, read_text
from peer_sessions import PeerSessionCapture, session_table, decode_session_table
from rig_runner import save_json
from vm_boot import regular_file, reference_argv

MAX_BYTES = 32 * 1024**2
MAX_TOOL_EVIDENCE_BYTES = 96 * 1024**2
MAX_READ = 8 * 1024**2
MAX_STDERR = 16 * 1024
MAX_SECONDS = 180
READ_SECONDS = 10
MAX_LINKS = 8192
MAX_ADDRESSES = 16384
MAX_ROUTES = 32768
MAX_RULES = 4096
MAX_PPPOE = 2000
KEEP_IDS = frozenset(range(101, 602)) | frozenset(range(1801, 1821))
ALL_IDS = frozenset(range(101, 2101))
BASE = ('bmr-lan', 'bmr-wan', 'bmr-tap0', 'bmr-tap1')
LISTENER_NAMES = frozenset('bmr-wan.'+str(n) for n in range(101, 601))
BOOT_PATTERN = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
SOURCES = ('host-underlay.py', 'host_underlay.py', 'lab_resume.py', 'peer_listener.py',
    'peer_sessions.py', 'peer_process.py', 'peer_state.py', 'flow_process.py',
    'resource_observer.py', 'rig_runner.py', 'rig_cases.py', 'vm_boot.py',
    'measurement_quality.py', 'elapsed_clock.py')


def path_no_links(path):
    path = pathlib.Path(os.path.abspath(path))
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('redirected input/output path')
    return path


def read_file(path, maximum=MAX_BYTES):
    path = path_no_links(path); before = regular_file(path)
    if before['size'] > maximum: raise ValueError('input exceeds byte limit')
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if not stat.S_ISREG(opened.st_mode): raise ValueError('regular input required')
        body = stream.read(maximum+1)
        if (len(body) > maximum or len(body) != opened.st_size
                or stamp(opened) != stamp(os.fstat(stream.fileno()))
                or stamp(opened) != stamp(path.lstat()) or regular_file(path) != before):
            raise ValueError('input changed while reading')
    return body, dict(path=str(path), bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), identity=before)



@contextlib.contextmanager
def file_read_batch():
    """Fresh original-reader bodies with call-local nofollow ancestor handles.

    Derived from the qualified full-pin batch reader. No body or descriptor is
    reused between calls. Leaf and ancestry attachment bookends are checked
    after every read and again at the end; all owned close failures refuse.
    The original reader's identity shape and hardlink acceptance are preserved.
    """
    def need(ok, message):
        if not ok: raise ValueError(message)
    need(os.name == 'posix' and hasattr(os, 'O_DIRECTORY') and hasattr(os, 'O_NOFOLLOW'),
        'POSIX nofollow directory reader required')
    dirs, leaves, fds, close_errors = {}, [], set(), []
    count = 0
    total = 0
    basic = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid)
    identity = lambda s: tuple(getattr(s, k) for k in ('st_dev', 'st_ino', 'st_mode',
        'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    def close_fd(fd):
        fds.remove(fd)
        try: os.close(fd)
        except BaseException as error: close_errors.append(error)
    def directory(path):
        key = str(path)
        if key in dirs: return dirs[key]
        need(len(dirs) < 512, 'batch ancestor descriptor bound')
        if key == '/':
            parent, name = None, '/'
            before = os.stat('/', follow_symlinks=False)
            fd = os.open('/', flags)
        else:
            parent, name = directory(path.parent), path.name
            need(len(dirs) < 512, 'batch ancestor descriptor bound')
            before = os.stat(name, dir_fd=parent['fd'], follow_symlinks=False)
            need(stat.S_ISDIR(before.st_mode), 'redirected input/output path')
            fd = os.open(name, flags, dir_fd=parent['fd'])
        fds.add(fd); opened = os.fstat(fd)
        need(stat.S_ISDIR(opened.st_mode) and basic(opened) == basic(before), 'batch ancestor opening drift')
        attached = os.stat(name, dir_fd=parent['fd'], follow_symlinks=False) if parent else os.stat('/', follow_symlinks=False)
        need(basic(attached) == basic(opened), 'batch ancestor attachment drift')
        record = dict(fd=fd, parent=parent, name=name, identity=basic(opened))
        dirs[key] = record
        return record
    def read(path, maximum=MAX_BYTES):
        nonlocal count, total
        need(type(maximum) is int and 0 <= maximum <= MAX_BYTES, 'batch original byte limit')
        path = pathlib.Path(os.path.abspath(path))
        need(len(path.parts) <= 128 and len(str(path)) <= 4096, 'batch path bound')
        need(count < 2048, 'batch leaf count bound')
        parent, name = directory(path.parent), path.name
        before = os.stat(name, dir_fd=parent['fd'], follow_symlinks=False)
        need(stat.S_ISREG(before.st_mode), 'redirected input/output path')
        need(0 <= before.st_size <= maximum, 'input exceeds byte limit')
        count += 1; total += before.st_size
        need(total <= 256 << 20, 'batch aggregate byte bound')
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent['fd'])
        fds.add(fd)
        try:
            stamp = identity(before)
            need(identity(os.fstat(fd)) == stamp, 'input changed while opening')
            parts, length = [], 0
            while True:
                part = os.read(fd, min(65536, maximum + 1 - length))
                if not part: break
                parts.append(part); length += len(part)
                need(length <= maximum and length <= before.st_size, 'input exceeds byte limit')
            need(identity(os.fstat(fd)) == stamp and length == before.st_size, 'input changed while reading')
            need(identity(os.stat(name, dir_fd=parent['fd'], follow_symlinks=False)) == stamp, 'input changed while reading')
            leaves.append((parent, name, stamp))
            body = b''.join(parts)
            return body, dict(path=str(path), bytes=length, sha256=hashlib.sha256(body).hexdigest(),
                identity=dict(device=before.st_dev, inode=before.st_ino, size=before.st_size, uid=before.st_uid))
        finally: close_fd(fd)
    failure = None
    try:
        yield read
        for parent, name, stamp in leaves:
            need(identity(os.stat(name, dir_fd=parent['fd'], follow_symlinks=False)) == stamp,
                'batch final leaf identity drift')
        for record in reversed(list(dirs.values())):
            need(basic(os.fstat(record['fd'])) == record['identity'], 'batch directory handle drift')
            parent = record['parent']
            attached = os.stat(record['name'], dir_fd=parent['fd'], follow_symlinks=False) if parent else os.stat('/', follow_symlinks=False)
            need(basic(attached) == record['identity'], 'batch final ancestor attachment drift')
    except BaseException as error: failure = error
    finally:
        for fd in list(fds): close_fd(fd)
    if close_errors:
        if failure is not None: failure.add_note('batch close failures: ' + repr(close_errors))
        else: failure = close_errors[0]; failure.add_note('batch close failures: ' + repr(close_errors))
    if failure is not None: raise failure


def decode(body):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result: raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    def invalid(_): raise ValueError('nonfinite JSON value')
    try: return json.loads(body, object_pairs_hook=pairs, parse_constant=invalid)
    except (RecursionError, UnicodeError) as error: raise ValueError('JSON input unread') from error


def pinned_json(path, digest):
    if not re.fullmatch(r'[0-9a-f]{64}', digest or ''): raise ValueError('exact input SHA256 required')
    body, pin = read_file(path)
    if pin['sha256'] != digest: raise ValueError('input checksum mismatch')
    return decode(body), pin


def source_pins():
    root = pathlib.Path(__file__).resolve().parent
    return {name: read_file(root/name, 1024**2)[1]['sha256'] for name in SOURCES}


def _save_encoded_report(path, body):
    path = path_no_links(path)
    parent = path.parent
    before = parent.stat(follow_symlinks=False)
    identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid)
    if not stat.S_ISDIR(before.st_mode): raise ValueError('report parent is not a directory')
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temporary = path.with_suffix('.tmp').name
    if temporary == path.name: temporary += '.tmp'
    descriptor, owned, failure = None, None, None
    try:
        if identity(os.fstat(directory)) != identity(before):
            raise ValueError('report parent changed while opening')
        path_no_links(path)
        if identity(parent.stat(follow_symlinks=False)) != identity(before):
            raise ValueError('report parent attachment changed')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory)
        stamp = os.fstat(descriptor)
        owned = (stamp.st_dev, stamp.st_ino)
        view = memoryview(body)
        for offset in range(0, len(view), 65536):
            piece = view[offset:offset+65536]
            if os.write(descriptor, piece) != len(piece):
                raise OSError('short report write')
        if os.write(descriptor, b'\n') != 1: raise OSError('short report newline write')
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        path_no_links(path)
        if identity(parent.stat(follow_symlinks=False)) != identity(before):
            raise ValueError('report parent attachment changed')
        current = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        if ((current.st_dev, current.st_ino) != owned or not stat.S_ISREG(current.st_mode)
                or current.st_nlink != 1 or current.st_uid != os.geteuid()):
            raise ValueError('report temporary ownership changed')
        os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        owned = None
    except BaseException as error:
        failure = error
        raise
    finally:
        cleanup = []
        if descriptor is not None:
            try: os.close(descriptor)
            except BaseException as error: cleanup.append(error)
        if owned is not None:
            try:
                current = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != owned:
                    raise ValueError('report temporary ownership changed; foreign entry preserved')
                os.unlink(temporary, dir_fd=directory)
            except BaseException as error: cleanup.append(error)
        try: os.close(directory)
        except BaseException as error: cleanup.append(error)
        if cleanup:
            if failure is not None: failure.add_note('report cleanup failures: '+repr(cleanup))
            else: raise cleanup[0]


def save_report(path, value, *, maximum=None, compact=False, one_shot=False):
    if maximum is None: maximum = MAX_BYTES
    if type(maximum) is not int or not 1 <= maximum <= MAX_TOOL_EVIDENCE_BYTES or type(compact) is not bool:
        raise ValueError('finite explicit report evidence bound required')
    if type(one_shot) is not bool: raise ValueError('explicit one-shot report boolean required')
    if one_shot:
        if not compact or maximum != MAX_TOOL_EVIDENCE_BYTES:
            raise ValueError('one-shot compact report requires explicit96MiB TOOL budget')
        body = json.dumps(value, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
        if len(body)+1 > maximum:
            raise ValueError('report exceeds explicit evidence bound; no truncated evidence')
        _save_encoded_report(path, body)
        return
    # Check actual UTF-8 bytes before the existing atomic/fsynced save helper.
    count = 1
    for part in json.JSONEncoder(indent=None if compact else 2, separators=(',', ':') if compact else None,
                                 ensure_ascii=False, allow_nan=False).iterencode(value):
        count += len(part.encode())
        if count > maximum:
            raise ValueError('report exceeds '+('32 MiB' if maximum == MAX_BYTES else 'explicit evidence bound')+'; no truncated evidence')
    save_json(path, value, compact=compact)


def scale_profile(profile):
    if (profile.get('role') != 'scale' or profile.get('name') != 'bm-scale-s500'
            or profile.get('host') != '127.0.0.1' or type(profile.get('port')) is not int
            or profile['port'] != 2222 or profile.get('http') != 'http://127.0.0.1:18080'):
        raise ValueError('exact bm-scale-s500 profile required')
    root = path_no_links(profile['rigRoot']); reference_argv(root)
    return root


def creation_plan(proof, profile):
    root = scale_profile(profile)
    if (not isinstance(proof, dict) or type(proof.get('schema')) is not int or proof['schema'] != 1 or proof.get('phase') != 'start'
            or proof.get('complete') is not True or proof.get('sourceUnchanged') is not True
            or proof.get('error') or not re.fullmatch(BOOT_PATTERN, proof.get('hostBoot', ''))):
        raise ValueError('complete pinned lab start proof required')
    profiles = proof.get('profiles')
    if not isinstance(profiles, list) or len(profiles) != 2: raise ValueError('two named lab profiles unread')
    by_role = {p.get('role'): p for p in profiles if isinstance(p, dict)}
    if set(by_role) != {'scale', 'upgrade'}: raise ValueError('creation profiles differ')
    for key in ('role', 'name', 'host', 'port', 'rigRoot', 'http', 'identity', 'knownHosts'):
        if by_role['scale'].get(key) != profile.get(key): raise ValueError('creation scale profile differs: '+key)
    upgrade = by_role['upgrade']
    if (upgrade.get('name') != 'bm-upgrade-acceptance' or upgrade.get('host') != '127.0.0.1'
            or upgrade.get('port') != 2223 or pathlib.PurePosixPath(upgrade.get('rigRoot', '')).name != 'bm-upgrade-acceptance'):
        raise ValueError('creation upgrade profile differs')
    commands = {name: ['ip', 'link', 'add', name, 'type', 'bridge'] for name in BASE[:2]}
    commands.update({name: ['ip', 'tuntap', 'add', 'dev', name, 'mode', 'tap', 'user', 'root'] for name in BASE[2:]})
    commands.update({'bmr-wan.'+str(n): ['ip', 'link', 'add', 'link', 'bmr-wan', 'name',
        'bmr-wan.'+str(n), 'type', 'vlan', 'id', str(n)] for n in sorted(ALL_IDS)})
    names = proof.get('createdLinks'); journal = proof.get('linkJournal')
    if (not isinstance(names, list) or len(names) != 2004 or set(names) != set(commands)
            or not isinstance(journal, list) or len(journal) != 2004):
        raise ValueError('creation inventory must contain exactly 2004 links')
    seen = set()
    for row in journal:
        if (not isinstance(row, dict) or row.get('name') in seen or row.get('state') != 'created'
                or row.get('name') not in commands or row.get('argv') != commands[row['name']]):
            raise ValueError('creation journal name/state/command mismatch')
        seen.add(row['name'])
    # Reuse the resume parser, with the fixed listener set rather than guessed prefixes.
    underlay_vlans([dict(ifname=name) for name in names], '\n'.join('interface='+n for n in sorted(LISTENER_NAMES)))
    return dict(schema=1, rigRoot=str(root), hostBoot=proof['hostBoot'],
        keepVlanRanges=[[101, 601], [1801, 1820]], keepVlanCount=521, keepBaseLinks=list(BASE),
        surplusVlanRanges=[[602, 1800], [1821, 2100]], surplusCount=1479,
        targets=['bmr-wan.'+str(n) for n in sorted(ALL_IDS-KEEP_IDS)],
        preservedUnderlayCount=525, historicalUnderlayCount=2004,
        ownershipBasis='same-boot exact task-created name/argv journal plus fresh pinned manifest and active-use checks',
        historicalIfindexPins=False,
        ownershipLimitation='creation journal does not prove original/current ifindex continuity',
        protection='all kept underlay, client/topology and unrelated links; no wildcard deletion',
        mutationImplemented=False, mutationEligible=False)


def host_identity(proc='/proc'):
    proc = pathlib.Path(proc)
    own = os.readlink(proc/'thread-self/ns/net'); initial = os.readlink(proc/'1/ns/net')
    if own != initial: raise ValueError('initial host thread network namespace required')
    boot = read_text(proc/'sys/kernel/random/boot_id').strip()
    kernel = read_text(proc/'sys/kernel/osrelease').strip()
    if not re.fullmatch(BOOT_PATTERN, boot): raise ValueError('host boot unread')
    if not ('microsoft' in kernel.lower() and 'wsl' in kernel.lower()): raise ValueError('owned WSL host required')
    return dict(bootId=boot, kernel=kernel, networkNamespace=own)


class ReadCommands:
    """Drain only owned read children with bounded buffers/deadlines and cleanup."""
    # Share the already reviewed retained-handle cleanup/retry behavior.
    cleanup_child = PeerSessionCapture.cleanup_child

    def __init__(self, out, *, seconds=MAX_SECONDS, byte_limit=None):
        if byte_limit is not None:
            if type(byte_limit) is not int or not 1 <= byte_limit <= MAX_TOOL_EVIDENCE_BYTES:
                raise ValueError('finite explicit raw evidence bound required')
            self.byte_limit = byte_limit
        self.out = pathlib.Path(out); self.child = None; self.report = {}
        self.started = time.monotonic(); self.deadline = self.started+seconds
        self.bytes = 0; self.records = []; self.tools = {}

    def tool(self, name):
        if name not in ('ip', 'tc'): raise ValueError('unsupported inventory binary')
        path = shutil.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin')
        if path is None: raise ValueError('inventory binary missing: '+name)
        path = pathlib.Path(path).resolve(strict=True)
        if path.name != name or path.stat().st_uid != 0: raise ValueError('unexpected inventory executable')
        value = dict(path=str(path), identity=regular_file(path), sha256=file_hash(path, 64 * 1024**2))
        if name in self.tools and self.tools[name] != value: raise ValueError('inventory executable changed')
        self.tools[name] = value
        return str(path)

    def read(self, label, argv, maximum=MAX_READ):
        if (not re.fullmatch(r'[a-z0-9-]{1,48}', label) or any(r['label'] == label for r in self.records)
                or type(maximum) is not int or not 1 <= maximum <= MAX_READ):
            raise ValueError('inventory label/read bound invalid')
        if self.child is not None: raise ValueError('owned read child cleanup pending')
        if self.bytes+maximum+MAX_STDERR > getattr(self, 'byte_limit', MAX_BYTES): raise ValueError('artifact reserve exhausted before read')
        start = time.monotonic(); deadline = min(self.deadline, start+READ_SECONDS)
        if deadline <= start: raise ValueError('preparation deadline reached before read')
        record = dict(label=label, command=argv, startedAtNs=time.time_ns(), exit=None,
            timedOut=False, outputLimit=False, maxStdoutBytes=maximum, maxStderrBytes=MAX_STDERR,
            perReadTimeoutSeconds=READ_SECONDS)
        data = {'stdout': bytearray(), 'stderr': bytearray()}; selector = None
        try:
            self.child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
            selector = selectors.DefaultSelector()
            for name in data:
                stream = getattr(self.child, name); os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map() or self.child.poll() is None:
                remaining = deadline-time.monotonic()
                if not math.isfinite(remaining) or remaining <= 0: record['timedOut'] = True; break
                for key, _ in selector.select(min(.1, remaining)):
                    block = os.read(key.fileobj.fileno(), 65536)
                    if not block: selector.unregister(key.fileobj); continue
                    name = key.data; limit = maximum if name == 'stdout' else MAX_STDERR
                    room = limit-len(data[name]); data[name].extend(block[:room])
                    if len(block) > room: record['outputLimit'] = True; break
                if record['outputLimit']: break
        except BaseException as error:
            record['readError'] = type(error).__name__+': '+str(error)[:512]
            if isinstance(error, KeyboardInterrupt): raise
        finally:
            if selector is not None:
                try: selector.close()
                except BaseException as error: record['selectorCleanupError'] = str(error)[:512]
            record.update(self.cleanup_child())
            record['finishedAtNs'] = time.time_ns(); record['elapsedSeconds'] = time.monotonic()-start
            self.records.append(record)
            for name, body in data.items():
                path = self.out/(label+'.'+name)
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                    stream.write(body); stream.flush(); os.fsync(stream.fileno())
                self.bytes += len(body)
                record[name] = dict(path=str(path), bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
        if (record['exit'] != 0 or record['timedOut'] or record['outputLimit'] or data['stderr']
                or any(record.get(key) for key in ('readError', 'cleanupError', 'selectorCleanupError', 'childCleanupPending'))):
            raise ValueError('inventory read incomplete: '+label)
        return bytes(data['stdout'])

    def close(self):
        result = self.cleanup_child()
        return dict(stopped=self.child is None, pendingChildPid=self.report.get('pendingChildPid'), **result)

    def proc_read(self, label, path):
        if self.bytes+256*1024 > getattr(self, 'byte_limit', MAX_BYTES): raise ValueError('artifact reserve exhausted before proc read')
        record = dict(label=label, source=str(path), startedAtNs=time.time_ns(), read=False,
            maxReadBytes=256*1024)
        self.records.append(record)
        try:
            if time.monotonic() >= self.deadline: raise ValueError('preparation deadline reached')
            body = read_text(path).encode()
            target = self.out/(label+'.stdout')
            with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                stream.write(body); stream.flush(); os.fsync(stream.fileno())
            self.bytes += len(body)
            record['stdout'] = dict(path=str(target), bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
            record['read'] = True
            return body
        except BaseException as error:
            record['readError'] = type(error).__name__+': '+str(error)[:512]
            raise
        finally: record['finishedAtNs'] = time.time_ns()


def rows(value, maximum, label):
    if (not isinstance(value, list) or len(value) > maximum or any(not isinstance(row, dict) for row in value)):
        raise ValueError(label+' inventory unread or over row bound')
    return value


def link_index(value):
    result = {}; indexes = set()
    for row in rows(value, MAX_LINKS, 'link'):
        name, index = row.get('ifname'), row.get('ifindex')
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.:@-]{1,64}', name)
                or name in result or type(index) is not int or index <= 0 or index in indexes):
            raise ValueError('link names/ifindices malformed or duplicated')
        result[name] = row; indexes.add(index)
    return result


def pppoe_rows(text):
    lines = text.splitlines()
    if not lines or lines[0].split() != ['Id', 'Address', 'Device'] or len(lines)-1 > MAX_PPPOE:
        raise ValueError('host PPPoE carrier inventory unread/over bound')
    result = []; seen = set()
    for line in lines[1:]:
        fields = line.split()
        if (len(fields) != 3 or not re.fullmatch(r'(?:[0-9A-Fa-f]{4}|[0-9A-Fa-f]{8})', fields[0])
                or int(fields[0], 16) > 65535
                or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', fields[1])
                or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', fields[2]) or tuple(fields) in seen):
            raise ValueError('host PPPoE carrier row malformed/duplicate')
        seen.add(tuple(fields)); result.append(dict(id=fields[0], address=fields[1].lower(), device=fields[2]))
    return result


def refs(value, names, indexes):
    if isinstance(value, str): return value in names
    if isinstance(value, list): return any(refs(v, names, indexes) for v in value)
    if isinstance(value, dict):
        return any((key in ('ifindex', 'link_index', 'master_index') and type(v) is int and v in indexes)
            or refs(v, names, indexes) for key, v in value.items())
    return False


def fixed_manifest(links, plan):
    indexed = link_index(links); expected = set(BASE) | {'bmr-wan.'+str(n) for n in ALL_IDS}
    if not expected <= set(indexed): raise ValueError('created underlay link missing')
    if {n for n in indexed if re.fullmatch(r'bmr-wan\.[0-9]+', n)} != expected-set(BASE):
        raise ValueError('unexpected VLAN in fixed underlay scope')
    for name in BASE[:2]:
        if indexed[name].get('linkinfo', {}).get('info_kind') != 'bridge': raise ValueError('underlay parent is not bridge')
    for name, parent in zip(BASE[2:], BASE[:2]):
        row = indexed[name]
        if row.get('master') not in (parent, indexed[parent]['ifindex']) or row.get('linkinfo', {}).get('info_kind') != 'tun':
            raise ValueError('underlay tap kind/master differs')
    parent = indexed['bmr-wan']
    for n in ALL_IDS:
        name = 'bmr-wan.'+str(n); row = indexed[name]; info = row.get('linkinfo', {})
        if (row.get('link') not in ('bmr-wan', parent['ifindex']) or info.get('info_kind') != 'vlan'
                or type(info.get('info_data', {}).get('id')) is not int or info['info_data']['id'] != n
                or ('link_index' in row and row['link_index'] != parent['ifindex'])):
            raise ValueError('underlay exact VLAN/parent identity differs: '+name)
    # Raw complete rows pin persistent and unfamiliar attributes for later review.
    return {name: indexed[name] for name in sorted(expected)}


def persistent_manifest(manifest):
    volatile = {'operstate', 'carrier', 'carrier_changes', 'carrier_up_count', 'carrier_down_count'}
    result = {name: {key: ([v for v in value if v not in ('LOWER_UP', 'RUNNING', 'NO-CARRIER')]
        if key == 'flags' else value) for key, value in row.items() if key not in volatile}
        for name, row in manifest.items()}
    for row in result.values():
        info = row.get('linkinfo', {})
        data = info.get('info_data', {})
        if info.get('info_kind') == 'bridge' and 'gc_timer' in data:
            timer = data['gc_timer']
            if type(timer) not in (int, float) or not math.isfinite(timer) or timer < 0:
                raise ValueError('bridge gc_timer unread')
            # ip -d exposes a live garbage-collection countdown, not configuration.
            # Preserve its presence; raw inventories retain both observed values.
            row['linkinfo'] = {**info, 'info_data': {**data, 'gc_timer': None}}
    return result


def attribute_blockers(row):
    blockers = []
    allowed = {'ifindex', 'ifname', 'link', 'link_index', 'flags', 'mtu', 'qdisc', 'operstate',
        'linkmode', 'group', 'txqlen', 'link_type', 'address', 'broadcast', 'linkinfo', 'ifalias',
        'promiscuity', 'allmulti'}
    if set(row)-allowed: blockers.append('unsupported-link-fields:'+','.join(sorted(set(row)-allowed)))
    flags = row.get('flags')
    if (not isinstance(flags, list) or any(not isinstance(f, str) for f in flags)
            or set(flags)-{'BROADCAST', 'MULTICAST', 'UP', 'LOWER_UP', 'RUNNING', 'NO-CARRIER'}
            or not {'BROADCAST', 'MULTICAST'} <= set(flags)):
        blockers.append('unsupported/unread-link-flags')
    for key, expected in [('qdisc', 'noqueue'), ('linkmode', 'DEFAULT'), ('group', 'default'),
                          ('txqlen', 1000), ('link_type', 'ether'), ('broadcast', 'ff:ff:ff:ff:ff:ff')]:
        if row.get(key) != expected: blockers.append('nondefault/unread-'+key)
    if any(row.get(key, 0) != 0 for key in ('promiscuity', 'allmulti')): blockers.append('nondefault-promiscuity/allmulti')
    if type(row.get('mtu')) is not int or not 68 <= row['mtu'] <= 65535: blockers.append('unread-MTU')
    if not isinstance(row.get('address'), str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', row['address']):
        blockers.append('unread-MAC')
    if 'ifalias' in row and row['ifalias'] != '': blockers.append('nonempty/unread-alias-requires-review')
    info = row.get('linkinfo', {}); data = info.get('info_data', {})
    if set(info)-{'info_kind', 'info_data'}: blockers.append('unsupported-linkinfo')
    if (not isinstance(data, dict) or set(data)-{'id', 'protocol', 'flags', 'ingress_qos', 'egress_qos'}
            or data.get('protocol') != '802.1Q' or data.get('flags') != ['REORDER_HDR']
            or data.get('ingress_qos', []) != [] or data.get('egress_qos', []) != []):
        blockers.append('nondefault/unread-VLAN-protocol-flags-qos')
    return blockers


def assess(plan, inventories, upper_links, *, deadline=None):
    manifest = fixed_manifest(inventories['links'], plan); targets = set(plan['targets'])
    indexes = {manifest[name]['ifindex'] for name in targets}; indexed = link_index(inventories['links'])
    addr = rows(inventories['addresses'], MAX_LINKS, 'address')
    if len(addr) != len(indexed) or {r.get('ifname') for r in addr} != set(indexed):
        raise ValueError('address/link inventory correspondence unread')
    count = 0; address_map = {}
    for row in addr:
        name = row['ifname']; infos = rows(row.get('addr_info'), MAX_ADDRESSES, 'address-info')
        if row.get('ifindex') != indexed[name]['ifindex']: raise ValueError('address ifindex changed')
        count += len(infos)
        if count > MAX_ADDRESSES: raise ValueError('address rows exceed bound')
        if any(info.get('family') not in ('inet', 'inet6') or not isinstance(info.get('local'), str)
               or type(info.get('prefixlen')) is not int for info in infos): raise ValueError('address fields unread')
        address_map[name] = infos
    for key, maximum in [('routes4', MAX_ROUTES), ('routes6', MAX_ROUTES), ('rules4', MAX_RULES),
                          ('rules6', MAX_RULES), ('qdiscs', MAX_LINKS), ('nexthops', MAX_ROUTES)]: rows(inventories[key], maximum, key)
    live = inventories['listeners']
    if set(live) != LISTENER_NAMES or any(row['state'] != 'active' for row in live.values()):
        raise ValueError('live listeners differ from exact 500 configured listeners')
    if set(upper_links) != targets: raise ValueError('upper-link inspection incomplete')
    if any(not isinstance(value, list) or len(value) > 256 or len(set(value)) != len(value)
           or any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.:@-]{1,64}', name) for name in value)
           for value in upper_links.values()): raise ValueError('upper-link rows unread or over bound')
    findings = []
    for name in plan['targets']:
        if deadline is not None and time.monotonic() >= deadline: raise ValueError('preparation assessment deadline reached')
        row = manifest[name]; reasons = attribute_blockers(row)
        use = dict(addresses=address_map[name],
            dependents=[n for n, r in indexed.items() if n != name and refs(
                {key:r[key] for key in ('link', 'link_index', 'master', 'master_index') if key in r}, {name}, {row['ifindex']})],
            upperLinks=upper_links[name],
            pppoe=[r for r in inventories['pppoe'] if r['device'] == name])
        for key in ('routes4', 'routes6', 'rules4', 'rules6', 'qdiscs', 'nexthops'):
            use[key] = [r for r in inventories[key] if refs(r, {name}, {row['ifindex']})
                and not (key == 'qdiscs' and r.get('kind') == 'noqueue' and r.get('root') is True)]
        for key, value in use.items():
            if value: reasons.append('active-use:'+key)
        findings.append(dict(name=name, ifindex=row['ifindex'], attributesRestorable=not attribute_blockers(row),
            activeUseAbsent=not any(use.values()), blockers=reasons, use=use))
    return dict(manifest=manifest, targets=findings, protectedLinkNames=sorted(set(indexed)-targets),
        totalLinks=len(indexed), surplusCount=len(findings),
        blockedCount=sum(bool(row['blockers']) for row in findings),
        narrowLinkPrerequisites=all(not row['blockers'] for row in findings),
        mutationImplemented=False, mutationEligible=False,
        qualification='point-in-time read-only host fixture preparation; no mutation, recovery, causality or forwarding acceptance')


def upper_inventory(plan, sys='/sys/class/net'):
    result = {}; root = pathlib.Path(sys)
    for name in plan['targets']:
        directory = root/name
        # sysfs class links are expected; pin their resolved kernel object twice.
        resolved = directory.resolve(strict=True)
        if resolved.name != name or 'virtual/net' not in str(resolved): raise ValueError('unexpected VLAN sysfs object')
        entries = []
        for count, path in enumerate(directory.iterdir(), 1):
            if count > 256: raise ValueError('sysfs dependent inventory exceeds bound')
            if path.name.startswith('upper_'): entries.append(path.name[6:])
        if directory.resolve(strict=True) != resolved: raise ValueError('sysfs object changed')
        result[name] = sorted(entries)
    return result


def read_configured_listeners(config):
    text = read_text(config)
    names = re.findall(r'^\s*interface=(\S+)\s*$', text, re.M)
    if len(names) != 500 or set(names) != LISTENER_NAMES: raise ValueError('configured listeners differ from exact 101..600')
    return sorted(names)


def prepare(plan, profile, reader, *, proc='/proc', sys='/sys/class/net'):
    import vm_boot
    root = scale_profile(profile); before = host_identity(proc)
    if before['bootId'] != plan['hostBoot']: raise ValueError('creation proof is from another host boot')
    vm = vm_boot.capture(root); peer = PeerSessionCapture(reader.out/'unused-session-capture', root/'work', proc=proc)
    pinned = peer.identity(full=True)
    if pinned['bootId'] != before['bootId']: raise ValueError('peer host boot differs')
    configured = read_configured_listeners(root/'work/accel-ppp.conf')
    ip = reader.tool('ip'); tc = reader.tool('tc')
    inventories = {}
    commands = [('links', [ip, '-j', '-d', 'link', 'show']), ('addresses', [ip, '-j', 'address', 'show']),
        ('routes4', [ip, '-4', '-j', 'route', 'show', 'table', 'all']),
        ('routes6', [ip, '-6', '-j', 'route', 'show', 'table', 'all']),
        ('rules4', [ip, '-4', '-j', 'rule', 'show']), ('rules6', [ip, '-6', '-j', 'rule', 'show']),
        ('qdiscs', [tc, '-j', 'qdisc', 'show']), ('nexthops', [ip, '-j', 'nexthop', 'show'])]
    for label, argv in commands:
        inventories[label] = decode(reader.read(label, argv, MAX_READ if label == 'links' else 2 * 1024**2))
    cli = list(peer.argv[:-2]); inventories['listeners'] = listeners(
        reader.read('listeners', cli+['pppoe', 'interface', 'show'], 256*1024).decode())
    sessions = session_table(reader.read('sessions', peer.argv, 256*1024))
    inventories['sessions'] = decode_session_table(sessions)
    # CLI ifname is PPP interface, not carrier; retain complete kernel carrier table too.
    # proc pseudo-files report st_size=0; use the existing bounded proc reader.
    carrier = reader.proc_read('pppoe', pathlib.Path(proc)/'thread-self/net/pppoe')
    inventories['pppoe'] = pppoe_rows(carrier.decode())
    upper = upper_inventory(plan, sys)
    result = assess(plan, inventories, upper, deadline=reader.deadline)
    after = dict(inventories)
    for label, argv in commands:
        after[label] = decode(reader.read(label+'-after', argv, MAX_READ if label == 'links' else 2*1024**2))
    if persistent_manifest(result['manifest']) != persistent_manifest(fixed_manifest(after['links'], plan)):
        raise ValueError('pinned underlay identity/attributes changed during preparation')
    after_upper = upper_inventory(plan, sys)
    if after_upper != upper: raise ValueError('dependent inventory changed during preparation')
    after['pppoe'] = pppoe_rows(reader.proc_read('pppoe-after', pathlib.Path(proc)/'thread-self/net/pppoe').decode())
    if after['pppoe'] != inventories['pppoe']:
        raise ValueError('host PPPoE carrier inventory changed during preparation')
    after['listeners'] = listeners(reader.read('listeners-after', cli+['pppoe', 'interface', 'show'], 256*1024).decode())
    after_result = assess(plan, after, after_upper, deadline=reader.deadline)
    def stable_use(value):
        if isinstance(value, list): return [stable_use(v) for v in value]
        if isinstance(value, dict):
            return {k:stable_use(v) for k,v in value.items() if k not in ('valid_life_time', 'preferred_life_time', 'expires')}
        return value
    if stable_use(result['targets']) != stable_use(after_result['targets']):
        raise ValueError('surplus active-use inventory changed during preparation')
    if peer.identity(full=True) != pinned: raise ValueError('peer process/config/CLI/listener identity changed')
    if vm_boot.capture(root) != vm: raise ValueError('reference VM identity changed during preparation')
    if host_identity(proc) != before: raise ValueError('host boot/kernel/thread namespace changed')
    for name in ('ip', 'tc'): reader.tool(name)
    result.update(hostIdentity=before, hostIdentityAfter=before, vmIdentity=vm, peerIdentity=pinned,
        peerIdentityAfter=pinned, configuredListeners=configured, sessionTable=sessions,
        sessionCount=len(inventories['sessions']),
        pppoeCarrierCount=len(inventories['pppoe']), inventoriesRead=True,
        pinnedManifestUnchanged=True, surplusUseUnchanged=True, inventoryAtomic=False,
        journalState='prepared-read-only',
        futureJournalRequired='intent/deleted/restoring/created-new-ifindex/restored/uncertain; not implemented')
    if time.monotonic() > reader.deadline: raise ValueError('preparation deadline exceeded')
    return result
