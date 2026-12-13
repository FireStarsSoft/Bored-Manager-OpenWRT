"""Pinned host-peer module/config trials; no guest configuration repair.

Server startup/rollback is a host-fixture result, never cold/forwarding acceptance.
Unknown process generations and interrupted startup gaps require inspection.
"""
import ctypes
import errno
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import select
import selectors
import signal
import stat
import subprocess
import time
import runpy
import contextlib
from types import SimpleNamespace

import peer_build
import vm_boot
from host_underlay import (ReadCommands, decode, host_identity, path_no_links, pinned_json,
    read_file, save_report as atomic_save_report, scale_profile, BOOT_PATTERN,read_configured_listeners)
from lab_session import LabSession
from peer_listener import listeners
from peer_process import read_text
from peer_sessions import PeerSessionCapture, session_table
from rig_runner import verify_target_lock
from measurement_quality import process_identity
from scale_state import ReferenceState,PendingWorkload,PendingReferenceCohort,PendingReferencePageDrift,PAGE,SNAPSHOTS
from mapping_policy import (strict_context, validate_context, capture_witness, validate_witness,
                            state_context, kernel_transition, MANUAL_BINDINGS_COMMAND)
from network_recovery import kernel_proof,reference_inventory
from cold_boot import sticky_proof
from dhcp_wire import verified_clients

MAX_FILE = 64 * 1024**2
MAX_MODULE = 8 * 1024**2
MAX_IMAGE = 2 * 1024**3
MAX_ENTRIES = 8192
MAX_EVENTS = 256
MAX_SECONDS = 900
STOP_SECONDS = 45
START_SECONDS = 30
WATCH_SECONDS = 1200
WATCHDOG_STARTUP_SECONDS = 90
WATCHDOG_RECEIPT_BYTES = 16 * 1024
COLD_SECONDS = 2400
COLD_WATCH_SECONDS = 2700
COLD_RECOVERY_RESERVE = 600
WORKLOAD_BYTES = 8 * 1024**2
ROLLBACK_RESERVE = 120
HOST_ARTIFACT_RESERVE = 4 * 1024**2
WORKLOAD_ARTIFACT_LIMIT = 32 * 1024**2-HOST_ARTIFACT_RESERVE
MODULE = peer_build.MODULE
MAX_CONFIG = 64 * 1024
MODULE_TRIAL = 'module-sid'
CONFIG_TRIAL = 'unit-cache-500'
LISTENERS = frozenset('bmr-wan.'+str(n) for n in range(101, 601))
RIG = pathlib.Path(__file__).resolve().parent


def trial_mode(value):
    mode = value.get('trialMode',MODULE_TRIAL)
    if mode not in (MODULE_TRIAL,CONFIG_TRIAL):raise ValueError('unknown fixed peer trial mode')
    return mode


def trial_case(mode,kind='controller'):
    return 'host-peer-'+('config-' if mode==CONFIG_TRIAL else '')+kind


def unit_cache_config(body):
    """Add one existing accel option; no other config byte or effective tuning changes."""
    if not isinstance(body,bytes) or not 1<=len(body)<=MAX_CONFIG or b'\x00' in body:
        raise ValueError('bounded peer config bytes required')
    try:text=body.decode('ascii')
    except UnicodeDecodeError as error:raise ValueError('ASCII peer config required') from error
    if any(ord(c)<32 and c not in '\r\n\t' for c in text):raise ValueError('peer config control character')
    lines=body.splitlines(keepends=True);section=None;sections={};options={};insert=None
    for number,line in enumerate(lines):
        active=line.strip()
        if not active or active.startswith((b'#',b';')):continue
        header=re.fullmatch(rb'\[([a-zA-Z0-9_-]+)\]',active)
        if header:
            section=header[1].decode();sections[section]=sections.get(section,0)+1
            if section=='ppp':insert=number+1
            continue
        if active.startswith(b'['):raise ValueError('malformed peer config section')
        if active.startswith(b'$') or re.match(rb'include\s*=',active):raise ValueError('indirect peer config refused')
        if section in ('core','ppp') and b'=' in active:
            key,value=active.split(b'=',1);key=key.strip().decode();value=value.strip()
            if key in ('unit-cache','thread-count','lcp-echo-interval','lcp-echo-failure','lcp-echo-timeout'):
                address=(section,key)
                if address in options:raise ValueError('duplicate peer tuning option')
                options[address]=value
    if sections.get('core')!=1 or sections.get('ppp')!=1 or insert is None:
        raise ValueError('one exact core and ppp section required')
    if (options.get(('core','thread-count'))!=b'4' or options.get(('ppp','lcp-echo-interval'))!=b'30'
            or options.get(('ppp','lcp-echo-failure'))!=b'3' or ('ppp','lcp-echo-timeout') in options
            or ('ppp','unit-cache') in options):
        raise ValueError('requires unchanged four workers/30-second echo/three failures and absent cache/echo timeout')
    header=lines[insert-1]
    newline=b'\r\n' if header.endswith(b'\r\n') else b'\n'
    if not header.endswith(b'\n'):raise ValueError('ppp header newline required')
    addition=b'unit-cache=500'+newline
    candidate=b''.join(lines[:insert])+addition+b''.join(lines[insert:])
    if len(candidate)>MAX_CONFIG:raise ValueError('candidate peer config exceeds bound')
    return candidate,dict(trialMode=CONFIG_TRIAL,unitCache=500,threadCount=4,
        lcpEchoInterval=30,lcpEchoFailure=3,lcpEchoTimeout='absent; unchanged default',
        originalSha256=sha_bytes(body),candidateSha256=sha_bytes(candidate),
        originalBytes=len(body),candidateBytes=len(candidate),addedLine=addition.decode(),
        insertedAfterLine=insert,otherBytesUnchanged=True,moduleChanged=False)


def save_report(path,value):
    """Bounded atomic file save plus durable directory entry before any intent."""
    path = path_no_links(path)
    atomic_save_report(path,value)
    directory = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        opened,current = os.fstat(directory),path.parent.stat()
        if (opened.st_dev,opened.st_ino) != (current.st_dev,current.st_ino):raise ValueError('journal directory changed')
        os.fsync(directory)
    finally:os.close(directory)


def file_record(path, maximum=MAX_FILE):
    path = path_no_links(path); body, pin = read_file(path, maximum)
    row = path.stat()
    pin.update(device=row.st_dev, inode=row.st_ino, mode=stat.S_IMODE(row.st_mode), uid=row.st_uid, gid=row.st_gid)
    return pin


def _input_pin_schema(pin):
    """Validate an exact generic BASIC/FULL pin before touching its path."""
    basic={'path','bytes','sha256','identity'}
    full=basic|{'device','inode','mode','uid','gid'}
    if (not isinstance(pin,dict) or set(pin) not in (basic,full)
            or not isinstance(pin.get('path'),str) or not pin['path'] or '\0' in pin['path']
            or type(pin.get('bytes')) is not int or pin['bytes']<0
            or not isinstance(pin.get('sha256'),str) or not re.fullmatch('[0-9a-f]{64}',pin['sha256'])):
        raise ValueError('input file pin shape unread')
    identity=pin['identity']
    if (not isinstance(identity,dict) or set(identity)!={'device','inode','size','uid'}
            or any(type(value) is not int or value<0 for value in identity.values())
            or identity['inode']<=0 or identity['size']!=pin['bytes']):
        raise ValueError('input file identity unread')
    if set(pin)==full and (any(type(pin[key]) is not int or pin[key]<0 for key in ('device','inode','mode','uid','gid'))
            or pin['inode']<=0 or pin['mode']>0o7777
            or any(pin[key]!=identity[key] for key in ('device','inode','uid'))):
        raise ValueError('input file metadata unread')


def verify_input_pin(pin, maximum=32*1024**2):
    """Reread either recorded schema exactly, including every FULL attribute.

    The two bounded rich reads also fence a body-read/path-stat replacement and
    metadata drift between closing observations. Empty generic artifacts remain
    valid; state loaders keep their separate positive-size requirement.
    """
    _input_pin_schema(pin)
    if type(maximum) is not int or not 0<maximum<=32*1024**2:
        raise ValueError('input closing byte bound unread')
    opening=file_record(pin['path'],maximum)
    _input_pin_schema(opening)
    closing=file_record(pin['path'],maximum)
    _input_pin_schema(closing)
    return opening==closing and all(closing[key]==value for key,value in pin.items())


def same_object(a, b):
    # Renaming changes ctime; compare inode plus all restorable file attributes/content.
    return all(a.get(key) == b.get(key) for key in ('device','inode','bytes','sha256','mode','uid','gid'))


def bounded_hash(path, maximum):
    path = path_no_links(path); before = vm_boot.regular_file(path)
    if before['size'] > maximum: raise ValueError('backup exceeds byte bound')
    digest = hashlib.sha256(); count = 0
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024**2), b''):
            count += len(block)
            if count > maximum: raise ValueError('backup grew beyond byte bound')
            digest.update(block)
    if count != before['size'] or vm_boot.regular_file(path) != before: raise ValueError('backup identity changed')
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest(), identity=before)


def source_pins(root=None):
    # Includes the fixed helpers actually invoked by this controller.
    names = ('host-peer.py','host_peer.py','peer_profile.py','peer_build.py','host_underlay.py','peer_sessions.py',
        'peer_process.py','peer_state.py','peer_listener.py','flow_process.py','resource_observer.py',
        'vm_boot.py','lab_session.py','rig_cases.py','rig_runner.py','measurement_quality.py',
        'elapsed_clock.py','observe.py')
    names += ('scale_state.py','mapping_policy.py','network_recovery.py','cold_boot.py','daemon_recovery.py',
        'network-window.py','reconnect-window.py','luci-stats-vm.py','transport-vm.py',
        'transport_clients.py','transport_client.py','dhcp_wire.py','resource_limits.py',
        'host_neighbors.py','network-processes.uc','daemon-processes.uc')
    names += ('cold-boot-window.py','vm-resume-watchdog.py','dhcp-boot-vm.py','dhcp_boot.py',
        'transition_readiness.py','guest_log.py','lcp_capture.py','support_boundary.py')
    names += ('topology_owned_boot.py','topology_switch.py','topology_state.py','load_topology.py',
        'flow_batch.py','topology-watchdog.py')
    # An explicit recovery can verify the activation's immutable controller
    # separately; ordinary callers always pin the executing controller.
    selected=RIG if root is None else path_no_links(root)
    return {name:read_file(selected/name,1024**2)[1]['sha256'] for name in names}


def validate_build(proof, profile):
    peer_build.validate_proof(proof)
    root = scale_profile(profile); expected = root/'work/accel-ppp/build'
    inputs = proof['peerInputs']
    if inputs.get('originalBuildRoot') != str(expected) or inputs.get('moduleRelativePath') != MODULE:
        raise ValueError('build proof is for another peer root/module')
    files = inputs.get('files')
    if (not isinstance(files,dict) or not 3 <= len(files) <= MAX_ENTRIES
            or not {MODULE,'accel-pppd/accel-pppd','accel-cmd/accel-cmd'} <= files.keys()):
        raise ValueError('exhaustive original peer input manifest unread')
    for name, record in files.items():
        rel = pathlib.PurePosixPath(name)
        if rel.is_absolute() or '..' in rel.parts or str(rel) != name or not isinstance(record,dict):
            raise ValueError('peer input path escapes original build')
    pins = {}
    for name in ('original','control','patched','repeat'):
        record = proof['binaries'][name]; pin = file_record(record['path'], MAX_MODULE)
        if pin['bytes'] != record['bytes'] or pin['sha256'] != record['sha256']:
            raise ValueError('build artifact content changed: '+name)
        pins[name] = pin
    original, _ = read_file(proof['source']['originalSourcePath'], MAX_MODULE)
    patched, _ = read_file(proof['source']['patchedSourcePath'], MAX_MODULE)
    if (hashlib.sha256(original).hexdigest() != proof['source']['originalPppoeSha256']
            or hashlib.sha256(patched).hexdigest() != proof['source']['patchedPppoeSha256']
            or peer_build.patch_source(original) != patched):
        raise ValueError('exact source/one-line patch content changed')
    patch = file_record(proof['patch']['file'],1024**2)
    if patch['sha256'] != proof['patch']['sha256']: raise ValueError('patch artifact changed')
    return dict(artifacts=pins, patch=patch, module=str(expected/MODULE), buildRoot=str(expected),
        originalSha256=pins['original']['sha256'], candidateSha256=pins['patched']['sha256'],
        qualification='allocator/build proof and host startup trial only; no cold/VM acceptance')


def check_build_tree(proof, module_sha, *, allowed=()):
    root = path_no_links(proof['peerInputs']['originalBuildRoot']); expected = proof['peerInputs']['files']
    actual = {}; count = 0
    for directory, folders, files in os.walk(root, followlinks=False):
        count += len(folders)+len(files)
        if count > 2*MAX_ENTRIES: raise ValueError('peer build traversal exceeds bound')
        for name in folders:
            if (pathlib.Path(directory)/name).is_symlink(): raise ValueError('symlink peer build directory refused')
        for name in files:
            path = pathlib.Path(directory)/name; relative = path.relative_to(root).as_posix()
            if str(path) in allowed: continue
            record = expected.get(relative)
            if record is None: raise ValueError('unexpected peer build file: '+relative)
            if record.get('kind') == 'symlink':
                if not path.is_symlink() or path.readlink().as_posix() != record.get('target'):
                    raise ValueError('peer build symlink changed')
                target = path.resolve(strict=True)
                if not target.is_relative_to(root): raise ValueError('peer build symlink escaped')
                pin = file_record(target)
            elif record.get('kind') == 'file': pin = file_record(path)
            else: raise ValueError('peer build file kind unread')
            wanted = module_sha if relative == MODULE else record['sha256']
            if pin['sha256'] != wanted or (relative != MODULE and pin['bytes'] != record['bytes']):
                raise ValueError('peer build content changed: '+relative)
            if record['kind'] == 'file' and any(pin[k] != record.get(k) for k in ('mode','uid','gid')):
                raise ValueError('peer build ownership/mode changed: '+relative)
            actual[relative] = pin
    if set(actual) != set(expected): raise ValueError('peer build file manifest incomplete')
    return actual


class BoundedConsole(LabSession):
    def save(self): save_report(self.out/'result.json',self.report)

    def receive(self, stream, seconds):
        end = time.monotonic()+seconds; body = bytearray()
        while time.monotonic() < end:
            ready,_,_ = select.select([stream],[],[],max(0,end-time.monotonic()))
            if not ready: break
            part = stream.recv(65536)
            if not part: break
            self.console_bytes += len(part)
            if self.console_bytes > 1024**2: raise ValueError('console output exceeds 1 MiB bound')
            body.extend(part)
        return bytes(body)

    def console(self, command, label, seconds=15):
        self.console_bytes = 0
        return super().console(command,label,seconds=min(seconds,15))


def group_members(pgid, *, proc=pathlib.Path('/proc')):
    members=[];deadline=time.monotonic()+5
    for count,path in enumerate(pathlib.Path(proc).iterdir(),1):
        if count>65536 or time.monotonic()>=deadline:raise ValueError('owned group inventory exceeds bound')
        if not path.name.isdigit():continue
        try:
            raw=read_text(path/'stat');fields=raw.rsplit(')',1)[1].split()
            if len(fields)<20:raise ValueError('process group row unread')
            if int(fields[2])==pgid:members.append(dict(pid=int(path.name),start=int(fields[19])))
        except (FileNotFoundError,ProcessLookupError):continue
        if len(members)>128:raise ValueError('owned group membership exceeds bound')
    return members


def stop_saved_workload_child(report,descriptor):
    """Watchdog can stop only a recorded leader via pidfd; unknown descendants stay pending."""
    child=report.get('activeWorkloadChild')
    intent=report.get('workloadChildIntent')
    if child is None:
        if intent is not None:
            # A spawn before the generation journal is an explicitly unproved gap.
            raise ValueError('workload child startup gap requires inspection')
        return
    pid,start=child['pid'],child['start']
    argv=child.get('argv');prefix=descriptor.get('workloadSshPrefix',[])
    allowed=list(descriptor.get('workloadFlowArgv',[]))+list(descriptor.get('coldFlowArgv',[]))
    if descriptor.get('coldCycles') and report.get('coldWorkloadWire'):
        pin=report['coldWorkloadWire'];path=path_no_links(pin['path'])
        if (path.parent!=pathlib.Path(descriptor['journalPath']).parent/'patched-cold'
                or not re.fullmatch(r'(?:cycle-[1-3]-dhcp-after|recovery-dhcp)\.json',path.name)
                or read_file(path,WORKLOAD_BYTES)[1]!=pin):raise ValueError('cold workload ACK pin differs')
        allowed += [[pin['path'] if item==descriptor['initialWirePath'] else item for item in row] for row in allowed]
    if (not isinstance(argv,list) or not intent or intent.get('argv')!=argv
            or not (argv in allowed or prefix and argv[:-1]==prefix)):
        raise ValueError('workload child argv is outside this pinned trial')
    if controller_alive(pid,start):
        command=read_text(pathlib.Path('/proc')/str(pid)/'cmdline').rstrip('\0').split('\0')
        if command!=child['argv'] or os.getpgid(pid)!=pid:raise ValueError('workload child generation/group changed')
        fd=os.pidfd_open(pid,0)
        try:
            if not controller_alive(pid,start):raise ValueError('workload child changed while opening pidfd')
            signal.pidfd_send_signal(fd,signal.SIGTERM)
            if not select.select([fd],[],[],5)[0]:raise ValueError('workload child termination pending')
        finally:os.close(fd)
    if group_members(pid):raise ValueError('workload child group remains; no unproved group signals')
    report['activeWorkloadChild']=None;report['workloadChildIntent']=None


def workload_inputs(reference,wire):
    """Offline full-target scope; live forwarding separately rechecks DHCP leases."""
    if not isinstance(reference,dict) or not isinstance(reference.get('snapshot'),dict):
        raise ValueError('full reference state unread')
    inventory=reference.get('inventory',{});reference_inventory(inventory)
    if len(inventory['sessions'])!=500 or len(inventory['assignments'])!=1000:
        raise ValueError('functional trial requires exactly 500 WAN/1000 clients')
    snapshot=reference['snapshot'];guest=snapshot.get('boot','').strip()
    if not re.fullmatch(BOOT_PATTERN,guest):raise ValueError('functional reference guest boot unread')
    for key in ('config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
        if not isinstance(snapshot.get(key),str) or not snapshot[key]:raise ValueError('functional reference unread '+key)
    kernel_proof(snapshot,snapshot,inventory,inventory,require_recreated=False,allow_remap=False)
    # These identities are the reference, not a claim that current leases are live.
    leases={(row['mac'],row['ip']) for row in inventory['assignments']}
    verified_clients(wire,ipaddress.ip_interface('10.10.0.1/21'),guest,1000,leases)
    return dict(guestBootId=guest,wan=500,lan=1000,flows=2000,
        scope='pinned full reference and ACK identities; live current leases/readiness still required')


def pinned_workload_json(path,digest):
    if not re.fullmatch(r'[0-9a-f]{64}',digest or ''):raise ValueError('exact workload input SHA256 required')
    body,pin=read_file(path,WORKLOAD_BYTES)
    if pin['sha256']!=digest:raise ValueError('workload input checksum mismatch')
    return decode(body),pin


class WorkloadIO:
    """Bounded SSH/flow children; fixed ucode files as stdin, never runtime code generation."""
    def __init__(self,out,report,save,host_reader):
        self.out,self.report,self.save,self.host_reader=pathlib.Path(out),report,save,host_reader
        self.child=None;self.expected=None;self.records=[];self.bytes=self.extra_bytes=0
        self.deadline=time.monotonic()+MAX_SECONDS;self.phase_deadline=self.deadline;self.counter=0

    def used(self):return self.bytes+self.extra_bytes+self.host_reader.bytes

    def cleanup(self):
        child=self.child
        if child is None:return dict(stopped=not (self.report.get('activeWorkloadChild') or self.report.get('workloadChildIntent')))
        errors=[];code=None
        try:
            if child.returncode is None:
                # This is our unreaped direct child. Even a zombie retains its PID,
                # preventing group-ID reuse until wait(); no poll() before the signal.
                if process_start(child.pid)!=self.expected['start'] or os.getpgid(child.pid)!=child.pid:
                    raise ValueError('owned child generation/group changed')
                os.killpg(child.pid,signal.SIGTERM)
            try:code=child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                if process_start(child.pid)!=self.expected['start']:raise ValueError('owned child generation changed')
                os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=1)
        except (ProcessLookupError,FileNotFoundError):
            try:code=child.wait(timeout=1)
            except BaseException as error:errors.append(str(error)[:512])
        except BaseException as error:errors.append(type(error).__name__+': '+str(error)[:512])
        for name in ('stdout','stderr'):
            stream=getattr(child,name,None)
            if stream is not None:
                try:stream.close()
                except BaseException as error:errors.append(str(error)[:512])
        stopped=False
        if code is not None:
            self.child=None
            try:stopped=not group_members(child.pid)
            except BaseException as error:errors.append(str(error)[:512])
            if stopped:self.report['activeWorkloadChild']=None;self.report['workloadChildIntent']=None
        try:self.save()
        except BaseException as error:errors.append('cleanup journal: '+str(error)[:512])
        return dict(stopped=stopped,pid=child.pid,exit=code,errors=errors,
            cleanupPending=not stopped)

    def execute(self,label,argv,*,data=b'',seconds=20,mode=None,directory=None):
        if self.child is not None or self.report.get('activeWorkloadChild') or self.report.get('workloadChildIntent'):
            raise ValueError('owned workload child cleanup pending')
        if self.used()+2*1024**2+16384>WORKLOAD_ARTIFACT_LIMIT:raise ValueError('workload artifact reserve exhausted')
        if len(data)>256*1024:raise ValueError('workload stdin exceeds bound')
        self.counter+=1;name='workload-'+str(self.counter);stdin=None;selector=None
        output=dict(stdout=bytearray(),stderr=bytearray());deadline=min(self.deadline,self.phase_deadline,time.monotonic()+seconds)
        if deadline<=time.monotonic():raise ValueError('workload deadline reached before child')
        record=dict(label=label,command=argv,startedAtNs=time.time_ns(),exit=None,read=False)
        self.records.append(record)
        try:
            if data:
                matches=[RIG/n for n in ('network-processes.uc','daemon-processes.uc') if read_file(RIG/n,256*1024)[0]==data]
                if len(matches)!=1:raise ValueError('workload stdin is not an exact pinned reader script')
                stdin=matches[0].open('rb')
                record['stdinSha256']=sha_bytes(data)
            self.report['workloadChildIntent']=dict(label=label,argv=argv);self.save()
            env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','LANG':'C','LC_ALL':'C'}
            if mode:env.update(RIG_TARGET='vm',RIG_MODE=mode)
            self.child=subprocess.Popen(argv,stdin=stdin or subprocess.DEVNULL,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,start_new_session=True,close_fds=True,env=env)
            self.expected=dict(pid=self.child.pid,start=process_start(self.child.pid),argv=argv)
            self.report['activeWorkloadChild']=self.expected;self.save()
            selector=selectors.DefaultSelector()
            for stream_name in output:
                stream=getattr(self.child,stream_name);os.set_blocking(stream.fileno(),False)
                selector.register(stream,selectors.EVENT_READ,stream_name)
            while selector.get_map():
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TimeoutError('bounded workload child deadline')
                if directory is not None:
                    size=self.directory_bytes(directory)
                    if size>WORKLOAD_BYTES or self.used()+size+sum(map(len,output.values()))>WORKLOAD_ARTIFACT_LIMIT:
                        raise ValueError('forwarding artifact byte bound exceeded')
                for key,_ in selector.select(min(.1,remaining)):
                    block=os.read(key.fileobj.fileno(),65536)
                    if not block:selector.unregister(key.fileobj);continue
                    cap=2*1024**2 if key.data=='stdout' else 16384
                    room=cap-len(output[key.data]);output[key.data].extend(block[:room])
                    if len(block)>room:raise ValueError('workload stdout/stderr byte bound exceeded')
            while True:
                if directory is not None:
                    size=self.directory_bytes(directory)
                    if size>WORKLOAD_BYTES or self.used()+size+sum(map(len,output.values()))>WORKLOAD_ARTIFACT_LIMIT:
                        raise ValueError('forwarding artifact byte bound exceeded')
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TimeoutError('bounded workload child deadline')
                try:record['exit']=self.child.wait(timeout=min(.1,remaining));break
                except subprocess.TimeoutExpired:pass
            record['read']=True
        except BaseException as error:
            record['error']=type(error).__name__+': '+str(error)[:1024]
            raise
        finally:
            for resource in (selector,stdin):
                if resource is not None:
                    try:resource.close()
                    except BaseException as error:record.setdefault('resourceCleanupErrors',[]).append(str(error)[:512])
            record['cleanup']=self.cleanup();record['finishedAtNs']=time.time_ns()
            for stream_name,body in output.items():
                path=self.out/(name+'.'+stream_name)
                try:
                    with path.open('xb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
                    self.bytes+=len(body);record[stream_name]=dict(path=str(path),bytes=len(body),sha256=sha_bytes(body))
                except BaseException as error:
                    record.setdefault('artifactErrors',[]).append(type(error).__name__+': '+str(error)[:512])
            try:self.save()
            except BaseException as error:record.setdefault('artifactErrors',[]).append('read journal: '+str(error)[:512])
        if (not record['cleanup']['stopped'] or record['cleanup'].get('errors') or record.get('resourceCleanupErrors')
                or record.get('artifactErrors')):
            raise ValueError('owned workload child/group cleanup pending/error')
        return SimpleNamespace(returncode=record['exit'],stdout=bytes(output['stdout']),stderr=bytes(output['stderr']))

    @staticmethod
    def directory_bytes(directory):
        total=0
        for count,path in enumerate(pathlib.Path(directory).rglob('*'),1):
            if count>64 or path.is_symlink():raise ValueError('forwarding artifact inventory redirected/over bound')
            if path.is_file():total+=path.stat().st_size
            elif not path.is_dir():raise ValueError('forwarding artifact is not a regular file/directory')
        return total


class WorkloadVM:
    def __init__(self,vm,io):self.vm,self.io,self.out=vm,io,vm.out
    def run(self,label,command,data=b'',timeout=20,expected=None):
        result=self.io.execute(label,[*self.vm.ssh,command],data=data,seconds=min(timeout,20))
        if expected is not None and result.returncode!=expected:raise ValueError('workload SSH exit differs')
        return result
    def read(self,label,command):
        result=self.run(label,command,expected=0)
        if result.stderr or not result.stdout:raise ValueError('workload response unread')
        return result.stdout


class SharedHostReads:
    """Reuse host reader cleanup/deadlines while sharing the captured-byte ceiling."""
    def __init__(self,reader,io):self.reader,self.io=reader,io
    def read(self,label,argv,maximum):
        if self.io.used()+maximum+16384>32*1024**2:raise ValueError('shared host/workload artifact reserve exhausted')
        return self.reader.read(label,argv,maximum)
    def proc_read(self,label,path):
        if self.io.used()+256*1024>32*1024**2:raise ValueError('shared host/workload artifact reserve exhausted')
        return self.reader.proc_read(label,path)


class PendingStickyPersistence(PendingWorkload):
    """Known prior/current choices are not durable yet; never ready credit."""
    def __init__(self,evidence):
        super().__init__('controlled-outage sticky choices are not persisted yet')
        self.evidence=evidence


def sticky_persistence(saved,before,state,context,*,cross_outage=False):
    """Classify only a complete, known cache during configured remapping."""
    context=validate_context(context)
    eligible=(cross_outage is True and context['mode']=='configured'
        and context['allocationPolicy']['sticky'] is True and context['allocationPolicy']['remap'] is True)
    if not eligible:return sticky_proof(saved,state['inventory'])
    if (not isinstance(saved,dict) or set(saved)!={'schema','sticky','assignedAt','held'}
            or type(saved['schema']) is not int or saved['schema']!=1
            or any(not isinstance(saved[k],dict) for k in ('sticky','assignedAt','held'))):
        raise ValueError('persisted sticky cache is unread or has an unsupported schema')
    state_context(before,context);state_context(state,context)
    previous,current=before['inventory'],state['inventory']
    for inventory in (previous,current):
        reference_inventory(inventory)
        if len(inventory['sessions'])!=500 or len(inventory['assignments'])!=1000:
            raise ValueError('sticky persistence requires complete 500/1000 state')
    old={row['mac']:row for row in previous['assignments']};new={row['mac']:row for row in current['assignments']}
    if (set(old)!=set(new) or set(saved['sticky'])!=set(new) or set(saved['assignedAt'])!=set(new)
            or saved['held'] or any(old[mac]['ip']!=new[mac]['ip'] for mac in new)
            or any(type(at) is not int or at<=0 for at in saved['assignedAt'].values())):
        raise ValueError('sticky cache identities, holds or timestamps differ from complete cohort')
    mismatches=[]
    for mac,row in new.items():
        baseline=old[mac]
        if any(type(one.get('assignedAt')) is not int or one['assignedAt']<=0 for one in (baseline,row)):
            raise ValueError('sticky cohort assignment time is unread: '+mac)
        current_tuple=(row['wan'],row['assignedAt']);saved_tuple=(saved['sticky'][mac],saved['assignedAt'][mac])
        if saved_tuple==current_tuple:continue
        if saved_tuple!=(baseline['wan'],baseline['assignedAt']):
            raise ValueError('sticky cache choice/time is not a proved prior/current tuple: '+mac)
        mismatches.append(dict(mac=mac,priorWan=baseline['wan'],currentWan=row['wan'],
            savedWan=saved['sticky'][mac],priorAssignedAt=baseline['assignedAt'],
            currentAssignedAt=row['assignedAt'],savedAssignedAt=saved['assignedAt'][mac]))
    if mismatches:
        raise PendingStickyPersistence(dict(expectedClients=1000,storedChoices=1000,
            pendingClients=len(mismatches),mismatchedChoices=sum(r['savedWan']!=r['currentWan'] for r in mismatches),
            mismatchedAssignmentTimes=sum(r['savedAssignedAt']!=r['currentAssignedAt'] for r in mismatches),
            knownPriorOrCurrentTuples=True,holds=0,
            examples=mismatches[:16],omittedExamples=max(0,len(mismatches)-16),workloadComplete=False))
    # Configured controlled-outage readiness also requires the exact current
    # tuples above. Keep the separate legacy sticky proof unchanged.
    return sticky_proof(saved,state['inventory'])


class FunctionalWorkload:
    """Optional full-target reference/forwarding witnesses around the existing host trial."""
    def __init__(self,profile,vm,report,save,host_reader,lease,reference,wire_pin):
        self.profile,self.report,self.save,self.lease=profile,report,save,lease
        self.reference,self.wire_pin,self.baseline=reference,wire_pin,None
        self.mapping_policy=validate_context(report.get('mappingPolicy',strict_context()));self.ready={}
        self.io=WorkloadIO(vm.out,report,save,host_reader);self.vm=WorkloadVM(vm,self.io)
        self.reader=ReferenceState(self.vm,500,1000,compact=True,mapping_policy=self.mapping_policy['mode'],
            mapping_policy_context=self.mapping_policy);self.trial=None
        report['workload']=dict(enabled=True,acceptance=False,coldAccepted=False,
            patchedWorkloadVerified=False,originalWorkloadRestored=False,pending=True,
            maxSeconds=MAX_SECONDS,hostRollbackReserveSeconds=ROLLBACK_RESERVE,stateWaitSeconds=150,
            afterFlowStateWaitSeconds=60,flowSeconds=120,
            maxReadStdoutBytes=2*1024**2,maxReadStderrBytes=16384,maxForwardingArtifactBytes=WORKLOAD_BYTES,
            maxWorkloadAndHostArtifactBytes=WORKLOAD_ARTIFACT_LIMIT,hostArtifactReserveBytes=HOST_ARTIFACT_RESERVE,
            stateSerialization='compact JSON; full fields; raw stdout/stderr separately retained',
            scope='functional 500 WAN/1000 client/2000 flows; same guest boot and original mapping; no guest repair')
        if self.mapping_policy['mode']=='configured':
            report['workload'].update(remapTimingVerified=False,
                scope='functional 500 WAN/1000 client/2000 flows; sealed configured allocation across controlled outages; fixed current mapping during each traffic phase; no guest repair')

    def guard(self):
        self.trial.guard()
        if (validate_context(self.report.get('mappingPolicy',strict_context()))!=self.mapping_policy
                or validate_context(self.trial.descriptor.get('mappingPolicy',strict_context()))!=self.mapping_policy):
            raise ValueError('workload sealed mapping policy changed')
        if self.mapping_policy['mode']=='configured' and (self.report.get('mappingPolicyWitness')!=self.trial.descriptor.get('mappingPolicyWitness')
                or validate_witness(self.report.get('mappingPolicyWitness'),self.mapping_policy)!=self.mapping_policy):
            raise ValueError('workload sealed mapping policy witness changed')
        if self.trial.capture.identity(full=True)!=self.report['activePeer']:raise ValueError('workload peer generation changed')
        if read_file(self.wire_pin['path'],WORKLOAD_BYTES)[1]!=self.wire_pin:raise ValueError('pinned wire-client evidence changed')

    def proof(self,before,after,*,cross_outage=False,initial_reference=False):
        if after['snapshot'].get('boot','').strip()!=getattr(self,'guest_boot',self.trial.descriptor['guestBootId']):
            raise ValueError('workload guest boot differs from current preparation')
        for key in ('boot','config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
            if not before['snapshot'].get(key) or before['snapshot'][key]!=after['snapshot'].get(key):
                raise ValueError('workload changed/unread '+key)
        if len(after['inventory'].get('sessions',[]))!=500 or len(after['inventory'].get('assignments',[]))!=1000:
            raise ValueError('workload target is unread/incomplete')
        return kernel_transition(before,after,self.mapping_policy,cross_outage=cross_outage,
                                 initial_reference=initial_reference)

    def state(self,label,before,seconds,reserve=ROLLBACK_RESERVE):
        self.io.phase_deadline=min(self.io.deadline-reserve,time.monotonic()+seconds)
        attempt=0;observations=[]
        cross_outage=self.mapping_policy['mode']=='configured' and label in ('patched','original')
        initial_reference=self.mapping_policy['mode']=='configured' and label=='before' and state_context(before)['mode']=='strict'
        comparison='cross-outage' if cross_outage else ('initial-strict' if label=='before' else 'same-phase')
        while time.monotonic()<self.io.phase_deadline:
            self.guard();prefix=label+'-'+str(attempt);attempt+=1
            state_pin=None
            try:
                state=self.reader.read(prefix,assignment_cohort_before=before['inventory'],
                    assignment_cohort_cross_outage=cross_outage);self.guard()
                state_pin=file_record(self.vm.out/(prefix+'-state.json'),WORKLOAD_BYTES)
                self.io.extra_bytes+=state_pin['bytes']
                if self.io.used()>WORKLOAD_ARTIFACT_LIMIT:raise ValueError('full workload artifact byte bound exceeded')
                if time.monotonic()>=self.io.phase_deadline:raise TimeoutError('full state read exceeded phase deadline')
                proof=self.proof(before,state,cross_outage=cross_outage,initial_reference=initial_reference)
                sticky_raw=self.vm.read(prefix+'-sticky','cat /etc/bm/state/wanbind-rig_clients.json');self.guard()
                if time.monotonic()>=self.io.phase_deadline:raise TimeoutError('sticky read exceeded phase deadline')
                persisted=sticky_persistence(decode(sticky_raw),before,state,self.mapping_policy,cross_outage=cross_outage)
                self.guard()
                if time.monotonic()>=self.io.phase_deadline:raise TimeoutError('sticky proof exceeded phase deadline')
                self.report['workload'][label]=dict(complete=True,state=state_pin,kernelProof=proof,stickyProof=persisted,
                    observations=observations,comparison=comparison)
                if label in ('before','patched','original'):self.ready[label]=(state,state_pin)
                self.save();return state
            except PendingWorkload as error:
                self.guard()
                # ColdFunctionalWorkload's existing closed-cold witness supplies
                # guest_boot. A pending read cannot adopt a different boot.
                if isinstance(error,PendingReferencePageDrift) and (
                        error.boot.strip()!=getattr(self,'guest_boot',self.trial.descriptor['guestBootId'])
                        or not hasattr(self,'guest_boot') and error.boot!=before['snapshot'].get('boot')
                        or error.config!=before['snapshot'].get('config')):
                    failure=ValueError('reference page drift differs from current workload boot/config')
                    self.report['workload'][label]=dict(complete=False,state=None,observations=observations,
                        error='ValueError: '+str(failure));self.save();raise failure
                observation=dict(atNs=time.time_ns(),ready=False,error=str(error)[:512])
                if isinstance(error,PendingReferenceCohort):observation['cohort']=error.evidence
                if isinstance(error,PendingReferencePageDrift):observation['pageDrift']=error.evidence
                if isinstance(error,PendingStickyPersistence):
                    evidence=dict(error.evidence,state=state_pin,kernelProof=proof,
                        raw=dict(bytes=len(sticky_raw),sha256=sha_bytes(sticky_raw)))
                    if self.io.records and self.io.records[-1]['label']==prefix+'-sticky':
                        raw_pin=self.io.records[-1].get('stdout')
                        if raw_pin is not None and all(raw_pin.get(k)==evidence['raw'][k] for k in ('bytes','sha256')):
                            evidence['raw']=raw_pin
                    observation['stickyPersistence']=evidence
                observations.append(observation)
                self.report['workload'][label]=dict(complete=False,observations=observations)
                if isinstance(error,PendingStickyPersistence):self.report['workload'][label].update(state=state_pin,comparison=comparison)
                self.save()
                time.sleep(min(3,max(0,self.io.phase_deadline-time.monotonic())))
            except (Exception,KeyboardInterrupt) as error:
                self.report['workload'][label]=dict(complete=False,state=state_pin,observations=observations,
                    error=type(error).__name__+': '+str(error)[:2048]);self.save();raise
        raise TimeoutError('bounded full workload readiness: '+label)

    def flows(self,label,reserve=ROLLBACK_RESERVE):
        from rig_cases import plan_case
        from rig_runner import run_case
        self.guard();self.io.phase_deadline=min(self.io.deadline-reserve,time.monotonic()+120)
        phase=self.ready.get(label)
        if self.mapping_policy['mode']=='configured' and phase is None:
            raise ValueError('configured forwarding requires frozen ready-phase state')
        ready,ready_pin=phase if phase is not None else (self.baseline or self.reference,None)
        if ready_pin is not None:
            loaded,pin=pinned_workload_json(ready_pin['path'],ready_pin['sha256'])
            if file_record(ready_pin['path'],WORKLOAD_BYTES)!=ready_pin or loaded!=ready:
                raise ValueError('ready-phase state changed before forwarding')
        if self.io.used()+10*1024**2>WORKLOAD_ARTIFACT_LIMIT:raise ValueError('forwarding artifact reserve exhausted before child')
        directory=self.vm.out/('forwarding-'+label)
        options=dict(wan=500,lan=1000,maintenance=True,wire_clients=self.wire_pin['path'])
        plan=plan_case('forwarding',self.profile,options,directory/'raw.json')
        plan['originalTimeoutSeconds']=plan['timeoutSeconds'];plan['timeoutSeconds']=120
        def execute(argv,stdout,stderr,timeout,mode,role):
            if role!='scale' or mode!='maintenance':raise ValueError('unexpected functional child scope')
            result=self.io.execute('forwarding-'+label,argv,seconds=min(timeout,120),mode=mode,directory=directory)
            # Child is stopped/reaped before run_case's existing JSON loader.
            # Cap the exact raw file and logs before it can allocate the JSON.
            read_file(directory/'raw.json',WORKLOAD_BYTES)
            for path,body in ((stdout,result.stdout),(stderr,result.stderr)):
                with path.open('xb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
            size=self.io.directory_bytes(directory)
            if size>WORKLOAD_BYTES or self.io.used()+size>WORKLOAD_ARTIFACT_LIMIT:raise ValueError('forwarding evidence exceeds bound before loader')
            return result.returncode
        result=run_case(plan,self.profile,directory,options,executor=execute,lock_descriptor=self.lease)
        size=self.io.directory_bytes(directory);self.io.extra_bytes+=size
        if size>WORKLOAD_BYTES or self.io.used()>WORKLOAD_ARTIFACT_LIMIT:raise ValueError('closed forwarding artifacts exceed bound')
        pin=file_record(directory/'result.json',WORKLOAD_BYTES)
        self.report['workload'][label+'Forwarding']=dict(complete=result['complete'],result=pin,effectiveSeconds=120)
        if self.mapping_policy['mode']=='configured':
            self.report['workload'][label+'Forwarding'].update(readyState=ready_pin,mappingPolicy=self.mapping_policy)
        self.save();self.guard()
        if result.get('complete') is not True:raise ValueError('functional forwarding failed: '+label)
        raw,raw_pin=pinned_workload_json(directory/'raw.json',result.get('rawSha256'))
        key=lambda row:tuple(row[k] for k in ('ip','mac','wan','table'))
        selected=raw.get('selected');expected=ready['inventory']['assignments']
        if (raw.get('complete') is not True or raw.get('vm')!='bm-scale-s500' or raw.get('ssh')!='127.0.0.1:2222'
                or raw.get('guestBootId')!=getattr(self,'guest_boot',self.trial.descriptor['guestBootId']) or raw.get('clients')!=1000
                or raw.get('errors')!=[] or raw.get('dhcpEvidence')!=dict(path=self.wire_pin['path'],sha256=self.wire_pin['sha256'])
                or not isinstance(selected,list) or len(selected)!=1000
                or sorted(map(key,selected))!=sorted(map(key,expected))
                or not isinstance(raw.get('results'),list) or len(raw['results'])!=1000
                or any(row.get('exit')!=0 for row in raw['results'])
                or not isinstance(raw.get('observed'),list) or len(raw['observed'])!=2000):
            raise ValueError('forwarding witness differs from immutable mapping/boot/ACK scope')
        self.report['workload'][label+'Forwarding'].update(raw=raw_pin,flows=2000)
        if self.mapping_policy['mode']=='strict':self.report['workload'][label+'Forwarding']['mappingUnchanged']=True
        self.save()
        self.state(label+'-after-flows',ready,60,reserve=reserve)
        if ready_pin is not None and file_record(ready_pin['path'],WORKLOAD_BYTES)!=ready_pin:
            raise ValueError('ready-phase state changed during forwarding')
        if self.mapping_policy['mode']=='configured':
            self.report['workload'][label+'Forwarding']['mappingUnchanged']=True;self.save()

    def before(self):
        self.baseline=self.state('before',self.reference,60)
        self.flows('before')
    def patched(self):
        self.state('patched',self.baseline,150);self.flows('patched')
        self.report['workload']['patchedWorkloadVerified']=True;self.save()
    def original(self):
        try:
            self.state('original',self.baseline or self.reference,150,reserve=0);self.flows('original',reserve=0)
            self.report['workload'].update(originalWorkloadRestored=True,pending=False)
        except (Exception,KeyboardInterrupt) as error:
            self.report['workload'].update(pending=True,originalWorkloadError=type(error).__name__+': '+str(error)[:2048])
        finally:self.save()


class ColdFunctionalWorkload(FunctionalWorkload):
    """Opt-in same-peer cold composition; the existing cold oracle remains final."""
    def __init__(self,*args,cycles):
        super().__init__(*args);self.cycles=cycles
        self.io.deadline=time.monotonic()+COLD_SECONDS;self.io.phase_deadline=self.io.deadline
        self.report['workload'].update(maxSeconds=COLD_SECONDS,hostRollbackReserveSeconds=COLD_RECOVERY_RESERVE,
            scope='same patched peer across bounded cold boots; initial logical mapping remains immutable; fresh boot/ACK required')
        if self.mapping_policy['mode']=='configured':
            self.report['workload']['scope']='same patched peer across bounded cold boots; sealed configured allocation across controlled outages; fixed current mapping during each traffic phase; fresh boot/ACK required'

    def patched(self):
        self.guard()
        self.state('patched',self.baseline,150)
        directory=self.vm.out/'patched-cold'
        argv=['--profile',self.report['inputs']['profile']['path'],'--out',str(directory),
            '--wire-clients',self.wire_pin['path'],'--wan','500','--lan','1000','--cycles',str(self.cycles),'--maintenance']
        if self.mapping_policy['mode']=='configured':argv+=['--mapping-policy','configured']
        self.report['coldTrial']=dict(complete=False,argv=argv,acceptance=False);self.save()
        controller=runpy.run_path(str(RIG/'cold-boot-window.py'))['main']
        def execute(argv,stdout,stderr,seconds,mode,role):
            self.guard()
            if mode!='maintenance' or role!='scale' or argv not in self.trial.descriptor['coldFlowArgv']:
                raise ValueError('cold forwarding child outside exact trial descriptor')
            previous_deadline=self.io.phase_deadline
            self.io.phase_deadline=min(self.io.deadline,time.monotonic()+seconds)
            try:
                result=self.io.execute('cold-'+stdout.parent.name,argv,seconds=seconds,mode=mode,directory=stdout.parent)
                read_file(stdout.parent/'raw.json',WORKLOAD_BYTES)
                for path,body in ((stdout,result.stdout),(stderr,result.stderr)):
                    with path.open('xb') as stream:stream.write(body)
                size=self.io.directory_bytes(stdout.parent)
                total=self.report['coldTrial'].get('forwardingArtifactBytes',0)+size
                if size>WORKLOAD_BYTES or total>WORKLOAD_ARTIFACT_LIMIT:raise ValueError('linked cold forwarding artifact bound exceeded')
                self.report['coldTrial']['forwardingArtifactBytes']=total;self.save()
                self.guard()
                return result.returncode
            finally:self.io.phase_deadline=previous_deadline
        try:
            with (self.vm.out/'patched-cold.stdout').open('x') as output,contextlib.redirect_stdout(output):
                code=controller(argv,lock_descriptor=self.lease,transition=self.trial.cold_transition,
                    deadline=self.io.deadline-COLD_RECOVERY_RESERVE,recovery_deadline=self.io.deadline,forward_executor=execute,
                    **(dict(mapping_policy_context=self.mapping_policy) if self.mapping_policy['mode']=='configured' else {}))
            cold,cold_pin=read_file(directory/'result.json',WORKLOAD_BYTES);cold=decode(cold)
            self.report['coldTrial'].update(result=cold_pin,exit=code,complete=cold.get('complete') is True,
                restored=cold.get('restored'),error=cold.get('error'))
            if (cold.get('case')!='cold-boots' or cold.get('target')!='bm-scale-s500' or cold.get('ssh')!='127.0.0.1:2222'
                    or cold.get('requestedCycles')!=self.cycles or cold.get('requestedLoad')!=dict(wan=500,lan=1000)
                    or cold.get('profileSha256')!=self.report['inputs']['profile']['sha256'] or cold.get('inputsUnchanged') is not True):
                raise ValueError('closed composed cold scope/provenance differs')
            if not cold_traffic_contract(cold):raise ValueError('new composed cold lacks after-flow closure contract')
            if cold.get('restored') is True:
                if cold.get('complete') is True:
                    witness=completed_cold_witness(cold,cold_pin,
                        **(dict(mapping_policy_context=self.mapping_policy) if self.mapping_policy['mode']=='configured' else {}))
                    wire=directory/('cycle-'+str(self.cycles)+'-dhcp-after.json')
                else:
                    witness=restored_cold_witness(cold,cold_pin,
                        **(dict(mapping_policy_context=self.mapping_policy) if self.mapping_policy['mode']=='configured' else {}));wire=directory/'recovery-dhcp.json'
                if witness.get('afterFlowsVerified') is not True:
                    raise ValueError('new composed cold after-flow closure is unverified')
                forwarding=decode(read_file(witness['forwardingRaw']['path'],WORKLOAD_BYTES)[0])
                _,wire_pin=pinned_workload_json(wire,forwarding.get('dhcpEvidence',{}).get('sha256'))
                if forwarding.get('dhcpEvidence',{}).get('path')!=wire_pin['path']:raise ValueError('cold forwarding ACK path differs')
                self.wire_pin=wire_pin;self.guest_boot=witness['guestBootId']
                self.report['coldWorkloadWire']=wire_pin;self.report['coldTrial']['currentWitness']=witness;self.save()
            if code!=0 or cold.get('complete') is not True:raise ValueError('patched cold trial failed; retained original cold verdict')
            self.report['workload']['patchedWorkloadVerified']=True
        finally:self.save()

    def proof(self,before,after,*,cross_outage=False,initial_reference=False):
        if not hasattr(self,'guest_boot'):return super().proof(before,after,cross_outage=cross_outage,initial_reference=initial_reference)
        if after['snapshot'].get('boot','').strip()!=self.guest_boot:raise ValueError('cold restored guest boot differs')
        comparison={**before,'snapshot':{**before['snapshot'],'boot':after['snapshot']['boot']}}
        return super().proof(comparison,after,cross_outage=cross_outage,initial_reference=initial_reference)


def recovery_inputs(manual, manual_pin, forwarding, forward_pin, cold, cold_pin, profile, profile_pin, *, current_rollback=None,
                    mapping_policy_context=None):
    witness_options = {}
    if mapping_policy_context is not None:
        context = validate_context(mapping_policy_context)
        if (context['mode'] != 'configured' or cold.get('mappingPolicy') != context
                or validate_witness(cold.get('mappingPolicyWitness'),context) != context):
            raise ValueError('explicit cold preparation mapping policy seal differs')
        witness_options['mapping_policy_context'] = context
    if (manual.get('case') != 'manual-lab-mapping-recovery' or manual.get('complete') is not True
            or manual.get('inputsUnchanged') is not True or manual.get('target') != 'bm-scale-s500'
            or manual.get('ssh') != '127.0.0.1:2222' or manual.get('profileSha256') != profile_pin['sha256']
            or manual.get('error') or manual.get('forwarding',{}).get('complete') is not True):
        raise ValueError('closed completed exact manual mapping recovery required')
    plan = forwarding.get('plan',{})
    if (forwarding.get('state') != 'passed' or forwarding.get('complete') is not True
            or forwarding.get('sourceUnchanged') is not True or forwarding.get('profileUnchanged') is not True
            or forwarding.get('inputsUnchanged') is not True or forwarding.get('profileSha256') != profile_pin['sha256']
            or plan.get('case') != 'forwarding' or plan.get('target',{}).get('name') != 'bm-scale-s500'
            or plan.get('requestedLoad') != dict(wanInterfaces=500,lanClientIps=1000)
            or manual['forwarding'].get('sha256') != forward_pin['sha256']):
        raise ValueError('pinned complete manual-recovery forwarding proof differs')
    runs = manual.get('runs')
    if not isinstance(runs,list) or len(runs) > 4096: raise ValueError('manual recovery run table unread')
    boots = [row for row in runs if isinstance(row,dict) and re.fullmatch(r'after-[0-9]+-boot',row.get('label',''))]
    if not boots: raise ValueError('manual recovery current guest boot raw reference missing')
    boot_run = boots[-1]; file = boot_run.get('file','')
    if not re.fullmatch(r'[0-9]{4}-after-[0-9]+-boot',file) or boot_run.get('exit') != 0:
        raise ValueError('manual recovery guest boot record unread')
    raw, boot_pin = read_file(pathlib.Path(manual_pin['path']).parent/(file+'.stdout'),1024)
    guest = raw.decode().strip()
    if hashlib.sha256(raw).hexdigest() != boot_run.get('stdoutSha256') or not re.fullmatch(BOOT_PATTERN,guest):
        raise ValueError('manual recovery guest boot hash/value differs')
    root = scale_profile(profile)
    backup = manual.get('backup',{}); config = bounded_hash(backup.get('path',''),MAX_FILE)
    if not pathlib.Path(config['path']).is_relative_to(root/'recovery') or config['sha256'] != backup.get('sha256'):
        raise ValueError('private configuration backup differs')
    if (cold.get('case') != 'cold-boots' or cold.get('ssh') != '127.0.0.1:2222'
            or cold.get('target') != 'bm-scale-s500' or cold.get('profileSha256') != profile_pin['sha256']
            or cold.get('requestedLoad') != dict(wan=500,lan=1000) or cold.get('inputsUnchanged') is not True
            or not cold.get('finishedAt') or not isinstance(cold.get('cycles'),list) or not 1 <= len(cold['cycles']) <= 3):
        raise ValueError('closed bounded scale cold report required for saved image proof')
    manual_guest,manual_boot_pin = guest,boot_pin
    cycle = cold['cycles'][-1]; current_witness = None
    if cold.get('complete') is True and cold.get('restored') is True:
        current_witness = completed_cold_witness(cold,cold_pin,**witness_options)
        guest,boot_pin = current_witness['guestBootId'],current_witness['bootRaw']
    elif cold.get('complete') is False and cold.get('restored') is True:
        current_witness=restored_cold_witness(cold,cold_pin,**witness_options)
        guest,boot_pin=current_witness['guestBootId'],current_witness['bootRaw']
    image = cycle.get('backup',{}); saved = bounded_hash(image.get('path',''),MAX_IMAGE)
    if (not pathlib.Path(saved['path']).is_relative_to(root/'recovery') or image.get('sourceUnchanged') is not True
            or image.get('noOpeners') is not True or image.get('bytes') != saved['bytes']
            or image.get('sourceSha256') != image.get('backupSha256') or image.get('backupSha256') != saved['sha256']
            or (current_witness is None and cycle.get('guestBootId') != guest)):
        raise ValueError('latest cold stopped-image/current guest boot scope differs')
    if current_rollback is not None:
        from peer_profile import restored_rollback_witness
        checked=restored_rollback_witness(current_rollback['rollback']['path'],current_rollback['rollback']['sha256'],profile)
        if checked!=current_rollback:raise ValueError('current rollback preparation witness changed')
        guest,boot_pin=checked['guestBootId'],checked['bootRaw']
    return dict(guestBootId=guest, bootRaw=boot_pin, configBackup=config, stoppedImageBackup=saved,
        manualRecoveryGuestBootId=manual_guest,manualRecoveryBootRaw=manual_boot_pin,currentColdWitness=current_witness,
        **({'currentRollbackWitness':current_rollback} if current_rollback is not None else {}),
        manualRecovery=manual_pin, baselineForwarding=forward_pin, coldProof=cold_pin,
        coldComplete=cold.get('complete'), coldRestored=cold.get('restored'),
        imageScope='historical verified image while QEMU stopped before this guest boot; running image not hashed or overwritten',
        workloadScope='root validated closed mapping/kernel/2000-flow report references; no fresh workload acceptance here')


def cold_traffic_contract(cold):
    """Absence is historical preparation scope; malformed presence is terminal."""
    if 'trafficClosureVersion' in cold:
        if type(cold['trafficClosureVersion']) is not int or cold['trafficClosureVersion'] != 1:
            raise ValueError('cold after-flow contract version differs')
        return True
    if any(isinstance(child,dict) and any(key in child for key in ('stickyRaw','bootRaw','forwardingProof'))
           for child in cold.get('children',[])):
        raise ValueError('cold after-flow contract is partial/unversioned')
    return False


def cold_closing_response(cold,pin,label,record):
    directory=pathlib.Path(pin['path']).parent
    runs=cold.get('runs')
    if not isinstance(runs,list) or len(runs)>4096:raise ValueError('cold closing run table unread')
    rows=[row for row in runs if isinstance(row,dict) and row.get('label')==label]
    if len(rows)!=1:raise ValueError('cold closing raw missing/ambiguous')
    row=rows[0];name=row.get('file','')
    if row.get('exit')!=0 or not re.fullmatch(r'[0-9]{4}-'+re.escape(label),name):
        raise ValueError('cold closing raw unread')
    body,actual=read_file(directory/(name+'.stdout'),WORKLOAD_BYTES)
    stderr,err_pin=read_file(directory/(name+'.stderr'),WORKLOAD_BYTES)
    if (not isinstance(record,dict) or set(record)!={'path','sha256'} or not body.strip() or stderr
            or {key:actual[key] for key in ('path','sha256')}!=record or actual['sha256']!=row.get('stdoutSha256')
            or err_pin['sha256']!=row.get('stderrSha256')):
        raise ValueError('cold closing raw pin/hash/stderr differs')
    return body


def cold_traffic_phase(cold,pin,label,context):
    """Consume only actual versioned after-state, persisted choices and flows."""
    from cold_boot import traffic_proof,forwarding_proof
    directory=pathlib.Path(pin['path']).parent
    children=cold.get('children')
    if not isinstance(children,list) or len(children)>8:raise ValueError('cold traffic children unread')
    matches=[row for row in children if isinstance(row,dict) and row.get('label')==label]
    if len(matches)!=1:raise ValueError('cold traffic phase missing/ambiguous')
    child=matches[0];states=[]
    for key,suffix in (('readyState','-ready-state.json'),('state','-after-flows-state.json')):
        record=child.get(key)
        if (not isinstance(record,dict) or set(record)!={'path','sha256'}
                or record['path']!=str(directory/(label+suffix))):
            raise ValueError('cold traffic state pin/path differs')
        value,_=pinned_workload_json(record['path'],record['sha256']);state_context(value,context);states.append(value)
    ready,after=states
    raw_state,_=closed_cold_state(cold,pin,label+'-after-flows')
    if any(raw_state[key]!=after[key] for key in ('snapshot','inventory')):
        raise ValueError('cold traffic after state differs from retained raw reads')
    proof=traffic_proof(ready,after,mapping_policy=context)
    if proof!=child.get('trafficProof'):raise ValueError('cold traffic proof differs from actual states')
    if context['mode']=='configured' and (child.get('mappingPolicy')!=context
            or child.get('mappingPolicyWitness')!=after.get('mappingPolicyWitness')):
        raise ValueError('cold traffic sealed policy differs')
    saved=decode(cold_closing_response(cold,pin,label+'-sticky-after-flows',child.get('stickyRaw')))
    sticky=sticky_proof(saved,after['inventory'])
    if sticky!=child.get('stickyProof'):raise ValueError('cold traffic persisted choices proof differs')
    boot=cold_closing_response(cold,pin,label+'-closing-boot',child.get('bootRaw')).decode().strip()
    if boot!=after['snapshot']['boot'].strip():raise ValueError('cold traffic closing boot differs')
    forwarding=_cold_forward_witness(cold,pin,label,boot)
    raw=decode(read_file(forwarding['path'],WORKLOAD_BYTES)[0]);wire_pin=raw.get('dhcpEvidence',{})
    if (not isinstance(wire_pin,dict) or set(wire_pin)!={'path','sha256'}):
        raise ValueError('cold traffic current ACK pin unread')
    wire,actual_wire=pinned_workload_json(wire_pin['path'],wire_pin['sha256'])
    if {key:actual_wire[key] for key in ('path','sha256')}!=wire_pin:
        raise ValueError('cold traffic current ACK pin differs')
    workload_inputs(after,wire)
    if forwarding_proof(raw,ready,wire_pin)!=child.get('forwardingProof'):
        raise ValueError('cold traffic source/token proof differs')
    for record in (child['readyState'],child['state'],child['stickyRaw'],child['bootRaw'],forwarding,wire_pin):
        actual=read_file(record['path'],WORKLOAD_BYTES)[1]
        if (actual if set(record)!={'path','sha256'} else {key:actual[key] for key in ('path','sha256')})!=record:
            raise ValueError('cold traffic closing input changed')
    return after,child,forwarding,wire_pin


def cold_traffic_witness(cold,pin,context,*,completed):
    from cold_boot import completed as cold_completed,restored_proof
    context=validate_context(context)
    if not cold_traffic_contract(cold):raise ValueError('new cold traffic contract required')
    previous,initial,_,initial_wire=cold_traffic_phase(cold,pin,'forwarding-before',context)
    if cold.get('initialState')!=initial['state']:raise ValueError('cold initial after-flow pin differs')
    if cold.get('wireSha256')!=initial_wire['sha256']:raise ValueError('cold initial ACK source pin differs')
    if context['mode']=='configured' and (cold.get('mappingPolicy')!=context
            or cold.get('mappingPolicyWitness')!=previous.get('mappingPolicyWitness')):
        raise ValueError('cold initial sealed policy differs')
    def final_state(record,name,expected):
        if (not isinstance(record,dict) or set(record)!={'path','sha256'}
                or record['path']!=str(pathlib.Path(pin['path']).parent/name)):
            raise ValueError('cold final after-flow pin/path differs')
        value,_=pinned_workload_json(record['path'],record['sha256'])
        if value!=expected:raise ValueError('cold final state differs from actual traffic closure')
    if completed:
        if not cold_completed(cold):raise ValueError('cold versioned completion is incomplete')
        for number,row in enumerate(cold['cycles'],1):
            label='forwarding-cycle-'+str(number)
            after,child,forwarding,wire=cold_traffic_phase(cold,pin,label,context)
            proof=restored_proof(previous,after,mapping_policy=context)
            if row.get('cycle')!=number or row.get('proof')!=proof or row.get('guestBootId')!=proof['guestBootId']:
                raise ValueError('cold final outage proof/boot differs')
            if row.get('wireProof')!=wire:raise ValueError('cold cycle current ACK pin differs')
            final_state(row.get('finalState'),'cycle-'+str(number)+'-final-state.json',after)
            previous=after
    else:
        label='forwarding-recovered'
        after,child,forwarding,wire=cold_traffic_phase(cold,pin,label,context)
        proof=restored_proof(previous,after,mapping_policy=context)
        if cold.get('recoveryProof')!=proof:raise ValueError('cold recovered after-flow proof differs')
        if cold.get('recoveryWireProof')!=wire:raise ValueError('cold recovered current ACK pin differs')
        final_state(cold.get('recoveryState'),'recovery-final-state.json',after)
    boot_pin=read_file(child['bootRaw']['path'],1024)[1]
    if {key:boot_pin[key] for key in ('path','sha256')}!=child['bootRaw']:
        raise ValueError('cold traffic final boot input changed')
    return dict(guestBootId=proof['guestBootId'],bootRaw=boot_pin,strictProof=proof,
        forwardingRaw=forwarding,forwardingLabel=label,wireProof=wire,readyState=child['readyState'],
        state=child['state'],trafficProof=child['trafficProof'],stickyProof=child['stickyProof'],
        afterFlowsVerified=True,trafficClosureVersion=1,
        **(dict(mappingPolicy=context) if context['mode']=='configured' else {}),
        qualification=('pinned current cold after-flow state/sticky/source-token closure; preparation scope only'
                       if completed else 'failed cold remains failed; independently restored current after-flow closure; preparation scope only'))


def configured_cold_phase(cold,pin,label,context):
    """Rebuild a sealed current phase, without permitting any traffic remap."""
    directory=pathlib.Path(pin['path']).parent
    children=cold.get('children')
    if not isinstance(children,list) or len(children)>8:raise ValueError('bounded configured cold children unread')
    matches=[row for row in children if isinstance(row,dict) and row.get('label')==label]
    if len(matches)!=1:raise ValueError('configured cold phase missing or ambiguous')
    child=matches[0]
    if child.get('mappingPolicy')!=context:raise ValueError('configured cold phase context differs')
    states=[]
    for key,suffix in (('readyState','-ready-state.json'),('state','-after-flows-state.json')):
        record=child.get(key)
        if (not isinstance(record,dict) or set(record)!={'path','sha256'}
                or record['path']!=str(directory/(label+suffix))):
            raise ValueError('configured cold phase state pin/path differs')
        value,_=pinned_workload_json(record['path'],record['sha256']);state_context(value,context);states.append(value)
    ready,after=states
    from cold_boot import traffic_proof
    proof=traffic_proof(ready,after,mapping_policy=context)
    if child.get('trafficProof')!=proof or child.get('mappingPolicyWitness')!=after['mappingPolicyWitness']:
        raise ValueError('configured cold traffic proof differs from pinned states')
    guest=after['snapshot']['boot'].strip()
    forwarding=cold_forward_witness(cold,pin,label,guest)
    raw=decode(read_file(forwarding['path'],WORKLOAD_BYTES)[0])
    key=lambda row:tuple(row[field] for field in ('ip','mac','wan','wanIp','table'))
    if sorted(map(key,raw['selected']))!=sorted(map(key,ready['inventory']['assignments'])):
        raise ValueError('configured cold selected mapping differs from frozen ready state')
    return ready,after,forwarding,child


def configured_cold_witness(cold,pin,context,*,completed):
    context=validate_context(context)
    if context['mode']!='configured' or cold.get('mappingPolicy')!=context:
        raise ValueError('configured cold closure lacks exact same-process context')
    _,previous,_,initial=configured_cold_phase(cold,pin,'forwarding-before',context)
    if cold.get('initialState')!=initial['state'] or cold.get('mappingPolicyWitness')!=previous['mappingPolicyWitness']:
        raise ValueError('configured cold initial state/policy witness differs')
    from cold_boot import restored_proof
    def final_state(record,name,expected):
        if (not isinstance(record,dict) or set(record)!={'path','sha256'}
                or record['path']!=str(pathlib.Path(pin['path']).parent/name)):
            raise ValueError('configured cold final state pin/path differs')
        value,_=pinned_workload_json(record['path'],record['sha256'])
        if value!=expected:raise ValueError('configured cold final state differs from traffic closure')
    if completed:
        cycles=cold.get('cycles')
        if (not isinstance(cycles,list) or not 1<=len(cycles)<=3 or cold.get('requestedCycles')!=len(cycles)
                or cold.get('complete') is not True or cold.get('error') or cold.get('recoveryError')):
            raise ValueError('configured cold complete cycle scope differs')
        for number,row in enumerate(cycles,1):
            if not isinstance(row,dict) or row.get('cycle')!=number or row.get('complete') is not True:
                raise ValueError('configured cold cycle is incomplete')
            label='forwarding-cycle-'+str(number)
            ready,after,forwarding,child=configured_cold_phase(cold,pin,label,context)
            proof=restored_proof(previous,after,mapping_policy=context)
            if row.get('proof')!=proof or row.get('guestBootId')!=proof['guestBootId']:
                raise ValueError('configured cold outage/final state differs')
            final_state(row.get('finalState'),'cycle-'+str(number)+'-final-state.json',after)
            previous=after
    else:
        label='forwarding-recovered'
        ready,after,forwarding,child=configured_cold_phase(cold,pin,label,context)
        proof=restored_proof(previous,after,mapping_policy=context)
        if cold.get('recoveryProof')!=proof:
            raise ValueError('configured cold restored state/outage proof differs')
        final_state(cold.get('recoveryState'),'recovery-final-state.json',after)
    guest=proof['guestBootId'];runs=cold.get('runs')
    if not isinstance(runs,list) or len(runs)>4096:raise ValueError('configured cold raw boot table unread')
    prefix=(r'cycle-'+str(len(cycles))+r'-restored' if completed else 'recovery-state')
    rows=[row for row in runs if isinstance(row,dict) and re.fullmatch(prefix+r'-[0-9]+-boot',row.get('label',''))]
    if not rows:raise ValueError('configured cold current raw boot missing')
    row=rows[-1];name=row.get('file','')
    if row.get('exit')!=0 or not re.fullmatch(r'[0-9]{4}-'+re.escape(row['label']),name):
        raise ValueError('configured cold current raw boot unread')
    raw,boot_pin=read_file(pathlib.Path(pin['path']).parent/(name+'.stdout'),1024)
    if raw.decode().strip()!=guest or sha_bytes(raw)!=row.get('stdoutSha256'):
        raise ValueError('configured cold current raw boot differs')
    return dict(guestBootId=guest,bootRaw=boot_pin,strictProof=proof,forwardingRaw=forwarding,
        forwardingLabel=label,mappingPolicy=context,
        qualification=('pinned CLOSED configured outage and fixed current traffic witness; own guard verifies current boot'
                       if completed else 'failed cold remains failed; pinned independently restored configured outage and fixed current traffic witness'))


def completed_cold_witness(cold,pin,*,mapping_policy_context=None):
    """Reference the latest closed strict recovery/forwarding; never create a new verdict."""
    if cold_traffic_contract(cold):
        return cold_traffic_witness(cold,pin,mapping_policy_context or strict_context(),completed=True)
    if mapping_policy_context is not None:
        return dict(configured_cold_witness(cold,pin,mapping_policy_context,completed=True),afterFlowsVerified=False)
    cycles = cold['cycles'];last = cycles[-1];number = last.get('cycle');guest = last.get('guestBootId','')
    if (type(number) is not int or number != len(cycles) or cold.get('requestedCycles') != number
            or any(row.get('complete') is not True for row in cycles) or cold.get('error') or cold.get('recoveryError')
            or not re.fullmatch(BOOT_PATTERN,guest)):
        raise ValueError('completed cold current-cycle identity differs')
    proof = last.get('proof',{});kernel = proof.get('kernelProof',{})
    if (proof.get('guestBootId') != guest
            or proof.get('stableFields') != ['config','packages','firmware','module','luci','native','networkInit','nft','publishers']
            or kernel.get('wanCount') != 500 or kernel.get('lanCount') != 1000
            or kernel.get('movedClients') != [] or kernel.get('remapAllowed') is not False
            or any(kernel.get(k) is not True for k in ('clientIdentitiesUnchanged','foreignRuleOrderUnchanged',
                'unrelatedRoutesUnchanged','nonPppLinksUnchanged'))):
        raise ValueError('completed cold lacks exact latest strict kernel/baseline proof')
    runs = cold.get('runs');pattern = r'cycle-'+str(number)+r'-restored-[0-9]+-boot'
    if not isinstance(runs,list) or len(runs)>4096:raise ValueError('cold boot run table unread')
    boots = [row for row in runs if isinstance(row,dict) and re.fullmatch(pattern,row.get('label',''))]
    if not boots:raise ValueError('latest strict cold boot raw reference missing')
    row = boots[-1];file = row.get('file','')
    if row.get('exit') != 0 or not re.fullmatch(r'[0-9]{4}-'+pattern,file):raise ValueError('cold boot raw identity unread')
    raw,boot_pin = read_file(pathlib.Path(pin['path']).parent/(file+'.stdout'),1024)
    if raw.decode().strip()!=guest or sha_bytes(raw)!=row.get('stdoutSha256'):raise ValueError('latest cold boot raw hash/value differs')
    forward_pin=cold_forward_witness(cold,pin,'forwarding-cycle-'+str(number),guest)
    return dict(guestBootId=guest,bootRaw=boot_pin,latestCycle=number,strictProof=proof,afterFlowsVerified=False,
        forwardingRaw=forward_pin,forwardingLabel='forwarding-cycle-'+str(number),
        qualification='pinned CLOSED strict recovery and 2000-flow witness; own prepare verifies current boot via console')


def cold_forward_witness(cold,pin,label,guest):
    # The qualification loader also calls this shared consumer. New fields
    # must be checked there; historical absence keeps its original scope.
    if cold_traffic_contract(cold):
        context=validate_context(cold['mappingPolicy']) if 'mappingPolicy' in cold else strict_context()
        after,_,forwarding,_=cold_traffic_phase(cold,pin,label,context)
        if after['snapshot']['boot'].strip()!=guest:raise ValueError('cold traffic expected boot differs')
        return forwarding
    return _cold_forward_witness(cold,pin,label,guest)


def _cold_forward_witness(cold,pin,label,guest):
    children = cold.get('children')
    if not isinstance(children,list) or len(children)>8:raise ValueError('bounded cold forwarding table unread')
    matches = [row for row in children if isinstance(row,dict) and row.get('label')==label]
    if len(matches)!=1:raise ValueError('latest cold forwarding witness missing/ambiguous')
    child = matches[0];plan = child.get('plan',{})
    if (child.get('complete') is not True or child.get('exit')!=0 or plan.get('case')!='forwarding'
            or plan.get('requestedLoad')!=dict(wanInterfaces=500,lanClientIps=1000)
            or plan.get('target',{}).get('name')!='bm-scale-s500'):
        raise ValueError('latest cold forwarding witness incomplete/wrong scope')
    raw,forward_pin = pinned_json(pathlib.Path(pin['path']).parent/label/'raw.json',child.get('rawSha256'))
    if (raw.get('complete') is not True or raw.get('vm')!='bm-scale-s500' or raw.get('ssh')!='127.0.0.1:2222'
            or raw.get('guestBootId')!=guest or raw.get('clients')!=1000 or raw.get('errors')!=[]
            or not isinstance(raw.get('results'),list) or len(raw['results'])!=1000
            or any(not isinstance(row,dict) or row.get('exit')!=0 for row in raw['results'])
            or not isinstance(raw.get('observed'),list) or len(raw['observed'])!=2000
            or not isinstance(raw.get('selected'),list) or len(raw['selected'])!=1000):
        raise ValueError('latest cold forwarding raw is unread/incomplete/wrong guest boot')
    return forward_pin


def closed_cold_state(cold,pin,prefix):
    """Reconstruct the proof fields from raw hashes sealed by the closed report."""
    directory=pathlib.Path(pin['path']).parent;runs=cold.get('runs')
    if not isinstance(runs,list) or len(runs)>4096:raise ValueError('cold raw run table unread')
    def raw(label):
        matches=[row for row in runs if isinstance(row,dict) and row.get('label')==label]
        if len(matches)!=1:raise ValueError('cold state raw reference missing/ambiguous: '+label)
        row=matches[0];name=row.get('file','')
        if row.get('exit')!=0 or not re.fullmatch(r'[0-9]{4}-'+re.escape(label),name):raise ValueError('cold state raw unread')
        body,record=read_file(directory/(name+'.stdout'),WORKLOAD_BYTES)
        if record['sha256']!=row.get('stdoutSha256'):raise ValueError('cold state raw checksum differs')
        return body,record
    snapshot={key:raw(prefix+'-'+key)[0].decode() for key in SNAPSHOTS}
    inventory={}
    for field,count in (('sessions',500),('assignments',1000)):
        rows=[]
        while len(rows)<count:
            body,_=raw(prefix+'-'+field+'-'+str(len(rows)))
            page,_=PAGE(decode(body),field,len(rows),500,count,field=='sessions');rows.extend(page)
        inventory[field]=rows
    reference_inventory(inventory)
    return dict(snapshot=snapshot,inventory=inventory),raw(prefix+'-boot')[1]


def restored_cold_witness(cold,pin,*,mapping_policy_context=None):
    if (cold.get('complete') is not False or cold.get('restored') is not True or not cold.get('error')
            or any(cold.get(k) for k in ('recoveryError','watchdogError','watchdogRecoveryPending','provenanceError'))):
        raise ValueError('closed failed cold needs independently successful restoration')
    if cold_traffic_contract(cold):
        return cold_traffic_witness(cold,pin,mapping_policy_context or strict_context(),completed=False)
    if mapping_policy_context is not None:
        return dict(configured_cold_witness(cold,pin,mapping_policy_context,completed=False),afterFlowsVerified=False)
    runs=cold.get('runs',[])
    def latest(pattern):
        labels=[row['label'] for row in runs if isinstance(row,dict) and re.fullmatch(pattern,row.get('label','')) and row.get('exit')==0]
        if not labels:raise ValueError('restored cold state raw witness missing')
        return labels[-1].removesuffix('-boot')
    before,_=closed_cold_state(cold,pin,latest(r'initial-[0-9]+-boot'))
    after,boot_pin=closed_cold_state(cold,pin,latest(r'recovery-state-[0-9]+-boot'))
    from cold_boot import restored_proof
    proof=restored_proof(before,after);guest=proof['guestBootId']
    forwarding=cold_forward_witness(cold,pin,'forwarding-recovered',guest)
    wire,path_pin=pinned_workload_json(pathlib.Path(pin['path']).parent/'recovery-dhcp.json',
        decode(read_file(forwarding['path'],WORKLOAD_BYTES)[0]).get('dhcpEvidence',{}).get('sha256'))
    if decode(read_file(forwarding['path'],WORKLOAD_BYTES)[0]).get('dhcpEvidence',{}).get('path')!=path_pin['path']:
        raise ValueError('restored cold forwarding ACK path differs')
    workload_inputs(after,wire)
    return dict(guestBootId=guest,bootRaw=boot_pin,strictProof=proof,forwardingRaw=forwarding,wireProof=path_pin,afterFlowsVerified=False,
        qualification='failed cold remains failed; CLOSED independently restored strict kernel/mapping/2000-flow evidence; own prepare verifies current boot')


def restored_peer_identity(current, recorded):
    """Exact owned generation, permitting only daemon reparenting after closure."""
    if current == recorded:return True
    return (isinstance(current,dict) and isinstance(recorded,dict)
        and current.get('parent')==1 and isinstance(recorded.get('parent'),int) and recorded['parent']>1
        and {k:v for k,v in current.items() if k!='parent'}=={k:v for k,v in recorded.items() if k!='parent'})


def sha_bytes(body):return hashlib.sha256(body).hexdigest()


def loaded_module(peer, module, reader, label):
    body = reader.proc_read(label,pathlib.Path('/proc')/str(peer['pid'])/'maps')
    record = file_record(module,MAX_MODULE); found = []; loaded = {}
    build_root = pathlib.Path(module).parents[3]
    for line in body.decode().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and fields[5].startswith(str(build_root)+'/'):
            if fields[5].endswith(' (deleted)'): raise ValueError('deleted loaded peer build file')
            path = pathlib.Path(fields[5]); pin = loaded.get(str(path))
            if pin is None:
                if len(loaded) >= MAX_ENTRIES: raise ValueError('loaded peer module table exceeds bound')
                pin = file_record(path);loaded[str(path)] = pin
            if (fields[4] != str(pin['inode'])
                    or fields[3].lower() != '%02x:%02x'%(os.major(pin['device']),os.minor(pin['device']))):
                raise ValueError('loaded peer build inode/device differs')
        if len(fields) == 6 and fields[5] == str(module):
            if fields[4] != str(record['inode']) or fields[3].lower() != '%02x:%02x'%(os.major(record['device']),os.minor(record['device'])):
                raise ValueError('loaded PPPoE module inode/device differs')
            found.append(fields[:5])
        if len(fields) == 6 and fields[5] == str(module)+' (deleted)': raise ValueError('deleted loaded PPPoE module')
    if not found: raise ValueError('owned peer has not mapped the exact PPPoE module')
    return dict(file=record,mappings=found,loadedBuildFiles=loaded,rawSha256=hashlib.sha256(body).hexdigest())


def peer_capture(root): return PeerSessionCapture(root/'recovery/unused-peer-capture',root/'work')


def current_original_boot(vm, label):
    """Retain successful bounded SSH bytes; no historical-boot adoption."""
    paths=vm.evidence_paths(label)
    body=vm.read(label,'cat /proc/sys/kernel/random/boot_id')
    actual,pin=read_file(paths['stdout'],1024)
    stderr,err_pin=read_file(paths['stderr'],1024)
    if (not isinstance(body,bytes) or actual!=body or stderr
            or not re.fullmatch(BOOT_PATTERN.encode()+b'\n',body)):
        raise ValueError('current original SSH boot unread/noncanonical')
    return body.decode('ascii').rstrip('\n'),pin,err_pin


def prepare_report(profile, profile_pin, build, build_pin, recovery, vm, reader, *, unit_cache=None,
                   mapping_policy='strict', current_original_readiness=False):
    if type(current_original_readiness) is not bool or (current_original_readiness and (
            unit_cache is None or mapping_policy!='strict' or recovery.get('currentRollbackWitness') is not None)):
        raise ValueError('explicit strict original config preparation required')
    root = scale_profile(profile); before = host_identity(); descriptor = vm_boot.capture(root)
    capture = peer_capture(root); peer = capture.identity(full=True)
    if peer['bootId'] != before['bootId']: raise ValueError('peer host boot differs')
    files = check_build_tree(build,build['binaries']['original']['sha256'])
    read_configured_listeners(root/'work/accel-ppp.conf')
    mapped = loaded_module(peer,root/'work/accel-ppp/build'/MODULE,reader,'prepare-maps')
    current=recovery.get('currentRollbackWitness')
    if current is not None:
        from peer_profile import restored_rollback_witness
        checked=restored_rollback_witness(current['rollback']['path'],current['rollback']['sha256'],profile)
        if (checked!=current or before!=current['hostIdentity'] or descriptor!=current['vmIdentity']
                or not restored_peer_identity(peer,current['peerIdentity']) or not same_object(mapped['file'],current['moduleRecord'])
                or not same_object(file_record(root/'work/accel-ppp.conf',MAX_CONFIG),current['configRecord'])):
            raise ValueError('fresh preparation host/QEMU/peer/config/module differs from restored rollback')
    if unit_cache is not None and mapped['file']['sha256']!=build['binaries']['original']['sha256']:
        raise ValueError('preparation requires running original PPPoE module')
    mode=CONFIG_TRIAL if unit_cache is not None else MODULE_TRIAL
    config=None
    if unit_cache is not None:
        body,_=read_file(root/'work/accel-ppp.conf',MAX_CONFIG)
        _,config=unit_cache_config(body)
        if config!=unit_cache:raise ValueError('current original config differs from pinned config plan')
        config=dict(plan=config,original=file_record(root/'work/accel-ppp.conf',MAX_CONFIG))
    effective_recovery=recovery;current_original=None
    if current_original_readiness:
        from peer_profile import ORIGINAL_CONFIG,MANAGED_CONFIG,ORIGINAL_MODULE
        if (config is None or recovery.get('currentRollbackWitness') is not None
                or config['plan']['originalSha256']!=ORIGINAL_CONFIG
                or config['plan']['candidateSha256']!=MANAGED_CONFIG
                or config['original']['sha256']!=ORIGINAL_CONFIG
                or peer.get('configSha256')!=ORIGINAL_CONFIG
                or mapped['file']['sha256']!=ORIGINAL_MODULE
                or build['binaries']['original']['sha256']!=ORIGINAL_MODULE):
            raise ValueError('current original readiness requires the exact original config/module')
        for key,maximum in (('configBackup',MAX_FILE),('stoppedImageBackup',MAX_IMAGE)):
            if bounded_hash(recovery[key]['path'],maximum)!=recovery[key]:
                raise ValueError('current original readiness backup changed')
        if vm_boot.image_openers(recovery['stoppedImageBackup']['path']):
            raise ValueError('current original readiness stopped backup has openers')
        guest,boot_pin,boot_stderr=current_original_boot(vm,'peer-current-original-opening-boot')
        effective_recovery=dict(recovery,guestBootId=guest,bootRaw=boot_pin,
            historicalPreparationGuestBootId=recovery['guestBootId'],historicalPreparationBootRaw=recovery['bootRaw'])
        current_original=dict(schema=1,case='current-original-peer-boot-witness',
            guestBootId=guest,openingBoot=boot_pin,openingStderr=boot_stderr,
            hostIdentity=before,vmIdentity=descriptor,peerIdentity=peer,
            configRecord=config['original'],moduleRecord=mapped['file'],
            configBackup=recovery['configBackup'],stoppedImageBackup=recovery['stoppedImageBackup'],
            acceptance=False,coldAccepted=False,rollbackProved=False,workloadVerified=False,
            fullWorkloadRequiredBeforeExchange=True,
            scope='fresh ordinary original-peer boot/physical readiness only; historical cold proofs remain dated')
    vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+effective_recovery['guestBootId'],'peer-prepare-console')
    policy_witness=None
    if mapping_policy=='configured':
        config_before=vm.read('mapping-config-before',SNAPSHOTS['config'])
        info_raw=vm.read('mapping-info','ubus -t 10 call bm.wanbind info {}')
        manual_raw=vm.read('mapping-manual-bindings',MANUAL_BINDINGS_COMMAND)
        config_after=vm.read('mapping-config-after',SNAPSHOTS['config'])
        policy_witness=capture_witness(info_raw,manual_raw,config_before,config_after)
    elif mapping_policy!='strict':raise ValueError('unknown preparation mapping policy')
    if host_identity() != before or vm_boot.capture(root) != descriptor or capture.identity(full=True) != peer:
        raise ValueError('host/VM/peer identity changed during preparation')
    if config is not None and not same_object(file_record(root/'work/accel-ppp.conf',MAX_CONFIG),config['original']):
        raise ValueError('original config changed during preparation')
    if current_original is not None:
        if not same_object(file_record(root/'work/accel-ppp/build'/MODULE,MAX_MODULE),mapped['file']):
            raise ValueError('current original readiness module changed')
        for key,maximum in (('configBackup',MAX_FILE),('stoppedImageBackup',MAX_IMAGE)):
            if bounded_hash(recovery[key]['path'],maximum)!=recovery[key]:
                raise ValueError('current original readiness backup changed')
        if vm_boot.image_openers(recovery['stoppedImageBackup']['path']):
            raise ValueError('current original readiness stopped backup has openers')
        guest,boot_pin,boot_stderr=current_original_boot(vm,'peer-current-original-closing-boot')
        if guest!=current_original['guestBootId']:
            raise ValueError('current original readiness closing guest boot differs')
        if (host_identity()!=before or vm_boot.capture(root)!=descriptor or capture.identity(full=True)!=peer
                or not same_object(file_record(root/'work/accel-ppp.conf',MAX_CONFIG),config['original'])
                or not same_object(file_record(root/'work/accel-ppp/build'/MODULE,MAX_MODULE),mapped['file'])):
            raise ValueError('current original readiness closing identity/config/module changed')
        current_original.update(closingBoot=boot_pin,closingStderr=boot_stderr,consoleVerified=True,complete=True)
    value=dict(schema=1,case=trial_case(mode,'recovery-prerequisites'),trialMode=mode,configTrial=config,complete=True,acceptance=False,
        target='bm-scale-s500',ssh='127.0.0.1:2222',profileSha256=profile_pin['sha256'],
        buildProof=build_pin,hostIdentity=before,vmIdentity=descriptor,peerIdentity=peer,
        mappedModule=mapped,originalBuildFiles=files,consoleVerified=True,**effective_recovery)
    if current_original is not None:value['currentOriginalReadinessWitness']=current_original
    if policy_witness is not None:value.update(mappingPolicy=validate_witness(policy_witness),mappingPolicyWitness=policy_witness)
    return value


def exchange_at(directory_fd, left, right):
    libc = ctypes.CDLL(None,use_errno=True); call = getattr(libc,'renameat2',None)
    if call is None: raise ValueError('atomic renameat2 exchange unavailable; no replacement fallback')
    call.argtypes = [ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    call.restype = ctypes.c_int
    if call(directory_fd,os.fsencode(left),directory_fd,os.fsencode(right),2) != 0:
        value = ctypes.get_errno(); raise OSError(value,os.strerror(value))
    os.fsync(directory_fd)


def rename_noreplace(directory_fd, name, destination):
    destination = path_no_links(destination)
    other = os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        libc = ctypes.CDLL(None,use_errno=True); call = getattr(libc,'renameat2',None)
        if call is None: raise ValueError('atomic renameat2 required; no clobber fallback')
        call.argtypes = [ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        call.restype = ctypes.c_int
        if call(directory_fd,os.fsencode(name),other,os.fsencode(destination.name),1) != 0:
            value = ctypes.get_errno(); raise OSError(value,os.strerror(value))
        os.fsync(directory_fd); os.fsync(other)
    finally: os.close(other)


def create_copy(source, destination, attributes):
    body,_ = read_file(source,MAX_MODULE); destination = path_no_links(destination)
    with os.fdopen(os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600),'wb') as stream:
        os.fchmod(stream.fileno(),attributes['mode']);os.fchown(stream.fileno(),attributes['uid'],attributes['gid'])
        stream.write(body);stream.flush();os.fsync(stream.fileno())
    result = file_record(destination,MAX_MODULE)
    if result['sha256'] != hashlib.sha256(body).hexdigest(): raise ValueError('staged module copy differs')
    return result


def pidfd_stop(expected, capture, event, *, seconds=STOP_SECONDS):
    if not hasattr(os,'pidfd_open') or not hasattr(signal,'pidfd_send_signal'):
        raise ValueError('pidfd signal API required; no PID-only fallback')
    if capture.identity(full=True) != expected: raise ValueError('peer identity changed before stop')
    descriptor = os.pidfd_open(expected['pid'],0)
    try:
        if capture.identity(full=True) != expected: raise ValueError('peer identity changed after pidfd open')
        event(dict(state='stop-intent',peer=expected,signal='SIGTERM'))
        signal.pidfd_send_signal(descriptor,signal.SIGTERM)
        ready,_,_ = select.select([descriptor],[],[],seconds)
        if not ready: raise TimeoutError('owned peer did not exit within 45 seconds; no force signal')
        event(dict(state='peer-stopped',peer=expected))
    finally: os.close(descriptor)


def require_absent(argv, module):
    """No PID-file absence shortcut: refuse any matching process/map/listener."""
    count = total = 0; config = argv[3]; deadline = time.monotonic()+10
    for directory in pathlib.Path('/proc').iterdir():
        if not directory.name.isdigit(): continue
        count += 1
        if count > 65536 or time.monotonic() >= deadline: raise ValueError('process absence inventory exceeds bound/deadline')
        try:
            command = read_text(directory/'cmdline').rstrip('\0').split('\0')
            if command == argv or config in command: raise ValueError('peer process still present/unknown generation')
            maps = read_text(directory/'maps')
            total += len(maps.encode())
            if total > 32*1024**2: raise ValueError('process mapping inventory exceeds aggregate byte bound')
            if any(line.split(maxsplit=5)[-1] in (str(module),str(module)+' (deleted)') for line in maps.splitlines()):
                raise ValueError('peer module remains mapped by an unowned process')
        except (FileNotFoundError,ProcessLookupError): continue
    tcp = read_text('/proc/thread-self/net/tcp').splitlines()
    if not tcp or tcp[0].split()[:2] != ['sl','local_address']: raise ValueError('listener absence inventory unread')
    for line in tcp[1:]:
        fields = line.split()
        if len(fields) < 10: raise ValueError('listener absence row unread')
        if fields[1] == '0100007F:07D1' and fields[3] == '0A': raise ValueError('peer CLI listener remains present')


def cold_vm_chain(descriptor, events):
    """Only a durable, ordered exact-launch chain can authorize a new PID."""
    if not isinstance(events,list) or len(events)>MAX_EVENTS:raise ValueError('bounded VM chain required')
    current=descriptor['vmIdentity'];phase=None;cycle=0
    rows=[row for row in events if isinstance(row,dict) and row.get('state')=='cold-vm-transition']
    for row in rows:
        stage=row.get('stage');number=row.get('cycle');identity=row.get('identity')
        if stage=='pinned':
            if phase is not None or number!=cycle+1 or identity!=current:raise ValueError('cold VM pin chain differs')
            cycle=number;phase='pinned'
        elif stage in ('poweroff-intent','stopped','resume-intent'):
            previous={'poweroff-intent':'pinned','stopped':'poweroff-intent','resume-intent':'stopped'}[stage]
            if phase!=previous or number!=cycle or identity!=current:raise ValueError('cold VM transition order differs')
            phase=stage
        elif stage=='resumed':
            if (phase!='resume-intent' or number!=cycle or not isinstance(identity,dict)
                    or {k:v for k,v in identity.items() if k not in ('pid','startTime')} !=
                       {k:v for k,v in descriptor['vmIdentity'].items() if k not in ('pid','startTime')}
                    or type(identity.get('pid')) is not int or identity['pid']<=1
                    or type(identity.get('startTime')) is not int or identity['startTime']<=0
                    or (identity['pid'],identity['startTime'])==(current['pid'],current['startTime'])):
                raise ValueError('cold resumed VM identity differs')
            current=identity;phase=None
        else:raise ValueError('unknown cold VM transition')
    if cycle>descriptor.get('coldCycles',0):raise ValueError('cold VM cycle bound exceeded')
    return current,phase


def trial_vm_guard(descriptor,report,root):
    if not descriptor.get('coldCycles'):
        if vm_boot.capture(root)!=descriptor['vmIdentity']:raise ValueError('trial QEMU identity changed; recovery pending')
        return False
    current,phase=cold_vm_chain(descriptor,report.get('events',[]))
    vm_boot.validate(current)
    running=vm_boot.process(root) if (root/'work/qemu.pid').exists() else None
    if running is None:
        if phase not in ('stopped','resume-intent') or vm_boot.image_openers(root/'work/openwrt.img'):
            raise ValueError('cold VM absence is not durably proved; recovery pending')
        return True
    if vm_boot.capture(root)!=current:raise ValueError('unrecorded cold QEMU generation; recovery pending')
    return False


class Trial:
    """One original→candidate startup/readiness→original round trip."""
    def __init__(self, profile, descriptor, report, reader, save):
        self.profile,self.descriptor,self.report,self.reader,self.save = profile,descriptor,report,reader,save
        self.root = scale_profile(profile); self.module = pathlib.Path(descriptor['module'])
        self.capture = peer_capture(self.root); self.directory = self.swap_file.parent
        self.slot = pathlib.Path(descriptor['slot']['path'])
        self.fd = os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        row = os.fstat(self.fd); self.directory_identity = (row.st_dev,row.st_ino)
        self.counter = 0
        self.deadline = time.monotonic()+descriptor.get('maxSeconds',MAX_SECONDS)

    @property
    def config_mode(self):return trial_mode(getattr(self,'descriptor',{}))==CONFIG_TRIAL

    @property
    def swap_file(self):return pathlib.Path(self.descriptor['configPath']) if self.config_mode else self.module

    @property
    def record_key(self):return 'configRecord' if self.config_mode else 'moduleRecord'

    @property
    def swap_limit(self):return MAX_CONFIG if self.config_mode else MAX_MODULE

    @property
    def original_file(self):return self.descriptor['originalConfig'] if self.config_mode else self.descriptor['originalModule']

    @property
    def candidate_file(self):return self.descriptor['candidateConfig'] if self.config_mode else self.descriptor['candidateModule']

    def cold_transition(self,stage,cycle,identity):
        proposed=dict(state='cold-vm-transition',stage=stage,cycle=cycle,identity=identity)
        cold_vm_chain(self.descriptor,[*self.report.get('events',[]),proposed])
        if (host_identity()!=self.descriptor['hostIdentity'] or source_pins()!=self.descriptor['toolHashes']
                or self.capture.identity(full=True)!=self.report.get('activePeer')
                or not same_object(file_record(self.module,MAX_MODULE),self.report['moduleRecord'])):
            raise ValueError('cold callback host/source/peer/module changed')
        if self.config_mode and not same_object(file_record(self.swap_file,MAX_CONFIG),self.report['configRecord']):
            raise ValueError('cold callback trial config changed')
        vm_boot.validate(identity)
        if stage in ('pinned','poweroff-intent','resumed'):
            if vm_boot.capture(self.root)!=identity:raise ValueError('cold callback current QEMU differs')
        elif (vm_boot.process(self.root) if (self.root/'work/qemu.pid').exists() else None) is not None or vm_boot.image_openers(self.root/'work/openwrt.img'):
            raise ValueError('cold callback stopped VM proof differs')
        count=len(self.report.get('events',[]))
        try:self.event(proposed)
        except BaseException:
            del self.report['events'][count:]
            self.report['recoveryPending']=True
            raise

    def reconcile(self):
        """Recover only a recorded atomic operation's exact two inode identities."""
        events = self.report.get('events',[])
        if not isinstance(events,list) or len(events) > MAX_EVENTS: raise ValueError('trial journal table unread')
        last = events[-1] if events else {}
        if last.get('state') in ('stop-intent','peer-stopped') and self.report.get('activePeer'):
            peer = self.report['activePeer']
            if not controller_alive(peer['pid'],int(peer['start'])):
                require_absent(self.descriptor['peerArgv'],self.module)
                self.report['activePeer'] = None; self.event(dict(state='stop-reconciled',peer=peer))
        if last.get('state') == 'exchange-intent':
            live,slot = file_record(self.swap_file,self.swap_limit),file_record(self.slot,self.swap_limit)
            if same_object(live,last['staged']) and same_object(slot,last['before']):
                self.report.update({self.record_key:live,'slotRecord':slot})
                self.event(dict(state='exchange-reconciled',slot=slot,**{'config' if self.config_mode else 'module':live}))
            elif not (same_object(live,last['before']) and same_object(slot,last['staged'])):
                raise ValueError('interrupted exchange objects unknown; no adoption')
        elif last.get('state') == 'slot-retire-intent' and not self.slot.exists():
            kept = file_record(last['destination'],self.swap_limit)
            if not same_object(kept,last['before']): raise ValueError('interrupted retirement object unknown')
            self.report['slotRetired'] = kept; self.event(dict(state='slot-retirement-reconciled',record=kept))

    def event(self, row):
        events = self.report.setdefault('events',[])
        if len(events) >= MAX_EVENTS: raise ValueError('trial journal event bound reached')
        events.append(dict(atNs=time.time_ns(),elapsedSeconds=time.monotonic(),**row)); self.save()

    def guard(self):
        if time.monotonic() >= self.deadline: raise ValueError('bounded trial/recovery deadline reached')
        if host_identity() != self.descriptor['hostIdentity']:
            raise ValueError('trial host/QEMU identity changed; recovery pending')
        trial_vm_guard(self.descriptor,self.report,self.root)
        row = self.directory.stat()
        if (row.st_dev,row.st_ino) != self.directory_identity or self.directory.resolve() != self.directory:
            raise ValueError('module parent directory identity changed')
        if source_pins() != self.descriptor['toolHashes']: raise ValueError('trial frozen source changed')
        if not same_object(file_record(self.descriptor['backup']['path'],self.swap_limit),self.descriptor['backup']):
            raise ValueError('original trial file backup changed')
        for key in ('config','executable','cli'):
            if self.config_mode and key=='config':continue
            path = {'config':self.root/'work/accel-ppp.conf','executable':self.capture.identity_source.exe,'cli':self.capture.cli}[key]
            current = file_record(path)
            if not same_object(current,self.descriptor['fixedFiles'][key]): raise ValueError('peer '+key+' changed')
        retired = self.report.get('slotRetired')
        if retired:
            if self.slot.exists() or not same_object(file_record(retired['path'],self.swap_limit),retired):
                raise ValueError('retired slot/retained candidate changed')
        elif not same_object(file_record(self.slot,self.swap_limit),self.report['slotRecord']):
            raise ValueError('trial swap slot changed; no overwrite')
        current = file_record(self.swap_file,self.swap_limit)
        if not same_object(current,self.report[self.record_key]): raise ValueError('live trial file changed; no overwrite')
        module=file_record(self.module,MAX_MODULE) if self.config_mode else current
        if self.config_mode and (not same_object(module,self.report['moduleRecord'])
                or not same_object(module,self.descriptor['originalModule'])):
            raise ValueError('config trial original module changed')
        if self.config_mode and not same_object(file_record(self.descriptor['candidateConfig']['path'],MAX_CONFIG),self.descriptor['candidateConfig']):
            raise ValueError('retained candidate config changed')
        check_build_tree(self.descriptor['buildProofValue'],module['sha256'],allowed=() if retired or self.config_mode else (str(self.slot),))
        return current

    def exchange(self, wanted):
        before = self.guard(); displaced = self.report['slotRecord']
        if displaced['sha256'] != wanted: raise ValueError('wrong staged trial file for exchange')
        require_absent(self.descriptor['peerArgv'],self.module)
        self.event(dict(state='exchange-intent',before=before,staged=displaced))
        exchange_at(self.fd,self.slot.name,self.swap_file.name)
        after = file_record(self.swap_file,self.swap_limit); slot = file_record(self.slot,self.swap_limit)
        if not same_object(after,displaced) or not same_object(slot,before):
            # Keep both objects. Undo only our known candidate still occupies its slot.
            if (same_object(after,displaced) and same_object(file_record(self.swap_file,self.swap_limit),after)
                    and same_object(file_record(self.slot,self.swap_limit),slot)):
                exchange_at(self.fd,self.slot.name,self.swap_file.name)
                preserved = file_record(self.swap_file,self.swap_limit); retained = file_record(self.slot,self.swap_limit)
                self.event(dict(state='exchange-race-undone',preserved=preserved,retained=retained,
                    verified=same_object(preserved,slot) and same_object(retained,after)))
            else: self.event(dict(state='exchange-uncertain',slot=slot,**{'config' if self.config_mode else 'module':after}))
            raise ValueError('trial file exchange encountered a changed object; recovery pending')
        self.report.update({self.record_key:after,'slotRecord':slot})
        self.event(dict(state='config-exchanged' if self.config_mode else 'module-exchanged',slot=slot,
            **{'config' if self.config_mode else 'module':after}))

    def stop(self, identity):
        self.guard()
        pidfd_stop(identity,self.capture,self.event)
        self.report['activePeer'] = None; self.save()
        require_absent(self.descriptor['peerArgv'],self.module)

    def readiness(self, label):
        self.counter += 1; label = label+'-'+str(self.counter)
        self.guard(); peer = self.capture.identity(full=True)
        if self.report.get('activePeer') is not None and peer != self.report['activePeer']:
            raise ValueError('recorded peer generation replaced; no readiness adoption')
        mapped = loaded_module(peer,self.module,self.reader,label+'-maps')
        if mapped['file']['sha256'] != self.report['moduleRecord']['sha256']:
            raise ValueError('ready peer loaded another module')
        # Save a proven generation before subsequent CLI reads can fail.
        self.report['activePeer'] = peer; self.event(dict(state='owned-peer-identified',peer=peer,mapped=mapped))
        cli = list(self.capture.argv[:-2])
        live = listeners(self.reader.read(label+'-listeners',cli+['pppoe','interface','show'],256*1024).decode())
        if set(live) != LISTENERS or any(row['state'] != 'active' for row in live.values()):
            raise ValueError('exact 500 server listeners not ready')
        table = session_table(self.reader.read(label+'-sessions',self.capture.argv,256*1024))
        if self.capture.identity(full=True) != peer: raise ValueError('peer changed during readiness')
        self.event(dict(state='server-ready',peer=peer,sessionTable=table,listenerCount=500,
            trialMode=trial_mode(self.descriptor),configRecord=self.report.get('configRecord'),
            workloadVerified=False,acceptance=False))
        return peer

    def start(self, label):
        self.guard(); require_absent(self.descriptor['peerArgv'],self.module)
        pidfile = self.root/'work/accel-pppd.pid'
        if pidfile.exists():
            previous = self.report.get('lastStoppedPeer')
            if previous is None or not same_object(file_record(pidfile,1024),self.report.get('lastStoppedPidfile',{})):
                raise ValueError('foreign/stale pidfile cannot be retired')
            archive = pathlib.Path(self.descriptor['private'])/(label+'-stopped.pid')
            self.event(dict(state='pidfile-retire-intent',source=str(pidfile),destination=str(archive)))
            if archive.exists(): raise ValueError('pidfile retention destination exists')
            workfd = os.open(pidfile.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try: rename_noreplace(workfd,pidfile.name,archive)
            finally: os.close(workfd)
            kept = file_record(archive,1024)
            if not same_object(kept,self.report['lastStoppedPidfile']):
                raise ValueError('pidfile changed during retirement; preserved unknown object')
            self.event(dict(state='pidfile-retained',record=kept))
        self.event(dict(state='start-intent',argv=self.descriptor['peerArgv'],generation=label))
        self.reader.read(label+'-launcher',self.descriptor['peerArgv'],16*1024)
        deadline = time.monotonic()+START_SECONDS; last = None
        while time.monotonic() < deadline:
            try:
                return self.readiness(label)
            except (FileNotFoundError,ProcessLookupError) as error: last = error
            except ValueError as error:
                # Only missing startup state may settle; changed ownership is never waited away.
                if 'listener missing/ambiguous' in str(error):
                    # Retry only an empty socket inventory; ambiguity is an ownership failure.
                    lines = read_text('/proc/thread-self/net/tcp').splitlines()
                    if (not lines or lines[0].split()[:2] != ['sl','local_address']
                            or any(len(line.split()) < 10 for line in lines[1:])
                            or any(line.split()[1] == '0100007F:07D1' and line.split()[3] == '0A' for line in lines[1:])):
                        raise
                elif 'has not mapped' not in str(error): raise
                last = error
            time.sleep(.2)
        raise TimeoutError('peer startup/readiness incomplete; unknown generation may require inspection: '+str(last))

    def stop_active(self):
        peer = self.report.get('activePeer')
        if peer is None:
            require_absent(self.descriptor['peerArgv'],self.module)
            return
        self.report['lastStoppedPeer'] = peer
        self.report['lastStoppedPidfile'] = file_record(self.root/'work/accel-pppd.pid',1024)
        self.save(); self.stop(peer)

    def restore(self):
        if self.descriptor.get('verifyWorkload'):
            stop_saved_workload_child(self.report,self.descriptor);self.save()
        self.reconcile()
        self.guard(); original = self.original_file['sha256']
        current = self.report[self.record_key]['sha256']
        if current not in (original,self.candidate_file['sha256']):
            raise ValueError('unknown trial file contents; refusing rollback overwrite')
        if current != original:
            self.stop_active(); self.exchange(original); self.start('restored-original')
        elif self.report.get('activePeer') is None:
            require_absent(self.descriptor['peerArgv'],self.module); self.start('recovered-original')
        else:
            self.readiness('original-preserved')
        self.guard()
        if self.config_mode and not same_object(self.report['configRecord'],self.descriptor['originalConfig']):
            raise ValueError('original config inode/content/ownership not restored')
        self.retire_slot()
        self.report.update(originalFileRestored=True,originalServerReady=True,recoveryPending=False)
        if self.config_mode:self.report.update(originalConfigRestored=True,originalModuleUnchanged=True)
        self.event(dict(state='original-restored',trialMode=trial_mode(self.descriptor),
            originalConfig=self.report.get('configRecord'),acceptance=False,workloadVerified=False))
        if self.descriptor.get('coldCycles') and trial_vm_guard(self.descriptor,self.report,self.root):
            current,phase=cold_vm_chain(self.descriptor,self.report.get('events',[]))
            cycle=max(row['cycle'] for row in self.report['events'] if row.get('state')=='cold-vm-transition')
            if phase=='stopped':self.cold_transition('resume-intent',cycle,current)
            resumed=vm_boot.resume(current)
            if resumed.get('launched') is not True:raise ValueError('stopped cold rollback did not launch the pinned VM')
            self.cold_transition('resumed',cycle,vm_boot.capture(self.root))
            self.report['coldRollbackResume']=resumed;self.save()

    def retire_slot(self):
        if self.report.get('slotRetired'): return
        saved = file_record(self.slot,self.swap_limit)
        if not same_object(saved,self.report['slotRecord']): raise ValueError('slot changed before retirement')
        destination = pathlib.Path(self.descriptor['private'])/('retained-slot.conf' if self.config_mode else 'retained-slot.so')
        self.event(dict(state='slot-retire-intent',before=saved,destination=str(destination)))
        rename_noreplace(self.fd,self.slot.name,destination)
        kept = file_record(destination,self.swap_limit)
        if not same_object(kept,saved): raise ValueError('slot retirement uncertain; preserved object requires inspection')
        self.report['slotRetired'] = kept
        self.event(dict(state='slot-retained',record=kept)); self.guard()

    def run(self,*,before=None,patched=None):
        try:
            if before is not None:before()
            self.stop_active(); self.exchange(self.candidate_file['sha256'])
            self.start('patched'); self.report['patchedServerReady'] = True; self.save()
            if self.config_mode:self.report['unitCacheServerReady']=True;self.save()
            if patched is not None:patched()
        except (Exception,KeyboardInterrupt) as error:
            self.report['error'] = type(error).__name__+': '+str(error)[:2048]
        finally:
            try: self.restore()
            except (Exception,KeyboardInterrupt) as error:
                self.report.update(recoveryPending=True,rollbackError=type(error).__name__+': '+str(error)[:2048])
                self.save()
        self.report['complete'] = (self.report.get('patchedServerReady') is True
            and self.report.get('originalFileRestored') is True and self.report.get('originalServerReady') is True
            and not any(self.report.get(k) for k in ('error','rollbackError','recoveryPending')))
        if self.config_mode:
            self.report['complete']=self.report['complete'] and self.report.get('originalConfigRestored') is True and self.report.get('originalModuleUnchanged') is True
        self.save()

    def activate(self, *, before, patched):
        """Leave only the proved fixed config active; failures use ordinary rollback."""
        if (not self.config_mode or self.descriptor.get('managedProfile') is not True
                or self.descriptor.get('managedRollback') or self.descriptor.get('coldCycles')
                or self.descriptor.get('verifyWorkload') is not True):
            raise ValueError('explicit fixed managed config activation required')
        try:
            before()
            self.stop_active();self.exchange(self.candidate_file['sha256'])
            self.start('managed-unit-cache');self.report.update(patchedServerReady=True,unitCacheServerReady=True)
            self.save();patched();self.guard()
            if self.report.get('workload',{}).get('patchedWorkloadVerified') is not True:
                raise ValueError('managed config full workload proof missing')
            self.report.update(activationPrepared=True,originalModuleUnchanged=True,workloadVerified=True)
            self.report['workload']['pending']=False
            self.event(dict(state='managed-profile-prepared',peer=self.report['activePeer'],
                config=self.report['configRecord'],slot=self.report['slotRecord'],acceptance=False))
        except (Exception,KeyboardInterrupt) as error:
            self.report.setdefault('error',type(error).__name__+': '+str(error)[:2048])
            self.report.update(activationPrepared=False,managedActive=False,complete=False)
            try:self.restore()
            except (Exception,KeyboardInterrupt) as rollback:
                self.report.update(recoveryPending=True,rollbackError=type(rollback).__name__+': '+str(rollback)[:2048])
            self.save()

    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd = None


def stage_trial(profile, prepared, build, build_pin, report, save, vm, journal):
    root = scale_profile(profile)
    mode=trial_mode(report);config_mode=mode==CONFIG_TRIAL
    policy=validate_context(report.get('mappingPolicy',strict_context()))
    if policy!=validate_context(prepared.get('mappingPolicy',strict_context())):
        raise ValueError('prepared/trial mapping policy differs')
    if policy['mode']=='configured' and (report.get('verifyWorkload') is not True
            or report.get('mappingPolicyWitness')!=prepared.get('mappingPolicyWitness')
            or validate_witness(prepared.get('mappingPolicyWitness'),policy)!=policy):
        raise ValueError('configured trial requires sealed prepared raw mapping policy')
    if (prepared.get('case') != trial_case(mode,'recovery-prerequisites') or trial_mode(prepared)!=mode or prepared.get('complete') is not True
            or prepared.get('consoleVerified') is not True or prepared.get('buildProof') != build_pin
            or prepared.get('hostIdentity') != host_identity() or prepared.get('vmIdentity') != vm_boot.capture(root)):
        raise ValueError('current completed same-source preparation required')
    capture = peer_capture(root)
    if capture.identity(full=True) != prepared['peerIdentity']: raise ValueError('peer changed since preparation')
    read_configured_listeners(root/'work/accel-ppp.conf')
    vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+prepared['guestBootId'],'peer-trial-console')
    if vm_boot.capture(root) != prepared['vmIdentity'] or capture.identity(full=True) != prepared['peerIdentity']:
        raise ValueError('VM/peer changed during fresh trial console check')
    check_build_tree(build,build['binaries']['original']['sha256'])
    module = root/'work/accel-ppp/build'/MODULE; original = file_record(module,MAX_MODULE)
    candidate = file_record(build['binaries']['patched']['path'],MAX_MODULE)
    if (original['sha256'] != build['binaries']['original']['sha256']
            or candidate['sha256'] != build['binaries']['patched']['sha256']):
        raise ValueError('original/candidate module differs from closed build proof')
    config_path=root/'work/accel-ppp.conf'
    if config_mode:
        body,_=read_file(config_path,MAX_CONFIG);candidate_body,config_plan=unit_cache_config(body)
        original_config=file_record(config_path,MAX_CONFIG)
        if not same_object(original,prepared.get('mappedModule',{}).get('file',{})):
            raise ValueError('config trial original loaded module identity differs')
        if (prepared.get('configTrial',{}).get('plan')!=config_plan or report.get('unitCachePlan')!=config_plan
                or not same_object(original_config,prepared.get('configTrial',{}).get('original',{}))):
            raise ValueError('config preparation/plan/current original identity differs')
    for key,maximum in (('configBackup',MAX_FILE),('stoppedImageBackup',MAX_IMAGE)):
        if bounded_hash(prepared[key]['path'],maximum) != prepared[key]:raise ValueError('prepared recovery backup changed')
    private = path_no_links(root/'recovery'/('peer-trial-'+str(time.time_ns())))
    private.mkdir(mode=0o700,parents=True,exist_ok=False)
    target=config_path if config_mode else module
    original_file=original_config if config_mode else original
    backup = create_copy(target,private/('original-accel-ppp.conf' if config_mode else 'original-libpppoe.so'),original_file)
    if backup['sha256'] != original_file['sha256'] or not same_object(file_record(target,MAX_MODULE),original_file):
        raise ValueError('original trial file changed while backing up')
    slot = target.parent/('.bm-peer-trial-'+private.name+'.slot')
    report['stagingIntent'] = dict(trialMode=mode,private=str(private),slot=str(slot),file=str(target),original=original_file)
    save()
    if config_mode:
        artifact=private/'candidate-accel-ppp.conf'
        with os.fdopen(os.open(artifact,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as stream:
            stream.write(candidate_body);stream.flush();os.fsync(stream.fileno())
        candidate_config=file_record(artifact,MAX_CONFIG)
        staged = create_copy(artifact,slot,original_config)
        if staged['sha256']!=config_plan['candidateSha256']:raise ValueError('candidate config changed while staging')
    else:
        staged = create_copy(candidate['path'],slot,original)
        if staged['sha256'] != candidate['sha256']:raise ValueError('candidate changed while staging')
    fixed = dict(config=file_record(root/'work/accel-ppp.conf'),executable=file_record(capture.identity_source.exe),
        cli=file_record(capture.cli))
    descriptor = dict(schema=1,case=trial_case(mode,'trial-descriptor'),trialMode=mode,target='bm-scale-s500',ssh='127.0.0.1:2222',
        private=str(private),module=str(module),originalModule=original,candidateModule=original if config_mode else candidate,
        backup=backup,slot=staged,fixedFiles=fixed,peerArgv=prepared['peerIdentity']['argv'],
        hostIdentity=prepared['hostIdentity'],vmIdentity=prepared['vmIdentity'],guestBootId=prepared['guestBootId'],
        buildProof=build_pin,buildProofValue=build,toolHashes=source_pins(),maxSeconds=MAX_SECONDS)
    if policy['mode']=='configured':descriptor.update(mappingPolicy=policy,mappingPolicyWitness=prepared['mappingPolicyWitness'])
    if config_mode:
        descriptor.update(configPath=str(config_path),originalConfig=original_config,candidateConfig=candidate_config,
            unitCachePlan=config_plan,moduleChanged=False)
        if report.get('phase')=='activate':descriptor['managedProfile']=True
    if report.get('coldCycles'):
        descriptor.update(coldCycles=report['coldCycles'],maxSeconds=COLD_SECONDS,watchdogSeconds=COLD_WATCH_SECONDS,
            recoveryReserveSeconds=COLD_RECOVERY_RESERVE)
    descriptor['journalPath'] = str(path_no_links(journal))
    descriptor['profileSha256'] = report['inputs']['profile']['sha256']
    descriptor['initialPeer'] = prepared['peerIdentity']
    descriptor['verifyWorkload'] = report.get('verifyWorkload') is True
    if descriptor['verifyWorkload']:
        from rig_cases import plan_case
        options=dict(wan=500,lan=1000,maintenance=True,wire_clients=report['inputs']['wireClients']['path'])
        descriptor['workloadSshPrefix']=vm.ssh
        if descriptor.get('coldCycles'):descriptor['initialWirePath']=report['inputs']['wireClients']['path']
        descriptor['workloadFlowArgv']=[plan_case('forwarding',profile,options,
            pathlib.Path(journal).parent/('forwarding-'+label)/'raw.json')['argv'] for label in ('before','patched','original')]
        if descriptor.get('coldCycles'):
            directory=pathlib.Path(journal).parent/'patched-cold'
            labels=['before',*['cycle-'+str(n) for n in range(1,descriptor['coldCycles']+1)],'recovered']
            descriptor['coldFlowArgv']=[]
            for label in labels:
                wire=options['wire_clients'] if label=='before' else str(directory/('recovery-dhcp.json' if label=='recovered' else label+'-dhcp-after.json'))
                descriptor['coldFlowArgv'].append(plan_case('forwarding',profile,{**options,'wire_clients':wire},
                    directory/('forwarding-'+label)/'raw.json')['argv'])
    save_report(private/'descriptor.json',descriptor)
    report.update(descriptor=file_record(private/'descriptor.json'),moduleRecord=original,slotRecord=staged,
        activePeer=prepared['peerIdentity'],private=str(private),recoveryPending=False)
    if config_mode:report['configRecord']=original_config
    save()
    return descriptor


def controller_alive(pid, start, proc=pathlib.Path('/proc')):
    if type(pid) is not int or pid <= 1 or type(start) is not int or start <= 0:
        raise ValueError('positive pinned controller PID/start required')
    try:
        raw = read_text(pathlib.Path(proc)/str(pid)/'stat')
        return (process_identity(dict(path=str(pid),stat=raw)) == (str(pid),start)
            and raw.rsplit(')',1)[1].split()[0] not in ('Z','X'))
    except (FileNotFoundError,ProcessLookupError): return False


def process_start(pid):
    raw = read_text(pathlib.Path('/proc')/str(pid)/'stat')
    path,start = process_identity(dict(path=str(pid),stat=raw))
    return start


def validate_descriptor(value, pin, profile, profile_pin, *, activation_source=None):
    policy=validate_context(value.get('mappingPolicy',strict_context()))
    if policy['mode']=='configured' and (value.get('verifyWorkload') is not True
            or not value.get('toolHashes',{}).get('mapping_policy.py')
            or validate_witness(value.get('mappingPolicyWitness'),policy)!=policy):
        raise ValueError('configured descriptor lacks pinned mapping policy source/raw witness')
    if value.get('managedRollback'):
        from peer_profile import validate_rollback_descriptor
        return validate_rollback_descriptor(value,pin,profile,profile_pin)
    root = scale_profile(profile)
    mode=trial_mode(value);config_mode=mode==CONFIG_TRIAL
    cold=value.get('coldCycles',0)
    if cold and (type(cold) is not int or not 1<=cold<=3 or value.get('verifyWorkload') is not True
            or value.get('watchdogSeconds')!=COLD_WATCH_SECONDS or value.get('recoveryReserveSeconds')!=COLD_RECOVERY_RESERVE):
        raise ValueError('exact bounded cold trial descriptor required')
    if (value.get('schema') != 1 or value.get('case') != trial_case(mode,'trial-descriptor')
            or value.get('target') != 'bm-scale-s500' or value.get('ssh') != '127.0.0.1:2222'
            or value.get('profileSha256') != profile_pin['sha256'] or value.get('maxSeconds') != (COLD_SECONDS if cold else MAX_SECONDS)
            or value.get('toolHashes') != (source_pins() if activation_source is None else
                {name:read_file(path_no_links(activation_source)/name,1024**2)[1]['sha256'] for name in value.get('toolHashes',{})})
            or value.get('hostIdentity') != host_identity()
            or (not cold and value.get('vmIdentity') != vm_boot.capture(root))):
        raise ValueError('trial descriptor current source/host/VM/profile differs')
    if cold:vm_boot.validate(value['vmIdentity'])
    private = path_no_links(value['private'])
    expected_target=root/'work/accel-ppp.conf' if config_mode else pathlib.Path(value['module'])
    backup_name='original-accel-ppp.conf' if config_mode else 'original-libpppoe.so'
    if (not private.is_relative_to(root/'recovery') or pin['path'] != str(private/'descriptor.json')
            or path_no_links(value['module']) != root/'work/accel-ppp/build'/MODULE
            or path_no_links(value['backup']['path']) != private/backup_name
            or path_no_links(value['slot']['path']).parent != expected_target.parent):
        raise ValueError('trial descriptor paths differ from owned fixture')
    if not same_object(file_record(value['backup']['path'],MAX_MODULE),value['backup']):
        raise ValueError('trial original backup changed')
    if config_mode:
        body,_=read_file(value['backup']['path'],MAX_CONFIG);candidate,plan=unit_cache_config(body)
        if (path_no_links(value['configPath'])!=expected_target or value.get('unitCachePlan')!=plan
                or value.get('moduleChanged') is not False
                or value['originalConfig']['path']!=str(expected_target)
                or value['originalConfig']['sha256']!=plan['originalSha256']
                or value['backup']['sha256']!=plan['originalSha256']
                or any(value['backup'].get(k)!=value['originalConfig'].get(k) for k in ('bytes','mode','uid','gid'))
                or not same_object(value['fixedFiles']['config'],value['originalConfig'])
                or path_no_links(value['slot']['path'])!=expected_target.parent/('.bm-peer-trial-'+private.name+'.slot')
                or path_no_links(value['candidateConfig']['path'])!=private/'candidate-accel-ppp.conf'
                or read_file(value['candidateConfig']['path'],MAX_CONFIG)[0]!=candidate
                or not same_object(file_record(value['candidateConfig']['path'],MAX_CONFIG),value['candidateConfig'])
                or value['slot']['sha256']!=plan['candidateSha256']
                or any(value['slot'].get(k)!=value['originalConfig'].get(k) for k in ('mode','uid','gid'))
                or not same_object(value['candidateModule'],value['originalModule'])
                or value['originalModule']['sha256']!=value['buildProofValue']['binaries']['original']['sha256']):
            raise ValueError('exact original-module/unit-cache config descriptor required')
    return private


def validate_journal(report, descriptor, pin):
    if (validate_context(report.get('mappingPolicy',strict_context()))!=validate_context(descriptor.get('mappingPolicy',strict_context()))
            or report.get('mappingPolicyWitness')!=descriptor.get('mappingPolicyWitness')):
        raise ValueError('journal/descriptor sealed mapping policy differs')
    mode=trial_mode(descriptor)
    phase=('rollback' if descriptor.get('managedRollback') else 'activate') if descriptor.get('managedProfile') else 'trial'
    if (report.get('phase') != phase or report.get('case') != trial_case(mode)
            or trial_mode(report)!=mode
            or report.get('descriptor',{}).get('sha256') != pin['sha256']
            or report.get('toolHashes') != descriptor['toolHashes']
            or report.get('private') != descriptor['private']):
        raise ValueError('current controller journal/descriptor differs')
    peer = report.get('activePeer')
    events = report.get('events',[])
    if not isinstance(events,list) or len(events) > MAX_EVENTS: raise ValueError('bounded journal events required')
    if descriptor.get('coldCycles'):cold_vm_chain(descriptor,events)
    if peer and peer != descriptor['initialPeer'] and not any(
            row.get('state') == 'owned-peer-identified' and row.get('peer') == peer for row in events):
        raise ValueError('active peer has no recorded proven generation')
    originals = (descriptor['originalConfig'] if mode==CONFIG_TRIAL else descriptor['originalModule'],descriptor['slot'])
    record=report.get('configRecord' if mode==CONFIG_TRIAL else 'moduleRecord',{})
    if not any(same_object(record,row) for row in originals):
        # An exchange-intent may be reconciled, but no invented new object is accepted.
        raise ValueError('journal module object is outside original staged pair')
    if mode==CONFIG_TRIAL and not same_object(report.get('moduleRecord',{}),descriptor['originalModule']):
        raise ValueError('config journal changed original module identity')


def watchdog_startup_error(profile, descriptor, pin, controller, error):
    """Publish one bounded worker error; never race the controller journal."""
    try:
        root=scale_profile(profile);private=path_no_links(descriptor['private'])
        if (not private.is_relative_to(root/'recovery') or pin.get('path')!=str(private/'descriptor.json')
                or set(controller)!={'pid','startTime'} or type(controller['pid']) is not int
                or controller['pid']<=1 or type(controller['startTime']) is not int or controller['startTime']<=0):
            raise ValueError('owned startup error receipt geometry/controller differs')
        value=dict(schema=1,case='host-peer-watchdog-startup-error',complete=False,acceptance=False,
            recoveryPending=True,controller=controller,
            descriptor={key:pin[key] for key in ('path','bytes','sha256','identity')},
            error=type(error).__name__+': '+str(error)[:2048],finishedAtNs=time.time_ns())
        payload=(json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode()
        if len(payload)>WATCHDOG_RECEIPT_BYTES:raise ValueError('startup error receipt byte bound exceeded')
        path=path_no_links(private/'watchdog-startup-error.json')
        with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600),'wb') as stream:
            stream.write(payload);stream.flush();os.fsync(stream.fileno())
        if os.name=='posix':
            directory=os.open(private,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(directory)
            finally:os.close(directory)
        return read_file(path,WATCHDOG_RECEIPT_BYTES)[1]
    except BaseException:
        # Publication is diagnostic only. Preserve the worker's original error.
        return None


def wait_watchdog_ack(guard, controller, report, *, mode=MODULE_TRIAL,
        seconds=WATCHDOG_STARTUP_SECONDS, clock=None, sleep=None):
    """Exact bounded startup ACK, independent of workload and restore deadlines."""
    pin=guard.pin
    if (type(seconds) not in (int,float) or not 0<seconds<=WATCHDOG_STARTUP_SECONDS
            or not isinstance(pin,dict) or pin.get('path')!=str(guard.private/'descriptor.json')
            or type(pin.get('bytes')) is not int or not 0<pin['bytes']<=MAX_FILE
            or not re.fullmatch(r'[0-9a-f]{64}',pin.get('sha256',''))
            or not isinstance(pin.get('identity'),dict) or set(pin['identity'])!={'device','inode','size','uid'}
            or any(type(pin['identity'][key]) is not int or pin['identity'][key]<0 for key in pin['identity'])
            or pin['identity']['inode']<=0 or pin['identity']['size']!=pin['bytes']
            or not isinstance(controller,dict) or set(controller)!={'pid','startTime'}
            or type(controller['pid']) is not int or controller['pid']<=1
            or type(controller['startTime']) is not int or controller['startTime']<=0):
        raise ValueError('bounded startup requires exact descriptor/controller identity')
    mode=trial_mode(dict(trialMode=mode))
    expected_case=trial_case(mode,'watchdog');clock=clock or time.monotonic;sleep=sleep or time.sleep
    began=clock();deadline=began+seconds
    startup=report['watchdogStartup']=dict(maxSeconds=seconds,acknowledged=False,childPid=guard.child.pid,
        scope='independent descriptor/source validation and arm receipt; workload/restore budgets unchanged')
    try:
        while True:
            remaining=deadline-clock()
            if remaining<=0:raise TimeoutError('owned watchdog startup acknowledgement timed out before mutations')
            # A worker error cannot authorize an ACK, even if an arm file also exists.
            failure=guard.private/'watchdog-startup-error.json'
            if failure.exists():
                body,receipt=read_file(failure,WATCHDOG_RECEIPT_BYTES);state=decode(body)
                if (not isinstance(state,dict) or type(state.get('schema')) is not int or state.get('schema')!=1
                        or state.get('case')!='host-peer-watchdog-startup-error'
                        or state.get('controller')!=controller or state.get('complete') is not False
                        or state.get('recoveryPending') is not True or state.get('acceptance') is not False
                        or not isinstance(state.get('error'),str) or not 0<len(state['error'])<=2304
                        or not isinstance(state.get('descriptor'),dict)
                        or any(state['descriptor'].get(key)!=pin[key] for key in ('path','bytes','sha256','identity'))):
                    raise ValueError('owned watchdog startup error receipt differs')
                startup.update(errorReceipt=receipt,workerError=state['error'])
                raise ValueError('owned watchdog startup failed: '+state['error'])
            code=guard.child.poll()
            if code is not None:raise ValueError('owned watchdog exited before arming: '+str(code))
            path=guard.private/'watchdog.json'
            if path.exists():
                body,receipt=read_file(path,WATCHDOG_RECEIPT_BYTES);state=decode(body)
                if (not isinstance(state,dict) or type(state.get('schema')) is not int or state.get('schema')!=1 or state.get('case')!=expected_case
                        or state.get('trialMode')!=mode or state.get('armed') is not True
                        or state.get('fired') is not False or state.get('complete') is not False
                        or state.get('acceptance') is not False or state.get('recoveryPending') is not True
                        or state.get('controller')!=controller or not isinstance(state.get('descriptor'),dict)
                        or any(state['descriptor'].get(key)!=pin[key] for key in ('path','bytes','sha256','identity'))):
                    raise ValueError('owned watchdog exact arm proof differs')
                if guard.child.poll() is not None:raise ValueError('owned watchdog exited during acknowledgement')
                if clock()>=deadline:raise TimeoutError('owned watchdog acknowledgement exceeded startup deadline')
                startup.update(acknowledged=True,receipt=receipt)
                return state
            sleep(min(.1,remaining))
    except BaseException as error:
        startup['error']=type(error).__name__+': '+str(error)[:2048];raise
    finally:startup['elapsedSeconds']=max(0,clock()-began)


def watchdog(profile, profile_pin, descriptor, descriptor_pin, pid, start, *, seconds=WATCH_SECONDS,
        lock=None, factory=Trial):
    """Independent parent-death rollback; never act while the controller is alive."""
    from rig_runner import target_lock
    try:
        private = validate_descriptor(descriptor,descriptor_pin,profile,profile_pin)
        seconds=descriptor.get('watchdogSeconds',seconds)
        if not controller_alive(pid,start): raise ValueError('controller is not alive before arming')
        result = dict(schema=1,case=trial_case(trial_mode(descriptor),'watchdog'),trialMode=trial_mode(descriptor),armed=True,fired=False,complete=False,
            acceptance=False,recoveryPending=True,controller=dict(pid=pid,startTime=start),
            descriptor=descriptor_pin,maxSeconds=seconds,armedAtNs=time.time_ns())
        destination = private/'watchdog.json'
        if destination.exists(): raise ValueError('fresh watchdog result required')
        save_report(destination,result); deadline = time.monotonic()+seconds
    except BaseException as error:
        watchdog_startup_error(profile,descriptor,descriptor_pin,dict(pid=pid,startTime=start),error)
        raise
    topology=descriptor.get('ownedTopologyRecovery') is not None
    def disarmed():
        marker=private/'disarm'
        if not marker.exists():return False
        if read_file(marker,1024)[0]!=(descriptor_pin['sha256']+'\n').encode():
            raise ValueError('watchdog disarm token differs')
        return True
    def recheck():
        current,pin=pinned_json(descriptor_pin['path'],descriptor_pin['sha256'])
        if current!=descriptor or any(pin.get(k)!=v for k,v in descriptor_pin.items() if k in pin):
            raise ValueError('owned topology watchdog descriptor changed')
        validate_descriptor(current,pin,profile,profile_pin)
        report=decode(read_file(descriptor['journalPath'])[0]);validate_journal(report,current,pin)
        if source_pins()!=descriptor['toolHashes']:raise ValueError('owned topology watchdog source changed')
    reader = trial = None
    try:
        while True:
            if disarmed():
                result.update(complete=True,recoveryPending=False,exitReason='disarmed'); break
            if not controller_alive(pid,start):
                result['fired'] = True; save_report(destination,result)
                if topology:
                    from topology_owned_boot import recovery_lock
                    grant=decode(read_file(descriptor['ownedTopologyRecovery']['grant']['path'])[0])
                    manager=recovery_lock(profile,recheck,disarmed,lock=lock,expected=grant.get('lock'))
                else:manager=(lock or target_lock)(profile)
                with manager as lease:
                    if lease is None:
                        result.update(complete=True,recoveryPending=False,exitReason='disarmed');break
                    verify_target_lock(profile,lease)
                    current,current_pin = pinned_json(descriptor_pin['path'],descriptor_pin['sha256'])
                    validate_descriptor(current,current_pin,profile,profile_pin)
                    journal,_ = read_file(descriptor['journalPath'])
                    report = decode(journal); validate_journal(report,current,current_pin)
                    recovery_seconds=(min(COLD_RECOVERY_RESERVE,deadline-time.monotonic())
                        if descriptor.get('coldCycles') else MAX_SECONDS)
                    if recovery_seconds<=0:raise TimeoutError('independent cold rollback deadline reached')
                    reader = ReadCommands(private,seconds=recovery_seconds)
                    def save(): save_report(pathlib.Path(descriptor['journalPath']),report)
                    trial = factory(profile,current,report,reader,save)
                    if descriptor.get('coldCycles'):trial.deadline=time.monotonic()+recovery_seconds
                    try:
                        trial.restore()
                        report['watchdogRestored'] = True; report['complete'] = False
                        if topology:report.update(recoveryOnly=True,workloadVerified=False,recoveryPending=True)
                        save()
                    except (Exception,KeyboardInterrupt) as error:
                        report.update(recoveryPending=True,complete=False,
                            watchdogRollbackError=type(error).__name__+': '+str(error)[:2048])
                        try:save()
                        except BaseException as journal_error:
                            result['journalError'] = type(journal_error).__name__+': '+str(journal_error)[:512]
                        raise
                    finally:
                        if trial is not None:
                            try:trial.close();trial = None
                            except BaseException as error:
                                result['trialCleanupErrorBeforeUnlock'] = type(error).__name__+': '+str(error)[:512]
                        try:result['childCleanupBeforeUnlock'] = reader.close()
                        except BaseException as error:
                            result['cleanupErrorBeforeUnlock'] = type(error).__name__+': '+str(error)[:512]
                    if (result.get('trialCleanupErrorBeforeUnlock') or result.get('cleanupErrorBeforeUnlock')
                            or not result.get('childCleanupBeforeUnlock',{}).get('stopped')):
                        raise ValueError('watchdog owned cleanup incomplete before unlocking')
                    result.update(complete=not topology,recoveryPending=topology,exitReason='controller-exited')
                    if topology:result.update(recoveryOnly=True,workloadVerified=False,hostOriginalRestored=True)
                break
            if time.monotonic()>=deadline:raise TimeoutError('bounded watchdog expired while controller remained alive')
            time.sleep(.2)
    except (Exception,KeyboardInterrupt) as error:
        result.update(complete=False,recoveryPending=True,error=type(error).__name__+': '+str(error)[:2048])
    finally:
        if trial is not None:
            try:trial.close()
            except BaseException as error:
                result.update(complete=False,recoveryPending=True,trialCleanupError=type(error).__name__+': '+str(error)[:512])
        if reader is not None:
            result['reads'] = reader.records; result['artifactBytes'] = reader.bytes
            try:
                result['childCleanup'] = reader.close()
                if not result['childCleanup']['stopped']: result.update(complete=False,recoveryPending=True)
            except BaseException as error:
                result.update(complete=False,recoveryPending=True,cleanupError=type(error).__name__+': '+str(error)[:512])
        result['finishedAtNs'] = time.time_ns(); save_report(destination,result)
    return result


class WatchdogChild:
    def __init__(self, profile_pin, descriptor_pin, private):
        self.private,self.pin,self.profile_pin = pathlib.Path(private),descriptor_pin,profile_pin
        self.child = None

    def arm(self, report=None):
        profile_pin,descriptor_pin = self.profile_pin,self.pin
        descriptor,pin=pinned_json(descriptor_pin['path'],descriptor_pin['sha256'])
        if any(pin.get(key)!=descriptor_pin.get(key) for key in ('path','bytes','sha256','identity')):
            raise ValueError('watchdog startup descriptor identity differs')
        controller=dict(pid=os.getpid(),startTime=process_start(os.getpid()))
        argv = [os.sys.executable,str(RIG/'host-peer.py'),'--phase','watchdog','--profile',profile_pin['path'],
            '--descriptor',descriptor_pin['path'],'--descriptor-sha256',descriptor_pin['sha256'],
            '--controller-pid',str(controller['pid']),'--controller-start',str(controller['startTime'])]
        self.child = subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
        self.startup={} if report is None else report
        return wait_watchdog_ack(self,controller,self.startup,mode=trial_mode(descriptor))

    def disarm(self):
        if self.child is None:return dict(stopped=True,exit=0,disarmed=False,armed=False)
        path = self.private/'disarm'
        token = (self.pin['sha256']+'\n').encode()
        if path.exists():
            if read_file(path,1024)[0] != token:raise ValueError('existing disarm token differs')
        else:
            with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as stream:
                stream.write(token); stream.flush(); os.fsync(stream.fileno())
        try:
            code = self.child.wait(timeout=5)
            return dict(stopped=True,pid=self.child.pid,exit=code,disarmed=True)
        except subprocess.TimeoutExpired:
            return dict(stopped=False,pid=self.child.pid,disarmed=True,cleanupPending=True)

    def pending(self):
        # Leave recovery coverage alive on a failed/uncertain rollback.
        if self.child is None: return dict(stopped=True,armed=False,disarmed=False)
        return dict(stopped=self.child.poll() is not None,pid=self.child.pid,
            exit=self.child.poll(),disarmed=False,recoveryPending=True)


CURRENT_PEER_CASE = 'current-peer-qualification'
CURRENT_ORIGINAL_CASE = 'current-original-peer-qualification'


def current_request(value, profile, *, original=False):
    """Explicit root-selected live identities; never an adoption of old activation."""
    keys={'schema','case','target','ssh','rootApproved','currentJobsReviewed','noActiveJobs',
        'hostIdentity','vmIdentity','peerIdentity','guestBootId','originalConfig',
        'configBackup','stoppedImageBackup','forwardingWindow'}
    if (type(original) is not bool or not isinstance(value,dict) or set(value)!=keys or type(value.get('schema')) is not int
            or value['schema']!=1 or value['case']!=(CURRENT_ORIGINAL_CASE if original else CURRENT_PEER_CASE)+'-request'
            or value['target']!=profile['name'] or value['ssh']!='127.0.0.1:2222'
            or any(value[k] is not True for k in ('rootApproved','currentJobsReviewed','noActiveJobs'))
            or not re.fullmatch(BOOT_PATTERN,value.get('guestBootId',''))
            or any(not isinstance(value[k],dict) or not value[k] for k in ('hostIdentity','vmIdentity','peerIdentity'))):
        raise ValueError('explicit fresh current-peer request required')
    from peer_profile import ORIGINAL_CONFIG,MANAGED_CONFIG
    _input_pin_schema(value['originalConfig']);_input_pin_schema(value['forwardingWindow'])
    if value['originalConfig']['sha256']!=ORIGINAL_CONFIG or value['peerIdentity'].get('configSha256')!=(ORIGINAL_CONFIG if original else MANAGED_CONFIG):
        raise ValueError('current-peer original/managed config identity differs')
    for key in ('configBackup','stoppedImageBackup'):
        pin=value[key]
        if (not isinstance(pin,dict) or set(pin)!={'path','bytes','sha256','identity'}
                or not isinstance(pin['path'],str) or type(pin['bytes']) is not int or pin['bytes']<=0
                or not re.fullmatch('[0-9a-f]{64}',pin['sha256']) or not isinstance(pin['identity'],dict)):
            raise ValueError('current-peer independently pinned backup required')
    return value


def current_peer_boundary(profile, request, reader, *, label='current-peer', original_profile=False):
    """Read-only bracket, including the exact original body and root-owned window."""
    from peer_profile import ORIGINAL_CONFIG,MANAGED_CONFIG,ORIGINAL_MODULE
    current_request(request,profile,original=original_profile);root=scale_profile(profile)
    if host_identity()!=request['hostIdentity'] or vm_boot.capture(root)!=request['vmIdentity']:
        raise ValueError('current-peer host/QEMU changed')
    capture=peer_capture(root);peer=capture.identity(full=True)
    if peer!=request['peerIdentity'] or peer.get('bootId')!=request['hostIdentity'].get('bootId'):
        raise ValueError('current-peer generation changed')
    original,pin=read_file(request['originalConfig']['path'],MAX_CONFIG)
    if not verify_input_pin(request['originalConfig'],MAX_CONFIG) or pin['sha256']!=ORIGINAL_CONFIG:
        raise ValueError('retained original config changed')
    candidate,plan=unit_cache_config(original)
    if original_profile:
        candidate=original
        plan=dict(profileKind='current-original',configSha256=ORIGINAL_CONFIG,moduleSha256=ORIGINAL_MODULE,
            liveConfigWritten=False,moduleWritten=False)
    body,config=read_file(root/'work/accel-ppp.conf',MAX_CONFIG)
    config=file_record(config['path'],MAX_CONFIG)
    expected_config=ORIGINAL_CONFIG if original_profile else MANAGED_CONFIG
    if body!=candidate or config['sha256']!=expected_config or peer.get('configSha256')!=expected_config:
        raise ValueError('live managed config is not exact retained-original derivation')
    read_configured_listeners(root/'work/accel-ppp.conf')
    module=file_record(root/'work/accel-ppp/build'/MODULE,MAX_MODULE)
    mapped=loaded_module(peer,pathlib.Path(module['path']),reader,label+'-maps')
    if module['sha256']!=ORIGINAL_MODULE or not same_object(mapped['file'],module):
        raise ValueError('current-peer original loaded module differs')
    for key,maximum in (('configBackup',MAX_FILE),('stoppedImageBackup',MAX_IMAGE)):
        if bounded_hash(request[key]['path'],maximum)!=request[key]:raise ValueError('current-peer safety backup changed')
    if vm_boot.image_openers(pathlib.Path(request['stoppedImageBackup']['path'])):
        raise ValueError('current-peer stopped backup has openers')
    window,pin=pinned_json(request['forwardingWindow']['path'],request['forwardingWindow']['sha256'])
    if (not verify_input_pin(request['forwardingWindow']) or window.get('phase')!='enable'
            or any(window.get(k) is not True for k in ('complete','active','sourceUnchanged',
                'protectedFirewallUnchanged','protectedNativeFirewallUnchanged'))
            or window.get('operationGuestBootId')!=request['guestBootId']
            or window.get('before',{}).get('host')!=request['hostIdentity']
            or not isinstance(window.get('journal'),list) or len(window['journal'])!=4):
        raise ValueError('root-owned exact four-rule forwarding window required')
    if host_identity()!=request['hostIdentity'] or vm_boot.capture(root)!=request['vmIdentity'] or capture.identity(full=True)!=peer:
        raise ValueError('current-peer identity changed during read-only bracket')
    return dict(peer=peer,config=config,module=module,plan=plan,original=original)


def stage_current_peer(profile, request, request_pin, build, build_pin, report, save, vm, reader, journal):
    """Create a NEW ordinary undo pair, without touching the live peer/config/module."""
    root=scale_profile(profile);opening=current_peer_boundary(profile,request,reader,label='current-peer-stage-opening')
    check_build_tree(build,opening['module']['sha256'])
    vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+request['guestBootId'],'current-peer-console')
    boot=vm.read('current-peer-guest-boot','cat /proc/sys/kernel/random/boot_id')
    if isinstance(boot,bytes):boot=boot.decode('ascii',errors='strict')
    if boot.strip()!=request['guestBootId']:raise ValueError('current-peer guest boot changed')
    if current_peer_boundary(profile,request,reader,label='current-peer-stage-console')!=opening:raise ValueError('current-peer opening bracket changed')
    private=path_no_links(root/'recovery'/('peer-trial-'+str(time.time_ns())))
    private.mkdir(mode=0o700,parents=True,exist_ok=False)
    slot=root/'work'/('.bm-peer-trial-'+private.name+'.slot')
    report['stagingIntent']=dict(private=str(private),slot=str(slot),readOnlyPeer=True);save()
    backup=create_copy(request['originalConfig']['path'],private/'original-accel-ppp.conf',opening['config'])
    original_slot=create_copy(request['originalConfig']['path'],slot,opening['config'])
    candidate=create_copy(opening['config']['path'],private/'candidate-accel-ppp.conf',opening['config'])
    if (same_object(original_slot,request['originalConfig']) or original_slot['inode']==opening['config']['inode']
            or original_slot['sha256']!=opening['plan']['originalSha256']
            or current_peer_boundary(profile,request,reader,label='current-peer-stage-slot')!=opening):
        raise ValueError('current-peer fresh original slot or untouched live pair differs')
    capture=peer_capture(root)
    original_config=dict(original_slot,path=opening['config']['path'])
    staged_candidate=dict(opening['config'],path=str(slot))
    fixed=dict(config=original_config,executable=file_record(capture.identity_source.exe),cli=file_record(capture.cli))
    from rig_cases import plan_case
    options=dict(wan=500,lan=1000,maintenance=True,wire_clients=report['inputs']['wireClients']['path'])
    descriptor=dict(schema=1,case=trial_case(CONFIG_TRIAL,'trial-descriptor'),trialMode=CONFIG_TRIAL,
        target=profile['name'],ssh='127.0.0.1:2222',private=str(private),module=opening['module']['path'],
        originalModule=opening['module'],candidateModule=opening['module'],backup=backup,slot=staged_candidate,
        fixedFiles=fixed,peerArgv=opening['peer']['argv'],initialPeer=opening['peer'],
        hostIdentity=request['hostIdentity'],vmIdentity=request['vmIdentity'],guestBootId=request['guestBootId'],
        buildProof=build_pin,buildProofValue=build,toolHashes=source_pins(),maxSeconds=MAX_SECONDS,
        configPath=opening['config']['path'],originalConfig=original_config,candidateConfig=candidate,
        unitCachePlan=opening['plan'],moduleChanged=False,managedProfile=True,verifyWorkload=True,coldCycles=0,
        profileSha256=report['inputs']['profile']['sha256'],journalPath=str(path_no_links(journal)),
        workloadSshPrefix=vm.ssh,workloadFlowArgv=[plan_case('forwarding',profile,options,
            pathlib.Path(journal).parent/('forwarding-'+label)/'raw.json')['argv'] for label in ('before','patched','original')],
        currentQualification=dict(case=CURRENT_PEER_CASE,request=request_pin,originalInput=request['originalConfig'],
            peerUnchanged=True,coldQualification=False))
    save_report(private/'descriptor.json',descriptor)
    report.update(descriptor=file_record(private/'descriptor.json'),private=str(private),moduleRecord=opening['module'],
        configRecord=opening['config'],slotRecord=original_slot,activePeer=opening['peer'],unitCachePlan=opening['plan'],
        normalUndoReady=True,consoleVerified=True,events=[])
    save();return descriptor


def qualify_current(args, lock_descriptor=None):
    """Ordinary current-peer qualification. No restart, exchange, or cold grant."""
    import datetime as dt
    from rig_cases import load_profile
    from rig_runner import target_lock
    if (os.name!='posix' or os.geteuid()!=0 or not args.unit_cache_500 or not args.verify_workload
            or args.cold_cycles or args.mapping_policy!='strict'
            or any(getattr(args,k,None) for k in ('qualification_proof','peer_profile','prepare_proof','descriptor',
                'current_owned_rollback','owned_reboot_emergency','owned_reboot_recovery'))
            or not all((args.current_request,args.current_request_sha256,args.profile,args.build_proof,args.build_sha256,
                args.before,args.before_sha256,args.wire_clients,args.wire_sha256,args.out))):
        raise ValueError('current qualification requires Linux root, strict full workload and explicit current request only')
    profile_body,profile_pin=read_file(args.profile,1024**2);decode(profile_body)
    profile=load_profile(profile_pin['path']);root=scale_profile(profile)
    request,request_pin=pinned_json(args.current_request,args.current_request_sha256);current_request(request,profile)
    build,build_pin=pinned_json(args.build_proof,args.build_sha256);validate_build(build,profile)
    reference,reference_pin=pinned_workload_json(args.before,args.before_sha256)
    wire,wire_pin=pinned_workload_json(args.wire_clients,args.wire_sha256)
    plan=workload_inputs(reference,wire)
    if reference['snapshot']['boot'].strip()!=request['guestBootId']:raise ValueError('current reference/boot differs')
    inputs=dict(profile=profile_pin,build=build_pin,before=reference_pin,wireClients=wire_pin,
        currentRequest=request_pin,unitCacheConfig=request['originalConfig'],forwardingWindow=request['forwardingWindow'])
    out=path_no_links(args.out)
    if out.is_relative_to(RIG.parent):raise ValueError('current qualification evidence must be outside frozen source')
    out.mkdir(parents=True,mode=0o700,exist_ok=False)
    report=dict(schema=1,case=CURRENT_PEER_CASE,phase='qualify-current',trialMode=CONFIG_TRIAL,state='running',
        complete=False,acceptance=False,coldAccepted=False,coldCycles=0,moduleChanged=False,peerRestarted=False,
        liveConfigWritten=False,moduleWritten=False,readOnlyPeer=True,managedProfile=True,workloadVerified=False,
        verifyWorkload=True,originalModuleUnchanged=False,sourceUnchanged=False,inputsUnchanged=False,
        recoveryPending=False,target=profile['name'],ssh='127.0.0.1:2222',inputs=inputs,toolHashes=source_pins(),
        controller=dict(pid=os.getpid(),start=process_start(os.getpid())),startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        limits=dict(maxSeconds=MAX_SECONDS,maxCapturedBytes=WORKLOAD_ARTIFACT_LIMIT),workloadPlan=plan,
        scope='current same-peer/boot qualification and fresh ordinary undo pair; no activation/cold/performance grant')
    save=lambda:save_report(out/'result.json',report)
    began=time.monotonic();reader=trial=functional=None;save()
    try:
        with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext(lock_descriptor) as lease:
            verify_target_lock(profile,lease)
            reader=ReadCommands(out,seconds=MAX_SECONDS);vm=BoundedConsole(profile,out,report)
            try:
                descriptor=stage_current_peer(profile,request,request_pin,build,build_pin,report,save,vm,reader,out/'result.json')
                trial=Trial(profile,descriptor,report,reader,save);trial.guard()
                functional=FunctionalWorkload(profile,vm,report,save,reader,lease,reference,wire_pin);functional.trial=trial
                trial.deadline=functional.io.deadline;trial.reader=SharedHostReads(reader,functional.io)
                functional.before();functional.guard()
                if current_peer_boundary(profile,request,trial.reader,label='current-peer-qualified')['config']!=report['configRecord']:
                    raise ValueError('current qualification live config changed')
                report['workload'].update(currentWorkloadVerified=True,pending=False)
                report.update(workloadVerified=True,originalModuleUnchanged=True,complete=True)
            finally:
                if functional is not None:
                    report['workloadReads']=functional.io.records
                    report['workloadArtifactBytes']=functional.io.bytes+functional.io.extra_bytes
                    try:report['workloadChildCleanupBeforeUnlock']=functional.io.cleanup()
                    except BaseException as error:
                        report['workloadChildCleanupBeforeUnlock']=dict(stopped=False,errors=[type(error).__name__+': '+str(error)[:512]])
                if reader is not None:
                    report.update(reads=reader.records,artifactBytes=reader.bytes)
                    try:report['childCleanupBeforeUnlock']=reader.close()
                    except BaseException as error:
                        report['childCleanupBeforeUnlock']=dict(stopped=False,errors=[type(error).__name__+': '+str(error)[:512]])
                if trial is not None:
                    try:trial.close()
                    except BaseException as error:
                        report.update(complete=False,cleanupError=type(error).__name__+': '+str(error)[:512])
                for key in ('workloadChildCleanupBeforeUnlock','childCleanupBeforeUnlock'):
                    if report.get(key,{}).get('stopped') is not True or report[key].get('errors'):
                        report['complete']=False
                if report.get('artifactBytes',0)+report.get('workloadArtifactBytes',0)>WORKLOAD_ARTIFACT_LIMIT:
                    raise ValueError('current qualification combined artifact bound exceeded')
    except (Exception,KeyboardInterrupt) as error:
        report.update(complete=False,error=type(error).__name__+': '+str(error)[:2048])
    finally:
        try:
            report['inputsUnchanged']=all(verify_input_pin(pin) for pin in inputs.values())
            report['sourceUnchanged']=source_pins()==report['toolHashes'];validate_build(build,profile)
            for key,maximum in (('configBackup',MAX_FILE),('stoppedImageBackup',MAX_IMAGE)):
                if bounded_hash(request[key]['path'],maximum)!=request[key]:raise ValueError('current backup closing changed')
            if report.get('descriptor'):
                if (host_identity()!=request['hostIdentity'] or vm_boot.capture(root)!=request['vmIdentity']
                        or peer_capture(root).identity(full=True)!=report['activePeer']
                        or not same_object(file_record(report['configRecord']['path'],MAX_CONFIG),report['configRecord'])
                        or not same_object(file_record(report['moduleRecord']['path'],MAX_MODULE),report['moduleRecord'])):
                    raise ValueError('current qualification closing identity changed')
        except Exception as error:
            report.update(inputsUnchanged=False,provenanceError=type(error).__name__+': '+str(error)[:512])
        report['complete']=bool(report['complete'] and report['inputsUnchanged'] and report['sourceUnchanged'])
        report.update(state='closed',finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(),elapsedSeconds=time.monotonic()-began)
        save()
    print(json.dumps({k:report.get(k) for k in ('case','complete','workloadVerified','readOnlyPeer','normalUndoReady','error')}))
    return 0 if report['complete'] else 1


class OriginalQualificationGuard:
    """Read-only adapter for the existing functional workload; no peer mutation API."""
    def __init__(self, vm, lease, descriptor, report):
        from topology_owned_boot import OriginalPeerIdentityGuard
        self.base=OriginalPeerIdentityGuard(vm,lease)
        self.descriptor,self.report=descriptor,report
        self.capture=peer_capture(scale_profile(vm.profile))
        self.deadline=time.monotonic()+MAX_SECONDS
        if self.base.initial_boot!=descriptor['guestBootId']:
            raise ValueError('original qualification console/SSH boot differs')
        if any(not same_object(self.base.expected[key],report[key+'Record']) for key in ('config','module')):
            raise ValueError('original qualification constructor adopted a changed config/module object')

    def guard(self):
        if time.monotonic()>=self.deadline:raise TimeoutError('original qualification deadline reached')
        if (host_identity()!=self.descriptor['hostIdentity']
                or vm_boot.capture(scale_profile(self.base.vm.profile))!=self.descriptor['vmIdentity']
                or self.capture.identity(full=True)!=self.report['activePeer']):
            raise ValueError('original qualification declared generation changed')
        self.base.verify_host('original-qualification-workload')
        for key,maximum in (('configRecord',MAX_CONFIG),('moduleRecord',MAX_MODULE)):
            if not same_object(file_record(self.report[key]['path'],maximum),self.report[key]):
                raise ValueError('original qualification saved config/module identity changed')
        if source_pins()!=self.descriptor['toolHashes']:
            raise ValueError('original qualification source changed')
        for key,maximum in (('configBackup',MAX_CONFIG),('moduleBackup',MAX_MODULE)):
            expected=self.descriptor['normalUndo'][key]
            if not same_object(file_record(expected['path'],maximum),expected):
                raise ValueError('original qualification independent undo copy changed')


def stage_original_peer(profile, request, request_pin, build, build_pin, report, save, vm, reader, lease):
    """Pin the untouched original peer and retain independent ordinary undo copies."""
    opening=current_peer_boundary(profile,request,reader,label='original-peer-opening',original_profile=True)
    check_build_tree(build,opening['module']['sha256'])
    vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+request['guestBootId'],'original-peer-console')
    boot=vm.read('original-peer-guest-boot','cat /proc/sys/kernel/random/boot_id')
    if isinstance(boot,bytes):boot=boot.decode('ascii',errors='strict')
    if boot.strip()!=request['guestBootId']:raise ValueError('original qualification guest boot changed')
    if current_peer_boundary(profile,request,reader,label='original-peer-console',original_profile=True)!=opening:
        raise ValueError('original qualification opening bracket changed')
    root=scale_profile(profile);private=path_no_links(root/'recovery'/('peer-original-'+str(time.time_ns())))
    private.mkdir(mode=0o700,parents=True,exist_ok=False)
    report['stagingIntent']=dict(private=str(private),readOnlyPeer=True);save()
    copies={key:create_copy(opening[kind]['path'],private/name,opening[kind]) for key,kind,name in
        (('configBackup','config','original-accel-ppp.conf'),('moduleBackup','module','original-libpppoe.so'))}
    if any(same_object(copies[key],opening[kind]) for key,kind in
            (('configBackup','config'),('moduleBackup','module'))):
        raise ValueError('original undo copies must be independent of the live peer')
    descriptor=dict(schema=1,case=CURRENT_ORIGINAL_CASE+'-descriptor',profileKind='current-original',
        target=profile['name'],ssh='127.0.0.1:2222',private=str(private),
        hostIdentity=request['hostIdentity'],vmIdentity=request['vmIdentity'],guestBootId=request['guestBootId'],
        initialPeer=opening['peer'],configRecord=opening['config'],moduleRecord=opening['module'],
        normalUndo=copies,buildProof=build_pin,buildProofValue=build,toolHashes=source_pins(),
        profileSha256=report['inputs']['profile']['sha256'],journalPath=str(vm.out/'result.json'),
        currentQualification=dict(case=CURRENT_ORIGINAL_CASE,request=request_pin,
            originalInput=request['originalConfig'],peerUnchanged=True,coldQualification=False),
        managedProfile=False,liveConfigWritten=False,moduleWritten=False,coldCycles=0)
    save_report(private/'descriptor.json',descriptor)
    report.update(descriptor=file_record(private/'descriptor.json'),private=str(private),
        configRecord=opening['config'],moduleRecord=opening['module'],activePeer=opening['peer'],
        normalUndoReady=True,consoleVerified=True,events=[])
    save()
    if current_peer_boundary(profile,request,reader,label='original-peer-staged',original_profile=True)!=opening:
        raise ValueError('original peer changed during private undo preparation')
    return descriptor,OriginalQualificationGuard(vm,lease,descriptor,report)


def qualify_original(args, lock_descriptor=None):
    """Ordinary original-peer qualification using the existing bounded full workload."""
    import datetime as dt
    from rig_cases import load_profile
    from rig_runner import target_lock
    if (os.name!='posix' or os.geteuid()!=0 or args.unit_cache_500 or not args.verify_workload
            or args.cold_cycles or args.mapping_policy!='strict'
            or any(getattr(args,k,None) for k in ('qualification_proof','peer_profile','prepare_proof','descriptor',
                'current_owned_rollback','owned_reboot_emergency','owned_reboot_recovery','unit_cache_config',
                'unit_cache_config_sha256','current_original_readiness','manual_recovery','cold_proof',
                'qualification_sha256','peer_profile_sha256','prepare_sha256','descriptor_sha256',
                'current_owned_rollback_sha256','owned_reboot_emergency_sha256','owned_reboot_recovery_sha256',
                'manual_sha256','cold_sha256','baseline_forwarding','forwarding_sha256','controller_pid','controller_start'))
            or not all((args.current_request,args.current_request_sha256,args.profile,args.build_proof,args.build_sha256,
                args.before,args.before_sha256,args.wire_clients,args.wire_sha256,args.out))):
        raise ValueError('original qualification requires Linux root, strict full workload and explicit original request only')
    profile_body,profile_pin=read_file(args.profile,1024**2);decode(profile_body)
    profile=load_profile(profile_pin['path']);root=scale_profile(profile)
    request,request_pin=pinned_json(args.current_request,args.current_request_sha256)
    current_request(request,profile,original=True)
    build,build_pin=pinned_json(args.build_proof,args.build_sha256);validate_build(build,profile)
    reference,reference_pin=pinned_workload_json(args.before,args.before_sha256)
    wire,wire_pin=pinned_workload_json(args.wire_clients,args.wire_sha256)
    plan=workload_inputs(reference,wire)
    if reference['snapshot']['boot'].strip()!=request['guestBootId']:
        raise ValueError('original qualification reference/boot differs')
    inputs=dict(profile=profile_pin,build=build_pin,before=reference_pin,wireClients=wire_pin,
        currentRequest=request_pin,originalConfig=request['originalConfig'],forwardingWindow=request['forwardingWindow'])
    out=path_no_links(args.out)
    if out.is_relative_to(RIG.parent):raise ValueError('original qualification evidence must be outside frozen source')
    out.mkdir(parents=True,mode=0o700,exist_ok=False)
    report=dict(schema=1,case=CURRENT_ORIGINAL_CASE,phase='qualify-original',profileKind='current-original',state='running',
        complete=False,acceptance=False,coldAccepted=False,coldCycles=0,moduleChanged=False,peerRestarted=False,
        liveConfigWritten=False,moduleWritten=False,readOnlyPeer=True,managedProfile=False,workloadVerified=False,
        verifyWorkload=True,originalModuleUnchanged=False,sourceUnchanged=False,inputsUnchanged=False,
        recoveryPending=False,target=profile['name'],ssh='127.0.0.1:2222',inputs=inputs,toolHashes=source_pins(),
        controller=dict(pid=os.getpid(),start=process_start(os.getpid())),startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        limits=dict(maxSeconds=MAX_SECONDS,maxCapturedBytes=WORKLOAD_ARTIFACT_LIMIT),workloadPlan=plan,
        scope='same original peer/boot, independent undo copies and full workload; no managed activation/cold grant')
    save=lambda:save_report(out/'result.json',report)
    began=time.monotonic();reader=functional=None;save()
    try:
        with target_lock(profile) if lock_descriptor is None else contextlib.nullcontext(lock_descriptor) as lease:
            verify_target_lock(profile,lease)
            reader=ReadCommands(out,seconds=MAX_SECONDS);vm=BoundedConsole(profile,out,report)
            try:
                descriptor,guard=stage_original_peer(profile,request,request_pin,build,build_pin,report,save,vm,reader,lease)
                functional=FunctionalWorkload(profile,vm,report,save,reader,lease,reference,wire_pin)
                functional.trial=guard;guard.deadline=functional.io.deadline
                functional.before();functional.guard()
                current_peer_boundary(profile,request,reader,label='original-peer-qualified',original_profile=True)
                report['workload'].update(currentWorkloadVerified=True,pending=False)
                report.update(workloadVerified=True,originalModuleUnchanged=True,complete=True)
            finally:
                if functional is not None:
                    report['workloadReads']=functional.io.records
                    report['workloadArtifactBytes']=functional.io.bytes+functional.io.extra_bytes
                    try:report['workloadChildCleanupBeforeUnlock']=functional.io.cleanup()
                    except BaseException as error:
                        report['workloadChildCleanupBeforeUnlock']=dict(stopped=False,errors=[type(error).__name__+': '+str(error)[:512]])
                if reader is not None:
                    report.update(reads=reader.records,artifactBytes=reader.bytes)
                    try:report['childCleanupBeforeUnlock']=reader.close()
                    except BaseException as error:
                        report['childCleanupBeforeUnlock']=dict(stopped=False,errors=[type(error).__name__+': '+str(error)[:512]])
                for key in ('workloadChildCleanupBeforeUnlock','childCleanupBeforeUnlock'):
                    if report.get(key,{}).get('stopped') is not True or report[key].get('errors'):report['complete']=False
                if report.get('artifactBytes',0)+report.get('workloadArtifactBytes',0)>WORKLOAD_ARTIFACT_LIMIT:
                    raise ValueError('original qualification combined artifact bound exceeded')
    except (Exception,KeyboardInterrupt) as error:
        report.update(complete=False,error=type(error).__name__+': '+str(error)[:2048])
    finally:
        try:
            report['inputsUnchanged']=all(verify_input_pin(pin) for pin in inputs.values())
            report['sourceUnchanged']=source_pins()==report['toolHashes'];validate_build(build,profile)
            for key,maximum in (('configBackup',MAX_FILE),('stoppedImageBackup',MAX_IMAGE)):
                if bounded_hash(request[key]['path'],maximum)!=request[key]:raise ValueError('original backup closing changed')
            if report.get('descriptor'):
                if (host_identity()!=request['hostIdentity'] or vm_boot.capture(root)!=request['vmIdentity']
                        or peer_capture(root).identity(full=True)!=report['activePeer']
                        or not same_object(file_record(report['configRecord']['path'],MAX_CONFIG),report['configRecord'])
                        or not same_object(file_record(report['moduleRecord']['path'],MAX_MODULE),report['moduleRecord'])):
                    raise ValueError('original qualification closing identity changed')
                if not same_object(file_record(report['descriptor']['path']),report['descriptor']):
                    raise ValueError('original qualification descriptor changed')
                retained=decode(read_file(report['descriptor']['path'])[0])
                for key,maximum in (('configBackup',MAX_CONFIG),('moduleBackup',MAX_MODULE)):
                    expected=retained['normalUndo'][key]
                    if not same_object(file_record(expected['path'],maximum),expected):
                        raise ValueError('original qualification undo copy closing changed')
        except Exception as error:
            report.update(inputsUnchanged=False,provenanceError=type(error).__name__+': '+str(error)[:512])
        report['complete']=bool(report['complete'] and report['inputsUnchanged'] and report['sourceUnchanged'])
        report.update(state='closed',finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(),elapsedSeconds=time.monotonic()-began)
        save()
    print(json.dumps({k:report.get(k) for k in ('case','complete','workloadVerified','readOnlyPeer','normalUndoReady','error')}))
    return 0 if report['complete'] else 1
