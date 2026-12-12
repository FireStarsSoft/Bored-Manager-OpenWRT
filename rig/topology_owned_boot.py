"""In-process topology reboot continuity under the rig's exclusive target lease.

A checked guest receipt proves a request followed by one observed serial boot.
It is not sole-cause attribution against an invisible privileged external actor.
No report, PID file or command-line witness can construct a continuation.
"""
import copy
import contextlib
import json
import math
import os
import pathlib
import re
import secrets
import socket
import stat
import time

from lab_session import ConsoleCaptureLimit, digest
from cold_boot import restored_proof
from mapping_policy import kernel_transition, state_context, strict_context
from flow_batch import VERIFY
from load_topology import topology
from measurement_quality import process_identity
from peer_profile import PeerProfileGuard
from rig_runner import source_hashes, target_lock, verify_target_lock
from scale_state import ReferenceState
from topology_state import TopologyState
from topology_switch import PACKAGES

MAX_SERIAL = 32 * 1024**2
BOOT = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
# GRUB's LF/CR output can leave exactly one CR before the first kernel '['.
BANNER = re.compile(rb'(?m)^\r?\[\s*0\.\d+\]\s+Linux version [^\r\n]+\r?$')
SHUTDOWN = re.compile(rb'(?m)^\[\s*[0-9]+\.\d+\]\s+reboot: Restarting system\s*\r?$')
RECOVERY_LOCK_SECONDS = 1200


def original_inventory_stable(before, after):
    """Valid rates may change and age may advance; inventory identities stay exact."""
    left, right = copy.deepcopy(before), copy.deepcopy(after)
    if len(left['sessions']) != len(right['sessions']):
        return False
    for old, new in zip(left['sessions'], right['sessions']):
        # Both rate fields are required numeric observations, never identity.
        # Validate before removing them; unread telemetry must not become zero.
        for key in ('rxBps','txBps'):
            for row in (old,new):
                value=row.get(key)
                valid=type(value) in (int,float) and value>=0
                if valid:
                    try:valid=math.isfinite(value)
                    except OverflowError:valid=False
                if not valid:return False
                del row[key]
        if 'uptime' in old or 'uptime' in new:
            if (type(old.get('uptime')) is not int or type(new.get('uptime')) is not int
                    or old['uptime'] < 0 or new['uptime'] < old['uptime']):
                return False
            # Uptime is a current numeric observation, not a WAN identity.
            # A decrease still refuses an unexplained session restart.
            del old['uptime']; del new['uptime']
    return left == right


def _recovery_controls(root):
    """Pin persistent host control inodes; guest reboots do not recreate them."""
    from host_peer import path_no_links
    controls={}
    for name,kind in (('console-control.sock','socket'),('qemu.sock','socket'),('console.log','file')):
        path=path_no_links(root/'work'/name);record=path.stat()
        if not (stat.S_ISSOCK(record.st_mode) if kind=='socket' else stat.S_ISREG(record.st_mode)):
            raise ValueError('topology recovery control type unread: '+name)
        controls[name]=dict(path=str(path),device=record.st_dev,inode=record.st_ino,kind=kind)
    return controls


def recovery_identity(profile):
    """Exact host/QEMU/control generation, independently of the guest boot."""
    from host_peer import host_identity,scale_profile,vm_boot
    root=scale_profile(profile);host=host_identity();vm=vm_boot.capture(root);controls=_recovery_controls(root)
    if host_identity()!=host or vm_boot.capture(root)!=vm or _recovery_controls(root)!=controls:
        raise ValueError('topology recovery generation changed while capturing')
    return dict(hostIdentity=host,vmIdentity=vm,controls=controls)


def verify_recovery_generation(profile,expected):
    if (not isinstance(expected,dict) or set(expected)!={'hostIdentity','vmIdentity','controls'}
            or recovery_identity(profile)!=expected):
        raise ValueError('topology recovery host/QEMU/control generation differs')
    return copy.deepcopy(expected)


@contextlib.contextmanager
def recovery_lock(profile, recheck, disarmed, *, seconds=RECOVERY_LOCK_SECONDS, lock=None, expected=None):
    """Bounded parent-death overlap; retry only the actual shared flock conflict.

    No PID text authorizes a lease. A replaced inode, pin error or unrelated
    RuntimeError is terminal. Recovery gets a separate reserve after waiting.
    """
    path=pathlib.Path(profile['rigRoot'])/'work/bm-test.lock'
    identity=path.stat()
    if path.is_symlink() or not stat.S_ISREG(identity.st_mode):
        raise ValueError('recovery target lock inode unread')
    stamp=(identity.st_dev,identity.st_ino)
    if expected is not None and expected!=dict(device=stamp[0],inode=stamp[1]):
        raise ValueError('recovery target lock differs from controller lease')
    until=time.monotonic()+seconds
    while True:
        current=path.stat()
        if path.is_symlink() or (current.st_dev,current.st_ino)!=stamp:
            raise ValueError('recovery target lock inode changed while waiting')
        recheck()
        if disarmed():yield None;return
        manager=(lock or target_lock)(profile)
        try:lease=manager.__enter__()
        except RuntimeError as error:
            if not isinstance(error.__cause__,BlockingIOError):raise
            if time.monotonic()>=until:raise TimeoutError('bounded recovery target lock wait') from error
            time.sleep(min(.2,max(0,until-time.monotonic())));continue
        try:
            verify_target_lock(profile,lease)
            current=path.stat()
            if path.is_symlink() or (current.st_dev,current.st_ino)!=stamp:
                raise ValueError('recovery target lock inode changed after acquisition')
            recheck()
            yield None if disarmed() else lease
        finally:manager.__exit__(None,None,None)
        return


def topology_disarm(directory, kit_pin, controller):
    """Validate ordinary empty token or a sealed transfer acknowledgement."""
    from host_peer import read_file,decode
    directory=pathlib.Path(directory);marker=directory/'disarm'
    if not marker.exists():return None
    body,_=read_file(marker,1024)
    if body==b'':return dict(exitReason='disarmed')
    raw,pin=read_file(directory/'transfer.json')
    if body!=(pin['sha256']+'\n').encode():raise ValueError('topology transfer disarm token differs')
    ready=decode(raw);transfer,tp=read_file(ready.get('transfer',{}).get('path'))
    if tp!=ready.get('transfer'):raise ValueError('topology transfer record changed')
    value=decode(transfer);ack=ready.get('watchdog',{})
    if (value.get('schema')!=1 or value.get('oldKit')!=kit_pin or value.get('oldDirectory')!=str(directory)
            or value.get('controller')!=controller or ack.get('controller')!=dict(pid=controller['pid'],startTime=controller['start'])
            or ack.get('descriptor')!=value.get('newDescriptor') or ack.get('armed') is not True
            or ack.get('fired') is not False or ack.get('complete') is not False):
        raise ValueError('topology transfer acknowledgement differs')
    descriptor,dp=read_file(value['newDescriptor']['path'])
    if dp!=value['newDescriptor']:raise ValueError('topology transfer descriptor changed')
    descriptor=decode(descriptor)
    if descriptor.get('ownedTopologyRecovery',{}).get('grant')!=value.get('grant'):
        raise ValueError('topology transfer grant differs')
    return dict(exitReason='disarmed',transfer=dict(sha256=pin['sha256'],descriptor=dp,record=tp))


def owned_boot_ready():
    """Refuse unavailable live primitives before output, contact or mutation."""
    if (os.name != 'posix' or not all(hasattr(os,name) for name in ('O_NOFOLLOW','pread'))
            or not hasattr(socket,'AF_UNIX')):
        raise ValueError('managed topology owned boots require POSIX no-follow, pread and Unix serial sockets')


def serial_transition(body, receipt):
    """Accept one exact emitted receipt, shutdown and kernel banner in order."""
    if not isinstance(body, bytes) or len(body) > MAX_SERIAL:
        raise ValueError('owned topology serial byte limit or unread capture')
    receipts = list(re.finditer(rb'(?m)^BM_TOPOLOGY_OWNED:[^\r\n]+\r?$', body))
    shutdowns, banners = list(SHUTDOWN.finditer(body)), list(BANNER.finditer(body))
    if (len(receipts) != 1 or receipts[0].group().rstrip(b'\r') != receipt
            or len(shutdowns) != 1 or len(banners) != 1
            or not receipts[0].end() < shutdowns[0].start() < banners[0].start()):
        raise ValueError('owned topology serial receipt/shutdown/boot continuity differs')
    return dict(receipts=1, shutdowns=1, boots=1, ordered=True)


class TopologyOwnedBoot:
    """Runtime state machine; ordinary PeerProfileGuard remains boot-exact."""
    def __init__(self, vm, loaded, lease, kit, plan, watchdog, guard_directory, inputs_unchanged):
        self.vm, self.loaded, self.lease = vm, copy.deepcopy(loaded), lease
        self.kit = copy.deepcopy(kit)
        if plan != topology(plan.get('variant')):
            raise ValueError('owned topology requires the exact declared plan')
        self.plan = copy.deepcopy(plan)
        self.watchdog, self.guard_directory = watchdog, pathlib.Path(guard_directory)
        self.inputs_unchanged = inputs_unchanged
        self.source = source_hashes()
        self.controller = self._controller()
        self.initial_boot = loaded['descriptor']['guestBootId']
        from peer_profile import _mapping_context
        self.mapping_policy = _mapping_context(loaded['report'], loaded['descriptor'])
        generation=self.kit.get('recoveryIdentity',{})
        if (generation.get('hostIdentity')!=loaded['descriptor']['hostIdentity']
                or generation.get('vmIdentity')!=loaded['descriptor']['vmIdentity']):
            raise ValueError('owned topology recovery generation differs from activation')
        verify_recovery_generation(vm.profile,generation)
        self.boots = {self.initial_boot}
        self.current_boot, self.state = self.initial_boot, 'old'
        self.steps, self.checks = [], []
        self.serial = vm.root/'work/console.log'
        if not hasattr(os, 'O_NOFOLLOW'):
            raise ValueError('owned topology requires POSIX no-follow serial reads')
        self.serial_fd = os.open(self.serial, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            record = os.fstat(self.serial_fd)
            if (not stat.S_ISREG(record.st_mode) or self.serial.is_symlink()
                    or self.serial.resolve() != self.serial
                    or (record.st_dev, record.st_ino) != (self.serial.stat().st_dev, self.serial.stat().st_ino)):
                raise ValueError('owned topology serial file identity unread')
            self.serial_identity = (record.st_dev, record.st_ino)
            self.base = PeerProfileGuard(vm, loaded, lease)
            self.verify('owned-initial', require_qualified=False)
        except BaseException:
            os.close(self.serial_fd)
            self.serial_fd = None
            raise

    @staticmethod
    def _controller():
        return (os.getpid(), process_identity(dict(path=str(os.getpid()), stat=pathlib.Path('/proc/self/stat').read_text()))[1])

    def _scope(self):
        verify_target_lock(self.vm.profile, self.lease)
        if self._controller() != self.controller or source_hashes() != self.source or not self.inputs_unchanged():
            raise ValueError('owned topology controller/source/inputs changed')
        if self.watchdog.poll() is not None or (self.guard_directory/'disarm').exists():
            raise ValueError('owned topology recovery watchdog is not armed')
        watch = json.loads((self.guard_directory/'watchdog.json').read_text())
        if watch.get('armed') is not True or watch.get('fired') is not False or watch.get('complete') is not False:
            raise ValueError('owned topology recovery watchdog proof changed')
        actual, named = os.fstat(self.serial_fd), self.serial.stat()
        if (self.serial.is_symlink() or self.serial.resolve() != self.serial
                or (actual.st_dev, actual.st_ino) != self.serial_identity
                or (named.st_dev, named.st_ino) != self.serial_identity):
            raise ValueError('owned topology serial file rotated')
        return actual

    def _slice(self, step):
        record = self._scope()
        if record.st_size < step['offset'] or record.st_size-step['offset'] > MAX_SERIAL:
            raise ValueError('owned topology serial truncated or byte limit exceeded')
        if os.pread(self.serial_fd, len(step['tail']), step['tailOffset']) != step['tail']:
            raise ValueError('owned topology serial prefix changed')
        body = os.pread(self.serial_fd, record.st_size-step['offset'], step['offset'])
        if len(body) != record.st_size-step['offset']:
            raise ValueError('owned topology serial suffix unread')
        return body

    def _history(self):
        # Earlier captured transitions must remain an exact prefix of this same
        # append-only inode, even after the second transition is requested.
        for step in self.steps:
            if step.get('raw') is not None:
                now = self._slice(step)
                if not now.startswith(step['raw']):
                    raise ValueError('owned topology prior serial transition changed')

    def _config(self, label, hashes):
        for name in PACKAGES:
            body = self.vm.read(label+'-'+name, 'test ! -L /etc/config/'+name+' && cat /etc/config/'+name)
            if digest(body) != hashes[name]:
                raise ValueError('owned topology phase config differs: '+name)

    def _publish(self):
        self.vm.report['topologyOwnedBoot'] = self.report()
        self.vm.save()

    def report(self):
        result = dict(state=self.state, controller=dict(pid=self.controller[0], start=self.controller[1]),
            initialBootId=self.initial_boot, guestBootId=self.current_boot,
            serialIdentity=dict(device=self.serial_identity[0], inode=self.serial_identity[1]),
            steps=[{k: copy.deepcopy(v) for k, v in row.items() if k not in ('raw','tail','receipt')} for row in self.steps],
            checks=copy.deepcopy(self.checks),
            scope='controller-requested observed transitions under one cooperative exclusive rig lease; no report replay or sole-cause attribution')
        if getattr(self,'mapping_policy',strict_context())['mode']=='configured':
            result['mappingPolicy']=copy.deepcopy(self.mapping_policy)
        return result

    def verify(self, label, *, require_qualified=True, vm=None):
        if self.state in ('handoff-consumed','handoff-closed'):
            raise ValueError('owned topology owner consumed; no continuation or replay')
        self._scope(); self._history()
        if self.state == 'old':
            if require_qualified:
                raise ValueError('owned topology workload is not qualified')
            proof = self.base.verify(label)
        else:
            step = self.steps[-1]
            if self.state not in (step['phase']+'-observed', step['phase']+'-qualified'):
                raise ValueError('owned topology transition is not observed')
            if require_qualified and self.state != step['phase']+'-qualified':
                raise ValueError('owned topology workload is not qualified')
            serial_transition(self._slice(step), step['receipt'])
            target = vm or self.vm
            boundary = PeerProfileGuard(target, self.loaded, self.lease)
            boundary.verify_host(label+'-before')
            boot = target.read(label+'-owned-boot', 'cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
            if boot != self.current_boot:
                raise ValueError('owned topology guest boot changed')
            boundary.verify_host(label+'-after')
            self._config(label+'-config', self.kit[step['phase']+'Hashes'])
            boundary.verify_host(label+'-closing')
            closing_boot=target.read(label+'-owned-boot-after', 'cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
            if closing_boot != self.current_boot:
                raise ValueError('owned topology guest boot changed during configuration reads')
            serial_transition(self._slice(step),step['receipt'])
            proof = dict(label=label, verified=True, guestBootId=boot, phase=step['phase'],
                         profile=self.loaded['pin'], transition=step['serialPin'])
        self._scope(); self._history()
        if self.state != 'old':
            # Source/lease/history checks can take time too. End at a current
            # SSH boot and contiguous serial boundary, not a prior prefix check.
            closing_boot=target.read(label+'-owned-boot-final','cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
            if closing_boot != self.current_boot:
                raise ValueError('owned topology guest boot changed at closing boundary')
            serial_transition(self._slice(step),step['receipt'])
        self.checks.append(proof); self._publish()
        return proof

    def trigger(self, phase):
        if (phase == 'candidate' and self.state != 'old'
                or phase == 'original' and self.state not in ('candidate-observed','candidate-qualified')
                or phase not in ('candidate','original')):
            raise ValueError('owned topology phase replay or invalid order')
        self.verify('owned-'+phase+'-pretrigger', require_qualified=False)
        self._config('owned-'+phase+'-preswitch', self.kit['originalHashes' if phase == 'candidate' else 'candidateHashes'])
        record = self._scope()
        tail_offset = max(0, record.st_size-4096)
        nonce = secrets.token_hex(32)
        if any(row.get('nonce') == nonce for row in self.steps):
            raise ValueError('owned topology nonce replay')
        receipt = ('BM_TOPOLOGY_OWNED:'+phase+':'+nonce+':'+self.current_boot+':'+self.kit['switchSha256']).encode('ascii')
        step = dict(phase=phase, nonce=nonce, previousBootId=self.current_boot, offset=record.st_size,
                    tailOffset=tail_offset, tail=os.pread(self.serial_fd, record.st_size-tail_offset, tail_offset), receipt=receipt)
        step['tailSha256'] = digest(step['tail'])
        self.steps.append(step); self.state = phase+'-triggered'; self._publish()
        command = 'sh '+self.kit['remote']+'/switch.sh '+phase+' '+nonce+' '+self.current_boot+' '+self.kit['switchSha256']
        self.vm.ownership()
        # Foreground reboot has no normal LabSession completion marker. Its
        # exact emitted receipt is the bounded trigger acknowledgement.
        path = self.vm.out/('owned-'+phase+'-trigger.console')
        body = b''
        try:
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(3); stream.connect(str(self.vm.serial)); stream.sendall(b'\r')
                body = self.vm.receive(stream, 1, MAX_SERIAL)
                if re.search(rb'root@bm-scale-s500:[^\r\n]*#\s*$', body) is None:
                    raise ValueError('owned topology trigger root console prompt unread')
                stream.sendall((command+'\r').encode('ascii'))
                import time
                end = time.monotonic()+180
                while time.monotonic() < end:
                    body += self.vm.receive(stream, 1, MAX_SERIAL-len(body))
                    if re.search(rb'(?m)^'+re.escape(receipt)+rb'\r?$', body):
                        break
                else:
                    raise ValueError('owned topology trigger receipt deadline exceeded')
        except ConsoleCaptureLimit as error:
            body += error.body
            raise
        finally:
            with path.open('xb') as file: file.write(body)
            step['triggerPin'] = dict(path=str(path), sha256=digest(body), bytes=len(body))
            self._publish()
        self._scope(); self._publish()

    def observe(self, boot):
        step = self.steps[-1]
        if self.state != step['phase']+'-triggered' or not BOOT.fullmatch(boot) or boot in self.boots:
            raise ValueError('owned topology repeated/foreign or out-of-order boot')
        body = self._slice(step)
        observed_path = self.vm.out/('owned-'+step['phase']+'-observed-serial.bin')
        with observed_path.open('xb') as file: file.write(body)
        step['serialObservation'] = dict(path=str(observed_path), sha256=digest(body), bytes=len(body))
        self._publish()
        continuity = serial_transition(body, step['receipt'])
        # Independent transport agreement is required before storing the boot.
        self.vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+boot, 'owned-'+step['phase']+'-new-console', max_bytes=MAX_SERIAL)
        self.base.verify_host('owned-'+step['phase']+'-new-before')
        actual = self.vm.read('owned-'+step['phase']+'-new-ssh', 'cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
        if actual != boot:
            raise ValueError('owned topology console/SSH boot differs')
        self.base.verify_host('owned-'+step['phase']+'-new-after')
        body = self._slice(step); serial_transition(body, step['receipt'])
        self._config('owned-'+step['phase']+'-new-config', self.kit[step['phase']+'Hashes'])
        path = self.vm.out/('owned-'+step['phase']+'-serial.bin')
        with path.open('xb') as file: file.write(body)
        step.update(raw=body, serialPin=dict(path=str(path), sha256=digest(body), bytes=len(body)),
                    continuity=continuity, guestBootId=boot)
        self.boots.add(boot); self.current_boot = boot; self.state = step['phase']+'-observed'
        self.verify('owned-'+step['phase']+'-observed', require_qualified=False)

    def qualify_current(self, reader, forward, dhcp_paths, *, baseline=None):
        """Read and exercise current state in this controller, never import a witness.

        The callback runs the existing flow engine against the immediately read
        identities. Python object scope is a source contract, not an assertion
        of cryptographic unforgeability against arbitrary code in this process.
        """
        phase = self.steps[-1]['phase']
        if (self.state != phase+'-observed'
                or type(reader) is not (TopologyState if phase == 'candidate' else ReferenceState) or reader.vm is not self.vm
                or not callable(forward) or not isinstance(dhcp_paths,dict)):
            raise ValueError('owned topology needs current same-controller readers, not imported qualification')
        if phase == 'candidate':
            if reader.plan != self.plan or baseline is not None:
                raise ValueError('owned topology current reader plan differs')
            names = {lan['name'] for lan in self.plan['lans'] if lan['dhcpClients']}
        else:
            if (reader.wan,reader.lan) != (500,1000) or baseline is None:
                raise ValueError('owned topology original reader/baseline differs')
            context=getattr(self,'mapping_policy',strict_context())
            state_context(baseline,context)
            names = {'original'}
        if set(dhcp_paths) != names:
            raise ValueError('owned topology current DHCP evidence differs')
        dhcp, pins = {}, {}
        for name,path in dhcp_paths.items():
            path=pathlib.Path(path)
            if path.is_symlink() or not path.is_file():
                raise ValueError('owned topology current DHCP evidence unread')
            body=path.read_bytes();dhcp[name]=json.loads(body)
            pins[name]=dict(path=str(path),sha256=digest(body))
        if phase == 'candidate' and reader.proofs != dhcp:
            raise ValueError('owned topology reader DHCP proof differs from current evidence')
        label='owned-'+phase+'-workload'
        self.verify(label+'-before',require_qualified=False)
        before=reader.read(label+'-before')
        if phase=='original':state_context(before,context)
        self.verify(label+'-before-forwarding',require_qualified=False)
        forwarding=forward(before)
        self.verify(label+'-after-forwarding',require_qualified=False)
        after=reader.read(label+'-after')
        if phase == 'candidate':
            if any(before[k] != after[k] for k in ('boot','clients','kernel')):
                raise ValueError('owned topology current workload changed through forwarding')
            proof=None
        else:
            # Both concrete current reads must independently restore the original
            # configuration, kernel, mapping and foreign state after a new boot.
            state_context(after,context)
            if context['mode']=='configured':
                restored_proof(baseline,before,mapping_policy=context)
                proof=restored_proof(baseline,after,mapping_policy=context)
                kernel_transition(before,after,context,cross_outage=False)
            else:
                restored_proof(baseline,before);proof=restored_proof(baseline,after)
            if (not original_inventory_stable(before['inventory'], after['inventory'])
                    or before['snapshot']['boot'] != after['snapshot']['boot']
                    or forwarding.get('guestBootId') != self.current_boot
                    or forwarding.get('dhcpEvidence') != pins['original']):
                raise ValueError('owned topology original current state/flow provenance differs')
        if any(digest(pathlib.Path(pin['path']).read_bytes()) != pin['sha256'] for pin in pins.values()):
            raise ValueError('owned topology current DHCP evidence changed during forwarding')
        self._qualify(after,forwarding,list(dhcp.values()),recovery_proof=proof)
        self.steps[-1]['qualification']['dhcpPins']=pins
        self.steps[-1]['qualification']['currentReader']=type(reader).__name__
        if phase=='original':
            # Retain direct current outputs in memory. A mutable report cannot
            # supply the state/ACK inputs for the rollback bridge.
            self.original_qualification=dict(state=copy.deepcopy(after),forwarding=copy.deepcopy(forwarding),
                statePath=str(self.vm.out/(label+'-after-state.json')),wirePath=pins['original']['path'],proof=copy.deepcopy(proof))
            if context['mode']=='configured':
                self.original_qualification.update(readyState=copy.deepcopy(before),
                    readyStatePath=str(self.vm.out/(label+'-before-state.json')))
        self._publish()
        return dict(state=after,forwarding=forwarding,recoveryProof=proof)

    def rollback_inputs(self, profile, loaded, lease):
        if (type(self) is not TopologyOwnedBoot or self.state!='original-qualified' or lease!=self.lease
                or profile!=self.vm.profile or loaded['pin']!=self.loaded['pin']
                or loaded['descriptor']!=self.loaded['descriptor'] or loaded['report']!=self.loaded['report']):
            raise ValueError('owned topology rollback needs the same qualified owner/profile/lease')
        self.verify('owned-topology-rollback-inputs')
        from host_peer import read_file,decode
        current=self.original_qualification
        state,sp=read_file(current['statePath']);wire,wp=read_file(current['wirePath'])
        if decode(state)!=current['state'] or digest(json.dumps(decode(wire),sort_keys=True).encode())!=self.steps[-1]['qualification']['dhcpSha256'][0]:
            raise ValueError('owned topology rollback current state/ACK changed')
        pins=dict(state=sp,wire=wp)
        context=getattr(self,'mapping_policy',strict_context())
        if context['mode']=='configured':
            ready,rp=read_file(current['readyStatePath'])
            if decode(ready)!=current['readyState']:raise ValueError('owned topology rollback ready state changed')
            state_context(decode(state),context);state_context(decode(ready),context)
            kernel_transition(decode(ready),decode(state),context,cross_outage=False)
            if not original_inventory_stable(decode(ready)['inventory'],decode(state)['inventory']):
                raise ValueError('owned topology rollback ready mapping changed')
            pins['readyState']=rp
        return pins

    def mint_rollback(self, profile, loaded, lease):
        pins=self.rollback_inputs(profile,loaded,lease)
        from host_peer import read_file,decode,save_report,RIG
        if getattr(self,'handoff_grant',None) is not None:raise ValueError('owned topology handoff already staged')
        serials=[]
        for number,step in enumerate(self.steps):
            if number==0:
                body=os.pread(self.serial_fd,self.steps[1]['offset']-step['offset'],step['offset'])
            else:body=self._slice(step)
            serial_transition(body,step['receipt'])
            path=self.vm.out/('owned-topology-'+step['phase']+'-closure.bin')
            with path.open('xb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
            _,pin=read_file(path,MAX_SERIAL)
            serials.append(dict(phase=step['phase'],nonce=step['nonce'],previousBootId=step['previousBootId'],
                guestBootId=step['guestBootId'],offset=step['offset'],serial=pin))
        kit,kpin=read_file(self.guard_directory.parent/'kit.json');backup,bpin=read_file(self.guard_directory.parent/'backup.tar')
        if decode(kit)!=self.kit or digest(backup)!=self.kit['backupSha256']:raise ValueError('owned topology rollback kit changed')
        lock=os.fstat(self.lease)
        serial_record=os.fstat(self.serial_fd);first=self.steps[0]
        serial_live=dict(path=str(self.serial),device=serial_record.st_dev,inode=serial_record.st_ino,
            firstOffset=first['offset'],originalOffset=self.steps[1]['offset'],tailOffset=first['tailOffset'],tail=first['tail'].hex())
        grant=dict(schema=1,kind='owned-topology-rollback',activation=loaded['pin'],descriptor=loaded['descriptorPin'],
            controller=dict(pid=self.controller[0],start=self.controller[1]),source=dict(rig=str(RIG),toolHashes=self.source),
            initialBootId=self.initial_boot,guestBootId=self.current_boot,steps=serials,kit=kpin,backup=bpin,
            state=pins['state'],wire=pins['wire'],forwarding=self.original_qualification['forwarding'],
            qualification=self.steps[-1]['qualification'],oldDirectory=str(self.guard_directory),
            lock=dict(device=lock.st_dev,inode=lock.st_ino),serialLive=serial_live,
            scope='same-process qualified topology owner; rollback only; no guest boot adoption')
        if getattr(self,'mapping_policy',strict_context())['mode']=='configured':
            grant.update(mappingPolicy=copy.deepcopy(self.mapping_policy),
                mappingPolicyWitness=copy.deepcopy(self.original_qualification['state']['mappingPolicyWitness']),
                readyState=pins['readyState'])
        path=self.vm.out/'owned-topology-rollback-grant.json'
        if path.exists():raise ValueError('owned topology handoff grant already exists')
        save_report(path,grant);self.handoff_grant=read_file(path)[1]
        self.verify('owned-topology-grant-minted')
        return self.handoff_grant

    def transfer_watchdog(self, guard, descriptor_pin):
        """Arm acknowledgement → terminal consume → old stop → normal mutation."""
        self.verify('owned-topology-handoff-before')
        from host_peer import read_file,decode,save_report,file_record
        if self.state!='original-qualified' or getattr(self,'handoff_grant',None) is None:
            raise ValueError('owned topology handoff is not staged')
        descriptor,dp=read_file(descriptor_pin['path'])
        descriptor=decode(descriptor)
        if file_record(descriptor_pin['path'])!=descriptor_pin or descriptor.get('ownedTopologyRecovery',{}).get('grant')!=self.handoff_grant:
            raise ValueError('owned topology handoff descriptor differs')
        watch,_=read_file(guard.private/'watchdog.json');ack=decode(watch)
        if (guard.child is None or guard.child.poll() is not None or ack.get('armed') is not True
                or ack.get('fired') is not False or ack.get('complete') is not False
                or ack.get('descriptor')!=dp or ack.get('controller')!=dict(pid=self.controller[0],startTime=self.controller[1])):
            raise ValueError('owned topology new watchdog exact acknowledgement missing')
        _,kit_pin=read_file(self.guard_directory.parent/'kit.json')
        transfer=dict(schema=1,oldKit=kit_pin,oldDirectory=str(self.guard_directory),newDescriptor=dp,
            grant=self.handoff_grant,controller=dict(pid=self.controller[0],start=self.controller[1]),source=self.source)
        path=guard.private/'topology-transfer.json'
        if path.exists():raise ValueError('owned topology transfer record replay')
        save_report(path,transfer);_,tp=read_file(path)
        ready=dict(transfer=tp,watchdog=ack)
        ready_path=guard.private/'topology-transfer-armed.json';save_report(ready_path,ready)
        _,ready_pin=read_file(ready_path)
        self.state='handoff-consumed';self._publish()
        save_report(self.guard_directory/'transfer.json',ready)
        with (self.guard_directory/'disarm').open('xb') as stream:
            stream.write((ready_pin['sha256']+'\n').encode());stream.flush();os.fsync(stream.fileno())
        code=self.watchdog.wait(timeout=10)
        old,old_pin=read_file(self.guard_directory/'watchdog.json');old=decode(old)
        if (code!=0 or old.get('complete') is not True or old.get('fired') is not False
                or old.get('exitReason')!='disarmed' or old.get('transfer',{}).get('sha256')!=ready_pin['sha256']
                or old['transfer'].get('descriptor')!=dp):
            raise ValueError('owned topology old watchdog transfer stop not proved')
        if guard.child.poll() is not None or decode(read_file(guard.private/'watchdog.json')[0])!=ack:
            raise ValueError('owned topology new watchdog changed during transfer stop')
        self.handoff=dict(transfer=tp,armed=ready_pin,oldWatchdog=old,oldWatchdogPin=old_pin,newDescriptor=dp)
        self.vm.report['topologyHandoff']=self.handoff;self.vm.report['watchdog']=old;self._publish()
        return copy.deepcopy(self.handoff)

    def _qualify(self, state, forwarding, dhcp, *, recovery_proof=None):
        phase = self.steps[-1]['phase']
        if self.state != phase+'-observed':
            raise ValueError('owned topology qualification order differs')
        if recovery_proof is not None:
            kernel = recovery_proof.get('kernelProof',{})
            context=getattr(self,'mapping_policy',strict_context())
            allowed=context['mode']=='configured' and context['allocationPolicy']['remap']
            if context['mode']=='configured':
                state_context(state,context)
                if (recovery_proof.get('mappingPolicy')!=context
                        or recovery_proof.get('mappingPolicyWitness')!=state.get('mappingPolicyWitness')
                        or kernel.get('remapAllowed') is not allowed):
                    raise ValueError('owned topology original sealed mapping policy differs')
            good = (phase == 'original' and state.get('snapshot',{}).get('boot','').strip() == self.current_boot
                    and recovery_proof.get('guestBootId') == self.current_boot
                    and kernel.get('wanCount') == 500 and kernel.get('lanCount') == 1000
                    and type(kernel.get('movedClients')) is list and (allowed or not kernel['movedClients'])
                    and kernel.get('clientIdentitiesUnchanged') is True)
            selected = state.get('inventory',{}).get('assignments',[])
        else:
            good = (phase == 'candidate' and state.get('boot') == self.current_boot
                    and state.get('kernel',{}).get('complete') is True
                    and state['kernel'].get('wanCount') == self.plan['expected']['wan']
                    and state['kernel'].get('lanCount') == self.plan['expected']['lan'])
            selected = state.get('clients',[])
        fields=('ip','mac','wan','wanIp','table')+(() if recovery_proof is not None else ('pref',))
        key = lambda row: tuple(row[k] for k in fields)
        count = len(selected)
        expected_count = 1000 if recovery_proof is not None else self.plan['expected']['lan']
        expected_dhcp = [1000] if recovery_proof is not None else sorted(lan['dhcpClients'] for lan in self.plan['lans'] if lan['dhcpClients'])
        if (not good or not count or forwarding.get('complete') is not True
                or count != expected_count
                or len(forwarding.get('selected',[])) != count or len(forwarding.get('observed',[])) != count*2
                or any(any(k not in row or row[k] is None for k in fields) for row in selected+forwarding['selected'])
                or len({row['ip'] for row in selected}) != count or len({row['mac'] for row in selected}) != count
                or sorted(map(key,forwarding['selected'])) != sorted(map(key,selected))
                or not isinstance(dhcp,list) or not dhcp or sorted(row.get('requested',0) for row in dhcp) != expected_dhcp
                or any(row.get('complete') is not True or row.get('guestBootId') != self.current_boot
                       or row.get('reusedAcknowledged') != 0 or row.get('acknowledged') != row.get('requested')
                       or type(row.get('requested')) is not int or row['requested'] <= 0 for row in dhcp)):
            raise ValueError('owned topology current state/forwarding is not qualified')
        try:
            expected={}
            for row in forwarding['selected']:
                token=bytes.fromhex(row['token'])
                if len(token)!=24 or not token.startswith(b'BMS5'):
                    raise ValueError('flow token differs')
                for protocol in ('tcp','udp'):
                    expected[(protocol,(token+protocol[0].encode()).hex())]=row
            if len(expected)!=count*2:
                raise ValueError('flow tokens duplicate')
            VERIFY(forwarding['observed'],expected)
        except (KeyError,TypeError,ValueError,IndexError) as error:
            raise ValueError('owned topology current forwarding source/token/protocol is not qualified') from error
        self.verify('owned-'+phase+'-qualification', require_qualified=False)
        self.steps[-1]['qualification'] = dict(clients=count, flows=count*2, freshAcknowledged=sum(expected_dhcp),
            kernel=True, mapping=True, forwarding=True,
            stateSha256=digest(json.dumps(state, sort_keys=True).encode()),
            forwardingSha256=digest(json.dumps(forwarding, sort_keys=True).encode()),
            dhcpSha256=[digest(json.dumps(row, sort_keys=True).encode()) for row in dhcp])
        if phase=='original' and context['mode']=='configured':
            self.steps[-1]['qualification'].update(mappingPolicy=copy.deepcopy(context),
                mappingPolicyWitness=copy.deepcopy(state['mappingPolicyWitness']))
        self.state = phase+'-qualified'; self._publish()

    def measurement_guard(self, vm, loaded, lease):
        if (type(self) is not TopologyOwnedBoot or lease != self.lease
                or loaded != self.loaded or vm.profile != self.vm.profile
                or self.state != 'candidate-qualified'):
            raise ValueError('owned topology measurement witness/lease/profile differs')
        self.verify('owned-measurement-entry')
        owner = self
        class Guard:
            def verify(self, label):
                return owner.verify(label, vm=vm)
        return Guard()

    def close(self):
        if self.serial_fd is not None:
            os.close(self.serial_fd); self.serial_fd = None


class OriginalPeerIdentityGuard:
    """Fresh read-only original-server pins; no activation or rollback grant."""
    def __init__(self, vm, lease):
        from peer_profile import ORIGINAL_CONFIG, ORIGINAL_MODULE
        self.vm, self.lease = vm, lease
        self.controller = TopologyOwnedBoot._controller()
        self.source = source_hashes()
        verify_target_lock(vm.profile, lease)
        self.expected = self._capture('original-peer-opening')
        if (self.expected['config']['sha256'] != ORIGINAL_CONFIG
                or self.expected['module']['sha256'] != ORIGINAL_MODULE):
            raise ValueError('original peer config/module differs from the supported original server')
        boot = vm.read('original-peer-boot', 'cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
        if not BOOT.fullmatch(boot):raise ValueError('original peer guest boot unread')
        self.initial_boot = boot
        self.verify('original-peer-initial')

    def _capture(self, label):
        from host_peer import scale_profile, peer_capture, file_record, loaded_module, read_text, MAX_CONFIG, MAX_MODULE, MODULE
        from types import SimpleNamespace
        root = scale_profile(self.vm.profile)
        generation = recovery_identity(self.vm.profile)
        peer = peer_capture(root).identity(full=True)
        config = file_record(root/'work/accel-ppp.conf', MAX_CONFIG)
        module_path = root/'work/accel-ppp/build'/MODULE
        module = file_record(module_path, MAX_MODULE)
        mapped = loaded_module(peer, module_path,
            SimpleNamespace(proc_read=lambda _label,path:read_text(path).encode()), label+'-maps')
        if (mapped['file'] != module or peer_capture(root).identity(full=True) != peer
                or recovery_identity(self.vm.profile) != generation):
            raise ValueError('original peer identity changed during capture')
        return dict(generation=generation, peer=peer, config=config, module=module,
                    loadedBuildFiles=mapped['loadedBuildFiles'])

    def verify_host(self, label, *, vm=None):
        target = vm or self.vm
        if (target.profile != self.vm.profile or TopologyOwnedBoot._controller() != self.controller
                or source_hashes() != self.source):
            raise ValueError('original peer controller/profile/source changed')
        verify_target_lock(target.profile, self.lease)
        if self._capture(label) != self.expected:
            raise ValueError('original peer host/QEMU/process/config/module generation changed')
        verify_target_lock(target.profile, self.lease)
        if TopologyOwnedBoot._controller() != self.controller or source_hashes() != self.source:
            raise ValueError('original peer closing controller/source changed')
        return dict(label=label, verified=True, ownerMode='original-peer',
                    scope='fresh sequential host/QEMU/peer/config/module identity; no boot continuation or workload grant')

    def verify(self, label):
        self.verify_host(label+'-before')
        boot = self.vm.read(label+'-boot', 'cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
        if boot != self.initial_boot:raise ValueError('original peer guest boot changed without owned transition')
        self.verify_host(label+'-after')
        return dict(label=label, verified=True, guestBootId=boot, ownerMode='original-peer')


class OriginalPeerMeasurementOwner(TopologyOwnedBoot):
    """Same-process ordinary owner reusing the tested token/serial switch paths.

    Only observe() can advance the guest boot after an issued exact transition.
    Host peer pins never advance. No managed profile or peer handoff is minted.
    """
    def __init__(self, vm, guard, lease, kit, plan, watchdog, guard_directory, inputs_unchanged,
                 *, reference, baseline, sticky, wire_path, capture_path, forward_path):
        from host_peer import read_file, decode, workload_inputs
        from cold_boot import sticky_proof, traffic_proof, forwarding_proof
        from dhcp_wire import active_leases, verified_clients
        import ipaddress
        if (type(guard) is not OriginalPeerIdentityGuard or guard.vm is not vm or guard.lease != lease
                or type(reference) is not ReferenceState or reference.vm is not vm
                or (reference.wan,reference.lan) != (500,1000) or not callable(inputs_unchanged)
                or plan.get('variant') not in ('multi','mixed') or plan != topology(plan['variant'])):
            raise ValueError('original peer owner requires current same-process readers, guard and declared topology')
        self.vm, self.base, self.lease = vm, guard, lease
        self.kit, self.plan = copy.deepcopy(kit), copy.deepcopy(plan)
        self.watchdog, self.guard_directory = watchdog, pathlib.Path(guard_directory)
        self.inputs_unchanged, self.source = inputs_unchanged, source_hashes()
        self.controller = self._controller()
        self.initial_boot = self.current_boot = guard.initial_boot
        self.boots, self.state, self.steps, self.checks = {self.initial_boot}, 'old', [], []
        self.mapping_policy = strict_context()
        self.reference_pins = {}
        self.serial = vm.root/'work/console.log';self.serial_fd = None
        owned_boot_ready()
        verify_recovery_generation(vm.profile,self.kit['recoveryIdentity'])
        if self.kit['recoveryIdentity'] != guard.expected['generation']:
            raise ValueError('original peer owner kit generation differs from fresh identity')
        from host_peer import path_no_links
        path_no_links(self.serial)
        self.serial_fd = os.open(self.serial,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            record,named = os.fstat(self.serial_fd),self.serial.stat()
            if (not stat.S_ISREG(record.st_mode) or record.st_nlink != 1
                    or (record.st_dev,record.st_ino) != (named.st_dev,named.st_ino)):
                raise ValueError('original peer serial identity unread')
            self.serial_identity = (record.st_dev,record.st_ino)
            self.verify('original-owner-baseline-before',require_qualified=False)
            wire,wp = read_file(wire_path,8*1024**2);wire=decode(wire)
            capture,cp = read_file(capture_path,8*1024**2);capture=decode(capture)
            flow,fp = read_file(forward_path,8*1024**2);flow=decode(flow)
            if (capture.get('case') != 'DHCP-before-boot' or capture.get('complete') is not True
                    or capture.get('guestBootId') != self.initial_boot or capture.get('wireReport') != wire
                    or capture.get('input') != dict(path=wp['path'],sha256=wp['sha256'])
                    or any(capture.get(k) is not True for k in ('configUnchanged','bootUnchanged',
                        'inputUnchanged','sourceUnchanged','namespaceRestored'))):
                raise ValueError('original peer current DHCP capture scope differs')
            leases = active_leases(capture['leaseText'],capture['serverTime'])
            verified_clients(wire,ipaddress.ip_interface('10.10.0.1/21'),self.initial_boot,1000,leases)
            workload_inputs(baseline,wire)
            sticky_proof(sticky,baseline['inventory'])
            forwarding = forwarding_proof(flow,baseline,dict(path=wp['path'],sha256=wp['sha256']))
            current = reference.read('original-owner-current-after-forwarding')
            workload_inputs(current,wire)
            traffic = traffic_proof(baseline,current)
            sticky_proof(sticky,current['inventory'])
            if current['snapshot']['boot'].strip() != self.initial_boot:
                raise ValueError('original peer baseline boot differs')
            self.reference_pins = dict(wire=wp,capture=cp,forwarding=fp)
            self.original_proof = dict(kernel=traffic,forwarding=forwarding,sticky=True,currentAck=True,
                baselineSha256=digest(json.dumps(baseline,sort_keys=True).encode()),
                currentSha256=digest(json.dumps(current,sort_keys=True).encode()))
            self._config('original-owner-current-config',self.kit['originalHashes'])
            self.verify('original-owner-baseline-after',require_qualified=False)
        except BaseException:
            self.close();raise

    def _scope(self):
        from host_peer import read_file
        record = super()._scope()
        verify_recovery_generation(self.vm.profile,self.kit['recoveryIdentity'])
        watch = json.loads((self.guard_directory/'watchdog.json').read_text())
        if watch.get('recoveryIdentity') != self.kit['recoveryIdentity']:
            raise ValueError('original peer watchdog generation differs')
        for pin in self.reference_pins.values():
            if read_file(pin['path'],8*1024**2)[1] != pin:
                raise ValueError('original peer baseline evidence changed')
        return record

    def _publish(self):
        self.vm.report['originalPeerOwner'] = self.report();self.vm.save()

    def report(self):
        result = super().report()
        result.update(ownerMode='original-peer',peerIdentity=copy.deepcopy(self.base.expected),
            originalQualification=copy.deepcopy(getattr(self,'original_proof',None)),
            referencePins=copy.deepcopy(self.reference_pins),managedActivation=False,
            scope='same-process original-peer ordinary topology owner; tested token/serial transitions; no peer activation, recovery-feature acceptance or report replay')
        return result

    def verify(self, label, *, require_qualified=True, vm=None):
        if self.state not in ('old','candidate-observed','candidate-qualified','original-observed','original-qualified'):
            raise ValueError('original peer transition is not observed or owner closed')
        self._scope();self._history()
        target = vm or self.vm
        self.base.verify_host(label+'-before',vm=target)
        if self.state == 'old':
            if require_qualified:raise ValueError('original peer topology workload is not qualified')
            self.base.verify(label)
            hashes = self.kit['originalHashes']
        else:
            step = self.steps[-1]
            if self.state not in (step['phase']+'-observed',step['phase']+'-qualified'):
                raise ValueError('original peer phase order differs')
            if require_qualified and self.state != step['phase']+'-qualified':
                raise ValueError('original peer topology workload is not qualified')
            serial_transition(self._slice(step),step['receipt'])
            hashes = self.kit[step['phase']+'Hashes']
        boot = target.read(label+'-original-owner-boot','cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
        if boot != self.current_boot:raise ValueError('original peer topology guest boot changed')
        self._config(label+'-config',hashes)
        self.base.verify_host(label+'-after',vm=target)
        self._scope();self._history()
        closing = target.read(label+'-original-owner-final-boot','cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
        if closing != self.current_boot:raise ValueError('original peer topology closing guest boot changed')
        if self.state != 'old':serial_transition(self._slice(step),step['receipt'])
        proof = dict(label=label,verified=True,ownerMode='original-peer',guestBootId=boot,state=self.state)
        self.checks.append(proof);self._publish();return proof

    def measurement_guard(self, vm, lease):
        if (type(self) is not OriginalPeerMeasurementOwner or lease != self.lease
                or vm.profile != self.vm.profile or self.state != 'candidate-qualified'):
            raise ValueError('original peer measurement requires same qualified owner/profile/lease')
        self.verify('original-owner-measurement-entry',vm=vm)
        owner = self
        class Guard:
            def verify(self,label):return owner.verify(label,vm=vm)
        return Guard()

    def close(self):
        super().close();self.state='closed'
