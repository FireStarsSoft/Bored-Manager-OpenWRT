"""Finite proto-none actor protocol for an existing leased isolated-VM owner.

This module makes no SSH/process calls and acquires no replacement lease. The
owner must implement fresh bounded reads, same-process verify_target_lock,
console/backup validation, direct-child supervision and durable raw capture.
Typed projections and fixture tests do not prove those live transport duties.
"""
from dataclasses import dataclass
import contextlib
import copy
import hashlib
import json
import math
import re
from typing import Literal, Mapping, Protocol

NAMES = tuple(f'bmg01_{index:03d}' for index in range(1, 6))
OBJECTS = tuple('network.interface.' + name for name in NAMES)
BRIDGE = 'bm-n1g'
DAEMONS = ('netifd', 'ubusd', 'bm-agent', 'bm-pppoe', 'bm-wanbind')
INVARIANTS = frozenset(('configuration', 'packages', 'firmware', 'rules4', 'rules6',
                        'routes4', 'routes6', 'addresses', 'nft', 'hotplugSources', 'firewallZones'))
MAX_BYTES = 128 * 1024
MAX_RECORD = 32 * 1024
# Resource snapshots include the full current netifd child argv cohort. The
# measured 500-client frame is 252305 bytes; this finite allowance is specific
# to resource rows, not RPC/event rows or volatile configuration files.
RESOURCE_MAX_RECORD = 512 * 1024
MAX_PHASE_SECONDS = 10
LEGACY_DRIVER_SHA256 = 'f66614c428e44693e25ea6d2fca464486874112f43a39cf93788b647b96ccbe7'
LEGACY_CLEANUP_SHA256 = '0d6c05fe97c3678c51d55c4a11d4fc7ae63182266c0ad50efaccbe9bcc7c10c9'
Phase = Literal['create', 'up', 'status', 'remove', 'cleanup', 'resources']


class ActorProtocolError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ActorProtocolError(message)


def sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def digest(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'unread SHA256')
    return value


def integer(value, minimum=0):
    require(type(value) is int and value >= minimum, 'unread integer')
    return value


def stamp(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
            'unread guest CLOCK_MONOTONIC')
    return value


@dataclass(frozen=True)
class OrdinaryTarget:
    """Closed isolated targets; no arbitrary hostname/port or workload override."""
    name: str
    host: str
    port: int
    role: str
    wan: int
    lan: int

    def key(self):
        require(type(self.port) is type(self.wan) is type(self.lan) is int,
                'ordinary target integer types')
        key=(self.name,self.host,self.port,self.role,self.wan,self.lan)
        require(key in (('bm-upgrade-acceptance','127.0.0.1',2223,'upgrade',0,0),
                        ('bm-scale-s500','127.0.0.1',2222,'scale',500,1000)),
                'ordinary exact isolated target/workload required')
        return key

    def document(self):
        self.key()
        return dict(name=self.name,host=self.host,port=self.port,role=self.role,wan=self.wan,lan=self.lan)

    def wire(self):
        self.key()
        return self.name+':'+self.host+':'+str(self.port)


IDLE_TARGET=OrdinaryTarget('bm-upgrade-acceptance','127.0.0.1',2223,'upgrade',0,0)
SCALE_TARGET=OrdinaryTarget('bm-scale-s500','127.0.0.1',2222,'scale',500,1000)


def target_context(profile=None):
    if profile is None:return IDLE_TARGET
    require(type(profile) is dict,'ordinary target profile unread')
    for context in (IDLE_TARGET,SCALE_TARGET):
        if (profile.get('name'),profile.get('host'),profile.get('port'),profile.get('role'))==context.key()[:4]:
            require(type(profile.get('port')) is int,'ordinary target port type')
            return context
    raise ActorProtocolError('ordinary exact isolated target profile required')


def owner_target(owner):
    context=getattr(owner,'target_context',IDLE_TARGET)
    require(type(context) is OrdinaryTarget,'ordinary target context type')
    context.key()
    return SCALE_TARGET if context.key()==SCALE_TARGET.key() else IDLE_TARGET


def stamp_target(row, owner):
    context=owner_target(owner)
    if context is SCALE_TARGET:row['targetContext']=context.document()
    return row


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    start_ticks: str
    executable_sha256: str

    def key(self):
        integer(self.pid, 1)
        require(isinstance(self.start_ticks, str) and re.fullmatch('[0-9]+', self.start_ticks),
                'unread process start ticks')
        return self.pid, self.start_ticks, digest(self.executable_sha256)


@dataclass(frozen=True)
class OwnerFence:
    # lease_id is a durable run identity, never a substitute for a locked fd.
    run_id: str
    lease_id: str
    boot_id: str
    source_sha256: str
    actor_sha256: str
    console_sha256: str
    backup_sha256: str
    processes: Mapping[str, ProcessIdentity]
    observed_ns: int
    target: str = 'bm-upgrade-acceptance'
    host: str = '127.0.0.1'
    port: int = 2223

    def key(self):
        context=target_context(dict(name=self.target,host=self.host,port=self.port,
                                    role='scale' if self.target=='bm-scale-s500' else 'upgrade'))
        require(type(self.port) is int, 'unread target port')
        require(re.fullmatch('[0-9a-f]{32}', self.run_id or '') and
                re.fullmatch('[0-9a-f]{32}', self.lease_id or ''), 'unread owner run/lease identity')
        require(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', self.boot_id or ''),
                'unread boot identity')
        require(set(self.processes) == set(DAEMONS), 'complete five-daemon identity required')
        values = tuple((name, self.processes[name].key()) for name in DAEMONS)
        require(len({value[1][0] for value in values}) == len(DAEMONS), 'duplicate daemon PID')
        integer(self.observed_ns)
        return (self.run_id, self.lease_id, self.boot_id, digest(self.source_sha256),
                digest(self.actor_sha256), digest(self.console_sha256), digest(self.backup_sha256), values) + (
                    (context.key(),) if context is SCALE_TARGET else ())


@dataclass(frozen=True)
class VolatileState:
    exists: bool
    body: bytes = b''
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None

    def validate(self):
        require(type(self.exists) is bool and isinstance(self.body, bytes) and len(self.body) <= MAX_BYTES,
                'volatile state unread/capped')
        if self.exists:
            integer(self.mode); integer(self.uid); integer(self.gid)
            require(self.mode <= 0o7777 and b'\x00' not in self.body, 'volatile metadata/body malformed')
        else:
            require(self.body == b'' and self.mode is self.uid is self.gid is None,
                    'absent volatile file has unexpected content/metadata')


def owned_volatile_delta(original: VolatileState, current: VolatileState) -> bool:
    """Port of the retained owned-section cleanup; preserve original absence too."""
    original.validate(); current.validate()
    owned = {name.encode() for name in NAMES}

    def owned_line(line):
        key, separator, unused = line.partition(b'=')
        parts = key.split(b'.')
        return bool(separator and len(parts) >= 2 and parts[0] == b'network' and parts[1] in owned
                    and all(re.fullmatch(rb'[A-Za-z0-9_]+', part) for part in parts[1:]))

    require(not any(owned_line(line) for line in original.body.splitlines(keepends=True)),
            'owned volatile sections preexist')
    require(not original.exists or current.exists, 'original volatile file disappeared')
    if original.exists:
        require((original.mode, original.uid, original.gid) == (current.mode, current.uid, current.gid),
                'foreign volatile metadata delta')
    retained = b''.join(line for line in current.body.splitlines(keepends=True) if not owned_line(line))
    require(retained == original.body, 'foreign volatile delta; restoration refused')
    return True


@dataclass(frozen=True)
class BridgeState:
    ifindex: int
    kind: str
    ports: tuple[str, ...]
    addresses: tuple[str, ...]
    routes: tuple[str, ...]
    master: str | None = None

    def key(self):
        integer(self.ifindex, 1)
        require(self.kind == 'bridge' and self.ports == self.addresses == self.routes == ()
                and self.master is None, 'bridge must remain empty, portless and unrouted')
        return self.ifindex, self.kind, self.ports, self.addresses, self.routes, self.master


@dataclass(frozen=True)
class BridgeOwnership:
    run_id: str
    ifindex: int


@dataclass(frozen=True)
class FixtureState:
    protocol: str
    dynamic: bool
    autostart: bool
    up: bool
    device: str | None
    addresses: tuple[str, ...] = ()
    routes: tuple[str, ...] = ()
    zone: str | None = None

    def validate(self, up):
        # netifd's explicit up enables autostart; auto:false is the create state.
        require(self.protocol == 'none' and self.dynamic is True and self.autostart is up
                and self.up is up and self.addresses == self.routes == () and self.zone is None,
                'fixture protocol/state/zone/address/route differs')
        require(self.device in ((BRIDGE,) if up else (None, BRIDGE)), 'fixture carrier differs')


@dataclass(frozen=True)
class ActorState:
    # Complete projections of finite reads, not cached configuration counts.
    hashes: Mapping[str, str]
    objects: tuple[str, ...]
    links: tuple[str, ...]
    bridge: BridgeState | None
    fixtures: Mapping[str, FixtureState]
    volatile: VolatileState
    children: tuple[ProcessIdentity, ...]
    observed_ns: int
    reads_complete: bool
    backend: str
    guard_armed: bool
    wan_count: int
    lan_count: int
    hotplug_audit_sha256: str
    firewall_fixture_matches: tuple[str, ...]
    active_jobs: tuple[str, ...] = ()
    hotplug_running: bool = False

    def validate(self, target=IDLE_TARGET):
        require(type(target) is OrdinaryTarget,'ordinary state target context type');target.key()
        require(self.reads_complete is True, 'state reads incomplete/capped')
        require(set(self.hashes) == INVARIANTS, 'complete invariant planes required')
        for value in self.hashes.values(): digest(value)
        require(isinstance(self.objects, tuple) and len(self.objects) == len(set(self.objects)) and
                all(isinstance(name, str) and name.startswith('network.interface.') for name in self.objects),
                'interface inventory unread/duplicate')
        require(isinstance(self.links, tuple) and len(self.links) == len(set(self.links)) and
                all(isinstance(name, str) and name for name in self.links), 'link inventory unread/duplicate')
        require((self.bridge is None) == (BRIDGE not in self.links), 'bridge inventory disagrees')
        if self.bridge is not None: self.bridge.key()
        self.volatile.validate(); integer(self.observed_ns)
        children = tuple(child.key() for child in self.children)
        require(len({child[0] for child in children}) == len(children), 'duplicate child identity')
        require(self.backend == 'ucode' and self.guard_armed is False, 'ucode and unarmed guard required')
        integer(self.wan_count); integer(self.lan_count)
        require((self.wan_count,self.lan_count)==(target.wan,target.lan),
                'ordinary actor workload differs from exact target')
        digest(self.hotplug_audit_sha256)
        require(self.firewall_fixture_matches == (), 'fixture firewall zone match refused')
        require(isinstance(self.active_jobs, tuple) and all(isinstance(job, str) for job in self.active_jobs)
                and type(self.hotplug_running) is bool, 'job/hotplug census unread')
        require(self.active_jobs == (), 'foreign active job detected')


@dataclass(frozen=True)
class DriverCapture:
    stdout: bytes
    stderr: bytes
    exit_code: int


@dataclass(frozen=True)
class PhaseProof:
    phase: Phase
    raw_sha256: str
    requests: tuple[dict, ...]
    resources: tuple[dict, ...]
    started: float
    finished: float


def _json(line):
    def pairs(items):
        value = {}
        for key, entry in items:
            require(key not in value, 'duplicate JSON key')
            value[key] = entry
        return value
    try:
        return json.loads(line, object_pairs_hook=pairs,
                          parse_constant=lambda value: (_ for _ in ()).throw(ActorProtocolError('nonfinite JSON')))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ActorProtocolError('malformed driver JSON') from error


def phase_plan(phase: Phase) -> tuple[dict, ...]:
    require(phase in ('create', 'up', 'status', 'remove', 'cleanup', 'resources'), 'unknown driver phase')
    planned = []
    for name, obj in zip(NAMES, OBJECTS):
        if phase == 'create':
            planned.append(dict(interface=name, object='network', method='add_dynamic', arguments=dict(
                name=name, proto='none', auto=False, force_link=True, defaultroute=False, peerdns=False)))
            planned.append(dict(interface=name, object=obj, method='add_device',
                                arguments={'name': BRIDGE, 'link-ext': True}))
        elif phase != 'resources':
            planned.append(dict(interface=name, object=obj, method='remove' if phase == 'cleanup' else phase,
                                arguments={}))
    return tuple(planned)


def driver_phase_bytes(phase: Phase) -> int:
    phase_plan(phase)
    return (1 if phase == 'resources' else 2) * (RESOURCE_MAX_RECORD + 1) + MAX_BYTES


def driver_frame_rows(raw: bytes, phase: Phase) -> list[dict]:
    """Bound the fixed resource/RPC framing without qualifying process epochs."""
    plan = phase_plan(phase)
    require(isinstance(raw, bytes) and 0 < len(raw) <= driver_phase_bytes(phase)
            and raw.endswith(b'\n'), 'driver bytes incomplete/capped')
    lines = raw.splitlines()
    require(len(lines) == len(plan) + (2 if phase == 'resources' else 3), 'driver row count/cap differs')
    resource_indexes = {0} if phase == 'resources' else {0, len(lines)-2}
    require(all(0 < len(line) <= (RESOURCE_MAX_RECORD if index in resource_indexes else MAX_RECORD)
                for index, line in enumerate(lines)), 'driver row count/cap differs')
    require(sum(len(line)+1 for index, line in enumerate(lines) if index not in resource_indexes) <= MAX_BYTES,
            'driver nonresource bytes capped')
    rows = [_json(line) for line in lines]
    require(all(isinstance(row, dict) and row.get('phase') == phase for row in rows), 'driver phase/schema differs')
    require(all(rows[index].get('kind') == 'resources' for index in resource_indexes)
            and rows[-1].get('kind') == 'done'
            and (phase == 'resources' or all(row.get('kind') == 'request' for row in rows[1:-2])),
            'driver resource/request/footer framing differs')
    return rows


def parse_driver_phase(capture: DriverCapture, phase: Phase,
                       identities: Mapping[str, ProcessIdentity]) -> PhaseProof:
    """Require every RPC result, full resources, exact plan and closed footer.

    Raw captures must be durably saved by the owner *before* this parser. A
    rejected/partial capture remains failed evidence; it is never discarded.
    """
    plan = phase_plan(phase)
    raw = capture.stdout
    require(type(capture.exit_code) is int and capture.exit_code == 0 and capture.stderr == b'',
            'driver exit/stderr failed')
    rows = driver_frame_rows(raw, phase)
    require(all(isinstance(row, dict) and row.get('phase') == phase for row in rows), 'driver phase/schema differs')
    require(rows[0].get('kind') == 'resources' and rows[-1].get('kind') == 'done',
            'driver initial resources/footer missing')
    resource_rows = [rows[0]] if phase == 'resources' else [rows[0], rows[-2]]
    require(all(row.get('kind') == 'resources' for row in resource_rows), 'driver closing resources missing')
    require(set(identities) == set(DAEMONS), 'driver identity set differs')
    previous = stamp(rows[0].get('monotonic'))
    for index, row in enumerate(resource_rows):
        require(type(row.get('attempted')) is int and row['attempted'] == (0 if index == 0 else len(plan)),
                'resource attempted count differs')
        integer(row.get('memAvailableKiB'))
        if phase != 'cleanup': require(row['memAvailableKiB'] >= 262144, '256MiB RAM reserve failed')
        procs = row.get('processes')
        require(isinstance(procs, dict) and set(procs) == set(DAEMONS), 'resource daemon set differs')
        for name, wanted in identities.items():
            proc = procs[name]
            require(isinstance(proc, dict) and type(proc.get('pid')) is int and proc['pid'] == wanted.pid,
                    'resource PID differs')
            for key in ('rssKiB', 'fds', 'softLimit'): integer(proc.get(key))
            require(proc['softLimit'] > 0, 'resource FD limit unread')
            if phase != 'cleanup': require(proc['fds'] < proc['softLimit'] * .8, '80% FD reserve failed')
            stat = proc.get('procStat')
            require(isinstance(stat, str) and (match := re.fullmatch(r'(\d+) \(.*\) ([A-Z]) (.+)', stat.strip())),
                    'resource process stat unread')
            fields = match[3].split()
            require(len(fields) >= 19 and match[1] == str(wanted.pid) and fields[18] == wanted.start_ticks,
                    'resource process start identity differs')
        require(isinstance(row.get('netifdChildren'), list) and isinstance(row.get('systemStat'), str)
                and row['systemStat'].startswith('cpu '), 'resource children/system stat unread')
        for child in row['netifdChildren']:
            require(isinstance(child, dict) and type(child.get('pid')) is int and child['pid'] > 0
                    and isinstance(child.get('command'), str), 'resource child unread')
    requests = rows[1:-2] if phase != 'resources' else []
    for row, wanted in zip(requests, plan):
        require(row.get('kind') == 'request' and all(row.get(key) == value for key, value in wanted.items()),
                'driver RPC plan/order differs')
        # Equality alone would accept bool/int substitutions in arguments.
        require(json.dumps(row.get('arguments'), sort_keys=True, separators=(',', ':')) ==
                json.dumps(wanted['arguments'], sort_keys=True, separators=(',', ':')), 'driver RPC argument types differ')
        begin, end = stamp(row.get('started')), stamp(row.get('finished'))
        require(previous <= begin <= end, 'driver RPC clock order differs')
        previous = end
        status = row.get('status')
        require('reply' in row and 'status' in row and (status is None or type(status) is int),
                'driver RPC return/error missing')
        accepted = status is None or status == 0 or (phase == 'cleanup' and status == 4)
        if phase == 'status': accepted = accepted and isinstance(row['reply'], dict) and row['reply'].get('up') is True
        require(row.get('accepted') is True and accepted, 'driver RPC rejected')
    closing = stamp(resource_rows[-1].get('monotonic'))
    require(closing >= previous, 'driver resource clock order differs')
    footer = rows[-1]
    finished = stamp(footer.get('monotonic'))
    require(type(footer.get('attempted')) is int and footer['attempted'] == len(plan)
            and type(footer.get('failures')) is int and footer['failures'] == 0 and finished >= closing,
            'driver completion differs')
    if phase != 'resources':
        require(footer.get('clock') == 'guest CLOCK_MONOTONIC' and
                0 <= stamp(footer.get('elapsedSeconds')) <= MAX_PHASE_SECONDS,
                'driver phase clock/deadline differs')
    require(finished - stamp(rows[0]['monotonic']) <= MAX_PHASE_SECONDS, 'driver measured phase exceeded 10s')
    return PhaseProof(phase, sha256(raw), tuple(requests), tuple(resource_rows), rows[0]['monotonic'], finished)


@dataclass(frozen=True)
class DrainProof:
    children: tuple[ProcessIdentity, ...]
    stable_seconds: float


class ActorOwner(Protocol):
    """Same LabSession/lease; every operation uses bounded saved reads/children.

    check must verify_target_lock, QEMU ownership, current boot/process/source,
    original publisher RPC, console and verified backup on *every* call. state
    must retain complete raw planes/status reads and current exact hotplug body
    audit (00-netstate,20-firewall,dispatcher), never infer a zone from absence
    of events. Bridge creation/deletion and volatile restoration use current
    compare-and-set identity/readback; errors/uncertain writes are never replayed.
    """
    def check(self, label: str) -> OwnerFence: ...
    def state(self, label: str) -> ActorState: ...
    def create_bridge(self) -> BridgeOwnership: ...
    def run_driver(self, phase: Phase, *, timeout_seconds: int) -> DriverCapture: ...
    def wait_absent(self, *, timeout_seconds: int) -> ActorState: ...
    def drain_hotplug(self, expected: tuple[ProcessIdentity, ...]) -> DrainProof: ...
    def delete_bridge(self, ownership: BridgeOwnership, expected: BridgeState) -> None: ...
    def restore_volatile(self, original: VolatileState, expected: VolatileState) -> None: ...
    # Atomic durable save. If publication raises after replacement, the caller
    # must durably demote its outer result too; this module retries demotion once.
    def record(self, report: dict) -> None: ...


class ActorCollector(Protocol):
    """Existing bounded collector; arm and each before_up prove child active.

    before_up must check owner/lease/source, original generation, startup receipt
    and remaining time in its existing <=10s window. finish supervises/reaps its
    owned child, removes only owned artifacts and returns readable completion
    with clock='guest CLOCK_MONOTONIC', started/finished (actual capture header
    and footer seconds), seconds (declared recording duration1..10), and rawSha256.
    Every up bracket must be inside [started,min(finished,started+seconds));
    footer teardown tolerance is not additional recording time. This protocol
    accepts one capture window; a paired collector must additionally supply
    its actual intersection as recordingStarted/recordingFinished. An honest complete short
    remaining window can still fail this actor.
    No source publication time or product lineage is inferred from this token.
    """
    def arm(self) -> None: ...
    def before_up(self) -> None: ...
    def finish(self) -> Mapping[str, object]: ...


def cleanup_owned_actor(owner: ActorOwner, original: ActorState, ownership: BridgeOwnership, *, actor_sha256: str, report: dict) -> None:
    """The ordinary ordered undo, shared with exact proved failed-run undo.

    This never creates/up's fixtures or acquires/adopts ownership. Its caller
    supplies the original baseline and independently proved bridge ownership.
    """
    key = None; previous_ns = original.observed_ns
    def save(): owner.record(report)
    def fence(label):
        nonlocal key, previous_ns
        got=owner.check(label); current=got.key()
        require((got.target,got.host,got.port)==owner_target(owner).key()[:3],'cleanup target context differs')
        require(got.actor_sha256==actor_sha256,'cleanup actor source pin differs')
        if key is None:key=current
        require(current==key and got.observed_ns>=previous_ns,'cleanup owner generation/source/clock drift')
        previous_ns=got.observed_ns;return got
    def state(label,read=None):
        nonlocal previous_ns
        got=owner.state(label) if read is None else read();got.validate(owner_target(owner))
        require(got.observed_ns>=previous_ns,'cleanup state clock moved backwards')
        previous_ns=got.observed_ns
        require(dict(got.hashes)==dict(original.hashes) and got.hotplug_audit_sha256==original.hotplug_audit_sha256,'cleanup network invariant/hotplug drift')
        return got
    def absent(got):
        require(not any(name.startswith('network.interface.bmg') for name in got.objects) and not got.fixtures and got.objects==original.objects,'fixture namespace not independently absent')
    def bridge_owned(got):
        require(key is not None and ownership.run_id==key[0] and got.bridge is not None and got.bridge.ifindex==ownership.ifindex,'bridge ownership unproved')
        got.bridge.key();require(set(got.links)==set(original.links)|{BRIDGE},'foreign link delta')
    fence('cleanup-publisher-before')
    before=state('cleanup-owned-before-remove');bridge_owned(before)
    require(set(before.fixtures)<=set(NAMES) and set(before.objects)==set(original.objects)|{'network.interface.'+name for name in before.fixtures},'cleanup foreign registry delta')
    for fixture in before.fixtures.values():fixture.validate(fixture.up)
    report['cleanup'].append('publisher available');save()
    current=fence('cleanup-remove-before');raw=owner.run_driver('cleanup',timeout_seconds=MAX_PHASE_SECONDS)
    phase=dict(phase='cleanup',stdoutSha256=sha256(raw.stdout),stderrSha256=sha256(raw.stderr),exit=raw.exit_code,complete=False)
    report['phases'].append(phase);save();proof=parse_driver_phase(raw,'cleanup',current.processes)
    phase.update(complete=True,requests=list(proof.requests),started=proof.started,finished=proof.finished)
    fence('cleanup-remove-after');report['cleanup'].append('remove requests completed');save()
    removed=state('cleanup-absent-before-drain',lambda:owner.wait_absent(timeout_seconds=30));absent(removed);bridge_owned(removed)
    fence('cleanup-publisher-absent');report['cleanup'].append('fixture objects absent');save()
    drained=owner.drain_hotplug(original.children)
    require(stamp(drained.stable_seconds)>=5 and tuple(child.key() for child in drained.children)==tuple(child.key() for child in original.children),'hotplug drain unproved')
    fence('cleanup-publisher-after-drain');removed=state('cleanup-absent-after-drain');absent(removed);bridge_owned(removed)
    report['cleanup'].append('publisher available and fixture absent after hotplug drain');save()
    owner.delete_bridge(ownership,removed.bridge);fence('cleanup-bridge-after')
    no_bridge=state('cleanup-bridge-absent');absent(no_bridge)
    require(no_bridge.links==original.links and no_bridge.bridge is None,'bridge deletion unproved')
    report['cleanup'].append('bridge removed');save();owned_volatile_delta(original.volatile,no_bridge.volatile)
    if no_bridge.volatile!=original.volatile:owner.restore_volatile(original.volatile,no_bridge.volatile)
    fence('cleanup-final');final=state('cleanup-final');absent(final)
    require(final.links==original.links and final.bridge is None and final.volatile==original.volatile and final.hotplug_running is False and tuple(child.key() for child in final.children)==tuple(child.key() for child in original.children),'full baseline restoration unproved')
    report['cleanup'].append('volatile state restored');report['restored']=True;save()


def run_ordinary_actor(owner: ActorOwner, collector: ActorCollector, *, actor_sha256: str) -> dict:
    """Run fixed create/arm/up/status and ordered normal undo under caller lease.

    Removal is explicitly outside the reported up capture. Failed receipts and
    the first error survive cleanup errors. The report qualifies this protocol
    only; metrics, full delivery and supported-load acceptance remain unknown.
    """
    digest(actor_sha256)
    report = dict(schema=1, actor='ordinary-proto-none-fixture', target='bm-upgrade-acceptance',
                  ssh='127.0.0.1:2223', names=list(NAMES), actorComplete=False, restored=False,
                  complete=False, acceptance=False, workloadVerified=False, deliveryDrop=None,
                  sourcePublished=None, captureCohort='up-only; removal outside capture',
                  phases=[], cleanup=[], errors=[])
    context=owner_target(owner)
    if context is SCALE_TARGET:report.update(target=context.name,ssh=context.host+':'+str(context.port),targetContext=context.document())
    original_key = None; original = None; previous_ns = -1; ownership = None
    bridge_attempted = False; collector_attempted = False; collector_finished = False; up_phase = None

    def save(): owner.record(report)

    def fence(label):
        nonlocal original_key, previous_ns
        got = owner.check(label); key = got.key()
        require((got.target,got.host,got.port)==owner_target(owner).key()[:3],'actor target context differs')
        require(got.actor_sha256 == actor_sha256, 'actor source pin differs')
        if original_key is None: original_key = key
        require(key == original_key and got.observed_ns >= previous_ns, 'owner generation/source/clock drift')
        previous_ns = got.observed_ns
        return got

    def state(label, read=None):
        nonlocal previous_ns
        got = owner.state(label) if read is None else read()
        got.validate(owner_target(owner))
        require(got.observed_ns >= previous_ns, 'state clock moved backwards')
        previous_ns = got.observed_ns
        if original is not None:
            require(dict(got.hashes) == dict(original.hashes) and
                    got.hotplug_audit_sha256 == original.hotplug_audit_sha256, 'network invariant/hotplug drift')
        return got

    def absent(got):
        require(not any(name.startswith('network.interface.bmg') for name in got.objects) and not got.fixtures,
                'fixture namespace not independently absent')
        require(got.objects == original.objects, 'foreign interface registry delta')

    def bridge_owned(got):
        require(ownership is not None and ownership.run_id == original_key[0] and got.bridge is not None
                and got.bridge.ifindex == ownership.ifindex, 'bridge ownership unproved')
        got.bridge.key()
        require(set(got.links) == set(original.links) | {BRIDGE}, 'foreign link delta')

    def driver(phase, before_execute=None):
        transaction = getattr(owner, 'up_proof_transaction', None) if phase == 'up' and before_execute is not None else None
        with transaction(before_execute) if transaction is not None else contextlib.nullcontext():
            current = fence('actor-' + phase + '-before')
            if before_execute is not None: before_execute()
        raw = owner.run_driver(phase, timeout_seconds=MAX_PHASE_SECONDS)
        # Save the raw hash before parsing; owner already durably saved raw bytes/stderr.
        phase_row = dict(phase=phase, stdoutSha256=sha256(raw.stdout), stderrSha256=sha256(raw.stderr),
                         exit=raw.exit_code, complete=False)
        report['phases'].append(phase_row); save()
        proof = parse_driver_phase(raw, phase, current.processes)
        phase_row.update(complete=True, requests=list(proof.requests), started=proof.started, finished=proof.finished)
        fence('actor-' + phase + '-after'); save()
        return proof

    def collection(closed):
        if isinstance(closed, Mapping): report['collector'] = dict(closed)
        require(isinstance(closed, Mapping) and closed.get('complete') is True and
                closed.get('clock') == 'guest CLOCK_MONOTONIC', 'collector incomplete/clock unproved')
        digest(closed.get('rawSha256'))
        start, finish = stamp(closed.get('started')), stamp(closed.get('finished'))
        seconds = integer(closed.get('seconds'), 1)
        require(seconds <= 10 and seconds <= finish - start <= seconds + 5,
                'collector actual window bounds differ')
        recording_start = stamp(closed.get('recordingStarted', start))
        recording_end = stamp(closed.get('recordingFinished', min(finish, start + seconds)))
        require(start <= recording_start < recording_end <= min(finish, start + seconds),
                'collector recording intersection differs')
        if up_phase is not None:
            require(all(recording_start <= request['started'] <= request['finished'] < recording_end
                        for request in up_phase.requests), 'up RPC outside actual collector window; cohort censored')
            report['collectorWindowCoveredUp'] = True
        report['collectorRecordingEnd'] = recording_end

    def error(stage, caught):
        report['errors'].append(dict(stage=stage, error=type(caught).__name__ + ': ' + str(caught)))

    try:
        save(); fence('actor-preflight')
        original = copy.deepcopy(state('actor-baseline'))
        absent(original)
        require(BRIDGE not in original.links and original.bridge is None, 'fixture bridge preexists')
        require(original.active_jobs == () and original.hotplug_running is False, 'active job/hotplug preexists')
        require(not any(line.startswith(b'network.bmg') for line in original.volatile.body.splitlines()),
                'foreign fixture volatile section preexists')
        owned_volatile_delta(original.volatile, original.volatile)
        # The owner refuses active jobs and existing hotplug at its fresh preflight.
        bridge_attempted = True
        fence('actor-bridge-create-before'); ownership = owner.create_bridge()
        fence('actor-bridge-create-after'); bridge_owned(state('actor-bridge-created'))
        driver('create')
        created = state('actor-created')
        bridge_owned(created)
        require(set(created.objects) == set(original.objects) | set(OBJECTS) and set(created.fixtures) == set(NAMES),
                'fixed five fixture registry differs')
        for fixture in created.fixtures.values(): fixture.validate(False)
        owned_volatile_delta(original.volatile, created.volatile)
        preparation = getattr(owner, 'prepare_up_publication', None)
        with preparation(collector.before_up) if preparation is not None else contextlib.nullcontext():
            collector_attempted = True; collector.arm(); save()
            up_phase = driver('up', before_execute=collector.before_up)
        driver('status')
        active = state('actor-up')
        bridge_owned(active)
        require(set(active.objects) == set(original.objects) | set(OBJECTS) and set(active.fixtures) == set(NAMES),
                'active fixed five fixture registry differs')
        for fixture in active.fixtures.values(): fixture.validate(True)
        owned_volatile_delta(original.volatile, active.volatile)
        closed = collector.finish(); collector_finished = True
        collection(closed); report['actorComplete'] = True; save()
    except (Exception, KeyboardInterrupt) as caught:
        error('actor', caught)
    finally:
        # Finish the bounded up window before removal, also after partial arm/up.
        if collector_attempted and not collector_finished:
            try:
                closed = collector.finish(); collector_finished = True
                collection(closed)
            except (Exception, KeyboardInterrupt) as caught: error('collector-finish', caught)
        if bridge_attempted:
            try:
                cleanup_owned_actor(owner,original,ownership,actor_sha256=actor_sha256,report=report)
            except (Exception, KeyboardInterrupt) as caught: error('ordered-cleanup', caught)
        elif original is not None:
            try:
                fence('no-mutation-final'); final = state('no-mutation-final')
                require(final.objects == original.objects and final.links == original.links and
                        final.bridge == original.bridge and final.fixtures == original.fixtures and
                        final.volatile == original.volatile and final.children == original.children,
                        'preflight baseline changed')
                report['restored'] = True
            except (Exception, KeyboardInterrupt) as caught: error('no-mutation-final', caught)
        report['complete'] = report['actorComplete'] and report['restored'] and not report['errors']
        try: save()
        except (Exception, KeyboardInterrupt) as caught:
            error('publication', caught); report['complete'] = False
            # A writer can fail after replacing an optimistic result. Retry the
            # failed demotion once; the outer owner must independently preserve
            # this returned failure if durable publication is unavailable.
            try: save()
            except (Exception, KeyboardInterrupt) as retry: error('publication-demotion', retry)
    return report
