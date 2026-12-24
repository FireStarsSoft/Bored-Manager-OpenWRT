"""Bounded read-only DUT/owned-peer settling before the unchanged traffic test.

An observed old row is a pending dependency, never an accepted current session.
The controller keeps its target lock; this helper only cleans up its read children.
"""
import datetime as dt
import hashlib
import ipaddress
import json
import pathlib
import re
import shlex
import subprocess
import time

from host_underlay import ReadCommands
from decision_session import bounded_command
from peer_sessions import PeerSessionCapture, session_table, decode_session_table, MAX_STDOUT
from rig_runner import save_json
from scale_state import PendingWorkload, PendingReferenceAudit, ready_reference_inventory

MAX_SECONDS = 180
MAX_BYTES = 32 * 1024**2
INTERVAL = 5
MAX_GUEST_READ = 1024**2
MAX_STATE = 4 * 1024**2
MAX_METADATA = 1024**2
MAX_WITNESSES = 4


class PendingBoundaryCohort(PendingWorkload):
    """A fully read, valid subset; missing clients are never synthesized."""
    def __init__(self, evidence):
        self.evidence = evidence
        super().__init__('reference assignment cohort pending: '+str(evidence['observed'])+' of 1000')


def pending_boundary_cohort(before, inventory, inherited_mac):
    from network_recovery import reference_inventory
    from reconnect_proof import mappings
    if (len(before['sessions']) != 500 or len(before['assignments']) != 1000
            or not 1 <= len(inventory['assignments']) < 1000 or len(inventory['sessions']) != 501):
        raise ValueError('partial boundary cohort scope invalid')
    reference_inventory(before)
    expected_clients(inventory['sessions'], inherited_mac)
    fields = ('section', 'pool', 'device', 'vlan', 'mac', 'table')
    original = {row['section']: tuple(row.get(k) for k in fields) for row in before['sessions']}
    current = {row['section']: row for row in inventory['sessions']}
    if (set(current) != set(original) | {DIRECT_INHERIT['section']}
            or any(tuple(current[name].get(k) for k in fields) != identity for name, identity in original.items())):
        raise ValueError('partial boundary WAN identity changed')
    reference = dict(sessions=[current[name] for name in original], assignments=inventory['assignments'])
    present = reference_inventory(reference)
    baseline = mappings(before)
    if not set(present) <= set(baseline):
        raise ValueError('partial boundary client mapping changed')
    priorities = {row['pref'] for row in before['assignments']}
    if any(row['pref'] not in priorities for row in inventory['assignments']):
        raise ValueError('partial boundary client priority outside baseline set')
    missing = [dict(zip(('ip','mac','wan','table'), row)) for row in baseline if row not in set(present)]
    raise PendingBoundaryCohort(dict(expected=1000, observed=len(present), missing=missing,
        scope='fully paginated exact mapping subset; no full workload or kernel acceptance'))
KEYS = ('ifname', 'calling-sid', 'ip', 'username', 'type')
DIRECT_INHERIT = dict(section='rxb1', pool='rig_boundary', device='eth2', vlan=1, table=15001)


class PendingBoundaryFirewall(PendingWorkload):
    """Only the exact retiring fixture remains in an otherwise original ruleset."""


BOUNDARY_NFT_RULES = (
    ('input', 'iifname "pppoe-r5*" jump input_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 input traffic"'),
    ('forward', 'iifname "pppoe-r5*" jump forward_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 forward traffic"'),
    ('output', 'oifname "pppoe-r5*" jump output_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 output traffic"'),
    ('accept_to_bmwanpool', 'meta nfproto ipv4 oifname "pppoe-r5*" ct state invalid counter drop comment "!fw4: Prevent NAT leakage"'),
    ('accept_to_bmwanpool', 'oifname "pppoe-r5*" counter accept comment "!fw4: accept bmwanpool IPv4/IPv6 traffic"'),
    ('reject_from_bmwanpool', 'iifname "pppoe-r5*" counter jump handle_reject comment "!fw4: reject bmwanpool IPv4/IPv6 traffic"'),
    ('reject_to_bmwanpool', 'oifname "pppoe-r5*" counter jump handle_reject comment "!fw4: reject bmwanpool IPv4/IPv6 traffic"'),
    ('srcnat', 'oifname "pppoe-r5*" jump srcnat_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 srcnat traffic"'),
    ('mangle_postrouting', 'oifname "pppoe-r5*" tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment "!fw4: Zone bmwanpool IPv4/IPv6 egress MTU fixing"'),
    ('mangle_forward', 'iifname "pppoe-r5*" tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment "!fw4: Zone bmwanpool IPv4/IPv6 ingress MTU fixing"'),
)


def restored_boundary_nft(before, current):
    """Exact equality passes; only the ten known added fixture rules may settle."""
    if not isinstance(before, str) or not isinstance(current, str) or not before:
        raise ValueError('restoration NFT unread')
    if current == before:
        return
    if 'pppoe-rxb*' in before:
        raise ValueError('baseline already contains the boundary firewall fixture')
    wanted = set(BOUNDARY_NFT_RULES)
    found = set(); expanded = []; chain = None; accept_first = None
    for line in before.splitlines(keepends=True):
        match = re.fullmatch(r'\s*chain ([a-zA-Z0-9_]+) \{\s*', line)
        if match:
            chain = match[1]
        key = (chain, line.strip())
        expanded.append(line)
        if key in wanted:
            if key in found or not line.endswith('\n'):
                raise ValueError('baseline boundary firewall branches ambiguous')
            found.add(key)
            # fw4 groups the two accept rules by device, rather than by rule.
            if key == BOUNDARY_NFT_RULES[3]:
                accept_first = line
            if chain != 'accept_to_bmwanpool' or len([one for one in found if one[0] == chain]) == 2:
                if chain == 'accept_to_bmwanpool':
                    if accept_first is None:
                        raise ValueError('baseline boundary accept rule order differs')
                    expanded.append(accept_first.replace('"pppoe-r5*"', '"pppoe-rxb*"'))
                expanded.append(line.replace('"pppoe-r5*"', '"pppoe-rxb*"'))
    if found != wanted or current != ''.join(expanded):
        raise ValueError('restoration changed NFT beyond the exact retiring fixture')
    raise PendingBoundaryFirewall('boundary firewall still contains the ten retiring fixture rules')


def boundary_effective_mac(pool, before_links, current_links):
    """Prove the one direct/inherit fixture's MAC without rewriting RPC rows."""
    from network_recovery import link_rows
    from support_boundary import POOL
    if pool != POOL:
        raise ValueError('effective MAC requires the exact direct/inherit fixture')

    def carrier(text):
        row = link_rows(text).get('eth2', {})
        body = row.get('body', '')
        addresses = re.findall(r'(?:^| )link/ether ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?: |$)', body)
        if (row.get('parent') != '' or not re.search(r'^<[^>]*\bUP\b[^>]*>', body)
                or len(addresses) != 1):
            raise ValueError('direct/inherit carrier MAC/identity unread')
        return dict(index=row['index'], parent=row['parent'], mac=addresses[0])

    before, current = carrier(before_links), carrier(current_links)
    if current != before:
        raise ValueError('direct/inherit carrier MAC/identity changed')
    return dict(fixture=dict(DIRECT_INHERIT), before=before, current=current)


def inherited_identity(proof):
    if (not isinstance(proof, dict) or set(proof) != {'fixture', 'before', 'current'}
            or proof.get('fixture') != DIRECT_INHERIT or proof.get('before') != proof.get('current')):
        raise ValueError('invalid direct/inherit effective MAC proof')
    current = proof['current']
    if (not isinstance(current, dict) or set(current) != {'index', 'parent', 'mac'}
            or type(current.get('index')) is not int or current['index'] < 1 or current.get('parent') != ''
            or not isinstance(current.get('mac'), str)
            or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', current['mac'])):
        raise ValueError('invalid direct/inherit carrier identity')
    return current['mac']


def peer_key(row):
    return tuple(row[key].lower() if key == 'calling-sid' else row[key] for key in KEYS)


def expected_clients(sessions, inherited_mac=None):
    if not isinstance(sessions, list) or not 1 <= len(sessions) <= 501:
        raise ValueError('current guest session count invalid')
    result = {}
    names = set()
    effective = inherited_identity(inherited_mac) if inherited_mac is not None else None
    inherited = False
    for row in sessions:
        name, ip, mac = row.get('section'), row.get('ip'), row.get('mac')
        if effective is not None and name == DIRECT_INHERIT['section']:
            if (any(row.get(key) != value for key, value in DIRECT_INHERIT.items()) or mac != ''
                    or type(row.get('vlan')) is not int or type(row.get('table')) is not int
                    or row.get('autostart') is not True):
                raise ValueError('direct/inherit WAN differs from exact fixture')
            mac = effective; inherited = True
        if (not isinstance(name, str) or name in names or row.get('status') != 'up'
                or not isinstance(mac, str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac)):
            raise ValueError('current guest WAN identity/status invalid or duplicated')
        if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip or ip in result:
            raise ValueError('current guest PPP IP invalid, empty or duplicated')
        result[ip] = (name, mac); names.add(name)
    if effective is not None and not inherited:
        raise ValueError('direct/inherit effective MAC proof has no fixture WAN')
    return result


def classify_peer(rows, sessions, witnesses, inherited_mac=None):
    """Unknown, missing-current and duplicate data are terminal, not drain."""
    expected = expected_clients(sessions, inherited_mac)
    ips, interfaces = set(), set()
    current, old = [], []
    for row in rows:
        name, ip, mac = row.get('ifname'), row.get('ip'), row.get('calling-sid', '').lower()
        if (not isinstance(name, str) or not re.fullmatch(r'ppp[0-9]+', name)
                or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac)
                or row.get('username') != 'rig' or row.get('type') != 'pppoe'
                or row.get('state') not in ('active', 'finish')):
            raise ValueError('peer session identity/state invalid')
        if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
            raise ValueError('peer PPP IP invalid or empty')
        if ip in ips or name in interfaces:
            raise ValueError('peer PPP IP/interface duplicated')
        ips.add(ip); interfaces.add(name)
        if ip in expected:
            if mac != expected[ip][1] or row['state'] != 'active':
                raise ValueError('current peer session does not match active guest identity')
            current.append(row)
        elif peer_key(row) in witnesses:
            old.append(row)
        else:
            raise ValueError('unknown peer session outside pinned phase witnesses')
    if {row['ip'] for row in current} != set(expected):
        raise ValueError('current guest session missing from peer')
    return dict(ready=not old, currentRows=len(current), oldRows=len(old),
                oldActive=sum(row['state'] == 'active' for row in old),
                oldFinish=sum(row['state'] == 'finish' for row in old))


def ready_boundary_inventory(before, inventory, validate, inherited_mac=None):
    """Validate every logical identity before allowing known recovery status."""
    if inherited_mac is not None:
        # Recovery elsewhere cannot hide a wrong inherited fixture identity.
        expected_clients([row for row in inventory['sessions']
                          if row.get('section') == DIRECT_INHERIT['section']], inherited_mac)
    assignments = inventory['assignments']
    checked = {**inventory, 'assignments': [
        {**row, 'wanStatus': 'bound'} if row.get('wanStatus') in ('error', 'warning', 'dialing') else row
        for row in assignments]}
    validate(checked)
    names = {row['section'] for row in before['sessions']}
    reference = dict(sessions=[row for row in inventory['sessions'] if row['section'] in names],
                     assignments=assignments)
    ready_reference_inventory(reference)
    expected_clients(inventory['sessions'], inherited_mac)


def state_clients(value):
    return expected_clients(value['inventory']['sessions'], value.get('inheritedMac'))


class ReadVM:
    """Use the existing bounded reader only for this phase's guest reads."""
    def __init__(self, owner): self.owner = owner
    def __getattr__(self, name): return getattr(self.owner.vm, name)
    @property
    def out(self): return self.owner.out
    def run(self, label, command, data=b'', timeout=20, expected=None):
        self.owner.reserve(MAX_GUEST_READ + 16384 + MAX_STATE)
        reader = self.owner.reader
        name = 'guest-'+str(len(reader.records))
        if data:
            # ReferenceState's two fixed read-only process inventories use
            # ucode on stdin. Reuse the existing bounded file-backed runner.
            if command != 'ucode -' or not isinstance(data, bytes) or len(data) > 65536:
                raise ValueError('readiness stdin is not a bounded process inventory')
            record = dict(label=name, guestLabel=label, inputBytes=len(data), inputSha256=hashlib.sha256(data).hexdigest())
            reader.records.append(record)
            try:
                result = bounded_command(self.ssh+[command], timeout=min(10,reader.deadline-time.monotonic()),
                    stdout_cap=MAX_GUEST_READ, stderr_cap=16384, input_bytes=data,
                    record=record, out_dir=self.out, label=name)
                if result['stderr']: raise ValueError('readiness process inventory returned stderr')
                body = result['stdout']
            finally:
                reader.bytes += sum(record.get(key, {}).get('bytes',0) for key in ('stdout','stderr'))
        else:
            body = reader.read(name, self.ssh+[command], MAX_GUEST_READ)
        reader.records[-1]['guestLabel'] = label
        return subprocess.CompletedProcess(self.ssh+[command], 0, body, b'')
    def read(self, label, command): return self.run(label, command).stdout
    def call(self, label, obj, method='info', body=None):
        return json.loads(self.read(label, 'ubus -t 15 call '+obj+' '+method+' '+shlex.quote(json.dumps(body or {}))))


class TransitionReadiness:
    def __init__(self, vm, label, *, previous=None):
        if not re.fullmatch(r'[a-z0-9-]{1,36}', label): raise ValueError('readiness phase label invalid')
        self.vm, self.out = vm, pathlib.Path(vm.out)/(label+'-readiness')
        self.out.mkdir(mode=0o700, exist_ok=False)
        self.reader = ReadCommands(self.out, seconds=MAX_SECONDS)
        self.peer = PeerSessionCapture(self.out/'unused.jsonl', vm.root/'work', seconds=MAX_SECONDS)
        self.guest = ReadVM(self)
        self.expected = self.full_identity = None
        self.witnesses = set()
        self.wait_started = None
        self.dut_reads = 0
        self.report = dict(schema=1, phase=label, ready=False, acceptance=False,
            maxSeconds=MAX_SECONDS, maxBytes=MAX_BYTES, intervalSeconds=INTERVAL,
            maxGuestReadBytes=MAX_GUEST_READ, maxStateBytes=MAX_STATE,
            identity=None, witnesses=[], observations=[], reads=self.reader.records,
            scope='DUT settling and exact baseline-observed peer rows; no traffic or churn verdict')
        if previous is not None:
            self.expected, self.full_identity = previous.expected, previous.full_identity
            self.witnesses = set(previous.witnesses)
            self.report['witnesses'] = list(previous.report['witnesses'])
            self.report['identity'] = self.full_identity
        self.save()

    def reserve(self, count):
        if self.reader.bytes+count+MAX_METADATA > MAX_BYTES:
            raise ValueError('readiness artifact reserve exhausted before read')

    def save(self):
        self.report['bytes'] = self.reader.bytes
        body = json.dumps(self.report, separators=(',', ':')).encode()
        if len(body) > MAX_METADATA: raise ValueError('readiness metadata exceeds bound')
        save_json(self.out/'result.json', self.report, compact=True)
        self.vm.save()

    def identity(self):
        value = self.peer.identity()
        if self.expected is None:
            self.full_identity = self.peer.identity(full=True)
            if self.peer.identity() != value: raise ValueError('peer identity changed during pin')
            self.expected = value; self.report['identity'] = self.full_identity
        elif value != self.expected:
            raise ValueError('owned peer/CLI/listener/host identity changed')

    def read_peer(self, label):
        self.identity(); self.reserve(MAX_STDOUT+16384)
        raw = self.reader.read('peer-'+str(len(self.reader.records)), self.peer.argv, MAX_STDOUT)
        self.identity()
        rows = decode_session_table(session_table(raw))
        return rows, self.reader.records[-1]['stdout']

    def witness(self, label, rows, artifact):
        keys = {peer_key(row) for row in rows}
        if keys <= self.witnesses: return
        if len(self.report['witnesses']) >= MAX_WITNESSES:
            raise ValueError('readiness phase witness limit reached')
        self.witnesses.update(keys)
        self.report['witnesses'].append(dict(phase=label, artifact=artifact, rows=len(rows), keys=sorted(keys)))
        self.save()

    def pin_baseline(self, inventory):
        try:
            rows, artifact = self.read_peer('baseline')
            summary = classify_peer(rows, inventory['sessions'], self.witnesses)
            if not summary['ready']: raise ValueError('phase baseline peer still has old rows')
            self.witness('before-transition', rows, artifact)
            self.report['baselinePinned'] = True; self.save()
        except BaseException as error:
            self.report['error'] = type(error).__name__+': '+str(error); self.save(); raise

    def begin(self):
        if self.wait_started is None:
            self.wait_started = time.monotonic()
            self.reader.deadline = self.wait_started+MAX_SECONDS
            self.report['startedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
            self.report['hostMonotonicStart'] = self.wait_started
        if time.monotonic() >= self.reader.deadline: raise TimeoutError('transition readiness deadline reached')

    def dut(self, read, prove):
        self.begin(); self.reserve(MAX_STATE+MAX_GUEST_READ+16384)
        label = 'dut-'+str(self.dut_reads); self.dut_reads += 1
        entry = dict(label=label, hostMonotonicStart=time.monotonic(), startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
        self.report['observations'][-1].setdefault('dutReads', []).append(entry)
        try:
            value = read(self.guest, label)
            path = self.out/(label+'-state.json')
            body = json.dumps(value, separators=(',', ':')).encode()
            if len(body) > MAX_STATE: raise ValueError('readiness DUT state exceeds bound')
            # ReferenceState already saved this exact value; compact only its
            # own uniquely named phase file, without overwriting another read.
            save_json(path, value, compact=True)
            self.reader.bytes += path.stat().st_size; self.reserve(0)
            entry['artifact'] = dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            prove(value); state_clients(value)
            if time.monotonic() >= self.reader.deadline: raise TimeoutError('DUT read exceeded readiness deadline')
            return value
        except BaseException as error:
            entry['error'] = type(error).__name__+': '+str(error); raise
        finally:
            entry.update(hostMonotonicEnd=time.monotonic(),finishedAt=dt.datetime.now(dt.timezone.utc).isoformat())

    def pause(self):
        remaining = self.reader.deadline-time.monotonic()
        if remaining <= 0: raise TimeoutError('transition readiness deadline reached')
        time.sleep(min(INTERVAL, remaining))

    def wait(self, read, prove, *, initial=None, peer=True):
        """One absolute phase deadline; no expectation refresh or traffic retry."""
        current = initial
        try:
            self.begin()
            while True:
                self.begin()
                row = dict(startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                    hostMonotonicStart=time.monotonic(), ready=False)
                self.report['observations'].append(row)
                try:
                    if current is None: current = self.dut(read, prove)
                    else: prove(current); state_clients(current)
                    row['dutReady'] = True
                    if not peer:
                        row['ready'] = True; break
                    rows, artifact = self.read_peer('settling')
                    row['peer'] = dict(artifact=artifact, **classify_peer(rows, current['inventory']['sessions'],
                        self.witnesses, current.get('inheritedMac')))
                    if row['peer']['ready']:
                        self.witness('matched-current-before-dut-recheck', rows, artifact)
                        fresh = self.dut(read, prove)
                        old, new = state_clients(current), state_clients(fresh)
                        if old != new:
                            row['cohortChanged'] = dict(before=sorted(old.items()), after=sorted(new.items()))
                            current = fresh
                        else:
                            current = fresh; row['ready'] = True; break
                except PendingWorkload as error:
                    # ReferenceState also uses this type for unread information;
                    # Only structurally proved recovery or the exact retiring
                    # firewall fixture is retryable; unread/other changes fail.
                    if not isinstance(error, (PendingBoundaryFirewall, PendingReferenceAudit, PendingBoundaryCohort)) and not re.fullmatch(
                            r'reference (?:assignments|sessions) not ready: [1-9][0-9]* recovery statuses', str(error)):
                        raise ValueError('DUT readiness unread: '+str(error)) from error
                    row['dutReady'] = False; row['pendingStatus'] = str(error); current = None
                    if isinstance(error, PendingBoundaryCohort): row['pendingCohort'] = error.evidence
                finally:
                    row.update(finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(), hostMonotonicEnd=time.monotonic())
                    self.save()
                self.pause()
            if peer and self.peer.identity(full=True) != self.full_identity:
                raise ValueError('peer source identity changed before readiness completion')
            self.begin()
            self.report.update(ready=True, elapsedSeconds=time.monotonic()-self.wait_started,
                finishedAt=dt.datetime.now(dt.timezone.utc).isoformat())
            self.save(); return current
        except BaseException as error:
            self.report.update(ready=False, error=type(error).__name__+': '+str(error),
                elapsedSeconds=time.monotonic()-self.wait_started if self.wait_started is not None else None)
            self.save(); raise

    def close(self):
        result = self.reader.close()
        if not result['stopped']: result = self.reader.close()
        self.report['cleanup'] = result; self.save()
        pending = [row['cleanup'].get('pendingPid') for row in self.reader.records
            if isinstance(row.get('cleanup'),dict) and row['cleanup'].get('stopped') is not True]
        if pending:
            self.report['pendingInputChildren'] = pending; self.save()
            raise ValueError('readiness process inventory cleanup pending')
        if not result['stopped']: raise ValueError('readiness owned read child cleanup pending')
