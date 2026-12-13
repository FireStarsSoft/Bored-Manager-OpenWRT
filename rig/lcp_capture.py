"""Passive bounded PPPoE/LCP header observation on the owned reference wire.

LCPCapture(path, verified_inventory_sessions500, seconds=1800,
           sections=('r5101', 'r5111', 'r5236')).start()/finish().
sections=None uses those three defaults; explicit selection needs1..8 WANs.
No injection, promiscuous membership, shared hooks, network commands or payload.
RFC1661 sections5.5/5.8; RFC2516 sections5.4/5.5/6. Linux filter.h and
if_packet.h define the per-socket cBPF/AUXDATA ABI used below.
https://docs.kernel.org/networking/filter.html
https://www.rfc-editor.org/rfc/rfc1661.html
https://datatracker.ietf.org/doc/html/rfc2516
"""
import ctypes
import hashlib
import json
import os
import pathlib
import re
import select
import socket
import struct
import threading
import time

from elapsed_clock import clock_name, now
from reconnect_proof import selected_session

DEVICES = ('bmr-wan', 'bmr-tap1')
DEFAULT_SECTIONS = ('r5101', 'r5111', 'r5236')
LIMIT = 16 * 1024 * 1024
MAX_SECONDS = 1800
SNAPLEN = 34                         # one VLAN + PPPoE + LCP echo magic only
SOL_PACKET, PACKET_AUXDATA, PACKET_STATISTICS = 263, 8, 6
VLAN_PRESENT, VLAN_TCI = 0xfffff030, 0xfffff02c
LCP = {5: 'Terminate-Request', 6: 'Terminate-Ack', 9: 'Echo-Request', 10: 'Echo-Reply'}


def mac_bytes(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', value):
        raise ValueError('reference WAN MAC unread')
    raw = bytes.fromhex(value.replace(':', ''))
    if raw == bytes(6) or raw[0] & 1: raise ValueError('reference WAN MAC is not unicast')
    return raw


def selected_wans(sessions):
    if not isinstance(sessions, list) or len(sessions) != 500:
        raise ValueError('all500 saved verified reference sessions required')
    rows = []
    for session in sessions:
        row = selected_session(sessions, session.get('section', ''))
        mac_bytes(row.get('mac'))
        rows.append(dict(section=row['section'], vlan=row['vlan'], mac=row['mac']))
    if ({row['vlan'] for row in rows} != set(range(101, 601))
            or len({(row['mac'], row['vlan']) for row in rows}) != 500):
        raise ValueError('reference WAN identity is missing or duplicated')
    return sorted(rows, key=lambda row: row['vlan'])


def select_sections(inventory, sections):
    chosen = DEFAULT_SECTIONS if sections is None else sections
    if (not isinstance(chosen, (list, tuple)) or not 1 <= len(chosen) <= 8
            or any(not isinstance(section, str) for section in chosen) or len(set(chosen)) != len(chosen)):
        raise ValueError('capture requires1..8 unique reference WAN sections')
    indexed = {row['section']: row for row in inventory}
    if any(section not in indexed for section in chosen): raise ValueError('selected WAN is absent from verified reference inventory')
    return [indexed[section] for section in chosen]


def header_filter(macs, vlans=None):
    """cBPF rejects other protocols/MACs before queueing and clips all data.

    Only one reference VLAN (inline802.1Q/802.1ad or Linux stripped-tag
    metadata) is supported. Conditional jumps use local trampolines; long
    JA jumps avoid the8-bit conditional-jump limit for500 MACs. MAC prefix
    groups keep the reference generated-MAC distribution below4096 opcodes.
    """
    values = sorted({mac_bytes(value) for value in macs})
    if not 1 <= len(values) <= 500: raise ValueError('bounded reference MAC set required')
    if vlans is not None:
        vlans = sorted(set(vlans))
        if not 1 <= len(vlans) <= 8 or any(type(vlan) is not int or not 101 <= vlan <= 600 for vlan in vlans):
            raise ValueError('socket filter requires1..8 selected reference VLANs')
    program, labels = [], {}
    def emit(code, k, yes=0, no=0): program.append([code, yes, no, k])
    def label(name): labels[name] = len(program)
    def jump(name): emit(0x05, name)
    def eq(k, yes, no): emit(0x15, k, 0, 1); jump(yes); jump(no)
    def vlan(stage):
        emit(0x54, 4095)
        if vlans is None:
            emit(0x35, 101, 1, 0); jump('drop'); emit(0x25, 600, 0, 1); jump('drop')
        else:
            for selected in vlans: emit(0x15, selected, 0, 1); jump(stage + '-vlan-valid')
            jump('drop'); label(stage + '-vlan-valid')
    emit(0x28, 12); emit(0x02, 0)
    eq(0x8100, 'inline', 'try-ad'); label('try-ad'); eq(0x88a8, 'inline', 'aux')
    label('aux'); emit(0x20, VLAN_PRESENT); eq(1, 'aux-tag', 'drop')
    label('aux-tag'); emit(0x20, VLAN_TCI); vlan('aux'); emit(0x01, 14); jump('dispatch')
    label('inline'); emit(0x20, VLAN_PRESENT); eq(0, 'inline-tag', 'drop')
    label('inline-tag'); emit(0x28, 14); vlan('inline'); emit(0x28, 16); emit(0x02, 0); emit(0x01, 18)
    label('dispatch'); emit(0x60, 0); eq(0x8864, 'session', 'try-discovery')
    label('try-discovery'); eq(0x8863, 'discovery', 'drop')
    label('session'); emit(0x50, 0); eq(0x11, 'session-code', 'drop')
    label('session-code'); emit(0x50, 1); eq(0, 'session-id', 'drop')
    label('session-id'); emit(0x48, 2); eq(0, 'drop', 'session-id-max')
    label('session-id-max'); eq(65535, 'drop', 'protocol')
    label('protocol'); emit(0x48, 6); eq(0xc021, 'lcp', 'drop')
    label('lcp'); emit(0x50, 8); eq(9, 'echo', 'try-reply')
    label('try-reply'); eq(10, 'echo', 'try-term')
    label('try-term'); eq(5, 'terminate', 'try-ack')
    label('try-ack'); eq(6, 'terminate', 'drop')
    label('echo'); emit(0x87, 0); emit(0x04, 16); emit(0x02, 1); jump('mac-source')
    label('terminate'); emit(0x87, 0); emit(0x04, 12); emit(0x02, 1); jump('mac-source')
    label('discovery'); emit(0x50, 0); eq(0x11, 'discovery-code', 'drop')
    label('discovery-code'); emit(0x50, 1); eq(0x65, 'pads', 'try-padt')
    label('try-padt'); eq(0xa7, 'padt', 'drop')
    label('padt'); emit(0x48, 2); eq(0, 'drop', 'pads')
    label('pads'); emit(0x48, 2); eq(65535, 'drop', 'discovery-snap')
    label('discovery-snap'); emit(0x87, 0); emit(0x04, 6); emit(0x02, 1); jump('mac-source')
    groups = {}
    for value in values: groups.setdefault(int.from_bytes(value[:2], 'big'), []).append(int.from_bytes(value[2:], 'big'))
    for direction, offset, other in [('source', 6, 'mac-target'), ('target', 0, 'drop')]:
        label('mac-' + direction); emit(0x28, offset)
        for index, (prefix, tails) in enumerate(sorted(groups.items())):
            next_group = f'{direction}-{index}-next'
            emit(0x15, prefix, 1, 0); jump(next_group); emit(0x20, offset + 2)
            for tail in tails: emit(0x15, tail, 0, 1); jump('accept')
            jump(other); label(next_group)
        jump(other)
    label('accept'); emit(0x60, 1); emit(0x16, 0)
    label('drop'); emit(0x06, 0)
    if len(program) > 4096: raise ValueError('MAC distribution exceeds socket BPF instruction limit')
    for index, row in enumerate(program):
        if row[0] == 0x05:
            row[3] = labels[row[3]] - index - 1
            if row[3] < 0: raise ValueError('socket BPF backward jump refused')
    return program


def attach_header_filter(sock, macs, vlans=None):
    class Instruction(ctypes.Structure):
        _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte), ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_ = [('length', ctypes.c_ushort), ('instructions', ctypes.POINTER(Instruction))]
    rows = header_filter(macs, vlans)
    array = (Instruction * len(rows))(*(Instruction(*row) for row in rows))
    sock.setsockopt(socket.SOL_SOCKET, 26, bytes(Program(len(rows), array)))  # SO_ATTACH_FILTER, copied by kernel
    sock.setsockopt(socket.SOL_SOCKET, 44, 1)                               # SO_LOCK_FILTER
    return len(rows)


def auxiliary(ancillary):
    result = dict(vlan=None, loss=False)
    found = False
    for level, kind, value in ancillary:
        if level != SOL_PACKET or kind != PACKET_AUXDATA: continue
        if found or len(value) != 20: raise ValueError('invalid packet AUXDATA')
        found = True
        status, _, _, _, _, tci, tpid = struct.unpack('=IIIHHHH', value)
        result['loss'] = bool(status & (1 << 2))
        if status & (1 << 4):
            result['vlan'] = dict(tci=tci, tpid=tpid if status & (1 << 6) else 0x8100)
    return result


def selectors(rows):
    return dict(macs={row['mac'] for row in rows}, pairs={(row['vlan'], row['mac']): row for row in rows})


def pppoe_header(frame, selected, aux_vlan=None):
    """Parse only the deliberately clipped fixed header; never PPP/TAG data."""
    if len(frame) < 14: return None
    target, source = frame[:6], frame[6:12]
    mac = lambda value: ':'.join(f'{part:02x}' for part in value)
    source_mac, target_mac = mac(source), mac(target)
    index = selected if isinstance(selected, dict) else selectors(selected)
    if source_mac not in index['macs'] and target_mac not in index['macs']: return None
    kind = struct.unpack_from('!H', frame, 12)[0]; offset, tags = 14, []
    if aux_vlan is not None:
        if aux_vlan['tpid'] not in [0x8100, 0x88a8]: raise ValueError('unexpected stripped VLAN protocol')
        tags.append(dict(source='auxdata', id=aux_vlan['tci'] & 4095, tci=aux_vlan['tci'], tpid=aux_vlan['tpid']))
    if kind in [0x8100, 0x88a8]:
        if len(frame) < 18: raise ValueError('truncated selected VLAN header')
        tci, inner = struct.unpack_from('!HH', frame, 14)
        tags.append(dict(source='inline', id=tci & 4095, tci=tci, tpid=kind)); kind, offset = inner, 18
    if len(tags) != 1 or not 101 <= tags[0]['id'] <= 600: return None
    vlan = tags[0]['id']
    owners = [index['pairs'][key] for key in [(vlan, source_mac), (vlan, target_mac)] if key in index['pairs']]
    if len(owners) != 1: return None
    owner = owners[0]
    if source_mac == target_mac or source[0] & 1 or target[0] & 1: raise ValueError('invalid selected unicast direction')
    if kind not in [0x8863, 0x8864]: return None
    if len(frame) < offset + 6: raise ValueError('truncated selected PPPoE header')
    version, code, sid, length = struct.unpack_from('!BBHH', frame, offset)
    if version != 0x11 or sid == 65535 or length > 1494: raise ValueError('invalid selected PPPoE header')
    row = dict(sourceMac=source_mac, targetMac=target_mac, clientMac=owner['mac'], section=owner['section'],
               direction='from-client' if source_mac == owner['mac'] else 'to-client', sid=sid, vlan=tags[0], pppoeCode=code)
    if kind == 0x8863:
        if code not in [0x65, 0xa7]: return None
        if code == 0xa7 and sid == 0: raise ValueError('PADT has no session id')
        row['event'] = 'PADS' if code == 0x65 else 'PADT'
        return row
    if code != 0 or not sid: raise ValueError('invalid selected session code/id')
    if len(frame) < offset + 8: raise ValueError('truncated selected PPP protocol')
    if struct.unpack_from('!H', frame, offset + 6)[0] != 0xc021: return None
    if len(frame) < offset + 12: raise ValueError('truncated selected LCP header')
    lcp_code, identifier, lcp_length = struct.unpack_from('!BBH', frame, offset + 8)
    if lcp_code not in LCP: return None
    minimum = 8 if lcp_code in [9, 10] else 4
    if lcp_length < minimum or length < lcp_length + 2: raise ValueError('invalid selected LCP length')
    row.update(event=LCP[lcp_code], lcpCode=lcp_code, identifier=identifier)
    if lcp_code in [9, 10]:
        if len(frame) < offset + 16: raise ValueError('truncated selected LCP magic')
        row['magic'] = struct.unpack_from('!I', frame, offset + 12)[0]
    return row


def interface_identity(sysfs='/sys/class/net'):
    """Read-only sysfs ownership proof, including exact isolated membership."""
    roots = {name: pathlib.Path(sysfs) / name for name in DEVICES}
    result = {}
    for name, root in roots.items():
        resolved = root.resolve(strict=True)
        if resolved.parent.name != 'net' or resolved.parent.parent.name != 'virtual':
            raise ValueError('reference observer requires virtual bridge/tap')
        row = {key: (root / key).read_text().strip() for key in ['ifindex', 'iflink', 'type', 'address']}
        mac_bytes(row['address'])
        if row['type'] != '1' or int(row['ifindex']) <= 0 or int(row['iflink']) <= 0 or not int((root / 'flags').read_text(), 16) & 1:
            raise ValueError('owned reference link is not UP Ethernet')
        result[name] = row
    bridge, tap = roots['bmr-wan'], roots['bmr-tap1']
    if not (bridge / 'bridge').is_dir() or sorted(port.name for port in (bridge / 'brif').iterdir()) != ['bmr-tap1']:
        raise ValueError('reference WAN bridge is not isolated to its tap')
    flags = int((tap / 'tun_flags').read_text(), 16)
    if not flags & 2 or flags & 1 or (tap / 'master').resolve(strict=True) != bridge.resolve(strict=True):
        raise ValueError('owned WAN tap type/master differs')
    result['bridgePorts'] = ['bmr-tap1']; result['tunFlags'] = flags
    return result


def qualified(report):
    return (report.get('stopped') is True and report.get('identityUnchanged') is True
            and report.get('endReason') == 'controller-stop' and not report.get('errors')
            and not report.get('truncated') and not report.get('lossFlagSeen') and not report.get('incompleteClose')
            and all(report.get('interfaceRecords', {}).get(name, 0) > 0 for name in DEVICES)
            and set(report.get('socketStatistics', {})) == set(DEVICES)
            and all(row.get('drops') == 0 for row in report['socketStatistics'].values()))


class LCPCapture:
    def __init__(self, output, sessions, seconds=MAX_SECONDS, *, sections=None):
        if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS: raise ValueError('capture duration must be1..1800seconds')
        self.inventory = selected_wans(sessions)
        self.output, self.selected, self.seconds = pathlib.Path(output), select_sections(self.inventory, sections), seconds
        self.macs = frozenset(row['mac'] for row in self.selected); self.vlans = frozenset(row['vlan'] for row in self.selected)
        self.program = header_filter(self.macs, self.vlans)
        self.selectors = selectors(self.selected)
        self.stop = threading.Event(); self.thread = None; self.sockets = {}; self.stream = None; self.finished = False
        self.report = dict(complete=False, diagnosticOnly=True, acceptance=False, maxSeconds=seconds, maxBytes=LIMIT,
                           snaplen=SNAPLEN, inventoryWans=500, selectedWans=len(self.selected), selectedMacs=len(self.macs),
                           selectedSections=[row['section'] for row in self.selected], filterInstructions=len(self.program), records=0, bytes=0, errors=[],
                           socketStatistics={}, interfaceRecords={name: 0 for name in DEVICES}, truncated=False,
                           lossFlagSeen=False, incompleteClose=False, clock=clock_name(),
                           timestampSource='host read wall Unix nanoseconds and elapsed raw clock; not kernel ingress time',
                           identityCheckSeconds=1,
                           scope='selected1..8 WAN points within verified500 inventory; owned bridge/tap fixed PPPoE/LCP/PADS/PADT headers; no payload, full500 absence claim or performance acceptance')

    def start(self):
        if self.thread is not None or self.finished or self.stream is not None: raise ValueError('capture already started/closed')
        try:
            self.identities = interface_identity(); self.report['interfaces'] = self.identities
            self.stream = os.fdopen(os.open(self.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb')
            opened = os.fstat(self.stream.fileno()); self.output_identity = (opened.st_dev, opened.st_ino)
            for name in DEVICES:
                # Protocol0 avoids reception until bind; filtering is installed first.
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0); self.sockets[sock] = name
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
                attach_header_filter(sock, self.macs, self.vlans)
                sock.bind((name, 3)); sock.setblocking(False)  # ETH_P_ALL; never ADD_MEMBERSHIP
            if interface_identity() != self.identities: raise ValueError('owned link changed during capture setup')
            self.started = now(); self.report['startedAtNs'] = time.time_ns()
            self.thread = threading.Thread(target=self._read, daemon=True); self.thread.start()
            return self
        except BaseException as error:
            self.report['errors'].append(type(error).__name__ + ': ' + str(error)); self.report['endReason'] = 'start-error'
            self.stop.set()
            # Cleanup errors must neither skip the next owned handle nor replace
            # the startup exception, including a second interrupt during close.
            for sock, name in self.sockets.items():
                try: sock.close()
                except BaseException as cleanup:
                    self.report['incompleteClose'] = True
                    self.report['errors'].append(name + ' startup-close: ' + type(cleanup).__name__ + ': ' + str(cleanup))
            if self.stream is not None:
                try: self.stream.close()
                except BaseException as cleanup:
                    self.report['incompleteClose'] = True
                    self.report['errors'].append('stream startup-close: ' + type(cleanup).__name__ + ': ' + str(cleanup))
            self.finished = True
            raise

    def _read(self):
        identity_due, drain_end = self.started, None
        try:
            while True:
                current = now()
                if current - self.started >= self.seconds: self.report['endReason'] = 'time-limit'; return
                if current >= identity_due:
                    if interface_identity() != self.identities: raise ValueError('owned link identity/isolation changed during capture')
                    identity_due = current + 1
                if self.stop.is_set():
                    if drain_end is None: drain_end = current + .25
                    if current >= drain_end:
                        self.report.update(endReason='controller-stop', incompleteClose=True); return
                ready, _, _ = select.select(list(self.sockets), [], [], 0 if drain_end is not None else .1)
                if drain_end is not None and not ready: self.report['endReason'] = 'controller-stop'; return
                for sock in ready:
                    try: frame, ancillary, flags, address = sock.recvmsg(SNAPLEN, 256)
                    except BlockingIOError: continue
                    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                        self.report['truncated'] = True; raise ValueError('selected header/metadata receive truncated')
                    name = self.sockets[sock]
                    if address[0] != name or address[3] != 1 or address[2] not in range(6): raise ValueError('packet socket link identity differs')
                    aux = auxiliary(ancillary)
                    self.report['lossFlagSeen'] |= aux['loss']
                    header = pppoe_header(frame, self.selectors, aux['vlan'])
                    if header is None: continue
                    row = dict(observedAtNs=time.time_ns(), elapsedSeconds=now() - self.started, device=name,
                               packetType=address[2], **header)
                    body = (json.dumps(row, separators=(',', ':')) + '\n').encode()
                    if self.report['bytes'] + len(body) > LIMIT: self.report['endReason'] = 'byte-limit'; return
                    self.stream.write(body); self.stream.flush()
                    self.report['bytes'] += len(body); self.report['records'] += 1; self.report['interfaceRecords'][name] += 1
        except BaseException as error:
            self.report['errors'].append(type(error).__name__ + ': ' + str(error)); self.report['endReason'] = 'read-error'

    def finish(self):
        """Best-effort idempotent close; preserve the controller's original error."""
        if self.finished: return self.report
        self.stop.set()
        try:
            if self.thread is not None: self.thread.join(timeout=2)
        except BaseException as error: self.report['errors'].append(type(error).__name__ + ': ' + str(error))
        finally:
            for sock, name in self.sockets.items():
                try:
                    packets, drops = struct.unpack('=II', sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
                    self.report['socketStatistics'][name] = dict(packets=packets, drops=drops)
                except BaseException as error: self.report['errors'].append(name + ': ' + type(error).__name__ + ': ' + str(error))
                finally:
                    try: sock.close()
                    except BaseException as error: self.report['errors'].append(type(error).__name__ + ': ' + str(error))
            try:
                if self.thread is not None and self.thread.is_alive(): self.thread.join(timeout=2)
            except BaseException as error: self.report['errors'].append(type(error).__name__ + ': ' + str(error))
            self.report['stopped'] = self.thread is not None and not self.thread.is_alive()
            if not self.report['stopped']: self.report['incompleteClose'] = True
            try:
                if self.stream is not None: self.stream.close()
            except BaseException as error: self.report['errors'].append(type(error).__name__ + ': ' + str(error))
        try:
            self.report['identityUnchanged'] = hasattr(self, 'identities') and self.identities == interface_identity()
            if hasattr(self, 'output_identity'):
                actual = self.output.lstat()
                if self.output.is_symlink() or (actual.st_dev, actual.st_ino) != self.output_identity or actual.st_size > LIMIT or actual.st_size != self.report['bytes']:
                    raise ValueError('owned capture artifact identity/byte limit differs')
                digest = hashlib.sha256()
                with self.output.open('rb') as stream:
                    for block in iter(lambda: stream.read(65536), b''): digest.update(block)
                self.report['artifact'] = dict(file=self.output.name, bytes=self.output.stat().st_size, sha256=digest.hexdigest())
        except BaseException as error: self.report['errors'].append(type(error).__name__ + ': ' + str(error))
        self.report['finishedAtNs'] = time.time_ns(); self.report['complete'] = qualified(self.report)
        self.finished = True
        return self.report
