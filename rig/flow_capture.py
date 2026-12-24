"""Bounded TCP header observation on the owned LAN tap and PPP peer links.

AF_PACKET SOCK_DGRAM removes link headers (Linux packet(7)). ETH_P_ALL also
observes outgoing frames; IPv4/TCP/address filtering happens before writing.
No payload, promiscuous membership, packet injection or network changes.
"""
import ipaddress
import ctypes
import json
import pathlib
import re
import select
import socket
import struct
import threading

from elapsed_clock import now
from transport_clients import client_identity

PEER = '10.64.0.1'
LIMIT = 16 * 1024 * 1024


def address_filter(allowed):
    """Classic socket BPF on SOCK_DGRAM's network header; no shared hook.

    Keep only IPv4/TCP between PEER and a proven client/WAN address before
    packet-socket queueing. The kernel rejects out-of-bounds packet loads.
    """
    addresses = sorted({int(ipaddress.IPv4Address(value)) for value in allowed})
    if not 1 <= len(addresses) <= 16: raise ValueError('bounded proven address set required')
    program=[]; labels={}
    def emit(code, value, yes=0, no=0): program.append([code, yes, no, value])
    emit(0x30, 0); emit(0x54, 0xf0); emit(0x15, 0x40, no='drop')
    emit(0x30, 9); emit(0x15, 6, no='drop')
    emit(0x20, 12); emit(0x15, int(ipaddress.IPv4Address(PEER)), yes='from-peer')
    emit(0x20, 16); emit(0x15, int(ipaddress.IPv4Address(PEER)), no='drop')
    emit(0x20, 12)
    for address in addresses: emit(0x15, address, yes='accept')
    emit(0x06, 0)
    labels['from-peer']=len(program); emit(0x20, 16)
    for address in addresses: emit(0x15, address, yes='accept')
    labels['drop']=len(program); emit(0x06, 0)
    labels['accept']=len(program); emit(0x06, 65535)
    for index, row in enumerate(program):
        for offset in [1,2]:
            if isinstance(row[offset], str): row[offset]=labels[row[offset]]-index-1
            if not 0 <= row[offset] <= 255: raise ValueError('socket filter jump exceeds bound')
    return program


def attach_address_filter(sock, allowed):
    class Instruction(ctypes.Structure):
        _fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_=[('length',ctypes.c_ushort),('instructions',ctypes.POINTER(Instruction))]
    instructions=address_filter(allowed)
    array=(Instruction*len(instructions))(*(Instruction(*row) for row in instructions))
    program=Program(len(instructions),array)
    sock.setsockopt(socket.SOL_SOCKET,26,bytes(program))  # Linux SO_ATTACH_FILTER; copied by kernel.


def indices(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]+(?:,[0-9]+){0,7}', value):
        raise ValueError('capture needs 1..8 comma-separated client indices')
    result = [int(part) for part in value.split(',')]
    if len(set(result)) != len(result) or any(not 1 <= index <= 1000 for index in result):
        raise ValueError('capture indices must be unique and in 1..1000')
    return result


def select_clients(rows, requested, peers):
    selected = []; by_ip = {row[1]: row[0] for row in peers}
    if len(by_ip) != len(peers): raise ValueError('duplicate peer addresses')
    for row in rows:
        identity = client_identity(row, ipaddress.ip_interface('10.10.0.1/21'))
        if identity['index'] not in requested: continue
        interface = by_ip.get(row.get('wanIp'), '')
        if not re.fullmatch(r'ppp[0-9]+', interface): raise ValueError('selected WAN has no proven peer link')
        selected.append(dict(index=identity['index'], ip=identity['ip'], mac=identity['mac'],
                             wan=row['wan'], wanIp=row['wanIp'], peerInterface=interface))
    if len(selected) != len(requested) or {row['index'] for row in selected} != set(requested):
        raise ValueError('selected clients are absent or duplicated')
    return sorted(selected, key=lambda row: row['index'])


def tcp_header(packet, allowed):
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 6: return None
    source, target = (str(ipaddress.IPv4Address(packet[off:off+4])) for off in [12, 16])
    if not (source in allowed and target == PEER or target in allowed and source == PEER): return None
    ihl, total = (packet[0] & 15) * 4, struct.unpack_from('!H', packet, 2)[0]
    if ihl < 20 or total > len(packet) or total < ihl + 20:
        raise ValueError('truncated selected TCP packet')
    if struct.unpack_from('!H', packet, 6)[0] & 0x3fff:
        raise ValueError('fragmented selected TCP packet is outside this header observer')
    tcp = packet[ihl:total]; size = (tcp[12] >> 4) * 4
    if size < 20 or size > len(tcp): raise ValueError('invalid selected TCP header length')
    sport, dport, seq, ack = struct.unpack_from('!HHII', tcp)
    return dict(source=source, target=target, sourcePort=sport, targetPort=dport, seq=seq, ack=ack,
                flags=tcp[13], payloadBytes=len(tcp)-size, ipId=struct.unpack_from('!H', packet, 4)[0])


def interface_identity(name):
    root = pathlib.Path('/sys/class/net')/name
    return {key: (root/key).read_text().strip() for key in ['ifindex', 'iflink', 'type']}


def qualified(report):
    return (report.get('stopped') is True and report.get('identityUnchanged') is True
            and report.get('records', 0) > 0 and report.get('endReason') == 'controller-stop'
            and not report.get('errors') and not report.get('truncated')
            and bool(report.get('socketStatistics'))
            and all(row.get('drops') == 0 for row in report['socketStatistics'].values()))


class FlowCapture:
    def __init__(self, output, clients, seconds=900, *, all_links=False):
        if not 1 <= len(clients) <= 8 or type(seconds) is not int or not 1 <= seconds <= 900:
            raise ValueError('bounded client count and capture duration required')
        self.output = pathlib.Path(output); self.clients = clients; self.seconds = seconds
        self.devices = sorted({'bmr-tap0', *(row['peerInterface'] for row in clients)})
        if any(name != 'bmr-tap0' and not re.fullmatch(r'ppp[0-9]+', name) for name in self.devices):
            raise ValueError('only the owned tap and proven PPP links may be observed')
        self.allowed = {row[key] for row in clients for key in ['ip', 'wanIp']}
        for address in self.allowed:
            if (ipaddress.ip_address(address) not in ipaddress.ip_network('10.10.0.0/21')
                    and ipaddress.ip_address(address) not in ipaddress.ip_network('10.64.0.0/23')):
                raise ValueError('capture address outside isolated client/peer ranges')
        self.stop = threading.Event(); self.thread = None; self.sockets = {}
        self.all_links = all_links
        self.report = dict(complete=False, diagnosticOnly=True, clients=clients, maxSeconds=seconds,
                           maxBytes=LIMIT, records=0, bytes=0, errors=[], socketStatistics={}, truncated=False,
                           scope=('selected rig TCP addresses on all links' if all_links else 'selected TCP headers on expected links only')
                           + '; no payload or performance acceptance', unexpectedInterfaces=[])

    def start(self):
        self.identities = {name: interface_identity(name) for name in self.devices}
        self.report['interfaces'] = self.identities
        try:
            self.stream = self.output.open('x')
            self.report['hostTcpBefore'] = pathlib.Path('/proc/net/netstat').read_text()
            for name in ['all'] if self.all_links else self.devices:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
                self.sockets[sock] = name
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024*1024)
                if self.all_links: attach_address_filter(sock, self.allowed)
                if name != 'all': sock.bind((name, 0))
                sock.setblocking(False)
            self.started = now()
            self.thread = threading.Thread(target=self._read, daemon=True); self.thread.start()
        except BaseException:
            for sock in self.sockets: sock.close()
            if hasattr(self, 'stream'): self.stream.close()
            raise

    def _read(self):
        try:
            while not self.stop.is_set():
                if now()-self.started >= self.seconds:
                    self.report['endReason'] = 'time-limit'; return
                ready, _, _ = select.select(list(self.sockets), [], [], .1)
                for sock in ready:
                    packet, _, flags, address = sock.recvmsg(65535)
                    if flags & socket.MSG_TRUNC:
                        self.report['truncated'] = True; raise ValueError('packet receive truncated')
                    if address[1] != 0x0800: continue
                    header = tcp_header(packet, self.allowed)
                    if header is None: continue
                    device = address[0] if self.all_links else self.sockets[sock]
                    if device not in self.devices and device not in self.report['unexpectedInterfaces']:
                        self.report['unexpectedInterfaces'].append(device)
                    row = dict(at=now(), elapsedSeconds=now()-self.started, device=device,
                               packetType=address[2], **header)
                    line = json.dumps(row)+'\n'
                    size = len(line.encode())
                    if self.report['bytes']+size > LIMIT:
                        self.report['endReason'] = 'byte-limit'; return
                    self.stream.write(line); self.stream.flush()
                    self.report['bytes'] += size; self.report['records'] += 1
            self.report['endReason'] = 'controller-stop'
        except Exception as error: self.report['errors'].append(type(error).__name__+': '+str(error))

    def finish(self):
        self.stop.set()
        if self.thread is None: raise ValueError('capture not started')
        self.thread.join(timeout=2); self.report['stopped'] = not self.thread.is_alive()
        for sock, name in self.sockets.items():
            try:
                packets, drops = struct.unpack('II', sock.getsockopt(263, 6, 8))  # SOL_PACKET/PACKET_STATISTICS
                self.report['socketStatistics'][name] = dict(packets=packets, drops=drops)
            except OSError as error: self.report['errors'].append(name+': '+str(error))
            finally: sock.close()
        if self.thread.is_alive(): self.thread.join(timeout=2)
        self.stream.close()
        try:
            self.report['identityUnchanged'] = self.identities == {name: interface_identity(name) for name in self.devices}
            self.report['hostTcpAfter'] = pathlib.Path('/proc/net/netstat').read_text()
        except OSError as error: self.report['errors'].append(str(error))
        self.report['complete'] = qualified(self.report)
        return self.report
