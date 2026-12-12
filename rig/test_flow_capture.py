import copy
import io
import ipaddress
import json
import struct
import tempfile
import unittest
from unittest.mock import patch

from flow_capture import FlowCapture, address_filter, attach_address_filter, indices, qualified, select_clients, tcp_header


def packet(source='10.10.3.171', target='10.64.0.1', flags=2, payload=b''):
    # Independent network-order IPv4/TCP fixture; payload must never be saved.
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40+len(payload), 91, 0, 64, 6, 0,
                     ipaddress.ip_address(source).packed, ipaddress.ip_address(target).packed)
    tcp = struct.pack('!HHIIBBHHH', 32123, 42345, 123456, 6789, 0x50, flags, 8192, 0, 0)
    return ip+tcp+payload


CLIENT = dict(index=1000, ip='10.10.3.171', wanIp='10.64.0.224', peerInterface='ppp221')


class CaptureTests(unittest.TestCase):
    def test_socket_filter_accepts_both_directions_and_rejects_unrelated_or_short_frames(self):
        program=address_filter({CLIENT['ip'],CLIENT['wanIp']})
        def run(body):
            index=0; accumulator=0
            while index<len(program):
                code,yes,no,value=program[index]
                if code in [0x30,0x20]:
                    size=1 if code==0x30 else 4
                    if value+size>len(body): return 0
                    accumulator=int.from_bytes(body[value:value+size],'big')
                elif code==0x54: accumulator &= value
                elif code==0x15: index += yes if accumulator==value else no
                elif code==0x06: return value
                else: self.fail('unexpected BPF instruction')
                index+=1
            self.fail('unterminated socket filter')
        for source,target in [(CLIENT['ip'],'10.64.0.1'),('10.64.0.1',CLIENT['ip']),
                              (CLIENT['wanIp'],'10.64.0.1'),('10.64.0.1',CLIENT['wanIp'])]:
            self.assertEqual(run(packet(source=source,target=target)),65535)
        raw=packet()
        for body in [b'',raw[:15],packet(source='192.0.2.1'),packet(target='192.0.2.1'),
                     b'\x60'+raw[1:],raw[:9]+b'\x11'+raw[10:]]:
            self.assertEqual(run(body),0)
        with self.assertRaises(ValueError): address_filter(set())

    @unittest.skipUnless(__import__('sys').platform=='linux', 'Linux socket filter ABI')
    def test_socket_filter_native_structure_is_accepted_by_linux(self):
        # Unprivileged UDP socket: validate ABI/lifetime without sending traffic.
        import socket
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            attach_address_filter(sock,{CLIENT['ip'],CLIENT['wanIp']})

    def test_all_link_observation_records_only_selected_addresses_with_actual_interface(self):
        capture = FlowCapture('unused', [CLIENT], all_links=True)
        class Receiver:
            count=0
            def recvmsg(self, size):
                self.count += 1
                if self.count == 2:
                    capture.stop.set()
                    return packet(source='192.0.2.5', payload=b'UNRELATED'), [], 0, ('eth0',0x0800,0,1,b'')
                return packet(source='10.64.0.1',target=CLIENT['wanIp'],flags=18), [], 0, ('ppp300',0x0800,4,1,b'')
        sock=Receiver(); capture.sockets={sock:'all'}; capture.stream=io.StringIO(); capture.started=0
        with patch('flow_capture.now', return_value=1), patch('flow_capture.select.select', return_value=([sock],[],[])):
            capture._read()
        self.assertEqual(capture.report['records'], 1)
        self.assertEqual(json.loads(capture.stream.getvalue())['device'], 'ppp300')
        self.assertEqual(capture.report['unexpectedInterfaces'], ['ppp300'])
        self.assertNotIn('192.0.2.5', capture.stream.getvalue())
        self.assertNotIn('UNRELATED', capture.stream.getvalue())

    def test_header_keeps_correlation_and_direction_without_payload(self):
        header = tcp_header(packet(payload=b'PRIVATE PAYLOAD'), {CLIENT['ip']})
        self.assertEqual(header['seq'], 123456); self.assertEqual(header['flags'], 2)
        self.assertEqual(header['payloadBytes'], 15)
        self.assertNotIn('PRIVATE', json.dumps(header))
        self.assertIsNone(tcp_header(packet(source='192.0.2.1'), {CLIENT['ip']}))
        reverse = tcp_header(packet(source='10.64.0.1', target=CLIENT['wanIp'], flags=18), {CLIENT['wanIp']})
        self.assertEqual(reverse['flags'], 18)
        self.assertEqual(reverse['target'], CLIENT['wanIp'])

    def test_truncated_fragmented_or_invalid_selected_headers_are_not_silent_absence(self):
        raw = packet()
        bad = [raw[:-1], raw[:6]+b'\x20\0'+raw[8:], raw[:32]+b'\x10'+raw[33:],
               raw[:2]+b'\0\x20'+raw[4:]]
        for body in bad:
            with self.subTest(body=body), self.assertRaises(ValueError): tcp_header(body, {CLIENT['ip']})
        self.assertIsNone(tcp_header(b'', {CLIENT['ip']}))

    def test_selected_clients_require_owned_identity_and_actual_peer(self):
        self.assertEqual(indices('999,1000'), [999,1000])
        for text in ['', '0', '1001', '1,1', '1,-2', '1;id', ','.join(str(i) for i in range(1,10))]:
            with self.assertRaises(ValueError): indices(text)
        row = dict(mac='02:42:39:00:03:e8', ip=CLIENT['ip'], wan='r5347', wanIp=CLIENT['wanIp'])
        peers = [['ppp221', CLIENT['wanIp'], 'unused']]
        self.assertEqual(select_clients([row], [1000], peers)[0]['peerInterface'], 'ppp221')
        for rows, requested, mapping in [([], [1000], peers), ([row,row], [1000], peers),
                                         ([row], [999], peers), ([row], [1000], []),
                                         ([row], [1000], [['eth0', CLIENT['wanIp'], 'unused']])]:
            with self.assertRaises(ValueError): select_clients(rows, requested, mapping)
        for clients, seconds in [([], 10), ([CLIENT]*9, 10), ([CLIENT], 901), ([CLIENT], True),
                                  ([{**CLIENT, 'peerInterface':'eth0'}], 10),
                                  ([{**CLIENT, 'ip':'192.0.2.1'}], 10)]:
            with self.assertRaises(ValueError): FlowCapture('unused', clients, seconds)

    def test_drops_timeout_changed_identity_or_no_packets_prevent_complete_collection(self):
        good = dict(stopped=True, identityUnchanged=True, records=10, endReason='controller-stop', errors=[],
                    truncated=False, socketStatistics={'bmr-tap0':dict(packets=20,drops=0)})
        self.assertTrue(qualified(good))
        for change in [dict(stopped=False), dict(identityUnchanged=False), dict(records=0),
                       dict(endReason='time-limit'), dict(endReason='byte-limit'), dict(errors=['failed']),
                       dict(truncated=True), dict(socketStatistics={}),
                       dict(socketStatistics={'bmr-tap0':dict(packets=20,drops=1)})]:
            self.assertFalse(qualified({**good, **change}))

    def test_receiver_bounds_bytes_and_records_errors_without_saving_payload(self):
        capture = FlowCapture('unused', [CLIENT]); fake = object()
        capture.sockets = {fake:'bmr-tap0'}; capture.stream = io.StringIO(); capture.started = 0
        class Receiver:
            def recvmsg(self, size): return packet(payload=b'PRIVATE'), [], 0, ('bmr-tap0',0x0800,4,1,b'')
        sock = Receiver(); capture.sockets = {sock:'bmr-tap0'}
        with patch('flow_capture.now', return_value=1), patch('flow_capture.select.select', return_value=([sock],[],[])), patch('flow_capture.LIMIT', 1):
            capture._read()
        self.assertEqual(capture.report['endReason'], 'byte-limit')
        self.assertEqual(capture.stream.getvalue(), '')
        class Truncated:
            def recvmsg(self, size): return packet()[:-1], [], 0, ('bmr-tap0',0x0800,0,1,b'')
        sock = Truncated(); capture.sockets = {sock:'bmr-tap0'}
        with patch('flow_capture.now', return_value=1), patch('flow_capture.select.select', return_value=([sock],[],[])):
            capture._read()
        self.assertIn('truncated', capture.report['errors'][-1])
        self.assertEqual(capture.report['records'], 0)

    def test_partial_socket_setup_closes_every_acquired_handle(self):
        created = []
        class Socket:
            closed = False
            def __init__(self): created.append(self)
            def setsockopt(self, *args): pass
            def setblocking(self, value): pass
            def bind(self, address):
                if address[0] == 'ppp221': raise OSError('controlled bind failure')
            def close(self): self.closed = True
        with tempfile.TemporaryDirectory() as directory:
            capture = FlowCapture(directory+'/headers.jsonl', [CLIENT])
            with patch('flow_capture.interface_identity', return_value={}), \
                 patch('flow_capture.pathlib.Path.read_text', return_value='counter fixture'), \
                 patch('flow_capture.socket.socket', side_effect=lambda *args: Socket()), \
                 self.assertRaisesRegex(OSError, 'controlled bind failure'):
                capture.start()
            self.assertEqual(len(created), 2)
            self.assertTrue(all(sock.closed for sock in created))
            self.assertTrue(capture.stream.closed)
            self.assertIsNone(capture.thread)


if __name__ == '__main__': unittest.main()
