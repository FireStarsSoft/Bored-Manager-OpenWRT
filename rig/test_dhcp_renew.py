import ipaddress
import os
import pathlib
import select
import socket
import struct
import subprocess
import sys
import threading
import unittest
import uuid

from dhcp_renew import exchange_renewals, renewal_payload, renewal_reply, lease_expirations, verify_extended, open_client_socket


LAN = ipaddress.ip_interface('10.10.0.1/21')
CLIENT = {'mac': '02:42:39:00:00:01', 'ip': '10.10.1.46', 'hostname': 'bmr-wire0001',
          'xid': 0x27384910, 'previousXid': 0x12345678, 'state': 'renewing'}


def ack(client=CLIENT, server='10.10.0.1', mask='255.255.248.0'):
    # Independent server BOOTREPLY; never use the client builder as the oracle.
    head = struct.pack('!BBBBIHH4s4s4s4s16s64s128s', 2, 1, 6, 0, client['xid'], 0, 0,
                       ipaddress.IPv4Address(client['ip']).packed, ipaddress.IPv4Address(client['ip']).packed,
                       b'\0'*4, b'\0'*4, bytes.fromhex(client['mac'].replace(':', '')) + b'\0'*10,
                       b'\0'*64, b'\0'*128)
    return (head + b'\x63\x82\x53\x63' + bytes([53, 1, 5, 54, 4])
            + ipaddress.IPv4Address(server).packed + bytes([1, 4]) + ipaddress.IPv4Address(mask).packed
            + bytes([51, 4]) + struct.pack('!I', 43200) + b'\xff')


class RenewalTests(unittest.TestCase):
    def test_request_is_unicast_renewing_not_selecting_or_discover(self):
        packet = renewal_payload(CLIENT)
        head = struct.unpack('!BBBBIHH4s4s4s4s16s64s128s', packet[:236])
        self.assertEqual(head[:7], (1, 1, 6, 0, CLIENT['xid'], 0, 0))
        self.assertEqual(head[7], bytes([10, 10, 1, 46]))  # ciaddr
        self.assertEqual(head[8:11], (b'\0'*4,) * 3)
        self.assertEqual(head[11][:6], bytes.fromhex('024239000001'))
        self.assertEqual(packet[236:240], b'\x63\x82\x53\x63')
        # Decode independently of the production options parser.
        fields, offset = {}, 240
        while packet[offset] != 255:
            code, size = packet[offset:offset+2]
            self.assertNotIn(code, fields)
            fields[code] = packet[offset+2:offset+2+size]
            offset += size+2
        self.assertEqual(fields[53], b'\x03')
        self.assertEqual(fields[61], b'\x01\x02\x42\x39\0\0\x01')
        self.assertEqual(fields[55], bytes([1, 3, 51, 54]))
        self.assertNotIn(50, fields)
        self.assertNotIn(54, fields)

    def test_fresh_ack_has_finite_duration_and_timers(self):
        result = renewal_reply(ack(), ('10.10.0.1', 67), CLIENT, LAN)
        self.assertEqual(result, {'leaseSeconds': 43200, 'renewAfterSeconds': 21600, 'rebindAfterSeconds': 37800})
        self.assertIsNone(renewal_reply(ack(), ('10.10.0.2', 67), CLIENT, LAN))
        self.assertIsNone(renewal_reply(ack(), ('10.10.0.1', 68), CLIENT, LAN))
        self.assertIsNone(renewal_reply(ack({**CLIENT, 'xid': CLIENT['previousXid']}), ('10.10.0.1', 67), CLIENT, LAN))
        self.assertIsNone(renewal_reply(ack({**CLIENT, 'mac': '02:42:39:00:00:02'}), ('10.10.0.1', 67), CLIENT, LAN))

    def test_ack_cannot_change_ip_server_subnet_or_silently_ignore_nak(self):
        original = ack()
        bad = [ack({**CLIENT, 'ip': '10.10.1.47'}), ack(server='10.10.0.2'), ack(mask='255.255.255.0'),
               original.replace(bytes([53, 1, 5]), bytes([53, 1, 6])),
               original.replace(bytes([51, 4]) + struct.pack('!I', 43200), bytes([51, 4]) + b'\xff'*4),
               original[:-1] + bytes([58, 4]) + struct.pack('!I', 44000) + b'\xff',
               original[:-1] + bytes([59, 1, 2, 255]),
               original[:-1] + bytes([52, 1, 1, 255]),
               original[:-1] + bytes([53, 1, 5, 255])]
        for packet in bad:
            with self.subTest(packet=packet[-35:]), self.assertRaises(ValueError):
                renewal_reply(packet, ('10.10.0.1', 67), CLIENT, LAN)

    def test_actual_server_lease_must_extend_with_fresh_ack(self):
        row = {**CLIENT, 'state': 'bound'}
        before = lease_expirations('200 02:42:39:00:00:01 10.10.1.46 name *', [row], 100)
        after = lease_expirations('300 02:42:39:00:00:01 10.10.1.46 name *', [row], 110)
        verify_extended(before, after, [row])
        for result, clients in [(before, [row]), ({}, [row]), (after, [{**row, 'state': 'renewing'}]),
                                (after, [{**row, 'xid': row['previousXid']}])]:
            with self.subTest(result=result, clients=clients), self.assertRaises(ValueError):
                verify_extended(before, result, clients)

    def test_duplicate_expired_infinite_and_reassigned_leases_fail(self):
        text = '200 02:42:39:00:00:01 10.10.1.46 name *'
        for bad in ['', text+'\n'+text, text.replace('200', '0'), text.replace('200', '100'),
                    text.replace('10.10.1.46', '10.10.1.47'), text.replace('00:00:01', '00:00:02')]:
            with self.subTest(text=bad), self.assertRaises(ValueError):
                lease_expirations(bad, [CLIENT], 100)


@unittest.skipUnless(sys.platform == 'linux' and os.environ.get('BM_RENEW_NETNS_TEST') == '1',
                     'explicit isolated Linux network namespace test')
class KernelSocketTests(unittest.TestCase):
    def test_real_udp_source_ack_and_namespace_restoration_even_after_bind_failure(self):
        self.assertEqual(os.geteuid(), 0)
        token = uuid.uuid4().hex[:8]
        client_ns, server_ns = 'bmr-renew-c-' + token, 'bmr-renew-s-' + token
        veth, peer = 'bmrc' + token, 'bmrs' + token
        made = []
        before_ns = os.stat('/proc/self/ns/net').st_ino
        before_fds = len(os.listdir('/proc/self/fd'))
        sockets = []
        def run(*args):
            subprocess.run(['ip', *args], check=True, capture_output=True)
        try:
            for name in [client_ns, server_ns]:
                run('netns', 'add', name); made.append(name)
            run('link', 'add', veth, 'netns', client_ns, 'type', 'veth', 'peer', 'name', peer, 'netns', server_ns)
            for name, dev, address in [(client_ns, veth, '192.0.2.2/24'), (server_ns, peer, '192.0.2.1/24')]:
                run('-n', name, 'link', 'set', dev, 'name', 'eth0')
                run('-n', name, 'link', 'set', 'lo', 'up')
                run('-n', name, 'addr', 'add', address, 'dev', 'eth0')
                run('-n', name, 'link', 'set', 'eth0', 'up')
            original = os.open('/proc/self/ns/net', os.O_RDONLY)
            target = os.open('/var/run/netns/' + server_ns, os.O_RDONLY)
            try:
                os.setns(target, os.CLONE_NEWNET)
                server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sockets.append(server)
                server.bind(('192.0.2.1', 67)); server.settimeout(3)
            finally:
                os.setns(original, os.CLONE_NEWNET); os.close(original); os.close(target)
            identity = {'namespace': client_ns, 'ip': '192.0.2.2'}
            client = open_client_socket(identity); sockets.append(client)
            self.assertEqual(os.stat('/proc/self/ns/net').st_ino, before_ns)
            row = {**CLIENT, 'ip': '192.0.2.2'}
            client.sendto(renewal_payload(row), ('192.0.2.1', 67))
            request, source = server.recvfrom(65535)
            self.assertEqual(source, ('192.0.2.2', 68))
            self.assertEqual(request[12:16], bytes([192, 0, 2, 2]))
            server.sendto(ack(row, '192.0.2.1', '255.255.255.0'), source)
            self.assertEqual(select.select([client], [], [], 3)[0], [client])
            packet, source = client.recvfrom(65535)
            self.assertEqual(renewal_reply(packet, source, row, ipaddress.ip_interface('192.0.2.1/24'))['leaseSeconds'], 43200)
            with self.assertRaises(OSError):
                open_client_socket(identity)  # port 68 is already owned
            self.assertEqual(os.stat('/proc/self/ns/net').st_ino, before_ns)
            with self.assertRaises(OSError):
                open_client_socket({**identity, 'namespace': 'bmr-renew-absent-' + token})
            self.assertEqual(os.stat('/proc/self/ns/net').st_ino, before_ns)
            client.close()
            # Exercise the shared exchange using actual UDP sockets and an
            # independent server, including its exception/FD-cleanup path.
            def serve(nak=False):
                request, source = server.recvfrom(65535)
                packet = ack({**row, 'xid': struct.unpack_from('!I', request, 4)[0]}, '192.0.2.1', '255.255.255.0')
                if nak: packet = packet.replace(bytes([53, 1, 5]), bytes([53, 1, 6]))
                server.sendto(packet, source)
            count = len(os.listdir('/proc/self/fd'))
            for nak in [False, True]:
                worker = threading.Thread(target=serve, args=(nak,)); worker.start()
                report, checkpoints = {'clients': [], 'complete': False}, []
                callback = lambda: checkpoints.append(report['acknowledged'])
                if nak:
                    with self.assertRaisesRegex(ValueError, 'DHCPNAK'):
                        exchange_renewals([row], [identity], ipaddress.ip_interface('192.0.2.1/24'), report, 20, 1, callback)
                    self.assertEqual(report['acknowledged'], 0)
                else:
                    exchange_renewals([row], [identity], ipaddress.ip_interface('192.0.2.1/24'), report, 20, 1, callback)
                    self.assertEqual(report['acknowledged'], 1)
                    self.assertNotEqual(report['clients'][0]['xid'], row['xid'])
                    self.assertEqual(report['clients'][0]['state'], 'bound')
                worker.join(timeout=4); self.assertFalse(worker.is_alive())
                self.assertFalse(report['complete'])  # only server verification can close the run
                self.assertEqual(os.stat('/proc/self/ns/net').st_ino, before_ns)
                self.assertEqual(len(os.listdir('/proc/self/fd')), count)
                self.assertTrue(checkpoints)
        finally:
            for sock in sockets:
                sock.close()
            # These exact private namespaces were successfully created above.
            for name in reversed(made):
                run('netns', 'delete', name)
        self.assertEqual(len(os.listdir('/proc/self/fd')), before_fds)


if __name__ == '__main__':
    unittest.main()
