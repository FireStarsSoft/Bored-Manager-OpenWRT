import struct
import unittest

from dhcp_wire import checksum
from traffic_wire import arp_answer, echo_frame, echo_packet, matches_forwarding, wire_vlans, select_clients, retry_budget_exhausted


MAC = '02:42:39:00:00:01'
GW = '52:54:00:42:19:01'
CLIENT = {'ip': '10.10.0.100', 'mac': MAC, 'wanIp': '10.64.0.2', 'vlan': 101, 'wireVlans': [101], 'identity': 7}
PAYLOAD = b'BMR1-independent-peer-reply'


def peer_reply():
    # Server side fixture with independently laid-out bytes, not echo_frame().
    echo = bytearray(b'\x00\x00\x00\x00\x00\x07\x00\x02' + PAYLOAD)
    echo[2:4] = checksum(echo).to_bytes(2, 'big')
    header = bytearray.fromhex('45000000000100003f0100000a4000010a0a0064')
    header[2:4] = (20 + len(echo)).to_bytes(2, 'big')
    header[10:12] = checksum(header).to_bytes(2, 'big')
    return bytes.fromhex('0242390000015254004219010800') + header + echo


class TrafficWireTests(unittest.TestCase):
    def test_retry_exhaustion_keeps_last_reply_window_and_unsent_probes(self):
        exhausted = {'sample': {'attempts': 4}, 'due': 13.0}
        # The fourth packet sent at t=10 still has its full three-second window.
        self.assertFalse(retry_budget_exhausted([exhausted], 12.999))
        self.assertTrue(retry_budget_exhausted([exhausted], 13.0))
        self.assertFalse(retry_budget_exhausted([], 100.0))
        self.assertFalse(retry_budget_exhausted([exhausted, {'sample': {'attempts': 0}, 'due': 0}], 100.0))
        self.assertFalse(retry_budget_exhausted([exhausted, {'sample': {'attempts': 3}, 'due': 1}], 100.0))
        self.assertFalse(retry_budget_exhausted([exhausted, {'sample': {'attempts': 4}, 'due': 101}], 100.0))
        self.assertTrue(retry_budget_exhausted([exhausted, {'sample': {'attempts': 4}, 'due': 90}], 100.0))

    def test_pool_selection_uses_actual_assignment_not_dhcp_order(self):
        clients = [{'ip': '10.10.0.' + str(n)} for n in range(100, 104)]
        by_ip = {'10.10.0.100': {'wan': 'v101'}, '10.10.0.101': {'wan': 'd1'},
                 '10.10.0.102': {'wan': 'missing'}, '10.10.0.103': {'wan': 'd2'}}
        by_wan = {'v101': {'pool': 'vlan'}, 'd1': {'pool': 'direct'}, 'd2': {'pool': 'direct'}}
        self.assertEqual(select_clients(clients, by_ip, by_wan, 2), clients[:2])
        self.assertEqual(select_clients(clients, by_ip, by_wan, 1, 'direct'), [clients[1]])
        self.assertEqual(select_clients(clients, by_ip, by_wan, 2, 'direct'), [clients[1], clients[3]])
        for count, pool in [(3, 'direct'), (1, 'unknown'), (5, None), (0, None), (True, None)]:
            with self.assertRaises(ValueError): select_clients(clients, by_ip, by_wan, count, pool)
        # Selection preserves the actual row; the caller still validates MAC,
        # bound/up state, live lease and exact NAT before transmitting.
        self.assertIs(select_clients(clients, by_ip, by_wan, 1, 'direct')[0], clients[1])

    def test_checksum_known_vector(self):
        self.assertEqual(checksum(bytes.fromhex('0001f203f4f5f6f7')), 0x220d)
        odd = bytearray(b'abc')
        checksum(odd)
        self.assertEqual(odd, b'abc')

    def test_only_real_reply_for_exact_client_transaction_is_accepted(self):
        packet = echo_packet(peer_reply())
        self.assertTrue(matches_forwarding(packet, CLIENT, '10.64.0.1', GW, PAYLOAD, 2))
        for change in [{'kind': 8}, {'source': '10.64.0.2'}, {'target': '10.10.0.101'},
                       {'identity': 8}, {'sequence': 1}, {'payload': b'stale'},
                       {'targetMac': GW}, {'sourceMac': MAC}, {'pppoeSession': 4}, {'vlans': [101]}]:
            with self.subTest(change=change):
                self.assertFalse(matches_forwarding({**packet, **change}, CLIENT, '10.64.0.1', GW, PAYLOAD, 2))

    def test_wan_requires_correct_nat_address_vlan_and_pppoe_encapsulation(self):
        raw = echo_frame(MAC, GW, '10.64.0.2', '10.64.0.1', 7, 2, PAYLOAD)
        ip = bytearray(raw[14:])
        ip[8] = 63
        ip[10:12] = b'\0\0'
        ip[10:12] = checksum(ip[:20]).to_bytes(2, 'big')
        for proto in [b'\x00\x21', b'\x21']:
            pppoe = struct.pack('!BBHH', 0x11, 0, 61, len(proto) + len(ip)) + proto + ip
            tagged = raw[:12] + bytes.fromhex('810000658864') + pppoe
            stripped = raw[:12] + b'\x88\x64' + pppoe
            for packet in [echo_packet(tagged), echo_packet(stripped, 101)]:
                self.assertTrue(matches_forwarding(packet, CLIENT, '10.64.0.1', GW, PAYLOAD, 2, wan=True))
                for change in [{'source': CLIENT['ip']}, {'vlans': [102]}, {'pppoeSession': None},
                               {'ttl': 64}, {'target': CLIENT['ip']}, {'kind': 0}]:
                    self.assertFalse(matches_forwarding({**packet, **change}, CLIENT, '10.64.0.1', GW, PAYLOAD, 2, wan=True))

    def test_direct_wire_tags_are_separate_from_member_slot(self):
        tagged = {'pool': 'rig500', 'device': 'eth2.101', 'vlan': 101}
        vlan_pool = {'id': 'rig500', 'carrier': 'eth2', 'carrier_mode': 'vlan', 'mac_mode': 'auto'}
        self.assertEqual(wire_vlans(tagged, vlan_pool), [101])
        direct = {'pool': 'rig_direct2', 'device': 'eth2', 'vlan': 501}
        direct_pool = {'id': 'rig_direct2', 'carrier': 'eth2', 'carrier_mode': 'direct', 'mac_mode': 'inherit'}
        self.assertEqual(wire_vlans(direct, direct_pool), [])
        for session, pool in [(direct, None), (direct, vlan_pool),
                              ({**direct, 'device': 'eth1'}, direct_pool),
                              ({**direct, 'vlan': 0}, direct_pool),
                              ({**direct, 'vlan': True}, direct_pool),
                              (direct, {**direct_pool, 'carrier': 'eth1'}),
                              (direct, {**direct_pool, 'mac_mode': 'auto'}),
                              (tagged, {**vlan_pool, 'carrier_mode': 'unknown'}),
                              ({**tagged, 'device': 'eth2.102'}, vlan_pool)]:
            with self.assertRaises(ValueError): wire_vlans(session, pool)
        raw = echo_frame(MAC, GW, '10.64.0.2', '10.64.0.1', 7, 2, PAYLOAD)
        ip = bytearray(raw[14:])
        ip[8] = 63
        ip[10:12] = bytes(2)
        ip[10:12] = checksum(ip[:20]).to_bytes(2, 'big')
        pppoe = struct.pack('!BBHH', 0x11, 0, 61, len(ip) + 2) + bytes.fromhex('0021') + ip
        packet = echo_packet(raw[:12] + bytes.fromhex('8864') + pppoe)
        client = {**CLIENT, 'vlan': 501, 'wireVlans': []}
        self.assertTrue(matches_forwarding(packet, client, '10.64.0.1', GW, PAYLOAD, 2, wan=True))
        for change in [{'vlans': [501]}, {'vlans': [101]}, {'pppoeSession': None},
                       {'source': CLIENT['ip']}, {'payload': b'stale'}]:
            self.assertFalse(matches_forwarding({**packet, **change}, client, '10.64.0.1', GW, PAYLOAD, 2, wan=True))

    def test_truncated_corrupt_or_fragmented_packets_never_prove_forwarding(self):
        frame = peer_reply()
        for end in [0, 13, 33, 40, len(frame) - 1]:
            self.assertIsNone(echo_packet(frame[:end]))
        for offset in [14, 23, 24, 36, len(frame) - 1]:
            corrupt = bytearray(frame)
            corrupt[offset] ^= 1
            self.assertIsNone(echo_packet(corrupt))
        fragmented = bytearray(frame)
        fragmented[20:22] = b'\x20\x00'
        fragmented[24:26] = b'\0\0'
        fragmented[24:26] = checksum(fragmented[14:34]).to_bytes(2, 'big')
        self.assertIsNone(echo_packet(fragmented))

    def test_arp_only_answers_current_gateway_for_known_leased_client(self):
        frame = bytes.fromhex('ffffffffffff52540042190108060001080006040001'
                              '5254004219010a0a00010000000000000a0a0064')
        answer = arp_answer(frame, {CLIENT['ip']: CLIENT}, '10.10.0.1', GW)
        self.assertEqual(answer.hex(), '52540042190102423900000108060001080006040002'
                                      '0242390000010a0a00645254004219010a0a0001')
        self.assertIsNone(arp_answer(frame, {}, '10.10.0.1', GW))
        self.assertIsNone(arp_answer(frame, {CLIENT['ip']: CLIENT}, '10.10.0.2', GW))
        for offset in [6, 12, 14, 20, 22, 30]:
            bad = bytearray(frame)
            bad[offset] ^= 1
            self.assertIsNone(arp_answer(bad, {CLIENT['ip']: CLIENT}, '10.10.0.1', GW))


if __name__ == '__main__':
    unittest.main()
