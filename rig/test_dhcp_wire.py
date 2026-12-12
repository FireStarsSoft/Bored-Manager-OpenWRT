import ipaddress
import struct
import unittest

from dhcp_wire import COOKIE, accepted, active_leases, checksum, client_frame, offered_address, options, reply, verified_clients, restart_after_nak, resumable_acks, verify_topology_acks


class TopologyAckTests(unittest.TestCase):
    def test_dynamic_allocations_use_actual_ack_ips_and_reject_missing_duplicate_or_cross_lan(self):
        import copy
        from load_topology import topology
        for variant in ['multi','mixed','over-support']:
            for lan in topology(variant)['lans']:
                if not lan['dhcpClients']:continue
                rows=[dict(mac=bytes.fromhex(c['mac'].replace(':','')),hostname=c['hostname'],state='bound',
                           ip=lan['clients'][-index-1]['address']) for index,c in enumerate(lan['clients'])]
                verify_topology_acks(rows,lan)  # reverse allocation order is valid
                with self.assertRaises(ValueError):verify_topology_acks(rows[:-1],lan)
                for change in [dict(mac=rows[1]['mac']),dict(ip=rows[1]['ip']),dict(state='request'),
                               dict(ip=lan['gateway']),dict(ip='10.10.0.100'),
                               dict(ip=str(ipaddress.ip_network(lan['gateway']+'/22',strict=False).network_address+99)),
                               dict(ip=str(ipaddress.ip_network(lan['gateway']+'/22',strict=False).network_address+100+lan['dhcpClients'])),
                               dict(mac=bytes.fromhex('02423900ffff')),dict(hostname='unknown')]:
                    bad=copy.deepcopy(rows);bad[0].update(change)
                    with self.subTest(variant=variant,lan=lan['name'],change=change),self.assertRaises(ValueError):
                        verify_topology_acks(bad,lan)


MAC = bytes.fromhex('024239000001')
XID = 0x91342576
LAN = ipaddress.ip_interface('10.10.0.1/20')


def server_packet():
    # Independent server-side BOOTREPLY fixture, not the client's frame builder.
    bootp = struct.pack('!BBBBIHH4s4s4s4s16s64s128s', 2, 1, 6, 0, XID, 0, 0x8000,
                        b'\0'*4, bytes([10,10,0,100]), bytes([10,10,0,1]), b'\0'*4,
                        MAC+b'\0'*10, b'\0'*64, b'\0'*128)
    opt = bytes([53,1,5,54,4,10,10,0,1,1,4,255,255,240,0,51,4,0,0,14,16,255])
    payload = bootp + COOKIE + opt
    udp = struct.pack('!HHHH',67,68,len(payload)+8,0) + payload
    ip = bytearray(struct.pack('!BBHHHBBH4s4s',0x45,0,len(udp)+20,1,0,64,17,0,
                               bytes([10,10,0,1]),b'\xff'*4))
    struct.pack_into('!H',ip,10,checksum(bytes(ip)))
    return b'\xff'*6+bytes.fromhex('525400421901')+b'\x08\x00'+ip+udp


class DhcpWireTests(unittest.TestCase):
    def test_cached_discover_is_unconfigured_and_waits_for_matching_offer(self):
        frame = client_frame(MAC, XID, 'bmr-wire0001', preferred='10.10.0.100')
        head, opt = frame[42:278], options(frame[282:])
        self.assertEqual(head[12:28], b'\0' * 16)
        self.assertEqual(opt[53], b'\x01')
        self.assertEqual(opt[50], bytes([10, 10, 0, 100]))
        self.assertEqual(opt[61], b'\x01' + MAC)
        self.assertNotIn(54, opt)
        self.assertEqual(checksum(frame[14:34]), 0)
        with self.assertRaises(ValueError):
            client_frame(MAC, XID, 'bmr-wire0001', '10.10.0.101', '10.10.0.1', preferred='10.10.0.100')
        client = dict(mac=MAC, xid=XID, state='discover', preferred='10.10.0.100')
        offer = {**reply(server_packet()), 'kind': 2}
        self.assertEqual(offered_address(offer, client, LAN), '10.10.0.100')
        for change in [dict(ip='10.10.0.101'), dict(ip='10.10.0.1'), dict(ip='10.11.0.100')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                offered_address({**offer, **change}, client, LAN)
        for change in [dict(xid=XID+1), dict(mac=b'\x02'*6), dict(server='10.10.0.2'), dict(kind=5)]:
            self.assertIsNone(offered_address({**offer, **change}, client, LAN))
        self.assertFalse(accepted(reply(server_packet()), client, LAN))
        client.update(state='request', offer=offer['ip'], hostname='bmr-wire0001')
        self.assertTrue(restart_after_nak({**offer, 'kind': 6}, client, LAN, XID+1, 20, 1))
        self.assertEqual(client['preferred'], '10.10.0.100')
        self.assertEqual(client['state'], 'discover')

    def test_resume_separate_lan_requires_its_explicit_global_client_identities(self):
        from load_topology import topology
        lan_plan=topology('multi')['lans'][1]
        planned=lan_plan['clients'][:2]
        lan=ipaddress.ip_interface(lan_plan['gateway']+'/22')
        rows=[dict(state='bound',ip=c['address'],offer=c['address'],mac=c['mac'],hostname=c['hostname'],
            xid=XID+i,leaseSeconds=3600,serverMac='52:54:00:42:19:01') for i,c in enumerate(planned)]
        record=dict(complete=True,ssh='127.0.0.1:2222',requested=2,acknowledged=2,lan=str(lan),guestBootId='new',clients=rows)
        leases={(r['mac'],r['ip']) for r in rows}
        self.assertEqual(resumable_acks(record,lan,'new',2,leases,planned),rows)
        for identities in [None,topology('multi')['lans'][0]['clients'][:2],planned[:1]]:
            with self.assertRaises(ValueError):resumable_acks(record,lan,'new',2,leases,identities)
        with self.assertRaises(ValueError):resumable_acks(record,LAN,'new',2,leases,planned)

    def partial_run(self):
        rows = [
            {'state': 'bound', 'ip': '10.10.0.100', 'offer': '10.10.0.100',
             'mac': MAC.hex(':'), 'xid': XID, 'leaseSeconds': 3600,
             'serverMac': '52:54:00:42:19:01', 'hostname': 'bmr-wire0001'},
            {'state': 'request', 'offer': '10.10.0.101', 'mac': '02:42:39:00:00:02',
             'xid': XID+1, 'hostname': 'bmr-wire0002'},
            {'state': 'pending', 'mac': '02:42:39:00:00:03',
             'xid': XID+2, 'hostname': 'bmr-wire0003'},
        ]
        report = {'complete': False, 'ssh': '127.0.0.1:2222', 'requested': 3,
                  'acknowledged': 1, 'lan': str(LAN), 'guestBootId': 'boot-a', 'clients': rows}
        return report, {(rows[0]['mac'], rows[0]['ip']), (rows[1]['mac'], rows[1]['offer'])}

    def test_resume_reuses_only_proven_acks_without_promoting_failed_run(self):
        report, leases = self.partial_run()
        result = resumable_acks(report, LAN, 'boot-a', 3, leases)
        self.assertEqual(result, [report['clients'][0]])
        # A REQUEST whose address exists in dnsmasq still has no saved ACK.
        self.assertNotIn(report['clients'][1]['mac'], [x['mac'] for x in result])
        with self.assertRaises(ValueError):
            verified_clients(report, LAN, 'boot-a', 3, leases)
        result[0]['state'] = 'pending'
        self.assertEqual(report['clients'][0]['state'], 'bound')
        self.assertFalse(report['complete'])

    def test_resume_rejects_wrong_scope_counts_and_corrupted_rows(self):
        import copy
        report, leases = self.partial_run()
        for change in [{'complete': True}, {'complete': 'false'}, {'requested': True},
                       {'acknowledged': 2}, {'acknowledged': True}, {'guestBootId': 'old-boot'},
                       {'ssh': '192.0.2.1:22'}, {'lan': '10.10.0.1/24'}, {'clients': []}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                resumable_acks({**report, **change}, LAN, 'boot-a', 3, leases)
        for index, change in [(0, {'mac': '02:42:39:00:00:04'}),
                              (1, {'hostname': 'unrelated-client'}), (1, {'state': 'up'}),
                              (2, {'xid': XID}), (2, {'xid': True}),
                              (0, {'offer': '10.10.0.102'}), (0, {'leaseSeconds': None})]:
            bad = copy.deepcopy(report);bad['clients'][index].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                resumable_acks(bad, LAN, 'boot-a', 3, leases)
        for value in [None, 'invalid', {'clients': [None]}]:
            with self.assertRaises(ValueError):
                resumable_acks(value, LAN, 'boot-a', 3, leases)

    def test_resume_rejects_expired_or_reassigned_addresses_and_duplicate_acks(self):
        report, _ = self.partial_run();mac = report['clients'][0]['mac']
        for text in [f'500 {mac} 10.10.0.100 host *', f'900 {mac} 10.10.0.101 host *',
                     '900 02:42:39:00:00:02 10.10.0.100 host *']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                resumable_acks(report, LAN, 'boot-a', 3, active_leases(text, 500))
        indefinite = active_leases(f'0 {mac} 10.10.0.100 host *', 500)
        self.assertEqual(len(resumable_acks(report, LAN, 'boot-a', 3, indefinite)), 1)
        report['clients'][1].update(state='bound', ip='10.10.0.100', offer='10.10.0.100',
                                    leaseSeconds=3600, serverMac='52:54:00:42:19:01')
        report['acknowledged'] = 2
        with self.assertRaises(ValueError):
            resumable_acks(report, LAN, 'boot-a', 3,
                           {(x['mac'], x['ip']) for x in report['clients'][:2]})

    def test_nak_restarts_request_but_late_ack_cannot_grant_old_offer(self):
        ack = reply(server_packet())
        nak = {**ack, 'kind': 6, 'ip': '0.0.0.0'}
        client = {'mac': MAC, 'xid': XID, 'hostname': 'client', 'state': 'request',
                  'offer': '10.10.0.100', 'tries': 7}
        self.assertTrue(restart_after_nak(nak, client, LAN, XID+1, 100, 4))
        self.assertEqual(client['state'], 'discover')
        self.assertEqual(client['due'], 104)
        self.assertNotIn('offer', client)
        self.assertEqual(client['tries'], 0)
        self.assertFalse(accepted(ack, client, LAN))
        client.update(state='request', offer='10.10.0.101')
        self.assertFalse(accepted(ack, client, LAN))
        self.assertTrue(accepted({**ack, 'xid': XID+1, 'ip': '10.10.0.101'}, client, LAN))

    def test_nak_ignores_foreign_or_stale_packets_and_has_a_finite_budget(self):
        nak = {**reply(server_packet()), 'kind': 6, 'ip': '0.0.0.0'}
        original = {'mac': MAC, 'xid': XID, 'hostname': 'client', 'state': 'request', 'offer': '10.10.0.100'}
        for change in [{'server': '10.10.0.2'}, {'xid': XID+1}, {'mac': b'\x02'*6}, {'kind': 5}]:
            client = dict(original)
            self.assertFalse(restart_after_nak({**nak, **change}, client, LAN, XID+2, 100, 1))
            self.assertEqual(client, original)
        for state in ['bound', 'discover', 'pending']:
            client = {**original, 'state': state}
            self.assertFalse(restart_after_nak(nak, client, LAN, XID+2, 100, 1))
            self.assertEqual(client['state'], state)
        for xid, delay in [(XID, 1), (-1, 1), (XID+1, 0), (XID+1, 11)]:
            with self.assertRaises(ValueError):
                restart_after_nak(nak, dict(original), LAN, xid, 100, delay)
        client = dict(original)
        for index in range(3):
            client.update(state='request', offer='10.10.0.100')
            self.assertTrue(restart_after_nak({**nak,'xid':client['xid']}, client, LAN, XID+index+1, 100, 2))
        client.update(state='request', offer='10.10.0.100')
        with self.assertRaisesRegex(RuntimeError, 'NAK budget exhausted'):
            restart_after_nak({**nak,'xid':client['xid']}, client, LAN, XID+4, 100, 2)

    def test_saved_evidence_requires_current_boot_unique_acks_and_active_leases(self):
        import copy
        row = {'state': 'bound', 'ip': '10.10.0.100', 'offer': '10.10.0.100',
               'mac': MAC.hex(':'), 'xid': XID, 'leaseSeconds': 3600,
               'serverMac': '52:54:00:42:19:01'}
        report = {'complete': True, 'ssh': '127.0.0.1:2222', 'requested': 1,
                  'acknowledged': 1, 'lan': str(LAN), 'guestBootId': 'boot-a', 'clients': [row]}
        leases = {(row['mac'], row['ip'])}
        self.assertEqual(verified_clients(report, LAN, 'boot-a', 1, leases), [row])
        for change in [{'guestBootId': 'boot-b'}, {'ssh': '192.0.2.1:22'}, {'complete': False},
                       {'acknowledged': 0}, {'requested': 2}, {'clients': []}, {'lan': '10.10.0.1/24'}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                verified_clients({**report, **change}, LAN, 'boot-a', 1, leases)
        for change in [{'state': 'request'}, {'offer': '10.10.0.101'}, {'leaseSeconds': 0},
                       {'serverMac': ''}, {'ip': '10.10.0.1'}, {'xid': -1}, {'mac': 'broken'}]:
            bad = {**report, 'clients': [{**row, **change}]}
            with self.subTest(change=change), self.assertRaises(ValueError):
                verified_clients(bad, LAN, 'boot-a', 1, leases)
        with self.assertRaises(ValueError):
            verified_clients(report, LAN, 'boot-a', 1, set())
        duplicate = {**report, 'requested': 2, 'acknowledged': 2, 'clients': [row, copy.deepcopy(row)]}
        with self.assertRaises(ValueError):
            verified_clients(duplicate, LAN, 'boot-a', 2, leases)

    def test_saved_evidence_names_the_failed_row_and_predicate(self):
        row = {'state': 'bound', 'ip': '10.10.0.100', 'offer': '10.10.0.100',
               'mac': MAC.hex(':'), 'xid': XID, 'leaseSeconds': 3600,
               'serverMac': '52:54:00:42:19:01'}
        report = {'complete': True, 'ssh': '127.0.0.1:2222', 'requested': 1,
                  'acknowledged': 1, 'lan': str(LAN), 'guestBootId': 'boot-a'}
        cases = [({'state': 'request'}, 'ACK is not bound'),
                 ({'offer': '10.10.0.101'}, 'offer does not match'),
                 ({'ip': 'invalid'}, 'invalid IPv4 address'),
                 ({'ip': '10.10.0.1', 'offer': '10.10.0.1'}, 'address is outside the usable LAN'),
                 ({'mac': 'broken'}, 'invalid isolated-client MAC'),
                 ({'mac': '02:42:39:00:xx:01'}, 'invalid isolated-client MAC'),
                 ({'xid': True}, 'invalid transaction ID'),
                 ({'xid': []}, 'invalid transaction ID'),
                 ({'leaseSeconds': True}, 'invalid lease duration'),
                 ({'serverMac': ''}, 'missing DHCP server MAC')]
        for change, reason in cases:
            candidate = {**row, **change}
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'row 1: ' + reason):
                verified_clients({**report, 'clients': [candidate]}, LAN, 'boot-a', 1,
                                 {(row['mac'], row['ip'])})
        for change, reason in [({'mac': '02:42:39:00:00:02'}, 'duplicate ACK address'),
                               ({'ip': '10.10.0.101', 'offer': '10.10.0.101'}, 'duplicate ACK MAC'),
                               ({'mac': '02:42:39:00:00:02', 'ip': '10.10.0.101',
                                 'offer': '10.10.0.101'}, 'duplicate transaction ID')]:
            second = {**row, **change}
            leases = {(r['mac'], r['ip']) for r in (row, second)}
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'row 2: ' + reason):
                verified_clients({**report, 'requested': 2, 'acknowledged': 2,
                                  'clients': [row, second]}, LAN, 'boot-a', 2, leases)

    def test_full_1000_admission_reports_missing_pair_without_guessing_expiry(self):
        rows = []
        for index in range(1, 1001):
            address = str(ipaddress.IPv4Address('10.10.0.100') + index - 1)
            rows.append({'state': 'bound', 'ip': address, 'offer': address,
                         'mac': f'02:42:39:00:{index // 256:02x}:{index % 256:02x}',
                         'xid': index, 'leaseSeconds': 3600, 'serverMac': '52:54:00:42:19:01'})
        report = {'complete': True, 'ssh': '127.0.0.1:2222', 'requested': 1000,
                  'acknowledged': 1000, 'lan': str(LAN), 'guestBootId': 'boot-a', 'clients': rows}
        leases = {(r['mac'], r['ip']) for r in rows}
        self.assertIs(verified_clients(report, LAN, 'boot-a', 1000, leases), rows)
        leases.remove((rows[-1]['mac'], rows[-1]['ip']))
        with self.assertRaisesRegex(ValueError, 'row 1000: MAC/IP pair is absent from the supplied active leases') as caught:
            verified_clients(report, LAN, 'boot-a', 1000, leases)
        self.assertNotIn('expired', str(caught.exception))
        with self.assertRaisesRegex(ValueError, 'row 1: MAC/IP pair is absent from the supplied active leases'):
            verified_clients(report, LAN, 'boot-a', 1000, set())

    def test_discover_and_request_keep_the_same_identity(self):
        discover = client_frame(MAC,XID,'bmr-wire0001')
        request = client_frame(MAC,XID,'bmr-wire0001','10.10.0.100','10.10.0.1')
        for packet,kind in [(discover,1),(request,3)]:
            self.assertEqual(packet[:6],b'\xff'*6)
            self.assertEqual(struct.unpack('!HH',packet[34:38]),(68,67))
            self.assertEqual(checksum(packet[14:34]),0)
            bootp = packet[42:]
            self.assertEqual(struct.unpack_from('!I',bootp,4)[0],XID)
            self.assertEqual(bootp[28:34],MAC)
            opt = options(bootp[240:])
            self.assertEqual(opt[61],b'\x01'+MAC)
            self.assertEqual(opt[53],bytes([kind]))
        self.assertEqual(options(request[282:])[50],bytes([10,10,0,100]))
        self.assertEqual(options(request[282:])[54],bytes([10,10,0,1]))

    def test_ack_requires_the_selected_transaction_and_subnet(self):
        answer = reply(server_packet())
        client = {'mac':MAC,'xid':XID,'state':'request','offer':'10.10.0.100'}
        self.assertTrue(accepted(answer,client,LAN))
        for change in [{'xid':1},{'mac':b'\x02'*6},{'state':'discover'},{'offer':'10.10.0.101'}]:
            with self.subTest(change=change):
                self.assertFalse(accepted(answer,{**client,**change},LAN))
        for change in [{'server':'10.10.0.2'},{'kind':2},{'ip':'10.11.0.100'}]:
            self.assertFalse(accepted({**answer,**change},client,LAN))
        for key,value in [(1,bytes([255,255,255,0])),(51,b'\0'*4),(51,b'\x01')]:
            self.assertFalse(accepted({**answer,'options':{**answer['options'],key:value}},client,LAN))

    def test_truncation_corrupt_ip_and_non_dhcp_frames_cannot_be_acks(self):
        frame = server_packet()
        for end in [0,13,34,42,281,len(frame)-1]:
            self.assertIsNone(reply(frame[:end]))
        for offset,value in [(12,0),(14,0),(23,6),(34,0xff),(42,1),(278,0)]:
            packet = bytearray(frame)
            packet[offset] = value
            self.assertIsNone(reply(packet),offset)

    def test_ambiguous_or_truncated_options_are_rejected(self):
        for payload in [b'\x35',b'\x35\x02\x05',b'\x35\x01\x05',b'\x35\x01\x05\x35\x01\x05\xff']:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                options(payload)

    def test_partial_offer_cannot_build_a_request(self):
        with self.assertRaises(ValueError):
            client_frame(MAC,XID,'client',offered='10.10.0.100')


if __name__ == '__main__':
    unittest.main()
