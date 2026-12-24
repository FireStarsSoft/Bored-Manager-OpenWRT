"""Offline guards and controller evidence; no VM, namespaces or packets emitted."""
import copy
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from dhcp_boot import reacquire_clients, check_current_leases
from dhcp_wire import COOKIE, accepted, client_frame, offered_address, options, resumable_acks

BOOT = '11111111-2222-3333-4444-555555555555'
LAN = ipaddress.ip_interface('10.10.0.1/21')
SERVER = '52:54:00:50:00:01'
CONFIG = '1'*64 + '  /etc/config/network\n'
NOW = 200000


def proof():
    rows = []
    for i in range(1, 1001):
        mac = bytes([2, 66, 57, 0, i//256, i%256]).hex(':')
        ip = str(LAN.network.network_address + 100 + i)
        rows.append(dict(mac=mac, hostname=f'bmr-wire{i:04d}', ip=ip, offer=ip, xid=i,
                         previousXid=i+10000, state='bound', serverMac=SERVER, leaseSeconds=43200,
                         sentAtSeconds=i*.05, acknowledgedAtSeconds=i*.05+.01,
                         renewAfterSeconds=20000, rebindAfterSeconds=36000))
    source_names = ['dhcp-renew-vm.py', 'dhcp_renew.py', 'dhcp_wire.py', 'transport_clients.py',
                    'elapsed_clock.py', 'observe.py', 'rig_runner.py']
    return dict(vm='bm-scale-s500', ssh='127.0.0.1:2222', complete=True,
                kind='DHCP unicast RENEWING through existing client namespaces',
                guestBootId=BOOT, lan=str(LAN), requested=1000, acknowledged=1000, renewed=1000,
                sent=1000, reusedAcknowledged=0, clients=rows, configBefore=CONFIG,
                configUnchanged=True, bootUnchanged=True, inputUnchanged=True, sourceUnchanged=True,
                namespaceRestored=True, elapsedSeconds=55, networkElapsedSeconds=51,
                sourceSha256={key: '2'*64 for key in source_names},
                input=dict(path='/private/old-wire.json', sha256='3'*64),
                leaseBefore={r['mac']: 140000 for r in rows}, leaseAfter={r['mac']: 150000 for r in rows})


def validate(value, **changes):
    args = dict(lan=LAN, current_boot=BOOT, current_time=NOW, config=CONFIG, count=1000, server_mac=SERVER)
    args.update(changes)
    return reacquire_clients(value, **args)


class ReacquireGuards(unittest.TestCase):
    def test_closed_expired_renewal_is_only_a_hint_and_input_is_immutable(self):
        saved = proof(); original = copy.deepcopy(saved)
        rows, expiry, xids = validate(saved)
        self.assertEqual(rows, saved['clients'])
        self.assertEqual(expiry, saved['leaseAfter'])
        self.assertEqual(len(xids), 2000)
        rows[0]['state'] = 'pending'; expiry.clear(); xids.clear()
        self.assertEqual(saved, original)
        with self.assertRaises(ValueError): resumable_acks(saved, LAN, BOOT, 1000, set())

    def test_wrong_closed_flags_counts_vm_boot_config_and_pins_refused(self):
        saved = proof()
        for key, value in [('complete', False), ('error', ''), ('kind', 'DHCP wire emulation'), ('vm', 'other'),
                           ('ssh', '127.0.0.1:2223'), ('guestBootId', 'bad'), ('lan', '10.10.0.1/20'),
                           ('configBefore', ''), ('requested', True), ('acknowledged', 999), ('renewed', 999),
                           ('sent', 999), ('reusedAcknowledged', True), ('clients', []), ('input', {}),
                           ('sourceSha256', {}), ('elapsedSeconds', float('inf')), ('networkElapsedSeconds', 0)]:
            with self.subTest(key=key), self.assertRaises(ValueError): validate({**saved, key: value})
        for key in ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged', 'namespaceRestored']:
            for value in [False, 1, None]:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError): validate({**saved, key: value})
        for changes in [dict(current_boot='21111111-2222-3333-4444-555555555555'), dict(config='different'),
                        dict(count=999), dict(count=True), dict(current_time=True), dict(current_time=149999),
                        dict(server_mac='ff:ff:ff:ff:ff:ff'), dict(server_mac='52:54:00:50:00:02')]:
            with self.subTest(changes=changes), self.assertRaises(ValueError): validate(saved, **changes)

    def test_lease_shape_expiration_and_ack_identity_chronology_refused(self):
        saved = proof(); mac = saved['clients'][0]['mac']
        for key, change in [('leaseAfter', {}), ('leaseBefore', {}),
                            ('leaseAfter', {**saved['leaseAfter'], mac: True}),
                            ('leaseAfter', {**saved['leaseAfter'], mac: 140000}),
                            ('leaseBefore', {**saved['leaseBefore'], mac: 0}),
                            ('leaseAfter', {**saved['leaseAfter'], mac: NOW+1})]:
            with self.subTest(key=key, change=change.get(mac)), self.assertRaises(ValueError):
                validate({**saved, key: change})
        for change in [dict(mac=saved['clients'][1]['mac']), dict(ip=saved['clients'][1]['ip']),
                       dict(xid=2), dict(xid=True), dict(previousXid=1), dict(previousXid=10002),
                       dict(hostname='foreign'), dict(state='pending'), dict(offer='10.10.7.1'),
                       dict(serverMac='unread'), dict(leaseSeconds=0xffffffff),
                       dict(sentAtSeconds=1, acknowledgedAtSeconds=.5), dict(acknowledgedAtSeconds=52),
                       dict(acknowledgedAtSeconds=float('nan')), dict(renewAfterSeconds=36000),
                       dict(rebindAfterSeconds=43200)]:
            bad = copy.deepcopy(saved); bad['clients'][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError): validate(bad)

    def test_current_conflicts_expired_duplicates_and_infinite_lease_refused(self):
        rows, _, _ = validate(proof()); one = rows[0]
        line = f"{NOW+100} {one['mac']} {one['ip']} {one['hostname']} *"
        self.assertEqual(check_current_leases('', rows, NOW), 0)
        self.assertEqual(check_current_leases(line, rows, NOW), 1)
        for text in [line+'\n'+line, line.replace(one['mac'], '02:42:39:00:ff:ff'),
                     line.replace(one['ip'], '10.10.7.1'), line.replace(str(NOW+100), str(NOW)),
                     line.replace(str(NOW+100), '0'), 'unread']:
            with self.subTest(text=text), self.assertRaises(ValueError): check_current_leases(text, rows, NOW)

    def test_hint_discover_request_and_late_historical_ack(self):
        row = proof()['clients'][0]; mac = bytes.fromhex(row['mac'].replace(':', '')); xid = 20001
        frame = client_frame(mac, xid, row['hostname'], preferred=row['ip'])
        bootp = frame[42:]; opt = options(bootp[240:])
        self.assertEqual(bootp[12:28], b'\0'*16)
        self.assertEqual(opt[50], ipaddress.ip_address(row['ip']).packed)
        self.assertEqual(opt[53], b'\x01'); self.assertNotIn(54, opt)
        client = dict(mac=mac, xid=xid, state='discover', preferred=row['ip'])
        answer = dict(mac=mac, xid=xid, kind=2, server=str(LAN.ip), ip=row['ip'])
        self.assertEqual(offered_address(answer, client, LAN), row['ip'])
        with self.assertRaises(ValueError): offered_address({**answer, 'ip': '10.10.7.1'}, client, LAN)
        client.update(state='request', offer=row['ip'])
        request = client_frame(mac, xid, row['hostname'], row['ip'], str(LAN.ip))
        opt = options(request[282:]); self.assertEqual(opt[53], b'\x03')
        self.assertEqual(opt[54], LAN.ip.packed)
        ack = {**answer, 'kind': 5, 'options': {1: LAN.network.netmask.packed, 51: struct.pack('!I', 43200)}}
        self.assertFalse(accepted({**ack, 'xid': row['xid']}, client, LAN))
        self.assertTrue(accepted(ack, client, LAN))

    def test_cli_missing_hash_overlapping_modes_bad_digest_and_count_refused_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); saved = root/'saved.json'; saved.write_text(json.dumps(proof()))
            pin = hashlib.sha256(saved.read_bytes()).hexdigest()
            command = [sys.executable, str(pathlib.Path(__file__).with_name('dhcp-wire-vm.py')),
                       '--identity', 'unused', '--known-hosts', 'unused', '--output', str(root/'out.json')]
            for flags in [[], ['--reacquire-addresses-sha256', '0'*64],
                          ['--reacquire-addresses-sha256', pin],
                          ['--reacquire-addresses-sha256', pin, '--clients', '1000', '--resume', 'unused'],
                          ['--reacquire-addresses-sha256', pin, '--clients', '1000', '--cached-addresses', 'unused'],
                          ['--reacquire-addresses-sha256', pin, '--clients', '1000', '--topology', 'unused', '--lan-name', 'lan']]:
                result = subprocess.run(command+['--reacquire-addresses', str(saved)]+flags,
                    env={**os.environ, 'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'}, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0); self.assertFalse((root/'out.json').exists())
            result = subprocess.run(command+['--reacquire-addresses-sha256', pin],
                    env={**os.environ, 'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'}, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0); self.assertFalse((root/'out.json').exists())


class ReacquireController(unittest.TestCase):
    def run_controller(self, failure=None, cached=False, wait_cached=True):
        spec = importlib.util.spec_from_file_location('dhcp_wire_vm_reacquire_test', pathlib.Path(__file__).with_name('dhcp-wire-vm.py'))
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        saved = proof(); by_mac = {bytes.fromhex(r['mac'].replace(':', '')): r for r in saved['clients']}
        if cached:
            historical_boot = '31111111-2222-3333-4444-555555555555'
            wire = {**saved, 'guestBootId': historical_boot}
            lease_text_before = '\n'.join(f"{NOW-500} {r['mac']} {r['ip']} {r['hostname']} *" for r in wire['clients'])
            saved = dict(case='DHCP-before-boot', complete=True, vm='bm-scale-s500', ssh='127.0.0.1:2222',
                         guestBootId=historical_boot, requested=1000, lan=str(LAN), serverTime=NOW-1000,
                         configBefore=CONFIG, configUnchanged=True, bootUnchanged=True, inputUnchanged=True,
                         sourceUnchanged=True, namespaceRestored=True, wireReport=wire,
                         leaseText=lease_text_before, leaseBefore={r['mac']: NOW-500 for r in wire['clients']})
            if failure == 'historical-server': wire['clients'][0]['serverMac'] = '52:54:00:50:00:02'
            if failure == 'historical-previous': wire['clients'][0]['previousXid'] = True
            if failure == 'same-boot': saved['guestBootId'] = BOOT
        pending, sent_xids = [], []
        nak_sent = False
        alternative_sent = False
        clock = 0
        def tick():
            nonlocal clock
            clock += 10000 if failure == 'deadline' else .01
            return clock
        class WireSocket:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def bind(self, *args): pass
            def setsockopt(self, *args): pass
            def setblocking(self, *args): pass
            def send(self, frame):
                nonlocal nak_sent, alternative_sent
                self.assert_frame(frame)
                bootp = frame[42:]; opt = options(bootp[240:]); mac = bootp[28:34]
                row = by_mac[mac]; xid = struct.unpack_from('!I', bootp, 4)[0]; sent_xids.append(xid)
                kind = 2 if opt[53] == b'\x01' else 5
                if kind == 5 and opt.get(50) != ipaddress.IPv4Address(row['ip']).packed:
                    raise AssertionError('REQUEST selected a different IP')
                if kind == 2 and (failure == 'wrong-offer-only' or failure == 'unusable-offer'
                        or failure == 'alternative-offer' and not alternative_sent):
                    pending.append(dict(mac=mac, xid=xid, kind=kind, server=str(LAN.ip),
                        ip='10.11.7.1' if failure == 'unusable-offer' else '10.10.7.1', sourceMac=SERVER,
                        options={1: LAN.network.netmask.packed, 51: struct.pack('!I', 43200)}))
                    alternative_sent = True
                    if failure != 'alternative-offer': return len(frame)
                if kind == 5 and not nak_sent:
                    kind = 6; nak_sent = True
                pending.append(dict(mac=mac, xid=xid, kind=kind, server=str(LAN.ip) if failure != 'server-ip' else '10.10.0.2',
                                    ip=row['ip'] if kind != 6 else '0.0.0.0',
                                    sourceMac=SERVER if failure != 'server' else '52:54:00:50:00:02',
                                    options={1: LAN.network.netmask.packed, 51: struct.pack('!I', 43200)}))
                return len(frame)
            def assert_frame(self, frame):
                if frame[278:282] != COOKIE: raise AssertionError('wrong wire format')
            def recv(self, *args): return pending.pop(0)
        original_dir = pathlib.Path.is_dir; original_iter = pathlib.Path.iterdir
        def is_dir(path):
            return True if str(path) == '/sys/class/net/bmr-lan/bridge' else original_dir(path)
        def iterdir(path):
            return iter([pathlib.Path('bmr-tap')]) if str(path) == '/sys/class/net/bmr-lan/brif' else original_iter(path)
        lease_text = '\n'.join(f"{NOW+43200} {r['mac']} {r['ip']} {r['hostname']} *" for r in by_mac.values())
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); input_file = root/'old.json'; output = root/'new.json'
            input_file.write_text(json.dumps(saved)); pin = hashlib.sha256(input_file.read_bytes()).hexdigest()
            lease_reads, config_reads, boot_reads, source_reads, server_reads, time_reads = 0, 0, 0, 0, 0, 0
            original_bytes = pathlib.Path.read_bytes
            def read_bytes(path):
                nonlocal source_reads
                body = original_bytes(path)
                if failure == 'source' and path.name == 'dhcp-wire-vm.py':
                    source_reads += 1
                    if source_reads > 1: return body+b' simulated source drift'
                return body
            def remote(args, **kwargs):
                nonlocal lease_reads, config_reads, boot_reads, server_reads, time_reads
                command = args[-1]
                if command == 'ubus call system board':
                    result = json.dumps(dict(hostname='bm-scale-s500', model='QEMU fixture', release=dict(target='x86/64')))
                elif command == 'ubus call network.interface.lan status':
                    result = json.dumps(dict(up=True, l3_device='br-lan', **{'ipv4-address': [dict(address='10.10.0.1', mask=21)]}))
                elif command == 'cat /proc/sys/kernel/random/boot_id':
                    boot_reads += 1
                    result = BOOT if failure != 'boot' or boot_reads == 1 else '21111111-2222-3333-4444-555555555555'
                elif command.startswith('find /etc/config'):
                    config_reads += 1; result = CONFIG if failure != 'config' or config_reads == 1 else 'changed'
                elif command == 'date +%s':
                    time_reads += 1; result = str(NOW-1 if failure == 'time' and time_reads > 1 else NOW)
                elif command == 'cat /sys/class/net/br-lan/address':
                    server_reads += 1; result = '52:54:00:50:00:02' if failure == 'server-drift' and server_reads > 1 else SERVER
                elif command == 'cat /tmp/dhcp.leases':
                    lease_reads += 1; result = '' if lease_reads == 1 else lease_text
                    if failure == 'input' and lease_reads == 2: input_file.write_text('{}')
                    if failure == 'lease' and lease_reads == 2: result = ''
                    if failure == 'conflict' and lease_reads == 1:
                        result = f"{NOW+100} 02:42:39:00:ff:ff {next(iter(by_mac.values()))['ip']} foreign *"
                else: raise AssertionError('unexpected read: '+command)
                return subprocess.CompletedProcess(args, 0, stdout=result.encode(), stderr=b'')
            with patch.dict(os.environ, RIG_TARGET='vm', RIG_MODE='maintenance'), \
                 patch.object(module, 'ssh_args', return_value=[]), \
                 patch.object(module.subprocess, 'run', side_effect=remote), \
                 patch.object(module.subprocess, 'check_output', return_value=b'[]'), \
                 patch.object(pathlib.Path, 'is_dir', is_dir), patch.object(pathlib.Path, 'iterdir', iterdir), \
                 patch.object(pathlib.Path, 'read_bytes', read_bytes), \
                 patch.object(module, 'elapsed_now', side_effect=tick), \
                 patch.object(module.socket, 'socket', return_value=WireSocket()), \
                 patch.object(module.select, 'select', side_effect=lambda *args: ([args[0][0]], [], []) if pending else ([], [], [])), \
                 patch.object(module, 'reply', side_effect=lambda answer: answer), \
                 patch.object(module.secrets, 'randbits', side_effect=[10000, 20000, 10001, 30000]), \
                 patch.object(module.secrets, 'randbelow', return_value=0), patch('builtins.print'):
                prefix = '--cached-addresses' if cached else '--reacquire-addresses'
                flags = ['--wait-expected-cached-offer'] if cached and wait_cached else []
                code = module.main(['--identity', 'unused', '--known-hosts', 'unused', '--output', str(output),
                                    '--clients', '1000', prefix, str(input_file), prefix+'-sha256', pin]+flags)
            report = json.loads(output.read_text())
            if failure != 'input': self.assertEqual(hashlib.sha256(input_file.read_bytes()).hexdigest(), pin)
        return code, report, sent_xids

    def test_fresh_handshakes_all_pins_current_leases_and_nak_xids(self):
        code, report, sent_xids = self.run_controller()
        self.assertEqual(code, 0); self.assertTrue(report['complete'])
        self.assertEqual(report['reusedAcknowledged'], 0)
        self.assertEqual(report['newAcknowledged'], 1000); self.assertEqual(report['acknowledged'], 1000)
        self.assertEqual(report['nakCount'], 1)
        self.assertEqual(report['reacquireAddresses']['reacquired'], 1000)
        self.assertEqual(len(report['leaseAfter']), 1000)
        for key in ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged']: self.assertIs(report[key], True)
        self.assertTrue(set(sent_xids).isdisjoint(set(range(1, 1001)) | set(range(10001, 11001))))
        self.assertIn(30000, sent_xids)
        self.assertTrue(all('previousXid' not in row for row in report['clients']))

    def test_current_conflict_wrong_server_missing_lease_or_drift_cannot_complete(self):
        for failure in ['conflict', 'server', 'lease', 'boot', 'config', 'input', 'source']:
            with self.subTest(failure=failure):
                code, report, sent_xids = self.run_controller(failure)
                self.assertEqual(code, 1); self.assertFalse(report['complete'])
                self.assertEqual(report['reusedAcknowledged'], 0); self.assertIn('error', report)
                if failure == 'conflict': self.assertEqual(sent_xids, [])

    def test_rejected_offer_is_retained_and_only_the_expected_offer_can_complete(self):
        code, report, _ = self.run_controller('alternative-offer')
        self.assertEqual(code, 0); self.assertEqual(report['newAcknowledged'], 1000)
        self.assertEqual(len(report['rejectedOffers']), 1)
        self.assertEqual(report['rejectedOffers'][0]['offered'], '10.10.7.1')
        self.assertTrue(all(row['ip'] == row['preferred'] for row in report['clients']))

    def test_only_alternative_or_unusable_offers_cannot_complete(self):
        for failure in ['wrong-offer-only', 'unusable-offer']:
            with self.subTest(failure=failure):
                code, report, _ = self.run_controller(failure)
                self.assertEqual(code, 1); self.assertFalse(report['complete'])
                self.assertEqual(report['acknowledged'], 0); self.assertIn('error', report)

    def test_cached_offer_wait_is_opt_in_and_only_expected_addresses_can_complete(self):
        code, strict_report, _ = self.run_controller('alternative-offer', cached=True, wait_cached=False)
        self.assertEqual(code, 1); self.assertFalse(strict_report['complete'])
        self.assertEqual(strict_report['acknowledged'], 0)
        self.assertEqual(strict_report['rejectedOffers'], [])
        code, report, sent_xids = self.run_controller('alternative-offer', cached=True)
        self.assertEqual(code, 0); self.assertTrue(report['complete'])
        self.assertEqual(report['newAcknowledged'], 1000); self.assertEqual(report['reusedAcknowledged'], 0)
        self.assertTrue(report['cachedAddresses']['waitExpectedOffer'])
        self.assertEqual(report['cachedAddresses']['reacquired'], 1000)
        self.assertEqual(len(report['rejectedOffers']), 1)
        self.assertTrue(all(row['ip'] == row['preferred'] for row in report['clients']))
        self.assertTrue(set(sent_xids).isdisjoint(set(range(1, 1001)) | set(range(10001, 11001))))
        self.assertEqual(len(report['leaseAfter']), 1000)
        for key in ['configUnchanged', 'bootUnchanged', 'inputUnchanged', 'sourceUnchanged']:
            self.assertIs(report[key], True)

    def test_cached_wait_refuses_wrong_server_unusable_ip_conflicts_and_drift(self):
        for failure in ['conflict', 'server', 'server-ip', 'historical-server', 'historical-previous',
                        'same-boot', 'unusable-offer', 'lease', 'boot', 'config', 'input', 'source', 'server-drift', 'time']:
            with self.subTest(failure=failure):
                code, report, sent_xids = self.run_controller(failure, cached=True)
                self.assertEqual(code, 1); self.assertFalse(report['complete'])
                self.assertEqual(report['reusedAcknowledged'], 0); self.assertIn('error', report)
                if failure in ['conflict', 'historical-server', 'historical-previous', 'same-boot']:
                    self.assertEqual(sent_xids, [])

    def test_cached_wait_exhausts_existing_retry_budget_without_selecting_alternatives(self):
        code, report, _ = self.run_controller('wrong-offer-only', cached=True)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(report['acknowledged'], 0)
        self.assertIn('retry budget exhausted', report['error'])
        self.assertLessEqual(report['sent'], report['window'] * 8)
        self.assertLessEqual(len(report['rejectedOffers']), 1000 * 8)
        self.assertTrue(all(row['state'] != 'request' for row in report['clients']))

    def test_cached_wait_keeps_the_existing_deadline_without_packets_after_expiration(self):
        code, report, sent_xids = self.run_controller('deadline', cached=True)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(sent_xids, []); self.assertEqual(report['acknowledged'], 0)
        self.assertIn('not every client completed', report['error'])

    def test_cached_wait_cli_invalid_modes_refused_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory)/'out.json'
            command = [sys.executable, str(pathlib.Path(__file__).with_name('dhcp-wire-vm.py')),
                       '--identity', 'unused', '--known-hosts', 'unused', '--output', str(output),
                       '--wait-expected-cached-offer']
            for flags in [[], ['--cached-addresses', 'unused'], ['--cached-addresses-sha256', 'a'*64],
                          ['--cached-addresses', 'unused', '--cached-addresses-sha256', 'a'*64, '--clients', '999'],
                          ['--cached-addresses', 'unused', '--cached-addresses-sha256', 'a'*64, '--clients', '1000', '--resume', 'unused'],
                          ['--cached-addresses', 'unused', '--cached-addresses-sha256', 'a'*64, '--clients', '1000', '--reacquire-addresses', 'unused']]:
                result = subprocess.run(command+flags, env={**os.environ, 'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'},
                                        capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0); self.assertFalse(output.exists())


if __name__ == '__main__': unittest.main()
