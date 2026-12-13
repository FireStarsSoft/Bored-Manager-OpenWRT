import copy
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from dhcp_boot import before_boot_clients, cached_boot_clients, check_current_leases

OLD = '11111111-2222-3333-4444-555555555555'
NEW = '21111111-2222-3333-4444-555555555555'
LAN = ipaddress.ip_interface('10.10.0.1/21')
MAC = '02:42:39:00:00:01'
ROW = dict(mac=MAC, ip='10.10.1.46', offer='10.10.1.46', xid=123, state='bound',
           leaseSeconds=43200, hostname='bmr-wire0001', serverMac='52:54:00:50:00:01')


def before():
    wire = dict(complete=True, ssh='127.0.0.1:2222', guestBootId=OLD, lan=str(LAN), requested=1, acknowledged=1, clients=[dict(ROW)])
    return dict(case='DHCP-before-boot', complete=True, vm='bm-scale-s500', ssh='127.0.0.1:2222', guestBootId=OLD,
                requested=1, lan=str(LAN), serverTime=100, configBefore='pinned configuration hashes',
                configUnchanged=True, bootUnchanged=True, inputUnchanged=True, sourceUnchanged=True, namespaceRestored=True,
                wireReport=wire, leaseText=f'200 {MAC} 10.10.1.46 client *', leaseBefore={MAC: 200})


class BootDHCPTests(unittest.TestCase):
    def test_expired_capture_is_only_a_discovery_hint_and_does_not_relax_renewal(self):
        proof = before(); original = copy.deepcopy(proof)
        rows, expiry = cached_boot_clients(proof, LAN, NEW, 300, proof['configBefore'], 1)
        self.assertEqual(rows, [ROW]); self.assertEqual(expiry, {MAC: 200})
        self.assertEqual(proof, original)
        with self.assertRaises(ValueError):
            before_boot_clients(proof, LAN, NEW, 300, proof['configBefore'], 1)
        from dhcp_wire import verified_clients
        with self.assertRaises(ValueError):
            verified_clients(proof['wireReport'], LAN, NEW, 1, {(MAC, ROW['ip'])})
        for now in [99, True, None]:
            with self.subTest(now=now), self.assertRaises(ValueError):
                cached_boot_clients(proof, LAN, NEW, now, proof['configBefore'], 1)
        for change in [dict(hostname='unknown'), dict(state='pending'), dict(ip='10.10.1.47')]:
            bad = copy.deepcopy(proof); bad['wireReport']['clients'][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                cached_boot_clients(bad, LAN, NEW, 300, proof['configBefore'], 1)
        for key, value in [('complete', False), ('leaseBefore', {}), ('guestBootId', NEW), ('configBefore', 'changed')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                cached_boot_clients({**proof, key: value}, LAN, NEW, 300, proof['configBefore'], 1)

    def test_cached_cli_rejects_unpinned_conflicting_or_unsupported_inputs_before_packets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); saved = root/'capture.json'; saved.write_text(json.dumps(before()))
            import hashlib
            pin = hashlib.sha256(saved.read_bytes()).hexdigest()
            command = [sys.executable, str(pathlib.Path(__file__).with_name('dhcp-wire-vm.py')),
                       '--identity', 'unused', '--known-hosts', 'unused', '--output', str(root/'out.json')]
            for flags in [[], ['--cached-addresses-sha256', '0'*64],
                          ['--cached-addresses-sha256', pin, '--resume', str(saved)],
                          ['--cached-addresses-sha256', pin, '--clients', '1001'],
                          ['--cached-addresses-sha256', pin, '--topology', 'unused', '--lan-name', 'lan']]:
                result = subprocess.run(command+['--cached-addresses', str(saved)]+flags,
                    env={**os.environ, 'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'}, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root/'out.json').exists())

    def test_historical_proof_only_yields_unexpired_identities_for_a_new_boot(self):
        proof = before()
        rows, expiry = before_boot_clients(proof, LAN, NEW, 110, proof['configBefore'], 1)
        self.assertEqual(rows, [ROW]); self.assertEqual(expiry, {MAC: 200})
        self.assertEqual(check_current_leases('', rows, 110), 0)
        self.assertEqual(check_current_leases(f'300 {MAC} 10.10.1.46 client *', rows, 110), 1)
        # The historical proof remains identified with OLD, never promoted to
        # the new boot or changed into a fresh forwarding report.
        self.assertEqual(proof['wireReport']['guestBootId'], OLD)

    def test_same_unknown_or_wrong_boot_time_configuration_and_scope_fail(self):
        proof = before()
        for boot, now, config, count in [(OLD, 110, proof['configBefore'], 1), ('bad', 110, proof['configBefore'], 1),
                                       (NEW, 99, proof['configBefore'], 1), (NEW, 200, proof['configBefore'], 1),
                                       (NEW, 110, 'changed', 1), (NEW, 110, '', 1),
                                       (NEW, 110, proof['configBefore'], 2), (NEW, 110, proof['configBefore'], True)]:
            with self.subTest(boot=boot, now=now, count=count), self.assertRaises(ValueError):
                before_boot_clients(proof, LAN, boot, now, config, count)
        for key, value in [('complete', False), ('case', 'fake'), ('vm', 'other'), ('ssh', '192.0.2.1:22'),
                           ('configUnchanged', False), ('bootUnchanged', False), ('inputUnchanged', False),
                           ('sourceUnchanged', False), ('namespaceRestored', False), ('leaseBefore', {}), ('serverTime', True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                before_boot_clients({**proof, key: value}, LAN, NEW, 110, proof['configBefore'], 1)

    def test_historical_ack_and_server_records_cannot_be_invented_or_truncated(self):
        for change in [dict(complete=False), dict(acknowledged=0), dict(guestBootId=NEW), dict(clients=[]),
                       dict(clients=[{**ROW, 'state': 'pending'}]), dict(clients=[{**ROW, 'ip': '10.10.1.47'}])]:
            proof = before(); proof['wireReport'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                before_boot_clients(proof, LAN, NEW, 110, proof['configBefore'], 1)
        for text in ['', f'200 {MAC} 10.10.1.47 client *', f'0 {MAC} 10.10.1.46 client *']:
            proof = before(); proof['leaseText'] = text
            with self.assertRaises(ValueError): before_boot_clients(proof, LAN, NEW, 110, proof['configBefore'], 1)

    def test_new_server_conflicts_duplicates_and_expired_leases_are_not_overwritten(self):
        line = f'300 {MAC} 10.10.1.46 client *'
        for text in [line+'\n'+line, line.replace(MAC, '02:42:39:00:00:02'), line.replace('10.10.1.46', '10.10.1.47'),
                     line.replace('300', '109'), line.replace('300', '0'), 'malformed']:
            with self.subTest(text=text), self.assertRaises(ValueError): check_current_leases(text, [ROW], 110)
        self.assertEqual(check_current_leases('300 02:42:39:00:00:02 10.10.1.47 other *', [ROW], 110), 0)

    def test_cli_requires_owned_scale_maintenance_and_snapshot_digest_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); profile = root/'profile.json'; saved = root/'input.json'; saved.write_text('{}')
            cmd = [sys.executable, str(pathlib.Path(__file__).with_name('dhcp-boot-vm.py')), '--profile', str(profile),
                   '--phase', 'renew', '--clients', '1', '--input', str(saved), '--output', str(root/'out.json')]
            for role, host, port in [('router', '192.0.2.1', 22), ('upgrade', '127.0.0.1', 2223), ('scale', '127.0.0.1', 2222)]:
                profile.write_text(json.dumps(dict(schema=1, name='fixture', role=role, host=host, port=port, rigRoot=directory)))
                for flags in [[], ['--maintenance'], ['--maintenance', '--input-sha256', '0'*64]]:
                    result = subprocess.run(cmd+flags, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((root/'out.json').exists())
                    self.assertFalse((root/'work').exists())

    def test_address_timeout_capture_and_renew_publish_failure_release_lock_and_do_not_send_packets(self):
        import contextlib
        import runpy
        from unittest import mock
        main = runpy.run_path(str(pathlib.Path(__file__).with_name('dhcp-boot-vm.py')))['main']
        g = main.__globals__
        original_is_dir, original_iterdir = pathlib.Path.is_dir, pathlib.Path.iterdir
        bridge = pathlib.Path('/sys/class/net/bmr-lan')
        bridge_checks = []
        def is_dir(path):
            if path == bridge/'bridge':
                bridge_checks.append(path)
                return True
            if path == bridge or bridge in path.parents:
                raise AssertionError('unexpected owned bridge sysfs directory: '+str(path))
            return original_is_dir(path)
        def iterdir(path):
            return iter([path/'bmr-fixture']) if path == bridge/'brif' else original_iterdir(path)
        for phase in ['capture', 'renew']:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory); profile = root/'profile.json'; profile.write_text('{}')
                saved = root/'input.json'; saved.write_text(json.dumps(before()))
                output = root/'result.json'; events = []; bridge_checks.clear()
                namespace = os.stat('/proc/self/ns/net').st_ino
                saved_body, profile_body = saved.read_bytes(), profile.read_bytes()
                @contextlib.contextmanager
                def lease(value):
                    events.append('lock-enter')
                    try: yield 41
                    finally: events.append('lock-release')
                class VM:
                    def __init__(self, value, out, report):
                        self.root, self.hostname, self.ssh = root, 'bm-scale-s500', ['fixture-ssh']
                    def ownership(self): events.append('ownership')
                def remote(argv, **kwargs):
                    self.assertEqual(argv[0], 'fixture-ssh')
                    command = argv[-1]
                    values = {
                        'ubus -t 15 call system board {}': dict(hostname='bm-scale-s500', model='QEMU fixture',
                            release=dict(target='x86/64', version='25.12.5', revision='r33051-f5dae5ece4')),
                        'cat /proc/sys/kernel/random/boot_id': OLD,
                        'ubus -t 15 call network.interface.lan status {}': dict(up=True,
                            **{'ipv4-address':[dict(address='10.10.0.1', mask=21)]})}
                    self.assertIn(command, values)
                    value = values[command]
                    return subprocess.CompletedProcess(argv, 0,
                        (value if isinstance(value, str) else json.dumps(value)).encode(), b'')
                address = ['ip', '-j', '-4', 'addr', 'show', 'dev', 'bmr-lan']
                def timeout(argv, **kwargs):
                    self.assertEqual(argv, address); self.assertEqual(kwargs, dict(timeout=15))
                    events.append('address-timeout')
                    raise subprocess.TimeoutExpired(argv, 15)
                inspect, exchange = mock.Mock(), mock.Mock()
                args = ['--profile', str(profile), '--phase', phase, '--input', str(saved), '--output', str(output),
                        '--clients', '1', '--maintenance']
                if phase == 'renew':
                    import hashlib
                    args += ['--input-sha256', hashlib.sha256(saved_body).hexdigest()]
                with mock.patch.dict(g, LabSession=VM, load_profile=lambda _:dict(role='scale'),
                        target_lock=lease, source_hashes=lambda:{'fixture':'unchanged'},
                        inspect_client=inspect, exchange_renewals=exchange), \
                        mock.patch.object(g['os'], 'geteuid', return_value=0), \
                        mock.patch.object(pathlib.Path, 'is_dir', is_dir), \
                        mock.patch.object(pathlib.Path, 'iterdir', iterdir), \
                        mock.patch.object(g['subprocess'], 'run', side_effect=remote), \
                        mock.patch.object(g['subprocess'], 'check_output', side_effect=timeout):
                    code = main(args)
                result = json.loads(output.read_bytes())
                self.assertEqual(code, 1, result.get('error'))
                self.assertFalse(result['complete']); self.assertTrue(result['error'].startswith('TimeoutExpired:'))
                self.assertEqual(events, ['lock-enter', 'ownership', 'address-timeout', 'lock-release'])
                self.assertEqual(bridge_checks, [bridge/'bridge'])
                self.assertEqual(result['sent'], 0); self.assertEqual(result['acknowledged'], 0)
                self.assertEqual(result['renewed'], 0); self.assertEqual(result['clients'], [])
                self.assertNotIn('configBefore', result); inspect.assert_not_called(); exchange.assert_not_called()
                self.assertEqual(os.stat('/proc/self/ns/net').st_ino, namespace)
                self.assertEqual(saved.read_bytes(), saved_body); self.assertEqual(profile.read_bytes(), profile_body)
                self.assertFalse((root/'work').exists())



if __name__ == '__main__': unittest.main()
