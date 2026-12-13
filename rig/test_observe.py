import json
import pathlib
import subprocess
import sys
import unittest
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import observe
import field
import runpy


class ObservationTests(unittest.TestCase):
    def test_http_port_override_keeps_the_selected_vm_ssh_target(self):
        endpoints = runpy.run_path(str(pathlib.Path(__file__).with_name('http-vm.py')))['endpoints']
        self.assertEqual(endpoints('scale-test'), (2222, 8080))
        self.assertEqual(endpoints('scale-test', 18080), (2222, 18080))
        self.assertEqual(endpoints('bm-upgrade-acceptance'), (2223, 18081))
        for port in [0, -1, 65536, True, '18080']:
            with self.assertRaises(ValueError):
                endpoints('scale-test', port)

    def test_wire_load_runners_refuse_production_and_observation_before_io(self):
        import os
        for name in ['dhcp-wire-vm.py', 'traffic-wire-vm.py']:
            args = [sys.executable, str(pathlib.Path(__file__).with_name(name)),
                    '--identity', 'unused', '--known-hosts', 'unused', '--output', 'unused']
            if name == 'traffic-wire-vm.py':
                args += ['--wire-clients', 'unused']
            for target, mode in [('router', 'maintenance'), ('vm', 'observe')]:
                result = subprocess.run(args, env={**os.environ, 'RIG_TARGET': target, 'RIG_MODE': mode},
                                        capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'requires isolated VM maintenance', result.stderr)

    def test_observation_excludes_disruptive_aggregate_dump(self):
        self.assertTrue(all('network.interface dump' not in command
                            for command in [*observe.INVENTORY.values(), *observe.READS.values()]))
        script = str(pathlib.Path(__file__).with_name('measure-vm.py'))
        import os
        for target, mode in [('router', 'maintenance'), ('vm', 'observe')]:
            result = subprocess.run([sys.executable, script, '--identity', 'unused',
                                     '--known-hosts', 'unused', '--output', 'unused', '--include-dump'],
                                    env={**os.environ, 'RIG_TARGET': target, 'RIG_MODE': mode}, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'--include-dump requires', result.stderr)

    def test_capacity_helpers_refuse_physical_router_and_observation(self):
        for name in ['raise-vm-limits.py', 'resize-vm-lan.py', 'recover-vm-network.py', 'repair-vm-vlans.py', 'refresh-vm-dhcp.py']:
            helper = runpy.run_path(str(pathlib.Path(__file__).with_name(name)))
            for environment in [{}, {'RIG_TARGET': 'router', 'RIG_MODE': 'maintenance'},
                                {'RIG_TARGET': 'vm', 'RIG_MODE': 'observe'}]:
                with self.assertRaises(ValueError):
                    helper['require_vm'](environment)
            helper['require_vm']({'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'})

    def test_baseline_statistics_do_not_invent_p95_or_double_count_guest_cpu(self):
        summary = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-measurements.py')))
        self.assertIsNone(summary['distribution']([2, 7, 3])['p95'])
        self.assertEqual(summary['distribution'](list(range(1, 21)))['p95'], 19)
        self.assertEqual(summary['distribution']([None])['median'], None)
        self.assertEqual(summary['cpu_total']('cpu 100 20 30 400 10 2 3 4 90 15\ncpu0 1 2\n'), 569)
        # A process name may contain spaces or parentheses. utime/stime are
        # fields 14/15 after the final closing parenthesis, not a split name.
        self.assertEqual(summary['process_ticks']('42 (daemon (worker)) S 1 1 1 0 0 0 0 0 0 0 123 45 0 0'), 168)

    def test_measurement_rejects_backend_mismatch_and_wrong_native_abi(self):
        check = runpy.run_path(str(pathlib.Path(__file__).with_name('measure-vm.py')))['problems']
        base = {'agent': {'backend': 'ucode'}, 'backend': {'available': False}}
        self.assertFalse(any('backend' in x or 'using' in x for x in check(base, 500, 500)))
        self.assertIn('agent backend differs from requested bmfast', check(base, 500, 500, 'bmfast'))
        native = {'agent': {'backend': 'bmfast'}, 'backend': {'available': True, 'abi': 1}}
        self.assertFalse(any('backend' in x or 'using' in x for x in check(native, 500, 500, 'bmfast')))
        for fast in [{'available': False, 'abi': 1}, {'available': True, 'abi': 2}]:
            self.assertIn('measurement process is not using native ABI 1',
                          check({**native, 'backend': fast}, 500, 500, 'bmfast'))

    def test_native_probe_refuses_observation_and_physical_router(self):
        loader = runpy.run_path(str(pathlib.Path(__file__).with_name('native-vm.py')))
        for environment in [{}, {'RIG_TARGET': 'vm', 'RIG_MODE': 'observe'},
                            {'RIG_TARGET': 'router', 'RIG_MODE': 'maintenance'}]:
            with self.assertRaises(ValueError):
                loader['require_vm'](environment)
        loader['require_vm']({'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'})

    def test_native_probe_timeout_has_a_finite_explicit_budget(self):
        import argparse
        parse = runpy.run_path(str(pathlib.Path(__file__).with_name('native-vm.py')))['probe_timeout']
        for value in ['120', '360', '900']:
            self.assertEqual(parse(value), int(value))
        for value in ['0', '119', '901', '-1', 'inf', '360.5', ' 360 ', True]:
            with self.assertRaises(argparse.ArgumentTypeError):
                parse(value)

    def test_native_probe_refuses_corrupted_or_unverified_transfers(self):
        import hashlib
        transfer = runpy.run_path(str(pathlib.Path(__file__).with_name('native-vm.py')))['transfer_verified']
        path = '/tmp/bm-native-abcdef/bmfast.so'
        payload = b'ELF fixture\x00\xff'
        digest = hashlib.sha256(payload).hexdigest()
        for code, received in [(0, digest + '  ' + path + '\n'),
                               (0, '0' * 64 + '  ' + path + '\n'),
                               (0, digest + '  /tmp/another.so\n'), (0, ''), (1, digest + '  ' + path)]:
            calls = []
            def remote(command, data=None):
                calls.append((command, data))
                return (0, '', '') if data is not None else (code, received, '')
            if code == 0 and received == digest + '  ' + path + '\n':
                self.assertEqual(transfer(remote, path, payload),
                                 {'sha256': digest, 'bytes': len(payload), 'transferVerified': True})
            else:
                with self.assertRaisesRegex(RuntimeError, 'checksum mismatch'):
                    transfer(remote, path, payload)
            self.assertEqual(calls, [('cat > ' + path, payload), ('sha256sum ' + path, None)])
        with self.assertRaisesRegex(RuntimeError, 'transfer failed'):
            transfer(lambda *args: (1, '', 'disk full'), path, payload)
        with self.assertRaises(ValueError):
            transfer(lambda *args: self.fail('unsafe path must fail before I/O'), '/etc/config/bm_agent', payload)

    def test_native_watchdog_refuses_unowned_paths_and_unbounded_time(self):
        runner = runpy.run_path(str(pathlib.Path(__file__).with_name('native-vm.py')))['probe_runner']
        for path in ['/tmp', '/tmp/bm-native-12345', '/tmp/bm-native-abcdef/../probe', '/tmp/bm-native-abcdef;true']:
            with self.assertRaises(ValueError):
                runner(path, 1000)
        for duration in [None, True, 0, -1, 1.5, '120000', 900001]:
            with self.assertRaises(ValueError):
                runner('/tmp/bm-native-abcdef', duration)
        source = runner('/tmp/bm-native-abcdef', 900000).decode()
        self.assertIn('["/usr/bin/ucode", "-L", "/tmp/bm-native-abcdef/*.so", "/tmp/bm-native-abcdef/probe.uc"]', source)
        self.assertIn('900000', source)
        self.assertNotIn('/bin/sh', source)

    def test_dhcp_hook_refuses_the_host_namespace(self):
        import os
        result = subprocess.run(['sh', str(pathlib.Path(__file__).with_name('udhcpc-hook.sh')), 'bound'],
                                env={**os.environ, 'BM_RIG_CLIENT': 'bmr-c001', 'interface': 'eth0',
                                     'ip': '192.0.2.1', 'subnet': '255.255.255.0', 'router': '192.0.2.254'},
                                capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def test_load_rejects_expired_leases_and_wrong_client_masks(self):
        import ipaddress
        loader = runpy.run_path(str(pathlib.Path(__file__).with_name('bind-load-vm.py')))
        pairs = loader['active_leases']('101 02:00:00:00:00:01 10.10.1.2 client *\n100 02:00:00:00:00:02 10.10.1.3 old *\n0 02:00:00:00:00:03 10.10.1.4 static *\n', 100)
        self.assertEqual(len(pairs), 2)
        self.assertNotIn(('02:00:00:00:00:02', '10.10.1.3'), pairs)
        lan = ipaddress.ip_interface('10.10.0.1/20')
        interfaces = [{'address': '02:00:00:00:00:01', 'addr_info': [{'family': 'inet', 'local': '10.10.1.2', 'prefixlen': 22}]}]
        inspect = loader['inspect_client']
        self.assertFalse(inspect('bmr-c001', interfaces, pairs, lan)['ready'])
        interfaces[0]['addr_info'][0]['prefixlen'] = 20
        self.assertTrue(inspect('bmr-c001', interfaces, pairs, lan)['ready'])
        self.assertFalse(inspect('bmr-c001', interfaces, set(), lan)['ready'])
        interfaces[0]['addr_info'][0]['local'] = '10.11.1.2'
        self.assertFalse(inspect('bmr-c001', interfaces, {('02:00:00:00:00:01', '10.11.1.2')}, lan)['ready'])

    def test_measurements_reject_mixed_boot_or_kernel_context(self):
        import copy
        from measurement_context import validate_context
        before = {'hostContext': {'kernel': '6.18', 'machine': 'x86_64', 'bootId': 'host-a',
                                 'cpuModel': 'test CPU', 'availableCpuIds': [0, 1], 'memoryTotalKiB': 1000},
                  'guestBootId': 'guest-a'}
        validate_context(copy.deepcopy(before), before)
        for key in ['kernel', 'bootId', 'cpuModel', 'availableCpuIds', 'memoryTotalKiB']:
            after = copy.deepcopy(before)
            after['hostContext'][key] = 'changed'
            with self.assertRaises(ValueError):
                validate_context(after, before)
        for after in [{}, {**before, 'guestBootId': 'guest-b'}, {**before, 'guestBootId': ''}]:
            with self.assertRaises(ValueError):
                validate_context(after, before)

    def test_summary_refuses_different_firewall_and_platform_sources(self):
        import tempfile
        summarize = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-measurements.py')))['summarize']
        base = {'complete': True, 'hostContext': {'kernel': '6.18', 'machine': 'x86_64',
                'bootId': 'host-a', 'cpuModel': 'test CPU', 'availableCpuIds': [0, 1],
                'memoryTotalKiB': 1000}, 'guestBootId': 'guest-a', 'samples': [],
                'configurationHashes': 'original firewall', 'platformSourceHashes': 'original firmware'}
        with tempfile.TemporaryDirectory() as directory:
            paths = [pathlib.Path(directory)/name for name in ['before.json','after.json']]
            paths[0].write_text(json.dumps(base))
            for changed in [{'configurationHashes': 'explicit devices'},
                            {'platformSourceHashes': 'patched firmware'}, {'platformSourceHashes': None},
                            {'kernelLimitsBefore': {'gc_thresh3':8192}},
                            {'measurementDependencyHashes': {'resource_limits.py':'changed'}}]:
                paths[1].write_text(json.dumps({**base, **changed}))
                with self.assertRaisesRegex(ValueError, 'runs differ'):
                    summarize(paths)

    def test_measurement_rejects_unread_or_changed_kernel_limits(self):
        check = runpy.run_path(str(pathlib.Path(__file__).with_name('measure-vm.py')))['problems']
        limits = dict(conntrack_max=65536, gc_thresh1=2048, gc_thresh2=4096, gc_thresh3=8192)
        self.assertIn('kernel table limits were not completely read',check({},2000,2000))
        result = {'kernelLimitsBefore':limits, 'kernelLimitsAfter':{**limits,'gc_thresh3':16384}}
        self.assertIn('kernel table limits changed during measurement',check(result,2000,2000))

    def test_measurement_requires_all_requested_samples(self):
        check = runpy.run_path(str(pathlib.Path(__file__).with_name('measure-vm.py')))['problems']
        for actual, reported in [(20,42),(42,20),(41,42)]:
            result={'samples':[{} for _ in range(actual)],'requestedSamples':reported}
            self.assertIn('expected 42 samples',check(result,2000,2000,expected_samples=42))
        self.assertNotIn('expected 42 samples',check({'samples':[{} for _ in range(42)],
                                                     'requestedSamples':42},2000,2000,expected_samples=42))

    def test_binding_load_refuses_the_physical_router_and_observation(self):
        loader = runpy.run_path(str(pathlib.Path(__file__).with_name('bind-load-vm.py')))
        for environment in [{}, {'RIG_TARGET': 'router', 'RIG_MODE': 'maintenance'},
                            {'RIG_TARGET': 'vm', 'RIG_MODE': 'observe'}]:
            with self.assertRaises(ValueError):
                loader['require_vm'](environment)
        loader['require_vm']({'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'})

    def test_load_generator_refuses_observation_and_physical_router(self):
        loader = runpy.run_path(str(pathlib.Path(__file__).with_name('load-vm.py')))
        for environment in [{}, {'RIG_TARGET': 'vm', 'RIG_MODE': 'observe'},
                            {'RIG_TARGET': 'router', 'RIG_MODE': 'maintenance'}]:
            with self.assertRaises(ValueError):
                loader['require_vm'](environment)
        loader['require_vm']({'RIG_TARGET': 'vm', 'RIG_MODE': 'maintenance'})
        vlans = [member['vlan'] for member in loader['pool_spec']()['members']]
        self.assertEqual(len(set(vlans)), 500)
        self.assertEqual((min(vlans), max(vlans)), (101, 600))
        expanded = loader['pool_specs'](1500, 601)
        vlans = [member['vlan'] for pool in expanded for member in pool['members']]
        self.assertEqual((len(set(vlans)), min(vlans), max(vlans)), (1500, 601, 2100))
        self.assertTrue(all(len(pool['members']) <= 500 and len(pool['prefix']) <= 4 for pool in expanded))
        self.assertEqual(len({pool['prefix'] for pool in expanded}), len(expanded))
        for count, first in [(5000, 1), (500, 4000), (0, 101), (500, 0)]:
            with self.assertRaises(ValueError):
                loader['pool_specs'](count, first)

    def test_expanding_load_does_not_reload_an_already_enabled_firewall(self):
        ensure = runpy.run_path(str(pathlib.Path(__file__).with_name('load-vm.py')))['ensure_offload']
        calls = []
        def run(command):
            calls.append(command)
            return {'ok': True}
        result = ensure({'router': {'flowOffload': True}}, run)
        self.assertFalse(result['changed'])
        self.assertEqual(calls, [])
        for unread in [{}, {'router': {}}, {'router': {'flowOffload': None}},
                       {'router': {'flowOffload': 'true'}}]:
            with self.assertRaisesRegex(RuntimeError, 'was not read'):
                ensure(unread, run)
        self.assertEqual(calls, [])
        self.assertTrue(ensure({'router': {'flowOffload': False}}, run)['changed'])
        self.assertEqual(len(calls), 1)
        self.assertIn('tune_set', calls[0])
        with self.assertRaisesRegex(RuntimeError, 'refused'):
            ensure({'router': {'flowOffload': False}}, lambda _: {'ok': False})

    def test_fixed_commands_can_be_passed_as_process_arguments(self):
        for command in [*observe.INVENTORY.values(), *observe.READS.values()]:
            result = subprocess.run([sys.executable, '-c', 'pass', command], capture_output=True)
            self.assertEqual(result.returncode, 0)

    def test_fields_read_pipe_and_preserve_zero(self):
        script = str(pathlib.Path(__file__).with_name('field.py'))
        proc = subprocess.run([sys.executable, script, 'rows.1.value'], input='{"rows":[{}, {"value":0}]}', text=True, capture_output=True)
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, '0'))
        for body in ['bad JSON', '{}', '{"value":null}']:
            proc = subprocess.run([sys.executable, script, 'value'], input=body, text=True, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, '')

    def test_failed_read_is_not_zero_or_success(self):
        def fail(*args, **kwargs):
            return subprocess.CompletedProcess(args, 1, b'', b'daemon not found')
        answer = observe.read(['ssh'], 'read', runner=fail)
        self.assertFalse(answer['ok'])
        self.assertEqual(answer['error'], 'daemon not found')
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired('ssh', 25)
        answer = observe.read(['ssh'], 'read', runner=timeout)
        self.assertIsNone(answer['bytes'])
        self.assertIsNone(answer['sshRoundTripMs'])
        self.assertIsNone(observe.summarize([answer])['medianMs'])

    def test_summary_counts_failures_and_requires_enough_p95_samples(self):
        samples = [{'ok': True, 'sshRoundTripMs': n} for n in range(1, 21)]
        self.assertEqual(observe.summarize(samples)['p95Ms'], 19)
        self.assertEqual(observe.summarize(samples)['medianMs'], 10.5)
        self.assertIsNone(observe.summarize(samples[:3])['p95Ms'])
        result = observe.summarize(samples + [{'ok': False, 'sshRoundTripMs': None}])
        self.assertFalse(result['complete'])
        self.assertEqual(result['successful'], 20)

    def test_router_host_is_explicit_and_vm_endpoints_remain_fixed(self):
        args = observe.ssh_args('router', '192.0.2.17', 22, None, None)
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertEqual(args[-1], 'root@192.0.2.17')
        for target, host, port in [('vm', '192.0.2.1', 2222), ('vm', '127.0.0.1', 22),
                                  ('router', None, 22), ('router', '192.0.2.1', 2222),
                                  ('router', '127.0.0.1', 22), ('router', '224.0.0.1', 22),
                                  ('router', '0.0.0.0', 22), ('router', '255.255.255.255', 22),
                                  ('router', '192.0.2.1; reboot', 22), ('unknown', '192.0.2.1', 22)]:
            with self.assertRaises(ValueError):
                observe.ssh_args(target, host, port, None, None)
        for port in (2222, 2223):
            self.assertEqual(observe.ssh_args('vm', '127.0.0.1', port, None, None)[-1], 'root@127.0.0.1')

    def test_omitted_router_host_stops_before_any_io(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / 'must-not-exist.json'
            with patch.object(sys, 'argv', ['observe.py', '--target', 'router', '--output', str(output)]), \
                    patch.object(observe, 'read', return_value={'ok': False}) as read:
                with self.assertRaises(SystemExit) as error:
                    observe.main()
                self.assertEqual(error.exception.code, 2)
                read.assert_not_called()
            self.assertFalse(output.exists())

    def test_shell_mutations_refuse_observe_before_starting(self):
        import os
        for script in ['up.sh', 'down.sh', 'verify.sh', 'vm-firstboot.sh', 'build-packages.sh']:
            args = ['bash', str(pathlib.Path(__file__).with_name(script))]
            if script == 'build-packages.sh':
                args += ['--install-vm']
            result = subprocess.run(args, env={**os.environ, 'RIG_MODE': 'observe', 'RIG_TARGET': 'vm'}, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, script)
            self.assertIn('requires RIG_MODE=maintenance', result.stderr, script)
        result = subprocess.run(['bash', str(pathlib.Path(__file__).with_name('up.sh'))],
                                env={**os.environ, 'RIG_MODE': 'maintenance', 'RIG_TARGET': 'router'}, capture_output=True, text=True)
        self.assertIn('only the isolated VM', result.stderr)

    def test_ownership_refuses_current_python_pid_as_accel(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            pid = pathlib.Path(directory, 'pid')
            pid.write_text(str(os.getpid()))
            lib = pathlib.Path(__file__).with_name('lib.sh')
            result = subprocess.run(['bash', '-c', '. "$1"; owned_pid "$2" accel-pppd "$3"', 'rig', str(lib), str(pid), directory], capture_output=True)
            self.assertNotEqual(result.returncode, 0)

    def test_resume_requires_existing_image_before_creating_network(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(__file__).parent
            source_out_before = (source/'out').exists()
            controller = pathlib.Path(directory)/'controller';controller.mkdir()
            # Run the real shell bodies from this test's own fixture: lib.sh
            # fixes OUT relative to itself before the missing-image refusal.
            for name in ('up.sh', 'lib.sh', 'access.sh'):
                body = (source/name).read_bytes();target = controller/name
                target.write_bytes(body);self.assertEqual(target.read_bytes(), body)
            result = subprocess.run(['bash', str(controller/'up.sh'), '--resume-vm'],
                                    env={**os.environ, 'RIG_MODE': 'maintenance', 'RIG_TARGET': 'vm',
                                         'RIG_BUILD': directory}, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('cannot resume: missing', result.stderr)
            self.assertFalse(pathlib.Path(directory, 'work', 'openwrt.img').exists())
            self.assertNotIn('bridges up', result.stderr)
            self.assertTrue((controller/'out').is_dir())
            self.assertEqual((source/'out').exists(), source_out_before)

    def test_sdk_selection_retains_target_without_all_kernel_modules(self):
        import runpy
        configure = runpy.run_path(str(pathlib.Path(__file__).with_name('sdk-config.py')))['configure']
        result = configure('CONFIG_ALL=y\nCONFIG_ALL_KMODS=y\nCONFIG_TARGET_BOARD="x86"\nCONFIG_PACKAGE_kmod-xt-tcpmss=m\n', ['bm-agent', 'bm-ui'])
        self.assertIn('CONFIG_TARGET_BOARD="x86"', result)
        self.assertIn('CONFIG_PACKAGE_bm-ui=m', result)
        self.assertNotIn('CONFIG_PACKAGE_kmod-xt-tcpmss', result)
        self.assertNotIn('CONFIG_ALL=y', result)


if __name__ == '__main__':
    unittest.main()
