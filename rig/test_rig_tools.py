import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from rig_cases import load_profile, plan_case
from rig_runner import run_case, target_lock, verify_target_lock, execute, source_hashes
from latency_summary import summarize, distribution
from test_measurement_quality import process
from test_pass_totals import totals


def measured():
    daemons = [{**process(40+i), 'cmdline': '/usr/share/bm/' + name + '.uc'}
               for i, name in enumerate(['agentd', 'pppoed', 'wanbindd'])]
    platform = {name: {'running': True, 'processes': [process(50+i)]}
                for i, name in enumerate(['ubusd', 'netifd', 'odhcpd', 'dnsmasq'])}
    limits = dict(conntrack_max=65536, gc_thresh1=2048, gc_thresh2=4096, gc_thresh3=8192)
    sample = {'at': 100, 'processes': daemons,
              'platformProcesses': {name: scope['processes'] for name, scope in platform.items()},
              'memory': 'MemTotal: 2097152 kB\nMemAvailable: 1500000 kB\n',
              'dump': {'skipped': True}, 'links': {'ok': True, 'ms': 1}}
    replies = {'sessions': {'total': 1, 'sessions': [{'status': 'up'}], 'read': True, 'complete': True},
               'assignments': {'total': 2, 'assignments': [{}, {}]},
               'wanInfo': {'read': True, 'instances': [{'id': 'rig_clients', 'bound': 2, 'waiting': 0}]},
               'agent': {'rssKb': 1000}, 'pppoe': {'rssKb': 1000}, 'binding': {'rssKb': 1000}}
    for name, value in replies.items():
        sample[name] = {'ok': True, 'ms': 2, 'bytes': 100, 'value': value}
    samples = []
    for i in range(20):
        row = copy.deepcopy(sample)
        row['at'] += i * 5
        for name in ['pppoe', 'binding']:
            tick = i if name == 'pppoe' else i // 3
            row[name]['value'].update(ticks=tick+1, passTotals=totals([2] * (tick+1)),
                                      timings={'totalMs': 2}, **{'pass': {'totalMs': 2}})
        samples.append(row)
    return dict(schema=4, complete=True, agent={'backend': 'ucode'}, expectedBackend='ucode',
                backend={'available': False}, requestedLoad={'sessions': 1, 'assignments': 2},
                requestedSamples=20, minimumPasses=5, samples=samples, processesRead=True,
                cpuBefore=daemons, cpuAfter=copy.deepcopy(daemons),
                cpuStatBefore='cpu 1 0 0 0 0 0 0 0 0 0\n', cpuStatAfter='cpu 101 0 0 0 0 0 0 0 100 0\n',
                kernelLimitsBefore=limits, kernelLimitsAfter=limits,
                platformLimitsBefore=platform, platformLimitsAfter=platform)


class RigToolsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.file = self.root / 'profile.json'
        self.profile = dict(schema=1, role='scale', name='bm-scale-s500', host='127.0.0.1', port=2222,
                            rigRoot=str(self.root / 'rig'))
        self.file.write_text(json.dumps(self.profile))
        self.profile = load_profile(self.file)
        for key in ['identity', 'knownHosts']:
            dest = pathlib.Path(self.profile[key])
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text('fixture, not an SSH credential')

    def plan(self, case='latency', **kwargs):
        return plan_case(case, self.profile, {'wan': 500, 'lan': 1000, **kwargs}, self.root / 'out' / 'raw.json')

    def test_source_fingerprint_detects_diagnostic_asset_changes(self):
        assets = self.root / 'source'
        assets.mkdir()
        for name in ('tool.py', 'sticky-decision-trace.patch.json', 'sticky-trace.uc.template'):
            (assets / name).write_text('original')
        (assets / '__pycache__').mkdir()
        (assets / '__pycache__' / 'tool.pyc').write_bytes(b'cache')
        with patch('rig_runner.RIG', assets):
            baseline = source_hashes()
            self.assertEqual(set(baseline), {'tool.py', 'sticky-decision-trace.patch.json', 'sticky-trace.uc.template'})
            for name in ('sticky-decision-trace.patch.json', 'sticky-trace.uc.template'):
                (assets / name).write_text('changed')
                self.assertNotEqual(source_hashes()[name], baseline[name])
                (assets / name).unlink()
                self.assertNotIn(name, source_hashes())
                (assets / name).write_text('original')
            self.assertEqual(source_hashes(), baseline)

    def test_plan_is_explicit_read_only_and_does_not_switch_backend(self):
        plan = self.plan(backend='bmfast', samples=110, interval_seconds=32, minimum_passes=100)
        self.assertEqual(plan['mode'], 'observe')
        self.assertEqual(plan['requestedLoad'], {'wanInterfaces': 500, 'lanClientIps': 1000})
        self.assertEqual(plan['argv'][plan['argv'].index('--backend')+1], 'bmfast')
        self.assertNotIn('restart', ' '.join(plan['argv']))
        self.assertFalse((self.root / 'out').exists())
        with self.assertRaisesRegex(ValueError, '--maintenance'):
            self.plan(include_dump=True)
        self.assertEqual(self.plan(include_dump=True, maintenance=True)['mode'], 'maintenance')

    def test_reverse_forwarding_keeps_the_full_requested_scope_and_requires_maintenance(self):
        options=dict(wire_clients=str(self.root/'wire.json'),client_order='reverse')
        with self.assertRaisesRegex(ValueError,'maintenance'): self.plan('forwarding',**options)
        plan=self.plan('forwarding',maintenance=True,**options)
        self.assertEqual(plan['argv'][plan['argv'].index('--client-order')+1],'reverse')
        self.assertEqual(plan['argv'][plan['argv'].index('--clients')+1],'1000')
        self.assertEqual(plan['requestedLoad'],dict(wanInterfaces=500,lanClientIps=1000))
        with self.assertRaisesRegex(ValueError,'client order'):
            self.plan('forwarding',maintenance=True,**{**options,'client_order':'skip-last'})

    def test_cached_acquisition_is_explicit_pinned_and_never_reuses_current_ack_evidence(self):
        import hashlib
        cached = self.root/'historical.json'; cached.write_text('{"historical": true}')
        pin = hashlib.sha256(cached.read_bytes()).hexdigest()
        options = dict(maintenance=True, lan=1000, cached_addresses=str(cached), cached_addresses_sha256=pin)
        plan = self.plan('dhcp', **options)
        self.assertEqual(plan['argv'][plan['argv'].index('--cached-addresses')+1], str(cached.resolve()))
        self.assertGreaterEqual(plan['timeoutSeconds'], 3060)
        for case, changes in [('inventory', {}), ('dhcp-renew', {}), ('dhcp', {'lan': 1001}),
                              ('dhcp', {'cached_addresses_sha256': None}), ('dhcp', {'cached_addresses': None})]:
            with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                self.plan(case, **{**options, **changes})
        # A digest change prevents execution; mutation during execution also fails.
        for index, when in enumerate(['before', 'during']):
            cached.write_text('{"historical": true}')
            out = self.root/('cached'+str(index))
            plan = plan_case('dhcp', self.profile, options, out/'raw.json')
            if when == 'before': cached.write_text('{"changed": true}')
            called = []
            def executor(*args):
                called.append(True)
                cached.write_text('{"changed": true}')
                (out/'raw.json').write_text('{"complete": true}')
                return 0
            result = run_case(plan, self.profile, out, options, executor)
            self.assertFalse(result['complete'])
            self.assertEqual(bool(called), when == 'during')

    def test_reacquisition_plan_is_explicit_scale_maintenance_exact_count_and_disjoint_inputs(self):
        options = dict(maintenance=True, reacquire_addresses=str(self.root/'renewal.json'), reacquire_addresses_sha256='a'*64)
        plan = self.plan('dhcp', **options)
        self.assertIn('--reacquire-addresses', plan['argv'])
        self.assertEqual(plan['argv'][plan['argv'].index('--reacquire-addresses-sha256')+1], 'a'*64)
        self.assertEqual(plan['mode'], 'maintenance'); self.assertGreaterEqual(plan['timeoutSeconds'], 3240)
        for case, changes in [('dhcp-renew', {}), ('inventory', {}), ('dhcp', dict(maintenance=False)),
                              ('dhcp', dict(lan=999)), ('dhcp', dict(lan=1001)),
                              ('dhcp', dict(reacquire_addresses_sha256=None)), ('dhcp', dict(reacquire_addresses=None)),
                              ('dhcp', dict(wire_clients='current.json')),
                              ('dhcp', dict(cached_addresses='old.json', cached_addresses_sha256='b'*64))]:
            with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                self.plan(case, **{**options, **changes})
        for role in ['router', 'upgrade']:
            with self.assertRaises(ValueError):
                plan_case('dhcp', {**self.profile, 'role': role}, options, self.root/'raw.json')

    def test_cached_offer_wait_requires_explicit_pinned_fresh_scale_maintenance_and_exact_count(self):
        options = dict(maintenance=True, lan=1000, cached_addresses=str(self.root/'capture.json'),
                       cached_addresses_sha256='a'*64, wait_expected_cached_offer=True)
        plan = self.plan('dhcp', **options)
        self.assertIn('--wait-expected-cached-offer', plan['argv'])
        self.assertNotIn('--wait-expected-cached-offer', self.plan('dhcp', **{**options, 'wait_expected_cached_offer': False})['argv'])
        for case, changes in [('inventory', {}), ('dhcp-renew', {}), ('dhcp', dict(maintenance=False)),
                              ('dhcp', dict(lan=999)), ('dhcp', dict(lan=1001)),
                              ('dhcp', dict(cached_addresses=None)), ('dhcp', dict(cached_addresses_sha256=None)),
                              ('dhcp', dict(cached_addresses_sha256='invalid')), ('dhcp', dict(wire_clients='current.json')),
                              ('dhcp', dict(reacquire_addresses='old.json', reacquire_addresses_sha256='b'*64))]:
            with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                self.plan(case, **{**options, **changes})
        for role in ['router', 'upgrade']:
            with self.assertRaises(ValueError):
                plan_case('dhcp', {**self.profile, 'role': role}, options, self.root/'raw.json')

    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel locks')
    def test_cached_wait_retains_shared_lock_and_input_hash_rechecks(self):
        from rig_runner import fingerprint
        historical = self.root/'cached-wait.json'; historical.write_text('{"historical": true}')
        pin = fingerprint(historical)
        options = dict(maintenance=True, lan=1000, cached_addresses=str(historical),
                       cached_addresses_sha256=pin, wait_expected_cached_offer=True)
        for when in ['before', 'during', 'unchanged']:
            historical.write_text('{"historical": true}'); out = self.root/('cached-wait-'+when)
            plan = plan_case('dhcp', self.profile, options, out/'raw.json')
            if when == 'before': historical.write_text('{"changed": true}')
            called = []
            def executor(*args):
                called.append(True)
                with self.assertRaises(RuntimeError):
                    with target_lock(self.profile): pass
                if when == 'during': historical.write_text('{"changed": true}')
                (out/'raw.json').write_text('{"complete": true}')
                return 0
            result = run_case(plan, self.profile, out, options, executor)
            self.assertEqual(result['complete'], when == 'unchanged')
            self.assertEqual(bool(called), when != 'before')
            if called: self.assertEqual(result['inputs']['cachedAddresses']['sha256'], pin)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel locks')
    def test_reacquisition_pins_input_before_execution_keeps_lock_and_detects_input_drift(self):
        from rig_runner import fingerprint
        historical = self.root/'renewal.json'; historical.write_text('{"historical": true}')
        pin = fingerprint(historical)
        options = dict(maintenance=True, lan=1000, reacquire_addresses=str(historical), reacquire_addresses_sha256=pin)
        for when in ['before', 'during', 'unchanged']:
            historical.write_text('{"historical": true}'); out = self.root/('reacquire-'+when)
            plan = plan_case('dhcp', self.profile, options, out/'raw.json')
            if when == 'before': historical.write_text('{"changed": true}')
            called = []
            def executor(*args):
                called.append(True)
                with self.assertRaises(RuntimeError):
                    with target_lock(self.profile): pass
                if when == 'during': historical.write_text('{"changed": true}')
                (out/'raw.json').write_text('{"complete": true}')
                return 0
            result = run_case(plan, self.profile, out, options, executor)
            self.assertEqual(result['complete'], when == 'unchanged')
            self.assertEqual(bool(called), when != 'before')
            if called: self.assertEqual(result['inputs']['reacquireAddresses']['sha256'], pin)

    def test_target_cannot_be_swapped_and_production_mutations_are_unavailable(self):
        for patch_value in [{'port': 2223}, {'host': '192.0.2.1'}, {'port': True}, {'password': 'do not store'}]:
            value = {k: v for k, v in self.profile.items() if k not in ['purpose', 'profilePath']}
            self.file.write_text(json.dumps({**value, **patch_value}))
            with self.assertRaises(ValueError):
                load_profile(self.file)
        for role, host, port in [('upgrade', '127.0.0.1', 2223), ('router', '192.0.2.1', 22)]:
            profile = {**self.profile, 'role': role, 'host': host, 'port': port}
            for case in ['latency', 'wan-create', 'dhcp', 'dhcp-renew', 'forwarding']:
                with self.assertRaisesRegex(ValueError, 'not implemented'):
                    plan_case(case, profile, {'maintenance': True}, self.root / 'raw.json')
            plan = plan_case('inventory', profile, {}, self.root / 'raw.json')
            self.assertEqual(plan['argv'][plan['argv'].index('--port')+1], str(port))

    def test_private_router_profile_is_carried_to_inventory_only(self):
        value = {k: v for k, v in self.profile.items() if k not in ['purpose', 'profilePath']}
        value.update(role='router', host='192.0.2.27', port=22, name='Service router fixture')
        self.file.write_text(json.dumps(value))
        profile = load_profile(self.file)
        plan = plan_case('inventory', profile, {}, self.root / 'raw.json')
        self.assertEqual(plan['target']['name'], 'Service router fixture')
        self.assertEqual(plan['argv'][plan['argv'].index('--host')+1], '192.0.2.27')
        self.assertEqual(plan['mode'], 'observe')
        self.assertFalse((self.root / 'raw.json').exists())
        for host in [None, '', 'user@192.0.2.27', '127.0.0.1', '192.0.2.27\n']:
            self.file.write_text(json.dumps({**value, 'host': host}))
            with self.assertRaises(ValueError):
                load_profile(self.file)
        for case in ['latency', 'wan-create', 'wan-grow', 'dhcp', 'dhcp-renew', 'forwarding', 'bindings-apply']:
            with self.assertRaisesRegex(ValueError, 'not implemented'):
                plan_case(case, profile, {'maintenance': True}, self.root / 'raw.json')

    def test_workload_arguments_fail_before_any_network_or_mutation(self):
        for opts in [{'wan': 0}, {'wan': True}, {'lan': None}, {'samples': 19},
                     {'minimum_passes': 20}, {'interval_seconds': 61}]:
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                self.plan(**opts)
        with self.assertRaisesRegex(ValueError, '--wire-clients'):
            self.plan('forwarding', maintenance=True)
        with self.assertRaisesRegex(ValueError, 'fit one VLAN carrier'):
            self.plan('wan-create', wan=5000, maintenance=True)
        with self.assertRaisesRegex(ValueError, '--maintenance'):
            self.plan('dhcp')
        for previous in [None, 500, 501]:
            with self.assertRaises(ValueError):
                self.plan('wan-grow', previous_wan=previous, maintenance=True)
        grow = self.plan('wan-grow', previous_wan=250, maintenance=True)
        self.assertIn('--previous-count', grow['argv'])
        with self.assertRaisesRegex(ValueError, 'clients per WAN'):
            self.plan('bindings-apply', maintenance=True, wire_clients=str(self.root / 'dhcp.json'))
        check = self.plan('bindings-check', maintenance=True, clients_per_wan=2, wire_clients=str(self.root / 'dhcp.json'))
        apply = self.plan('bindings-apply', maintenance=True, clients_per_wan=2, wire_clients=str(self.root / 'dhcp.json'))
        self.assertNotIn('--apply', check['argv'])
        self.assertIn('--apply', apply['argv'])

    def test_renewal_requires_actual_clients_and_a_new_maintenance_run(self):
        for values in [{}, {'maintenance': True}, {'maintenance': True, 'wire_clients': 'real.json', 'lan': 1001}]:
            with self.assertRaises(ValueError):
                self.plan('dhcp-renew', **values)
        plan = self.plan('dhcp-renew', maintenance=True, wire_clients=str(self.root / 'real.json'))
        self.assertEqual(plan['mode'], 'maintenance')
        self.assertTrue(plan['argv'][1].endswith('dhcp-renew-vm.py'))
        self.assertEqual(plan['argv'][plan['argv'].index('--clients')+1], '1000')
        self.assertNotIn('--resume', plan['argv'])

    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel locks')
    def test_composed_case_keeps_the_controller_lock_and_rejects_foreign_descriptors(self):
        with target_lock(self.profile) as descriptor:
            out=self.root/'composed';plan=plan_case('inventory',self.profile,{},out/'raw.json')
            def executor(*args):
                with self.assertRaises(RuntimeError):
                    with target_lock(self.profile): pass
                (out/'raw.json').write_text('{"complete":true}')
                return 0
            result=run_case(plan,self.profile,out,{},executor,lock_descriptor=descriptor)
            self.assertTrue(result['complete'])
            with self.assertRaises(RuntimeError):
                with target_lock(self.profile): pass
            bad=self.root/'bad-composed';bad_plan=plan_case('inventory',self.profile,{},bad/'raw.json')
            with (self.root/'foreign').open('a+') as foreign:
                result=run_case(bad_plan,self.profile,bad,{},executor,lock_descriptor=foreign.fileno())
            self.assertFalse(result['complete']);self.assertFalse((bad/'raw.json').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel locks')
    def test_failure_exit_missing_raw_and_interruption_cannot_become_passes(self):
        for index, kind in enumerate(['success', 'exit', 'false', 'missing', 'timeout']):
            out = self.root / f'out{index}'
            plan = plan_case('inventory', self.profile, {}, out / 'raw.json')
            def executor(*args):
                if kind != 'missing':
                    (out / 'raw.json').write_text(json.dumps({'complete': kind != 'false'}))
                if kind == 'timeout':
                    raise subprocess.TimeoutExpired('fixture', 1)
                return 1 if kind == 'exit' else 0
            result = run_case(plan, self.profile, out, {}, executor)
            self.assertEqual(result['complete'], kind == 'success')
            self.assertEqual(json.loads((out / 'result.json').read_text())['complete'], kind == 'success')
            with self.assertRaises(FileExistsError):
                run_case(plan, self.profile, out, {}, executor)
            if kind == 'timeout':
                self.assertEqual(result['state'], 'interrupted')
                self.assertTrue((out / 'raw.json').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel locks')
    def test_live_lock_blocks_a_second_process_and_releases_without_deleting_pid_files(self):
        command = [sys.executable, '-c', 'import fcntl,sys; f=open(sys.argv[1],"a+"); fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)',
                   str(pathlib.Path(self.profile['rigRoot']) / 'work' / 'bm-test.lock')]
        with target_lock(self.profile) as descriptor:
            verify_target_lock(self.profile, descriptor)
            duplicate = os.dup(descriptor)
            try: verify_target_lock(self.profile, duplicate)
            finally: os.close(duplicate)
            for altered in [{**self.profile, 'host': '192.0.2.1'}, {**self.profile, 'port': 2223}, {**self.profile, 'name': 'different'}]:
                with self.assertRaises(ValueError): verify_target_lock(altered, descriptor)
            for invalid in [False, 0, 1, 2]:
                with self.assertRaises(ValueError): verify_target_lock(self.profile, invalid)
            with (self.root/'other-lock').open('a+') as foreign:
                with self.assertRaises(ValueError): verify_target_lock(self.profile, foreign.fileno())
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux child process group')
    def test_executor_passes_arguments_literally_and_overrides_inherited_maintenance(self):
        out, err = self.root / 'child.out', self.root / 'child.err'
        code = 'import json,os,sys; print(json.dumps([os.environ["RIG_MODE"],os.environ["RIG_TARGET"],sys.argv[1]]))'
        text = 'space ; $(touch should-not-exist)'
        with patch.dict(os.environ, {'RIG_MODE': 'maintenance', 'RIG_TARGET': 'router'}):
            self.assertEqual(execute([sys.executable, '-c', code, text], out, err, 5, 'observe', 'scale'), 0)
        self.assertEqual(json.loads(out.read_text()), ['observe', 'vm', text])

    @unittest.skipUnless(sys.platform == 'linux', 'Linux child process group')
    def test_executor_isolates_bytecode_for_real_child_and_nested_child(self):
        for inherited in ('0', ''):
            with self.subTest(inherited=inherited):
                source = self.root / ('source-cache-' + (inherited or 'empty'))
                source.mkdir()
                (source / 'child_probe.py').write_text('VALUE = "child-imported"\n')
                (source / 'nested_probe.py').write_text('VALUE = "nested-imported"\n')
                before = {p.relative_to(source).as_posix(): p.read_bytes()
                          for p in source.rglob('*') if p.is_file()}
                nested = (
                    'import json,os,sys,nested_probe; '
                    'print(json.dumps(dict(value=nested_probe.VALUE, file=nested_probe.__file__, '
                    'env=os.environ.get("PYTHONDONTWRITEBYTECODE"), disabled=sys.dont_write_bytecode)))')
                child = (
                    'import json,os,subprocess,sys,child_probe; '
                    'nested=subprocess.run([sys.executable,"-c",sys.argv[1]], '
                    'capture_output=True,text=True,check=True,timeout=5); '
                    'print(json.dumps(dict(value=child_probe.VALUE,file=child_probe.__file__, '
                    'env=os.environ.get("PYTHONDONTWRITEBYTECODE"),disabled=sys.dont_write_bytecode, '
                    'nested=json.loads(nested.stdout),nestedStderr=nested.stderr)))')
                out, err = self.root / (source.name + '.out'), self.root / (source.name + '.err')
                # Both actual interpreters deliberately omit -B. The descendant
                # inherits the runner environment without its own override.
                with patch.dict(os.environ, {'PYTHONDONTWRITEBYTECODE': inherited,
                                             'PYTHONPYCACHEPREFIX': ''}):
                    self.assertEqual(execute([sys.executable, '-c', child, nested],
                                             out, err, 10, 'observe', 'scale', cwd=source), 0,
                                     err.read_text())
                    self.assertEqual(os.environ['PYTHONDONTWRITEBYTECODE'], inherited)
                    self.assertEqual(os.environ['PYTHONPYCACHEPREFIX'], '')
                result = json.loads(out.read_text())
                self.assertEqual(err.read_bytes(), b'')
                self.assertEqual(result['nestedStderr'], '')
                for row, module, value in ((result, 'child_probe.py', 'child-imported'),
                                           (result['nested'], 'nested_probe.py', 'nested-imported')):
                    self.assertEqual(row['value'], value)
                    self.assertEqual(pathlib.Path(row['file']).resolve(), (source / module).resolve())
                    self.assertEqual(row['env'], '1')
                    self.assertIs(row['disabled'], True)
                self.assertFalse(any(p.name == '__pycache__' or p.suffix == '.pyc'
                                     for p in source.rglob('*')))
                self.assertEqual({p.relative_to(source).as_posix(): p.read_bytes()
                                  for p in source.rglob('*') if p.is_file()}, before)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux child process group')
    def test_failed_observer_start_reaps_only_the_runner_child(self):
        child = []
        def fail(process):
            child.append(process)
            raise ValueError('controlled observer failure')
        with self.assertRaisesRegex(ValueError, 'controlled observer failure'):
            execute([sys.executable, '-c', 'import time; time.sleep(30)'],
                    self.root/'observer.out', self.root/'observer.err', 40, 'observe', 'scale', on_start=fail)
        self.assertEqual(len(child), 1)
        self.assertIsNotNone(child[0].poll())

    def test_latency_summary_keeps_cached_polls_out_of_passes_and_does_not_invent_p95(self):
        result = summarize(measured())
        self.assertTrue(result['passed'], result['problems'])
        self.assertEqual(result['passes']['binding']['observed']['samples'], 6)
        self.assertEqual(result['passes']['binding']['allAttempts']['samples'], 6)
        self.assertIsNone(result['passes']['binding']['observed']['p95'])
        self.assertEqual(result['resources']['cpu']['percentOfAllVmCpus'], dict(agentd=0, pppoed=0, wanbindd=0))
        self.assertEqual(distribution([None, False, float('inf'), float('nan')])['missing'], 4)

    def test_latency_reports_an_intervening_overrun_even_if_latest_pass_and_complete_look_good(self):
        value = measured()
        for index in range(10, 20):
            value['samples'][index]['pppoe']['value']['passTotals'] = totals([2] * (index+1) + [7000])
        result = summarize(value)
        self.assertFalse(result['passed'])
        self.assertEqual(result['passes']['pppoe']['outcomes']['overBudget'], 1)
        self.assertEqual(result['passes']['pppoe']['allAttempts']['max'], 7000)
        self.assertEqual(result['passes']['pppoe']['overrunIntervals'], [{'afterPoll': 9, 'throughPoll': 10, 'count': 1}])
        self.assertTrue(any('cumulative overBudget' in e for e in result['problems']))

    def test_failed_unread_changed_backend_and_resource_errors_keep_useful_diagnostics(self):
        for changed in ['raw-failed', 'unread', 'backend', 'fd', 'reset', 'ram']:
            value = measured()
            if changed == 'raw-failed': value['complete'] = False
            if changed == 'unread': value['samples'][3]['sessions']['ok'] = False
            if changed == 'backend': value['agent']['backend'] = 'bmfast'
            if changed == 'fd': value['samples'][3]['processes'][0]['fdCount'] = 1024
            if changed == 'reset': value['samples'][3]['binding']['value']['passTotals']['generation'] = 2
            if changed == 'ram': value['samples'][3]['memory'] = ''
            with self.subTest(changed=changed):
                result = summarize(value)
                self.assertFalse(result['passed'])
                self.assertTrue(result['problems'])
                self.assertEqual(result['pollSamples'], 20)
                self.assertIn('rssKiB', result['resources'])



class DefaultManagedRunnerCompatibilityTests(unittest.TestCase):
    setUp=RigToolsTests.setUp

    @unittest.skipUnless(sys.platform=='linux','real POSIX kernel lease')
    def test_custom_managed_same_process_executor_keeps_its_original_contract(self):
        import contextlib,runpy,rig_runner
        main=runpy.run_path(str(rig_runner.RIG/'measure-vm.py'))['main']
        options=dict(wan=1,lan=2,backend='ucode',peer_profile=str(self.root/'peer.json'),peer_profile_sha256='a'*64)
        out=self.root/'custom-managed';plan=plan_case('latency',self.profile,options,out/'raw.json');calls=[]
        loaded=dict(pin=dict(path=options['peer_profile'],sha256='a'*64))
        with target_lock(self.profile) as descriptor:
            def collect(args,profile,proof,fd):
                self.assertEqual(fd,descriptor);verify_target_lock(profile,fd)
                with self.assertRaises(RuntimeError):
                    with target_lock(profile):pass
                pathlib.Path(args.output).write_text(json.dumps(measured()));calls.append('collect');return 0
            def custom(argv,stdout,stderr,timeout,mode,role):
                self.assertEqual((argv,timeout,mode,role),(plan['argv'],plan['timeoutSeconds'],plan['mode'],self.profile['role']))
                calls.append('custom')
                with stdout.open('x') as output,stderr.open('x') as errors:
                    with contextlib.redirect_stdout(output),contextlib.redirect_stderr(errors):
                        return main(argv[2:],lock_descriptor=descriptor)
            with patch.object(rig_runner,'managed_latency_default',side_effect=AssertionError('custom dispatch changed')), \
                    patch.dict(main.__globals__,collect=collect), \
                    patch('peer_profile.load_ordinary_profile',return_value=loaded):
                result=run_case(plan,self.profile,out,options,custom,lock_descriptor=descriptor)
            self.assertTrue(result['complete']);self.assertEqual(calls,['custom','collect'])
            verify_target_lock(self.profile,descriptor)
            with self.assertRaises(RuntimeError):
                with target_lock(self.profile):pass
        with target_lock(self.profile):pass

    @unittest.skipUnless(sys.platform=='linux','original bounded default subprocess')
    def test_unmanaged_latency_and_nonlatency_default_keep_subprocess_dispatch(self):
        import rig_runner
        for case in ('latency','inventory'):
            out=self.root/case;options=dict(wan=1,lan=2,backend='ucode')
            if case=='inventory':options.update(peer_profile='not-used-for-inventory',peer_profile_sha256='a'*64)
            plan=plan_case(case,self.profile,options,out/'raw.json')
            value=measured() if case=='latency' else dict(complete=True)
            code='import pathlib,json;pathlib.Path('+repr(str(out/'raw.json'))+').write_text('+repr(json.dumps(value))+');print("original subprocess")'
            plan['argv']=[sys.executable,'-B','-c',code];plan['timeoutSeconds']=5
            with patch.object(rig_runner,'managed_latency_default',side_effect=AssertionError('legacy dispatch changed')):
                result=run_case(plan,self.profile,out,options)
            self.assertTrue(result['complete']);self.assertEqual((out/'stdout.log').read_text(),'original subprocess\n')


if __name__ == '__main__':
    unittest.main()
