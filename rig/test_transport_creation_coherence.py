"""Owned-create sampling regressions; in-memory data only, never a VM proof."""
import copy
import unittest

import transport_clients as clients
from test_transport_retirement import LAN, native_rows


class OwnedCreateCoherenceTests(unittest.TestCase):
    def setUp(self):
        self.identity = clients.client_identity(
            dict(mac='02:42:39:00:00:01', ip='10.10.0.100'), LAN)
        self.context = dict(prefix='fd12:3456:789a::/64')
        self.mixed = dict(zip(('namespace', 'links', 'addresses', 'routes',
                              'pids', 'ipv6_routes'), native_rows(self.identity)))
        ll = clients.retirement_eui64(self.identity['mac'], 'fe80::/64')
        self.mixed['addresses'][1]['addr_info'].append(dict(
            family='inet6', local=ll, prefixlen=64, scope='link',
            valid_life_time=0xffffffff, preferred_life_time=0xffffffff))
        self.connected = dict(dst=self.context['prefix'], dev='eth0',
                              protocol='kernel', metric=256, flags=[],
                              expires=5399, pref='medium')
        self.mixed['ipv6_routes'] = [copy.deepcopy(self.connected),
            dict(dst='fe80::/64', dev='eth0', protocol='kernel'),
            dict(dst=ll, dev='eth0', protocol='kernel', type='local', table='local'),
            dict(dst='ff00::/8', dev='eth0', protocol='kernel',
                 type='multicast', table='local')]
        self.stable = copy.deepcopy(self.mixed)
        ula = clients.retirement_eui64(self.identity['mac'], self.context['prefix'])
        self.stable['addresses'][1]['addr_info'].append(dict(
            family='inet6', local=ula, prefixlen=64, scope='global',
            dynamic=True, mngtmpaddr=True, valid_life_time=5399,
            preferred_life_time=2699))
        self.stable['ipv6_routes'].append(dict(
            dst=ula, dev='eth0', protocol='kernel', type='local', table='local'))

    def run_samples(self, samples, *, context='original', read_cost=0):
        self.now = 0.
        self.reads = 0
        self.record = {}
        def read():
            value = copy.deepcopy(samples[min(self.reads, len(samples)-1)])
            self.reads += 1
            self.now += read_cost
            return value
        def sleep(seconds):
            self.now += seconds
        return clients.retirement_settle_created(
            self.identity, read, lambda: None, 100.,
            self.context if context == 'original' else context,
            clock=lambda: self.now, sleep=sleep, record=self.record)

    def assert_immediate(self, sample, *, context='original'):
        with self.assertRaises(ValueError):
            self.run_samples([sample, self.stable], context=context)
        self.assertEqual(self.reads, 1)

    def test_known_prefix_before_address_requires_later_strict_raw_snapshot(self):
        with self.assertRaisesRegex(ValueError, 'unknown non-original automatic IPv6 route'):
            clients.retirement_client_value(self.identity, **self.mixed,
                                            ipv6_context=self.context)
        value = self.run_samples([self.mixed, self.stable])
        self.assertEqual(value['addresses'], self.stable['addresses'])
        self.assertEqual(value['ipv6Routes'], self.stable['ipv6_routes'])
        self.assertEqual(self.reads, 2)
        self.assertTrue(self.record['complete'])

    def test_permanent_known_mismatch_exhausts_original_bound(self):
        with self.assertRaises(TimeoutError):
            self.run_samples([self.mixed])
        self.assertLessEqual(self.reads, 51)
        self.assertLessEqual(self.now, 10.)
        self.assertFalse(self.record['complete'])

    def test_foreign_prefix_fails_without_resample(self):
        sample = copy.deepcopy(self.mixed)
        sample['ipv6_routes'][0]['dst'] = 'fd99::/64'
        self.assert_immediate(sample)

    def test_forwarding_and_non_kernel_routes_fail_without_resample(self):
        for change in ({'protocol': 'ra'}, {'gateway': 'fe80::1'},
                       {'nexthops': []}, {'encap': {}}, {'via': 'fe80::1'}):
            with self.subTest(change=change):
                sample = copy.deepcopy(self.mixed)
                sample['ipv6_routes'][0].update(change)
                self.assert_immediate(sample)

    def test_extra_and_duplicate_routes_fail_without_resample(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                sample = copy.deepcopy(self.mixed)
                if duplicate:
                    sample['ipv6_routes'].append(copy.deepcopy(self.connected))
                else:
                    sample['ipv6_routes'][0]['unrecognized'] = 'not a transient hint'
                self.assert_immediate(sample)

    def test_invalid_ip_mac_or_permanent_address_state_fails_immediately(self):
        for fault in ('ip', 'mac', 'temporary', 'dadfailed'):
            with self.subTest(fault=fault):
                sample = copy.deepcopy(self.mixed)
                if fault == 'ip': sample['addresses'][1]['addr_info'][0]['local'] = '10.10.7.250'
                elif fault == 'mac': sample['links'][1]['address'] = '02:42:39:ff:ff:ff'
                else: sample['addresses'][1]['addr_info'][-1][fault] = True
                self.assert_immediate(sample)

    def test_namespace_replacement_after_pending_sample_fails(self):
        replaced = copy.deepcopy(self.stable)
        replaced['namespace']['ino'] += 1
        with self.assertRaisesRegex(ValueError, 'namespace changed'):
            self.run_samples([self.mixed, replaced])
        self.assertEqual(self.reads, 2)

    def test_expired_deadline_during_read_never_accepts_stable_data(self):
        with self.assertRaises(TimeoutError):
            self.run_samples([self.stable], read_cost=10.1)
        self.assertFalse(self.record['complete'])

    def test_no_global_address_or_prefix_route_remains_a_valid_stable_sample(self):
        sample = copy.deepcopy(self.mixed)
        sample['ipv6_routes'].pop(0)
        value = self.run_samples([sample])
        self.assertEqual(self.reads, 1)
        self.assertEqual(value['addresses'], sample['addresses'])

    def test_private_pending_projection_preserves_unmodified_input_and_oracle(self):
        original = copy.deepcopy(self.mixed)
        self.assertTrue(clients.retirement_created_pending(
            self.identity, self.mixed, self.context))
        self.assertEqual(self.mixed, original)
        with self.assertRaises(ValueError):
            clients.retirement_client_value(self.identity, **self.mixed,
                                            ipv6_context=self.context)

    def test_context_and_typed_exact_route_shape_are_required(self):
        for context in (None, {}, dict(prefix=None), dict(prefix='fd99::/64')):
            with self.subTest(context=context):
                self.assert_immediate(self.mixed, context=context)
        for change in ({'expires': True}, {'expires': 0}, {'expires': 0xffffffff},
                       {'metric': 257}, {'flags': ['offload']}, {'pref': 'high'},
                       {'table': 'local'}, {'type': 'blackhole'}):
            with self.subTest(change=change):
                sample = copy.deepcopy(self.mixed)
                sample['ipv6_routes'][0].update(change)
                self.assert_immediate(sample)

    def test_permanent_bad_second_sample_is_not_hidden_by_resampling(self):
        bad = copy.deepcopy(self.stable)
        bad['routes'][0]['gateway'] = '10.10.7.254'
        with self.assertRaises(ValueError):
            self.run_samples([self.mixed, bad, self.stable])
        self.assertEqual(self.reads, 2)

    def test_coherence_then_ula_dad_then_strict_stable_uses_original_wait(self):
        tentative = copy.deepcopy(self.stable)
        tentative['addresses'][1]['addr_info'][-1]['tentative'] = True
        value = self.run_samples([self.mixed, tentative, self.stable])
        self.assertEqual(self.reads, 3)
        self.assertEqual(value['addresses'], self.stable['addresses'])


if __name__ == '__main__':
    unittest.main()
