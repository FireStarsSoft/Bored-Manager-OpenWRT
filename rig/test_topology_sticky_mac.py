"""Configured WAN MAC overrides are distinct from required LAN client MACs.

The public sessions producer returns an empty string for direct/inherit pools.
These complete topology fixtures keep kernel, assignment and cache oracles;
they do not invent a physical interface MAC for that configuration field.
"""
import copy
import os
import tempfile
import unittest
from unittest import mock

from test_topology_sticky import FixtureVM, complete_fixture
from topology_state import TopologyState
from topology_sticky import current_choices, same_phase


def inherited_fixture(variant):
    plan, state, caches, proofs = complete_fixture(variant)
    for row in state['sessions']:
        row['mac'] = ''
    return plan, state, caches, proofs


class TopologyMACOverrideTests(unittest.TestCase):
    def test_direct_inherit_multi_and_mixed_keep_empty_override_with_complete_kernel_and_choices(self):
        for variant, sessions, cached, direct in [('multi', 500, 1000, 0), ('mixed', 480, 800, 200)]:
            with self.subTest(variant=variant):
                plan, before, caches, _ = inherited_fixture(variant)
                self.assertTrue(all(p['mac_mode'] == 'inherit' and p['carrier_mode'] == 'direct' for p in plan['pools']))
                self.assertEqual(len(before['sessions']), sessions)
                self.assertEqual(len(before['clients']), 1000)
                original = copy.deepcopy(before)
                after = copy.deepcopy(before)
                for row in after['sessions']:
                    row['uptime'] += 1
                    row.update(rxBps=0.5, txBps=148)
                self.assertTrue(same_phase(plan, before, after)['complete'])
                proof = current_choices(plan, after, caches)
                self.assertEqual(proof['persistedDhcp'], cached)
                self.assertEqual(proof['manualDirect'], direct)
                self.assertEqual(before, original)
                self.assertTrue(all(r['mac'] == '' for r in after['sessions']))
                self.assertTrue(all(r['mac'] for r in before['clients']))

    def test_empty_and_canonical_override_identity_changes_are_rejected_in_both_directions(self):
        plan, before, _, _ = inherited_fixture('multi')
        before['sessions'][-1]['mac'] = '02:aa:00:00:01:f4'
        after = copy.deepcopy(before)
        self.assertTrue(same_phase(plan, before, after)['complete'])
        for index, value in [(0, '02:aa:00:00:00:01'), (-1, '')]:
            changed = copy.deepcopy(after)
            changed['sessions'][index]['mac'] = value
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'identity/generation'):
                same_phase(plan, before, changed)

    def test_required_override_field_missing_wrong_type_and_malformed_explicit_value_refuse(self):
        plan, state, _, _ = inherited_fixture('mixed')
        self.assertTrue(same_phase(plan, state, copy.deepcopy(state))['complete'])
        faults = [None, True, 0, [], {}, 'auto', '02:aa:00:00:00', '02:aa:00:00:00:gg']
        for side in ('before', 'after'):
            for index, value in enumerate(['missing'] + faults):
                before, after = copy.deepcopy(state), copy.deepcopy(state)
                changed = before if side == 'before' else after
                if index == 0:
                    changed['sessions'][-1].pop('mac')
                else:
                    changed['sessions'][-1]['mac'] = value
                with self.subTest(side=side, value=value), self.assertRaisesRegex(ValueError, 'MAC/age unread'):
                    same_phase(plan, before, after)

    def test_empty_override_cannot_hide_unread_age_rates_kernel_or_persisted_client_data(self):
        plan, before, caches, _ = inherited_fixture('multi')
        self.assertTrue(same_phase(plan, before, copy.deepcopy(before))['complete'])
        self.assertTrue(current_choices(plan, before, caches)['complete'])
        faults = [
            ('age-missing', lambda s: s['sessions'][-1].pop('uptime')),
            ('age-null', lambda s: s['sessions'][-1].update(uptime=None)),
            ('age-bool', lambda s: s['sessions'][-1].update(uptime=True)),
            ('age-float', lambda s: s['sessions'][-1].update(uptime=100.0)),
            ('age-decreased', lambda s: s['sessions'][-1].update(uptime=99)),
            ('rate-missing', lambda s: s['sessions'][-1].pop('rxBps')),
            ('rate-null', lambda s: s['sessions'][-1].update(txBps=None)),
            ('rate-nan', lambda s: s['sessions'][-1].update(rxBps=float('nan'))),
            ('wan-ip', lambda s: s['sessions'][-1].update(ip='203.0.113.254')),
            ('wan-device', lambda s: s['sessions'][-1].update(device='foreign0')),
            ('foreign-rule', lambda s: s['state'].update(rules=s['state']['rules']+'\n42000: from 192.0.2.2 lookup 62000')),
            ('last-client-time', lambda s: s['assignments']['rig_multi2'][-1].update(assignedAt=0)),
            ('last-client-MAC', lambda s: s['assignments']['rig_multi2'][-1].update(mac='')),
        ]
        for name, mutate in faults:
            changed = copy.deepcopy(before)
            mutate(changed)
            with self.subTest(fault=name), self.assertRaises(ValueError):
                same_phase(plan, before, changed)
        self.assertTrue(current_choices(plan, before, caches)['complete'])


@unittest.skipUnless(os.name == 'posix', 'mandatory POSIX retained file/fd stamps; no Windows substitution')
class TopologyMACOverrideReaderTests(unittest.TestCase):
    def check_reader(self, variant, sessions, cached, direct):
        plan, state, caches, proofs = inherited_fixture(variant)
        with tempfile.TemporaryDirectory() as directory:
            vm = FixtureVM(directory, plan, state, caches)
            reader = TopologyState(vm, plan, proofs, verify_sticky=True, sticky_guard=lambda label: None)
            with mock.patch('topology_sticky.bounded_command', vm.bounded):
                observed = reader.read('inherited-mac-'+variant)
                self.assertTrue(reader.check_sticky())
            self.assertEqual(len(observed['sessions']), sessions)
            self.assertTrue(all(row['mac'] == '' for row in observed['sessions']))
            self.assertEqual(len(observed['clients']), 1000)
            witness = reader.sticky_witnesses[0]
            self.assertTrue(witness['complete'])
            self.assertEqual(witness['proof']['persistedDhcp'], cached)
            self.assertEqual(witness['proof']['manualDirect'], direct)
            self.assertEqual(len(witness['retainedPins']), 16)
            self.assertEqual(set(witness['cacheReads']), {'rig_multi1', 'rig_multi2'})

    def test_actual_multi_paged_reader_keeps_1000_choices_with_500_empty_overrides(self):
        self.check_reader('multi', 500, 1000, 0)

    def test_actual_mixed_paged_reader_keeps_800_cached_200_direct_with_480_empty_overrides(self):
        self.check_reader('mixed', 480, 800, 200)
