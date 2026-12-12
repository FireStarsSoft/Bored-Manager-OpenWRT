import copy
import json
import pathlib
import re
import tempfile
import unittest
from unittest.mock import patch

import transition_readiness as tr
from scale_state import PendingWorkload
from support_boundary import POOL, boundary_kernel, cleanup_pool_args, unchanged_reference
from test_support_boundary import reconnect_fixture
from test_transition_readiness import Clock, FakePeer, FakeReader, VM, table


def direct_fixture():
    before, baseline, after, inventory = reconnect_fixture()
    # The sessions RPC declares no override for direct/inherit. Keep this raw
    # shape rather than giving the fixture a configured MAC it never reports.
    inventory['sessions'][-1]['mac'] = ''
    return before, baseline, after, inventory


class EffectiveMacTests(unittest.TestCase):
    def setUp(self):
        self.before, self.baseline, self.after, self.inventory = direct_fixture()
        self.proof = tr.boundary_effective_mac(POOL, self.before['links'], self.after['links'])

    def validate(self, inventory):
        return unchanged_reference(self.baseline, inventory['sessions'], inventory['assignments'], allow_reconnect=True)

    def test_explicit_empty_rpc_mac_uses_only_proved_current_carrier_without_mutation(self):
        original = copy.deepcopy(self.inventory)
        with self.assertRaises(ValueError): tr.expected_clients(self.inventory['sessions'])
        tr.ready_boundary_inventory(self.baseline, self.inventory, self.validate, self.proof)
        expected = tr.expected_clients(self.inventory['sessions'], self.proof)
        self.assertEqual(expected['10.64.8.1'], ('rxb1', '52:54:00:50:00:03'))
        self.assertEqual(len(expected), 501)
        self.assertEqual(self.inventory, original)
        self.assertEqual(self.proof['before'], self.proof['current'])
        result = boundary_kernel(self.before, self.after, self.baseline,
                                 self.inventory['sessions'], self.inventory['assignments'], allow_reconnect=True)
        self.assertEqual(result['reference']['movedClients'], [])

    def test_unknown_mode_pool_and_carrier_do_not_gain_effective_mac(self):
        for key, bad in [('id', 'foreign'), ('carrier', 'eth1'), ('carrier_mode', 'vlan'),
                         ('mac_mode', 'auto'), ('prefix', 'other'), ('table_base', 16000),
                         ('members', [{'vlan': 2}])]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'exact direct/inherit fixture'):
                tr.boundary_effective_mac({**POOL, key: bad}, self.before['links'], self.after['links'])

    def test_missing_changed_or_duplicate_kernel_carrier_identity_is_terminal(self):
        carrier = next(line for line in self.after['links'].splitlines() if re.match(r'^[0-9]+: eth2: ', line))
        bad_links = [
            self.after['links'].replace(carrier, ''),
            self.after['links'].replace('link/ether 52:54:00:50:00:03', 'link/ether '),
            self.after['links'].replace('52:54:00:50:00:03', '52:54:00:50:00:04'),
            self.after['links'].replace('4: eth2:', '5: eth2:'),
            self.after['links'].replace('4: eth2:', '4: eth2@eth1:'),
            self.after['links'].replace(carrier, carrier.replace('UP,', '')),
            self.after['links']+'\n'+carrier,
            self.after['links']+'\n'+carrier.replace('4:', '9999:', 1),
        ]
        for text in bad_links:
            with self.subTest(text=text[-100:]), self.assertRaises(ValueError):
                tr.boundary_effective_mac(POOL, self.before['links'], text)
        with self.assertRaises(ValueError): tr.boundary_effective_mac(POOL, '', self.after['links'])

    def test_proof_cannot_admit_wrong_fixture_or_missing_mac_on_any_other_wan(self):
        changes = [('section', 'foreign'), ('pool', 'other'), ('device', 'eth1'), ('vlan', 2),
                   ('table', 15002), ('autostart', False), ('status', 'unknown'), ('status', 'dialing'),
                   ('mac', None), ('mac', '52:54:00:50:00:03'), ('vlan', True)]
        for key, value in changes:
            bad = copy.deepcopy(self.inventory); bad['sessions'][-1][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                tr.expected_clients(bad['sessions'], self.proof)
        for index in [0, 499, 500]:
            bad = copy.deepcopy(self.inventory); bad['sessions'][index].pop('mac')
            with self.subTest(index=index), self.assertRaises(ValueError):
                tr.expected_clients(bad['sessions'], self.proof)
        for key in ['section', 'ip']:
            bad = copy.deepcopy(self.inventory); bad['sessions'][-1][key] = bad['sessions'][0][key]
            with self.subTest(key=key), self.assertRaises(ValueError): tr.expected_clients(bad['sessions'], self.proof)
        bad = copy.deepcopy(self.inventory); bad['sessions'][-2]['mac'] = ''
        with self.assertRaises(ValueError): tr.expected_clients(bad['sessions'], self.proof)
        with self.assertRaises(ValueError): tr.expected_clients(self.baseline['sessions'], self.proof)

    def test_incomplete_or_changed_proof_is_terminal(self):
        proofs = [None, {}, {**self.proof, 'unexpected': True}, {**self.proof, 'fixture': {}},
                  {**self.proof, 'current': {**self.proof['current'], 'mac': '52:54:00:50:00:04'}},
                  dict(fixture=tr.DIRECT_INHERIT, before={}, current={})]
        for proof in proofs:
            with self.subTest(proof=proof), self.assertRaises(ValueError):
                tr.expected_clients(self.inventory['sessions'], proof)

    def test_known_pending_status_keeps_existing_semantics_but_never_hides_wrong_fixture(self):
        pending = copy.deepcopy(self.inventory); pending['assignments'][0]['wanStatus'] = 'error'
        original = copy.deepcopy(pending)
        with self.assertRaisesRegex(PendingWorkload, '1 recovery statuses'):
            tr.ready_boundary_inventory(self.baseline, pending, self.validate, self.proof)
        self.assertEqual(pending, original)
        for key, bad in [('device', 'eth1'), ('mac', None), ('pool', 'foreign'), ('status', 'unknown')]:
            broken = copy.deepcopy(pending); broken['sessions'][-1][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError) as error:
                tr.ready_boundary_inventory(self.baseline, broken, self.validate, self.proof)
            self.assertNotIsInstance(error.exception, PendingWorkload)
        for key, bad in [('wanIp', '10.64.99.1'), ('table', 999), ('wanStatus', 'unknown')]:
            broken = copy.deepcopy(pending); broken['assignments'][-1][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError) as error:
                tr.ready_boundary_inventory(self.baseline, broken, self.validate, self.proof)
            self.assertNotIsInstance(error.exception, PendingWorkload)

    def test_peer_current_mac_must_equal_kernel_effective_mac(self):
        expected = tr.expected_clients(self.inventory['sessions'], self.proof)
        rows = [dict(ifname='ppp'+str(index), username='rig', type='pppoe', state='active',
                     ip=ip, **{'calling-sid': identity[1]}, uptime='00:00:20')
                for index, (ip, identity) in enumerate(expected.items())]
        self.assertTrue(tr.classify_peer(rows, self.inventory['sessions'], set(), self.proof)['ready'])
        for change in [lambda values: values[-1].update({'calling-sid': '52:54:00:50:00:04'}),
                       lambda values: values[-1].pop('calling-sid'),
                       lambda values: values.append(values[-1]), lambda values: values.pop()]:
            bad = copy.deepcopy(rows); change(bad)
            with self.assertRaises(ValueError): tr.classify_peer(bad, self.inventory['sessions'], set(), self.proof)


class EffectiveMacPhaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.vm = VM(pathlib.Path(self.temp.name)); self.clock = Clock()
        FakePeer.generation = 1; FakeReader.tables = []
        for item in [patch.object(tr, 'PeerSessionCapture', FakePeer), patch.object(tr, 'ReadCommands', FakeReader),
                     patch.object(tr.time, 'monotonic', self.clock.monotonic), patch.object(tr.time, 'sleep', self.clock.sleep)]:
            item.start(); self.addCleanup(item.stop)
        self.before, self.baseline, self.after, self.inventory = direct_fixture()

    def state(self, links=None):
        snapshot = {**self.after, 'links': self.after['links'] if links is None else links}
        return dict(inventory=copy.deepcopy(self.inventory), snapshot=snapshot,
                    inheritedMac=tr.boundary_effective_mac(POOL, self.before['links'], snapshot['links']))

    def peer(self, inventory, proof=None):
        return [dict(ifname='ppp'+str(index), username='rig', type='pppoe', state='active',
                     ip=ip, **{'calling-sid': identity[1]}, uptime='00:00:20')
                for index, (ip, identity) in enumerate(tr.expected_clients(inventory['sessions'], proof).items())]

    def waiter(self):
        state = self.state()
        FakeReader.tables = [table(self.peer(self.baseline)), table(self.peer(self.inventory, state['inheritedMac']))]
        waiter = tr.TransitionReadiness(self.vm, 'direct')
        waiter.pin_baseline(self.baseline)
        return waiter

    def prove(self, value):
        return boundary_kernel(self.before, value['snapshot'], self.baseline,
                               value['inventory']['sessions'], value['inventory']['assignments'], allow_reconnect=True)

    def test_effective_identity_is_used_for_dut_peer_and_fresh_recheck_without_raw_rewrite(self):
        waiter = self.waiter(); reads = []
        def read(vm, label): reads.append(label); return self.state()
        result = waiter.wait(read, self.prove)
        self.assertEqual(reads, ['dut-0', 'dut-1'])
        self.assertTrue(waiter.report['ready']); self.assertEqual(self.clock.now, 0)
        self.assertEqual(result['inventory']['sessions'][-1]['mac'], '')
        for name in reads:
            saved = json.loads((waiter.out/(name+'-state.json')).read_text())
            self.assertEqual(saved['inventory']['sessions'][-1]['mac'], '')
            self.assertEqual(saved['inheritedMac']['current']['mac'], '52:54:00:50:00:03')

    def test_carrier_mac_change_on_fresh_recheck_fails_without_retry_or_repin(self):
        waiter = self.waiter(); calls = []
        def read(vm, label):
            calls.append(label)
            links = self.after['links'] if len(calls) == 1 else self.after['links'].replace(
                '52:54:00:50:00:03', '52:54:00:50:00:04')
            return self.state(links)
        with self.assertRaisesRegex(ValueError, 'carrier MAC/identity changed'): waiter.wait(read, self.prove)
        self.assertEqual(calls, ['dut-0', 'dut-1']); self.assertEqual(self.clock.sleeps, [])
        self.assertFalse(waiter.report['ready'])

    def test_effective_mac_read_is_charged_to_the_existing_phase_deadline(self):
        waiter = self.waiter()
        def read(vm, label): self.clock.now = 180; return self.state()
        with self.assertRaisesRegex(TimeoutError, 'DUT read exceeded readiness deadline'):
            waiter.wait(read, self.prove)
        self.assertEqual(self.clock.now, 180); self.assertFalse(waiter.report['ready'])

    def test_cleanup_context_reuses_effective_identity_and_strict_mapping_proof(self):
        waiter = self.waiter(); waiter.wait(lambda *args: self.state(), self.prove)
        cleanup = tr.TransitionReadiness(self.vm, 'cleanup', previous=waiter)
        pool = dict(id='rig_boundary', mode='multi', prefix='rxb', carrier='eth2', carrier_mode='direct', mac_mode='inherit',
                    username='rig', hasPassword=True, zone='bmwanpool', table_base=15000,
                    members=1, memberList=[dict(vlan=1, username='')])
        manual = dict(total=0, bindings=[], capped=False)
        def prove(value):
            return cleanup_pool_args(self.baseline, value['inventory']['sessions'], value['inventory']['assignments'],
                                     pool, manual, allow_reconnect=True)
        result = cleanup.wait(lambda *args: self.state(), prove, peer=False)
        self.assertTrue(cleanup.report['ready']); self.assertEqual(result['inventory']['sessions'][-1]['mac'], '')
        self.assertEqual(prove(result), dict(id='rig_boundary', guard='off', force=True))
        self.assertEqual(cleanup.expected, waiter.expected)


if __name__ == '__main__': unittest.main()
