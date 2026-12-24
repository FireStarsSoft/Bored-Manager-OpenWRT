import copy
import json
import pathlib
import runpy
import shlex
import subprocess
import tempfile
import unittest
from unittest import mock

from reconnect_proof import mappings
from test_network_window import workload

WINDOW = runpy.run_path(str(pathlib.Path(__file__).parent/'reconnect-window.py'))


class Clock:
    def __init__(self): self.now = 0
    def monotonic(self): return self.now
    def sleep(self, seconds): self.now += seconds


class InventoryVM:
    def __init__(self, out, inventories, clock, rpc_seconds=0):
        self.out, self.inventories, self.clock = pathlib.Path(out), inventories, clock
        self.rpc_seconds, self.attempt = rpc_seconds, -1
        self.calls, self.checks = [], []
        self.adjust = lambda field, offset, page: page
        self.infos = {
            'bm.agent': dict(interfaces=dict(complete=True), backend='ucode',
                             native=dict(rulesSafe=True, compatible=True, autoQualified=False), guard=dict(armed=False)),
            'bm.pppoe': dict(read=True, complete=True),
            'bm.wanbind': dict(read=True, complete=True, instances=[dict(id='rig_clients', bound=1000, waiting=0)])}

    def check(self, name, passed):
        self.checks.append((name, passed))
        if not passed: raise RuntimeError(name)

    def run(self, label, command, **kwargs):
        self.calls.append((label, kwargs['timeout']))
        self.clock.now += min(self.rpc_seconds, kwargs['timeout'])
        words = shlex.split(command)
        self.assert_command(words)
        obj, method, query = words[4], words[5], json.loads(words[6])
        if method == 'info':
            body = self.infos[obj]
        else:
            offset = query['offset']
            if method == 'sessions' and offset == 0: self.attempt += 1
            rows = self.inventories[min(self.attempt, len(self.inventories)-1)][method]
            body = dict(total=len(rows), offset=offset, limit=500, capped=offset+500 < len(rows),
                        read=True, complete=True, **{method: rows[offset:offset+500],
                        'filtered' if method == 'sessions' else 'filteredCount': len(rows)})
            body = self.adjust(method, offset, body)
        return subprocess.CompletedProcess(command, 0, json.dumps(body).encode(), b'')

    @staticmethod
    def assert_command(words):
        if len(words) != 7 or words[:4] != ['ubus', '-t', '10', 'call']:
            raise AssertionError('unexpected command: '+str(words))


class ReconnectReadinessTests(unittest.TestCase):
    def setUp(self):
        self.inventory = workload(wan=500, lan=1000)[1]
        self.clock = Clock()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.time_patches = [mock.patch.object(WINDOW['time'], 'monotonic', self.clock.monotonic),
                             mock.patch.object(WINDOW['time'], 'sleep', self.clock.sleep)]
        for patch in self.time_patches:
            patch.start(); self.addCleanup(patch.stop)

    def vm(self, *inventories, rpc_seconds=0):
        return InventoryVM(self.directory.name, inventories, self.clock, rpc_seconds)

    def ready(self, vm, baseline=None):
        return WINDOW['ready_inventory'](vm, 'cycle-1', 500, 1000, baseline)

    def pending(self, status='error'):
        pending = copy.deepcopy(self.inventory)
        for row in pending['assignments']:
            if row['wan'] == 'r5101': row['wanStatus'] = status
        self.assertEqual(sum(row['wanStatus'] == status for row in pending['assignments']), 2)
        return pending

    def test_full_inventory_retries_known_status_and_preserves_pending_evidence(self):
        for status in ['error', 'warning', 'dialing']:
            with self.subTest(status=status):
                pending = self.pending(status)
                original = copy.deepcopy(pending)
                vm = self.vm(pending, self.inventory)
                result = self.ready(vm, self.inventory)
                self.assertEqual(result, self.inventory)
                self.assertEqual(pending, original)
                self.assertEqual(json.loads((vm.out/'cycle-1-0-inventory.json').read_text()), original)
                self.assertEqual(json.loads((vm.out/'cycle-1-inventory.json').read_text()), self.inventory)
                self.assertEqual(vm.attempt, 1)
                with self.assertRaises(ValueError): mappings(pending)
                self.assertEqual(mappings(result), mappings(self.inventory))

    def test_one_inventory_supplies_the_accepted_baseline_without_a_second_read(self):
        vm = self.vm(self.inventory)
        self.assertEqual(self.ready(vm), self.inventory)
        pages = [label for label, _ in vm.calls if '-sessions-' in label or '-assignments-' in label]
        self.assertEqual(pages, ['cycle-1-0-sessions-0', 'cycle-1-0-assignments-0', 'cycle-1-0-assignments-500'])

    def test_pending_cannot_hide_corrupt_rows_in_either_page(self):
        changes = {
            'wrong WAN IP': lambda inv: inv['assignments'][-1].update(wanIp='10.64.99.99'),
            'wrong table': lambda inv: inv['assignments'][-1].update(table=999),
            'unknown WAN': lambda inv: inv['assignments'][-1].update(wan='foreign'),
            'duplicate client IP': lambda inv: inv['assignments'][-1].update(ip=inv['assignments'][0]['ip']),
            'duplicate client MAC': lambda inv: inv['assignments'][-1].update(mac=inv['assignments'][0]['mac']),
            'duplicate priority': lambda inv: inv['assignments'][-1].update(pref=inv['assignments'][0]['pref']),
            'duplicate session': lambda inv: inv['sessions'].__setitem__(-1, inv['sessions'][0]),
            'unknown status': lambda inv: inv['assignments'][-1].update(wanStatus='unknown'),
            'disabled session': lambda inv: inv['sessions'][-1].update(autostart=False),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                pending = self.pending(); change(pending)
                vm = self.vm(pending, self.inventory)
                with self.assertRaises(ValueError): self.ready(vm, self.inventory)
                self.assertEqual(vm.attempt, 0)
                self.assertFalse((vm.out/'cycle-1-1-inventory.json').exists())

    def test_changed_mapping_is_terminal_even_with_a_known_pending_status(self):
        pending = self.pending()
        other = pending['sessions'][1]
        pending['assignments'][0].update(wan=other['section'], wanIp=other['ip'], table=other['table'])
        vm = self.vm(pending, self.inventory)
        with self.assertRaisesRegex(ValueError, 'client identities/WANs/tables changed'):
            self.ready(vm, self.inventory)
        self.assertEqual(vm.attempt, 0)

    def test_page_metadata_and_json_errors_are_terminal(self):
        for change in [lambda page: {**page, 'total': 999}, lambda page: {**page, 'assignments': []},
                       lambda page: {**page, 'capped': True}, lambda page: None]:
            with self.subTest(change=change):
                vm = self.vm(self.pending(), self.inventory)
                vm.adjust = lambda field, offset, page: change(page) if field == 'assignments' and offset == 500 else page
                with self.assertRaises((ValueError, RuntimeError)): self.ready(vm)
                self.assertEqual(vm.attempt, 0)
        vm = self.vm(self.inventory)
        vm.run = lambda *args, **kwargs: subprocess.CompletedProcess('ubus', 0, b'{bad', b'')
        with self.assertRaises(json.JSONDecodeError): self.ready(vm)

    def test_deadline_includes_all_rpc_pages_and_sleep_and_never_accepts_pending(self):
        vm = self.vm(self.pending(), rpc_seconds=1)
        with self.assertRaisesRegex(RuntimeError, 'within 180 seconds'): self.ready(vm)
        self.assertEqual(self.clock.now, 180)
        self.assertTrue(all(0 < timeout <= 20 for _, timeout in vm.calls))
        self.assertFalse((vm.out/'cycle-1-inventory.json').exists())

    def test_fully_ready_rows_arriving_at_the_deadline_are_not_accepted(self):
        vm = self.vm(self.inventory, rpc_seconds=30)
        # Six RPCs use 120 seconds; processing the last response uses 60 more.
        original = vm.run
        def run(*args, **kwargs):
            result = original(*args, **kwargs)
            if len(vm.calls) == 6: self.clock.now += 60
            return result
        vm.run = run
        with self.assertRaisesRegex(RuntimeError, 'within 180 seconds'): self.ready(vm)
        self.assertFalse((vm.out/'cycle-1-inventory.json').exists())

    def test_guard_mismatch_is_terminal_and_unread_info_waits_within_budget(self):
        vm = self.vm(self.inventory); vm.infos['bm.agent']['guard']['armed'] = True
        with self.assertRaisesRegex(RuntimeError, 'compatible ucode without guard'): self.ready(vm)
        self.assertEqual(vm.attempt, -1)
        vm = self.vm(self.inventory)
        vm.run = lambda *args, **kwargs: subprocess.CompletedProcess('ubus', 249, b'', b'timed out')
        with self.assertRaisesRegex(RuntimeError, 'within 180 seconds'): self.ready(vm)
        self.assertEqual(self.clock.now, 180)


if __name__ == '__main__': unittest.main()
