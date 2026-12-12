"""Real local I/O/CPU contracts; guest and normal-undo leaves are controlled."""
import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import package_signed_negative as negative
from lab_session import LabSession
import test_package_signed_negative as fixtures


class RemainingPartTests(unittest.TestCase):
    def test_remaining_parts_are_exact_disjoint_missing_oracles(self):
        selected = [name for part in ('remaining-first2', 'remaining-validation4', 'staging-only')
                    for name in negative.PARTS[part]]
        self.assertEqual(selected, ['manifest-tamper', 'artifact-hash', 'missing-artifact',
            'schema', 'min-agent', 'architecture', 'staging-refusal'])
        self.assertFalse(set(selected) & {'same-version', 'missing-signature', 'untrusted-key'})
        self.assertEqual(negative.STAGING_PARTS, {'last4-staging', 'staging-only'})

    def test_architecture_only_is_single_fixed_oracle_and_old_parts_are_unchanged(self):
        self.assertEqual(negative.PARTS['architecture-only'], ('architecture',))
        self.assertEqual({k: v for k, v in negative.PARTS.items() if k != 'architecture-only'}, {
            'first5': ('same-version', 'missing-signature', 'untrusted-key', 'manifest-tamper', 'artifact-hash'),
            'last4-staging': ('missing-artifact', 'schema', 'min-agent', 'architecture', 'staging-refusal'),
            'remaining-first2': ('manifest-tamper', 'artifact-hash'),
            'remaining-validation4': ('missing-artifact', 'schema', 'min-agent', 'architecture'),
            'staging-only': ('staging-refusal',)})
        self.assertNotIn('architecture-only', negative.STAGING_PARTS)

    def test_architecture_only_pins_each_consumed_path_without_replaying_other_catalogs(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader, request, pin = fixtures.SignedNegativeTests().loader(pathlib.Path(tmp))
            value = negative.load_inputs(pin['path'], pin['sha256'], reader)
            value['request']['part'] = 'architecture-only'
            expected = value['controlPins'] + value['casePins']['positive'] + value['casePins']['architecture']
            self.assertEqual(negative.consumed_catalog_pins(value), expected)
            selected_paths = {p['path'] for p in expected}
            for name in negative.PARTS['remaining-validation4'][:3]:
                only_other = {p['path'] for p in value['casePins'][name]} - selected_paths
                self.assertTrue(only_other, name)
                self.assertFalse(only_other & {p['path'] for p in negative.consumed_catalog_pins(value)})

    def test_selected_physical_dependencies_include_initial_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader, request, pin = fixtures.SignedNegativeTests().loader(pathlib.Path(tmp))
            value = negative.load_inputs(pin['path'], pin['sha256'], reader)
            value['request']['part'] = 'remaining-first2'
            actual = negative.consumed_catalog_pins(value)
            expected = value['controlPins'] + sum((value['casePins'][name]
                for name in ('positive', 'manifest-tamper', 'artifact-hash')), [])
            self.assertEqual(actual, expected)
            self.assertLess(len(actual), len(value['pins']))
            value['request']['part'] = 'staging-only'
            self.assertEqual(negative.consumed_catalog_pins(value),
                value['controlPins'] + value['casePins']['positive'])


class CompactEvidenceTests(unittest.TestCase):
    def test_real_writer_keeps_every_field_and_value_and_atomic_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm = object.__new__(LabSession)
            vm.out = pathlib.Path(tmp)
            vm.report = {'complete': False, 'unicode': 'Dữ liệu chưa đọc', 'null': None,
                'ledger': [{'closed': True, 'opening': {'rows': {str(i): {'sha256': 'a' * 64,
                    'identity': {'inode': i, 'uid': 0}} for i in range(300)}}}] * 5}
            vm.compact_result = False
            vm.save()
            pretty = (vm.out / 'result.json').read_bytes()
            vm.compact_result = True
            vm.save()
            compact = (vm.out / 'result.json').read_bytes()
            self.assertEqual(json.loads(pretty), vm.report)
            self.assertEqual(json.loads(compact), vm.report)
            self.assertLess(len(compact), len(pretty))
            self.assertFalse((vm.out / 'result.tmp').exists())
            vm.report['invalid'] = float('nan')
            with self.assertRaises(ValueError):
                vm.save()


@unittest.skipUnless(os.name == 'posix', 'real POSIX path/native and CPU contracts')
class NativeDependencyAndReserveTests(unittest.TestCase):
    def owner(self, root):
        import host_underlay as host
        import package_idle_upgrade as idle
        _, request, pin = fixtures.SignedNegativeTests().loader(root)
        request['part'] = 'remaining-first2'
        (root / 'request.json').write_text(json.dumps(request))
        pin = host.read_file(root / 'request.json')[1]
        inputs = negative.load_inputs(pin['path'], pin['sha256'], types.SimpleNamespace(read_file=host.read_file))
        class Base:
            def __init__(self, vm):
                self.vm, self.inputs, self.row = vm, [], {}
            def close(self):
                self.vm.events.append('normal-owner-close')
                self.row['cleanupComplete'] = True
        api = types.SimpleNamespace(IdleSession=Base, file_read_batch=host.file_read_batch)
        vm = types.SimpleNamespace(save=lambda: None, events=[])
        owner = negative.session_type(api)(vm, negative_inputs=inputs)
        owner.check_inputs = types.SimpleNamespace(closed=True, uncertain=False, pending_child=False,
            url_changed=False, key_created=False, baseline=None, known=None, journal=[],
            close_mirror=lambda: vm.events.append('mirror-close'))
        owner.profile = vm.profile = {'fixed': True}
        owner.lease = 3
        owner.sources, owner.host, owner.qemu, owner.tools = {}, {}, {}, []
        manifest = root / 'manifest.json'
        manifest.write_text('{}')
        owner.manifest_pin = host.read_file(manifest)[1]
        owner.manifest = {}
        owner.console_pin = owner.backup_pin = owner.payload_backup_pin = None
        vm.ownership = lambda: None
        return owner, inputs, idle

    def real_guard(self, owner, idle):
        # Only host/QEMU fixture planes are controlled. The production guard,
        # every selected path's body/native reader and ancestor closing are real.
        with patch.object(idle, 'verify_target_lock'), patch.object(idle, 'source_hashes', return_value={}), \
                patch.object(idle, 'host_identity', return_value={}), \
                patch.object(idle, 'qemu_epoch', return_value={}), patch.object(idle, 'tool_pins', return_value=[]):
            idle.IdleSession.guard(owner)

    def test_real_guard_rejects_one_changed_duplicate_alias_with_twin_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            owner, inputs, idle = self.owner(pathlib.Path(tmp))
            left = next(p for p in inputs['casePins']['manifest-tamper'] if p['path'].endswith('bm-agent-3.0.1-r1.apk'))
            right = next(p for p in inputs['casePins']['artifact-hash'] if p['path'].endswith('bm-agent-3.0.1-r1.apk'))
            self.assertEqual(left['sha256'], right['sha256'])
            self.assertNotEqual(left['path'], right['path'])
            self.real_guard(owner, idle)
            pathlib.Path(left['path']).write_bytes(b'changed-only-one-alias')
            self.assertEqual(pathlib.Path(right['path']).read_bytes(), b'bm-agent')
            with self.assertRaises(ValueError):
                self.real_guard(owner, idle)

    def test_unused_catalog_drift_fails_after_normal_undo_not_instead_of_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            owner, inputs, idle = self.owner(pathlib.Path(tmp))
            unused = next(p for p in inputs['casePins']['same-version'] if p['path'].endswith('bm-agent-3.0.1-r1.apk'))
            pathlib.Path(unused['path']).write_bytes(b'changed-unused-catalog-leaf')
            self.real_guard(owner, idle)
            with self.assertRaisesRegex(ValueError, 'full catalog native/body closing'):
                owner.close()
            self.assertTrue(owner.row['cleanupComplete'])
            self.assertEqual(owner.vm.events, ['mirror-close', 'normal-owner-close'])

    def test_real_cpu_reserve_refuses_at_known_boundary_then_runs_owner_close(self):
        root = str(pathlib.Path(__file__).parent)
        code = r'''
import json, pathlib, resource, sys, time, types
sys.path.insert(0, sys.argv[1])
import package_signed_negative as negative
from test_package_signed_negative import NegativeOwnerIntegrationTests
resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
owner, ledger, events = NegativeOwnerIntegrationTests().owner()
owner.vm = types.SimpleNamespace(save=lambda: None)
while time.process_time() < 3.1:
    sum(range(10000))
try:
    negative.cpu_checkpoint(owner, 'real-low-headroom-before-next-case', 2)
except ValueError as error:
    assert 'CPU reserve insufficient' in str(error)
else:
    raise AssertionError('exhausted business reserve was admitted')
assert not ledger.pending_child and not ledger.uncertain
owner.close()
assert owner.row['cleanupComplete'] is True
assert events == ['mirror-close', 'base-close', 'base-disarm', 'base-unlink']
assert resource.getrlimit(resource.RLIMIT_CPU) == (20, 20)
print(json.dumps(dict(complete=True, actualCpuSeconds=time.process_time(), hardLimitUnchanged=20,
    normalOwnerCloseExecuted=True, guestPlanes='controlled local leaves; no VM qualification',
    admission=owner.row['signedCpuAdmission'])))
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', code, root],
            capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads(result.stdout)
        self.assertTrue(value['normalOwnerCloseExecuted'])
        self.assertFalse(value['admission'][0]['admitted'])
        self.assertGreaterEqual(value['actualCpuSeconds'], 3.1)


if __name__ == '__main__':
    unittest.main()
