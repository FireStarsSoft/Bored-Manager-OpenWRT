"""Serialized dispatch into the real staging entry; transport leaves are local.

These tests stop at the first staging read. They prove no guest/product oracle.
"""
import copy
import json
import pathlib
import tempfile
import types
import unittest

import host_underlay as host
import package_idle_upgrade as idle
import package_signed_negative as negative
import package_signed_staging as staging
from test_package_idle_upgrade import build
import test_package_signed_negative as negative_tests
from test_sampled_ubusd_queue import census


class FirstStagingRead(Exception):
    pass


class StagingPartDispatchTests(unittest.TestCase):
    def prepared(self, root, part):
        unused, request, unused_pin = negative_tests.SignedNegativeTests().loader(root)
        request['part'] = part
        path = root / 'request.json'
        path.write_text(json.dumps(request), encoding='utf-8')
        pin = host.read_file(path, 65536)[1]
        inputs = negative.load_inputs(pin['path'], pin['sha256'], host)
        self.assertEqual(inputs['request']['part'], part)
        self.assertEqual(len(inputs['pins']), 81)
        old = build(True)
        old['readinessContext']['contractRevision'] = 17
        old['report']['sha256'] = request['baselineBuildSha256']
        calls = []
        guest_census = census()
        session = types.SimpleNamespace(
            args=types.SimpleNamespace(before_revision=17, after_revision=17, wan=0, lan=0),
            old=old, new=copy.deepcopy(old), applied=False, armed=True, stage_ready=True,
            original=({}, {}), row={'inventoryComplete': True},
            vm=types.SimpleNamespace(hostname='bm-upgrade-acceptance', save=lambda: None))
        # These owner callbacks normally perform remote reads. Their returned
        # census is still decoded and checked by the real negative path.
        session.ready = lambda *args, **kwargs: calls.append(('ready', args))
        def correspondence(label, wanted, value):
            self.assertIs(wanted, old)
            self.assertEqual(value, guest_census)
            calls.append(('correspondence', label))
        session.correspondence = correspondence
        mirror = types.SimpleNamespace(set_files=lambda files: calls.append(('mirror', sorted(files))))
        known = {'rows': {'controlled-original': {'sha256': 'c' * 64}}}
        ledger = types.SimpleNamespace(session=session, idle=idle, inputs=inputs,
            nonce=request['nonce'], boot=guest_census['bootId'], mirror=mirror,
            known=known, baseline=copy.deepcopy(known), key_created=True, url_changed=True,
            pending_child=None, uncertain=False, journal=[])
        ledger.read = lambda label: copy.deepcopy(known)
        def command(label, argv, *args, **kwargs):
            calls.append(('command', label, argv))
            if label == 'staging-initial':
                self.assertEqual(argv, ['/usr/bin/ucode', '--', '-'])
                self.assertTrue(args[0])
                raise FirstStagingRead(label)
            if label.endswith('-guard'):
                return json.dumps(dict(schema=1, complete=True, census=known,
                    guard={'armed': False}, guardRecord=None, guardService={}, guardTimers=[])).encode()
            if label.endswith('-payload'):
                return json.dumps(guest_census).encode()
            if argv[:3] == ['/bin/ubus', 'call', 'bm.agent']:
                name = label.removeprefix('negative-')
                method, marker = next((method, marker) for case, method, marker in negative.CASES if case == name)
                self.assertEqual(argv[3:], [method, '{}'])
                return json.dumps({'ok': False, 'reason': marker}).encode()
            self.fail('unexpected transport: ' + label)
        ledger.command = command
        return session, inputs, ledger, calls

    def dispatch(self, part):
        with tempfile.TemporaryDirectory() as temp:
            session, inputs, ledger, calls = self.prepared(pathlib.Path(temp), part)
            with negative_tests.fresh_dispatch_cpu(), self.assertRaises(FirstStagingRead):
                negative.run_part(session, idle, inputs, ledger)
            self.assertIn('signedStaging', session.row)
            self.assertIs(ledger.staging_handle.session, session)
            self.assertIs(ledger.staging_handle.inputs, inputs)
            self.assertFalse(session.row['signedStaging']['negative'])
            expected = [name for name in negative.PARTS[part] if name != 'staging-refusal']
            self.assertEqual([row['id'] for row in session.row['signedNegatives']['executed']], expected)
            self.assertEqual(len(session.row['signedCpuAdmission']), len(expected) + 1)
            self.assertTrue(all(row['admitted'] for row in session.row['signedCpuAdmission']))
            self.assertTrue(all(row['usedSeconds'] == 0.0 and row['normalUndoReserveSeconds'] == 15
                and row['hardSeconds'] <= 75 for row in session.row['signedCpuAdmission']))
            self.assertEqual([row[1] for row in calls if row[0] == 'command'][-1], 'staging-initial')

    def test_serialized_staging_only_dispatch_reaches_real_staging_transport(self):
        self.dispatch('staging-only')

    def test_serialized_last4_staging_dispatch_reaches_real_staging_transport(self):
        self.dispatch('last4-staging')

    def test_unrelated_parts_and_every_prepared_owner_guard_refuse_before_staging_io(self):
        for part in sorted(set(negative.PARTS) - negative.STAGING_PARTS):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as temp:
                session, inputs, ledger, calls = self.prepared(pathlib.Path(temp), part)
                with self.assertRaisesRegex(ValueError, 'same prepared current17 negative owner/ledger'):
                    staging.run_staging(session, idle, inputs, ledger, ledger.mirror)
                self.assertEqual(calls, [])
                self.assertNotIn('signedStaging', session.row)
        changes = {
            'session': lambda ledger: setattr(ledger, 'session', object()),
            'idle': lambda ledger: setattr(ledger, 'idle', object()),
            'inputs': lambda ledger: setattr(ledger, 'inputs', copy.deepcopy(ledger.inputs)),
            'nonce': lambda ledger: setattr(ledger, 'nonce', 'f' * 32),
            'key': lambda ledger: setattr(ledger, 'key_created', False),
            'url': lambda ledger: setattr(ledger, 'url_changed', False),
            'pending': lambda ledger: setattr(ledger, 'pending_child', object()),
            'uncertain': lambda ledger: setattr(ledger, 'uncertain', True),
        }
        for name, change in changes.items():
            with self.subTest(guard=name), tempfile.TemporaryDirectory() as temp:
                session, inputs, ledger, calls = self.prepared(pathlib.Path(temp), 'staging-only')
                change(ledger)
                with self.assertRaisesRegex(ValueError, 'same prepared current17 negative owner/ledger'):
                    staging.run_staging(session, idle, inputs, ledger, ledger.mirror)
                self.assertEqual(calls, [])
        with tempfile.TemporaryDirectory() as temp:
            session, inputs, ledger, calls = self.prepared(pathlib.Path(temp), 'staging-only')
            with self.assertRaisesRegex(ValueError, 'same prepared current17 negative owner/ledger'):
                staging.run_staging(session, idle, inputs, ledger, object())
            self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
