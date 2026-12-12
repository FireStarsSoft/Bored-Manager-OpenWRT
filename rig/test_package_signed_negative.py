"""Controlled HOST tests; no cryptographic, native or VM qualification."""
import base64
import copy
import hashlib
import json
import pathlib
import tempfile
import types
import unittest
import runpy
import sys
import contextlib
import io
import socket
import time
from unittest.mock import patch

import package_signed_negative as negative


@contextlib.contextmanager
def fresh_dispatch_cpu():
    """Logical transport fixtures start at zero CPU; reserve tests use real usage."""
    with patch('resource.getrusage', return_value=types.SimpleNamespace(ru_utime=0.0, ru_stime=0.0)):
        yield


def encoded(value):
    return (json.dumps(value, separators=(',', ':')) + '\n').encode()


def packet(length, key_id=negative.TRUSTED_KEY_ID, kind=b'Ed'):
    return b'untrusted comment: fixture\n' + base64.b64encode(kind + bytes.fromhex(key_id) + b'x' * (length - 10)) + b'\n'


def fixture():
    files = {'owner-probe': b'x' * 32, 'bm-packages.json.sig': packet(74)}
    rows = []
    for name in sorted(negative.PORTABLE):
        filename = name + '-3.0.1-r1.apk'
        files[filename] = name.encode()
        rows.append(dict(name=name, version='3.0.1', file=filename, size=len(files[filename]),
            sha256=hashlib.sha256(files[filename]).hexdigest(), configSchema=3, arch='all'))
    manifest = dict(manifestSchema=2, apiVersion=4, release='3.0.1', minAgentVersion='3.0.0', packages=rows)
    files['bm-packages.json'] = encoded(manifest)
    cases = {'positive': copy.deepcopy(files)}
    for name, method, marker in negative.CASES:
        altered = copy.deepcopy(manifest)
        current = copy.deepcopy(files)
        if name == 'same-version':
            altered['release'] = '3.0.0'
        elif name == 'schema':
            for row in altered['packages']:
                row['configSchema'] = 2
        elif name == 'min-agent':
            altered['minAgentVersion'] = '99.0.0'
        elif name == 'architecture':
            for row in altered['packages']:
                row['arch'] = 'd293_incompatible_arch'
        elif name == 'artifact-hash':
            next(row for row in altered['packages'] if row['name'] == 'bm-agent')['sha256'] = '0' * 64
        current['bm-packages.json'] = encoded(altered)
        if name == 'missing-signature':
            del current['bm-packages.json.sig']
        elif name == 'missing-artifact':
            del current['bm-agent-3.0.1-r1.apk']
        elif name == 'untrusted-key':
            current['bm-packages.json.sig'] = packet(74, negative.UNTRUSTED_KEY_ID)
        elif name == 'manifest-tamper':
            current['bm-packages.json'] += b' '
        cases[name] = current
    return cases


class Reader:
    """Controlled file reader: native production reader tested separately."""
    def read_file(self, path, cap):
        body = pathlib.Path(path).read_bytes()
        if len(body) > cap:
            raise ValueError('controlled reader cap')
        return body, dict(path=str(path), bytes=len(body), sha256=hashlib.sha256(body).hexdigest())


class SignedNegativeTests(unittest.TestCase):
    def loader(self, root):
        reader = Reader()
        def put(path, body):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            return reader.read_file(path, 32 << 20)[1]
        cases = fixture()
        catalog = dict(schema=1, publicKey=put(root / 'public.pub', packet(42)), usign='unexecuted', providerPins=[])
        rows = []
        for index, (name, files) in enumerate(cases.items()):
            method, marker = ('update_check', '') if name == 'positive' else next((m, r) for n, m, r in negative.CASES if n == name)
            rows.append(dict(name=name, method=method, reasonMarker=marker, arguments={},
                files={f: put(root / name / f, b) for f, b in files.items()}))
        catalog.update(positive=rows[0], negatives=rows[1:])
        request = dict(schema=1, nonce='a' * 32, part='first5', expectedKeyId=negative.TRUSTED_KEY_ID,
            assets=put(root / 'assets.json', encoded(catalog)), baselineBuildSha256='b' * 64)
        pin = put(root / 'request.json', encoded(request))
        return reader, request, pin

    def test_real_loader_controlled_reader_complete78(self):
        with tempfile.TemporaryDirectory() as temp:
            reader, request, pin = self.loader(pathlib.Path(temp))
            value = negative.load_inputs(pin['path'], pin['sha256'], reader)
            self.assertEqual(len(value['pins']), 81)
            self.assertEqual(sum(map(len, value['cases'].values())), 78)
            self.assertEqual(value['request'], request)

    def test_changed_asset_is_not_accepted_by_catalog_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            reader, request, pin = self.loader(root)
            (root / 'schema' / 'bm-packages.json').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'sealed input body'):
                negative.load_inputs(pin['path'], pin['sha256'], reader)

    def test_unknown_request_field_and_wrong_request_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            reader, request, pin = self.loader(pathlib.Path(temp))
            with self.assertRaisesRegex(ValueError, 'request body pin'):
                negative.load_inputs(pin['path'], '0' * 64, reader)
            request['privateKey'] = 'forbidden'
            pathlib.Path(pin['path']).write_bytes(encoded(request))
            changed = reader.read_file(pin['path'], 65536)[1]
            with self.assertRaisesRegex(ValueError, 'exact negative-only request'):
                negative.load_inputs(changed['path'], changed['sha256'], reader)

    def test_secret_packet_and_duplicate_json_refused(self):
        with self.assertRaisesRegex(ValueError, 'public packet'):
            negative.signed.public_packet(packet(104), 42, negative.TRUSTED_KEY_ID)
        with self.assertRaisesRegex(ValueError, 'duplicate JSON'):
            negative.signed.decode(b'{"schema":1,"schema":1}')

    def test_intended_faults_and_missing_members_only(self):
        cases = fixture()
        negative.validate_cases(cases)
        cases['missing-artifact']['bm-agent-3.0.1-r1.apk'] = b'pretend missing'
        with self.assertRaisesRegex(ValueError, 'exact fault file membership'):
            negative.validate_cases(cases)

    def test_wrong_fault_or_positive_body_refused(self):
        cases = fixture()
        cases['schema']['bm-packages.json'] = cases['positive']['bm-packages.json']
        with self.assertRaisesRegex(ValueError, 'only intended manifest fault schema'):
            negative.validate_cases(cases)
        cases = fixture()
        cases['positive']['bm-agent-3.0.1-r1.apk'] = b'changed'
        with self.assertRaises(ValueError):
            negative.validate_cases(cases)

    def oracle(self, name, reply=None, drift=False, command_error=False, guard_before=None, guard_after=None):
        saved = []
        session = types.SimpleNamespace(vm=types.SimpleNamespace(hostname='bm-upgrade-acceptance', save=lambda: saved.append(1)),
            old={}, row={'signedNegatives': {'executed': []}}, ready=lambda *a, **k: None,
            correspondence=lambda *a: None)
        idle = types.SimpleNamespace(CENSUS='native census', UBUSD_SHA256='c' * 64, census_value=lambda *a: {'payload': True})
        current = {'rows': {'original': {'native': 'immutable'}}}
        reads = [copy.deepcopy(current), copy.deepcopy(current)]
        if drift:
            reads[1]['rows']['original']['native'] = 'changed'
        ledger = types.SimpleNamespace(pending_child=False, uncertain=False, key_created=True, url_changed=True,
            known=current, nonce='a' * 32, boot='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
            mirror=types.SimpleNamespace(set_files=lambda files: None), read=lambda label: reads.pop(0))
        argv = []
        marker = next(r for n, m, r in negative.CASES if n == name)
        def command(label, args, *unused, **kwargs):
            argv.append(args)
            if label.endswith('-guard'):
                guard = dict(schema=1, complete=True, census=copy.deepcopy(current), guard=dict(armed=False),
                    guardRecord=None, guardService={}, guardTimers=[])
                guard.update(guard_before or {} if '-before-guard' in label else guard_after or {})
                return encoded(guard)
            if args[0] == '/bin/ubus':
                ledger.pending_child = True
                if command_error:
                    raise RuntimeError('unknown remote closure')
                ledger.pending_child = False
                return encoded(reply if reply is not None else dict(ok=False, reason=marker))
            return b'controlled payload'
        ledger.command = command
        return session, idle, ledger, dict(cases=fixture()), argv

    def test_all_nine_fixed_rpc_oracles_preserve_empty_args(self):
        for name, method, marker in negative.CASES:
            with self.subTest(case=name):
                session, idle, ledger, inputs, argv = self.oracle(name)
                proof = negative.product_negative(session, idle, ledger, inputs, name)
                self.assertTrue(proof['negative'])
                self.assertEqual(next(a for a in argv if a[0] == '/bin/ubus'),
                    ['/bin/ubus', 'call', 'bm.agent', method, '{}'])
                self.assertFalse(ledger.uncertain)
                self.assertEqual(proof['opening'], proof['closing'])

    def test_wrong_reason_or_success_is_not_intended_refusal(self):
        for reply in (dict(ok=True, reason='already at 3.0.0'), dict(ok=False, reason='feed unavailable')):
            with self.subTest(reply=reply):
                session, idle, ledger, inputs, argv = self.oracle('same-version', reply=reply)
                with self.assertRaisesRegex(ValueError, 'actual intended refusal'):
                    negative.product_negative(session, idle, ledger, inputs, 'same-version')
                self.assertTrue(ledger.uncertain)
                self.assertEqual(session.row['signedNegatives']['executed'], [])

    def test_unexpected_native_write_keeps_ledger_uncertain(self):
        session, idle, ledger, inputs, argv = self.oracle('schema', drift=True)
        with self.assertRaisesRegex(ValueError, 'full native'):
            negative.product_negative(session, idle, ledger, inputs, 'schema')
        self.assertTrue(ledger.uncertain)
        self.assertEqual(session.row['signedNegatives']['executed'], [])

    def test_unknown_child_is_not_cleared_or_dispatched_again(self):
        session, idle, ledger, inputs, argv = self.oracle('schema', command_error=True)
        with self.assertRaisesRegex(RuntimeError, 'unknown remote'):
            negative.product_negative(session, idle, ledger, inputs, 'schema')
        self.assertTrue(ledger.pending_child)
        self.assertTrue(ledger.uncertain)
        count = len(argv)
        with self.assertRaisesRegex(ValueError, 'known completed input setup'):
            negative.product_negative(session, idle, ledger, inputs, 'schema')
        self.assertEqual(len(argv), count)

    def test_current16_baseline_refused_before_rpc(self):
        session, idle, ledger, inputs, argv = self.oracle('schema')
        inputs['request'] = dict(baselineBuildSha256='b' * 64)
        session.args = types.SimpleNamespace(before_revision=16, after_revision=16, wan=0, lan=0)
        with self.assertRaisesRegex(ValueError, 'current17'):
            negative.validate_baseline(session, idle, inputs)
        self.assertEqual(argv, [])

    def test_unqualified_adapter_refused_before_commands(self):
        session, idle, ledger, inputs, argv = self.oracle('schema')
        session.args = types.SimpleNamespace(before_revision=17, after_revision=17, wan=0, lan=0)
        session.old = dict(report={'sha256': 'b' * 64}, packages={'six': 'unchanged'}, nativePresent=True)
        session.new = copy.deepcopy(session.old)
        session.row['inventoryComplete'] = True
        session.applied = False
        session.armed = session.stage_ready = True
        session.original = ('controlled baseline',)
        idle.NAMES = {'six'}
        idle.readiness_context = lambda *a: None
        inputs['request'] = dict(part='last4-staging', baselineBuildSha256='b' * 64)
        with self.assertRaisesRegex(ValueError, 'only source-bound staging adapter'):
            negative.run_part(session, idle, inputs, ledger, staging=object())
        self.assertEqual(argv, [])

    def input_inverse(self, fail=False):
        nonce = 'a' * 32
        key = '/usr/share/bm/keys/trial-' + nonce + '.pub'
        hold = '/etc/bm/signature-check-' + nonce
        baseline = dict(rows={'/etc/config/bm_agent': {'sha256': 'original'},
            '/usr/share/bm/keys': {'names': ['original.pub']}, hold: {'absent': True}})
        known = copy.deepcopy(baseline)
        known['rows']['/etc/config/bm_agent'] = {'sha256': 'temporary URL'}
        known['rows']['/usr/share/bm/keys']['names'].append(key.rsplit('/', 1)[1])
        known['rows'][key] = {'sha256': 'owned public key'}
        known['rows'][hold] = {'names': ['guard'], 'native': 'same owned hold'}
        known['rows'][hold + '/guard'] = {'native': 'held exact guard'}
        ledger = types.SimpleNamespace(baseline=baseline, known=known, nonce=nonce, key=key,
            pending_child=False, uncertain=False, url_changed=True, key_created=True,
            closed=False, journal=[])
        def operation(kind, **fields):
            ledger.journal.append(dict(operation=kind, fields=copy.deepcopy(fields)))
            ledger.uncertain = True
            if fail:
                raise RuntimeError('CAS acknowledgement unknown')
            ledger.known = copy.deepcopy(fields['final'])
            ledger.uncertain = False
        ledger.operation = operation
        ledger.read = lambda label: copy.deepcopy(ledger.known)
        return ledger, hold

    def test_input_inverse_preserves_hold_and_original_baseline(self):
        ledger, hold = self.input_inverse()
        baseline = copy.deepcopy(ledger.baseline)
        held = copy.deepcopy({p: r for p, r in ledger.known['rows'].items() if p.startswith(hold)})
        result = negative.restore_owned_inputs_preserving(ledger)
        self.assertTrue(result['inputsRestored'])
        self.assertFalse(result['fullBaselineRestored'])
        self.assertFalse(ledger.closed)
        self.assertEqual(ledger.baseline, baseline)
        self.assertEqual({p: r for p, r in ledger.known['rows'].items() if p.startswith(hold)}, held)
        self.assertEqual([r['operation'] for r in ledger.journal], ['restore-url', 'restore'])
        self.assertEqual(ledger.journal[1]['fields']['removeFiles'], [ledger.key])
        self.assertFalse(ledger.url_changed or ledger.key_created)

    def test_input_inverse_ambiguous_write_retains_flags_and_blocks_next_inverse(self):
        ledger, hold = self.input_inverse(fail=True)
        with self.assertRaisesRegex(RuntimeError, 'acknowledgement unknown'):
            negative.restore_owned_inputs_preserving(ledger)
        self.assertTrue(ledger.url_changed and ledger.key_created and ledger.uncertain)
        count = len(ledger.journal)
        with self.assertRaisesRegex(ValueError, 'known child and CAS outcome'):
            negative.restore_owned_inputs_preserving(ledger)
        self.assertEqual(len(ledger.journal), count)

    def test_present_signature_all_roles_reject_secret_truncation_type_encoding_and_id(self):
        for name in fixture():
            if name == 'missing-signature':
                continue
            role = negative.UNTRUSTED_KEY_ID if name == 'untrusted-key' else negative.TRUSTED_KEY_ID
            bad = [packet(104, role), packet(74, role)[:-8], packet(74, role, kind=b'Sd'),
                packet(74, role).replace(b'\n', b' \n', 1), packet(74, '0123456789abcdef')]
            # The comment line allows arbitrary text; corrupt the base64 itself.
            bad[3] = packet(74, role).rstrip(b'\n') + b' \n'
            for body in bad:
                with self.subTest(case=name, body=body[:32]):
                    cases = fixture()
                    cases[name]['bm-packages.json.sig'] = body
                    with self.assertRaises(ValueError):
                        negative.validate_cases(cases)

    def repin_signature(self, root, reader, request, case_name, body):
        catalog_path = pathlib.Path(request['assets']['path'])
        catalog = json.loads(catalog_path.read_bytes())
        case = next(c for c in [catalog['positive']] + catalog['negatives'] if c['name'] == case_name)
        path = pathlib.Path(case['files']['bm-packages.json.sig']['path'])
        path.write_bytes(body)
        case['files']['bm-packages.json.sig'] = reader.read_file(path, 32 << 20)[1]
        catalog_path.write_bytes(encoded(catalog))
        request['assets'] = reader.read_file(catalog_path, 65536)[1]
        request_path = root / 'request.json'
        request_path.write_bytes(encoded(request))
        return reader.read_file(request_path, 65536)[1]

    def test_loader_rejects_resealed_secret_and_truncated_signature_before_setup(self):
        for body in (packet(104), packet(74)[:-8], packet(74, kind=b'Sd'),
                packet(74, '0123456789abcdef'), b'x' * 2049):
            with self.subTest(body=body[:32]), tempfile.TemporaryDirectory() as temp:
                root = pathlib.Path(temp)
                reader, request, pin = self.loader(root)
                pin = self.repin_signature(root, reader, request, 'schema', body)
                with self.assertRaises(ValueError):
                    negative.load_inputs(pin['path'], pin['sha256'], reader)

    def test_role_ids_cannot_be_swapped_even_with_all_body_pins_resealed(self):
        for case, key in [('untrusted-key', negative.TRUSTED_KEY_ID),
                ('architecture', negative.UNTRUSTED_KEY_ID)]:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = pathlib.Path(temp)
                reader, request, pin = self.loader(root)
                pin = self.repin_signature(root, reader, request, case, packet(74, key))
                with self.assertRaisesRegex(ValueError, 'packet type/length/key ID'):
                    negative.load_inputs(pin['path'], pin['sha256'], reader)

    def test_running_procd_and_orphan_timer_refused_despite_quiet_ready_before_after(self):
        faults = [dict(guardService={'bm-guard': {'instances': {'guard': {'running': True, 'pid': 7}}}}),
            dict(guardService={'bm-guard': {'instances': {'guard': {'running': False, 'pid': 7}}}}),
            dict(guardTimers=[{'pid': 7, 'cmdline': '/usr/libexec/bm/guard-timer.sh\x00'}]),
            dict(guardRecord={'body': '{}', 'value': {}})]
        for when in ('before', 'after'):
            for fault in faults:
                with self.subTest(when=when, fault=fault):
                    kwargs = {'guard_' + when: fault}
                    session, idle, ledger, inputs, argv = self.oracle('schema', **kwargs)
                    with self.assertRaises(ValueError):
                        negative.product_negative(session, idle, ledger, inputs, 'schema')
                    self.assertEqual(session.row['signedNegatives']['executed'], [])
                    if when == 'before':
                        self.assertFalse(any(a[0] == '/bin/ubus' for a in argv))
                    else:
                        self.assertTrue(ledger.uncertain)

    def test_guard_native_census_and_complete_reply_must_join_known_receipt(self):
        for fault in (dict(complete=False), dict(census={'rows': {}}), dict(guardService={'foreign': {}})):
            with self.subTest(fault=fault):
                session, idle, ledger, inputs, argv = self.oracle('schema', guard_before=fault)
                with self.assertRaises(ValueError):
                    negative.product_negative(session, idle, ledger, inputs, 'schema')
                self.assertFalse(any(a[0] == '/bin/ubus' for a in argv))


class NegativeOwnerIntegrationTests(unittest.TestCase):
    """Actual owner/CLI dispatch with controlled remote and base-owner leaves."""
    def owner(self):
        calls = []
        class Base:
            def close(self):
                calls.append('base-close')
                self.disarm(); self.close_kit()
                self.row['cleanupComplete'] = True
            def disarm(self): calls.append('base-disarm')
            def close_kit(self): calls.append('base-unlink')
        idle = types.SimpleNamespace(IdleSession=Base)
        owner = object.__new__(negative.session_type(idle))
        owner.row = {'signatureCheck': {}}
        owner.cleanup_mode = False
        ledger = types.SimpleNamespace(closed=False, uncertain=False, pending_child=False,
            url_changed=False, key_created=False, baseline=None, known=None, journal=[],
            close_mirror=lambda: calls.append('mirror-close'))
        owner.check_inputs = ledger
        return owner, ledger, calls

    def test_direct_disarm_and_unlink_cannot_bypass_unknown_or_open_inputs(self):
        for method in ('disarm', 'close_kit'):
            for fault in ('uncertain', 'pending_child', 'url_changed', 'key_created', 'open-intent', 'not-closed'):
                with self.subTest(method=method, fault=fault):
                    owner, ledger, calls = self.owner()
                    ledger.closed = True
                    if fault == 'open-intent': ledger.journal = [{'closed': False}]
                    elif fault == 'not-closed': ledger.closed = False
                    else: setattr(ledger, fault, True)
                    with self.assertRaises(ValueError): getattr(owner, method)()
                    self.assertEqual(calls, [])

    def test_known_partial_staging_cleanup_returns_guard_last_without_case_pass(self):
        owner, ledger, calls = self.owner()
        ledger.url_changed = ledger.key_created = True
        handle = types.SimpleNamespace(complete=False, held=True, hold_created=True, fault=True,
            snapshot_id='owned-sid', row={'negative': False})
        def remove():
            calls.append('fault-and-sid-remove')
            handle.fault = False; handle.snapshot_id = None
            handle.row.update(ownedFaultRemoved=True, ownedSnapshotRemoved=True)
        def inputs(current):
            self.assertIs(current, ledger); self.assertTrue(handle.held)
            calls.append('url-key-inverse'); ledger.url_changed = ledger.key_created = False
        def returned():
            self.assertFalse(ledger.url_changed or ledger.key_created)
            calls.append('guard-return'); handle.held = handle.hold_created = False
            handle.complete = ledger.closed = True
        handle.remove_fault_and_snapshot = remove
        handle.return_guard_after_inputs_restored = returned
        handle.prove_original = lambda: calls.append('fresh-full-baseline')
        ledger.staging_handle = handle
        with patch.object(negative, 'restore_owned_inputs_preserving', side_effect=inputs):
            owner.close()
        self.assertEqual(calls[:4], ['fault-and-sid-remove', 'url-key-inverse', 'guard-return', 'mirror-close'])
        self.assertLess(calls.index('guard-return'), calls.index('base-close'))
        self.assertTrue(owner.row['cleanupComplete'])
        self.assertFalse(handle.row['negative'])
        self.assertNotIn('complete', owner.row)

    def test_unknown_arm_confirm_or_return_retains_kit_and_never_runs_inverse(self):
        for pending in (False, True):
            owner, ledger, calls = self.owner()
            ledger.uncertain = True; ledger.pending_child = pending
            ledger.staging_handle = types.SimpleNamespace(complete=False)
            with self.assertRaisesRegex(ValueError, 'unknown child/CAS'):
                owner.close()
            self.assertEqual(calls, ['mirror-close'])
            self.assertNotIn('cleanupComplete', owner.row)

    def test_cleanup_failure_prevents_base_close_and_retains_original_error(self):
        owner, ledger, calls = self.owner()
        def fail():
            ledger.uncertain = True
            raise RuntimeError('guard return acknowledgement unknown')
        ledger.staging_handle = types.SimpleNamespace(complete=False,
            row={'ownedFaultRemoved': True, 'ownedSnapshotRemoved': True},
            return_guard_after_inputs_restored=fail)
        with patch.object(negative, 'restore_owned_inputs_preserving', return_value={}):
            with self.assertRaisesRegex(RuntimeError, 'guard return acknowledgement'):
                owner.close()
        self.assertEqual(calls, ['mirror-close'])
        self.assertTrue(ledger.uncertain)

    def test_mirror_cleanup_failure_does_not_replace_primary_unknown_outcome(self):
        owner, ledger, calls = self.owner(); ledger.uncertain = True
        def mirror_failure(): raise RuntimeError('mirror thread remains live')
        ledger.close_mirror = mirror_failure
        with self.assertRaisesRegex(ValueError, 'unknown child/CAS'):
            owner.close()
        self.assertIn('mirror thread remains live', owner.row['signatureCheck']['mirrorCloseError'])
        self.assertEqual(calls, [])

    def test_forged_closed_flag_with_remaining_hold_cannot_disarm(self):
        owner, ledger, calls = self.owner(); ledger.closed = True
        ledger.staging_handle = types.SimpleNamespace(complete=True, held=True, hold_created=True,
            fault=False, snapshot_id=None, prove_original=lambda: calls.append('proof'))
        with self.assertRaisesRegex(ValueError, 'staging ownership inverses'):
            owner.disarm()
        self.assertEqual(calls, [])

    def test_full_input_proof_refuses_untouched_native_drift(self):
        original = dict(rows={'/untouched': dict(native='fixed')})
        ledger = types.SimpleNamespace(uncertain=False, pending_child=False, url_changed=False,
            key_created=False, closed=False, baseline=original, known=copy.deepcopy(original))
        ledger.read = lambda label: copy.deepcopy(ledger.known)
        negative.prove_inputs_restored(ledger)
        ledger.closed = False; ledger.known['rows']['/untouched']['native'] = 'drift'
        with self.assertRaisesRegex(ValueError, 'untouched'):
            negative.prove_inputs_restored(ledger)
        self.assertFalse(ledger.closed)

    def test_real_cli_dispatch_is_exclusive_and_fixed_parts(self):
        import package_idle_upgrade as idle
        command = runpy.run_path(str(pathlib.Path(__file__).with_name('package-transition.py')))
        base = ['package-transition.py', '--profile', 'operator-profile', '--before-build', 'current',
            '--after-build', 'current', '--out', 'fresh', '--before-revision', '17', '--after-revision', '17',
            '--wan', '0', '--lan', '0', '--maintenance', '--idle-upgrade',
            '--before-build-sha256', 'a' * 64, '--after-build-sha256', 'a' * 64,
            '--signed-negative-inputs', 'request', '--signed-negative-inputs-sha256', 'b' * 64]
        for part in negative.PARTS:
            with self.subTest(part=part), patch.object(sys, 'argv', base + ['--signed-negative-part', part]), \
                    patch.object(idle, 'validate_options', return_value={'role': 'upgrade'}), \
                    patch.object(idle, 'run_idle', return_value=17) as run:
                self.assertEqual(command['main'](), 17)
                self.assertEqual(run.call_args.kwargs, {'signature_negative': True})
        for extra in ([], ['--signed-negative-part', 'first5', '--inventory-only'],
                ['--signed-negative-part', 'first5', '--signature-check-inputs', 'other']):
            with self.subTest(extra=extra), patch.object(sys, 'argv', base + extra), \
                    patch.object(idle, 'run_idle') as run, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit): command['main']()
                run.assert_not_called()

    def test_actual_mode_namespace_preserves_ordinary33_check29_and_negative29(self):
        import package_idle_upgrade as idle
        for mode, roles, limit in [('ordinary', ['old', 'new'], 33),
                ('signature-check', ['old'], 29), ('signed-negatives', ['old'], 29)]:
            extensions = [] if mode == 'ordinary' else ['signed-state.tar.gz', 'trial.pub']
            spec = dict(mode=mode, artifacts=[[stem, sorted(idle.NAMES)] for stem in roles], extensions=extensions)
            names, actual = idle.kit_namespace(spec)
            self.assertEqual((len(names), actual), (limit, limit))
            body = idle.kit_program(dict(allowed={n: True for n in names}, namespaceSpec=spec))
            self.assertEqual(b'exact negative29 whitelist' in body, mode == 'signed-negatives')
            for fault in ('duplicate', 'unknown', 'wrong-role'):
                bad = copy.deepcopy(spec)
                if fault == 'duplicate': bad['extensions'] = ['trial.pub', 'trial.pub']
                elif fault == 'unknown': bad['extensions'] = ['unowned']
                else: bad['artifacts'][0][0] = 'unowned'
                with self.subTest(mode=mode, fault=fault), self.assertRaises(ValueError): idle.kit_namespace(bad)

    def test_historical_witness_is_typed_offline_not_current_adoption(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); reader = Reader()
            member = '/etc/bm/snapshots/1-guard'
            census = dict(rows={member: dict(identity={'type': 'directory'}, names=[])})
            proof = dict(complete=True, readOnly=True, signedPreflight=dict(complete=True,
                readOnly=True, hostname='bm-upgrade-acceptance', opening=census, closing=census))
            path = root / 'witness.json'; path.write_bytes(encoded(proof))
            descriptor = reader.read_file(path, 2 << 20)[1]
            value = negative.load_guard_provenance(reader, dict(id='1-guard', source=descriptor))
            self.assertIsNone(value['currentEligible'])
            for name in ('1-ordinary', '1_guard', '1-guard/escape'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    negative.load_guard_provenance(reader, dict(id=name, source=descriptor))

    def test_fixed_part_dispatch_calls_only_bound_adapter_for_staging(self):
        import package_signed_staging as adapter
        for part in negative.PARTS:
            session, idle, ledger, inputs, unused = SignedNegativeTests().oracle('schema')
            inputs['request'] = dict(part=part, nonce=ledger.nonce, baselineBuildSha256='b' * 64)
            session.args = types.SimpleNamespace(before_revision=17, after_revision=17, wan=0, lan=0)
            session.old = dict(report={'sha256': 'b' * 64}, packages={'six': 'fixed'}, nativePresent=True)
            session.new = copy.deepcopy(session.old); session.applied = False
            session.armed = session.stage_ready = True; session.original = ('baseline',)
            session.row = {'inventoryComplete': True}
            idle.NAMES = {'six'}; idle.readiness_context = lambda *a: None
            ledger.session = session; ledger.idle = idle; ledger.inputs = inputs
            invoked = []
            def product(owner, runtime, current, catalog, name):
                self.assertIs(owner, session); self.assertIs(current, ledger)
                invoked.append(name); owner.row['signedNegatives']['executed'].append({'id': name})
            handle = types.SimpleNamespace(row=dict(negative=True, guardActuallyArmedAndConfirmed=True,
                installedPayloadUnchanged=True))
            with self.subTest(part=part), patch.object(negative, 'product_negative', side_effect=product), \
                    patch.object(adapter, 'run_staging', return_value=handle) as stage, fresh_dispatch_cpu():
                result = negative.run_part(session, idle, inputs, ledger)
            self.assertEqual(invoked, [n for n in negative.PARTS[part] if n != 'staging-refusal'])
            self.assertTrue(all(row['usedSeconds'] == 0.0 and row['normalUndoReserveSeconds'] == 15
                and row['hardSeconds'] <= 75 for row in session.row['signedCpuAdmission']))
            self.assertTrue(result['casesComplete']); self.assertFalse(result['complete'])
            self.assertFalse(result['oldAggregateAccepted'])
            self.assertEqual(stage.call_count, int(part in negative.STAGING_PARTS))
            if stage.called: self.assertEqual(stage.call_args.args, (session, idle, inputs, ledger, ledger.mirror, None))


class NegativeMirrorCleanupTests(unittest.TestCase):
    """Real owned loopback sockets; no router or product RPC."""
    def test_incomplete_request_headers_cannot_block_cleanup(self):
        mirror = negative.signed.SignedMirror({'owner-probe': b'nonce'})
        client = None
        try:
            port = mirror.start()
            client = socket.create_connection(('127.0.0.1', port), timeout=2)
            client.sendall(b'GET /owner-probe HTTP/1.1\r\nHost: localhost\r\nX-Slow: ')
            deadline = time.monotonic() + 2
            while mirror._connection is None and time.monotonic() < deadline: time.sleep(0.01)
            self.assertIsNotNone(mirror._connection)
            started = time.monotonic(); mirror.close()
            self.assertLess(time.monotonic() - started, 5.5)
            self.assertFalse(mirror.thread.is_alive()); self.assertTrue(mirror.closed)
        finally:
            if client is not None: client.close()
            mirror.close()

    def test_stalled_apk_reader_cannot_block_cleanup_and_normal_fetch_unchanged(self):
        import socketserver
        import threading
        import urllib.request
        body = b'x' * (8 << 20)
        mirror = negative.signed.SignedMirror({'bm-agent.apk': body, 'owner-probe': b'nonce'})
        client = None
        accepted = []
        events = []
        write_started, write_ended = threading.Event(), threading.Event()
        outcome = {}
        headers = wire_body = receive_buffer = send_buffer = started = closed = pending = None
        qualified = False
        real_write = socketserver._SocketWriter.write

        def observed_write(writer, data):
            if len(data) != len(body):
                return real_write(writer, data)
            outcome.update(start=time.monotonic(), timeout=writer._sock.gettimeout())
            events.append(('write-start', outcome['start']))
            write_started.set()
            try:
                result = real_write(writer, data)
            except BaseException as error:
                outcome.update(error=error, errorType=type(error).__name__)
                events.append(('write-exception', time.monotonic(), type(error).__name__))
                raise
            else:
                outcome['returnedBytes'] = result
                events.append(('write-return', time.monotonic(), result))
                return result
            finally:
                outcome['end'] = time.monotonic()
                events.append(('write-end', outcome['end']))
                write_ended.set()

        try:
            port = mirror.start()
            with urllib.request.urlopen('http://127.0.0.1:' + str(port) + '/owner-probe', timeout=2) as reply:
                self.assertEqual(reply.read(), b'nonce')
            real_accept = mirror.server.get_request

            def bounded_accept():
                connection, address = real_accept()
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
                accepted.append((connection, connection.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)))
                return connection, address

            with patch.object(mirror.server, 'get_request', bounded_accept), \
                    patch.object(socketserver._SocketWriter, 'write', observed_write):
                client = socket.socket()
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                receive_buffer = client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                self.assertGreater(receive_buffer, 0); self.assertLessEqual(receive_buffer, 65536)
                client.settimeout(2)
                deadline = time.monotonic() + 2
                client.connect(('127.0.0.1', port))
                client.sendall(b'GET /bm-agent.apk HTTP/1.1\r\nHost: localhost\r\n\r\n')
                prefix = bytearray()
                while b'\r\n\r\n' not in prefix or not prefix.split(b'\r\n\r\n', 1)[1]:
                    remaining = deadline - time.monotonic()
                    self.assertGreater(remaining, 0, 'real HTTP prefix must fit original fixture wait')
                    self.assertLess(len(prefix), 16384, 'bounded header/body prefix')
                    client.settimeout(remaining)
                    chunk = client.recv(min(4096, 16384 - len(prefix)))
                    self.assertTrue(chunk, 'real response wire progress before backpressure')
                    prefix.extend(chunk)
                headers, wire_body = bytes(prefix).split(b'\r\n\r\n', 1)
                self.assertTrue(headers.startswith(b'HTTP/1.0 200 '))
                self.assertIn(b'Content-Length: ' + str(len(body)).encode(), headers.split(b'\r\n'))
                self.assertEqual(wire_body, b'x' * len(wire_body))
                self.assertGreater(len(wire_body), 0); self.assertLess(len(wire_body), len(body))
                self.assertTrue(write_started.wait(max(0, deadline - time.monotonic())))
                self.assertEqual(len(accepted), 1)
                connection, send_buffer = accepted[0]
                self.assertGreater(send_buffer, 0); self.assertLessEqual(send_buffer, 65536)
                self.assertEqual(outcome['timeout'], 2)
                started = time.monotonic()
                pending = not write_ended.is_set()
                events.append(('close-start', started))
                mirror.close()
                closed = time.monotonic()
                self.assertLess(closed - started, 5.5)
                self.assertTrue(write_ended.is_set(), 'real writer must end before close returns')
                self.assertIsInstance(outcome.get('error'), OSError,
                    'completed full send without evidenced backpressure must fail')
                timed_out = isinstance(outcome['error'], TimeoutError)
                if not timed_out:
                    self.assertTrue(pending, 'non-timeout refusal needs an actually pending real write')
                    self.assertGreaterEqual(outcome['end'], started)
                self.assertFalse(mirror.thread.is_alive()); self.assertTrue(mirror.closed)
                self.assertEqual(connection.fileno(), -1, 'owned accepted socket closed')
                self.assertEqual(len(mirror.report()['requests']), 2)
                qualified = True
        finally:
            try:
                if client is not None: client.close()
            finally:
                try:
                    if started is None:
                        started = time.monotonic()
                        events.append(('cleanup-close-start', started))
                    mirror.close()
                finally:
                    if closed is None: closed = time.monotonic()
                    print(json.dumps(dict(event='real-mirror-backpressure', qualified=qualified,
                        branch=('original-socket-timeout' if isinstance(outcome.get('error'), TimeoutError)
                            else 'pending-write-close' if pending and isinstance(outcome.get('error'), OSError)
                            else 'unqualified-full-send' if 'returnedBytes' in outcome else 'unqualified'),
                        bodyBytes=len(body), headerBytes=None if headers is None else len(headers),
                        prefixBytes=None if wire_body is None else len(wire_body),
                        sendBuffer=send_buffer, receiveBuffer=receive_buffer,
                        socketTimeout=outcome.get('timeout'), writeStart=outcome.get('start'),
                        writeEnd=outcome.get('end'), writeError=outcome.get('errorType'),
                        returnedBytes=outcome.get('returnedBytes'), closeStart=started, closeEnd=closed,
                        threadClosed=None if mirror.thread is None else not mirror.thread.is_alive(),
                        acceptedSocketClosed=None if not accepted else accepted[0][0].fileno() == -1,
                        events=events)))


if __name__ == '__main__':
    unittest.main()
