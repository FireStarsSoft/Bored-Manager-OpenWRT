"""CHECK-only option, receipt and lost-ack regressions; no VM acceptance."""
import copy
import base64
import json
import os
import pathlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import package_signed_check as signed
import test_package_signed_staging as staging_tests


def inputs():
    rows = [dict(name=name, version='3.0.0', file=name+'-3.0.0-r1.apk', sha256='a'*64,
        size=100, arch='all', configSchema=3) for name in
        ('bm-agent', 'bm-pppoe-pool', 'bm-ui', 'bm-wanbind', 'luci-app-bm')]
    manifest = dict(manifestSchema=2, release='3.0.0', apiVersion=4, minAgentVersion='3.0.0', packages=rows)
    return dict(request=dict(nonce='1'*32), manifest=manifest, bodies=dict(
        manifest=json.dumps(manifest).encode(), signature=b'untrusted comment: signature\nAAA\n',
        publicKey=b'untrusted comment: public key\nAAA\n'))


def reply():
    value = inputs()['manifest']
    return dict(ok=True, current='3.0.0', latest='3.0.0', newer=False, comparable=True,
        packages=value['packages'], minAgentVersion='3.0.0', configSchema=3, notes='',
        key='/usr/share/bm/keys/trial-'+'1'*32+'.pub', url='http://10.0.2.2:12345/bm-packages.json',
        manifestPath='/tmp/bm-update.ABC123/bm-packages.json')


def args():
    value = dict(signature_check_inputs='request.json', signature_check_inputs_sha256='a'*64,
        idle_upgrade=True, inventory_only=False, ui_phase=None, genuine241_manifest=None,
        genuine241_source_manifest=None, genuine241_functional=False, genuine241_startup=None,
        genuine241_startup_sha256=None, legacy_luci_apk=None, legacy_luci_sha256=None,
        ui_password_file=None, ui_http_port=18081, before_build_sha256='b'*64,
        after_build_sha256='b'*64, before_revision=17, after_revision=17)
    return SimpleNamespace(**value)


class SignatureReplyTests(unittest.TestCase):
    def test_public_packet_refuses_secret_envelope_wrong_type_id_and_malformed_encoding(self):
        key_id = 'a2994bcc85aba283'
        public = b'Ed'+bytes.fromhex(key_id)+bytes(32)
        envelope = lambda body: b'untrusted comment: local test\n'+base64.b64encode(body)+b'\n'
        self.assertEqual(signed.public_packet(envelope(public), 42, key_id), public)
        secret_format = b'EdSc'+bytes(100)
        for body in (envelope(secret_format), envelope(b'XX'+public[2:]),
                envelope(b'Ed'+bytes(8)+bytes(32)), envelope(public[:-1]),
                b'untrusted comment: malformed\n@@@\n'):
            with self.assertRaises(ValueError): signed.public_packet(body, 42, key_id)

    def test_same300_false_is_a_successful_check(self):
        value = reply()
        self.assertEqual(signed.validate_reply(value, inputs(), value['url'], value['key']), value['manifestPath'])

    def test_exact_boolean_order_body_key_url_and_owned_path_required(self):
        for key, changed in [('ok', 1), ('newer', 0), ('newer', True), ('comparable', 1),
            ('current', '3.0.1'), ('latest', '3.0.1'), ('key', '/unowned.pub'), ('url', 'http://other/'),
            ('manifestPath', '/tmp/bm-update.A/../bm-packages.json')]:
            value = reply(); value[key] = changed
            with self.subTest(key=key, changed=changed), self.assertRaises(ValueError):
                signed.validate_reply(value, inputs(), reply()['url'], reply()['key'])
        for changed in (list(reversed(reply()['packages'])), reply()['packages'][:-1]):
            value = reply(); value['packages'] = changed
            with self.assertRaises(ValueError):
                signed.validate_reply(value, inputs(), value['url'], value['key'])
        value = reply(); value['packages'][0]['sha256'] = 'c'*64
        with self.assertRaises(ValueError):
            signed.validate_reply(value, inputs(), value['url'], value['key'])

    def test_duplicate_json_members_refused(self):
        with self.assertRaises(ValueError):
            signed.decode(b'{"ok":false,"ok":true}')


class SignatureOptionTests(unittest.TestCase):
    def test_current16_and17_same_build_check_only(self):
        idle = SimpleNamespace(validate_options=lambda unused: 'validated')
        for revision in (16, 17):
            value = args(); value.before_revision = value.after_revision = revision
            self.assertEqual(signed.validate_signature_options(value, idle), 'validated')

    def test_pair_exclusivity_and_no_package_transition(self):
        idle = SimpleNamespace(validate_options=lambda unused: self.fail('ordinary dispatch reached'))
        for key, changed in [('signature_check_inputs', None), ('signature_check_inputs_sha256', None),
            ('idle_upgrade', False), ('inventory_only', True), ('ui_phase', 'reinstall'),
            ('genuine241_functional', True), ('genuine241_manifest', 'old.json'),
            ('after_revision', 16), ('after_build_sha256', 'c'*64)]:
            value = args(); setattr(value, key, changed)
            with self.subTest(key=key), self.assertRaises(ValueError):
                signed.validate_signature_options(value, idle)


class LedgerTests(unittest.TestCase):
    def manager(self, command):
        session = SimpleNamespace(original=[dict(bootId='1'*36)], signed_additions={},
            vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890123', save=lambda: None),
            row={'signatureCheck': {'stateJournal': []}}, command=command)
        manager = signed.CheckInputs(session, SimpleNamespace(decode=json.loads), inputs())
        manager.known = dict(rows={}, entries=0, bytes=0)
        return manager

    def test_failed_setup_does_not_adopt_current_state_or_attempt_restore(self):
        def lost_ack(*unused, **kwargs):
            raise RuntimeError('lost acknowledgement')
        manager = self.manager(lost_ack); known = copy.deepcopy(manager.known)
        with self.assertRaises(RuntimeError): manager.operation('url', url='unexecuted')
        self.assertTrue(manager.uncertain); self.assertEqual(manager.known, known)
        self.assertEqual(manager.journal, [dict(operation='url', attempted=True, closed=False)])
        with self.assertRaises(ValueError): manager.restore()
        self.assertFalse(manager.closed)

    def test_malformed_closing_and_failed_restore_keep_uncertainty(self):
        for operation in ('copy', 'restore-url', 'restore'):
            manager = self.manager(lambda *unused, **kwargs: b'{"complete":true}')
            with self.subTest(operation=operation), self.assertRaises(ValueError): manager.operation(operation)
            self.assertTrue(manager.uncertain); self.assertFalse(manager.journal[-1]['closed'])

    def test_genuine_matching_receipt_only_advances_ledger(self):
        manager = self.manager(None)
        closing = dict(rows={'changed': {'absent': True}}, entries=1, bytes=0)
        def command(*unused, **kwargs):
            return json.dumps(dict(schema=1, complete=True, operation='url', nonce='1'*32,
                opening=manager.known, closing=closing)).encode()
        manager.session.command = command
        manager.operation('url')
        self.assertEqual(manager.known, closing); self.assertFalse(manager.uncertain)
        self.assertTrue(manager.journal[-1]['closed'])

    def test_late_native_drift_prevents_restored_claim(self):
        manager = self.manager(None); manager.baseline = copy.deepcopy(manager.known)
        manager.read = lambda unused: dict(rows={'late': {'absent': True}}, entries=1, bytes=0)
        with self.assertRaises(ValueError): manager.restore()
        self.assertFalse(manager.closed)
        self.assertNotIn('inputsRestored', manager.session.row['signatureCheck'])

    def test_unknown_readonly_cli_child_still_prevents_restore(self):
        def unknown(*unused, **kwargs): raise RuntimeError('remote child unknown')
        manager = self.manager(unknown)
        with self.assertRaises(RuntimeError): manager.command('cli', ['/usr/sbin/bmctl', 'check-update', '--json'])
        self.assertTrue(manager.pending_child)
        with self.assertRaises(ValueError): manager.restore()
        self.assertFalse(manager.closed)

    def test_untouched_stash_and_snapshot_bodies_required(self):
        before = dict(rows={name: dict(identity=dict(type='file', uid=0, gid=0, mode=384),
            bytes=1, sha256='a'*64) for name in ('/etc/bm/packages/current/old.apk', '/etc/bm/snapshots/baseline/config')})
        signed.restored_semantics(before, copy.deepcopy(before))
        for name in before['rows']:
            changed = copy.deepcopy(before); changed['rows'][name]['sha256'] = 'b'*64
            with self.subTest(name=name), self.assertRaises(ValueError): signed.restored_semantics(before, changed)

    def test_setup_copy_request_retains_original_baseline_for_existing_and_absent_parent(self):
        parent = '/usr/share/bm/keys'
        for absent in (False, True):
            with self.subTest(absent=absent):
                manager = self.manager(None)
                manager.session.armed = True
                manager.baseline = dict(rows={parent: dict(absent=True) if absent else dict(
                    identity=dict(type='directory', uid=0, gid=0, mode=0o700), names=['release.pub']),
                    '/etc/config/bm_agent': dict(absent=True)}, entries=2, bytes=0)
                manager.known = copy.deepcopy(manager.baseline)
                manager.uci = {'main': {'native': '0'}}
                manager.session.signed_additions['trial.pub'] = {'sha256': signed.digest(inputs()['bodies']['publicKey'])}
                requests = []
                original_program = signed.operation_program
                def program(request):
                    requests.append(copy.deepcopy(request))
                    return original_program(request)
                def command(label, *unused, **kwargs):
                    if label == 'signature-mirror-route': return manager.nonce.encode()
                    request = requests[-1]
                    closing = copy.deepcopy(request.get('final', manager.known))
                    if request['operation'] == 'url':
                        closing['rows']['/etc/config/bm_agent'] = {'temporaryUrl': manager.url}
                    return json.dumps(dict(schema=1, complete=True, operation=request['operation'],
                        nonce=manager.nonce, opening=request['expected'], closing=closing)).encode()
                manager.session.command = command
                mirror = SimpleNamespace(start=lambda: 12345)
                with patch.object(signed, 'SignedMirror', return_value=mirror), patch.object(
                        signed, 'operation_program', side_effect=program):
                    manager.setup()
                request = requests[-1]
                self.assertEqual(request['operation'], 'copy')
                self.assertEqual(request['baseline'], manager.baseline)
                self.assertNotEqual(request['baseline'], request['expected'])
                self.assertEqual(request['originalDirectories'], [] if absent else [parent])
                self.assertEqual(request['directories'], [dict(path=parent, mode=0o700)] if absent else [])
                self.assertEqual(request['files'], [dict(path=manager.key,
                    source=manager.session.vm.remote+'/trial.pub', sourceRow=manager.session.signed_additions['trial.pub'])])
                self.assertEqual(request['touched'], [manager.key, parent])
                self.assertTrue(manager.key_created)
                self.assertTrue(manager.url_changed)


class CheckNativeTests(unittest.TestCase):
    """Reuse the staging fixture's real fs runner; no VM or UCI operation."""
    local = staging_tests.StagingNativeTests.local
    run_ucode = staging_tests.StagingNativeTests.run_ucode
    scan = staging_tests.StagingNativeTests.scan
    operate = staging_tests.StagingNativeTests.operate

    def project(self, source):
        source = staging_tests.StagingNativeTests.project(self, source)
        # Copy and key restore never use UCI. Refuse if that boundary is crossed.
        return source.replace("import { open as openUCI } from 'bm.api.uci';",
            "function openUCI(){die('key fixture must not invoke UCI');}")

    def setUp(self):
        staging_tests.StagingNativeTests.setUp(self)
        self.local('/usr/share/bm/keys').chmod(0o755)
        self.release = self.local('/usr/share/bm/keys/bm-release.pub')
        self.release.write_bytes(b'original release public key\n')
        self.release.chmod(0o600)
        self.source = self.project(signed.native_source())
        self.core = self.source[:self.source.index('let input=fs.stdin.read(2097153);')]
        self.baseline = self.scan()

    def kit_rows(self):
        rows = staging_tests.StagingNativeTests.kit_rows(self)
        for name, row in rows.items(): row['bytes'] = (self.kit/name).stat().st_size
        return rows

    def copy_request(self):
        parent = self.local('/usr/share/bm/keys').as_posix()
        key = parent+'/trial-'+staging_tests.NONCE+'.pub'
        rows = copy.deepcopy(self.baseline['rows'])
        rows[parent]['names'] = sorted(rows[parent]['names']+[key.rsplit('/', 1)[1]])
        row = self.kit_rows()['trial.pub']
        rows[key] = dict(identity=dict(type='file', uid=os.getuid(), gid=os.getgid(), mode=0o600),
            bytes=row['bytes'], sha256=row['sha256'])
        return parent, key, dict(rows=rows), dict(directories=[], files=[dict(path=key,
            source=(self.kit/'trial.pub').as_posix(), sourceRow=row)], touched=[key, parent], originalDirectories=[parent])

    def test_actual_existing_key_directory_copy_and_normal_restore_preserve_release_key(self):
        parent, key, final, fields = self.copy_request()
        result = self.operate('copy', self.baseline, final, baseline=self.baseline, **fields)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        copied = signed.decode(result.stdout)['closing']
        self.assertEqual(pathlib.Path(key).read_bytes(), (self.kit/'trial.pub').read_bytes())
        self.assertEqual(copied['rows'][self.release.as_posix()], self.baseline['rows'][self.release.as_posix()])
        result = self.operate('restore', copied, self.baseline, baseline=self.baseline, restoreMembers=[],
            removeFiles=[key], removeDirectories=[], touched=[key, parent], originalDirectories=[parent])
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        restored = signed.decode(result.stdout)['closing']
        self.assertFalse(pathlib.Path(key).exists())
        self.assertEqual(restored['rows'][self.release.as_posix()], self.baseline['rows'][self.release.as_posix()])
        signed.restored_semantics(self.baseline, restored)
        self.assertEqual(self.scan(), restored)

    def test_actual_old_request_without_baseline_fails_after_copy_with_null_reference(self):
        parent, key, final, fields = self.copy_request()
        result = self.operate('copy', self.baseline, final, **fields)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'left-hand side expression is null', result.stderr)
        self.assertIn(b'req.baseline.rows[p]', result.stderr)
        self.assertEqual(pathlib.Path(key).read_bytes(), (self.kit/'trial.pub').read_bytes())
        self.assertEqual(self.scan()['rows'][self.release.as_posix()], self.baseline['rows'][self.release.as_posix()])


if __name__ == '__main__': unittest.main()
