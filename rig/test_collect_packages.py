"""Regressions for stale SDK feeds, altered APK bytes and DrvFS permissions."""
import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('collector', pathlib.Path(__file__).with_name('collect-packages.py'))
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class PayloadTests(unittest.TestCase):
    def setUp(self):
        # A small installed tree, with hashes for independently known bytes.
        self.expected = {'www/bm/index.html': b'hello'}
        acl = {'mode': 0o755, 'user': 'root', 'group': 'root'}
        self.metadata = {'paths': [dict(name=p, acl=dict(acl)) for p in
                                  ['', 'lib', 'lib/apk', 'lib/apk/packages', 'www', 'www/bm']]}
        self.asset = {'name': 'index.html', 'acl': dict(acl, mode=0o644), 'size': 5,
                      'hash': '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'}
        self.metadata['paths'][-1]['files'] = [self.asset]
        self.metadata['paths'][3]['files'] = [dict(self.asset, name='bm-ui.list')]

    def validate(self):
        return collector.validate_payload(self.metadata, self.expected, 'bm-ui')

    def test_exact_current_payload_is_accepted(self):
        self.assertEqual(set(self.validate()), {'www/bm/index.html', 'lib/apk/packages/bm-ui.list'})

    def test_old_hashed_asset_is_rejected_even_with_valid_hash_and_mode(self):
        self.metadata['paths'][-1]['files'].append(dict(self.asset, name='obsolete-123.js'))
        with self.assertRaisesRegex(ValueError, 'extra=.*obsolete-123.js'):
            self.validate()

    def test_missing_file_and_same_size_changed_bytes_are_rejected(self):
        self.metadata['paths'][-1]['files'] = []
        with self.assertRaisesRegex(ValueError, 'missing=.*index.html'):
            self.validate()
        self.metadata['paths'][-1]['files'] = [self.asset]
        self.asset['hash'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'bytes differ'):
            self.validate()

    def test_file_and_directory_modes_and_ownership_are_enforced(self):
        original = copy.deepcopy(self.metadata)
        for index, file, field, value in [(-1, True, 'mode', 0o777), (-1, True, 'mode', 0o755),
                                         (-1, False, 'mode', 0o777), (-1, True, 'user', 'nobody')]:
            with self.subTest(file=file, field=field, value=value):
                self.metadata = copy.deepcopy(original)
                entry = self.metadata['paths'][index]
                if file:
                    entry = entry['files'][0]
                entry['acl'][field] = value
                with self.assertRaisesRegex(ValueError, 'permissions'):
                    self.validate()

    def test_traversal_duplicate_link_and_unused_directory_are_rejected(self):
        original = copy.deepcopy(self.metadata)
        for path in ('../www/bm', '/www/bm', 'www//bm', 'www/./bm', 'www\\bm'):
            self.metadata = copy.deepcopy(original)
            self.metadata['paths'][-1]['name'] = path
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'Unsafe'):
                self.validate()
        self.metadata = copy.deepcopy(original)
        self.metadata['paths'][-1]['files'].append(copy.deepcopy(self.asset))
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.validate()
        self.metadata = copy.deepcopy(original)
        self.metadata['paths'][-1]['files'][0]['target'] = '../../etc/passwd'
        with self.assertRaisesRegex(ValueError, 'non-regular'):
            self.validate()
        self.metadata = copy.deepcopy(original)
        self.metadata['paths'].append(dict(name='old', acl=original['paths'][0]['acl']))
        with self.assertRaisesRegex(ValueError, 'directories differ'):
            self.validate()

    def test_configuration_and_executable_modes_are_preserved(self):
        self.assertEqual(collector.file_mode('etc/config/bm_agent'), 0o600)
        self.assertEqual(collector.file_mode('etc/init.d/bm-agent'), 0o755)
        self.assertEqual(collector.file_mode('usr/sbin/bm-agent'), 0o755)
        self.assertEqual(collector.file_mode('usr/lib/ucode/bmfast.so'), 0o755)
        self.assertEqual(collector.file_mode('usr/share/ucode/bm/agent/main.uc'), 0o644)

    def test_bad_last_artifact_leaves_existing_output_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'packages').mkdir()
            (root / 'packages/version.json').write_text(json.dumps({'release': '3.0.0'}))
            (root / 'bin').mkdir()
            for name in ('bm-agent', 'bm-ui'):
                (root / 'bin' / (name + '-3.0.0-r1.apk')).write_bytes(b'candidate')
            output = root / 'out'
            output.mkdir()
            (output / 'bm-agent-3.0.0-r1.apk').write_bytes(b'previous')
            with mock.patch.object(collector, 'verify_artifact', side_effect=['noarch', ValueError('bad payload')]):
                with self.assertRaisesRegex(ValueError, 'bad payload'):
                    collector.collect(root, root, output, ['bm-agent', 'bm-ui'])
            self.assertEqual(list(p.name for p in output.iterdir()), ['bm-agent-3.0.0-r1.apk'])
            self.assertEqual((output / 'bm-agent-3.0.0-r1.apk').read_bytes(), b'previous')


class NativeProfileTests(unittest.TestCase):
    def setUp(self):
        self.binary = b'installed-stripped-binary'
        self.profile = {'firmware': {'architecture': 'x86_64'},
                        'nativeSha256': collector.digest(self.binary), 'autoQualified': False}
        self.catalogue = {'schema': 1, 'profiles': [self.profile]}

    def test_installed_payload_matches_even_before_automatic_qualification(self):
        collector.verify_native_profile(self.catalogue, 'x86_64', self.binary)
        self.assertFalse(self.profile['autoQualified'])

    def test_hash_of_unstripped_build_copy_cannot_bless_installed_payload(self):
        self.profile['nativeSha256'] = collector.digest(b'original-with-debug')
        with self.assertRaisesRegex(ValueError, 'Installed native payload checksum differs'):
            collector.verify_native_profile(self.catalogue, 'x86_64', self.binary)

    def test_other_architecture_build_does_not_create_or_promote_a_profile(self):
        before = copy.deepcopy(self.catalogue)
        collector.verify_native_profile(self.catalogue, 'aarch64_generic', b'arm-binary')
        self.assertEqual(self.catalogue, before)

    def test_malformed_catalogue_and_checksum_fail(self):
        for value in (None, {}, {'schema': 2, 'profiles': []}, {'schema': 1, 'profiles': {}}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'Malformed'):
                collector.verify_native_profile(value, 'x86_64', self.binary)
        self.profile['nativeSha256'] = None
        with self.assertRaisesRegex(ValueError, 'invalid binary checksum'):
            collector.verify_native_profile(self.catalogue, 'x86_64', self.binary)


if __name__ == '__main__':
    unittest.main()
