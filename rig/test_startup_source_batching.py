"""Real local source fences; APK inspection leaves are controlled, never a VM claim."""
import contextlib
import hashlib
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import package_idle_upgrade as idle


@unittest.skipUnless(os.name == 'posix', 'qualified nofollow reader requires POSIX')
class StartupSourceBatchingTests(unittest.TestCase):
    def fixture(self, root, names=('data/one',)):
        source = root/'source'
        source.mkdir()
        manifest = {}
        for name in names:
            file = source/name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b'original')
            manifest[name] = hashlib.sha256(b'original').hexdigest()
        path = root/'source-hashes.json'
        path.write_text(json.dumps(manifest), encoding='utf-8')
        return source, manifest, idle.read_file(path)[1]

    def verify(self, mode, source, manifest_pin):
        if mode == 'frozen':
            with patch.object(idle, 'RIG', source/'rig'):
                return idle.frozen_source(manifest_pin['sha256'])
        # Exercise inspect_artifacts' actual physical-source loop while keeping
        # package enumeration/readiness outside this source-reader regression.
        report = source.parent/'build.json'
        report.write_text(json.dumps(dict(source=str(source),
            sourceManifestSha256=manifest_pin['sha256'])), encoding='utf-8')
        wanted = idle.read_file(report)[1]['sha256']
        with patch.object(idle, 'artifact_rows', return_value=[]), \
                patch.object(idle, 'NAMES', frozenset()), \
                patch.object(idle, 'artifact_readiness', return_value=({}, [])):
            return idle.inspect_artifacts(report, wanted, [], source.parent)

    def test_both_startup_loops_read_fresh_full_bodies_on_every_call(self):
        for mode in ('frozen', 'artifacts'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                source, manifest, pin = self.fixture(pathlib.Path(tmp).resolve())
                original_batch = idle.file_read_batch
                seen = []
                @contextlib.contextmanager
                def observed():
                    with original_batch() as read:
                        def fresh(path, cap):
                            seen.append((str(path), cap))
                            return read(path, cap)
                        yield fresh
                with patch.object(idle, 'file_read_batch', side_effect=observed):
                    self.verify(mode, source, pin)
                    (source/'data/one').write_bytes(b'mutated!')
                    with self.assertRaisesRegex(ValueError, 'source (drift|body)'):
                        self.verify(mode, source, pin)
                self.assertEqual(seen, [(str(source/'data/one'), 32 << 20)] * 2)

    def test_post_read_body_or_ancestor_drift_refuses_without_fallback(self):
        for mode in ('frozen', 'artifacts'):
            for fault in ('body', 'ancestor'):
                with self.subTest(mode=mode, fault=fault), tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp).resolve()
                    source, manifest, pin = self.fixture(root)
                    original_batch, original_read = idle.file_read_batch, idle.read_file
                    legacy_source_reads = []
                    def legacy(path, cap=32 << 20):
                        if pathlib.Path(path).is_relative_to(source):
                            legacy_source_reads.append(str(path))
                        return original_read(path, cap)
                    @contextlib.contextmanager
                    def drifting():
                        with original_batch() as read:
                            def fresh(path, cap):
                                value = read(path, cap)
                                if fault == 'body':
                                    pathlib.Path(path).write_bytes(b'mutated!')
                                else:
                                    (source/'data').rename(source/'original-data')
                                    other = root/'other'
                                    other.mkdir()
                                    (other/'one').write_bytes(b'original')
                                    (source/'data').symlink_to(other, target_is_directory=True)
                                return value
                            yield fresh
                    with patch.object(idle, 'file_read_batch', side_effect=drifting), \
                            patch.object(idle, 'read_file', side_effect=legacy):
                        with self.assertRaises(ValueError):
                            self.verify(mode, source, pin)
                    self.assertEqual(legacy_source_reads, [])

    def test_legacy_4000_leaf_graph_still_uses_original_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, manifest, pin = self.fixture(pathlib.Path(tmp).resolve(),
                tuple('f'+str(i) for i in range(4000)))
            original_read = idle.read_file
            source_reads = []
            def legacy(path, cap=32 << 20):
                if pathlib.Path(path).is_relative_to(source):
                    source_reads.append((str(path), cap))
                return original_read(path, cap)
            with patch.object(idle, 'file_read_batch', side_effect=AssertionError('not eligible')), \
                    patch.object(idle, 'read_file', side_effect=legacy):
                self.verify('frozen', source, pin)
            self.assertEqual(len(source_reads), 4000)
            self.assertTrue(all(cap == 32 << 20 for unused, cap in source_reads))

    def test_legacy_ancestor_graph_still_uses_original_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, manifest, pin = self.fixture(pathlib.Path(tmp).resolve(),
                tuple('d'+str(i)+'/one' for i in range(513)))
            with patch.object(idle, 'file_read_batch', side_effect=AssertionError('not eligible')):
                self.verify('frozen', source, pin)

    def test_aggregate_eligibility_does_not_narrow_legacy_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, manifest, unused = self.fixture(pathlib.Path(tmp).resolve(),
                tuple('f'+str(i) for i in range(9)))
            for name in manifest:
                with (source/name).open('r+b') as stream:
                    stream.truncate(32 << 20)
            # Real sparse-file sizes select the reader without allocating or
            # reading 288 MiB. This proves routing, not aggregate body hashing.
            with patch.object(idle, 'file_read_batch', side_effect=AssertionError('not eligible')):
                with idle.startup_source_reader(source, manifest) as read:
                    self.assertIs(read, idle.read_file)

    def test_original_graph_and_per_leaf_caps_still_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            source, manifest, pin = self.fixture(root)
            manifest.update({('f'+str(i)): '0'*64 for i in range(4000)})
            path = root/'source-hashes.json'
            path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'manifest graph'):
                self.verify('frozen', source, idle.read_file(path)[1])
            with (source/'data/one').open('r+b') as stream:
                stream.truncate((32 << 20) + 1)
            with idle.startup_source_reader(source, {'data/one': '0'*64}) as read:
                with self.assertRaisesRegex(ValueError, 'input exceeds byte limit'):
                    read(source/'data/one', 32 << 20)

    def test_redirected_leaf_and_invalid_payload_path_still_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            source, manifest, pin = self.fixture(root)
            target = root/'target'
            target.write_bytes(b'original')
            (source/'data/one').unlink()
            (source/'data/one').symlink_to(target)
            with self.assertRaises(ValueError):
                self.verify('frozen', source, pin)
            with self.assertRaisesRegex(ValueError, 'payload path'):
                with idle.startup_source_reader(source, {'../escape': '0'*64}):
                    self.fail('unsafe graph admitted')


if __name__ == '__main__':
    unittest.main()
