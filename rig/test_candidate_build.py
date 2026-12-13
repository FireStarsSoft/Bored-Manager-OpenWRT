import hashlib
import json
import pathlib
import runpy
import tempfile
import unittest

tool = runpy.run_path(str(pathlib.Path(__file__).with_name('build-candidate.py')))


class CandidateBuildTests(unittest.TestCase):
    def test_retained_native_requires_same_sources_firmware_target_and_unchanged_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); (root/'apks').mkdir(); (root/'candidate/source').mkdir(parents=True)
            artifact = root/'apks/bm-native-3.0.0-r1_x86_64.apk'; artifact.write_bytes(b'previous verified artifact')
            hashes = {name: 'a'*64 for name in ['packages/bm-native/Makefile', 'packages/bm-native/src/bmfast.c',
                      'packages/version.json', 'packages/bm-agent/files/usr/share/bm/native-compat.json']}
            manifest = root/'candidate/source-hashes.json'; manifest.write_text(json.dumps(hashes))
            report = dict(complete=True, sourceDrift=[], manifestUnchanged=True, target='x86/64', firmware='25.12.5',
                          source=str(root/'candidate/source'), sourceManifestSha256=tool['sha'](manifest),
                          apks=[dict(file=artifact.name, sha256=tool['sha'](artifact))])
            file = root/'result.json'
            def check(value, current=hashes):
                file.write_text(json.dumps(value))
                return tool['retained_native_input'](file, current, 'x86/64', '25.12.5')
            selected, proof = check(report)
            self.assertEqual(selected, artifact)
            self.assertEqual(proof['apkSha256'], tool['sha'](artifact))
            for changes in [dict(complete=False), dict(sourceDrift=['changed']), dict(manifestUnchanged=False),
                            dict(target='armsr/armv8'), dict(firmware='25.12.4'), dict(sourceManifestSha256='b'*64),
                            dict(apks=[]), dict(apks=report['apks']*2)]:
                with self.subTest(changes=changes), self.assertRaises(ValueError): check({**report, **changes})
            for name in hashes:
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'differs'):
                    check(report, {**hashes, name: 'b'*64})
            with self.assertRaises(ValueError): check(report, {**hashes, 'packages/bm-native/src/new.c': 'a'*64})
            self.assertEqual(check(report, {**hashes, 'packages/bm-wanbind/changed.uc': 'b'*64})[0], artifact)
            artifact.write_bytes(b'drift')
            with self.assertRaisesRegex(ValueError, 'APK changed'): check(report)

    def test_manifest_rejects_traversal_missing_inputs_modified_and_unsealed_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            names = ['package.json', 'rig/collect-packages.py', 'rig/sdk-check.py', 'rig/sdk-config.py',
                     *['packages/' + name + '/Makefile' for name in tool['NAMES']]]
            hashes = {}
            for name in names:
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b'fixture')
                hashes[name] = hashlib.sha256(b'fixture').hexdigest()
            self.assertEqual(set(tool['manifest_files'](root, hashes)), set(names))
            self.assertEqual(tool['source_drift'](root, hashes), [])
            for bad in ['../outside', '/etc/passwd', 'C:/private', 'rig\\escaped']:
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    tool['manifest_files'](root, {**hashes, bad: hashes[names[0]]})
            with self.assertRaisesRegex(ValueError, 'lacks build source'):
                tool['manifest_files'](root, {k: v for k, v in hashes.items() if k != 'package.json'})
            (root / names[0]).write_bytes(b'changed')
            self.assertEqual(tool['source_drift'](root, hashes), ['package.json'])
            (root / 'packages/new-source.uc').write_bytes(b'not sealed')
            self.assertIn('unsealed build input: packages/new-source.uc', tool['source_drift'](root, hashes))

    def test_build_refuses_overlapping_trees_or_redirected_sdk_feed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source, base, out = root / 'source', root / 'sdk-base', root / 'evidence'
            sdk = base / 'sdk'
            links = sdk / 'package/feeds/bm'
            links.mkdir(parents=True)
            feed = base / 'packages'
            feed.mkdir()
            for name in tool['NAMES']:
                (feed / name).mkdir()
                (links / name).symlink_to(feed / name, target_is_directory=True)
            self.assertEqual(tool['validate_layout'](source, base, out), (sdk, feed))
            for bad_source, bad_out in [(base / 'source', out), (root, out), (source, source / 'out'), (source, base / 'out')]:
                with self.assertRaisesRegex(ValueError, 'separate trees'):
                    tool['validate_layout'](bad_source, base, bad_out)
            (links / 'bm-agent').unlink()
            (links / 'bm-agent').symlink_to(root / 'unrelated', target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'pinned feed'):
                tool['validate_layout'](source, base, out)


if __name__ == '__main__':
    unittest.main()
