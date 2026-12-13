"""Drive the application's shipped ucode validator against real tar bytes."""
import io
import json
import os
import pathlib
import subprocess
import tarfile
import tempfile
import unittest


class BundleArchive(unittest.TestCase):
    def check_archive(self, entries, accepted=False, transform=lambda data: data):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            for name, body, kind in entries:
                entry = tarfile.TarInfo(name)
                entry.type = kind
                entry.mode = 0o644
                entry.size = len(body) if kind == tarfile.REGTYPE else 0
                if kind in [tarfile.SYMTYPE, tarfile.LNKTYPE]:
                    entry.linkname = '/etc/passwd'
                archive.addfile(entry, io.BytesIO(body))
        with tempfile.TemporaryDirectory(prefix='bm-tar-test-') as work:
            pathlib.Path(work, 'bundle.tar').write_bytes(transform(raw.getvalue()))
            result = subprocess.run([os.environ['UCODE_BIN'], '-L', os.environ['UCODE_FS_DIR'] + '/*.so',
                                     os.environ['BUNDLE_VALIDATOR']], cwd=work, capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
            if accepted:
                subprocess.run(['busybox', 'tar', '-xf', 'bundle.tar'], cwd=work, check=True)
                self.assertEqual(pathlib.Path(work, 'bm-agent.apk').read_bytes(), b'package bytes')

    def entries(self, name='bm-agent.apk', kind=tarfile.REGTYPE):
        manifest = json.dumps({'packages': [{'file': name}]}).encode()
        return [('bm-packages.json', manifest, tarfile.REGTYPE), (name, b'package bytes', kind)]

    def test_valid_ustar_extracts_with_busybox(self):
        self.check_archive(self.entries(), accepted=True)

    def test_unsafe_paths_and_link_types(self):
        for name in ['../escaped.apk', '/tmp/escaped.apk', 'sub/pkg.apk', '-option.apk']:
            with self.subTest(name=name):
                self.check_archive(self.entries(name))
        for kind in [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE]:
            with self.subTest(kind=kind):
                self.check_archive(self.entries(kind=kind))

    def test_duplicate_unlisted_and_missing_entries(self):
        entries = self.entries()
        self.check_archive(entries + [entries[1]])
        self.check_archive(entries + [('extra.apk', b'extra', tarfile.REGTYPE)])
        self.check_archive(entries[:1])

    def test_bad_checksum_truncation_and_trailing_archive(self):
        self.check_archive(self.entries(), transform=lambda raw: b'x' + raw[1:])
        self.check_archive(self.entries(), transform=lambda raw: raw[:-1])
        self.check_archive(self.entries(), transform=lambda raw: raw[:2048])
        self.check_archive(self.entries(), transform=lambda raw: raw + b'x' * 512)

    def test_nonobject_manifest_is_refused(self):
        self.check_archive([('bm-packages.json', b'null', tarfile.REGTYPE), self.entries()[1]])


if __name__ == '__main__':
    unittest.main()
