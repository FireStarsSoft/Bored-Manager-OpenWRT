"""Mandatory real-binary gate when a Linux pinned runtime is supplied.

Kept outside default test_*.py discovery: replay suite alone never qualifies
the producer. Invoke this module explicitly with the required runtime/pins.
"""
import os
import pathlib
import tempfile
import unittest

from wire_producer import BINARY_SHA256, LIBGCC_SHA256, LOADER_SHA256, qualify


class RealWireProducerTests(unittest.TestCase):
    def test_existing_pinned_strace_red_green_owned_socketpair(self):
        binary = os.environ.get('BM_WIRE_STRACE_BIN')
        pin = os.environ.get('BM_WIRE_STRACE_SHA256')
        manifest = os.environ.get('BM_WIRE_SOURCE_MANIFEST')
        manifest_sha = os.environ.get('BM_WIRE_SOURCE_MANIFEST_SHA256')
        loader = os.environ.get('BM_WIRE_LOADER')
        loader_sha = os.environ.get('BM_WIRE_LOADER_SHA256')
        libgcc = os.environ.get('BM_WIRE_LIBGCC')
        libgcc_sha = os.environ.get('BM_WIRE_LIBGCC_SHA256')
        if not binary or pin != BINARY_SHA256:
            self.fail('mandatory real gate needs BM_WIRE_STRACE_BIN and exact BM_WIRE_STRACE_SHA256')
        if os.name != 'posix':
            self.fail('mandatory real gate needs Linux Python; no fake runtime or skip')
        # TemporaryDirectory owns only this test's fresh parent; qualify owns
        # its new child. Preserve failed evidence for the calling runner.
        parent = pathlib.Path(tempfile.mkdtemp(prefix='bm-wire-producer-qualification-'))
        out = parent / 'actual'
        if not manifest or not manifest_sha:
            self.fail('mandatory real gate also needs exact frozen source manifest and pin')
        if any(value is not None for value in (loader, loader_sha, libgcc, libgcc_sha)):
            if not loader or loader_sha != LOADER_SHA256 or not libgcc or libgcc_sha != LIBGCC_SHA256:
                self.fail('explicit runtime needs all four exact existing loader/libgcc path+pin variables')
        report = qualify(binary, pin, out, source_manifest=manifest, source_manifest_sha256=manifest_sha,
                         loader=loader, loader_sha256=loader_sha, libgcc=libgcc, libgcc_sha256=libgcc_sha)
        self.assertTrue(report['complete'], str(out) + ': ' + repr(report['errors']))
        self.assertTrue(report['byteProducerQualified'])
        self.assertTrue(report['candidateOptionCapability'])
        self.assertTrue(report['legacyPointerRefusalObserved'])
        self.assertTrue(report['publicationClosed'])
        self.assertTrue((out / 'result.closed.json').is_file())
        for key in ('clockQualified', 'fdEpochQualified', 'framingQualified', 'censusQualified',
                    'deliveryQualified', 'measurementComplete', 'VMContacted', 'acceptance'):
            self.assertFalse(report[key], key)
        self.assertLessEqual(report['encodedCaptureBytes'], 8 * 1024**2)
        self.assertLessEqual(report['elapsedMonotonicNs'], 10 * 1000000000)
        self.assertTrue(all(row['cleanup']['stopped'] for row in report['runs']))
        self.assertEqual({row['profile'] for row in report['runs']}, {'legacy', 'candidate'})
        if loader:
            self.assertEqual(report['runtime']['mode'], 'owned-musl')
            self.assertEqual({p.name for p in (out / 'runtime').iterdir()}, {'libc.so', 'libgcc_s.so.1'})
            self.assertEqual(report['runtime']['copyBytes'], report['runtime']['libraryBytes'])
            self.assertLessEqual(report['runtime']['copyBytes'], 8 << 20)


if __name__ == '__main__':
    unittest.main()
