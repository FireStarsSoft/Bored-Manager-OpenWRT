"""Named ELF/runtime input replay and owned copy lifecycle; no real launch.

The fake pinned bytes below never qualify the existing binary. Linux filesystem
semantics are required for physical symlink/permission cases; no optional skip.
"""
import copy
import json
import os
import pathlib
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

import wire_producer as w
from rig_runner import save_json as real_save
import test_wire_producer_lifecycle as lifecycle


def elf_fixture(role='tracer', needed=None, interpreter=w.ELF_INTERPRETER, rpath=False):
    """Small artificial ELF grammar fixture, never an executable test input."""
    if needed is None:
        needed = list(w.RUNTIME_NAMES) if role == 'tracer' else ([] if role == 'loader' else ['libc.so'])
    strings, offsets = bytearray(b'\0'), []
    for name in needed:
        offsets.append(len(strings))
        strings.extend(name.encode() + b'\0')
    table = [(5, 768), (10, len(strings))] + [(1, n) for n in offsets]
    if rpath:
        table.append((29, 0))
    table.append((0, 0))
    headers = [(1, 5, 0, 0, 0, 1024, 1024, 4096),
               (2, 4, 512, 512, 512, 16 * len(table), 16 * len(table), 8)]
    text = interpreter.encode() + b'\0'
    if role == 'tracer':
        headers.append((3, 4, 256, 256, 256, len(text), len(text), 1))
    body = bytearray(1024)
    struct.pack_into('<16sHHIQQQIHHHHHH', body, 0, b'\x7fELF\x02\x01\x01' + b'\0' * 9,
                     3, 62, 1, 0, 64, 0, 0, 64, 56, len(headers), 0, 0, 0)
    for n, header in enumerate(headers):
        struct.pack_into('<IIQQQQQQ', body, 64 + n * 56, *header)
    body[256:256 + len(text)] = text
    for n, item in enumerate(table):
        struct.pack_into('<qQ', body, 512 + n * 16, *item)
    body[768:768 + len(strings)] = strings
    return bytes(body)


class WireRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.parent = pathlib.Path(tempfile.mkdtemp(prefix='bm-wire-runtime-unit-'))
        self.sdk = self.parent / 'sdk'
        self.sdk.mkdir(mode=0o700)
        self.loader, self.libgcc = self.sdk / 'libc.so', self.sdk / 'libgcc_s.so.1'
        self.loader.write_bytes(elf_fixture('loader'))
        self.libgcc.write_bytes(elf_fixture('libgcc'))
        self.tracer = elf_fixture()
        self.out = self.parent / 'actual'
        self.out.mkdir(mode=0o700)
        self.loader_sha, self.libgcc_sha = w.sha(self.loader.read_bytes()), w.sha(self.libgcc.read_bytes())

    def prepare(self, **changes):
        args = dict(loader=self.loader, loader_sha256=self.loader_sha,
                    libgcc=self.libgcc, libgcc_sha256=self.libgcc_sha)
        args.update(changes)
        with patch.object(w, 'LOADER_SHA256', self.loader_sha), patch.object(w, 'LIBGCC_SHA256', self.libgcc_sha):
            return w._prepare_runtime(self.tracer, **args)

    def staged(self):
        runtime = self.prepare()
        w._stage_runtime(runtime, self.out, time.monotonic_ns() + 10000000000)
        return runtime

    def test_runtime_actual_input_elf_fields_and_transitive_scope_are_decoded(self):
        runtime = self.prepare()
        self.assertEqual(runtime['elf']['interpreter'], w.ELF_INTERPRETER)
        self.assertEqual(runtime['elf']['needed'], list(w.RUNTIME_NAMES))
        self.assertEqual([v['needed'] for v in runtime['librariesELF']], [[], ['libc.so']])
        self.assertFalse(w._runtime_record(runtime)['capabilityQualified'])

    def test_runtime_elf_wrong_arch_interpreter_needed_and_library_path_refused(self):
        wrong_arch = bytearray(self.tracer)
        struct.pack_into('<H', wrong_arch, 18, 3)
        bodies = (bytes(wrong_arch), self.tracer[:200], elf_fixture(interpreter='/other/loader'),
                  elf_fixture(needed=['libc.so']), elf_fixture(needed=['libc.so', 'libgcc_s.so.1', 'extra.so']),
                  elf_fixture(rpath=True))
        for body in bodies:
            with self.subTest(body=w.sha(body)), self.assertRaises((w.ProducerError, UnicodeError)):
                w._elf_scope(body)

    def test_runtime_transitive_third_dependency_is_refused(self):
        for role in ('loader', 'libgcc'):
            with self.subTest(role=role), self.assertRaises(w.ProducerError):
                w._elf_scope(elf_fixture(role, needed=['libc.so', 'extra.so']), role)

    def test_runtime_all_partial_argument_sets_are_refused(self):
        values = (self.loader, self.loader_sha, self.libgcc, self.libgcc_sha)
        for mask in range(1, 15):
            arguments = [value if mask & (1 << n) else None for n, value in enumerate(values)]
            with self.subTest(mask=mask), self.assertRaisesRegex(w.ProducerError, 'paired'):
                w._prepare_runtime(self.tracer, *arguments)

    def test_runtime_unpinned_hashes_and_wrong_names_are_refused(self):
        with self.assertRaisesRegex(w.ProducerError, 'authorized'):
            self.prepare(loader_sha256='0' * 64)
        other = self.sdk / 'unrelated.so'
        other.write_bytes(self.loader.read_bytes())
        with self.assertRaisesRegex(w.ProducerError, 'physical parent'):
            self.prepare(loader=other)

    def test_runtime_source_paths_must_share_parent_and_original_pin(self):
        other = self.parent / 'other'
        other.mkdir()
        library = other / 'libgcc_s.so.1'
        library.write_bytes(self.libgcc.read_bytes())
        with self.assertRaisesRegex(w.ProducerError, 'physical parent'):
            self.prepare(libgcc=library)
        self.libgcc.write_bytes(b'changed named original')
        with self.assertRaisesRegex(w.ProducerError, 'pin differs'):
            self.prepare()

    def test_runtime_symlinked_input_ancestor_is_refused(self):
        alias = self.parent / 'alias'
        alias.symlink_to(self.sdk, target_is_directory=True)
        with self.assertRaises((w.ProducerError, ValueError)):
            self.prepare(loader=alias / 'libc.so', libgcc=alias / 'libgcc_s.so.1')

    def test_runtime_default_missing_interpreter_is_refusal_without_launch(self):
        with patch.object(w, 'ELF_INTERPRETER', '/private/absent/ld-musl-x86_64.so.1'):
            body = elf_fixture(interpreter=w.ELF_INTERPRETER)
            with self.assertRaises((FileNotFoundError, ValueError)):
                w._prepare_runtime(body)

    def test_runtime_owned_two_file_copies_have_pins_private_modes_and_fixed_argv(self):
        # SDK siblings are allowed; the newly owned library directory is exact.
        (self.sdk / 'other-sdk-library.so').write_bytes(b'not opened by tool')
        runtime = self.staged()
        directory = self.out / 'runtime'
        self.assertEqual({p.name for p in directory.iterdir()}, set(w.RUNTIME_NAMES))
        self.assertEqual(runtime['copyBytes'], runtime['libraryBytes'])
        self.assertEqual([p['sha256'] for p in runtime['copyPins']], [self.loader_sha, self.libgcc_sha])
        self.assertEqual(w._runtime_argv(runtime, '/private/pinned-strace'),
                         [str(directory / 'libc.so'), '--library-path', str(directory), '/private/pinned-strace'])
        self.assertEqual(directory.stat().st_mode & 0o077, 0)
        self.assertEqual((directory / 'libc.so').stat().st_mode & 0o777, 0o500)
        self.assertEqual((directory / 'libgcc_s.so.1').stat().st_mode & 0o777, 0o400)
        w._verify_runtime(runtime)

    def test_runtime_extra_owned_entry_and_wide_copy_permissions_are_refused(self):
        runtime = self.staged()
        extra = self.out / 'runtime' / 'extra.so'
        extra.write_bytes(b'unowned library entry')
        with self.assertRaisesRegex(w.ProducerError, 'extra entries'):
            w._verify_runtime(runtime)
        extra.unlink()
        (self.out / 'runtime' / 'libgcc_s.so.1').chmod(0o644)
        with self.assertRaises(w.ProducerError):
            w._verify_runtime(runtime)

    def test_runtime_original_and_copy_drift_have_independent_closing_fences(self):
        runtime = self.staged()
        self.loader.write_bytes(b'original drift')
        with self.assertRaisesRegex(w.ProducerError, 'drift'):
            w._verify_runtime(runtime)
        copied = self.out / 'runtime' / 'libgcc_s.so.1'
        copied.chmod(0o600)
        copied.write_bytes(b'copy drift')
        # The named copy read is also independently pin-checked.
        with self.assertRaisesRegex(w.ProducerError, 'drift'):
            w._verify_pins(runtime['copyPins'])

    def test_runtime_combined_staging_byte_cap_does_not_raise_capture_cap(self):
        with patch.object(w, 'MAX_RUNTIME_BYTES', 1500), self.assertRaisesRegex(w.ProducerError, 'byte cap'):
            self.prepare()
        self.assertEqual(w.MAX_BYTES, 8 << 20)
        self.assertEqual(w.MAX_SECONDS, 10)

    def test_runtime_stage_uses_exclusive_new_directory(self):
        (self.out / 'runtime').mkdir(mode=0o700)
        with self.assertRaises(FileExistsError):
            w._stage_runtime(self.prepare(), self.out, time.monotonic_ns() + 10000000000)

    def test_runtime_stage_short_write_keeps_unverified_copy_census_unknown(self):
        runtime = self.prepare()
        class ShortFile:
            def __enter__(self): return self
            def __exit__(self, *unused): pass
            def write(self, body): return len(body) - 1
        with patch.object(pathlib.Path, 'open', return_value=ShortFile()):
            with self.assertRaisesRegex(w.ProducerError, 'short write'):
                w._stage_runtime(runtime, self.out, time.monotonic_ns() + 10000000000)
        record = w._runtime_record(runtime)
        self.assertIsNone(record['copyBytes'])
        self.assertEqual(record['knownCopyBytes'], 0)
        self.assertEqual(record['unverifiedCopies'], list(w.RUNTIME_NAMES))

    def test_runtime_stage_fsync_failure_retains_partial_owned_file_without_false_census(self):
        runtime = self.prepare()
        with patch.object(w.os, 'fsync', side_effect=OSError('original owned-copy fsync error')):
            with self.assertRaisesRegex(OSError, 'original owned-copy'):
                w._stage_runtime(runtime, self.out, time.monotonic_ns() + 10000000000)
        self.assertTrue((self.out / 'runtime' / 'libc.so').exists())
        record = w._runtime_record(runtime)
        self.assertFalse(record['copyCensusComplete'])
        self.assertIsNone(record['copyBytes'])

    def test_runtime_stage_deadline_covers_copy_and_final_fence(self):
        runtime = self.prepare()
        with patch.object(w.time, 'monotonic_ns', side_effect=(100, 100, 201)):
            with self.assertRaisesRegex(TimeoutError, 'closing staging'):
                w._stage_runtime(runtime, self.out, 200)
        self.assertEqual(runtime['copyBytes'], runtime['libraryBytes'])

    def test_runtime_restore_reopens_original_and_copy_pins_and_refuses_redirect(self):
        runtime = self.staged()
        record = w._runtime_record(runtime)
        with patch.object(w, 'LOADER_SHA256', self.loader_sha), patch.object(w, 'LIBGCC_SHA256', self.libgcc_sha):
            restored = w._restore_runtime(record, self.tracer, self.out)
            self.assertEqual(w._runtime_record(restored), record)
            redirected = copy.deepcopy(record)
            redirected['directory'] = str(self.sdk)
            with self.assertRaisesRegex(w.ProducerError, 'path drift'):
                w._restore_runtime(redirected, self.tracer, self.out)
            record['elf']['needed'].append('extra.so')
            with self.assertRaisesRegex(w.ProducerError, 'record differs'):
                w._restore_runtime(record, self.tracer, self.out)

    def test_runtime_owned_child_environment_excludes_loader_injection(self):
        with patch.dict(w.os.environ, {'LD_PRELOAD': '/unowned.so', 'LD_LIBRARY_PATH': '/unowned',
                                      'LD_AUDIT': '/unowned.so', 'BM_FIXTURE': 'retained'}, clear=True):
            self.assertEqual(w._tracer_environment(), {'BM_FIXTURE': 'retained'})

    def test_runtime_qualifier_postpublication_original_or_copy_drift_is_durable_false(self):
        for which in ('original', 'copy'):
            with self.subTest(which=which):
                runtime = self.prepare()
                fixture = lifecycle.WireLifecycleTests('test_qualifier_happy_fake_transport_has_matching_receipt_and_scoped_counts')
                fixture.setUp()
                def writer(path, value):
                    real_save(path, value)
                    if path.name == 'result.json' and value.get('complete'):
                        target = self.libgcc if which == 'original' else fixture.out / 'runtime' / 'libgcc_s.so.1'
                        target.chmod(0o600)
                        target.write_bytes(b'postpublication runtime drift')
                result = fixture.run_qualifier(writer, extra=(('_prepare_runtime', lambda *unused: runtime),))
                self.assertFalse(result['complete'])
                self.assertFalse(fixture.disk()['byteProducerQualified'])
                self.assertIn('drift', result['error'])
                self.assertTrue((fixture.out / 'unclosed-result.json').is_file())
                # Restore only this test-owned original for the next subcase.
                self.libgcc.write_bytes(elf_fixture('libgcc'))


if __name__ == '__main__':
    unittest.main()
