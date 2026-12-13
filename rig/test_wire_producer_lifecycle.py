"""Actual qualifier/guard functions with explicit fake child transport.

No test result qualifies a real binary. The separate real gate is mandatory.
The baseline oracle can bind the same tests to the pinned immutable V1 module.
"""
import contextlib
import json
import os
import pathlib
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import wire_producer as w
from host_underlay import read_file
from rig_runner import save_json as real_save
from test_wire_producer import hx, iov, msg, record


class FakeWitness:
    def __init__(self, pins):
        self.pins = pins
        self.manifest = pins[0]

    def verify(self):
        for pin in self.pins:
            if read_file(pin['path'], 32 << 20)[1] != pin:
                raise w.ProducerError('fixture named source drift')

    def record(self):
        return dict(manifest=self.manifest, fullSourceScan=False, fixtureFakeTransport=True)


def transcript():
    parts = (b'a' * 17, b'b' * 23)
    lines = [record('read', '199, %s, 1' % hx(b'a'), 1),
             record('write', '198, %s, 1' % hx(b'a'), 1),
             record('readv', '199, %s, 2' % iov((b'a', b'b')), 2),
             record('writev', '198, %s, 2' % iov((b'a', b'b')), 2),
             record('recvfrom', '199, %s, 1, 0, NULL, NULL' % hx(b'a'), 1),
             record('sendto', '198, %s, 1, 0, NULL, 0' % hx(b'a'), 1),
             record('recvmsg', '199, %s, 0' % msg((b'a', b'b')), 2),
             record('sendmsg', '198, %s, 0' % msg((b'a', b'b')), 2),
             record('recvfrom', '199, 0x1234, 1, 0, NULL, NULL', -1, ' EAGAIN (Resource temporarily unavailable)'),
             record('writev', '198, %s, 2' % iov(parts), 20)]
    rows = [w.parse_record(line) for line in lines]
    fields = ('syscall', 'fd', 'returned', 'errno', 'iovecHex', 'declaredLengths', 'successfulHex')
    receipt = dict(schema=1, fixture=w.FIXTURE_NAME, complete=True, pid=123, fds=list(w.FDS),
                   partialIovecObserved=True, records=[{k: row[k] for k in fields} for row in rows])
    return b''.join(lines), json.dumps(receipt).encode() + b'\n'


class WireLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.parent = pathlib.Path(tempfile.mkdtemp(prefix='bm-wire-lifecycle-unit-'))
        self.source = self.parent / 'source' / 'rig'
        self.source.mkdir(parents=True)
        self.module = self.source / 'wire_producer.py'
        self.module.write_bytes(b'# explicit fake source transport fixture\n')
        self.binary = self.parent / 'fixture-tracer'
        self.binary.write_bytes(b'fake tracer bytes, never executed')
        self.binary.chmod(0o700)
        self.python = self.parent / 'fixture-python'
        self.python.write_bytes(b'fake python bytes, never executed')
        self.python.chmod(0o700)
        self.manifest = self.parent / 'source-hashes.json'
        self.manifest.write_bytes(b'{"fixtureFakeTransport": true}\n')
        self.witness = FakeWitness([read_file(p, 1 << 20)[1] for p in (self.manifest, self.module)])
        self.out = self.parent / 'actual'
        self.fail_launch = self.missing_guard = self.missing_channel = self.bad_cleanup = False
        self.calls = []
        self.trace, self.receipt = transcript()

    def fake_command(self, argv, **options):
        profile, out = argv[4], pathlib.Path(argv[5])
        self.calls.append(profile)
        row = options['record']
        row.update(cleanup=dict(stopped=not self.bad_cleanup, errors=['owned cleanup failed'] if self.bad_cleanup else []),
                   exit=0, state='finished')
        for name, body in (('trace', self.trace if profile == 'candidate' else record('write', '198, 0x1234, 1', 1)),
                           ('fixture', self.receipt), ('diagnostic', b'')):
            if self.missing_channel and name == 'fixture':
                continue
            (out / (profile + '.' + name)).write_bytes(body)
        if not self.missing_guard:
            channels = {name: dict(bytes=(out / (profile + '.' + name)).stat().st_size, truncated=False)
                        for name in ('trace', 'fixture', 'diagnostic') if (out / (profile + '.' + name)).exists()}
            guard = dict(schema=1, complete=True, publicationClosed=True, elapsedMonotonicNs=100,
                         encodedBytes=sum(v['bytes'] for v in channels.values()), channels=channels,
                         pendingRecordBytes=dict.fromkeys(channels, 0), primaryError=None, exitCode=0)
            guard_path = out / (profile + '.guard.json')
            real_save(guard_path, guard)
            real_save(out / (profile + '.guard.closed.json'),
                      dict(schema=1, complete=True, resultPin=read_file(guard_path, 1 << 20)[1],
                           requiresActualExit0=True, resultPublicationElapsedNs=100))
        if self.fail_launch:
            raise TimeoutError('original launcher timeout')
        return dict(stdout=b'', stderr=b'', record=row)

    def run_qualifier(self, writer=real_save, extra=()):
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(w, 'BINARY_SHA256', w.sha(self.binary.read_bytes())))
            stack.enter_context(patch.object(w.sys, 'executable', str(self.python)))
            stack.enter_context(patch.object(w, '__file__', str(self.module)))
            stack.enter_context(patch.object(w, 'bounded_command', side_effect=self.fake_command))
            stack.enter_context(patch.object(w, 'save_json', side_effect=writer))
            if hasattr(w, 'SourceWitness'):
                stack.enter_context(patch.object(w, 'SourceWitness', return_value=self.witness))
                stack.enter_context(patch.object(w, '_linux_required', return_value=None))
                if hasattr(w, '_prepare_runtime'):
                    stack.enter_context(patch.object(w, '_prepare_runtime', return_value=dict(
                        schema=1, mode='direct', elf=dict(fixtureFakeTransport=True), librariesELF=[],
                        originalPins=[], copyPins=[], directory=None, libraryBytes=0, copyBytes=0, bodies={})))
                for target, replacement in extra:
                    stack.enter_context(patch.object(w, target, replacement))
                return w.qualify(self.binary, w.BINARY_SHA256, self.out, source_manifest=self.manifest,
                                 source_manifest_sha256=self.witness.manifest['sha256'])
            # The immutable V1 oracle exercises its actual production function,
            # not a copied implementation or a missing-new-helper failure.
            for target, replacement in extra:
                stack.enter_context(patch.object(w, target, replacement))
            return w.qualify(self.binary, w.BINARY_SHA256, self.out)

    def disk(self):
        return json.loads((self.out / 'result.json').read_text())

    def test_qualifier_launcher_error_survives_missing_guard_and_reads_partial_raw(self):
        self.fail_launch = self.missing_guard = True
        result = self.run_qualifier()
        self.assertIn('original launcher timeout', result.get('error', ''))
        self.assertFalse(result['complete'])
        self.assertGreater(result.get('knownEncodedCaptureBytes', -1), 0)
        self.assertTrue(all('tracePin' in row for row in result['runs']))
        self.assertTrue(any('guard-read' in e['stage'] for e in result['secondaryErrors']))

    def test_qualifier_missing_raw_keeps_unknown_total_and_known_subtotal(self):
        self.fail_launch = self.missing_guard = self.missing_channel = True
        result = self.run_qualifier()
        self.assertIsNone(result['encodedCaptureBytes'])
        self.assertGreater(result['knownEncodedCaptureBytes'], 0)
        self.assertIn('legacy.fixture', result['unreadCaptureChannels'])
        self.assertFalse(self.disk()['complete'])

    def test_qualifier_cleanup_error_prevents_closed_green(self):
        self.bad_cleanup = True
        result = self.run_qualifier()
        self.assertFalse(result['complete'])
        self.assertIn('cleanup', result['error'])
        self.assertFalse(self.disk()['byteProducerQualified'])

    def test_qualifier_true_saved_receipt_requires_actual_owner_and_tracer_exit_zero(self):
        for which in ('owner', 'tracer'):
            with self.subTest(which=which):
                self.out = self.parent / which
                def nonzero_saved_green(argv, **options):
                    result = self.fake_command(argv, **options)
                    if which == 'owner':
                        options['record']['exit'] = 1
                    else:
                        path = self.out / (argv[4] + '.guard.json')
                        guard = json.loads(path.read_text())
                        guard['exitCode'] = 1
                        real_save(path, guard)
                        closed_path = self.out / (argv[4] + '.guard.closed.json')
                        closed = json.loads(closed_path.read_text())
                        closed['resultPin'] = read_file(path, 1 << 20)[1]
                        real_save(closed_path, closed)
                    return result
                result = self.run_qualifier(extra=(('bounded_command', nonzero_saved_green),))
                self.assertFalse(result['complete'])
                self.assertIn('exit', result['error'])
                self.assertFalse(self.disk()['byteProducerQualified'])

    def test_qualifier_commit_then_raise_leaves_false_disk_and_unclosed_candidate(self):
        committed = []
        def writer(path, value):
            real_save(path, value)
            if path.name == 'result.json' and value.get('complete') and not committed:
                committed.append(path)
                raise RuntimeError('writer committed then raised')
        try:
            result = self.run_qualifier(writer)
        except RuntimeError:
            result = None
        self.assertTrue(committed)
        self.assertFalse(self.disk()['complete'])
        self.assertIsNotNone(result)
        self.assertFalse(result['publicationClosed'])
        self.assertTrue((self.out / 'unclosed-result.json').is_file())

    def test_qualifier_slow_final_result_write_hits_actual_postwrite_deadline(self):
        clock = [100000000000]
        def writer(path, value):
            real_save(path, value)
            if path.name == 'result.json' and value.get('complete'):
                clock[0] += 11000000000
        with patch.object(w.time, 'monotonic_ns', side_effect=lambda: clock[0]):
            result = self.run_qualifier(writer)
        self.assertFalse(self.disk()['complete'])
        self.assertFalse(result['publicationClosed'])
        self.assertGreaterEqual(result['elapsedMonotonicNs'], 11000000000)

    def test_qualifier_source_drift_after_green_write_is_not_published_closed(self):
        def writer(path, value):
            real_save(path, value)
            if path.name == 'result.json' and value.get('complete'):
                self.module.write_bytes(b'# changed during publication\n')
        result = self.run_qualifier(writer)
        self.assertFalse(self.disk()['complete'])
        self.assertFalse(result['publicationClosed'])
        self.assertIn('drift', result['error'])

    def test_qualifier_raw_drift_after_green_write_is_not_published_closed(self):
        def writer(path, value):
            real_save(path, value)
            if path.name == 'result.json' and value.get('complete'):
                (self.out / 'candidate.trace').write_bytes(b'changed\n')
        result = self.run_qualifier(writer)
        self.assertFalse(self.disk()['complete'])
        self.assertFalse(result['publicationClosed'])
        self.assertIn('drift', result['error'])

    def test_qualifier_binary_runtime_drift_after_green_write_is_not_published_closed(self):
        def writer(path, value):
            real_save(path, value)
            if path.name == 'result.json' and value.get('complete'):
                self.binary.write_bytes(b'changed binary runtime')
        result = self.run_qualifier(writer)
        self.assertFalse(self.disk()['complete'])
        self.assertFalse(result['publicationClosed'])
        self.assertIn('drift', result['error'])

    def test_qualifier_parse_publication_error_cannot_replace_execution_primary(self):
        self.fail_launch = True
        def writer(path, value):
            if path.name.endswith('.parsed.json'):
                raise OSError('secondary parsed publication failure')
            real_save(path, value)
        result = self.run_qualifier(writer)
        self.assertIn('original launcher timeout', result['error'])
        self.assertTrue(any(e['stage'].endswith('parse-publication') for e in result['secondaryErrors']))
        self.assertGreater(result['knownEncodedCaptureBytes'], 0)

    def test_qualifier_false_republish_failure_retains_only_unclosed_green(self):
        green = [False]
        def writer(path, value):
            if path.name == 'result.json' and green[0] and not value.get('complete'):
                raise OSError('false republish refused')
            real_save(path, value)
            if path.name == 'result.json' and value.get('complete'):
                green[0] = True
                raise RuntimeError('original committed publication failure')
        try:
            result = self.run_qualifier(writer)
        except RuntimeError:
            result = None
        self.assertFalse((self.out / 'result.json').exists())
        self.assertTrue((self.out / 'unclosed-result.json').is_file())
        self.assertIsNotNone(result)
        self.assertIn('original committed publication failure', result['error'])
        self.assertTrue(any(e['stage'] == 'failed-verdict-publication' for e in result['secondaryErrors']))

    def test_qualifier_closed_receipt_write_is_inside_deadline(self):
        clock = [100000000000]
        def writer(path, value):
            real_save(path, value)
            if path.name == 'result.closed.json':
                clock[0] += 11000000000
        with patch.object(w.time, 'monotonic_ns', side_effect=lambda: clock[0]):
            result = self.run_qualifier(writer)
        self.assertFalse(result['complete'])
        self.assertFalse(self.disk()['complete'])
        self.assertFalse((self.out / 'result.closed.json').exists())
        self.assertTrue((self.out / 'unclosed-result.closed.json').is_file())

    def test_qualifier_happy_fake_transport_has_matching_receipt_and_scoped_counts(self):
        result = self.run_qualifier()
        self.assertTrue(result['complete'])
        self.assertTrue(result['publicationClosed'])
        closed = json.loads((self.out / 'result.closed.json').read_text())
        self.assertEqual(closed['resultPin'], read_file(self.out / 'result.json', 32 << 20)[1])
        self.assertGreaterEqual(result['elapsedMonotonicNs'], closed['resultPublicationElapsedNs'])
        self.assertTrue(result['sourceProvenance']['fixtureFakeTransport'])
        self.assertEqual(self.calls, ['legacy', 'candidate'])
        self.assertEqual(result['encodedCaptureBytes'], result['knownEncodedCaptureBytes'])
        self.assertFalse(result['measurementComplete'])


class FakePipe:
    def __init__(self, fd, close_error=False):
        self.fd, self.close_error = fd, close_error
    def fileno(self): return self.fd
    def close(self):
        if self.close_error: raise OSError('secondary stream close failure')


class FakeChild:
    def __init__(self, cleanup_error=False, close_error=False):
        self.pid, self.returncode, self.cleanup_error = 1234, 0, cleanup_error
        self.stdout, self.stderr = FakePipe(200, close_error), FakePipe(201)
    def poll(self): return None if self.cleanup_error else self.returncode
    def wait(self, timeout=None):
        if self.cleanup_error: raise subprocess.TimeoutExpired('owned fixture', timeout)
        return self.returncode
    def terminate(self): pass
    def kill(self): pass


class FakeSelector:
    def __init__(self): self.mapping = {}
    def __enter__(self): return self
    def __exit__(self, *unused): pass
    def register(self, fd, unused): self.mapping[fd] = SimpleNamespace(fd=fd)
    def unregister(self, fd): del self.mapping[fd]
    def get_map(self): return self.mapping
    def select(self, unused): return [(key, None) for key in tuple(self.mapping.values())]


class WireGuardLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.out = pathlib.Path(tempfile.mkdtemp(prefix='bm-wire-guard-unit-'))
        self.manifest = self.out / 'manifest.json'
        self.manifest.write_bytes(b'{}\n')
        self.pin = read_file(self.manifest, 1024)[1]
        self.witness = FakeWitness([self.pin])
        self.raw = {100: [b'one\n', b''], 200: [b'fixture\n', b''], 201: [b'']}
        self.child = FakeChild()

    def run_guard(self, writer=real_save, popen_error=None, cap=1024, record_bytes=64, read_error=False):
        def read(fd, unused):
            if read_error: raise OSError('original raw pipe read failure')
            return self.raw[fd].pop(0)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(w, '_guard_inputs', return_value=(
                dict(binary='/fixture/tracer', python='/fixture/python'), pathlib.Path('/fixture/wire.py'), [self.pin], self.witness)))
            stack.enter_context(patch.object(w.os, 'pipe', return_value=(100, 101)))
            stack.enter_context(patch.object(w.os, 'close', return_value=None))
            stack.enter_context(patch.object(w.os, 'set_blocking', return_value=None))
            stack.enter_context(patch.object(w.os, 'read', side_effect=read))
            stack.enter_context(patch.object(w.selectors, 'DefaultSelector', side_effect=FakeSelector))
            stack.enter_context(patch.object(w.subprocess, 'Popen', side_effect=popen_error, return_value=self.child))
            stack.enter_context(patch.object(w, 'save_json', side_effect=writer))
            return w._guard(self.out, 'candidate', 2, cap, 16, record_bytes)

    def guard_disk(self):
        return json.loads((self.out / 'candidate.guard.json').read_text())

    def test_guard_launcher_failure_is_primary_even_when_all_raw_reads_fail(self):
        code = self.run_guard(popen_error=OSError('original Popen launch failure'))
        result = self.guard_disk()
        self.assertEqual(code, 1)
        self.assertIn('original Popen launch failure', result['error'])
        self.assertIsNone(result['encodedBytes'])
        self.assertEqual(len(result['unreadRawChannels']), 3)

    def test_guard_pipe_failure_survives_stream_close_and_publication_failure(self):
        self.child = FakeChild(close_error=True)
        committed = [False]
        def writer(path, value):
            real_save(path, value)
            if path.name == 'candidate.guard.json' and not committed[0]:
                committed[0] = True
                raise OSError('secondary publication failure')
        code = self.run_guard(writer, read_error=True)
        result = self.guard_disk()
        self.assertEqual(code, 1)
        self.assertIn('original raw pipe read failure', result['error'])
        self.assertTrue(any('close' in e['stage'] for e in result['secondaryErrors']))
        self.assertTrue(any(e['stage'] == 'publication' for e in result['secondaryErrors']))

    def test_guard_encoded_cap_remains_primary_after_cleanup_error(self):
        self.raw[100] = [b'123456789012345\n', b'']
        self.child = FakeChild(cleanup_error=True)
        code = self.run_guard(cap=8)
        result = self.guard_disk()
        self.assertEqual(code, 1)
        self.assertIn('combined encoded byte cap', result['error'])
        self.assertTrue(any(e['stage'] == 'direct-tracer-cleanup' for e in result['secondaryErrors']))
        self.assertLessEqual((self.out / 'candidate.trace').stat().st_size, 8)

    def test_guard_record_cap_is_enforced_before_raw_write(self):
        self.raw[100] = [b'123456789012345\n', b'']
        code = self.run_guard(record_bytes=8)
        result = self.guard_disk()
        self.assertEqual(code, 1)
        self.assertIn('encoded record byte cap', result['error'])
        self.assertEqual((self.out / 'candidate.trace').read_bytes(), b'12345678')

    def test_guard_raw_fsync_failure_cannot_leave_green(self):
        with patch.object(w.os, 'fsync', side_effect=OSError('original raw fsync failure')):
            # Use an in-memory JSON writer so the injected raw fsync fault does
            # not also suppress every diagnostic publication attempt.
            def writer(path, value): path.write_text(json.dumps(value))
            code = self.run_guard(writer)
        self.assertEqual(code, 1)
        self.assertFalse(self.guard_disk()['complete'])
        self.assertIn('original raw fsync failure', self.guard_disk()['error'])

    def test_guard_commit_then_raise_quarantines_candidate(self):
        committed = [False]
        def writer(path, value):
            real_save(path, value)
            if path.name == 'candidate.guard.json' and value.get('complete') and not committed[0]:
                committed[0] = True
                raise OSError('guard committed then raised')
        code = self.run_guard(writer)
        self.assertEqual(code, 1)
        self.assertFalse(self.guard_disk()['complete'])
        self.assertTrue((self.out / 'unclosed-candidate.guard.json').is_file())

    def test_guard_postpublication_source_drift_refuses_closed(self):
        def writer(path, value):
            real_save(path, value)
            if path.name == 'candidate.guard.json' and value.get('complete'):
                self.manifest.write_bytes(b'{"changed": true}\n')
        code = self.run_guard(writer)
        self.assertEqual(code, 1)
        self.assertFalse(self.guard_disk()['complete'])
        self.assertIn('drift', self.guard_disk()['error'])

    def test_guard_postpublication_raw_drift_refuses_closed(self):
        def writer(path, value):
            real_save(path, value)
            if path.name == 'candidate.guard.json' and value.get('complete'):
                (self.out / 'candidate.trace').write_bytes(b'changed\n')
        code = self.run_guard(writer)
        self.assertEqual(code, 1)
        self.assertFalse(self.guard_disk()['complete'])
        self.assertIn('drift', self.guard_disk()['error'])

    def test_guard_capture_timeout_stays_primary_when_cleanup_fails(self):
        clock = [100000000000]
        class SlowSelector(FakeSelector):
            def select(self, unused):
                clock[0] += 3000000000
                return []
        self.child = FakeChild(cleanup_error=True)
        # run_guard supplies its selector class; swap that factory during its
        # side-effect construction so the actual timeout branch is exercised.
        original_selector = FakeSelector
        globals()['FakeSelector'] = SlowSelector
        try:
            with patch.object(w.time, 'monotonic_ns', side_effect=lambda: clock[0]), \
                 patch.object(w.time, 'monotonic', side_effect=lambda: clock[0] / 1e9):
                code = self.run_guard()
        finally:
            globals()['FakeSelector'] = original_selector
        result = self.guard_disk()
        self.assertEqual(code, 1)
        self.assertIn('owned fixture capture deadline', result['error'])
        self.assertTrue(any(e['stage'] == 'direct-tracer-cleanup' for e in result['secondaryErrors']))

    def test_guard_final_receipt_write_is_inside_profile_deadline(self):
        clock = [100000000000]
        def writer(path, value):
            real_save(path, value)
            if path.name == 'candidate.guard.closed.json':
                clock[0] += 3000000000
        with patch.object(w.time, 'monotonic_ns', side_effect=lambda: clock[0]), \
             patch.object(w.time, 'monotonic', side_effect=lambda: clock[0] / 1e9):
            code = self.run_guard(writer)
        self.assertEqual(code, 1)
        self.assertFalse(self.guard_disk()['complete'])
        self.assertFalse((self.out / 'candidate.guard.closed.json').exists())
        self.assertTrue((self.out / 'unclosed-candidate.guard.closed.json').is_file())

    def test_guard_cleanup_failure_without_prior_capture_error_is_primary(self):
        self.child = FakeChild(cleanup_error=True)
        self.child.wait = unittest.mock.Mock(side_effect=[0, subprocess.TimeoutExpired('owned fixture', .1),
                                                          subprocess.TimeoutExpired('owned fixture', .1)])
        code = self.run_guard()
        self.assertEqual(code, 1)
        self.assertEqual(self.guard_disk()['primaryError']['stage'], 'direct-tracer-cleanup')
        self.assertFalse(self.guard_disk()['complete'])


if __name__ == '__main__':
    unittest.main()
