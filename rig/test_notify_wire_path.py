"""Literal replay and conservative candidate contracts; no live qualification."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import notify_wire_path as h
import notify_receiver_trace as receiver

BOOT = '12345678-1234-1234-1234-123456789abc'
NOTIFY = bytes.fromhex(
    '000a123401020304 00000050'
    '03000008 00000042'
    '04000013 696e746572666163652e646f776e00 00'
    '07000028'
    '83000014 0009 696e74657266616365 00 77616e00'
    '8700000d 0002 757000000000 00 000000'
    '0a000005 01 000000')
INVOKE = bytes.fromhex(
    '0005123400002222 00000050'
    '03000008 0000004d'
    '04000013 696e746572666163652e646f776e00 00'
    '07000028'
    '83000014 0009 696e74657266616365 00 77616e00'
    '8700000d 0002 757000000000 00 000000'
    '0a000005 01 000000')


def sha(body):
    return hashlib.sha256(body).hexdigest()


def encoded(value):
    return json.dumps(value, separators=(',', ':')).encode() + b'\n'


def syscall(body, *, fd=5, read=False, returned=None, timestamp='1.000001'):
    # Literal byte spelling accepted by pinned strace; no production encoder.
    text = ''.join('\\x%02x' % byte for byte in body)
    result = len(body) if returned is None else returned
    return ('%s %s(%d, "%s", %d) = %d <0.000002>\n' % (
        timestamp, 'read' if read else 'write', fd, text, len(body), result)).encode()


def stream(name, role, pid, *, boot=BOOT, aligned=True):
    return dict(id=name, role=role, aligned=aligned, raw=dict(path=name, sha256='a' * 64),
        key=dict(boot=boot, pid=pid, start_ticks=pid * 10, fd_table_generation=1,
                 fd=5, socket_inode=pid * 100, socket_epoch=1, direction=h.ROLES[role]))


def receiver_fixture(*, callbacks=1, data=None, wrong_clock=False):
    payload = dict(type='interface.down', data=dict(interface='wan', up=False) if data is None else data,
                   info=dict(object=dict(id=77)))
    generation = dict(bootId=BOOT, pid=303, startTicks='3030', role='pppoe',
        argv=['/usr/bin/ucode', '-R', '-S', '/usr/share/bm/pppoed.uc', ''])
    pins = dict(base='a' * 64, variant='b' * 64, template='c' * 64)
    common = dict(schema=1, runId='d' * 32, pins=pins, generation=generation)
    header = dict(common, kind='header', clock='CLOCK_MONOTONIC', limits=receiver.PAIRED_LIMITS,
        mono=[1, 0], scope='all actual callbacks; callback-to-fold only')
    stages = []
    for token in range(1, callbacks + 1):
        base = (token - 1) * 3
        one = dict(name='wan')
        specs = [('callback', 'enter', base + 1, None, payload),
                 ('normalize', 'enter', base + 2, base + 1, payload),
                 ('normalize', 'accepted', base + 2, base + 1, one),
                 ('ppp-fold', 'enter', base + 3, base + 2, dict(event='down', iface=one)),
                 ('ppp-fold', 'exit', base + 3, base + 2, dict(value=False)),
                 ('normalize', 'exit', base + 2, base + 1, dict(value=None)),
                 ('callback', 'exit', base + 1, None, dict(value=None))]
        for stage, phase, call, parent, value in specs:
            sequence = len(stages) + 1
            stages.append(dict(kind='stage', sequence=sequence, mono=[1, sequence],
                stage=stage, phase=phase, token=token, call=call, parent=parent, payload=value))
    if wrong_clock:
        stages[1]['mono'] = [0, 0]
    footer = dict(common, kind='footer', mono=[11, 0], attempted=len(stages), stored=len(stages),
        complete=True, outstanding=0, errors=[])
    raw = b''.join(encoded(v) for v in [header, *stages, footer])
    status = encoded(dict(common, diagnostic=True, acceptance=False, clock='CLOCK_MONOTONIC',
        limits=receiver.PAIRED_LIMITS, state='window-end', complete=True, beganMono=[1, 0], endedMono=[11, 0],
        attempted=len(stages), stored=len(stages), bytes=len(raw), errors=[], outstanding=0))
    spec = dict(role='pppoe', raw=dict(path='callbacks', sha256=sha(raw)),
        status=dict(path='status', sha256=sha(status)), runId=common['runId'], pins=pins,
        generation=generation, limits=receiver.PAIRED_LIMITS)
    return spec, raw, status


def path_fixture(*, duplicate_source=False, callbacks=1):
    specs = [stream('source', 'source', 101), stream('broker-in', 'broker-ingress', 201),
             stream('broker-out', 'broker-egress', 201), stream('receiver-in', 'pppoe-ingress', 303)]
    bodies = dict(source=syscall(NOTIFY * (2 if duplicate_source else 1)),
        **{'broker-in': syscall(NOTIFY, read=True), 'broker-out': syscall(INVOKE),
           'receiver-in': syscall(INVOKE, read=True)})
    spec, raw, status = receiver_fixture(callbacks=callbacks)
    bodies.update(callbacks=raw, status=status)
    return dict(schema=1, streams=specs, receivers=[spec]), bodies


def compose(request, bodies):
    def load(spec, cap):
        raw = bodies[spec['path']]
        if len(raw) > cap:
            raise h.PathError('test retained input exceeds cap')
        return raw
    return h.compose(request, load)


class CandidatePathTests(unittest.TestCase):
    def test_literal_complete_bytes_candidate_path_and_actual_fold_links(self):
        request, bodies = path_fixture()
        result = compose(request, bodies)
        self.assertTrue(result['complete'], result['errors'])
        self.assertEqual(result['observedFrameCount'], 4)
        self.assertEqual(result['observedCallbackCount'], 1)
        self.assertEqual(result['candidateLinkCounts'], {
            'source-to-broker-ingress': 1, 'broker-remap': 1,
            'broker-egress-to-receiver-ingress': 1, 'receiver-ingress-to-callback': 1})
        self.assertEqual({v['candidateStatus'] for v in result['links']}, {'unique-candidate'})
        self.assertTrue(all(v['qualified'] is False for v in result['links']))
        self.assertEqual(result['receivers'][0]['callbacks'][0]['foldLinks'][0]['stage'], 'ppp-fold')
        source, unused, broker, unused2 = result['streams']
        self.assertEqual(source['frames'][0]['notification']['objectId'], 66)
        self.assertEqual(broker['frames'][0]['notification']['objectId'], 77)
        self.assertEqual(broker['frames'][0]['sequence'], 0x1234)
        self.assertEqual(source['frames'][0]['notification']['payload']['value'][1][1],
                         dict(kind='boolean', value=False))
        self.assertTrue(all(v is None for v in result['metrics'].values()))
        self.assertFalse(result['acceptance']); self.assertFalse(result['measurementComplete'])

    def test_duplicate_source_occurrences_are_ambiguous_not_deduplicated(self):
        request, bodies = path_fixture(duplicate_source=True)
        result = compose(request, bodies)
        links = [v for v in result['links'] if v['boundary'] == 'source-to-broker-ingress']
        self.assertEqual(len(links), 2)
        self.assertEqual({v['candidateStatus'] for v in links}, {'ambiguous'})
        self.assertEqual({v['targetCandidateCount'] for v in links}, {2})
        self.assertEqual(result['streams'][0]['observedFrames'], 2)

    def test_repeated_callbacks_keep_each_token_and_candidate_ambiguity(self):
        request, bodies = path_fixture(callbacks=2)
        result = compose(request, bodies)
        self.assertTrue(result['complete'], result['errors'])
        links = [v for v in result['links'] if v['boundary'] == 'receiver-ingress-to-callback']
        self.assertEqual(len(links), 2)
        self.assertEqual({v['candidateStatus'] for v in links}, {'ambiguous'})
        self.assertEqual([v['token'] for v in result['receivers'][0]['callbacks']], [1, 2])

    def test_fragmented_write_return_prefix_excludes_unwritten_suffix(self):
        spec = stream('source', 'source', 101)
        raw = syscall(NOTIFY[:20] + b'ignored', returned=20) + syscall(NOTIFY[20:])
        result = h.replay_stream(spec, raw)
        self.assertEqual(result['observedFrames'], 1)
        self.assertEqual(result['frames'][0]['syscallOrdinals'], [1, 2])
        self.assertEqual(result['frames'][0]['sha256'], sha(NOTIFY))
        self.assertEqual(result['closure']['successfulBytes'], 88)
        self.assertIn('right-censored', result['closure']['reasons'])

    def test_cross_iovec_short_return_retains_only_successful_prefix(self):
        literal = b'1.000001 writev(5, [{iov_base="\\x00\\x0a", iov_len=2}, {iov_base="\\x12\\x34\\x01", iov_len=3}], 2) = 4 <0.000001>\n'
        result = h.replay_stream(stream('source', 'source', 101), literal + syscall(NOTIFY[4:]))
        self.assertEqual(result['frames'][0]['sha256'], sha(NOTIFY))
        self.assertEqual(result['frames'][0]['syscallOrdinals'], [1, 2])

    def test_eagain_and_zero_write_are_neither_eof_nor_loss(self):
        raw = b'1.000001 write(5, 0x1234, 88) = -1 EAGAIN (Resource temporarily unavailable) <0.000001>\n'
        raw += syscall(b'') + syscall(NOTIFY)
        result = h.replay_stream(stream('source', 'source', 101), raw)
        self.assertTrue(result['rawReplayComplete'])
        self.assertFalse(result['syscalls'][0]['byteComplete'])
        self.assertEqual(result['frames'][0]['syscallOrdinals'], [3])
        self.assertIsNone(result['closure']['loss'])
        self.assertFalse(result['closure']['readComplete'])

    def test_malformed_record_taints_replay_and_preserves_first_error(self):
        request, bodies = path_fixture()
        bodies['source'] = syscall(NOTIFY[:4]) + b'bad trace\n' + syscall(NOTIFY)
        bodies['broker-in'] = b'also bad\n'
        result = compose(request, bodies)
        self.assertFalse(result['complete'])
        self.assertEqual(result['firstError']['stage'], 'source:record:2')
        self.assertEqual(result['streams'][0]['observedFrames'], 0)
        self.assertEqual(result['streams'][0]['syscalls'][2]['replayed'], False)
        self.assertGreaterEqual(len(result['errors']), 2)

    def test_missing_newline_ellipsis_and_unfinished_are_not_accepted_bytes(self):
        records = [syscall(NOTIFY)[:-1], b'1.000001 write(5, "...", 3) = 3 <0.1>\n',
                   b'1.000001 read(5, <unfinished ...>\n']
        for raw in records:
            with self.subTest(raw=raw):
                result = h.replay_stream(stream('source', 'source', 101), raw)
                self.assertFalse(result['rawReplayComplete'])
                self.assertEqual(result['observedFrames'], 0)

    def test_declared_misalignment_and_truncated_frame_remain_censored(self):
        for aligned, raw in ((False, syscall(NOTIFY)), (True, syscall(NOTIFY[:-1]))):
            with self.subTest(aligned=aligned):
                result = h.replay_stream(stream('source', 'source', 101, aligned=aligned), raw)
                self.assertEqual(result['observedFrames'], 0)
                self.assertFalse(result['closure']['readComplete'])
                self.assertTrue(result['closure']['censored'])

    def test_fd_direction_and_epoch_reuse_fail_without_implicit_adoption(self):
        request, bodies = path_fixture()
        for change in ('fd', 'direction', 'epoch'):
            altered = copy.deepcopy(request); raw = dict(bodies)
            if change == 'fd': raw['source'] = syscall(NOTIFY, fd=6)
            elif change == 'direction': raw['source'] = syscall(NOTIFY, read=True)
            else: altered['streams'][2]['key']['socket_epoch'] = 2
            with self.subTest(change=change):
                result = compose(altered, raw)
                self.assertFalse(result['complete'])
                self.assertIsNotNone(result['firstError'])

    def test_different_boots_and_receiver_generations_cannot_form_edges(self):
        request, bodies = path_fixture()
        request['streams'][1]['key']['boot'] = '87654321-1234-1234-1234-123456789abc'
        request['streams'][3]['key']['start_ticks'] += 1
        result = compose(request, bodies)
        self.assertNotIn('source-to-broker-ingress', result['candidateLinkCounts'])
        self.assertNotIn('receiver-ingress-to-callback', result['candidateLinkCounts'])

    def test_callback_payload_bool_integer_double_distinction_prevents_false_links(self):
        for value in (0, 0.0):
            request, bodies = path_fixture()
            spec, raw, status = receiver_fixture(data=dict(interface='wan', up=value))
            request['receivers'] = [spec]; bodies.update(callbacks=raw, status=status)
            result = compose(request, bodies)
            self.assertTrue(result['complete'], result['errors'])
            self.assertNotIn('receiver-ingress-to-callback', result['candidateLinkCounts'])
        self.assertNotEqual(h.projection_key(h.callback_projection(0.0)),
                            h.projection_key(h.callback_projection(-0.0)))

    def test_receiver_backward_clock_is_rejected_without_a_latency_guess(self):
        request, bodies = path_fixture()
        spec, raw, status = receiver_fixture(wrong_clock=True)
        request['receivers'] = [spec]; bodies.update(callbacks=raw, status=status)
        result = compose(request, bodies)
        self.assertFalse(result['complete'])
        self.assertEqual(result['observedCallbackCount'], 0)
        self.assertIsNone(result['metrics']['sourceToCallbackLatency'])

    def test_syscall_timestamp_text_never_becomes_monotonic_or_latency(self):
        request, bodies = path_fixture()
        bodies['source'] = syscall(NOTIFY, timestamp='9999999999.000001')
        result = compose(request, bodies)
        self.assertTrue(result['complete'], result['errors'])
        self.assertEqual(result['streams'][0]['syscalls'][0]['timestampText'], '9999999999.000001')
        self.assertFalse(result['streams'][0]['syscalls'][0]['clockQualified'])
        self.assertTrue(all(v is None for v in result['metrics'].values()))

    def test_quiet_window_has_zero_observed_callbacks_and_no_zero_loss_claim(self):
        request, bodies = path_fixture(callbacks=0)
        for spec in request['streams']: bodies[spec['id']] = b''
        result = compose(request, bodies)
        self.assertTrue(result['complete'], result['errors'])
        self.assertEqual(result['observedFrameCount'], 0)
        self.assertEqual(result['observedCallbackCount'], 0)
        self.assertEqual(result['links'], [])
        self.assertTrue(all(v is None for v in result['metrics'].values()))
        self.assertTrue(all(s['closure']['censored'] for s in result['streams']))

    def test_qualified_flags_are_not_an_accepted_oracle_schema(self):
        request, bodies = path_fixture()
        request['qualified'] = True
        result = compose(request, bodies)
        self.assertFalse(result['complete'])
        self.assertFalse(result['liveReady'])
        self.assertTrue(all(v is None for v in result['metrics'].values()))


class PinnedPublicationTests(unittest.TestCase):
    def physical_request(self, directory):
        request, bodies = path_fixture()
        for spec in request['streams']:
            path = directory / spec['id']; path.write_bytes(bodies[spec['id']])
            spec['raw'] = dict(path=str(path), sha256=sha(path.read_bytes()))
        for key in ('raw', 'status'):
            path = directory / key; raw = bodies['callbacks' if key == 'raw' else 'status']
            path.write_bytes(raw); request['receivers'][0][key] = dict(path=str(path), sha256=sha(raw))
        path = directory / 'request.json'; path.write_bytes(encoded(request))
        return path, sha(path.read_bytes()), request

    def test_real_files_pins_and_closed_receipt_with_fresh_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            request, expected, unused = self.physical_request(directory)
            report, receipt = h.run(str(request), expected, directory / 'out')
            self.assertTrue(receipt['complete'], report['errors'])
            self.assertTrue(receipt['publicationClosed'])
            self.assertTrue(report['inputsUnchanged'])
            self.assertEqual(receipt['resultSha256'], sha((directory / 'out/result.json').read_bytes()))
            with self.assertRaisesRegex(h.PathError, 'fresh output'):
                h.run(str(request), expected, directory / 'out')

    def test_missing_later_raw_retains_prefix_pins_and_durable_failed_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, expected, request = self.physical_request(directory)
            missing = Path(request['streams'][-1]['raw']['path'])
            missing.unlink()
            report, closed = h.run(str(path), expected, directory / 'out')
            self.assertFalse(report['complete'])
            self.assertFalse(closed['complete'])
            self.assertTrue(closed['publicationClosed'])
            self.assertEqual(report['firstError']['stage'], 'composition')
            self.assertIn('FileNotFoundError', report['firstError']['error'])
            self.assertIn(str(missing), report['firstError']['error'])
            self.assertEqual([row['id'] for row in report['streams']],
                             [spec['id'] for spec in request['streams'][:-1]])
            self.assertEqual(report['observedFrameCount'], 3)
            pins = {pin['path']: pin for pin in report['inputPins']}
            self.assertIn(str(path), pins)
            for spec in request['streams'][:-1]:
                self.assertEqual(pins[spec['raw']['path']]['sha256'], spec['raw']['sha256'])
            self.assertNotIn(str(missing), pins)
            self.assertTrue(report['inputsUnchanged'])
            self.assertTrue(all(value is None for value in report['metrics'].values()))
            stored = (directory / 'out/result.json').read_bytes()
            stored_report = json.loads(stored)
            stored_closed = json.loads((directory / 'out/result.closed.json').read_bytes())
            self.assertFalse(stored_report['complete'])
            self.assertEqual(stored_report['firstError'], report['firstError'])
            self.assertEqual(stored_report['inputPins'], report['inputPins'])
            self.assertFalse(stored_closed['complete'])
            self.assertEqual(stored_closed['resultSha256'], sha(stored))

    def test_missing_later_status_retains_prefix_and_original_first_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, unused, request = self.physical_request(directory)
            source = Path(request['streams'][0]['raw']['path'])
            source.write_bytes(source.read_bytes() + b'bad trace\n')
            request['streams'][0]['raw']['sha256'] = sha(source.read_bytes())
            path.write_bytes(encoded(request))
            missing = Path(request['receivers'][0]['status']['path'])
            missing.unlink()
            report, closed = h.run(str(path), sha(path.read_bytes()), directory / 'out')
            self.assertFalse(report['complete'])
            self.assertFalse(closed['complete'])
            self.assertTrue(closed['publicationClosed'])
            self.assertEqual(report['firstError']['stage'], 'source:record:2')
            unread = [row for row in report['errors'] if row['stage'] == 'composition']
            self.assertEqual(len(unread), 1)
            self.assertIn('FileNotFoundError', unread[0]['error'])
            self.assertIn(str(missing), unread[0]['error'])
            self.assertEqual(report['observedFrameCount'], 4)
            self.assertEqual(report['receivers'], [])
            self.assertEqual(report['streams'][0]['frames'][0]['sha256'], sha(NOTIFY))
            pins = {pin['path']: pin for pin in report['inputPins']}
            for spec in request['streams']:
                self.assertEqual(pins[spec['raw']['path']]['sha256'], spec['raw']['sha256'])
            receiver_raw = request['receivers'][0]['raw']
            self.assertEqual(pins[receiver_raw['path']]['sha256'], receiver_raw['sha256'])
            self.assertNotIn(str(missing), pins)
            self.assertTrue(all(value is None for value in report['metrics'].values()))
            stored = (directory / 'out/result.json').read_bytes()
            stored_report = json.loads(stored)
            stored_closed = json.loads((directory / 'out/result.closed.json').read_bytes())
            self.assertFalse(stored_report['complete'])
            self.assertEqual(stored_report['firstError'], report['firstError'])
            self.assertEqual(stored_report['errors'], report['errors'])
            self.assertEqual(stored_report['inputPins'], report['inputPins'])
            self.assertFalse(stored_closed['complete'])
            self.assertEqual(stored_closed['firstError'], report['firstError'])
            self.assertEqual(stored_closed['resultSha256'], sha(stored))

    def test_hash_mismatch_and_oversized_raw_keep_failed_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, unused, request = self.physical_request(directory)
            request['streams'][0]['raw']['sha256'] = '0' * 64
            path.write_bytes(encoded(request))
            report, receipt = h.run(str(path), sha(path.read_bytes()), directory / 'out')
            self.assertFalse(receipt['complete'])
            self.assertIn('SHA256 differs', report['firstError']['error'])
        with self.assertRaises(h.PathError):
            h.replay_stream(stream('source', 'source', 101), b'x' * (h.MAX_BYTES + 1))

    def test_closing_raw_drift_invalidates_publication_and_keeps_first_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, expected, request = self.physical_request(directory)
            original_write = h.write_new
            def mutate_after_result(target, value):
                body = original_write(target, value)
                if target.name == 'result.json':
                    Path(request['streams'][0]['raw']['path']).write_bytes(b'changed\n')
                return body
            with patch.object(h, 'write_new', mutate_after_result):
                unused, closed = h.run(str(path), expected, directory / 'out')
            self.assertFalse(closed['complete'])
            self.assertFalse(closed['publicationClosed'])
            self.assertTrue(closed['resultMustNotBeAdopted'])
            self.assertEqual(closed['firstError']['stage'], 'postpublication')

    def test_symlink_raw_refuses_instead_of_following_redirect(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, unused, request = self.physical_request(directory)
            original = Path(request['streams'][0]['raw']['path'])
            link = directory / 'redirect'
            try:
                link.symlink_to(original)
            except OSError as exc:
                self.fail('physical symlink regression requires POSIX fixture capability: ' + str(exc))
            request['streams'][0]['raw']['path'] = str(link)
            path.write_bytes(encoded(request))
            report, closed = h.run(str(path), sha(path.read_bytes()), directory / 'out')
            self.assertFalse(closed['complete'])
            self.assertIn('redirected', report['firstError']['error'])

    def test_closure_receipt_drift_keeps_durable_false_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, expected, request = self.physical_request(directory)
            original_write = h.write_new
            def mutate_after_receipt(target, value):
                body = original_write(target, value)
                if target.name == 'result.closed.json':
                    Path(request['streams'][0]['raw']['path']).write_bytes(b'changed\n')
                return body
            with patch.object(h, 'write_new', mutate_after_receipt):
                unused, closed = h.run(str(path), expected, directory / 'out')
            self.assertFalse(closed['complete'])
            self.assertEqual(closed['firstError']['stage'], 'postreceipt')
            failed = json.loads((directory / 'out/result.failed.json').read_text())
            self.assertTrue(failed['resultMustNotBeAdopted'])
            self.assertFalse(failed['publicationClosed'])

    def test_expanded_report_cap_publishes_refusal_with_original_raw_pins(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            path, unused, request = self.physical_request(directory)
            spec, raw, status = receiver_fixture(callbacks=200)
            Path(request['receivers'][0]['raw']['path']).write_bytes(raw)
            Path(request['receivers'][0]['status']['path']).write_bytes(status)
            request['receivers'][0]['raw']['sha256'] = sha(raw)
            request['receivers'][0]['status']['sha256'] = sha(status)
            path.write_bytes(encoded(request))
            with patch.object(h, 'MAX_REPORT_BYTES', 65536):
                report, closed = h.run(str(path), sha(path.read_bytes()), directory / 'out')
            self.assertFalse(closed['complete'])
            self.assertFalse(report['expandedResultRetained'])
            self.assertEqual(report['firstError']['stage'], 'result-publication')
            self.assertGreater(len(report['inputPins']), 1)


if __name__ == '__main__':
    unittest.main()
