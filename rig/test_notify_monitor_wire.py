"""Literal MONITOR vectors plus hostile filesystem-free parser fixtures.

No VM, subprocess, native runtime, clocks, capture or delivery qualification.
Builders are independent test-only ubus header arithmetic, not production
encode/decode round trips. The literal valid vector fixes protocol enum IDs.
"""
from dataclasses import replace
import hashlib
import json
import struct
import unittest

import notify_monitor_wire as monitor
import ubus_wire as wire


BOOT = '12345678-1234-1234-1234-123456789abc'
KEY = wire.StreamKey(BOOT, 101, 200, 1, 5, 300, 1, 'read')
HELLO = bytes.fromhex('0000000000000077 00000004')
LITERAL = bytes.fromhex(
    '000b000100000000 0000007c'
    '00000008 00000011 01000008 00000000 02000005 00 000000'
    '03000008 00000009 04000008 0000000a 05000050'
    '03000008 00000042'
    '04000015 696e746572666163652e75706461746500 000000'
    '0700002c'
    '83000015 0009 696e74657266616365 00 77616e4100 000000'
    '8700000d 0002 757000000000 01 000000')
SOURCE = bytes.fromhex('000a000900000000 00000050') + LITERAL[56:]
WINDOW = (1050, 1900)


def attr(aid, body, *, extended=False):
    length = len(body) + 4
    word = (aid << 24) | length | (0x80000000 if extended else 0)
    return word.to_bytes(4, 'big') + body + b'\0' * (-length % 4)


def field(kind, name, body):
    name = name.encode()
    header = len(name).to_bytes(2, 'big') + name + b'\0'
    header += b'\0' * (-len(header) % 4)
    return attr(kind, header + body, extended=True)


def frame(attrs, *, kind=11, sequence=1, peer=0):
    return struct.pack('!BBHI', 0, kind, sequence, peer) + (4 + len(attrs)).to_bytes(4, 'big') + attrs


def envelope(*, sequence=1, message_sequence=9, client=17, peer=0, send=0,
             kind=10, original=None, extra=b''):
    if original is None:
        original = SOURCE[12:]
    values = (attr(0, client.to_bytes(4, 'big')), attr(1, peer.to_bytes(4, 'big')),
              attr(2, bytes((send,))), attr(3, message_sequence.to_bytes(4, 'big')),
              attr(4, kind.to_bytes(4, 'big')), attr(5, original))
    return frame(b''.join(values) + extra, sequence=sequence)


def expected_row(*, sequence=1, message_sequence=9, mono=1100):
    return dict(kind='frame', sequence=sequence, guestMonotonicNs=mono, bytes=124,
                client=17, peer=0, messageSequence=message_sequence, type=10, send=False,
                object=66, method='interface.update', payloadBytes=40, interface='wanA', up=True)


def p2_raw(rows=None, *, changes=None):
    rows = [expected_row()] if rows is None else rows
    header = dict(kind='start', guestMonotonicNs=1000, client=119, seconds=1, pid=101, maxBytes=65536)
    prefix = b''.join((json.dumps(r, separators=(',', ':')) + '\n').encode() for r in [header] + rows)
    footer = dict(kind='end', reason='owner_stop', complete=True, guestMonotonicNs=2000,
                  framesObserved=len(rows), framesWritten=len(rows), bytesObserved=sum(r['bytes'] for r in rows),
                  bytesBeforeFooter=len(prefix), gaps=0, duplicates=0,
                  wraps=sum(a['sequence'] > b['sequence'] for a, b in zip(rows, rows[1:])),
                  malformed=0, disconnected=False)
    if changes:
        footer.update(changes)
    return prefix + (json.dumps(footer, separators=(',', ':')) + '\n').encode()


def decoded(raw=HELLO + LITERAL, *, aligned=True, normal_close=True, chunks=None, limits=None):
    parser = monitor.MonitorReassembler(KEY, aligned=aligned, limits=limits)
    for chunk in ([raw] if chunks is None else chunks):
        parser.feed(chunk)
    return parser.finish(normal_close=normal_close)


class MonitorEnvelopeTests(unittest.TestCase):
    def test_literal_monitor_ids_full_original_and_projection(self):
        value = monitor.decode_monitor(LITERAL)
        self.assertEqual(len(LITERAL), 132)
        self.assertEqual((value.sequence, value.client, value.peer, value.send,
                          value.message_sequence, value.message_type), (1, 17, 0, 0, 9, 10))
        self.assertEqual(value.raw, LITERAL)
        self.assertEqual(value.message.raw, SOURCE)
        self.assertEqual(value.original_attributes, SOURCE[12:])
        self.assertTrue(value.reconstructed_message_header)
        self.assertEqual(value.sha256, hashlib.sha256(LITERAL).hexdigest())
        self.assertEqual(value.original_attributes_sha256, hashlib.sha256(SOURCE[12:]).hexdigest())
        self.assertEqual(value.data_sha256, hashlib.sha256(SOURCE[48:]).hexdigest())
        self.assertEqual(monitor.p2_projection(value), {k: v for k, v in expected_row().items()
                                                       if k != 'guestMonotonicNs'})

    def test_monitor_enum_is_not_ordinary_ubus_attribute_policy(self):
        with self.assertRaises(wire.CodecError):
            wire.decode_frame(LITERAL)
        self.assertEqual(monitor.decode_monitor(LITERAL).message.notification()[0], 66)

    def test_full_data_retains_integer_width_array_table_and_double_bits(self):
        data = (field(6, 'i16', b'\xff\xfe') + field(5, 'i32', b'\0\0\0\1')
                + field(4, 'i64', b'\xff' * 8) + field(8, 'zero', b'\x80' + b'\0' * 7)
                + field(2, 'table', field(3, 'inner', b'ok\0'))
                + field(1, 'array', field(7, '', b'\1')))
        original = attr(3, b'\0\0\0B') + attr(4, b'other\0') + attr(7, data)
        value = monitor.decode_monitor(envelope(original=original))
        nodes = value.message.unique(7).value
        self.assertEqual(tuple(n.type_id for n in nodes), (6, 5, 4, 8, 2, 1))
        self.assertEqual(nodes[3].raw[-8:], b'\x80' + b'\0' * 7)
        self.assertEqual(value.data_raw, data)
        self.assertEqual(value.data_sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(value.message.notification()[2].value[3][1].double_bits, b'\x80' + b'\0' * 7)

    def test_same_projection_different_nested_data_has_different_identity(self):
        plain = monitor.decode_monitor(LITERAL)
        data = plain.data_raw + field(2, 'data', field(5, 'generation', b'\0\0\0\2'))
        other = monitor.decode_monitor(envelope(original=SOURCE[12:44] + attr(7, data)))
        left, right = monitor.p2_projection(plain), monitor.p2_projection(other)
        left.pop('bytes'); left.pop('payloadBytes'); right.pop('bytes'); right.pop('payloadBytes')
        self.assertEqual(left, right)
        self.assertNotEqual(plain.data_sha256, other.data_sha256)

    def test_sequence_boundaries_unsigned_client_peer_and_original_header(self):
        for sequence in (0, 65535):
            with self.subTest(sequence=sequence):
                value = monitor.decode_monitor(envelope(sequence=sequence, message_sequence=65535,
                                                         client=0xffffffff, peer=0x80000000))
                self.assertEqual((value.sequence, value.client, value.message.peer),
                                 (sequence, 0xffffffff, 0x80000000))

    def test_missing_duplicate_unknown_extended_monitor_attributes_refuse(self):
        for raw in (frame(LITERAL[12:20] + LITERAL[28:]),
                    envelope(extra=attr(0, b'\0' * 4)), envelope(extra=attr(6, b'')),
                    envelope(extra=attr(1, b'\0' * 4, extended=True))):
            with self.subTest(raw=raw.hex()[:50]), self.assertRaises(wire.CodecError):
                monitor.decode_monitor(raw)

    def test_monitor_width_flag_range_version_type_peer_padding_refuse(self):
        variants = [LITERAL[:1] + b'\x0a' + LITERAL[2:], LITERAL[:7] + b'\1' + LITERAL[8:],
                    b'\1' + LITERAL[1:], LITERAL[:32] + b'\2' + LITERAL[33:],
                    LITERAL[:35] + b'\1' + LITERAL[36:],
                    frame(attr(0, b'\0') + LITERAL[20:]),
                    envelope(message_sequence=65536), envelope(kind=12)]
        for raw in variants:
            with self.subTest(raw=raw.hex()[:65]), self.assertRaises(wire.CodecError):
                monitor.decode_monitor(raw)

    def test_truncation_extra_bytes_root_and_pending_lengths_refuse(self):
        for raw in (LITERAL[:-1], LITERAL + b'\0', LITERAL[:8] + b'\x01' + LITERAL[9:],
                    LITERAL[:8] + b'\0\0\0\3' + LITERAL[12:], b''):
            with self.subTest(length=len(raw)), self.assertRaises(wire.CodecError):
                monitor.decode_monitor(raw)

    def test_original_duplicates_nonfinite_double_and_bad_integer_width_refuse(self):
        for original in (SOURCE[12:] + attr(3, b'\0\0\0B'),
                         attr(7, field(8, 'x', bytes.fromhex('7ff0000000000000'))),
                         attr(7, field(5, 'x', b'\0'))):
            with self.subTest(original=original.hex()[:35]), self.assertRaises(wire.CodecError):
                monitor.decode_monitor(envelope(original=original))

    def test_projection_rejects_c_string_identity_loss_duplicate_fields_wrong_types(self):
        bodies = [SOURCE[12:20] + attr(4, b'interface.update\0hidden\0') + SOURCE[44:],
                  SOURCE[12:44] + attr(7, field(3, 'interface', b'a\0') + field(3, 'interface', b'b\0')),
                  SOURCE[12:44] + attr(7, field(5, 'up', b'\0\0\0\1')),
                  SOURCE[12:44] + attr(7, field(3, 'interface', b'a\0hidden\0'))]
        for original in bodies:
            with self.subTest(original=original.hex()[:35]), self.assertRaises(wire.CodecError):
                monitor.p2_projection(monitor.decode_monitor(envelope(original=original)))

    def test_projection_status_control_and_unsigned_event_id(self):
        data = field(3, 'bm_refactor_trace', b'bm_n1go_fixture\0') + field(3, 'password', b'not-exported\0')
        value = monitor.decode_monitor(envelope(kind=5, original=attr(4, b'status\0') + attr(7, data)))
        projection = monitor.p2_projection(value)
        self.assertEqual(projection['control'], 'bm_n1go_fixture')
        self.assertNotIn('password', projection)
        data = field(5, 'id', b'\xff' * 4)
        value = monitor.decode_monitor(envelope(original=SOURCE[12:44] + attr(7, data)))
        self.assertEqual(monitor.p2_projection(value)['eventObject'], 0xffffffff)

    def test_frame_and_combined_attribute_caps(self):
        for limits in (replace(monitor.DEFAULT_LIMITS, max_frame_bytes=131),
                       replace(monitor.DEFAULT_LIMITS, max_attributes=10)):
            with self.subTest(limits=limits), self.assertRaises(wire.CodecError):
                monitor.decode_monitor(LITERAL, limits=limits)
        self.assertEqual(monitor.decode_monitor(LITERAL,
                         limits=replace(monitor.DEFAULT_LIMITS, max_attributes=11)).sequence, 1)


class MonitorInputTests(unittest.TestCase):
    def test_all_chunk_boundaries_coalesced_frames_and_raw_ordinals(self):
        raw = HELLO + LITERAL + envelope(sequence=2, message_sequence=10)
        expected = decoded(raw)
        for cut in range(len(raw) + 1):
            with self.subTest(cut=cut):
                self.assertEqual(decoded(chunks=(raw[:cut], raw[cut:])), expected)
        self.assertEqual(tuple((o.ordinal, o.byte_start, o.byte_end) for o in expected.occurrences),
                         ((0, 0, 12), (1, 12, 144), (2, 144, 276)))
        self.assertEqual(expected.receipt['streamSha256'], hashlib.sha256(raw).hexdigest())
        self.assertTrue(expected.receipt['readComplete'])
        self.assertIsNone(expected.receipt['deliveryDrop'])
        self.assertFalse(expected.receipt['ownershipQualified'])

    def test_hello_and_exact_control_startup_are_retained(self):
        status = frame(attr(1, b'\0' * 4), kind=1, sequence=2, peer=119)
        result = decoded(HELLO + status + LITERAL)
        self.assertEqual(result.receipt['controlFrames'], 2)
        self.assertEqual(result.occurrences[1].frame.unique(1).value, 0)

    def test_missing_wrong_duplicate_hello_and_unexpected_control_refuse(self):
        for raw in (LITERAL, frame(b'', kind=0, peer=0) + LITERAL, frame(b'', kind=0, peer=1) + LITERAL,
                    HELLO + HELLO, HELLO + frame(b'', kind=5)):
            with self.subTest(raw=raw.hex()[:30]), self.assertRaises(wire.CodecError):
                decoded(raw)

    def test_from_birth_first_sequence_gap_duplicate_and_no_resync(self):
        for raw in (HELLO + envelope(sequence=2), HELLO + LITERAL + LITERAL,
                    HELLO + LITERAL + envelope(sequence=3), HELLO + b'badprefix' + LITERAL):
            with self.subTest(raw=raw.hex()[:30]), self.assertRaises(wire.CodecError):
                decoded(raw)

    def test_prefix_right_and_pending_censor_never_parse_complete(self):
        for result in (decoded(aligned=False), decoded(normal_close=False), decoded(HELLO + LITERAL[:-1])):
            with self.subTest(reasons=result.receipt['reasons']):
                self.assertFalse(result.receipt['readComplete'])
                self.assertTrue(result.receipt['censored'])
                with self.assertRaises(wire.CodecError):
                    monitor.bind_p2(result, p2_raw(), WINDOW)

    def test_taint_completed_prefix_and_finish_not_reusable(self):
        parser = monitor.MonitorReassembler(KEY, aligned=True)
        with self.assertRaises(wire.CodecError) as caught:
            parser.feed(HELLO + LITERAL + envelope(sequence=3))
        self.assertEqual(len(caught.exception.completed), 2)
        with self.assertRaises(wire.CodecError):
            parser.feed(b'')
        self.assertFalse(parser.finish(normal_close=True).receipt['readComplete'])
        with self.assertRaises(wire.CodecError):
            parser.finish(normal_close=True)

    def test_byte_frame_feed_caps_and_exact_boolean_types(self):
        for limits in (wire.Limits(max_total_bytes=143, max_frames=8192),
                       wire.Limits(max_total_bytes=8 << 20, max_frames=1)):
            with self.subTest(limits=limits), self.assertRaises(wire.CodecError):
                decoded(limits=limits)
        for data in (bytearray(HELLO), b'a' * 65537):
            with self.subTest(kind=type(data)), self.assertRaises(wire.CodecError):
                monitor.MonitorReassembler(KEY, aligned=True).feed(data)
        for key, aligned in ((KEY, 1), (replace(KEY, direction='write'), True)):
            with self.subTest(key=key, aligned=aligned), self.assertRaises(wire.CodecError):
                monitor.MonitorReassembler(key, aligned=aligned)
        with self.assertRaises(wire.CodecError):
            monitor.MonitorReassembler(KEY, aligned=True).finish(normal_close=1)

    def test_joint_limits_cannot_be_raised(self):
        for limits in (wire.Limits(), wire.Limits(max_total_bytes=8 << 20, max_frames=8193)):
            with self.subTest(limits=limits), self.assertRaises(wire.CodecError):
                monitor.MonitorReassembler(KEY, aligned=True, limits=limits)


class MonitorBindingTests(unittest.TestCase):
    def test_bijection_maps_only_p2_monotonic_clock_and_no_metric_grant(self):
        result = monitor.bind_p2(decoded(), p2_raw(), WINDOW)
        self.assertTrue(result['bijectionComplete'])
        match = result['matches'][0]
        self.assertEqual((match.input_ordinal, match.p2_ordinal, match.guest_monotonic_ns), (1, 0, 1100))
        self.assertEqual(match.envelope.raw, LITERAL)
        receipt = result['matchReceipts'][0]
        self.assertEqual(receipt, monitor.match_receipt(match))
        self.assertEqual(receipt['stream']['socketInode'], 300)
        self.assertEqual(receipt['fullDataSha256'], hashlib.sha256(SOURCE[48:]).hexdigest())
        self.assertEqual(json.loads(json.dumps(receipt)), receipt)
        for field_name in ('clockQualified', 'ownershipQualified', 'selectedAliasesQualified', 'acceptance'):
            self.assertIs(result[field_name], False)
        self.assertIsNone(result['deliveryDrop'])

    def test_full_count_precedes_window_selection(self):
        data = decoded(HELLO + LITERAL + envelope(sequence=2, message_sequence=10))
        with self.assertRaisesRegex(wire.CodecError, 'count mismatch'):
            monitor.bind_p2(data, p2_raw(), (1150, 1900))
        rows = [expected_row(), expected_row(sequence=2, message_sequence=10, mono=1200)]
        result = monitor.bind_p2(data, p2_raw(rows), (1150, 1900))
        self.assertEqual(len(result['matches']), 2)

    def test_all_projection_fields_must_match(self):
        values = dict(sequence=2, client=18, peer=1, messageSequence=10, type=5, send=True,
                      bytes=125, object=67, method='interface.down', payloadBytes=41,
                      interface='wanB', up=False)
        for key, value in values.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                row = expected_row(); row[key] = value
                monitor.bind_p2(decoded(), p2_raw([row]), WINDOW)
        row = expected_row(); row['unexpected'] = 1
        with self.assertRaises(ValueError):
            monitor.bind_p2(decoded(), p2_raw([row]), WINDOW)

    def test_missing_extra_reordered_row_and_footer_censor_refuse(self):
        data = decoded(HELLO + LITERAL + envelope(sequence=2, message_sequence=10))
        rows = [expected_row(), expected_row(sequence=2, message_sequence=10, mono=1200)]
        for raw in (p2_raw([]), p2_raw(rows[::-1]), p2_raw(rows + [expected_row(sequence=3)]),
                    p2_raw(rows, changes={'complete': False}), p2_raw(rows, changes={'malformed': 1}),
                    p2_raw(rows, changes={'framesObserved': True}), p2_raw(rows)[:-1]):
            with self.subTest(raw=raw[-90:]), self.assertRaises(ValueError):
                monitor.bind_p2(data, raw, WINDOW)

    def test_clock_bool_reversal_unit_window_and_non_p2_clock_refuse(self):
        for mono in (True, 999, 2001, 1100.0):
            with self.subTest(mono=mono), self.assertRaises(ValueError):
                monitor.bind_p2(decoded(), p2_raw([expected_row(mono=mono)]), WINDOW)
        for window in ((True, 1900), (1900, 1050), ('1050', 1900)):
            with self.subTest(window=window), self.assertRaises(wire.CodecError):
                monitor.bind_p2(decoded(), p2_raw(), window)
        row = expected_row(); row['syscallWallTime'] = 1100
        with self.assertRaises(ValueError):
            monitor.bind_p2(decoded(), p2_raw([row]), WINDOW)

    def test_input_receipt_raw_hash_ordinal_binding_epoch_and_hello_drift_refuse(self):
        original = decoded()
        changes = [replace(original.occurrences[1], sha256='0' * 64),
                   replace(original.occurrences[1], ordinal=True),
                   replace(original.occurrences[1], ordinal=4),
                   replace(original.occurrences[1], byte_start=13),
                   replace(original.occurrences[1], stream=replace(KEY, socket_epoch=2)),
                   replace(original.occurrences[1], raw=LITERAL[:-1])]
        for changed in changes:
            with self.subTest(changed=changed.ordinal), self.assertRaises(wire.CodecError):
                monitor.bind_p2(replace(original, occurrences=(original.occurrences[0], changed)), p2_raw(), WINDOW)
        receipt = dict(original.receipt); receipt['successfulBytes'] += 1
        with self.assertRaises(wire.CodecError):
            monitor.bind_p2(replace(original, receipt=receipt), p2_raw(), WINDOW)
        receipt = dict(original.receipt); receipt['closureDeclaredOnly'] = 1
        with self.assertRaises(wire.CodecError):
            monitor.bind_p2(replace(original, receipt=receipt), p2_raw(), WINDOW)
        with self.assertRaisesRegex(wire.CodecError, 'HELLO/P2 client'):
            monitor.bind_p2(decoded(frame(b'', kind=0, sequence=0, peer=120) + LITERAL), p2_raw(), WINDOW)

    def test_full_data_selected_candidate_and_identical_duplicate_refusal(self):
        result = monitor.bind_p2(decoded(), p2_raw(), WINDOW)
        selected = monitor.selected_occurrence(result['matches'], client=17,
                                               source_frame=wire.decode_frame(SOURCE), window=WINDOW)
        self.assertEqual(selected.guest_monotonic_ns, 1100)
        raw = HELLO + LITERAL + envelope(sequence=2)
        rows = [expected_row(), expected_row(sequence=2, mono=1200)]
        result = monitor.bind_p2(decoded(raw), p2_raw(rows), WINDOW)
        with self.assertRaises(wire.Ambiguous):
            monitor.selected_occurrence(result['matches'], client=17,
                                        source_frame=wire.decode_frame(SOURCE), window=WINDOW)

    def test_same_projection_different_equal_sized_full_data_selects_exact_occurrence(self):
        # An unprojected nested value changes neither metadata nor payload size.
        first_data = SOURCE[48:] + field(5, 'generation', b'\0\0\0\1')
        second_data = SOURCE[48:] + field(5, 'generation', b'\0\0\0\2')
        first_attrs = SOURCE[12:44] + attr(7, first_data)
        second_attrs = SOURCE[12:44] + attr(7, second_data)
        first = envelope(original=first_attrs)
        second = envelope(sequence=2, original=second_attrs)
        rows = [expected_row(), expected_row(sequence=2, mono=1200)]
        for row in rows:
            row['bytes'] = len(first) - 8
            row['payloadBytes'] = len(first_data)
        result = monitor.bind_p2(decoded(HELLO + first + second), p2_raw(rows), WINDOW)
        for ordinal, attrs in ((0, first_attrs), (1, second_attrs)):
            with self.subTest(ordinal=ordinal):
                source = wire.decode_frame(frame(attrs, kind=10, sequence=9))
                match = monitor.selected_occurrence(result['matches'], client=17,
                                                     source_frame=source, window=WINDOW)
                self.assertEqual(match.p2_ordinal, ordinal)

    def test_selected_wrong_client_data_header_window_and_candidate_flags_do_not_qualify(self):
        matches = monitor.bind_p2(decoded(), p2_raw(), WINDOW)['matches']
        source = wire.decode_frame(SOURCE)
        for client, source_frame, window in ((18, source, WINDOW),
                (17, wire.decode_frame(SOURCE[:-4] + b'\0' * 4), WINDOW),
                (17, wire.decode_frame(SOURCE[:7] + b'\1' + SOURCE[8:]), WINDOW),
                (17, source, (1200, 1900))):
            with self.subTest(client=client, window=window), self.assertRaises(wire.CodecError):
                monitor.selected_occurrence(matches, client=client, source_frame=source_frame, window=window)
        with self.assertRaises(wire.CodecError):
            monitor.selected_occurrence(matches, client=True, source_frame=source, window=WINDOW)
        with self.assertRaises(wire.CodecError):
            monitor.selected_occurrence(matches, client=17, source_frame=replace(source, seq=10), window=WINDOW)
        with self.assertRaises(wire.CodecError):
            monitor.selected_occurrence(matches, client=17, source_frame=replace(source, type=True), window=WINDOW)


if __name__ == '__main__':
    unittest.main()
