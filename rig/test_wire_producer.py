"""Grammar/refusal replay only. Actual binary qualification is a separate gate."""
import base64
import unittest

from wire_producer import CaptureBudget, FDS, Limits, MAX_BYTES, MAX_RECORD_BYTES, MAX_RECORDS, MAX_SECONDS
from wire_producer import ProducerError, parse_capture, parse_record


def hx(body):
    return '"' + ''.join('\\x%02x' % byte for byte in body) + '"'


def record(call, args, returned, error='', stamp='1234567890.123456', duration='0.000017'):
    return ('%s %s(%s) = %s%s <%s>\n' % (stamp, call, args, returned, error, duration)).encode('ascii')


def iov(parts, sizes=None):
    sizes = tuple(map(len, parts)) if sizes is None else sizes
    return '[' + ', '.join('{iov_base=%s, iov_len=%d}' % (hx(part), size)
                           for part, size in zip(parts, sizes)) + ']'


def msg(parts, sizes=None, control='NULL', control_length=0, flags='0'):
    return ('{msg_name=NULL, msg_namelen=0, msg_iov=%s, msg_iovlen=%d, '
            'msg_control=%s, msg_controllen=%d, msg_flags=%s}' %
            (iov(parts, sizes), len(parts), control, control_length, flags))


class WireProducerTests(unittest.TestCase):
    def test_hex_bytes_preserve_nul_non_utf8_and_raw_text(self):
        body = bytes(range(256))
        raw = record('write', '198, %s, 256' % hx(body), 256)
        row = parse_record(raw)
        self.assertEqual(row['successfulHex'], body.hex())
        self.assertEqual(base64.b64decode(row['rawBase64']), raw)
        self.assertEqual(row['rawText'].encode('ascii') + b'\n', raw)
        self.assertEqual(row['timestampText'], '1234567890.123456')
        self.assertEqual(row['durationText'], '0.000017')
        self.assertFalse(row['clockQualified'])

    def test_writev_positive_return_is_ordered_prefix(self):
        parts = (b'ab', b'', b'\x00\xffcd')
        row = parse_record(record('writev', '198, %s, 3' % iov(parts), 4))
        self.assertEqual(row['iovecHex'], [part.hex() for part in parts])
        self.assertEqual(row['declaredLengths'], [2, 0, 4])
        self.assertEqual(row['successfulHex'], b'ab\x00\xff'.hex())
        self.assertEqual(row['successfulBytes'], 4)

    def test_readv_requires_each_successful_span(self):
        row = parse_record(record('readv', '199, %s, 3' % iov((b'ab', b'c', b''), (2, 4, 4)), 3))
        self.assertEqual(row['successfulHex'], b'abc'.hex())
        for parts, sizes, returned in (((b'a', b'bc'), (2, 4), 3),
                                       ((b'ab', b'c'), (2, 4), 4),
                                       ((b'ab', b'cd'), (2, 4), 3)):
            with self.subTest(parts=parts, returned=returned):
                with self.assertRaises(ProducerError):
                    parse_record(record('readv', '199, %s, 2' % iov(parts, sizes), returned))

    def test_all_eight_call_grammars_are_explicit(self):
        body = b'\x00\xff'
        examples = (
            record('read', '199, %s, 7' % hx(body), 2),
            record('write', '198, %s, 2' % hx(body), 2),
            record('readv', '199, %s, 2' % iov((body, b''), (7, 4)), 2),
            record('writev', '198, %s, 2' % iov((body, b'')), 2),
            record('recvfrom', '199, %s, 7, 0, NULL, NULL' % hx(body), 2),
            record('sendto', '198, %s, 2, 0, NULL, 0' % hx(body), 2),
            record('recvmsg', '199, %s, 0' % msg((body, b''), (7, 4)), 2),
            record('sendmsg', '198, %s, 0' % msg((body, b'')), 2))
        parsed = parse_capture(b''.join(examples))
        self.assertTrue(parsed['complete'])
        self.assertEqual(len(parsed['rows']), 8)
        self.assertFalse(parsed['deliveryQualified'])
        self.assertFalse(parsed['measurementComplete'])

    def test_failed_call_keeps_error_without_adopting_pointer_bytes(self):
        row = parse_record(record('recvfrom', '199, 0x1234, 1, 0, NULL, NULL', -1,
                                  ' EAGAIN (Resource temporarily unavailable)'))
        self.assertEqual(row['errno'], 'EAGAIN')
        self.assertTrue(row['failedCall'])
        self.assertFalse(row['byteComplete'])
        self.assertEqual(row['successfulBytes'], 0)
        self.assertEqual(row['iovecHex'], [])
        self.assertIn('0x1234', row['rawText'])

    def test_zero_return_is_not_generic_eof(self):
        row = parse_record(record('write', '198, "", 0', 0))
        self.assertEqual(row['successfulBytes'], 0)
        self.assertTrue(row['byteComplete'])
        self.assertFalse(row['eofProved'])

    def test_pointer_ellipsis_and_unsupported_string_escape_refused(self):
        args = ('198, 0x1234, 2', '198, "\\x61"..., 2', '198, "ab", 2',
                '198, "\\141\\142", 2', '198, "\\x61\\xGG", 2')
        for text in args:
            with self.subTest(text=text):
                with self.assertRaises(ProducerError):
                    parse_record(record('write', text, 2))

    def test_unfinished_resumed_and_trailing_fragment_refused(self):
        for raw in (b'1234567890.123456 write(198, "\\x61", 1 <unfinished ...>\n',
                    b'1234567890.123456 <... write resumed>) = 1 <0.000001>\n',
                    record('write', '198, "\\x61", 1', 1).rstrip(b'\n')):
            with self.subTest(raw=raw):
                with self.assertRaises(ProducerError):
                    parse_record(raw)

    def test_success_beyond_capture_and_short_write_iovec_refused(self):
        examples = (record('write', '198, "\\x61", 1', 2),
                    record('write', '198, "\\x61", 2', 1),
                    record('writev', '198, %s, 2' % iov((b'a', b'b'), (2, 1)), 1),
                    record('writev', '198, %s, 3' % iov((b'a', b'b')), 2))
        for raw in examples:
            with self.subTest(raw=raw):
                with self.assertRaises(ProducerError):
                    parse_record(raw)

    def test_msg_truncation_control_flags_and_unknown_fields_refused(self):
        examples = (
            msg((b'a',), flags='MSG_TRUNC'),
            msg((b'a',), flags='MSG_CTRUNC'),
            msg((b'a',), control='[{cmsg_len=20}]', control_length=20),
            msg((b'a',)).replace('msg_namelen=0', 'msg_namelen=0, mystery=0'),
            msg((b'a',)).replace('msg_iovlen=1', 'msg_iovlen=2'))
        for text in examples:
            with self.subTest(text=text):
                with self.assertRaises(ProducerError):
                    parse_record(record('recvmsg', '199, %s, 0' % text, 1))

    def test_argument_nesting_duplicate_field_and_address_refusals(self):
        examples = (record('writev', '198, [{iov_base="\\x61", iov_base="\\x62", iov_len=1}], 1', 1),
                    record('writev', '198, [{iov_base="\\x61", iov_len=1}], 1]', 1),
                    record('recvfrom', '199, "\\x61", 1, 0, 0x1234, [1]', 1),
                    record('sendto', '198, "\\x61", 1, MSG_DONTWAIT, NULL, 0', 1))
        for raw in examples:
            with self.subTest(raw=raw):
                with self.assertRaises(ProducerError):
                    parse_record(raw)

    def test_raw_unknown_records_and_failures_remain_visible(self):
        good = record('write', '198, "\\x61", 1', 1)
        bad = record('write', '198, 0x1234, 1', 1)
        tail = b'unterminated'
        parsed = parse_capture(good + bad + tail)
        self.assertFalse(parsed['complete'])
        self.assertEqual(len(parsed['rows']), 3)
        self.assertTrue(parsed['rows'][0]['parsed'])
        self.assertFalse(parsed['rows'][1]['parsed'])
        self.assertEqual(base64.b64decode(parsed['rows'][2]['rawBase64']), tail)

    def test_foreign_fd_and_unqualified_time_format_fail(self):
        for raw in (record('write', '1, "\\x61", 1', 1),
                    record('write', '198, "\\x61", 1', 1, stamp='12:00:00.123456'),
                    record('write', '198, "\\x61", 1', 1, stamp='123.123')):
            with self.subTest(raw=raw):
                self.assertFalse(parse_capture(raw)['complete'])

    def test_shared_record_and_byte_bounds_do_not_multiply(self):
        raw = record('write', '198, "\\x61", 1', 1)
        self.assertTrue(parse_capture(raw, limits=Limits(1, len(raw), 1, len(raw)))['complete'])
        self.assertFalse(parse_capture(raw * 2, limits=Limits(1, len(raw) * 2, 1, len(raw)))['complete'])
        self.assertFalse(parse_capture(raw, limits=Limits(1, len(raw), 1, len(raw) - 1))['complete'])
        with self.assertRaises(ProducerError):
            parse_capture(raw, limits=Limits(1, len(raw) - 1, 1, len(raw)))

    def test_over_ceiling_and_bool_limits_refused(self):
        for limits in ((MAX_SECONDS + 1, MAX_BYTES, MAX_RECORDS, MAX_RECORD_BYTES),
                       (MAX_SECONDS, MAX_BYTES + 1, MAX_RECORDS, MAX_RECORD_BYTES),
                       (MAX_SECONDS, MAX_BYTES, MAX_RECORDS + 1, MAX_RECORD_BYTES),
                       (MAX_SECONDS, MAX_BYTES, MAX_RECORDS, MAX_RECORD_BYTES + 1),
                       (True, MAX_BYTES, MAX_RECORDS, MAX_RECORD_BYTES)):
            with self.subTest(limits=limits):
                with self.assertRaises(ProducerError):
                    Limits(*limits)
        with self.assertRaises(ProducerError):
            parse_capture(b'', limits=False)

    def test_success_and_error_return_contradictions_refused(self):
        for returned, error in ((1, ' EAGAIN (Resource temporarily unavailable)'), (-1, ''),
                                (-2, ' EAGAIN (Resource temporarily unavailable)')):
            with self.subTest(returned=returned):
                with self.assertRaises(ProducerError):
                    parse_record(record('write', '198, "\\x61", 1', returned, error))

    def test_collect_budget_is_shared_across_actual_channels(self):
        budget = CaptureBudget(Limits(1, 8, 4, 8))
        self.assertEqual(budget.consume('trace', b'abc\n'), (b'abc\n', None))
        self.assertEqual(budget.consume('fixture', b'de\n'), (b'de\n', None))
        kept, refusal = budget.consume('diagnostic', b'xy\n')
        self.assertEqual(kept, b'x')
        self.assertIn('combined encoded byte', refusal)
        self.assertEqual(budget.bytes, 8)
        self.assertEqual(budget.records, 2)
        self.assertEqual(budget.pending['diagnostic'], 1)

    def test_collect_record_limit_includes_fixture_and_diagnostic(self):
        budget = CaptureBudget(Limits(1, 100, 2, 20))
        self.assertEqual(budget.consume('trace', b'a\n'), (b'a\n', None))
        self.assertEqual(budget.consume('fixture', b'b\n'), (b'b\n', None))
        kept, refusal = budget.consume('diagnostic', b'c\n')
        self.assertEqual(kept, b'')
        self.assertIn('combined record count', refusal)
        self.assertEqual(budget.records, 2)

    def test_collect_hex_expansion_and_fragmented_line_hit_record_cap(self):
        budget = CaptureBudget(Limits(1, 100, 4, 8))
        self.assertEqual(budget.consume('trace', b'"\\x00'), (b'"\\x00', None))
        kept, refusal = budget.consume('trace', b'\\xff"\n')
        self.assertEqual(kept, b'\\xf')
        self.assertIn('encoded record byte', refusal)
        self.assertEqual(budget.bytes, 8)
        self.assertEqual(budget.pending['trace'], 8)

    def test_collect_exact_encoded_line_boundary_and_unknown_channel(self):
        budget = CaptureBudget(Limits(1, 8, 1, 8))
        self.assertEqual(budget.consume('trace', b'1234567\n'), (b'1234567\n', None))
        self.assertEqual(budget.bytes, 8)
        self.assertEqual(budget.records, 1)
        self.assertEqual(budget.pending['trace'], 0)
        with self.assertRaises(ProducerError):
            budget.consume('another-role', b'x')

    def _assert_retained_variant_refused(self, raw):
        with self.assertRaises(ProducerError):
            parse_record(raw)
        captured = parse_capture(raw)
        self.assertFalse(captured['complete'])
        self.assertTrue(captured['errors'])
        self.assertEqual(b''.join(base64.b64decode(row['rawBase64'])
                                 for row in captured['rows']), raw)

    def test_actual_sendmsg_zero_control_omission_matches_fixture(self):
        row = parse_record(ACTUAL_SENDMSG)
        parts = (b'\x00\xff\x22\x5c', b'', bytes(range(256)))
        self.assertEqual((row['syscall'], row['fd'], row['returned'], row['errno']),
                         ('sendmsg', 198, 260, None))
        self.assertEqual(row['iovecHex'], [part.hex() for part in parts])
        self.assertEqual(row['declaredLengths'], [4, 0, 256])
        self.assertEqual(row['successfulHex'], b''.join(parts).hex())
        self.assertTrue(row['byteComplete'])
        self.assertEqual(base64.b64decode(row['rawBase64']), ACTUAL_SENDMSG)
        self.assertFalse(row['fdEpochQualified'])
        self.assertFalse(row['clockQualified'])

    def test_actual_recvmsg_zero_output_name_matches_fixture(self):
        row = parse_record(ACTUAL_RECVMSG)
        body = b'\x00\xff\x22\x5c' + bytes(range(256))
        self.assertEqual((row['syscall'], row['fd'], row['returned'], row['errno']),
                         ('recvmsg', 199, 260, None))
        self.assertEqual(row['iovecHex'], [body[:7].hex(), body[7:].hex()])
        self.assertEqual(row['declaredLengths'], [7, 400])
        self.assertEqual(row['successfulHex'], body.hex())
        self.assertTrue(row['byteComplete'])
        self.assertEqual(base64.b64decode(row['rawBase64']), ACTUAL_RECVMSG)
        self.assertIn('msg_namelen=110 => 0', row['rawText'])
        self.assertFalse(row['fdEpochQualified'])
        self.assertFalse(row['clockQualified'])

    def test_actual_zero_write_alignment_retains_raw_without_eof(self):
        row = parse_record(ACTUAL_ZERO_WRITE)
        self.assertEqual((row['syscall'], row['fd'], row['returned'], row['errno']),
                         ('write', 198, 0, None))
        self.assertEqual(row['iovecHex'], [''])
        self.assertEqual(row['declaredLengths'], [0])
        self.assertEqual(row['successfulHex'], '')
        self.assertEqual(row['successfulBytes'], 0)
        self.assertTrue(row['byteComplete'])
        self.assertFalse(row['eofProved'])
        self.assertEqual(base64.b64decode(row['rawBase64']), ACTUAL_ZERO_WRITE)

    def test_zero_control_omission_still_refuses_nonzero_and_unknown_fields(self):
        self.assertTrue(parse_capture(ACTUAL_SENDMSG)['complete'])
        variants = (
            ACTUAL_SENDMSG.replace(b'msg_controllen=0', b'msg_controllen=1'),
            ACTUAL_SENDMSG.replace(b'msg_controllen=0', b'msg_controllen=?'),
            ACTUAL_SENDMSG.replace(b'msg_controllen=0', b'msg_control=0x1234, msg_controllen=0'),
            ACTUAL_SENDMSG.replace(b'msg_iovlen=3', b'msg_iovlen=3, mystery=0'),
            ACTUAL_SENDMSG.replace(b'msg_flags=0', b'msg_flags=0, msg_flags=0'),
            ACTUAL_SENDMSG.replace(b'msg_flags=0', b'msg_flags=MSG_TRUNC'))
        for raw in variants:
            with self.subTest(raw=raw):
                self.assertNotEqual(raw, ACTUAL_SENDMSG)
                self._assert_retained_variant_refused(raw)

    def test_recvmsg_name_transition_still_refuses_nonzero_unread_and_invalid_pointer(self):
        self.assertTrue(parse_capture(ACTUAL_RECVMSG)['complete'])
        variants = (
            ACTUAL_RECVMSG.replace(b'msg_namelen=110 => 0', b'msg_namelen=110 => 1'),
            ACTUAL_RECVMSG.replace(b'msg_namelen=110 => 0', b'msg_namelen=110 => ?'),
            ACTUAL_RECVMSG.replace(b'msg_namelen=110 => 0', b'msg_namelen=110'),
            ACTUAL_RECVMSG.replace(b'msg_namelen=110 => 0', b'msg_namelen=? => 0'),
            ACTUAL_RECVMSG.replace(b'msg_namelen=110 => 0', b'msg_namelen=109 => 0'),
            ACTUAL_RECVMSG.replace(b'msg_name=0x7ffc7b7a4060', b'msg_name=NULL'),
            ACTUAL_RECVMSG.replace(b'msg_name=0x7ffc7b7a4060', b'msg_name=0x0'),
            ACTUAL_RECVMSG.replace(b'msg_name=0x7ffc7b7a4060', b'msg_name=0xGG'),
            ACTUAL_RECVMSG.replace(b'msg_name=0x7ffc7b7a4060', b'msg_name=0x12345678901234567'),
            ACTUAL_RECVMSG.replace(b'recvmsg(199', b'sendmsg(198'))
        for raw in variants:
            with self.subTest(raw=raw):
                self.assertNotEqual(raw, ACTUAL_RECVMSG)
                self._assert_retained_variant_refused(raw)

    def test_actual_message_iovecs_counts_and_returned_spans_remain_strict(self):
        self.assertTrue(parse_capture(ACTUAL_SENDMSG + ACTUAL_RECVMSG)['complete'])
        variants = (
            ACTUAL_SENDMSG.replace(b'iov_base="\\x00\\xff\\x22\\x5c"', b'iov_base=0x1234'),
            ACTUAL_RECVMSG.replace(b'iov_base="\\x00\\xff\\x22\\x5c\\x00\\x01\\x02"', b'iov_base=0x1234'),
            ACTUAL_SENDMSG.replace(b'msg_iovlen=3', b'msg_iovlen=4'),
            ACTUAL_RECVMSG.replace(b'msg_iovlen=2', b'msg_iovlen=3'),
            ACTUAL_SENDMSG.replace(b'iov_len=256', b'iov_len=257'),
            ACTUAL_RECVMSG.replace(b'\\x00\\x01\\x02"', b'\\x00\\x01"', 1),
            ACTUAL_SENDMSG.replace(b'= 260 <', b'= 261 <'))
        for raw in variants:
            with self.subTest(raw=raw):
                self._assert_retained_variant_refused(raw)

    def test_actual_message_multiline_ellipsis_unfinished_and_resumed_refuse(self):
        self.assertTrue(parse_capture(ACTUAL_SENDMSG)['complete'])
        variants = (
            ACTUAL_SENDMSG.replace(b', msg_namelen=', b',\nmsg_namelen=', 1),
            ACTUAL_SENDMSG.replace(b'}], msg_iovlen=', b'}]..., msg_iovlen=', 1),
            ACTUAL_SENDMSG.replace(b', 0) = 260 <0.000027>\n', b', 0 <unfinished ...>\n'),
            b'1791312423.902933 <... sendmsg resumed>) = 260 <0.000027>\n',
            ACTUAL_SENDMSG.rstrip(b'\n'))
        for raw in variants:
            with self.subTest(raw=raw):
                self._assert_retained_variant_refused(raw)

    def test_return_alignment_is_ascii_and_zero_only(self):
        self.assertTrue(parse_capture(ACTUAL_ZERO_WRITE)['complete'])
        for spaces in (b' ', b'  ', b'     ', b'                '):
            raw = ACTUAL_ZERO_WRITE.replace(b')     =', b')' + spaces + b'=')
            with self.subTest(spaces=spaces):
                row = parse_record(raw)
                self.assertEqual(row['returned'], 0)
                self.assertFalse(row['eofProved'])
                self.assertEqual(base64.b64decode(row['rawBase64']), raw)
        variants = (
            ACTUAL_ZERO_WRITE.replace(b')     =', b')\t='),
            ACTUAL_ZERO_WRITE.replace(b')     =', b') \r ='),
            ACTUAL_ZERO_WRITE.replace(b')     =', b')\n='),
            ACTUAL_ZERO_WRITE.replace(b')     =', b')='),
            ACTUAL_ZERO_WRITE.replace(b'= 0 <', b'= 1 <'),
            ACTUAL_ZERO_WRITE.replace(b'= 0 <', b'= -1 EAGAIN (Resource temporarily unavailable) <'))
        for raw in variants:
            with self.subTest(raw=raw):
                self._assert_retained_variant_refused(raw)


# Exact retained strace records; independent fixture expectations are asserted
# above. Replay does not replace the mandatory real-binary qualification gate.
ACTUAL_SENDMSG = base64.b64decode('MTc5MTMxMjQyMy45MDI5MzMgc2VuZG1zZygxOTgsIHttc2dfbmFtZT1OVUxMLCBtc2dfbmFtZWxlbj0wLCBtc2dfaW92PVt7aW92X2Jhc2U9Ilx4MDBceGZmXHgyMlx4NWMiLCBpb3ZfbGVuPTR9LCB7aW92X2Jhc2U9IiIsIGlvdl9sZW49MH0sIHtpb3ZfYmFzZT0iXHgwMFx4MDFceDAyXHgwM1x4MDRceDA1XHgwNlx4MDdceDA4XHgwOVx4MGFceDBiXHgwY1x4MGRceDBlXHgwZlx4MTBceDExXHgxMlx4MTNceDE0XHgxNVx4MTZceDE3XHgxOFx4MTlceDFhXHgxYlx4MWNceDFkXHgxZVx4MWZceDIwXHgyMVx4MjJceDIzXHgyNFx4MjVceDI2XHgyN1x4MjhceDI5XHgyYVx4MmJceDJjXHgyZFx4MmVceDJmXHgzMFx4MzFceDMyXHgzM1x4MzRceDM1XHgzNlx4MzdceDM4XHgzOVx4M2FceDNiXHgzY1x4M2RceDNlXHgzZlx4NDBceDQxXHg0Mlx4NDNceDQ0XHg0NVx4NDZceDQ3XHg0OFx4NDlceDRhXHg0Ylx4NGNceDRkXHg0ZVx4NGZceDUwXHg1MVx4NTJceDUzXHg1NFx4NTVceDU2XHg1N1x4NThceDU5XHg1YVx4NWJceDVjXHg1ZFx4NWVceDVmXHg2MFx4NjFceDYyXHg2M1x4NjRceDY1XHg2Nlx4NjdceDY4XHg2OVx4NmFceDZiXHg2Y1x4NmRceDZlXHg2Zlx4NzBceDcxXHg3Mlx4NzNceDc0XHg3NVx4NzZceDc3XHg3OFx4NzlceDdhXHg3Ylx4N2NceDdkXHg3ZVx4N2ZceDgwXHg4MVx4ODJceDgzXHg4NFx4ODVceDg2XHg4N1x4ODhceDg5XHg4YVx4OGJceDhjXHg4ZFx4OGVceDhmXHg5MFx4OTFceDkyXHg5M1x4OTRceDk1XHg5Nlx4OTdceDk4XHg5OVx4OWFceDliXHg5Y1x4OWRceDllXHg5Zlx4YTBceGExXHhhMlx4YTNceGE0XHhhNVx4YTZceGE3XHhhOFx4YTlceGFhXHhhYlx4YWNceGFkXHhhZVx4YWZceGIwXHhiMVx4YjJceGIzXHhiNFx4YjVceGI2XHhiN1x4YjhceGI5XHhiYVx4YmJceGJjXHhiZFx4YmVceGJmXHhjMFx4YzFceGMyXHhjM1x4YzRceGM1XHhjNlx4YzdceGM4XHhjOVx4Y2FceGNiXHhjY1x4Y2RceGNlXHhjZlx4ZDBceGQxXHhkMlx4ZDNceGQ0XHhkNVx4ZDZceGQ3XHhkOFx4ZDlceGRhXHhkYlx4ZGNceGRkXHhkZVx4ZGZceGUwXHhlMVx4ZTJceGUzXHhlNFx4ZTVceGU2XHhlN1x4ZThceGU5XHhlYVx4ZWJceGVjXHhlZFx4ZWVceGVmXHhmMFx4ZjFceGYyXHhmM1x4ZjRceGY1XHhmNlx4ZjdceGY4XHhmOVx4ZmFceGZiXHhmY1x4ZmRceGZlXHhmZiIsIGlvdl9sZW49MjU2fV0sIG1zZ19pb3ZsZW49MywgbXNnX2NvbnRyb2xsZW49MCwgbXNnX2ZsYWdzPTB9LCAwKSA9IDI2MCA8MC4wMDAwMjc+Cg==')
ACTUAL_RECVMSG = base64.b64decode('MTc5MTMxMjQyMy45MDMwMjcgcmVjdm1zZygxOTksIHttc2dfbmFtZT0weDdmZmM3YjdhNDA2MCwgbXNnX25hbWVsZW49MTEwID0+IDAsIG1zZ19pb3Y9W3tpb3ZfYmFzZT0iXHgwMFx4ZmZceDIyXHg1Y1x4MDBceDAxXHgwMiIsIGlvdl9sZW49N30sIHtpb3ZfYmFzZT0iXHgwM1x4MDRceDA1XHgwNlx4MDdceDA4XHgwOVx4MGFceDBiXHgwY1x4MGRceDBlXHgwZlx4MTBceDExXHgxMlx4MTNceDE0XHgxNVx4MTZceDE3XHgxOFx4MTlceDFhXHgxYlx4MWNceDFkXHgxZVx4MWZceDIwXHgyMVx4MjJceDIzXHgyNFx4MjVceDI2XHgyN1x4MjhceDI5XHgyYVx4MmJceDJjXHgyZFx4MmVceDJmXHgzMFx4MzFceDMyXHgzM1x4MzRceDM1XHgzNlx4MzdceDM4XHgzOVx4M2FceDNiXHgzY1x4M2RceDNlXHgzZlx4NDBceDQxXHg0Mlx4NDNceDQ0XHg0NVx4NDZceDQ3XHg0OFx4NDlceDRhXHg0Ylx4NGNceDRkXHg0ZVx4NGZceDUwXHg1MVx4NTJceDUzXHg1NFx4NTVceDU2XHg1N1x4NThceDU5XHg1YVx4NWJceDVjXHg1ZFx4NWVceDVmXHg2MFx4NjFceDYyXHg2M1x4NjRceDY1XHg2Nlx4NjdceDY4XHg2OVx4NmFceDZiXHg2Y1x4NmRceDZlXHg2Zlx4NzBceDcxXHg3Mlx4NzNceDc0XHg3NVx4NzZceDc3XHg3OFx4NzlceDdhXHg3Ylx4N2NceDdkXHg3ZVx4N2ZceDgwXHg4MVx4ODJceDgzXHg4NFx4ODVceDg2XHg4N1x4ODhceDg5XHg4YVx4OGJceDhjXHg4ZFx4OGVceDhmXHg5MFx4OTFceDkyXHg5M1x4OTRceDk1XHg5Nlx4OTdceDk4XHg5OVx4OWFceDliXHg5Y1x4OWRceDllXHg5Zlx4YTBceGExXHhhMlx4YTNceGE0XHhhNVx4YTZceGE3XHhhOFx4YTlceGFhXHhhYlx4YWNceGFkXHhhZVx4YWZceGIwXHhiMVx4YjJceGIzXHhiNFx4YjVceGI2XHhiN1x4YjhceGI5XHhiYVx4YmJceGJjXHhiZFx4YmVceGJmXHhjMFx4YzFceGMyXHhjM1x4YzRceGM1XHhjNlx4YzdceGM4XHhjOVx4Y2FceGNiXHhjY1x4Y2RceGNlXHhjZlx4ZDBceGQxXHhkMlx4ZDNceGQ0XHhkNVx4ZDZceGQ3XHhkOFx4ZDlceGRhXHhkYlx4ZGNceGRkXHhkZVx4ZGZceGUwXHhlMVx4ZTJceGUzXHhlNFx4ZTVceGU2XHhlN1x4ZThceGU5XHhlYVx4ZWJceGVjXHhlZFx4ZWVceGVmXHhmMFx4ZjFceGYyXHhmM1x4ZjRceGY1XHhmNlx4ZjdceGY4XHhmOVx4ZmFceGZiXHhmY1x4ZmRceGZlXHhmZiIsIGlvdl9sZW49NDAwfV0sIG1zZ19pb3ZsZW49MiwgbXNnX2NvbnRyb2xsZW49MCwgbXNnX2ZsYWdzPTB9LCAwKSA9IDI2MCA8MC4wMDAwMjU+Cg==')
ACTUAL_ZERO_WRITE = base64.b64decode('MTc5MTMxMjQyMy45MDMxMDggd3JpdGUoMTk4LCAiIiwgMCkgICAgID0gMCA8MC4wMDAwMjI+Cg==')


if __name__ == '__main__':
    unittest.main()
