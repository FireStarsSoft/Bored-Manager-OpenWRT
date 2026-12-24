"""Independent literal vectors, not encode/decode round trips; no VM access.

NOTIFY is a hand-constructed wire vector, not a captured netifd publication.
Its method follows netifd/ubus.c:1421; framing follows libubus-io.c:126-148.
Scalar literals follow blobmsg.h's enum/header and ucode/ubus.c:327-361.
Only malformed fixture construction uses manually adjusted lengths/bytes.
"""

from dataclasses import replace
import hashlib
import unittest

from ubus_wire import (Ambiguous, CodecError, Limits, Projection, Reassembler,
                       StreamKey, decode_blobmsg, decode_frame, ucode_projection,
                       unique_sequence)


BOOT = "12345678-1234-1234-1234-123456789abc"
KEY = StreamKey(BOOT, 101, 200, 1, 5, 300, 1, "read")
HELLO = bytes.fromhex("0000000001020304 00000004")
STATUS = bytes.fromhex("0001ffff00000042 0000000c 01000008 00000000")
PING = bytes.fromhex("0003000000000000 00000004")
NOTIFY = bytes.fromhex(
    "000a123401020304 00000050"
    "03000008 00000042"
    "04000013 696e746572666163652e646f776e00 00"
    "07000028"
    "83000014 0009 696e74657266616365 00 77616e00"
    "8700000d 0002 757000000000 00 000000"
    "0a000005 01 000000")
BOOL = bytes.fromhex("87000009 00016200 01 000000")
INT16 = bytes.fromhex("8600000a 00016e00 fffe 0000")
INT32 = bytes.fromhex("8500000c 00016900 7fffffff")
INT64 = bytes.fromhex("84000010 00016c00 ffffffffffffffff")
DOUBLE = bytes.fromhex("88000010 00016400 3ff0000000000000")
STRING = bytes.fromhex("8300000b 00017300 686900 00")
NULL = bytes.fromhex("80000008 00017a00")
ARRAY = bytes.fromhex(
    "81000020 00016100"
    "87000009 00000000 01 000000"
    "8500000c 00000000 00000001")
TABLE = bytes.fromhex("82000014 00017400 8300000b 00017800 6f6b00 00")


def outer(aid, body):
    """Primary-header literal builder for hostile outer attributes only."""
    length = 4 + len(body)
    return ((aid << 24) | length).to_bytes(4, "big") + body + b"\0" * (-length % 4)


def raw_frame(attributes, *, seq=0, kind=10):
    """Header arithmetic independent of codec; no production encoder exists."""
    return (bytes((0, kind)) + seq.to_bytes(2, "big") + b"\0\0\0\1" +
            (4 + len(attributes)).to_bytes(4, "big") + attributes)


class LiteralCodecTests(unittest.TestCase):
    def test_literal_notify_header_order_raw_types_and_no_reply(self):
        frame = decode_frame(NOTIFY)
        self.assertEqual(len(NOTIFY), 88)
        self.assertEqual((frame.version, frame.type, frame.seq, frame.peer),
                         (0, 10, 0x1234, 0x01020304))
        self.assertEqual(tuple(a.id for a in frame.attributes), (3, 4, 7, 10))
        self.assertEqual(frame.raw, NOTIFY)
        self.assertEqual(frame.notification(),
                         (66, b"interface.down", Projection("table", (
                             ("interface", Projection("string", "wan")),
                             ("up", Projection("boolean", False)))), True))

    def test_literal_hello_status_network_order_and_empty_root(self):
        hello = decode_frame(HELLO)
        self.assertEqual((hello.type, hello.seq, hello.peer, hello.attributes),
                         (0, 0, 0x01020304, ()))
        status = decode_frame(STATUS)
        self.assertEqual((status.type, status.seq, status.peer), (1, 65535, 66))
        self.assertEqual(status.unique(1).value, 0)

    def test_literal_scalar_signed_conversion_and_typed_order(self):
        nodes = decode_blobmsg(BOOL + INT16 + INT32 + INT64 + DOUBLE + STRING + NULL)
        self.assertEqual(tuple(n.type_id for n in nodes), (7, 6, 5, 4, 8, 3, 0))
        self.assertEqual(tuple(n.value for n in nodes),
                         (1, -2, 2147483647, -1, 1.0, b"hi", b""))
        projection = ucode_projection(BOOL + INT16 + INT32 + INT64 + DOUBLE + STRING + NULL)
        self.assertEqual(tuple((name, value.kind) for name, value in projection.value),
                         (("b", "boolean"), ("n", "integer"), ("i", "integer"),
                          ("l", "integer"), ("d", "double"), ("s", "string"), ("z", "null")))

    def test_literal_nested_array_table_and_exact_bool_integer_double(self):
        projection = ucode_projection(ARRAY + TABLE)
        self.assertEqual(projection, Projection("table", (
            ("a", Projection("array", (Projection("boolean", True), Projection("integer", 1)))),
            ("t", Projection("table", (("x", Projection("string", "ok")),))))))
        self.assertNotEqual(Projection("boolean", True), Projection("integer", 1))
        self.assertNotEqual(Projection("integer", 1), Projection("double", 1.0))
        positive_zero = bytes.fromhex("88000010 00016400 0000000000000000")
        negative_zero = bytes.fromhex("88000010 00016400 8000000000000000")
        self.assertNotEqual(ucode_projection(positive_zero), ucode_projection(negative_zero))

    def test_duplicate_blob_names_are_retained_but_projection_refuses(self):
        nodes = decode_blobmsg(INT32 + INT32)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(tuple(n.name for n in nodes), (b"i", b"i"))
        with self.assertRaisesRegex(Ambiguous, "duplicate table"):
            ucode_projection(INT32 + INT32)

    def test_duplicate_outer_attributes_are_not_last_writer_wins(self):
        frame = decode_frame(raw_frame(NOTIFY[12:] + NOTIFY[12:20]))
        self.assertEqual(tuple(a.id for a in frame.attributes), (3, 4, 7, 10, 3))
        with self.assertRaises(Ambiguous):
            frame.unique(3)
        with self.assertRaisesRegex(Ambiguous, "duplicate outer"):
            frame.notification()

    def test_unknown_outer_is_retained_and_cannot_qualify_notification(self):
        frame = decode_frame(raw_frame(outer(99, b"\x01\x02\x03\x04")))
        self.assertEqual(frame.attributes[0].id, 99)
        self.assertEqual(frame.attributes[0].payload, b"\x01\x02\x03\x04")
        with self.assertRaisesRegex(CodecError, "unsupported notification"):
            frame.notification()
        with self.assertRaises(Ambiguous):
            decode_frame(PING).unique(7)

    def test_literal_signature_and_subscriber_lists_preserve_order(self):
        frame = decode_frame(raw_frame(outer(6, TABLE) + outer(11,
            bytes.fromhex("00000008 00000002 00000008 00000003 00000008 00000002")), kind=6))
        self.assertEqual(frame.unique(6).value[0].type_id, 2)
        self.assertEqual(frame.unique(11).value, (2, 3, 2))
        with self.assertRaisesRegex(CodecError, "subscriber-list"):
            decode_frame(raw_frame(outer(11, bytes.fromhex("01000008 00000002"))))

    def test_null_binary_nonfinite_and_unknown_blob_type_refusals(self):
        self.assertEqual(ucode_projection(NULL).value[0][1], Projection("null", None))
        binary = bytes.fromhex("80000009 00017a00 01 000000")
        self.assertEqual(decode_blobmsg(binary)[0].value, b"\x01")
        with self.assertRaisesRegex(CodecError, "binary UNSPEC"):
            ucode_projection(binary)
        for tail in ("7ff0000000000000", "fff0000000000000", "7ff8000000000001"):
            with self.subTest(tail=tail), self.assertRaisesRegex(CodecError, "nonfinite"):
                decode_blobmsg(bytes.fromhex("88000010 00016400" + tail))
        with self.assertRaisesRegex(CodecError, "unsupported blobmsg"):
            decode_blobmsg(bytes.fromhex("89000008 00017a00"))

    def test_name_string_padding_width_and_fragment_refusals(self):
        malformed = (
            (bytes.fromhex("8300000b 00057300 68690000"), "name"),
            (bytes.fromhex("8300000b 00017301 68690000"), "name"),
            (bytes.fromhex("8300000b 00017300 68690100"), "string"),
            (bytes.fromhex("8300000b 00017300 68690001"), "padding"),
            (bytes.fromhex("8500000b 00016900 00000100"), "width"),
            (INT32 + b"\0", "fragment"))
        for data, reason in malformed:
            with self.subTest(reason=reason), self.assertRaisesRegex(CodecError, reason):
                decode_blobmsg(data)
        embedded = bytes.fromhex("85000010 0003 78007800 0000 00000001")
        self.assertEqual(decode_blobmsg(embedded)[0].name, b"x\0x")
        with self.assertRaisesRegex(Ambiguous, "embedded-NUL"):
            ucode_projection(embedded)
        with self.assertRaisesRegex(CodecError, "UTF-8"):
            ucode_projection(bytes.fromhex("8300000a 00017300 ff000000"))

    def test_frame_prefix_extra_version_type_root_and_caps_refuse(self):
        for n in range(len(NOTIFY)):
            with self.subTest(prefix=n), self.assertRaises(CodecError):
                decode_frame(NOTIFY[:n])
        for bad in (NOTIFY + b"\0", bytes((1,)) + NOTIFY[1:],
                    bytes((0, 12)) + NOTIFY[2:], NOTIFY[:8] + b"\x80" + NOTIFY[9:],
                    NOTIFY[:8] + b"\0\0\0\3" + NOTIFY[12:]):
            with self.subTest(data=bad[:12].hex()), self.assertRaises(CodecError):
                decode_frame(bad)
        with self.assertRaisesRegex(CodecError, "budget"):
            decode_frame(NOTIFY, limits=Limits(max_frame_bytes=87))


class StreamCodecTests(unittest.TestCase):
    def opened(self, *, limits=None, key=KEY, aligned=True):
        stream = Reassembler(limits=limits)
        stream.open(key, aligned=aligned)
        return stream

    def test_bytewise_and_coalesced_frames_keep_exact_occurrence_spans(self):
        stream = self.opened()
        records = []
        for byte in HELLO + NOTIFY + STATUS:
            records.extend(stream.feed(KEY, bytes((byte,))))
        self.assertEqual(tuple((r.ordinal, r.byte_start, r.byte_end) for r in records),
                         ((0, 0, 12), (1, 12, 100), (2, 100, 120)))
        self.assertEqual(records[1].sha256, hashlib.sha256(NOTIFY).hexdigest())
        closed = stream.close(KEY, observed_eof=True)
        self.assertTrue(closed["readComplete"])
        self.assertEqual(closed["totalFrameCount"], 3)

    def test_independent_large_literal_over_64k_survives_fragmented_feed(self):
        # blobmsg_add_string("s", 70000 * "x"): rawLen=4+hdrLen4+70001.
        attr = bytes.fromhex("83011179 00017300") + b"x" * 70000 + b"\0\0\0\0"
        data = outer(7, attr)
        frame = raw_frame(data)
        self.assertGreater(len(frame), 65536)
        stream = self.opened()
        self.assertEqual(stream.feed(KEY, frame[:65536]), ())
        records = stream.feed(KEY, frame[65536:])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].frame.unique(7).value[0].value, b"x" * 70000)
        self.assertTrue(stream.close(KEY, observed_eof=True)["readComplete"])

    def test_iovec_return_prefix_and_eagain_append_only_successful_bytes(self):
        stream = self.opened()
        self.assertEqual(stream.feed_iov(KEY, (HELLO[:4], HELLO[4:] + NOTIFY), 5), ())
        self.assertEqual(stream.feed_iov(KEY, (NOTIFY,), -1), ())
        self.assertEqual(stream.feed_iov(KEY, (NOTIFY,), 0), ())
        records = stream.feed_iov(KEY, (HELLO[5:8], HELLO[8:]), 7)
        self.assertEqual(records[0].frame.raw, HELLO)
        closed = stream.close(KEY, observed_eof=True)
        self.assertEqual(closed["successfulBytes"], 12)
        self.assertEqual(closed["streamSha256"], hashlib.sha256(HELLO).hexdigest())

    def test_iovec_missing_success_bytes_taints_and_cannot_resume(self):
        stream = self.opened()
        with self.assertRaisesRegex(CodecError, "exceeds captured"):
            stream.feed_iov(KEY, (HELLO,), 13)
        with self.assertRaisesRegex(CodecError, "tainted"):
            stream.feed(KEY, HELLO)
        closed = stream.close(KEY, observed_eof=True)
        self.assertFalse(closed["readComplete"])
        self.assertIsNone(closed["totalFrameCount"])

    def test_coalesced_failure_retains_complete_prefix_occurrence(self):
        stream = self.opened()
        malformed = b"\x01" + HELLO[1:]
        with self.assertRaises(CodecError) as caught:
            stream.feed(KEY, HELLO + malformed)
        self.assertEqual(tuple(r.frame.raw for r in caught.exception.completed), (HELLO,))
        closed = stream.close(KEY, observed_eof=True)
        self.assertFalse(closed["readComplete"])
        self.assertEqual(closed["framesDecoded"], 1)
        self.assertIsNone(closed["totalFrameCount"])

    def test_eof_header_body_truncation_is_not_zero_complete(self):
        for prefix in (HELLO[:1], HELLO[:8], NOTIFY[:-1]):
            with self.subTest(length=len(prefix)):
                stream = self.opened()
                stream.feed(KEY, prefix)
                closed = stream.close(KEY, observed_eof=True)
                self.assertFalse(closed["readComplete"])
                self.assertIn("truncated-frame-at-eof", closed["reasons"])
                self.assertIsNone(closed["totalFrameCount"])
                self.assertEqual(closed["pendingBytes"], len(prefix))

    def test_pre_window_and_right_censor_never_resynchronize_or_infer_loss(self):
        stream = self.opened(aligned=False)
        self.assertEqual(stream.feed(KEY, b"garbage" + NOTIFY), ())
        closed = stream.close(KEY, observed_eof=True)
        self.assertIn("prewindow-censored", closed["reasons"])
        self.assertIsNone(closed["totalFrameCount"])
        for key in ("loss", "backlog", "deliveryComplete", "globalRecipientCount"):
            self.assertIsNone(closed[key])
        self.assertFalse(closed["clockQualified"])
        stream = self.opened()
        stream.feed(KEY, HELLO)
        closed = stream.close(KEY, observed_eof=False)
        self.assertIn("right-censored", closed["reasons"])
        self.assertIsNone(closed["totalFrameCount"])

    def test_fd_pid_generation_reuse_requires_explicit_closure(self):
        stream = self.opened()
        for key in (replace(KEY, socket_inode=301, socket_epoch=2),
                    replace(KEY, fd_table_generation=2), replace(KEY, start_ticks=201)):
            with self.subTest(key=key), self.assertRaises(CodecError):
                stream.open(key, aligned=True)
        stream.close(KEY, observed_eof=True)
        changed = replace(KEY, start_ticks=201, socket_inode=301, socket_epoch=2)
        stream.open(changed, aligned=True)
        self.assertEqual(stream.feed(changed, HELLO)[0].stream, changed)
        with self.assertRaises(CodecError):
            stream.open(KEY, aligned=True)

    def test_unknown_epoch_and_mixed_direction_never_share_pending_bytes(self):
        stream = self.opened()
        stream.feed(KEY, HELLO[:6])
        writer = replace(KEY, direction="write")
        with self.assertRaisesRegex(CodecError, "unknown"):
            stream.feed(writer, HELLO[6:])
        stream.open(writer, aligned=True)
        stream.feed(writer, HELLO[6:])
        self.assertFalse(stream.close(writer, observed_eof=True)["readComplete"])
        self.assertFalse(stream.close(KEY, observed_eof=True)["readComplete"])

    def test_same_fd_generation_opposite_directions_decode_independently(self):
        stream = self.opened()
        writer = replace(KEY, direction="write")
        stream.open(writer, aligned=True)
        self.assertEqual(stream.feed(KEY, HELLO[:6]), ())
        self.assertEqual(stream.feed(writer, NOTIFY[:17]), ())
        read = stream.feed(KEY, HELLO[6:])
        write = stream.feed(writer, NOTIFY[17:])
        self.assertEqual(tuple((r.stream, r.ordinal, r.frame.raw) for r in read),
                         ((KEY, 0, HELLO),))
        self.assertEqual(tuple((r.stream, r.ordinal, r.frame.raw) for r in write),
                         ((writer, 0, NOTIFY),))
        self.assertTrue(stream.close(KEY, observed_eof=True)["readComplete"])
        self.assertTrue(stream.close(writer, observed_eof=True)["readComplete"])

    def test_opposite_direction_refuses_changed_inode_epoch_or_fd_table(self):
        for direction in ("read", "write"):
            active = replace(KEY, direction=direction)
            opposite = "write" if direction == "read" else "read"
            for change in ({"socket_inode": 301}, {"socket_epoch": 2},
                           {"fd_table_generation": 2}):
                with self.subTest(direction=direction, change=change):
                    stream = self.opened(key=active)
                    changed = replace(active, direction=opposite, **change)
                    with self.assertRaisesRegex(CodecError, "FD binding generation reuse"):
                        stream.open(changed, aligned=True)
                    self.assertNotIn(changed, stream.streams)
                    self.assertEqual(stream.feed(active, HELLO)[0].stream, active)
                    self.assertTrue(stream.close(active, observed_eof=True)["readComplete"])

    def test_closed_one_direction_cannot_rebind_while_other_direction_active(self):
        writer = replace(KEY, direction="write")
        for closed, remaining in ((KEY, writer), (writer, KEY)):
            for change in ({"socket_inode": 301}, {"socket_epoch": 2},
                           {"fd_table_generation": 2}):
                with self.subTest(closed=closed.direction, change=change):
                    stream = self.opened()
                    stream.open(writer, aligned=True)
                    self.assertTrue(stream.close(closed, observed_eof=True)["readComplete"])
                    changed = replace(closed, **change)
                    with self.assertRaisesRegex(CodecError, "FD binding generation reuse"):
                        stream.open(changed, aligned=True)
                    self.assertNotIn(changed, stream.streams)
                    self.assertEqual(stream.feed(remaining, STATUS)[0].stream, remaining)
                    self.assertTrue(stream.close(remaining, observed_eof=True)["readComplete"])

    def test_both_directions_closed_allow_new_binding_without_old_pending_bytes(self):
        stream = self.opened()
        writer = replace(KEY, direction="write")
        stream.open(writer, aligned=True)
        stream.feed(KEY, HELLO[:5])
        self.assertEqual(stream.feed(writer, NOTIFY)[0].frame.raw, NOTIFY)
        old_read = stream.close(KEY, observed_eof=False)
        self.assertFalse(old_read["readComplete"])
        self.assertEqual(old_read["pendingBytes"], 5)
        self.assertTrue(stream.close(writer, observed_eof=True)["readComplete"])
        new_read = replace(KEY, fd_table_generation=2, socket_inode=301, socket_epoch=2)
        new_write = replace(new_read, direction="write")
        stream.open(new_write, aligned=True)
        stream.open(new_read, aligned=True)
        read = stream.feed(new_read, STATUS)
        write = stream.feed(new_write, HELLO)
        self.assertEqual(tuple((r.stream, r.ordinal, r.byte_start, r.frame.raw) for r in read),
                         ((new_read, 0, 0, STATUS),))
        self.assertEqual(tuple((r.stream, r.ordinal, r.byte_start, r.frame.raw) for r in write),
                         ((new_write, 0, 0, HELLO),))
        self.assertTrue(stream.close(new_read, observed_eof=True)["readComplete"])
        self.assertTrue(stream.close(new_write, observed_eof=True)["readComplete"])

    def test_sequence_wrap_and_repeat_cannot_choose_nearest_occurrence(self):
        stream = self.opened()
        records = stream.feed(KEY, STATUS + HELLO + HELLO)
        self.assertEqual(unique_sequence(records, stream=KEY, seq=65535, peer=66,
                                         message_type=1).ordinal, 0)
        with self.assertRaisesRegex(Ambiguous, "count is 2"):
            unique_sequence(records, stream=KEY, seq=0, peer=0x01020304, message_type=0)
        new = replace(KEY, fd=6, socket_inode=401, socket_epoch=2)
        stream.open(new, aligned=True)
        fresh = stream.feed(new, HELLO)
        self.assertEqual(unique_sequence(records + fresh, stream=new, seq=0,
                                         peer=0x01020304, message_type=0).ordinal, 0)

    def test_fixed_resource_caps_and_terminal_taint(self):
        for changes in ({"max_frame_bytes": 1048577}, {"max_frames": True},
                        {"max_epochs": 0}, {"max_depth": 1.0}):
            with self.subTest(changes=changes), self.assertRaises(CodecError):
                Limits(**changes)
        for limits, data in ((Limits(max_total_bytes=11), HELLO),
                             (Limits(max_frames=1), HELLO + HELLO)):
            stream = self.opened(limits=limits)
            with self.assertRaisesRegex(CodecError, "budget"):
                stream.feed(KEY, data)
            self.assertFalse(stream.close(KEY, observed_eof=True)["readComplete"])
        stream = self.opened(limits=Limits(max_epochs=1))
        with self.assertRaisesRegex(CodecError, "epoch budget"):
            stream.open(replace(KEY, fd=6), aligned=True)
        with self.assertRaisesRegex(CodecError, "attribute count"):
            decode_blobmsg(INT32 + INT32, limits=Limits(max_attributes=1))
        with self.assertRaisesRegex(CodecError, "nesting"):
            decode_blobmsg(bytes.fromhex("8200001c 00016f00") + TABLE,
                           limits=Limits(max_depth=1))

    def test_invalid_identity_types_iovec_counts_and_alignment_refuse(self):
        for changes in ({"boot": "bad"}, {"pid": True}, {"start_ticks": 1.0},
                        {"fd": -1}, {"socket_epoch": 0}, {"direction": "both"}):
            with self.subTest(changes=changes), self.assertRaises(CodecError):
                replace(KEY, **changes)
        stream = Reassembler()
        with self.assertRaisesRegex(CodecError, "Limits"):
            Reassembler(limits=False)
        with self.assertRaises(CodecError):
            stream.open(KEY, aligned=1)
        stream.open(KEY, aligned=True)
        with self.assertRaisesRegex(CodecError, "iovec"):
            stream.feed_iov(KEY, (b"",) * 65, 0)


if __name__ == "__main__":
    unittest.main()
