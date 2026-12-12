import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import notify_subscriber_census as c

# Exact addressed maps for the parser grammar fixture; no pathname trimming.
ACTUAL_MAPS_RAW_SHA256 = "25b9df33958308ec37521aae129b53cc8da06e73ee85144fe11211690d72ccde"
ACTUAL_MAPS = "5555b7e73000-5555b7e75000 r--p 00000000 fe:02 854                        /sbin/ubusd\n5555b7e75000-5555b7e79000 r-xp 00002000 fe:02 854                        /sbin/ubusd\n5555b7e79000-5555b7e7b000 r--p 00006000 fe:02 854                        /sbin/ubusd\n5555b7e7b000-5555b7e7c000 r--p 00007000 fe:02 854                        /sbin/ubusd\n5555b7e7c000-5555b7e7d000 rw-p 00008000 fe:02 854                        /sbin/ubusd\n5555f3eba000-5555f3ebb000 ---p 00000000 00:00 0                          [heap]\n5555f3ebb000-5555f3ebd000 rw-p 00000000 00:00 0                          [heap]\n7f877b0d7000-7f877b0ed000 rw-p 00000000 00:00 0 \n7f877b0ed000-7f877b0f1000 r--p 00000000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b0f1000-7f877b105000 r-xp 00004000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b105000-7f877b109000 r--p 00018000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b109000-7f877b10a000 r--p 0001b000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b10a000-7f877b10b000 rw-p 0001c000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b10b000-7f877b10f000 r--p 00000000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b10f000-7f877b119000 r-xp 00004000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b119000-7f877b11d000 r--p 0000e000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b11d000-7f877b11e000 r--p 00011000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b11e000-7f877b11f000 rw-p 00012000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b11f000-7f877b120000 r--p 00000000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b120000-7f877b121000 r-xp 00001000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b121000-7f877b122000 r--p 00002000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b122000-7f877b123000 r--p 00002000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b123000-7f877b124000 rw-p 00003000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b124000-7f877b128000 r--p 00000000 fe:02 663                        /lib/libubox.so.20260213\n7f877b128000-7f877b12f000 r-xp 00004000 fe:02 663                        /lib/libubox.so.20260213\n7f877b12f000-7f877b132000 r--p 0000b000 fe:02 663                        /lib/libubox.so.20260213\n7f877b132000-7f877b133000 r--p 0000d000 fe:02 663                        /lib/libubox.so.20260213\n7f877b133000-7f877b134000 rw-p 0000e000 fe:02 663                        /lib/libubox.so.20260213\n7f877b134000-7f877b138000 r--p 00000000 00:00 0                          [vvar]\n7f877b138000-7f877b13a000 r-xp 00000000 00:00 0                          [vdso]\n7f877b13a000-7f877b14e000 r--p 00000000 fe:02 656                        /lib/libc.so\n7f877b14e000-7f877b1a6000 r-xp 00014000 fe:02 656                        /lib/libc.so\n7f877b1a6000-7f877b1bb000 r--p 0006c000 fe:02 656                        /lib/libc.so\n7f877b1bb000-7f877b1bc000 r--p 00080000 fe:02 656                        /lib/libc.so\n7f877b1bc000-7f877b1bd000 rw-p 00081000 fe:02 656                        /lib/libc.so\n7f877b1bd000-7f877b1c0000 rw-p 00000000 00:00 0 \n7ffd2c3da000-7ffd2c3fb000 rw-p 00000000 00:00 0                          [stack]\n"


def elf_fixture():
    b = bytearray(0xa000)
    b[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHI', b, 16, 3, 62, 1)
    struct.pack_into('<Q', b, 32, 64)
    struct.pack_into('<HHH', b, 52, 64, 56, 1)
    struct.pack_into('<IIQQQQQQ', b, 64, 1, 7, 0, 0, 0, len(b), len(b) + 4096, 4096)
    return bytes(b)


class Fixture:
    def __init__(self):
        self.elf = elf_fixture()
        self.sha = hashlib.sha256(self.elf).hexdigest()
        self.bias = 0x100000
        self.mem = {}
        self.clients = [0x30000, 0x30100, 0x30200]
        self.objects = [0x40000, 0x40100, 0x40200]
        self.subs = [0x44000, 0x44080]
        for name, addresses, ids in [('clients', self.clients, [100, 200, 300]),
                                     ('objects', self.objects, [1000, 2000, 3000])]:
            head = self.bias + c.SYMBOLS[name]
            self.mem[head] = struct.pack('<QQQIB', addresses[0], addresses[-1], addresses[1], 3, 0)
            for i, a in enumerate(addresses):
                b = bytearray(64)
                struct.pack_into('<QQQQQQ', b, 0, addresses[i + 1] if i < 2 else head,
                                 addresses[i - 1] if i else head, 0 if i == 1 else addresses[1],
                                 addresses[0] if i == 1 else 0, addresses[2] if i == 1 else 0, a + 56)
                b[49] = 1
                struct.pack_into('<I', b, 56, ids[i])
                self.mem[a] = bytes(b)
        for i, a in enumerate(self.clients):
            self.mem[a + 72] = struct.pack('<i', i + 4)
        for i, a in enumerate(self.objects):
            self.mem[a + 176] = struct.pack('<Q', 0x48000 if i == 0 else 0)
            self.mem[a + 192] = struct.pack('<Q', self.clients[i])
        for i, b in enumerate(b'network.interface\0'):
            self.mem[0x48000 + i] = bytes([b])
        head = self.objects[0] + 96
        self.mem[head] = struct.pack('<QQ', self.subs[0], self.subs[-1])
        for i, base in enumerate(self.subs):
            reverse = self.objects[i + 1] + 112
            self.mem[base] = struct.pack('<QQQQQQ', self.subs[1] if i == 0 else head,
                                        head if i == 0 else self.subs[0], reverse, reverse,
                                        self.objects[i + 1], self.objects[0])
            self.mem[reverse] = struct.pack('<QQ', base + 16, base + 16)
        self.identity = dict(pid=81, bootId='11111111-2222-3333-4444-555555555555',
                             stat='81 (ubusd) ' + ' '.join(['S'] + ['0'] * 18 + ['12345']),
                             exePath='/sbin/ubusd', exeHex=self.elf.hex(),
                             exeBacking=dict(major=254, minor=2, inode=854, size=len(self.elf)),
                             maps='00020000-00050000 rw-p 00000000 00:00 0 [heap]\n'
                                  '00100000-0010b000 rwxp 00000000 fe:02 854 /sbin/ubusd\n')
        self.expected = dict(pid=81, bootId=self.identity['bootId'], startTicks='12345', exeSha256=self.sha)

    def reads(self, scan):
        # Match actual reader traversal order, including cache reuse of shared links.
        addresses = []
        def read(a):
            if a not in addresses:
                addresses.append(a)
        read(self.bias + c.SYMBOLS['clients'])
        for a in self.clients:
            read(a)
        for a in self.clients:
            read(a + 72)
        read(self.bias + c.SYMBOLS['objects'])
        for a in self.objects:
            read(a)
        for a in self.objects:
            read(a + 176)
            read(a + 192)
            if a == self.objects[0]:
                for i in range(18):
                    read(0x48000 + i)
        read(self.objects[0] + 96)
        for a in self.subs:
            read(a)
        for a in self.objects[1:]:
            read(a + 112)
        return [dict(kind='read', scan=scan, address=f'0x{a:x}', data=self.mem[a].hex()) for a in addresses]

    def rows(self):
        reads = self.reads(0) + self.reads(1)
        return [dict(kind='header', schema=1, started=[10, 0], limits=c.LIMITS.copy(), identity=copy.deepcopy(self.identity)),
                *reads, dict(kind='footer', schema=1, finished=[11, 0], complete=True,
                             reads=len(reads), memoryBytes=sum(len(bytes.fromhex(r['data'])) for r in reads),
                             identity=copy.deepcopy(self.identity), error=None)]

    def raw(self, rows=None):
        return b''.join((json.dumps(r, separators=(',', ':')) + '\n').encode() for r in (rows or self.rows()))

    def decode(self, rows=None):
        with patch.object(c, 'UBUSD_SHA256', self.sha):
            return c.decode_census(self.raw(rows), expected=self.expected, returncode=0, stderr=b'')


class ScaleFixture(Fixture):
    """500 distinct WAN paths plus the original aggregate/subscriber objects."""
    def __init__(self):
        super().__init__()
        self.mem = {}
        self.objects = [0x400000 + i * 256 for i in range(503)]
        self.subs = [0x600000, 0x600080]
        def tree(name, addresses, first_id):
            head = self.bias + c.SYMBOLS[name]
            parents, children = {}, {}
            def balanced(lo, hi, parent=0):
                if lo >= hi:return 0
                mid = (lo + hi) // 2;a = addresses[mid];parents[a] = parent
                children[a] = (balanced(lo, mid, a), balanced(mid + 1, hi, a))
                return a
            root = balanced(0, len(addresses))
            self.mem[head] = struct.pack('<QQQIB', addresses[0], addresses[-1], root, len(addresses), 0)
            for i, a in enumerate(addresses):
                b = bytearray(64);left, right = children[a]
                struct.pack_into('<QQQQQQ', b, 0, addresses[i + 1] if i + 1 < len(addresses) else head,
                    addresses[i - 1] if i else head, parents[a], left, right, a + 56)
                b[49] = 1;struct.pack_into('<I', b, 56, first_id + i);self.mem[a] = bytes(b)
        tree('clients', self.clients, 100)
        tree('objects', self.objects, 1000)
        for i, a in enumerate(self.clients):self.mem[a + 72] = struct.pack('<i', i + 4)
        for i, a in enumerate(self.objects):
            text = b'network.interface\0' if i == 0 else (
                f'network.interface.r{5098 + i}\0'.encode() if i >= 3 else None)
            pointer = 0x500000 + i * 256 if text else 0
            self.mem[a + 176] = struct.pack('<Q', pointer)
            self.mem[a + 192] = struct.pack('<Q', self.clients[i if i < 3 else 0])
            for j, value in enumerate(text or b''):self.mem[pointer + j] = bytes([value])
        head = self.objects[0] + 96;self.mem[head] = struct.pack('<QQ', *self.subs)
        for i, base in enumerate(self.subs):
            reverse = self.objects[i + 1] + 112
            self.mem[base] = struct.pack('<QQQQQQ', self.subs[1] if i == 0 else head,
                head if i == 0 else self.subs[0], reverse, reverse, self.objects[i + 1], self.objects[0])
            self.mem[reverse] = struct.pack('<QQ', base + 16, base + 16)
        self.identity['maps'] += '00400000-00700000 rw-p 00000000 00:00 0 [fixture]\n'

    def reads(self, scan):
        addresses = [];seen = set()
        def read(a):
            if a not in seen:addresses.append(a);seen.add(a)
        for name, nodes in (('clients', self.clients), ('objects', self.objects)):
            read(self.bias + c.SYMBOLS[name])
            for a in nodes:read(a)
            if name == 'clients':
                for a in nodes:read(a + 72)
        for a in self.objects:
            read(a + 176);read(a + 192);p = struct.unpack('<Q', self.mem[a + 176])[0]
            if p:
                for n in range(256):
                    read(p + n)
                    if self.mem[p + n] == b'\0':break
        read(self.objects[0] + 96)
        for a in self.subs:read(a)
        for a in self.objects[1:3]:read(a + 112)
        return [dict(kind='read', scan=scan, address=f'0x{a:x}', data=self.mem[a].hex()) for a in addresses]


class SubscriberCensusTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def refuse(self, rows, reason=None):
        result = self.f.decode(rows)
        self.assertFalse(result['censusComplete'], result)
        self.assertTrue(result['censored'])
        self.assertFalse(result['sourceComplete'])
        self.assertFalse(result['globalNotifyAccepted'])
        self.assertIsNone(result['deliveryDrop'])
        self.assertEqual(result['rawSha256'], hashlib.sha256(self.f.raw(rows)).hexdigest())
        if reason:
            self.assertIn(reason, result['error'])

    def mutate(self, address, offset, fmt, value, scan=None):
        rows = self.f.rows()
        for row in rows[1:-1]:
            if row['address'] == f'0x{address:x}' and (scan is None or row['scan'] == scan):
                b = bytearray.fromhex(row['data'])
                struct.pack_into(fmt, b, offset, value)
                row['data'] = b.hex()
        return rows

    def test_positive_two_whole_samples_keep_all_anonymous_members_without_roles(self):
        r = self.f.decode()
        self.assertTrue(r['censusComplete'], r)
        self.assertEqual(r['sampledGraph']['aggregate']['objectId'], 1000)
        self.assertEqual(r['sampledGraph']['aggregate']['brokerFd'], 4)
        self.assertEqual([m['subscriberObjectId'] for m in r['sampledGraph']['memberships']], [2000, 3000])
        self.assertEqual([m['brokerFd'] for m in r['sampledGraph']['memberships']], [5, 6])
        self.assertTrue(all(m['role'] is None for m in r['sampledGraph']['memberships']))
        for name in ['peerSocketQualified', 'exclusiveWriterQualified', 'continuousGraphQualified', 'sourceComplete']:
            self.assertFalse(r[name])

    def test_scale_pair_exceeds_old_read_count_and_keeps_all_500_paths(self):
        f = ScaleFixture();rows = f.rows();raw = f.raw(rows)
        self.assertGreater(rows[-1]['reads'], 20000)
        self.assertLessEqual(rows[-1]['reads'], 32768)
        self.assertLessEqual(len(raw), 3 << 20)
        with patch.object(c, 'UBUSD_SHA256', f.sha):
            proof = c.decode_census(raw, expected=f.expected, returncode=0, stderr=b'')
        self.assertTrue(proof['censusComplete'], proof)
        self.assertEqual(proof['sampledGraph']['objectCount'], 503)
        memory = c.Memory(f.reads(0), c.mappings(f.identity['maps'], '/sbin/ubusd')[0])
        c.graph(memory, f.bias)
        self.assertEqual(memory.used, set(memory.by_address))
        self.assertFalse(proof['sourceComplete']);self.assertIsNone(proof['deliveryDrop'])

    def test_nonzero_censored_footer_reports_reader_reason_without_qualifying(self):
        rows = self.f.rows();rows[-1].update(complete=False, error='memory read cap', identity=None)
        with patch.object(c, 'UBUSD_SHA256', self.f.sha):
            proof = c.decode_census(self.f.raw(rows), expected=self.f.expected, returncode=1, stderr=b'')
        self.assertFalse(proof['censusComplete']);self.assertTrue(proof['censored'])
        self.assertEqual(proof['error'], 'reader censored/incomplete: memory read cap')
        self.assertIsNone(proof['deliveryDrop'])

    def test_expected_owner_epoch_must_match_and_bool_pid_refused(self):
        for key, value in [('pid', 82), ('pid', True), ('startTicks', '12346'), ('bootId', 'bad'), ('exeSha256', '0' * 64)]:
            with self.subTest(key=key, value=value), patch.object(c, 'UBUSD_SHA256', self.f.sha):
                expected = {**self.f.expected, key: value}
                r = c.decode_census(self.f.raw(), expected=expected, returncode=0, stderr=b'')
                self.assertFalse(r['censusComplete'])

    def test_exact_binary_hash_not_layout_declaration(self):
        r = c.decode_census(self.f.raw(), expected=self.f.expected, returncode=0, stderr=b'')
        self.assertIn('binary hash', r['error'])

    def test_actual_executable_backing_inode_device_and_size_required(self):
        for key, value in [('major', 1), ('minor', 3), ('inode', 855), ('size', 1), ('inode', True)]:
            with self.subTest(key=key):
                rows = self.f.rows(); rows[0]['identity']['exeBacking'][key] = value
                self.refuse(rows)

    def test_pair_clock_bound_and_types(self):
        for finished in [[12, 1], [9, 999999999], [True, 0], [11, 1000000000], [11.0, 0]]:
            with self.subTest(finished=finished):
                rows = self.f.rows(); rows[-1]['finished'] = finished
                self.refuse(rows)

    def test_changed_epoch_executable_or_maps_refused(self):
        for key, value in [('stat', self.f.identity['stat'].replace('12345', '12346')),
                           ('exePath', '/sbin/ubusd (deleted)'), ('maps', self.f.identity['maps'].replace('rw-p', 'r--p'))]:
            with self.subTest(key=key):
                rows = self.f.rows(); rows[-1]['identity'][key] = value
                self.refuse(rows)

    def test_short_or_unreadable_addressed_bytes_refused(self):
        for change in ['short', 'outside', 'unaligned', 'upper', 'bool']:
            with self.subTest(change=change):
                rows = self.f.rows()
                if change == 'short': rows[1]['data'] = rows[1]['data'][:-2]
                if change == 'outside': rows[1]['address'] = '0x80000'
                if change == 'unaligned': rows[1]['address'] = '0x1093a1'
                if change == 'upper': rows[1]['address'] = '0xFFFFFFFFFFFF'
                if change == 'bool': rows[1]['address'] = True
                self.refuse(rows)

    def test_tree_list_count_backlinks_key_and_ids(self):
        cases = [(self.f.bias + c.SYMBOLS['clients'], 24, '<I', 257),
                 (self.f.bias + c.SYMBOLS['clients'], 28, '<B', 1),
                 (self.f.clients[0], 8, '<Q', 0), (self.f.clients[0], 40, '<Q', self.f.clients[1] + 56),
                 (self.f.clients[1], 56, '<I', 100), (self.f.clients[0], 49, '<B', 0),
                 (self.f.clients[2], 0, '<Q', self.f.clients[0]),
                 (self.f.clients[0], 56, '<I', 0)]
        for args in cases:
            with self.subTest(args=args): self.refuse(self.mutate(*args))

    def test_avl_child_parent_coverage_and_order_refused(self):
        for args in [(self.f.clients[1], 16, '<Q', self.f.clients[0]),
                     (self.f.clients[1], 24, '<Q', self.f.clients[1]),
                     (self.f.clients[1], 32, '<Q', 0),
                     (self.f.clients[0], 16, '<Q', self.f.clients[2])]:
            with self.subTest(args=args): self.refuse(self.mutate(*args))

    def test_client_fd_bounds_duplicates_and_object_owner_refused(self):
        for args in [(self.f.clients[0] + 72, 0, '<i', -1), (self.f.clients[1] + 72, 0, '<i', 4),
                     (self.f.objects[0] + 192, 0, '<Q', 0),
                     (self.f.objects[1] + 192, 0, '<Q', 0x31000)]:
            with self.subTest(args=args): self.refuse(self.mutate(*args))

    def test_subscription_forward_reverse_targets_and_cycles_refused(self):
        for args in [(self.f.subs[0], 8, '<Q', 0), (self.f.subs[0], 40, '<Q', self.f.objects[2]),
                     (self.f.subs[0], 32, '<Q', 0x41000),
                     (self.f.subs[0], 0, '<Q', self.f.subs[0]),
                     (self.f.objects[1] + 112, 0, '<Q', self.f.objects[1] + 112),
                     (self.f.subs[0], 24, '<Q', self.f.objects[2] + 112)]:
            with self.subTest(args=args): self.refuse(self.mutate(*args))

    def test_duplicate_subscriber_and_nonaggregate_target_refused(self):
        self.refuse(self.mutate(self.f.subs[1], 32, '<Q', self.f.objects[1]))
        self.refuse(self.mutate(self.f.subs[1], 40, '<Q', self.f.objects[1]))

    def test_missing_and_duplicate_reads_and_scan_order_refused(self):
        for mode in ['missing', 'duplicate', 'ordering', 'only-one', 'unused']:
            with self.subTest(mode=mode):
                rows = self.f.rows()
                if mode == 'missing': del rows[2]
                if mode == 'duplicate': rows.insert(2, copy.deepcopy(rows[1]))
                if mode == 'ordering': rows[1]['scan'] = 1
                if mode == 'only-one': rows = [r for r in rows if r.get('scan') != 1]
                if mode == 'unused': rows.insert(2, dict(kind='read', scan=0, address='0x49000', data='00'))
                rows[-1]['reads'] = len(rows) - 2
                rows[-1]['memoryBytes'] = sum(len(bytes.fromhex(r['data'])) for r in rows[1:-1])
                self.refuse(rows)

    def test_two_valid_but_changed_whole_censuses_refused(self):
        self.refuse(self.mutate(self.f.clients[0] + 72, 0, '<i', 7, scan=1), 'paired census changed')

    def test_declared_bounds_counts_reader_failure_and_schema_refused(self):
        for key, value in [('complete', False), ('complete', 1), ('reads', True),
                           ('memoryBytes', 0), ('error', 'short read'), ('schema', True)]:
            with self.subTest(key=key):
                rows = self.f.rows(); rows[-1][key] = value
                self.refuse(rows)
        rows = self.f.rows(); rows[0]['limits']['objects'] = 2049
        self.refuse(rows)

    def test_duplicate_json_fields_invalid_utf8_and_missing_terminal_newline(self):
        raw = self.f.raw()
        for broken in [raw[:-1], raw.replace(b'"kind":"header"', b'"kind":"header","kind":"header"'), b'\xff\n', b'NaN\n']:
            with self.subTest(broken=broken[:50]), patch.object(c, 'UBUSD_SHA256', self.f.sha):
                result = c.decode_census(broken, expected=self.f.expected, returncode=0, stderr=b'')
                self.assertFalse(result['censusComplete'])
                self.assertEqual(result['rawSha256'], hashlib.sha256(broken).hexdigest())

    def test_raw_and_record_caps_refused_without_truncating_receipt_hash(self):
        for raw in [b'x' * (c.LIMITS['bytes'] + 1), b'x' * (c.LIMITS['recordBytes'] + 1) + b'\n' * 4]:
            r = c.decode_census(raw, expected=self.f.expected, returncode=0, stderr=b'')
            self.assertFalse(r['censusComplete'])
            self.assertEqual(r['rawBytes'], len(raw))
            self.assertEqual(r['rawSha256'], hashlib.sha256(raw).hexdigest())

    def test_empty_matching_subscription_list_is_census_not_delivery_zero(self):
        head = self.f.objects[0] + 96
        self.f.mem[head] = struct.pack('<QQ', head, head)
        rows = self.f.rows()
        remove = {f'0x{a:x}' for a in self.f.subs + [o + 112 for o in self.f.objects[1:]]}
        rows = [r for r in rows if r.get('address') not in remove]
        rows[-1]['reads'] = len(rows) - 2
        rows[-1]['memoryBytes'] = sum(len(bytes.fromhex(r['data'])) for r in rows[1:-1])
        r = self.f.decode(rows)
        self.assertTrue(r['censusComplete'], r)
        self.assertEqual(r['sampledGraph']['memberships'], [])
        self.assertIsNone(r['deliveryDrop'])
        self.assertFalse(r['sourceComplete'])

    def test_load_bias_requires_actual_pt_load_correspondence(self):
        maps, backing = c.mappings(self.f.identity['maps'], '/sbin/ubusd')
        self.assertEqual(c.load_bias(self.f.elf, backing), self.f.bias)
        for field, value in [('offset', 4096), ('perms', 'rw-p')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                c.load_bias(self.f.elf, [{**backing[0], field: value}])

    def test_actual_retained_maps_accept_exact_empty_path_and_preserve_backing(self):
        self.assertEqual(hashlib.sha256(ACTUAL_MAPS.encode()).hexdigest(),
                         '143e3d15ef90f83e9422bfb66ba99d53a8f23b2f275928c49f18f99a1103bf4a')
        maps,backing=c.mappings(ACTUAL_MAPS,'/sbin/ubusd')
        self.assertEqual(len(maps),37);self.assertEqual(len(backing),5)
        self.assertEqual([(row['start'],row['end'],row['path']) for row in maps if row['path'] is None],
            [(0x7f877b0d7000,0x7f877b0ed000,None),(0x7f877b1bd000,0x7f877b1c0000,None)])
        self.assertEqual(backing[0]['start'],0x5555b7e73000)
        self.assertTrue(all(row['inode']==854 and row['dev']=='fe:02' for row in backing))

    def test_empty_optional_paths_and_padded_spaced_real_paths_round_trip(self):
        first='00100000-0010b000 rwxp 00000000 fe:02 854 /sbin/ubusd\n'
        for suffix in ('',' ',' '*12):
            with self.subTest(emptySeparator=len(suffix)):
                maps,backing=c.mappings(first+'00200000-00201000 rw-p 00000000 00:00 0'+suffix+'\n','/sbin/ubusd')
                self.assertIsNone(maps[-1]['path']);self.assertEqual(len(backing),1)
        for path in ('/tmp/ubusd with spaces','/tmp/ubusd trailing space '):
            for padding in (' ',' '*12):
                with self.subTest(path=path,padding=len(padding)):
                    maps,backing=c.mappings(first.replace('854 /sbin/ubusd','854'+padding+path),path)
                    self.assertEqual(maps[0]['path'],path);self.assertEqual(len(backing),1)
        for bad in ('\n'+first,first+'\n',first.replace('854 /','854\t/'),
                    first.replace('rwxp','rwxz'),first.replace('fe:02','fezz')):
            with self.subTest(malformed=bad),self.assertRaises(ValueError):c.mappings(bad,'/sbin/ubusd')

    def test_complete_host_census_with_empty_path_maps_still_has_no_role_or_delivery_grant(self):
        self.f.identity['maps']+='00200000-00201000 rw-p 00000000 00:00 0 \n'
        result=self.f.decode()
        self.assertTrue(result['censusComplete'],result)
        self.assertTrue(all(row['role'] is None for row in result['sampledGraph']['memberships']))
        self.assertFalse(result['sourceComplete']);self.assertFalse(result['globalNotifyAccepted'])
        self.assertIsNone(result['deliveryDrop'])

    def test_exact_transport_status_required_after_footer(self):
        for code, stderr in [(None, b''), (True, b''), (1, b''), (0, None), (0, b'error'), (0, b'x' * 16385)]:
            with self.subTest(code=code, stderr=stderr[:10] if stderr else stderr), patch.object(c, 'UBUSD_SHA256', self.f.sha):
                r = c.decode_census(self.f.raw(), expected=self.f.expected, returncode=code, stderr=stderr)
                self.assertFalse(r['censusComplete'])
                self.assertEqual(r['rawBytes'], len(self.f.raw()))

    def test_failed_partial_read_raw_prefix_preserved_as_censored(self):
        rows = self.f.rows()[:2]
        rows.append(dict(kind='read-error', scan=0, address='0x30000', requested=64, data='ff00', error='short/unread'))
        footer = self.f.rows()[-1]
        footer.update(complete=False, error='memory short read', identity=None)
        rows.append(footer)
        self.refuse(rows, 'reader censored')

    def test_failed_initial_maps_identity_is_retained_but_never_grants_census(self):
        header=self.f.rows()[0]
        header['identity']['maps']='malformed input retained verbatim\n'
        footer=dict(kind='footer',schema=1,finished=[11,0],complete=False,
                    reads=0,memoryBytes=0,identity=None,error='maps parse')
        raw=self.f.raw([header,footer])
        for code in (0,1):
            with self.subTest(returncode=code),patch.object(c,'UBUSD_SHA256',self.f.sha):
                result=c.decode_census(raw,expected=self.f.expected,returncode=code,stderr=b'')
                self.assertFalse(result['censusComplete']);self.assertTrue(result['censored'])
                self.assertFalse(result['sourceComplete']);self.assertFalse(result['globalNotifyAccepted'])
                self.assertIsNone(result['deliveryDrop'])
                self.assertEqual(result['rawBytes'],len(raw))
                self.assertEqual(result['rawSha256'],hashlib.sha256(raw).hexdigest())

    def test_elf_type_machine_bounds_and_alignment_refused(self):
        for offset, fmt, value in [(16, '<H', 2), (18, '<H', 183), (32, '<Q', 2**63),
                                   (56, '<H', 65), (64 + 48, '<Q', 1)]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                b = bytearray(self.f.elf); struct.pack_into(fmt, b, offset, value)
                c.load_bias(b, c.mappings(self.f.identity['maps'], '/sbin/ubusd')[1])


class SubscriberCensusNativeSyntaxTests(unittest.TestCase):
    def actual(self,code):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'explicit retained native ucode/fs required')
        return subprocess.run([binary,'-L',str(Path(module)/'*.so'),'-e',code],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)

    def emit_entry_native(self, fault=None):
        """Run the production emitter/entry/close against a real fs.file.

        Only /proc identity and memory transport are fixtures. A passthrough
        wrapper records explicit flushes and injects transport failures; it
        does not replace the actual FILE writes or claim live performance.
        """
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'explicit retained native ucode/fs required')
        fixture=Fixture()
        script=Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        prefix=script[:script.index('function bounded(')]
        setmaps=script[script.index('function setmaps('):script.index('function readmem(')]
        entry=script[script.index('let error=null, closing=null;'):]
        memory_open="mem=fs.open('/proc/'+pid+'/mem','r'); need(mem,'read-only process memory open');"
        self.assertEqual(entry.count(memory_open),1,'fixed process-memory fixture seam')
        entry=entry.replace(memory_open,"mem={close:function(){return true;}};")
        with tempfile.TemporaryDirectory(prefix='subscriber-emit-entry-') as directory:
            root=Path(directory);events=root/'events.jsonl';program=root/'reader.uc'
            wrapper='''
let actualOutput=output, currentKind=null;
let eventOutput=fs.open(EVENT_PATH,'wx',0o600), fault=FAULT;
need(eventOutput,'fixture event file');
function event(operation,kind){
 let line=sprintf('%J\\n',{operation:operation,kind:kind});
 need(eventOutput.write(line)==length(line)&&eventOutput.flush()===true,'fixture event write');
}
output={
 write:function(line){
  currentKind=json(line).kind;event('write',currentKind);
  if(fault=='short-read'&&currentKind=='read')return length(line)-1;
  return actualOutput.write(line);
 },
 flush:function(){
  event('flush',currentKind);
  if((fault=='header-flush'&&currentKind=='header')||
     (fault=='footer-flush'&&currentKind=='footer'))return false;
  return actualOutput.flush();
 },
 close:function(){
  event('close',currentKind);
  let closed=actualOutput.close();
  return fault=='close' ? false : closed;
 }
};
'''.replace('EVENT_PATH',json.dumps(str(events))).replace('FAULT',json.dumps(fault))
            stub='\nlet fixture='+json.dumps(dict(identity=fixture.identity,
                reads=[fixture.reads(0),fixture.reads(1)]))+';\n'
            stub+='function identity(pid){return fixture.identity;}\n'
            stub+='function bounded(path,cap){need(path=="/proc/self/status","fixture metadata path");return "Name: ucode\\nUid:\\t0\\t0\\t0\\t0\\n";}\n'
            stub+='''
function scan(){
 let count=0;
 for(let row in fixture.reads[currentScan]){
  reads++;memoryBytes+=int(length(row.data)/2);emit(row,false);
  if(fault=='scan-after-read'&&++count==3)die('fixture after read');
 }
}
'''
            program.write_text(prefix+wrapper+setmaps+stub+entry)
            got=subprocess.run([binary,'-L',str(Path(module)/'*.so'),str(program),'81'],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
            recorded=[json.loads(line) for line in events.read_bytes().splitlines()]
        return fixture,got,recorded

    def test_real_native_emit_flushes_header_footer_and_keeps_all_read_rows(self):
        fixture,got,events=self.emit_entry_native()
        self.assertEqual((got.returncode,got.stderr),(0,b''))
        self.assertEqual([e['kind'] for e in events if e['operation']=='flush'],['header','footer'])
        self.assertEqual([e['kind'] for e in events if e['operation']=='close'],['footer'])
        rows=[json.loads(line) for line in got.stdout.splitlines()]
        self.assertEqual(rows[1:-1],fixture.reads(0)+fixture.reads(1))
        self.assertTrue(rows[-1]['complete'])
        with patch.object(c,'UBUSD_SHA256',fixture.sha):
            proof=c.decode_census(got.stdout,expected=fixture.expected,
                                  returncode=got.returncode,stderr=got.stderr)
        self.assertTrue(proof['censusComplete'],proof)
        self.assertEqual(proof['rawSha256'],hashlib.sha256(got.stdout).hexdigest())
        self.assertIsNone(proof['deliveryDrop'])

    def test_real_native_error_footer_flushes_the_exact_pending_read_prefix(self):
        fixture,got,events=self.emit_entry_native('scan-after-read')
        self.assertEqual((got.returncode,got.stderr),(1,b''))
        rows=[json.loads(line) for line in got.stdout.splitlines()]
        self.assertEqual(rows[1:-1],fixture.reads(0)[:3])
        self.assertIs(rows[-1]['complete'],False)
        self.assertEqual(rows[-1]['error'],'fixture after read')
        self.assertEqual([e['kind'] for e in events if e['operation']=='flush'],['header','footer'])
        self.assertEqual(sum(e['operation']=='close' for e in events),1)
        with patch.object(c,'UBUSD_SHA256',fixture.sha):
            proof=c.decode_census(got.stdout,expected=fixture.expected,
                                  returncode=got.returncode,stderr=got.stderr)
        self.assertFalse(proof['censusComplete']);self.assertTrue(proof['censored'])
        self.assertEqual(proof['rawSha256'],hashlib.sha256(got.stdout).hexdigest())

    def test_real_native_short_write_and_header_footer_flush_failures_never_qualify(self):
        for fault in ('short-read','header-flush','footer-flush'):
            with self.subTest(fault=fault):
                fixture,got,events=self.emit_entry_native(fault)
                self.assertNotEqual(got.returncode,0)
                self.assertTrue(any(e['operation']=='flush' for e in events))
                with patch.object(c,'UBUSD_SHA256',fixture.sha):
                    proof=c.decode_census(got.stdout,expected=fixture.expected,
                                          returncode=got.returncode,stderr=got.stderr)
                self.assertFalse(proof['censusComplete']);self.assertTrue(proof['censored'])
                self.assertEqual(proof['rawBytes'],len(got.stdout))
                self.assertEqual(proof['rawSha256'],hashlib.sha256(got.stdout).hexdigest())
                self.assertIsNone(proof['deliveryDrop'])

    def test_real_native_close_failure_after_complete_footer_never_qualifies(self):
        fixture,got,events=self.emit_entry_native('close')
        self.assertNotEqual(got.returncode,0)
        rows=[json.loads(line) for line in got.stdout.splitlines()]
        self.assertTrue(rows[-1]['complete'])
        self.assertEqual([e['kind'] for e in events if e['operation']=='flush'],['header','footer'])
        self.assertEqual(sum(e['operation']=='close' for e in events),1)
        with patch.object(c,'UBUSD_SHA256',fixture.sha):
            proof=c.decode_census(got.stdout,expected=fixture.expected,
                                  returncode=got.returncode,stderr=got.stderr)
        self.assertFalse(proof['censusComplete']);self.assertTrue(proof['censored'])
        self.assertEqual(proof['rawSha256'],hashlib.sha256(got.stdout).hexdigest())
        self.assertIsNone(proof['deliveryDrop'])

    def scale_native(self, *, legacy=False, suffix=None):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'explicit retained native ucode/fs required')
        fixture = ScaleFixture()
        script = Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        prefix = script[:script.index('let error=null, closing=null;')]
        if legacy:
            prefix = prefix.replace('bytes:3145728', 'bytes:2097152').replace('reads:32768', 'reads:20000')
        # Execute exact scan/readmem/cache/emit guards. Only the process-memory
        # transport and identity are a deterministic local fixture, never /proc.
        setup = '''
let fixture=json(bounded(ARGV[0],2097152));
setmaps(fixture.identity.maps,fixture.identity.exePath);
let cursor=0;
mem={seek:function(a,unused){cursor=a;return true;},read:function(n){
 let encoded=fixture.mem[sprintf('0x%x',cursor)];
 need(type(encoded)=='string' && length(encoded)==2*n,'fixture memory unread');
 let data='';for(let i=0;i<n;i++)data+=chr(int(substr(encoded,2*i,2),16));return data;
}};
'''
        pair = '''
emit({kind:'header',schema:1,started:[10,0],limits:LIMITS,identity:fixture.identity},false);
for(let i=0;i<2;i++){currentScan=i;scan();}
emit({kind:'footer',schema:1,finished:[11,0],complete:true,reads:reads,
 memoryBytes:memoryBytes,identity:fixture.identity,error:null},true);
'''
        with tempfile.TemporaryDirectory(prefix='subscriber-scale-') as directory:
            root=Path(directory);data=root/'memory.json';program=root/'reader.uc'
            data.write_text(json.dumps(dict(identity=fixture.identity,
                mem={f'0x{a:x}':b.hex() for a,b in fixture.mem.items()})))
            program.write_text(prefix+setup+(pair if suffix is None else suffix))
            got=subprocess.run([binary,'-L',str(Path(module)/'*.so'),str(program),str(data)],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
        return fixture,got

    def test_real_native_two_scan_500_wan_graph_keeps_independent_samples(self):
        fixture,got=self.scale_native()
        self.assertEqual((got.returncode,got.stderr),(0,b''))
        self.assertGreater(len(got.stdout),2<<20);self.assertLessEqual(len(got.stdout),3<<20)
        with patch.object(c,'UBUSD_SHA256',fixture.sha):
            proof=c.decode_census(got.stdout,expected=fixture.expected,returncode=got.returncode,stderr=got.stderr)
        self.assertTrue(proof['censusComplete'],proof)
        self.assertEqual(proof['sampledGraph']['objectCount'],503)
        rows=[json.loads(line) for line in got.stdout.splitlines()]
        for scan in (0,1):
            actual=[r for r in rows[1:-1] if r['scan']==scan]
            self.assertEqual(actual,fixture.reads(scan))
        self.assertGreater(proof['reads'],20000);self.assertIsNone(proof['deliveryDrop'])

    def test_real_native_legacy_count_refuses_the_same_500_graph(self):
        unused,got=self.scale_native(legacy=True)
        self.assertNotEqual(got.returncode,0)
        self.assertIn(b'memory read cap',got.stderr)

    def test_real_native_count_and_memory_edges_refuse_before_an_extra_read(self):
        for initial_reads,initial_bytes in ((32767,0),(0,524287)):
            suffix=f'''
reads={initial_reads};memoryBytes={initial_bytes};
let a=0x500000;
readmem(a,1,true);
let failure=null;try {{ readmem(a+1,1,true); }} catch(e) {{ failure=''+e; }}
printf('%J\\n',{{kind:'edge',reads:reads,memoryBytes:memoryBytes,error:failure}});
'''
            with self.subTest(reads=initial_reads,bytes=initial_bytes):
                unused,got=self.scale_native(suffix=suffix)
                self.assertEqual((got.returncode,got.stderr),(0,b''))
                rows=[json.loads(line) for line in got.stdout.splitlines()]
                self.assertEqual(len(rows),2)
                self.assertEqual(rows[-1]['reads'],initial_reads+1)
                self.assertEqual(rows[-1]['memoryBytes'],initial_bytes+1)
                self.assertIn('memory read cap',rows[-1]['error'])

    def test_real_native_subscription_walk_keeps_its_original_20000_cap(self):
        suffix='''
traversalSteps=20000;
let failure=null;try { subscriptions(0x400000+96,0,128); } catch(e) { failure=''+e; }
printf('%J\\n',{kind:'walk',error:failure,reads:reads});
'''
        unused,got=self.scale_native(suffix=suffix)
        self.assertEqual((got.returncode,got.stderr),(0,b''))
        rows=[json.loads(line) for line in got.stdout.splitlines()]
        self.assertEqual(rows[-1]['reads'],1)
        self.assertIn('subscription traversal cap',rows[-1]['error'])

    def test_exact_setmaps_executes_executable_pathless_heap_stack_and_spaced_paths(self):
        script=Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        # Extract executable production code, not a second Python/test regex.
        function=script[script.index('function setmaps('):script.index('function readmem(')]
        need=script[script.index('function need('):script.index('function elapsed(')]
        maximum=next(line for line in script.splitlines() if line.startswith('const MAX_ADDRESS ='))
        rows=['00100000-00102000 r-xp 00000000 fe:02 854 /sbin/ubusd',
              '00102000-00103000 r--p 00002000 fe:02 854 /sbin/ubusd',
              '00200000-00201000 rw-p 00000000 00:00 0',
              '00300000-00302000 rw-p 00000000 00:00 0 [heap]',
              '00400000-00402000 rw-p 00000000 00:00 0 [stack]',
              '00500000-00501000 ---p 00000000 00:00 0 /tmp/path with spaces']
        for path,padding in (('/sbin/ubusd',' '),('/tmp/ubusd with spaces',' '),('/sbin/ubusd',' '*12)):
            with self.subTest(path=path,padding=len(padding)):
                raw='\n'.join(line.replace('/sbin/ubusd',path).replace('854 /','854'+padding+'/') for line in rows)+'\n'
                code=maximum+'\nlet maps=[],bias=0;\n'+need+function+'\nsetmaps('+json.dumps(raw)+','+json.dumps(path)+');printf("%J\\n",{bias:bias,maps:maps});'
                got=self.actual(code);self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stderr,b'')
                value=json.loads(got.stdout);self.assertEqual(value['bias'],0x100000)
                self.assertEqual(value['maps'],[dict(start=start,end=end,readable=readable) for start,end,readable in
                    [(0x100000,0x102000,True),(0x102000,0x103000,True),(0x200000,0x201000,True),
                     (0x300000,0x302000,True),(0x400000,0x402000,True),(0x500000,0x501000,False)]])

    def test_exact_initial_map_failure_emits_full_header_before_any_memory_read(self):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'explicit retained native ucode/fs required')
        script=Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        # Exact emit/setmaps and entire production entry/closure execute. Only
        # proc identity/root metadata are synthetic; no live /proc/mem access.
        prefix=script[:script.index('function bounded(')]
        setmaps=script[script.index('function setmaps('):script.index('function readmem(')]
        entry=script[script.index('let error=null, closing=null;'):]
        good='00100000-00102000 r-xp 00000000 fe:02 854 /sbin/ubusd\n'
        cases=[('malformed retained line\n','maps parse'),
               (good+'invalid following line\n','maps parse'),
               (good.replace('00102000','00100000'),'maps range'),
               (good+good.replace('00100000-00102000','00200000-00202000'),
                'unique executable offset-zero mapping')]
        directory=Path(tempfile.mkdtemp(prefix='subscriber-map-failure-retention-'))
        for index,(raw,reason) in enumerate(cases):
            with self.subTest(reason=reason,index=index):
                fixture=Fixture();fixture.identity['maps']=raw
                stub='\nfunction identity(pid){return '+json.dumps(fixture.identity)+';}\n'
                stub+='function bounded(path,cap){if(path!="/proc/self/status")die("unexpected metadata");return "Name: ucode\\nUid:\\t0\\t0\\t0\\t0\\n";}\n'
                stub+='function scan(){die("unexpected memory scan");}\n'
                test=directory/(str(index)+'.uc');test.write_text(prefix+setmaps+stub+entry)
                got=subprocess.run([binary,'-L',str(Path(module)/'*.so'),str(test),'81'],
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
                (directory/(str(index)+'.stdout')).write_bytes(got.stdout)
                (directory/(str(index)+'.stderr')).write_bytes(got.stderr)
                self.assertEqual(got.returncode,1);self.assertEqual(got.stderr,b'')
                rows=[json.loads(line) for line in got.stdout.splitlines()]
                self.assertEqual(len(rows),2);self.assertEqual(rows[0]['kind'],'header')
                self.assertEqual(rows[0]['identity'],fixture.identity)
                self.assertEqual(rows[0]['identity']['maps'],raw)
                footer=rows[1];self.assertEqual(footer['kind'],'footer')
                self.assertIs(footer['complete'],False);self.assertIsNone(footer['identity'])
                self.assertEqual((footer['reads'],footer['memoryBytes'],footer['error']),(0,0,reason))
                with patch.object(c,'UBUSD_SHA256',fixture.sha):
                    decoded=c.decode_census(got.stdout,expected=fixture.expected,returncode=got.returncode,stderr=got.stderr)
                self.assertFalse(decoded['censusComplete']);self.assertTrue(decoded['censored'])
                self.assertFalse(decoded['sourceComplete']);self.assertIsNone(decoded['deliveryDrop'])
                self.assertEqual(decoded['rawSha256'],hashlib.sha256(got.stdout).hexdigest())
        print(json.dumps(dict(mapFailureRetentionFixture=str(directory),cases=len(cases),
            actualFs=True,actualProductionEntry=True,procIdentitySynthetic=True,liveMemoryAccess=False)))

    def test_exact_setmaps_actual_retained_maps_and_empty_optional_paths(self):
        script=Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        function=script[script.index('function setmaps('):script.index('function readmem(')]
        need=script[script.index('function need('):script.index('function elapsed(')]
        maximum=next(line for line in script.splitlines() if line.startswith('const MAX_ADDRESS ='))
        cases=[(ACTUAL_MAPS,'/sbin/ubusd',0x5555b7e73000,37)]
        first='00100000-00102000 r-xp 00000000 fe:02 854 /sbin/ubusd\n'
        for suffix in ('',' ',' '*12):
            cases.append((first+'00200000-00201000 rw-p 00000000 00:00 0'+suffix+'\n','/sbin/ubusd',0x100000,2))
        for path in ('/tmp/ubusd with spaces','/tmp/ubusd trailing space '):
            cases.append((first.replace('/sbin/ubusd',path),path,0x100000,1))
        for raw,path,bias,count in cases:
            with self.subTest(path=path,count=count,rawSuffix=raw[-40:]):
                code=maximum+'\nlet maps=[],bias=0;\n'+need+function+'\nsetmaps('+json.dumps(raw)+','+json.dumps(path)+');printf("%J\\n",{bias:bias,maps:maps});'
                got=self.actual(code);self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stderr,b'')
                value=json.loads(got.stdout);self.assertEqual(value['bias'],bias);self.assertEqual(len(value['maps']),count)
        # The production parser must not trim a real pathname's final space.
        path='/tmp/ubusd trailing space '
        raw=first.replace('/sbin/ubusd',path)
        for expected,reason in [('/tmp/ubusd trailing space','unique executable offset-zero mapping'),
                                (path,None)]:
            with self.subTest(expected=expected):
                code=maximum+'\nlet maps=[],bias=0;\n'+need+function+'\nsetmaps('+json.dumps(raw)+','+json.dumps(expected)+');print("accepted\\n");'
                got=self.actual(code)
                if reason:self.assertNotEqual(got.returncode,0);self.assertIn(reason.encode(),got.stderr)
                else:self.assertEqual((got.returncode,got.stdout,got.stderr),(0,b'accepted\n',b''))
        for malformed in ('\n'+first,first+'\n',first.replace('854 /','854\t/')):
            with self.subTest(malformed=malformed):
                code=maximum+'\nlet maps=[],bias=0;\n'+need+function+'\nsetmaps('+json.dumps(malformed)+',"/sbin/ubusd");print("accepted\\n");'
                got=self.actual(code);self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                self.assertIn(b'maps parse',got.stderr)

    def test_exact_setmaps_refuses_malformed_ranges_duplicate_offset_zero_and_missing_mapping(self):
        script=Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        function=script[script.index('function setmaps('):script.index('function readmem(')]
        need=script[script.index('function need('):script.index('function elapsed(')]
        maximum=next(line for line in script.splitlines() if line.startswith('const MAX_ADDRESS ='))
        good='00100000-00102000 r-xp 00000000 fe:02 854 /sbin/ubusd\n'
        cases=[('', 'maps parse'),('malformed\n','maps parse'),
            (good.replace('r-xp','r-xz'),'maps parse'),(good.replace('fe:02','fezz'),'maps parse'),
            (good.replace('854','inode'),'maps parse'),(good.replace('00100000','00000000'),'maps range'),
            (good.replace('00102000','00100000'),'maps range'),
            (good.replace('00102000','800000000001'),'maps range'),
            (good+good.replace('00100000-00102000','00200000-00202000'),'unique executable offset-zero mapping'),
            (good.replace('00000000','00001000'),'unique executable offset-zero mapping'),
            (good.replace('/sbin/ubusd','/tmp/other'),'unique executable offset-zero mapping')]
        for raw,reason in cases:
            with self.subTest(raw=raw):
                code=maximum+'\nlet maps=[],bias=0;\n'+need+function+'\nsetmaps('+json.dumps(raw)+',"/sbin/ubusd");print("accepted\\n");'
                got=self.actual(code);self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                self.assertIn(reason.encode(),got.stderr)

    def test_every_other_exact_reader_regex_executes_pid_and_root_uid_guards(self):
        script=Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        self.assertNotIn('(?:',script)
        guards=[line.strip() for line in script.splitlines() if 'match(' in line and 'let m=' not in line]
        self.assertEqual(len(guards),2)
        need=script[script.index('function need('):script.index('function elapsed(')]
        pid_guard=next(line for line in guards if 'ARGV' in line)
        for args,accepted in ((['1041'],True),(['1'],True),(['0'],False),(['01'],False),(['1x'],False),([],False),(['1','2'],False)):
            with self.subTest(args=args):
                # The exact production argument guard runs against a local array.
                got=self.actual(need+'let values='+json.dumps(args)+';'+pid_guard.replace('ARGV','values')+'print("accepted\\n");')
                self.assertEqual(got.returncode==0,accepted,got.stderr)
        uid_guard=next(line for line in guards if '/proc/self/status' in line)
        cases=[('Name:\tucode\nUid:\t0\t0\t0\t0\n',True),('Name: ucode\nUid: 0 0 0 0\n',True),
            ('Name: ucode\nUid:\t0\t1\t0\t0\n',False),('Name: ucode\nUid:\t0\t0\t0\n',False),
            ('Name: ucode\nUid:\t00\t0\t0\t0\n',False),('Name: ucode\nUid:\t0\t0\t0\t0',False)]
        for status,accepted in cases:
            with self.subTest(status=status):
                code=need+'function bounded(path,cap){return '+json.dumps(status)+';}'+uid_guard+'print("accepted\\n");'
                got=self.actual(code);self.assertEqual(got.returncode==0,accepted,got.stderr)

    def test_actual_ucode_fs_compile_only(self):
        binary, module = os.environ.get('UCODE_BIN'), os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module, 'explicit retained native ucode/fs required')
        script = Path(__file__).with_name('notify-subscriber-census.uc')
        with tempfile.TemporaryDirectory() as tmp:
            got = subprocess.run([binary, '-L', str(Path(module) / '*.so'), '-c', '-o', str(Path(tmp) / 'census.ucb'), str(script)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
            self.assertEqual(got.returncode, 0, got.stderr.decode(errors='replace'))
            self.assertEqual(got.stdout, b'')
            self.assertTrue((Path(tmp) / 'census.ucb').stat().st_size > 0)

    def test_actual_ucode_maximum_full_byte_hex_without_proc_access(self):
        binary, module = os.environ.get('UCODE_BIN'), os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module, 'explicit retained native ucode/fs required')
        script = Path(__file__).with_name('notify-subscriber-census.uc').read_text()
        # Execute the exact reader prefix and converter, before the first proc access.
        prefix = script.split('function le(', 1)[0]
        self.assertNotIn("bounded('/proc", prefix)
        with tempfile.TemporaryDirectory() as tmp:
            data = bytes(range(256)) * 512
            input_file = Path(tmp) / 'all-bytes.bin'; input_file.write_bytes(data)
            test = Path(tmp) / 'hex.uc'
            test.write_text(prefix + '\nprint(hexbytes(bounded(ARGV[0],131072)));\n')
            got = subprocess.run([binary, '-L', str(Path(module) / '*.so'), str(test), str(input_file)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
            self.assertEqual(got.returncode, 0, got.stderr.decode(errors='replace'))
            self.assertEqual(got.stderr, b'')
            self.assertEqual(got.stdout, data.hex().encode())


class SubscriberMultiplicityTests(unittest.TestCase):
    def fixture(self):
        f=Fixture()
        a,b=f.subs; target=f.objects[0]; subscriber=f.objects[1]
        head=target+96; reverse=subscriber+112
        f.mem[a]=struct.pack('<QQQQQQ',b,head,b+16,reverse,subscriber,target)
        f.mem[b]=struct.pack('<QQQQQQ',head,a,reverse,a+16,subscriber,target)
        f.mem[reverse]=struct.pack('<QQ',a+16,b+16)
        # The actual reader visits only participating reverse lists, with cached nodes.
        old_reads=f.reads
        f.reads=lambda scan:[row for row in old_reads(scan)
                            if row['address']!=f'0x{f.objects[2]+112:x}']
        return f

    def test_distinct_repeated_subscription_edges_are_preserved_without_grant(self):
        f=self.fixture(); r=f.decode()
        self.assertTrue(r['censusComplete'],r)
        members=r['sampledGraph']['memberships']
        self.assertEqual([m['subscriberObjectId'] for m in members],[2000,2000])
        self.assertEqual([m['clientId'] for m in members],[200,200])
        self.assertEqual(len({m['subscriptionAddress'] for m in members}),2)
        for key in ('sourceComplete','peerSocketQualified','exclusiveWriterQualified',
                    'continuousGraphQualified','globalNotifyAccepted'):
            self.assertFalse(r[key])
        self.assertIsNone(r['deliveryDrop']);self.assertIsNone(r['globalBacklog'])

    def test_repeated_edges_still_require_exact_reverse_target_backlinks_and_no_cycle(self):
        for address,offset,value in [(0x44080,40,0x40100),
                                     (0x44080,24,0x40200+112),
                                     (0x44000,0,0x44000),
                                     (0x40100+112,8,0x44000+16)]:
            with self.subTest(address=address,offset=offset,value=value):
                f=self.fixture();body=bytearray(f.mem[address])
                struct.pack_into('<Q',body,offset,value);f.mem[address]=bytes(body)
                r=f.decode();self.assertFalse(r['censusComplete'],r)
                self.assertTrue(r['censored']);self.assertIsNone(r['deliveryDrop'])
