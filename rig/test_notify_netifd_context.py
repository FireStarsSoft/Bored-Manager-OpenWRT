"""Fixed synthetic addressed fixtures and real native fs/regex mechanics.

Synthetic ELF hashes are patched only inside fixture decoder tests. Native tests
read private regular files, never process memory; no guest-positive claim.
"""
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

import notify_netifd_context as c


BOOT = '01234567-89ab-cdef-0123-456789abcdef'
# Exact retained guest maps, generic grammar fixture only; no netifd identity claim.
ACTUAL_MAPS = "5555b7e73000-5555b7e75000 r--p 00000000 fe:02 854                        /sbin/ubusd\n5555b7e75000-5555b7e79000 r-xp 00002000 fe:02 854                        /sbin/ubusd\n5555b7e79000-5555b7e7b000 r--p 00006000 fe:02 854                        /sbin/ubusd\n5555b7e7b000-5555b7e7c000 r--p 00007000 fe:02 854                        /sbin/ubusd\n5555b7e7c000-5555b7e7d000 rw-p 00008000 fe:02 854                        /sbin/ubusd\n5555f3eba000-5555f3ebb000 ---p 00000000 00:00 0                          [heap]\n5555f3ebb000-5555f3ebd000 rw-p 00000000 00:00 0                          [heap]\n7f877b0d7000-7f877b0ed000 rw-p 00000000 00:00 0 \n7f877b0ed000-7f877b0f1000 r--p 00000000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b0f1000-7f877b105000 r-xp 00004000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b105000-7f877b109000 r--p 00018000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b109000-7f877b10a000 r--p 0001b000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b10a000-7f877b10b000 rw-p 0001c000 fe:02 658                        /lib/libgcc_s.so.1\n7f877b10b000-7f877b10f000 r--p 00000000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b10f000-7f877b119000 r-xp 00004000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b119000-7f877b11d000 r--p 0000e000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b11d000-7f877b11e000 r--p 00011000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b11e000-7f877b11f000 rw-p 00012000 fe:02 952                        /usr/lib/libjson-c.so.5.4.0\n7f877b11f000-7f877b120000 r--p 00000000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b120000-7f877b121000 r-xp 00001000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b121000-7f877b122000 r--p 00002000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b122000-7f877b123000 r--p 00002000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b123000-7f877b124000 rw-p 00003000 fe:02 655                        /lib/libblobmsg_json.so.20260213\n7f877b124000-7f877b128000 r--p 00000000 fe:02 663                        /lib/libubox.so.20260213\n7f877b128000-7f877b12f000 r-xp 00004000 fe:02 663                        /lib/libubox.so.20260213\n7f877b12f000-7f877b132000 r--p 0000b000 fe:02 663                        /lib/libubox.so.20260213\n7f877b132000-7f877b133000 r--p 0000d000 fe:02 663                        /lib/libubox.so.20260213\n7f877b133000-7f877b134000 rw-p 0000e000 fe:02 663                        /lib/libubox.so.20260213\n7f877b134000-7f877b138000 r--p 00000000 00:00 0                          [vvar]\n7f877b138000-7f877b13a000 r-xp 00000000 00:00 0                          [vdso]\n7f877b13a000-7f877b14e000 r--p 00000000 fe:02 656                        /lib/libc.so\n7f877b14e000-7f877b1a6000 r-xp 00014000 fe:02 656                        /lib/libc.so\n7f877b1a6000-7f877b1bb000 r--p 0006c000 fe:02 656                        /lib/libc.so\n7f877b1bb000-7f877b1bc000 r--p 00080000 fe:02 656                        /lib/libc.so\n7f877b1bc000-7f877b1bd000 rw-p 00081000 fe:02 656                        /lib/libc.so\n7f877b1bd000-7f877b1c0000 rw-p 00000000 00:00 0 \n7ffd2c3da000-7ffd2c3fb000 rw-p 00000000 00:00 0                          [stack]\n"
ACTUAL_MAPS_SHA = '143e3d15ef90f83e9422bfb66ba99d53a8f23b2f275928c49f18f99a1103bf4a'


def elf(kind):
    if kind == 2:
        length, count = 229051, 12
        loads = [(4, 0, 0x400000, 0x4890, 0x4890), (5, 0x5000, 0x405000, 0x21cea, 0x21cea),
                 (4, 0x27000, 0x427000, 0xe654, 0xe654), (6, 0x365b8, 0x4365b8, 0x1903, 0x2828)]
    else:
        length, count = 28874, 10
        loads = [(4, 0, 0, 0x1788, 0x1788), (5, 0x2000, 0x2000, 0x28d1, 0x28d1),
                 (4, 0x5000, 0x5000, 0x1378, 0x1378), (6, 0x6b50, 0x7b50, 0x57a, 0x7b0)]
    b = bytearray(length)
    b[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHI', b, 16, kind, 62, 1)
    struct.pack_into('<Q', b, 32, 64)
    struct.pack_into('<HHH', b, 52, 64, 56, count)
    for i, (flags, off, va, size, mem) in enumerate(loads):
        struct.pack_into('<IIQQQQQQ', b, 64 + i * 56, 1, flags, off, va, va, size, mem, 4096)
    return bytes(b)


def req():
    return dict(schema=1, runId='a' * 32, checkpoint='ready', hostname=c.TARGET, bootId=BOOT,
                pid=1784, startTicks='612', fd=9, socketInode='999', argvSha256='b' * 64,
                tracerPid=0, libPath=c.LIB_PATH)


def maps_text():
    lines = ['00400000-00405000 r--p 00000000 fe:02 1381 /sbin/netifd',
             '00405000-00427000 r-xp 00005000 fe:02 1381 /sbin/netifd',
             '00427000-00436000 r--p 00027000 fe:02 1381 /sbin/netifd',
             '00436000-00437000 r--p 00036000 fe:02 1381 /sbin/netifd',
             '00437000-00438000 rw-p 00037000 fe:02 1381 /sbin/netifd',
             '00438000-00439000 rw-p 00000000 00:00 0',
             '00500000-00501000 rw-p 00000000 00:00 0 [heap]',
             '70000000-70002000 r--p 00000000 fe:02 664 ' + c.LIB_PATH,
             '70002000-70005000 r-xp 00002000 fe:02 664 ' + c.LIB_PATH,
             '70005000-70007000 r--p 00005000 fe:02 664 ' + c.LIB_PATH,
             '70007000-70008000 r--p 00006000 fe:02 664 ' + c.LIB_PATH,
             '70008000-70009000 rw-p 00007000 fe:02 664 ' + c.LIB_PATH]
    return '\n'.join(lines) + '\n'


def fixture():
    exe, lib = elf(2), elf(3)
    r = req()
    def backing(inode, size, mode):
        return dict(major=254, minor=2, inode=inode, size=size, uid=0, gid=0, mode=mode,
                    nlink=1, mtime=100, ctime=100)
    ident = dict(hostname=c.TARGET, bootId=BOOT, pid=r['pid'],
                 stat=f"{r['pid']} (netifd) S " + ' '.join(['0'] * 18 + [r['startTicks']] + ['0'] * 8) + '\n',
                 status='Name:\tnetifd\nTracerPid:\t0\nUid:\t0\t0\t0\t0\n',
                 readerStatus='Name:\tucode\nUid:\t0\t0\t0\t0\n', tasks=[str(r['pid'])],
                 exePath='/sbin/netifd', exeBacking=backing(1381, len(exe), 493),
                 exeRootSha256=c.sha(exe), exeLoadedSha256=c.sha(exe), exeHeaderHex=exe[:736].hex(),
                 argvSha256=r['argvSha256'], libPath=c.LIB_PATH, libBacking=backing(664, len(lib), 420),
                 libRootSha256=c.sha(lib), libHeaderHex=lib[:624].hex(),
                 libMappings=[dict(range=f'{a:x}-{b:x}', sha256=c.sha(lib)) for a, b in
                              [(0x70000000, 0x70002000), (0x70002000, 0x70005000), (0x70005000, 0x70007000),
                               (0x70007000, 0x70008000), (0x70008000, 0x70009000)]],
                 maps=maps_text(), fdLink='socket:[999]', fdInfo='pos:\t0\nflags:\t02004002\nino:\t999\n',
                 socketRows=['0000000000000000: 00000002 00000000 00000000 0001 03 999'])
    header = dict(kind='header', schema=1, layout=c.LAYOUT, request=r, limits=c.LIMITS.copy(),
                  started=[100, 1], identity=ident)
    fields = [(c.SLOT, struct.pack('<Q', 0x500000)), (0x500058, struct.pack('<i', 9)),
              (0x500090, struct.pack('<I', 12345)), (c.OBJECT + 0x38, struct.pack('<Q', c.NAME)),
              (c.OBJECT + 0x40, struct.pack('<I', 54321)), (c.NAME, b'network.interface\0')]
    reads = [dict(kind='read', scan=scan, ordinal=scan * 6 + i, address=f'0x{a:x}', requested=len(v),
                  rawHex=v.hex(), error=None) for scan in (0, 1) for i, (a, v) in enumerate(fields)]
    footer = dict(kind='footer', schema=1, finished=[100, 900000001], complete=True, reads=12,
                  memoryBytes=92, bytesBeforeFooter=0, identity=copy.deepcopy(ident), error=None)
    return exe, lib, [header] + reads + [footer]


def render(rows, counters=True):
    def diagnostic(ident, phase, at):
        return dict(kind='identity-raw', schema=1, phase=phase, pid=ident['pid'], bootId=ident['bootId'],
                    exeSha256=ident['exeLoadedSha256'], libSha256=ident['libRootSha256'], maps=ident['maps'], at=at)
    material = [diagnostic(rows[0]['identity'], 'opening', [100, 2])] + rows[:-1] + [diagnostic(rows[-1]['identity'], 'closing', [100, 800000001])]
    lines = [(json.dumps(r, separators=(',', ':')) + '\n').encode() for r in material]
    final = copy.deepcopy(rows[-1])
    if counters:
        final['bytesBeforeFooter'] = sum(map(len, lines))
    return b''.join(lines) + (json.dumps(final, separators=(',', ':')) + '\n').encode()


def graph():
    return dict(censusComplete=True, censored=False, rawSha256='d' * 64,
                identity=dict(pid=1041, startTicks='575', bootId=BOOT, exeSha256=c.UBUSD_SHA256),
                sampledGraph=dict(aggregate=dict(objectId=54321, clientId=12345, path='network.interface')))


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.exe, self.lib, self.rows = fixture()

    def decode(self, rows=None, raw=None, **kwargs):
        with patch.object(c, 'NETIFD_SHA256', c.sha(self.exe)), patch.object(c, 'LIBUBUS_SHA256', c.sha(self.lib)):
            return c.decode_context(render(self.rows if rows is None else rows) if raw is None else raw,
                                    expected=kwargs.pop('expected', req()), executable=kwargs.pop('executable', self.exe),
                                    library=kwargs.pop('library', self.lib), returncode=kwargs.pop('returncode', 0),
                                    stderr=kwargs.pop('stderr', b''), **kwargs)

    def refuse(self, rows=None, **kwargs):
        out = self.decode(rows, **kwargs)
        self.assertFalse(out['contextComplete'], out)
        self.assertTrue(out['censored'])
        self.assertFalse(out['sampledProtocolIdentityQualified'])
        return out

    def test_sampled_context_and_no_acceptance(self):
        out = self.decode()
        self.assertTrue(out['contextComplete'], out)
        self.assertFalse(out['brokerGraphMatched'])
        self.assertEqual(out['projection'], dict(contextAddress='0x500000', socketFd=9, localClientId=12345,
                         aggregateAddress='0x437420', aggregateName='network.interface', aggregateObjectId=54321))
        self.assertEqual((out['reads'], out['memoryBytes']), (12, 92))
        for flag in ['sourceComplete', 'peerSocketQualified', 'exclusiveWriterQualified',
                     'continuousGraphQualified', 'globalNotifyAccepted', 'sampledProtocolIdentityQualified']:
            self.assertIs(out[flag], False)
        for metric in ['deliveryDrop', 'globalBacklog', 'notifyToReceiveMs', 'notifyToApplyMs']:
            self.assertIsNone(out[metric])

    def test_actual_guest_maps_grammar_only(self):
        self.assertEqual(c.sha(ACTUAL_MAPS.encode()), ACTUAL_MAPS_SHA)
        self.assertEqual(len(ACTUAL_MAPS.encode()), 3339)
        rows = c.mappings(ACTUAL_MAPS)
        self.assertEqual(len(rows), 37)
        self.assertEqual(sum(row['path'] is None for row in rows), 2)
        self.assertEqual(rows[0]['path'], '/sbin/ubusd')
        # Preserve pathname internal/trailing spaces; do not trim the raw text.
        line = '00400000-00401000 r--p 00000000 00:00 0'
        for ending in ['', ' ', '   ']:
            with self.subTest(ending=ending):
                self.assertIsNone(c.mappings(line + ending + '\n')[0]['path'])
        self.assertEqual(c.mappings(line + ' /tmp/a b \n')[0]['path'], '/tmp/a b ')
        for bad in [ACTUAL_MAPS[:-1], ACTUAL_MAPS + '\n', '\n' + ACTUAL_MAPS,
                    ACTUAL_MAPS.replace('00:00 0 \n', '00:00 0\t\n', 1),
                    ACTUAL_MAPS.replace('r--p', 'qqqq', 1)]:
            with self.subTest(bad=bad[:60]), self.assertRaises(ValueError):
                c.mappings(bad)
        # Actual broker maps cannot qualify the separate fixed netifd context.
        changed = copy.deepcopy(self.rows)
        for index in [0, -1]: changed[index]['identity']['maps'] = ACTUAL_MAPS
        self.refuse(changed)

    def test_optional_independently_decoded_graph(self):
        out = self.decode(graph=graph())
        self.assertTrue(out['contextComplete'], out)
        self.assertTrue(out['brokerGraphMatched'])
        self.assertTrue(out['sampledProtocolIdentityQualified'])
        self.assertFalse(out['sourceComplete'])
        self.assertIsNone(out['deliveryDrop'])

    def test_production_hashes_and_no_fixture_entrypoint(self):
        self.assertEqual(c.NETIFD_SHA256, '295bf6bf57d55738287af7b619951bd96d8c957319cb6b7fe9505e9a9e1bcb08')
        self.assertEqual(c.LIBUBUS_SHA256, '08e2db53e069e9248c5a495543ce34367f53838a9855ffbaa25fc277a87f9206')
        raw = render(self.rows)
        self.assertFalse(c.decode_context(raw, expected=req(), executable=self.exe, library=self.lib,
                                         returncode=0, stderr=b'')['contextComplete'])

    def test_request_exact_types_scope_and_canonical_order(self):
        r = req()
        self.assertEqual(c.encode_request(dict(reversed(list(r.items())))), c.encode_request(r))
        scale=dict(r,hostname='bm-scale-s500')
        self.assertEqual(json.loads(c.encode_request(scale)),scale)
        changes = [('schema', True), ('pid', True), ('fd', True), ('tracerPid', True), ('pid', 0),
                   ('fd', -1), ('pid', 4194305), ('hostname', 'unknown-target'), ('checkpoint', 'extra'),
                   ('libPath', '/tmp/lib.so'), ('runId', 'a' * 31), ('socketInode', '0'),
                   ('bootId', BOOT.upper()), ('startTicks', 612), ('argvSha256', 'B' * 64)]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                changed = dict(r, **{key: value})
                with self.assertRaises(ValueError):
                    c.encode_request(changed)
                self.refuse(expected=changed)
        for changed in [dict(r, address=1), {k: v for k, v in r.items() if k != 'fd'}]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                c.encode_request(changed)

    def test_raw_closure_bounds_and_duplicate_keys(self):
        raw = render(self.rows)
        for bad in [raw[:-1], b'', b'\n', raw + b'\n', b'{' + b'x' * 65536,
                    raw.replace(b'"schema":1', b'"schema":1,"schema":1', 1),
                    raw.replace(b'"schema":1', b'"schema":NaN', 1), raw.replace(b'"kind":"read"', b'"kind":"read", "x":1', 1),
                    raw.replace(b'"hostname"', b'"hostnam\xffe"', 1)]:
            with self.subTest(size=len(bad)):
                self.refuse(raw=bad)

    def test_reader_transport_refusals(self):
        for kwargs in [dict(returncode=True), dict(returncode=1), dict(returncode=None), dict(stderr=b'warning'),
                       dict(stderr=None), dict(stderr=b'x' * 16385), dict(raw='text')]:
            with self.subTest(kwargs=kwargs):
                self.refuse(**kwargs)

    def test_nonobject_records_refuse_without_exception(self):
        material = [json.loads(x) for x in render(self.rows).splitlines()]
        for index in range(len(material)):
            for bad in [None, True, 1, 'invalid', [], ['invalid']]:
                with self.subTest(index=index, value=bad):
                    changed = copy.deepcopy(material); changed[index] = bad
                    if index != len(material) - 1:
                        changed[-1]['bytesBeforeFooter'] = sum(len((json.dumps(r, separators=(',', ':')) + '\n').encode()) for r in changed[:-1])
                    self.refuse(raw=b''.join((json.dumps(r, separators=(',', ':')) + '\n').encode() for r in changed))

    def test_preparse_diagnostics_bound_to_header_footer(self):
        raw = render(self.rows)
        material = [json.loads(x) for x in raw.splitlines()]
        for index, key, value in [(0, 'phase', 'closing'), (0, 'schema', True), (0, 'pid', True),
                                  (0, 'maps', 'bad\n'), (-2, 'at', [99, 0]), (-2, 'at', [101, 0])]:
            with self.subTest(index=index, key=key):
                rows = copy.deepcopy(material); rows[index][key] = value
                self.refuse(raw=b''.join((json.dumps(r, separators=(',', ':')) + '\n').encode() for r in rows))

    def test_header_footer_and_clock_refusals(self):
        cases = [(0, 'schema', True), (0, 'layout', 'unknown'), (-1, 'schema', True),
                 (-1, 'complete', 1), (-1, 'complete', False), (-1, 'error', 'unread'),
                 (-1, 'finished', [99, 0]), (-1, 'finished', [102, 2]),
                 (-1, 'finished', [100, True]), (0, 'started', [100]),
                 (-1, 'reads', True), (-1, 'reads', 33), (-1, 'memoryBytes', 513)]
        for index, field, value in cases:
            with self.subTest(field=field, value=value):
                rows = copy.deepcopy(self.rows); rows[index][field] = value; self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[0]['limits']['reads'] = True; self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[-1]['bytesBeforeFooter'] = 1
        self.refuse(raw=render(rows, False))

    def test_equal_projection_fields_and_order(self):
        for field, value in [('scan', True), ('scan', 1), ('ordinal', True), ('ordinal', 99),
                             ('requested', True), ('requested', 7), ('address', '0X438280'),
                             ('address', '0x43c040'), ('rawHex', '00'), ('rawHex', None),
                             ('error', 'seek'), ('kind', 'read-error')]:
            with self.subTest(field=field, value=value):
                rows = copy.deepcopy(self.rows); rows[1][field] = value; self.refuse(rows)
        for n in range(12):
            with self.subTest(missing=n):
                rows = copy.deepcopy(self.rows); rows.pop(n + 1); self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[1], rows[2] = rows[2], rows[1]; self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows.insert(-1, copy.deepcopy(rows[1])); self.refuse(rows)

    def test_pointer_fields_and_name(self):
        for position, payload in [(0, struct.pack('<Q', 0)), (0, struct.pack('<Q', 0x500001)),
                                  (0, struct.pack('<Q', 0xffffffffffffffff)), (1, struct.pack('<i', -1)),
                                  (1, struct.pack('<i', 10)), (2, struct.pack('<I', 1)),
                                  (3, struct.pack('<Q', 0x427d7d)), (4, struct.pack('<I', 0)),
                                  (5, b'network.interfacx\0')]:
            with self.subTest(position=position, payload=payload.hex()):
                rows = copy.deepcopy(self.rows)
                for scan in (0, 1):
                    rows[1 + scan * 6 + position]['rawHex'] = payload.hex()
                self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[9]['rawHex'] = struct.pack('<I', 12346).hex(); self.refuse(rows)

    def test_changed_or_unread_identity(self):
        ident = self.rows[0]['identity']
        changes = [('hostname', 'bm-scale-s500'), ('bootId', 'f' * 36), ('pid', True), ('exePath', '/tmp/netifd'),
                   ('argvSha256', 'c' * 64), ('exeLoadedSha256', 'c' * 64), ('exeRootSha256', 'c' * 64),
                   ('libRootSha256', 'c' * 64), ('libPath', '/lib/other.so'), ('tasks', ['1784', '1785']),
                   ('stat', ident['stat'].replace('612', '613')), ('fdLink', 'socket:[1000]'),
                   ('status', ident['status'].replace('TracerPid:\t0', 'TracerPid:\t1')),
                   ('status', ident['status'].replace('Uid:\t0', 'Uid:\t1')),
                   ('readerStatus', ident['readerStatus'].replace('Uid:\t0', 'Uid:\t1')),
                   ('exeHeaderHex', '00'), ('libHeaderHex', '00')]
        for field, value in changes:
            with self.subTest(field=field):
                rows = copy.deepcopy(self.rows); rows[-1]['identity'][field] = value; self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[-1]['identity']['stat'] = rows[-1]['identity']['stat'].replace(' S ', ' R ')
        self.assertTrue(self.decode(rows)['contextComplete'])  # process state is not start identity

    def test_metadata_and_mapped_hash_refusals(self):
        for name in ['exeBacking', 'libBacking']:
            for field, value in [('inode', 0), ('size', 1), ('uid', 1), ('gid', 1), ('mode', 511),
                                 ('nlink', 2), ('major', True), ('mtime', -1)]:
                with self.subTest(name=name, field=field):
                    rows = copy.deepcopy(self.rows); rows[0]['identity'][name][field] = value; self.refuse(rows)
        for field, value in [('range', '0-1'), ('sha256', 'f' * 64)]:
            rows = copy.deepcopy(self.rows); rows[0]['identity']['libMappings'][0][field] = value; self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[0]['identity']['libMappings'].pop(); self.refuse(rows)

    def test_fd_socket_and_root_uid_regex(self):
        for field, values in {'fdInfo': ['', 'flags:\t04002\nino:\t999\n', 'flags:\t02004002\nino:\t1000\n',
                                        'flags:\t02004002\nflags:\t02004002\nino:\t999\n'],
                              'socketRows': [[], ['x'], ['x', 'y'], [self.rows[0]['identity']['socketRows'][0].replace('03 999', '01 999')]],
                              'status': ['Uid:\t0\t0\t0\t0\n', 'Name: x\nUid:\t0\t0\t0\t0\nUid:\t0\t0\t0\t0\nTracerPid:\t0\n']}.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    rows = copy.deepcopy(self.rows); rows[0]['identity'][field] = value; self.refuse(rows)

    def test_maps_alignment_offset_permissions_backing_bss(self):
        original = maps_text()
        bad = [original.replace('00400000', '00400001', 1), original.replace('00005000', '00006000', 1),
               original.replace('r-xp', 'r--p', 1), original.replace('r-xp', 'rwxp', 1),
               original.replace('r-xp', 'r-xs', 1), original.replace('fe:02 1381', 'fe:02 1382', 1),
               original.replace('00438000-00439000 rw-p 00000000 00:00 0', '00438000-00439000 rw-p 00000000 00:00 0 [heap]'),
               original.replace('00500000-00501000 rw-p', '00500000-00501000 r--p'),
               original.replace('/sbin/netifd', '/sbin/netifd (deleted)', 1), original[:-1],
               '\n'.join(reversed(original.splitlines())) + '\n', original + '70009000-7000a000 r--p 00000000 fe:02 664 ' + c.LIB_PATH + '\n',
               original.replace('00427000-00436000', '00427000-00435000'), original + 'bad\n']
        for value in bad:
            with self.subTest(value=value[:50]):
                rows = copy.deepcopy(self.rows)
                for index in [0, -1]: rows[index]['identity']['maps'] = value
                self.refuse(rows)
        rows = copy.deepcopy(self.rows); rows[-1]['identity']['maps'] = original.replace('[heap]', '[stack]'); self.refuse(rows)

    def test_pinned_elf_changes_and_bad_headers(self):
        for name, body in [('executable', self.exe[:-1]), ('library', self.lib + b'x'),
                           ('executable', b''), ('library', bytearray(self.lib))]:
            with self.subTest(name=name): self.refuse(**{name: body})
        for offset, payload in [(16, struct.pack('<H', 3)), (18, struct.pack('<H', 3)),
                                (32, struct.pack('<Q', 0)), (54, struct.pack('<H', 0)),
                                (56, struct.pack('<H', 17)), (64 + 48, struct.pack('<Q', 8192))]:
            with self.subTest(offset=offset):
                body = bytearray(self.exe); body[offset:offset + len(payload)] = payload
                with patch.object(c, 'NETIFD_SHA256', c.sha(bytes(body))), self.assertRaises(ValueError):
                    c.elf_segments(bytes(body), c.NETIFD_SHA256, 2)

    def test_graph_mismatch_and_partial_refusals(self):
        cases = [('censusComplete', False), ('censored', True), ('rawSha256', None)]
        for field, value in cases:
            with self.subTest(field=field):
                g = graph(); g[field] = value; self.refuse(graph=g)
        for field, value in [('objectId', 54322), ('clientId', 12346), ('objectId', True), ('path', 'network.device')]:
            with self.subTest(field=field):
                g = graph(); g['sampledGraph']['aggregate'][field] = value; self.refuse(graph=g)
        for field, value in [('bootId', 'different'), ('exeSha256', 'e' * 64), ('pid', True), ('startTicks', 575)]:
            with self.subTest(field=field):
                g = graph(); g['identity'][field] = value; self.refuse(graph=g)


@unittest.skipUnless(os.environ.get('UCODE_BIN') and os.environ.get('UCODE_FS_DIR'), 'real ucode/fs required')
class ContextNativeTests(unittest.TestCase):
    def setUp(self):
        self.source = Path(__file__).with_name('notify-netifd-context.uc').read_text()
        self.prefix = self.source.split('let error=null,opening=null,closing=null;')[0]
        self.tmp = tempfile.TemporaryDirectory(prefix='bm-netifd-context-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def run_uc(self, body, args=(), good=True, stdin=b''):
        p = self.dir / 'fixture.uc'; p.write_text(body)
        r = subprocess.run([os.environ['UCODE_BIN'], '-L', os.environ['UCODE_FS_DIR'], str(p), *map(str, args)],
                           capture_output=True, timeout=5, input=stdin)
        if good: self.assertEqual((r.returncode, r.stderr), (0, b''), r.stderr.decode(errors='replace'))
        else: self.assertNotEqual(r.returncode, 0)
        return r

    def test_full_reader_compiles_real_fs(self):
        p = self.dir / 'whole.uc'; p.write_text(self.source)
        r = subprocess.run([os.environ['UCODE_BIN'], '-L', os.environ['UCODE_FS_DIR'], '-c', '-o',
                            str(self.dir / 'whole.ucb'), str(p)], capture_output=True, timeout=5)
        self.assertEqual((r.returncode, r.stderr), (0, b''), r.stderr.decode(errors='replace'))
        self.assertTrue((self.dir / 'whole.ucb').is_file())

    def test_actual_request_regex_and_duplicate_grammar(self):
        valid = c.encode_request(req()).decode()
        self.run_uc(self.prefix + '\nlet raw=' + json.dumps(valid) + ';let r=typed_request(json(raw),raw);need(r.pid===1784,"request");')
        scale=valid.replace('bm-upgrade-acceptance','bm-scale-s500')
        self.run_uc(self.prefix + '\nlet raw=' + json.dumps(scale) + ';let r=typed_request(json(raw),raw);need(r.hostname==="bm-scale-s500","explicit scale request");')
        bad = [valid.replace('"pid":1784', '"pid":true'), valid.replace('"pid":1784', '"pid":1784,"pid":1784'),
               valid.replace('"runId":"' + 'a' * 32, '"runId":"' + 'a' * 31), valid.replace('"schema":1', '"schema": 1'),
               valid.replace('bm-upgrade-acceptance', 'unknown-target'), valid.replace('"tracerPid":0', '"tracerPid":-1')]
        for raw in bad:
            with self.subTest(raw=raw[:80]):
                self.run_uc(self.prefix + '\nlet raw=' + json.dumps(raw) + ';typed_request(json(raw),raw);', good=False)

    def test_actual_request_input_transport_modes_and_fullentry_refusals(self):
        valid = c.encode_request(req())
        probe = self.prefix + '\nlet r=request_input();need(r.pid===1784,"request input");'
        self.run_uc(probe, (valid.decode(),))
        self.run_uc(probe, stdin=valid)
        duplicate = valid.decode().replace('"pid":1784', '"pid":1784,"pid":1784')
        for args in [(valid.decode(), valid.decode()), (duplicate,), ('x' * 1025,), ('',),
                     (valid.decode().rstrip('\n'),), (valid.decode().replace('"pid":1784', '"pid":true'),)]:
            with self.subTest(args=str(args)[:80]):
                # Exact full production entry rejects before identity/proc reads.
                run = self.run_uc(self.source, args, good=False)
                footer = json.loads(run.stdout)
                self.assertEqual((footer['kind'], footer['complete'], footer['reads'], footer['memoryBytes']),
                                 ('footer', False, 0, 0))
                self.assertIsNone(footer['identity'])
                self.assertIsInstance(footer['error'], str)
        self.run_uc(probe, stdin=b'x' * 4097, good=False)

    def test_actual_map_and_identity_regexes(self):
        # Execute every identity regex literal used by the reader, on fixed text.
        import re
        expressions = re.findall(r'match\((?:status|reader|fi),(/(?:\\.|[^/])+/)\)', self.source)
        self.assertEqual(len(expressions), 5)
        snippets = []
        for literal in expressions:
            text = 'Name:\tnetifd\nTracerPid:\t0\nUid:\t0\t0\t0\t0\n' if ('Uid:' in literal or 'TracerPid:' in literal) else 'flags:\t02004002\nino:\t999\n'
            snippets.append('need(match(' + json.dumps(text) + ',' + literal + '),"identity positive");')
            snippets.append('need(!match("invalid",' + literal + '),"identity negative");')
        self.run_uc(self.prefix + '\nsetmaps(' + json.dumps(maps_text()) + ');need(length(maps)===12,"maps count");' + ''.join(snippets))
        for text in [maps_text().replace('00400000', '00400001', 1), maps_text().replace('fe:02 1381', 'not-device', 1),
                     maps_text().replace('r-xp', 'qqqq', 1), '\n'.join(reversed(maps_text().splitlines())) + '\n']:
            with self.subTest(text=text[:50]): self.run_uc(self.prefix + '\nsetmaps(' + json.dumps(text) + ');', good=False)

    def test_exact_actual_guest_maps_and_path_normalization(self):
        body = self.prefix + '\nsetmaps(' + json.dumps(ACTUAL_MAPS) + ''');
need(length(maps)===37,'actual count');let empty=0;for(let r in maps)if(r.path===null)empty++;
need(empty===2&&maps[0].path==='/sbin/ubusd','actual anonymous/name');'''
        self.run_uc(body)
        line = '00400000-00401000 r--p 00000000 00:00 0'
        for ending in ['', ' ', '   ']:
            with self.subTest(ending=ending):
                self.run_uc(self.prefix + '\nsetmaps(' + json.dumps(line + ending + '\n') + ');need(maps[0].path===null,"absent path");')
        self.run_uc(self.prefix + '\nsetmaps(' + json.dumps(line + ' /tmp/a b \n') + ');need(maps[0].path==="/tmp/a b ","path spaces");')
        for bad in [ACTUAL_MAPS[:-1], ACTUAL_MAPS + '\n', '\n' + ACTUAL_MAPS,
                    ACTUAL_MAPS.replace('00:00 0 \n', '00:00 0\t\n', 1),
                    ACTUAL_MAPS.replace('r--p', 'qqqq', 1)]:
            with self.subTest(bad=bad[:60]):
                self.run_uc(self.prefix + '\nsetmaps(' + json.dumps(bad) + ');', good=False)

    def test_real_regular_file_seek_read_and_projection(self):
        _, _, rows = fixture(); p = self.dir / 'memory.bin'; transcript = self.dir / 'raw.jsonl'
        with p.open('wb') as f:
            for row in rows[1:7]: f.seek(int(row['address'], 16)); f.write(bytes.fromhex(row['rawHex']))
        body = self.prefix + r'''
setmaps('00400000-00600000 rw-p 00000000 00:00 0\n');
expected={fd:9};mem=fs.open(ARGV[0],'r');output=fs.open(ARGV[1],'w');
scan=0;let a=project();scan=1;let b=project();need(same(a,b),'equal projections');
need(reads===12&&memoryBytes===92&&a.client===12345&&a.id===54321,'native counters');
need(mem.close()===true&&output.close()===true,'native close');printf('%J\n',{reads:reads,memoryBytes:memoryBytes});
'''
        r = self.run_uc(body, (p, transcript))
        self.assertEqual(json.loads(r.stdout), dict(reads=12, memoryBytes=92))
        got = [json.loads(x) for x in transcript.read_bytes().splitlines()]
        self.assertEqual(got, rows[1:-1])

    def test_native_prefix_elf_and_zero_bias_mapping(self):
        exe, lib, rows = fixture()
        ep, lp = self.dir / 'exe', self.dir / 'lib'
        ep.write_bytes(exe); lp.write_bytes(lib)
        b = rows[0]['identity']
        body = self.prefix + '\nsetmaps(' + json.dumps(maps_text()) + ');' + '''
let eh=prefix(ARGV[0],736),lh=prefix(ARGV[1],624);
need(mapped_elf('/sbin/netifd',%s,elf_loads(eh,2),true)===0,'ET_EXEC bias');
need(mapped_elf(LIB,%s,elf_loads(lh,3),false)===0x70000000,'library bias');
''' % (json.dumps(b['exeBacking']), json.dumps(b['libBacking']))
        self.run_uc(body, (ep, lp))
        self.run_uc(body.replace("'/sbin/netifd'", "'/tmp/netifd'"), (ep, lp), good=False)
        for before, after in [('r-xp', 'rwxp'), ('r-xp', 'r-xs')]:
            with self.subTest(permissions=after):
                self.run_uc(body.replace(before, after), (ep, lp), good=False)

    def test_native_short_unread_cap_and_clock_refusals(self):
        empty = self.dir / 'empty'; empty.write_bytes(b''); out = self.dir / 'refused'
        body = self.prefix + r'''
maps=[{start:4096,end:8192,perms:'rw-p'}];mem=fs.open(ARGV[0],'r');output=fs.open(ARGV[1],'w');
readmem(4096,8,true);
'''
        self.run_uc(body, (empty, out), good=False)
        record = json.loads(out.read_text())
        self.assertEqual((record['requested'], record['error']), (8, 'short/unread'))
        self.assertIn(record['rawHex'], ('', None))
        for extra in ['maps=[];', 'reads=32;', 'memoryBytes=512;', 'started[0]-=3;']:
            with self.subTest(extra=extra):
                self.run_uc(body.replace('readmem(4096,8,true);', extra + 'readmem(4096,8,true);'), (empty, out), good=False)

    def test_native_raw_maps_survive_parse_refusal(self):
        p = self.dir / 'diagnostic.jsonl'
        body = self.prefix + '\noutput=fs.open(ARGV[0],"w");preparse_maps("actual-unparsed-bytes\\n","opening",1784,' + json.dumps(BOOT) + ',NETIFD_SHA);'
        self.run_uc(body, (p,), good=False)
        row = json.loads(p.read_text())
        self.assertEqual((row['kind'], row['phase'], row['maps']), ('identity-raw', 'opening', 'actual-unparsed-bytes\n'))

    def full_sized_reader(self, extra_identity=0):
        """Exact entry/emit/project/tail; synthetic identity and regular memory only.

        Match or exceed the observed 8886-byte raw and 16382-byte header sizes.
        Padding is fixed synthetic data, not a claim about a live closing epoch.
        Identity acquisition is covered separately by the unchanged guard tests.
        """
        _, _, rows = fixture()
        memory = self.dir / 'full-memory.bin'
        with memory.open('wb') as stream:
            for row in rows[1:7]:
                stream.seek(int(row['address'], 16))
                stream.write(bytes.fromhex(row['rawHex']))
        identity = rows[0]['identity']
        identity['maps'] += '71000000-71001000 r--p 00000000 00:00 0 /fixture/\n'
        stub = '''function identity(phase){
 let i=%s;
 let raw={kind:'identity-raw',schema:1,phase:phase,pid:i.pid,bootId:i.bootId,
  exeSha256:i.exeLoadedSha256,libSha256:LIB_SHA,maps:i.maps,at:[100,1]};
 let gap=8886-length(sprintf('%%J\\n',raw));need(gap>=0,'fixture raw size');
 let padding='';for(let n=0;n<gap;n++)padding+='m';
 i.maps=substr(i.maps,0,length(i.maps)-1)+padding+'\\n';
 let h={kind:'header',schema:1,layout:LAYOUT,request:expected,limits:LIMITS,started:[100,1],identity:i};
 gap=16382-length(sprintf('%%J\\n',h));need(gap>=0,'fixture header size');
 for(let n=0;n<gap+%d;n++)i.readerStatus+='x';
 preparse_maps(i.maps,phase,i.pid,i.bootId,i.exeLoadedSha256);return i;
}
''' % (json.dumps(identity), extra_identity)
        begin = self.source.index('function identity(phase){')
        end = self.source.index('function stable(i){', begin)
        body = self.source[:begin] + stub + self.source[end:]
        old = "mem=fs.open('/proc/'+expected.pid+'/mem','r');"
        self.assertEqual(body.count(old), 1)
        body = body.replace(old, 'mem=fs.open(' + json.dumps(str(memory)) + ",'r');")
        return body

    def test_native_actual_input_sized_full_closure_and_old_reserve_failure(self):
        body = self.full_sized_reader()
        request = c.encode_request(req()).decode()
        old = body.replace('LIMITS.bytes-4096', 'LIMITS.bytes-LIMITS.recordBytes')
        self.assertNotEqual(old, body)
        failed = self.run_uc(old, (request,), good=False)
        old_rows = [json.loads(line) for line in failed.stdout.splitlines()]
        self.assertEqual((old_rows[-1]['complete'], old_rows[-1]['reads'], old_rows[-1]['memoryBytes']),
                         (False, 12, 92))
        self.assertEqual(old_rows[-1]['error'], 'netifd context transcript cap')
        self.assertIsNone(old_rows[-1]['identity'])
        self.assertFalse(any(row.get('phase') == 'closing' for row in old_rows))
        run = self.run_uc(body, (request,))
        lines = run.stdout.splitlines(keepends=True)
        rows = [json.loads(line) for line in lines]
        self.assertEqual((rows[-1]['complete'], rows[-1]['reads'], rows[-1]['memoryBytes']),
                         (True, 12, 92))
        self.assertIsNone(rows[-1]['error'])
        self.assertEqual(rows[0]['phase'], 'opening')
        self.assertEqual(rows[-2]['phase'], 'closing')
        self.assertEqual(rows[1]['identity'], rows[-1]['identity'])
        self.assertGreaterEqual(len(lines[0]), 8886)
        self.assertGreaterEqual(len(lines[1]), 16382)
        self.assertGreater(rows[-1]['bytesBeforeFooter'], 32768)
        self.assertEqual(rows[-1]['bytesBeforeFooter'], sum(map(len, lines[:-1])))
        self.assertTrue(all(len(line) <= 32768 for line in lines))
        self.assertLessEqual(len(run.stdout), 65536)

    def test_native_failure_footer_worst_escape_envelope_and_error_truncation(self):
        # Maximum counters and 19-digit clock integers overstate real fixed fields.
        body = self.prefix + '''
output=fs.open('/dev/stdout','w');let error='';for(let n=0;n<512;n++)error+='\\x01';
emit({kind:'footer',schema:1,finished:[9223372036854775807,9223372036854775807],
 complete:false,reads:32,memoryBytes:512,bytesBeforeFooter:65536,identity:null,error:error},true);
need(output.close()===true,'close');
'''
        run = self.run_uc(body)
        self.assertLessEqual(len(run.stdout), 4096)
        self.assertEqual(json.loads(run.stdout)['error'], '\x01' * 512)
        body = self.full_sized_reader()
        begin = body.index('function identity(phase){')
        end = body.index('function stable(i){', begin)
        stub = "function identity(phase){let e='';for(let n=0;n<700;n++)e+='\\x01';die(e);}\n"
        failed = self.run_uc(body[:begin] + stub + body[end:], (c.encode_request(req()).decode(),), good=False)
        footer = json.loads(failed.stdout)
        self.assertEqual(footer['error'], '\x01' * 512)
        self.assertFalse(footer['complete'])
        self.assertIsNone(footer['identity'])
        self.assertLessEqual(len(failed.stdout), 4096)

    def test_native_escaped_record_total_caps_and_retained_closing_raw(self):
        prefix = self.prefix + "\noutput=fs.open('/dev/stdout','w');let value='';"
        for count, escaped in [(32768, False), (6000, True)]:
            with self.subTest(recordCount=count, escaped=escaped):
                char = '\\x01' if escaped else 'x'
                run = self.run_uc(prefix + "for(let n=0;n<%d;n++)value+='%s';emit({value:value},false);" % (count, char), good=False)
                self.assertEqual(run.stdout, b'')
        run = self.run_uc(prefix + '''
for(let n=0;n<30000;n++)value+='x';emit({value:value},false);emit({value:value},false);
emit({value:substr(value,0,6000)},true);
''', good=False)
        self.assertEqual(len(run.stdout.splitlines()), 2)
        self.assertLessEqual(len(run.stdout), 65536)
        # Both raw maps fit; the unchanged total cap refuses the full large footer.
        failed = self.run_uc(self.full_sized_reader(extra_identity=8000), (c.encode_request(req()).decode(),), good=False)
        rows = [json.loads(line) for line in failed.stdout.splitlines()]
        self.assertEqual(rows[-1]['kind'], 'identity-raw')
        self.assertEqual(rows[-1]['phase'], 'closing')
        self.assertIn(b'transcript closure refused', failed.stderr)
        self.assertLessEqual(len(failed.stdout), 65536)


if __name__ == '__main__':
    unittest.main()
