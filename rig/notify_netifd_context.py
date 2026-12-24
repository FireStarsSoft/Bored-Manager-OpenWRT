"""Decode the fixed, read-only netifd295/libubus08e2 context projection.

No controller, SSH, collection, process-memory access or acceptance grant.
Two equal observations are sampled identities, not an atomic interval proof.
"""
import hashlib
import json
import re
import struct

NETIFD_SHA256 = '295bf6bf57d55738287af7b619951bd96d8c957319cb6b7fe9505e9a9e1bcb08'
LIBUBUS_SHA256 = '08e2db53e069e9248c5a495543ce34367f53838a9855ffbaa25fc277a87f9206'
UBUSD_SHA256 = '9f81168df31477b241dc47273fc9ebed8dad0e0cbe36fa76c28faa00987499a0'
TARGET = 'bm-upgrade-acceptance'
LIB_PATH = '/lib/libubus.so.20251202'
LAYOUT = 'netifd295-libubus08e2-x86_64-le-exec-v1'
LIMITS = dict(bytes=65536, recordBytes=32768, reads=32, memoryBytes=512, seconds=2)
MAX_ADDRESS = 0x7fffffffffff
SLOT, OBJECT, NAME = 0x438280, 0x437420, 0x42724d
REQUEST_KEYS = ['schema', 'runId', 'checkpoint', 'hostname', 'bootId', 'pid',
                'startTicks', 'fd', 'socketInode', 'argvSha256', 'tracerPid', 'libPath']


def need(ok, why):
    if not ok:
        raise ValueError(why)


def integer(value, low, high, why):
    need(type(value) is int and low <= value <= high, why)
    return value


def keys(value, wanted):
    need(type(value) is dict and set(value) == set(wanted), 'exact schema')


def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, 'duplicate JSON field')
        out[key] = value
    return out


def sha(value):
    return hashlib.sha256(value).hexdigest()


def hexbytes(value, cap):
    need(type(value) is str and len(value) <= cap * 2 and len(value) % 2 == 0 and
         re.fullmatch('[0-9a-f]*', value), 'bounded hex bytes')
    return bytes.fromhex(value)


def mono(value):
    need(type(value) is list and len(value) == 2, 'clock shape')
    return integer(value[0], 0, 2**53 - 1, 'clock seconds') * 10**9 + integer(
        value[1], 0, 999999999, 'clock nanoseconds')


def request(value):
    keys(value, REQUEST_KEYS)
    need(type(value['schema']) is int and value['schema'] == 1 and
         value['hostname'] in (TARGET,'bm-scale-s500') and value['libPath'] == LIB_PATH and
         value['checkpoint'] in ('before', 'ready', 'closing'), 'request scope')
    for field, pattern in [('runId', '[a-f0-9]{32}'), ('bootId', '[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}'),
                           ('startTicks', '[1-9][0-9]{0,19}'), ('socketInode', '[1-9][0-9]{0,19}'),
                           ('argvSha256', '[a-f0-9]{64}')]:
        need(type(value[field]) is str and re.fullmatch(pattern, value[field]), 'request ' + field)
    integer(value['pid'], 1, 4194304, 'request PID')
    integer(value['fd'], 0, 1048576, 'request FD')
    integer(value['tracerPid'], 0, 4194304, 'request tracer PID')
    return value


def encode_request(value):
    """Small stdin request; no target/path/address/hash override."""
    valid = request(value)
    body = (json.dumps({key: valid[key] for key in REQUEST_KEYS}, separators=(',', ':')) + '\n').encode()
    need(len(body) <= 4096, 'request cap')
    return body


def mappings(raw):
    need(type(raw) is str and 0 < len(raw.encode()) <= 16384 and raw.endswith('\n'), 'maps cap/closure')
    rows = []
    for line in raw.splitlines():
        m = re.fullmatch(r'([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) ([0-9]+)( +(.*))?', line)
        need(m is not None, 'maps grammar')
        lo, hi, perm, off, major, minor, inode, _, name = m.groups()
        name = name or None
        row = dict(start=int(lo, 16), end=int(hi, 16), perms=perm, offset=int(off, 16),
                   major=int(major, 16), minor=int(minor, 16), inode=int(inode), path=name)
        need(0 < row['start'] < row['end'] <= MAX_ADDRESS + 1 and
             row['start'] % 4096 == row['end'] % 4096 == row['offset'] % 4096 == 0 and
             (not rows or row['start'] >= rows[-1]['end']), 'maps range/order/alignment')
        rows.append(row)
    need(0 < len(rows) <= 256, 'maps count')
    return rows


def elf_segments(body, expected_hash, kind):
    need(type(body) is bytes and 64 <= len(body) <= 262144 and sha(body) == expected_hash,
         'exact pinned ELF bytes')
    need(body[:7] == b'\x7fELF\x02\x01\x01' and
         struct.unpack_from('<HHI', body, 16) == (kind, 62, 1), 'ELF64 LE type/machine')
    phoff = struct.unpack_from('<Q', body, 32)[0]
    ehsize, entsize, count = struct.unpack_from('<HHH', body, 52)
    need(ehsize == 64 and entsize == 56 and 1 <= count <= 16 and
         phoff == 64 and phoff + entsize * count <= len(body), 'ELF program headers')
    segments = []
    for n in range(count):
        tag, flags, off, va, _, size, memsize, align = struct.unpack_from('<IIQQQQQQ', body, phoff + n * entsize)
        if tag != 1:
            continue
        need(flags in (4, 5, 6) and size > 0 and size <= memsize and align == 4096 and
             off % 4096 == va % 4096 and off + size <= len(body) and
             0 <= va < va + memsize <= MAX_ADDRESS + 1, 'ELF load segment')
        segments.append((flags, off, va, size, memsize))
    need(segments and len(segments) <= 8, 'ELF load count')
    return segments, body[:phoff + entsize * count]


def stamp(value, size, mode):
    keys(value, ['major', 'minor', 'inode', 'size', 'uid', 'gid', 'mode', 'nlink', 'mtime', 'ctime'])
    for name in value:
        integer(value[name], 0, 2**53 - 1, 'file stat ' + name)
    need(value['inode'] > 0 and value['size'] == size and value['uid'] == value['gid'] == 0 and
         value['mode'] == mode and value['nlink'] == 1, 'backing file identity')
    return value


def mapped_elf(rows, path, backing, segments, executable):
    chosen = [r for r in rows if r['path'] == path]
    need(chosen and all((r['major'], r['minor'], r['inode']) ==
         (backing['major'], backing['minor'], backing['inode']) for r in chosen), 'mapped backing inode/device')
    first = segments[0]
    need(first[1] == 0 and (first[2] == 0x400000 if executable else first[2] == 0), 'fixed ELF initial load')
    starts = [r['start'] - first[2] for r in chosen if r['offset'] == 0]
    need(len(starts) == 1 and (starts[0] == 0 if executable else starts[0] > 0 and starts[0] % 4096 == 0),
         'ET_EXEC zero bias / unique library bias')
    bias = starts[0]
    covered = set()
    for flags, off, va, size, memsize in segments:
        begin, file_end, end = bias + va, bias + va + size, bias + va + memsize
        cursor = begin
        while cursor < end:
            matching = [r for r in rows if r['start'] <= cursor < r['end']]
            need(len(matching) == 1, 'unmapped ELF segment')
            row = matching[0]
            need(row['perms'][0] == 'r' and (row['perms'][2] == 'x' if flags & 1 else row['perms'][2] == '-'),
                 'ELF mapping permissions')
            need(row['perms'][3] == 'p' and (flags & 2 or row['perms'][1] == '-'),
                 'ELF private mapping/write permissions')
            if cursor < ((file_end + 4095) // 4096) * 4096:
                need(row in chosen and row['offset'] + cursor - row['start'] == off + cursor - begin,
                     'ELF map file offset')
                covered.add(id(row))
            else:
                need(flags == 6 and row['path'] is None and row['inode'] == 0 and
                     row['major'] == row['minor'] == row['offset'] == 0 and row['perms'] == 'rw-p',
                     'ELF anonymous BSS continuation')
            boundary = file_end if cursor < file_end else ((file_end + 4095) // 4096) * 4096
            cursor = min(end, row['end'], boundary if boundary > cursor else end)
    need(covered == {id(r) for r in chosen}, 'extra executable/library mapping')
    return bias


def readable(rows, addr, size, writable=False):
    integer(addr, 1, MAX_ADDRESS, 'pointer range')
    need(addr + size <= MAX_ADDRESS + 1 and any(r['start'] <= addr and addr + size <= r['end'] and
         r['perms'][0] == 'r' and (not writable or r['perms'][1] == 'w') for r in rows), 'memory map permissions/range')


def identity(value, expected, exe, lib, eseg, lseg, eh, lh):
    keys(value, ['hostname', 'bootId', 'pid', 'stat', 'status', 'readerStatus', 'tasks', 'exePath',
                 'exeBacking', 'exeRootSha256', 'exeLoadedSha256', 'exeHeaderHex', 'argvSha256',
                 'libPath', 'libBacking', 'libRootSha256', 'libHeaderHex', 'libMappings',
                 'maps', 'fdLink', 'fdInfo', 'socketRows'])
    need(value['hostname'] == expected['hostname'] and value['bootId'] == expected['bootId'] and
         type(value['pid']) is int and value['pid'] == expected['pid'], 'target/boot/PID')
    pid = value['pid']
    stat = value['stat']
    need(type(stat) is str and len(stat.encode()) <= 4096 and stat.startswith(f'{pid} (netifd) '), 'netifd stat')
    pos = stat.rfind(') ')
    parts = stat[pos + 2:].split()
    need(pos == len(str(pid)) + 8 and len(parts) >= 20 and parts[19] == expected['startTicks'], 'process start epoch')
    for name in ('status', 'readerStatus'):
        text = value[name]
        need(type(text) is str and len(text.encode()) <= 8192 and
             len(re.findall(r'\nUid:', text)) == 1 and
             re.search(r'\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n', text), 'root UID ' + name)
    tracer = re.findall(r'\nTracerPid:[ \t]+([0-9]+)\n', value['status'])
    need(len(tracer) == 1 and int(tracer[0]) == expected['tracerPid'], 'tracer epoch')
    need(value['tasks'] == [str(pid)] and type(value['tasks'][0]) is str, 'single netifd task')
    need(value['exePath'] == '/sbin/netifd' and value['libPath'] == LIB_PATH and
         value['exeRootSha256'] == value['exeLoadedSha256'] == NETIFD_SHA256 and
         value['libRootSha256'] == LIBUBUS_SHA256 and value['argvSha256'] == expected['argvSha256'],
         'loaded/root file/argv pins')
    need(hexbytes(value['exeHeaderHex'], 960) == eh and hexbytes(value['libHeaderHex'], 960) == lh,
         'raw loaded ELF headers')
    eb, lb = stamp(value['exeBacking'], len(exe), 493), stamp(value['libBacking'], len(lib), 420)
    rows = mappings(value['maps'])
    need(mapped_elf(rows, '/sbin/netifd', eb, eseg, True) == 0, 'fixed executable bias')
    lib_bias = mapped_elf(rows, LIB_PATH, lb, lseg, False)
    lm = value['libMappings']
    chosen = [r for r in rows if r['path'] == LIB_PATH]
    need(type(lm) is list and len(lm) == len(chosen) <= 16, 'mapped library hashes')
    for witness, row in zip(lm, chosen):
        keys(witness, ['range', 'sha256'])
        need(witness == dict(range=f"{row['start']:x}-{row['end']:x}", sha256=LIBUBUS_SHA256), 'mapped backing hash/range')
    need(value['fdLink'] == f"socket:[{expected['socketInode']}]", 'selected socket inode')
    fi = value['fdInfo']
    need(type(fi) is str and len(fi.encode()) <= 2048, 'fdinfo bound')
    flags = re.findall(r'^flags:[ \t]+([0-7]+)$', fi, re.M)
    ino = re.findall(r'^ino:[ \t]+([0-9]+)$', fi, re.M)
    need(len(flags) == len(ino) == 1 and int(flags[0], 8) & 0o2000000 and
         ino[0] == expected['socketInode'], 'FD CLOEXEC/inode')
    sr = value['socketRows']
    need(type(sr) is list and len(sr) == 1 and type(sr[0]) is str and len(sr[0]) <= 512, 'socket row cardinality')
    words = sr[0].split()
    need(len(words) in (7, 8) and words[4:7] == ['0001', '03', expected['socketInode']], 'connected UNIX stream socket')
    normalized = dict(pid=pid, startTicks=expected['startTicks'], bootId=value['bootId'], fd=expected['fd'],
                      socketInode=expected['socketInode'], argvSha256=value['argvSha256'],
                      tracerPid=expected['tracerPid'], exeBacking=eb, libBacking=lb, libBias=lib_bias,
                      fdInfo=fi, socketRows=sr, tasks=value['tasks'])
    return normalized, rows


def projection(records, scan, rows):
    need(len(records) == 6, 'six addressed reads per projection')
    pointer = None
    decoded = []
    for index, row in enumerate(records):
        keys(row, ['kind', 'scan', 'ordinal', 'address', 'requested', 'rawHex', 'error'])
        need(row['kind'] == 'read' and type(row['scan']) is int and row['scan'] == scan and
             type(row['ordinal']) is int and row['ordinal'] == scan * 6 + index and row['error'] is None,
             'ordered read record')
        need(type(row['address']) is str and re.fullmatch(r'0x[0-9a-f]{1,12}', row['address']), 'address encoding')
        addr = int(row['address'], 16)
        wanted = [(SLOT, 8), ((pointer or 0) + 0x58, 4), ((pointer or 0) + 0x90, 4),
                  (OBJECT + 0x38, 8), (OBJECT + 0x40, 4), (NAME, 18)][index]
        need(type(row['requested']) is int and (addr, row['requested']) == wanted, 'fixed addressed read shape')
        data = hexbytes(row['rawHex'], 128)
        need(len(data) == wanted[1], 'short addressed read')
        readable(rows, addr, len(data), index != 5)
        decoded.append(data)
        if index == 0:
            pointer = struct.unpack('<Q', data)[0]
            need(0 < pointer <= MAX_ADDRESS and pointer % 8 == 0, 'context pointer/alignment')
        if index == 3:
            need(struct.unpack('<Q', data)[0] == NAME, 'aggregate name pointer')
    need(decoded[5] == b'network.interface\0', 'aggregate name bytes')
    fd = struct.unpack('<i', decoded[1])[0]
    client, obj = struct.unpack('<I', decoded[2])[0], struct.unpack('<I', decoded[4])[0]
    integer(fd, 0, 1048576, 'context FD')
    integer(client, 2, 2**32 - 1, 'context client ID')
    integer(obj, 1, 2**32 - 1, 'aggregate object ID')
    return dict(contextAddress=f'0x{pointer:x}', socketFd=fd, localClientId=client,
                aggregateAddress=f'0x{OBJECT:x}', aggregateName='network.interface', aggregateObjectId=obj)


def join_graph(projected, census, boot):
    need(type(census) is dict and census.get('censusComplete') is True and census.get('censored') is False,
         'closed independently decoded broker census required')
    need(type(census.get('rawSha256')) is str and re.fullmatch('[a-f0-9]{64}', census['rawSha256']), 'broker raw pin')
    ident = census.get('identity')
    need(type(ident) is dict and ident.get('bootId') == boot and ident.get('exeSha256') == UBUSD_SHA256,
         'broker executable/boot epoch')
    integer(ident.get('pid'), 1, 4194304, 'broker PID')
    need(type(ident.get('startTicks')) is str and re.fullmatch('[1-9][0-9]{0,19}', ident['startTicks']), 'broker start epoch')
    graph = census.get('sampledGraph')
    need(type(graph) is dict and type(graph.get('aggregate')) is dict, 'broker aggregate')
    agg = graph['aggregate']
    need(type(agg.get('objectId')) is int and type(agg.get('clientId')) is int and
         agg['objectId'] == projected['aggregateObjectId'] and agg['clientId'] == projected['localClientId'] and
         agg.get('path') == projected['aggregateName'], 'broker graph identity mismatch')
    return dict(rawSha256=census['rawSha256'], pid=ident['pid'], startTicks=ident['startTicks'])


def diagnostic(row, ident, phase):
    keys(row, ['kind', 'schema', 'phase', 'pid', 'bootId', 'exeSha256', 'libSha256', 'maps', 'at'])
    need(row['kind'] == 'identity-raw' and type(row['schema']) is int and row['schema'] == 1 and
         row['phase'] == phase and type(row['pid']) is int and row['pid'] == ident['pid'] and
         row['bootId'] == ident['bootId'] and row['exeSha256'] == ident['exeLoadedSha256'] and
         row['libSha256'] == ident['libRootSha256'] and row['maps'] == ident['maps'], 'pre-parse raw identity binding')
    return mono(row['at'])


def decode_context(raw, *, expected, executable, library, returncode=None, stderr=None, graph=None):
    """Fail closed, retain raw externally. Optional graph is a decoder receipt, not an ID override."""
    out = dict(schema=1, contextComplete=False, censored=True, rawSha256=None, rawBytes=None,
               brokerGraphMatched=False, sampledProtocolIdentityQualified=False,
               sourceComplete=False, peerSocketQualified=False, exclusiveWriterQualified=False,
               continuousGraphQualified=False, globalNotifyAccepted=False,
               deliveryDrop=None, globalBacklog=None, notifyToReceiveMs=None, notifyToApplyMs=None)
    try:
        request(expected)
        need(type(raw) is bytes, 'raw bytes required')
        out.update(rawSha256=sha(raw), rawBytes=len(raw))
        need(type(stderr) is bytes and len(stderr) <= 16384 and type(returncode) is int and
             returncode == 0 and not stderr, 'transport return/stderr')
        out.update(stderrSha256=sha(stderr), stderrBytes=len(stderr))
        need(0 < len(raw) <= LIMITS['bytes'] and raw.endswith(b'\n'), 'raw transcript cap/closure')
        lines = raw.splitlines()
        need(6 <= len(lines) <= LIMITS['reads'] + 4 and all(0 < len(x) <= LIMITS['recordBytes'] for x in lines), 'record cap')
        data = [json.loads(line, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('JSON constant')))
                for line in lines]
        before_raw, h, after_raw, f = data[0], data[1], data[-2], data[-1]
        keys(h, ['kind', 'schema', 'layout', 'request', 'limits', 'started', 'identity'])
        keys(f, ['kind', 'schema', 'finished', 'complete', 'reads', 'memoryBytes', 'bytesBeforeFooter', 'identity', 'error'])
        need(h['kind'] == 'header' and f['kind'] == 'footer' and type(h['schema']) is int and
             type(f['schema']) is int and h['schema'] == f['schema'] == 1 and h['layout'] == LAYOUT,
             'header/footer schema/layout')
        request(h['request'])
        need(h['request'] == expected and h['limits'] == LIMITS and all(type(h['limits'][k]) is int for k in LIMITS), 'request/limits mismatch')
        need(f['complete'] is True and f['error'] is None, 'reader refused/partial')
        start, finish = mono(h['started']), mono(f['finished'])
        need(start <= finish <= start + LIMITS['seconds'] * 10**9, 'checkpoint clock budget')
        raw_start = diagnostic(before_raw, h['identity'], 'opening')
        raw_finish = diagnostic(after_raw, f['identity'], 'closing')
        need(start <= raw_start <= raw_finish <= finish, 'raw diagnostic clock/order')
        eseg, eh = elf_segments(executable, NETIFD_SHA256, 2)
        lseg, lh = elf_segments(library, LIBUBUS_SHA256, 3)
        opening, maps = identity(h['identity'], expected, executable, library, eseg, lseg, eh, lh)
        closing, last_maps = identity(f['identity'], expected, executable, library, eseg, lseg, eh, lh)
        need(opening == closing and maps == last_maps, 'identity/maps drift')
        reads = data[2:-2]
        need(type(f['reads']) is int and f['reads'] == len(reads) == 12 <= LIMITS['reads'], 'read counter/cap')
        need(all(type(row) is dict for row in reads), 'read record objects required')
        need(type(f['memoryBytes']) is int and f['memoryBytes'] == sum(len(hexbytes(r.get('rawHex'), 128)) for r in reads) <= LIMITS['memoryBytes'], 'memory counter/cap')
        need(type(f['bytesBeforeFooter']) is int and f['bytesBeforeFooter'] == sum(len(x) + 1 for x in lines[:-1]), 'raw byte counter')
        both = [projection(reads[:6], 0, maps), projection(reads[6:], 1, maps)]
        need(both[0] == both[1] and [(r['address'], r['rawHex']) for r in reads[:6]] ==
             [(r['address'], r['rawHex']) for r in reads[6:]], 'paired projection drift')
        need(both[0]['socketFd'] == expected['fd'], 'selected FD/context mismatch')
        joined = join_graph(both[0], graph, expected['bootId']) if graph is not None else None
        out.update(contextComplete=True, censored=False, layout=LAYOUT, request=expected,
                   identity=opening, projection=both[0], started=h['started'], finished=f['finished'],
                   reads=len(reads), memoryBytes=f['memoryBytes'], brokerGraphMatched=joined is not None,
                   sampledProtocolIdentityQualified=joined is not None, broker=joined, error=None,
                   scope='two equal bounded sampled contexts; no atomicity/ABA/writer/source/delivery grant')
    except (ValueError, TypeError, KeyError, IndexError, UnicodeError, struct.error, RecursionError) as error:
        out['error'] = str(error)
    return out
