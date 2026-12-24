"""Strict decoder for addressed, read-only ubusd subscriber census transcripts.

Matching samples are not an atomic snapshot, graph continuity, peer identity,
exclusive ownership, source completeness or delivery acceptance.
"""
import hashlib
import json
import re
import struct

UBUSD_SHA256 = '9f81168df31477b241dc47273fc9ebed8dad0e0cbe36fa76c28faa00987499a0'
LIMITS = dict(bytes=3145728, recordBytes=335872, reads=32768, memoryBytes=524288,
              clients=256, objects=2048, subscriptions=128, reverse=2048,
              stringBytes=256, seconds=2)
TRAVERSAL_STEPS = 20000
MAX_ADDRESS = 0x7fffffffffff
SYMBOLS = dict(objects=0x92a0, clients=0x93a0)
PRIMARY_SOURCE_PINS = {
    'ubusArchive': '33072c12e6d9a1fd59e3774f029575df61393b5a465486726609ff59314b8a84',
    'ubusdDwarf': '3a3412955fcd65db179ec8a7fa65b7c5248a8c54f6e64e56f570da0d65be3eff',
    'ubusdSymbols': 'bbcad38e82117d49760d332a87ec9247bd8062fb28c5e711954b8858e527b3e4',
    'ubusdProtocol': '815c1ddd6c4c1c0009f899b78d5e143e2b50a7f8e0d389031d717865f5d2aa66',
    'ucodeUbusBinding': 'ce2b80c2c9ca5d7702427b3accd76aa928c68636958f7f275db2985ec3a7963f',
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def integer(v, low, high, reason):
    need(type(v) is int and low <= v <= high, reason)
    return v


def address(v):
    need(type(v) is str and re.fullmatch(r'0x[0-9a-f]{1,12}', v), 'address encoding')
    return integer(int(v, 16), 1, MAX_ADDRESS, 'address range')


def hx(v, cap):
    need(type(v) is str and len(v) <= cap * 2 and len(v) % 2 == 0 and
         re.fullmatch(r'[0-9a-f]*', v), 'hex bytes')
    return bytes.fromhex(v)


def unique(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, 'duplicate JSON field')
        out[k] = v
    return out


def keys(row, expected):
    need(type(row) is dict and set(row) == set(expected), 'record schema')


def mono(v):
    need(type(v) is list and len(v) == 2, 'clock shape')
    return integer(v[0], 0, 2**53, 'clock seconds') * 10**9 + integer(v[1], 0, 999999999, 'clock nanos')


def epoch(stat, pid):
    need(type(stat) is str and len(stat) <= 8192, 'stat bounds')
    p = stat.rfind(') ')
    need(p == len(str(pid)) + 7 and stat.startswith(str(pid) + ' (ubusd) '), 'ubusd stat PID/name')
    fields = stat[p + 2:].split()
    need(len(fields) >= 20 and re.fullmatch(r'[0-9]+', fields[19]), 'start ticks')
    return fields[19]


def mappings(raw, path):
    need(type(raw) is str and len(raw) <= 65536, 'maps bounds')
    rows = []
    for line in raw.splitlines():
        m = re.fullmatch(r'([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) ([0-9a-f]+:[0-9a-f]+) ([0-9]+)(?: +(.*))?', line)
        need(m is not None, 'maps parse')
        lo, hi, perm, off, dev, ino, name = m.groups()
        name = name or None
        lo, hi, off, ino = int(lo, 16), int(hi, 16), int(off, 16), int(ino)
        need(0 < lo < hi <= MAX_ADDRESS + 1 and lo % 4096 == hi % 4096 == off % 4096 == 0,
             'maps range/alignment')
        need(not rows or lo >= rows[-1]['end'], 'maps overlap/order')
        rows.append(dict(start=lo, end=hi, perms=perm, offset=off, dev=dev, inode=ino, path=name))
    need(rows, 'empty maps')
    backing = [r for r in rows if r['path'] == path]
    need(backing and len({(r['dev'], r['inode']) for r in backing}) == 1 and
         backing[0]['inode'] > 0, 'executable backing identity')
    return rows, backing


def load_bias(elf, rows):
    need(len(elf) >= 64 and elf[:7] == b'\x7fELF\x02\x01\x01', 'ELF64 LE')
    need(struct.unpack_from('<HHI', elf, 16) == (3, 62, 1), 'ELF type/machine')
    phoff = struct.unpack_from('<Q', elf, 32)[0]
    ehsize, phsize, phnum = struct.unpack_from('<HHH', elf, 52)
    need(ehsize == 64 and phsize == 56 and 1 <= phnum <= 64 and
         phoff + phsize * phnum <= len(elf), 'ELF program headers')
    segments = []
    for n in range(phnum):
        kind, flags, off, va, _, size, memsize, align = struct.unpack_from('<IIQQQQQQ', elf, phoff + n * phsize)
        if kind != 1:
            continue
        need(0 <= off <= len(elf) and size <= len(elf) - off and size <= memsize and
             align == 4096 and off % 4096 == va % 4096 and memsize > 0,
             'ELF load segment')
        segments.append((flags, off, va, size, memsize))
    need(segments, 'ELF no load segments')
    candidates = set()
    for _, off, va, size, _ in segments:
        for row in rows:
            if row['offset'] == off // 4096 * 4096 and size:
                candidates.add(row['start'] - va // 4096 * 4096)
    valid = []
    for bias in candidates:
        if bias <= 0 or bias % 4096:
            continue
        good = True
        for flags, off, va, size, _ in segments:
            if not size:
                continue
            begin, end = bias + va, bias + va + size
            cursor = begin
            while cursor < end:
                found = [r for r in rows if r['start'] <= cursor < r['end'] and
                         r['offset'] + cursor - r['start'] == off + cursor - begin and
                         ('r' in r['perms'] if flags & 4 else True) and
                         ('x' in r['perms'] if flags & 1 else True)]
                if len(found) != 1:
                    good = False
                    break
                cursor = min(end, found[0]['end'])
            if not good:
                break
        if good:
            valid.append(bias)
    need(len(valid) == 1, 'ambiguous/unmapped ELF load bias')
    return valid[0]


def identity(row, expected):
    keys(row, ['pid', 'bootId', 'stat', 'exePath', 'exeHex', 'exeBacking', 'maps'])
    pid = integer(row['pid'], 1, 2**31 - 1, 'PID')
    need(type(row['bootId']) is str and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', row['bootId']), 'boot UUID')
    need(row['exePath'] in ['/sbin/ubusd', '/usr/sbin/ubusd'], 'executable path')
    start = epoch(row['stat'], pid)
    elf = hx(row['exeHex'], 131072)
    sha = hashlib.sha256(elf).hexdigest()
    need(sha == UBUSD_SHA256, 'exact ubusd binary hash')
    maps, backing = mappings(row['maps'], row['exePath'])
    actual = row['exeBacking']
    keys(actual, ['major', 'minor', 'inode', 'size'])
    for field in ['major', 'minor', 'inode', 'size']:
        integer(actual[field], 0, 2**53 - 1, 'executable stat field')
    need(actual['inode'] > 0 and actual['size'] == len(elf) and
         {(r['dev'], r['inode']) for r in backing} ==
         {(f"{actual['major']:02x}:{actual['minor']:02x}", actual['inode'])},
         'actual executable inode/device/size')
    bias = load_bias(elf, backing)
    keys(expected, ['pid', 'bootId', 'startTicks', 'exeSha256'])
    need(type(expected['pid']) is int and expected == dict(pid=pid, bootId=row['bootId'],
         startTicks=start, exeSha256=sha), 'expected owner ubusd epoch')
    return dict(pid=pid, bootId=row['bootId'], startTicks=start, exeSha256=sha,
                exePath=row['exePath'], exeBacking=actual, loadBias=f'0x{bias:x}'), maps, bias


class Memory:
    def __init__(self, reads, maps):
        self.reads = reads
        self.maps = maps
        self.used = set()
        self.by_address = {}
        for row in reads:
            keys(row, ['kind', 'scan', 'address', 'data'])
            a = address(row['address'])
            data = hx(row['data'], 256)
            need(data and a + len(data) <= MAX_ADDRESS + 1, 'memory read size')
            need(any(r['start'] <= a and a + len(data) <= r['end'] and r['perms'][0] == 'r'
                     for r in maps), 'unreadable addressed memory')
            need(a not in self.by_address, 'duplicate addressed read')
            self.by_address[a] = data

    def read(self, a, n, aligned=True):
        integer(a, 1, MAX_ADDRESS, 'pointer range')
        need(not aligned or a % 8 == 0, 'pointer alignment')
        need(a in self.by_address and len(self.by_address[a]) == n, 'missing/short addressed read')
        self.used.add(a)
        return self.by_address[a]

    def u64(self, a):
        return struct.unpack('<Q', self.read(a, 8))[0]

    def links(self, a):
        return struct.unpack('<QQ', self.read(a, 16))

    def string(self, a):
        out = bytearray()
        for n in range(LIMITS['stringBytes']):
            b = self.read(a + n, 1, False)[0]
            if not b:
                try:
                    return out.decode('utf-8', 'strict')
                except UnicodeError:
                    raise ValueError('object path UTF-8') from None
            out.append(b)
        raise ValueError('object path unterminated')


def graph(memory, bias):
    def tree(name, cap):
        sentinel = bias + SYMBOLS[name]
        header = memory.read(sentinel, 29)
        first, last, root, count, dup = struct.unpack('<QQQIB', header)
        need(count <= cap and dup == 0, 'tree count/duplicates cap')
        nodes, previous, p = {}, sentinel, first
        for _ in range(count):
            need(p != sentinel and p not in nodes, 'tree premature end/cycle')
            b = memory.read(p, 64)
            nxt, prev, parent, left, right, key = struct.unpack_from('<QQQQQQ', b)
            numeric = struct.unpack_from('<I', b, 56)[0]
            need(prev == previous and key == p + 56 and numeric > 0 and b[49] == 1,
                 'tree backlink/key/id/leader')
            nodes[p] = dict(id=numeric, next=nxt, parent=parent, left=left, right=right)
            previous, p = p, nxt
        need(p == sentinel and previous == last, 'tree end/count/backlink')
        ordered = list(nodes)
        ids = [nodes[a]['id'] for a in ordered]
        need(ids == sorted(set(ids)), 'tree IDs ordering/uniqueness')
        need((root in nodes and nodes[root]['parent'] == 0) if count else
             (root == 0 and first == last == sentinel), 'AVL root')
        visited = set()
        def walk(a, parent, low, high, depth=0):
            if not a:
                return
            need(depth <= 64 and a in nodes and a not in visited, 'AVL pointers/cycle/depth')
            node = nodes[a]
            need(node['parent'] == parent and low < node['id'] < high, 'AVL parent/order')
            visited.add(a)
            walk(node['left'], a, low, node['id'], depth + 1)
            walk(node['right'], a, node['id'], high, depth + 1)
        walk(root, 0, 0, 2**32)
        need(visited == set(nodes), 'AVL/list coverage')
        return nodes

    clients = tree('clients', LIMITS['clients'])
    for a, row in clients.items():
        fd = struct.unpack('<i', memory.read(a + 72, 4))[0]
        row['fd'] = integer(fd, 0, 2**20 - 1, 'client FD')
    need(len({r['fd'] for r in clients.values()}) == len(clients), 'duplicate broker client FD')
    objects = tree('objects', LIMITS['objects'])
    for a, row in objects.items():
        path, client = memory.u64(a + 176), memory.u64(a + 192)
        need(client == 0 or client in clients, 'object client pointer')
        row.update(path=memory.string(path) if path else None, client=client)
    selected = [a for a in objects if objects[a]['path'] == 'network.interface']
    need(len(selected) == 1, 'aggregate object cardinality')
    aggregate = selected[0]
    need(objects[aggregate]['client'] in clients, 'aggregate source owner')

    lists = {}
    steps = 0
    def subscription_list(head, offset, cap):
        nonlocal steps
        if (head, offset) in lists:
            need(len(lists[head, offset]) <= cap, 'subscription cached cap')
            return lists[head, offset]
        first, last = memory.links(head)
        previous, p, rows = head, first, []
        visited = set()
        while p != head:
            steps += 1
            need(steps <= TRAVERSAL_STEPS, 'subscription traversal cap')
            need(len(rows) < cap and p not in visited and p >= offset,
                 'subscription list cap/cycle')
            visited.add(p)
            base = p - offset
            b = memory.read(base, 48)
            nxt, prev = struct.unpack_from('<QQ', b, offset)
            subscriber, target = struct.unpack_from('<QQ', b, 32)
            need(prev == previous and subscriber in objects and target in objects,
                 'subscription backlink/object pointers')
            need(target == head - 96 if offset == 0 else subscriber == head - 112,
                 'subscription list owner')
            rows.append((base, subscriber, target))
            previous, p = p, nxt
        need(previous == last, 'subscription end backlink')
        lists[head, offset] = rows
        return rows

    selected_rows = subscription_list(aggregate + 96, 0, LIMITS['subscriptions'])
    # ubusd allocates a distinct edge for every subscribe call, including repeats.
    # Keep multiplicity; list identity, backlinks and reverse membership validate edges.
    reversed_lists = {}
    for _, subscriber, _ in selected_rows:
        reversed_lists[subscriber] = subscription_list(subscriber + 112, 16, LIMITS['reverse'])
    members = []
    for base, subscriber, target in selected_rows:
        need(target == aggregate and reversed_lists[subscriber].count((base, subscriber, target)) == 1,
             'subscription reverse membership/target')
        for rb, rs, rt in reversed_lists[subscriber]:
            need(rs == subscriber, 'reverse subscriber owner')
            # Reverse entries must also belong to the actual target's forward list.
            forward = subscription_list(rt + 96, 0, LIMITS['reverse'])
            need(forward.count((rb, rs, rt)) == 1, 'reverse forward membership')
        client = objects[subscriber]['client']
        need(client in clients, 'subscriber client owner')
        members.append(dict(subscriptionAddress=f'0x{base:x}', subscriberAddress=f'0x{subscriber:x}',
                            subscriberObjectId=objects[subscriber]['id'],
                            subscriberPath=objects[subscriber]['path'], clientAddress=f'0x{client:x}',
                            clientId=clients[client]['id'], brokerFd=clients[client]['fd'], role=None))
    need(memory.used == set(memory.by_address), 'unconsumed memory transcript')
    client = objects[aggregate]['client']
    return dict(aggregate=dict(address=f'0x{aggregate:x}', objectId=objects[aggregate]['id'],
                              path='network.interface', clientAddress=f'0x{client:x}',
                              clientId=clients[client]['id'], brokerFd=clients[client]['fd']),
                memberships=members, clientCount=len(clients), objectCount=len(objects))


def decode_census(raw, *, expected, returncode=None, stderr=None):
    """Return a censored receipt on any refusal; caller must retain raw verbatim."""
    out = dict(schema=1, censusComplete=False, censored=True, rawSha256=None, rawBytes=None,
               sourceComplete=False, peerSocketQualified=False, exclusiveWriterQualified=False,
               continuousGraphQualified=False, globalNotifyAccepted=False,
               globalBacklog=None, deliveryDrop=None, notifyToReceiveMs=None, notifyToApplyMs=None)
    try:
        need(type(raw) is bytes, 'raw bytes required')
        out.update(rawSha256=hashlib.sha256(raw).hexdigest(), rawBytes=len(raw))
        need(type(stderr) is bytes and len(stderr) <= 16384, 'bounded stderr bytes required')
        out.update(stderrSha256=hashlib.sha256(stderr).hexdigest(), stderrBytes=len(stderr))
        need(type(returncode) is int and 0 <= returncode <= 255 and stderr == b'',
             'reader transport/exit/stderr')
        need(0 < len(raw) <= LIMITS['bytes'] and raw.endswith(b'\n'), 'raw transcript bounds/closure')
        lines = raw.splitlines()
        need(4 <= len(lines) <= LIMITS['reads'] + 2 and
             all(0 < len(v) <= LIMITS['recordBytes'] for v in lines), 'record bounds')
        rows = [json.loads(v, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('JSON constant')))
                for v in lines]
        h, f = rows[0], rows[-1]
        keys(h, ['kind', 'schema', 'started', 'limits', 'identity'])
        keys(f, ['kind', 'schema', 'finished', 'complete', 'reads', 'memoryBytes', 'identity', 'error'])
        need(h['kind'] == 'header' and f['kind'] == 'footer' and type(h['schema']) is int and
             type(f['schema']) is int and h['schema'] == f['schema'] == 1 and
             h['limits'] == LIMITS, 'header/schema/limits')
        if f['complete'] is not True or f['error'] is not None:
            need(type(f['error']) is str and 0 < len(f['error']) <= 512,
                 'reader censored/incomplete error shape')
            raise ValueError('reader censored/incomplete: ' + f['error'])
        need(returncode == 0, 'reader transport/exit/stderr')
        start, finish = mono(h['started']), mono(f['finished'])
        need(start <= finish <= start + LIMITS['seconds'] * 10**9, 'pair clock budget')
        ident, maps, bias = identity(h['identity'], expected)
        closing, closing_maps, closing_bias = identity(f['identity'], expected)
        need(ident == closing and maps == closing_maps and bias == closing_bias, 'identity/maps changed')
        reads = rows[1:-1]
        need(type(f['reads']) is int and f['reads'] == len(reads), 'read count')
        scans = [[], []]
        memory_bytes = 0
        previous = 0
        for row in reads:
            keys(row, ['kind', 'scan', 'address', 'data'])
            need(row['kind'] == 'read' and type(row['scan']) is int and row['scan'] in [0, 1] and
                 row['scan'] >= previous, 'scan ordering')
            previous = row['scan']
            memory_bytes += len(hx(row['data'], 256))
            scans[row['scan']].append(row)
        need(type(f['memoryBytes']) is int and f['memoryBytes'] == memory_bytes <= LIMITS['memoryBytes'],
             'memory byte count/cap')
        need(scans[0] and scans[1], 'both whole censuses required')
        projections = [graph(Memory(one, maps), bias) for one in scans]
        signatures = [[(r['address'], r['data']) for r in one] for one in scans]
        need(signatures[0] == signatures[1] and projections[0] == projections[1], 'paired census changed')
        out.update(censusComplete=True, censored=False, identity=ident,
                   sampledGraph=projections[0], reads=len(reads), memoryBytes=memory_bytes,
                   started=h['started'], finished=f['finished'], error=None,
                   scope='two matching bounded sampled graphs; no atomicity/ABA/continuity or role grant')
    except (ValueError, TypeError, KeyError, IndexError, struct.error, UnicodeError, RecursionError) as error:
        out['error'] = str(error)
    return out
