"""Local full-byte strace qualification only; no VM, epochs or delivery claims.

The fixed profile is a candidate, not an assertion about a binary's options.
Only an actual run of the pinned binary against the owned socketpair fixture
can qualify it. Never use replay text or a prior qualification as a live grant.
"""
import argparse
import base64
import errno
import hashlib
import json
import os
import pathlib
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

from decision_session import bounded_command
from host_underlay import decode, path_no_links, read_file
from rig_runner import save_json
from vm_trace import BINARY_SHA256

MAX_SECONDS = 10
MAX_BYTES = 8 * 1024**2
MAX_RECORDS = 8192
MAX_RECORD_BYTES = 65536
FDS = (198, 199)
SYSCALLS = ('read', 'write', 'readv', 'writev', 'recvmsg', 'sendmsg', 'recvfrom', 'sendto')
READS = ('read', 'readv', 'recvmsg', 'recvfrom')
IOVECS = ('readv', 'writev', 'recvmsg', 'sendmsg')
PROFILE = ('-qq', '-I', '1', '-ttt', '-T', '-s', '65536', '-xx', '-v',
           '--trace-fds=198,199', '-e', 'trace=' + ','.join(SYSCALLS))
LEGACY_PROFILE = PROFILE + ('-e', 'raw=all')
FIXTURE_NAME = 'bm-wire-socketpair-v1'
CONTROL_BYTES = 16384
MAX_RUNTIME_BYTES = 8 << 20
LOADER_SHA256 = '1a47ed8f18515496b3a1effcf7074c44faa4e0972a7fb4ef1f38ad513fc2a669'
LIBGCC_SHA256 = 'bc70e48398110c436064af87f703301d9843c1c28440ca6f896b71d5acff77f4'
ELF_INTERPRETER = '/lib/ld-musl-x86_64.so.1'
RUNTIME_NAMES = ('libc.so', 'libgcc_s.so.1')


class ProducerError(ValueError):
    """Unsupported, censored or malformed evidence; never an empty reading."""


@dataclass(frozen=True)
class Limits:
    seconds: int = MAX_SECONDS
    bytes: int = MAX_BYTES
    records: int = MAX_RECORDS
    record_bytes: int = MAX_RECORD_BYTES

    def __post_init__(self):
        for name, high in (('seconds', MAX_SECONDS), ('bytes', MAX_BYTES),
                           ('records', MAX_RECORDS), ('record_bytes', MAX_RECORD_BYTES)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= high:
                raise ProducerError(name + ' must be an exact bounded integer')


class CaptureBudget:
    """One shared encoded cap for trace, actual fixture receipt and stderr."""
    def __init__(self, limits):
        if type(limits) is not Limits:
            raise ProducerError('exact shared capture limits required')
        self.limits = limits
        self.bytes = self.records = 0
        self.pending = dict.fromkeys(('trace', 'fixture', 'diagnostic'), 0)

    def consume(self, name, body):
        if name not in self.pending or type(body) is not bytes:
            raise ProducerError('unknown capture channel or non-byte chunk')
        kept = bytearray()
        refusal = None
        for byte in body:
            if self.bytes >= self.limits.bytes:
                refusal = 'combined encoded byte cap exceeded'
                break
            if self.pending[name] >= self.limits.record_bytes:
                refusal = 'encoded record byte cap exceeded'
                break
            if self.records >= self.limits.records:
                refusal = 'combined record count cap exceeded'
                break
            self.pending[name] += 1
            if byte == 10:
                self.records += 1
                self.pending[name] = 0
            kept.append(byte)
            self.bytes += 1
        return bytes(kept), refusal


def sha(body):
    return hashlib.sha256(body).hexdigest()


def _split(text):
    """Split fixed strace aggregate syntax, with bounded balanced nesting."""
    if type(text) is not str or len(text) > MAX_RECORD_BYTES:
        raise ProducerError('argument text bound')
    result, stack, beginning, quoted, escaped = [], [], 0, False, False
    for offset, char in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char in '[{(':
            stack.append(char)
            if len(stack) > 8:
                raise ProducerError('argument nesting bound')
        elif char in ']})':
            if not stack or stack.pop() != {']': '[', '}': '{', ')': '('}[char]:
                raise ProducerError('unbalanced aggregate')
        elif char == ',' and not stack:
            result.append(text[beginning:offset].strip())
            beginning = offset + 1
    if quoted or escaped or stack:
        raise ProducerError('unterminated argument or string')
    result.append(text[beginning:].strip())
    if any(not part for part in result) or len(result) > 64:
        raise ProducerError('argument count/empty bound')
    return result


def _number(text, *, maximum=MAX_RECORD_BYTES):
    if not re.fullmatch(r'0|[1-9][0-9]{0,19}', text):
        raise ProducerError('unread decimal argument')
    value = int(text)
    if value > maximum:
        raise ProducerError('numeric argument exceeds bound')
    return value


def _bytes(text):
    # -xx deliberately has one spelling for every byte, including NUL/non-UTF8.
    # Do not use unicode_escape, eval, C-string heuristics or pointer adoption.
    if not re.fullmatch(r'"(?:\\x[0-9a-f]{2})*"', text):
        raise ProducerError('buffer is not a complete all-hex byte string')
    body = bytes.fromhex(text[1:-1].replace('\\x', ''))
    if len(body) > MAX_RECORD_BYTES:
        raise ProducerError('decoded byte bound')
    return body


def _fields(text, names):
    if not text.startswith('{') or not text.endswith('}'):
        raise ProducerError('missing aggregate braces')
    parts = _split(text[1:-1])
    found = []
    for part in parts:
        match = re.fullmatch(r'([a-z_]+)=(.*)', part, re.S)
        if not match:
            raise ProducerError('unread aggregate field')
        found.append((match[1], match[2]))
    if tuple(name for name, unused in found) != tuple(names):
        raise ProducerError('unknown, repeated or reordered aggregate fields')
    return dict(found)


def _iov(text):
    if not text.startswith('[') or not text.endswith(']'):
        raise ProducerError('missing iovec brackets')
    entries = [] if text == '[]' else _split(text[1:-1])
    if len(entries) > 64:
        raise ProducerError('iovec count bound')
    buffers, lengths = [], []
    for entry in entries:
        row = _fields(entry, ('iov_base', 'iov_len'))
        body, size = _bytes(row['iov_base']), _number(row['iov_len'])
        if len(body) > size:
            raise ProducerError('iovec byte string exceeds declared length')
        buffers.append(body)
        lengths.append(size)
    if sum(lengths) > MAX_RECORD_BYTES:
        raise ProducerError('whole iovec declared length bound')
    return tuple(buffers), tuple(lengths)


def _buffers(call, args):
    if call in ('read', 'write'):
        if len(args) != 3:
            raise ProducerError('scalar argument count')
        buffers, sizes = (_bytes(args[1]),), (_number(args[2]),)
    elif call in ('readv', 'writev'):
        if len(args) != 3:
            raise ProducerError('vector argument count')
        buffers, sizes = _iov(args[1])
        if _number(args[2], maximum=64) != len(buffers):
            raise ProducerError('iovec count differs from retained entries')
    elif call in ('recvfrom', 'sendto'):
        if len(args) != 6 or args[3] != '0':
            raise ProducerError('socket flags or argument count unsupported')
        tail = ('NULL', 'NULL') if call == 'recvfrom' else ('NULL', '0')
        if tuple(args[4:]) != tail:
            raise ProducerError('address/control grammar unqualified')
        buffers, sizes = (_bytes(args[1]),), (_number(args[2]),)
    else:
        if len(args) != 3 or args[2] != '0':
            raise ProducerError('message flags or argument count unsupported')
        try:
            row = _fields(args[1], ('msg_name', 'msg_namelen', 'msg_iov', 'msg_iovlen',
                                   'msg_control', 'msg_controllen', 'msg_flags'))
        except ProducerError:
            row = _fields(args[1], ('msg_name', 'msg_namelen', 'msg_iov', 'msg_iovlen',
                                   'msg_controllen', 'msg_flags'))
            if row['msg_controllen'] != '0':
                raise ProducerError('omitted control requires explicit zero length')
            row['msg_control'] = 'NULL'
        empty_name = (row['msg_name'], row['msg_namelen']) == ('NULL', '0')
        if (call == 'recvmsg' and row['msg_namelen'] == '110 => 0'
                and re.fullmatch(r'0x[0-9a-f]{1,16}', row['msg_name'])
                and int(row['msg_name'][2:], 16) != 0):
            # The owned AF_UNIX fixture supplied a sockaddr buffer, but the
            # returned address length is zero. Retain its pointer only as raw
            # metadata; no address or payload bytes are read from it.
            empty_name = True
        if (not empty_name or (row['msg_control'], row['msg_controllen'],
                row['msg_flags']) != ('NULL', '0', '0')):
            raise ProducerError('address, ancillary data or truncated message unsupported')
        buffers, sizes = _iov(row['msg_iov'])
        if _number(row['msg_iovlen'], maximum=64) != len(buffers):
            raise ProducerError('message iovec count differs')
    if any(len(body) > size for body, size in zip(buffers, sizes)):
        raise ProducerError('buffer exceeds declared length')
    return buffers, sizes


def parse_record(raw):
    """One completed syscall. Timestamp text is retained, never clock-qualified."""
    if type(raw) is not bytes or not raw.endswith(b'\n') or len(raw) > MAX_RECORD_BYTES:
        raise ProducerError('unterminated or over-budget syscall record')
    try:
        text = raw[:-1].decode('ascii', 'strict')
    except UnicodeError as error:
        raise ProducerError('non-ASCII trace text') from error
    if '...' in text or '<unfinished ...>' in text or ' resumed>' in text:
        raise ProducerError('ellipsis or unfinished/resumed record refused')
    hit = re.fullmatch(r'([0-9]+\.[0-9]{6}) ([a-z0-9_]+)\((.*)\)(?: | {2,}(?== 0 <))= '
                       r'(-?[0-9]+)(?: ([A-Z][A-Z0-9_]+) \(([^\r\n]*)\))? <([0-9]+\.[0-9]+)>', text)
    if not hit or hit[2] not in SYSCALLS:
        raise ProducerError('unqualified syscall/timestamp/return grammar')
    call, args, returned, error_name = hit[2], _split(hit[3]), int(hit[4]), hit[5]
    if not -(1 << 63) <= returned < (1 << 63):
        raise ProducerError('syscall return outside integer bound')
    fd = _number(args[0], maximum=1048576)
    if (returned < 0 and (returned != -1 or not error_name)) or (returned >= 0 and error_name):
        raise ProducerError('syscall return/error contradiction')
    if returned < 0:
        # A failed call has no successful bytes. Its undecoded memory is NOT
        # adopted as an empty buffer or used to qualify positive-byte capture.
        buffers, sizes, prefix, byte_complete = (), (), b'', False
    else:
        buffers, sizes = _buffers(call, args)
        captured = sum(map(len, buffers))
        if returned > captured or returned > sum(sizes):
            raise ProducerError('successful return exceeds retained bytes')
        if call in READS:
            remaining = returned
            for body, size in zip(buffers, sizes):
                expected = min(remaining, size)
                if len(body) != expected:
                    raise ProducerError('read iovec has a missing or extra returned span')
                remaining -= expected
            if remaining or captured != returned:
                raise ProducerError('read bytes differ from successful return')
        elif tuple(map(len, buffers)) != sizes:
            raise ProducerError('write buffer/iovec is not fully retained')
        prefix, byte_complete = b''.join(buffers)[:returned], True
    return dict(schema=1, kind='syscall', syscall=call, fd=fd, returned=returned,
                errno=error_name, timestampText=hit[1], durationText=hit[7],
                rawText=text, rawBase64=base64.b64encode(raw).decode('ascii'),
                rawSha256=sha(raw), rawBytes=len(raw), iovecHex=[b.hex() for b in buffers],
                declaredLengths=list(sizes), successfulHex=prefix.hex(),
                successfulBytes=len(prefix), successfulSha256=sha(prefix),
                byteComplete=byte_complete, failedCall=returned < 0,
                eofProved=False, fdEpochQualified=False, clockQualified=False)


def parse_capture(raw, *, limits=None):
    """Retain each row/refusal; no suffix discard or recovery by header scanning."""
    limits = Limits() if limits is None else limits
    if type(limits) is not Limits or type(raw) is not bytes or len(raw) > limits.bytes:
        raise ProducerError('capture type/byte cap')
    outcomes, errors = [], []
    lines = raw.splitlines(keepends=True)
    for ordinal, line in enumerate(lines, 1):
        if ordinal > limits.records:
            errors.append('record count cap exceeded')
            break
        row = dict(ordinal=ordinal, rawBase64=base64.b64encode(line).decode('ascii'),
                   rawBytes=len(line), rawSha256=sha(line), parsed=False)
        try:
            if len(line) > limits.record_bytes:
                raise ProducerError('configured record byte cap exceeded')
            row.update(parse_record(line), parsed=True)
            if row['fd'] not in FDS:
                raise ProducerError('foreign FD despite requested fixed descriptor filter')
        except ProducerError as error:
            row.update(parsed=False, error=str(error))
            errors.append('record ' + str(ordinal) + ': ' + str(error))
        outcomes.append(row)
    if not outcomes:
        errors.append('no syscall records retained')
    return dict(schema=1, complete=not errors, rows=outcomes, errors=errors,
                rawBytes=len(raw), rawSha256=sha(raw), rawRecords=len(lines),
                outcomesTruncated=len(lines) > limits.records, scope='owned local fixture bytes only',
                clockQualified=False, fdEpochQualified=False, framingQualified=False,
                censusQualified=False, deliveryQualified=False, measurementComplete=False,
                VMContacted=False, acceptance=False)


def fixture():
    """Fixed Linux child only. The receipt describes actual returns/bytes."""
    if os.name != 'posix' or not sys.platform.startswith('linux'):
        raise ProducerError('fixture requires Linux Python')
    original_a, original_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    for endpoint, fd in ((original_a, FDS[0]), (original_b, FDS[1])):
        os.dup2(endpoint.fileno(), fd, inheritable=False)
    original_a.close()
    original_b.close()
    a, b = (socket.socket(fileno=fd) for fd in FDS)
    records = []

    def receipt(call, fd, returned, buffers=(), lengths=(), error_name=None):
        records.append(dict(syscall=call, fd=fd, returned=returned, errno=error_name,
                            iovecHex=[part.hex() for part in buffers], declaredLengths=list(lengths),
                            successfulHex=b''.join(buffers)[:max(0, returned)].hex()))

    try:
        data = bytes(range(256))
        n = os.write(a.fileno(), data)
        receipt('write', FDS[0], n, (data,), (len(data),))
        got = os.read(b.fileno(), n)
        receipt('read', FDS[1], len(got), (got,), (n,))
        if got != data[:n]:
            raise ProducerError('scalar fixture data differs')
        parts = (b'\x00\xff\x22\x5c', b'', data)
        n = os.writev(a.fileno(), parts)
        receipt('writev', FDS[0], n, parts, tuple(map(len, parts)))
        targets = (bytearray(7), bytearray(400))
        r = os.readv(b.fileno(), targets)
        read_parts = (bytes(targets[0][:min(r, 7)]), bytes(targets[1][:max(0, r - 7)]))
        receipt('readv', FDS[1], r, read_parts, (7, 400))
        if b''.join(read_parts) != b''.join(parts)[:n] or r != n:
            raise ProducerError('readv fixture data differs')
        n = a.send(data)
        receipt('sendto', FDS[0], n, (data,), (len(data),))
        got = b.recv(n)
        receipt('recvfrom', FDS[1], len(got), (got,), (n,))
        if got != data[:n]:
            raise ProducerError('socket fixture data differs')
        n = a.sendmsg(parts)
        receipt('sendmsg', FDS[0], n, parts, tuple(map(len, parts)))
        targets = (bytearray(7), bytearray(400))
        r, ancillary, flags, address = b.recvmsg_into(targets, 0, 0)
        read_parts = (bytes(targets[0][:min(r, 7)]), bytes(targets[1][:max(0, r - 7)]))
        receipt('recvmsg', FDS[1], r, read_parts, (7, 400))
        if (b''.join(read_parts) != b''.join(parts)[:n] or r != n or ancillary or flags or address):
            raise ProducerError('recvmsg fixture control/data differs')
        n = os.write(a.fileno(), b'')
        receipt('write', FDS[0], n, (b'',), (0,))
        a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
        a.setblocking(False)
        b.setblocking(False)
        try:
            b.recv(1)
        except BlockingIOError as error:
            if error.errno != errno.EAGAIN:
                raise
            receipt('recvfrom', FDS[1], -1, error_name='EAGAIN')
        else:
            raise ProducerError('fixture failed to produce an EAGAIN return')
        partial_parts = (data[:17], (data * 32)[17:])
        n = os.writev(a.fileno(), partial_parts)
        receipt('writev', FDS[0], n, partial_parts, tuple(map(len, partial_parts)))
        partial = 17 < n < sum(map(len, partial_parts))
        got = os.read(b.fileno(), n)
        receipt('read', FDS[1], len(got), (got,), (n,))
        if not partial or got != b''.join(partial_parts)[:n] or len(got) != n:
            raise ProducerError('actual cross-iovec short return was not observed')
        value = dict(schema=1, fixture=FIXTURE_NAME, complete=True, pid=os.getpid(),
                     fds=list(FDS), records=records, partialIovecObserved=partial,
                     clockQualified=False, fdEpochQualified=False, framingQualified=False,
                     censusQualified=False, deliveryQualified=False, VMContacted=False,
                     measurementComplete=False, acceptance=False)
        sys.stdout.write(json.dumps(value, separators=(',', ':'), allow_nan=False) + '\n')
        sys.stdout.flush()
    finally:
        a.close()
        b.close()


def _error(report, error, stage):
    """Never replace the first failure while collecting later evidence."""
    item = dict(stage=stage, type=type(error).__name__, message=str(error)[:1024])
    report.setdefault('errors', []).append(item)
    if report.get('primaryError') is None:
        report['primaryError'] = item
        report['error'] = item['type'] + ': ' + item['message']
    else:
        report.setdefault('secondaryErrors', []).append(item)
    report.update(complete=False, publicationClosed=False)
    if 'byteProducerQualified' in report:
        report['byteProducerQualified'] = False


def _linux_required():
    if os.name != 'posix' or not sys.platform.startswith('linux'):
        raise ProducerError('qualification requires Linux Python')


class SourceWitness:
    """Named loaded rig sources from one frozen manifest, not a full scan.

    This checks the manifest and named loaded source provenance. It does not
    assert how preexisting caches were loaded or substitute for the root's
    complete frozen-source bracket. No replacement launcher is introduced.
    """
    def __init__(self, manifest, manifest_sha256):
        raw, self.manifest = read_file(manifest, 8 << 20)
        if not re.fullmatch('[a-f0-9]{64}', manifest_sha256 or '') or self.manifest['sha256'] != manifest_sha256:
            raise ProducerError('exact frozen source manifest pin required')
        table = decode(raw)
        if type(table) is not dict or not 1 <= len(table) <= 20000:
            raise ProducerError('bounded frozen source manifest required')
        self.rig = path_no_links(__file__).parent
        if pathlib.Path(manifest).absolute() != self.rig.parent.parent / 'source-hashes.json':
            raise ProducerError('manifest must belong to this frozen source directory')
        self.pins = {}
        for name, module in tuple(sys.modules.items()):
            filename = getattr(module, '__file__', None)
            if not filename:
                continue
            path = pathlib.Path(os.path.abspath(filename))
            if path.parent != self.rig:
                continue
            if path.suffix != '.py' or len(self.pins) >= 128:
                raise ProducerError('loaded rig helper source type/count unsupported')
            raw_source, pin = read_file(path, 1 << 20)
            relative = 'rig/' + path.name
            if table.get(relative) != sha(raw_source):
                raise ProducerError('loaded rig source differs from frozen manifest: ' + relative)
            self.pins[str(path)] = pin
        for required in ('wire_producer.py', 'decision_session.py', 'host_underlay.py', 'rig_runner.py', 'vm_trace.py'):
            if str(self.rig / required) not in self.pins:
                raise ProducerError('required loaded helper absent from named source provenance')

    def verify(self):
        if read_file(self.manifest['path'], 8 << 20)[1] != self.manifest:
            raise ProducerError('frozen import manifest drift')
        for path, pin in self.pins.items():
            if read_file(path, 1 << 20)[1] != pin:
                raise ProducerError('loaded rig source drift: ' + path)

    def record(self):
        return dict(manifest=self.manifest,
                    namedLoadedSourcePins=[dict(relativePath='rig/' + pathlib.Path(p['path']).name,
                                                bytes=p['bytes'], sha256=p['sha256']) for p in self.pins.values()],
                    fullSourceScan=False, sourceOnlyLoaderProvedHere=False,
                    prerequisite='root separately frozen source gate required')


def _verify_pins(pins):
    for pin in pins:
        if read_file(pin['path'], 32 << 20)[1] != pin:
            raise ProducerError('closing executable/source/raw pin drift: ' + pin['path'])


def _elf_scope(body, role='tracer'):
    """Bounded ELF64 input decoding; no executable/helper discovery or launch."""
    if type(body) is not bytes or len(body) < 64 or len(body) > 32 << 20:
        raise ProducerError('bounded ELF bytes required')
    fields = struct.unpack_from('<16sHHIQQQIHHHHHH', body)
    ident, kind, machine, version = fields[:4]
    offset, size, count = fields[5], fields[9], fields[10]
    if (ident[:7] != b'\x7fELF\x02\x01\x01' or kind not in (2, 3)
            or machine != 62 or version != 1 or fields[8] != 64
            or size != 56 or not 1 <= count <= 128 or offset < 64
            or offset + size * count > len(body)):
        raise ProducerError('fixed x86_64 little-endian ELF64 format required')
    headers = [struct.unpack_from('<IIQQQQQQ', body, offset + i * size) for i in range(count)]
    for h in headers:
        if h[2] + h[5] > len(body):
            raise ProducerError('ELF segment exceeds retained bytes')
    interps, dynamic = [h for h in headers if h[0] == 3], [h for h in headers if h[0] == 2]
    if role not in ('tracer', 'loader', 'libgcc') or len(dynamic) != 1 or len(interps) != (1 if role == 'tracer' else 0):
        raise ProducerError('fixed ELF role/interpreter/dynamic segment required')
    interpreter = None
    if interps:
        if not 2 <= interps[0][5] <= 512:
            raise ProducerError('ELF interpreter byte bound')
        text = body[interps[0][2]:interps[0][2] + interps[0][5]]
        if not text.endswith(b'\0') or b'\0' in text[:-1]:
            raise ProducerError('ELF interpreter is not one complete string')
        interpreter = text[:-1].decode('ascii')
    d = dynamic[0]
    if not 16 <= d[5] <= 65536 or d[5] % 16:
        raise ProducerError('ELF dynamic table bound')
    entries, ended = [], False
    for i in range(d[5] // 16):
        tag, value = struct.unpack_from('<qQ', body, d[2] + i * 16)
        if tag == 0:
            ended = True
            break
        entries.append((tag, value))
    addresses, sizes = [v for t, v in entries if t == 5], [v for t, v in entries if t == 10]
    if (not ended or len(addresses) != 1 or len(sizes) != 1 or not 1 <= sizes[0] <= 1 << 20
            or any(t in (15, 29) for t, unused in entries)):
        raise ProducerError('ELF string table or alternate library path unsupported')
    loads = [h for h in headers if h[0] == 1 and h[3] <= addresses[0]
             and addresses[0] + sizes[0] <= h[3] + h[5]]
    if len(loads) != 1:
        raise ProducerError('ELF string table has no unique physical load span')
    start = loads[0][2] + addresses[0] - loads[0][3]
    strings, needed = body[start:start + sizes[0]], []
    for tag, value in entries:
        if tag != 1:
            continue
        if len(needed) >= 16 or value >= len(strings):
            raise ProducerError('ELF needed library count/offset bound')
        end = strings.find(b'\0', value, min(len(strings), value + 129))
        if end < 0:
            raise ProducerError('ELF needed library string incomplete')
        name = strings[value:end].decode('ascii')
        if not re.fullmatch('[A-Za-z0-9_.-]{1,128}', name):
            raise ProducerError('ELF needed library name unsupported')
        needed.append(name)
    expected = list(RUNTIME_NAMES) if role == 'tracer' else ([] if role == 'loader' else ['libc.so'])
    if interpreter != (ELF_INTERPRETER if role == 'tracer' else None) or sorted(needed) != sorted(expected):
        raise ProducerError('actual pinned ELF interpreter/needed libraries differ from explicit role scope')
    return dict(format='ELF64', byteOrder='little', machine='x86_64', role=role, interpreter=interpreter,
                needed=needed, alternateLibraryPath=False, decodedFromRetainedInputBytes=True)


def _prepare_runtime(binary_body, loader=None, loader_sha256=None, libgcc=None, libgcc_sha256=None):
    elf = _elf_scope(binary_body)
    supplied = (loader, loader_sha256, libgcc, libgcc_sha256)
    runtime = dict(schema=1, mode='direct', elf=elf, librariesELF=[], originalPins=[], copyPins=[],
                   directory=None, libraryBytes=0, copyBytes=0, bodies={})
    if not any(value is not None for value in supplied):
        # Direct launch remains explicit. Absence is a refusal, not a trial
        # or a fallback to PATH/system installation. Only the interpreter is
        # named here; direct host library search is not pinned by this tool.
        native = path_no_links(ELF_INTERPRETER)
        unused, pin = read_file(native, MAX_RUNTIME_BYTES)
        if not os.access(native, os.X_OK):
            raise ProducerError('default ELF interpreter is not executable')
        runtime['originalPins'] = [pin]
        runtime['libraryBytes'] = None  # Native dependency census is unread.
        return runtime
    if any(value is None for value in supplied):
        raise ProducerError('loader/libgcc paths and SHA256 arguments must all be paired')
    if loader_sha256 != LOADER_SHA256 or libgcc_sha256 != LIBGCC_SHA256:
        raise ProducerError('only the two existing pinned SDK runtime artifacts are authorized')
    paths = (path_no_links(loader), path_no_links(libgcc))
    if tuple(p.name for p in paths) != RUNTIME_NAMES or paths[0].parent != paths[1].parent:
        raise ProducerError('explicit SDK libc.so/libgcc_s.so.1 must share one physical parent')
    for path, expected in zip(paths, (LOADER_SHA256, LIBGCC_SHA256)):
        remaining = MAX_RUNTIME_BYTES - runtime['libraryBytes']
        if remaining < 1:
            raise ProducerError('two-file runtime input byte cap exhausted')
        try:
            body, pin = read_file(path, remaining)
        except ValueError as error:
            raise ProducerError('named runtime read refused within remaining combined byte cap: ' + str(error)) from error
        if pin['sha256'] != expected:
            raise ProducerError('original SDK runtime pin differs')
        runtime['originalPins'].append(pin)
        runtime['librariesELF'].append(_elf_scope(body, 'loader' if path.name == 'libc.so' else 'libgcc'))
        runtime['bodies'][path.name] = body
        runtime['libraryBytes'] += len(body)
    if runtime['libraryBytes'] > MAX_RUNTIME_BYTES:
        raise ProducerError('two-file runtime input byte cap exceeded')
    runtime['mode'] = 'owned-musl'
    return runtime


def _runtime_record(runtime):
    verified = {pathlib.Path(pin['path']).name for pin in runtime['copyPins']}
    complete = runtime['mode'] == 'direct' or verified == set(RUNTIME_NAMES)
    return {**{k: v for k, v in runtime.items() if k != 'bodies'},
            'copyBytes': runtime['copyBytes'] if complete else None,
            'knownCopyBytes': runtime['copyBytes'], 'copyCensusComplete': complete,
            'unverifiedCopies': [name for name in RUNTIME_NAMES if name not in verified] if runtime['mode'] == 'owned-musl' else [],
            'librarySearchScope': ('owned directory with exact two regular copies' if runtime['mode'] == 'owned-musl'
                                   else 'native interpreter; implicit host libraries not pinned here'),
            'byteCap': MAX_RUNTIME_BYTES, 'runtimeBytesCountAsCapture': False,
            'loaderEnvironmentPolicy': 'remove LD_* variables from owned tracer/fixture environment only',
            'capabilityQualified': False}


def _runtime_directory(directory):
    directory = path_no_links(directory)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
        raise ProducerError('owned runtime directory must be physical and private')
    names = []
    with os.scandir(directory) as entries:
        for entry in entries:
            names.append(entry.name)
            if len(names) > 2:
                raise ProducerError('owned runtime directory has extra entries')
    if sorted(names) != sorted(RUNTIME_NAMES):
        raise ProducerError('owned runtime directory must contain exactly the two named files')
    for name in RUNTIME_NAMES:
        path = path_no_links(directory / name)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            raise ProducerError('owned runtime copies must be private physical regular files')
    return directory


def _verify_runtime(runtime):
    _verify_pins(runtime['originalPins'] + runtime['copyPins'])
    if runtime['mode'] == 'owned-musl':
        directory = _runtime_directory(runtime['directory'])
        if (len(runtime['copyPins']) != 2
                or tuple(pathlib.Path(pin['path']).name for pin in runtime['copyPins']) != RUNTIME_NAMES
                or any(pathlib.Path(pin['path']).parent != directory for pin in runtime['copyPins'])
                or runtime['copyBytes'] != runtime['libraryBytes'] or runtime['copyBytes'] > MAX_RUNTIME_BYTES):
            raise ProducerError('owned runtime copy census/pins differ')


def _stage_runtime(runtime, out, deadline):
    if runtime['mode'] == 'direct':
        _verify_runtime(runtime)
        return
    directory = out / 'runtime'
    directory.mkdir(mode=0o700, exist_ok=False)
    runtime['directory'] = str(directory)
    for name, original in zip(RUNTIME_NAMES, runtime['originalPins']):
        if time.monotonic_ns() >= deadline:
            raise TimeoutError('runtime staging shared deadline')
        path, body = directory / name, runtime['bodies'][name]
        with path.open('xb') as file:
            if file.write(body) != len(body):
                raise ProducerError('owned runtime copy short write')
            file.flush()
            os.fsync(file.fileno())
        path.chmod(0o500 if name == 'libc.so' else 0o400)
        unused, pin = read_file(path, MAX_RUNTIME_BYTES)
        if pin['sha256'] != original['sha256'] or pin['bytes'] != original['bytes']:
            raise ProducerError('owned runtime copy differs from original')
        runtime['copyPins'].append(pin)
        runtime['copyBytes'] += pin['bytes']
    runtime['bodies'].clear()
    _verify_runtime(runtime)
    if time.monotonic_ns() >= deadline:
        raise TimeoutError('runtime closing staging shared deadline')


def _restore_runtime(record, binary_body, out):
    fields = {'schema', 'mode', 'elf', 'librariesELF', 'originalPins', 'copyPins', 'directory', 'libraryBytes', 'copyBytes',
              'knownCopyBytes', 'copyCensusComplete', 'unverifiedCopies',
              'librarySearchScope', 'byteCap', 'runtimeBytesCountAsCapture', 'loaderEnvironmentPolicy', 'capabilityQualified'}
    if type(record) is not dict or set(record) != fields or record['schema'] != 1:
        raise ProducerError('guard runtime intent schema')
    if record['mode'] == 'owned-musl':
        originals = record['originalPins']
        if type(originals) is not list or len(originals) != 2:
            raise ProducerError('guard original runtime pin count')
        runtime = _prepare_runtime(binary_body, originals[0]['path'], LOADER_SHA256,
                                   originals[1]['path'], LIBGCC_SHA256)
        if runtime['originalPins'] != originals or record['directory'] != str(out / 'runtime'):
            raise ProducerError('guard original runtime/path drift')
        runtime.update(copyPins=record['copyPins'], directory=record['directory'], copyBytes=record['copyBytes'])
        runtime['bodies'].clear()
    elif record['mode'] == 'direct':
        runtime = _prepare_runtime(binary_body)
    else:
        raise ProducerError('fixed runtime mode required')
    _verify_runtime(runtime)
    if _runtime_record(runtime) != record:
        raise ProducerError('guard runtime record differs from opening provenance')
    return runtime


def _runtime_argv(runtime, binary):
    if runtime['mode'] == 'direct':
        return [binary]
    return [runtime['copyPins'][0]['path'], '--library-path', runtime['directory'], binary]


def _tracer_environment():
    return {name: value for name, value in os.environ.items() if not name.startswith('LD_')}


def _publish_closed(path, report, fence, began, deadline):
    """False provisional -> candidate -> postwrite fences -> separate closure.

    A result is authoritative only with its matching CLOSED receipt AND exit0.
    The separate receipt measures after the final result write. Its own write
    also has a subsequent source/raw/deadline fence. The returned elapsed value
    includes those writes; no self-referential file timestamp is invented.
    """
    closure = path.with_name(path.stem + '.closed.json')
    intended = report.get('complete') is True and report.get('primaryError') is None
    report.update(complete=False, publicationClosed=False, closureRequired=True,
                  closureFile=closure.name, elapsedMonotonicNs=None,
                  elapsedScope='CLOSED receipt measures after result write; returned elapsed includes closure write')
    try:
        save_json(path, report)
        fence()
        if time.monotonic_ns() >= deadline:
            raise TimeoutError('provisional publication exceeded shared deadline')
        report.update(complete=intended, publicationClosed=True)
        if 'byteProducerQualified' in report:
            report['byteProducerQualified'] = intended
        save_json(path, report)
        fence()
        if time.monotonic_ns() >= deadline:
            raise TimeoutError('candidate publication exceeded shared deadline')
        result_pin = read_file(path, 32 << 20)[1]
        closed = dict(schema=1, complete=intended, resultPin=result_pin,
                      resultPublicationElapsedNs=time.monotonic_ns() - began,
                      elapsedScope='after final result.json/guard write; excludes this receipt write',
                      requiresActualExit0=True, acceptance=False)
        save_json(closure, closed)
        fence()
        _verify_pins((result_pin,))
        if time.monotonic_ns() >= deadline:
            raise TimeoutError('closure publication exceeded shared deadline')
        report['closurePin'] = read_file(closure, CONTROL_BYTES)[1]
        fence()
        _verify_pins((result_pin, report['closurePin']))
        if time.monotonic_ns() >= deadline:
            raise TimeoutError('final receipt read exceeded shared deadline')
        report['elapsedMonotonicNs'] = time.monotonic_ns() - began
        return intended
    except BaseException as error:
        _error(report, error, 'publication')
        report.update(state='failed', elapsedMonotonicNs=time.monotonic_ns() - began)
        retained = []
        # Move only this run's exact ordinary candidate/receipt. A failed false
        # republish cannot leave a green candidate at the normal CLOSED path.
        for candidate in (path, closure):
            try:
                if candidate.exists():
                    destination = candidate.with_name('unclosed-' + candidate.name)
                    if destination.exists():
                        raise ProducerError('unclosed evidence already exists; never replace it')
                    os.replace(candidate, destination)
                    retained.append(destination.name)
            except BaseException as secondary:
                _error(report, secondary, 'publication-quarantine')
        report['publicationRetainedUnclosed'] = retained
        try:
            save_json(path, report)
        except BaseException as secondary:
            _error(report, secondary, 'failed-verdict-publication')
        return False


def _guard_inputs(out):
    _linux_required()
    spec = decode(read_file(out / 'intent.json', CONTROL_BYTES)[0])
    fields = {'binary', 'binarySha256', 'python', 'pythonSha256', 'moduleSha256',
              'sourceManifest', 'sourceManifestSha256', 'runtime'}
    if type(spec) is not dict or set(spec) != fields:
        raise ProducerError('guard intent schema')
    if spec['binarySha256'] != BINARY_SHA256 or spec['python'] != str(path_no_links(sys.executable)):
        raise ProducerError('guard intent must use this interpreter and pinned tracer')
    module = path_no_links(__file__)
    pins = []
    for path, expected in ((spec['binary'], BINARY_SHA256), (spec['python'], spec['pythonSha256']),
                           (module, spec['moduleSha256'])):
        body, pin = read_file(path, 32 << 20)
        if pin['sha256'] != expected:
            raise ProducerError('guard executable/source changed')
        pins.append(pin)
        if str(path) == spec['binary']:
            binary_body = body
    runtime = _restore_runtime(spec['runtime'], binary_body, out)
    spec['_runtime'] = runtime
    pins.extend(runtime['originalPins'] + runtime['copyPins'])
    witness = SourceWitness(spec['sourceManifest'], spec['sourceManifestSha256'])
    return spec, module, pins, witness


def _guard(out, profile, seconds, byte_cap, record_cap, record_byte_cap):
    """Fixed subprocess only. Incrementally bound encoded pipe bytes/records.

    This guard runs inside bounded_command's owned process group. It never
    accepts a user command. The outer helper kills/reaps that group on return.
    """
    if profile not in ('candidate', 'legacy'):
        raise ProducerError('fixed POSIX profile required')
    if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
        raise ProducerError('guard seconds bound')
    limits = Limits(seconds, byte_cap, record_cap, record_byte_cap)
    out = path_no_links(out)
    spec, module, input_pins, witness = _guard_inputs(out)
    flags = PROFILE if profile == 'candidate' else LEGACY_PROFILE
    reader, writer = os.pipe()
    prefix = _runtime_argv(spec['runtime'], spec['binary']) if 'runtime' in spec else [spec['binary']]
    argv = [*prefix, *flags, '-o', '/proc/self/fd/' + str(writer),
            spec['python'], '-B', str(module), '--owned-fixture']
    started = time.monotonic_ns()
    deadline_ns = started + seconds * 1000000000
    report = dict(schema=1, profile=profile, argv=argv, complete=False, errors=[],
                  sourceProvenance=witness.record(), primaryError=None, secondaryErrors=[],
                  limits=dict(seconds=seconds, bytes=byte_cap, records=record_cap,
                              recordBytes=record_byte_cap), channels={}, exitCode=None)
    if 'runtime' in spec:
        report['runtime'] = spec['runtime']
    child = None
    streams, files = {}, {}
    budget = CaptureBudget(limits)
    try:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, pass_fds=(writer,), env=_tracer_environment())
        report['tracerPid'] = child.pid
        os.close(writer)
        writer = None
        streams = {reader: 'trace', child.stdout.fileno(): 'fixture', child.stderr.fileno(): 'diagnostic'}
        for name in streams.values():
            files[name] = (out / (profile + '.' + name)).open('xb')
            report['channels'][name] = dict(bytes=0, truncated=False)
        with selectors.DefaultSelector() as selector:
            for fd in streams:
                os.set_blocking(fd, False)
                selector.register(fd, selectors.EVENT_READ)
            deadline = started / 1e9 + seconds
            while selector.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError('owned fixture capture deadline')
                for key, unused in selector.select(min(.02, left)):
                    body = os.read(key.fd, min(65536, max(1, byte_cap - budget.bytes + 1)))
                    if not body:
                        selector.unregister(key.fd)
                        continue
                    name = streams[key.fd]
                    retained, refusal = budget.consume(name, body)
                    files[name].write(retained)
                    report['channels'][name]['bytes'] += len(retained)
                    if refusal:
                        report['channels'][name]['truncated'] = True
                        raise ProducerError(refusal)
            report['exitCode'] = child.wait(timeout=max(.001, deadline - time.monotonic()))
            if report['exitCode'] != 0:
                raise ProducerError('actual tracer/fixture exited ' + str(report['exitCode']))
            if any(budget.pending.values()):
                raise ProducerError('raw channel ends in an unterminated record')
            if report['channels']['diagnostic']['bytes']:
                raise ProducerError('actual tracer diagnostic stderr is nonempty')
            report['complete'] = True
    except BaseException as error:
        _error(report, error, 'capture')
    finally:
        if writer is not None:
            try: os.close(writer)
            except OSError as error: _error(report, error, 'writer-pipe-cleanup')
        try:
            os.close(reader)
        except OSError as error:
            _error(report, error, 'trace-pipe-cleanup')
        if child is not None:
            try:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=.1)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=.1)
                report['exitCode'] = child.returncode
            except (OSError, subprocess.TimeoutExpired) as error:
                _error(report, error, 'direct-tracer-cleanup')
            finally:
                for name, stream in (('stdout', child.stdout), ('stderr', child.stderr)):
                    try: stream.close()
                    except BaseException as error: _error(report, error, 'tracer-' + name + '-close')
        for file in files.values():
            try:
                file.flush()
                os.fsync(file.fileno())
            except OSError as error:
                _error(report, error, 'raw-channel-retention')
            finally:
                try: file.close()
                except BaseException as error: _error(report, error, 'raw-channel-close')
        report.update(encodedBytes=None, knownEncodedBytes=0, retentionAttemptedEncodedBytes=budget.bytes,
                      rawCensusComplete=False, unreadRawChannels=[], records=budget.records,
                      pendingRecordBytes=dict(budget.pending),
                      elapsedMonotonicNs=time.monotonic_ns() - started,
                      cleanupScope='outer bounded_command owned subprocess group',
                      clockQualified=False, acceptance=False, VMContacted=False)
        raw_pins = []
        for name in ('trace', 'fixture', 'diagnostic'):
            try:
                unused, pin = read_file(out / (profile + '.' + name), byte_cap)
                raw_pins.append(pin)
                report['knownEncodedBytes'] += pin['bytes']
            except BaseException as error:
                report['unreadRawChannels'].append(name)
                _error(report, error, name + '-retention-read')
        report['rawCensusComplete'] = len(raw_pins) == 3
        if report['rawCensusComplete']:
            report['encodedBytes'] = report['knownEncodedBytes']
        def final_fence():
            witness.verify()
            _verify_pins(input_pins + raw_pins)
            if '_runtime' in spec:
                _verify_runtime(spec['_runtime'])
            if time.monotonic_ns() >= deadline_ns:
                raise TimeoutError('guard closing shared deadline')
        _publish_closed(out / (profile + '.guard.json'), report, final_fence, started, deadline_ns)
    if report.get('primaryError') is not None:
        print(json.dumps({'primaryError': report['primaryError'], 'secondaryErrors': report['secondaryErrors']})[:CONTROL_BYTES // 2], file=sys.stderr)
    return 0 if report['complete'] and report.get('publicationClosed') is True else 1


def _compare(parsed, raw_receipt):
    witness = decode(raw_receipt)
    if (type(witness) is not dict or witness.get('schema') != 1 or witness.get('fixture') != FIXTURE_NAME
            or witness.get('complete') is not True or witness.get('fds') != list(FDS)
            or type(witness.get('pid')) is not int or witness['pid'] <= 0
            or witness.get('partialIovecObserved') is not True):
        raise ProducerError('actual owned fixture receipt is incomplete/unqualified')
    expected = witness.get('records')
    if type(expected) is not list or not 1 <= len(expected) <= 32 or len(expected) != len(parsed['rows']):
        raise ProducerError('actual fixture/syscall record counts differ')
    fields = ('syscall', 'fd', 'returned', 'errno', 'iovecHex', 'declaredLengths', 'successfulHex')
    for row, wanted in zip(parsed['rows'], expected):
        if (type(wanted) is not dict or set(wanted) != set(fields)
                or type(wanted.get('fd')) is not int or type(wanted.get('returned')) is not int
                or type(wanted.get('iovecHex')) is not list or type(wanted.get('declaredLengths')) is not list
                or any(type(size) is not int for size in wanted['declaredLengths'])
                or not row.get('parsed') or any(row.get(k) != wanted.get(k) for k in fields)):
            raise ProducerError('actual syscall/fixture bytes or ordered return differ at ' + str(row['ordinal']))
    names = {row['syscall'] for row in parsed['rows']}
    if names != set(SYSCALLS):
        raise ProducerError('actual trace did not cover all eight required syscall names')
    if {row['syscall'] for row in parsed['rows'] if row['returned'] > 0 and row['byteComplete']} != set(SYSCALLS):
        raise ProducerError('actual positive full-byte outcome missing for a required syscall')
    if not any(row['returned'] == -1 and row['errno'] == 'EAGAIN' for row in parsed['rows']):
        raise ProducerError('actual EAGAIN error outcome not retained')
    if not any(row['syscall'] == 'writev' and len(row['declaredLengths']) >= 2
               and row['declaredLengths'][0] < row['returned'] < sum(row['declaredLengths'])
               for row in parsed['rows']):
        raise ProducerError('actual returned prefix did not cross an iovec boundary')
    return witness


def _prepare_qualification(binary, expected_sha256, source_manifest, source_manifest_sha256,
                           loader=None, loader_sha256=None, libgcc=None, libgcc_sha256=None):
    _linux_required()
    if expected_sha256 != BINARY_SHA256:
        raise ProducerError('only the existing pinned strace 6.17 artifact is authorized')
    binary = path_no_links(binary)
    binary_body, binary_pin = read_file(binary, 32 << 20)
    if binary_pin['sha256'] != expected_sha256 or not os.access(binary, os.X_OK):
        raise ProducerError('pinned executable strace bytes are required')
    python = path_no_links(sys.executable)
    unused, python_pin = read_file(python, 32 << 20)
    module = path_no_links(__file__)
    unused, module_pin = read_file(module, 1 << 20)
    witness = SourceWitness(source_manifest, source_manifest_sha256)
    runtime = _prepare_runtime(binary_body, loader, loader_sha256, libgcc, libgcc_sha256)
    return dict(binary=binary, python=python, module=module, binaryPin=binary_pin,
                pythonPin=python_pin, modulePin=module_pin, witness=witness, runtime=runtime,
                inputPins=[binary_pin, python_pin, module_pin])


def _read_profile(out, profile, row, report, cap, seconds, limits):
    """All named raw reads are attempted even after launcher/footer failure."""
    raw = {}
    for name, maximum in (('guard', CONTROL_BYTES), ('trace', cap), ('fixture', cap), ('diagnostic', cap)):
        path = out / (profile + ('.guard.json' if name == 'guard' else '.' + name))
        try:
            body, pin = read_file(path, maximum)
            raw[name] = body
            row[name + 'Pin'] = pin
            if name != 'guard':
                report['captureCensus'][profile + '.' + name] = dict(state='read', bytes=len(body), pin=pin)
        except BaseException as error:
            if name != 'guard':
                report['captureCensus'][profile + '.' + name] = dict(state='unread', bytes=None, error=str(error)[:512])
            _error(report, error, profile + '-' + name + '-read')
            _error(row, error, name + '-read')
    parsed = guard = None
    if 'trace' in raw:
        try:
            parsed = parse_capture(raw['trace'], limits=Limits(seconds, cap, limits.records // 2, limits.record_bytes))
            save_json(out / (profile + '.parsed.json'), parsed)
            row['parsedPin'] = read_file(out / (profile + '.parsed.json'), 32 << 20)[1]
        except BaseException as error:
            _error(report, error, profile + '-parse-publication')
            _error(row, error, 'parse-publication')
    if 'guard' in raw:
        try:
            guard = decode(raw['guard'])
            row['guard'] = guard
            if guard.get('primaryError') is not None:
                row['causalCaptureError'] = guard['primaryError']
            closure_path = out / (profile + '.guard.closed.json')
            closure_raw, closure_pin = read_file(closure_path, CONTROL_BYTES)
            closed = decode(closure_raw)
            row['guardClosurePin'] = closure_pin
            if (type(closed) is not dict or closed.get('complete') is not True
                    or closed.get('requiresActualExit0') is not True or closed.get('resultPin') != row['guardPin']
                    or guard.get('publicationClosed') is not True or guard.get('complete') is not True):
                raise ProducerError('actual guard does not have matching CLOSED receipt')
            if not all(name in raw for name in ('trace', 'fixture', 'diagnostic')):
                raise ProducerError('actual raw channel census is incomplete')
            actual_bytes = sum(len(raw[name]) for name in ('trace', 'fixture', 'diagnostic'))
            if (guard.get('encodedBytes') != actual_bytes
                    or any(guard.get('channels', {}).get(name, {}).get('bytes') != len(raw[name])
                           or guard['channels'][name].get('truncated') is not False
                           for name in ('trace', 'fixture', 'diagnostic'))
                    or any(guard.get('pendingRecordBytes', {'unread': 1}).values())
                    or type(closed.get('resultPublicationElapsedNs')) is not int
                    or not 0 <= closed['resultPublicationElapsedNs'] <= seconds * 1000000000
                    or type(row.get('exit')) is not int or row['exit'] != 0
                    or type(guard.get('exitCode')) is not int or guard['exitCode'] != 0
                    or row.get('cleanup', {}).get('stopped') is not True or row.get('artifactError')):
                raise ProducerError('actual guard raw conservation/exit/cleanup/deadline differs')
        except BaseException as error:
            _error(report, error, profile + '-guard-validation')
            _error(row, error, 'guard-validation')
    if row.get('primaryError') is None and parsed is not None and guard is not None:
        try:
            if profile == 'legacy':
                receipt = decode(raw['fixture'])
                if (receipt.get('complete') is not True or receipt.get('fixture') != FIXTURE_NAME
                        or receipt.get('partialIovecObserved') is not True):
                    raise ProducerError('legacy actual fixture incomplete')
                if parsed['complete'] or not parsed['errors'] or b'0x' not in raw['trace']:
                    raise ProducerError('actual legacy pointer profile did not produce the required refusal')
                report['legacyPointerRefusalObserved'] = True
            else:
                _compare(parsed, raw['fixture'])
                if not parsed['complete']:
                    raise ProducerError('candidate parse incomplete')
                report['candidateOptionCapability'] = True
            row['complete'] = True
        except BaseException as error:
            _error(report, error, profile + '-byte-validation')
            _error(row, error, 'byte-validation')


def _census(report):
    values = report['captureCensus']
    report['knownEncodedCaptureBytes'] = sum(row['bytes'] for row in values.values() if row['state'] == 'read')
    report['unreadCaptureChannels'] = [name for name, row in values.items() if row['state'] != 'read']
    report['captureCensusComplete'] = not report['unreadCaptureChannels']
    report['encodedCaptureBytes'] = report['knownEncodedCaptureBytes'] if report['captureCensusComplete'] else None
    report['encodedCaptureScope'] = 'retained raw prefixes only; truncated original size remains unknown'


def qualify(binary, expected_sha256, out, *, limits=None, source_manifest=None, source_manifest_sha256=None,
            loader=None, loader_sha256=None, libgcc=None, libgcc_sha256=None):
    """Fixed local RED/GREEN; every publication and closing fence is bounded."""
    limits = Limits() if limits is None else limits
    if type(limits) is not Limits:
        raise ProducerError('exact limits required')
    started = time.monotonic_ns()
    deadline = started + limits.seconds * 1000000000
    inputs = _prepare_qualification(binary, expected_sha256, source_manifest, source_manifest_sha256,
                                    loader, loader_sha256, libgcc, libgcc_sha256)
    binary, python, module, witness = (inputs[k] for k in ('binary', 'python', 'module', 'witness'))
    runtime = inputs['runtime']
    out = path_no_links(out)
    if (out.is_relative_to(module.parent.parent)
            or any(part.casefold() == 'boredmanager-openwrt' for part in out.parts)):
        raise ProducerError('evidence must be private and outside source/public repository')
    out.mkdir(mode=0o700, exist_ok=False)
    report = dict(schema=2, state='running', complete=False, byteProducerQualified=False,
                  candidateOptionCapability=False, legacyPointerRefusalObserved=False,
                  binary=inputs['binaryPin'], python=inputs['pythonPin'], module=inputs['modulePin'],
                  sourceProvenance=witness.record(), runtime=_runtime_record(runtime),
                  profiles={'candidate': list(PROFILE), 'legacy': list(LEGACY_PROFILE)},
                  limits=dict(seconds=limits.seconds, bytes=limits.bytes, records=limits.records,
                              recordBytes=limits.record_bytes), runs=[], errors=[], primaryError=None, secondaryErrors=[],
                  captureCensus={p + '.' + n: dict(state='not-read', bytes=None)
                                 for p in ('legacy', 'candidate') for n in ('trace', 'fixture', 'diagnostic')},
                  encodedCaptureBytes=None, knownEncodedCaptureBytes=0,
                  clockQualified=False, fdEpochQualified=False, framingQualified=False,
                  censusQualified=False, deliveryQualified=False, liveReady=False,
                  measurementComplete=False, VMContacted=False, acceptance=False)
    try:
        save_json(out / 'result.json', report)
        _stage_runtime(runtime, out, deadline)
        report['runtime'] = _runtime_record(runtime)
        save_json(out / 'intent.json', dict(binary=str(binary), binarySha256=expected_sha256,
                                           python=str(python), pythonSha256=inputs['pythonPin']['sha256'],
                                           moduleSha256=inputs['modulePin']['sha256'],
                                           sourceManifest=witness.manifest['path'], sourceManifestSha256=witness.manifest['sha256'],
                                           runtime=_runtime_record(runtime)))
        save_json(out / 'result.json', report)
        if limits.seconds < 2 or limits.bytes < 2 * (128 << 10) or limits.records < 32:
            raise ProducerError('caps cannot hold the two fixed qualification fixtures')
        for profile in ('legacy', 'candidate'):
            remaining = (deadline - time.monotonic_ns()) / 1e9
            if remaining <= .2:
                _error(report, TimeoutError('aggregate qualification deadline exhausted'), profile + '-prelaunch')
                break
            seconds = min(limits.seconds // 2, max(1, int(remaining)))
            cap = limits.bytes // 2
            row = dict(profile=profile, complete=False, primaryError=None, secondaryErrors=[], errors=[])
            report['runs'].append(row)
            try:
                save_json(out / 'result.json', report)
                bounded_command([str(python), '-B', str(module), '--owned-guard', profile,
                                 str(out), str(seconds), str(cap), str(limits.records // 2),
                                 str(limits.record_bytes)], timeout=min(remaining, seconds + .2),
                                stdout_cap=CONTROL_BYTES, stderr_cap=CONTROL_BYTES, record=row,
                                out_dir=out, label=profile + '-owner',
                                on_record=lambda unused: save_json(out / 'result.json', report))
            except BaseException as error:
                row['executionError'] = type(error).__name__ + ': ' + str(error)[:512]
                _error(row, error, 'execution')
                _error(report, error, profile + '-execution')
            # Do not require a guard footer before reading already-retained raw.
            _read_profile(out, profile, row, report, cap, seconds, limits)
            _census(report)
            if report['knownEncodedCaptureBytes'] > limits.bytes:
                _error(report, ProducerError('shared retained raw byte cap exceeded'), profile + '-census')
        _census(report)
        witness.verify()
        _verify_pins(inputs['inputPins'])
        if time.monotonic_ns() >= deadline:
            raise TimeoutError('qualification final closing deadline')
        report['complete'] = (report['primaryError'] is None and report['captureCensusComplete']
                              and len(report['runs']) == 2 and all(r.get('complete') is True for r in report['runs'])
                              and report['candidateOptionCapability'] and report['legacyPointerRefusalObserved'])
        report['state'] = 'passed' if report['complete'] else 'failed'
    except BaseException as error:
        _error(report, error, 'qualification')
        report['state'] = 'failed'
    finally:
        _census(report)
        report['runtime'] = _runtime_record(runtime)
        def final_fence():
            witness.verify()
            _verify_pins(inputs['inputPins'])
            _verify_runtime(runtime)
            for row in report['runs']:
                for key in ('guardPin', 'guardClosurePin', 'tracePin', 'fixturePin', 'diagnosticPin', 'parsedPin'):
                    if key in row:
                        _verify_pins((row[key],))
            if time.monotonic_ns() >= deadline:
                raise TimeoutError('qualification publication closing deadline')
        _publish_closed(out / 'result.json', report, final_fence, started, deadline)
    return report

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ['--owned-fixture']:
        fixture()
        return 0
    if len(argv) == 7 and argv[0] == '--owned-guard':
        return _guard(argv[2], argv[1], *(int(x) for x in argv[3:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--strace-bin', required=True)
    parser.add_argument('--strace-sha256', required=True)
    parser.add_argument('--source-manifest', required=True, help='this frozen source-hashes.json')
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--loader', help='explicit existing pinned SDK libc.so; all four runtime arguments required')
    parser.add_argument('--loader-sha256')
    parser.add_argument('--libgcc', help='explicit existing pinned SDK libgcc_s.so.1 from the same physical parent')
    parser.add_argument('--libgcc-sha256')
    parser.add_argument('--out', required=True, help='new private owned output directory')
    parser.add_argument('--seconds', type=int, default=MAX_SECONDS)
    parser.add_argument('--max-bytes', type=int, default=MAX_BYTES)
    parser.add_argument('--max-records', type=int, default=MAX_RECORDS)
    parser.add_argument('--max-record-bytes', type=int, default=MAX_RECORD_BYTES)
    args = parser.parse_args(argv)
    try:
        report = qualify(args.strace_bin, args.strace_sha256, args.out,
                         limits=Limits(args.seconds, args.max_bytes, args.max_records, args.max_record_bytes),
                         source_manifest=args.source_manifest, source_manifest_sha256=args.source_manifest_sha256,
                         loader=args.loader, loader_sha256=args.loader_sha256,
                         libgcc=args.libgcc, libgcc_sha256=args.libgcc_sha256)
    except (Exception, KeyboardInterrupt) as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    print(json.dumps({k: report[k] for k in ('state', 'complete', 'byteProducerQualified', 'publicationClosed',
                                            'clockQualified', 'measurementComplete', 'acceptance')}))
    return 0 if report['complete'] and report.get('publicationClosed') is True else 1


if __name__ == '__main__':
    raise SystemExit(main())
