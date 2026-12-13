"""Strict file-only MONITOR input witness; no delivery/owner qualification.

UBUS_MONITOR attributes are a distinct enum from UBUS_ATTR. Exact nested
original attributes are retained. A reconstructed original header is used only
to reuse ubus_wire's typed parser, never described as captured source bytes.
Callers must independently prove read origin, socket epoch, alignment from
birth, raw pins, caps and normal owned closure. No syscall clock is accepted.
"""
from dataclasses import dataclass, fields, is_dataclass
import hashlib
import struct

import ubus_wire as wire


MAX_BYTES = 8 << 20
MAX_RECORDS = 8192
DEFAULT_LIMITS = wire.Limits(max_total_bytes=MAX_BYTES, max_frames=MAX_RECORDS, max_epochs=1)
EVENT_METHODS = (b'ubus.object.add', b'ubus.object.remove', b'network.interface',
                 b'interface.update', b'interface.down')


def _need(ok, why):
    if not ok:
        raise wire.CodecError(why)


def _limits(value):
    result = DEFAULT_LIMITS if value is None else value
    _need(type(result) is wire.Limits and result.max_total_bytes <= MAX_BYTES
          and result.max_frames <= MAX_RECORDS, 'monitor limits exceed existing joint caps')
    return result


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _typed_equal(left, right):
    if type(left) is not type(right):
        return False
    if is_dataclass(left):
        return all(_typed_equal(getattr(left, f.name), getattr(right, f.name)) for f in fields(left))
    if type(left) is dict:
        return left.keys() == right.keys() and all(_typed_equal(left[k], right[k]) for k in left)
    if type(left) in (tuple, list):
        return len(left) == len(right) and all(_typed_equal(a, b) for a, b in zip(left, right))
    return left == right


def _text(raw, label):
    _need(type(raw) is bytes and b'\0' not in raw and len(raw) <= 192,
          label + ' embedded NUL/string cap')
    return wire._utf8(raw)


def _nodes_count(nodes):
    return sum(1 + (_nodes_count(n.value) if n.type_id in (1, 2) else 0) for n in nodes)


@dataclass(frozen=True)
class MonitorEnvelope:
    sequence: int
    client: int
    peer: int
    send: int
    message_sequence: int
    message_type: int
    message: wire.Frame
    original_attributes: bytes
    raw: bytes
    sha256: str
    original_attributes_sha256: str
    reconstructed_message_header: bool = True

    @property
    def data_raw(self):
        matches = tuple(a for a in self.message.attributes if a.id == 7)
        return matches[0].payload if matches else None

    @property
    def data_sha256(self):
        value = self.data_raw
        return _sha(value) if value is not None else None


def decode_monitor(raw, *, limits=None):
    """Decode one complete MONITOR envelope; no resync or origin inference."""
    limits = _limits(limits)
    _need(type(raw) is bytes, 'monitor frame must be exact bytes')
    size = wire._frame_size(raw, limits)
    _need(size is not None and size == len(raw), 'monitor truncated/extra frame bytes')
    version, kind, sequence, outer_peer = struct.unpack_from('!BBHI', raw)
    _need(version == 0 and kind == 11 and outer_peer == 0, 'monitor outer header')
    values = {}
    count = [0]
    for aid, extended, attr, padding in wire._parts(raw[12:], count, limits):
        _need(not extended and aid in range(6), 'unknown/extended monitor attribute')
        _need(aid not in values, 'duplicate monitor attribute')
        body = attr[4:]
        if aid in (0, 1, 3, 4):
            _need(len(body) == 4, 'monitor u32 width')
            values[aid] = int.from_bytes(body, 'big')
        elif aid == 2:
            _need(len(body) == 1 and body[0] in (0, 1), 'monitor send u8 flag')
            values[aid] = body[0]
        else:
            values[aid] = body
    _need(set(values) == set(range(6)), 'missing monitor attribute')
    _need(values[3] <= 65535 and values[4] < len(wire.MESSAGE_TYPES), 'monitor sequence/type range')
    # Nested MONITOR_DATA is the original root's contents, not another root.
    attrs = values[5]
    reconstructed = (struct.pack('!BBHI', 0, values[4], values[3], values[1])
                     + struct.pack('!I', 4 + len(attrs)) + attrs)
    message = wire.decode_frame(reconstructed, limits=limits)
    ids = tuple(a.id for a in message.attributes)
    _need(len(set(ids)) == len(ids), 'duplicate original attribute')
    nested_count = len(ids) + sum(_nodes_count(a.value) for a in message.attributes if a.id in (6, 7))
    _need(count[0] + nested_count <= limits.max_attributes, 'combined monitor attribute count cap')
    return MonitorEnvelope(sequence, values[0], values[1], values[2], values[3], values[4],
                           message, attrs, raw, _sha(raw), _sha(attrs))


def p2_projection(envelope):
    """Exact tested ac4dd19d serializer fields; clock added only by P2 binding."""
    _need(type(envelope) is MonitorEnvelope, 'exact monitor envelope required')
    frame = envelope.message
    attrs = {a.id: a for a in frame.attributes}
    result = dict(kind='frame', sequence=envelope.sequence, bytes=len(envelope.raw) - 8,
                  client=envelope.client, peer=envelope.peer,
                  messageSequence=envelope.message_sequence, type=envelope.message_type,
                  send=envelope.send)
    for aid, name in ((1, 'status'), (3, 'object')):
        if aid in attrs:
            result[name] = attrs[aid].value
    method = attrs[4].value if 4 in attrs else None
    for aid, name in ((4, 'method'), (2, 'objectPath')):
        if aid in attrs:
            result[name] = _text(attrs[aid].value, 'P2 ' + name)
    if 7 not in attrs:
        return result
    result['payloadBytes'] = len(attrs[7].payload)
    if method not in EVENT_METHODS and method != b'status':
        return result
    seen = set()
    for node in attrs[7].value:
        _need(node.name is not None, 'P2 payload field lacks extended name')
        name = wire._utf8(node.name, name=True)
        _need(name not in seen, 'duplicate P2 payload field')
        seen.add(name)
        if method in EVENT_METHODS and name in ('path', 'interface', 'action'):
            _need(node.type_id == 3, 'P2 event string type')
            result[name] = _text(node.value, 'P2 event ' + name)
        elif method in EVENT_METHODS and name == 'up':
            _need(node.type_id == 7, 'P2 event up type')
            result['up'] = node.value != 0
        elif method in EVENT_METHODS and name == 'id':
            _need(node.type_id == 5, 'P2 event id type')
            result['eventObject'] = node.value & 0xffffffff
        elif method == b'status' and name == 'bm_refactor_trace':
            _need(node.type_id == 3, 'P2 control string type')
            if node.value.startswith(b'bm_n1go_'):
                result['control'] = _text(node.value, 'P2 control')
    return result


@dataclass(frozen=True)
class InputOccurrence:
    stream: wire.StreamKey
    ordinal: int
    byte_start: int
    byte_end: int
    sha256: str
    raw: bytes
    frame: object  # MonitorEnvelope or ordinary startup/control wire.Frame.


@dataclass(frozen=True)
class DecodedInput:
    occurrences: tuple
    receipt: dict


class MonitorReassembler:
    """One bounded from-birth read stream; successful bytes supplied by caller.

    The normal_close argument is a declaration, not an owned-child proof.
    Prefix/right censor never grants parse completeness. No parser scans for a
    later header after a malformed or missing prefix.
    """
    def __init__(self, key, *, aligned, limits=None):
        _need(type(key) is wire.StreamKey and key.direction == 'read'
              and type(aligned) is bool, 'exact read stream/alignment required')
        self.key, self.aligned, self.limits = key, aligned, _limits(limits)
        self.buffer = bytearray()
        self.digest = hashlib.sha256()
        self.byte_count = self.consumed = self.monitor_count = self.wraps = 0
        self.last_sequence = None
        self.occurrences = []
        self.error = None
        self.closed = False

    def feed(self, data):
        _need(not self.closed and self.error is None, 'monitor stream closed/tainted')
        completed = []
        try:
            _need(type(data) is bytes and len(data) <= 65536, 'monitor feed exact bytes/64KiB cap')
            _need(self.byte_count + len(data) <= self.limits.max_total_bytes, 'monitor whole byte cap')
            self.byte_count += len(data)
            self.digest.update(data)
            if not self.aligned:
                return ()
            self.buffer.extend(data)
            while True:
                size = wire._frame_size(self.buffer, self.limits)
                if size is None or len(self.buffer) < size:
                    break
                _need(len(self.occurrences) < self.limits.max_frames, 'monitor input frame count cap')
                raw = bytes(self.buffer[:size])
                if raw[1] == 11:
                    _need(bool(self.occurrences), 'monitor lacks initial HELLO')
                    frame = decode_monitor(raw, limits=self.limits)
                    expected = 1 if self.last_sequence is None else (self.last_sequence + 1) % 65536
                    _need(frame.sequence == expected, 'monitor from-birth sequence gap/duplicate')
                    if self.last_sequence is not None:
                        self.wraps += frame.sequence < self.last_sequence
                    self.last_sequence = frame.sequence
                    self.monitor_count += 1
                else:
                    frame = wire.decode_frame(raw, limits=self.limits)
                    if not self.occurrences:
                        _need(frame.type == 0 and frame.seq == 0 and frame.peer > 1
                              and frame.attributes == (), 'initial HELLO shape')
                    else:
                        _need(frame.type in (1, 2), 'unsupported monitor startup/control frame')
                occurrence = InputOccurrence(self.key, len(self.occurrences), self.consumed,
                                             self.consumed + size, _sha(raw), raw, frame)
                self.occurrences.append(occurrence)
                completed.append(occurrence)
                self.consumed += size
                del self.buffer[:size]
            _need(len(self.buffer) <= self.limits.max_frame_bytes, 'monitor pending byte cap')
            return tuple(completed)
        except wire.CodecError as error:
            self.error = str(error)
            raise wire.CodecError(str(error), completed=completed) from error

    def finish(self, *, normal_close):
        _need(not self.closed and type(normal_close) is bool, 'monitor finish reused/nonboolean')
        self.closed = True
        reasons = []
        if not self.aligned:
            reasons.append('prewindow-censored')
        if not normal_close:
            reasons.append('right-censored')
        if not self.occurrences:
            reasons.append('missing-initial-HELLO')
        if self.buffer:
            reasons.append('pending-frame-at-close')
        if self.error is not None:
            reasons.append(self.error)
        receipt = dict(readComplete=not reasons, censored=bool(reasons), reasons=tuple(reasons),
                       successfulBytes=self.byte_count, streamSha256=self.digest.hexdigest(),
                       framesDecoded=len(self.occurrences), monitorFrames=self.monitor_count,
                       controlFrames=len(self.occurrences) - self.monitor_count, wraps=self.wraps,
                       pendingBytes=len(self.buffer), pendingSha256=_sha(bytes(self.buffer)),
                       alignmentDeclaredOnly=True, closureDeclaredOnly=True, ownershipQualified=False,
                       clockQualified=False, selectedAliasesQualified=False, deliveryDrop=None,
                       acceptance=False)
        return DecodedInput(tuple(self.occurrences), receipt)


@dataclass(frozen=True)
class MonitorMatch:
    input_ordinal: int
    p2_ordinal: int
    envelope: MonitorEnvelope
    guest_monotonic_ns: int
    stream: wire.StreamKey
    byte_start: int
    byte_end: int


def match_receipt(match):
    """JSON-safe occurrence provenance; full retained raw remains external."""
    _need(type(match) is MonitorMatch, 'exact monitor match required')
    e, key = match.envelope, match.stream
    return dict(inputOrdinal=match.input_ordinal, p2Ordinal=match.p2_ordinal,
                byteStart=match.byte_start, byteEnd=match.byte_end,
                stream=dict(boot=key.boot, pid=key.pid, startTicks=key.start_ticks,
                            fdTableGeneration=key.fd_table_generation, fd=key.fd,
                            socketInode=key.socket_inode, socketEpoch=key.socket_epoch,
                            direction=key.direction),
                envelopeSha256=e.sha256, originalAttributesSha256=e.original_attributes_sha256,
                originalMessageHeaderReconstructed=True, reconstructedMessageSha256=_sha(e.message.raw),
                fullDataSha256=e.data_sha256, monitorSequence=e.sequence,
                messageSequence=e.message_sequence, client=e.client, peer=e.peer,
                send=e.send, type=e.message_type, guestMonotonicNs=match.guest_monotonic_ns)


def _validate_decoded(decoded):
    _need(type(decoded) is DecodedInput and type(decoded.receipt) is dict
          and type(decoded.occurrences) is tuple and 0 < len(decoded.occurrences) <= MAX_RECORDS,
          'exact bounded decoded input required')
    _need(decoded.receipt.get('readComplete') is True and decoded.receipt.get('censored') is False,
          'monitor input censored/missing')
    first = decoded.occurrences[0]
    _need(type(first) is InputOccurrence, 'exact input occurrence')
    replay = MonitorReassembler(first.stream, aligned=True)
    for occurrence in decoded.occurrences:
        _need(type(occurrence) is InputOccurrence and type(occurrence.raw) is bytes,
              'exact input occurrence/raw bytes')
        for offset in range(0, len(occurrence.raw), 65536):
            replay.feed(occurrence.raw[offset:offset + 65536])
    checked = replay.finish(normal_close=True)
    _need(_typed_equal(checked, decoded), 'decoded input raw/hash/ordinal/receipt drift')


def bind_p2(decoded, p2_raw, window):
    """Exact ordered bijection; P2 JSON is the sole guest-monotonic source.

    This file-only relation grants no live origin, alias or selected delivery
    proof. Import lazily so future finite-assessor wiring creates no cycle.
    """
    import notify_finite_delivery as finite
    _validate_decoded(decoded)
    _need(type(p2_raw) is bytes and len(p2_raw) + decoded.receipt['successfulBytes'] <= MAX_BYTES,
          'monitor/P2 joint byte cap')
    _need(type(window) in (tuple, list) and len(window) == 2
          and all(type(v) is int for v in window) and 0 < window[0] <= window[1], 'guest monotonic window')
    frames = finite.p2(p2_raw, window)
    _need(len(decoded.occurrences) + len(p2_raw.splitlines()) <= MAX_RECORDS, 'monitor/P2 joint record cap')
    monitors = tuple(o for o in decoded.occurrences if type(o.frame) is MonitorEnvelope)
    _need(len(monitors) == len(frames) == decoded.receipt['monitorFrames'], 'monitor/P2 frame count mismatch')
    header = finite.lines(p2_raw, 2048)[0]
    hello = decoded.occurrences[0].frame
    _need(type(hello) is wire.Frame and hello.type == 0 and hello.peer == header['client'],
          'monitor HELLO/P2 client mismatch')
    matches = []
    for index, (occurrence, row) in enumerate(zip(monitors, frames)):
        expected = p2_projection(occurrence.frame)
        actual = {k: v for k, v in row.items() if k != 'guestMonotonicNs'}
        # The tested C emits BOOLs; finite.p2 permits explicit legacy0/1.
        for name in ('send', 'up'):
            if name in actual:
                actual[name] = bool(actual[name])
            if name in expected:
                expected[name] = bool(expected[name])
        _need(actual == expected, 'monitor/P2 exact projection mismatch')
        matches.append(MonitorMatch(occurrence.ordinal, index, occurrence.frame, row['guestMonotonicNs'],
                                    occurrence.stream, occurrence.byte_start, occurrence.byte_end))
    return dict(bijectionComplete=True, matches=tuple(matches),
                matchReceipts=[match_receipt(match) for match in matches], inputReceipt=dict(decoded.receipt),
                clockSource='matched P2 guest CLOCK_MONOTONIC', clockQualified=False,
                ownershipQualified=False, selectedAliasesQualified=False, deliveryDrop=None,
                acceptance=False)


def selected_occurrence(matches, *, client, source_frame, window):
    """Unique full-DATA selected ingress candidate, never a metric verdict.

    Identical repeated ingresses remain ambiguous. The caller still needs
    independently established selected source/writer/alias/order provenance.
    """
    _need(type(matches) in (tuple, list) and len(matches) <= MAX_RECORDS
          and all(type(m) is MonitorMatch for m in matches), 'bounded monitor matches')
    wire._integer(client, 1, 0xffffffff, 'selected source client')
    _need(type(window) in (tuple, list) and len(window) == 2
          and all(type(v) is int for v in window) and 0 < window[0] <= window[1], 'selected guest window')
    _need(type(source_frame) is wire.Frame and source_frame.type == 10, 'selected source NOTIFY')
    _need(_typed_equal(wire.decode_frame(source_frame.raw), source_frame), 'selected source raw/frame drift')
    obj, method, projection, no_reply = source_frame.notification()
    raw_data = source_frame.unique(7).payload
    candidates = []
    for match in matches:
        envelope = match.envelope
        if (envelope.client, envelope.send, envelope.message_type, envelope.message_sequence) != (
                client, 0, 10, source_frame.seq):
            continue
        target, name, data, ignored = envelope.message.notification()
        if ((target, name) == (obj, method) and envelope.data_raw == raw_data and data == projection
                and envelope.message.raw == source_frame.raw):
            candidates.append(match)
    if len(candidates) != 1:
        raise wire.Ambiguous('selected full-DATA occurrence count is ' + str(len(candidates)))
    _need(window[0] <= candidates[0].guest_monotonic_ns <= window[1], 'selected ingress outside window')
    return candidates[0]
