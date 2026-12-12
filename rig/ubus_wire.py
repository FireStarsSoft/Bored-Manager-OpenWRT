"""Bounded file-only ubus decoder; it proves no delivery, clock or census.

Wire rules: pinned ubusmsg.h, libubus-io.c and libubox blob{,msg}.{h,c}.
The supported producer profile requires zero padding and finite doubles.
Unknown/duplicate attributes remain ordered evidence, never a guessed dict.
Limits are parser protections, not an assertion about the installed daemon ABI.
"""

from dataclasses import dataclass, field
import hashlib
import math
import struct
import uuid


MESSAGE_TYPES = ("HELLO", "STATUS", "DATA", "PING", "LOOKUP", "INVOKE",
                 "ADD_OBJECT", "REMOVE_OBJECT", "SUBSCRIBE", "UNSUBSCRIBE",
                 "NOTIFY", "MONITOR")
ATTRIBUTE_NAMES = ("UNSPEC", "STATUS", "OBJPATH", "OBJID", "METHOD", "OBJTYPE",
                   "SIGNATURE", "DATA", "TARGET", "ACTIVE", "NO_REPLY",
                   "SUBSCRIBERS", "USER", "GROUP")
BLOBMSG_TYPES = ("unspec", "array", "table", "string", "int64", "int32",
                 "int16", "bool", "double")


class CodecError(ValueError):
    """Malformed, unsupported or over-budget evidence; never a zero reading."""
    def __init__(self, message, *, completed=()):
        super().__init__(message)
        self.completed = tuple(completed)


class Ambiguous(CodecError):
    """The retained occurrences cannot support a unique interpretation."""


def _integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise CodecError(label + " must be an exact bounded integer")


@dataclass(frozen=True)
class Limits:
    max_frame_bytes: int = 1048576
    max_total_bytes: int = 67108864
    max_frames: int = 32768
    max_epochs: int = 4096
    max_attributes: int = 8192
    max_depth: int = 16

    def __post_init__(self):
        maxima = (1048576, 67108864, 32768, 4096, 8192, 16)
        for name, maximum in zip(self.__dataclass_fields__, maxima):
            _integer(getattr(self, name), 1, maximum, name)
        if self.max_frame_bytes < 12:
            raise CodecError("frame budget cannot hold header and root")


def _limits(value):
    if value is None:
        return Limits()
    if type(value) is not Limits:
        raise CodecError("exact Limits required")
    return value


@dataclass(frozen=True)
class BlobNode:
    type_id: int
    name: bytes | None
    value: object
    raw: bytes
    padding: bytes


@dataclass(frozen=True)
class Projection:
    """Typed callback value. Tables/arrays are tuples, not lossy dicts."""
    kind: str
    value: object
    double_bits: bytes | None = None


@dataclass(frozen=True)
class Attribute:
    id: int
    payload: bytes
    padding: bytes
    value: object


@dataclass(frozen=True)
class Frame:
    version: int
    type: int
    seq: int
    peer: int
    attributes: tuple
    raw: bytes

    def unique(self, attribute_id):
        _integer(attribute_id, 0, 127, "attribute id")
        matches = tuple(a for a in self.attributes if a.id == attribute_id)
        if len(matches) != 1:
            raise Ambiguous("attribute occurrence count is " + str(len(matches)))
        return matches[0]

    def notification(self):
        """Known NOTIFY/INVOKE shape only. NO_REPLY never grants delivery."""
        if self.type not in (5, 10):
            raise CodecError("not a NOTIFY or INVOKE frame")
        ids = [a.id for a in self.attributes]
        if len(ids) != len(set(ids)):
            raise Ambiguous("duplicate outer attributes")
        if any(i not in (3, 4, 7, 9, 10, 12, 13) for i in ids):
            raise CodecError("unsupported notification attribute")
        fields = self.unique(7).value
        payload = _project_fields(fields, table=True)
        no_reply = self.unique(10).value != 0 if 10 in ids else None
        return (self.unique(3).value, self.unique(4).value, payload, no_reply)


def _parts(data, counter, limits):
    """Yield raw attribute slices at exact boundaries. Do not resynchronize."""
    offset = 0
    while offset < len(data):
        if len(data) - offset < 4:
            raise CodecError("trailing attribute header fragment")
        word = struct.unpack_from("!I", data, offset)[0]
        raw_len = word & 0x00ffffff
        padded = (raw_len + 3) & ~3
        if raw_len < 4 or offset + padded > len(data):
            raise CodecError("attribute length exceeds enclosing region")
        counter[0] += 1
        if counter[0] > limits.max_attributes:
            raise CodecError("attribute count budget exceeded")
        raw = data[offset:offset + raw_len]
        padding = data[offset + raw_len:offset + padded]
        if any(padding):
            raise CodecError("nonzero producer padding")
        yield (word >> 24) & 0x7f, bool(word & 0x80000000), raw, padding
        offset += padded


def _string(value):
    if not value or value[-1] != 0:
        raise CodecError("string lacks terminating NUL")
    # Embedded NUL string bytes are retained; projection must be exact UTF-8.
    return value[:-1]


def _blobmsg(data, counter, limits, depth):
    if depth > limits.max_depth:
        raise CodecError("blob nesting budget exceeded")
    result = []
    for kind, extended, raw, padding in _parts(data, counter, limits):
        if kind >= len(BLOBMSG_TYPES):
            raise CodecError("unsupported blobmsg type")
        body = raw[4:]
        name = None
        if extended:
            if len(body) < 2:
                raise CodecError("blobmsg name header fragment")
            namelen = struct.unpack_from("!H", body)[0]
            hdrlen = (2 + namelen + 1 + 3) & ~3
            if hdrlen > len(body) or body[2 + namelen] != 0:
                raise CodecError("blobmsg name exceeds body or lacks NUL")
            name = body[2:2 + namelen]
            if any(body[3 + namelen:hdrlen]):
                raise CodecError("nonzero name padding")
            body = body[hdrlen:]
        if kind in (1, 2):
            value = _blobmsg(body, counter, limits, depth + 1)
        elif kind == 3:
            value = _string(body)
        elif kind in (4, 5, 6, 7):
            width = {4: 8, 5: 4, 6: 2, 7: 1}[kind]
            if len(body) != width:
                raise CodecError("integer width differs from blobmsg type")
            # Ucode casts INT16/32/64 to signed; INT8 is its BOOL alias.
            value = int.from_bytes(body, "big", signed=kind != 7)
        elif kind == 8:
            if len(body) != 8:
                raise CodecError("double width differs from producer profile")
            value = struct.unpack("!d", body)[0]
            if not math.isfinite(value):
                raise CodecError("nonfinite double cannot qualify a JSON join")
        else:
            value = body  # UNSPEC/binary is not silently treated as a table.
        result.append(BlobNode(kind, name, value, raw, padding))
    return tuple(result)


def decode_blobmsg(data, *, limits=None):
    limits = _limits(limits)
    if type(data) is not bytes or len(data) > limits.max_frame_bytes:
        raise CodecError("blobmsg must be bounded bytes")
    return _blobmsg(data, [0], limits, 0)


def _utf8(data, *, name=False):
    if name and (not data or b"\x00" in data):
        raise Ambiguous("empty or embedded-NUL name would lose identity")
    try:
        return data.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise CodecError("UTF-8 callback projection is unqualified") from error


def _project_node(node):
    if node.type_id in (1, 2):
        return _project_fields(node.value, table=node.type_id == 2)
    if node.type_id == 3:
        return Projection("string", _utf8(node.value))
    if node.type_id in (4, 5, 6):
        return Projection("integer", node.value)
    if node.type_id == 7:
        return Projection("boolean", node.value != 0)
    if node.type_id == 8:
        # Python numeric equality collapses -0.0/+0.0; retain exact wire bits.
        return Projection("double", node.value, node.raw[-8:])
    if node.type_id == 0 and node.value == b"":
        return Projection("null", None)
    raise CodecError("binary UNSPEC has no qualified callback projection")


def _project_fields(nodes, *, table):
    if not table:
        return Projection("array", tuple(_project_node(n) for n in nodes))
    pairs = []
    seen = set()
    for node in nodes:
        if node.name is None:
            raise Ambiguous("nonextended field has no qualified table name")
        name = _utf8(node.name, name=True)
        if name in seen:
            raise Ambiguous("duplicate table field " + repr(name))
        seen.add(name)
        pairs.append((name, _project_node(node)))
    return Projection("table", tuple(pairs))


def ucode_projection(data, *, limits=None):
    return _project_fields(decode_blobmsg(data, limits=limits), table=True)


def _frame_size(data, limits):
    if len(data) < 12:
        return None
    version, kind = data[0], data[1]
    if version != 0 or kind >= len(MESSAGE_TYPES):
        raise CodecError("unsupported ubus version or message type")
    root = struct.unpack_from("!I", data, 8)[0]
    if root & 0xff000000:
        raise CodecError("ubus root must be plain id zero")
    size = 8 + (root & 0xffffff)
    if size < 12 or size > limits.max_frame_bytes:
        raise CodecError("root/frame size outside fixed parser budget")
    return size


def decode_frame(data, *, limits=None):
    limits = _limits(limits)
    if type(data) is not bytes:
        raise CodecError("frame must be bytes")
    size = _frame_size(data, limits)
    if size is None or size != len(data):
        raise CodecError("frame is truncated or contains extra bytes")
    version, kind, seq, peer = struct.unpack_from("!BBHI", data)
    attributes = []
    counter = [0]
    for aid, extended, raw, padding in _parts(data[12:], counter, limits):
        if extended:
            raise CodecError("extended outer ubus attribute is unsupported")
        body = raw[4:]
        if aid in (1, 3, 5, 8):
            if len(body) != 4:
                raise CodecError("ubus u32 attribute width")
            value = int.from_bytes(body, "big")
        elif aid in (2, 4, 12, 13):
            value = _string(body)
        elif aid in (9, 10):
            if len(body) != 1:
                raise CodecError("ubus u8 attribute width")
            value = body[0]
        elif aid in (6, 7):
            value = _blobmsg(body, counter, limits, 0)
        elif aid == 11:
            subscribers = []
            for sid, sx, sr, unused in _parts(body, counter, limits):
                if sid != 0 or sx or len(sr) != 8:
                    raise CodecError("unsupported subscriber-list entry")
                subscribers.append(int.from_bytes(sr[4:], "big"))
            value = tuple(subscribers)
        else:
            value = body  # Unknown IDs remain opaque, not an inferred census.
        attributes.append(Attribute(aid, body, padding, value))
    return Frame(version, kind, seq, peer, tuple(attributes), data)


@dataclass(frozen=True)
class StreamKey:
    boot: str
    pid: int
    start_ticks: int
    fd_table_generation: int
    fd: int
    socket_inode: int
    socket_epoch: int
    direction: str

    def __post_init__(self):
        if type(self.boot) is not str:
            raise CodecError("boot must be canonical UUID text")
        try:
            valid_boot = str(uuid.UUID(self.boot)) == self.boot
        except (ValueError, AttributeError):
            valid_boot = False
        if not valid_boot:
            raise CodecError("boot must be canonical UUID text")
        for name in ("pid", "start_ticks", "fd_table_generation", "socket_inode", "socket_epoch"):
            _integer(getattr(self, name), 1, (1 << 64) - 1, name)
        _integer(self.fd, 0, 1048576, "fd")
        if type(self.direction) is not str or self.direction not in ("read", "write"):
            raise CodecError("direction must be read or write")


@dataclass(frozen=True)
class Occurrence:
    stream: StreamKey
    ordinal: int
    byte_start: int
    byte_end: int
    sha256: str
    frame: Frame


@dataclass
class _Stream:
    aligned: bool
    buffer: bytearray = field(default_factory=bytearray)
    digest: object = field(default_factory=hashlib.sha256)
    byte_count: int = 0
    frame_count: int = 0
    consumed: int = 0
    error: str | None = None
    closed: bool = False


class Reassembler:
    """Caller supplies proved epochs and exact successful syscall bytes.

    No strace grammar, process discovery, alias adoption, timestamps or census.
    Censored streams are hashed and counted but never searched for a header.
    """
    def __init__(self, *, limits=None):
        self.limits = _limits(limits)
        self.streams = {}
        self.total_bytes = 0
        self.total_frames = 0

    def open(self, key, *, aligned):
        if type(key) is not StreamKey or type(aligned) is not bool:
            raise CodecError("exact stream key and alignment flag required")
        if key in self.streams or len(self.streams) >= self.limits.max_epochs:
            raise CodecError("duplicate epoch or epoch budget exceeded")
        for old, stream in self.streams.items():
            if stream.closed or (old.boot, old.pid) != (key.boot, key.pid):
                continue
            if old.start_ticks != key.start_ticks:
                raise CodecError("PID generation reuse without explicit closure")
            if old.fd == key.fd:
                if (old.fd_table_generation, old.socket_inode, old.socket_epoch) != (
                        key.fd_table_generation, key.socket_inode, key.socket_epoch):
                    raise CodecError("FD binding generation reuse without explicit closure")
                if old.direction == key.direction:
                    raise CodecError("FD epoch reuse without explicit closure")
        self.streams[key] = _Stream(aligned)

    def _current(self, key):
        if type(key) is not StreamKey or key not in self.streams:
            raise CodecError("unknown stream generation")
        stream = self.streams[key]
        if stream.closed or stream.error:
            raise CodecError("stream closed or tainted")
        return stream

    def feed(self, key, data):
        stream = self._current(key)
        result = []
        try:
            if type(data) is not bytes or len(data) > 65536:
                raise CodecError("feed requires at most 64KiB exact bytes")
            if self.total_bytes + len(data) > self.limits.max_total_bytes:
                raise CodecError("whole successful-byte budget exceeded")
            self.total_bytes += len(data)
            stream.byte_count += len(data)
            stream.digest.update(data)
            if not stream.aligned:
                return ()
            stream.buffer.extend(data)
            while True:
                size = _frame_size(stream.buffer, self.limits)
                if size is None or len(stream.buffer) < size:
                    break
                if self.total_frames >= self.limits.max_frames:
                    raise CodecError("frame count budget exceeded")
                raw = bytes(stream.buffer[:size])
                frame = decode_frame(raw, limits=self.limits)
                result.append(Occurrence(key, stream.frame_count, stream.consumed,
                                         stream.consumed + size,
                                         hashlib.sha256(raw).hexdigest(), frame))
                del stream.buffer[:size]
                stream.frame_count += 1
                self.total_frames += 1
                stream.consumed += size
            if len(stream.buffer) > self.limits.max_frame_bytes:
                raise CodecError("pending frame buffer budget exceeded")
            return tuple(result)
        except CodecError as error:
            stream.error = str(error)
            raise CodecError(str(error), completed=tuple(result) + error.completed) from error

    def feed_iov(self, key, iov, returned):
        stream = self._current(key)
        result = []
        try:
            if type(iov) not in (tuple, list) or len(iov) > 64:
                raise CodecError("bounded iovec list required")
            if any(type(b) is not bytes for b in iov):
                raise CodecError("iovec entries must be exact bytes")
            captured = sum(map(len, iov))
            if captured > self.limits.max_frame_bytes:
                raise CodecError("captured syscall byte budget exceeded")
            _integer(returned, -(1 << 63), (1 << 63) - 1, "syscall return")
            if returned <= 0:
                return ()  # No successful byte delivery; not EOF proof.
            if returned > captured:
                raise CodecError("successful return exceeds captured bytes")
            prefix = b"".join(iov)[:returned]
            for offset in range(0, returned, 65536):
                result.extend(self.feed(key, prefix[offset:offset + 65536]))
            return tuple(result)
        except CodecError as error:
            stream.error = str(error)
            raise CodecError(str(error), completed=tuple(result) + error.completed) from error

    def close(self, key, *, observed_eof):
        if type(key) is not StreamKey or key not in self.streams or type(observed_eof) is not bool:
            raise CodecError("known epoch and exact EOF flag required")
        stream = self.streams[key]
        if stream.closed:
            raise CodecError("epoch already closed")
        reasons = []
        if not stream.aligned:
            reasons.append("prewindow-censored")
        if not observed_eof:
            reasons.append("right-censored")
        if stream.buffer:
            reasons.append("truncated-frame-at-eof" if observed_eof else "pending-frame-at-cut")
        if stream.error:
            reasons.append(stream.error)
        stream.closed = True
        pending = bytes(stream.buffer)
        stream.buffer.clear()
        return {"readComplete": not reasons, "censored": bool(reasons),
                "reasons": tuple(reasons), "successfulBytes": stream.byte_count,
                "streamSha256": stream.digest.hexdigest(),
                "framesDecoded": stream.frame_count,
                "totalFrameCount": stream.frame_count if not reasons else None,
                "pendingBytes": len(pending),
                "pendingSha256": hashlib.sha256(pending).hexdigest(),
                "deliveryComplete": None, "globalRecipientCount": None,
                "loss": None, "backlog": None, "clockQualified": False}


def unique_sequence(records, *, stream, seq, peer, message_type):
    """Exact finite occurrence lookup only; seq16 may legally wrap or repeat."""
    if type(records) not in (tuple, list) or len(records) > 32768 or type(stream) is not StreamKey:
        raise CodecError("bounded occurrence list and exact stream required")
    _integer(seq, 0, 65535, "seq")
    _integer(peer, 0, 0xffffffff, "peer")
    _integer(message_type, 0, 11, "message type")
    if any(type(r) is not Occurrence for r in records):
        raise CodecError("exact occurrences required")
    matches = tuple(r for r in records if r.stream == stream and
                    (r.frame.seq, r.frame.peer, r.frame.type) == (seq, peer, message_type))
    if len(matches) != 1:
        raise Ambiguous("sequence occurrence count is " + str(len(matches)))
    return matches[0]
