"""Offline candidate notify links; declarations never qualify a live oracle.

Replays retained raw bytes only. No command execution, PID discovery, actor,
VM contact, installation, clock conversion or delivery/backlog acceptance.
"""
import argparse
from collections import Counter, defaultdict
from bisect import bisect_left, bisect_right
import hashlib
import json
import pathlib
import re
import os

from host_underlay import decode, path_no_links, read_file
import notify_receiver_trace as receiver
import ubus_wire as wire
import wire_producer as producer

MAX_BYTES = 8 << 20
MAX_RECORDS = 8192
MAX_RECORD_BYTES = 65536
MAX_STREAMS = 32
MAX_LINKS = 8192
MAX_REPORT_BYTES = 8 << 20
ROLES = {'source': 'write', 'broker-ingress': 'read', 'broker-egress': 'write',
         'pppoe-ingress': 'read', 'wanbind-ingress': 'read', 'agentd-ingress': 'read'}
METRICS = ('sourcePublished', 'brokerForwarded', 'sourceToCallbackLatency',
           'globalBacklog', 'deliveryDrop')


class PathError(ValueError):
    pass


def digest(body):
    return hashlib.sha256(body).hexdigest()


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise PathError(label + ' must be an exact bounded integer')


def exact_keys(row, keys, label):
    if type(row) is not dict or set(row) != set(keys):
        raise PathError(label + ' fixed schema differs')


def pinned(path, expected, maximum):
    if type(expected) is not str or re.fullmatch('[a-f0-9]{64}', expected) is None:
        raise PathError('exact SHA256 required')
    if type(path) is not str or not pathlib.Path(path).is_absolute():
        raise PathError('absolute physical input path required')
    body, pin = read_file(path, maximum)
    if pin['sha256'] != expected:
        raise PathError('input SHA256 differs: ' + path)
    return body, pin


def projection_key(value):
    """Typed canonical callback comparison; preserve wire double bits.

    Table order has no callback meaning; duplicate names already refuse in the
    codec. Array order, scalar type and exact double bits remain significant.
    """
    if value.kind == 'table':
        return ('table', tuple(sorted((name, projection_key(child)) for name, child in value.value)))
    if value.kind == 'array':
        return ('array', tuple(projection_key(child) for child in value.value))
    if value.kind == 'double':
        return ('double', value.double_bits)
    return (value.kind, value.value)


def projection_record(value):
    if value.kind == 'table':
        return dict(kind='table', value=[[name, projection_record(child)] for name, child in value.value])
    if value.kind == 'array':
        return dict(kind='array', value=[projection_record(child) for child in value.value])
    if value.kind == 'double':
        return dict(kind='double', value=value.value, bitsHex=value.double_bits.hex())
    return dict(kind=value.kind, value=value.value)


def callback_projection(value):
    import struct
    if value is None:
        return wire.Projection('null', None)
    if type(value) is bool:
        return wire.Projection('boolean', value)
    if type(value) is int:
        integer(value, -(1 << 63), (1 << 63) - 1, 'callback integer')
        return wire.Projection('integer', value)
    if type(value) is float:
        import math
        if not math.isfinite(value):
            raise PathError('nonfinite callback double')
        return wire.Projection('double', value, struct.pack('!d', value))
    if type(value) is str:
        return wire.Projection('string', value)
    if type(value) is list:
        return wire.Projection('array', tuple(callback_projection(v) for v in value))
    if type(value) is dict:
        return wire.Projection('table', tuple((k, callback_projection(v)) for k, v in value.items()))
    raise PathError('callback projection type unsupported')


def empty_report():
    return dict(schema=1, scope='OFFLINE_CANDIDATE_LINKS', complete=False,
        acceptance=False, liveReady=False, measurementComplete=False,
        VMContacted=False, metrics=dict.fromkeys(METRICS),
        unknownMetricReasons=dict(sourcePublished='no independently qualified full source window',
            brokerForwarded='no independently qualified broker census/window/remap',
            sourceToCallbackLatency='raw trace clocks uncalibrated and candidate links unqualified',
            globalBacklog='no qualified queue/drain oracle',
            deliveryDrop='no complete independent source/recipient/drain oracle'),
        missingPrerequisites=['installed protocol correspondence', 'producer lifecycle and FD epoch proof',
            'prewindow frame alignment proof', 'subscription/object mapping census',
            'overlapping complete capture boundaries', 'common clock calibration'],
        streams=[], receivers=[], links=[], errors=[], firstError=None)


def error(report, stage, exception):
    row = dict(stage=stage, error=type(exception).__name__ + ': ' + str(exception)[:1024])
    report['errors'].append(row)
    if report['firstError'] is None:
        report['firstError'] = row.copy()


def source_iov_candidates(records, *, stream):
    """Offline whole-send candidates, never a live source completeness grant.

    Each record is {'taskPid': int, 'raw': bytes}. Task and StreamKey are caller
    declarations checked for consistency only. Exact libubus construction, live
    FD/writer identity and complete capture must be independently qualified.
    """
    report = dict(schema=1, scope='OFFLINE_SOURCE_IOV_CANDIDATES', complete=False,
        acceptance=False, liveReady=False, measurementComplete=False, VMContacted=False,
        sourcePublished=None, deliveryDrop=None, globalBacklog=None,
        sourceComplete=False, fdEpochQualified=False, taskQualified=False,
        sourceCorrespondenceQualified=False, lifecycleQualified=False,
        budgetQualified=False, clockQualified=False, censored=True,
        stream=None, candidates=[], records=[], errors=[], firstError=None,
        primarySource=dict(libubusIoSha256='9ba94835b2f78b9993d8e6e4f5636e4e4f81ab373ac752afd4ad5bca6bb5fe67',
            ubusmsgSha256='23638ca92417eb8bf9a58b88a86a28d0353a5c329d8f76df778810091138adde'),
        missingPrerequisites=['installed writer source/binary correspondence',
            'current FD/socket/process/task identity and exclusive writer proof',
            'complete bounded tracer lifecycle and capture window',
            'independent source cohort and intended recipient joins'])
    try:
        exact_keys(stream, wire.StreamKey.__dataclass_fields__, 'source stream')
        key = wire.StreamKey(**stream)
        integer(key.pid, 1, 4194304, 'source PID')
        if key.direction != 'write':
            raise PathError('source stream must be write direction')
        report['stream'] = stream.copy()
        if type(records) is not list or not records or len(records) > MAX_RECORDS:
            raise PathError('nonempty bounded source record list required')
        total = 0
        for row in records:
            exact_keys(row, ('taskPid', 'raw'), 'source record')
            integer(row['taskPid'], 1, 4194304, 'source task PID')
            if type(row['raw']) is not bytes or not 0 < len(row['raw']) <= MAX_RECORD_BYTES:
                raise PathError('source raw record bytes/cap differs')
            total += len(row['raw'])
            if total > MAX_BYTES:
                raise PathError('shared source byte cap exceeded')
        previous = None
        decrease_generation = 0
        for ordinal, row in enumerate(records, 1):
            observed = dict(ordinal=ordinal, taskPid=row['taskPid'], rawBytes=len(row['raw']),
                rawSha256=digest(row['raw']), candidate=False)
            report['records'].append(observed)
            try:
                if row['taskPid'] != key.pid:
                    raise PathError('source task differs from declared process')
                parsed = producer.parse_record(row['raw'])
                observed.update(syscall=parsed['syscall'], fd=parsed['fd'], returned=parsed['returned'],
                    errno=parsed['errno'], timestampText=parsed['timestampText'],
                    durationText=parsed['durationText'], successfulBytes=parsed['successfulBytes'])
                if parsed['fd'] != key.fd or parsed['syscall'] != 'sendmsg':
                    raise PathError('source FD or exact sendmsg writer differs')
                if parsed['failedCall'] or not parsed['byteComplete']:
                    raise PathError('failed/unread source attempt; publication unknown')
                sizes = parsed['declaredLengths']
                if (len(sizes) != 2 or sizes[0] != 8 or sizes[1] < 4
                        or parsed['returned'] != sum(sizes)):
                    raise PathError('partial or noninitial whole two-IOV send; publication unknown')
                body = bytes.fromhex(parsed['successfulHex'])
                frame = wire.decode_frame(body)
                # Strict decoder requires exactly one root blob, no suffix.
                if len(body) != 8 + sizes[1]:
                    raise PathError('source root blob length differs')
                if previous is not None and frame.seq < previous:
                    decrease_generation += 1
                previous = frame.seq
                candidate = dict(ordinal=ordinal, occurrence=len(report['candidates']) + 1,
                    taskPid=row['taskPid'], fd=key.fd, version=frame.version,
                    messageType=frame.type, sequence=frame.seq, peer=frame.peer,
                    sequenceDecreaseGenerationCandidate=decrease_generation,
                    boundary='exact-writer-whole-two-IOV', boundaryQualified=False,
                    frameBytes=len(body), frameHex=body.hex(), sha256=digest(body),
                    rawSha256=observed['rawSha256'], notification=None)
                if frame.type == 10:
                    obj, method, payload, no_reply = frame.notification()
                    candidate['notification'] = dict(objectId=obj, methodHex=method.hex(),
                        payload=projection_record(payload), noReply=no_reply,
                        noReplyGrantsDelivery=False)
                report['candidates'].append(candidate)
                observed['candidate'] = True
            except (ValueError, TypeError, KeyError) as exc:
                observed['error'] = type(exc).__name__ + ': ' + str(exc)
                error(report, 'source-record-' + str(ordinal), exc)
        report['rawBytes'] = total
    except (ValueError, TypeError, KeyError) as exc:
        error(report, 'source-iov', exc)
    report['complete'] = not report['errors']  # Offline processing only.
    report['candidateCount'] = len(report['candidates'])
    report['candidateReplayCensored'] = bool(report['errors'])
    # Live source completeness is still unread even when every replay succeeds.
    return report


def replay_stream(spec, raw):
    exact_keys(spec, ('id', 'role', 'key', 'aligned', 'raw'), 'stream')
    if type(spec['id']) is not str or re.fullmatch('[a-z][a-z0-9-]{0,63}', spec['id']) is None:
        raise PathError('canonical stream id required')
    if type(spec['role']) is not str or spec['role'] not in ROLES or type(spec['aligned']) is not bool:
        raise PathError('fixed role and declared alignment required')
    exact_keys(spec['key'], wire.StreamKey.__dataclass_fields__, 'stream key')
    key = wire.StreamKey(**spec['key'])
    if key.direction != ROLES[spec['role']]:
        raise PathError('role stream direction differs')
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise PathError('raw capture byte cap')
    lines = raw.splitlines(keepends=True)
    if len(lines) > MAX_RECORDS:
        raise PathError('raw capture record cap')
    assembler = wire.Reassembler(limits=wire.Limits(max_total_bytes=MAX_BYTES,
        max_frames=MAX_RECORDS, max_epochs=MAX_STREAMS))
    assembler.open(key, aligned=spec['aligned'])
    result = dict(id=spec['id'], role=spec['role'], key=spec['key'].copy(),
        metadataScope='caller declarations only; no epoch/alignment/census qualification',
        declaredAligned=spec['aligned'], epochQualified=False, clockQualified=False,
        rawSha256=digest(raw), rawBytes=len(raw), rawRecords=len(lines),
        syscalls=[], frames=[], errors=[])
    spans = []
    starts, ends = [], []
    offset = 0
    tainted = False
    for ordinal, line in enumerate(lines, 1):
        row = dict(ordinal=ordinal, rawSha256=digest(line), rawBytes=len(line))
        try:
            parsed = producer.parse_record(line)
            if parsed['fd'] != key.fd:
                raise PathError('syscall FD differs from declared epoch')
            if (parsed['syscall'] in producer.READS) != (key.direction == 'read'):
                raise PathError('syscall direction differs from role')
            row.update({k: parsed[k] for k in ('syscall', 'fd', 'returned', 'errno',
                'timestampText', 'durationText', 'successfulBytes', 'successfulSha256',
                'byteComplete', 'failedCall')})
            row['clockQualified'] = False
            if not tainted and parsed['returned'] > 0:
                body = bytes.fromhex(parsed['successfulHex'])
                spans.append((offset, offset + len(body), ordinal))
                starts.append(offset); ends.append(offset + len(body))
                offset += len(body)
                completed = ()
                try:
                    completed = assembler.feed(key, body)
                except wire.CodecError as exc:
                    completed = exc.completed
                    raise_after = exc
                else:
                    raise_after = None
                for occurrence in completed:
                    frame = occurrence.frame
                    frame_row = dict(id=spec['id'] + ':' + str(occurrence.ordinal),
                        ordinal=occurrence.ordinal, byteStart=occurrence.byte_start,
                        byteEnd=occurrence.byte_end, sha256=occurrence.sha256,
                        version=frame.version, messageType=frame.type, sequence=frame.seq,
                        peer=frame.peer, syscallOrdinals=[n for a, b, n in spans[
                            bisect_right(ends, occurrence.byte_start):bisect_left(starts, occurrence.byte_end)]],
                        _frame=frame)
                    if frame.type in (5, 10):
                        try:
                            obj, method, payload, no_reply = frame.notification()
                            frame_row['notification'] = dict(objectId=obj, methodHex=method.hex(),
                                payload=projection_record(payload), noReply=no_reply,
                                noReplyGrantsDelivery=False)
                        except wire.CodecError as exc:
                            frame_row['notificationError'] = str(exc)
                    result['frames'].append(frame_row)
                if raise_after is not None:
                    raise raise_after
            row['replayed'] = not tainted
        except (ValueError, TypeError) as exc:
            row['error'] = type(exc).__name__ + ': ' + str(exc)
            result['errors'].append(dict(ordinal=ordinal, error=row['error']))
            tainted = True  # Never search a suffix after missing/invalid bytes.
        result['syscalls'].append(row)
    result['closure'] = assembler.close(key, observed_eof=False)
    if tainted:
        result['closure']['readComplete'] = False
        result['closure']['censored'] = True
        result['closure']['reasons'] += ('raw-replay-tainted',)
    result['rawReplayComplete'] = not tainted
    # An empty retained file is an observation only, never a qualified quiet epoch.
    result['observedFrames'] = len(result['frames'])
    return result


def validated_callbacks(spec, raw, status):
    exact_keys(spec, ('role', 'raw', 'status', 'runId', 'pins', 'generation', 'limits'), 'receiver')
    if spec['role'] not in ('pppoe', 'wanbind') or spec['generation'].get('role') != spec['role']:
        raise PathError('receiver fixed role differs')
    analyzed = receiver.analyze(raw, status, spec['runId'], spec['pins'], spec['generation'], limits=spec['limits'])
    rows = [receiver._json(line.decode('utf-8')) for line in raw.splitlines()]
    callbacks = []
    for row in rows[1:-1]:
        if row['stage'] != 'callback' or row['phase'] != 'enter':
            continue
        payload = row['payload']
        callbacks.append(dict(id=spec['role'] + ':callback:' + str(row['token']),
            token=row['token'], call=row['call'], mono=row['mono'], payload=payload,
            foldLinks=[link for link in analyzed['links'] if link['token'] == row['token']]))
    return dict(role=spec['role'], rawSha256=digest(raw), statusSha256=digest(status),
        generation=spec['generation'], analysis=analyzed, callbacks=callbacks)


def notification(frame):
    obj, method, payload, no_reply = frame.notification()
    return obj, method, projection_key(payload), no_reply


def candidate_links(streams, receivers):
    """Candidate graph only; no timing guess, greedy match or payload dedupe."""
    nodes = [(s, f) for s in streams for f in s['frames']]
    links = []
    def boundary(name, left_role, right_roles, keyfn, left_type, right_type):
        left, right = defaultdict(list), defaultdict(list)
        for stream, frame in nodes:
            side = left if stream['role'] == left_role else right if stream['role'] in right_roles else None
            if side is None or frame['messageType'] != (left_type if side is left else right_type):
                continue
            try:
                join_key = (stream['key']['boot'], keyfn(frame['_frame']))
            except wire.CodecError:
                continue  # Unsupported frames remain retained, never guessed.
            side[join_key].append(frame['id'])
        for join_key, ids in left.items():
            targets = right.get(join_key, [])
            for source_id in ids:
                for target_id in targets:
                    links.append(dict(boundary=name, source=source_id, target=target_id,
                        sourceCandidateCount=len(targets), targetCandidateCount=len(ids),
                        candidateStatus='unique-candidate' if len(ids) == len(targets) == 1 else 'ambiguous',
                        qualified=False))
                    if len(links) > MAX_LINKS:
                        raise PathError('candidate link cap exceeded')
    boundary('source-to-broker-ingress', 'source', {'broker-ingress'}, lambda f: f.raw, 10, 10)
    boundary('broker-remap', 'broker-ingress', {'broker-egress'},
        lambda f: (f.seq, notification(f)[1:3]), 10, 5)
    boundary('broker-egress-to-receiver-ingress', 'broker-egress',
        {'pppoe-ingress', 'wanbind-ingress', 'agentd-ingress'}, lambda f: f.raw, 5, 5)
    for captured in receivers:
        ingress = defaultdict(list)
        callbacks = defaultdict(list)
        for stream, frame in nodes:
            if stream['role'] != captured['role'] + '-ingress' or frame['messageType'] != 5:
                continue
            gen = captured['generation']
            key = stream['key']
            if (key['boot'], key['pid'], str(key['start_ticks'])) != (gen['bootId'], gen['pid'], gen['startTicks']):
                continue
            try:
                obj, method, value, unused = notification(frame['_frame'])
            except wire.CodecError:
                continue
            ingress[(obj, method, value)].append(frame['id'])
        for one in captured['callbacks']:
            payload = one['payload']
            if (type(payload.get('type')) is not str or type(payload.get('data')) is not dict
                    or type(payload.get('info')) is not dict or type(payload['info'].get('object')) is not dict):
                continue
            obj = payload['info']['object'].get('id')
            if type(obj) is not int or not 1 <= obj <= 0xffffffff:
                continue
            callbacks[(obj, payload['type'].encode('utf-8'),
                projection_key(callback_projection(payload['data'])))].append(one['id'])
        for key, ids in ingress.items():
            targets = callbacks.get(key, [])
            for source_id in ids:
                for target_id in targets:
                    links.append(dict(boundary='receiver-ingress-to-callback', source=source_id,
                        target=target_id, sourceCandidateCount=len(targets), targetCandidateCount=len(ids),
                        candidateStatus='unique-candidate' if len(ids) == len(targets) == 1 else 'ambiguous',
                        qualified=False))
                    if len(links) > MAX_LINKS:
                        raise PathError('candidate link cap exceeded')
    return links


def compose(request, load):
    """load(raw-spec, cap) returns pinned bytes; no imported grant is consumed."""
    report = empty_report()
    try:
        exact_keys(request, ('schema', 'streams', 'receivers'), 'request')
        if type(request['schema']) is not int or request['schema'] != 1:
            raise PathError('request schema differs')
        if type(request['streams']) is not list or not 0 <= len(request['streams']) <= MAX_STREAMS:
            raise PathError('stream census cap')
        if type(request['receivers']) is not list or len(request['receivers']) > 2:
            raise PathError('receiver census cap')
        ids, epochs, receiver_roles = set(), set(), set()
        total_bytes = total_records = 0
        for spec in request['streams']:
            exact_keys(spec, ('id', 'role', 'key', 'aligned', 'raw'), 'stream')
            if spec['id'] in ids:
                raise PathError('duplicate stream id')
            ids.add(spec['id'])
            raw = load(spec['raw'], MAX_BYTES)
            row = replay_stream(spec, raw)
            epoch = wire.StreamKey(**spec['key'])
            if epoch in epochs:
                raise PathError('duplicate declared stream epoch')
            # No simultaneous FD rebindings, including opposite directions.
            for old in epochs:
                if (old.boot, old.pid) == (epoch.boot, epoch.pid) and (
                    old.start_ticks != epoch.start_ticks or old.fd == epoch.fd and
                    (old.fd_table_generation, old.socket_inode, old.socket_epoch) !=
                    (epoch.fd_table_generation, epoch.socket_inode, epoch.socket_epoch)):
                    raise PathError('declared PID/FD reuse without lifecycle closure')
            epochs.add(epoch)
            total_bytes += len(raw); total_records += row['rawRecords']
            if total_bytes > MAX_BYTES or total_records > MAX_RECORDS:
                raise PathError('shared raw byte/record cap exceeded')
            report['streams'].append(row)
            for failure in row['errors']:
                error(report, spec['id'] + ':record:' + str(failure['ordinal']), PathError(failure['error']))
        for spec in request['receivers']:
            exact_keys(spec, ('role', 'raw', 'status', 'runId', 'pins', 'generation', 'limits'), 'receiver')
            if spec['role'] in receiver_roles:
                raise PathError('duplicate receiver role')
            receiver_roles.add(spec['role'])
            raw, status = load(spec['raw'], MAX_BYTES), load(spec['status'], 16384)
            total_bytes += len(raw) + len(status); total_records += len(raw.splitlines())
            if total_bytes > MAX_BYTES or total_records > MAX_RECORDS:
                raise PathError('shared raw byte/record cap exceeded')
            report['receivers'].append(validated_callbacks(spec, raw, status))
        if len(report['receivers']) == 2:
            one, two = (r['generation'] for r in report['receivers'])
            if (one['bootId'], one['pid']) == (two['bootId'], two['pid']):
                raise PathError('receiver process generation reused across fixed roles')
        report['links'] = candidate_links(report['streams'], report['receivers'])
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        error(report, 'composition', exc)
    finally:
        for stream in report['streams']:
            for frame in stream['frames']:
                frame.pop('_frame', None)
        report['complete'] = not report['errors']  # Offline replay processing only.
        report['observedFrameCount'] = sum(s['observedFrames'] for s in report['streams'])
        report['observedCallbackCount'] = sum(r['analysis']['callbacks'] for r in report['receivers'])
        involved = Counter(link['boundary'] for link in report['links'])
        report['candidateLinkCounts'] = dict(involved)
    return report


def write_new(path, value):
    body = (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode()
    if len(body) > MAX_REPORT_BYTES:
        raise PathError('report output byte cap exceeded')
    with path.open('xb') as stream:
        stream.write(body); stream.flush(); os.fsync(stream.fileno())
    return body


def run(request_path, expected, out):
    """Fresh file-only publication with opening/closing physical input pins."""
    request_raw, request_pin = pinned(request_path, expected, 1 << 20)
    request = decode(request_raw)
    out = path_no_links(out)
    if out.exists():
        raise PathError('fresh output directory required')
    out.mkdir(mode=0o700)
    out_identity = out.lstat()
    pins = [request_pin]
    named_sources = []
    for module in (receiver, wire, producer):
        named_sources.append(read_file(module.__file__, 1 << 20)[1])
    named_sources.append(read_file(__file__, 1 << 20)[1])
    def load(spec, cap):
        exact_keys(spec, ('path', 'sha256'), 'raw input')
        body, pin = pinned(spec['path'], spec['sha256'], cap)
        pins.append(pin)
        return body
    report = compose(request, load)
    report.update(inputPins=pins, namedSourcePins=named_sources,
        sourceScope='four named modules only; full imported closure requires frozen gate',
        inputsUnchanged=False, namedSourcesUnchanged=False, publicationClosed=False)
    def fence():
        current = out.lstat()
        if (current.st_dev, current.st_ino) != (out_identity.st_dev, out_identity.st_ino):
            raise PathError('output directory identity changed')
        path_no_links(out)
        for pin in pins + named_sources:
            if read_file(pin['path'], MAX_BYTES)[1] != pin:
                raise PathError('closing physical input/source pin changed: ' + pin['path'])
    try:
        fence()
        report['inputsUnchanged'] = report['namedSourcesUnchanged'] = True
    except (ValueError, OSError) as exc:
        error(report, 'closing-inputs', exc)
        report['complete'] = False
    try:
        body = write_new(out / 'result.json', report)
    except PathError as exc:
        # Output expansion is a failed replay publication, never a truncated
        # success. Original raw inputs remain pinned; retain a small refusal.
        error(report, 'result-publication', exc)
        refusal = empty_report()
        refusal.update(firstError=report['firstError'], errors=[report['firstError']],
            processingErrorCount=len(report['errors']), publicationError=str(exc),
            expandedResultRetained=False, inputPins=pins, namedSourcePins=named_sources,
            inputsUnchanged=report['inputsUnchanged'], namedSourcesUnchanged=report['namedSourcesUnchanged'],
            publicationClosed=False, sourceScope=report['sourceScope'])
        report = refusal
        body = write_new(out / 'result.json', report)
    receipt = dict(schema=1, complete=False, resultSha256=digest(body),
        scope='OFFLINE_CANDIDATE_LINKS', acceptance=False, firstError=report['firstError'])
    try:
        fence()
        result_body, result_pin = read_file(out / 'result.json', MAX_REPORT_BYTES)
        if result_body != body:
            raise PathError('result publication changed')
        receipt.update(complete=report['complete'], publicationClosed=True, resultPin=result_pin)
    except (ValueError, OSError) as exc:
        error(report, 'postpublication', exc)
        receipt.update(publicationClosed=False, firstError=report['firstError'],
            errors=report['errors'], resultMustNotBeAdopted=True)
    closed_body = write_new(out / 'result.closed.json', receipt)
    try:
        fence()
        if read_file(out / 'result.closed.json', MAX_REPORT_BYTES)[0] != closed_body:
            raise PathError('closure receipt publication changed')
    except (ValueError, OSError) as exc:
        error(report, 'postreceipt', exc)
        receipt.update(complete=False, publicationClosed=False, firstError=report['firstError'],
            errors=report['errors'], resultMustNotBeAdopted=True)
        # Preserve the earlier receipt rather than rewriting a prior true body.
        # This separate durable failure marker plus nonzero exit forbids adoption.
        write_new(out / 'result.failed.json', receipt)
    return report, receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', required=True)
    parser.add_argument('--request-sha256', required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    try:
        report, closed = run(args.request, args.request_sha256, args.out)
        print(json.dumps(dict(complete=closed['complete'], publicationClosed=closed['publicationClosed'],
            acceptance=False, measurementComplete=False, firstError=closed['firstError'])))
        return 0 if closed['complete'] and closed['publicationClosed'] else 1
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(complete=False, acceptance=False, error=type(exc).__name__ + ': ' + str(exc))))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
