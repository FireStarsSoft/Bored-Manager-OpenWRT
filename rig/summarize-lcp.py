#!/usr/bin/env python3
"""Offline counts and bounded echo correlation from finished private cold evidence.

RFC1661 sections5.8/6.4: replies copy the identifier, but each endpoint sends
its own negotiated magic: https://www.rfc-editor.org/rfc/rfc1661
"""
import argparse
import collections
import datetime as dt
import hashlib
import json
import math
import os
import pathlib
import re
import stat

from lcp_capture import DEVICES, LCP, LIMIT, MAX_SECONDS, qualified

MAX_ROWS = 64000
PAIR_SECONDS = 60
ERROR_KEYS = ('error', 'recoveryError', 'watchdogError', 'watchdogRecoveryPending',
              'provenanceError', 'logCaptureErrors', 'lcpCaptureErrors')


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def no_links(path):
    path = pathlib.Path(os.path.abspath(path))
    for part in (path, *path.parents):
        if part.is_symlink(): raise ValueError('symlink input/output path refused')
    return path


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_file(path):
    path = no_links(path)
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)), 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > LIMIT:
            raise ValueError('regular evidence file within16MiB required')
        body = stream.read(LIMIT + 1)
        if len(body) > LIMIT or stamp(before) != stamp(os.fstat(stream.fileno())):
            raise ValueError('evidence changed while reading')
    if stamp(before) != stamp(path.lstat()): raise ValueError('evidence identity changed while reading')
    return body, dict(path=str(path), sha256=hashlib.sha256(body).hexdigest(),
                      bytes=len(body), identity=stamp(before))


def decode(body):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    def nonfinite(value): raise ValueError('nonfinite JSON number')
    return json.loads(body.decode('utf-8'), object_pairs_hook=object_pairs, parse_constant=nonfinite)


def record(row, sections):
    common = {'observedAtNs', 'elapsedSeconds', 'device', 'packetType', 'sourceMac', 'targetMac',
              'clientMac', 'section', 'direction', 'sid', 'vlan', 'pppoeCode', 'event'}
    if not isinstance(row, dict) or not common <= row.keys() or row.keys() - common - {'lcpCode', 'identifier', 'magic'}:
        raise ValueError('capture row fields malformed; payload is not accepted')
    if (not integer(row['observedAtNs'], 1, 2**63-1)
            or type(row['elapsedSeconds']) not in (int, float) or not math.isfinite(row['elapsedSeconds'])
            or row['elapsedSeconds'] < 0 or row['device'] not in DEVICES
            or not integer(row['packetType'], 0, 5) or row['section'] not in sections
            or row['direction'] not in ('from-client', 'to-client') or not integer(row['sid'], 0, 65534)
            or not integer(row['pppoeCode'], 0, 255)):
        raise ValueError('capture row identity/time malformed')
    for key in ('sourceMac', 'targetMac', 'clientMac'):
        mac = row[key]
        if not isinstance(mac, str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
            raise ValueError('capture MAC malformed')
        raw = bytes.fromhex(mac.replace(':', ''))
        if raw == bytes(6) or raw[0] & 1: raise ValueError('capture MAC is not unicast')
    own = 'sourceMac' if row['direction'] == 'from-client' else 'targetMac'
    if row['clientMac'] != row[own] or row['sourceMac'] == row['targetMac']:
        raise ValueError('capture direction differs from client MAC')
    vlan = row['vlan']
    if (not isinstance(vlan, dict) or set(vlan) != {'source', 'id', 'tci', 'tpid'}
            or vlan['source'] not in ('inline', 'auxdata') or not integer(vlan['id'], 101, 600)
            or not integer(vlan['tci'], 0, 65535) or vlan['tci'] & 4095 != vlan['id']
            or vlan['tpid'] not in (0x8100, 0x88a8) or row['section'] != 'r5'+str(vlan['id'])):
        raise ValueError('capture VLAN identity malformed')
    event = row['event']
    if event in ('PADS', 'PADT'):
        if (row['pppoeCode'] != (0x65 if event == 'PADS' else 0xa7)
                or row.keys() & {'lcpCode', 'identifier', 'magic'} or (event == 'PADT' and row['sid'] == 0)):
            raise ValueError('discovery header malformed')
    elif event in LCP.values():
        code = row.get('lcpCode')
        if (not integer(code, 0, 255) or LCP.get(code) != event or row['pppoeCode'] != 0
                or not row['sid'] or not integer(row.get('identifier'), 0, 255)
                or (event.startswith('Echo-') and not integer(row.get('magic'), 0, 2**32-1))
                or (not event.startswith('Echo-') and 'magic' in row)):
            raise ValueError('LCP header malformed')
    else: raise ValueError('unknown capture event')
    return row


def empty_echo():
    return dict(requests=0, replies=0, observedPairs=0, unmatchedRequests=0, unmatchedReplies=0,
                ambiguousPairs=0, repeatedRequestIdentifiers=0, repeatedReplyIdentifiers=0,
                duplicateReplyCandidates=0, equalTimePairs=0, senderMagicChanges=0, observedDelaySeconds=None)


def summarize_rows(rows, sections):
    rows = sorted(enumerate(rows), key=lambda pair: (pair[1]['elapsedSeconds'], pair[1]['observedAtNs'], pair[0]))
    groups, generations, history, replies, requests, magic_seen = {}, collections.defaultdict(int), {}, {}, [], {}
    for ordinal, row in rows:
        peer = row['targetMac'] if row['direction'] == 'from-client' else row['sourceMac']
        identity = (row['section'], row['device'], row['vlan']['id'], row['clientMac'], peer, row['sid'])
        if row['event'] in ('PADS', 'PADT', 'Terminate-Request', 'Terminate-Ack'):
            generations[identity] += 1
        key = (*identity, generations[identity])
        group = groups.setdefault(key, dict(section=row['section'], device=row['device'], vlan=row['vlan']['id'],
            clientMac=row['clientMac'], peerMac=peer, sid=row['sid'], observedSegment=key[-1],
            directions={}, echo=empty_echo()))
        direction = group['directions'].setdefault(row['direction'], dict(records=0, eventCounts={},
            firstObservedAtNs=row['observedAtNs'], lastObservedAtNs=row['observedAtNs'],
            firstElapsedSeconds=row['elapsedSeconds'], lastElapsedSeconds=row['elapsedSeconds']))
        direction['records'] += 1
        direction['eventCounts'][row['event']] = direction['eventCounts'].get(row['event'], 0) + 1
        direction['firstObservedAtNs'] = min(direction['firstObservedAtNs'], row['observedAtNs'])
        direction['lastObservedAtNs'] = max(direction['lastObservedAtNs'], row['observedAtNs'])
        direction['lastElapsedSeconds'] = row['elapsedSeconds']
        echo = group['echo']
        if row['event'].startswith('Echo-'):
            values = direction.setdefault('magicValues', [])
            if 'lastMagic' in direction and direction['lastMagic'] != row['magic']:
                echo['senderMagicChanges'] += 1
            seen = magic_seen.setdefault((*key, row['direction']), set())
            if row['magic'] not in seen: values.append(row['magic']); seen.add(row['magic'])
            direction['lastMagic'] = row['magic']
        if row['event'] == 'Echo-Request':
            request_key = (*key, row['direction'], row['identifier'])
            previous = history.setdefault(request_key, dict(all=collections.deque(), active=collections.deque(), seen=0))
            echo['repeatedRequestIdentifiers'] += previous['seen'] > 0; previous['seen'] += 1
            request = dict(at=row['elapsedSeconds'], matched=False, echo=echo)
            previous['all'].append(request); previous['active'].append(request)
            requests.append(request); echo['requests'] += 1
        elif row['event'] == 'Echo-Reply':
            echo['replies'] += 1
            reply_key = (*key, row['direction'], row['identifier'])
            echo['repeatedReplyIdentifiers'] += reply_key in replies; replies[reply_key] = True
            opposite = 'to-client' if row['direction'] == 'from-client' else 'from-client'
            previous = history.get((*key, opposite, row['identifier']), {})
            candidates, available = previous.get('all', collections.deque()), previous.get('active', collections.deque())
            for queue in (candidates, available):
                while queue and row['elapsedSeconds'] - queue[0]['at'] > PAIR_SECONDS: queue.popleft()
            if not available:
                echo['unmatchedReplies'] += 1
                echo['duplicateReplyCandidates'] += bool(candidates)
                continue
            request = available.pop(); request['matched'] = True
            delay = row['elapsedSeconds'] - request['at']
            echo['observedPairs'] += 1; echo['ambiguousPairs'] += len(candidates) > 1
            echo['equalTimePairs'] += delay == 0
            window = echo['observedDelaySeconds']
            echo['observedDelaySeconds'] = dict(min=min(window['min'], delay), max=max(window['max'], delay)) if window else dict(min=delay, max=delay)
    for request in requests:
        if not request['matched']: request['echo']['unmatchedRequests'] += 1
    result = []
    for section in sections:
        sessions = [groups[key] for key in sorted(groups) if key[0] == section]
        result.append(dict(section=section, records=sum(sum(d['records'] for d in group['directions'].values()) for group in sessions),
            echo={name: sum(group['echo'][name] for group in sessions) for name in empty_echo() if name != 'observedDelaySeconds'},
            sessions=sessions))
    return result


def summarize(run):
    run = no_links(run)
    body, report_input = read_file(run/'result.json'); report = decode(body)
    if isinstance(report, dict) and report.get('case') == 'iperf3-throughput':
        return summarize_throughput(run, report, report_input)
    if not isinstance(report, dict) or not isinstance(report.get('finishedAt'), str):
        raise ValueError('finished cold report required')
    try: finished = dt.datetime.fromisoformat(report['finishedAt'])
    except ValueError: raise ValueError('finished cold timestamp malformed')
    if finished.tzinfo is None or type(report.get('complete')) is not bool or report.get('case') != 'cold-boots':
        raise ValueError('finished cold report identity malformed')
    if (report.get('target') != 'bm-scale-s500' or report.get('ssh') != '127.0.0.1:2222'
            or report.get('requestedLoad') != dict(wan=500, lan=1000)):
        raise ValueError('reference scale target/address/500-WAN/1000-client load required')
    mode = report.get('captureMode')
    diagnostic, requested = report.get('diagnostic'), report.get('lcpCaptureRequested')
    if (('diagnostic' in report and diagnostic is not True)
            or ('lcpCaptureRequested' in report and requested is not True)
            or mode is not None and mode not in ['log-only', 'lcp-only']):
        raise ValueError('parent observer mode contradicts diagnostic LCP capture')
    if mode == 'lcp-only' and (diagnostic is not True or requested is not True
            or report.get('peerCaptureRequested') is not False
            or report.get('peerSessionsCaptureRequested') is not False
            or not isinstance(report.get('lcpSelectedSections'), list)):
        raise ValueError('standalone LCP parent provenance missing or contradictory')
    provenance = dict(captureMode=mode, diagnostic=diagnostic, lcpCaptureRequested=requested,
        verified=mode is not None and diagnostic is True and requested is True)
    cycles = report.get('cycles')
    if not isinstance(cycles, list) or not 1 <= len(cycles) <= 3: raise ValueError('one to three cold cycles required')
    inputs, summaries = [report_input], []
    for number, cycle in enumerate(cycles, 1):
        capture = cycle.get('lcpCapture') if isinstance(cycle, dict) else None
        if not isinstance(capture, dict) or type(capture.get('complete')) is not bool:
            raise ValueError('cycle LCP capture metadata required')
        artifact, sections = capture.get('artifact'), capture.get('selectedSections')
        if (capture.get('maxBytes') != LIMIT or not integer(capture.get('maxSeconds'), 1, MAX_SECONDS)
                or not integer(capture.get('records'), 0, MAX_ROWS) or not integer(capture.get('bytes'), 0, LIMIT)
                or not isinstance(sections, list) or not 1 <= len(sections) <= 8
                or any(not isinstance(section, str) or section not in {'r5'+str(v) for v in range(101, 601)} for section in sections)
                or len(set(sections)) != len(sections) or not isinstance(artifact, dict)
                or not integer(capture.get('inventoryWans'), 500, 500)
                or not integer(capture.get('selectedWans'), 1, 8) or capture['selectedWans'] != len(sections)
                or not isinstance(capture.get('interfaceRecords'), dict)
                or not isinstance(capture.get('errors'), list) or any(not isinstance(error, str) for error in capture['errors'])):
            raise ValueError('capture limits/selection/artifact malformed')
        if 'lcpSelectedSections' in report and report['lcpSelectedSections'] != sections:
            raise ValueError('parent/cycle LCP WAN selection differs')
        if mode == 'lcp-only' and any(key in cycle for key in
                ['logCapture', 'bindingBeforeDhcp', 'peerCapture', 'peerSessionsCapture']):
            raise ValueError('standalone LCP cycle contains another observer')
        name = artifact.get('file')
        if (not isinstance(name, str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+', name)
                or name in ('.', '..') or not isinstance(artifact.get('sha256'), str)
                or not re.fullmatch(r'[0-9a-f]{64}', artifact['sha256']) or not integer(artifact.get('bytes'), 0, LIMIT)):
            raise ValueError('capture artifact path/hash malformed')
        raw, evidence = read_file(run/name); inputs.append(evidence)
        if (evidence['sha256'] != artifact['sha256'] or evidence['bytes'] != artifact.get('bytes')
                or evidence['bytes'] != capture['bytes']): raise ValueError('capture artifact hash/bytes differ')
        if raw and not raw.endswith(b'\n'): raise ValueError('truncated JSONL final row')
        lines = raw.splitlines()
        if len(lines) > MAX_ROWS or len(lines) != capture['records']: raise ValueError('capture row budget/count differs')
        rows = [record(decode(line), sections) for line in lines]
        counts = dict(collections.Counter(row['device'] for row in rows))
        if any(not integer(capture['interfaceRecords'].get(device), 0, MAX_ROWS)
               or capture['interfaceRecords'][device] != counts.get(device, 0) for device in DEVICES):
            raise ValueError('capture point counts differ')
        statistics = capture.get('socketStatistics')
        if not isinstance(statistics, dict) or statistics.keys() - set(DEVICES):
            raise ValueError('capture socket statistics malformed')
        for device, value in statistics.items():
            if (not isinstance(value, dict) or not integer(value.get('packets'), 0, 2**32-1)
                    or not integer(value.get('drops'), 0, 2**32-1) or value['packets'] < counts.get(device, 0)):
                raise ValueError('capture socket statistics malformed')
        for key in ('stopped', 'identityUnchanged', 'truncated', 'lossFlagSeen', 'incompleteClose'):
            if key in capture and type(capture[key]) is not bool: raise ValueError('capture state flag malformed')
        if capture['complete'] and not qualified(capture): raise ValueError('capture completion contradicts its limits/errors')
        restrictions = [] if capture['complete'] else ['Incomplete capture: counts and unmatched events describe retained rows only.']
        summaries.append(dict(cycle=number, captureComplete=capture['complete'], restrictions=restrictions,
            endReason=capture.get('endReason'), captureErrors=capture.get('errors'), drops=capture.get('socketStatistics'),
            captureState={key: capture.get(key) for key in ('stopped', 'identityUnchanged', 'truncated', 'lossFlagSeen', 'incompleteClose')},
            records=len(rows), input=dict(file=name, sha256=evidence['sha256'], bytes=evidence['bytes']),
            wans=summarize_rows(rows, sections)))
    for evidence in inputs:
        _, current = read_file(evidence['path'])
        if current != evidence: raise ValueError('evidence changed during analysis')
    return dict(schema=1, acceptance=False, absenceProof=False, diagnosticOnly=True, inputsUnchanged=True,
        captureMode=mode, captureProvenance=provenance,
        target=report['target'], ssh=report['ssh'], requestedLoad=report['requestedLoad'],
        coldComplete=report['complete'], coldRestored=report.get('restored'), coldErrors={key: report[key] for key in ERROR_KEYS if key in report},
        coldFinishedAt=report['finishedAt'], run=str(run), reportSha256=report_input['sha256'],
        limits=dict(maxBytesPerInput=LIMIT, maxRowsPerCapture=MAX_ROWS, maxCycles=3, echoPairWindowSeconds=PAIR_SECONDS),
        limitations=([] if provenance['verified'] else ['Parent observer mode is unknown; no ordinary cold-run provenance is established.'])+
            ['Selected WANs and two host points only; no full500-WAN or packet absence proof.',
            'Observed pairs use same VLAN/client/peer MAC/session/segment and device, opposite direction, identifier, and latest unmatched preceding request within60seconds.',
            'Endpoint magic values are retained headers, not an equality requirement for correlation.',
            'Sender magic changes are reported, not interpreted as proof of a restart; they can make session continuity ambiguous.',
            'Identifier reuse, duplicates and equal-time ordering can be ambiguous; observed pairs are not proof of delivery or processing.',
            'PADS/PADT/termination delimit observed segments; repeated boundary frames can split one session and unobserved restarts cannot be excluded.',
            'Host read timestamps are not kernel ingress times or network RTT; unmatched rows do not prove loss.'], cycles=summaries)


def summarize_throughput(run, report, report_input):
    """Read the actual ordinary-throughput producer; never invent cold cycles."""
    try: finished = dt.datetime.fromisoformat(report['finishedAt'])
    except (KeyError, TypeError, ValueError): raise ValueError('finished throughput timestamp required')
    if (finished.tzinfo is None or type(report.get('complete')) is not bool
            or report.get('target') != 'bm-scale-s500' or report.get('ssh') != '127.0.0.1:2222'
            or report.get('requestedLoad') != dict(wan=500, lan=1000)
            or report.get('diagnostic') is not True or report.get('lcpCaptureRequested') is not True
            or not integer(report.get('lcpCaptureWindowSeconds'), 120, 120)
            or type(report.get('captureLog')) is not bool or type(report.get('captureResources')) is not bool
            or report.get('processesExited') is not True or type(report.get('inputsUnchanged')) is not bool
            or report.get('elapsedClock') != 'CLOCK_MONOTONIC_RAW'
            or any(key in report for key in ('cycles', 'coldComplete', 'captureMode'))):
        raise ValueError('closed reference throughput LCP parent required')
    if (not integer(report.get('measuredClients'), 1, 64) or not integer(report.get('streamsPerClient'), 1, 4)
            or not integer(report.get('seconds'), 10, 60) or not integer(report.get('repeats'), 1, 3)
            or report.get('protocol') not in ('tcp', 'udp')):
        raise ValueError('throughput traffic bounds malformed')
    rate = report.get('offeredMbpsPerStream')
    if (report['protocol'] == 'tcp' and rate is not None and not integer(rate, 1, 100)
            or report['protocol'] == 'udp' and not integer(rate, 1, 20)):
        raise ValueError('throughput pacing metadata malformed')
    sections = report.get('lcpSelectedSections')
    if (not isinstance(sections, list) or not 1 <= len(sections) <= 8
            or any(not isinstance(s, str) or s not in {'r5'+str(v) for v in range(101, 601)} for s in sections)
            or len(set(sections)) != len(sections)):
        raise ValueError('throughput LCP selection malformed')
    rounds = report.get('rounds')
    if not isinstance(rounds, list) or not 1 <= len(rounds) <= report['repeats']:
        raise ValueError('one to three retained throughput rounds required')
    if report['complete'] and (report.get('error') or report.get('cleanupErrors')
            or report.get('resourceCleanupError') or report.get('lcpCaptureErrors') or not report['inputsUnchanged']
            or len(rounds) != report['repeats'] or any(not isinstance(r, dict) or r.get('complete') is not True for r in rounds)):
        raise ValueError('throughput completion contradicts its failures')
    inputs, summaries = [report_input], []
    tools = report.get('toolHashes')
    if not isinstance(tools, dict): raise ValueError('throughput producer source pins required')
    for name in ('throughput-vm.py', 'lcp_capture.py', 'elapsed_clock.py', 'summarize-lcp.py'):
        _, source = read_file(pathlib.Path(__file__).with_name(name)); inputs.append(source)
        if tools.get(name) != source['sha256']: raise ValueError('throughput producer source differs: '+name)
    for number, round_row in enumerate(rounds, 1):
        capture = round_row.get('lcpCapture') if isinstance(round_row, dict) else None
        if (not isinstance(round_row, dict) or type(round_row.get('complete')) is not bool
                or not isinstance(capture, dict) or type(capture.get('complete')) is not bool
                or capture.get('diagnosticOnly') is not True or capture.get('acceptance') is not False
                or not integer(capture.get('maxBytes'), LIMIT, LIMIT) or not integer(capture.get('maxSeconds'), 120, 120)
                or not integer(capture.get('snaplen'), 34, 34) or capture.get('clock') != 'CLOCK_MONOTONIC_RAW'
                or not integer(capture.get('inventoryWans'), 500, 500)
                or not integer(capture.get('selectedWans'), len(sections), len(sections))
                or capture.get('selectedSections') != sections
                or not integer(capture.get('records'), 0, MAX_ROWS) or not integer(capture.get('bytes'), 0, LIMIT)
                or not isinstance(capture.get('errors'), list) or any(not isinstance(x, str) for x in capture['errors'])
                or capture.get('stopped') is not True or capture.get('incompleteClose') is not False):
            raise ValueError('closed bounded throughput capture required')
        for key in ('identityUnchanged', 'truncated', 'lossFlagSeen'):
            if type(capture.get(key)) is not bool: raise ValueError('throughput capture state malformed')
        artifact = capture.get('artifact')
        if (not isinstance(artifact, dict) or set(artifact) != {'file', 'bytes', 'sha256'}
                or artifact.get('file') != 'lcp.jsonl' or not integer(artifact.get('bytes'), 0, LIMIT)
                or not isinstance(artifact.get('sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', artifact['sha256'])):
            raise ValueError('fixed throughput capture artifact required')
        raw, evidence = read_file(run/('round-'+str(number))/'lcp.jsonl'); inputs.append(evidence)
        if (evidence['sha256'] != artifact['sha256'] or evidence['bytes'] != artifact['bytes']
                or evidence['bytes'] != capture['bytes']): raise ValueError('throughput capture artifact hash/bytes differ')
        if raw and not raw.endswith(b'\n'): raise ValueError('truncated throughput JSONL final row')
        lines = raw.splitlines()
        if len(lines) > MAX_ROWS or len(lines) != capture['records']: raise ValueError('throughput capture row budget/count differs')
        rows = [record(decode(line), sections) for line in lines]
        if any(row['elapsedSeconds'] >= 120 for row in rows): raise ValueError('throughput capture row exceeds window')
        counts = collections.Counter(row['device'] for row in rows)
        point_counts, statistics = capture.get('interfaceRecords'), capture.get('socketStatistics')
        if (not isinstance(point_counts, dict) or set(point_counts) != set(DEVICES)
                or any(not integer(point_counts[n], 0, MAX_ROWS) or point_counts[n] != counts[n] for n in DEVICES)
                or not isinstance(statistics, dict) or set(statistics) != set(DEVICES)):
            raise ValueError('throughput capture point counts/statistics malformed')
        for name, value in statistics.items():
            if (not isinstance(value, dict) or set(value) != {'packets', 'drops'}
                    or not integer(value.get('packets'), counts[name], 2**32-1)
                    or not integer(value.get('drops'), 0, 2**32-1)):
                raise ValueError('throughput capture socket statistics malformed')
        if capture['complete'] and not qualified(capture): raise ValueError('throughput capture completion contradicts failures')
        if round_row['complete'] and not capture['complete']: raise ValueError('throughput round claims incomplete capture')
        summaries.append(dict(round=number, throughputRoundComplete=round_row['complete'], captureComplete=capture['complete'],
            endReason=capture.get('endReason'), errors=capture['errors'], socketStatistics=statistics,
            records=len(rows), input=evidence, wans=summarize_rows(rows, sections)))
    for evidence in inputs:
        _, current = read_file(evidence['path'])
        if current != evidence: raise ValueError('throughput input changed during analysis')
    return dict(schema=1, acceptance=False, absenceProof=False, causalityProof=False, diagnosticOnly=True,
        inputsUnchanged=True, producerInputsUnchanged=report['inputsUnchanged'], captureMode='throughput-lcp',
        target=report['target'], ssh=report['ssh'], requestedLoad=report['requestedLoad'],
        throughputComplete=report['complete'], throughputFinishedAt=report['finishedAt'],
        throughputErrors={key: report[key] for key in ('error', 'cleanupErrors', 'resourceCleanupError', 'lcpCaptureErrors') if key in report},
        run=str(run), reportSha256=report_input['sha256'], sourceInputs=inputs[1:5],
        limits=dict(maxBytesPerInput=LIMIT, maxRowsPerCapture=MAX_ROWS, maxRounds=3, maxCaptureSeconds=120, echoPairWindowSeconds=PAIR_SECONDS),
        limitations=['Selected WANs and two host points only; unmatched rows do not prove packet loss or endpoint processing.',
            'Host read timestamps are not kernel ingress times or network RTT; identifiers and endpoint magic can be ambiguous.',
            'Capture starts after current inventory admission; earlier echoes are left-censored and no tail/settling delay is added.',
            'Incomplete captures describe retained rows only; later healthy state cannot replace a failed throughput verdict.'], rounds=summaries)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', required=True); parser.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    output, run = no_links(args.out), no_links(args.run)
    if output.exists() or output.is_relative_to(pathlib.Path(__file__).resolve().parent.parent) or output.is_relative_to(run):
        parser.error('new external output outside the source and input run required')
    try: result = summarize(run)
    except (ValueError, OSError, UnicodeError) as error: parser.error(str(error))
    result['sourceSha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
    body = (json.dumps(result, indent=2, allow_nan=False)+'\n').encode()
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream: stream.write(body)
    if 'rounds' in result:
        print(json.dumps(dict(output=str(output), rounds=len(result['rounds']), acceptance=False)))
    else:
        print(json.dumps(dict(output=str(output), cycles=len(result['cycles']), acceptance=False)))
    return 0


if __name__ == '__main__': raise SystemExit(main())
