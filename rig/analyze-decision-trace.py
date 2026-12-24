#!/usr/bin/env python3
"""Bounded offline observations from a closed sticky-decision window.

Recorded choices describe cached controller observations, not verified kernel
mapping transitions or proof of causality. Missing observations never mean zero.
"""
import argparse
import collections
import datetime as dt
import json
import math
import os
import pathlib
import re
import time

import decision_session as ds

MAX_REPORT = 8 << 20
MAX_INPUT = 128 << 20
MAX_OUTPUT = 32 << 20
MAX_ROWS = 65536
MAX_TRACES = 128
MAX_CLIENTS = 1000
MAX_COMMANDS = 10000
MAX_SECONDS = 90
FIELDS = ('kind', 'instance', 'mac', 'ip', 'mono', 'wall', 'policyNow',
          'decisionMono', 'selectionMono', 'selectionPhase', 'origin', 'branch',
          'decisionClass', 'prefer', 'avoid', 'selected', 'result', 'reason',
          'refresh', 'boundBefore', 'boundAfter', 'stickyBefore', 'stickyAfter',
          'stickySource', 'stickyEnabled', 'remapEnabled', 'held', 'freeCount',
          'limit', 'facts', 'wans', 'selectedInput', 'grace', 'causeSequence',
          'errorSinceBefore', 'errorSinceAfter', 'rule', 'snapshotIncomplete',
          'stickyCount', 'heldCount', 'ruleSource', 'previousRule', 'resolvedWan',
          'rejectReason', 'ownedRuleObserved', 'removeAttempted', 'removeResult')
KINDS = {'state-loaded', 'bind', 'error-timer', 'kernel-sticky-adopt', 'bound-error-remap',
         'kernel-rule-stray', 'kernel-ownership-loss'}
LOSS = ('dropped', 'snapshotIncomplete', 'oversize', 'writeErrors', 'metadataErrors', 'cleanupErrors')
PROVENANCE = ('inputsUnchanged', 'inputManifestUnchanged', 'sourceUnchanged',
              'sealedApksUnchanged', 'variantUnchanged')


def bounded_json(value, cap=MAX_OUTPUT):
    body = bytearray()
    for piece in json.JSONEncoder(separators=(',', ':'), allow_nan=False).iterencode(value):
        encoded = piece.encode('utf-8')
        if len(body) + len(encoded) + 1 > cap:
            raise ValueError('analysis output exceeds bound')
        body.extend(encoded)
    body.extend(b'\n')
    return bytes(body)


def numeric(value):
    return type(value) in (int, float) and math.isfinite(value)


def plain_path(value):
    path = pathlib.Path(value)
    if '..' in path.parts:
        raise ValueError('path traversal refused')
    return path.absolute()


def structure(value, depth=0, counter=None):
    """Bound selected snapshot structure before copying or serializing it."""
    counter = counter if counter is not None else [0]
    counter[0] += 1
    if depth > 8 or counter[0] > 4096:
        raise ValueError('decision snapshot structure exceeds bound')
    if value is None or type(value) is bool:
        return
    if type(value) in (int, float):
        if not numeric(value):
            raise ValueError('decision numeric field is not finite')
    elif isinstance(value, str):
        if len(value.encode('utf-8')) > 128:
            raise ValueError('decision text exceeds trace bound')
    elif isinstance(value, list):
        if len(value) > 128:
            raise ValueError('decision array exceeds trace bound')
        for one in value:
            structure(one, depth + 1, counter)
    elif isinstance(value, dict):
        if len(value) > 64:
            raise ValueError('decision object exceeds field bound')
        for key, one in value.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError('decision field name unread')
            structure(one, depth + 1, counter)
    else:
        raise ValueError('decision field type unread')


class Inputs:
    def __init__(self):
        self.deadline = time.monotonic() + MAX_SECONDS
        self.bytes = 0
        self.pins = {}

    def check(self):
        if time.monotonic() > self.deadline:
            raise TimeoutError('offline analysis deadline')

    def read(self, path, expected, cap, byte_count=None):
        self.check()
        path = plain_path(path)
        key = str(path)
        if key in self.pins:
            pin = self.pins[key]
            if pin['sha256'] != ds.pin(expected) or pin['bytes'] > cap:
                raise ValueError('conflicting artifact pin')
        read_cap = cap if key in self.pins else min(cap, MAX_INPUT - self.bytes)
        if read_cap < 0:
            raise ValueError('aggregate input byte bound')
        body = ds.read_regular(path, read_cap)
        if ds.sha(body) != ds.pin(expected) or (byte_count is not None and len(body) != byte_count):
            raise ValueError('artifact hash/byte correspondence failed')
        if key not in self.pins:
            if self.bytes + len(body) > MAX_INPUT:
                raise ValueError('aggregate input byte bound')
            self.bytes += len(body)
        pin = dict(path=key, bytes=len(body), sha256=ds.sha(body))
        self.pins[key] = pin
        return body, pin

    def unchanged(self):
        for row in self.pins.values():
            self.check()
            self.read(row['path'], row['sha256'], row['bytes'], row['bytes'])


def sources():
    here = pathlib.Path(__file__).absolute()
    decoder = pathlib.Path(ds.__file__).absolute()
    if decoder != here.with_name('decision_session.py'):
        raise ValueError('decoder imported outside reader source')
    return {name: dict(path=str(path), sha256=ds.sha(ds.read_regular(path, 1 << 20)))
            for name, path in [('reader', here), ('decoder', decoder)]}


def closed_report(value):
    if (not isinstance(value, dict) or type(value.get('schema')) is not int or value['schema'] != 1
            or value.get('case') != 'sticky-decision-window' or value.get('state') != 'closed'
            or value.get('diagnostic') is not True or value.get('acceptance') is not False
            or value.get('coldAccepted') is not False or value.get('target') != 'bm-scale-s500'
            or value.get('ssh') != '127.0.0.1:2222' or type(value.get('complete')) is not bool):
        raise ValueError('closed isolated diagnostic window report required')
    try:
        began = dt.datetime.fromisoformat(value['startedAt'])
        ended = dt.datetime.fromisoformat(value['finishedAt'])
        if began.tzinfo is None or ended.tzinfo is None or ended < began:
            raise ValueError('invalid closed window timestamps')
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError('closed window timestamps unread') from error
    commands = value.get('commands')
    traces = value.get('traceCollections', [])
    if not isinstance(commands, list) or len(commands) > MAX_COMMANDS or not isinstance(traces, list):
        raise ValueError('command/collection inventory malformed or exceeded')
    if (len(traces) > MAX_TRACES or any(not isinstance(attempt, list) for attempt in traces)
            or sum(len(attempt) for attempt in traces) > MAX_TRACES):
        raise ValueError('trace collection bound')
    return traces


def artifact(command, inputs, root, cap):
    if (not isinstance(command, dict) or command.get('state') != 'finished' or command.get('exit') != 0
            or command.get('error') or command.get('artifactError')
            or command.get('cleanup', {}).get('stopped') is not True):
        raise ValueError('raw trace command did not finish cleanly')
    row = command.get('stdout')
    if (not isinstance(row, dict) or row.get('truncated') is not False
            or type(row.get('bytes')) is not int or not 0 <= row['bytes'] <= cap
            or not isinstance(row.get('path'), str)):
        raise ValueError('raw trace artifact pin unread or truncated')
    path = plain_path(row['path'])
    if not path.is_relative_to(root):
        raise ValueError('trace artifact outside window evidence directory')
    return inputs.read(path, row.get('sha256'), cap, row['bytes'])


def trace_bytes(collection, index, commands, inputs, root):
    summary = collection.get('summary')
    if not isinstance(summary, dict):
        raise ValueError('collector did not produce closed raw correspondence summary')
    prefix = f'trace-{index}-'
    candidates = [i for i, row in enumerate(commands) if isinstance(row, dict)
                  and row.get('label') == prefix + 'status-before'
                  and row.get('stdout', {}).get('sha256') == summary.get('statusSha256')]
    if not candidates:
        raise ValueError('linked status artifact missing')
    # A closed generation may be read twice. Exact summary hashes deduplicate it;
    # choose a complete adjacent read sequence, never infer a link by filename.
    failures = []
    for i in candidates:
        try:
            if i < 1 or i + 3 >= len(commands):
                raise ValueError('linked trace read sequence missing')
            expected = ['identity-before', 'status-before', 'records', 'status-after', 'identity-after']
            chunk = commands[i - 1:i + 4]
            if [row.get('label') for row in chunk] != [prefix + name for name in expected]:
                raise ValueError('linked trace read sequence changed')
            if chunk[2].get('stdout', {}).get('sha256') != summary.get('recordsSha256'):
                raise ValueError('linked record artifact missing')
            values = [artifact(row, inputs, root, 8 << 20 if j == 2 else 16384)
                      for j, row in enumerate(chunk)]
            identity_before, status, records, after_status, identity_after = [row[0] for row in values]
            if identity_before != identity_after or status != after_status:
                raise ValueError('trace identity/status changed during collection')
            lines = identity_before.decode('ascii').splitlines()
            if len(lines) != 3 or any(not re.fullmatch(r'[0-9]+:[1-9][0-9]*:0:' + mode, line)
                                     for line, mode in zip(lines, ['700', '600', '600'])):
                raise ValueError('trace file identity unread')
            return status, records, [row[1] for row in values]
        except (Exception, KeyboardInterrupt) as error:
            failures.append(type(error).__name__ + ': ' + str(error)[:512])
    raise ValueError('; '.join(failures[:3]))


def generation(directory):
    if not isinstance(directory, str):
        raise ValueError('trace directory unread')
    hit = re.fullmatch(r'/tmp/bm-rig-decision-([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})-([1-9][0-9]{0,6})-([0-9]{1,20})', directory)
    if not hit:
        raise ValueError('trace generation path malformed')
    boot, pid, start = hit.groups()
    ds.trace_commands(boot, int(pid), start)
    return boot, int(pid), start


def baseline(report, inputs, enabled):
    row = report.get('inputs', {}).get('before')
    result = dict(requested=enabled, reference=row, read=False, assignments=None)
    if not enabled:
        return result, {}
    if not isinstance(row, dict):
        raise ValueError('linked baseline input pin missing')
    raw, pin = inputs.read(row['path'], row['sha256'], MAX_REPORT, row.get('bytes'))
    value = ds.decode(raw)
    assignments = value.get('inventory', {}).get('assignments')
    boot = value.get('snapshot', {}).get('boot', '').strip()
    if boot != report.get('moduleSession', {}).get('pins', {}).get('boot'):
        raise ValueError('baseline guest boot differs from trace window')
    if not isinstance(assignments, list) or not 1 <= len(assignments) <= MAX_CLIENTS:
        raise ValueError('baseline assignments unread or exceeded')
    by_mac = {}
    for one in assignments:
        if (not isinstance(one, dict) or not isinstance(one.get('mac'), str)
                or not re.fullmatch(r'(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}', one['mac'])
                or not isinstance(one.get('ip'), str) or not isinstance(one.get('wan'), str)):
            raise ValueError('baseline assignment identity unread')
        mac = one['mac'].lower()
        if mac in by_mac:
            raise ValueError('baseline MAC identity ambiguous')
        by_mac[mac] = {key: one.get(key) for key in ('mac', 'ip', 'wan', 'table')}
    result.update(reference=pin, read=True, assignments=len(by_mac), guestBootId=boot)
    return result, by_mac


def observations(rows, trace_id):
    timeline, counts, choices = [], {k: collections.Counter() for k in ('kind', 'origin', 'branch', 'decisionClass', 'stickySource')}, []
    by_sequence = {}
    for row in rows:
        if row.get('kind') not in KINDS:
            raise ValueError('decision kind unsupported')
        value = {key: row[key] for key in FIELDS if key in row}
        structure(value)
        if 'wans' in value and (not isinstance(value['wans'], list) or len(value['wans']) > 4):
            raise ValueError('WAN snapshot bound/type')
        value['sequence'] = row['sequence']
        for name, counter in counts.items():
            field = row.get(name)
            if field is not None and not isinstance(field, str):
                raise ValueError('decision classification unread')
            counter[field if field is not None else '<missing>'] += 1
        cause = row.get('causeSequence')
        if cause is not None:
            if type(cause) is not int or cause <= 0 or cause >= row['sequence']:
                raise ValueError('recorded cause sequence malformed')
            previous = by_sequence.get(cause)
            value['recordedCauseLink'] = ('missing' if previous is None else 'matched' if
                previous.get('kind') == 'bound-error-remap' and previous.get('instance') == row.get('instance')
                and previous.get('mac') == row.get('mac') else 'mismatched')
        comparisons = []
        for wan in row.get('wans', []):
            if not isinstance(wan, dict):
                raise ValueError('WAN snapshot unread')
            now, since, grace = row.get('policyNow'), wan.get('errorSince'), row.get('grace')
            elapsed = now - since if numeric(now) and numeric(since) else None
            comparisons.append(dict(wan=wan.get('name'), policyElapsed=elapsed,
                graceComparison='unread' if elapsed is None or not numeric(grace) else
                    'at-or-beyond' if elapsed >= grace else 'below'))
        if comparisons:
            value['policyTimerComparisons'] = comparisons
        position = len(timeline)
        timeline.append(value)
        by_sequence[row['sequence']] = row
        selected = row.get('boundAfter') if row['kind'] == 'bind' else row.get('selected') if row['kind'] == 'kernel-sticky-adopt' else None
        if selected is not None:
            mac, instance = row.get('mac'), row.get('instance')
            if (not isinstance(selected, str) or not selected or not isinstance(instance, str) or not instance
                    or not isinstance(mac, str) or not re.fullmatch(r'(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}', mac)):
                raise ValueError('observed client choice identity unread')
            choices.append(dict(instance=instance, mac=mac.lower(), ip=row.get('ip'), wan=selected,
                mono=row['mono'], wall=row['wall'], trace=trace_id, row=position, sequence=row['sequence']))
    return timeline, {key: dict(counter) for key, counter in counts.items()}, choices


def client_choices(choices, by_mac, traces):
    clients = {}
    for one in sorted(choices, key=lambda row: (row['mono'], row['trace'], row['sequence'])):
        key = (one['instance'], one['mac'])
        if key not in clients:
            if len(clients) >= MAX_CLIENTS:
                raise ValueError('observed client bound exceeded')
            clients[key] = dict(instance=key[0], mac=key[1], observations=0, choices=[], differences=[])
        client = clients[key]
        client['observations'] += 1
        compact = {k: one[k] for k in ('ip', 'wan', 'mono', 'wall', 'trace', 'row', 'sequence')}
        previous = client.get('lastObservation')
        if previous is None:
            base = by_mac.get(one['mac'])
            client['baseline'] = base
            client['firstChoiceDiffersFromBaseline'] = (one['wan'] != base['wan'] if base and one['ip'] == base['ip'] else None)
            client['choices'].append(compact)
        elif previous['wan'] != one['wan']:
            client['differences'].append(dict(before=previous['wan'], after=one['wan'],
                previous=dict(trace=previous['trace'], row=previous['row']), current=dict(trace=one['trace'], row=one['row']),
                betweenGenerations=previous['trace'] != one['trace'], equalMonotonicTimestamp=previous['mono'] == one['mono'],
                captureLoss=any(traces[i]['summary']['complete'] is not True for i in {previous['trace'], one['trace']})))
            client['choices'].append(compact)
        client['lastObservation'] = compact
    return list(clients.values())


def analyze(path, digest, with_baseline=False):
    inputs = Inputs()
    source = sources()
    result = dict(schema=1, case='sticky-decision-analysis', analysisComplete=False,
        diagnostic=True, acceptance=False, coldAccepted=False, vmAccess=False, sources=source,
        limits=dict(reportBytes=MAX_REPORT, inputBytes=MAX_INPUT, outputBytes=MAX_OUTPUT,
                    totalRows=MAX_ROWS, traces=MAX_TRACES, clients=MAX_CLIENTS, maxSeconds=MAX_SECONDS),
        errors=[], traces=[], collections=[], clients=[], observedCounts=None, observedRows=None,
        inputsUnchanged=None, sourceUnchanged=None,
        interpretation='Cached decision observations only; recorded cause links and choice differences do not prove causality, kernel continuity, absence or acceptance.')
    try:
        raw, result['input'] = inputs.read(path, digest, MAX_REPORT)
        report = ds.decode(raw)
        attempts = closed_report(report)
        result['window'] = {key: report.get(key) for key in ('complete', 'traceComplete', 'moduleRestored',
            'originalWorkloadRestored', 'innerComplete', 'error', 'traceError', 'recoveryError', 'cleanupError',
            'lockCleanupError', 'startedAt', 'finishedAt')}
        result['windowProvenance'] = {key: report.get(key) for key in PROVENANCE}
        result['baseline'], by_mac = baseline(report, inputs, with_baseline)
        if not attempts or not any(attempts):
            raise ValueError('trace collections missing; observations unread')
        if report.get('toolHashes', {}).get('decision_session.py') != source['decoder']['sha256']:
            raise ValueError('capture decoder source differs; use the exact pinned decoder source')
        pins = report.get('moduleSession', {}).get('pins', {})
        boot = pins.get('boot')
        variant_pin = report.get('inputs', {}).get('variantProof', {})
        variant_body, _ = inputs.read(variant_pin['path'], variant_pin['sha256'], 16384, variant_pin.get('bytes'))
        variant_report = ds.decode(variant_body)
        if (variant_pin['sha256'] != report.get('variant', {}).get('variantReportSha256')
                or variant_report.get('case') != 'sticky-decision-trace-build'
                or variant_report.get('complete') is not True or variant_report.get('diagnostic') is not True
                or variant_report.get('acceptance') is not False):
            raise ValueError('linked closed diagnostic variant proof differs')
        seen, seen_directories, choices, row_count, processed_rows, retained = {}, {}, [], 0, 0, 0
        for attempt, collections_in_attempt in enumerate(attempts):
            for index, collection in enumerate(collections_in_attempt):
                inputs.check()
                entry = dict(attempt=attempt, index=index, directory=collection.get('directory'),
                    collectorComplete=collection.get('complete'), collectorError=collection.get('error'),
                    stopError=collection.get('stopError'), analyzed=False)
                result['collections'].append(entry)
                try:
                    generation_boot, pid, start = generation(collection.get('directory'))
                    if generation_boot != boot:
                        raise ValueError('trace boot differs from window identity')
                    status, records, artifacts = trace_bytes(collection, index, report['commands'], inputs, pathlib.Path(path).absolute().parent)
                    entry['artifacts'] = artifacts
                    raw_status = ds.decode(status)
                    entry['rawStatus'] = {key: raw_status.get(key) for key in ('state', 'complete', 'generation',
                        'clock', 'policyClock', 'limits', 'beganMono', 'endedMono', 'beganWall', 'endedWall',
                        'attempted', 'stored', 'bytes', *LOSS, 'lastError')}
                    entry['rawStatusValidated'] = False
                    declared = collection['summary']
                    source_pins = declared.get('status', {}).get('pins')
                    variant = report.get('variant', {})
                    if (not isinstance(source_pins, dict) or source_pins.get('base') != variant.get('baseManifestSha256')
                            or source_pins.get('base') is None):
                        raise ValueError('trace source differs from pinned variant')
                    # Patch/template are pinned by the window's linked variant report.
                    if source_pins != dict(base=variant_report.get('baseManifestSha256'),
                                          patch=variant_report.get('patchSha256'), template=variant_report.get('templateSha256')):
                        raise ValueError('trace patch/template provenance differs')
                    verified = ds.trace_summary(status, records, boot, pid, start, source_pins)
                    if verified != declared:
                        raise ValueError('collector summary differs from linked raw evidence')
                    entry['rawStatusValidated'] = True
                    key = (collection['directory'], verified['statusSha256'], verified['recordsSha256'])
                    if key in seen:
                        entry.update(analyzed=True, trace=seen[key], duplicateObservation=True)
                        continue
                    if collection['directory'] in seen_directories:
                        raise ValueError('closed generation has conflicting snapshots')
                    if processed_rows + verified['records'] > MAX_ROWS:
                        raise ValueError('aggregate decision row bound')
                    processed_rows += verified['records']
                    rows = [ds.decode(line) for line in records.splitlines(keepends=True)]
                    trace_id = len(result['traces'])
                    timeline, counts, one_choices = observations(rows, trace_id)
                    trace = dict(directory=collection['directory'], summary=verified,
                                 counts=counts, timeline=timeline)
                    cost = len(bounded_json(trace)) + len(bounded_json(one_choices))
                    if retained + cost > MAX_OUTPUT // 2:
                        raise ValueError('analysis timeline reserve exceeded')
                    retained += cost
                    result['traces'].append(trace)
                    row_count += len(rows)
                    choices.extend(one_choices)
                    seen[key] = trace_id
                    seen_directories[collection['directory']] = key
                    entry.update(analyzed=True, trace=trace_id)
                except (Exception, KeyboardInterrupt) as error:
                    entry['analysisError'] = type(error).__name__ + ': ' + str(error)[:1024]
                    result['errors'].append(f'collection {attempt}/{index}: ' + entry['analysisError'])
        result['clients'] = client_choices(choices, by_mac, result['traces'])
        if result['traces']:
            totals = {key: collections.Counter() for key in ('kind', 'origin', 'branch', 'decisionClass', 'stickySource')}
            for trace in result['traces']:
                for key in totals:
                    totals[key].update(trace['counts'][key])
            result['observedCounts'] = {key: dict(value) for key, value in totals.items()}
        result['observedRows'] = row_count if result['traces'] else None
        result['tracesComplete'] = bool(result['traces']) and all(row['summary']['complete'] is True for row in result['traces'])
        result['analysisComplete'] = not result['errors'] and all(row['analyzed'] for row in result['collections'])
        if not all(value is True for value in result['windowProvenance'].values()):
            result['errors'].append('window provenance missing or changed; observations remain diagnostic')
            result['analysisComplete'] = False
        inputs.unchanged()
        if sources() != source:
            raise ValueError('reader/decoder source changed during analysis')
        result['sourceUnchanged'] = True
        result['inputsUnchanged'] = True
    except (Exception, KeyboardInterrupt) as error:
        result['analysisComplete'] = False
        result['errors'].append(type(error).__name__ + ': ' + str(error)[:1024])
    result['inputBytes'] = inputs.bytes
    result['state'] = 'closed'
    result['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True)
    parser.add_argument('--report-sha256', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--with-baseline', action='store_true', help='read the report-pinned inputs.before inventory')
    args = parser.parse_args(argv)
    try:
        out = plain_path(args.out)
    except ValueError as error:
        parser.error(str(error))
    for parent in out.parents:
        if parent.is_symlink() or getattr(parent.lstat(), 'st_file_attributes', 0) & 0x400:
            parser.error('regular existing output parent required')
    if out.is_relative_to(pathlib.Path(__file__).absolute().parent.parent):
        parser.error('new private output outside public source required')
    result = analyze(args.report, args.report_sha256, args.with_baseline)
    try:
        body = bounded_json(result)
    except ValueError as error:
        result = dict(schema=1, case='sticky-decision-analysis', state='closed', analysisComplete=False,
                      diagnostic=True, acceptance=False, vmAccess=False, errors=[str(error)])
        body = bounded_json(result)
    with out.open('xb') as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    print(json.dumps(dict(analysisComplete=result['analysisComplete'], output=str(out), sha256=ds.sha(body), errors=len(result['errors']))))
    return 0 if result['analysisComplete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
