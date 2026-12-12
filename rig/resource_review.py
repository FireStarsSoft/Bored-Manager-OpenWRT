"""Explicit bounded odhcpd RSS review policy; strict review remains the default.

Policy values and process identities are supplied by a separately approved,
pinned input outside the source tree. This is an acceptance exception, not a
leak detector or an error bound for Linux RSS accounting.
"""
import copy
import hashlib
import json
import math
import pathlib
import re
import shlex

from measurement_quality import process_identity

MEMORY_FIELDS = ('VmRSS', 'RssAnon', 'RssFile', 'RssShmem', 'VmData', 'VmSize', 'VmHWM')
BOUND_FIELDS = (*MEMORY_FIELDS, 'fdCount')
POLICY_KIND = 'bounded-odhcpd-rss-v1'
CLOCK = 'guest-clock-true-ms'


def clock_command():
    """Use the same unadjusted guest clock as measure.uc, never date/time()."""
    return '/usr/bin/ucode -e ' + shlex.quote(
        'let t = clock(true); printf("%.6f\\n", t[0] * 1000.0 + t[1] / 1000000.0);')


def finite(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def policy_unchanged(selection):
    pin = selection['pin']
    return hashlib.sha256(pathlib.Path(pin['path']).read_bytes()).hexdigest() == pin['sha256']


def _pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError('resource review duplicate policy key')
        value[key] = item
    return value


def validate_policy(policy):
    if (type(policy) is not dict or set(policy) != {'kind', 'process', 'slackKiB', 'identity', 'upperBounds'}
            or policy['kind'] != POLICY_KIND or policy['process'] != 'odhcpd'
            or type(policy['slackKiB']) is not int or policy['slackKiB'] != 4):
        raise ValueError('resource review requires explicit bounded odhcpd 4KiB policy')
    identity = policy['identity']
    if (type(identity) is not dict or set(identity) != {'guestBootId', 'pid', 'startTime', 'exeSha256'}
            or not isinstance(identity['guestBootId'], str)
            or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', identity['guestBootId'])
            or any(type(identity[key]) is not int or identity[key] <= 0 for key in ('pid', 'startTime'))
            or not isinstance(identity['exeSha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', identity['exeSha256'])):
        raise ValueError('resource review process identity incomplete')
    bounds = policy['upperBounds']
    if (type(bounds) is not dict or set(bounds) != set(BOUND_FIELDS)
            or any(type(bounds[key]) is not int or bounds[key] < 0 for key in BOUND_FIELDS)
            or any(bounds[key] == 0 for key in ('VmRSS', 'VmSize', 'VmHWM', 'fdCount'))
            or bounds['VmRSS'] > bounds['VmHWM']):
        raise ValueError('resource review finite memory/FD upper bounds required')
    return copy.deepcopy(policy)


def load_policy(filename, wanted, mode):
    if mode != 'normal-operation':
        raise ValueError('resource review policy requires normal-operation')
    file = pathlib.Path(filename)
    if file.resolve().is_relative_to(pathlib.Path(__file__).resolve().parent.parent):
        raise ValueError('resource review policy must be outside the source tree')
    body = file.read_bytes()
    if len(body) > 16384 or not isinstance(wanted, str) or hashlib.sha256(body).hexdigest() != wanted:
        raise ValueError('resource review policy hash/size differs')
    policy = validate_policy(json.loads(body, object_pairs_hook=_pairs))
    return dict(policy=policy, pin=dict(path=str(file.resolve()), sha256=wanted))


def capture_identity(vm, selection, label):
    """Read executable/epoch bookends without reading target memory or signalling."""
    if not policy_unchanged(selection):
        raise ValueError('resource review policy changed')
    expected = selection['policy']['identity']
    pid = expected['pid']
    prefix = '/proc/' + str(pid)
    # Deliberately require one PID: measure.uc's window-start census (38-49)
    # and endurance.py's census comparison (59-62) reject extra odhcpd too.
    # Bookends add two identity/census check points to each window.
    command = ('set -eu; test "$(pidof odhcpd)" = ' + str(pid)
        + '; cat /proc/sys/kernel/random/boot_id; cat ' + prefix + '/stat; sha256sum '
        + prefix + '/exe; ' + clock_command())
    lines = vm.read(label, command).decode().splitlines()
    if len(lines) != 4:
        raise ValueError('resource review executable identity unread')
    stat = lines[1]
    try:
        actual_pid = int(stat.split(' ', 1)[0])
        start = process_identity(dict(path=prefix, stat=stat))[1]
        digest, executable = lines[2].split()
        at = float(lines[3])
    except (ValueError, IndexError) as error:
        raise ValueError('resource review executable identity unread') from error
    identity = dict(guestBootId=lines[0], pid=actual_pid, startTime=start, exeSha256=digest)
    if identity != expected or executable != prefix + '/exe' or not finite(at):
        raise ValueError('resource review executable identity changed')
    return dict(identity=identity, monotonicMs=at, clock=CLOCK)


def capture_footprint(vm, selection, label):
    """One fresh process observation, using the same window validator."""
    proof = dict(before=capture_identity(vm, selection, label + '-before'))
    sample = json.loads(vm.read(label + '-footprint', footprint_command(selection['policy']['identity']['pid'])),
        object_pairs_hook=_pairs)
    proof['after'] = capture_identity(vm, selection, label + '-after')
    raw = dict(guestBootId=selection['policy']['identity']['guestBootId'], samples=[sample])
    checked = check_window(selection, raw, proof)
    if checked['verified'] is not True:
        raise ValueError(checked['error'])
    if checked.get('synthetic') is True:
        raise ValueError('synthetic footprint cannot qualify a live postflight')
    return dict(bookends=proof, sample=sample, check=checked)


def footprint_command(pid):
    if type(pid) is not int or pid<=0:
        raise ValueError('positive process PID required')
    prefix = '/proc/' + str(pid)
    code = ('import { readfile, lsdir } from "fs"; let p = ' + json.dumps(prefix)
        + '; let fd = lsdir(p + "/fd"); let stat = readfile(p + "/stat");'
        + ' let status = readfile(p + "/status"); let t = clock(true);'
        + ' printf("%J\\n", { resourceMonotonicMs: t[0] * 1000.0 + t[1] / 1000000.0,'
        + ' platformProcesses: { odhcpd: [{ path: p, stat: stat, status: status,'
        + ' fdCount: type(fd) == "array" ? length(fd) : null }] } });')
    return '/usr/bin/ucode -e ' + shlex.quote(code)


def validate_window(policy, raw, proof):
    """Every row must be readable, same-epoch and within every approved cap."""
    expected = policy['identity']
    if (type(proof) is not dict or set(proof) not in ({'before', 'after'}, {'before', 'after', 'synthetic'})
            or 'synthetic' in proof and type(proof['synthetic']) is not bool):
        raise ValueError('resource review executable bookends missing')
    for key in ('before', 'after'):
        row = proof[key]
        if (type(row) is not dict or set(row) != {'identity', 'monotonicMs', 'clock'} or row['identity'] != expected
                or row['clock'] != CLOCK or not finite(row['monotonicMs'])):
            raise ValueError('resource review executable bookend changed/unread')
    if proof['before']['monotonicMs'] > proof['after']['monotonicMs']:
        raise ValueError('resource review executable bookends reversed')
    if (type(raw) is not dict or raw.get('guestBootId') != expected['guestBootId']
            or type(raw.get('samples')) is not list or not raw['samples']):
        raise ValueError('resource review guest boot/samples changed/unread')
    maxima = dict.fromkeys(BOUND_FIELDS, 0)
    previous = proof['before']['monotonicMs']
    for sample in raw['samples']:
        if type(sample) is not dict or type(sample.get('platformProcesses')) is not dict:
            raise ValueError('resource review sample/process scope unread')
        at = sample.get('resourceMonotonicMs')
        if (not finite(at) or not previous <= at <= proof['after']['monotonicMs']):
            raise ValueError('resource review sample outside executable bookends')
        previous = at
        processes = sample.get('platformProcesses', {}).get('odhcpd')
        if not isinstance(processes, list) or len(processes) != 1:
            raise ValueError('resource review expected one odhcpd process')
        process = processes[0]
        if (type(process) is not dict or not isinstance(process.get('stat'), str)
                or process['stat'].split(' ', 1)[0] != str(expected['pid'])
                or process_identity(process) != ('/proc/' + str(expected['pid']), expected['startTime'])):
            raise ValueError('resource review process epoch changed')
        status = process.get('status')
        if not isinstance(status, str):
            raise ValueError('resource review footprint unread')
        values = {}
        for name in MEMORY_FIELDS:
            matches = re.findall(r'^' + name + r':\s*(\d+)\s+kB\s*$', status, re.M)
            if len(matches) != 1 or len(re.findall(r'^' + name + ':', status, re.M)) != 1:
                raise ValueError('resource review footprint unread/duplicate: ' + name)
            values[name] = int(matches[0])
        values['fdCount'] = process.get('fdCount')
        for name, value in values.items():
            if type(value) is not int or not 0 <= value <= policy['upperBounds'][name]:
                raise ValueError('resource review upper bound exceeded/unread: ' + name)
            maxima[name] = max(maxima[name], value)
        if values['VmRSS'] != sum(values[name] for name in ('RssAnon', 'RssFile', 'RssShmem')):
            raise ValueError('resource review RSS components disagree')
    return dict(samples=len(raw['samples']), maxima=maxima)


def evaluate(metrics, policy=None, *, failures=(), verified_windows=0, history=(), synthetic=False):
    """One resource predicate for live stopping, shadow checks and assessors.

    Strict metrics are read, never rewritten. Unknown trends before six windows
    do not abort, but cannot qualify a completed run. Policy acceptance also
    requires a readable, pinned identity/footprint proof for every window.
    Historical metrics-only replay may inspect earlyAbort, but has no proof
    credit and cannot produce resourceAccepted=True.
    """
    failures = list(failures)
    if policy is not None:
        validate_policy(policy)
    trends = metrics.get('trends') or {}
    windows = metrics.get('windows')
    unresolved = []
    exceptions = []
    abort = metrics.get('resourceGrowthReviewRequired') is not False if policy is None else False
    abort = abort or any(row.get('earlyAbort') is True for row in history)
    if policy is not None and metrics.get('resourceGrowthReviewRequired') is not any(
            isinstance(row, dict) and row.get('reviewRequired') is True for row in trends.values()):
        failures.append('resource growth flag/trends disagree')
    for name, trend in trends.items():
        flag = trend.get('reviewRequired') if isinstance(trend, dict) else None
        if flag is False:
            continue
        if policy is not None and name == 'rssKiB:odhcpd' and flag is True:
            start, finish = trend.get('firstQuarterP95Max'), trend.get('lastQuarterMedian')
            if finite(start) and finite(finish) and 0 < finish - start <= policy['slackKiB']:
                exceptions.append(name)
                continue
        unresolved.append(name)
        if flag is True:
            abort = True
        elif type(windows) is int and windows >= 6:
            failures.append('resource trend unread: ' + name)
    if not trends:
        unresolved.append('resource trends missing')
        if type(windows) is int and windows >= 6:
            failures.append('resource trends missing')
    if policy is not None and 'rssKiB:odhcpd' not in trends:
        unresolved.append('rssKiB:odhcpd missing')
        if type(windows) is int and windows >= 6:
            failures.append('odhcpd resource trend missing')
    proof_complete = policy is None or (type(windows) is int and windows > 0
        and type(verified_windows) is int and verified_windows == windows)
    if type(synthetic) is not bool:
        raise ValueError('resource synthetic marker must be boolean')
    accepted = (not synthetic and bool(trends) and not unresolved and not failures and proof_complete
        and type(windows) is int and windows >= 6)
    result = dict(policyKind=policy['kind'] if policy is not None else 'strict',
        strictResourceGrowthReviewRequired=metrics.get('resourceGrowthReviewRequired'),
        resourceAccepted=bool(accepted), earlyAbort=bool(abort), failFast=bool(failures),
        proofComplete=proof_complete, verifiedWindows=verified_windows,
        exceptionUsed=exceptions, unresolvedTrends=unresolved, failures=failures,
        verdict='FAIL' if abort or failures else ('PASS' if accepted else 'INSUFFICIENT'))
    if synthetic:
        result.update(synthetic=True, qualificationRefused='synthetic inputs cannot qualify')
    return result


def check_window(selection, raw, proof):
    """Retain a resource verdict even when a row is unread or a pin changes."""
    try:
        if not policy_unchanged(selection):
            raise ValueError('resource review policy changed')
        if 'synthetic' in raw and type(raw['synthetic']) is not bool:
            raise ValueError('resource synthetic marker must be boolean')
        result=dict(verified=True, **validate_window(selection['policy'], raw, proof))
        if raw.get('synthetic') is True or proof.get('synthetic') is True:
            result['synthetic']=True
        return result
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        return dict(verified=False, error=type(error).__name__ + ': ' + str(error))


def assess_resources(metrics, selection=None, checks=(), *, failures=(), history=(), synthetic=False):
    """Common aggregation for the live controller and every replay assessor."""
    failures = list(failures) + [f'window-{index:04d}: ' + row.get('error', 'resource proof unread')
        for index, row in enumerate(checks) if row.get('verified') is not True]
    return evaluate(metrics, selection['policy'] if selection is not None else None,
        failures=failures, verified_windows=sum(row.get('verified') is True for row in checks), history=history,
        synthetic=synthetic or any(row.get('synthetic') is True for row in checks))


def replay_resources(report, *, raw_reader=None):
    """Replay the controller's publication states, including its final partial row.

    Only the final row can be interrupted. Its membership in Series comes from
    the final strict window count, not a resourceFailure flag or a saved prefix.
    Saved values are comparisons, never inputs to the shared evaluator.
    """
    from endurance import Series
    recorded = report.get('resourceReview')
    if type(recorded) is not dict or set(recorded) != {'pin', 'policy'}:
        raise ValueError('resource review explicit selection missing')
    pin = recorded['pin']
    selection = load_policy(pin['path'], pin['sha256'], report.get('operationMode'))
    if selection != recorded:
        raise ValueError('resource review saved policy differs from pinned body')
    series = Series(operation_mode=report['operationMode'])
    checks, history, prefixes, rows, strict_flags = [], [], [], [], []
    windows = report.get('windows', [])
    if not isinstance(windows, list):
        raise ValueError('resource replay window list unread')
    count = (report.get('metrics') or {}).get('windows')
    if type(count) is not int or not 0 <= count <= len(windows):
        raise ValueError('resource replay strict window count invalid')
    failure = report.get('resourceFailure') or {}
    if failure and (not isinstance(failure, dict) or not windows
            or failure.get('window') != f'window-{len(windows)-1:04d}'):
        raise ValueError('resource replay failure must name the final window')
    interrupted = bool(report.get('error') or failure)

    def read_raw(row):
        if raw_reader is not None:
            return raw_reader(row)
        directory = pathlib.Path(row['path'])
        body = (directory / 'result.json').read_bytes()
        if hashlib.sha256(body).hexdigest() != row.get('resultSha256'):
            raise ValueError('resource replay window result changed')
        result = json.loads(body)
        body = (directory / 'raw.json').read_bytes()
        if hashlib.sha256(body).hexdigest() != result.get('rawSha256'):
            raise ValueError('resource replay raw changed')
        return json.loads(body)

    for index, row in enumerate(windows):
        if not isinstance(row, dict):
            raise ValueError('resource replay window row unread')
        label = f'window-{index:04d}'
        last = index == len(windows)-1
        added = not last or count == index+1
        if last and count not in (index, index+1):
            raise ValueError('resource replay terminal window count differs by more than one')
        recorded_window = row.get('resourceReview') or {}
        if not isinstance(recorded_window, dict):
            raise ValueError('resource replay window proof unread')
        saved = row.get('policyResourceVerdict')
        proof = recorded_window.get('bookends')
        opening_error = (isinstance(recorded_window.get('captureError'), str)
            and bool(recorded_window['captureError']) and isinstance(proof, dict) and 'before' not in proof)
        has_check = 'check' in recorded_window
        raw = None
        before = None
        if has_check:
            opening_check = dict(verified=False, error='resource opening bookend unread/changed')
            if last and not added and saved is None and opening_error and recorded_window['check'] == opening_check:
                # The opening check is published before run_case. In diagnostic
                # mode a later collection/peer/read error can leave it here too.
                checked = opening_check
            else:
                raw = read_raw(row)
                checked = check_window(selection, raw, proof)
            if checked != recorded_window['check']:
                raise ValueError('resource replay window check differs at ' + str(index))
            checks.append(checked)
            before = assess_resources(series.report(), selection, checks, history=history,
                synthetic=report.get('synthetic') is True)
        if added:
            if not has_check:
                raise ValueError('resource replay added window has no check')
            if raw is None: raw = read_raw(row)
            series.add(raw, recovery_gap=False)
            flagged = {key: value for key, value in series.report().get('trends', {}).items()
                if value.get('reviewRequired') is True}
            if flagged: strict_flags.append(dict(window=label, resourceFlags=flagged))
        after = assess_resources(series.report(), selection, checks, history=history,
            synthetic=report.get('synthetic') is True)
        if not last:
            if not has_check or saved is None or saved != after:
                raise ValueError('resource replay non-terminal row incomplete at ' + str(index))
            state, prefix = 'complete', after
            history.append(after)
        elif has_check and added and saved is not None and saved == after and (not interrupted or saved != before or failure):
            state, prefix = 'complete', saved
            # Row publication immediately precedes history.append. Interrupting
            # between them is observationally identical: the terminal duplicate
            # is idempotent (history only retains earlyAbort), not another prefix.
            history.append(after)
        elif not interrupted:
            raise ValueError('resource replay partial terminal row without an execution error')
        elif not has_check and saved is None and not added and not failure:
            state, prefix = 'before-check', None
        elif has_check and saved is None and not added:
            state, prefix = 'check-before-prefix', before
        elif has_check and saved == before and (not added or saved != after):
            state, prefix = ('pre-add-prefix-added' if added else 'pre-add-prefix'), saved
        else:
            raise ValueError('resource replay terminal publication state ambiguous/unsupported')
        if last and failure and (prefix != failure.get('verdict') or not prefix
                or not (prefix['earlyAbort'] or prefix['failFast'])):
            raise ValueError('resource replay failure verdict differs')
        prefixes.append(prefix)
        rows.append(dict(index=index, path=row['path'], added=added, state=state,
            policyResourceVerdict=prefix))
    metrics = series.report()
    if metrics != report.get('metrics'):
        raise ValueError('resource replay strict metrics differ')
    failures = [report['resourceReviewInputError']] if report.get('resourceReviewInputError') else []
    current = assess_resources(metrics, selection, checks, failures=failures, history=history,synthetic=report.get('synthetic') is True)
    if current != report.get('policyResourceVerdict'):
        raise ValueError('resource replay final verdict differs')
    if not policy_unchanged(selection):
        raise ValueError('resource replay policy changed')
    classification = ('resource-fail' if current['verdict'] == 'FAIL' else
        'execution-error' if report.get('error') else 'resource-pass' if current['resourceAccepted'] else 'insufficient')
    return dict(selection=selection, policyResourceVerdict=current, prefixes=prefixes,
        rows=rows, strictFlagHistory=strict_flags, classification=classification, executionError=report.get('error'))
