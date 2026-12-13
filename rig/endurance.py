"""Bounded summaries for continuous ucode windows, including gaps between them."""
import copy
import statistics

from latency_summary import summarize
from measurement_quality import process_identity, new_passes
from pass_totals import aggregate_window, distribution


OPERATION_MODES = ('normal-operation', 'recovery')
NORMAL_FAULT_MARKERS = ('fault', 'faults', 'faultInjected', 'outage', 'coldBoot',
    'restart', 'reconnect', 'recoveryGap', 'recoveryGaps')


def validate_operation_mode(value):
    if not isinstance(value,str) or value not in OPERATION_MODES:
        raise ValueError('explicit endurance operation mode required')
    return value


def operation_scope(mode):
    mode=validate_operation_mode(mode)
    if mode=='normal-operation':
        return 'ordinary 24-hour ucode operation qualification; shorter runs diagnostic only; no intentional fault or after-fault acceptance'
    return 'one pool/one LAN; separate network-restart firmware failure and production acceptance remain open'


def fault_markers(value):
    return isinstance(value,dict) and any(key in value for key in NORMAL_FAULT_MARKERS)


def normal_evidence(report):
    events=report.get('activities');windows=report.get('windows');metrics=report.get('metrics')
    if (fault_markers(report) or not isinstance(events,list) or not events
            or not isinstance(windows,list) or not windows or not isinstance(metrics,dict)
            or metrics.get('operationMode')!='normal-operation'):
        return False
    if any(not isinstance(row,dict) or fault_markers(row) for row in windows):return False
    if any(not isinstance(event,dict) or event.get('kind') not in ('forwarding','dhcp-renew','browser')
            or fault_markers(event) for event in events):return False
    activity=report.get('activityMetrics')
    if (not isinstance(activity,dict) or fault_markers(activity)
            or not isinstance(activity.get('checkpoints'),list) or not activity['checkpoints']):
        return False
    if any(not isinstance(row,dict) or row.get('recovery') is not False or fault_markers(row)
            for row in activity['checkpoints']):return False
    gaps=metrics.get('gaps')
    return (isinstance(gaps,list) and all(isinstance(gap,dict) and gap.get('phase')=='normal activities'
        and not fault_markers(gap) for gap in gaps))

def boundary(sample):
    # Only cumulative pass counters are needed across windows. Do not retain
    # all the session/assignment payloads in a 24-hour controller's memory.
    return {name: {'value': {'passTotals': copy.deepcopy(sample[name]['value']['passTotals'])}}
            for name in ['pppoe', 'binding']}


def identities(record):
    daemons = sorted(process_identity(r) for r in record['cpuBefore'])
    platform = sorted(process_identity(r) for group in record['platformLimitsBefore'].values() for r in group['processes'])
    return {'daemons': daemons, 'platform': platform}



def sticky_choices(raw, inventory):
    """Exact current reference choices; no outage or cache-lag exemption."""
    from cold_boot import sticky_proof
    from host_underlay import MAX_READ, decode
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_READ:
        raise ValueError('endurance sticky bytes unread or exceed bound')
    saved = decode(raw)
    if not isinstance(saved, dict) or set(saved) != {'schema', 'sticky', 'assignedAt', 'held'}:
        raise ValueError('endurance sticky schema unread')
    proof = sticky_proof(saved, inventory)
    rows = inventory['assignments']; macs = {row['mac'] for row in rows}
    if set(saved['sticky']) != macs or set(saved['assignedAt']) != macs or saved['held']:
        raise ValueError('endurance sticky cohort/holds differ')
    for row in rows:
        at = row.get('assignedAt')
        if type(at) is not int or at <= 0 or saved['assignedAt'][row['mac']] != at:
            raise ValueError('endurance sticky current assignment time differs: '+row['mac'])
    from hashlib import sha256
    import json
    cohort = sorted(tuple(row[key] for key in ('ip', 'mac', 'wan', 'assignedAt')) for row in rows)
    return dict(proof, assignedAtMatches=len(rows),
        cohortSha256=sha256(json.dumps(cohort, separators=(',', ':')).encode()).hexdigest())


def capture_sticky(vm, reader, label, current, *, mapping_policy=None):
    """Bracket a bounded cache read with strict full same-phase state and SHA.

    Existing per-read deadlines/caps apply. A race is terminal; no new retry,
    cache write or controlled-outage pending path is introduced here.
    """
    from cold_boot import traffic_proof
    from decision_session import bounded_command
    from elapsed_clock import now
    from host_underlay import MAX_READ, MAX_STDERR, decode, read_file
    from pathlib import Path
    import hashlib
    path = '/etc/bm/state/wanbind-rig_clients.json'
    row = dict(label=label, complete=False, beganElapsed=now(),
        comparison='same-phase', cacheRead={}, closingHashRead={})
    vm.report.setdefault('stickyWitnesses', []).append(row)
    try:
        vm.save()
        body, opening_pin = read_file(vm.out/(label+'-state.json'), MAX_READ)
        if decode(body) != current: raise ValueError('endurance sticky opening state artifact differs')
        row['openingState'] = opening_pin
        raw = bounded_command([*vm.ssh, 'test ! -L '+path+' && test -f '+path+' && cat '+path],
            timeout=20, stdout_cap=MAX_READ, stderr_cap=MAX_STDERR,
            record=row['cacheRead'], on_record=lambda unused: vm.save(),
            out_dir=vm.out, label=label+'-sticky')
        if raw['stderr']: raise ValueError('endurance sticky read returned stderr')
        retained, retained_pin = read_file(row['cacheRead']['stdout']['path'], MAX_READ)
        if retained != raw['stdout'] or any(retained_pin[key] != row['cacheRead']['stdout'][key]
                                          for key in ('path', 'bytes', 'sha256')):
            raise ValueError('endurance sticky raw artifact differs')
        row['cacheState'] = retained_pin
        proof = sticky_choices(raw['stdout'], current['inventory'])
        closing = reader.read(label+'-sticky-closing')
        kernel = traffic_proof(current, closing, mapping_policy=mapping_policy)
        if sticky_choices(raw['stdout'], closing['inventory']) != proof:
            raise ValueError('endurance sticky closing cohort differs')
        closing_body, closing_pin = read_file(vm.out/(label+'-sticky-closing-state.json'), MAX_READ)
        if decode(closing_body) != closing: raise ValueError('endurance sticky closing state artifact differs')
        checked = bounded_command([*vm.ssh, 'test ! -L '+path+' && test -f '+path+' && sha256sum '+path],
            timeout=20, stdout_cap=1024, stderr_cap=MAX_STDERR,
            record=row['closingHashRead'], on_record=lambda unused: vm.save(),
            out_dir=vm.out, label=label+'-sticky-closing-hash')
        expected = (hashlib.sha256(raw['stdout']).hexdigest()+'  '+path+'\n').encode()
        if checked['stderr'] or checked['stdout'] != expected:
            raise ValueError('endurance sticky cache changed or closing hash unread')
        retained, checked_pin = read_file(Path(retained_pin['path']), MAX_READ)
        if retained != raw['stdout'] or checked_pin != retained_pin:
            raise ValueError('endurance sticky raw artifact differs')
        if (read_file(Path(opening_pin['path']), MAX_READ)[1] != opening_pin
                or read_file(Path(closing_pin['path']), MAX_READ)[1] != closing_pin):
            raise ValueError('endurance sticky state artifacts changed during proof')
        row.update(complete=True, stickyProof=proof, kernelProof=kernel,
            closingState=closing_pin, finishedElapsed=now(),
            scope='sequential current state/cache/state/hash brackets; no simultaneous snapshot')
        vm.save()
        return closing
    except (Exception, KeyboardInterrupt) as error:
        row.update(complete=False, error=type(error).__name__+': '+str(error))
        try: vm.save()
        except Exception as save_error:
            row['publicationError'] = type(save_error).__name__+': '+str(save_error)
            error.add_note('sticky witness publication failed: '+str(save_error))
        raise


def sticky_complete(report):
    """Require every actual state boundary, including the final window."""
    windows = report.get('windows'); witnesses = report.get('stickyWitnesses')
    if not isinstance(windows, list) or not windows or not isinstance(witnesses, list): return False
    labels = ['before']
    for index in range(len(windows)):
        labels.append(f'window-{index:04d}-state')
        if index < len(windows)-1: labels.append(f'window-{index:04d}-after-activities')
    return (len(witnesses) == len(labels)
        and all(isinstance(row, dict) and row.get('label') == label and row.get('complete') is True
                for row, label in zip(witnesses, labels)))


def duration_observation(raw):
    """Admit only duration failures proved by the existing counter validators.

    The original raw and failed summary are never modified. An incomplete raw
    window is admissible only when its re-evaluated problems are exactly these
    proved overruns, plus summarize's explicit incomplete-window marker.
    """
    if (type(raw.get('schema')) is not int or raw['schema'] != 4 or raw.get('error') or raw.get('diagnosticOnly')
            or not all(raw.get(k) for k in
                ('guestBootId','hostContext','configurationHashes','installedSourceHashes'))):
        raise ValueError('observation requires complete ordinary schema 4 evidence')
    missing=raw.get('missingMeasurements')
    if missing is not None and missing!=[]:
        reason='aggregate dump requires a separate disruptive measurement'
        skipped=dict(ok=None,skipped=True,ms=None,bytes=None,reason=reason,interfaces=None)
        if missing!=[reason] or any(not isinstance(dump,dict) or dump.get('skipped') is not True or dump!=skipped
                for dump in (sample.get('dump') for sample in raw.get('samples',[]))):
            raise ValueError('observation missing measurements are not the proved optional dump omission')
    times=[sample.get('at') for sample in raw.get('samples',[])]
    if not times or any(type(value) is not int or value<=0 for value in times) or times!=sorted(times):
        raise ValueError('observation sample timestamps unread or reversed')
    summary=summarize(raw)  # Window gates separately from Series' provenance/gap gates.
    allowed = set(); evidence = {}
    for name in ('pppoe', 'binding'):
        rows, errors = new_passes(raw, name)
        delta = aggregate_window(raw, name)
        if errors or any(delta[k] for k in ('unread', 'errors', 'clockErrors')):
            raise ValueError('observation cannot admit unread/error/clock pass evidence')
        overruns = [row for row in rows if row['ms'] > 3000]
        if len(overruns) > delta['overBudget']:
            raise ValueError('observed overruns exceed cumulative evidence')
        allowed.update(f'{name} pass {row["key"]}: {row["ms"]} ms exceeds 3000 ms' for row in overruns)
        if delta['overBudget']:
            allowed.add(f'{name}: {delta["overBudget"]} cumulative overBudget attempts in measurement window')
        evidence[name] = dict(attemptRange=[delta['firstAttempt'],delta['lastAttempt']],
            overBudget=delta['overBudget'], observedOverruns=overruns,
            overrunIntervals=summary['passes'][name]['overrunIntervals'])
    expected = set(allowed)
    if raw.get('complete') is False and allowed:
        expected.add('raw measurement did not complete successfully')
    elif raw.get('complete') is not True or allowed:
        raise ValueError('raw completion disagrees with proved duration failures')
    if (set(raw.get('problems') or []) - allowed or set(summary['problems']) != expected
            or summary['passed'] is not (not expected)):
        raise ValueError('window has failures other than proved pass duration overruns')
    return dict(problems=sorted(expected), passes=evidence,
        firstObservedAt=raw['samples'][0].get('at'),lastObservedAt=raw['samples'][-1].get('at'))


def counter_duration_problems(passes, pattern):
    """Allow names only from already validated gap/checkpoint counter deltas."""
    if not isinstance(passes,dict) or set(passes)!= {'pppoe','binding'}:
        raise ValueError('observation pass interval scope incomplete')
    allowed=set()
    for name, value in passes.items():
        if (any(type(value.get(k)) is not int or value[k]<0
                for k in ('attempts','completed','unread','errors','clockErrors','overBudget'))
                or value['attempts']!=value['completed']+value['unread']+value['errors']
                or value['clockErrors']>value['attempts']
                or value['overBudget']>value['attempts']-value['clockErrors']):
            raise ValueError('observation pass interval counters invalid')
        if any(value[k] for k in ('unread','errors','clockErrors')):
            raise ValueError('observation interval contains unread/error/clock attempts')
        if value['overBudget']:allowed.add(pattern.format(name=name,count=value['overBudget']))
    return allowed


def observation_metrics_problems(metrics, admitted):
    allowed={p for row in admitted for p in row['problems']}
    for gap in metrics['gaps']:
        if gap['phase']!='normal activities':raise ValueError('observation forbids recovery gaps')
        allowed.update(counter_duration_problems(gap['passes'],
            '{name}: {count} overBudget between measurement windows'))
    return [p for p in metrics['problems'] if p not in allowed]


def observation_activity_problems(activity):
    allowed=set()
    for row in activity['checkpoints']:
        if row['recovery'] is not False:raise ValueError('observation forbids recovery checkpoints')
        if not row['passes']:continue  # The initial boundary has no interval.
        allowed.update(counter_duration_problems({name:row['passes'][name]['outcomes']
            for name in ('pppoe','binding')},row['label']+': {name} {count} overBudget'))
    return [p for p in activity['problems'] if p not in allowed]


class Series:
    """Retain small per-window summaries, never all raw windows at once."""
    def __init__(self, operation_mode='recovery'):
        self.operation_mode=validate_operation_mode(operation_mode)
        self.first = self.last = self.reference = None
        self.windows, self.problems, self.gaps = [], [], []

    def add(self, raw, *, recovery_gap=False):
        if type(recovery_gap) is not bool: raise ValueError('recovery gap must be explicit')
        if self.operation_mode=='normal-operation' and (recovery_gap or fault_markers(raw)):
            raise ValueError('normal-operation forbids fault markers and recovery gaps')
        summary = summarize(raw)
        problems = list(summary['problems'])
        reference = {key: raw.get(key) for key in ['guestBootId', 'hostContext', 'configurationHashes',
            'installedSourceHashes', 'platformSourceHashes', 'nativeModuleHash', 'installedPackages', 'requestedLoad']}
        reference['processes'] = identities(raw)
        if not all(reference.get(key) for key in ['guestBootId', 'hostContext', 'configurationHashes', 'installedSourceHashes']):
            problems.append('endurance provenance is incomplete')
        if raw.get('expectedBackend') != 'ucode': problems.append('endurance requires ucode')
        if self.reference is None: self.reference = copy.deepcopy(reference)
        elif self.reference != reference: problems.append('boot, process, workload, configuration or source changed between windows')
        if not raw.get('samples'): raise ValueError('empty endurance window')
        first, last = boundary(raw['samples'][0]), boundary(raw['samples'][-1])
        if self.first is None: self.first = first
        if self.last is not None:
            gap_row = {'phase': 'verified WAN reconnect' if recovery_gap else 'normal activities', 'passes': {}}
            for name in ['pppoe', 'binding']:
                try:
                    gap = aggregate_window({'samples': [self.last, first]}, name)
                    gap_row['passes'][name] = {key:gap[key] for key in ['attempts','completed','unread','errors','clockErrors','overBudget']}
                    for key in ['unread', 'errors', 'clockErrors', 'overBudget']:
                        if key == 'unread' and recovery_gap: continue
                        if gap[key]: problems.append(f'{name}: {gap[key]} {key} between measurement windows')
                except ValueError as error: problems.append(str(error))
            self.gaps.append(gap_row)
        self.last = last
        summary['problems'] = list(dict.fromkeys(problems)); summary['passed'] = not problems
        self.windows.append(summary); self.problems.extend(summary['problems'])
        return summary

    def report(self):
        value = dict(operationMode=self.operation_mode, windows=len(self.windows), problems=list(dict.fromkeys(self.problems)), passes={}, trends={},
                     resourceGrowthReviewRequired=False, allWindowsPassed=bool(self.windows) and not self.problems,
                     gaps=self.gaps)
        if self.first is None: return value
        for name in ['pppoe', 'binding']:
            try:
                delta = aggregate_window({'samples': [self.first, self.last]}, name)
                value['passes'][name] = {'distribution': distribution(delta),
                    'outcomes': {key:delta[key] for key in ['attempts','completed','unread','errors','clockErrors','overBudget']}}
            except ValueError as error:
                value['problems'].append(str(error)); value['allWindowsPassed'] = False
        # A rising final plateau must be reviewed instead of asserting that
        # a finite run proves an absence of leaks. Existing absolute gates
        # remain in each window. Keep all window medians and maxima auditable.
        for kind in ['rssKiB', 'fd']:
            labels = set().union(*(s['resources'].get(kind, {}) for s in self.windows))
            for label in sorted(labels):
                rows = [s['resources'].get(kind, {}).get(label, {}) for s in self.windows]
                medians = [r.get('median') for r in rows]
                trend = {'windowMedians': medians, 'windowMaxima': [r.get('max') for r in rows], 'reviewRequired': None}
                if len(rows) >= 6 and all(type(m) in (int,float) for m in medians):
                    width = max(2, len(rows)//4)
                    start = max(r['p95'] for r in rows[:width])
                    finish = statistics.median(medians[-width:])
                    trend.update(firstQuarterP95Max=start, lastQuarterMedian=finish, netChange=finish-statistics.median(medians[:width]),
                                 reviewRequired=finish > start)
                    if trend['reviewRequired']: value['resourceGrowthReviewRequired'] = True
                value['trends'][kind+':'+label] = trend
        return value


def verdict(report):
    """A short successful smoke run is never a 24-hour endurance acceptance."""
    mode=validate_operation_mode(report.get('operationMode','recovery'))
    ordinary=mode!='normal-operation' or normal_evidence(report)
    events = report.get('activities', [])
    if mode=='normal-operation' and (not isinstance(events,list) or any(not isinstance(e,dict) for e in events)):events=[]
    metrics = report.get('metrics', {})
    if mode=='normal-operation' and not isinstance(metrics,dict):metrics={}
    duration = report.get('elapsedSeconds')
    observed = report.get('observedSeconds')
    requested = report.get('requestedSeconds')
    diagnostic=report.get('observeBudgetFailures') is True
    measurement_ok=metrics.get('allWindowsPassed') is True and not metrics.get('problems')
    activity=report.get('activityMetrics', {})
    activity_ok=isinstance(activity,dict) and not activity.get('problems')
    if diagnostic:
        try:
            measurement_ok=(mode=='normal-operation' and len(report['budgetObservations'])==len(report['windows'])
                and not observation_metrics_problems(metrics,report['budgetObservations']))
            activity_ok=not observation_activity_problems(report['activityMetrics'])
        except (ValueError,KeyError,TypeError):measurement_ok=activity_ok=False
    complete = (ordinary and type(duration) in (int,float) and type(requested) in (int,float)
        and type(observed) in (int,float) and requested > 0 and duration >= requested and observed >= requested
        and report.get('inputsUnchanged') is True
        and report.get('stateProved') is True and report.get('continuousIdentities') is True
        and sticky_complete(report)
        and not any(report.get(k) for k in ['error','provenanceError','recoveryError'])
        and activity_ok
        and ('luciWindow' not in report or (report['luciWindow'].get('applied') is True
             and report['luciWindow'].get('rollbackProved') is True and report['luciWindow'].get('watchdogExited') is True
             and report['luciWindow'].get('watchdogFired') is False))
        and measurement_ok
        and ordinary and bool(events) and all(event.get('complete') is True for event in events))
    kinds = {kind: sum(event.get('kind') == kind for event in events) for kind in ['forwarding','dhcp-renew','reconnect','browser']}
    required=[('forwarding',3),('dhcp-renew',2),('browser',2)]
    if mode=='recovery':required.append(('reconnect',3))
    enough = all(kinds[k] >= n for k,n in required)
    pass_samples = [metrics.get('passes',{}).get(name,{}).get('distribution',{}).get('samples',0) for name in ['pppoe','binding']]
    trends = metrics.get('trends', {})
    accepted = (complete and requested >= 86400 and report.get('requestedLoad') == {'wan':500,'lan':1000}
        and enough and min(pass_samples) >= 100 and bool(trends)
        and all(row.get('reviewRequired') is False for row in trends.values())
        and metrics.get('resourceGrowthReviewRequired') is False)
    value={'complete': bool(complete), 'enduranceAccepted': bool(accepted), 'activityCounts': kinds,
        'operationMode':mode, 'scope':operation_scope(mode), 'afterFaultAcceptance':False}
    if diagnostic:
        value.update(observationComplete=bool(complete),complete=False,enduranceAccepted=False,
            performanceAccepted=False,diagnosticOnly=True,
            diagnosticScope='resource observation after proved pass-duration failures; no performance or endurance acceptance')
    return value
