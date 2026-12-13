import copy
import hashlib
import json
import pathlib
import tempfile
import unittest
import sys
import signal
from unittest.mock import patch

from resource_review import (BOUND_FIELDS, CLOCK, MEMORY_FIELDS, capture_identity,
    evaluate, load_policy, policy_unchanged, validate_policy, validate_window,
    check_window, assess_resources, replay_resources,capture_footprint)


def policy():
    return dict(kind='bounded-odhcpd-rss-v1', process='odhcpd', slackKiB=4,
        identity=dict(guestBootId='11111111-2222-3333-4444-555555555555',
            pid=12, startTime=638, exeSha256='a' * 64),
        upperBounds=dict(VmRSS=2136, RssAnon=1192, RssFile=944, RssShmem=0,
            VmData=1156, VmSize=2304, VmHWM=3272, fdCount=17))


def stat(pid=12, start=638):
    return str(pid) + ' (odhcpd) ' + ' '.join(['S'] + ['0'] * 18 + [str(start)])


def raw_window():
    p = policy()
    values = dict(p['upperBounds'])
    status = ''.join(name + ': ' + str(values[name]) + ' kB\n' for name in MEMORY_FIELDS)
    process = dict(path='/proc/12', stat=stat(), status=status, fdCount=17)
    return dict(guestBootId=p['identity']['guestBootId'], samples=[
        dict(at=200, resourceMonotonicMs=101 + index,
            platformProcesses=dict(odhcpd=[copy.deepcopy(process)])) for index in range(3)])


def bookends():
    return {name: dict(identity=policy()['identity'], monotonicMs=value, clock=CLOCK)
        for name, value in [('before', 100), ('after', 104)]}


def metrics(start=2124, finish=2128, windows=6):
    flag = finish > start if windows >= 6 else None
    return dict(windows=windows, resourceGrowthReviewRequired=flag is True,
        trends={'rssKiB:odhcpd': dict(reviewRequired=flag,
            firstQuarterP95Max=start, lastQuarterMedian=finish),
            'fd:odhcpd': dict(reviewRequired=False if windows >= 6 else None)})


def policy_raw_window(offset=0, rss=2124):
    """Synthetic full schema4 window; never imported historical evidence."""
    from test_endurance import window
    raw = window(offset)
    raw['guestBootId'] = policy()['identity']['guestBootId']
    template = raw_window()['samples'][0]['platformProcesses']['odhcpd'][0]
    template['status'] = template['status'].replace('VmRSS: 2136 kB', 'VmRSS: ' + str(rss) + ' kB')
    template['status'] = template['status'].replace('RssAnon: 1192 kB', 'RssAnon: ' + str(rss - 944) + ' kB')
    for index, sample in enumerate(raw['samples']):
        sample['platformProcesses']['odhcpd'][0].update(copy.deepcopy(template))
        for name, processes in sample['platformProcesses'].items():
            for process in processes: process['cmdline'] = name
        sample['resourceMonotonicMs'] = 1000 + offset * 10 + index
    for name in ('platformLimitsBefore', 'platformLimitsAfter'):
        raw[name]['odhcpd']['processes'][0].update(copy.deepcopy(template))
        for process_name, scope in raw[name].items():
            for process in scope['processes']: process['cmdline'] = process_name
    return raw


def controller_exit_points():
    """Exact statement anchors in the real, unchanged controller."""
    import test_endurance_window as harness
    file = pathlib.Path(harness.TOOL['main'].__code__.co_filename)
    lines = file.read_text().splitlines()
    first = next(i for i, line in enumerate(lines) if line.strip() == "report['windows'].append(row);vm.save()")
    last = next(i for i, line in enumerate(lines) if i > first and "if report['observedSeconds']>=requested: break" in line)
    anchors = {
        'row-save': "report['windows'].append(row);vm.save()",
        'opening-stop': "vm.check(label+' resource opening bookend valid',False)",
        'run-case': 'result=run_case(plan,profile,directory,options,lock_descriptor=lock_fd)',
        'peer-after': "peer_check(label+'-after')",
        'read-raw': "raw=json.loads((directory/'raw.json').read_text())",
        'post-bookend-stop': "vm.check(label+' resource identity and footprint valid',False)",
        'series-add': 'summary=series.add(raw,recovery_gap=recovery_gap)',
        'summary-save': "save_json(directory/'endurance-summary.json',summary)",
        'immutable-inputs': "vm.check(label+' diagnostic immutable inputs',",
        'duration': 'observation=duration_observation(raw)',
        'metrics': "report['metrics']=series.report();report['elapsedSeconds']=finished-clock_start",
        'prefix-evaluate': "resource_verdict=assess_resources(report['metrics'],resource_selection,resource_checks,history=resource_history)",
        'row-prefix': "row['policyResourceVerdict']=resource_verdict",
        'report-prefix': "report['policyResourceVerdict']=resource_verdict",
        'history-append': 'resource_history.append(resource_verdict)',
        'continuation-check': "vm.check(label+' policy resource review not required',",
        'strict-continuation-check': "vm.check(label+' resource growth review not required',",
        'duration-evidence': "vm.check(label+' diagnostic continuous evidence',",
        'ordinary-continuous': "vm.check(label+' continuous measurement',row['complete'] and not report['metrics']['problems'])",
    }
    result = {}
    for name, anchor in anchors.items():
        found = [i+1 for i, line in enumerate(lines) if first <= i <= last and line.strip() == anchor]
        if len(found) != 1: raise AssertionError('controller anchor changed: ' + name)
        result[name] = found[0]
    result['policy-save'] = next(i+1 for i, line in enumerate(lines)
        if i+1 > result['history-append'] and line.strip() == 'vm.save()')
    before_prefix=next(i+1 for i,line in enumerate(lines) if first <= i <= last
        and line.strip()=="row['policyResourceVerdict']=report['policyResourceVerdict']")
    result['pre-add-save']=next(i+1 for i,line in enumerate(lines) if i+1>before_prefix and line.strip()=='vm.save()')
    return result


def controller_exit_cases():
    cases = []
    points = controller_exit_points()
    for point, line in points.items():
        for mode in ('continuation', 'observe'):
            for opening in ('passed', 'failed'):
                for interrupt in (False, True):
                    reason = None
                    if point == 'row-save' and opening == 'failed':
                        reason = 'Opening capture has not run yet; its failed outcome cannot precede this point.'
                    elif point == 'opening-stop' and (opening != 'failed' or mode != 'continuation'):
                        reason = 'Only a failed opening in continuation mode calls the opening-stop check.'
                    elif opening == 'failed' and mode == 'continuation' and line > points['opening-stop']:
                        reason = 'The earlier opening fail-fast exits before this statement.'
                    elif point in ('post-bookend-stop', 'continuation-check') and mode != 'continuation':
                        reason = 'This continuation-only check is not called by observe-budget-failures.'
                    elif point == 'ordinary-continuous':
                        reason = 'Both requested modes enable observe_duration, so the ordinary else branch is unreachable.'
                    elif point == 'strict-continuation-check':
                        reason = 'This branch requires resource_selection=None; this matrix explicitly selects a pinned resource policy.'
                    cases.append(dict(point=point, line=line, mode=mode, opening=opening, interrupt=interrupt,
                        caseId='-'.join((point, mode, opening, 'sigint' if interrupt else 'error')),
                        reachable=reason is None, reason=reason))
    return cases


def controller_exit_fixture(root, case, *, policy_file=None, raw_windows=None):
    """Inject only a controller exception; never hand-assemble its final report."""
    import test_endurance_window as harness
    if not case['reachable']: raise ValueError(case['reason'])
    root = pathlib.Path(root); root.mkdir()
    raws = raw_windows or [policy_raw_window(i*21) for i in range(12)]
    kwargs = {}
    if case['opening'] == 'failed': kwargs['resource_bookend_failure'] = 'window-0002-resource-before'
    elif case['point'] == 'post-bookend-stop': kwargs['resource_bookend_failure'] = 'window-0002-resource-after'
    hit = []
    code_object = harness.TOOL['main'].__code__
    def trace(frame, event, arg):
        parent=frame.f_back
        save_call=(case['point']=='row-save' and event=='call' and frame.f_code.co_name=='save'
            and parent is not None and parent.f_code is code_object and parent.f_lineno==case['line'])
        target=parent if save_call else frame
        line_hit=(case['point']!='row-save' and frame.f_code is code_object and event=='line' and frame.f_lineno==case['line'])
        if (save_call or line_hit) and target.f_locals.get('index') == 2:
            hit.append(dict(line=target.f_lineno, historyLength=len(target.f_locals['resource_history'])))
            if case['interrupt']:
                signal.raise_signal(signal.SIGINT)
                raise AssertionError('SIGINT did not reach the controller')
            raise ValueError('injected controller exit: ' + case['point'])
        return trace if frame.f_code is code_object else None
    previous = sys.gettrace()
    previous_sigint = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, signal.default_int_handler)
        sys.settrace(trace)
        code, report, events, _ = harness.EndurancePeerProfileTests().run_window(root,
            operation_mode='normal-operation', hours=1, clock_step=200, resource=True,
            resource_policy_file=policy_file, continue_latency=case['mode']=='continuation',
            observe=case['mode']=='observe', raw_windows=raws, with_luci=True, **kwargs)
    finally:
        sys.settrace(previous)
        signal.signal(signal.SIGINT, previous_sigint)
    if len(hit) != 1 or code != 1: raise AssertionError('exit injection was not reached exactly once: ' + case['caseId'])
    if ('luci', 'restore') not in events: raise AssertionError('controller cleanup did not run')
    return report, hit[0]


class ResourceReviewTests(unittest.TestCase):
    def test_four_kib_exception_preserves_strict_metrics(self):
        source = metrics()
        before = copy.deepcopy(source)
        strict = evaluate(source)
        selected = evaluate(source, policy(), verified_windows=6)
        self.assertTrue(strict['earlyAbort'])
        self.assertFalse(strict['resourceAccepted'])
        self.assertEqual(selected['verdict'], 'PASS')
        self.assertFalse(selected['earlyAbort'])
        self.assertTrue(selected['resourceAccepted'])
        self.assertEqual(selected['exceptionUsed'], ['rssKiB:odhcpd'])
        self.assertEqual(source, before)

    def test_eight_kib_and_low_baseline_fail(self):
        for start, finish in [(2124, 2132), (2116, 2124)]:
            with self.subTest(start=start, finish=finish):
                value = evaluate(metrics(start, finish), policy(), verified_windows=6)
                self.assertTrue(value['earlyAbort'])
                self.assertEqual(value['verdict'], 'FAIL')

    def test_four_kib_boundary_is_only_odhcpd_rss(self):
        for name, start, finish in (('rssKiB:ubusd', 1000, 1004), ('fd:odhcpd', 4, 8),
                ('rssKiB:odhcpd', 2124, 2129)):
            with self.subTest(trend=name):
                source = metrics()
                source['trends'][name] = dict(reviewRequired=True,
                    firstQuarterP95Max=start, lastQuarterMedian=finish)
                value = evaluate(source, policy(), verified_windows=6)
                self.assertTrue(value['earlyAbort'])
                self.assertEqual(value['verdict'], 'FAIL')
                self.assertNotIn(name, value['exceptionUsed'])
        value = evaluate(metrics(2124, 2128), policy(), verified_windows=6)
        self.assertFalse(value['earlyAbort'])
        self.assertEqual(value['exceptionUsed'], ['rssKiB:odhcpd'])

    def test_other_process_and_fd_flags_remain_strict(self):
        for name in ('ubusd', 'netifd', 'dnsmasq', 'agent', 'pppoe', 'binding'):
            for kind in ('rssKiB', 'fd'):
                with self.subTest(name=name, kind=kind):
                    source = metrics()
                    source['trends'][kind + ':' + name] = dict(reviewRequired=True)
                    self.assertTrue(evaluate(source, policy(), verified_windows=6)['earlyAbort'])
        source = metrics()
        source['trends']['fd:odhcpd']['reviewRequired'] = True
        self.assertTrue(evaluate(source, policy(), verified_windows=6)['earlyAbort'])

    def test_every_cap_is_checked_even_without_a_growth_flag(self):
        for name in BOUND_FIELDS:
            with self.subTest(name=name):
                raw = raw_window()
                process = raw['samples'][1]['platformProcesses']['odhcpd'][0]
                if name == 'fdCount':
                    process[name] += 1
                else:
                    process['status'] = process['status'].replace(
                        name + ': ' + str(policy()['upperBounds'][name]) + ' kB',
                        name + ': ' + str(policy()['upperBounds'][name] + 1) + ' kB')
                with self.assertRaisesRegex(ValueError, 'upper bound'):
                    validate_window(policy(), raw, bookends())

    def test_every_memory_field_unread_and_duplicate_fails(self):
        for name in MEMORY_FIELDS:
            for mode in ('missing', 'duplicate', 'duplicate-unread'):
                with self.subTest(name=name, mode=mode):
                    raw = raw_window()
                    process = raw['samples'][0]['platformProcesses']['odhcpd'][0]
                    line = name + ': ' + str(policy()['upperBounds'][name]) + ' kB\n'
                    if mode == 'missing':
                        process['status'] = process['status'].replace(line, '')
                    else:
                        process['status'] += line if mode == 'duplicate' else name + ': unread\n'
                    with self.assertRaisesRegex(ValueError, 'unread/duplicate'):
                        validate_window(policy(), raw, bookends())

    def test_boot_pid_start_and_executable_changes_fail(self):
        for name in ('boot', 'pid', 'stat-pid', 'start', 'exe'):
            with self.subTest(name=name):
                raw, proof = raw_window(), bookends()
                process = raw['samples'][1]['platformProcesses']['odhcpd'][0]
                if name == 'boot': raw['guestBootId'] = 'changed'
                if name == 'pid': process['path'] = '/proc/13'
                if name == 'stat-pid': process['stat'] = stat(pid=13)
                if name == 'start': process['stat'] = stat(start=639)
                if name == 'exe': proof['after']['identity']['exeSha256'] = 'b' * 64
                with self.assertRaises(ValueError): validate_window(policy(), raw, proof)

    def test_missing_bookend_and_clock_fail(self):
        for name in ('missing', 'clock', 'reverse', 'sample-clock', 'sample-reverse'):
            with self.subTest(name=name):
                raw, proof = raw_window(), bookends()
                if name == 'missing': proof.pop('before')
                if name == 'clock': proof['after']['clock'] = 'wall'
                if name == 'reverse': proof['after']['monotonicMs'] = 99
                if name == 'sample-clock': raw['samples'][0].pop('resourceMonotonicMs')
                if name == 'sample-reverse': raw['samples'][1]['resourceMonotonicMs'] = 100
                with self.assertRaises(ValueError): validate_window(policy(), raw, proof)

    def test_wall_clock_jumps_both_directions_do_not_change_resource_proof(self):
        for wall in ([200, 50000, 201], [200, 1, 201]):
            raw = raw_window()
            for sample, at in zip(raw['samples'], wall): sample['at'] = at
            self.assertEqual(validate_window(policy(), raw, bookends())['samples'], 3)

    def test_one_pid_and_complete_readable_sample_scope_required(self):
        for name in ('extra', 'none', 'null-scope', 'null-process', 'fd-unread'):
            with self.subTest(name=name):
                raw = raw_window()
                sample = raw['samples'][0]
                if name == 'extra': sample['platformProcesses']['odhcpd'] *= 2
                if name == 'none': sample['platformProcesses']['odhcpd'] = []
                if name == 'null-scope': sample['platformProcesses'] = None
                if name == 'null-process': sample['platformProcesses']['odhcpd'] = [None]
                if name == 'fd-unread': sample['platformProcesses']['odhcpd'][0]['fdCount'] = None
                with self.assertRaises(ValueError): validate_window(policy(), raw, bookends())

    def test_proof_failures_trigger_fail_fast_including_before_six_windows(self):
        result = evaluate(metrics(windows=1), policy(), failures=['footprint unread'])
        self.assertTrue(result['failFast'])
        self.assertEqual(result['verdict'], 'FAIL')

    def test_metrics_only_replay_never_qualifies_or_invents_bookends(self):
        result = evaluate(metrics(), policy())
        self.assertFalse(result['earlyAbort'])
        self.assertFalse(result['failFast'])
        self.assertFalse(result['proofComplete'])
        self.assertFalse(result['resourceAccepted'])
        self.assertEqual(result['verdict'], 'INSUFFICIENT')

    def test_transient_growth_failure_remains_failed_when_final_flag_disappears(self):
        failed = evaluate(metrics(2116, 2124), policy(), verified_windows=6)
        value = evaluate(metrics(2124, 2124), policy(), verified_windows=7, history=[failed])
        self.assertTrue(value['earlyAbort'])
        self.assertFalse(value['resourceAccepted'])

    def test_marked_synthetic_raw_or_bookends_can_never_qualify(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=pathlib.Path(tmp)/'policy.json';file.write_text(json.dumps(policy()))
            selection=load_policy(file,hashlib.sha256(file.read_bytes()).hexdigest(),'normal-operation')
            for marker in ('raw','proof'):
                raw,proof=raw_window(),bookends()
                (raw if marker=='raw' else proof)['synthetic']=True
                checked=check_window(selection,raw,proof)
                self.assertTrue(checked['verified']);self.assertTrue(checked['synthetic'])
                result=assess_resources(metrics(),selection,[checked]*6)
                self.assertFalse(result['earlyAbort']);self.assertFalse(result['failFast'])
                self.assertFalse(result['resourceAccepted']);self.assertTrue(result['synthetic'])
                self.assertEqual(result['verdict'],'INSUFFICIENT')

    def test_replay_requires_original_bookends_and_compares_saved_checks(self):
        from endurance import Series
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            file = root / 'policy.json'
            file.write_text(json.dumps(policy()))
            selection = load_policy(file, hashlib.sha256(file.read_bytes()).hexdigest(), 'normal-operation')
            series, checks, history, windows = Series('normal-operation'), [], [], []
            for index in range(7):
                directory = root / ('window-' + format(index, '04d'))
                directory.mkdir()
                raw = policy_raw_window(index * 21, 2124 if index < 3 else 2128)
                proof = bookends()
                proof['before']['monotonicMs'] = 999 + index * 210
                proof['after']['monotonicMs'] = 1020 + index * 210
                checked = check_window(selection, raw, proof)
                self.assertTrue(checked['verified'])
                checks.append(checked)
                series.add(raw)
                current = assess_resources(series.report(), selection, checks, history=history)
                history.append(current)
                (directory / 'raw.json').write_text(json.dumps(raw))
                (directory / 'result.json').write_text(json.dumps(dict(
                    rawSha256=hashlib.sha256((directory / 'raw.json').read_bytes()).hexdigest())))
                windows.append(dict(path=str(directory),
                    resultSha256=hashlib.sha256((directory / 'result.json').read_bytes()).hexdigest(),
                    resourceReview=dict(bookends=proof, check=checked), policyResourceVerdict=current))
            report = dict(operationMode='normal-operation', resourceReview=selection, windows=windows,
                metrics=series.report(), policyResourceVerdict=assess_resources(series.report(), selection, checks, history=history))
            self.assertTrue(replay_resources(report)['policyResourceVerdict']['resourceAccepted'])
            changed = copy.deepcopy(report)
            changed['windows'][2]['resourceReview']['bookends'].pop('after')
            with self.assertRaisesRegex(ValueError, 'check differs'): replay_resources(changed)

    @unittest.skipUnless(__import__('sys').platform == 'linux', 'Linux controller harness')
    def test_controller_bookend_fail_fast_replays_before_add_and_keeps_cause(self):
        from test_endurance_window import EndurancePeerProfileTests
        harness = EndurancePeerProfileTests()
        for index in (0, 2):
            for endpoint in ('before', 'after'):
                with self.subTest(index=index, endpoint=endpoint), tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    code, report, _, _ = harness.run_window(root, operation_mode='normal-operation',
                        hours=1, clock_step=200, resource=True, continue_latency=True,
                        raw_windows=[policy_raw_window(i * 21) for i in range(12)],
                        resource_bookend_failure=f'window-{index:04d}-resource-{endpoint}')
                    self.assertEqual(code, 1)
                    replay = replay_resources(report)
                    self.assertEqual(replay['policyResourceVerdict'], report['policyResourceVerdict'])
                    self.assertEqual(report['metrics']['windows'], index)
                    self.assertEqual(replay['prefixes'][-1]['verdict'], 'FAIL')
                    self.assertIn(f'window-{index:04d}', ' '.join(replay['policyResourceVerdict']['failures']))
                    self.assertIn('bookend', ' '.join(replay['policyResourceVerdict']['failures']))
                    changed = copy.deepcopy(report)
                    if endpoint == 'before':
                        changed['windows'][-1]['resourceReview'].pop('captureError')
                    else:
                        pathlib.Path(changed['windows'][-1]['path'], 'raw.json').unlink()
                    with self.assertRaises(FileNotFoundError): replay_resources(changed)

    @unittest.skipUnless(__import__('sys').platform == 'linux', 'Linux controller harness')
    def test_controller_growth_abort_replays_after_adding_its_verified_window(self):
        from test_endurance_window import EndurancePeerProfileTests
        with tempfile.TemporaryDirectory() as tmp:
            code, report, _, _ = EndurancePeerProfileTests().run_window(pathlib.Path(tmp),
                operation_mode='normal-operation', hours=1, clock_step=200,
                resource=True, continue_latency=True,
                raw_windows=[policy_raw_window(i * 21, 2124 if i < 2 else 2132) for i in range(12)])
            self.assertEqual(code, 1)
            self.assertTrue(report['policyResourceVerdict']['earlyAbort'])
            self.assertEqual(report['metrics']['windows'], len(report['windows']))
            self.assertEqual(replay_resources(report)['policyResourceVerdict'], report['policyResourceVerdict'])

    def test_short_run_does_not_abort_or_qualify(self):
        result = evaluate(metrics(windows=5), policy(), verified_windows=5)
        self.assertFalse(result['earlyAbort'])
        self.assertFalse(result['failFast'])
        self.assertFalse(result['resourceAccepted'])

    def test_changed_or_unread_trends_cannot_qualify(self):
        for name in ('missing', 'unknown', 'nan', 'inconsistent'):
            with self.subTest(name=name):
                value = metrics()
                if name == 'missing': value['trends'].pop('rssKiB:odhcpd')
                if name == 'unknown': value['trends']['rssKiB:odhcpd']['reviewRequired'] = None
                if name == 'nan': value['trends']['rssKiB:odhcpd']['lastQuarterMedian'] = float('nan')
                if name == 'inconsistent': value['resourceGrowthReviewRequired'] = False
                result = evaluate(value, policy(), verified_windows=6)
                self.assertFalse(result['resourceAccepted'])
                self.assertEqual(result['verdict'], 'FAIL')

    def test_pinned_policy_and_capture_use_guest_monotonic_clock(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / 'policy.json'
            file.write_text(json.dumps(policy()))
            selection = load_policy(file, hashlib.sha256(file.read_bytes()).hexdigest(), 'normal-operation')
            commands = []
            class VM:
                def read(self, label, command):
                    commands.append(command)
                    return ('\n'.join([policy()['identity']['guestBootId'], stat(),
                        'a' * 64 + '  /proc/12/exe', '100.125']) + '\n').encode()
            proof = capture_identity(VM(), selection, 'before')
            self.assertEqual(proof['clock'], CLOCK)
            self.assertEqual(proof['monotonicMs'], 100.125)
            self.assertIn('test "$(pidof odhcpd)" = 12', commands[0])
            self.assertIn('clock(true)', commands[0])
            self.assertNotIn('date +', commands[0])
            file.write_text(file.read_text() + '\n')
            self.assertFalse(policy_unchanged(selection))
            with self.assertRaisesRegex(ValueError, 'policy changed'):
                capture_identity(VM(), selection, 'after')

    def test_fresh_footprint_uses_the_same_bookends_and_unread_fd_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=pathlib.Path(tmp)/'policy.json';file.write_text(json.dumps(policy()))
            selection=load_policy(file,hashlib.sha256(file.read_bytes()).hexdigest(),'normal-operation')
            unread=[False]
            class VM:
                def read(self,label,command):
                    if label.endswith('-footprint'):
                        sample=raw_window()['samples'][0]
                        if unread[0]:sample['platformProcesses']['odhcpd'][0]['fdCount']=None
                        return json.dumps(sample).encode()
                    clock='100' if label.endswith('-before') else '104'
                    return ('\n'.join([policy()['identity']['guestBootId'],stat(),'a'*64+'  /proc/12/exe',clock])+'\n').encode()
            self.assertTrue(capture_footprint(VM(),selection,'after-test')['check']['verified'])
            unread[0]=True
            with self.assertRaisesRegex(ValueError,'fdCount'):
                capture_footprint(VM(),selection,'after-test')

    def test_policy_requires_normal_mode_pin_finite_bounds_and_unique_keys(self):
        validate_policy(policy())
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / 'policy.json'
            file.write_text(json.dumps(policy()))
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            with self.assertRaises(ValueError): load_policy(file, digest, 'recovery')
            with self.assertRaises(ValueError): load_policy(file, '0' * 64, 'normal-operation')
            file.write_text(file.read_text().replace('"slackKiB": 4', '"slackKiB": 4, "slackKiB": 4'))
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                load_policy(file, hashlib.sha256(file.read_bytes()).hexdigest(), 'normal-operation')

    def test_policy_controller_admission_requires_exact_source_and_rejects_schedule_drift(self):
        import resource_assessment as assessment
        root = pathlib.Path(__file__).parent.parent
        body = (root / 'rig/endurance-window.py').read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), assessment.POLICY_CONTROLLER_SHA)
        self.assertEqual(assessment.scheduling_controller(
            {'rig/endurance-window.py': assessment.POLICY_CONTROLLER_SHA}, root), assessment.POLICY_CONTROLLER_SHA)
        before = b'next_renew=now()-clock_start+4*3600'
        self.assertIn(before, body)
        changed = body.replace(before, b'next_renew=now()-clock_start+1*3600')
        with self.assertRaisesRegex(ValueError, 'body unsupported'):
            assessment.scheduling_controller({'rig/endurance-window.py': hashlib.sha256(changed).hexdigest()}, root)


@unittest.skipUnless(sys.platform == 'linux', 'Linux controller and SIGINT fixtures')
class ResourceReplayExitTests(unittest.TestCase):
    def test_controller_exit_matrix_replays_resource_and_execution_failures(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            for case in controller_exit_cases():
                if not case['reachable']: continue
                with self.subTest(case=case['caseId']), contextlib.redirect_stdout(io.StringIO()):
                    report, hit = controller_exit_fixture(pathlib.Path(tmp)/case['caseId'], case)
                    view = replay_resources(report)
                    self.assertEqual(view['policyResourceVerdict'], report['policyResourceVerdict'])
                    self.assertEqual(sum(row['added'] for row in view['rows']), report['metrics']['windows'])
                    resource = case['opening']=='failed' or case['point']=='post-bookend-stop'
                    self.assertEqual(view['classification']=='resource-fail', resource)
                    self.assertTrue(report['error'].startswith('KeyboardInterrupt:' if case['interrupt'] else 'ValueError:'))
                    if resource:
                        self.assertIn('window-0002', ' '.join(view['policyResourceVerdict']['failures']))
                    else:
                        self.assertNotIn('resourceFailure', report)
                        self.assertFalse(view['policyResourceVerdict']['failFast'])
                        self.assertFalse(view['policyResourceVerdict']['earlyAbort'])
                    for row, prefix in zip(report['windows'], view['prefixes']):
                        if 'policyResourceVerdict' in row:
                            self.assertEqual(prefix, row['policyResourceVerdict'])

    def test_partial_rows_and_wrong_failure_claims_are_rejected(self):
        import contextlib
        import io
        case = next(row for row in controller_exit_cases() if row['caseId']=='series-add-continuation-passed-error')
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            report, _ = controller_exit_fixture(pathlib.Path(tmp)/'partial', case)
            for kind in ('non-terminal', 'no-error', 'count', 'failure-window'):
                with self.subTest(kind=kind):
                    changed = copy.deepcopy(report)
                    if kind=='non-terminal': changed['windows'][0].pop('policyResourceVerdict')
                    if kind=='no-error': changed.pop('error')
                    if kind=='count': changed['metrics']['windows']=0
                    if kind=='failure-window': changed['resourceFailure']=dict(window='window-0000',verdict={})
                    with self.assertRaises(ValueError): replay_resources(changed)

    def test_terminal_prefix_is_not_overwritten_by_close_input_error(self):
        import contextlib
        import io
        import test_endurance_window as harness
        case = next(row for row in controller_exit_cases() if row['caseId']=='opening-stop-continuation-failed-error')
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), \
                patch.dict(harness.TOOL['main'].__globals__, policy_unchanged=lambda _: False):
            report, _ = controller_exit_fixture(pathlib.Path(tmp)/'close-error', case)
            view = replay_resources(report)
            self.assertEqual(view['prefixes'][-1], report['resourceFailure']['verdict'])
            self.assertNotEqual(view['prefixes'][-1], view['policyResourceVerdict'])
            self.assertIn('resource review policy changed at close', view['policyResourceVerdict']['failures'])


if __name__ == '__main__': unittest.main()
