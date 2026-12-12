"""Controller boundary tests; fakes prove pin ordering, not VM endurance."""
import contextlib
import hashlib
import json
import os
import pathlib
import runpy
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from endurance import Series as RealSeries, verdict as real_verdict
from activity_metrics import PassCheckpoints as RealCheckpoints
from test_endurance import window, budget_window, budget_followup

TOOL=runpy.run_path(str(pathlib.Path(__file__).parent/'endurance-window.py'))


@unittest.skipUnless(sys.platform=='linux','Linux endurance controller required')
class EndurancePeerProfileTests(unittest.TestCase):
    def run_window(self, root, *, fail_at=None, load_error=None, managed=True, drift_final=False, with_luci=False, missing_sha=False, sticky_fail_at=None, operation_mode='recovery', hours=None, browser_fail_at=None, browser_exit=1, browser_log_cap_at=None, observe=False, continue_latency=False, raw_windows=None, case_failure=None, forwarding_failure=False, resource=False, resource_bookend_failure=None, clock_step=None, resource_policy_file=None, synthetic=False):
        events=[];clock=[0]
        original_save=TOOL['save_json']
        def write_json(file,value):
            original_save(file,{**value,'synthetic':True} if synthetic and isinstance(value,dict) else value)
        body=json.dumps(dict(synthetic=True)) if synthetic else '{}'
        profile=root/'profile.json';profile.write_text(body)
        wire=root/'wire.json';wire.write_text(body)
        proof=root/'managed.json';proof.write_text(body)
        pin=dict(path=str(proof),sha256=TOOL['fingerprint'](proof))
        args=['--profile',str(profile),'--out',str(root/'run'),'--wire-clients',str(wire),
            '--node','node','--browser','chrome','--wan','500','--lan','1000','--maintenance','--operation-mode',operation_mode]
        args+=['--smoke-minutes','1'] if hours is None else ['--hours',str(hours)]
        if observe:args+=['--observe-budget-failures']
        if continue_latency:args+=['--continue-latency-only-failures']
        if managed:args+=['--peer-profile',pin['path'],'--peer-profile-sha256',pin['sha256']]
        if missing_sha:args=args[:-2]
        if with_luci:args+=['--luci-preparation',str(proof),'--luci-artifact',str(proof),'--usign',str(proof)]
        if resource:
            from test_resource_review import policy
            resource_file=pathlib.Path(resource_policy_file) if resource_policy_file else root/'resource-policy.json'
            if not resource_policy_file:resource_file.write_text(json.dumps(policy()))
            args+=['--resource-review-policy',str(resource_file),'--resource-review-policy-sha256',TOOL['fingerprint'](resource_file)]
        loaded=dict(pin=pin)
        loader=Mock(side_effect=load_error) if load_error else Mock(return_value=loaded)
        class Guard:
            def __init__(self,vm,value,lease):
                self.assertions=(value is loaded,lease==42);events.append(('guard',self.assertions))
            def verify(self,label):
                events.append(('verify',label))
                if label==fail_at or drift_final and label=='final':raise ValueError('peer drift '+label)
                return dict(configSha256='pinned')
        class VM:
            def __init__(self,profile,out,report):self.out=out;self.report=report
            def save(self):write_json(self.out/'result.json',self.report)
            def ownership(self):events.append(('vm','ownership'))
            def check(self,label,ok):
                if not ok:raise ValueError(label)
            def run(self,*args):events.append(('vm','run'));return SimpleNamespace()
        latest=[raw_windows[0]['samples'][0] if raw_windows else None];window_index=[0]
        class Checkpoints:
            problems=[]
            def __init__(self):self.real=RealCheckpoints()
            def report(self):return self.real.report()
            def capture(self,vm,label,**kwargs):
                events.append(('checkpoint',label))
                if raw_windows:
                    self.real.add(label,{name:latest[0][name]['value'] for name in ('pppoe','binding')},**kwargs)
                    self.problems=self.real.problems;vm.report['activityMetrics']=self.real.report()
        class Series:
            def __init__(self,operation_mode):
                self.mode=operation_mode;events.append(('series-mode',operation_mode))
            def add(self,*args,**kwargs):
                if self.mode=='normal-operation' and kwargs.get('recovery_gap'):raise AssertionError('normal recovery gap')
                return dict(passed=True)
            def report(self):return dict(problems=[])
        class LuCI:
            def __init__(self,*args):pass
            def apply(self):events.append(('luci','apply'))
            def restore(self):events.append(('luci','restore'))
        def read(reader,label):
            events.append(('state',label))
            return dict(snapshot=dict(boot='same',rules='rules',routes='routes',links='links',vlans='vlans'),
                inventory=dict(sessions=[],assignments=[]),daemons=[],platform=[])
        def sticky(vm,reader,label,current):
            events.append(('sticky',label))
            row=dict(label=label,complete=False)
            vm.report.setdefault('stickyWitnesses',[]).append(row)
            if label==sticky_fail_at:raise ValueError('sticky cache drift '+label)
            row['complete']=True
            return current
        def run_case(plan,profile,directory,options,**kwargs):
            events.append(('case',directory.name));directory.mkdir()
            if raw_windows and plan['kind']=='latency':
                raw=raw_windows[window_index[0]];window_index[0]+=1;latest[0]=raw['samples'][-1]
                write_json(directory/'raw.json',raw)
                result=dict(complete=raw['complete'],rawComplete=raw['complete'],exitCode=0 if raw['complete'] else 1,
                    summaryPassed=raw['complete'],state='passed' if raw['complete'] else 'failed',
                    sourceUnchanged=True,profileUnchanged=True,inputsUnchanged=True,
                    rawSha256=TOOL['fingerprint'](directory/'raw.json'))
                if case_failure:result.update(case_failure)
                write_json(directory/'result.json',result);return result
            if forwarding_failure and directory.name.endswith('-forwarding'):
                write_json(directory/'result.json',dict(complete=False));return dict(complete=False)
            for name in ['result.json','raw.json']:write_json(directory/name,dict(complete=True))
            return dict(complete=True)
        def execute(argv,stdout,stderr,*args):
            stdout.write_bytes(b'');stderr.write_bytes(b'')
            if pathlib.Path(argv[0]).name==browser_fail_at:
                stderr.write_text('<3>WSL (1622655 - ) ERROR: UtilAcceptVsock:281: accept4 failed 110\n')
                events.append(('browser-failed',browser_fail_at));return browser_exit
            output=pathlib.Path(argv[0]);output.mkdir()
            write_json(output/'result.json',dict(complete=True));events.append(('browser',output.name))
            if output.name==browser_log_cap_at:
                with stderr.open('r+b') as stream:stream.truncate(TOOL['SPOOL_STDERR_CAP']+1)
            return 0
        def reconnect(argv,**kwargs):
            output=pathlib.Path(argv[argv.index('--out')+1]);output.mkdir()
            write_json(output/'result.json',dict(complete=True));events.append(('reconnect',output.name));return 0
        def now():clock[0]+=clock_step if clock_step is not None else (100 if hours is None else 1000);return clock[0]
        def resource_capture(vm,selection,label):
            from resource_review import CLOCK
            events.append(('resource-bookend',label))
            if label==resource_bookend_failure:raise ValueError('bookend identity changed')
            index=int(label.split('-')[1])
            if synthetic:vm.report['windows'][-1]['resourceReview']['bookends']['synthetic']=True
            times=[row.get('resourceMonotonicMs') for row in raw_windows[index]['samples']]
            times=[value for value in times if type(value) in (int,float)]
            return dict(identity=selection['policy']['identity'],clock=CLOCK,
                monotonicMs=min(times)-1 if label.endswith('-before') else max(times)+1)
        original_import=__import__
        def importing(name,*args,**kwargs):
            if not managed and name=='peer_profile':raise AssertionError('ordinary mode imported peer helper')
            return original_import(name,*args,**kwargs)
        globals_=TOOL['main'].__globals__
        with patch.dict(sys.modules,peer_profile=SimpleNamespace(load_managed_profile=loader,PeerProfileGuard=Guard,load_ordinary_profile=loader,OrdinaryPeerProfileGuard=Guard),
                luci_window=SimpleNamespace(LuCIWindow=LuCI)),\
                patch.dict(globals_,load_profile=lambda unused:dict(role='scale',name='bm-scale-s500'),
                    LabSession=VM,ReferenceState=lambda *args:SimpleNamespace(read=lambda label:read(None,label)),
                    PassCheckpoints=Checkpoints,Series=RealSeries if raw_windows else Series,capture_sticky=sticky,target_lock=lambda unused:contextlib.nullcontext(42),
                    source_hashes=lambda:{},browser_argv=lambda args,profile,out,*extra:[str(out)],
                    execute=execute,run_case=run_case,plan_case=lambda *args:dict(kind=args[0]),RECONNECT=reconnect,
                    now=now,daemon_identities=lambda unused:{},platform_identities=lambda unused:{},kernel_proof=lambda *args,**kwargs:{},
                    capture_identity=resource_capture,
                    save_json=write_json,
                    verdict=real_verdict if raw_windows else lambda report:dict(complete='error' not in report,enduranceAccepted=False)),\
                patch.object(TOOL['os'],'geteuid',return_value=0),patch.object(TOOL['os'],'setns',create=True),\
                patch('builtins.__import__',side_effect=importing):
            code=TOOL['main'](args)
        return code,json.loads((root/'run/result.json').read_text()),events,loader

    def test_budget_failure_default_stops_but_explicit_observation_keeps_failed_window(self):
        for observe,count in ((False,1),(True,2)):
            with self.subTest(observe=observe),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                code,report,events,_=self.run_window(root,operation_mode='normal-operation',observe=observe,
                    raw_windows=[budget_window(),budget_followup()])
                self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['enduranceAccepted'])
                self.assertEqual(len(report['windows']),count);self.assertFalse(report['windows'][0]['complete'])
                saved=json.loads((root/'run/window-0000/endurance-summary.json').read_text())
                self.assertFalse(saved['passed']);self.assertTrue(saved['problems'])
                self.assertEqual(events[-1],('verify','final'))
                if observe:
                    self.assertTrue(report['observationComplete']);self.assertEqual(report['overBudgetWindowCount'],1)
                    self.assertTrue(report['activityMetrics']['problems']);self.assertTrue(report['metrics']['problems'])
                    self.assertIn(('case','window-0000-forwarding'),events)
                    self.assertEqual(report['budgetObservations'][0]['rawSha256'],TOOL['fingerprint'](root/'run/window-0000/raw.json'))
                else:self.assertIn('continuous measurement',report['error'])

    def test_observer_mixed_failure_and_source_or_cleanup_error_stop_before_next_activity(self):
        for kind in ('resource','source','cleanup','sticky','peer','transport','unexpected-state'):
            raw=budget_window();failure=None;extra={}
            if kind=='resource':raw['samples'][7]['binding']['value']['rssKb']=40001
            if kind=='source':failure=dict(sourceUnchanged=False)
            if kind=='cleanup':failure=dict(error='owned child cleanup unproved')
            if kind=='transport':failure=dict(exitCode=254)
            if kind=='unexpected-state':failure=dict(state='interrupted')
            if kind=='sticky':extra['sticky_fail_at']='window-0000-state'
            if kind=='peer':extra['fail_at']='window-0000-after'
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',observe=True,
                    raw_windows=[raw,budget_followup()],case_failure=failure,with_luci=True,**extra)
                self.assertEqual(code,1);self.assertFalse(report['observationComplete']);self.assertIn('error',report)
                self.assertEqual(len(report['windows']),1)
                self.assertNotIn(('case','window-0000-forwarding'),events)
                self.assertIn(('luci','restore'),events);self.assertEqual(events[-1],('verify','final'))

    def test_observation_recovery_refuses_before_runtime_or_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            with self.assertRaises(SystemExit):self.run_window(root,observe=True)
            self.assertFalse((root/'run').exists())

    def test_observation_forwarding_failure_remains_terminal_and_all_green_is_diagnostic(self):
        for failure in (False,True):
            with self.subTest(forwarding=failure),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',observe=True,
                    raw_windows=[window(),window(21)],forwarding_failure=failure,with_luci=True)
                self.assertEqual(code,1);self.assertIs(report['complete'],False)
                self.assertIs(report['enduranceAccepted'],False);self.assertIs(report['performanceAccepted'],False)
                self.assertEqual(report['observationComplete'],not failure)
                self.assertEqual(report['overBudgetWindowCount'],0)
                if failure:
                    self.assertEqual(len(report['windows']),1);self.assertIn('forwarding complete',report['error'])
                self.assertIn(('luci','restore'),events);self.assertEqual(events[-1],('verify','final'))

    def test_prospective_duration_only_continues_but_strict_report_and_raw_stay_failed(self):
        import copy
        raws=[budget_window(),budget_followup()];before=copy.deepcopy(raws)
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            code,report,events,_=self.run_window(root,operation_mode='normal-operation',continue_latency=True,raw_windows=raws)
            self.assertEqual(code,1);self.assertEqual(len(report['windows']),2)
            self.assertFalse(report['complete']);self.assertFalse(report['enduranceAccepted']);self.assertFalse(report['performanceAccepted'])
            self.assertNotIn('diagnosticOnly',report);self.assertNotIn('observeBudgetFailures',report)
            self.assertTrue(report['observationComplete']);self.assertEqual(report['overBudgetWindowCount'],1)
            self.assertTrue(report['metrics']['problems']);self.assertTrue(report['activityMetrics']['problems'])
            self.assertIn(('case','window-0000-forwarding'),events)
            self.assertEqual(json.loads((root/'run/window-0000/raw.json').read_text()),before[0]);self.assertEqual(raws,before)
            self.assertFalse(json.loads((root/'run/window-0000/endurance-summary.json').read_text())['passed'])

    def test_prospective_all_green_uses_original_strict_verdict_not_diagnostic_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',continue_latency=True,
                raw_windows=[window(),window(21)])
            self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertTrue(report['observationComplete'])
            self.assertFalse(report['enduranceAccepted']);self.assertEqual(report['overBudgetWindowCount'],0)
            for key,value in real_verdict(report).items():self.assertEqual(report[key],value)
            self.assertNotIn('diagnosticOnly',report);self.assertNotIn('performanceAccepted',report)

    def test_prospective_mixed_failures_and_late_closure_are_terminal(self):
        for kind in ('resource','source','cleanup','sticky','peer','transport','unexpected-state','clock','final-peer','forwarding'):
            raw=budget_window();failure=None;extra={}
            if kind=='resource':raw['samples'][7]['binding']['value']['rssKb']=40001
            if kind=='source':failure=dict(sourceUnchanged=False)
            if kind=='cleanup':failure=dict(error='owned child cleanup unproved')
            if kind=='transport':failure=dict(exitCode=254)
            if kind=='unexpected-state':failure=dict(state='interrupted')
            if kind=='clock':raw['samples'][5]['at']=0
            if kind=='sticky':extra['sticky_fail_at']='window-0000-state'
            if kind=='peer':extra['fail_at']='window-0000-after'
            if kind=='final-peer':extra['drift_final']=True
            if kind=='forwarding':extra['forwarding_failure']=True
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',continue_latency=True,
                    raw_windows=[raw,budget_followup()],case_failure=failure,with_luci=True,**extra)
                self.assertEqual(code,1);self.assertFalse(report['observationComplete']);self.assertFalse(report['complete'])
                self.assertIn('error',report);self.assertIn(('luci','restore'),events)
                if kind!='final-peer':self.assertEqual(len(report['windows']),1)
                if kind not in ('final-peer','forwarding'):self.assertNotIn(('case','window-0000-forwarding'),events)

    def test_prospective_resource_growth_review_stops_before_next_activity(self):
        original=RealSeries.report
        def growth(series):return {**original(series),'resourceGrowthReviewRequired':True}
        with tempfile.TemporaryDirectory() as directory,patch.object(RealSeries,'report',growth):
            code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',continue_latency=True,
                raw_windows=[window(),window(21)])
            self.assertEqual(code,1);self.assertFalse(report['observationComplete'])
            self.assertIn('resource growth review',report['error']);self.assertEqual(len(report['windows']),1)
            self.assertNotIn(('case','window-0000-forwarding'),events)

    def test_policy_continuation_and_shadow_allow_four_kib_and_preserve_strict_flags(self):
        from test_resource_review import policy_raw_window
        for observe in (False,True):
            raws=[policy_raw_window(index*21,2124 if index<3 else 2128) for index in range(12)]
            with self.subTest(observe=observe),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',
                    hours=1,clock_step=200,resource=True,observe=observe,continue_latency=not observe,raw_windows=raws)
                self.assertNotIn('error',report)
                self.assertGreaterEqual(len(report['windows']),6)
                self.assertTrue(report['policyResourceVerdict']['resourceAccepted'])
                self.assertTrue(report['metrics']['resourceGrowthReviewRequired'])
                for row in report['windows']:
                    self.assertFalse(row['policyResourceVerdict']['earlyAbort'])
                    self.assertFalse(row['policyResourceVerdict']['failFast'])
                self.assertEqual(report['complete'],real_verdict(report)['complete'])

    def test_policy_cap_and_identity_fail_fast_at_exact_window_and_clean_up(self):
        from test_resource_review import policy_raw_window
        for kind in ('cap','identity','unread'):
            raws=[policy_raw_window(index*21) for index in range(12)]
            process=raws[2]['samples'][0]['platformProcesses']['odhcpd'][0]
            if kind=='cap':process['status']=process['status'].replace('VmRSS: 2124 kB','VmRSS: 2137 kB')
            if kind=='identity':process['path']='/proc/13'
            if kind=='unread':process['status']=None
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',
                    hours=1,clock_step=200,resource=True,continue_latency=True,raw_windows=raws,with_luci=True)
                self.assertEqual(code,1)
                self.assertEqual(len(report['windows']),3)
                self.assertEqual(report['resourceFailure']['window'],'window-0002')
                self.assertTrue(report['policyResourceVerdict']['failFast'])
                self.assertFalse(report['observationComplete'])
                self.assertNotIn(('case','window-0002-forwarding'),events)
                self.assertIn(('luci','restore'),events)

    def test_policy_opening_identity_failure_stops_before_collecting_window(self):
        from test_resource_review import policy_raw_window
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',
                hours=1,resource=True,continue_latency=True,raw_windows=[policy_raw_window()],
                resource_bookend_failure='window-0000-resource-before',with_luci=True)
            self.assertEqual(code,1)
            self.assertTrue(report['policyResourceVerdict']['failFast'])
            self.assertNotIn(('case','window-0000'),events)
            self.assertIn(('luci','restore'),events)

    def test_policy_wall_jump_preserves_resource_proof_but_original_duration_gate_stops(self):
        from test_resource_review import policy_raw_window
        for wall in (1,50000):
            raw=policy_raw_window();raw['samples'][5]['at']=wall
            with self.subTest(wall=wall),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',
                    resource=True,continue_latency=True,raw_windows=[raw,policy_raw_window(21)])
                self.assertEqual(code,1)
                self.assertIn('observation sample timestamps unread or reversed',report['error'])
                self.assertTrue(report['windows'][0]['resourceReview']['check']['verified'])
                self.assertFalse(report['policyResourceVerdict']['failFast'])
                self.assertFalse(report['policyResourceVerdict']['earlyAbort'])
                self.assertNotIn('resourceFailure',report)
                self.assertFalse(report['observationComplete'])

    def test_prospective_requires_explicit_normal_mode_and_excludes_observe(self):
        for mode,observe in [('recovery',False),('normal-operation',True),('unknown',False)]:
            with self.subTest(mode=mode,observe=observe),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                with self.assertRaises(SystemExit):self.run_window(root,operation_mode=mode,observe=observe,continue_latency=True)
                self.assertFalse((root/'run').exists())

    def test_managed_peer_is_checked_around_windows_and_each_existing_activity(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,loader=self.run_window(pathlib.Path(directory))
        self.assertEqual(code,0);self.assertTrue(report['complete'])
        self.assertIn(('guard',(True,True)),events)
        self.assertLess(events.index(('verify','initial')),events.index(('vm','run')))
        for label in ['window-0000','window-0000-renew','window-0000-reconnect',
                'window-0000-browser','window-0000-forwarding']:
            self.assertIn(('verify',label+'-before'),events)
            self.assertIn(('verify',label+'-after'),events)
        self.assertEqual(events[-1],('verify','final'))
        self.assertTrue(report['inputsUnchanged']);loader.assert_called_once()

    def test_initial_and_window_drift_stop_before_next_action_and_final_keeps_first_error(self):
        for label in ['initial','window-0000-before','window-0000-after','window-0000-reconnect-after','final']:
            with self.subTest(label=label),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),fail_at=label,drift_final=True,with_luci=True)
                self.assertEqual(code,1);self.assertFalse(report['complete'])
                self.assertEqual(report['error'],'ValueError: peer drift '+label)
                self.assertIn('final',report['peerProfileError'])
                self.assertIn(('luci','restore'),events)
                if label=='initial':self.assertFalse(any(event[0] in ('vm','case','reconnect') for event in events))
                if label=='window-0000-before':self.assertFalse(any(event[0]=='case' for event in events))
                if label=='window-0000-after':self.assertFalse(any(event[0]=='reconnect' for event in events))

    def test_invalid_closed_proof_fails_before_output_or_runtime_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            with self.assertRaisesRegex(ValueError,'hash mismatch'):
                self.run_window(root,load_error=ValueError('hash mismatch'))
            self.assertFalse((root/'run').exists())

    def test_missing_proof_hash_fails_before_output_or_runtime_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            with self.assertRaises(SystemExit):self.run_window(root,missing_sha=True)
            self.assertFalse((root/'run').exists())

    def test_ordinary_mode_never_loads_or_checks_managed_peer(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,loader=self.run_window(pathlib.Path(directory),managed=False)
        self.assertEqual(code,0);loader.assert_not_called();self.assertNotIn('peerProfile',report)
        self.assertFalse(any(event[0] in ('guard','verify') for event in events))


    def test_sticky_cache_failure_blocks_next_action_and_keeps_luci_cleanup_and_final_guard(self):
        for label in ('before','window-0000-state','window-0000-after-activities'):
            with self.subTest(label=label),tempfile.TemporaryDirectory() as directory:
                code,report,events,_=self.run_window(pathlib.Path(directory),sticky_fail_at=label,with_luci=True)
                self.assertEqual(code,1);self.assertFalse(report['complete'])
                self.assertEqual(report['error'],'ValueError: sticky cache drift '+label)
                self.assertFalse(report['stickyWitnesses'][-1]['complete'])
                self.assertIn(('luci','restore'),events);self.assertEqual(events[-1],('verify','final'))
                if label=='before':self.assertFalse(any(e[0] in ('case','reconnect') for e in events))
                if label=='window-0000-state':self.assertFalse(any(e[0]=='reconnect' for e in events))

    def test_every_existing_state_boundary_has_sticky_witness_and_peer_read_brackets(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory))
        self.assertEqual(code,0)
        for row in report['stickyWitnesses']:
            label=row['label'];self.assertTrue(row['complete'])
            self.assertLess(events.index(('verify',label+'-before-read')),events.index(('sticky',label)))
            self.assertLess(events.index(('sticky',label)),events.index(('verify',label+'-after-read')))
        self.assertEqual([r['label'] for r in report['stickyWitnesses']],
            ['before','window-0000-state','window-0000-after-activities','window-0001-state'])
    def test_normal_scheduler_never_reconnects_initially_or_after_six_hours(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),operation_mode='normal-operation',hours=24)
        self.assertEqual(code,0);self.assertEqual(report['operationMode'],'normal-operation')
        self.assertIs(report['afterFaultAcceptance'],False);self.assertIn('ordinary 24-hour',report['scope'])
        self.assertGreaterEqual(report['observedSeconds'],86400)
        self.assertFalse(any(e[0]=='reconnect' for e in events));self.assertFalse(any(e.get('kind')=='reconnect' for e in report['activities']))
        self.assertIn(('series-mode','normal-operation'),events)
        self.assertTrue(any(e[0]=='sticky' for e in events));self.assertEqual(events[-1],('verify','final'))
        for kind in ('forwarding','dhcp-renew','browser'):self.assertTrue(any(e['kind']==kind for e in report['activities']))
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),hours=24)
        self.assertEqual(code,0);self.assertEqual(report['operationMode'],'recovery')
        self.assertGreaterEqual(sum(e[0]=='reconnect' for e in events),3)

    def test_unknown_window_operation_mode_refuses_before_output_or_runtime_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            with self.assertRaises(SystemExit):self.run_window(root,operation_mode='unknown')
            self.assertFalse((root/'run').exists())

    def test_browser_failure_missing_report_retains_command_and_luci_final_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),browser_fail_at='window-0000-browser',
                browser_exit=1,with_luci=True,drift_final=True,operation_mode='normal-operation')
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['enduranceAccepted'])
        event=next(e for e in report['activities'] if e['kind']=='browser')
        self.assertEqual(event['exitCode'],1);self.assertFalse(event['resultAvailable']);self.assertFalse(event['complete'])
        self.assertEqual(event['stdout']['bytes'],0);self.assertGreater(event['stderr']['bytes'],0)
        self.assertIn('BrowserCommandError: browser command exit 1',report['error'])
        self.assertIn('FileNotFoundError',event['resultError']);self.assertIn('peer drift final',report['peerProfileError'])
        self.assertIn(('verify','window-0000-browser-after'),events);self.assertIn(('luci','restore'),events)
        self.assertEqual(events[-1],('verify','final'));self.assertFalse(any(e==('case','window-0000-forwarding') for e in events))

    def test_preflight_missing_report_failure_stops_before_vm_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),browser_fail_at='browser-preflight',with_luci=True)
        self.assertEqual(code,1);self.assertFalse(report['browserPreflight']['complete'])
        self.assertEqual(report['browserPreflight']['exitCode'],1);self.assertIn('browser command exit 1',report['error'])
        self.assertFalse(any(e==('vm','run') or e==('luci','apply') or e[0]=='case' for e in events))
        self.assertIn(('luci','restore'),events);self.assertEqual(events[-1],('verify','final'))

    def test_successful_browser_with_capped_log_fails_closed_and_keeps_existing_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            code,report,events,_=self.run_window(pathlib.Path(directory),browser_log_cap_at='window-0000-browser',
                with_luci=True,operation_mode='normal-operation')
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['enduranceAccepted'])
        event=next(e for e in report['activities'] if e['kind']=='browser')
        self.assertEqual(event['exitCode'],0);self.assertTrue(event['childComplete']);self.assertFalse(event['complete'])
        self.assertTrue(event['stderr']['capped']);self.assertNotIn('sha256',event['stderr'])
        self.assertIn(('verify','window-0000-browser-after'),events);self.assertIn(('luci','restore'),events)
        self.assertEqual(events[-1],('verify','final'));self.assertFalse(any(e==('case','window-0000-forwarding') for e in events))


@unittest.skipUnless(sys.platform=='linux','Linux physical spool identity API required')
class BrowserCommandEvidenceTests(unittest.TestCase):
    def boundary(self, root, *, code=0, report='{"complete":true}', command_error=None, after_error=None,
                 prepare_outputs=None, save_failure_at=None, pin_override=None):
        target=root/'browser';stdout=root/'browser.stdout';stderr=root/'browser.stderr'
        argv=['checked-node','checked-browser','--out',str(target)];record={};saved=[];calls=[];after_calls=[]
        def execute(actual,out,err,timeout,mode,role):
            calls.append((actual,timeout,mode,role));out.write_bytes(b'')
            err.write_bytes(b'WSL accept4 failed 110\n'+b'x'*70000)
            if report is not None:
                target.mkdir();(target/'result.json').write_text(report)
            if prepare_outputs is not None:prepare_outputs(target,out,err)
            if command_error is not None:raise command_error
            return code
        def after():
            after_calls.append(True)
            if after_error is not None:raise after_error
        def save():
            saved.append(json.loads(json.dumps(record)))
            if len(saved)==save_failure_at:raise OSError('injected report save failure')
        overrides=dict(execute=execute)
        if pin_override is not None:overrides['_spool_pin']=pin_override
        with patch.dict(TOOL['browser_command'].__globals__,**overrides):
            try:
                result=TOOL['browser_command'](argv,target,stdout,stderr,600,record,
                    save,after)
                error=None
            except (Exception,KeyboardInterrupt) as failure:result=None;error=failure
        return record,saved,calls,after_calls,result,error

    def test_nonzero_missing_report_retains_exit_and_raw_log_pins_before_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);record,saved,calls,after,_,error=self.boundary(root,code=1,report=None)
            self.assertEqual(record['stderr']['sha256'],hashlib.sha256((root/'browser.stderr').read_bytes()).hexdigest())
        self.assertIsInstance(error,TOOL['BrowserCommandError']);self.assertIn('browser command exit 1',str(error))
        self.assertFalse(record['resultAvailable']);self.assertIn('FileNotFoundError',record['resultError'])
        self.assertEqual(record['exitCode'],1);self.assertEqual(record['stdout']['bytes'],0)
        self.assertGreater(record['stderr']['bytes'],65536);self.assertNotIn('text',record['stderr'])
        self.assertFalse(saved[-1]['complete']);self.assertEqual(saved[-1],json.loads(json.dumps(record)))
        self.assertEqual(len(calls),1);self.assertEqual(calls[0][1:],(600,'observe','scale'));self.assertEqual(after,[True])

    def test_nonzero_exit_cannot_be_overridden_by_complete_child_report(self):
        with tempfile.TemporaryDirectory() as directory:
            record,_,_,_,_,error=self.boundary(pathlib.Path(directory),code=7)
        self.assertTrue(record['resultAvailable']);self.assertTrue(record['childComplete']);self.assertFalse(record['complete'])
        self.assertIn('browser command exit 7',str(error))

    def test_zero_exit_requires_present_valid_complete_report(self):
        for child in (None,'{broken','[]','{"complete":false}'):
            with self.subTest(child=child),tempfile.TemporaryDirectory() as directory:
                record,saved,_,after,_,error=self.boundary(pathlib.Path(directory),report=child)
                self.assertIsInstance(error,TOOL['BrowserCommandError']);self.assertIn('browser command exit 0',str(error))
                self.assertFalse(record['complete']);self.assertEqual(record['exitCode'],0)
                self.assertEqual(record['resultAvailable'],child is not None);self.assertEqual(saved[-1],json.loads(json.dumps(record)));self.assertEqual(after,[True])

    def test_timeout_keeps_original_exception_and_retained_log_and_report_evidence(self):
        timeout=subprocess.TimeoutExpired(['checked-node'],600)
        with tempfile.TemporaryDirectory() as directory:
            record,saved,_,after,_,error=self.boundary(pathlib.Path(directory),report=None,command_error=timeout)
        self.assertIs(error,timeout);self.assertIsNone(record['exitCode']);self.assertIn('TimeoutExpired',record['commandError'])
        self.assertIn('FileNotFoundError',record['resultError']);self.assertTrue(record['stderr']['available'])
        self.assertEqual(after,[]);self.assertEqual(saved[-1],json.loads(json.dumps(record)));self.assertFalse(record['complete'])

    def test_after_peer_failure_is_secondary_to_nonzero_command(self):
        with tempfile.TemporaryDirectory() as directory:
            record,_,_,after,_,error=self.boundary(pathlib.Path(directory),code=1,report=None,after_error=ValueError('peer drift'))
        self.assertIn('browser command exit 1',str(error));self.assertEqual(record['secondaryErrors'][-1],'ValueError: peer drift')
        self.assertTrue(any('FileNotFoundError' in entry for entry in record['secondaryErrors']))
        self.assertEqual(after,[True]);self.assertFalse(record['complete'])

    def test_after_peer_failure_remains_primary_after_successful_command(self):
        failure=ValueError('peer drift')
        with tempfile.TemporaryDirectory() as directory:
            record,_,_,after,_,error=self.boundary(pathlib.Path(directory),after_error=failure)
        self.assertIs(error,failure);self.assertFalse(record['complete']);self.assertNotIn('secondaryErrors',record);self.assertEqual(after,[True])

    def test_successful_command_retains_existing_complete_contract_without_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            record,saved,calls,after,result,error=self.boundary(pathlib.Path(directory))
        self.assertIsNone(error);self.assertTrue(record['complete']);self.assertEqual(result,{'complete':True})
        self.assertEqual(record['exitCode'],0);self.assertEqual(len(calls),1);self.assertEqual(after,[True]);self.assertEqual(saved[-1],json.loads(json.dumps(record)))

    def test_oversized_log_has_cap_status_without_complete_or_prefix_hash(self):
        def oversized(target,out,err):
            with err.open('r+b') as stream:stream.truncate(TOOL['SPOOL_STDERR_CAP']+1)
        with tempfile.TemporaryDirectory() as directory:
            record,_,calls,after,_,error=self.boundary(pathlib.Path(directory),code=1,prepare_outputs=oversized)
        self.assertIn('browser command exit 1',str(error));self.assertEqual(len(calls),1);self.assertEqual(after,[True])
        self.assertTrue(record['stderr']['capped']);self.assertTrue(record['stderr']['truncated'])
        self.assertFalse(record['stderr']['complete']);self.assertNotIn('sha256',record['stderr'])
        self.assertEqual(record['stderr']['observedBytes'],TOOL['SPOOL_STDERR_CAP']+1)

    def test_log_growth_during_real_read_refuses_hash_and_preserves_command_failure(self):
        original_read=os.read;grew=[]
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            def growing(fd,count):
                block=original_read(fd,count)
                if block and not grew:
                    with (root/'browser.stderr').open('ab') as stream:stream.write(b'new child output')
                    grew.append(True)
                return block
            with patch.object(os,'read',side_effect=growing):
                record,_,_,after,_,error=self.boundary(root,code=7)
        self.assertEqual(grew,[True]);self.assertIn('browser command exit 7',str(error));self.assertEqual(after,[True])
        self.assertFalse(record['stderr']['complete']);self.assertTrue(record['stderr']['truncated'])
        self.assertIn('identity changed',record['stderr']['readError']);self.assertNotIn('sha256',record['stderr'])

    def test_fifo_and_directory_logs_refuse_before_open_and_still_check_peer(self):
        for kind in ('fifo','directory'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                def nonregular(target,out,err):
                    err.unlink()
                    if kind=='fifo':os.mkfifo(err)
                    else:err.mkdir()
                record,_,_,after,_,error=self.boundary(pathlib.Path(directory),code=1,prepare_outputs=nonregular)
                self.assertIn('browser command exit 1',str(error));self.assertEqual(after,[True])
                self.assertFalse(record['stderr']['complete']);self.assertNotIn('sha256',record['stderr'])
                self.assertIn('regular/single-link/byte bound',record['stderr']['readError'])

    def test_diagnostic_deadline_marks_incomplete_without_waiting_or_hiding_exit(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(TOOL['time'],'monotonic',side_effect=[0,6,6,6]):
            record,_,_,after,_,error=self.boundary(pathlib.Path(directory),code=1)
        self.assertIn('browser command exit 1',str(error));self.assertEqual(after,[True])
        for name in ('stdout','stderr'):
            self.assertIn('TimeoutError',record[name]['readError']);self.assertTrue(record[name]['truncated'])
            self.assertFalse(record[name]['complete']);self.assertNotIn('sha256',record[name])

    def test_post_command_save_failures_remain_secondary_and_never_skip_peer_after(self):
        for failure_at in (2,3,4):
            with self.subTest(save=failure_at),tempfile.TemporaryDirectory() as directory:
                record,_,calls,after,_,error=self.boundary(pathlib.Path(directory),code=7,save_failure_at=failure_at)
                self.assertIn('browser command exit 7',str(error));self.assertEqual(record['exitCode'],7)
                self.assertFalse(record['complete']);self.assertEqual(after,[True]);self.assertEqual(len(calls),1)
                self.assertIn('OSError: injected report save failure',record['secondaryErrors'])

    def test_log_read_failure_is_secondary_to_exit_and_after_peer_still_runs(self):
        actual_pin=TOOL['_spool_pin']
        def denied(path,cap,deadline):
            if path.name=='browser.stderr':raise PermissionError('injected log read refusal')
            return actual_pin(path,cap,deadline)
        with tempfile.TemporaryDirectory() as directory:
            record,_,_,after,_,error=self.boundary(pathlib.Path(directory),code=7,pin_override=denied)
        self.assertIn('browser command exit 7',str(error));self.assertEqual(after,[True])
        self.assertFalse(record['stderr']['complete']);self.assertNotIn('sha256',record['stderr'])
        self.assertIn('PermissionError: injected log read refusal',record['secondaryErrors'])

    def test_timeout_remains_original_when_save_and_diagnostic_read_also_fail(self):
        timeout=subprocess.TimeoutExpired(['checked-node'],600)
        def denied(*args):raise PermissionError('injected diagnostic read refusal')
        with tempfile.TemporaryDirectory() as directory:
            record,_,calls,after,_,error=self.boundary(pathlib.Path(directory),command_error=timeout,
                save_failure_at=2,pin_override=denied)
        self.assertIs(error,timeout);self.assertIsNone(record['exitCode']);self.assertEqual(after,[]);self.assertEqual(len(calls),1)
        self.assertIn('OSError: injected report save failure',record['secondaryErrors'])
        self.assertTrue(any('PermissionError' in entry for entry in record['secondaryErrors']))

    def test_oversized_and_deep_malformed_reports_never_hide_nonzero_or_skip_peer(self):
        def oversized(target,out,err):
            with (target/'result.json').open('r+b') as stream:stream.truncate(TOOL['BROWSER_REPORT_CAP']+1)
        for report,prepare,expected in (('{"complete":true}',oversized,None),
                ('['*80+'0'+']'*80,None,'must be one JSON object'),
                ('['*80+'0'+']'*79,None,'JSONDecodeError')):
            with self.subTest(expected=expected),tempfile.TemporaryDirectory() as directory:
                record,saved,calls,after,result,error=self.boundary(pathlib.Path(directory),code=7,report=report,prepare_outputs=prepare)
                self.assertIsInstance(error,TOOL['BrowserCommandError']);self.assertIn('browser command exit 7',str(error))
                self.assertEqual(record['exitCode'],7);self.assertEqual(after,[True]);self.assertEqual(len(calls),1)
                self.assertFalse(record['complete']);self.assertIsNone(result);self.assertTrue(record['resultAvailable'])
                self.assertIn('resultError',record);self.assertEqual(saved[-1],json.loads(json.dumps(record)))
                self.assertIn(record['resultError'],record['secondaryErrors'])
                if prepare:
                    self.assertTrue(record['resultEvidence']['capped']);self.assertNotIn('sha256',record['resultEvidence'])
                else:
                    self.assertIn(expected,record['resultError']);self.assertTrue(record['resultEvidence']['complete'])
                    self.assertEqual(record['sha256'],hashlib.sha256(report.encode()).hexdigest())
