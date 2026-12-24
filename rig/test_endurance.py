import copy
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from endurance import (Series, verdict, NORMAL_FAULT_MARKERS, duration_observation,
    observation_metrics_problems, observation_activity_problems)
from latency_summary import summarize
from activity_metrics import PassCheckpoints
from test_rig_tools import measured
from test_pass_totals import totals

RIG=pathlib.Path(__file__).parent


def window(offset=0, gap=None, fd_increase=0):
    raw=measured()
    raw.update(guestBootId='same-guest',hostContext={'boot':'same-host'},configurationHashes='config',
               installedSourceHashes='module',platformSourceHashes='firmware',nativeModuleHash='native',installedPackages='packages')
    prefix=[2]*offset
    if gap is not None: prefix[20]=gap
    for i,row in enumerate(raw['samples']):
        for name in ['pppoe','binding']:
            row[name]['value'].update(ticks=offset+i+1,passTotals=totals(prefix+[2]*(i+1)))
        for process in row['processes']: process['fdCount']=4+fd_increase
    return raw


def budget_window(offset=0, *, censored=False):
    raw=window(offset)
    durations=[2]*(offset+20+int(censored))
    durations[offset+10]=4095
    for i,sample in enumerate(raw['samples']):
        through=offset+i+1+int(censored and i>=10)
        sample['binding']['value']['passTotals']=totals(durations[:through])
        sample['binding']['value']['ticks']=through
        sample['binding']['value']['timings']['totalMs']=2 if censored else durations[offset+i]
    raw.update(complete=False,problems=[
        'binding: 1 cumulative overBudget attempts in measurement window'])
    if not censored:raw['problems'].insert(0,f'binding pass {offset+11}: 4095 ms exceeds 3000 ms')
    return raw


def budget_followup(offset=21):
    raw=window(offset)
    for i,sample in enumerate(raw['samples']):
        durations=[2]*(offset+i+1);durations[10]=4095
        sample['binding']['value']['passTotals']=totals(durations)
    return raw


class ObserveBudgetTests(unittest.TestCase):
    def test_optional_dump_omission_requires_every_skipped_sample_and_retained_raw_replays(self):
        reason='aggregate dump requires a separate disruptive measurement'
        raw=window();raw['missingMeasurements']=[reason]
        skipped=dict(ok=None,skipped=True,ms=None,bytes=None,reason=reason,interfaces=None)
        for sample in raw['samples']:sample['dump']=copy.deepcopy(skipped)
        self.assertEqual(duration_observation(raw)['problems'],[])
        for kind in ('unknown','mixed','requested','failed','missing-sample','wrong-reason','partial','untyped-skip'):
            changed=copy.deepcopy(raw)
            if kind=='unknown':changed['missingMeasurements']=['unread']
            if kind=='mixed':changed['missingMeasurements'].append('unread')
            if kind=='requested':changed['samples'][4]['dump']=dict(ok=True,ms=1,bytes=7,interfaces=[])
            if kind=='failed':changed['samples'][4]['dump']=dict(ok=False,skipped=False)
            if kind=='missing-sample':changed['samples'][4].pop('dump')
            if kind=='wrong-reason':changed['samples'][4]['dump']['reason']='unread'
            if kind=='partial':changed['samples'][4]['sessions']['ok']=False
            if kind=='untyped-skip':changed['samples'][4]['dump']['skipped']=1
            with self.subTest(kind=kind),self.assertRaises(ValueError):duration_observation(changed)
        # Optional external retained evidence augments the always-run fixtures.
        # It is never copied into public source, silently substituted or edited.
        fixture=os.environ.get('BM_ENDURANCE_RAW_REPLAY')
        expected=os.environ.get('BM_ENDURANCE_RAW_REPLAY_SHA256')
        self.assertEqual(bool(fixture),bool(expected),'retained raw replay path and SHA required together')
        if fixture:
            path=pathlib.Path(fixture)
            self.assertFalse(path.is_symlink());self.assertTrue(path.is_file())
            with path.open('rb') as stream:body=stream.read(16*1024**2+1)
            self.assertLessEqual(len(body),16*1024**2)
            digest=hashlib.sha256(body).hexdigest();self.assertEqual(digest,expected)
            retained=json.loads(body);before=copy.deepcopy(retained)
            self.assertIs(retained['complete'],True);self.assertEqual(retained['missingMeasurements'],[reason])
            proof=duration_observation(retained)
            self.assertEqual(proof['problems'],[])
            self.assertTrue(all(row['overBudget']==0 for row in proof['passes'].values()))
            self.assertEqual(retained,before)
            with path.open('rb') as stream:closing=stream.read(16*1024**2+1)
            self.assertLessEqual(len(closing),16*1024**2)
            self.assertEqual(hashlib.sha256(closing).hexdigest(),digest)
            print(json.dumps(dict(retainedRawReplay=True,sha256=digest,bytes=len(body),
                pollSamples=len(retained['samples']),passed=True)))

    def test_exact_duration_failure_preserves_failed_raw_and_timestamps(self):
        raw=budget_window();before=copy.deepcopy(raw);series=Series('normal-operation')
        summary=series.add(raw);proof=duration_observation(raw)
        self.assertEqual(raw,before);self.assertFalse(summary['passed'])
        self.assertEqual(proof['passes']['binding']['overBudget'],1)
        self.assertEqual(proof['passes']['binding']['attemptRange'],[1,20])
        self.assertEqual(proof['passes']['binding']['observedOverruns'],[
            dict(key=11,ms=4095,observedAt=raw['samples'][10]['at'])])
        self.assertEqual(proof['firstObservedAt'],raw['samples'][0]['at'])
        self.assertEqual(observation_metrics_problems(series.report(),[proof]),[])
        self.assertTrue(series.report()['problems']);self.assertFalse(series.report()['allWindowsPassed'])

    def test_censored_intervening_overrun_is_counted_without_inventing_duration(self):
        raw=budget_window(censored=True);proof=duration_observation(raw)
        self.assertEqual(proof['passes']['binding']['overBudget'],1)
        self.assertEqual(proof['passes']['binding']['observedOverruns'],[])
        self.assertEqual(proof['passes']['binding']['overrunIntervals'],[dict(afterPoll=9,throughPoll=10,count=1)])

    def test_mixed_partial_resource_clock_identity_or_unproved_failures_refuse(self):
        for kind in ('rpc','rss','memory','boot','clock','counter','error','missing','fabricated','empty-incomplete','false-complete','timestamp'):
            raw=budget_window()
            if kind=='rpc':raw['samples'][4]['sessions']['ok']=False
            if kind=='rss':raw['samples'][4]['binding']['value']['rssKb']=40001
            if kind=='memory':raw['samples'][4]['memory']='MemTotal: 2000000 kB\nMemAvailable: 1 kB\n'
            if kind=='boot':raw['guestBootId']=''
            if kind=='clock':raw['samples'][4]['binding']['value']['passTotals']['clock']='realtime'
            if kind=='counter':raw['samples'][4]['binding']['value']['passTotals']['attempts']+=1
            if kind=='error':raw['error']='cleanup failed'
            if kind=='missing':raw['missingMeasurements']=['unread']
            if kind=='fabricated':raw['problems'].append('binding pass 999: 9000 ms exceeds 3000 ms')
            if kind=='empty-incomplete':raw=window();raw['complete']=False
            if kind=='false-complete':raw['complete']=True
            if kind=='timestamp':raw['samples'][4]['at']=None
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                Series('normal-operation').add(raw)
                duration_observation(raw)

    def test_gap_and_checkpoint_overruns_keep_other_failures_fatal(self):
        series=Series('normal-operation');raw=window();series.add(raw);proofs=[duration_observation(raw)]
        second=window(21,gap=4000);series.add(second);proofs.append(duration_observation(second))
        self.assertEqual(observation_metrics_problems(series.report(),proofs),[])
        metrics=series.report();metrics['gaps'][0]['passes']['pppoe']['unread']=1
        metrics['gaps'][0]['passes']['pppoe']['completed']-=1
        metrics['problems'].append('pppoe: 1 unread between measurement windows')
        with self.assertRaisesRegex(ValueError,'unread/error/clock'):observation_metrics_problems(metrics,proofs)
        cp=PassCheckpoints();over=budget_window()
        cp.add('initial',{name:over['samples'][0][name]['value'] for name in ('pppoe','binding')})
        cp.add('after',{name:over['samples'][-1][name]['value'] for name in ('pppoe','binding')})
        activity=cp.report();self.assertTrue(activity['problems'])
        self.assertEqual(observation_activity_problems(activity),[])
        activity['problems'].append('after: binding 1 errors')
        self.assertEqual(observation_activity_problems(activity),['after: binding 1 errors'])

    def test_between_window_boot_or_source_drift_cannot_be_admitted(self):
        for key in ('guestBootId','installedSourceHashes'):
            series=Series('normal-operation');raw=budget_window();series.add(raw)
            admitted=[duration_observation(raw)];second=budget_followup();second[key]='changed'
            series.add(second);admitted.append(duration_observation(second))
            with self.subTest(key=key):self.assertEqual(observation_metrics_problems(series.report(),admitted),[
                'boot, process, workload, configuration or source changed between windows'])

    def test_diagnostic_mode_can_never_accept_even_if_every_window_passed(self):
        report=EnduranceTests().normal_report()
        self.assertTrue(verdict(report)['enduranceAccepted'])
        report.update(observeBudgetFailures=True,budgetObservations=[dict(problems=[]) for unused in report['windows']])
        result=verdict(report)
        self.assertTrue(result['observationComplete']);self.assertTrue(result['diagnosticOnly'])
        for key in ('complete','enduranceAccepted','performanceAccepted'):self.assertIs(result[key],False)
        for change in (dict(inputsUnchanged=False),dict(error='forwarding'),dict(continuousIdentities=False),dict(budgetObservations=[])):
            self.assertFalse(verdict({**report,**change})['observationComplete'])
        for activity in (None,[],'unread'):
            with self.subTest(activityMetrics=activity):
                result=verdict({**report,'activityMetrics':activity})
                for key in ('complete','enduranceAccepted','performanceAccepted','observationComplete'):
                    self.assertIs(result[key],False)


class EnduranceTests(unittest.TestCase):
    def test_inter_window_passes_are_counted_and_raw_rows_not_retained(self):
        series=Series();one=window();two=window(21)
        self.assertTrue(series.add(one)['passed']);self.assertTrue(series.add(two)['passed'])
        result=series.report()
        self.assertEqual(result['passes']['pppoe']['distribution']['samples'],40)
        self.assertEqual(result['passes']['pppoe']['distribution']['p95'],2)
        self.assertNotIn('sessions',series.first);self.assertNotIn('samples',series.windows[0])
        one['samples'][0]['pppoe']['value']['passTotals']['attempts']=-1
        self.assertEqual(series.report(),result)

    def test_fast_last_pass_cannot_hide_overrun_between_windows(self):
        series=Series();series.add(window());series.add(window(21,gap=4000))
        result=series.report()
        self.assertFalse(result['allWindowsPassed'])
        self.assertEqual(result['passes']['pppoe']['outcomes']['overBudget'],1)
        self.assertTrue(any('between measurement windows' in p for p in result['problems']))

    def test_recovery_unread_is_retained_and_only_allowed_with_an_explicit_verified_gap(self):
        for recovery,expected in [(False,False),(True,True)]:
            raw=window(21)
            for i,sample in enumerate(raw['samples']):
                for name in ['pppoe','binding']:
                    sample[name]['value']['passTotals']=totals([2]*(22+i),['completed']*20+['unread']+['completed']*(i+1))
            series=Series();series.add(window());series.add(raw,recovery_gap=recovery)
            self.assertEqual(series.report()['allWindowsPassed'],expected)
            self.assertEqual(series.report()['passes']['binding']['outcomes']['unread'],1)

    def test_restart_reset_source_drift_and_failed_window_remain_failed(self):
        for kind in ['boot','process','source','counter','complete']:
            series=Series();series.add(window());second=window(21)
            if kind=='boot': second['guestBootId']='new'
            if kind=='process': second['cpuBefore'][0]['stat']=second['cpuBefore'][0]['stat'].replace('100','999')
            if kind=='source': second['installedSourceHashes']='changed'
            if kind=='counter':
                for row in second['samples']: row['binding']['value']['passTotals']['generation']=2
            if kind=='complete': second['complete']=False
            with self.subTest(kind=kind):
                series.add(second);self.assertFalse(series.report()['allWindowsPassed'])

    def test_fd_growth_is_visible_even_below_the_soft_limit(self):
        series=Series()
        for i in range(8):series.add(window(21*i,fd_increase=i))
        result=series.report();self.assertTrue(result['resourceGrowthReviewRequired'])
        self.assertTrue(any(row['reviewRequired'] for key,row in result['trends'].items() if key.startswith('fd:')))

    def test_complete_smoke_cannot_become_24_hour_acceptance_or_ignore_missing_activities(self):
        series=Series()
        for i in range(8):series.add(window(21*i))
        report=dict(requestedSeconds=86400,elapsedSeconds=86600,observedSeconds=86401,
            requestedLoad={'wan':500,'lan':1000},inputsUnchanged=True,stateProved=True,continuousIdentities=True,
            metrics=series.report(),activities=[dict(kind=k,complete=True) for k in
                ['forwarding']*3+['dhcp-renew']*2+['reconnect']*3+['browser']*2])
        report['windows']=[{} for _ in range(8)]
        labels=['before']
        for index in range(8):
            labels.append(f'window-{index:04d}-state')
            if index<7: labels.append(f'window-{index:04d}-after-activities')
        report['stickyWitnesses']=[dict(label=label,complete=True) for label in labels]
        self.assertTrue(verdict(report)['enduranceAccepted'])
        short={**report,'requestedSeconds':60,'elapsedSeconds':120,'observedSeconds':61}
        self.assertTrue(verdict(short)['complete']);self.assertFalse(verdict(short)['enduranceAccepted'])
        for change in [dict(observedSeconds=86399),dict(error='failed'),dict(inputsUnchanged=False),dict(continuousIdentities=False),
                       dict(activities=[dict(kind='forwarding',complete=True)]), dict(activityMetrics={'problems':['overBudget']})]:
            self.assertFalse(verdict({**report,**change})['enduranceAccepted'])
        altered=copy.deepcopy(report);altered['metrics']['trends']['fd:test']={'reviewRequired':True}
        self.assertFalse(verdict(altered)['enduranceAccepted'])

    def test_offline_plan_refuses_production_without_contacting_any_vm(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);profile=root/'profile.json';wire=root/'wire.json';wire.write_text('{}')
            command=[sys.executable,str(RIG/'endurance-window.py'),'--profile',str(profile),'--out',str(root/'out'),
                     '--wire-clients',str(wire),'--node','unused-node','--browser','unused-browser','--wan','500','--lan','1000','--plan','--maintenance']
            for role,host,port in [('router','192.0.2.1',22),('upgrade','127.0.0.1',2223)]:
                profile.write_text(json.dumps(dict(schema=1,role=role,host=host,port=port,name='fixture',rigRoot=str(root))))
                self.assertNotEqual(subprocess.run(command,capture_output=True).returncode,0)
                self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1,role='scale',host='127.0.0.1',port=2222,name='fixture',rigRoot=str(root))))
            result=subprocess.run(command,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            value=json.loads((root/'out/result.json').read_text())
            self.assertTrue(value['planReady']);self.assertFalse(value['complete']);self.assertFalse(value['enduranceAccepted'])
            self.assertEqual(value['samplesPerWindow'],20);self.assertFalse((root/'work').exists())


    def normal_report(self):
        series=Series(operation_mode='normal-operation')
        checkpoints=PassCheckpoints()
        for i in range(8):
            raw=window(21*i);series.add(raw)
            checkpoints.add(f'window-{i:04d}-state-passes',{name:raw['samples'][-1][name]['value'] for name in ('pppoe','binding')})
        report=dict(operationMode='normal-operation',requestedSeconds=86400,elapsedSeconds=86600,observedSeconds=86401,
            requestedLoad={'wan':500,'lan':1000},inputsUnchanged=True,stateProved=True,continuousIdentities=True,
            metrics=series.report(),activityMetrics=checkpoints.report(),activities=[dict(kind=k,complete=True) for k in ['forwarding']*3+['dhcp-renew']*2+['browser']*2],windows=[{} for _ in range(8)])
        labels=['before']
        for index in range(8):
            labels.append(f'window-{index:04d}-state')
            if index<7:labels.append(f'window-{index:04d}-after-activities')
        report['stickyWitnesses']=[dict(label=label,complete=True) for label in labels]
        return report

    def test_normal_verdict_requires_full_ordinary_duration_activity_and_resource_gates(self):
        report=self.normal_report();result=verdict(report)
        self.assertTrue(result['complete']);self.assertTrue(result['enduranceAccepted'])
        self.assertEqual(result['operationMode'],'normal-operation');self.assertIs(result['afterFaultAcceptance'],False)
        self.assertEqual(result['activityCounts']['reconnect'],0);self.assertIn('ordinary 24-hour',result['scope'])
        short={**report,'requestedSeconds':60,'elapsedSeconds':120,'observedSeconds':61}
        self.assertTrue(verdict(short)['complete']);self.assertFalse(verdict(short)['enduranceAccepted'])
        changes=[dict(observedSeconds=86399),dict(requestedLoad={'wan':499,'lan':1000}),dict(inputsUnchanged=False),
            dict(stateProved=False),dict(continuousIdentities=False),dict(error='failure'),dict(activityMetrics={'problems':['overBudget']})]
        for kind in ('forwarding','dhcp-renew','browser'):changes.append(dict(activities=[e for e in report['activities'] if e['kind']!=kind]))
        for change in changes:
            with self.subTest(change=change):self.assertFalse(verdict({**report,**change})['enduranceAccepted'])
        for field,value in [('allWindowsPassed',False),('problems',['overBudget']),('resourceGrowthReviewRequired',True)]:
            altered=copy.deepcopy(report);altered['metrics'][field]=value;self.assertFalse(verdict(altered)['enduranceAccepted'])
        altered=copy.deepcopy(report);altered['metrics']['trends']['fd:test']={'reviewRequired':True}
        self.assertFalse(verdict(altered)['enduranceAccepted'])
        for name in ('pppoe','binding'):
            altered=copy.deepcopy(report);altered['metrics']['passes'][name]['distribution']['samples']=99
            self.assertFalse(verdict(altered)['enduranceAccepted'])
        altered=copy.deepcopy(report);altered['stickyWitnesses'].pop();self.assertFalse(verdict(altered)['complete'])

    def test_normal_verdict_refuses_reconnect_unknown_fault_and_recovery_gap_markers(self):
        report=self.normal_report();self.assertTrue(verdict(report)['enduranceAccepted'])
        for kind in ('reconnect','cold-boot','outage','restart','fault','unknown'):
            changed=copy.deepcopy(report);changed['activities'].append(dict(kind=kind,complete=True))
            with self.subTest(kind=kind):self.assertFalse(verdict(changed)['complete'])
        for key in NORMAL_FAULT_MARKERS:
            for location in ('report','activity','window','gap'):
                changed=copy.deepcopy(report)
                target=changed if location=='report' else changed['activities'][0] if location=='activity' else changed['windows'][0] if location=='window' else changed['metrics']['gaps'][0]
                target[key]=False
                with self.subTest(key=key,location=location):self.assertFalse(verdict(changed)['complete'])
        for gap in ({'phase':'verified WAN reconnect'},{'phase':'unknown'},None):
            changed=copy.deepcopy(report);changed['metrics']['gaps'].append(gap)
            self.assertFalse(verdict(changed)['complete'])
        for events in (None,['unread'],{}):
            self.assertFalse(verdict({**report,'activities':events})['complete'])

    def test_normal_series_rejects_recovery_gap_and_invalid_operation_modes(self):
        series=Series(operation_mode='normal-operation');series.add(window())
        with self.assertRaisesRegex(ValueError,'normal-operation'):series.add(window(21),recovery_gap=True)
        self.assertEqual(len(series.windows),1)
        for key in NORMAL_FAULT_MARKERS:
            raw=window(21);raw[key]=False
            with self.subTest(marker=key),self.assertRaisesRegex(ValueError,'normal-operation'):series.add(raw)
        for mode in (None,True,'normal','NORMAL-OPERATION',''):
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'operation mode'):Series(operation_mode=mode)
            with self.subTest(verdict=mode),self.assertRaisesRegex(ValueError,'operation mode'):verdict({**self.normal_report(),'operationMode':mode})


    def test_normal_verdict_requires_explicit_false_actual_activity_checkpoint_recovery(self):
        report=self.normal_report()
        self.assertTrue(verdict(report)['enduranceAccepted'])
        self.assertTrue(report['activityMetrics']['checkpoints'])
        self.assertTrue(all(row['recovery'] is False for row in report['activityMetrics']['checkpoints']))
        for value in (True,None,0,1,0.0,'false','unknown',[],{}):
            changed=copy.deepcopy(report);changed['activityMetrics']['checkpoints'][0]['recovery']=value
            with self.subTest(recovery=value):self.assertFalse(verdict(changed)['complete'])
        changed=copy.deepcopy(report);del changed['activityMetrics']['checkpoints'][0]['recovery']
        self.assertFalse(verdict(changed)['complete'])
        for checkpoints in (None,[],{},['unread']):
            changed=copy.deepcopy(report);changed['activityMetrics']['checkpoints']=checkpoints
            with self.subTest(checkpoints=checkpoints):self.assertFalse(verdict(changed)['complete'])
        changed=copy.deepcopy(report);del changed['activityMetrics']['checkpoints']
        self.assertFalse(verdict(changed)['complete'])
        for activity in (None,[],{},'unread'):
            with self.subTest(activityMetrics=activity):self.assertFalse(verdict({**report,'activityMetrics':activity})['complete'])
        changed=copy.deepcopy(report);del changed['activityMetrics']
        self.assertFalse(verdict(changed)['complete'])
        for marker in NORMAL_FAULT_MARKERS:
            for target in ('activityMetrics','checkpoint'):
                changed=copy.deepcopy(report)
                row=changed['activityMetrics'] if target=='activityMetrics' else changed['activityMetrics']['checkpoints'][0]
                row[marker]=False
                with self.subTest(marker=marker,target=target):self.assertFalse(verdict(changed)['complete'])


if __name__=='__main__':unittest.main()
