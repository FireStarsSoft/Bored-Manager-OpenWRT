"""Offline sticky durability classification and full-state controller boundaries."""
import copy
import hashlib
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

import host_peer as h
import test_host_peer as existing
from test_mapping_policy import policy_state, swap_clients


def cache(state):
    rows=state['inventory']['assignments']
    return dict(schema=1,sticky={r['mac']:r['wan'] for r in rows},
        assignedAt={r['mac']:r['assignedAt'] for r in rows},held={})


def moved_states():
    before=policy_state()
    for row in before['inventory']['assignments']:row['assignedAt']=100
    current=copy.deepcopy(before);swap_clients(current)
    for row in current['inventory']['assignments'][:2]:row['assignedAt']=127
    proof=h.kernel_transition(before,current,h.state_context(before),cross_outage=True)
    assert len(proof['movedClients'])==2 and proof['wanCount']==500 and proof['lanCount']==1000
    return before,current,h.state_context(before)


class StickyPersistenceTests(unittest.TestCase):
    def classify(self,saved,before,current,context,**options):
        return h.sticky_persistence(saved,before,current,context,cross_outage=options.get('cross_outage',True))

    def hard_failure(self,saved,before,current,context,**options):
        with self.assertRaises(ValueError) as raised:self.classify(saved,before,current,context,**options)
        self.assertNotIsInstance(raised.exception,h.PendingWorkload)

    def test_complete_known_prior_cache_is_typed_pending_without_ready_credit(self):
        before,current,context=moved_states()
        with self.assertRaises(h.PendingStickyPersistence) as raised:self.classify(cache(before),before,current,context)
        evidence=raised.exception.evidence
        self.assertEqual(evidence['mismatchedChoices'],2);self.assertEqual(evidence['expectedClients'],1000)
        self.assertTrue(evidence['knownPriorOrCurrentTuples']);self.assertFalse(evidence['workloadComplete'])
        self.assertEqual(evidence['examples'][0]['priorAssignedAt'],100)
        self.assertEqual(evidence['examples'][0]['currentAssignedAt'],127)

    def test_partially_flushed_cache_must_contain_only_exact_prior_or_current_tuples(self):
        before,current,context=moved_states();saved=cache(before);row=current['inventory']['assignments'][0]
        saved['sticky'][row['mac']]=row['wan'];saved['assignedAt'][row['mac']]=row['assignedAt']
        with self.assertRaises(h.PendingStickyPersistence) as raised:self.classify(saved,before,current,context)
        self.assertEqual(raised.exception.evidence['mismatchedChoices'],1)
        self.assertEqual(saved['sticky'][row['mac']],row['wan'])

    def test_configured_final_requires_current_time_with_unchanged_legacy_sticky_proof(self):
        before,current,context=moved_states();saved=cache(current)
        saved['assignedAt'][current['inventory']['assignments'][0]['mac']]=1
        self.hard_failure(saved,before,current,context)
        self.assertTrue(h.sticky_proof(saved,current['inventory'])['allActiveClientsPersisted'])
        self.assertEqual(self.classify(saved,before,current,context,cross_outage=False),h.sticky_proof(saved,current['inventory']))
        with mock.patch.object(h,'sticky_proof',wraps=h.sticky_proof) as final:
            proof=self.classify(cache(current),before,current,context)
        final.assert_called_once();self.assertTrue(proof['allActiveClientsPersisted'])

    def test_same_wan_prior_timestamp_is_pending_until_exact_current_tuple(self):
        before,current,context=moved_states();mac=current['inventory']['assignments'][-1]['mac']
        current['inventory']['assignments'][-1]['assignedAt']=128;saved=cache(current)
        saved['assignedAt'][mac]=before['inventory']['assignments'][-1]['assignedAt']
        self.assertTrue(h.sticky_proof(saved,current['inventory'])['allActiveClientsPersisted'])
        with self.assertRaises(h.PendingStickyPersistence) as raised:self.classify(saved,before,current,context)
        self.assertEqual(raised.exception.evidence['pendingClients'],1)
        self.assertEqual(raised.exception.evidence['mismatchedChoices'],0)
        self.assertEqual(raised.exception.evidence['mismatchedAssignmentTimes'],1)
        self.assertTrue(self.classify(cache(current),before,current,context)['allActiveClientsPersisted'])

    def test_strict_same_phase_and_remap_disabled_lag_never_become_pending(self):
        before,current,context=moved_states();saved=cache(before)
        self.hard_failure(saved,before,current,h.strict_context())
        self.hard_failure(saved,before,current,context,cross_outage=False)
        before,current,context=moved_states()
        from test_mapping_policy import policy_inputs
        info,manual,config=policy_inputs(False)
        context=h.validate_witness(h.capture_witness(json.dumps(info),json.dumps(manual),config,config))
        self.hard_failure(cache(before),before,current,context)

    def test_unread_malformed_schema_and_map_types_are_hard_failures(self):
        before,current,context=moved_states()
        for change in ('null','list','schema-bool','schema-version','sticky-list','times-list','held-list','extra'):
            with self.subTest(change=change):
                saved=cache(before)
                if change=='null':saved=None
                elif change=='list':saved=[]
                elif change=='schema-bool':saved['schema']=True
                elif change=='schema-version':saved['schema']=2
                elif change=='extra':saved['unknown']=0
                else:saved[{'sticky-list':'sticky','times-list':'assignedAt','held-list':'held'}[change]]=[]
                self.hard_failure(saved,before,current,context)

    def test_holds_unknown_keys_and_missing_choices_or_times_are_hard_failures(self):
        before,current,context=moved_states();mac=before['inventory']['assignments'][0]['mac']
        for change in ('held','foreign-held','foreign-choice','foreign-time','missing-choice','missing-time'):
            with self.subTest(change=change):
                saved=cache(before)
                if change=='held':saved['held'][mac]=True
                elif change=='foreign-held':saved['held']['foreign']=False
                elif change=='foreign-choice':saved['sticky']['foreign']='r5101'
                elif change=='foreign-time':saved['assignedAt']['foreign']=100
                elif change=='missing-choice':del saved['sticky'][mac]
                else:del saved['assignedAt'][mac]
                self.hard_failure(saved,before,current,context)

    def test_unknown_wan_and_unproved_positive_timestamp_cannot_hide_in_lag(self):
        before,current,context=moved_states();mac=before['inventory']['assignments'][0]['mac']
        for wan,at in [('r5999',100),(before['inventory']['assignments'][0]['wan'],101),
                       (current['inventory']['assignments'][0]['wan'],100)]:
            with self.subTest(wan=wan,at=at):
                saved=cache(before);saved['sticky'][mac]=wan;saved['assignedAt'][mac]=at
                self.hard_failure(saved,before,current,context)

    def test_nonpositive_noninteger_and_unrelated_row_timestamps_are_hard_failures(self):
        before,current,context=moved_states();mac=before['inventory']['assignments'][-1]['mac']
        for at in (None,True,0,-1,1.0,'100',101):
            with self.subTest(at=at):
                saved=cache(before);saved['assignedAt'][mac]=at
                self.hard_failure(saved,before,current,context)

    def test_missing_baseline_or_current_assignment_timestamp_cannot_be_pending(self):
        for phase in ('before','current'):
            with self.subTest(phase=phase):
                before,current,context=moved_states();saved=cache(before)
                del (before if phase=='before' else current)['inventory']['assignments'][0]['assignedAt']
                self.hard_failure(saved,before,current,context)

    def test_partial_foreign_ip_and_changed_policy_cohorts_are_hard_failures(self):
        for change in ('partial','ip','policy'):
            with self.subTest(change=change):
                before,current,context=moved_states();saved=cache(before)
                if change=='partial':current['inventory']['assignments'].pop()
                elif change=='ip':current['inventory']['assignments'][0]['ip']='192.0.2.1'
                else:current['mappingPolicyWitness']['context']['allocationPolicy']['remap']=False
                self.hard_failure(saved,before,current,context)

    def test_classification_does_not_normalize_or_modify_any_state_or_cache(self):
        before,current,context=moved_states();saved=cache(before);initial=copy.deepcopy((saved,before,current,context))
        with self.assertRaises(h.PendingStickyPersistence):self.classify(saved,before,current,context)
        self.assertEqual((saved,before,current,context),initial)


@unittest.skipUnless(os.name=='posix','real full-state file metadata/reader composition; mandatory parent POSIX focus')
class StickyControllerTests(unittest.TestCase):
    def fixture(self,d,*,configured=True,remap=True):
        # Reuse the existing whole 500/1000 reader, kernel and host fixture.
        w,vm,reference,_=existing.FunctionalFixtures().functional(d)
        for row in vm.inventory['assignments']:row['assignedAt']=100
        for row in reference['inventory']['assignments']:row['assignedAt']=100
        if configured:
            from test_mapping_policy import policy_inputs
            info,vm.manual_bindings,_=policy_inputs(remap);vm.info['wanbind']=info
            config=reference['snapshot']['config']
            witness=h.capture_witness(json.dumps(info),json.dumps(vm.manual_bindings),config,config)
            w.mapping_policy=h.validate_witness(witness)
            w.report.update(mappingPolicy=w.mapping_policy,mappingPolicyWitness=witness)
            w.trial.descriptor.update(mappingPolicy=w.mapping_policy,mappingPolicyWitness=witness)
            w.reader=h.ReferenceState(vm,500,1000,compact=True,mapping_policy='configured',mapping_policy_context=w.mapping_policy)
        captured=[];responses=[]
        def read(label,command):
            self.assertEqual(command,'cat /etc/bm/state/wanbind-rig_clients.json')
            saved=responses.pop(0) if responses else cache(dict(inventory=vm.inventory))
            body=saved if isinstance(saved,bytes) else json.dumps(saved).encode()
            path=vm.out/(label+'.sticky.json');path.write_bytes(body)
            pin=dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
            w.io.records.append(dict(label=label,stdout=pin));w.io.bytes+=len(body)
            captured.append(dict(label=label,raw=pin))
            return body
        vm.read=read;w.baseline=w.state('before',reference,60);vm.pages.clear();captured.clear()
        swap_clients(dict(snapshot=vm.kernel,inventory=vm.inventory))
        for row in vm.inventory['assignments'][:2]:row['assignedAt']=127
        return w,vm,responses,captured

    def test_delayed_cache_repeats_full_state_kernel_and_records_raw_before_ready(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,responses,captured=self.fixture(d);responses.append(cache(w.baseline))
            with mock.patch.object(h.time,'sleep') as sleep:ready=w.state('patched',w.baseline,150)
            sleep.assert_called_once();self.assertLessEqual(sleep.call_args.args[0],3)
            row=w.report['workload']['patched'];e=row['observations'][0]['stickyPersistence']
            self.assertTrue(row['complete']);self.assertFalse(e['workloadComplete']);self.assertEqual(e['mismatchedChoices'],2)
            self.assertEqual(e['raw'],captured[0]['raw']);self.assertEqual(e['state']['path'],str(vm.out/'patched-0-state.json'))
            self.assertEqual(len(e['kernelProof']['movedClients']),2);self.assertEqual(vm.pages,[('sessions',0),('assignments',0),('assignments',500)]*2)
            self.assertEqual(w.ready['patched'][0],ready);self.assertEqual(row['stickyProof']['activeChoices'],1000)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
            for record in captured:self.assertEqual(hashlib.sha256(pathlib.Path(record['raw']['path']).read_bytes()).hexdigest(),record['raw']['sha256'])

    def test_never_flushed_cache_times_out_at_existing_reserve_without_flows(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,responses,_=self.fixture(d);responses.extend([cache(w.baseline)]*2)
            clock=[100.0];w.io.deadline=100+h.ROLLBACK_RESERVE+6
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),
                  mock.patch.object(w,'flows') as flows):
                with self.assertRaisesRegex(TimeoutError,'bounded full workload readiness'):w.patched()
            row=w.report['workload']['patched'];self.assertEqual(w.io.phase_deadline,106)
            self.assertEqual(w.io.deadline-clock[0],h.ROLLBACK_RESERVE);self.assertEqual(len(row['observations']),2)
            self.assertFalse(row['complete']);self.assertNotIn('stickyProof',row);self.assertNotIn('patched',w.ready)
            flows.assert_not_called();self.assertTrue(w.io.cleanup()['stopped'])

    def test_same_wan_changed_time_repeats_full_state_before_current_clock_credit(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,responses,_=self.fixture(d)
            row=vm.inventory['assignments'][-1];row['assignedAt']=128
            saved=cache(dict(inventory=vm.inventory));saved['assignedAt'][row['mac']]=100;responses.append(saved)
            with mock.patch.object(h.time,'sleep') as sleep:w.state('original',w.baseline,150)
            sleep.assert_called_once();e=w.report['workload']['original']['observations'][0]['stickyPersistence']
            self.assertEqual(e['pendingClients'],1);self.assertEqual(e['mismatchedChoices'],0)
            self.assertEqual(e['mismatchedAssignmentTimes'],1);self.assertTrue(w.report['workload']['original']['complete'])
            self.assertEqual(vm.pages,[('sessions',0),('assignments',0),('assignments',500)]*2)

    def test_original_timeout_preserves_primary_failure_and_host_restore_status(self):
        with tempfile.TemporaryDirectory() as d:
            w,_,responses,_=self.fixture(d);responses.extend([cache(w.baseline)]*2)
            w.report.update(error='primary activation failure',originalFileRestored=True,originalServerReady=True)
            clock=[100.0];w.io.deadline=106
            with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),
                  mock.patch.object(h.time,'sleep',side_effect=lambda delay:clock.__setitem__(0,clock[0]+delay)),
                  mock.patch.object(w,'flows') as flows):w.original()
            self.assertEqual(w.report['error'],'primary activation failure');self.assertTrue(w.report['originalServerReady'])
            self.assertFalse(w.report['workload']['originalWorkloadRestored']);self.assertTrue(w.report['workload']['pending'])
            self.assertIn('bounded full workload readiness',w.report['workload']['originalWorkloadError']);flows.assert_not_called()

    def test_strict_disabled_remap_and_same_phase_lag_fail_without_sleep(self):
        for mode in ('strict','no-remap','same-phase'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                w,vm,responses,_=self.fixture(d,configured=mode!='strict',remap=mode!='no-remap')
                responses.append(cache(w.baseline));before=w.baseline;label='patched'
                if mode=='same-phase':
                    before=w.reader.read('ready');label='patched-after-flows'
                with mock.patch.object(h.time,'sleep') as sleep:
                    with self.assertRaises(ValueError) as raised:w.state(label,before,150)
                self.assertNotIsInstance(raised.exception,h.PendingWorkload);sleep.assert_not_called()
                self.assertFalse(w.report['workload']['patchedWorkloadVerified'])

    def test_unread_corrupt_held_missing_and_unknown_cache_are_terminal(self):
        for change in ('unread','json','held','missing','unknown','time'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                w,_,responses,_=self.fixture(d);saved=cache(w.baseline);mac=next(iter(saved['sticky']))
                if change=='unread':saved=b''
                elif change=='json':saved=b'{'
                elif change=='held':saved['held'][mac]=True
                elif change=='missing':del saved['sticky'][mac]
                elif change=='unknown':saved['sticky'][mac]='r5999'
                else:saved['assignedAt'][mac]=101
                responses.append(saved)
                with mock.patch.object(h.time,'sleep') as sleep:
                    with self.assertRaises(ValueError):w.state('patched',w.baseline,150)
                sleep.assert_not_called();self.assertNotIn('patched',w.ready)

    def test_guard_and_boot_config_drift_between_pending_reads_cannot_retry_to_ready(self):
        reasons=dict(peer='workload peer generation changed',boot='workload guest boot differs from current preparation',
            config='mapping policy differs from sealed context',lease='lease drift',source='source drift')
        for change in ('peer','boot','config','lease','source'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as d:
                w,vm,responses,captured=self.fixture(d);responses.append(cache(w.baseline))
                def drift(delay):
                    if change=='peer':w.trial.capture.identity.return_value=dict(pid=56,start='124')
                    elif change in ('boot','config'):vm.kernel[change]=w.baseline['snapshot'][change]+'changed\n'
                    else:w.trial.guard.side_effect=ValueError(change+' drift')
                with (mock.patch.object(h.time,'sleep',side_effect=drift),mock.patch.object(w,'flows') as flows):
                    with self.assertRaisesRegex(ValueError,'^'+reasons[change]+'$'):w.patched()
                self.assertNotIn('patched',w.ready);self.assertFalse(w.report['workload']['patchedWorkloadVerified'])
                self.assertEqual(len(captured),1);flows.assert_not_called()

    def test_guard_drift_during_sticky_read_is_terminal_before_pending_or_ready(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,responses,_=self.fixture(d);responses.append(cache(w.baseline));read=vm.read
            def changed(label,command):
                body=read(label,command);w.trial.guard.side_effect=ValueError('source drift during sticky read');return body
            vm.read=changed
            with mock.patch.object(h.time,'sleep') as sleep:
                with self.assertRaisesRegex(ValueError,'source drift'):w.state('patched',w.baseline,150)
            sleep.assert_not_called();self.assertEqual(w.report['workload']['patched']['observations'],[])

    def test_full_state_or_sticky_read_over_deadline_never_claims_ready(self):
        for stage in ('state','sticky'):
            with self.subTest(stage=stage),tempfile.TemporaryDirectory() as d:
                w,vm,_,_=self.fixture(d);clock=[100.0];w.io.deadline=100+h.ROLLBACK_RESERVE+6
                if stage=='state':
                    def late(field,offset,page):
                        if field=='assignments' and offset==500:clock[0]=106
                        return page
                    vm.adjust=late
                else:
                    read=vm.read
                    def late(label,command):body=read(label,command);clock[0]=106;return body
                    vm.read=late
                with (mock.patch.object(h.time,'monotonic',side_effect=lambda:clock[0]),mock.patch.object(h.time,'sleep') as sleep):
                    with self.assertRaisesRegex(TimeoutError,'exceeded phase deadline'):w.state('patched',w.baseline,150)
                sleep.assert_not_called();self.assertNotIn('patched',w.ready)

    def test_existing_artifact_cap_stops_full_state_before_more_pending_cache(self):
        with tempfile.TemporaryDirectory() as d:
            w,_,responses,captured=self.fixture(d);responses.append(cache(w.baseline))
            w.io.extra_bytes=h.WORKLOAD_ARTIFACT_LIMIT
            with mock.patch.object(h.time,'sleep') as sleep:
                with self.assertRaisesRegex(ValueError,'artifact byte bound'):w.state('patched',w.baseline,150)
            sleep.assert_not_called();self.assertEqual(captured,[]);self.assertNotIn('patched',w.ready)

    def test_invalid_owned_kernel_rule_is_terminal_before_eligible_sticky_lag_read(self):
        with tempfile.TemporaryDirectory() as d:
            w,vm,responses,captured=self.fixture(d);responses.append(cache(w.baseline))
            # The complete current cohort and known baseline cache would be
            # eligible lag, but the independently captured kernel lost a rule.
            row=vm.inventory['assignments'][-1]
            owned=f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}'
            lines=vm.kernel['rules'].splitlines();self.assertEqual(lines.count(owned),1)
            vm.kernel['rules']='\n'.join(line for line in lines if line!=owned)
            with (mock.patch.object(h.time,'sleep') as sleep,mock.patch.object(w,'flows') as flows):
                with self.assertRaisesRegex(ValueError,'owned kernel rule missing, duplicated or incorrect') as raised:w.patched()
            self.assertNotIsInstance(raised.exception,h.PendingStickyPersistence)
            self.assertEqual(vm.pages,[('sessions',0),('assignments',0),('assignments',500)])
            self.assertEqual(captured,[]);self.assertEqual(len(responses),1)
            self.assertTrue((vm.out/'patched-0-state.json').is_file())
            self.assertEqual(w.report['workload']['patched']['observations'],[])
            self.assertNotIn('stickyProof',w.report['workload']['patched']);self.assertNotIn('patched',w.ready)
            self.assertFalse(w.report['workload']['patchedWorkloadVerified']);sleep.assert_not_called();flows.assert_not_called()


if __name__=='__main__':unittest.main()
