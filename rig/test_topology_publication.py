"""Preparation publication waits use real state/cache oracles and physical pins."""
import copy
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

import topology_sticky as sticky
from topology_state import TopologyState
from test_topology_sticky import complete_fixture, FixtureVM


def partial(caches, name='rig_multi2', missing=101):
    out=copy.deepcopy(caches); saved=json.loads(out[name])
    for mac in list(saved['sticky'])[-missing:]:
        del saved['sticky'][mac]; del saved['assignedAt'][mac]
    out[name]=json.dumps(saved).encode(); return out


class PublicationStatusTests(unittest.TestCase):
    def test_matching_partial_is_pending_but_existing_terminal_oracle_still_refuses(self):
        plan,state,caches,_=complete_fixture('multi'); subset=partial(caches)
        with self.assertRaisesRegex(ValueError,'cohort/holds'):sticky.current_choices(plan,state,subset)
        # On the old implementation this reaches the missing API in the body.
        status=sticky.publication_status(plan,state,subset)
        self.assertFalse(status['ready']);self.assertTrue(status['pending'])
        self.assertEqual(status['missingClients'],101);self.assertNotIn('proof',status)

    def test_full_multi_and_mixed_keep_exact_1000_client_oracle_and_direct_scope(self):
        for variant,persisted,direct in [('multi',1000,0),('mixed',800,200)]:
            plan,state,caches,_=complete_fixture(variant)
            with self.subTest(variant=variant):
                status=sticky.publication_status(plan,state,caches)
                self.assertTrue(status['ready']);self.assertFalse(status['pending'])
                self.assertEqual(status['proof']['persistedDhcp'],persisted)
                self.assertEqual(status['proof']['manualDirect'],direct)
                self.assertEqual(status['proof'],sticky.current_choices(plan,state,caches))

    def test_malformed_unread_duplicate_schema_types_held_extra_and_tuple_drift_are_terminal(self):
        plan,state,caches,_=complete_fixture('multi'); name='rig_multi2'
        good=json.loads(partial(caches)[name]); mac=next(iter(good['sticky']))
        for fault in ('schema-bool','schema-wrong','missing-map','held','extra','unequal-keys',
                      'wan','wan-type','time','time-bool','time-zero','time-string','null','duplicate','nonfinite'):
            saved=copy.deepcopy(good)
            if fault=='schema-bool':saved['schema']=True
            if fault=='schema-wrong':saved['schema']=2
            if fault=='missing-map':del saved['assignedAt']
            if fault=='held':saved['held'][mac]=True
            if fault=='extra':saved['sticky']['foreign']='rm21';saved['assignedAt']['foreign']=1
            if fault=='unequal-keys':del saved['assignedAt'][mac]
            if fault=='wan':saved['sticky'][mac]='other'
            if fault=='wan-type':saved['sticky'][mac]=False
            if fault=='time':saved['assignedAt'][mac]-=1
            if fault=='time-bool':saved['assignedAt'][mac]=True
            if fault=='time-zero':saved['assignedAt'][mac]=0
            if fault=='time-string':saved['assignedAt'][mac]='1700000000'
            raw=json.dumps(saved).encode()
            if fault=='null':raw=b'null'
            if fault=='duplicate':raw=b'{"schema":1,"schema":1}'
            if fault=='nonfinite':raw=b'{"schema":NaN}'
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                sticky.publication_status(plan,state,{**caches,name:raw})
        with self.assertRaises(ValueError):sticky.publication_status(plan,state,{**caches,name:b''})

    def test_missing_cached_client_still_requires_typed_live_timestamp_and_exact_kernel(self):
        plan,state,caches,_=complete_fixture('multi'); subset=partial(caches)
        absent=next(row for row in state['assignments']['rig_multi2']
            if row['mac'] not in json.loads(subset['rig_multi2'])['sticky'])
        for value in (True,0,None,'1700000000'):
            bad=copy.deepcopy(state)
            next(row for row in bad['assignments']['rig_multi2'] if row['mac']==absent['mac'])['assignedAt']=value
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'timestamp unread'):
                sticky.publication_status(plan,bad,subset)
        bad=copy.deepcopy(state);bad['state']['rules']+='\n39999: from 192.0.2.1 lookup 999'
        with self.assertRaises(ValueError):sticky.publication_status(plan,bad,subset)


@unittest.skipUnless(os.name=='posix','mandatory POSIX physical artifact stamps')
class PublicationReadinessTests(unittest.TestCase):
    def fixture(self):
        plan,state,caches,proofs=complete_fixture('multi')
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        vm=FixtureVM(directory.name,plan,state,partial(caches))
        reader=TopologyState(vm,plan,proofs)
        clock=dict(mono=10.0,raw=20.0,name='fixture RAW')
        guards=[]
        def advance(seconds):clock['mono']+=seconds;clock['raw']+=seconds
        patches=[mock.patch('topology_sticky.time.monotonic',side_effect=lambda:clock['mono']),
            mock.patch('topology_sticky.now',side_effect=lambda:clock['raw']),
            mock.patch('topology_sticky.clock_name',side_effect=lambda:clock['name']),
            mock.patch('topology_sticky.time.sleep',side_effect=advance),
            mock.patch('topology_sticky.bounded_command',side_effect=vm.bounded)]
        for patch in patches:patch.start();self.addCleanup(patch.stop)
        return vm,reader,state,caches,clock,guards

    def test_lag_to_ready_real_paged_reads_pins_guards_then_separate_mandatory_capture(self):
        vm,reader,state,caches,clock,guards=self.fixture(); delays=[]
        def sleep(seconds):
            delays.append(seconds);clock['mono']+=seconds;clock['raw']+=seconds;vm.caches=copy.deepcopy(caches)
        with mock.patch('topology_sticky.time.sleep',side_effect=sleep):
            closed=sticky.await_publication(reader,state,190.0,guards.append)
        row=vm.report['topologyPublicationReadiness']
        self.assertEqual(delays,[5]);self.assertEqual(len(row['attempts']),2)
        self.assertFalse(row['attempts'][0]['ready']);self.assertEqual(row['attempts'][0]['missingClients'],101)
        self.assertTrue(row['ready']);self.assertTrue(row['complete'])
        self.assertFalse(row['functionalCredit']);self.assertFalse(row['performanceCredit'])
        self.assertEqual(reader.sticky_witnesses,[]);self.assertFalse(reader.verify_sticky)
        self.assertEqual(closed['assignments'],state['assignments'])
        self.assertIn('publication-setup-opening',guards);self.assertIn('publication-setup-closing',guards)
        self.assertTrue(row['retainedPins']);self.assertTrue(all(pathlib.Path(pin['path']).is_file() for pin in row['retainedPins']))
        reader.enable_sticky(guards.append);reader.read('mandatory-after-setup')
        self.assertTrue(reader.check_sticky(('mandatory-after-setup',)))
        self.assertEqual(reader.sticky_witnesses[0]['proof']['persistedDhcp'],1000)

    def test_partial_timeout_retains_pending_without_ready_credit_or_mandatory_witness(self):
        vm,reader,state,_,_,guards=self.fixture()
        with self.assertRaisesRegex(TimeoutError,'preparation deadline'):
            sticky.await_publication(reader,state,15.0,guards.append)
        row=vm.report['topologyPublicationReadiness']
        self.assertFalse(row['ready']);self.assertFalse(row['complete'])
        self.assertEqual(row['attempts'][0]['missingClients'],101)
        self.assertEqual(reader.sticky_witnesses,[])

    def test_malformed_cache_is_terminal_real_probe_without_sleep(self):
        vm,reader,state,_,_,guards=self.fixture();vm.caches['rig_multi2']=b'null'
        with mock.patch('topology_sticky.time.sleep') as sleep,self.assertRaises(ValueError):
            sticky.await_publication(reader,state,190.0,guards.append)
        sleep.assert_not_called();self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_held_extra_wan_and_time_mismatch_fail_real_probe_without_pending_wait(self):
        for fault in ('held','extra','wan','time'):
            vm,reader,state,_,_,guards=self.fixture();saved=json.loads(vm.caches['rig_multi2'])
            mac=next(iter(saved['sticky']))
            if fault=='held':saved['held'][mac]=True
            if fault=='extra':saved['sticky']['foreign']='rm21';saved['assignedAt']['foreign']=1
            if fault=='wan':saved['sticky'][mac]='other'
            if fault=='time':saved['assignedAt'][mac]-=1
            vm.caches['rig_multi2']=json.dumps(saved).encode()
            with self.subTest(fault=fault),mock.patch('topology_sticky.time.sleep') as sleep,self.assertRaises(ValueError):
                sticky.await_publication(reader,state,190.0,guards.append)
            sleep.assert_not_called();self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_unread_stderr_unreaped_and_truncated_owned_cache_are_terminal_without_wait(self):
        for fault in ('unread','stderr','unreaped','truncated'):
            vm,reader,state,_,_,guards=self.fixture();original=vm.bounded
            def transport(*args,**kwargs):
                if kwargs['label'].endswith('-rig_multi2'):
                    if fault=='unread':raise ValueError('owned cache unread')
                    raw=original(*args,**kwargs)
                    if fault=='stderr':raw['stderr']=b'owned diagnostic'
                    if fault=='unreaped':kwargs['record']['cleanup']['stopped']=False
                    if fault=='truncated':kwargs['record']['stdout']['truncated']=True
                    return raw
                return original(*args,**kwargs)
            with self.subTest(fault=fault),mock.patch('topology_sticky.bounded_command',side_effect=transport), \
                    mock.patch('topology_sticky.time.sleep') as sleep,self.assertRaises(ValueError):
                sticky.await_publication(reader,state,190.0,guards.append)
            sleep.assert_not_called();self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_live_timestamp_drift_is_terminal_before_cache_and_no_pending_wait(self):
        vm,reader,state,_,_,guards=self.fixture();baseline=copy.deepcopy(state)
        vm.state['assignments']['rig_multi2'][-1]['assignedAt']+=1
        with mock.patch('topology_sticky.time.sleep') as sleep,self.assertRaisesRegex(ValueError,'assignments changed'):
            sticky.await_publication(reader,baseline,190.0,guards.append)
        sleep.assert_not_called()
        self.assertFalse(any(c[0]=='bounded' and '/etc/bm/state/' in c[2] for c in vm.commands))

    def test_boot_and_foreign_kernel_drift_are_terminal_real_state_paths(self):
        for fault in ('boot','foreign'):
            vm,reader,state,_,_,guards=self.fixture();baseline=copy.deepcopy(state)
            if fault=='boot':vm.state['boot']='22345678-1234-1234-1234-123456789abc'
            else:vm.state['state']['rules']+='\n49999: from 198.51.100.1 lookup 65000'
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                sticky.await_publication(reader,baseline,190.0,guards.append)
            self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_source_lease_refusal_and_timeout_guard_never_become_pending(self):
        for error in (ValueError('source/lease drift'),TimeoutError('owned preparation timeout')):
            vm,reader,state,_,_,_=self.fixture()
            with self.subTest(error=str(error)),self.assertRaises(type(error)):
                sticky.await_publication(reader,state,190.0,mock.Mock(side_effect=error))
            self.assertEqual(vm.report['topologyPublicationReadiness']['attempts'],[])
            self.assertFalse(any(c[0]=='bounded' for c in vm.commands))

    def test_clock_unread_regression_name_change_and_expiry_fail_real_guard_boundary(self):
        for fault in ('nan','mono-back','raw-back','name','deadline'):
            vm,reader,state,_,clock,_=self.fixture()
            def guard(label):
                if fault=='nan':clock['raw']=float('nan')
                if fault=='mono-back':clock['mono']-=1
                if fault=='raw-back':clock['raw']-=1
                if fault=='name':clock['name']='other'
                if fault=='deadline':clock['mono']=190.0
            with self.subTest(fault=fault),self.assertRaises(TimeoutError if fault=='deadline' else ValueError):
                sticky.await_publication(reader,state,190.0,guard)
            self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_config_change_between_brackets_is_terminal_without_sleep(self):
        vm,reader,state,_,_,guards=self.fixture()
        def change(label):
            if label.endswith('-config-after'):vm.config=vm.config.replace(b'0',b'1',1)
        vm.before_command=change
        with mock.patch('topology_sticky.time.sleep') as sleep,self.assertRaisesRegex(ValueError,'configuration changed'):
            sticky.await_publication(reader,state,190.0,guards.append)
        sleep.assert_not_called()

    def test_retained_artifact_drift_and_deadline_after_final_save_prevent_ready_return(self):
        for fault in ('artifact','save-deadline'):
            vm,reader,state,caches,clock,guards=self.fixture();vm.caches=copy.deepcopy(caches)
            original=vm.save
            def save():
                original(); row=vm.report.get('topologyPublicationReadiness',{})
                if fault=='artifact' and row.get('attempts') and row['attempts'][0].get('ready'):
                    pin=row['attempts'][0]['retainedPins'][0];pathlib.Path(pin['path']).write_bytes(b'drift')
                if fault=='save-deadline' and row.get('ready'):clock['mono']=190.0
            vm.save=save
            with self.subTest(fault=fault),self.assertRaises(ValueError if fault=='artifact' else TimeoutError):
                sticky.await_publication(reader,state,190.0,guards.append)
            self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_subset_regression_is_terminal_instead_of_restarting_wait(self):
        vm,reader,state,caches,clock,guards=self.fixture()
        def sleep(seconds):
            clock['mono']+=seconds;clock['raw']+=seconds;vm.caches=partial(caches,missing=102)
        with mock.patch('topology_sticky.time.sleep',side_effect=sleep),self.assertRaisesRegex(ValueError,'cohort regressed'):
            sticky.await_publication(reader,state,190.0,guards.append)
        self.assertFalse(vm.report['topologyPublicationReadiness']['ready'])

    def test_no_readiness_after_enable_or_repeat_or_invalid_remaining_deadline(self):
        for fault in ('enabled','repeat','expired','extended','bool','nan'):
            vm,reader,state,_,_,guards=self.fixture();deadline=190.0
            if fault=='enabled':reader.enable_sticky(guards.append)
            if fault=='repeat':vm.report['topologyPublicationReadiness']={}
            if fault=='expired':deadline=10.0
            if fault=='extended':deadline=191.0
            if fault=='bool':deadline=True
            if fault=='nan':deadline=float('nan')
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                sticky.await_publication(reader,state,deadline,guards.append)
            self.assertEqual(vm.commands,[])


if __name__=='__main__':unittest.main()
