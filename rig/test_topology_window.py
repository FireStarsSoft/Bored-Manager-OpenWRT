from pathlib import Path
import runpy
import tempfile
import unittest
import contextlib
import json
from types import SimpleNamespace
from unittest import mock

from rig_cases import RIG, plan_case


class TopologyWindowPlanTests(unittest.TestCase):
    def test_daemon_diagnostic_hook_uses_current_objects_and_no_second_owner(self):
        api=runpy.run_path(str(RIG/'topology-window.py'));hook=api['daemon_attribution']
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp);source=out/'prepared';source.mkdir()
            vm=SimpleNamespace(check=mock.Mock());reader,clients,owner,lock,guard=[object() for _ in range(5)]
            context=SimpleNamespace(check=mock.Mock());factory=mock.Mock(return_value=context)
            def main(argv,*,managed):
                self.assertIs(managed,context)
                self.assertIn('--pass-attribution',argv);self.assertNotIn('--wire-clients',argv)
                self.assertEqual(argv[argv.index('--wire-directory')+1],str(out))
                directory=Path(argv[argv.index('--out')+1]);directory.mkdir()
                (directory/'result.json').write_text(json.dumps(dict(complete=True,diagnosticOnly=True,
                    acceptance=False,performanceAccepted=False,enduranceAccepted=False)))
                return 0
            with mock.patch.dict(hook.__globals__,DAEMON_PROFILE={'TopologyProfileContext':factory,'main':main},
                MEASUREMENT_SCOPE=lambda seconds,role:contextlib.nullcontext()):
                result=hook(SimpleNamespace(profile='scale',daemon_profile_rounds=2),vm,reader,clients,owner,lock,guard,source,out)
            factory.assert_called_once_with(vm,reader,clients,owner,lock,guard)
            self.assertTrue(result['complete']);self.assertFalse(result['acceptance'])
            context.check.assert_called_once_with('daemon-profile-child-closed')
            self.assertEqual(vm.check.call_args.args[1],True)

    def test_daemon_hook_refuses_missing_owner_before_child_or_output(self):
        hook=runpy.run_path(str(RIG/'topology-window.py'))['daemon_attribution']
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            with self.assertRaisesRegex(ValueError,'current topology owner'):
                hook(None,None,None,None,None,None,None,out,out)
            self.assertEqual(list(out.iterdir()),[])

    def test_reference_forwarding_uses_real_guarded_case_and_exact_reference_load(self):
        plan = runpy.run_path(str(RIG/'topology-window.py'))['reference_forwarding_plan']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile = dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                           purpose='test',rigRoot=str(root),identity=str(root/'id'),knownHosts=str(root/'hosts'))
            proof = root/'dhcp.json'
            value = plan(profile,proof,root/'new-forwarding')
            self.assertEqual(value['mode'],'maintenance')
            self.assertEqual(value['requestedLoad'],dict(wanInterfaces=500,lanClientIps=1000))
            argv = value['argv']
            self.assertEqual(Path(argv[1]).name,'transport-vm.py')
            self.assertEqual(argv[argv.index('--wire-clients')+1],str(proof.resolve()))
            self.assertEqual(argv[argv.index('--clients')+1],'1000')
            self.assertEqual(argv[argv.index('--output')+1],str(root/'new-forwarding/raw.json'))
            # This is the live failure that prompted the composition test.
            # The primitive must retain its guard for ordinary callers.
            with self.assertRaisesRegex(ValueError,'requires --maintenance'):
                plan_case('forwarding',profile,dict(lan=1000,wan=500,wire_clients=str(proof)),root/'raw.json')



class TopologyChildStickyBoundaryTests(unittest.TestCase):
    def exercise(self, *, daemon, rounds=1, variant='mixed', owned=True):
        # Real paged/kernel/cache sticky reader and real child main/write path;
        # only VM operations, instrumentation and owner verification are fixtures.
        from test_topology_sticky import TopologyStickyReaderTests
        vm,reader=TopologyStickyReaderTests.run_reader(self,variant)
        api=runpy.run_path(str(RIG/'topology-window.py'))
        expected=api['sticky_boundary_labels'](owned=owned,daemon=daemon,rounds=rounds)
        import topology_sticky
        transport=mock.patch.object(topology_sticky,'bounded_command',vm.bounded)
        transport.start();self.addCleanup(transport.stop)
        prefix=['topology-sticky-before']+(['owned-candidate-workload-before','owned-candidate-workload-after'] if owned else ['topology-after'])
        for label in prefix:reader.read(label)
        if daemon:
            child=api['DAEMON_PROFILE'];main=child['main'];ctx=child['TopologyProfileContext'].__new__(child['TopologyProfileContext'])
            profile={'role':'scale','name':'fixture'};vm.profile=profile;vm.stamp='parent';vm.remote='/tmp/bm-rig-transition-fixture'
            vm.ownership=mock.Mock();ctx.vm=vm;ctx.reader=reader;ctx.lock=object();ctx.check=mock.Mock()
            def forward(state,report,save):
                self.assertEqual(state['clients'],reader._read('fixture-current-clients')['clients'])
                report['complete']=True
            ctx.forward=forward
            def check(label,ok):
                if not ok:raise ValueError(label)
            vm.check=check
            vm.save=lambda:(vm.out/'result.json').write_text(json.dumps(vm.report))
            original_read=vm.read
            def read(label,command):
                if label in ('window-start','window-end'):return b'1.0'
                if label.startswith(('profile-baseline-','profile-restored-')):return b'unchanged'
                return original_read(label,command)
            vm.read=read
            class Window:
                def __init__(self,*args,**kwargs):self.state={}
                def apply(self,boot):self.state['applied']=True
                def bind_epoch(self):return {'fixture':True}
                def verify_epoch(self,label):pass
                def restore(self):self.state.update(restored=True,watchdogExited=True)
            source=vm.out/'prepared';source.mkdir();profile_path=vm.out/'profile.json';profile_path.write_text(json.dumps(profile))
            inputs=(reader.plan,reader.proofs,{'fixture':'same pinned input projection'})
            with mock.patch.dict(main.__globals__,load_profile=lambda path:profile,topology_inputs=lambda *args:inputs,
                ReferenceState=lambda *args:SimpleNamespace(processes=lambda *args:[]),platform_identities=lambda rows:[],
                DaemonProfileWindow=Window,collect_attribution=lambda *args:None),mock.patch.object(main.__globals__['os'],'geteuid',return_value=0),\
                mock.patch.dict(api['daemon_attribution'].__globals__,DAEMON_PROFILE={'TopologyProfileContext':lambda *args:ctx,'main':main},
                    MEASUREMENT_SCOPE=lambda *args:contextlib.nullcontext()):
                parent_out=vm.out;parent_report=vm.report
                result=api['daemon_attribution'](SimpleNamespace(profile=str(profile_path),daemon_profile_rounds=rounds),
                    vm,reader,object(),object(),ctx.lock,lambda *args:None,source,parent_out)
                self.assertTrue(result['complete']);self.assertFalse(result['acceptance'])
                self.assertIs(vm.out,parent_out);self.assertIs(vm.report,parent_report)
            child_report=json.loads((vm.out/'daemon-pass-attribution/result.json').read_bytes())
            self.assertTrue(child_report['complete']);self.assertTrue(child_report['inputsUnchanged'])
            self.assertEqual(len(child_report['children']),rounds)
            self.assertTrue(all(row['complete'] for row in child_report['children']))
            self.assertTrue(all(Path(row['closingState']['path']).parent.name=='daemon-pass-attribution' for row in reader.sticky_witnesses[len(prefix):]))
        for label in ('topology-after-measurement','topology-pre-restore'):reader.read(label)
        self.assertTrue(reader.check_sticky(expected))
        self.assertEqual([row['label'] for row in reader.sticky_witnesses],expected)
        self.assertTrue(all(row['complete'] and len(row['retainedPins'])==16 for row in reader.sticky_witnesses))
        return vm,reader,expected

    def test_real_parent_child_one_and_two_rounds_keep_exact_retained_chain(self):
        for variant in ('multi','mixed'):
            for rounds in (1,2):
                with self.subTest(variant=variant,rounds=rounds):
                    vm,reader,expected=self.exercise(daemon=True,rounds=rounds,variant=variant)
                    self.assertEqual(expected[3:-2],['before-0','profile-ready-0']+
                        [label for r in range(1,rounds+1) for label in ('round-'+str(r)+'-before-0','round-'+str(r)+'-after-0')]+['restored-0'])
                    self.assertEqual(len(expected),8+2*rounds)

    def test_disabled_child_keeps_owned_and_reference_parent_sequences(self):
        for owned in (False,True):
            with self.subTest(owned=owned):
                vm,reader,expected=self.exercise(daemon=False,owned=owned)
                self.assertEqual(len(expected),5 if owned else 4)
                self.assertFalse((vm.out/'daemon-pass-attribution').exists())

    def test_missing_duplicate_reordered_or_incomplete_child_boundary_refuses(self):
        import copy
        vm,reader,expected=self.exercise(daemon=True,rounds=2)
        original=copy.deepcopy(reader.sticky_witnesses)
        for fault in ('missing','unknown','duplicate','reordered','incomplete'):
            reader.sticky_witnesses=copy.deepcopy(original)
            if fault=='missing':reader.sticky_witnesses.pop(4)
            elif fault=='unknown':reader.sticky_witnesses[4]['label']='unknown-child-0'
            elif fault=='duplicate':reader.sticky_witnesses.insert(4,copy.deepcopy(reader.sticky_witnesses[4]))
            elif fault=='reordered':reader.sticky_witnesses[4],reader.sticky_witnesses[5]=reader.sticky_witnesses[5],reader.sticky_witnesses[4]
            else:reader.sticky_witnesses[4]['complete']=False
            with self.subTest(fault=fault),self.assertRaises(ValueError):reader.check_sticky(expected)

    def test_late_child_body_or_source_pin_tamper_refuses_after_parent_closing(self):
        vm,reader,expected=self.exercise(daemon=True)
        row=reader.sticky_witnesses[3];saved=row['toolHashes']
        row['toolHashes']={}
        with self.assertRaisesRegex(ValueError,'source changed'):reader.check_sticky(expected)
        row['toolHashes']=saved;self.assertTrue(reader.check_sticky(expected))
        pin=row['retainedPins'][0];path=Path(pin['path']);body=path.read_bytes()
        path.write_bytes(body+b' ')
        with self.assertRaisesRegex(ValueError,'retained artifact changed'):reader.check_sticky(expected)

    def test_validated_options_only_never_observed_labels_choose_expected_chain(self):
        labels=runpy.run_path(str(RIG/'topology-window.py'))['sticky_boundary_labels']
        for values in ({'owned':False,'daemon':True,'rounds':1},{'owned':True,'daemon':False,'rounds':2},
            {'owned':True,'daemon':True,'rounds':0},{'owned':True,'daemon':True,'rounds':3},
            {'owned':True,'daemon':True,'rounds':True},{'owned':True,'daemon':True,'rounds':1.0},
            {'owned':True,'daemon':1,'rounds':1},{'owned':1,'daemon':False,'rounds':1}):
            with self.subTest(values=values),self.assertRaises(ValueError):labels(**values)


class ReferenceHostOracleTests(unittest.TestCase):
    def api(self): return runpy.run_path(str(RIG/'topology-window.py'))

    def test_each_oracle_prepares_fresh_existing_fixtures_and_undo_precedes_return(self):
        api=self.api();hook=api['reference_host_oracle'];events=[];windows=[]
        class Window:
            def __init__(self,profile,directory,proof,lease,guard,**options):
                self.report=dict(restored=False,complete=False)
                self.options=options;windows.append(self)
                self.proof=Path(proof);self.lease=lease
                events.append(('new',self.proof.parent.parent.name))
            def enable(self):events.append(('enable',self.proof.parent.parent.name))
            def oracle_timeout(self):return 1800
            def restore(self,*,oracle_closed):
                events.append(('restore',oracle_closed));self.report.update(restored=oracle_closed,complete=oracle_closed)
        def executor(argv,stdout,stderr,timeout,mode,role):
            self.assertEqual((mode,role),('maintenance','scale'))
            self.assertLessEqual(timeout,180 if '--prepare-only' in argv else 1800)
            raw=Path(argv[argv.index('--output')+1]);prepare='--prepare-only' in argv
            if prepare:
                self.assertIn('--existing-clients-only',argv)
                events.append(('prepare',raw.parent.parent.name))
                raw.write_text(json.dumps(dict(task='TCP/UDP fixture preparation',complete=True,prepared=True,trafficAttempted=False)))
            else:
                events.append(('oracle',raw.parent.name));raw.write_text(json.dumps(dict(complete=True)))
            return 0
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp);profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                purpose='test',rigRoot=str(out),identity=str(out/'id'),knownHosts=str(out/'hosts'))
            vm=SimpleNamespace(save=mock.Mock(),check=lambda label,good:self.assertTrue(good,label))
            report={};guard=mock.Mock();firewall=dict(reference_deadline=lambda d:d-4835,ReferenceBridgeWindow=Window)
            with mock.patch.dict(hook.__globals__,CANDIDATE_FIREWALL=firewall,execute=executor):
                for phase in ('forwarding-original-before','forwarding-original-after'):
                    hook(profile,out/(phase+'-current-wire.json'),out/phase,9,vm,guard,7300,report)
                    events.append(('returned',phase))
            self.assertEqual([x[0] for x in events],['prepare','new','enable','oracle','restore','returned']*2)
            self.assertEqual(len(windows),2);self.assertNotEqual(windows[0].proof,windows[1].proof)
            self.assertTrue(all(w.lease==9 and w.options==dict(approved=True,deadline=2465,whole_deadline=7300) for w in windows))
            self.assertEqual(set(report['referenceHostFirewall']),{'forwarding-original-before','forwarding-original-after'})

    def test_failed_business_returns_undo_but_unknown_child_closure_is_not_relabelled(self):
        import subprocess
        api=self.api();hook=api['reference_host_oracle']
        for unknown in (False,True):
            with self.subTest(unknown=unknown),tempfile.TemporaryDirectory() as tmp:
                out=Path(tmp);events=[];report={}
                class Window:
                    def __init__(self,*args,**kwargs):self.report=dict(restored=False,complete=False)
                    def enable(self):pass
                    def oracle_timeout(self):return 1800
                    def restore(self,*,oracle_closed):
                        events.append(oracle_closed);self.report['restored']=oracle_closed
                        if not oracle_closed:raise ValueError('unknown closure retained')
                def executor(argv,stdout,stderr,timeout,mode,role):
                    raw=Path(argv[argv.index('--output')+1])
                    if '--prepare-only' in argv:
                        raw.write_text(json.dumps(dict(task='TCP/UDP fixture preparation',complete=True,prepared=True,trafficAttempted=False)));return 0
                    if unknown:raise subprocess.TimeoutExpired(argv,timeout)
                    raw.write_text(json.dumps(dict(complete=False)));return 1
                def check(label,good):
                    if not good:raise ValueError('business failed')
                profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                    purpose='test',rigRoot=str(out),identity=str(out/'id'),knownHosts=str(out/'hosts'))
                vm=SimpleNamespace(check=check,save=mock.Mock())
                with mock.patch.dict(hook.__globals__,CANDIDATE_FIREWALL=dict(reference_deadline=lambda d:2465,ReferenceBridgeWindow=Window),execute=executor):
                    with self.assertRaisesRegex(ValueError,'unknown closure retained' if unknown else 'business failed'):
                        hook(profile,out/'current.json',out/'forwarding-original-before',9,vm,mock.Mock(),7300,report)
                self.assertEqual(events,[not unknown])
                self.assertEqual(report['referenceHostFirewall']['forwarding-original-before']['restored'],not unknown)
                self.assertEqual(bool(report.get('referenceHostFirewallCleanupError')),unknown)

    def test_default_plan_and_candidate_scope_remain_separate_and_deadline_option_is_explicit(self):
        api=self.api()
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp);profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                purpose='test',rigRoot=str(out),identity=str(out/'id'),knownHosts=str(out/'hosts'))
            plan=api['reference_forwarding_plan'](profile,out/'wire.json',out/'reference')
            self.assertNotIn('--prepare-only',plan['argv']);self.assertNotIn('--existing-clients-only',plan['argv'])
        base=['--profile','unused','--prepared','unused','--wire-clients','unused','--out','unused']
        for options in (['--reference-host-bridge-approved'],
                ['--reference-whole-deadline-monotonic','100'],
                ['--reference-host-bridge-approved','--reference-whole-deadline-monotonic','nan']):
            with self.subTest(options=options),mock.patch.dict(api['main'].__globals__,load_profile=mock.Mock(side_effect=AssertionError('no live admission'))):
                with self.assertRaises(SystemExit) as stopped:api['main'](base+options)
                self.assertEqual(stopped.exception.code,2)
        self.assertEqual(api['CANDIDATE_FIREWALL']['BRIDGES'],('bmr-s5l1','bmr-s5l2','bmr-s5l3','bmr-lan'))


if __name__=='__main__': unittest.main()
